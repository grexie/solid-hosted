use anyhow::Result;
use solid_daemon::{ControlPlaneLedgerSink, DaemonConfig, InMemoryLedgerSink, SolidDaemon};
use solid_hosted_common::TenantRegistry;
use solid_hosted_dynamodb::ControlPlaneStore;
use solid_hosted_s3::{InMemoryArtifactRepo, S3ArtifactRepo};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let bind_addr = std::env::var("PORT")
        .ok()
        .map(|p| format!("0.0.0.0:{p}"))
        .or_else(|| std::env::var("BIND_ADDR").ok())
        .unwrap_or_else(|| "0.0.0.0:8080".to_string())
        .parse()?;

    let has_prod_store = std::env::var("SOLID_S3_BUCKET")
        .ok()
        .filter(|s| !s.is_empty())
        .is_some();
    let bastion_egress_url = std::env::var("BASTION_EGRESS_URL")
        .ok()
        .filter(|s| !s.is_empty());

    // SOLIDHOSTED-001 / CLOUD-009: Fail closed in production if ADMIN_API_TOKEN,
    // EGRESS_SHARED_SECRET, VNET_SHARED_SECRET, or CWASM_HMAC_SECRET is missing, weak,
    // set to `"UNSET"` / a placeholder, or reused across security boundaries!
    let admin_token = solid_daemon::resolve_admin_token(
        std::env::var("ADMIN_API_TOKEN").ok().as_deref(),
        has_prod_store,
    )?;
    let egress_secret = solid_daemon::resolve_egress_shared_secret(
        std::env::var("EGRESS_SHARED_SECRET").ok().as_deref(),
        &admin_token,
        has_prod_store,
        bastion_egress_url.is_some(),
    )?;
    // SOLID-019 / CLOUD-009: NEVER reuse ADMIN_API_TOKEN or EGRESS_SHARED_SECRET for VNET_SHARED_SECRET!
    let vnet_secret = solid_daemon::resolve_vnet_shared_secret(
        std::env::var("VNET_SHARED_SECRET").ok().as_deref(),
        &admin_token,
        &egress_secret,
        has_prod_store,
    )?;
    // CLOUD-009: Fail closed in production if CWASM_HMAC_SECRET is missing, weak, `"UNSET"`,
    // or equal to any other production secret (and never fall back to admin_token!).
    let cwasm_hmac_secret = solid_daemon::resolve_cwasm_hmac_secret(
        std::env::var("CWASM_HMAC_SECRET").ok().as_deref(),
        &admin_token,
        &egress_secret,
        &vnet_secret,
        has_prod_store,
    )?;
    solid_daemon::validate_distinct_prod_secrets(
        &admin_token,
        &egress_secret,
        &vnet_secret,
        cwasm_hmac_secret.as_deref(),
        has_prod_store,
    )?;

    let config = DaemonConfig {
        bind_addr,
        admin_token,
        bastion_egress_url,
        bastion_egress_secret: egress_secret,
        vnet_router_url: std::env::var("VNET_ROUTER_URL")
            .ok()
            .filter(|s| !s.is_empty()),
        vnet_shared_secret: vnet_secret,
        cwasm_hmac_secret,
        stack_volumes_bucket: std::env::var("SOLID_STACK_VOLUMES_BUCKET")
            .ok()
            .filter(|s| !s.is_empty()),
        pooling_max_instances: std::env::var("POOLING_MAX_INSTANCES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(64),
        csolid_lru_capacity: 64,
        billing_exempt_tenants: solid_daemon::billing_exempt_tenants_from_env(),
        trial_config: solid_hosted_common::TrialConfig::from_env(),
    };

    let registry = TenantRegistry::new();

    let (artifacts, db_buckets, control_store, ledger_sink): (
        Arc<dyn solid_hosted_s3::ArtifactRepository>,
        _,
        Option<ControlPlaneStore>,
        Arc<dyn solid_daemon::LedgerSink>,
    ) = if let Some(s3_bucket) = std::env::var("SOLID_S3_BUCKET").ok().filter(|s| !s.is_empty()) {
        let aws_cfg = aws_config::load_from_env().await;
        let s3 = aws_sdk_s3::Client::new(&aws_cfg);
        let ddb = aws_sdk_dynamodb::Client::new(&aws_cfg);
        let ctrl_table = std::env::var("SOLID_CONTROL_TABLE")
            .unwrap_or_else(|_| "solid-hosted-control".to_string());
        let control = ControlPlaneStore::new(ddb.clone(), ctrl_table);
        control.require_secrets_cipher()?;
        let mut loaded = None;
        for attempt in 1..=8u32 {
            match control.load_all_tenants().await {
                Ok(tenants) => {
                    loaded = Some(tenants);
                    break;
                }
                Err(e) => {
                    tracing::warn!(
                        attempt,
                        "failed to load tenants from DynamoDB on startup (retrying): {e:#}"
                    );
                    if attempt == 8 {
                        return Err(e.context("fatal: failed to load tenants from DynamoDB after retries; refusing to serve empty registry"));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(250 * (1u64 << (attempt - 1).min(5)))).await;
                }
            }
        }
        if let Some(tenants) = loaded {
            tracing::info!(count = tenants.len(), "loaded paid tenants from DynamoDB control plane");
            for t in tenants {
                registry.upsert_tenant(t);
            }
        }
        (
            Arc::new(S3ArtifactRepo::new(s3, s3_bucket, 64)),
            SolidDaemon::aws_dynamodb_buckets(ddb),
            Some(control.clone()),
            Arc::new(ControlPlaneLedgerSink(control)),
        )
    } else {
        tracing::warn!("SOLID_S3_BUCKET not set; running in local in-memory/SQLite mode");
        (
            Arc::new(InMemoryArtifactRepo::new()),
            SolidDaemon::default_sqlite_buckets()?,
            None,
            Arc::new(InMemoryLedgerSink::default()),
        )
    };

    let daemon = SolidDaemon::new(
        config,
        registry,
        artifacts,
        db_buckets,
        control_store,
        ledger_sink,
    )?;

    // Hydrate Passkey accounts, org users, invites, sessions, and agent MCP tokens from DynamoDB,
    // and backfill global `DOMAIN#<host>` uniqueness locks for all existing persisted tenants (SOLID-001).
    daemon.sync_tenants_from_control_plane().await;
    daemon.backfill_domain_locks().await;

    daemon.serve().await
}
