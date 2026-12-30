use anyhow::Result;
use solid_hosted_common::StackRegistry;
use solid_hosted_dynamodb::ControlPlaneStore;
use solid_vnet::StackVnetRouter;
use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let bind: SocketAddr = std::env::var("VNET_BIND")
        .unwrap_or_else(|_| "0.0.0.0:8445".to_string())
        .parse()?;
    let upstream_daemon_url = std::env::var("UPSTREAM_DAEMON_URL")
        .unwrap_or_else(|_| "http://daemon.solid-hosted.mesh:8080".to_string());
    // SOLID-019: NEVER silently reuse EGRESS_SHARED_SECRET as VNET_SHARED_SECRET!
    let ctrl_table_env = std::env::var("SOLID_CONTROL_TABLE")
        .ok()
        .filter(|s| !s.is_empty());
    let shared_secret = match std::env::var("VNET_SHARED_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(s) => s,
        None if ctrl_table_env.is_some() => {
            anyhow::bail!("fatal: VNET_SHARED_SECRET must be explicitly configured as a dedicated secret in production");
        }
        None => "dev-vnet-shared-secret".to_string(),
    };

    let stacks = StackRegistry::new();
    let control_store = if let Some(ctrl_table) = ctrl_table_env {
        let aws_cfg = aws_config::load_from_env().await;
        let ddb = aws_sdk_dynamodb::Client::new(&aws_cfg);
        let store = ControlPlaneStore::new_for_stacks_only(ddb, ctrl_table);
        match store.load_all_stacks().await {
            Ok(list) => {
                tracing::info!(count = list.len(), "loaded stacks from DynamoDB control plane");
                for s in list {
                    stacks.upsert_stack(s);
                }
            }
            Err(e) => tracing::warn!("failed to load stacks on startup: {e:#}"),
        }
        Some(store)
    } else {
        None
    };

    let router = StackVnetRouter::new(stacks, upstream_daemon_url, shared_secret, control_store);
    router.serve(bind).await
}
