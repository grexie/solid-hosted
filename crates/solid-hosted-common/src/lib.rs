//! Shared multi-tenant types for `solid-hosted`:
//! - Zero free tier: 100% paid up front (prepaid subscription + prepaid credit balance)
//! - Subscription tiers (`Starter` $10/yr, `Builder` $5/mo, `Pro` $25/mo)
//! - Real-time prepaid usage & overage ledger with synchronous flush support for Fargate Spot SIGTERM
//! - Tenant domain registry (gated ACME issuance: `is_registered_paid_domain`)

pub mod billing;
pub mod cloudflare;
pub mod names;
pub mod secrets;
pub mod stack;
pub use secrets::{
    allow_unsealed_secrets_dev, is_weak_or_placeholder_secret, SecretValue, SecretsCipher,
    SecretsCipherError, ENCRYPTED_SECRET_PREFIX,
};
pub use billing::{
    advance_billing_period, hash_trial_identifier, now_epoch_s, render_env_views, AccountRecord,
    AccountStore, AppDiagnosticCode, AppUnavailabilityDiagnostic, AppsWithoutPackagePolicy,
    AuthContext, BasePackagePricing, BillingMode, EnvVarEntry, EnvVarView, McpAuthOutcome,
    McpTokenRecord, OrgAuditEvent, OrgRole, OrgUser, PackageAllowance, PackageCatalogEntry,
    PackageSlotRecord, PackageTier, PasskeyCredential, PasskeyInvite, PaygPricing, PricingCatalog,
    SessionRecord, SlotInterval, SlotStatus, TrialCatalogInfo, TrialClaimRecord, TrialConfig,
    ALL_SUPPORTED_OAUTH_SCOPES, BASE_APP_ANNUAL_USD_CENTS, BASE_APP_MONTHLY_MIN_APPS,
    BASE_APP_MONTHLY_USD_CENTS, DEFAULT_MCP_TOKEN_TTL_SECS, DEFAULT_SESSION_TTL_SECS,
    DEFAULT_TRIAL_DURATION_DAYS, DEFAULT_TRIAL_GRACE_DAYS, DEFAULT_TRIAL_MAX_ACTIVE_GLOBAL,
    DEFAULT_TRIAL_MAX_SIGNUPS_PER_IP_DAY, INACTIVE_CONNECTION_TTL_DAYS,
    INACTIVE_CONNECTION_TTL_SECS, INACTIVE_TOUCH_THROTTLE_SECS, MICROCENTS_PER_USD,
    PACKAGE_ANNUAL_MIN_SLOTS, PACKAGE_MONTHLY_MIN_SLOTS, PACKAGE_MONTHLY_MIN_USD_CENTS,
    PRO_ANNUAL_USD_CENTS,
    PRO_MONTHLY_USD_CENTS, SCALE_ANNUAL_USD_CENTS, SCALE_MONTHLY_USD_CENTS, SECONDS_PER_DAY,
    STARTER_ANNUAL_USD_CENTS, STARTER_MONTHLY_USD_CENTS, TRIAL_SCOPED_OAUTH_SCOPES,
};
pub use cloudflare::{
    is_reserved_platform_hostname, status_from_cloudflare, CloudflareHostnameUpdate,
    CloudflareSaasConfig, CloudflareSaasError, CloudflareSaasState, CustomHostnameRecord,
    CustomHostnameStatus, DcvValidationMethod,
};
pub use names::{
    generate_three_word_slug, generate_unique_public_hostname, public_app_base_domain,
    DEFAULT_PUBLIC_APP_DOMAIN,
};
pub use stack::{
    stack_volume_s3_prefix, StackRecord, StackRegistry, StackServiceRecord, StackVolumeMount,
    STACK_VOLUMES_PREFIX_ROOT,
};

use serde::{Deserialize, Serialize};
use solid_db::DbPolicy;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use thiserror::Error;

/// Basic free `solid:db` storage allocation included per app (10 MB / month).
/// Usage above this allocation is metered per MB/month and drawn from prepaid overage credits.
pub const DEFAULT_INCLUDED_DB_STORAGE_MB: u64 = 10;
pub const BYTES_PER_MB: u64 = 1024 * 1024;
pub const SECONDS_PER_BILLING_MONTH: u64 = 30 * 24 * 3600;

#[derive(Debug, Error)]
pub enum BillingError {
    #[error("tenant '{0}' not found")]
    TenantNotFound(String),
    #[error("payment required: tenant '{0}' has no active prepaid balance or subscription (no free tier)")]
    PaymentRequired(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("domain conflict: hostname '{domain}' is already owned by tenant '{owner_tenant_id}'")]
    DomainConflict {
        domain: String,
        owner_tenant_id: String,
    },
}

/// Durable cross-replica atomic overage debitor implemented by `ControlPlaneStore` (`SOLID-005`).
/// Ensures egress (`solid-hosted-egress`) and BYO-S3 (`solid-storage`) overages debit
/// `BALANCE#<org_id>.prepaid_microcents` atomically in DynamoDB and return the post-debit balance.
#[async_trait::async_trait]
pub trait OverageDebitor: Send + Sync {
    async fn debit_org_overage(
        &self,
        account_id: &str,
        debit_microcents: u64,
    ) -> Result<u64, BillingError>;
}

/// Paid-up-front subscription tier (zero free tier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubscriptionTier {
    /// $10/year prepaid — starter websites, dynamic .solid apps, small data farms.
    Starter,
    /// $5/month prepaid — higher compute/DB/egress budgets + interval workers + wildcard custom domains.
    Builder,
    /// $25/month prepaid — dedicated higher burst queues and high-throughput DynamoDB bucket.
    Pro,
}

impl SubscriptionTier {
    /// Cost-controlled shared DynamoDB bucket table name for this subscription tier.
    pub fn dynamodb_bucket_table(self) -> &'static str {
        match self {
            Self::Starter => "solid-bucket-starter",
            Self::Builder => "solid-bucket-builder",
            Self::Pro => "solid-bucket-pro",
        }
    }

    pub fn quotas(self) -> TierQuotas {
        match self {
            Self::Starter => TierQuotas {
                max_fuel_per_request: 10_000_000,
                max_timeout_ms: 2_000,
                max_memory_bytes: 32 * 1024 * 1024,
                max_queue_depth: 48,
                max_concurrent_workers: 12,
                db_max_storage_bytes: 512 * 1024 * 1024, // 512 MB hard ceiling (10 MB free + overage)
                included_db_storage_bytes: DEFAULT_INCLUDED_DB_STORAGE_MB * BYTES_PER_MB, // 10 MB included
                db_max_rcu_per_sec: 10.0,
                db_max_wcu_per_sec: 5.0,
                included_egress_bytes: 1024 * 1024 * 1024, // 1 GiB/mo included
                // Microcents per unit for prepaid overage deduction:
                microcents_per_1m_fuel: 20,      // $0.0002 / 1M fuel
                microcents_per_mib_egress: 1500, // $0.015 / MiB overage
                microcents_per_rcu: 5,
                microcents_per_wcu: 25,
                microcents_per_mb_db_month: 250_000, // $0.0025 / MB-month overage
            },
            Self::Builder => TierQuotas {
                max_fuel_per_request: 25_000_000,
                max_timeout_ms: 5_000,
                max_memory_bytes: 64 * 1024 * 1024,
                max_queue_depth: 96,
                max_concurrent_workers: 24,
                db_max_storage_bytes: 4 * 1024 * 1024 * 1024,
                included_db_storage_bytes: DEFAULT_INCLUDED_DB_STORAGE_MB * BYTES_PER_MB, // 10 MB included
                db_max_rcu_per_sec: 50.0,
                db_max_wcu_per_sec: 25.0,
                included_egress_bytes: 25 * 1024 * 1024 * 1024, // 25 GiB/mo
                microcents_per_1m_fuel: 15,
                microcents_per_mib_egress: 1000,
                microcents_per_rcu: 4,
                microcents_per_wcu: 20,
                microcents_per_mb_db_month: 200_000, // $0.0020 / MB-month overage
            },
            Self::Pro => TierQuotas {
                max_fuel_per_request: 50_000_000,
                max_timeout_ms: 10_000,
                max_memory_bytes: 64 * 1024 * 1024,
                max_queue_depth: 256,
                max_concurrent_workers: 64,
                db_max_storage_bytes: 20 * 1024 * 1024 * 1024,
                included_db_storage_bytes: DEFAULT_INCLUDED_DB_STORAGE_MB * BYTES_PER_MB, // 10 MB included
                db_max_rcu_per_sec: 250.0,
                db_max_wcu_per_sec: 125.0,
                included_egress_bytes: 250 * 1024 * 1024 * 1024, // 250 GiB/mo
                microcents_per_1m_fuel: 10,
                microcents_per_mib_egress: 800,
                microcents_per_rcu: 3,
                microcents_per_wcu: 15,
                microcents_per_mb_db_month: 150_000, // $0.0015 / MB-month overage
            },
        }
    }
}

/// Resource & pricing quotas enforced per tenant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TierQuotas {
    pub max_fuel_per_request: u64,
    pub max_timeout_ms: u64,
    pub max_memory_bytes: usize,
    pub max_queue_depth: usize,
    pub max_concurrent_workers: usize,
    pub db_max_storage_bytes: u64,
    pub included_db_storage_bytes: u64,
    pub db_max_rcu_per_sec: f64,
    pub db_max_wcu_per_sec: f64,
    pub included_egress_bytes: u64,
    pub microcents_per_1m_fuel: u64,
    pub microcents_per_mib_egress: u64,
    pub microcents_per_rcu: u64,
    pub microcents_per_wcu: u64,
    pub microcents_per_mb_db_month: u64,
}

impl TierQuotas {
    /// Produces a per-tenant `solid_db::DbPolicy` with strict token-bucket RCU/WCU limits
    /// protecting shared DynamoDB bucket `OnDemandThroughput` headroom against noisy neighbors.
    pub fn db_policy(&self, tenant_id: &str) -> DbPolicy {
        DbPolicy {
            tenant_prefix: tenant_id.to_string(),
            allowed_tables: None,
            allow_scan: false,
            max_item_bytes: 400 * 1024,
            max_batch_items: 25,
            max_storage_bytes: self.db_max_storage_bytes,
            max_rcu_per_sec: Some(self.db_max_rcu_per_sec),
            max_wcu_per_sec: Some(self.db_max_wcu_per_sec),
            fuel_per_rcu: 2_000,
            fuel_per_wcu: 5_000,
        }
    }
}

/// Bring-Your-Own S3-compatible bucket mount configuration (`solid-storage`).
/// Supports AWS S3, Cloudflare R2, MinIO, Backblaze B2, Wasabi, Tigris, DigitalOcean Spaces.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3MountConfig {
    pub mount_path: String,
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default = "default_s3_region")]
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_access_key_sealed: Option<bool>,
    #[serde(default)]
    pub force_path_style: bool,
    #[serde(default)]
    pub readonly: bool,
}

impl Drop for S3MountConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret_access_key.zeroize();
    }
}

fn default_s3_region() -> String {
    "auto".to_string()
}

/// Safe public view of an `S3MountConfig` with credentials masked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3MountPublicView {
    pub mount_path: String,
    pub bucket: String,
    pub prefix: String,
    pub endpoint_url: Option<String>,
    pub region: String,
    pub access_key_id_masked: String,
    pub force_path_style: bool,
    pub readonly: bool,
}

impl S3MountConfig {
    pub fn public_view(&self) -> S3MountPublicView {
        let masked = if self.access_key_id.len() > 6 {
            format!(
                "{}...{}",
                &self.access_key_id[..4],
                &self.access_key_id[self.access_key_id.len() - 2..]
            )
        } else {
            "***".to_string()
        };
        S3MountPublicView {
            mount_path: self.mount_path.clone(),
            bucket: self.bucket.clone(),
            prefix: self.prefix.clone(),
            endpoint_url: self.endpoint_url.clone(),
            region: self.region.clone(),
            access_key_id_masked: masked,
            force_path_style: self.force_path_style,
            readonly: self.readonly,
        }
    }
}

/// Maximum Wasm fuel (gas) budget granted to each free health sidecar invocation (10M gas/call).
pub const HEALTH_SIDECAR_MAX_FUEL_PER_CALL: u64 = 10_000_000;
/// Maximum linear memory granted to each health sidecar invocation (16 MiB).
pub const HEALTH_SIDECAR_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Per-call wall-clock timeout for a single health sidecar invocation (5 seconds).
pub const HEALTH_SIDECAR_TIMEOUT_MS: u64 = 5_000;
/// Maximum deployment health-check retries (1 initial probe + up to 12 retries with auto-backoff).
pub const HEALTH_SIDECAR_DEPLOY_MAX_RETRIES: u32 = 12;
/// Auto-backoff retry delays in seconds for deployment health gating (up to 12 retries, max 15s,
/// total worst-case 80s so single-request deploys stay strictly under Cloudflare's 100s timeout).
pub const HEALTH_SIDECAR_DEPLOY_BACKOFF_SECS: &[u64] =
    &[1, 1, 2, 2, 4, 4, 6, 8, 10, 12, 15, 15];
/// Steady-state periodic health check interval for Starter / Trial / unassigned apps (1 per hour).
pub const HEALTH_SIDECAR_PERIODIC_STARTER_SECS: u64 = 3_600;
/// Steady-state periodic health check interval for Pro / Legacy Base apps (1 per minute).
pub const HEALTH_SIDECAR_PERIODIC_PRO_SECS: u64 = 60;
/// Steady-state periodic health check interval for Scale apps (every 15 seconds).
pub const HEALTH_SIDECAR_PERIODIC_SCALE_SECS: u64 = 15;

/// Health status reported by an app's optional free health sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppHealthStatus {
    /// Sidecar attached, not yet probed (or no release deployed yet).
    #[default]
    Unknown,
    /// Sidecar returned healthy (`2xx` and not explicitly marked unhealthy).
    Healthy,
    /// Sidecar returned non-`2xx`, timed out, ran out of 10M gas, or trapped.
    Issue,
}

impl AppHealthStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Healthy => "healthy",
            Self::Issue => "issue",
        }
    }
}

/// Persisted health state reported by an app's optional free health sidecar.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppHealthState {
    #[serde(default)]
    pub status: AppHealthStatus,
    #[serde(default)]
    pub last_checked_at_epoch_s: u64,
    #[serde(default)]
    pub last_healthy_at_epoch_s: u64,
    #[serde(default)]
    pub last_http_status: Option<u16>,
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub last_fuel_consumed: u64,
    #[serde(default)]
    pub last_latency_ms: u64,
    #[serde(default)]
    pub checked_release_sha256: Option<String>,
    #[serde(default)]
    pub last_rollback_release_sha256: Option<String>,
    #[serde(default)]
    pub last_rollback_at_epoch_s: Option<u64>,
    #[serde(default)]
    pub last_rollback_reason: Option<String>,
}

/// Write-only custom HTTP header attached to health & deployment webhook deliveries.
/// Values are AES-256-GCM sealed at rest and redacted from API/MCP read responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthWebhookHeader {
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_sealed: Option<bool>,
}

/// Maximum number of configured health/lifecycle webhooks per scope (org, app, or stack).
pub const MAX_WEBHOOKS_PER_SCOPE: usize = 16;

/// Configured webhook for live health state transitions (`app.health.issue` / `app.health.recovered`
/// or `stack.health.*`), new version activations (`deployment.activated` / `stack.deployment.activated`),
/// daily org health reminders (`org.health.daily_digest`), and app lifecycle events.
/// Multiple providers may be configured per organisation, app, or stack.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthWebhookConfig {
    /// Stable unique identifier (e.g. `wh_a1b2c3d4e5f6`) used for updating or deleting a single provider.
    #[serde(default)]
    pub webhook_id: String,
    /// Optional provider label (e.g. `"cursor-alerts"`, `"slack"`, `"pagerduty"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub url: String,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, HealthWebhookHeader>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_sealed: Option<bool>,
}

/// Redacted public view of `HealthWebhookConfig` (never returns secret or header values).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthWebhookPublicView {
    pub webhook_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub url: String,
    pub header_names: Vec<String>,
    pub secret_set: bool,
}

pub fn generate_webhook_id() -> String {
    let mut rnd = [0u8; 6];
    let _ = getrandom::getrandom(&mut rnd);
    format!("wh_{}", hex::encode(rnd))
}

fn ensure_webhook_id(wh: &mut HealthWebhookConfig) {
    if wh.webhook_id.trim().is_empty() {
        // Deterministic fallback ID for legacy records loaded before `webhook_id` existed.
        use sha2::{Digest, Sha256};
        let h = hex::encode(Sha256::digest(wh.url.as_bytes()));
        wh.webhook_id = format!("wh_{}", &h[..12]);
    }
}

/// Merges legacy single `health_webhook` with multi-provider `health_webhooks` without duplication.
pub fn merge_health_webhooks(
    legacy: &Option<HealthWebhookConfig>,
    list: &[HealthWebhookConfig],
) -> Vec<HealthWebhookConfig> {
    let mut out: Vec<HealthWebhookConfig> = list
        .iter()
        .cloned()
        .map(|mut w| {
            ensure_webhook_id(&mut w);
            w
        })
        .collect();
    if let Some(mut leg) = legacy.clone() {
        ensure_webhook_id(&mut leg);
        if !out
            .iter()
            .any(|w| w.webhook_id == leg.webhook_id || w.url == leg.url)
        {
            out.insert(0, leg);
        }
    }
    out
}

/// Migrates any legacy single webhook into `list`, then inserts or updates `cfg` by `webhook_id`
/// (if specified) or by `url`. Returns the stored webhook with its assigned `webhook_id`.
pub fn upsert_health_webhook_in_list(
    legacy: &mut Option<HealthWebhookConfig>,
    list: &mut Vec<HealthWebhookConfig>,
    mut cfg: HealthWebhookConfig,
) -> Result<HealthWebhookConfig, String> {
    if let Some(mut leg) = legacy.take() {
        ensure_webhook_id(&mut leg);
        if !list
            .iter()
            .any(|w| w.webhook_id == leg.webhook_id || w.url == leg.url)
        {
            list.insert(0, leg);
        }
    }
    for w in list.iter_mut() {
        ensure_webhook_id(w);
    }

    let explicit_id = cfg.webhook_id.trim().to_string();
    if !explicit_id.is_empty() {
        if let Some(existing) = list.iter_mut().find(|w| w.webhook_id == explicit_id) {
            cfg.webhook_id = explicit_id;
            *existing = cfg.clone();
            return Ok(cfg);
        }
        return Err(format!("webhook '{explicit_id}' not found"));
    }

    if let Some(existing) = list.iter_mut().find(|w| w.url == cfg.url) {
        cfg.webhook_id = existing.webhook_id.clone();
        if cfg.name.is_none() {
            cfg.name = existing.name.clone();
        }
        *existing = cfg.clone();
        return Ok(cfg);
    }

    if list.len() >= MAX_WEBHOOKS_PER_SCOPE {
        return Err(format!(
            "at most {MAX_WEBHOOKS_PER_SCOPE} webhooks may be configured on this scope"
        ));
    }
    cfg.webhook_id = generate_webhook_id();
    list.push(cfg.clone());
    Ok(cfg)
}

/// Removes one matching webhook (by `webhook_id`, `url`, or `name`) or clears all webhooks
/// when `selector` is `None`. Returns all removed webhook entries.
pub fn remove_health_webhook_from_list(
    legacy: &mut Option<HealthWebhookConfig>,
    list: &mut Vec<HealthWebhookConfig>,
    selector: Option<&str>,
) -> Vec<HealthWebhookConfig> {
    if let Some(mut leg) = legacy.take() {
        ensure_webhook_id(&mut leg);
        if !list
            .iter()
            .any(|w| w.webhook_id == leg.webhook_id || w.url == leg.url)
        {
            list.insert(0, leg);
        }
    }
    for w in list.iter_mut() {
        ensure_webhook_id(w);
    }

    let Some(sel) = selector.map(str::trim).filter(|s| !s.is_empty()) else {
        return std::mem::take(list);
    };
    let mut removed = Vec::new();
    let mut kept = Vec::with_capacity(list.len());
    for w in list.drain(..) {
        if w.webhook_id == sel || w.url == sel || w.name.as_deref() == Some(sel) {
            removed.push(w);
        } else {
            kept.push(w);
        }
    }
    *list = kept;
    removed
}

impl HealthWebhookConfig {
    pub fn public_view(&self) -> HealthWebhookPublicView {
        let mut copy = self.clone();
        ensure_webhook_id(&mut copy);
        HealthWebhookPublicView {
            webhook_id: copy.webhook_id,
            name: copy.name,
            url: copy.url,
            header_names: copy.headers.keys().cloned().collect(),
            secret_set: copy
                .secret
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false),
        }
    }
}

/// Returns the steady-state periodic health-sidecar interval in seconds for an app's package tier:
/// - Scale: `15s`
/// - Pro / Legacy Base: `60s` (1 per minute)
/// - Starter / Trial Starter / unassigned: `3600s` (1 per hour)
pub fn health_check_interval_secs_for_tier(assigned_tier: Option<PackageTier>) -> u64 {
    match assigned_tier {
        Some(PackageTier::Scale) => HEALTH_SIDECAR_PERIODIC_SCALE_SECS,
        Some(PackageTier::Pro | PackageTier::BaseLegacy) => HEALTH_SIDECAR_PERIODIC_PRO_SECS,
        Some(PackageTier::Starter | PackageTier::TrialStarter) | None => {
            HEALTH_SIDECAR_PERIODIC_STARTER_SECS
        }
    }
}

/// Registered paid tenant record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantRecord {
    pub tenant_id: String,
    pub tier: SubscriptionTier,
    /// Must be `true` (subscription paid up front). Zero free tier.
    pub subscription_active: bool,
    /// Prepaid credit balance in microcents ($1.00 = 100_000_000 microcents) used for metered overages.
    pub prepaid_microcents: u64,
    /// Primary and custom hostnames routed to this tenant's app (e.g. `solid.grexie.com`, `foo.solid.grexie.com`).
    /// Only active, verified domains belong here; unverified custom domains MUST stay in `pending_domains`.
    pub domains: Vec<String>,
    /// Custom hostnames awaiting Cloudflare DCV & SSL activation (NEVER routed in `domain_index`).
    #[serde(default)]
    pub pending_domains: Vec<String>,
    /// Active deployed `.solid` bundle SHA-256 in S3.
    pub active_release_sha256: Option<String>,
    /// Tenant-scoped bearer token for remote `solid-debug` and metric telemetry.
    pub debug_token: String,
    /// Whether this tenant is permitted outbound internet egress through `bastion` (metered).
    pub allow_egress_tunnel: bool,
    /// Total egress bytes already consumed in the current billing period.
    pub period_egress_bytes: u64,
    /// Total Wasm fuel already consumed in the current billing period.
    #[serde(default)]
    pub period_fuel_consumed: u64,
    /// Optional Passkey organisation ID owning this app (`org_...`).
    #[serde(default)]
    pub owner_account_id: Option<String>,
    /// Bring-Your-Own S3-compatible buckets mounted as writable VFS (`solid-storage`).
    #[serde(default)]
    pub storage_mounts: Vec<S3MountConfig>,
    /// Per-app environment variables (public or write-only secret; override org env vars of same key).
    #[serde(default)]
    pub env_vars: std::collections::BTreeMap<String, EnvVarEntry>,
    /// Current metered `solid:db` stored data volume in bytes.
    #[serde(default)]
    pub db_storage_bytes: u64,
    /// Cumulative `solid:db` overage MB/month already billed in `db_storage_billing_month`.
    #[serde(default)]
    pub db_storage_mb_billed: u64,
    /// Billing month index (`epoch_secs / SECONDS_PER_BILLING_MONTH`) for MB/month reset.
    #[serde(default)]
    pub db_storage_billing_month: u64,
    /// Optional stack ID if this tenant is a service in a `solid-stack.yml` deployment.
    #[serde(default)]
    pub stack_id: Option<String>,
    /// Optional service name within `stack_id`.
    #[serde(default)]
    pub stack_service: Option<String>,
    /// Effective virtual network hostname within `stack_id`.
    #[serde(default)]
    pub stack_hostname: Option<String>,
    /// Ordered virtual networks this service connects to (first = least precedence).
    #[serde(default)]
    pub stack_networks: Vec<String>,
    /// Platform-managed S3 stack volume mounts (`solid-hosted-stack-volumes/<user>/<stack>/<vol>`).
    #[serde(default)]
    pub stack_volumes: Vec<StackVolumeMount>,
    /// Assigned `PackageSlotRecord.slot_id` (if this app is currently assigned to a package slot).
    #[serde(default)]
    pub assigned_slot_id: Option<String>,
    /// Cached `PackageTier` of the currently assigned slot (`TrialStarter | Starter | Pro | Scale | BaseLegacy`).
    #[serde(default)]
    pub assigned_package_tier: Option<PackageTier>,
    /// Start timestamp (epoch seconds) of the current 30-day billing allowance period for this app.
    #[serde(default)]
    pub period_start_epoch_s: u64,
    /// Fuel covered by included package allowances in the current period (anti-reset tracking across slot swaps).
    #[serde(default)]
    pub app_period_covered_fuel: u64,
    /// Egress bytes covered by included package allowances in the current period (anti-reset tracking across slot swaps).
    #[serde(default)]
    pub app_period_covered_egress: u64,
    /// Optional free health sidecar `.solid` SHA-256 (stored under `releases/sidecar-<sha256>/`).
    #[serde(default)]
    pub health_sidecar_sha256: Option<String>,
    /// Latest health status reported by the app's free health sidecar.
    #[serde(default)]
    pub health_state: AppHealthState,
    /// Legacy single HTTPS webhook field (retained for backwards-compatible deserialisation;
    /// merged automatically with `health_webhooks`).
    #[serde(default)]
    pub health_webhook: Option<HealthWebhookConfig>,
    /// Multi-provider HTTPS webhooks receiving new-version activations, post-deployment live
    /// health changes, and app lifecycle events.
    #[serde(default)]
    pub health_webhooks: Vec<HealthWebhookConfig>,
    /// When `Some(custom_domain)`, disables direct app routing on the default `*.grexie.dev` /
    /// `*.solid.grexie.com` subdomain and redirects (HTTP 308) all requests to `https://<custom_domain><path>`.
    #[serde(default)]
    pub redirect_default_domain_to: Option<String>,
    /// When `true`, includes `X-Solid-Hosted: ecs-fargate` on tenant HTTP responses.
    /// Disabled (`false`) by default for clean white-label responses.
    #[serde(default)]
    pub expose_solid_hosted_header: bool,
    /// Epoch seconds when the last `app.funds_exhausted` lifecycle webhook was dispatched
    /// (rate-limited to avoid alert storms while an app is unavailable).
    #[serde(default)]
    pub last_funds_alert_epoch_s: u64,
    /// When `true`, enables the virtual `ws://health.solid.internal/` (and `http://health.solid.internal/snapshot`)
    /// live event endpoint for this app, delivering org/app health notifications, deployments,
    /// and app lifecycle events over WebSocket while preserving external egress when enabled.
    #[serde(default)]
    pub enable_health_ws_endpoint: bool,
}

impl Default for TenantRecord {
    fn default() -> Self {
        Self {
            tenant_id: String::new(),
            tier: SubscriptionTier::Starter,
            subscription_active: false,
            prepaid_microcents: 0,
            domains: Vec::new(),
            pending_domains: Vec::new(),
            active_release_sha256: None,
            debug_token: String::new(),
            allow_egress_tunnel: false,
            period_egress_bytes: 0,
            period_fuel_consumed: 0,
            owner_account_id: None,
            storage_mounts: Vec::new(),
            env_vars: std::collections::BTreeMap::new(),
            db_storage_bytes: 0,
            db_storage_mb_billed: 0,
            db_storage_billing_month: 0,
            stack_id: None,
            stack_service: None,
            stack_hostname: None,
            stack_networks: Vec::new(),
            stack_volumes: Vec::new(),
            assigned_slot_id: None,
            assigned_package_tier: None,
            period_start_epoch_s: 0,
            app_period_covered_fuel: 0,
            app_period_covered_egress: 0,
            health_sidecar_sha256: None,
            health_state: AppHealthState::default(),
            health_webhook: None,
            health_webhooks: Vec::new(),
            redirect_default_domain_to: None,
            expose_solid_hosted_header: false,
            last_funds_alert_epoch_s: 0,
            enable_health_ws_endpoint: false,
        }
    }
}

/// Returns `true` if `host` is a customer custom domain (not a default `*.grexie.dev` platform subdomain).
pub fn is_custom_domain_hostname(host: &str) -> bool {
    let clean = normalize_domain_key(host);
    if clean.is_empty() {
        return false;
    }
    let base = public_app_base_domain();
    let suffix = format!(".{base}");
    if clean == base || clean.ends_with(&suffix) {
        return false;
    }
    if clean == "solid.grexie.com" || clean.ends_with(".solid.grexie.com") {
        return false;
    }
    true
}

impl TenantRecord {
    /// Returns all configured app webhooks (merging any legacy single `health_webhook`).
    pub fn all_health_webhooks(&self) -> Vec<HealthWebhookConfig> {
        merge_health_webhooks(&self.health_webhook, &self.health_webhooks)
    }

    /// Returns redacted public views of all configured app webhooks.
    pub fn health_webhook_views(&self) -> Vec<HealthWebhookPublicView> {
        self.all_health_webhooks()
            .iter()
            .map(HealthWebhookConfig::public_view)
            .collect()
    }

    /// Adds or updates a provider webhook on this app.
    pub fn upsert_health_webhook(
        &mut self,
        cfg: HealthWebhookConfig,
    ) -> Result<HealthWebhookConfig, String> {
        upsert_health_webhook_in_list(&mut self.health_webhook, &mut self.health_webhooks, cfg)
    }

    /// Removes one matching webhook (by `webhook_id`, `url`, or `name`) or clears all when `None`.
    pub fn remove_health_webhook(&mut self, selector: Option<&str>) -> Vec<HealthWebhookConfig> {
        remove_health_webhook_from_list(
            &mut self.health_webhook,
            &mut self.health_webhooks,
            selector,
        )
    }

    /// Current `solid:db` data stored in megabytes (MiB = 1,048,576 bytes).
    pub fn db_storage_mb(&self) -> f64 {
        self.db_storage_bytes as f64 / BYTES_PER_MB as f64
    }

    /// Returns all distinct custom domains (active + pending) attached to this app,
    /// excluding default `*.grexie.dev` platform subdomains.
    pub fn custom_domains_all(&self) -> Vec<String> {
        let mut out = Vec::new();
        for d in self.domains.iter().chain(self.pending_domains.iter()) {
            let clean = normalize_domain_key(d);
            if is_custom_domain_hostname(&clean) && !out.iter().any(|x| x == &clean) {
                out.push(clean);
            }
        }
        out
    }

    pub fn custom_domain_count(&self) -> u32 {
        self.custom_domains_all().len() as u32
    }

    /// Returns all active (verified & routable) custom domains attached to this app.
    pub fn active_custom_domains(&self) -> Vec<String> {
        let mut out = Vec::new();
        for d in &self.domains {
            let clean = normalize_domain_key(d);
            if is_custom_domain_hostname(&clean) && !out.iter().any(|x| x == &clean) {
                out.push(clean);
            }
        }
        out
    }

    /// Returns the verified active custom domain to redirect default-subdomain traffic to, if enabled.
    /// Fails safe to `None` if the configured target is no longer an active custom domain on this app.
    pub fn active_default_domain_redirect_target(&self) -> Option<String> {
        let target = self.redirect_default_domain_to.as_deref()?;
        let clean = normalize_domain_key(target);
        if clean.is_empty() || !is_custom_domain_hostname(&clean) {
            return None;
        }
        self.domains
            .iter()
            .find(|d| normalize_domain_key(d) == clean)
            .map(|_| clean)
    }

    /// Reconciles `redirect_default_domain_to` after removing custom domains: if the current target
    /// was removed, falls back to another remaining active custom domain or re-enables direct default routing.
    pub fn reconcile_default_domain_redirect(&mut self) {
        if let Some(target) = self.redirect_default_domain_to.clone() {
            let clean = normalize_domain_key(&target);
            let still_active = self
                .domains
                .iter()
                .any(|d| normalize_domain_key(d) == clean && is_custom_domain_hostname(&clean));
            if !still_active {
                self.redirect_default_domain_to = self.active_custom_domains().into_iter().next();
            }
        }
    }

    /// Advances the app's 30-day billing period anchored to `anchor_epoch_s`, resetting monthly
    /// usage & anti-reset covered-usage counters whenever a 30-day boundary is crossed.
    /// Legacy records with `period_start_epoch_s == 0` are anchored without wiping existing usage.
    pub fn maybe_reset_period(&mut self, anchor_epoch_s: u64, now_s: u64) -> bool {
        let was_uninitialized = self.period_start_epoch_s == 0;
        let (next_start, reset) =
            advance_billing_period(anchor_epoch_s, self.period_start_epoch_s, now_s);
        self.period_start_epoch_s = next_start;
        if reset && !was_uninitialized {
            self.period_fuel_consumed = 0;
            self.period_egress_bytes = 0;
            self.app_period_covered_fuel = 0;
            self.app_period_covered_egress = 0;
            return true;
        }
        false
    }

    /// Resolves the app's authoritative active `PackageTier` by consulting the owning
    /// organisation's live slot assignment first, falling back to `self.assigned_package_tier`
    /// only when no organisation record is provided.
    pub fn effective_package_tier_with_account(
        &self,
        org: Option<&AccountRecord>,
        now_s: u64,
    ) -> Option<PackageTier> {
        if let Some(acc) = org {
            if let Some(slot) = acc.slot_for_tenant(&self.tenant_id) {
                if slot.is_usable_for_traffic(now_s) {
                    return Some(slot.tier);
                }
            }
            if acc.is_tenant_covered_by_legacy_base(&self.tenant_id, now_s) {
                return Some(PackageTier::BaseLegacy);
            }
            return None;
        }
        self.assigned_package_tier
    }

    /// Resolves the effective runtime `TierQuotas` (per-request fuel, timeout, linear memory,
    /// concurrency, `solid:db` RCU/WCU, and DB storage ceiling) for this tenant.
    ///
    /// Note: `self.tier` remains the tenant's DynamoDB storage bucket table selector so slot
    /// upgrades, downgrades, and swaps never relocate or orphan existing `solid:db` data.
    pub fn effective_quotas_with_account(
        &self,
        org: Option<&AccountRecord>,
        now_s: u64,
    ) -> TierQuotas {
        if let Some(pkg) = self.effective_package_tier_with_account(org, now_s) {
            return pkg.runtime_quotas();
        }
        self.tier.quotas()
    }

    /// Returns the effective hard storage byte cap for `solid:db` taking into account the app's
    /// assigned package slot (Starter 10 MB, Pro 50 MB, Scale 250 MB, TrialStarter 10 MB hard cap)
    /// PLUS whatever additional overage MB can be covered by the organisation's shared prepaid
    /// credits (for paid packages / PAYG ONLY; trial slots never consume purchased credits).
    pub fn effective_db_storage_limit_bytes_with_account(
        &self,
        org: Option<&AccountRecord>,
        now_s: u64,
    ) -> u64 {
        let q = self.effective_quotas_with_account(org, now_s);
        if let Some(acc) = org {
            if let Some(slot) = acc.slot_for_tenant(&self.tenant_id) {
                if !slot.is_usable_for_traffic(now_s) {
                    return 0;
                }
                let allowance = slot.allowance();
                if !allowance.allows_overage_credits {
                    // TrialStarter: strict 10 MB cap; never draws from purchased org credits.
                    return allowance.included_db_storage_bytes;
                }
                let paid_extra_mb = if allowance.microcents_per_mb_db_month > 0 {
                    acc.prepaid_microcents / allowance.microcents_per_mb_db_month
                } else {
                    0
                };
                let extra_bytes = self
                    .db_storage_mb_billed
                    .saturating_add(paid_extra_mb)
                    .saturating_mul(BYTES_PER_MB);
                let ceiling = q
                    .db_max_storage_bytes
                    .max(allowance.included_db_storage_bytes);
                return allowance
                    .included_db_storage_bytes
                    .saturating_add(extra_bytes)
                    .min(ceiling);
            }
            if acc.is_tenant_covered_by_legacy_base(&self.tenant_id, now_s) {
                return self.effective_db_storage_limit_bytes_with_org(acc.prepaid_microcents);
            }
            if acc.allows_payg_fallback() {
                let paid_extra_mb = if q.microcents_per_mb_db_month > 0 {
                    acc.prepaid_microcents / q.microcents_per_mb_db_month
                } else {
                    0
                };
                return self
                    .db_storage_mb_billed
                    .saturating_add(paid_extra_mb)
                    .saturating_mul(BYTES_PER_MB)
                    .min(q.db_max_storage_bytes);
            }
            return 0;
        }
        self.effective_db_storage_limit_bytes_with_org(self.prepaid_microcents)
    }

    /// Returns the effective hard storage byte cap for `solid:db` taking into account the app's
    /// basic 10 MB included allocation PLUS whatever additional overage MB can be covered by
    /// the organisation's shared prepaid credits (or standalone tenant `prepaid_microcents`),
    /// capped at `tier.quotas().db_max_storage_bytes` (SOLID-013).
    pub fn effective_db_storage_limit_bytes_with_org(&self, org_prepaid_microcents: u64) -> u64 {
        let q = self.tier.quotas();
        let effective_prepaid = if self.owner_account_id.is_some() {
            org_prepaid_microcents
        } else {
            self.prepaid_microcents
        };
        let paid_extra_mb = if q.microcents_per_mb_db_month > 0 {
            effective_prepaid / q.microcents_per_mb_db_month
        } else {
            0
        };
        let extra_bytes = self
            .db_storage_mb_billed
            .saturating_add(paid_extra_mb)
            .saturating_mul(BYTES_PER_MB);
        q.included_db_storage_bytes
            .saturating_add(extra_bytes)
            .min(q.db_max_storage_bytes)
    }

    /// Returns the effective hard storage byte cap for standalone tenants (or when org balance is unavailable).
    pub fn effective_db_storage_limit_bytes(&self) -> u64 {
        self.effective_db_storage_limit_bytes_with_org(self.prepaid_microcents)
    }
}

/// Buffered usage delta flushed periodically and synchronously on Fargate Spot SIGTERM drain.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageDelta {
    pub tenant_id: String,
    pub requests: u64,
    pub rejected_429: u64,
    pub fuel_consumed: u64,
    pub egress_bytes: u64,
    pub rcu_consumed: f64,
    pub wcu_consumed: f64,
    /// High-water / latest metered `solid:db` stored bytes for this tenant.
    #[serde(default)]
    pub db_storage_bytes: u64,
    /// High-water / latest metered `solid:db` stored volume in MB (`bytes / 1_048_576`).
    #[serde(default)]
    pub db_storage_mb: f64,
    pub microcents_charged: u64,
}

/// Thread-safe prepaid tenant & domain registry + buffered usage ledger.
#[derive(Clone, Default)]
pub struct TenantRegistry {
    tenants: Arc<RwLock<HashMap<String, TenantRecord>>>,
    domain_index: Arc<RwLock<HashMap<String, String>>>,
    pending_deltas: Arc<Mutex<HashMap<String, UsageDelta>>>,
}

impl TenantRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Upserts `record` only if NONE of its routable `domains` collide with another tenant.
    /// Fails closed with `BillingError::DomainConflict` without mutating state on collision.
    pub fn try_upsert_tenant(&self, record: TenantRecord) -> Result<(), BillingError> {
        let mut tmap = self.tenants.write().unwrap();
        let mut dmap = self.domain_index.write().unwrap();
        for d in &record.domains {
            let clean = normalize_domain_key(d);
            if clean.is_empty() {
                continue;
            }
            if let Some(existing_tid) = dmap.get(&clean) {
                if existing_tid != &record.tenant_id {
                    return Err(BillingError::DomainConflict {
                        domain: clean,
                        owner_tenant_id: existing_tid.clone(),
                    });
                }
            }
        }
        // Remove stale domain pointers for this tenant.
        dmap.retain(|_, tid| tid != &record.tenant_id);
        for d in &record.domains {
            let clean = normalize_domain_key(d);
            if !clean.is_empty() {
                dmap.insert(clean, record.tenant_id.clone());
            }
        }
        tmap.insert(record.tenant_id.clone(), record);
        Ok(())
    }

    /// Upserts `record`, refusing to overwrite any `domain_index` entry owned by a different tenant.
    pub fn upsert_tenant(&self, record: TenantRecord) {
        let mut tmap = self.tenants.write().unwrap();
        let mut dmap = self.domain_index.write().unwrap();
        // Remove stale domain pointers for this tenant.
        dmap.retain(|_, tid| tid != &record.tenant_id);
        for d in &record.domains {
            let clean = normalize_domain_key(d);
            if clean.is_empty() {
                continue;
            }
            if let Some(existing_tid) = dmap.get(&clean) {
                if existing_tid != &record.tenant_id {
                    // Fail closed: never allow another tenant to hijack an already-bound domain.
                    continue;
                }
            }
            dmap.insert(clean, record.tenant_id.clone());
        }
        tmap.insert(record.tenant_id.clone(), record);
    }

    pub fn remove_tenant(&self, tenant_id: &str) -> Option<TenantRecord> {
        let mut tmap = self.tenants.write().unwrap();
        let mut dmap = self.domain_index.write().unwrap();
        dmap.retain(|_, tid| tid != tenant_id);
        tmap.remove(tenant_id)
    }

    /// Reconciles the in-memory registry against the authoritative control-plane tenant list,
    /// removing tenants deleted by other replicas and refreshing domain pointers atomically
    /// without allowing a duplicate record to overwrite an earlier tenant's binding or letting
    /// stale control-plane clones reset locally metered counters (`SOLID-007`).
    pub fn reconcile_tenants(&self, mut live: Vec<TenantRecord>) {
        live.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
        let mut tmap = self.tenants.write().unwrap();
        let mut dmap = self.domain_index.write().unwrap();
        let prev_map = std::mem::take(&mut *tmap);
        dmap.clear();
        for mut record in live {
            if let Some(prev) = prev_map.get(&record.tenant_id) {
                if record.period_start_epoch_s == prev.period_start_epoch_s {
                    record.period_egress_bytes =
                        record.period_egress_bytes.max(prev.period_egress_bytes);
                    record.period_fuel_consumed =
                        record.period_fuel_consumed.max(prev.period_fuel_consumed);
                    record.app_period_covered_fuel =
                        record.app_period_covered_fuel.max(prev.app_period_covered_fuel);
                    record.app_period_covered_egress = record
                        .app_period_covered_egress
                        .max(prev.app_period_covered_egress);
                } else if prev.period_start_epoch_s > record.period_start_epoch_s {
                    // Local replica already rolled over into a newer billing period.
                    record.period_start_epoch_s = prev.period_start_epoch_s;
                    record.period_egress_bytes = prev.period_egress_bytes;
                    record.period_fuel_consumed = prev.period_fuel_consumed;
                    record.app_period_covered_fuel = prev.app_period_covered_fuel;
                    record.app_period_covered_egress = prev.app_period_covered_egress;
                }
                record.db_storage_bytes = record.db_storage_bytes.max(prev.db_storage_bytes);
                if record.owner_account_id.is_none() {
                    record.prepaid_microcents =
                        record.prepaid_microcents.min(prev.prepaid_microcents);
                }
                if record.db_storage_billing_month == prev.db_storage_billing_month {
                    record.db_storage_mb_billed =
                        record.db_storage_mb_billed.max(prev.db_storage_mb_billed);
                }
            }
            for d in &record.domains {
                let clean = normalize_domain_key(d);
                if !clean.is_empty() {
                    dmap.entry(clean).or_insert_with(|| record.tenant_id.clone());
                }
            }
            tmap.insert(record.tenant_id.clone(), record);
        }
    }

    /// Merges durable monotonic `METER#<tenant_id>` counters (`egress_bytes`, `fuel_consumed`,
    /// `db_storage_bytes`) into existing in-memory tenants without reloading full `TENANT#` records.
    pub fn merge_meters(&self, meters: &HashMap<String, (u64, u64, u64)>) {
        if meters.is_empty() {
            return;
        }
        let mut tmap = self.tenants.write().unwrap();
        for (tenant_id, (egress, fuel, db_bytes)) in meters {
            if let Some(rec) = tmap.get_mut(tenant_id) {
                rec.period_egress_bytes = rec.period_egress_bytes.max(*egress);
                rec.period_fuel_consumed = rec.period_fuel_consumed.max(*fuel);
                rec.db_storage_bytes = rec.db_storage_bytes.max(*db_bytes);
            }
        }
    }

    /// Returns the `tenant_id` owning `host` if registered in either active `domains` OR `pending_domains`.
    pub fn find_domain_owner(&self, host: &str) -> Option<String> {
        let clean = normalize_domain_key(host);
        if clean.is_empty() {
            return None;
        }
        if let Some(tid) = self.domain_index.read().unwrap().get(&clean).cloned() {
            return Some(tid);
        }
        let tmap = self.tenants.read().unwrap();
        for rec in tmap.values() {
            if rec
                .pending_domains
                .iter()
                .any(|d| normalize_domain_key(d) == clean)
            {
                return Some(rec.tenant_id.clone());
            }
        }
        None
    }

    pub fn get_tenant(&self, tenant_id: &str) -> Option<TenantRecord> {
        self.tenants.read().unwrap().get(tenant_id).cloned()
    }

    /// Updates `subscription_active` on all matching tenant IDs in memory (`SOLID-005`).
    pub fn set_tenants_subscription_active(&self, tenant_ids: &[String], active: bool) {
        if tenant_ids.is_empty() {
            return;
        }
        let mut tmap = self.tenants.write().unwrap();
        for tid in tenant_ids {
            if let Some(rec) = tmap.get_mut(tid) {
                rec.subscription_active = active;
            }
        }
    }

    pub fn resolve_domain(&self, host: &str) -> Option<TenantRecord> {
        let clean = normalize_domain_key(host);
        let tid = self.domain_index.read().unwrap().get(&clean).cloned()?;
        self.get_tenant(&tid)
    }

    /// Gated ACME check: returns `true` ONLY if `sni` belongs to an active paid-up-front tenant.
    pub fn is_registered_paid_domain(&self, sni: &str) -> bool {
        self.resolve_domain(sni)
            .map(|t| t.subscription_active)
            .unwrap_or(false)
    }

    /// Enforces zero-free-tier rule before executing a request.
    pub fn authorize_paid_execution(&self, tenant_id: &str) -> Result<TenantRecord, BillingError> {
        let rec = self
            .get_tenant(tenant_id)
            .ok_or_else(|| BillingError::TenantNotFound(tenant_id.to_string()))?;
        if !rec.subscription_active {
            return Err(BillingError::PaymentRequired(tenant_id.to_string()));
        }
        Ok(rec)
    }

    /// Restores `amount_microcents` to a standalone tenant's in-memory prepaid balance
    /// when a durable DynamoDB CAS debit fails.
    pub fn refund_tenant_overage(&self, tenant_id: &str, amount_microcents: u64) {
        if amount_microcents == 0 {
            return;
        }
        if let Some(rec) = self.tenants.write().unwrap().get_mut(tenant_id) {
            rec.prepaid_microcents = rec.prepaid_microcents.saturating_add(amount_microcents);
        }
    }

    /// Checks and deducts prepaid egress bytes at `now_s` following the confirmed billing order:
    /// 1. Included package allowance (with anti-reset tracking across slot + app)
    /// 2. Organisation-wide overage credit balance (paid packaged apps ONLY; trial NEVER consumes credits)
    /// 3. Org fallback (`PaygCredits` if enabled & funded, else `HardStop`).
    pub fn authorize_and_charge_egress_with_org_at(
        &self,
        tenant_id: &str,
        bytes: u64,
        accounts: Option<&AccountStore>,
        now_s: u64,
    ) -> Result<u64, BillingError> {
        let mut tmap = self.tenants.write().unwrap();
        let rec = tmap
            .get_mut(tenant_id)
            .ok_or_else(|| BillingError::TenantNotFound(tenant_id.to_string()))?;
        if !rec.subscription_active {
            return Err(BillingError::PaymentRequired(tenant_id.to_string()));
        }

        let quotas = rec.effective_quotas_with_account(None, now_s);
        let mut charged = 0u64;

        if let (Some(acc_store), Some(org_id)) = (accounts, rec.owner_account_id.clone()) {
            let org = acc_store.get_account(&org_id).ok_or_else(|| {
                BillingError::PaymentRequired(format!("{tenant_id}: organisation not found"))
            })?;
            let anchor = org.signup_at_epoch_s.max(org.created_at_epoch_s);
            if let Some(mut slot) = org.slot_for_tenant(tenant_id).cloned() {
                if !slot.is_usable_for_traffic(now_s) {
                    return Err(BillingError::PaymentRequired(format!(
                        "{tenant_id}: assigned package slot is no longer active"
                    )));
                }
                slot.maybe_reset_period(now_s);
                rec.maybe_reset_period(slot.started_at_epoch_s.max(anchor), now_s);
                let allowance = slot.allowance();
                let slot_remaining = allowance
                    .included_egress_bytes_per_month
                    .saturating_sub(slot.period_egress_bytes);
                let app_remaining = allowance
                    .included_egress_bytes_per_month
                    .saturating_sub(rec.app_period_covered_egress);
                let remaining_included = slot_remaining.min(app_remaining);
                let covered = bytes.min(remaining_included);
                let overage_bytes = bytes.saturating_sub(covered);

                if overage_bytes > 0 {
                    if !allowance.allows_overage_credits {
                        return Err(BillingError::PaymentRequired(format!(
                            "{tenant_id}: trial egress allowance exhausted"
                        )));
                    }
                    let mib_units = overage_bytes.div_ceil(1024 * 1024);
                    let cost = mib_units.saturating_mul(allowance.microcents_per_mib_egress);
                    acc_store.charge_org_overage(&org_id, cost).map_err(|_| {
                        BillingError::PaymentRequired(format!(
                            "{tenant_id}: egress allowance exhausted and insufficient org prepaid balance"
                        ))
                    })?;
                    charged = cost;
                }
                rec.period_egress_bytes = rec.period_egress_bytes.saturating_add(bytes);
                rec.app_period_covered_egress =
                    rec.app_period_covered_egress.saturating_add(covered);
                acc_store.record_slot_usage(&org_id, tenant_id, 0, covered, now_s);
            } else if org.is_tenant_covered_by_legacy_base(tenant_id, now_s) {
                rec.maybe_reset_period(anchor, now_s);
                let allowance = PackageTier::BaseLegacy.allowance();
                let prev = rec.period_egress_bytes;
                let next = prev.saturating_add(bytes);
                let overage_bytes = next
                    .saturating_sub(allowance.included_egress_bytes_per_month)
                    .saturating_sub(prev.saturating_sub(allowance.included_egress_bytes_per_month));
                if overage_bytes > 0 {
                    let mib_units = overage_bytes.div_ceil(1024 * 1024);
                    let cost = mib_units.saturating_mul(allowance.microcents_per_mib_egress);
                    acc_store.charge_org_overage(&org_id, cost).map_err(|_| {
                        BillingError::PaymentRequired(format!(
                            "{tenant_id}: egress allowance exhausted and insufficient org prepaid balance"
                        ))
                    })?;
                    charged = cost;
                }
                rec.period_egress_bytes = next;
            } else if org.allows_payg_fallback() {
                rec.maybe_reset_period(anchor, now_s);
                if bytes > 0 {
                    let mib_units = bytes.div_ceil(1024 * 1024);
                    let cost = mib_units.saturating_mul(quotas.microcents_per_mib_egress);
                    acc_store.charge_org_overage(&org_id, cost).map_err(|_| {
                        BillingError::PaymentRequired(format!(
                            "{tenant_id}: PAYG prepaid balance exhausted"
                        ))
                    })?;
                    charged = cost;
                }
                rec.period_egress_bytes = rec.period_egress_bytes.saturating_add(bytes);
            } else {
                return Err(BillingError::PaymentRequired(format!(
                    "{tenant_id}: app has no active package slot (HardStop)"
                )));
            }
        } else {
            rec.maybe_reset_period(rec.period_start_epoch_s, now_s);
            let prev = rec.period_egress_bytes;
            let next = prev.saturating_add(bytes);
            let overage_bytes = next
                .saturating_sub(quotas.included_egress_bytes)
                .saturating_sub(prev.saturating_sub(quotas.included_egress_bytes));
            if overage_bytes > 0 {
                let mib_units = overage_bytes.div_ceil(1024 * 1024);
                let cost = mib_units.saturating_mul(quotas.microcents_per_mib_egress);
                if rec.prepaid_microcents < cost {
                    return Err(BillingError::PaymentRequired(format!(
                        "{tenant_id}: egress allowance exhausted and insufficient prepaid balance"
                    )));
                }
                rec.prepaid_microcents -= cost;
                charged = cost;
            }
            rec.period_egress_bytes = next;
        }

        let mut deltas = self.pending_deltas.lock().unwrap();
        let d = deltas
            .entry(tenant_id.to_string())
            .or_insert_with(|| UsageDelta {
                tenant_id: tenant_id.to_string(),
                ..Default::default()
            });
        d.egress_bytes = d.egress_bytes.saturating_add(bytes);
        d.microcents_charged = d.microcents_charged.saturating_add(charged);
        Ok(charged)
    }

    pub fn authorize_and_charge_egress_with_org(
        &self,
        tenant_id: &str,
        bytes: u64,
        accounts: Option<&AccountStore>,
    ) -> Result<u64, BillingError> {
        self.authorize_and_charge_egress_with_org_at(tenant_id, bytes, accounts, now_epoch_s())
    }

    /// Checks and deducts prepaid egress bytes (included plan allowance first, then prepaid balance).
    /// Immediately hard-stops if quota & prepaid balance are exhausted.
    pub fn authorize_and_charge_egress(
        &self,
        tenant_id: &str,
        bytes: u64,
    ) -> Result<u64, BillingError> {
        self.authorize_and_charge_egress_with_org(tenant_id, bytes, None)
    }

    /// Charges metered fuel + DynamoDB RCU/WCU usage at `now_s` with monthly period reset,
    /// anti-reset slot/app allowance tracking, and exact billing order (`SOLID-007`).
    pub fn authorize_and_charge_compute_with_org_at(
        &self,
        tenant_id: &str,
        fuel: u64,
        rcu: f64,
        wcu: f64,
        accounts: Option<&AccountStore>,
        now_s: u64,
    ) -> Result<u64, BillingError> {
        const LEGACY_INCLUDED_FUEL_PER_MONTH: u64 = 50_000_000;
        let mut tmap = self.tenants.write().unwrap();
        let rec = tmap
            .get_mut(tenant_id)
            .ok_or_else(|| BillingError::TenantNotFound(tenant_id.to_string()))?;
        if !rec.subscription_active {
            return Err(BillingError::PaymentRequired(tenant_id.to_string()));
        }
        let quotas = rec.effective_quotas_with_account(None, now_s);
        let cost: u64;

        if let (Some(acc_store), Some(org_id)) = (accounts, rec.owner_account_id.clone()) {
            let org = acc_store.get_account(&org_id).ok_or_else(|| {
                BillingError::PaymentRequired(format!("{tenant_id}: organisation not found"))
            })?;
            let anchor = org.signup_at_epoch_s.max(org.created_at_epoch_s);
            if let Some(mut slot) = org.slot_for_tenant(tenant_id).cloned() {
                if !slot.is_usable_for_traffic(now_s) {
                    return Err(BillingError::PaymentRequired(format!(
                        "{tenant_id}: assigned package slot is no longer active"
                    )));
                }
                slot.maybe_reset_period(now_s);
                rec.maybe_reset_period(slot.started_at_epoch_s.max(anchor), now_s);
                let allowance = slot.allowance();
                let slot_remaining = allowance
                    .included_fuel_per_month
                    .saturating_sub(slot.period_fuel_consumed);
                let app_remaining = allowance
                    .included_fuel_per_month
                    .saturating_sub(rec.app_period_covered_fuel);
                let remaining_included = slot_remaining.min(app_remaining);
                let covered = fuel.min(remaining_included);
                let overage_fuel = fuel.saturating_sub(covered);

                if overage_fuel > 0 && !allowance.allows_overage_credits {
                    return Err(BillingError::PaymentRequired(format!(
                        "{tenant_id}: trial fuel allowance exhausted"
                    )));
                }
                let fuel_cost = if overage_fuel > 0 {
                    overage_fuel
                        .div_ceil(1_000_000)
                        .saturating_mul(allowance.microcents_per_1m_fuel)
                } else {
                    0
                };
                // Trial apps have RCU/WCU accounted via fuel_per_rcu/wcu within their 10M fuel allowance
                // and NEVER auto-consume purchased org credits!
                let (rcu_cost, wcu_cost) = if allowance.allows_overage_credits {
                    (
                        (rcu.max(0.0).ceil() as u64).saturating_mul(allowance.microcents_per_rcu),
                        (wcu.max(0.0).ceil() as u64).saturating_mul(allowance.microcents_per_wcu),
                    )
                } else {
                    (0, 0)
                };
                cost = fuel_cost.saturating_add(rcu_cost).saturating_add(wcu_cost);
                if cost > 0 {
                    acc_store.charge_org_overage(&org_id, cost).map_err(|_| {
                        BillingError::PaymentRequired(format!(
                            "{tenant_id}: compute/db allowance exhausted and insufficient org prepaid balance"
                        ))
                    })?;
                }
                rec.period_fuel_consumed = rec.period_fuel_consumed.saturating_add(fuel);
                rec.app_period_covered_fuel = rec.app_period_covered_fuel.saturating_add(covered);
                acc_store.record_slot_usage(&org_id, tenant_id, covered, 0, now_s);
            } else if org.is_tenant_covered_by_legacy_base(tenant_id, now_s) {
                rec.maybe_reset_period(anchor, now_s);
                let prev_fuel = rec.period_fuel_consumed;
                let next_fuel = prev_fuel.saturating_add(fuel);
                let overage_fuel = next_fuel
                    .saturating_sub(LEGACY_INCLUDED_FUEL_PER_MONTH)
                    .saturating_sub(prev_fuel.saturating_sub(LEGACY_INCLUDED_FUEL_PER_MONTH));
                let fuel_cost = if overage_fuel > 0 {
                    overage_fuel
                        .div_ceil(1_000_000)
                        .saturating_mul(quotas.microcents_per_1m_fuel)
                } else {
                    0
                };
                let rcu_cost = (rcu.max(0.0).ceil() as u64).saturating_mul(quotas.microcents_per_rcu);
                let wcu_cost = (wcu.max(0.0).ceil() as u64).saturating_mul(quotas.microcents_per_wcu);
                cost = fuel_cost.saturating_add(rcu_cost).saturating_add(wcu_cost);
                if cost > 0 {
                    acc_store.charge_org_overage(&org_id, cost).map_err(|_| {
                        BillingError::PaymentRequired(format!(
                            "{tenant_id}: compute/db allowance exhausted and insufficient org prepaid balance"
                        ))
                    })?;
                }
                rec.period_fuel_consumed = next_fuel;
            } else if org.allows_payg_fallback() {
                rec.maybe_reset_period(anchor, now_s);
                let fuel_cost = if fuel > 0 {
                    fuel.div_ceil(1_000_000)
                        .saturating_mul(quotas.microcents_per_1m_fuel)
                } else {
                    0
                };
                let rcu_cost = (rcu.max(0.0).ceil() as u64).saturating_mul(quotas.microcents_per_rcu);
                let wcu_cost = (wcu.max(0.0).ceil() as u64).saturating_mul(quotas.microcents_per_wcu);
                cost = fuel_cost.saturating_add(rcu_cost).saturating_add(wcu_cost);
                if cost > 0 {
                    acc_store.charge_org_overage(&org_id, cost).map_err(|_| {
                        BillingError::PaymentRequired(format!(
                            "{tenant_id}: PAYG prepaid balance exhausted"
                        ))
                    })?;
                }
                rec.period_fuel_consumed = rec.period_fuel_consumed.saturating_add(fuel);
            } else {
                return Err(BillingError::PaymentRequired(format!(
                    "{tenant_id}: app has no active package slot (HardStop)"
                )));
            }
        } else {
            rec.maybe_reset_period(rec.period_start_epoch_s, now_s);
            let prev_fuel = rec.period_fuel_consumed;
            let next_fuel = prev_fuel.saturating_add(fuel);
            let overage_fuel = next_fuel
                .saturating_sub(LEGACY_INCLUDED_FUEL_PER_MONTH)
                .saturating_sub(prev_fuel.saturating_sub(LEGACY_INCLUDED_FUEL_PER_MONTH));

            let fuel_cost = if overage_fuel > 0 {
                let units = overage_fuel.div_ceil(1_000_000);
                units.saturating_mul(quotas.microcents_per_1m_fuel)
            } else {
                0
            };
            let rcu_cost = (rcu.max(0.0).ceil() as u64).saturating_mul(quotas.microcents_per_rcu);
            let wcu_cost = (wcu.max(0.0).ceil() as u64).saturating_mul(quotas.microcents_per_wcu);
            cost = fuel_cost.saturating_add(rcu_cost).saturating_add(wcu_cost);

            if cost > 0 {
                if rec.prepaid_microcents < cost {
                    return Err(BillingError::PaymentRequired(format!(
                        "{tenant_id}: compute/db allowance exhausted and insufficient prepaid balance"
                    )));
                }
                rec.prepaid_microcents -= cost;
            }
            rec.period_fuel_consumed = next_fuel;
        }

        if cost > 0 {
            let mut deltas = self.pending_deltas.lock().unwrap();
            let d = deltas
                .entry(tenant_id.to_string())
                .or_insert_with(|| UsageDelta {
                    tenant_id: tenant_id.to_string(),
                    ..Default::default()
                });
            d.microcents_charged = d.microcents_charged.saturating_add(cost);
        }
        Ok(cost)
    }

    pub fn authorize_and_charge_compute_with_org(
        &self,
        tenant_id: &str,
        fuel: u64,
        rcu: f64,
        wcu: f64,
        accounts: Option<&AccountStore>,
    ) -> Result<u64, BillingError> {
        self.authorize_and_charge_compute_with_org_at(
            tenant_id,
            fuel,
            rcu,
            wcu,
            accounts,
            now_epoch_s(),
        )
    }

    /// Records metered `solid:db` storage volume (in bytes & MB/month) and draws overage charges
    /// above the app's package included allocation (Trial/Starter 10 MB, Pro 50 MB, Scale 250 MB)
    /// out of the organisation's prepaid balance (for paid packaged apps / PAYG ONLY; trial slots
    /// hard-stop at 10 MB and never auto-consume purchased credits).
    pub fn record_db_storage_usage_with_org(
        &self,
        tenant_id: &str,
        storage_bytes: u64,
        now_s: u64,
        accounts: Option<&AccountStore>,
    ) -> Result<u64, BillingError> {
        let mut tmap = self.tenants.write().unwrap();
        let rec = tmap
            .get_mut(tenant_id)
            .ok_or_else(|| BillingError::TenantNotFound(tenant_id.to_string()))?;
        if !rec.subscription_active {
            return Err(BillingError::PaymentRequired(tenant_id.to_string()));
        }
        let current_month = now_s / SECONDS_PER_BILLING_MONTH;
        if rec.db_storage_billing_month != current_month {
            rec.db_storage_billing_month = current_month;
            rec.db_storage_mb_billed = 0;
        }
        let quotas = rec.effective_quotas_with_account(None, now_s);
        rec.db_storage_bytes = storage_bytes;

        let (included, allows_overage, rate_per_mb) =
            if let (Some(acc_store), Some(org_id)) = (accounts, rec.owner_account_id.as_deref()) {
                if let Some(org) = acc_store.get_account(org_id) {
                    if let Some(slot) = org.slot_for_tenant(tenant_id) {
                        let a = slot.allowance();
                        (
                            a.included_db_storage_bytes,
                            a.allows_overage_credits,
                            a.microcents_per_mb_db_month,
                        )
                    } else if org.is_tenant_covered_by_legacy_base(tenant_id, now_s) {
                        let a = PackageTier::BaseLegacy.allowance();
                        (
                            a.included_db_storage_bytes,
                            true,
                            a.microcents_per_mb_db_month,
                        )
                    } else if org.allows_payg_fallback() {
                        (0, true, quotas.microcents_per_mb_db_month)
                    } else {
                        (0, false, quotas.microcents_per_mb_db_month)
                    }
                } else {
                    (
                        quotas.included_db_storage_bytes,
                        true,
                        quotas.microcents_per_mb_db_month,
                    )
                }
            } else {
                (
                    quotas.included_db_storage_bytes,
                    true,
                    quotas.microcents_per_mb_db_month,
                )
            };

        let overage_bytes = storage_bytes.saturating_sub(included);
        let billable_mb = if overage_bytes == 0 {
            0
        } else {
            overage_bytes.div_ceil(BYTES_PER_MB)
        };

        let mut charged = 0u64;
        if billable_mb > rec.db_storage_mb_billed {
            if !allows_overage {
                return Err(BillingError::PaymentRequired(format!(
                    "{tenant_id}: solid:db storage ({:.2} MB) exceeds included allocation ({} MB)",
                    storage_bytes as f64 / BYTES_PER_MB as f64,
                    included / BYTES_PER_MB
                )));
            }
            let delta_mb = billable_mb - rec.db_storage_mb_billed;
            let cost = delta_mb.saturating_mul(rate_per_mb);
            if let (Some(acc_store), Some(org_id)) = (accounts, rec.owner_account_id.as_deref()) {
                acc_store.charge_org_overage(org_id, cost).map_err(|_| {
                    BillingError::PaymentRequired(format!(
                        "{tenant_id}: solid:db storage ({:.2} MB) exceeds included allocation and insufficient org prepaid overage balance",
                        storage_bytes as f64 / BYTES_PER_MB as f64
                    ))
                })?;
            } else {
                if rec.prepaid_microcents < cost {
                    return Err(BillingError::PaymentRequired(format!(
                        "{tenant_id}: solid:db storage ({:.2} MB) exceeds included allocation and insufficient prepaid overage balance",
                        storage_bytes as f64 / BYTES_PER_MB as f64
                    )));
                }
                rec.prepaid_microcents -= cost;
            }
            rec.db_storage_mb_billed = billable_mb;
            charged = cost;
        }

        let mut deltas = self.pending_deltas.lock().unwrap();
        let d = deltas
            .entry(tenant_id.to_string())
            .or_insert_with(|| UsageDelta {
                tenant_id: tenant_id.to_string(),
                ..Default::default()
            });
        d.db_storage_bytes = storage_bytes;
        d.db_storage_mb = storage_bytes as f64 / BYTES_PER_MB as f64;
        d.microcents_charged = d.microcents_charged.saturating_add(charged);
        Ok(charged)
    }

    pub fn record_db_storage_usage(
        &self,
        tenant_id: &str,
        storage_bytes: u64,
        now_epoch_s: u64,
    ) -> Result<u64, BillingError> {
        self.record_db_storage_usage_with_org(tenant_id, storage_bytes, now_epoch_s, None)
    }

    pub fn record_request_usage(
        &self,
        tenant_id: &str,
        fuel: u64,
        rcu: f64,
        wcu: f64,
        rejected_429: bool,
    ) {
        let mut deltas = self.pending_deltas.lock().unwrap();
        let d = deltas
            .entry(tenant_id.to_string())
            .or_insert_with(|| UsageDelta {
                tenant_id: tenant_id.to_string(),
                ..Default::default()
            });
        if rejected_429 {
            d.rejected_429 += 1;
        } else {
            d.requests += 1;
            d.fuel_consumed = d.fuel_consumed.saturating_add(fuel);
            d.rcu_consumed += rcu;
            d.wcu_consumed += wcu;
        }
    }

    /// Drains all buffered usage deltas for atomic flush to DynamoDB/S3 (called periodically
    /// and synchronously during Fargate Spot SIGTERM shutdown).
    pub fn drain_usage_deltas(&self) -> Vec<UsageDelta> {
        let mut deltas = self.pending_deltas.lock().unwrap();
        deltas.drain().map(|(_, v)| v).collect()
    }

    pub fn list_tenants(&self) -> Vec<TenantRecord> {
        self.tenants.read().unwrap().values().cloned().collect()
    }
}

pub fn normalize_domain_key(host: &str) -> String {
    let trimmed = host.trim();
    let without_port = if trimmed.starts_with('[') {
        trimmed
            .split(']')
            .next()
            .map(|s| format!("{s}]"))
            .unwrap_or_default()
    } else {
        trimmed.split(':').next().unwrap_or(trimmed).to_string()
    };
    without_port
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}
