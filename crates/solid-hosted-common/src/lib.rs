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
    allow_unsealed_secrets_dev, SecretValue, SecretsCipher, SecretsCipherError,
    ENCRYPTED_SECRET_PREFIX,
};
pub use billing::{
    now_epoch_s, render_env_views, AccountRecord, AccountStore, AuthContext, BasePackagePricing,
    BillingMode, EnvVarEntry, EnvVarView, McpTokenRecord, OrgRole, OrgUser, PasskeyCredential,
    PasskeyInvite, PaygPricing, PricingCatalog, SessionRecord, ALL_SUPPORTED_OAUTH_SCOPES,
    BASE_APP_ANNUAL_USD_CENTS, BASE_APP_MONTHLY_MIN_APPS, BASE_APP_MONTHLY_USD_CENTS,
    DEFAULT_MCP_TOKEN_TTL_SECS, DEFAULT_SESSION_TTL_SECS, MICROCENTS_PER_USD,
};
pub use cloudflare::{
    is_reserved_platform_hostname, CloudflareSaasConfig, CloudflareSaasError, CloudflareSaasState,
    CustomHostnameRecord, CustomHostnameStatus, DcvValidationMethod,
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
/// `ACCOUNT#<org_id>.prepaid_microcents` atomically in DynamoDB via CAS.
#[async_trait::async_trait]
pub trait OverageDebitor: Send + Sync {
    async fn debit_org_overage(
        &self,
        account_id: &str,
        debit_microcents: u64,
    ) -> Result<AccountRecord, BillingError>;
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
        }
    }
}

impl TenantRecord {
    /// Current `solid:db` data stored in megabytes (MiB = 1,048,576 bytes).
    pub fn db_storage_mb(&self) -> f64 {
        self.db_storage_bytes as f64 / BYTES_PER_MB as f64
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
                record.period_egress_bytes =
                    record.period_egress_bytes.max(prev.period_egress_bytes);
                record.period_fuel_consumed =
                    record.period_fuel_consumed.max(prev.period_fuel_consumed);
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

    /// Checks and deducts prepaid egress bytes (included plan allowance first, then prepaid balance).
    /// When `accounts` is provided and the tenant is owned by an organisation, overages are debited
    /// atomically from the single organisation balance (`AccountStore`) rather than per-app clones.
    pub fn authorize_and_charge_egress_with_org(
        &self,
        tenant_id: &str,
        bytes: u64,
        accounts: Option<&AccountStore>,
    ) -> Result<u64, BillingError> {
        let mut tmap = self.tenants.write().unwrap();
        let rec = tmap
            .get_mut(tenant_id)
            .ok_or_else(|| BillingError::TenantNotFound(tenant_id.to_string()))?;
        if !rec.subscription_active {
            return Err(BillingError::PaymentRequired(tenant_id.to_string()));
        }
        let quotas = rec.tier.quotas();
        let prev = rec.period_egress_bytes;
        let next = prev.saturating_add(bytes);
        let overage_bytes = next
            .saturating_sub(quotas.included_egress_bytes)
            .saturating_sub(prev.saturating_sub(quotas.included_egress_bytes));

        let mut charged = 0u64;
        if overage_bytes > 0 {
            let mib_units = (overage_bytes + (1024 * 1024) - 1) / (1024 * 1024);
            let cost = mib_units.saturating_mul(quotas.microcents_per_mib_egress);
            if let (Some(acc_store), Some(org_id)) = (accounts, rec.owner_account_id.as_deref()) {
                acc_store
                    .charge_org_overage(org_id, cost)
                    .map_err(|_| {
                        BillingError::PaymentRequired(format!(
                            "{tenant_id}: egress allowance exhausted and insufficient org prepaid balance"
                        ))
                    })?;
            } else {
                if rec.prepaid_microcents < cost {
                    return Err(BillingError::PaymentRequired(format!(
                        "{tenant_id}: egress allowance exhausted and insufficient prepaid balance"
                    )));
                }
                rec.prepaid_microcents -= cost;
            }
            charged = cost;
        }
        rec.period_egress_bytes = next;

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

    /// Checks and deducts prepaid egress bytes (included plan allowance first, then prepaid balance).
    /// Immediately hard-stops if quota & prepaid balance are exhausted.
    pub fn authorize_and_charge_egress(
        &self,
        tenant_id: &str,
        bytes: u64,
    ) -> Result<u64, BillingError> {
        self.authorize_and_charge_egress_with_org(tenant_id, bytes, None)
    }

    /// Charges metered fuel + DynamoDB RCU/WCU usage (included 50M fuel/mo allowance first for fuel,
    /// then org/tenant prepaid credits) (`SOLID-007`).
    pub fn authorize_and_charge_compute_with_org(
        &self,
        tenant_id: &str,
        fuel: u64,
        rcu: f64,
        wcu: f64,
        accounts: Option<&AccountStore>,
    ) -> Result<u64, BillingError> {
        const INCLUDED_FUEL_PER_MONTH: u64 = 50_000_000;
        let mut tmap = self.tenants.write().unwrap();
        let rec = tmap
            .get_mut(tenant_id)
            .ok_or_else(|| BillingError::TenantNotFound(tenant_id.to_string()))?;
        if !rec.subscription_active {
            return Err(BillingError::PaymentRequired(tenant_id.to_string()));
        }
        let quotas = rec.tier.quotas();
        let prev_fuel = rec.period_fuel_consumed;
        let next_fuel = prev_fuel.saturating_add(fuel);
        let overage_fuel = next_fuel
            .saturating_sub(INCLUDED_FUEL_PER_MONTH)
            .saturating_sub(prev_fuel.saturating_sub(INCLUDED_FUEL_PER_MONTH));

        let fuel_cost = if overage_fuel > 0 {
            let units = overage_fuel.div_ceil(1_000_000);
            units.saturating_mul(quotas.microcents_per_1m_fuel)
        } else {
            0
        };
        let rcu_cost = (rcu.max(0.0).ceil() as u64).saturating_mul(quotas.microcents_per_rcu);
        let wcu_cost = (wcu.max(0.0).ceil() as u64).saturating_mul(quotas.microcents_per_wcu);
        let cost = fuel_cost.saturating_add(rcu_cost).saturating_add(wcu_cost);

        if cost > 0 {
            if let (Some(acc_store), Some(org_id)) = (accounts, rec.owner_account_id.as_deref()) {
                acc_store.charge_org_overage(org_id, cost).map_err(|_| {
                    BillingError::PaymentRequired(format!(
                        "{tenant_id}: compute/db allowance exhausted and insufficient org prepaid balance"
                    ))
                })?;
            } else {
                if rec.prepaid_microcents < cost {
                    return Err(BillingError::PaymentRequired(format!(
                        "{tenant_id}: compute/db allowance exhausted and insufficient prepaid balance"
                    )));
                }
                rec.prepaid_microcents -= cost;
            }
        }
        rec.period_fuel_consumed = next_fuel;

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

    /// Records metered `solid:db` storage volume (in bytes & MB/month) and draws overage charges
    /// above the app's basic 10 MB included allocation out of the organisation's prepaid balance
    /// (when owned by an org) or the tenant's standalone prepaid balance.
    pub fn record_db_storage_usage_with_org(
        &self,
        tenant_id: &str,
        storage_bytes: u64,
        now_epoch_s: u64,
        accounts: Option<&AccountStore>,
    ) -> Result<u64, BillingError> {
        let mut tmap = self.tenants.write().unwrap();
        let rec = tmap
            .get_mut(tenant_id)
            .ok_or_else(|| BillingError::TenantNotFound(tenant_id.to_string()))?;
        if !rec.subscription_active {
            return Err(BillingError::PaymentRequired(tenant_id.to_string()));
        }
        let current_month = now_epoch_s / SECONDS_PER_BILLING_MONTH;
        if rec.db_storage_billing_month != current_month {
            rec.db_storage_billing_month = current_month;
            rec.db_storage_mb_billed = 0;
        }
        let quotas = rec.tier.quotas();
        rec.db_storage_bytes = storage_bytes;

        let included = quotas.included_db_storage_bytes;
        let overage_bytes = storage_bytes.saturating_sub(included);
        let billable_mb = if overage_bytes == 0 {
            0
        } else {
            overage_bytes.div_ceil(BYTES_PER_MB)
        };

        let mut charged = 0u64;
        if billable_mb > rec.db_storage_mb_billed {
            let delta_mb = billable_mb - rec.db_storage_mb_billed;
            let cost = delta_mb.saturating_mul(quotas.microcents_per_mb_db_month);
            if let (Some(acc_store), Some(org_id)) = (accounts, rec.owner_account_id.as_deref()) {
                acc_store.charge_org_overage(org_id, cost).map_err(|_| {
                    BillingError::PaymentRequired(format!(
                        "{tenant_id}: solid:db storage ({:.2} MB) exceeds 10 MB included allocation and insufficient org prepaid overage balance",
                        storage_bytes as f64 / BYTES_PER_MB as f64
                    ))
                })?;
            } else {
                if rec.prepaid_microcents < cost {
                    return Err(BillingError::PaymentRequired(format!(
                        "{tenant_id}: solid:db storage ({:.2} MB) exceeds 10 MB included allocation and insufficient prepaid overage balance",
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
