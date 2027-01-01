//! Cloudflare for SaaS (Custom Hostnames) control-plane model & non-Enterprise guardrails.
//!
//! Design reflects Cloudflare Free/Pro/Business SaaS economics and limits:
//! - First 100 custom hostnames free; $0.10/month ($1.20/year) per extra hostname up to 50,000.
//! - Validation flows: `http`, `txt`, and `delegated_dcv` (one-time `_acme-challenge` CNAME delegation).
//! - Non-Enterprise limits enforced explicitly:
//!   - Rejects wildcard custom hostnames (`*.customer.com`) unless `enterprise_plan == true`.
//!   - Rejects apex proxying unless `enterprise_plan == true` (use subdomain CNAME or Cloudflare DNS).
//!   - Control plane polls `GET /zones/{zone_id}/custom_hostnames` instead of relying on Enterprise webhooks.
//!   - Default certificate issuance rate limit capped at **15 certificates per minute** (sliding window).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const DEFAULT_INCLUDED_FREE_HOSTNAMES: usize = 100;
pub const DEFAULT_MAX_CUSTOM_HOSTNAMES: usize = 50_000;
pub const DEFAULT_EXTRA_HOSTNAME_CENTS_PER_MONTH: u64 = 10; // $0.10/month = $1.20/year
pub const DEFAULT_MAX_CERTS_PER_MINUTE: usize = 15;

#[derive(Debug, Error)]
pub enum CloudflareSaasError {
    #[error("invalid hostname '{0}'")]
    InvalidHostname(String),
    #[error("hostname '{0}' is a reserved platform or internal domain")]
    ReservedHostname(String),
    #[error("wildcard custom hostnames ('{0}') require Cloudflare Enterprise; use a concrete subdomain (e.g. app.example.com) or *.solid.grexie.com")]
    WildcardRequiresEnterprise(String),
    #[error("custom hostname issuance rate limit exceeded (max {0} certificates/minute on non-Enterprise Cloudflare for SaaS)")]
    IssuanceRateLimited(usize),
    #[error("custom hostname platform cap reached ({0} hostnames)")]
    PlatformCapReached(usize),
    #[error("hostname '{0}' is already registered")]
    AlreadyRegistered(String),
}

/// Returns `true` if `raw_host` is a reserved platform, default app-hosting, or internal hostname
/// that tenants MUST NOT claim as a custom domain.
pub fn is_reserved_platform_hostname(raw_host: &str) -> bool {
    let host = raw_host
        .trim()
        .split(':')
        .next()
        .unwrap_or(raw_host)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return true;
    }
    let bare = host.strip_prefix("*.").unwrap_or(&host);
    let public_base = crate::names::public_app_base_domain();
    let fallback = std::env::var("CLOUDFLARE_FALLBACK_ORIGIN")
        .ok()
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "solid.grexie.com".to_string());
    let rp_id = std::env::var("WEBAUTHN_RP_ID")
        .ok()
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "solid.grexie.com".to_string());

    let reserved_roots = [
        "solid.grexie.com",
        "grexie.dev",
        "localhost",
        "solid-ws.internal",
        public_base.as_str(),
        fallback.as_str(),
        rp_id.as_str(),
    ];
    for root in reserved_roots {
        if bare == root || bare.ends_with(&format!(".{root}")) {
            return true;
        }
    }
    bare.ends_with(".local")
        || bare.ends_with(".internal")
        || bare.ends_with(".arpa")
        || bare.ends_with(".mesh")
        || bare.ends_with(".localhost")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DcvValidationMethod {
    /// HTTP-01 validation at `http://<hostname>/.well-known/acme-challenge/...`
    Http,
    /// TXT record validation (`_cf-custom-hostname.<hostname>` / `_acme-challenge.<hostname>`)
    Txt,
    /// Delegated DCV: one-time `_acme-challenge.<hostname> CNAME <hostname>.<dcv_delegation_uuid>.dcv.cloudflare.com`
    DelegatedDcv,
}

impl DcvValidationMethod {
    pub fn cloudflare_api_method(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Txt => "txt",
            Self::DelegatedDcv => "txt",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomHostnameStatus {
    PendingValidation,
    PendingIssuance,
    Active,
    Failed(String),
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomHostnameRecord {
    pub id: String,
    /// Real Cloudflare custom hostname UUID once provisioned/synced via Cloudflare API v4.
    #[serde(default)]
    pub cloudflare_id: Option<String>,
    pub tenant_id: String,
    pub hostname: String,
    pub validation_method: DcvValidationMethod,
    pub status: CustomHostnameStatus,
    /// Cloudflare SSL certificate status (`"pending_validation"`, `"active"`, etc.).
    #[serde(default)]
    pub ssl_status: Option<String>,
    pub fallback_origin: String,
    /// Recommended one-time CNAME for Delegated DCV hands-off renewals.
    pub dcv_delegation_cname: Option<String>,
    /// Ownership verification TXT record name (`_cf-custom-hostname.<hostname>`).
    pub txt_name: Option<String>,
    /// Ownership verification TXT record value returned by Cloudflare.
    pub txt_value: Option<String>,
    /// Optional DCV TXT record name (`ssl.validation_records[0].txt_name`).
    #[serde(default)]
    pub ssl_txt_name: Option<String>,
    /// Optional DCV TXT record value (`ssl.validation_records[0].txt_value`).
    #[serde(default)]
    pub ssl_txt_value: Option<String>,
    /// Latest Cloudflare verification or SSL validation errors (empty when clean).
    #[serde(default)]
    pub verification_errors: Vec<String>,
    pub created_at_epoch_s: u64,
    pub last_polled_epoch_s: u64,
}

/// Live Cloudflare Custom Hostname fields applied from Cloudflare API v4 responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflareHostnameUpdate {
    pub cf_id: Option<String>,
    pub status: String,
    pub ssl_status: String,
    pub ownership_txt_name: Option<String>,
    pub ownership_txt_value: Option<String>,
    pub ssl_txt_name: Option<String>,
    pub ssl_txt_value: Option<String>,
    pub verification_errors: Vec<String>,
}

/// Maps Cloudflare's `(status, ssl.status)` pair to our internal `CustomHostnameStatus`.
/// Only returns `CustomHostnameStatus::Active` when BOTH `cf_status == "active"` AND
/// `ssl_status == "active"` (`SOLID-001`).
pub fn status_from_cloudflare(cf_status: &str, ssl_status: &str) -> CustomHostnameStatus {
    if cf_status.eq_ignore_ascii_case("active") && ssl_status.eq_ignore_ascii_case("active") {
        CustomHostnameStatus::Active
    } else if cf_status.eq_ignore_ascii_case("deleted") {
        CustomHostnameStatus::Deleted
    } else if cf_status.eq_ignore_ascii_case("blocked")
        || ssl_status.eq_ignore_ascii_case("validation_timed_out")
    {
        CustomHostnameStatus::Failed(format!("cf={cf_status}, ssl={ssl_status}"))
    } else if cf_status.eq_ignore_ascii_case("pending_issuance")
        || ssl_status.eq_ignore_ascii_case("pending_issuance")
        || ssl_status.eq_ignore_ascii_case("pending_deployment")
        || ssl_status.eq_ignore_ascii_case("initializing")
    {
        CustomHostnameStatus::PendingIssuance
    } else {
        CustomHostnameStatus::PendingValidation
    }
}

impl CustomHostnameRecord {
    /// Returns `true` ONLY when Cloudflare DCV status AND SSL status are both `"active"`.
    pub fn is_active_and_verified(&self) -> bool {
        self.status == CustomHostnameStatus::Active
            && self
                .ssl_status
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case("active"))
                .unwrap_or(false)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareSaasConfig {
    pub zone_id: Option<String>,
    pub fallback_origin: String,
    pub dcv_delegation_target: Option<String>,
    pub enterprise_plan: bool,
    pub max_certs_per_minute: usize,
    pub included_free_hostnames: usize,
    pub max_hostnames: usize,
    pub extra_hostname_cents_per_month: u64,
}

impl Default for CloudflareSaasConfig {
    fn default() -> Self {
        Self {
            zone_id: None,
            fallback_origin: "solid.grexie.com".to_string(),
            dcv_delegation_target: None,
            enterprise_plan: false,
            max_certs_per_minute: DEFAULT_MAX_CERTS_PER_MINUTE,
            included_free_hostnames: DEFAULT_INCLUDED_FREE_HOSTNAMES,
            max_hostnames: DEFAULT_MAX_CUSTOM_HOSTNAMES,
            extra_hostname_cents_per_month: DEFAULT_EXTRA_HOSTNAME_CENTS_PER_MONTH,
        }
    }
}

/// Manages Cloudflare for SaaS Custom Hostname state, issuance rate-limiting (15/min),
/// non-Enterprise guardrails, and polling status transitions.
#[derive(Clone)]
pub struct CloudflareSaasState {
    config: CloudflareSaasConfig,
    records: Arc<RwLock<HashMap<String, CustomHostnameRecord>>>,
    issuance_window: Arc<Mutex<VecDeque<Instant>>>,
}

impl CloudflareSaasState {
    pub fn new(config: CloudflareSaasConfig) -> Self {
        Self {
            config,
            records: Arc::new(RwLock::new(HashMap::new())),
            issuance_window: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    pub fn config(&self) -> &CloudflareSaasConfig {
        &self.config
    }

    /// Validates a requested custom hostname against Cloudflare non-Enterprise rules
    /// and consumes one slot from the 15-certs/min issuance window.
    pub fn prepare_registration(
        &self,
        tenant_id: &str,
        raw_hostname: &str,
        validation_method: DcvValidationMethod,
    ) -> Result<CustomHostnameRecord, CloudflareSaasError> {
        let host = raw_hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty()
            || !host.contains('.')
            || host.contains('/')
            || host.contains(' ')
            || host.contains(':')
            || host.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err(CloudflareSaasError::InvalidHostname(raw_hostname.to_string()));
        }

        // Non-Enterprise guardrail: wildcard custom hostnames require Cloudflare Enterprise.
        if host.starts_with("*.") && !self.config.enterprise_plan {
            return Err(CloudflareSaasError::WildcardRequiresEnterprise(host));
        }

        // Platform / internal domain reservation guardrail (SOLID-001).
        if is_reserved_platform_hostname(&host) {
            return Err(CloudflareSaasError::ReservedHostname(host));
        }

        {
            let map = self.records.read().unwrap();
            if map.len() >= self.config.max_hostnames {
                return Err(CloudflareSaasError::PlatformCapReached(
                    self.config.max_hostnames,
                ));
            }
            if map.contains_key(&host) {
                return Err(CloudflareSaasError::AlreadyRegistered(host));
            }
        }

        // Sliding 60-second issuance rate limit (default 15 certificates/minute).
        {
            let now = Instant::now();
            let mut win = self.issuance_window.lock().unwrap();
            while let Some(&front) = win.front() {
                if now.duration_since(front) >= Duration::from_secs(60) {
                    win.pop_front();
                } else {
                    break;
                }
            }
            if win.len() >= self.config.max_certs_per_minute {
                return Err(CloudflareSaasError::IssuanceRateLimited(
                    self.config.max_certs_per_minute,
                ));
            }
            win.push_back(now);
        }

        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let dcv_cname = match (validation_method, &self.config.dcv_delegation_target) {
            (DcvValidationMethod::DelegatedDcv, Some(target)) => {
                Some(format!("_acme-challenge.{host} CNAME {host}.{target}"))
            }
            (DcvValidationMethod::DelegatedDcv, None) => Some(format!(
                "_acme-challenge.{host} CNAME {host}.dcv.solid.grexie.com"
            )),
            _ => None,
        };

        let rec = CustomHostnameRecord {
            id: format!("cf-ch-{tenant_id}-{now_s}"),
            cloudflare_id: None,
            tenant_id: tenant_id.to_string(),
            hostname: host.clone(),
            validation_method,
            status: CustomHostnameStatus::PendingValidation,
            ssl_status: Some("pending_validation".to_string()),
            fallback_origin: self.config.fallback_origin.clone(),
            dcv_delegation_cname: dcv_cname,
            txt_name: if validation_method == DcvValidationMethod::Txt {
                Some(format!("_cf-custom-hostname.{host}"))
            } else {
                None
            },
            txt_value: None,
            ssl_txt_name: None,
            ssl_txt_value: None,
            verification_errors: Vec::new(),
            created_at_epoch_s: now_s,
            last_polled_epoch_s: now_s,
        };

        self.records.write().unwrap().insert(host, rec.clone());
        Ok(rec)
    }

    pub fn get_record(&self, hostname: &str) -> Option<CustomHostnameRecord> {
        let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        self.records.read().unwrap().get(&host).cloned()
    }

    pub fn remove_record(&self, hostname: &str) -> Option<CustomHostnameRecord> {
        let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        self.records.write().unwrap().remove(&host)
    }

    /// Updates Cloudflare DCV & SSL status from Cloudflare API polling.
    /// Only sets `CustomHostnameStatus::Active` when BOTH `cf_status == "active"` AND `ssl_status == "active"`.
    pub fn update_dcv_status(
        &self,
        hostname: &str,
        cf_status: &str,
        ssl_status: &str,
    ) -> Option<CustomHostnameRecord> {
        let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut map = self.records.write().unwrap();
        let rec = map.get_mut(&host)?;
        rec.last_polled_epoch_s = now_s;
        rec.ssl_status = Some(ssl_status.to_ascii_lowercase());
        rec.status = status_from_cloudflare(cf_status, ssl_status);
        Some(rec.clone())
    }

    /// Applies a full Cloudflare API v4 hostname snapshot to an existing record.
    /// Returns `(updated_record, meaningfully_changed)` where `meaningfully_changed` is `false`
    /// if only `last_polled_epoch_s` moved (allowing callers to skip redundant DynamoDB writes).
    pub fn apply_cloudflare_update(
        &self,
        hostname: &str,
        upd: &CloudflareHostnameUpdate,
    ) -> Option<(CustomHostnameRecord, bool)> {
        let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut map = self.records.write().unwrap();
        let rec = map.get_mut(&host)?;
        let mut changed = false;

        if let Some(cf_id) = upd.cf_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            if rec.cloudflare_id.as_deref() != Some(cf_id) {
                rec.cloudflare_id = Some(cf_id.to_string());
                changed = true;
            }
            if rec.id != cf_id {
                rec.id = cf_id.to_string();
                changed = true;
            }
        }
        let next_ssl = Some(upd.ssl_status.to_ascii_lowercase());
        if rec.ssl_status != next_ssl {
            rec.ssl_status = next_ssl;
            changed = true;
        }
        let next_status = status_from_cloudflare(&upd.status, &upd.ssl_status);
        if rec.status != next_status {
            rec.status = next_status;
            changed = true;
        }
        if let Some(ref name) = upd.ownership_txt_name {
            if rec.txt_name.as_deref() != Some(name.as_str()) {
                rec.txt_name = Some(name.clone());
                changed = true;
            }
        }
        if let Some(ref val) = upd.ownership_txt_value {
            if rec.txt_value.as_deref() != Some(val.as_str()) {
                rec.txt_value = Some(val.clone());
                changed = true;
            }
        }
        if let Some(ref name) = upd.ssl_txt_name {
            if rec.ssl_txt_name.as_deref() != Some(name.as_str()) {
                rec.ssl_txt_name = Some(name.clone());
                changed = true;
            }
        }
        if let Some(ref val) = upd.ssl_txt_value {
            if rec.ssl_txt_value.as_deref() != Some(val.as_str()) {
                rec.ssl_txt_value = Some(val.clone());
                changed = true;
            }
        }
        if rec.verification_errors != upd.verification_errors {
            rec.verification_errors = upd.verification_errors.clone();
            changed = true;
        }
        rec.last_polled_epoch_s = now_s;
        Some((rec.clone(), changed))
    }

    pub fn upsert_record(&self, rec: CustomHostnameRecord) {
        self.records
            .write()
            .unwrap()
            .insert(rec.hostname.to_ascii_lowercase(), rec);
    }

    pub fn list_for_tenant(&self, tenant_id: &str) -> Vec<CustomHostnameRecord> {
        self.records
            .read()
            .unwrap()
            .values()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    pub fn list_pending(&self) -> Vec<CustomHostnameRecord> {
        self.records
            .read()
            .unwrap()
            .values()
            .filter(|r| {
                matches!(
                    r.status,
                    CustomHostnameStatus::PendingValidation | CustomHostnameStatus::PendingIssuance
                )
            })
            .cloned()
            .collect()
    }

    /// Computes estimated monthly Cloudflare for SaaS custom-hostname cost in USD cents.
    /// First 100 hostnames are free; $0.10/mo each thereafter.
    pub fn estimated_monthly_cost_cents(&self) -> u64 {
        let total = self.records.read().unwrap().len();
        let billable = total.saturating_sub(self.config.included_free_hostnames) as u64;
        billable * self.config.extra_hostname_cents_per_month
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_enterprise_blocks_wildcard_and_enforces_15_per_min_limit() {
        let state = CloudflareSaasState::new(CloudflareSaasConfig::default());

        // Wildcard custom hostname rejected on non-Enterprise plan.
        let err = state
            .prepare_registration("t1", "*.customer.com", DcvValidationMethod::DelegatedDcv)
            .unwrap_err();
        assert!(matches!(err, CloudflareSaasError::WildcardRequiresEnterprise(_)));

        // Concrete subdomains succeed up to 15/min with Delegated DCV CNAME.
        for i in 0..15 {
            let rec = state
                .prepare_registration(
                    "t1",
                    &format!("app{i}.customer.com"),
                    DcvValidationMethod::DelegatedDcv,
                )
                .unwrap();
            assert!(rec
                .dcv_delegation_cname
                .as_deref()
                .unwrap()
                .contains("_acme-challenge."));
        }

        // 16th within 60s hits the 15 certs/min Cloudflare SaaS rate limit.
        let limited = state
            .prepare_registration("t1", "app16.customer.com", DcvValidationMethod::Http)
            .unwrap_err();
        assert!(matches!(limited, CloudflareSaasError::IssuanceRateLimited(15)));

        // First 100 hostnames cost $0.
        assert_eq!(state.estimated_monthly_cost_cents(), 0);
    }
}
