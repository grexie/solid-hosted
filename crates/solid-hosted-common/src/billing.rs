//! Commercial Organisation, Multi-User RBAC, Passkey Invite/Reset, Env Vars, MCP Tokens,
//! Prepaid Starter / Pro / Scale Package Slots, 40-Day Automatic Trial, and Stripe Billing
//! models for `solid-hosted`.
//!
//! Pricing model (per app slot):
//! - **Trial Starter (40-day automatic trial)**: Free for 40 days from account sign-up (no card);
//!   10M fuel/month, 10 MB `solid:db`, 256 MiB egress/month, 0 custom domains (`*.grexie.dev` only).
//!   Monthly allowance resets at day 30 from sign-up (second period ends at day 40).
//! - **Starter (paid)**: `$10/year` or `$1/month` per app; 10M fuel/month, 10 MB `solid:db`,
//!   256 MiB egress/month, 1 custom domain.
//! - **Pro (paid)**: `$30/year` or `$3/month` per app; 50M fuel/month, 50 MB `solid:db`,
//!   1 GiB egress/month, 1 custom domain.
//! - **Scale (paid)**: `$100/year` or `$10/month` per app; 200M fuel/month, 250 MB `solid:db`,
//!   5 GiB egress/month, 3 custom domains.
//! - **Base Legacy**: Existing Base customers only (50M fuel/mo, 10 MB db, 1 GiB egress,
//!   1 custom domain) until renewal; new Base purchases are disabled.
//! - **Overage & Pay-As-You-Go Credits**: Organisation-wide prepaid credit balance (never expires).
//!   Billing order: included package allowance -> org overage credit balance (paid packaged apps ONLY;
//!   trial slots NEVER auto-consume purchased credits) -> org fallback (`HardStop` by default, or
//!   `PaygCredits` if explicitly selected).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MICROCENTS_PER_USD: u64 = 100_000_000; // $1.00 = 100,000,000 microcents
pub const SECONDS_PER_DAY: u64 = 86_400;

// Legacy Base constants (retained for existing BaseLegacy subscriptions & migration tests).
pub const BASE_APP_ANNUAL_USD_CENTS: u64 = 1_000; // $10.00 / year / app
pub const BASE_APP_MONTHLY_USD_CENTS: u64 = 100; // $1.00 / month / app
pub const BASE_APP_MONTHLY_MIN_APPS: u32 = 5; // Minimum 5 apps ($5/mo) on monthly billing

// Confirmed Starter / Pro / Scale package pricing (USD cents per slot).
pub const STARTER_ANNUAL_USD_CENTS: u64 = 1_000; // $10 / year
pub const STARTER_MONTHLY_USD_CENTS: u64 = 100; // $1 / month
pub const PRO_ANNUAL_USD_CENTS: u64 = 3_000; // $30 / year
pub const PRO_MONTHLY_USD_CENTS: u64 = 300; // $3 / month
pub const SCALE_ANNUAL_USD_CENTS: u64 = 10_000; // $100 / year
pub const SCALE_MONTHLY_USD_CENTS: u64 = 1_000; // $10 / month
pub const PACKAGE_ANNUAL_MIN_SLOTS: u32 = 1;
pub const PACKAGE_MONTHLY_MIN_USD_CENTS: u64 = 500; // Minimum $5/month combined across tiers
pub const PACKAGE_MONTHLY_MIN_SLOTS: u32 = 1; // Legacy alias; monthly minimum is enforced by $5/mo combined value

pub const DEFAULT_TRIAL_DURATION_DAYS: u64 = 40;
pub const DEFAULT_TRIAL_GRACE_DAYS: u64 = 7;
pub const DEFAULT_TRIAL_MAX_ACTIVE_GLOBAL: usize = 10_000;
pub const DEFAULT_TRIAL_MAX_SIGNUPS_PER_IP_DAY: usize = 5;

pub const DEFAULT_SESSION_TTL_SECS: u64 = 2_592_000; // 30 days
/// Hard maximum lifetime for standard (non-trial) MCP / API bearer tokens (365 days).
/// Active connections stay alive across 90-day inactivity windows up to this hard cap;
/// unused connections are terminated and removed after `INACTIVE_CONNECTION_TTL_SECS` (90 days).
pub const DEFAULT_MCP_TOKEN_TTL_SECS: u64 = 365 * 24 * 60 * 60; // 365 days
/// 3-month (90-day) inactivity termination limit for ALL MCP connections, API tokens,
/// OAuth 2.1 access/refresh tokens, and dynamically registered OAuth clients.
pub const INACTIVE_CONNECTION_TTL_DAYS: u64 = 90;
pub const INACTIVE_CONNECTION_TTL_SECS: i64 = 90 * 24 * 60 * 60; // 7,776,000 seconds
/// Minimum elapsed seconds between durable DynamoDB `last_used_at` / TTL touch writes (1 hour).
pub const INACTIVE_TOUCH_THROTTLE_SECS: u64 = 3_600;
const MAX_ACCOUNT_AUDIT_EVENTS: usize = 200;

pub fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub const ALL_SUPPORTED_OAUTH_SCOPES: &[&str] = &[
    "apps:read",
    "apps:write",
    "apps:deploy",
    "env:app",
    "env:org",
    "storage:write",
    "domains:write",
    "users:manage",
    "debug:read",
    "billing:checkout",
];

/// Restricted OAuth/MCP scopes granted during one-click Passkey trial sign-up.
/// Explicitly omits `users:manage`, `billing:checkout`, `env:org`, `domains:write`, and `storage:write`.
pub const TRIAL_SCOPED_OAUTH_SCOPES: &[&str] = &[
    "apps:read",
    "apps:write",
    "apps:deploy",
    "env:app",
    "debug:read",
];

fn default_auth_epoch() -> u64 {
    1
}

/// Server-side configuration for the automatic 40-day Starter free trial & abuse guardrails.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrialConfig {
    pub duration_days: u64,
    pub grace_days: u64,
    pub require_card: bool,
    pub max_active_global: usize,
    pub max_signups_per_ip_per_day: usize,
}

impl Default for TrialConfig {
    fn default() -> Self {
        Self {
            duration_days: DEFAULT_TRIAL_DURATION_DAYS,
            grace_days: DEFAULT_TRIAL_GRACE_DAYS,
            require_card: false,
            max_active_global: DEFAULT_TRIAL_MAX_ACTIVE_GLOBAL,
            max_signups_per_ip_per_day: DEFAULT_TRIAL_MAX_SIGNUPS_PER_IP_DAY,
        }
    }
}

impl TrialConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = std::env::var("SOLID_TRIAL_DURATION_DAYS") {
            if let Ok(n) = v.trim().parse::<u64>() {
                if n > 0 {
                    cfg.duration_days = n;
                }
            }
        }
        if let Ok(v) = std::env::var("SOLID_TRIAL_GRACE_DAYS") {
            if let Ok(n) = v.trim().parse::<u64>() {
                cfg.grace_days = n;
            }
        }
        if let Ok(v) = std::env::var("SOLID_TRIAL_REQUIRE_CARD") {
            cfg.require_card = matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        if let Ok(v) = std::env::var("SOLID_TRIAL_MAX_ACTIVE_GLOBAL") {
            if let Ok(n) = v.trim().parse::<usize>() {
                cfg.max_active_global = n;
            }
        }
        if let Ok(v) = std::env::var("SOLID_TRIAL_MAX_SIGNUPS_PER_IP_DAY") {
            if let Ok(n) = v.trim().parse::<usize>() {
                cfg.max_signups_per_ip_per_day = n;
            }
        }
        cfg
    }

    pub fn duration_secs(&self) -> u64 {
        self.duration_days.saturating_mul(SECONDS_PER_DAY)
    }

    pub fn grace_secs(&self) -> u64 {
        self.grace_days.saturating_mul(SECONDS_PER_DAY)
    }
}

/// Package slot tier for per-app prepaid plans and the 40-day Starter trial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageTier {
    TrialStarter,
    Starter,
    Pro,
    Scale,
    BaseLegacy,
}

/// Concrete monthly allowances & limits for a `PackageTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageAllowance {
    pub tier: PackageTier,
    pub display_name: &'static str,
    pub annual_usd_cents: u64,
    pub monthly_usd_cents: u64,
    pub included_fuel_per_month: u64,
    pub included_db_storage_bytes: u64,
    pub included_egress_bytes_per_month: u64,
    pub max_custom_domains: u32,
    pub allows_overage_credits: bool,
    pub microcents_per_1m_fuel: u64,
    pub microcents_per_mib_egress: u64,
    pub microcents_per_rcu: u64,
    pub microcents_per_wcu: u64,
    pub microcents_per_mb_db_month: u64,
}

impl PackageTier {
    pub fn parse_purchasable(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "starter" => Some(Self::Starter),
            "pro" => Some(Self::Pro),
            "scale" => Some(Self::Scale),
            _ => None,
        }
    }

    pub fn parse_any(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "trial_starter" | "trial" => Some(Self::TrialStarter),
            "starter" => Some(Self::Starter),
            "pro" => Some(Self::Pro),
            "scale" => Some(Self::Scale),
            "base_legacy" | "base" => Some(Self::BaseLegacy),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrialStarter => "trial_starter",
            Self::Starter => "starter",
            Self::Pro => "pro",
            Self::Scale => "scale",
            Self::BaseLegacy => "base_legacy",
        }
    }

    pub fn display_name(self) -> &'static str {
        self.allowance().display_name
    }

    pub fn is_trial(self) -> bool {
        matches!(self, Self::TrialStarter)
    }

    pub fn is_paid(self) -> bool {
        !self.is_trial()
    }

    /// Rank for validating upgrades vs downgrades (`Starter < Pro < Scale`).
    pub fn paid_rank(self) -> Option<u8> {
        match self {
            Self::Starter => Some(1),
            Self::Pro => Some(2),
            Self::Scale => Some(3),
            Self::TrialStarter | Self::BaseLegacy => None,
        }
    }

    pub fn unit_price_cents(self, interval: SlotInterval) -> u64 {
        let a = self.allowance();
        match interval {
            SlotInterval::Trial => 0,
            SlotInterval::Month => a.monthly_usd_cents,
            SlotInterval::Year => a.annual_usd_cents,
        }
    }

    pub fn allowance(self) -> PackageAllowance {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        match self {
            Self::TrialStarter => PackageAllowance {
                tier: Self::TrialStarter,
                display_name: "Starter Trial",
                annual_usd_cents: 0,
                monthly_usd_cents: 0,
                included_fuel_per_month: 10_000_000,
                included_db_storage_bytes: 10 * MIB,
                included_egress_bytes_per_month: 256 * MIB,
                max_custom_domains: 0,
                allows_overage_credits: false, // Trial slot NEVER auto-consumes purchased credits!
                microcents_per_1m_fuel: 20,
                microcents_per_mib_egress: 1_500,
                microcents_per_rcu: 5,
                microcents_per_wcu: 25,
                microcents_per_mb_db_month: 250_000,
            },
            Self::Starter => PackageAllowance {
                tier: Self::Starter,
                display_name: "Starter",
                annual_usd_cents: STARTER_ANNUAL_USD_CENTS,
                monthly_usd_cents: STARTER_MONTHLY_USD_CENTS,
                included_fuel_per_month: 10_000_000,
                included_db_storage_bytes: 10 * MIB,
                included_egress_bytes_per_month: 256 * MIB,
                max_custom_domains: 1,
                allows_overage_credits: true,
                microcents_per_1m_fuel: 20,
                microcents_per_mib_egress: 1_500,
                microcents_per_rcu: 5,
                microcents_per_wcu: 25,
                microcents_per_mb_db_month: 250_000,
            },
            Self::Pro => PackageAllowance {
                tier: Self::Pro,
                display_name: "Pro",
                annual_usd_cents: PRO_ANNUAL_USD_CENTS,
                monthly_usd_cents: PRO_MONTHLY_USD_CENTS,
                included_fuel_per_month: 50_000_000,
                included_db_storage_bytes: 50 * MIB,
                included_egress_bytes_per_month: GIB,
                max_custom_domains: 1,
                allows_overage_credits: true,
                microcents_per_1m_fuel: 15,
                microcents_per_mib_egress: 1_000,
                microcents_per_rcu: 4,
                microcents_per_wcu: 20,
                microcents_per_mb_db_month: 200_000,
            },
            Self::Scale => PackageAllowance {
                tier: Self::Scale,
                display_name: "Scale",
                annual_usd_cents: SCALE_ANNUAL_USD_CENTS,
                monthly_usd_cents: SCALE_MONTHLY_USD_CENTS,
                included_fuel_per_month: 200_000_000,
                included_db_storage_bytes: 250 * MIB,
                included_egress_bytes_per_month: 5 * GIB,
                max_custom_domains: 3,
                allows_overage_credits: true,
                microcents_per_1m_fuel: 10,
                microcents_per_mib_egress: 800,
                microcents_per_rcu: 3,
                microcents_per_wcu: 15,
                microcents_per_mb_db_month: 150_000,
            },
            Self::BaseLegacy => PackageAllowance {
                tier: Self::BaseLegacy,
                display_name: "Base (Legacy)",
                annual_usd_cents: BASE_APP_ANNUAL_USD_CENTS,
                monthly_usd_cents: BASE_APP_MONTHLY_USD_CENTS,
                included_fuel_per_month: 50_000_000,
                included_db_storage_bytes: 10 * MIB,
                included_egress_bytes_per_month: GIB,
                max_custom_domains: 1,
                allows_overage_credits: true,
                microcents_per_1m_fuel: 20,
                microcents_per_mib_egress: 1_500,
                microcents_per_rcu: 5,
                microcents_per_wcu: 25,
                microcents_per_mb_db_month: 250_000,
            },
        }
    }

    /// Runtime execution, concurrency, and `solid:db` throughput/ceiling quotas for this package tier.
    ///
    /// Note: `TenantRecord.tier` stays fixed to the tenant's original DynamoDB storage bucket table
    /// (`solid-bucket-starter` / `builder` / `pro`) so upgrading, downgrading, or swapping slots
    /// never relocates or orphans existing `solid:db` data.
    pub fn runtime_quotas(self) -> crate::TierQuotas {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        let a = self.allowance();
        match self {
            Self::TrialStarter => crate::TierQuotas {
                max_fuel_per_request: 10_000_000,
                max_timeout_ms: 2_000,
                max_memory_bytes: 32 * 1024 * 1024,
                max_queue_depth: 48,
                max_concurrent_workers: 12,
                db_max_storage_bytes: a.included_db_storage_bytes, // strict 10 MB trial cap
                included_db_storage_bytes: a.included_db_storage_bytes,
                db_max_rcu_per_sec: 10.0,
                db_max_wcu_per_sec: 5.0,
                included_egress_bytes: a.included_egress_bytes_per_month,
                microcents_per_1m_fuel: a.microcents_per_1m_fuel,
                microcents_per_mib_egress: a.microcents_per_mib_egress,
                microcents_per_rcu: a.microcents_per_rcu,
                microcents_per_wcu: a.microcents_per_wcu,
                microcents_per_mb_db_month: a.microcents_per_mb_db_month,
            },
            Self::Starter => crate::TierQuotas {
                max_fuel_per_request: 10_000_000,
                max_timeout_ms: 2_000,
                max_memory_bytes: 32 * 1024 * 1024,
                max_queue_depth: 48,
                max_concurrent_workers: 12,
                db_max_storage_bytes: 512 * MIB,
                included_db_storage_bytes: a.included_db_storage_bytes,
                db_max_rcu_per_sec: 10.0,
                db_max_wcu_per_sec: 5.0,
                included_egress_bytes: a.included_egress_bytes_per_month,
                microcents_per_1m_fuel: a.microcents_per_1m_fuel,
                microcents_per_mib_egress: a.microcents_per_mib_egress,
                microcents_per_rcu: a.microcents_per_rcu,
                microcents_per_wcu: a.microcents_per_wcu,
                microcents_per_mb_db_month: a.microcents_per_mb_db_month,
            },
            Self::Pro => crate::TierQuotas {
                max_fuel_per_request: 50_000_000,
                max_timeout_ms: 10_000,
                max_memory_bytes: 64 * 1024 * 1024,
                max_queue_depth: 256,
                max_concurrent_workers: 64,
                db_max_storage_bytes: 20 * GIB,
                included_db_storage_bytes: a.included_db_storage_bytes,
                db_max_rcu_per_sec: 250.0,
                db_max_wcu_per_sec: 125.0,
                included_egress_bytes: a.included_egress_bytes_per_month,
                microcents_per_1m_fuel: a.microcents_per_1m_fuel,
                microcents_per_mib_egress: a.microcents_per_mib_egress,
                microcents_per_rcu: a.microcents_per_rcu,
                microcents_per_wcu: a.microcents_per_wcu,
                microcents_per_mb_db_month: a.microcents_per_mb_db_month,
            },
            Self::Scale => crate::TierQuotas {
                max_fuel_per_request: 100_000_000,
                max_timeout_ms: 15_000,
                // Capped at 64 MiB to stay within `build_pooling_engine`'s linear memory pool ceiling.
                max_memory_bytes: 64 * 1024 * 1024,
                max_queue_depth: 512,
                max_concurrent_workers: 128,
                db_max_storage_bytes: 50 * GIB,
                included_db_storage_bytes: a.included_db_storage_bytes,
                db_max_rcu_per_sec: 500.0,
                db_max_wcu_per_sec: 250.0,
                included_egress_bytes: a.included_egress_bytes_per_month,
                microcents_per_1m_fuel: a.microcents_per_1m_fuel,
                microcents_per_mib_egress: a.microcents_per_mib_egress,
                microcents_per_rcu: a.microcents_per_rcu,
                microcents_per_wcu: a.microcents_per_wcu,
                microcents_per_mb_db_month: a.microcents_per_mb_db_month,
            },
            Self::BaseLegacy => crate::TierQuotas {
                max_fuel_per_request: 50_000_000,
                max_timeout_ms: 10_000,
                max_memory_bytes: 64 * 1024 * 1024,
                max_queue_depth: 96,
                max_concurrent_workers: 24,
                db_max_storage_bytes: 4 * GIB,
                included_db_storage_bytes: a.included_db_storage_bytes,
                db_max_rcu_per_sec: 50.0,
                db_max_wcu_per_sec: 25.0,
                included_egress_bytes: a.included_egress_bytes_per_month,
                microcents_per_1m_fuel: a.microcents_per_1m_fuel,
                microcents_per_mib_egress: a.microcents_per_mib_egress,
                microcents_per_rcu: a.microcents_per_rcu,
                microcents_per_wcu: a.microcents_per_wcu,
                microcents_per_mb_db_month: a.microcents_per_mb_db_month,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotInterval {
    Trial,
    Month,
    Year,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotStatus {
    Active,
    Grace,
    Expired,
    Cancelled,
}

/// Organisation-wide fallback setting for apps that do not have an assigned active package slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppsWithoutPackagePolicy {
    /// Default: apps without an active package slot stop serving immediately.
    #[default]
    HardStop,
    /// Apps without an active package slot draw strictly per unit from prepaid credits.
    PaygCredits,
}

/// Advances `period_start_epoch_s` in 30-day increments anchored to `anchor_epoch_s`.
/// Returns `(new_period_start_epoch_s, did_reset)`.
pub fn advance_billing_period(
    anchor_epoch_s: u64,
    period_start_epoch_s: u64,
    now_s: u64,
) -> (u64, bool) {
    let base = if period_start_epoch_s > 0 {
        period_start_epoch_s
    } else if anchor_epoch_s > 0 {
        anchor_epoch_s
    } else {
        return (now_s, false);
    };
    if now_s < base.saturating_add(crate::SECONDS_PER_BILLING_MONTH) {
        return (base, false);
    }
    let elapsed = now_s.saturating_sub(base);
    let periods = elapsed / crate::SECONDS_PER_BILLING_MONTH;
    let next_start = base.saturating_add(periods.saturating_mul(crate::SECONDS_PER_BILLING_MONTH));
    (next_start, true)
}

/// Per-app prepaid or trial package slot belonging to an organisation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageSlotRecord {
    pub slot_id: String,
    pub org_id: String,
    pub tier: PackageTier,
    pub interval: SlotInterval,
    #[serde(default)]
    pub stripe_subscription_id: Option<String>,
    #[serde(default)]
    pub stripe_item_id: Option<String>,
    pub started_at_epoch_s: u64,
    /// For paid slots: paid-through timestamp; for trial slots: expiry timestamp (`started + 40d`).
    pub paid_through_epoch_s: u64,
    /// End of 7-day grace window (`paid_through + 7d`).
    pub grace_until_epoch_s: u64,
    pub status: SlotStatus,
    #[serde(default)]
    pub assigned_tenant_id: Option<String>,
    #[serde(default)]
    pub period_start_epoch_s: u64,
    #[serde(default)]
    pub period_fuel_consumed: u64,
    #[serde(default)]
    pub period_egress_bytes: u64,
    #[serde(default)]
    pub scheduled_downgrade_tier: Option<PackageTier>,
    #[serde(default)]
    pub cancel_at_period_end: bool,
}

impl PackageSlotRecord {
    pub fn new_trial(org_id: &str, slot_id: String, signup_ts: u64, cfg: &TrialConfig) -> Self {
        let expires_at = signup_ts.saturating_add(cfg.duration_secs());
        let grace_until = expires_at.saturating_add(cfg.grace_secs());
        Self {
            slot_id,
            org_id: org_id.to_string(),
            tier: PackageTier::TrialStarter,
            interval: SlotInterval::Trial,
            stripe_subscription_id: None,
            stripe_item_id: None,
            started_at_epoch_s: signup_ts,
            paid_through_epoch_s: expires_at,
            grace_until_epoch_s: grace_until,
            status: SlotStatus::Active,
            assigned_tenant_id: None,
            period_start_epoch_s: signup_ts,
            period_fuel_consumed: 0,
            period_egress_bytes: 0,
            scheduled_downgrade_tier: None,
            cancel_at_period_end: false,
        }
    }

    pub fn new_paid(
        org_id: &str,
        slot_id: String,
        tier: PackageTier,
        interval: SlotInterval,
        stripe_subscription_id: Option<String>,
        stripe_item_id: Option<String>,
        started_at_epoch_s: u64,
        paid_through_epoch_s: u64,
        grace_days: u64,
    ) -> Self {
        let grace_until = paid_through_epoch_s.saturating_add(grace_days.saturating_mul(SECONDS_PER_DAY));
        Self {
            slot_id,
            org_id: org_id.to_string(),
            tier,
            interval,
            stripe_subscription_id,
            stripe_item_id,
            started_at_epoch_s,
            paid_through_epoch_s,
            grace_until_epoch_s: grace_until,
            status: SlotStatus::Active,
            assigned_tenant_id: None,
            period_start_epoch_s: started_at_epoch_s,
            period_fuel_consumed: 0,
            period_egress_bytes: 0,
            scheduled_downgrade_tier: None,
            cancel_at_period_end: false,
        }
    }

    /// Computes live status at `now_s` (enforcing exact request-path expiry without waiting for a sweeper).
    pub fn effective_status(&self, now_s: u64) -> SlotStatus {
        if matches!(self.status, SlotStatus::Cancelled | SlotStatus::Expired) {
            return self.status;
        }
        if self.paid_through_epoch_s > 0 {
            if now_s < self.paid_through_epoch_s {
                if self.status == SlotStatus::Grace {
                    return SlotStatus::Grace;
                }
                return SlotStatus::Active;
            }
            if now_s < self.grace_until_epoch_s {
                return SlotStatus::Grace;
            }
            return SlotStatus::Expired;
        }
        self.status
    }

    pub fn is_usable_for_traffic(&self, now_s: u64) -> bool {
        self.effective_status(now_s) == SlotStatus::Active
    }

    /// Advances the slot's 30-day allowance period anchored to `started_at_epoch_s`.
    pub fn maybe_reset_period(&mut self, now_s: u64) -> bool {
        let (next_start, reset) =
            advance_billing_period(self.started_at_epoch_s, self.period_start_epoch_s, now_s);
        self.period_start_epoch_s = next_start;
        if reset {
            self.period_fuel_consumed = 0;
            self.period_egress_bytes = 0;
        }
        reset
    }

    /// Returns the next monthly allowance reset timestamp, or `None` if this is a trial slot
    /// that ends on or before the next reset.
    pub fn next_period_reset_epoch_s(&self, now_s: u64) -> Option<u64> {
        let (cur_start, _) =
            advance_billing_period(self.started_at_epoch_s, self.period_start_epoch_s, now_s);
        let next_reset = cur_start.saturating_add(crate::SECONDS_PER_BILLING_MONTH);
        if self.tier == PackageTier::TrialStarter
            && self.paid_through_epoch_s > 0
            && next_reset >= self.paid_through_epoch_s
        {
            return None;
        }
        if self.cancel_at_period_end
            && self.paid_through_epoch_s > 0
            && next_reset >= self.paid_through_epoch_s
        {
            return None;
        }
        Some(next_reset)
    }

    pub fn allowance(&self) -> PackageAllowance {
        self.tier.allowance()
    }
}

/// Privacy-conscious anti-duplicate-trial record storing ONLY salted SHA-256 hashes (zero raw PII).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrialClaimRecord {
    pub claim_hash: String,
    pub kind: String, // "cred" | "user" | "org"
    pub claimed_at_epoch_s: u64,
}

/// Computes a salted SHA-256 identifier hash for duplicate-trial & IP rate-limit tracking.
pub fn hash_trial_identifier(salt: &str, kind: &str, value: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"solid-hosted:trial-claim:v1:");
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(kind.as_bytes());
    h.update(b":");
    h.update(value.trim().to_ascii_lowercase().as_bytes());
    hex::encode(h.finalize())
}

/// Structured audit event for billing, package slot, fallback, and trial lifecycle mutations.
/// NEVER includes secret values, private keys, or raw bearer tokens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgAuditEvent {
    pub event_id: String,
    pub timestamp_epoch_s: u64,
    pub org_id: String,
    #[serde(default)]
    pub actor_user_id: Option<String>,
    #[serde(default)]
    pub actor_username: Option<String>,
    pub action: String,
    pub details: serde_json::Value,
}

/// Machine-readable diagnostic codes returned to authenticated owners via Console API & MCP
/// (NEVER disclosed to public visitors on 503 pages).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppDiagnosticCode {
    TrialEnded,
    NoActivePlan,
    PaygCapacityExhausted,
    FuelLimitReached,
    EgressLimitReached,
    DbThroughputLimitReached,
    DbStorageLimitReached,
}

impl AppDiagnosticCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrialEnded => "trial_ended",
            Self::NoActivePlan => "no_active_plan",
            Self::PaygCapacityExhausted => "payg_capacity_exhausted",
            Self::FuelLimitReached => "fuel_limit_reached",
            Self::EgressLimitReached => "egress_limit_reached",
            Self::DbThroughputLimitReached => "db_throughput_limit_reached",
            Self::DbStorageLimitReached => "db_storage_limit_reached",
        }
    }

    pub fn owner_http_status(self) -> u16 {
        match self {
            Self::DbThroughputLimitReached => 429,
            _ => 402,
        }
    }
}

/// Detailed owner-facing diagnostic payload returned on authenticated API & MCP responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUnavailabilityDiagnostic {
    pub code: AppDiagnosticCode,
    pub http_status: u16,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at_epoch_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grace_until_epoch_s: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_reset_epoch_s: Option<u64>,
    pub usage: serde_json::Value,
    pub limits: serde_json::Value,
    pub available_actions: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingMode {
    BaseApps,
    Payg,
}

impl Default for BillingMode {
    fn default() -> Self {
        Self::Payg
    }
}

/// Varying levels of RBAC access control per user within an Organisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgRole {
    /// Read-only access to apps, status, masked env keys, and debug telemetry.
    Viewer,
    /// Deploy `.solid` bundles, manage app env vars, attach `solid-storage` mounts, add custom domains, debug.
    Developer,
    /// Everything Developer can do + manage org env vars + invite/reset/enable/disable Developers & Viewers.
    Manager,
    /// Full Organisation control including Stripe billing & managing Managers.
    Owner,
}

impl OrgRole {
    pub fn can_manage_users(self) -> bool {
        matches!(self, Self::Owner | Self::Manager)
    }
    pub fn can_manage_target_role(self, target: OrgRole) -> bool {
        match self {
            Self::Owner => true,
            Self::Manager => matches!(target, Self::Developer | Self::Viewer),
            _ => false,
        }
    }
    pub fn can_manage_org_env(self) -> bool {
        matches!(self, Self::Owner | Self::Manager)
    }
    pub fn can_deploy_and_edit_apps(self) -> bool {
        matches!(self, Self::Owner | Self::Manager | Self::Developer)
    }
    pub fn can_manage_billing(self) -> bool {
        matches!(self, Self::Owner | Self::Manager)
    }
}

/// Environment variable entry supporting both readable public vars and write-only secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvVarEntry {
    pub value: String,
    #[serde(default)]
    pub secret: bool,
    /// Explicit encryption state flag (`Some(false)` = plaintext, `Some(true)` = AES-256-GCM envelope).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_sealed: Option<bool>,
}

impl Drop for EnvVarEntry {
    fn drop(&mut self) {
        if self.secret {
            use zeroize::Zeroize;
            self.value.zeroize();
        }
    }
}

/// Safe API view of an environment variable: `value` is `Some(...)` for public vars and
/// ALWAYS `None` for secret vars (write-only; never readable once set).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvVarView {
    pub key: String,
    pub value: Option<String>,
    pub secret: bool,
}

impl EnvVarEntry {
    pub fn view(&self, key: &str) -> EnvVarView {
        EnvVarView {
            key: key.to_string(),
            value: if self.secret {
                None
            } else {
                Some(self.value.clone())
            },
            secret: self.secret,
        }
    }
}

pub fn render_env_views(map: &BTreeMap<String, EnvVarEntry>) -> Vec<EnvVarView> {
    map.iter().map(|(k, v)| v.view(k)).collect()
}

/// Organisation account record (owns apps, package slots, billing/credits, fallback setting, and org env vars).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccountRecord {
    pub account_id: String,
    /// Organisation display name (set by creator).
    pub handle: String,
    #[serde(default)]
    pub billing_mode: BillingMode,
    /// Legacy count of active paid Base Package app slots (`$10/yr` per app) kept synchronised
    /// for existing BaseLegacy accounts & backwards-compatible metrics.
    #[serde(default)]
    pub paid_app_slots: u32,
    /// Organisation-wide prepaid credit balance in microcents (`$1.00 = 100_000_000`) for
    /// paid-package overages and PAYG fallback (NEVER auto-consumed by trial slots).
    #[serde(default)]
    pub prepaid_microcents: u64,
    /// Tenant IDs (apps) owned by this organisation.
    #[serde(default)]
    pub owned_tenants: Vec<String>,
    /// Organisation-level environment variables inherited by all apps in this org (overridable per app).
    #[serde(default)]
    pub env_vars: BTreeMap<String, EnvVarEntry>,
    #[serde(default)]
    pub stripe_customer_id: Option<String>,
    #[serde(default)]
    pub created_at_epoch_s: u64,
    /// Inventory of per-app package slots (`TrialStarter`, `Starter`, `Pro`, `Scale`, `BaseLegacy`).
    #[serde(default)]
    pub package_slots: Vec<PackageSlotRecord>,
    /// Org fallback policy for apps without an assigned active package slot (`HardStop` by default).
    #[serde(default)]
    pub apps_without_package: AppsWithoutPackagePolicy,
    /// True once this organisation has been granted its one-time 40-day Starter trial.
    #[serde(default)]
    pub trial_granted: bool,
    /// Sign-up timestamp anchoring the 40-day trial (0 for pre-launch legacy accounts).
    #[serde(default)]
    pub signup_at_epoch_s: u64,
    /// Bounded recent audit trail for slot/billing/fallback/expiry mutations (zero secret values).
    #[serde(default)]
    pub audit_log: Vec<OrgAuditEvent>,
    /// Legacy single organisation-wide HTTPS webhook (merged automatically with `health_webhooks`).
    #[serde(default)]
    pub health_webhook: Option<crate::HealthWebhookConfig>,
    /// Multi-provider organisation-wide HTTPS webhooks receiving health alerts, deployment
    /// activations, daily unconfigured/failing health digests, and app lifecycle events.
    #[serde(default)]
    pub health_webhooks: Vec<crate::HealthWebhookConfig>,
    /// Epoch seconds when the last daily organisation health reminder (`org.health.daily_digest`)
    /// was dispatched (used with atomic CAS across replicas to guarantee at most one per 24h).
    #[serde(default)]
    pub last_health_digest_epoch_s: u64,
}

impl AccountRecord {
    /// Returns all configured organisation-wide webhooks (merging any legacy single `health_webhook`).
    pub fn all_health_webhooks(&self) -> Vec<crate::HealthWebhookConfig> {
        crate::merge_health_webhooks(&self.health_webhook, &self.health_webhooks)
    }

    /// Returns redacted public views of all configured organisation-wide webhooks.
    pub fn health_webhook_views(&self) -> Vec<crate::HealthWebhookPublicView> {
        self.all_health_webhooks()
            .iter()
            .map(crate::HealthWebhookConfig::public_view)
            .collect()
    }

    /// Adds or updates a provider webhook on this organisation.
    pub fn upsert_health_webhook(
        &mut self,
        cfg: crate::HealthWebhookConfig,
    ) -> Result<crate::HealthWebhookConfig, String> {
        crate::upsert_health_webhook_in_list(
            &mut self.health_webhook,
            &mut self.health_webhooks,
            cfg,
        )
    }

    /// Removes one matching webhook (by `webhook_id`, `url`, or `name`) or clears all when `None`.
    pub fn remove_health_webhook(
        &mut self,
        selector: Option<&str>,
    ) -> Vec<crate::HealthWebhookConfig> {
        crate::remove_health_webhook_from_list(
            &mut self.health_webhook,
            &mut self.health_webhooks,
            selector,
        )
    }

    pub fn record_audit(
        &mut self,
        actor_user_id: Option<String>,
        actor_username: Option<String>,
        action: impl Into<String>,
        details: serde_json::Value,
        now_s: u64,
    ) -> OrgAuditEvent {
        let mut rnd = [0u8; 8];
        let _ = getrandom::getrandom(&mut rnd);
        let ev = OrgAuditEvent {
            event_id: format!("aud_{}", hex::encode(rnd)),
            timestamp_epoch_s: now_s,
            org_id: self.account_id.clone(),
            actor_user_id,
            actor_username,
            action: action.into(),
            details,
        };
        self.audit_log.push(ev.clone());
        if self.audit_log.len() > MAX_ACCOUNT_AUDIT_EVENTS {
            let drain_n = self.audit_log.len() - MAX_ACCOUNT_AUDIT_EVENTS;
            self.audit_log.drain(0..drain_n);
        }
        ev
    }

    /// Returns whether apps without an assigned active package slot may fall back to prepaid PAYG credits.
    pub fn allows_payg_fallback(&self) -> bool {
        match self.apps_without_package {
            AppsWithoutPackagePolicy::PaygCredits => true,
            AppsWithoutPackagePolicy::HardStop => {
                // Preserve backwards compatibility for existing pre-launch accounts without package_slots.
                !self.trial_granted
                    && self.signup_at_epoch_s == 0
                    && self.package_slots.is_empty()
                    && self.prepaid_microcents > 0
            }
        }
    }

    /// Returns the slot currently assigned to `tenant_id`, if any.
    pub fn slot_for_tenant(&self, tenant_id: &str) -> Option<&PackageSlotRecord> {
        self.package_slots
            .iter()
            .find(|s| s.assigned_tenant_id.as_deref() == Some(tenant_id))
    }

    pub fn slot_for_tenant_mut(&mut self, tenant_id: &str) -> Option<&mut PackageSlotRecord> {
        self.package_slots
            .iter_mut()
            .find(|s| s.assigned_tenant_id.as_deref() == Some(tenant_id))
    }

    pub fn slot_by_id(&self, slot_id: &str) -> Option<&PackageSlotRecord> {
        self.package_slots.iter().find(|s| s.slot_id == slot_id)
    }

    pub fn slot_by_id_mut(&mut self, slot_id: &str) -> Option<&mut PackageSlotRecord> {
        self.package_slots.iter_mut().find(|s| s.slot_id == slot_id)
    }

    /// Returns this org's `TrialStarter` slot, if one was ever created.
    pub fn trial_slot(&self) -> Option<&PackageSlotRecord> {
        self.package_slots
            .iter()
            .find(|s| s.tier == PackageTier::TrialStarter)
    }

    /// True if this org currently has an active (non-expired, non-grace) `TrialStarter` slot.
    pub fn has_active_trial(&self, now_s: u64) -> bool {
        self.trial_slot()
            .map(|s| s.is_usable_for_traffic(now_s))
            .unwrap_or(false)
    }

    /// True if this org has at least one active paid package slot (Starter, Pro, Scale, or BaseLegacy).
    pub fn has_active_paid_slot(&self, now_s: u64) -> bool {
        let modeled = self
            .package_slots
            .iter()
            .any(|s| s.tier.is_paid() && s.is_usable_for_traffic(now_s));
        modeled || (self.package_slots.is_empty() && self.paid_app_slots > 0)
    }

    /// Number of active paid slots represented in `package_slots`.
    pub fn active_modeled_paid_slots(&self, now_s: u64) -> u32 {
        self.package_slots
            .iter()
            .filter(|s| s.tier.is_paid() && s.is_usable_for_traffic(now_s))
            .count() as u32
    }

    /// Legacy Base slots present only via `paid_app_slots` (pre-launch accounts / legacy fixtures).
    pub fn unmodeled_legacy_base_slots(&self, now_s: u64) -> u32 {
        self.paid_app_slots
            .saturating_sub(self.active_modeled_paid_slots(now_s))
    }

    /// Number of apps in `owned_tenants` not assigned to any explicit `PackageSlotRecord`.
    pub fn unassigned_owned_tenant_count(&self) -> u32 {
        let assigned: HashSet<&str> = self
            .package_slots
            .iter()
            .filter_map(|s| s.assigned_tenant_id.as_deref())
            .collect();
        self.owned_tenants
            .iter()
            .filter(|tid| !assigned.contains(tid.as_str()))
            .count() as u32
    }

    /// True if `tenant_id` is implicitly covered by a pre-launch unmodeled `BaseLegacy` slot.
    pub fn is_tenant_covered_by_legacy_base(&self, tenant_id: &str, now_s: u64) -> bool {
        if self.slot_for_tenant(tenant_id).is_some() {
            return false;
        }
        let legacy_slots = self.unmodeled_legacy_base_slots(now_s) as usize;
        if legacy_slots == 0 {
            return false;
        }
        let assigned: HashSet<&str> = self
            .package_slots
            .iter()
            .filter_map(|s| s.assigned_tenant_id.as_deref())
            .collect();
        let mut idx = 0usize;
        for tid in &self.owned_tenants {
            if assigned.contains(tid.as_str()) {
                continue;
            }
            if tid == tenant_id {
                return idx < legacy_slots;
            }
            idx += 1;
        }
        false
    }

    /// Total free active slot capacity available for creating new apps right now (modeled + legacy).
    pub fn available_free_slots(&self, now_s: u64) -> u32 {
        let free_modeled = self
            .package_slots
            .iter()
            .filter(|s| s.assigned_tenant_id.is_none() && s.is_usable_for_traffic(now_s))
            .count() as u32;
        let free_legacy = self
            .unmodeled_legacy_base_slots(now_s)
            .saturating_sub(self.unassigned_owned_tenant_count());
        free_modeled.saturating_add(free_legacy)
    }

    /// Finds the best unassigned active slot to auto-assign to a newly created app
    /// (prefers paid slots over trial slot unless `preferred_tier` is specified).
    pub fn find_unassigned_active_slot_id(
        &self,
        now_s: u64,
        preferred_tier: Option<PackageTier>,
    ) -> Option<String> {
        if let Some(pref) = preferred_tier {
            return self
                .package_slots
                .iter()
                .find(|s| {
                    s.tier == pref
                        && s.assigned_tenant_id.is_none()
                        && s.is_usable_for_traffic(now_s)
                })
                .map(|s| s.slot_id.clone());
        }
        self.package_slots
            .iter()
            .find(|s| {
                s.tier.is_paid()
                    && s.assigned_tenant_id.is_none()
                    && s.is_usable_for_traffic(now_s)
            })
            .or_else(|| {
                self.package_slots.iter().find(|s| {
                    s.assigned_tenant_id.is_none() && s.is_usable_for_traffic(now_s)
                })
            })
            .map(|s| s.slot_id.clone())
    }

    /// Checks whether this org can create `additional_apps` new apps at `now_s`.
    pub fn can_create_additional_apps_at(
        &self,
        additional_apps: u32,
        now_s: u64,
    ) -> Result<(), String> {
        if additional_apps == 0 {
            return Ok(());
        }
        let free_slots = self.available_free_slots(now_s);
        if additional_apps <= free_slots {
            return Ok(());
        }
        if self.allows_payg_fallback() && self.prepaid_microcents >= MICROCENTS_PER_USD {
            return Ok(());
        }
        if let Some(trial) = self.trial_slot() {
            match trial.effective_status(now_s) {
                SlotStatus::Grace | SlotStatus::Expired => {
                    return Err(format!(
                        "payment required: organisation '{}' trial period has ended. Purchase a Starter, Pro or Scale package slot or enable Pay-As-You-Go fallback with prepaid credits.",
                        self.handle
                    ));
                }
                SlotStatus::Active => {
                    return Err(format!(
                        "payment required: organisation '{}' has {free_slots} available package slot(s) and needs {additional_apps} to create this deployment. Your 40-day Starter trial includes 1 app slot; purchase Starter ($10/year), Pro ($30/year) or Scale ($100/year) slots to add more apps.",
                        self.handle
                    ));
                }
                SlotStatus::Cancelled => {}
            }
        }
        Err(format!(
            "payment required: organisation '{}' has {free_slots} available package slot(s) and ${:.2} prepaid credits (fallback: {:?}). Purchase Starter, Pro or Scale package slots or enable Pay-As-You-Go fallback with prepaid credits.",
            self.handle,
            self.prepaid_usd(),
            self.apps_without_package
        ))
    }

    pub fn can_create_app_at(&self, now_s: u64) -> Result<(), String> {
        self.can_create_additional_apps_at(1, now_s)
    }

    pub fn can_create_app(&self) -> Result<(), String> {
        self.can_create_app_at(now_epoch_s())
    }

    /// Synchronises legacy `paid_app_slots` with active modeled paid slots whenever `package_slots`
    /// contains paid entries.
    pub fn sync_paid_app_slots_counter(&mut self, now_s: u64) {
        let has_any_paid_slot = self.package_slots.iter().any(|s| s.tier.is_paid());
        if has_any_paid_slot {
            self.paid_app_slots = self.active_modeled_paid_slots(now_s);
        }
    }

    /// Assigns `slot_id` (same-org only) to `tenant_id`, optionally swapping with `swap_with_tenant_id`.
    /// Enforces atomically: at most 1 app per slot, at most 1 slot per app, never resets slot usage or expiry.
    /// Returns `(assigned_slot, swapped_other_app_new_slot_id)`.
    pub fn assign_slot_to_tenant(
        &mut self,
        slot_id: &str,
        tenant_id: &str,
        swap_with_tenant_id: Option<&str>,
        now_s: u64,
    ) -> Result<(PackageSlotRecord, Option<(String, Option<String>)>), String> {
        if !self.owned_tenants.iter().any(|t| t == tenant_id) {
            return Err(format!(
                "forbidden: app '{tenant_id}' does not belong to organisation '{}'",
                self.account_id
            ));
        }
        let target_idx = self
            .package_slots
            .iter()
            .position(|s| s.slot_id == slot_id)
            .ok_or_else(|| format!("package slot '{slot_id}' not found in your organisation"))?;

        if self.package_slots[target_idx].org_id != self.account_id {
            return Err("forbidden: cannot assign a package slot from another organisation".into());
        }
        if !self.package_slots[target_idx].is_usable_for_traffic(now_s) {
            return Err(format!(
                "package slot '{slot_id}' is not active (status: {:?})",
                self.package_slots[target_idx].effective_status(now_s)
            ));
        }

        // If already assigned to this exact tenant, idempotent no-op.
        if self.package_slots[target_idx].assigned_tenant_id.as_deref() == Some(tenant_id) {
            return Ok((self.package_slots[target_idx].clone(), None));
        }

        let current_holder = self.package_slots[target_idx].assigned_tenant_id.clone();
        let prev_slot_idx = self
            .package_slots
            .iter()
            .position(|s| s.assigned_tenant_id.as_deref() == Some(tenant_id));

        let mut swapped_other: Option<(String, Option<String>)> = None;

        if let Some(other_tid) = current_holder {
            if let Some(requested_swap) = swap_with_tenant_id {
                if requested_swap != other_tid {
                    return Err(format!(
                        "conflict: package slot '{slot_id}' is currently assigned to '{other_tid}', not '{requested_swap}'"
                    ));
                }
            } else {
                return Err(format!(
                    "conflict: package slot '{slot_id}' is already assigned to app '{other_tid}'. Unassign it first or specify swap_with_app_id to swap."
                ));
            }
            if !self.owned_tenants.iter().any(|t| t == &other_tid) {
                return Err("forbidden: cannot swap with an app outside your organisation".into());
            }
            // Move `other_tid` onto `tenant_id`'s old slot (if any), preserving both slots' usage & expiry.
            if let Some(old_idx) = prev_slot_idx {
                let old_slot_id = self.package_slots[old_idx].slot_id.clone();
                self.package_slots[old_idx].assigned_tenant_id = Some(other_tid.clone());
                swapped_other = Some((other_tid, Some(old_slot_id)));
            } else {
                swapped_other = Some((other_tid, None));
            }
        } else if let Some(old_idx) = prev_slot_idx {
            // Release `tenant_id`'s previous slot without resetting usage or expiry!
            self.package_slots[old_idx].assigned_tenant_id = None;
        }

        self.package_slots[target_idx].assigned_tenant_id = Some(tenant_id.to_string());
        Ok((self.package_slots[target_idx].clone(), swapped_other))
    }

    /// Unassigns any slot currently bound to `tenant_id` without resetting slot usage or expiry.
    pub fn unassign_tenant_slot(&mut self, tenant_id: &str) -> Option<PackageSlotRecord> {
        let slot = self
            .package_slots
            .iter_mut()
            .find(|s| s.assigned_tenant_id.as_deref() == Some(tenant_id))?;
        slot.assigned_tenant_id = None;
        Some(slot.clone())
    }

    pub fn prepaid_usd(&self) -> f64 {
        self.prepaid_microcents as f64 / MICROCENTS_PER_USD as f64
    }
}

/// User belonging to an Organisation. `username` is unique within the org (need NOT be unique across orgs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgUser {
    pub user_id: String,
    pub org_id: String,
    pub username: String,
    pub role: OrgRole,
    pub enabled: bool,
    pub created_at_epoch_s: u64,
    /// Monotonic authentication epoch bumped on passkey reset or revocation (`SOLID-005`).
    #[serde(default = "default_auth_epoch")]
    pub auth_epoch: u64,
}

/// One-time secure Passkey invite/reset link issued by an Owner or Manager.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyInvite {
    /// Random secret token embedded in `https://solid.grexie.com/console.html?invite=<token>`.
    pub token: String,
    pub org_id: String,
    pub user_id: String,
    pub username: String,
    pub role: OrgRole,
    pub expires_at_epoch_s: u64,
    pub consumed: bool,
}

/// Stored WebAuthn Passkey public key credential (bound to a specific `OrgUser`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub credential_id: String,
    pub account_id: String, // org_id
    #[serde(default)]
    pub user_id: String,
    pub alg: i32,
    pub public_key_hex: String,
    pub sign_count: u32,
    pub label: String,
    pub created_at_epoch_s: u64,
}

/// Active Passkey session mapped to both `org_id` and `user_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub token_sha256: String,
    pub org_id: String,
    pub user_id: String,
    #[serde(default = "default_auth_epoch")]
    pub auth_epoch: u64,
    #[serde(default)]
    pub expires_at_epoch_s: u64,
}

/// Scoped bearer token minted by a Passkey-authenticated user for AI agents calling `/mcp` or REST APIs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpTokenRecord {
    pub token_id: String,
    pub token_sha256: String,
    pub account_id: String, // org_id
    #[serde(default)]
    pub user_id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_at_epoch_s: u64,
    pub revoked: bool,
    #[serde(default = "default_auth_epoch")]
    pub auth_epoch: u64,
    #[serde(default)]
    pub expires_at_epoch_s: u64,
    /// Last authenticated use timestamp (Unix seconds); defaults to `created_at_epoch_s` when `None`.
    #[serde(default)]
    pub last_used_at: Option<i64>,
    /// True when minted during one-click Passkey trial sign-up (restricted scopes, single app, expires with trial).
    #[serde(default)]
    pub trial_scoped: bool,
    /// Display name of the connected AI client/agent (e.g. "Claude", "Cursor", "Antigravity").
    #[serde(default)]
    pub client_name: Option<String>,
    /// OAuth `client_id` or fallback session binding this token.
    #[serde(default)]
    pub bound_client_id: Option<String>,
    /// Single trial app ID auto-bound when the first app is created under a `trial_scoped` token.
    #[serde(default)]
    pub bound_app_id: Option<String>,
}

impl McpTokenRecord {
    /// Effective last-used timestamp (Unix seconds), defaulting to `created_at_epoch_s` if never used.
    pub fn effective_last_used_at(&self) -> i64 {
        self.last_used_at.unwrap_or(self.created_at_epoch_s as i64)
    }

    /// Timestamp when this connection will expire due to 3 months (90 days) of inactivity,
    /// capped by any shorter hard expiry (`expires_at_epoch_s`, e.g. a 40-day trial).
    pub fn inactive_expires_at(&self) -> i64 {
        let inactivity_deadline = self
            .effective_last_used_at()
            .saturating_add(INACTIVE_CONNECTION_TTL_SECS);
        if self.expires_at_epoch_s > 0 {
            inactivity_deadline.min(self.expires_at_epoch_s as i64)
        } else {
            inactivity_deadline
        }
    }

    /// Returns `true` when `now_s - last_used_at.unwrap_or(created_at) >= 90 days`.
    pub fn is_inactive_expired(&self, now_s: u64) -> bool {
        (now_s as i64).saturating_sub(self.effective_last_used_at()) >= INACTIVE_CONNECTION_TTL_SECS
    }

    /// Returns `true` iff this token is strictly scoped to `["webhooks:write"]` (ephemeral webhook token).
    pub fn is_webhook_only(&self) -> bool {
        !self.scopes.is_empty() && self.scopes.iter().all(|s| s == "webhooks:write")
    }
}

/// Detailed result of validating an MCP / API bearer token against `AccountStore`.
#[derive(Debug, Clone)]
pub enum McpAuthOutcome {
    Valid {
        ctx: AuthContext,
        /// True when `last_used_at` was freshly recorded or > `INACTIVE_TOUCH_THROTTLE_SECS` elapsed,
        /// signalling that the caller should persist the updated record and refreshed TTL to DynamoDB.
        should_persist_touch: bool,
        updated_token: McpTokenRecord,
    },
    /// Rejected and removed from memory because the connection had been inactive for >= 90 days.
    InactiveExpired {
        removed_token: McpTokenRecord,
    },
    Invalid,
}

/// Authenticated caller context resolved from either a Passkey session cookie or a user MCP token.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub org: AccountRecord,
    pub user: OrgUser,
    /// `None` for interactive browser Passkey sessions (full user role access);
    /// `Some(scopes)` for Bearer MCP / OAuth tokens (`SOLID-005`).
    pub scopes: Option<Vec<String>>,
    /// Present when authenticated via an MCP/OAuth bearer token.
    pub token_id: Option<String>,
    pub token_sha256: Option<String>,
    pub trial_scoped: bool,
    pub bound_client_id: Option<String>,
    pub bound_app_id: Option<String>,
}

impl AuthContext {
    pub fn from_session(org: AccountRecord, user: OrgUser) -> Self {
        Self {
            org,
            user,
            scopes: None,
            token_id: None,
            token_sha256: None,
            trial_scoped: false,
            bound_client_id: None,
            bound_app_id: None,
        }
    }

    pub fn has_scope(&self, required: &str) -> bool {
        match &self.scopes {
            None => true,
            Some(list) => list
                .iter()
                .any(|s| s == "*" || s == "full" || s == "mcp:full" || s == required),
        }
    }

    /// Enforces single-app isolation for `trial_scoped` MCP tokens.
    pub fn can_access_app(&self, app_id: &str) -> Result<(), String> {
        if !self.trial_scoped {
            return Ok(());
        }
        if let Some(bound) = &self.bound_app_id {
            if bound != app_id {
                return Err(format!(
                    "forbidden: this trial-scoped agent credential is bound to app '{bound}' and cannot access '{app_id}'"
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageCatalogEntry {
    pub tier: PackageTier,
    pub name: String,
    pub price_annual_usd: f64,
    pub price_monthly_usd: f64,
    pub included_fuel_per_month: u64,
    pub included_db_mb: u64,
    pub included_egress_mib_per_month: u64,
    pub max_custom_domains: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrialCatalogInfo {
    pub enabled: bool,
    pub tier: PackageTier,
    pub duration_days: u64,
    pub grace_days: u64,
    pub require_card: bool,
    pub included_fuel_per_month: u64,
    pub included_db_mb: u64,
    pub included_egress_mib_per_month: u64,
    pub max_custom_domains: u32,
    pub monthly_reset_day: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingCatalog {
    pub zero_free_tier: bool,
    pub currency: String,
    pub stripe_configured: bool,
    pub annual_min_slots: u32,
    pub monthly_min_usd_combined: f64,
    pub monthly_min_slots_combined: u32,
    pub trial: TrialCatalogInfo,
    pub packages: Vec<PackageCatalogEntry>,
    pub base_package_discontinued: bool,
    pub base_package: BasePackagePricing,
    pub overage_credit_packs_usd: Vec<u64>,
    pub payg: PaygPricing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasePackagePricing {
    pub price_per_app_annual_usd: f64,
    pub price_per_app_monthly_usd: f64,
    pub annual_min_apps: u32,
    pub monthly_min_apps: u32,
    pub included_fuel_per_app_month: u64,
    pub included_db_mb_per_app: u64,
    pub included_egress_gib_per_app_month: u64,
    pub included_custom_domains_per_app: u32,
    pub scales_by_app_count: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaygPricing {
    pub base_subscription_usd: f64,
    pub minimum_topup_usd: u64,
    pub credit_packs_usd: Vec<u64>,
    pub usd_per_1m_fuel: f64,
    pub usd_per_mib_egress: f64,
    pub usd_per_1k_rcu: f64,
    pub usd_per_1k_wcu: f64,
    pub usd_per_mb_db_month: f64,
    pub usd_per_custom_domain_month: f64,
}

impl PricingCatalog {
    pub fn current_with_trial(stripe_configured: bool, trial_cfg: &TrialConfig) -> Self {
        let mib = 1024 * 1024;
        let packages = [PackageTier::Starter, PackageTier::Pro, PackageTier::Scale]
            .into_iter()
            .map(|tier| {
                let a = tier.allowance();
                PackageCatalogEntry {
                    tier,
                    name: a.display_name.to_string(),
                    price_annual_usd: a.annual_usd_cents as f64 / 100.0,
                    price_monthly_usd: a.monthly_usd_cents as f64 / 100.0,
                    included_fuel_per_month: a.included_fuel_per_month,
                    included_db_mb: a.included_db_storage_bytes / mib,
                    included_egress_mib_per_month: a.included_egress_bytes_per_month / mib,
                    max_custom_domains: a.max_custom_domains,
                }
            })
            .collect();
        let ta = PackageTier::TrialStarter.allowance();
        Self {
            zero_free_tier: false,
            currency: "usd".to_string(),
            stripe_configured,
            annual_min_slots: PACKAGE_ANNUAL_MIN_SLOTS,
            monthly_min_usd_combined: PACKAGE_MONTHLY_MIN_USD_CENTS as f64 / 100.0,
            monthly_min_slots_combined: PACKAGE_MONTHLY_MIN_SLOTS,
            trial: TrialCatalogInfo {
                enabled: !trial_cfg.require_card,
                tier: PackageTier::TrialStarter,
                duration_days: trial_cfg.duration_days,
                grace_days: trial_cfg.grace_days,
                require_card: trial_cfg.require_card,
                included_fuel_per_month: ta.included_fuel_per_month,
                included_db_mb: ta.included_db_storage_bytes / mib,
                included_egress_mib_per_month: ta.included_egress_bytes_per_month / mib,
                max_custom_domains: ta.max_custom_domains,
                monthly_reset_day: 30,
            },
            packages,
            base_package_discontinued: true,
            base_package: BasePackagePricing {
                price_per_app_annual_usd: 10.0,
                price_per_app_monthly_usd: 1.0,
                annual_min_apps: 1,
                monthly_min_apps: BASE_APP_MONTHLY_MIN_APPS,
                included_fuel_per_app_month: 50_000_000,
                included_db_mb_per_app: 10,
                included_egress_gib_per_app_month: 1,
                included_custom_domains_per_app: 1,
                scales_by_app_count: true,
            },
            overage_credit_packs_usd: vec![5, 25, 100, 500, 1000, 5000],
            payg: PaygPricing {
                base_subscription_usd: 0.0,
                minimum_topup_usd: 5,
                credit_packs_usd: vec![10, 25, 50, 100, 500, 1000, 5000],
                usd_per_1m_fuel: 0.0002,
                usd_per_mib_egress: 0.015,
                usd_per_1k_rcu: 0.05,
                usd_per_1k_wcu: 0.25,
                usd_per_mb_db_month: 0.0025,
                usd_per_custom_domain_month: 0.15,
            },
        }
    }

    pub fn current(stripe_configured: bool) -> Self {
        Self::current_with_trial(stripe_configured, &TrialConfig::default())
    }
}

/// Thread-safe store of Organisations, OrgUsers, Passkey Invites, Credentials, Sessions, MCP tokens,
/// and anti-duplicate-trial claim/rate-limit records.
#[derive(Clone, Default)]
pub struct AccountStore {
    accounts: Arc<RwLock<HashMap<String, AccountRecord>>>,
    users: Arc<RwLock<HashMap<String, OrgUser>>>, // user_id -> OrgUser
    invites: Arc<RwLock<HashMap<String, PasskeyInvite>>>, // invite_token -> PasskeyInvite
    credentials: Arc<RwLock<HashMap<String, PasskeyCredential>>>,
    sessions: Arc<RwLock<HashMap<String, SessionRecord>>>, // token_sha256 -> SessionRecord
    mcp_tokens: Arc<RwLock<HashMap<String, McpTokenRecord>>>,
    processed_stripe_events: Arc<RwLock<HashMap<String, bool>>>,
    trial_claims: Arc<RwLock<HashMap<String, TrialClaimRecord>>>, // claim_hash -> record
    ip_daily_signups: Arc<RwLock<HashMap<(u64, String), usize>>>, // (day_bucket, ip_hash) -> count
}

impl AccountStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_account(&self, rec: AccountRecord) {
        self.accounts
            .write()
            .unwrap()
            .insert(rec.account_id.clone(), rec);
    }

    pub fn remove_account(&self, org_id: &str) {
        self.accounts.write().unwrap().remove(org_id);
    }

    pub fn get_account(&self, org_id: &str) -> Option<AccountRecord> {
        self.accounts.read().unwrap().get(org_id).cloned()
    }

    pub fn list_accounts(&self) -> Vec<AccountRecord> {
        self.accounts.read().unwrap().values().cloned().collect()
    }

    pub fn session_count(&self) -> usize {
        self.sessions.read().unwrap().len()
    }

    /// Counts currently active `TrialStarter` slots across all organisations (for `max_active_global`).
    pub fn count_active_trials(&self, now_s: u64) -> usize {
        self.accounts
            .read()
            .unwrap()
            .values()
            .filter(|a| a.has_active_trial(now_s))
            .count()
    }

    pub fn has_trial_claim(&self, claim_hash: &str) -> bool {
        self.trial_claims.read().unwrap().contains_key(claim_hash)
    }

    pub fn record_trial_claim(&self, rec: TrialClaimRecord) {
        self.trial_claims
            .write()
            .unwrap()
            .insert(rec.claim_hash.clone(), rec);
    }

    /// Checks whether an IP hash is under `max_per_day` for `day_bucket = now_s / 86400`.
    pub fn ip_signup_count(&self, day_bucket: u64, ip_hash: &str) -> usize {
        self.ip_daily_signups
            .read()
            .unwrap()
            .get(&(day_bucket, ip_hash.to_string()))
            .copied()
            .unwrap_or(0)
    }

    /// Atomically checks and increments the daily signup counter for `(day_bucket, ip_hash)`.
    pub fn try_consume_ip_signup(
        &self,
        day_bucket: u64,
        ip_hash: &str,
        max_per_day: usize,
    ) -> bool {
        let mut map = self.ip_daily_signups.write().unwrap();
        // Prune old days lazily.
        map.retain(|(d, _), _| *d + 1 >= day_bucket);
        let entry = map.entry((day_bucket, ip_hash.to_string())).or_insert(0);
        if *entry >= max_per_day {
            return false;
        }
        *entry += 1;
        true
    }

    /// Atomically replaces all in-memory account/auth maps from an authoritative DynamoDB snapshot
    /// (`SOLID-003`), evicting deleted `ACCOUNT#`, `USER#`, `INVITE#`, `CRED#`, `SESSION#`, and
    /// `MCPTOKEN#` records so revoked passkeys and logged-out sessions can never survive in RAM.
    pub fn reconcile_snapshot(
        &self,
        accounts: HashMap<String, AccountRecord>,
        users: HashMap<String, OrgUser>,
        invites: HashMap<String, PasskeyInvite>,
        credentials: HashMap<String, PasskeyCredential>,
        sessions: HashMap<String, SessionRecord>,
        mcp_tokens: HashMap<String, McpTokenRecord>,
    ) {
        // Fixed deterministic lock order matching `revoke_mcp_token_checked` (`mcp_tokens` before `users`).
        let mut a = self.accounts.write().unwrap();
        let mut i = self.invites.write().unwrap();
        let mut c = self.credentials.write().unwrap();
        let mut s = self.sessions.write().unwrap();
        let mut m = self.mcp_tokens.write().unwrap();
        let mut u = self.users.write().unwrap();
        *a = accounts;
        *i = invites;
        *c = credentials;
        *s = sessions;
        *m = mcp_tokens;
        *u = users;
    }

    pub fn upsert_user(&self, user: OrgUser) {
        self.users
            .write()
            .unwrap()
            .insert(user.user_id.clone(), user);
    }

    pub fn remove_user(&self, user_id: &str) {
        self.users.write().unwrap().remove(user_id);
    }

    pub fn get_user(&self, user_id: &str) -> Option<OrgUser> {
        self.users.read().unwrap().get(user_id).cloned()
    }

    pub fn list_org_users(&self, org_id: &str) -> Vec<OrgUser> {
        let mut list: Vec<_> = self
            .users
            .read()
            .unwrap()
            .values()
            .filter(|u| u.org_id == org_id)
            .cloned()
            .collect();
        list.sort_by(|a, b| a.created_at_epoch_s.cmp(&b.created_at_epoch_s));
        list
    }

    pub fn username_exists_in_org(&self, org_id: &str, username: &str) -> bool {
        let lower = username.trim().to_ascii_lowercase();
        self.users
            .read()
            .unwrap()
            .values()
            .any(|u| u.org_id == org_id && u.username.to_ascii_lowercase() == lower)
    }

    pub fn upsert_invite(&self, inv: PasskeyInvite) {
        self.invites
            .write()
            .unwrap()
            .insert(inv.token.clone(), inv);
    }

    pub fn get_invite(&self, token: &str) -> Option<PasskeyInvite> {
        self.invites.read().unwrap().get(token).cloned()
    }

    pub fn consume_invite(&self, token: &str) -> Option<PasskeyInvite> {
        let mut map = self.invites.write().unwrap();
        let inv = map.get_mut(token)?;
        if inv.consumed || now_epoch_s() > inv.expires_at_epoch_s {
            return None;
        }
        inv.consumed = true;
        Some(inv.clone())
    }

    pub fn upsert_credential(&self, cred: PasskeyCredential) {
        self.credentials
            .write()
            .unwrap()
            .insert(cred.credential_id.clone(), cred);
    }

    /// Atomically inserts a new Passkey credential ONLY if `credential_id` is not already registered.
    /// Returns `false` if another user/account already owns this `credential_id` (SOLID-012).
    pub fn insert_credential_unique(&self, cred: PasskeyCredential) -> bool {
        let mut map = self.credentials.write().unwrap();
        if map.contains_key(&cred.credential_id) {
            return false;
        }
        map.insert(cred.credential_id.clone(), cred);
        true
    }

    pub fn get_credential(&self, cred_id: &str) -> Option<PasskeyCredential> {
        self.credentials.read().unwrap().get(cred_id).cloned()
    }

    pub fn remove_credential(&self, cred_id: &str) {
        self.credentials.write().unwrap().remove(cred_id);
    }

    pub fn credentials_for_user(&self, user_id: &str) -> Vec<PasskeyCredential> {
        self.credentials
            .read()
            .unwrap()
            .values()
            .filter(|c| c.user_id == user_id)
            .cloned()
            .collect()
    }

    /// Computes all Passkey credential IDs, revoked MCP tokens, and epoch-bumped `OrgUser`
    /// WITHOUT mutating local `AccountStore` yet (`SOLID-006`: allows persisting to DynamoDB
    /// before committing in-memory state).
    pub fn prepare_revoke_all_user_auth(
        &self,
        user_id: &str,
    ) -> (Vec<String>, Vec<McpTokenRecord>, Option<OrgUser>) {
        let removed_creds: Vec<String> = self
            .credentials
            .read()
            .unwrap()
            .values()
            .filter(|c| c.user_id == user_id)
            .map(|c| c.credential_id.clone())
            .collect();
        let revoked_tokens: Vec<McpTokenRecord> = self
            .mcp_tokens
            .read()
            .unwrap()
            .values()
            .filter(|rec| rec.user_id == user_id && !rec.revoked)
            .cloned()
            .map(|mut rec| {
                rec.revoked = true;
                rec
            })
            .collect();
        let updated_user = self.users.read().unwrap().get(user_id).cloned().map(|mut u| {
            u.auth_epoch = u.auth_epoch.saturating_add(1).max(1);
            u
        });
        (removed_creds, revoked_tokens, updated_user)
    }

    /// Revokes all Passkey credentials, active sessions, and MCP tokens for a user (used on reset),
    /// and bumps `OrgUser.auth_epoch` so stale sessions/tokens are invalidated across replicas (`SOLID-005`).
    pub fn revoke_all_user_auth(
        &self,
        user_id: &str,
    ) -> (Vec<String>, Vec<McpTokenRecord>, Option<OrgUser>) {
        let removed_creds: Vec<String> = {
            let mut map = self.credentials.write().unwrap();
            let ids: Vec<String> = map
                .values()
                .filter(|c| c.user_id == user_id)
                .map(|c| c.credential_id.clone())
                .collect();
            for id in &ids {
                map.remove(id);
            }
            ids
        };
        {
            let mut smap = self.sessions.write().unwrap();
            smap.retain(|_, s| s.user_id != user_id);
        }
        let revoked_tokens: Vec<McpTokenRecord> = {
            let mut tmap = self.mcp_tokens.write().unwrap();
            let mut out = Vec::new();
            for rec in tmap.values_mut() {
                if rec.user_id == user_id && !rec.revoked {
                    rec.revoked = true;
                    out.push(rec.clone());
                }
            }
            out
        };
        let updated_user = {
            let mut umap = self.users.write().unwrap();
            if let Some(u) = umap.get_mut(user_id) {
                u.auth_epoch = u.auth_epoch.saturating_add(1).max(1);
                Some(u.clone())
            } else {
                None
            }
        };
        (removed_creds, revoked_tokens, updated_user)
    }

    pub fn insert_session(&self, rec: SessionRecord) {
        self.sessions
            .write()
            .unwrap()
            .insert(rec.token_sha256.clone(), rec);
    }

    pub fn resolve_session(&self, token_sha256: &str) -> Option<AuthContext> {
        let sess = self.sessions.read().unwrap().get(token_sha256)?.clone();
        if sess.expires_at_epoch_s == 0 || now_epoch_s() >= sess.expires_at_epoch_s {
            return None;
        }
        let org = self.get_account(&sess.org_id)?;
        let user = self.get_user(&sess.user_id)?;
        if !user.enabled || sess.auth_epoch != user.auth_epoch {
            return None;
        }
        Some(AuthContext::from_session(org, user))
    }

    pub fn remove_session(&self, token_sha256: &str) {
        self.sessions.write().unwrap().remove(token_sha256);
    }

    pub fn remove_sessions_for_user(&self, user_id: &str) {
        self.sessions.write().unwrap().retain(|_, s| s.user_id != user_id);
    }

    pub fn has_session(&self, token_sha256: &str) -> bool {
        self.sessions.read().unwrap().contains_key(token_sha256)
    }

    pub fn upsert_mcp_token(&self, rec: McpTokenRecord) {
        self.mcp_tokens
            .write()
            .unwrap()
            .insert(rec.token_sha256.clone(), rec);
    }

    pub fn get_mcp_token(&self, token_sha256: &str) -> Option<McpTokenRecord> {
        self.mcp_tokens.read().unwrap().get(token_sha256).cloned()
    }

    pub fn remove_mcp_token(&self, token_sha256: &str) {
        self.mcp_tokens.write().unwrap().remove(token_sha256);
    }

    pub fn has_mcp_token(&self, token_sha256: &str) -> bool {
        self.mcp_tokens.read().unwrap().contains_key(token_sha256)
    }

    /// Binds a `trial_scoped` MCP token to its first created app ID atomically.
    pub fn bind_mcp_token_app(&self, token_sha256: &str, app_id: &str) -> Option<McpTokenRecord> {
        let mut map = self.mcp_tokens.write().unwrap();
        let rec = map.get_mut(token_sha256)?;
        if rec.trial_scoped && rec.bound_app_id.is_none() {
            rec.bound_app_id = Some(app_id.to_string());
        }
        Some(rec.clone())
    }

    /// Validates an MCP / API bearer token at `now_s`, enforcing:
    /// 1. 3-month (90-day) inactivity termination: immediately removes the token and returns
    ///    `McpAuthOutcome::InactiveExpired` when `now_s - last_used_at.unwrap_or(created_at) >= 90 days`.
    /// 2. Shorter hard expiry (`expires_at_epoch_s`), user disable/epoch, and trial end for `trial_scoped` tokens.
    /// 3. Active use touches `last_used_at` (reporting `should_persist_touch` when throttled write is due).
    pub fn resolve_mcp_auth_checked(&self, token_sha256: &str, now_s: u64) -> McpAuthOutcome {
        let mut map = self.mcp_tokens.write().unwrap();
        let Some(rec) = map.get(token_sha256) else {
            return McpAuthOutcome::Invalid;
        };
        if rec.revoked {
            return McpAuthOutcome::Invalid;
        }
        if rec.is_inactive_expired(now_s) {
            let removed_token = map.remove(token_sha256).unwrap();
            return McpAuthOutcome::InactiveExpired { removed_token };
        }
        if rec.expires_at_epoch_s == 0 || now_s >= rec.expires_at_epoch_s {
            return McpAuthOutcome::Invalid;
        }
        let account_id = rec.account_id.clone();
        let user_id = rec.user_id.clone();
        let rec_auth_epoch = rec.auth_epoch;
        let trial_scoped = rec.trial_scoped;
        drop(map);

        let Some(org) = self.get_account(&account_id) else {
            return McpAuthOutcome::Invalid;
        };
        let Some(user) = self.get_user(&user_id) else {
            return McpAuthOutcome::Invalid;
        };
        if !user.enabled || rec_auth_epoch != user.auth_epoch {
            return McpAuthOutcome::Invalid;
        }
        // Trial-scoped credentials are automatically rejected once the trial period ends!
        if trial_scoped && !org.has_active_trial(now_s) {
            return McpAuthOutcome::Invalid;
        }

        let mut map = self.mcp_tokens.write().unwrap();
        let Some(rec) = map.get_mut(token_sha256) else {
            return McpAuthOutcome::Invalid;
        };
        if rec.revoked || rec.is_inactive_expired(now_s) {
            return McpAuthOutcome::Invalid;
        }
        let prev_used = rec.effective_last_used_at();
        let now_i64 = now_s as i64;
        let should_persist_touch = rec.last_used_at.is_none()
            || now_i64.saturating_sub(prev_used) >= INACTIVE_TOUCH_THROTTLE_SECS as i64;
        if rec.last_used_at.is_none() || now_i64 > prev_used {
            rec.last_used_at = Some(now_i64);
        }
        let updated_token = rec.clone();
        drop(map);

        McpAuthOutcome::Valid {
            ctx: AuthContext {
                org,
                user,
                scopes: Some(updated_token.scopes.clone()),
                token_id: Some(updated_token.token_id.clone()),
                token_sha256: Some(updated_token.token_sha256.clone()),
                trial_scoped: updated_token.trial_scoped,
                bound_client_id: updated_token.bound_client_id.clone(),
                bound_app_id: updated_token.bound_app_id.clone(),
            },
            should_persist_touch,
            updated_token,
        }
    }

    pub fn resolve_mcp_auth_at(&self, token_sha256: &str, now_s: u64) -> Option<AuthContext> {
        match self.resolve_mcp_auth_checked(token_sha256, now_s) {
            McpAuthOutcome::Valid { ctx, .. } => Some(ctx),
            _ => None,
        }
    }

    pub fn resolve_mcp_auth(&self, token_sha256: &str) -> Option<AuthContext> {
        self.resolve_mcp_auth_at(token_sha256, now_epoch_s())
    }

    /// Terminates and removes all in-memory MCP / API tokens inactive for >= 90 days at `now_s`.
    pub fn purge_inactive_mcp_tokens(&self, now_s: u64) -> Vec<McpTokenRecord> {
        let mut map = self.mcp_tokens.write().unwrap();
        let expired_keys: Vec<String> = map
            .iter()
            .filter(|(_, rec)| rec.is_inactive_expired(now_s))
            .map(|(k, _)| k.clone())
            .collect();
        let mut removed = Vec::with_capacity(expired_keys.len());
        for k in expired_keys {
            if let Some(rec) = map.remove(&k) {
                removed.push(rec);
            }
        }
        removed
    }

    /// Returns `true` if `client_id` still has at least one active, non-revoked, non-inactive token.
    pub fn has_active_tokens_for_client(&self, client_id: &str, now_s: u64) -> bool {
        self.mcp_tokens.read().unwrap().values().any(|t| {
            t.bound_client_id.as_deref() == Some(client_id)
                && !t.revoked
                && !t.is_inactive_expired(now_s)
                && (t.expires_at_epoch_s == 0 || now_s < t.expires_at_epoch_s)
        })
    }

    pub fn list_mcp_tokens_for_user(&self, user_id: &str) -> Vec<McpTokenRecord> {
        let now_s = now_epoch_s();
        self.mcp_tokens
            .read()
            .unwrap()
            .values()
            .filter(|t| {
                t.user_id == user_id
                    && !t.revoked
                    && !t.is_inactive_expired(now_s)
                    && (t.expires_at_epoch_s == 0 || now_s < t.expires_at_epoch_s)
            })
            .cloned()
            .collect()
    }

    pub fn list_mcp_tokens_for_org(&self, org_id: &str) -> Vec<McpTokenRecord> {
        let now_s = now_epoch_s();
        self.mcp_tokens
            .read()
            .unwrap()
            .values()
            .filter(|t| {
                t.account_id == org_id
                    && !t.revoked
                    && !t.is_inactive_expired(now_s)
                    && (t.expires_at_epoch_s == 0 || now_s < t.expires_at_epoch_s)
            })
            .cloned()
            .collect()
    }

    pub fn revoke_mcp_token(&self, org_id: &str, token_id: &str) -> Option<McpTokenRecord> {
        let mut map = self.mcp_tokens.write().unwrap();
        for rec in map.values_mut() {
            if rec.account_id == org_id && rec.token_id == token_id {
                rec.revoked = true;
                return Some(rec.clone());
            }
        }
        None
    }

    /// Read-only RBAC check returning a cloned revoked `McpTokenRecord` WITHOUT mutating
    /// local `AccountStore` (`SOLID-006`: persist to DynamoDB first, then commit locally).
    pub fn prepare_revoke_mcp_token_checked(
        &self,
        caller: &AuthContext,
        token_id: &str,
    ) -> Result<Option<McpTokenRecord>, &'static str> {
        let map = self.mcp_tokens.read().unwrap();
        let Some(rec) = map
            .values()
            .find(|t| t.account_id == caller.org.account_id && t.token_id == token_id)
        else {
            return Ok(None);
        };
        if rec.user_id != caller.user.user_id {
            if !caller.user.role.can_manage_users() {
                return Err("forbidden: you can only revoke your own MCP tokens");
            }
            let target_role = self
                .users
                .read()
                .unwrap()
                .get(&rec.user_id)
                .map(|u| u.role)
                .unwrap_or(OrgRole::Owner);
            if !caller.user.role.can_manage_target_role(target_role) {
                return Err("forbidden: insufficient role to revoke this user's MCP token");
            }
        }
        let mut revoked = rec.clone();
        revoked.revoked = true;
        Ok(Some(revoked))
    }

    /// Read-only RBAC + scope check for revoking an ephemeral webhook token (`CLOUD-009`):
    /// enforces both `prepare_revoke_mcp_token_checked` RBAC AND that the target token is
    /// strictly scoped to `["webhooks:write"]`, without mutating local `AccountStore`.
    pub fn prepare_revoke_webhook_token_checked(
        &self,
        caller: &AuthContext,
        token_id: &str,
    ) -> Result<Option<McpTokenRecord>, &'static str> {
        let Some(revoked) = self.prepare_revoke_mcp_token_checked(caller, token_id)? else {
            return Ok(None);
        };
        if !revoked.is_webhook_only() {
            return Err(
                "forbidden: webhook token revocation can only revoke ephemeral webhooks:write tokens",
            );
        }
        Ok(Some(revoked))
    }

    /// RBAC-checked MCP token revocation (SOLID-013).
    pub fn revoke_mcp_token_checked(
        &self,
        caller: &AuthContext,
        token_id: &str,
    ) -> Result<Option<McpTokenRecord>, &'static str> {
        let mut map = self.mcp_tokens.write().unwrap();
        let Some(rec) = map
            .values_mut()
            .find(|t| t.account_id == caller.org.account_id && t.token_id == token_id)
        else {
            return Ok(None);
        };
        if rec.user_id != caller.user.user_id {
            if !caller.user.role.can_manage_users() {
                return Err("forbidden: you can only revoke your own MCP tokens");
            }
            let target_role = self
                .users
                .read()
                .unwrap()
                .get(&rec.user_id)
                .map(|u| u.role)
                .unwrap_or(OrgRole::Owner);
            if !caller.user.role.can_manage_target_role(target_role) {
                return Err("forbidden: insufficient role to revoke this user's MCP token");
            }
        }
        rec.revoked = true;
        Ok(Some(rec.clone()))
    }

    pub fn set_org_env(
        &self,
        org_id: &str,
        key: String,
        entry: Option<EnvVarEntry>,
    ) -> Option<AccountRecord> {
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(org_id)?;
        match entry {
            Some(v) => {
                acc.env_vars.insert(key, v);
            }
            None => {
                acc.env_vars.remove(&key);
            }
        }
        Some(acc.clone())
    }

    /// Sets the org-wide fallback policy (`HardStop` vs `PaygCredits`) and records an audit event.
    pub fn set_org_fallback(
        &self,
        org_id: &str,
        policy: AppsWithoutPackagePolicy,
        actor_user_id: Option<String>,
        actor_username: Option<String>,
    ) -> Option<AccountRecord> {
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(org_id)?;
        let prev = acc.apps_without_package;
        acc.apps_without_package = policy;
        acc.record_audit(
            actor_user_id,
            actor_username,
            "fallback_changed",
            serde_json::json!({ "previous": prev, "current": policy }),
            now_epoch_s(),
        );
        Some(acc.clone())
    }

    /// Atomically applies a Stripe credit / legacy Base slot webhook event (in-memory).
    pub fn apply_stripe_credit(
        &self,
        event_id: &str,
        account_id: &str,
        add_app_slots: u32,
        add_microcents: u64,
        stripe_customer_id: Option<String>,
    ) -> Option<AccountRecord> {
        {
            let mut ev = self.processed_stripe_events.write().unwrap();
            if ev.contains_key(event_id) {
                return self.get_account(account_id);
            }
            ev.insert(event_id.to_string(), true);
        }
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(account_id)?;
        if add_app_slots > 0 {
            acc.paid_app_slots = acc.paid_app_slots.saturating_add(add_app_slots);
            acc.billing_mode = BillingMode::BaseApps;
        }
        if add_microcents > 0 {
            acc.prepaid_microcents = acc.prepaid_microcents.saturating_add(add_microcents);
        }
        if let Some(cid) = stripe_customer_id {
            acc.stripe_customer_id = Some(cid);
        }
        Some(acc.clone())
    }

    /// Atomically adds newly purchased Starter/Pro/Scale `PackageSlotRecord`s (idempotent by `event_id`),
    /// optionally assigning the first slot in-place to `assign_tenant_id` (releasing any TrialStarter slot
    /// without extending its 40-day expiry).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_stripe_package_slots(
        &self,
        event_id: &str,
        account_id: &str,
        new_slots: Vec<PackageSlotRecord>,
        stripe_customer_id: Option<String>,
        assign_tenant_id: Option<&str>,
        now_s: u64,
    ) -> Option<(AccountRecord, Option<String>)> {
        {
            let mut ev = self.processed_stripe_events.write().unwrap();
            if ev.contains_key(event_id) {
                return self.get_account(account_id).map(|a| (a, None));
            }
            ev.insert(event_id.to_string(), true);
        }
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(account_id)?;
        if let Some(cid) = stripe_customer_id {
            acc.stripe_customer_id = Some(cid);
        }
        let added_summary: Vec<serde_json::Value> = new_slots
            .iter()
            .map(|s| {
                serde_json::json!({
                    "slot_id": s.slot_id,
                    "tier": s.tier,
                    "interval": s.interval
                })
            })
            .collect();
        let first_slot_id = new_slots.first().map(|s| s.slot_id.clone());
        acc.package_slots.extend(new_slots);
        acc.sync_paid_app_slots_counter(now_s);
        acc.billing_mode = BillingMode::BaseApps;
        acc.record_audit(
            None,
            None,
            "slot_purchased",
            serde_json::json!({ "stripe_event_id": event_id, "slots": added_summary }),
            now_s,
        );
        let mut assigned_tid = None;
        if let (Some(tid), Some(sid)) = (assign_tenant_id, first_slot_id.as_deref()) {
            if acc.owned_tenants.iter().any(|t| t == tid) {
                if acc.assign_slot_to_tenant(sid, tid, None, now_s).is_ok() {
                    assigned_tid = Some(tid.to_string());
                    acc.record_audit(
                        None,
                        None,
                        "slot_assigned",
                        serde_json::json!({ "slot_id": sid, "app_id": tid, "source": "stripe_checkout" }),
                        now_s,
                    );
                }
            }
        }
        Some((acc.clone(), assigned_tid))
    }

    pub fn find_account_by_stripe_customer(&self, customer_id: &str) -> Option<AccountRecord> {
        self.accounts
            .read()
            .unwrap()
            .values()
            .find(|a| a.stripe_customer_id.as_deref() == Some(customer_id))
            .cloned()
    }

    pub fn revoke_stripe_slots(
        &self,
        event_id: &str,
        account_id: &str,
        slots_to_remove: Option<u32>,
    ) -> Option<AccountRecord> {
        self.revoke_stripe_slots_with_sub(event_id, account_id, slots_to_remove, None, false)
    }

    pub fn revoke_stripe_slots_with_sub(
        &self,
        event_id: &str,
        account_id: &str,
        slots_to_remove: Option<u32>,
        stripe_subscription_id: Option<&str>,
        mark_grace: bool,
    ) -> Option<AccountRecord> {
        {
            let mut ev = self.processed_stripe_events.write().unwrap();
            if ev.contains_key(event_id) {
                return self.get_account(account_id);
            }
            ev.insert(event_id.to_string(), true);
        }
        let now_s = now_epoch_s();
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(account_id)?;
        let mut matched_sub = false;
        if let Some(sub_id) = stripe_subscription_id.filter(|s| !s.is_empty()) {
            for slot in &mut acc.package_slots {
                if slot.stripe_subscription_id.as_deref() == Some(sub_id) {
                    slot.status = if mark_grace {
                        SlotStatus::Grace
                    } else {
                        SlotStatus::Cancelled
                    };
                    matched_sub = true;
                }
            }
        }
        if matched_sub {
            acc.sync_paid_app_slots_counter(now_s);
        } else {
            match slots_to_remove {
                Some(n) => {
                    acc.paid_app_slots = acc.paid_app_slots.saturating_sub(n);
                }
                None => {
                    acc.paid_app_slots = 0;
                    for slot in &mut acc.package_slots {
                        if slot.tier.is_paid() {
                            slot.status = if mark_grace {
                                SlotStatus::Grace
                            } else {
                                SlotStatus::Cancelled
                            };
                        }
                    }
                }
            }
        }
        if acc.paid_app_slots == 0 && acc.prepaid_microcents > 0 {
            acc.billing_mode = BillingMode::Payg;
        }
        Some(acc.clone())
    }

    pub fn apply_stripe_refund(
        &self,
        event_id: &str,
        account_id: &str,
        refund_microcents: u64,
    ) -> Option<AccountRecord> {
        {
            let mut ev = self.processed_stripe_events.write().unwrap();
            if ev.contains_key(event_id) {
                return self.get_account(account_id);
            }
            ev.insert(event_id.to_string(), true);
        }
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(account_id)?;
        acc.prepaid_microcents = acc.prepaid_microcents.saturating_sub(refund_microcents);
        Some(acc.clone())
    }

    /// Atomically verifies available slots (Trial / Starter / Pro / Scale / BaseLegacy) or PAYG fallback,
    /// attaches `tenant_id`, and auto-assigns an available `PackageSlotRecord` if present (`SOLID-007`).
    /// Returns `(updated_account, assigned_slot_if_any)`.
    pub fn try_attach_new_tenant_with_slot(
        &self,
        account_id: &str,
        tenant_id: &str,
        preferred_tier: Option<PackageTier>,
        now_s: u64,
    ) -> Result<(AccountRecord, Option<PackageSlotRecord>), String> {
        let mut map = self.accounts.write().unwrap();
        let acc = map
            .get_mut(account_id)
            .ok_or_else(|| "organisation not found".to_string())?;
        let mut assigned_slot = None;
        if !acc.owned_tenants.iter().any(|t| t == tenant_id) {
            acc.can_create_app_at(now_s)?;
            acc.owned_tenants.push(tenant_id.to_string());
            if let Some(sid) = acc.find_unassigned_active_slot_id(now_s, preferred_tier) {
                if let Some(slot) = acc.slot_by_id_mut(&sid) {
                    slot.assigned_tenant_id = Some(tenant_id.to_string());
                    assigned_slot = Some(slot.clone());
                }
            }
        } else {
            assigned_slot = acc.slot_for_tenant(tenant_id).cloned();
        }
        Ok((acc.clone(), assigned_slot))
    }

    pub fn try_attach_new_tenant(
        &self,
        account_id: &str,
        tenant_id: &str,
    ) -> Result<AccountRecord, String> {
        self.try_attach_new_tenant_with_slot(account_id, tenant_id, None, now_epoch_s())
            .map(|(acc, _)| acc)
    }

    pub fn attach_tenant(&self, account_id: &str, tenant_id: &str) -> Option<AccountRecord> {
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(account_id)?;
        if !acc.owned_tenants.iter().any(|t| t == tenant_id) {
            acc.owned_tenants.push(tenant_id.to_string());
        }
        Some(acc.clone())
    }

    pub fn detach_tenant(&self, account_id: &str, tenant_id: &str) -> Option<AccountRecord> {
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(account_id)?;
        acc.owned_tenants.retain(|t| t != tenant_id);
        acc.unassign_tenant_slot(tenant_id);
        Some(acc.clone())
    }

    /// Checks whether the organisation has enough available package slots or PAYG credits
    /// to provision `additional_apps` new apps atomically (used for multi-service stack deploys).
    pub fn can_create_additional_apps(&self, org_id: &str, additional_apps: u32) -> Result<(), String> {
        let Some(acc) = self.get_account(org_id) else {
            return Err("organisation not found".into());
        };
        acc.can_create_additional_apps_at(additional_apps, now_epoch_s())
    }

    /// Draws `amount_microcents` from an organisation's prepaid overage credits.
    pub fn charge_org_overage(&self, org_id: &str, amount_microcents: u64) -> Result<AccountRecord, String> {
        if amount_microcents == 0 {
            return self.get_account(org_id).ok_or_else(|| "organisation not found".into());
        }
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(org_id).ok_or_else(|| "organisation not found".to_string())?;
        if acc.prepaid_microcents < amount_microcents {
            return Err("insufficient organisation prepaid overage credits".into());
        }
        acc.prepaid_microcents -= amount_microcents;
        Ok(acc.clone())
    }

    /// Restores `amount_microcents` to an organisation's in-memory prepaid balance if a durable
    /// DynamoDB debit fails (`SOLID-005`).
    pub fn refund_org_overage(&self, org_id: &str, amount_microcents: u64) {
        if amount_microcents == 0 {
            return;
        }
        if let Some(acc) = self.accounts.write().unwrap().get_mut(org_id) {
            acc.prepaid_microcents = acc.prepaid_microcents.saturating_add(amount_microcents);
        }
    }

    /// Updates ONLY an organisation's in-memory `prepaid_microcents` balance without replacing
    /// any other `AccountRecord` fields (used after lightweight `BALANCE#<account_id>` debits).
    pub fn set_org_prepaid_balance(&self, org_id: &str, prepaid_microcents: u64) {
        if let Some(acc) = self.accounts.write().unwrap().get_mut(org_id) {
            acc.prepaid_microcents = prepaid_microcents;
        }
    }

    /// Updates slot usage counters in memory (period reset + increment) for `tenant_id`'s assigned slot.
    pub fn record_slot_usage(
        &self,
        org_id: &str,
        tenant_id: &str,
        covered_fuel: u64,
        covered_egress: u64,
        now_s: u64,
    ) -> Option<PackageSlotRecord> {
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(org_id)?;
        let slot = acc.slot_for_tenant_mut(tenant_id)?;
        slot.maybe_reset_period(now_s);
        slot.period_fuel_consumed = slot.period_fuel_consumed.saturating_add(covered_fuel);
        slot.period_egress_bytes = slot.period_egress_bytes.saturating_add(covered_egress);
        Some(slot.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_user_org_rbac_non_unique_usernames_and_disable_enforcement() {
        let store = AccountStore::new();
        for org in ["org_a", "org_b"] {
            store.upsert_account(AccountRecord {
                account_id: org.into(),
                handle: format!("Org {org}"),
                billing_mode: BillingMode::BaseApps,
                paid_app_slots: 2,
                prepaid_microcents: 0,
                owned_tenants: vec![],
                env_vars: BTreeMap::from([
                    (
                        "ORG_PUBLIC".into(),
                        EnvVarEntry {
                            value: org.into(),
                            secret: false,
                            value_sealed: Some(false),
                        },
                    ),
                    (
                        "ORG_SECRET".into(),
                        EnvVarEntry {
                            value: "super-secret".into(),
                            secret: true,
                            value_sealed: Some(false),
                        },
                    ),
                ]),
                stripe_customer_id: None,
                created_at_epoch_s: 1,
                ..AccountRecord::default()
            });
            store.upsert_user(OrgUser {
                user_id: format!("usr_{org}_alice"),
                org_id: org.into(),
                username: "alice".into(),
                role: OrgRole::Owner,
                enabled: true,
                created_at_epoch_s: 1,
                auth_epoch: 1,
            });
        }
        assert!(store.username_exists_in_org("org_a", "ALICE"));
        assert!(store.username_exists_in_org("org_b", "alice"));

        assert!(OrgRole::Manager.can_manage_target_role(OrgRole::Developer));
        assert!(!OrgRole::Manager.can_manage_target_role(OrgRole::Owner));
        assert!(OrgRole::Owner.can_manage_target_role(OrgRole::Manager));

        store.insert_session(SessionRecord {
            token_sha256: "hash1".into(),
            org_id: "org_a".into(),
            user_id: "usr_org_a_alice".into(),
            auth_epoch: 1,
            expires_at_epoch_s: now_epoch_s() + 3600,
        });
        assert!(store.resolve_session("hash1").is_some());
        let mut u = store.get_user("usr_org_a_alice").unwrap();
        u.enabled = false;
        store.upsert_user(u);
        assert!(store.resolve_session("hash1").is_none());

        let mut u = store.get_user("usr_org_a_alice").unwrap();
        u.enabled = true;
        store.upsert_user(u);
        store.insert_session(SessionRecord {
            token_sha256: "hash2".into(),
            org_id: "org_a".into(),
            user_id: "usr_org_a_alice".into(),
            auth_epoch: 1,
            expires_at_epoch_s: now_epoch_s() + 3600,
        });
        let (_creds, _toks, updated) = store.revoke_all_user_auth("usr_org_a_alice");
        assert_eq!(updated.unwrap().auth_epoch, 2);
        assert!(store.resolve_session("hash2").is_none());

        store.insert_session(SessionRecord {
            token_sha256: "hash_exp".into(),
            org_id: "org_a".into(),
            user_id: "usr_org_a_alice".into(),
            auth_epoch: 2,
            expires_at_epoch_s: 1,
        });
        assert!(store.resolve_session("hash_exp").is_none());
    }

    #[test]
    fn package_tier_allowances_and_trial_period_reset_at_day_30() {
        const MIB: u64 = 1024 * 1024;
        let t = PackageTier::TrialStarter.allowance();
        assert_eq!(t.included_fuel_per_month, 10_000_000);
        assert_eq!(t.included_db_storage_bytes, 10 * MIB);
        assert_eq!(t.included_egress_bytes_per_month, 256 * MIB);
        assert_eq!(t.max_custom_domains, 0);
        assert!(!t.allows_overage_credits);

        let s = PackageTier::Starter.allowance();
        assert_eq!(s.annual_usd_cents, 1_000);
        assert_eq!(s.monthly_usd_cents, 100);
        assert_eq!(s.max_custom_domains, 1);

        let p = PackageTier::Pro.allowance();
        assert_eq!(p.annual_usd_cents, 3_000);
        assert_eq!(p.monthly_usd_cents, 300);
        assert_eq!(p.included_fuel_per_month, 50_000_000);
        assert_eq!(p.included_db_storage_bytes, 50 * MIB);
        assert_eq!(p.included_egress_bytes_per_month, 1024 * MIB);
        assert_eq!(p.max_custom_domains, 1);

        let sc = PackageTier::Scale.allowance();
        assert_eq!(sc.annual_usd_cents, 10_000);
        assert_eq!(sc.monthly_usd_cents, 1_000);
        assert_eq!(sc.included_fuel_per_month, 200_000_000);
        assert_eq!(sc.included_db_storage_bytes, 250 * MIB);
        assert_eq!(sc.included_egress_bytes_per_month, 5 * 1024 * MIB);
        assert_eq!(sc.max_custom_domains, 3);

        // 40-day trial period reset at day 30, expiry at day 40, grace until day 47.
        let signup = 1_700_000_000u64;
        let cfg = TrialConfig::default();
        let mut slot = PackageSlotRecord::new_trial("org_t", "slot_t1".into(), signup, &cfg);
        slot.period_fuel_consumed = 9_500_000;
        slot.period_egress_bytes = 200 * MIB;

        // Day 29: active, no reset, next reset is day 30 (before day 40 expiry).
        let day29 = signup + 29 * SECONDS_PER_DAY;
        assert_eq!(slot.effective_status(day29), SlotStatus::Active);
        assert!(!slot.maybe_reset_period(day29));
        assert_eq!(slot.next_period_reset_epoch_s(day29), Some(signup + 30 * SECONDS_PER_DAY));

        // Day 30: active, counters reset, next reset would be day 60 (> day 40) -> None!
        let day30 = signup + 30 * SECONDS_PER_DAY;
        assert_eq!(slot.effective_status(day30), SlotStatus::Active);
        assert!(slot.maybe_reset_period(day30));
        assert_eq!(slot.period_fuel_consumed, 0);
        assert_eq!(slot.period_egress_bytes, 0);
        assert_eq!(slot.next_period_reset_epoch_s(day30), None);

        // Day 40: Grace!
        let day40 = signup + 40 * SECONDS_PER_DAY;
        assert_eq!(slot.effective_status(day40), SlotStatus::Grace);
        assert!(!slot.is_usable_for_traffic(day40));

        // Day 47: Expired!
        let day47 = signup + 47 * SECONDS_PER_DAY;
        assert_eq!(slot.effective_status(day47), SlotStatus::Expired);
    }
}
