//! Stripe Billing Integration for `solid-hosted`:
//! - Mixed Multi-Tier Package Slot Checkout (`Starter` $10/yr or $1/mo, `Pro` $30/yr or $3/mo,
//!   `Scale` $100/yr or $10/mo; annual min 1 slot, monthly min $5/month combined across tiers)
//! - Disables new purchases of legacy Base Package (`base_apps`) while honouring existing
//!   `BaseLegacy` renewals via webhooks
//! - Prorated immediate slot upgrades & scheduled period-end downgrades / cancellations
//! - Overage & Pay-As-You-Go Prepaid Credit Packs (`$5`..`$10,000`)
//! - Strict HMAC-SHA256 `Stripe-Signature` webhook verification (`POST /api/billing/webhook`)
//! - Pure-Rust HTTPS client over `tokio-rustls` + `webpki-roots` (zero OpenSSL/C shims).

use anyhow::{anyhow, bail, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use solid_hosted_common::{
    PackageSlotRecord, PackageTier, SlotInterval, BASE_APP_MONTHLY_USD_CENTS, MICROCENTS_PER_USD,
    PACKAGE_ANNUAL_MIN_SLOTS, PACKAGE_MONTHLY_MIN_USD_CENTS, SECONDS_PER_DAY,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const STRIPE_WEBHOOK_TOLERANCE_SECS: i64 = 300;
const MAX_STRIPE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CHECKOUT_SLOTS: u32 = 500;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct StripeClient {
    secret_key: Option<String>,
    webhook_secret: Option<String>,
    public_base_url: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PackageCheckoutItem {
    /// `"starter"`, `"pro"`, or `"scale"`.
    pub tier: String,
    pub quantity: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CheckoutRequest {
    /// `"packages"` (Starter / Pro / Scale slots) or `"credits"` (overage / PAYG prepaid top-up).
    /// Legacy `"base_apps"` is rejected for new purchases.
    pub kind: String,
    /// Mixed multi-tier package items for `kind == "packages"`.
    #[serde(default)]
    pub items: Vec<PackageCheckoutItem>,
    /// Optional single-tier convenience field (`"starter" | "pro" | "scale"`).
    #[serde(default)]
    pub tier: Option<String>,
    /// Single-tier quantity shorthand (`1..=500`).
    #[serde(default = "default_one")]
    pub app_count: u32,
    /// `"year"` (default, min 1 total slot) or `"month"` (min $5/month combined across tiers).
    #[serde(default = "default_year")]
    pub interval: String,
    /// Dollar amount (`5..=10000`) for prepaid credit top-up (`kind == "credits"`).
    #[serde(default = "default_ten")]
    pub amount_usd: u64,
    /// Optional existing app/tenant ID (e.g. trial or grace app) to assign the first purchased slot to in-place.
    #[serde(default)]
    pub assign_tenant_id: Option<String>,
}

fn default_one() -> u32 {
    1
}
fn default_year() -> String {
    "year".to_string()
}
fn default_ten() -> u64 {
    10
}

#[derive(Debug, Serialize)]
pub struct CheckoutResponse {
    pub checkout_url: String,
    pub session_id: String,
    pub kind: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct NormalizedPackageOrder {
    pub interval: SlotInterval,
    pub items: Vec<(PackageTier, u32)>,
    pub total_slots: u32,
    pub total_cents: u64,
    pub assign_tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlotUpgradePreview {
    pub slot_id: String,
    pub current_tier: PackageTier,
    pub target_tier: PackageTier,
    pub interval: SlotInterval,
    pub effective_immediately: bool,
    pub remaining_fraction: f64,
    pub prorated_cents: u64,
    pub prorated_usd: String,
    pub paid_through_epoch_s: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlotDowngradePreview {
    pub slot_id: String,
    pub current_tier: PackageTier,
    pub scheduled_tier: Option<PackageTier>,
    pub cancel_at_period_end: bool,
    pub effective_at_epoch_s: u64,
    pub custom_domain_warning: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedStripeCredit {
    pub event_id: String,
    pub account_id: String,
    pub add_app_slots: u32,
    pub add_microcents: u64,
    pub stripe_customer_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VerifiedStripePackages {
    pub event_id: String,
    pub account_id: String,
    pub interval: SlotInterval,
    pub items: Vec<(PackageTier, u32)>,
    pub stripe_customer_id: Option<String>,
    pub stripe_subscription_id: Option<String>,
    pub assign_tenant_id: Option<String>,
    pub started_at_epoch_s: u64,
    pub paid_through_epoch_s: u64,
}

#[derive(Debug, Clone)]
pub enum StripeWebhookAction {
    Credit(VerifiedStripeCredit),
    Packages(VerifiedStripePackages),
    SubscriptionUpdated {
        event_id: String,
        account_id: Option<String>,
        stripe_customer_id: Option<String>,
        subscription_id: String,
        status: String,
        current_period_end: Option<u64>,
        cancel_at_period_end: bool,
    },
    RevokeSubscription {
        event_id: String,
        account_id: Option<String>,
        stripe_customer_id: Option<String>,
        stripe_subscription_id: Option<String>,
        slots_to_remove: Option<u32>,
        mark_grace: bool,
    },
    Refund {
        event_id: String,
        account_id: Option<String>,
        stripe_customer_id: Option<String>,
        refund_microcents: u64,
    },
}

/// Pure validation for `CheckoutRequest` (returns British English validation error for HTTP 400).
pub fn validate_checkout_request(req: &CheckoutRequest) -> std::result::Result<Option<NormalizedPackageOrder>, String> {
    match req.kind.trim() {
        "base_apps" => Err(
            "The legacy Base Package is no longer available for new purchases. Please use kind 'packages' with Starter ($10/year or $1/month), Pro ($30/year or $3/month), or Scale ($100/year or $10/month) package slots instead.".to_string()
        ),
        "credits" => {
            if req.amount_usd < 5 || req.amount_usd > 10_000 {
                return Err("Credit top-up amount must be between $5 and $10,000.".to_string());
            }
            Ok(None)
        }
        "packages" => {
            let interval = match req.interval.trim().to_ascii_lowercase().as_str() {
                "year" | "annual" | "yearly" => SlotInterval::Year,
                "month" | "monthly" => SlotInterval::Month,
                other => {
                    return Err(format!(
                        "Unsupported billing interval '{other}'. Please choose 'year' or 'month'."
                    ));
                }
            };

            let raw_items: Vec<PackageCheckoutItem> = if !req.items.is_empty() {
                req.items.clone()
            } else if let Some(ref t) = req.tier {
                vec![PackageCheckoutItem {
                    tier: t.clone(),
                    quantity: req.app_count,
                }]
            } else {
                return Err(
                    "Please provide at least one package item (tier: 'starter', 'pro', or 'scale' with quantity >= 1).".to_string()
                );
            };

            let mut merged: BTreeMap<u8, (PackageTier, u32)> = BTreeMap::new();
            let mut total_slots = 0u32;
            for item in &raw_items {
                if item.quantity == 0 {
                    return Err(format!(
                        "Quantity for tier '{}' must be at least 1.",
                        item.tier
                    ));
                }
                let Some(tier) = PackageTier::parse_purchasable(&item.tier) else {
                    return Err(format!(
                        "Package tier '{}' cannot be purchased. Choose 'starter', 'pro', or 'scale'.",
                        item.tier
                    ));
                };
                let rank = tier.paid_rank().unwrap_or(0);
                let entry = merged.entry(rank).or_insert((tier, 0));
                entry.1 = entry.1.saturating_add(item.quantity);
                total_slots = total_slots.saturating_add(item.quantity);
            }

            if total_slots == 0 || total_slots > MAX_CHECKOUT_SLOTS {
                return Err(format!(
                    "Total package slots must be between 1 and {MAX_CHECKOUT_SLOTS}."
                ));
            }

            let items: Vec<(PackageTier, u32)> = merged.into_values().collect();
            let total_cents: u64 = items
                .iter()
                .map(|(tier, qty)| (*qty as u64).saturating_mul(tier.unit_price_cents(interval)))
                .sum();

            if interval == SlotInterval::Month && total_cents < PACKAGE_MONTHLY_MIN_USD_CENTS {
                let min_usd = PACKAGE_MONTHLY_MIN_USD_CENTS / 100;
                let cur_usd = total_cents as f64 / 100.0;
                return Err(format!(
                    "Monthly billing requires a minimum of ${min_usd}/month combined across Starter, Pro and Scale (you selected ${cur_usd:.2}/month across {total_slots} {}). Add more slots (e.g. 1 Scale, 2 Pro, 1 Pro + 2 Starter, or 5 Starter) or choose annual billing (minimum {PACKAGE_ANNUAL_MIN_SLOTS} slot).",
                    if total_slots == 1 { "slot" } else { "slots" }
                ));
            }

            let assign_tenant_id = req
                .assign_tenant_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            Ok(Some(NormalizedPackageOrder {
                interval,
                items,
                total_slots,
                total_cents,
                assign_tenant_id,
            }))
        }
        other => Err(format!(
            "Unsupported checkout kind '{other}'. Expected 'packages' or 'credits'."
        )),
    }
}

fn stripe_price_env_for_tier(tier: PackageTier, interval: SlotInterval) -> Option<String> {
    let var_name = match (tier, interval) {
        (PackageTier::Starter, SlotInterval::Year) => "STRIPE_PRICE_STARTER_ANNUAL",
        (PackageTier::Starter, SlotInterval::Month) => "STRIPE_PRICE_STARTER_MONTHLY",
        (PackageTier::Pro, SlotInterval::Year) => "STRIPE_PRICE_PRO_ANNUAL",
        (PackageTier::Pro, SlotInterval::Month) => "STRIPE_PRICE_PRO_MONTHLY",
        (PackageTier::Scale, SlotInterval::Year) => "STRIPE_PRICE_SCALE_ANNUAL",
        (PackageTier::Scale, SlotInterval::Month) => "STRIPE_PRICE_SCALE_MONTHLY",
        _ => return None,
    };
    std::env::var(var_name)
        .ok()
        .and_then(|s| StripeClient::parse_env_secret(&s))
}

/// Computes exact prorated upgrade preview for moving a paid slot immediately to a higher tier.
pub fn preview_slot_upgrade(
    slot: &PackageSlotRecord,
    target_tier: PackageTier,
    now_s: u64,
) -> std::result::Result<SlotUpgradePreview, String> {
    if slot.tier.is_trial() {
        return Err(
            "Trial slots cannot be upgraded via proration. Please purchase a paid Starter, Pro or Scale package via checkout and assign it to your app in-place.".to_string()
        );
    }
    let Some(cur_rank) = slot.tier.paid_rank() else {
        return Err(
            "Legacy Base slots cannot be prorated automatically; please purchase a Starter, Pro or Scale slot at renewal or via checkout.".to_string()
        );
    };
    let Some(new_rank) = target_tier.paid_rank() else {
        return Err("Target tier must be 'starter', 'pro', or 'scale'.".to_string());
    };
    if new_rank <= cur_rank {
        return Err(format!(
            "Target tier '{}' is not higher than current tier '{}'; use the downgrade endpoint for period-end downgrades.",
            target_tier.as_str(),
            slot.tier.as_str()
        ));
    }
    let old_cents = slot.tier.unit_price_cents(slot.interval);
    let new_cents = target_tier.unit_price_cents(slot.interval);
    let diff_cents = new_cents.saturating_sub(old_cents);
    let period_total = slot
        .paid_through_epoch_s
        .saturating_sub(slot.started_at_epoch_s)
        .max(1);
    let remaining = slot.paid_through_epoch_s.saturating_sub(now_s);
    let remaining_fraction = if slot.paid_through_epoch_s > 0 {
        (remaining as f64 / period_total as f64).clamp(0.0, 1.0)
    } else {
        1.0
    };
    let prorated_cents = ((diff_cents as f64) * remaining_fraction).ceil() as u64;
    Ok(SlotUpgradePreview {
        slot_id: slot.slot_id.clone(),
        current_tier: slot.tier,
        target_tier,
        interval: slot.interval,
        effective_immediately: true,
        remaining_fraction,
        prorated_cents,
        prorated_usd: format!("{:.2}", prorated_cents as f64 / 100.0),
        paid_through_epoch_s: slot.paid_through_epoch_s,
    })
}

/// Computes exact preview for scheduling a period-end downgrade or cancellation.
pub fn preview_slot_downgrade(
    slot: &PackageSlotRecord,
    target_tier: Option<PackageTier>,
    cancel_at_period_end: bool,
    assigned_custom_domains: u32,
) -> std::result::Result<SlotDowngradePreview, String> {
    if slot.tier.is_trial() {
        return Err("Trial slots cannot be downgraded or cancelled via billing.".to_string());
    }
    if !cancel_at_period_end && target_tier.is_none() {
        return Err("Specify target_tier or set cancel_at_period_end to true.".to_string());
    }
    let mut custom_domain_warning = None;
    if let Some(target) = target_tier {
        let Some(new_rank) = target.paid_rank() else {
            return Err("Target tier must be 'starter', 'pro', or 'scale'.".to_string());
        };
        if let Some(cur_rank) = slot.tier.paid_rank() {
            if new_rank >= cur_rank {
                return Err(format!(
                    "Target tier '{}' is not lower than current tier '{}'.",
                    target.as_str(),
                    slot.tier.as_str()
                ));
            }
        }
        let target_max_domains = target.allowance().max_custom_domains;
        if assigned_custom_domains > target_max_domains {
            custom_domain_warning = Some(format!(
                "The assigned app currently has {assigned_custom_domains} custom domain(s), but {} allows at most {target_max_domains}. Please remove excess custom domains before renewal.",
                target.display_name()
            ));
        }
    }
    Ok(SlotDowngradePreview {
        slot_id: slot.slot_id.clone(),
        current_tier: slot.tier,
        scheduled_tier: if cancel_at_period_end { None } else { target_tier },
        cancel_at_period_end,
        effective_at_epoch_s: slot.paid_through_epoch_s,
        custom_domain_warning,
    })
}

impl StripeClient {
    pub fn new(
        secret_key: Option<String>,
        webhook_secret: Option<String>,
        public_base_url: String,
    ) -> Self {
        Self {
            secret_key,
            webhook_secret,
            public_base_url,
        }
    }

    pub fn from_env() -> Self {
        Self {
            secret_key: std::env::var("STRIPE_SECRET_KEY")
                .ok()
                .and_then(|s| Self::parse_env_secret(&s)),
            webhook_secret: std::env::var("STRIPE_WEBHOOK_SECRET")
                .ok()
                .and_then(|s| Self::parse_env_secret(&s)),
            public_base_url: std::env::var("SOLID_PUBLIC_URL")
                .unwrap_or_else(|_| "https://solid.grexie.com".to_string()),
        }
    }

    /// Normalises an optional secret env var, treating empty strings and the CloudFormation
    /// Secrets Manager `UNSET` sentinel identically as `None`.
    pub fn parse_env_secret(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("UNSET") {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    pub fn is_configured(&self) -> bool {
        self.secret_key.is_some()
    }

    /// Builds the Stripe Checkout form parameters & summary for a validated request.
    pub fn build_checkout_form(
        &self,
        account_id: &str,
        req: &CheckoutRequest,
    ) -> std::result::Result<(Vec<(String, String)>, String), String> {
        let pkg_order = validate_checkout_request(req)?;
        let success_url = format!("{}/console.html?checkout=success", self.public_base_url);
        let cancel_url = format!("{}/console.html?checkout=cancelled", self.public_base_url);

        let mut form: Vec<(String, String)> = vec![
            ("success_url".into(), success_url),
            ("cancel_url".into(), cancel_url),
            ("client_reference_id".into(), account_id.to_string()),
            ("metadata[account_id]".into(), account_id.to_string()),
            ("metadata[kind]".into(), req.kind.trim().to_string()),
        ];

        let summary = if let Some(order) = pkg_order {
            let interval_str = match order.interval {
                SlotInterval::Month => "month",
                SlotInterval::Year | SlotInterval::Trial => "year",
            };
            form.push(("mode".into(), "subscription".into()));
            for (idx, (tier, qty)) in order.items.iter().enumerate() {
                form.push((format!("line_items[{idx}][quantity]"), qty.to_string()));
                if let Some(pid) = stripe_price_env_for_tier(*tier, order.interval) {
                    form.push((format!("line_items[{idx}][price]"), pid));
                } else {
                    let unit_cents = tier.unit_price_cents(order.interval);
                    form.push((
                        format!("line_items[{idx}][price_data][currency]"),
                        "usd".into(),
                    ));
                    form.push((
                        format!("line_items[{idx}][price_data][unit_amount]"),
                        unit_cents.to_string(),
                    ));
                    form.push((
                        format!("line_items[{idx}][price_data][recurring][interval]"),
                        interval_str.into(),
                    ));
                    form.push((
                        format!("line_items[{idx}][price_data][product_data][name]"),
                        format!("Solid Hosted {} Package", tier.display_name()),
                    ));
                }
            }
            let items_json = serde_json::to_string(
                &order
                    .items
                    .iter()
                    .map(|(t, q)| PackageCheckoutItem {
                        tier: t.as_str().to_string(),
                        quantity: *q,
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap_or_else(|_| "[]".to_string());
            form.push(("metadata[interval]".into(), interval_str.into()));
            form.push(("metadata[items_json]".into(), items_json.clone()));
            form.push((
                "metadata[total_slots]".into(),
                order.total_slots.to_string(),
            ));
            form.push((
                "subscription_data[metadata][account_id]".into(),
                account_id.to_string(),
            ));
            form.push(("subscription_data[metadata][kind]".into(), "packages".into()));
            form.push((
                "subscription_data[metadata][interval]".into(),
                interval_str.into(),
            ));
            form.push(("subscription_data[metadata][items_json]".into(), items_json));
            if let Some(ref tid) = order.assign_tenant_id {
                form.push(("metadata[assign_tenant_id]".into(), tid.clone()));
                form.push((
                    "subscription_data[metadata][assign_tenant_id]".into(),
                    tid.clone(),
                ));
            }
            let parts: Vec<String> = order
                .items
                .iter()
                .map(|(t, q)| format!("{q}× {}", t.display_name()))
                .collect();
            format!(
                "{} (${:.2}/{interval_str})",
                parts.join(" + "),
                order.total_cents as f64 / 100.0
            )
        } else {
            let usd = req.amount_usd;
            let canonical_price = std::env::var(format!("STRIPE_PRICE_CREDITS_{usd}"))
                .ok()
                .and_then(|s| Self::parse_env_secret(&s));
            form.push(("mode".into(), "payment".into()));
            form.push(("line_items[0][quantity]".into(), "1".into()));
            if let Some(pid) = canonical_price {
                form.push(("line_items[0][price]".into(), pid));
            } else {
                let cents = usd * 100;
                form.push(("line_items[0][price_data][currency]".into(), "usd".into()));
                form.push((
                    "line_items[0][price_data][unit_amount]".into(),
                    cents.to_string(),
                ));
                if let Some(product_id) = std::env::var("STRIPE_PRODUCT_CREDITS")
                    .ok()
                    .and_then(|s| Self::parse_env_secret(&s))
                {
                    form.push(("line_items[0][price_data][product]".into(), product_id));
                } else {
                    form.push((
                        "line_items[0][price_data][product_data][name]".into(),
                        "Solid Hosted Prepaid Credits".into(),
                    ));
                }
            }
            form.push(("metadata[amount_usd]".into(), usd.to_string()));
            format!("${usd} prepaid overage / PAYG credits")
        };

        Ok((form, summary))
    }

    /// Creates a live Stripe Checkout Session for Starter/Pro/Scale package slots or prepaid credits.
    pub async fn create_checkout_session(
        &self,
        account_id: &str,
        req: &CheckoutRequest,
    ) -> Result<CheckoutResponse> {
        let (form, summary) = self
            .build_checkout_form(account_id, req)
            .map_err(|msg| anyhow!("validation: {msg}"))?;

        let secret = self.secret_key.as_deref().ok_or_else(|| {
            anyhow!(
                "Stripe is not yet connected on this cluster (set STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET in ECS task env)"
            )
        })?;

        let body_str = form
            .iter()
            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
            .collect::<Vec<_>>()
            .join("&");

        let (status, resp_bytes) =
            stripe_https_post("/v1/checkout/sessions", secret, &body_str).await?;
        let val: serde_json::Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| anyhow!("invalid JSON from Stripe (status {status}): {e}"))?;
        if status >= 400 {
            let msg = val["error"]["message"]
                .as_str()
                .unwrap_or("Stripe Checkout API error");
            bail!("Stripe error ({status}): {msg}");
        }

        let url = val["url"]
            .as_str()
            .ok_or_else(|| anyhow!("Stripe response missing checkout url"))?
            .to_string();
        let session_id = val["id"].as_str().unwrap_or("").to_string();
        Ok(CheckoutResponse {
            checkout_url: url,
            session_id,
            kind: req.kind.trim().to_string(),
            summary,
        })
    }

    /// Applies an immediate prorated subscription upgrade in Stripe when the slot has a linked
    /// Stripe subscription & item ID and Stripe is configured.
    pub async fn apply_subscription_upgrade(
        &self,
        slot: &PackageSlotRecord,
        target_tier: PackageTier,
    ) -> Result<()> {
        let Some(secret) = self.secret_key.as_deref() else {
            return Ok(());
        };
        let (Some(sub_id), Some(item_id)) = (
            slot.stripe_subscription_id.as_deref(),
            slot.stripe_item_id.as_deref(),
        ) else {
            return Ok(());
        };
        let interval_str = match slot.interval {
            SlotInterval::Month => "month",
            SlotInterval::Year | SlotInterval::Trial => "year",
        };
        let mut form: Vec<(String, String)> = vec![
            ("proration_behavior".into(), "always_invoice".into()),
            ("items[0][id]".into(), item_id.to_string()),
        ];
        if let Some(pid) = stripe_price_env_for_tier(target_tier, slot.interval) {
            form.push(("items[0][price]".into(), pid));
        } else {
            form.push(("items[0][price_data][currency]".into(), "usd".into()));
            form.push((
                "items[0][price_data][unit_amount]".into(),
                target_tier.unit_price_cents(slot.interval).to_string(),
            ));
            form.push((
                "items[0][price_data][recurring][interval]".into(),
                interval_str.into(),
            ));
        }
        let body_str = form
            .iter()
            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let path = format!("/v1/subscriptions/{}", url_encode(sub_id));
        let (status, resp_bytes) = stripe_https_post(&path, secret, &body_str).await?;
        if status >= 400 {
            let val: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap_or_default();
            let msg = val["error"]["message"]
                .as_str()
                .unwrap_or("Stripe subscription upgrade error");
            bail!("Stripe error ({status}): {msg}");
        }
        Ok(())
    }

    /// Updates `cancel_at_period_end` on a Stripe subscription when scheduling a period-end cancellation.
    pub async fn apply_subscription_period_end_change(
        &self,
        slot: &PackageSlotRecord,
        cancel_at_period_end: bool,
    ) -> Result<()> {
        let Some(secret) = self.secret_key.as_deref() else {
            return Ok(());
        };
        let Some(sub_id) = slot.stripe_subscription_id.as_deref() else {
            return Ok(());
        };
        let form_body = format!(
            "cancel_at_period_end={}",
            if cancel_at_period_end { "true" } else { "false" }
        );
        let path = format!("/v1/subscriptions/{}", url_encode(sub_id));
        let (status, resp_bytes) = stripe_https_post(&path, secret, &form_body).await?;
        if status >= 400 {
            let val: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap_or_default();
            let msg = val["error"]["message"]
                .as_str()
                .unwrap_or("Stripe subscription update error");
            bail!("Stripe error ({status}): {msg}");
        }
        Ok(())
    }

    /// Verifies `Stripe-Signature` HMAC-SHA256 and extracts credits/app-slots to grant.
    pub fn verify_webhook(
        &self,
        sig_header: &str,
        raw_body: &[u8],
    ) -> Result<Option<VerifiedStripeCredit>> {
        let secret = self
            .webhook_secret
            .as_deref()
            .ok_or_else(|| anyhow!("STRIPE_WEBHOOK_SECRET not configured"))?;
        verify_stripe_signature(secret, sig_header, raw_body)?;
        parse_stripe_webhook_event(raw_body)
    }

    /// Verifies `Stripe-Signature` HMAC-SHA256 and returns the full lifecycle webhook action.
    pub fn verify_webhook_action(
        &self,
        sig_header: &str,
        raw_body: &[u8],
    ) -> Result<Option<StripeWebhookAction>> {
        let secret = self
            .webhook_secret
            .as_deref()
            .ok_or_else(|| anyhow!("STRIPE_WEBHOOK_SECRET not configured"))?;
        verify_stripe_signature(secret, sig_header, raw_body)?;
        parse_stripe_webhook_action(raw_body)
    }
}

pub fn verify_stripe_signature(secret: &str, sig_header: &str, raw_body: &[u8]) -> Result<()> {
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    verify_stripe_signature_at(secret, sig_header, raw_body, now_s)
}

pub fn verify_stripe_signature_at(
    secret: &str,
    sig_header: &str,
    raw_body: &[u8],
    now_epoch_s: i64,
) -> Result<()> {
    let mut timestamp: Option<&str> = None;
    let mut v1_sigs: Vec<&str> = Vec::new();
    for part in sig_header.split(',') {
        if let Some((k, v)) = part.trim().split_once('=') {
            match k {
                "t" => timestamp = Some(v),
                "v1" => v1_sigs.push(v),
                _ => {}
            }
        }
    }
    let ts = timestamp.ok_or_else(|| anyhow!("Stripe-Signature missing t="))?;
    let ts_i64: i64 = ts
        .parse()
        .map_err(|_| anyhow!("Stripe-Signature invalid timestamp"))?;
    if (now_epoch_s - ts_i64).abs() > STRIPE_WEBHOOK_TOLERANCE_SECS {
        bail!("Stripe-Signature timestamp outside ±{STRIPE_WEBHOOK_TOLERANCE_SECS}s tolerance window");
    }
    if v1_sigs.is_empty() {
        bail!("Stripe-Signature missing v1=");
    }
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())?;
    mac.update(ts.as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    let expected = hex::encode(mac.finalize().into_bytes());

    let matched = v1_sigs.iter().any(|s| ct_eq(s.as_bytes(), expected.as_bytes()));
    if !matched {
        bail!("Stripe-Signature HMAC-SHA256 verification failed");
    }
    Ok(())
}

pub fn parse_stripe_webhook_event(raw_body: &[u8]) -> Result<Option<VerifiedStripeCredit>> {
    match parse_stripe_webhook_action(raw_body)? {
        Some(StripeWebhookAction::Credit(c)) => Ok(Some(c)),
        _ => Ok(None),
    }
}

pub fn parse_stripe_webhook_action(raw_body: &[u8]) -> Result<Option<StripeWebhookAction>> {
    let ev: serde_json::Value = serde_json::from_slice(raw_body)?;
    let event_id = ev["id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Stripe event missing id"))?
        .to_string();
    let kind = ev["type"].as_str().unwrap_or("");
    let obj = &ev["data"]["object"];
    let meta = &obj["metadata"];

    match kind {
        "checkout.session.completed" => {
            let payment_status = obj["payment_status"].as_str().unwrap_or("");
            if payment_status != "paid" {
                return Ok(None);
            }
            if let Some(currency) = obj["currency"].as_str() {
                if !currency.eq_ignore_ascii_case("usd") {
                    bail!("Stripe checkout currency must be USD (got '{currency}')");
                }
            }
            let account_id = meta["account_id"]
                .as_str()
                .or_else(|| obj["client_reference_id"].as_str())
                .ok_or_else(|| anyhow!("Stripe checkout event missing account_id"))?
                .to_string();
            let customer = obj["customer"].as_str().map(|s| s.to_string());
            let subscription_id = obj["subscription"].as_str().map(|s| s.to_string());
            let purchase_kind = meta["kind"].as_str().unwrap_or("");
            let amount_total_cents = obj["amount_total"].as_u64();

            match purchase_kind {
                "packages" => {
                    let interval = match meta["interval"]
                        .as_str()
                        .unwrap_or("year")
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "month" | "monthly" => SlotInterval::Month,
                        _ => SlotInterval::Year,
                    };
                    let items_raw = meta["items_json"]
                        .as_str()
                        .ok_or_else(|| anyhow!("Stripe packages event missing items_json"))?;
                    let parsed_items: Vec<PackageCheckoutItem> = serde_json::from_str(items_raw)
                        .map_err(|e| anyhow!("Stripe packages event invalid items_json: {e}"))?;
                    if parsed_items.is_empty() {
                        bail!("Stripe packages event items_json must not be empty");
                    }
                    let mut items = Vec::with_capacity(parsed_items.len());
                    let mut expected_cents = 0u64;
                    let mut total_slots = 0u32;
                    for it in parsed_items {
                        let tier = PackageTier::parse_purchasable(&it.tier)
                            .ok_or_else(|| anyhow!("invalid tier '{}' in Stripe webhook", it.tier))?;
                        if it.quantity == 0 {
                            bail!("Stripe package quantity must be > 0");
                        }
                        total_slots = total_slots.saturating_add(it.quantity);
                        expected_cents = expected_cents.saturating_add(
                            (it.quantity as u64).saturating_mul(tier.unit_price_cents(interval)),
                        );
                        items.push((tier, it.quantity));
                    }
                    if interval == SlotInterval::Month && expected_cents < PACKAGE_MONTHLY_MIN_USD_CENTS {
                        bail!(
                            "Stripe monthly packages event below minimum ${}/month combined ({expected_cents}c)",
                            PACKAGE_MONTHLY_MIN_USD_CENTS / 100
                        );
                    }
                    if let Some(total_cents) = amount_total_cents {
                        if total_cents < expected_cents {
                            bail!(
                                "Stripe amount_total ({total_cents}c) below expected ({expected_cents}c)"
                            );
                        }
                    }
                    let started_at = obj["created"]
                        .as_u64()
                        .unwrap_or_else(solid_hosted_common::now_epoch_s);
                    let default_period_secs = match interval {
                        SlotInterval::Month => 30 * SECONDS_PER_DAY,
                        SlotInterval::Year | SlotInterval::Trial => 365 * SECONDS_PER_DAY,
                    };
                    let paid_through = obj["current_period_end"]
                        .as_u64()
                        .unwrap_or_else(|| started_at.saturating_add(default_period_secs));
                    let assign_tenant_id = meta["assign_tenant_id"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string);
                    Ok(Some(StripeWebhookAction::Packages(VerifiedStripePackages {
                        event_id,
                        account_id,
                        interval,
                        items,
                        stripe_customer_id: customer,
                        stripe_subscription_id: subscription_id,
                        assign_tenant_id,
                        started_at_epoch_s: started_at,
                        paid_through_epoch_s: paid_through,
                    })))
                }
                "base_apps" => {
                    // Existing BaseLegacy subscription renewals remain honoured via webhooks.
                    let slots: u32 = meta["app_count"]
                        .as_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| anyhow!("Stripe base_apps event missing app_count"))?;
                    if slots == 0 {
                        bail!("Stripe base_apps event app_count must be > 0");
                    }
                    if let Some(total_cents) = amount_total_cents {
                        let min_cents =
                            (slots as u64).saturating_mul(BASE_APP_MONTHLY_USD_CENTS);
                        if total_cents < min_cents {
                            bail!("Stripe amount_total ({total_cents}c) below minimum expected ({min_cents}c)");
                        }
                    }
                    Ok(Some(StripeWebhookAction::Credit(VerifiedStripeCredit {
                        event_id,
                        account_id,
                        add_app_slots: slots,
                        add_microcents: 0,
                        stripe_customer_id: customer,
                    })))
                }
                "credits" => {
                    let usd: u64 = meta["amount_usd"]
                        .as_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| anyhow!("Stripe credits event missing amount_usd"))?;
                    if usd == 0 {
                        bail!("Stripe credits event amount_usd must be > 0");
                    }
                    if let Some(total_cents) = amount_total_cents {
                        let expected_cents = usd.saturating_mul(100);
                        if total_cents < expected_cents {
                            bail!("Stripe amount_total ({total_cents}c) below expected ({expected_cents}c)");
                        }
                    }
                    Ok(Some(StripeWebhookAction::Credit(VerifiedStripeCredit {
                        event_id,
                        account_id,
                        add_app_slots: 0,
                        add_microcents: usd.saturating_mul(MICROCENTS_PER_USD),
                        stripe_customer_id: customer,
                    })))
                }
                _ => Ok(None),
            }
        }
        "customer.subscription.updated" => {
            let subscription_id = obj["id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("Stripe subscription.updated missing id"))?
                .to_string();
            let account_id = meta["account_id"].as_str().map(|s| s.to_string());
            let customer = obj["customer"].as_str().map(|s| s.to_string());
            let status = obj["status"].as_str().unwrap_or("active").to_string();
            let current_period_end = obj["current_period_end"].as_u64();
            let cancel_at_period_end = obj["cancel_at_period_end"].as_bool().unwrap_or(false);
            Ok(Some(StripeWebhookAction::SubscriptionUpdated {
                event_id,
                account_id,
                stripe_customer_id: customer,
                subscription_id,
                status,
                current_period_end,
                cancel_at_period_end,
            }))
        }
        "customer.subscription.deleted" => {
            let account_id = meta["account_id"].as_str().map(|s| s.to_string());
            let customer = obj["customer"].as_str().map(|s| s.to_string());
            let sub_id = obj["id"].as_str().map(|s| s.to_string());
            let slots_to_remove = meta["app_count"]
                .as_str()
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|n| *n > 0);
            Ok(Some(StripeWebhookAction::RevokeSubscription {
                event_id,
                account_id,
                stripe_customer_id: customer,
                stripe_subscription_id: sub_id,
                slots_to_remove,
                mark_grace: false,
            }))
        }
        "invoice.payment_failed" => {
            let account_id = meta["account_id"]
                .as_str()
                .or_else(|| obj["subscription_details"]["metadata"]["account_id"].as_str())
                .map(|s| s.to_string());
            let customer = obj["customer"].as_str().map(|s| s.to_string());
            let sub_id = obj["subscription"].as_str().map(|s| s.to_string());
            Ok(Some(StripeWebhookAction::RevokeSubscription {
                event_id,
                account_id,
                stripe_customer_id: customer,
                stripe_subscription_id: sub_id,
                slots_to_remove: None,
                mark_grace: true,
            }))
        }
        "charge.refunded" => {
            if let Some(currency) = obj["currency"].as_str() {
                if !currency.eq_ignore_ascii_case("usd") {
                    return Ok(None);
                }
            }
            let refunded_cents = obj["amount_refunded"].as_u64().unwrap_or(0);
            if refunded_cents == 0 {
                return Ok(None);
            }
            let account_id = meta["account_id"].as_str().map(|s| s.to_string());
            let customer = obj["customer"].as_str().map(|s| s.to_string());
            let refund_microcents = refunded_cents.saturating_mul(MICROCENTS_PER_USD / 100);
            Ok(Some(StripeWebhookAction::Refund {
                event_id,
                account_id,
                stripe_customer_id: customer,
                refund_microcents,
            }))
        }
        _ => Ok(None),
    }
}

async fn stripe_https_post(path: &str, secret_key: &str, form_body: &str) -> Result<(u16, Vec<u8>)> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect("api.stripe.com:443"),
    )
    .await
    .map_err(|_| anyhow!("connect to api.stripe.com timed out"))??;
    let server_name = rustls::pki_types::ServerName::try_from("api.stripe.com")?;
    let mut tls = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| anyhow!("TLS handshake with api.stripe.com timed out"))??;

    let raw_req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: api.stripe.com\r\n\
         Authorization: Bearer {secret_key}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {form_body}",
        form_body.len()
    );
    tls.write_all(raw_req.as_bytes()).await?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let read_res = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let n = tls.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_STRIPE_RESPONSE_BYTES {
                bail!("Stripe API response exceeds 2 MiB cap");
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        Ok::<_, anyhow::Error>(())
    })
    .await;
    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => bail!("reading response from api.stripe.com timed out"),
    }

    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response from api.stripe.com"))?;
    let header_str = String::from_utf8_lossy(&buf[..split]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(502);
    let raw_body = &buf[split + 4..];
    let body = if header_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        crate::decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    Ok((status, body))
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_package_checkout_validation_and_base_apps_rejection() {
        // 1. Legacy base_apps rejected!
        let base_req = CheckoutRequest {
            kind: "base_apps".into(),
            items: vec![],
            tier: None,
            app_count: 1,
            interval: "year".into(),
            amount_usd: 10,
            assign_tenant_id: None,
        };
        let err = validate_checkout_request(&base_req).unwrap_err();
        assert!(err.contains("packages") && err.contains("Starter"));

        // 2. Annual allows 1 slot ($10 Starter, $30 Pro, $100 Scale).
        let annual_one = CheckoutRequest {
            kind: "packages".into(),
            items: vec![PackageCheckoutItem { tier: "pro".into(), quantity: 1 }],
            tier: None,
            app_count: 1,
            interval: "year".into(),
            amount_usd: 10,
            assign_tenant_id: Some("app_trial_1".into()),
        };
        let ord = validate_checkout_request(&annual_one).unwrap().unwrap();
        assert_eq!(ord.total_slots, 1);
        assert_eq!(ord.total_cents, 3_000);
        assert_eq!(ord.assign_tenant_id.as_deref(), Some("app_trial_1"));

        // 3. Monthly rejects combined totals below $5/month minimum ($4 from 1 Starter + 1 Pro, or 4 Starter).
        let monthly_below_min_mixed = CheckoutRequest {
            kind: "packages".into(),
            items: vec![
                PackageCheckoutItem { tier: "starter".into(), quantity: 1 },
                PackageCheckoutItem { tier: "pro".into(), quantity: 1 },
            ],
            tier: None,
            app_count: 1,
            interval: "month".into(),
            amount_usd: 10,
            assign_tenant_id: None,
        };
        let err_mixed = validate_checkout_request(&monthly_below_min_mixed).unwrap_err();
        assert!(err_mixed.contains("$5/month"), "unexpected err: {err_mixed}");

        let monthly_below_min_starter = CheckoutRequest {
            kind: "packages".into(),
            items: vec![PackageCheckoutItem { tier: "starter".into(), quantity: 4 }],
            tier: None,
            app_count: 1,
            interval: "month".into(),
            amount_usd: 10,
            assign_tenant_id: None,
        };
        assert!(validate_checkout_request(&monthly_below_min_starter).is_err());

        // 4. Monthly accepts exact $5/month minimum (1 Pro + 2 Starter = $5) and mixed totals >= $5!
        let monthly_exact_min = CheckoutRequest {
            kind: "packages".into(),
            items: vec![
                PackageCheckoutItem { tier: "starter".into(), quantity: 2 },
                PackageCheckoutItem { tier: "pro".into(), quantity: 1 },
            ],
            tier: None,
            app_count: 1,
            interval: "month".into(),
            amount_usd: 10,
            assign_tenant_id: None,
        };
        let ord_min = validate_checkout_request(&monthly_exact_min).unwrap().unwrap();
        assert_eq!(ord_min.total_slots, 3);
        assert_eq!(ord_min.total_cents, 500); // 2 * $1 + 1 * $3 = $5

        let monthly_five = CheckoutRequest {
            kind: "packages".into(),
            items: vec![
                PackageCheckoutItem { tier: "starter".into(), quantity: 3 },
                PackageCheckoutItem { tier: "pro".into(), quantity: 2 },
            ],
            tier: None,
            app_count: 1,
            interval: "month".into(),
            amount_usd: 10,
            assign_tenant_id: None,
        };
        let ord5 = validate_checkout_request(&monthly_five).unwrap().unwrap();
        assert_eq!(ord5.total_slots, 5);
        assert_eq!(ord5.total_cents, 900); // 3 * $1 + 2 * $3 = $9
    }

    #[test]
    fn stripe_signature_timestamp_window_and_paid_status_verified() {
        let secret = "whsec_test_solid_hosted_secret";
        let payload = serde_json::json!({
            "id": "evt_test_99",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "payment_status": "paid",
                    "customer": "cus_solid_1",
                    "client_reference_id": "acc_abc",
                    "metadata": {
                        "account_id": "acc_abc",
                        "kind": "credits",
                        "amount_usd": "25"
                    }
                }
            }
        })
        .to_string();

        let ts: i64 = 1_734_567_890;
        let ts_str = ts.to_string();
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(ts_str.as_bytes());
        mac.update(b".");
        mac.update(payload.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        let header = format!("t={ts_str},v1={sig}");

        verify_stripe_signature_at(secret, &header, payload.as_bytes(), ts + 100).unwrap();
        assert!(verify_stripe_signature_at(secret, &header, payload.as_bytes(), ts + 301).is_err());
        assert!(verify_stripe_signature_at(secret, &header, payload.as_bytes(), ts - 301).is_err());

        let credit = parse_stripe_webhook_event(payload.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(credit.account_id, "acc_abc");
        assert_eq!(credit.add_microcents, 25 * MICROCENTS_PER_USD);
        assert_eq!(credit.add_app_slots, 0);
        assert!(verify_stripe_signature_at(secret, "t=1,v1=deadbeef", payload.as_bytes(), 1).is_err());

        // Mixed packages webhook parsing!
        let pkg_payload = serde_json::json!({
            "id": "evt_pkg_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "payment_status": "paid",
                    "currency": "usd",
                    "customer": "cus_pkg_1",
                    "subscription": "sub_pkg_1",
                    "amount_total": 900,
                    "created": 1_700_000_000u64,
                    "metadata": {
                        "account_id": "org_pkg",
                        "kind": "packages",
                        "interval": "month",
                        "items_json": r#"[{"tier":"starter","quantity":3},{"tier":"pro","quantity":2}]"#,
                        "assign_tenant_id": "app_trial_1"
                    }
                }
            }
        })
        .to_string();
        let parsed = parse_stripe_webhook_action(pkg_payload.as_bytes())
            .unwrap()
            .unwrap();
        match parsed {
            StripeWebhookAction::Packages(p) => {
                assert_eq!(p.account_id, "org_pkg");
                assert_eq!(p.interval, SlotInterval::Month);
                assert_eq!(p.items, vec![(PackageTier::Starter, 3), (PackageTier::Pro, 2)]);
                assert_eq!(p.assign_tenant_id.as_deref(), Some("app_trial_1"));
            }
            other => panic!("expected Packages action, got {other:?}"),
        }

        // Unpaid checkout session MUST NOT credit balances!
        let unpaid = serde_json::json!({
            "id": "evt_unpaid_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "payment_status": "unpaid",
                    "client_reference_id": "acc_abc",
                    "metadata": {
                        "account_id": "acc_abc",
                        "kind": "credits",
                        "amount_usd": "500"
                    }
                }
            }
        })
        .to_string();
        assert!(parse_stripe_webhook_event(unpaid.as_bytes()).unwrap().is_none());

        // Non-USD checkout session rejected.
        let bad_currency = serde_json::json!({
            "id": "evt_eur",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "payment_status": "paid",
                    "currency": "eur",
                    "amount_total": 2500,
                    "metadata": { "account_id": "acc_abc", "kind": "credits", "amount_usd": "25" }
                }
            }
        })
        .to_string();
        assert!(parse_stripe_webhook_action(bad_currency.as_bytes()).is_err());

        // Subscription deleted & charge refunded events parse cleanly.
        let sub_del = serde_json::json!({
            "id": "evt_sub_del",
            "type": "customer.subscription.deleted",
            "data": { "object": { "id": "sub_1", "customer": "cus_solid_1", "metadata": { "account_id": "acc_abc", "app_count": "2" } } }
        })
        .to_string();
        assert!(matches!(
            parse_stripe_webhook_action(sub_del.as_bytes()).unwrap(),
            Some(StripeWebhookAction::RevokeSubscription { slots_to_remove: Some(2), .. })
        ));

        let refund = serde_json::json!({
            "id": "evt_ref",
            "type": "charge.refunded",
            "data": { "object": { "customer": "cus_solid_1", "currency": "usd", "amount_refunded": 500 } }
        })
        .to_string();
        assert!(matches!(
            parse_stripe_webhook_action(refund.as_bytes()).unwrap(),
            Some(StripeWebhookAction::Refund { refund_microcents, .. }) if refund_microcents == 5 * MICROCENTS_PER_USD
        ));
    }
}
