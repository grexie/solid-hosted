//! Stripe Billing Integration for `solid-hosted`:
//! - Base Package Checkout (`$10/yr` or `$1/mo` per app, scaling cleanly with `app_count`)
//! - Overage & Pay-As-You-Go Prepaid Credit Packs (`$5`, `$10`, `$25`, `$50`, `$100`, `$500`, `$1,000`, `$5,000`+)
//! - Strict HMAC-SHA256 `Stripe-Signature` webhook verification (`POST /api/billing/webhook`)
//! - Pure-Rust HTTPS client over `tokio-rustls` + `webpki-roots` (zero OpenSSL/C shims).

use anyhow::{anyhow, bail, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use solid_hosted_common::{
    BASE_APP_ANNUAL_USD_CENTS, BASE_APP_MONTHLY_MIN_APPS, BASE_APP_MONTHLY_USD_CENTS,
    MICROCENTS_PER_USD,
};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const STRIPE_WEBHOOK_TOLERANCE_SECS: i64 = 300;
const MAX_STRIPE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct StripeClient {
    secret_key: Option<String>,
    webhook_secret: Option<String>,
    public_base_url: String,
}

#[derive(Debug, Deserialize)]
pub struct CheckoutRequest {
    /// `"base_apps"` (scales with app_count) or `"credits"` (overage / Pay-As-You-Go prepaid top-up)
    pub kind: String,
    /// Number of Base Package app slots (`1..=500`), used when `kind == "base_apps"`.
    #[serde(default = "default_one")]
    pub app_count: u32,
    /// `"year"` (`$10/yr/app`, default) or `"month"` (`$1/mo/app`).
    #[serde(default = "default_year")]
    pub interval: String,
    /// Dollar amount (`5..=10000`) for prepaid credit top-up, used when `kind == "credits"`.
    #[serde(default = "default_ten")]
    pub amount_usd: u64,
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
pub struct VerifiedStripeCredit {
    pub event_id: String,
    pub account_id: String,
    pub add_app_slots: u32,
    pub add_microcents: u64,
    pub stripe_customer_id: Option<String>,
}

#[derive(Debug, Clone)]
pub enum StripeWebhookAction {
    Credit(VerifiedStripeCredit),
    RevokeSubscription {
        event_id: String,
        account_id: Option<String>,
        stripe_customer_id: Option<String>,
        slots_to_remove: Option<u32>,
    },
    Refund {
        event_id: String,
        account_id: Option<String>,
        stripe_customer_id: Option<String>,
        refund_microcents: u64,
    },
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

    /// Normalizes an optional secret env var, treating empty strings and the CloudFormation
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

    /// Creates a live Stripe Checkout Session for Base Package app slots or prepaid credits.
    pub async fn create_checkout_session(
        &self,
        account_id: &str,
        req: &CheckoutRequest,
    ) -> Result<CheckoutResponse> {
        let secret = self.secret_key.as_deref().ok_or_else(|| {
            anyhow!(
                "Stripe is not yet connected on this cluster (set STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET in ECS task env)"
            )
        })?;

        let success_url = format!("{}/console.html?checkout=success", self.public_base_url);
        let cancel_url = format!("{}/console.html?checkout=cancelled", self.public_base_url);

        let mut form: Vec<(String, String)> = vec![
            ("success_url".into(), success_url),
            ("cancel_url".into(), cancel_url),
            ("client_reference_id".into(), account_id.to_string()),
            ("metadata[account_id]".into(), account_id.to_string()),
            ("metadata[kind]".into(), req.kind.clone()),
        ];

        let summary = match req.kind.as_str() {
            "base_apps" => {
                let is_monthly = req.interval.eq_ignore_ascii_case("month");
                if is_monthly && req.app_count < BASE_APP_MONTHLY_MIN_APPS {
                    bail!(
                        "monthly Base Package requires a minimum of {} apps ($5/month); select Annual ($10/year per app) for 1-4 apps",
                        BASE_APP_MONTHLY_MIN_APPS
                    );
                }
                let qty = req.app_count.clamp(1, 500);
                let unit_cents = if is_monthly {
                    BASE_APP_MONTHLY_USD_CENTS
                } else {
                    BASE_APP_ANNUAL_USD_CENTS
                };
                let interval = if is_monthly { "month" } else { "year" };
                let price_id = if is_monthly {
                    std::env::var("STRIPE_PRICE_BASE_MONTHLY")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                } else {
                    std::env::var("STRIPE_PRICE_BASE_ANNUAL")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                };
                form.push(("mode".into(), "subscription".into()));
                form.push(("line_items[0][quantity]".into(), qty.to_string()));
                if let Some(pid) = price_id {
                    form.push(("line_items[0][price]".into(), pid));
                } else {
                    form.push(("line_items[0][price_data][currency]".into(), "usd".into()));
                    form.push((
                        "line_items[0][price_data][unit_amount]".into(),
                        unit_cents.to_string(),
                    ));
                    form.push((
                        "line_items[0][price_data][recurring][interval]".into(),
                        interval.into(),
                    ));
                    form.push((
                        "line_items[0][price_data][product_data][name]".into(),
                        "Solid Hosted Base Package".into(),
                    ));
                }
                form.push(("metadata[app_count]".into(), qty.to_string()));
                form.push(("subscription_data[metadata][account_id]".into(), account_id.to_string()));
                form.push(("subscription_data[metadata][app_count]".into(), qty.to_string()));
                format!(
                    "{qty} Base App slot(s) @ ${:.2}/{interval}",
                    unit_cents as f64 / 100.0
                )
            }
            "credits" => {
                let usd = req.amount_usd.clamp(5, 10_000);
                let canonical_price = std::env::var(format!("STRIPE_PRICE_CREDITS_{usd}"))
                    .ok()
                    .filter(|s| !s.trim().is_empty());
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
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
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
            }
            other => bail!("unsupported checkout kind '{other}' (expected 'base_apps' or 'credits')"),
        };

        let body_str = form
            .iter()
            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
            .collect::<Vec<_>>()
            .join("&");

        let (status, resp_bytes) = stripe_https_post("/v1/checkout/sessions", secret, &body_str).await?;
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
            kind: req.kind.clone(),
            summary,
        })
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

    /// Verifies `Stripe-Signature` HMAC-SHA256 and returns the full lifecycle webhook action
    /// (checkout credits/slots, subscription cancellation, payment failure, or refund) (`SOLID-007`).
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
    // SOLID-013: Enforce strict ±300s timestamp freshness to prevent replay of old signed webhooks.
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
            // SOLID-013: Strictly require payment_status == "paid" before granting slots or prepaid credits!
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
            let purchase_kind = meta["kind"].as_str().unwrap_or("");
            let amount_total_cents = obj["amount_total"].as_u64();

            let (add_app_slots, add_microcents) = match purchase_kind {
                "base_apps" => {
                    let slots: u32 = meta["app_count"]
                        .as_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| anyhow!("Stripe base_apps event missing app_count"))?;
                    if slots == 0 {
                        bail!("Stripe base_apps event app_count must be > 0");
                    }
                    if let Some(total_cents) = amount_total_cents {
                        let min_cents = (slots as u64).saturating_mul(BASE_APP_MONTHLY_USD_CENTS);
                        if total_cents < min_cents {
                            bail!("Stripe amount_total ({total_cents}c) below minimum expected ({min_cents}c)");
                        }
                    }
                    (slots, 0)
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
                    (0, usd.saturating_mul(MICROCENTS_PER_USD))
                }
                _ => (0, 0),
            };

            Ok(Some(StripeWebhookAction::Credit(VerifiedStripeCredit {
                event_id,
                account_id,
                add_app_slots,
                add_microcents,
                stripe_customer_id: customer,
            })))
        }
        "customer.subscription.deleted" => {
            let account_id = meta["account_id"].as_str().map(|s| s.to_string());
            let customer = obj["customer"].as_str().map(|s| s.to_string());
            let slots_to_remove = meta["app_count"]
                .as_str()
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|n| *n > 0);
            Ok(Some(StripeWebhookAction::RevokeSubscription {
                event_id,
                account_id,
                stripe_customer_id: customer,
                slots_to_remove,
            }))
        }
        "invoice.payment_failed" => {
            let account_id = meta["account_id"]
                .as_str()
                .or_else(|| obj["subscription_details"]["metadata"]["account_id"].as_str())
                .map(|s| s.to_string());
            let customer = obj["customer"].as_str().map(|s| s.to_string());
            Ok(Some(StripeWebhookAction::RevokeSubscription {
                event_id,
                account_id,
                stripe_customer_id: customer,
                slots_to_remove: None,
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

        // Within ±300s succeeds; stale (>300s old) or future (>300s ahead) fails!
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

        // Non-USD or underpaid checkout session is rejected (`SOLID-007`).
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

        // Subscription deleted & charge refunded events parse into lifecycle revocation actions (`SOLID-007`).
        let sub_del = serde_json::json!({
            "id": "evt_sub_del",
            "type": "customer.subscription.deleted",
            "data": { "object": { "customer": "cus_solid_1", "metadata": { "account_id": "acc_abc", "app_count": "2" } } }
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
