//! Reusable security-critical egress envelope decoding, header filtering, and auth helpers
//! for `solid-bastion` (also exercised directly by cross-crate integration tests in `solid-daemon`).

use anyhow::Result;
use bytes::Bytes;
use http_body_util::Full;
use solid_hosted_egress::{constant_time_eq, hex_decode, BastionEgressEnvelope};

/// Outbound `x-solid-*` webhook metadata & HMAC signature headers emitted by `solid-daemon`
/// (`deliver_health_webhook`) that `solid-bastion` explicitly allowlists for webhook envelopes
/// (`tenant_id.starts_with("webhook:")`), while still stripping ALL internal control/routing
/// `x-solid-*` headers (`CLOUD-003`).
pub const ALLOWED_OUTBOUND_SOLID_WEBHOOK_HEADERS: &[&str] = &[
    "x-solid-event",
    "x-solid-timestamp",
    "x-solid-health-signature",
    "x-solid-app-id",
    "x-solid-stack-id",
    "x-solid-org-id",
];

/// Returns `true` iff `name_lower` (already ASCII-lowercased) is one of the explicitly
/// allowlisted outbound webhook headers (`CLOUD-003`).
pub fn is_allowed_outbound_solid_webhook_header(name_lower: &str) -> bool {
    ALLOWED_OUTBOUND_SOLID_WEBHOOK_HEADERS
        .iter()
        .any(|&allowed| allowed == name_lower)
}

/// Returns `true` when an outbound egress envelope header must be stripped before forwarding
/// to the external destination.
///
/// - Always strips hop-by-hop / framing headers (`host`, `content-length`, `connection`,
///   `transfer-encoding`).
/// - Always strips all internal `x-solid-*` control/routing headers (`x-solid-egress-auth`,
///   `x-solid-tenant`, `x-solid-sni`, `x-solid-client-ip`, `x-solid-ws-*`, `x-solid-vnet-*`, etc.).
/// - Explicitly permits ONLY the 6 allowlisted webhook headers (`x-solid-event`,
///   `x-solid-timestamp`, `x-solid-health-signature`, `x-solid-app-id`, `x-solid-stack-id`,
///   `x-solid-org-id`) for platform webhook deliveries (`tenant_id.starts_with("webhook:")`).
pub fn is_stripped_egress_outbound_header(tenant_id: &str, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "host"
        || lower == "content-length"
        || lower == "connection"
        || lower == "transfer-encoding"
    {
        return true;
    }
    if lower.starts_with("x-solid-") {
        return !(tenant_id.starts_with("webhook:")
            && is_allowed_outbound_solid_webhook_header(&lower));
    }
    false
}

/// Decodes a `BastionEgressEnvelope` (hex body + method + filtered outbound headers) into an
/// outbound `http::Request<Full<Bytes>>` ready for `PinnedEgressConnector`.
pub fn build_egress_outbound_request(
    env: BastionEgressEnvelope,
) -> std::result::Result<http::Request<Full<Bytes>>, (u16, String)> {
    let body = hex_decode(&env.body_b64)
        .map_err(|e| (400u16, format!("invalid body encoding: {e}")))?;
    let method = http::Method::from_bytes(env.method.as_bytes())
        .map_err(|e| (400u16, format!("invalid method: {e}")))?;
    let mut builder = http::Request::builder().method(method).uri(&env.uri);
    for (k, v) in env.headers {
        if is_stripped_egress_outbound_header(&env.tenant_id, &k) {
            continue;
        }
        builder = builder.header(k, v);
    }
    builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| (400u16, e.to_string()))
}

/// Constant-time verification of `x-solid-egress-auth` (fails closed if secret is empty).
pub fn verify_egress_auth(provided: &str, expected: &str) -> bool {
    !expected.is_empty() && constant_time_eq(provided.as_bytes(), expected.as_bytes())
}

/// Validates `EGRESS_SHARED_SECRET` at bastion startup, rejecting empty, `"UNSET"`,
/// known dev/placeholder strings, and secrets shorter than 32 characters (`CLOUD-009`).
pub fn validate_egress_shared_secret(raw: Option<&str>) -> Result<String> {
    let secret = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("fatal: EGRESS_SHARED_SECRET must be set"))?;
    if solid_hosted_common::is_weak_or_placeholder_secret(secret, 32) {
        anyhow::bail!(
            "fatal: EGRESS_SHARED_SECRET must be a strong non-placeholder secret (>= 32 chars)"
        );
    }
    Ok(secret.to_string())
}
