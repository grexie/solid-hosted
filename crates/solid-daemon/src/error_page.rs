//! Self-contained public HTTP 503 Service Unavailable error page & JSON responder for
//! Solid Hosted tenant apps whose trial has ended, that have no active plan, or that have
//! reached a usage limit.
//!
//! Security & tone guarantees:
//! - Always returns HTTP 503 Service Unavailable to public visitors (HTML, JSON, HEAD, WS).
//! - Neutral British English copy with ZERO banned financial/shaming words, ZERO pricing,
//!   ZERO balances, ZERO plan/org details, and ZERO internal reason codes.
//! - Zero external requests, fonts, JavaScript, or analytics (strict CSP, inline CSS/SVG/favicon).
//! - Only displays a validated canonical tenant host (never unvalidated Host headers or query params).

use bytes::Bytes;
use http_body_util::Full;
use std::time::{SystemTime, UNIX_EPOCH};

pub const CONSOLE_URL: &str = "https://solid.grexie.com/console/";

pub const ERROR_PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

/// Terms strictly forbidden (case-insensitive) anywhere in public 503 HTML, JSON, or headers.
pub const BANNED_PUBLIC_TERMS: &[&str] = &[
    "insolvent",
    "unpaid",
    "overdue",
    "debt",
    "payment failed",
    "delinquent",
    "suspended",
    "billing issue",
    "payment required",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageLimitSubtype {
    /// Monthly fuel or egress allowance reached; `retry_after_secs` is omitted (`None`) if the
    /// trial or plan ends before the next monthly reset.
    MonthlyAllowance { retry_after_secs: Option<u64> },
    /// Short-term DB throughput / concurrency burst limit (`Retry-After: 15`).
    ShortTermThroughput,
    /// `solid:db` storage limit reached (no `Retry-After`).
    StorageLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicUnavailableKind {
    TrialEnded,
    NoActivePlan,
    UsageLimitReached(UsageLimitSubtype),
}

impl PublicUnavailableKind {
    pub fn headline(self) -> &'static str {
        match self {
            Self::TrialEnded => "This app's trial period has ended",
            Self::NoActivePlan => "This app is temporarily unavailable",
            Self::UsageLimitReached(_) => "This app has reached its usage limit for now",
        }
    }

    pub fn body_text(self) -> &'static str {
        match self {
            Self::TrialEnded => {
                "The trial period for this app has now finished, so the app is temporarily unavailable. Please check back later."
            }
            Self::NoActivePlan => {
                "This app isn't available at the moment. Please try again later."
            }
            Self::UsageLimitReached(UsageLimitSubtype::MonthlyAllowance { .. }) => {
                "This app has used the capacity available to it for now and is temporarily unavailable. It may become available again when its usage allowance resets or more capacity is added. Please try again later."
            }
            Self::UsageLimitReached(UsageLimitSubtype::ShortTermThroughput) => {
                "This app has reached a usage limit for now. Please wait a moment and try again."
            }
            Self::UsageLimitReached(UsageLimitSubtype::StorageLimit) => {
                "This app has reached its usage limit for now and is temporarily unavailable. Please check back later."
            }
        }
    }

    pub fn app_node_status(self) -> &'static str {
        match self {
            Self::TrialEnded => "Paused",
            Self::NoActivePlan | Self::UsageLimitReached(_) => "Unavailable",
        }
    }

    pub fn retry_after_secs(self) -> Option<u64> {
        match self {
            Self::TrialEnded | Self::NoActivePlan => None,
            Self::UsageLimitReached(UsageLimitSubtype::MonthlyAllowance { retry_after_secs }) => {
                retry_after_secs.filter(|&s| s > 0)
            }
            Self::UsageLimitReached(UsageLimitSubtype::ShortTermThroughput) => Some(15),
            Self::UsageLimitReached(UsageLimitSubtype::StorageLimit) => None,
        }
    }
}

pub fn generate_request_id() -> String {
    let mut rnd = [0u8; 12];
    let _ = getrandom::getrandom(&mut rnd);
    format!("req_{}", hex::encode(rnd))
}

/// Converts Unix epoch seconds into `(year, month, day, hour, minute, second)` in UTC
/// using Howard Hinnant's civil-from-days algorithm (zero external date crates).
fn utc_components(epoch_s: u64) -> (i64, u32, u32, u32, u32, u32) {
    let secs_of_day = (epoch_s % 86_400) as u32;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = (epoch_s / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32, hour, minute, second)
}

pub fn format_utc_display(epoch_s: u64) -> String {
    let (y, m, d, hh, mm, ss) = utc_components(epoch_s);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

pub fn format_utc_iso8601(epoch_s: u64) -> String {
    let (y, m, d, hh, mm, ss) = utc_components(epoch_s);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Validates and selects the canonical registered hostname from `tenant_domains` matching
/// `incoming_host` so unvalidated/arbitrary `Host` headers are NEVER reflected in HTML or JSON.
pub fn resolve_validated_tenant_host(tenant_domains: &[String], incoming_host: &str) -> String {
    let norm_in = solid_hosted_common::normalize_domain_key(incoming_host);
    if let Some(matched) = tenant_domains
        .iter()
        .find(|d| solid_hosted_common::normalize_domain_key(d) == norm_in)
    {
        return solid_hosted_common::normalize_domain_key(matched);
    }
    tenant_domains
        .first()
        .map(|d| solid_hosted_common::normalize_domain_key(d))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "app.grexie.dev".to_string())
}

/// Returns `true` when `Accept` prefers `application/json` over `text/html`
/// (or explicitly asks for `application/json` without requesting `text/html`).
pub fn accept_prefers_json(accept_header: Option<&str>) -> bool {
    let Some(raw) = accept_header.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let mut json_q: Option<f32> = None;
    let mut html_q: Option<f32> = None;

    for part in raw.split(',') {
        let mut segments = part.split(';').map(str::trim);
        let media = segments.next().unwrap_or("").to_ascii_lowercase();
        let mut q = 1.0f32;
        for param in segments {
            if let Some(val) = param.strip_prefix("q=").or_else(|| param.strip_prefix("Q=")) {
                if let Ok(parsed) = val.trim().parse::<f32>() {
                    q = parsed.clamp(0.0, 1.0);
                }
            }
        }
        if media == "application/json" || media == "application/problem+json" {
            json_q = Some(json_q.map_or(q, |prev| prev.max(q)));
        } else if media == "text/html" || media == "application/xhtml+xml" {
            html_q = Some(html_q.map_or(q, |prev| prev.max(q)));
        }
    }

    match (json_q, html_q) {
        (Some(jq), None) => jq > 0.0,
        (Some(jq), Some(hq)) => jq > hq,
        _ => false,
    }
}

pub fn render_unavailable_json(
    kind: PublicUnavailableKind,
    validated_host: &str,
    now_epoch_s: u64,
    request_id: &str,
) -> String {
    serde_json::json!({
        "error": {
            "code": "app_temporarily_unavailable",
            "message": kind.headline(),
            "description": kind.body_text(),
            "host": validated_host,
            "timestamp": format_utc_iso8601(now_epoch_s),
            "request_id": request_id,
            "console_url": CONSOLE_URL
        }
    })
    .to_string()
}

pub fn render_unavailable_html(
    kind: PublicUnavailableKind,
    validated_host: &str,
    now_epoch_s: u64,
    request_id: &str,
) -> String {
    let headline = html_escape(kind.headline());
    let body_text = html_escape(kind.body_text());
    let app_status = html_escape(kind.app_node_status());
    let host_esc = html_escape(validated_host);
    let ts_esc = html_escape(&format_utc_display(now_epoch_s));
    let req_id_esc = html_escape(request_id);

    // Inline data-URI SVG favicon (zero external network requests).
    let favicon_data_uri = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%23111317'/%3E%3Cpath d='M16 6L25 11.2V20.8L16 26L7 20.8V11.2L16 6Z' fill='none' stroke='%23ffffff' stroke-width='2.4'/%3E%3C/svg%3E";

    format!(
        r#"<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta name="robots" content="noindex,nofollow" />
<title>{headline} — Solid Hosted</title>
<link rel="icon" type="image/svg+xml" href="{favicon_data_uri}" />
<style>
:root {{
  color-scheme: light dark;
  --bg: #f6f7f9;
  --surface: #ffffff;
  --surface-subtle: #f0f2f5;
  --border: #d8dde6;
  --text: #111317;
  --muted: #4b5563;
  --ok-bg: #e7f6ec;
  --ok-fg: #116329;
  --ok-border: #b4e2c2;
  --warn-bg: #fff4e5;
  --warn-fg: #8a4b00;
  --warn-border: #f5cc90;
  --btn-bg: #111317;
  --btn-fg: #ffffff;
  --btn-hover: #272c35;
  --focus: #005fcc;
  --shadow: 0 12px 36px rgba(17, 19, 23, 0.08);
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: #0d1015;
    --surface: #151a22;
    --surface-subtle: #1c222d;
    --border: #2c3442;
    --text: #f3f5f8;
    --muted: #adb6c4;
    --ok-bg: #102a1b;
    --ok-fg: #6ee7a0;
    --ok-border: #1d5133;
    --warn-bg: #2e200d;
    --warn-fg: #ffbe6b;
    --warn-border: #694518;
    --btn-bg: #f3f5f8;
    --btn-fg: #0d1015;
    --btn-hover: #dde3ec;
    --focus: #66b2ff;
    --shadow: 0 16px 44px rgba(0, 0, 0, 0.45);
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  min-height: 100vh;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.55;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px;
}}
main {{
  width: 100%;
  max-width: 680px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 20px;
  padding: 36px 32px 28px;
  box-shadow: var(--shadow);
}}
.brand {{
  display: inline-flex;
  align-items: center;
  gap: 10px;
  font-size: 14px;
  font-weight: 600;
  color: var(--muted);
  margin-bottom: 18px;
}}
.brand-mark {{
  width: 28px;
  height: 28px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}}
h1 {{
  margin: 0 0 12px;
  font-size: 26px;
  line-height: 1.25;
  letter-spacing: -0.02em;
}}
.lead {{
  margin: 0 0 28px;
  font-size: 16px;
  color: var(--muted);
}}
.diagram {{
  list-style: none;
  margin: 0 0 28px;
  padding: 18px;
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 14px;
  display: flex;
  align-items: stretch;
  justify-content: space-between;
  gap: 10px;
}}
.node {{
  flex: 1 1 0;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 14px 12px;
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  gap: 6px;
}}
.node-icon {{
  width: 28px;
  height: 28px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}}
.node-title {{
  font-size: 14px;
  font-weight: 600;
}}
.badge {{
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12px;
  font-weight: 600;
  padding: 2px 9px;
  border-radius: 999px;
  border: 1px solid transparent;
}}
.badge-ok {{
  background: var(--ok-bg);
  color: var(--ok-fg);
  border-color: var(--ok-border);
}}
.badge-warn {{
  background: var(--warn-bg);
  color: var(--warn-fg);
  border-color: var(--warn-border);
}}
.arrow {{
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--muted);
  flex: 0 0 auto;
}}
.owner-box {{
  border-top: 1px solid var(--border);
  padding-top: 20px;
  margin-bottom: 22px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
}}
.owner-note {{
  margin: 0;
  font-size: 14px;
  color: var(--muted);
  flex: 1 1 280px;
}}
.btn {{
  display: inline-block;
  text-decoration: none;
  background: var(--btn-bg);
  color: var(--btn-fg);
  font-size: 14px;
  font-weight: 600;
  padding: 10px 18px;
  border-radius: 10px;
  white-space: nowrap;
}}
.btn:hover {{
  background: var(--btn-hover);
}}
.btn:focus-visible, a:focus-visible {{
  outline: 3px solid var(--focus);
  outline-offset: 2px;
}}
footer {{
  border-top: 1px solid var(--border);
  padding-top: 16px;
  font-size: 12.5px;
  color: var(--muted);
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
}}
.meta-item {{
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  word-break: break-all;
}}
@media (max-width: 640px) {{
  main {{ padding: 26px 20px 22px; }}
  h1 {{ font-size: 22px; }}
  .diagram {{ flex-direction: column; align-items: stretch; }}
  .arrow {{ transform: rotate(90deg); height: 18px; }}
}}
</style>
</head>
<body>
  <main>
    <div class="brand">
      <span class="brand-mark" aria-hidden="true">
        <svg viewBox="0 0 32 32" width="28" height="28" fill="none" xmlns="http://www.w3.org/2000/svg">
          <rect width="32" height="32" rx="8" fill="currentColor" fill-opacity="0.1"/>
          <path d="M16 6.5L24.5 11.4V20.6L16 25.5L7.5 20.6V11.4L16 6.5Z" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round"/>
          <path d="M16 6.5V16M16 16L24.5 11.4M16 16L7.5 11.4" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/>
        </svg>
      </span>
      <span>Solid Hosted</span>
    </div>
    <h1>{headline}</h1>
    <p class="lead">{body_text}</p>
    <ol class="diagram" aria-label="Request path status">
      <li class="node">
        <span class="node-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="4" width="18" height="12" rx="2"/>
            <path d="M8 20h8M12 16v4"/>
          </svg>
        </span>
        <span class="node-title">Visitor</span>
        <span class="badge badge-ok">Working</span>
      </li>
      <li class="arrow" aria-hidden="true">
        <svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M4 10h12M12 6l4 4-4 4"/>
        </svg>
      </li>
      <li class="node">
        <span class="node-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="12" r="9"/>
            <path d="M3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>
          </svg>
        </span>
        <span class="node-title">Solid Hosted edge</span>
        <span class="badge badge-ok">Working</span>
      </li>
      <li class="arrow" aria-hidden="true">
        <svg viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M4 10h12M12 6l4 4-4 4"/>
        </svg>
      </li>
      <li class="node">
        <span class="node-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z"/>
            <path d="M12 12v9M12 12l8-4.5M12 12L4 7.5"/>
          </svg>
        </span>
        <span class="node-title">App</span>
        <span class="badge badge-warn">{app_status}</span>
      </li>
    </ol>
    <div class="owner-box">
      <p class="owner-note">If you own this app, sign in to the Solid console to choose a plan or add capacity.</p>
      <a class="btn" href="{CONSOLE_URL}">Open Solid console</a>
    </div>
    <footer>
      <span class="meta-item">Host: {host_esc}</span>
      <span class="meta-item">Time: {ts_esc}</span>
      <span class="meta-item">Request ID: {req_id_esc}</span>
    </footer>
  </main>
</body>
</html>"#
    )
}

/// Builds a complete HTTP 503 Service Unavailable response with strict headers,
/// content negotiation (HTML vs JSON), `HEAD` empty-body compliance, and optional `Retry-After`.
pub fn build_unavailable_response_at(
    kind: PublicUnavailableKind,
    validated_host: &str,
    method: &str,
    accept_header: Option<&str>,
    now_epoch_s: u64,
    request_id: Option<&str>,
) -> hyper::Response<Full<Bytes>> {
    let req_id = request_id
        .map(ToString::to_string)
        .unwrap_or_else(generate_request_id);
    let wants_json = accept_prefers_json(accept_header);
    let (content_type, body_str) = if wants_json {
        (
            "application/json; charset=utf-8",
            render_unavailable_json(kind, validated_host, now_epoch_s, &req_id),
        )
    } else {
        (
            "text/html; charset=utf-8",
            render_unavailable_html(kind, validated_host, now_epoch_s, &req_id),
        )
    };
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let body_bytes = if is_head {
        Bytes::new()
    } else {
        Bytes::from(body_str.into_bytes())
    };

    let mut builder = hyper::Response::builder()
        .status(503)
        .header("content-type", content_type)
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("x-robots-tag", "noindex")
        .header("referrer-policy", "no-referrer")
        .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
        .header("strict-transport-security", crate::DEFAULT_HSTS)
        .header("vary", "Accept")
        .header("cache-control", "no-store")
        .header("content-security-policy", ERROR_PAGE_CSP)
        .header("x-solid-request-id", req_id);

    if let Some(retry_s) = kind.retry_after_secs() {
        builder = builder.header("retry-after", retry_s.to_string());
    }

    builder.body(Full::new(body_bytes)).unwrap()
}

pub fn build_unavailable_response(
    kind: PublicUnavailableKind,
    validated_host: &str,
    method: &str,
    accept_header: Option<&str>,
) -> hyper::Response<Full<Bytes>> {
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    build_unavailable_response_at(kind, validated_host, method, accept_header, now_s, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt as _;

    fn assert_no_banned_terms(haystack: &str, context: &str) {
        let lower = haystack.to_ascii_lowercase();
        for banned in BANNED_PUBLIC_TERMS {
            assert!(
                !lower.contains(banned),
                "banned term '{banned}' found in {context}: {haystack}"
            );
        }
    }

    #[test]
    fn utc_formatting_handles_leap_years_and_epoch() {
        assert_eq!(format_utc_display(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        // 2024-02-29 23:59:59 UTC = 1709251199
        assert_eq!(format_utc_display(1_709_251_199), "2024-02-29 23:59:59 UTC");
        assert_eq!(format_utc_iso8601(1_709_251_199), "2024-02-29T23:59:59Z");
    }

    #[test]
    fn accept_negotiation_prefers_json_correctly() {
        assert!(!accept_prefers_json(None));
        assert!(!accept_prefers_json(Some("text/html,application/xhtml+xml,*/*;q=0.8")));
        assert!(!accept_prefers_json(Some("text/html, application/json;q=0.5")));
        assert!(accept_prefers_json(Some("application/json")));
        assert!(accept_prefers_json(Some("application/json, text/plain;q=0.9")));
        assert!(accept_prefers_json(Some("text/html;q=0.5, application/json;q=0.9")));
    }

    #[tokio::test]
    async fn all_three_cases_html_json_head_headers_retry_after_and_banned_terms() {
        let cases = [
            (PublicUnavailableKind::TrialEnded, None),
            (PublicUnavailableKind::NoActivePlan, None),
            (
                PublicUnavailableKind::UsageLimitReached(UsageLimitSubtype::MonthlyAllowance {
                    retry_after_secs: Some(3600),
                }),
                Some("3600"),
            ),
            (
                PublicUnavailableKind::UsageLimitReached(UsageLimitSubtype::MonthlyAllowance {
                    retry_after_secs: None,
                }),
                None,
            ),
            (
                PublicUnavailableKind::UsageLimitReached(UsageLimitSubtype::ShortTermThroughput),
                Some("15"),
            ),
            (
                PublicUnavailableKind::UsageLimitReached(UsageLimitSubtype::StorageLimit),
                None,
            ),
        ];

        let ts = 1_798_790_400; // 2027-01-01 08:00:00 UTC
        for (kind, expected_retry) in cases {
            // HTML response
            let html_resp = build_unavailable_response_at(
                kind,
                "fast-wired-panda.grexie.dev",
                "GET",
                Some("text/html"),
                ts,
                Some("req_test123"),
            );
            assert_eq!(html_resp.status().as_u16(), 503);
            assert_eq!(
                html_resp.headers().get("retry-after").and_then(|v| v.to_str().ok()),
                expected_retry
            );
            assert_eq!(
                html_resp.headers().get("x-content-type-options").unwrap(),
                "nosniff"
            );
            assert_eq!(html_resp.headers().get("x-robots-tag").unwrap(), "noindex");
            assert_eq!(
                html_resp.headers().get("referrer-policy").unwrap(),
                "no-referrer"
            );
            assert_eq!(html_resp.headers().get("vary").unwrap(), "Accept");
            assert_eq!(html_resp.headers().get("cache-control").unwrap(), "no-store");
            assert_eq!(
                html_resp.headers().get("content-security-policy").unwrap(),
                ERROR_PAGE_CSP
            );
            assert_eq!(
                html_resp.headers().get("x-solid-request-id").unwrap(),
                "req_test123"
            );
            for (k, v) in html_resp.headers() {
                assert_no_banned_terms(
                    &format!("{}: {}", k.as_str(), v.to_str().unwrap_or("")),
                    "HTML headers",
                );
            }
            let html_bytes = html_resp.into_body().collect().await.unwrap().to_bytes();
            let html = String::from_utf8(html_bytes.to_vec()).unwrap();
            assert!(html.contains("<html lang=\"en-GB\">"));
            assert_eq!(html.matches("<h1>").count(), 1);
            assert!(html.contains("<main>"));
            assert!(html.contains("<ol class=\"diagram\""));
            assert!(html.contains("Visitor"));
            assert!(html.contains("Solid Hosted edge"));
            assert!(html.contains("Open Solid console"));
            assert!(html.contains(CONSOLE_URL));
            assert!(html.contains("req_test123"));
            assert!(html.contains("fast-wired-panda.grexie.dev"));
            assert!(html.contains("2027-01-01 08:00:00 UTC"));
            assert!(!html.contains("<script"));
            assert_no_banned_terms(&html, "HTML body");

            // JSON response
            let json_resp = build_unavailable_response_at(
                kind,
                "fast-wired-panda.grexie.dev",
                "GET",
                Some("application/json"),
                ts,
                Some("req_test123"),
            );
            assert_eq!(json_resp.status().as_u16(), 503);
            assert_eq!(
                json_resp.headers().get("retry-after").and_then(|v| v.to_str().ok()),
                expected_retry
            );
            let json_bytes = json_resp.into_body().collect().await.unwrap().to_bytes();
            let json_str = String::from_utf8(json_bytes.to_vec()).unwrap();
            assert_no_banned_terms(&json_str, "JSON body");
            let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
            assert_eq!(v["error"]["code"], "app_temporarily_unavailable");
            assert_eq!(v["error"]["message"], kind.headline());
            assert_eq!(v["error"]["description"], kind.body_text());
            assert_eq!(v["error"]["host"], "fast-wired-panda.grexie.dev");
            assert_eq!(v["error"]["timestamp"], "2027-01-01T08:00:00Z");
            assert_eq!(v["error"]["request_id"], "req_test123");
            assert_eq!(v["error"]["console_url"], CONSOLE_URL);

            // HEAD response: exact 503 + headers + empty body
            let head_resp = build_unavailable_response_at(
                kind,
                "fast-wired-panda.grexie.dev",
                "HEAD",
                Some("text/html"),
                ts,
                Some("req_test123"),
            );
            assert_eq!(head_resp.status().as_u16(), 503);
            assert_eq!(
                head_resp.headers().get("x-solid-request-id").unwrap(),
                "req_test123"
            );
            let head_body = head_resp.into_body().collect().await.unwrap().to_bytes();
            assert!(head_body.is_empty(), "HEAD must have empty body");
        }
    }

    #[test]
    fn host_xss_is_rejected_and_escaped() {
        let validated = resolve_validated_tenant_host(
            &["safe-app.grexie.dev".to_string()],
            "<script>alert(1)</script>.evil",
        );
        assert_eq!(validated, "safe-app.grexie.dev");

        // Even if someone calls render directly with special chars, HTML escaping neutralises them.
        let html = render_unavailable_html(
            PublicUnavailableKind::NoActivePlan,
            "<img src=x onerror=alert(1)>",
            0,
            "req_1",
        );
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    }
}
