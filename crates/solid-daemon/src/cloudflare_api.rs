//! Pure-Rust Cloudflare for SaaS Custom Hostnames API v4 client (`tokio-rustls` + `webpki-roots`).
//!
//! Enables `solid-daemon` to:
//! 1. Provision Cloudflare for SaaS Custom Hostnames when tenants attach custom domains
//!    (`POST /client/v4/zones/{zone_id}/custom_hostnames`), returning real ownership TXT & DCV records.
//! 2. Automatically poll pending custom hostnames (`GET /client/v4/zones/{zone_id}/custom_hostnames?hostname=...`)
//!    and promote them to live routing as soon as BOTH `status == "active"` AND `ssl.status == "active"`.
//! 3. Clean up Cloudflare Custom Hostnames when tenants remove custom domains (`DELETE .../{cf_id}`).

use anyhow::{anyhow, bail, Result};
use async_trait::async_trait;
use solid_hosted_common::{CloudflareHostnameUpdate, DcvValidationMethod};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_CLOUDFLARE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const CLOUDFLARE_API_HOST: &str = "api.cloudflare.com";
const MAX_VERIFICATION_ERRORS: usize = 8;
const MAX_VERIFICATION_ERROR_CHARS: usize = 256;

/// Normalized subset of a Cloudflare Custom Hostname API v4 object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflareHostnameSnapshot {
    pub cf_id: String,
    pub hostname: String,
    /// Top-level Cloudflare status (`"pending"`, `"active"`, `"moved"`, `"deleted"`, `"blocked"`).
    pub status: String,
    /// Nested `ssl.status` (`"initializing"`, `"pending_validation"`, `"pending_issuance"`,
    /// `"pending_deployment"`, `"active"`, `"validation_timed_out"`, etc.).
    pub ssl_status: String,
    /// Ownership verification TXT record (`_cf-custom-hostname.<host>`).
    pub ownership_txt_name: Option<String>,
    pub ownership_txt_value: Option<String>,
    /// Optional DCV TXT record from `ssl.validation_records[0]`.
    pub ssl_txt_name: Option<String>,
    pub ssl_txt_value: Option<String>,
    /// Latest verification / SSL validation error strings from Cloudflare.
    pub verification_errors: Vec<String>,
}

impl CloudflareHostnameSnapshot {
    pub fn to_update(&self) -> CloudflareHostnameUpdate {
        CloudflareHostnameUpdate {
            cf_id: (!self.cf_id.is_empty()).then(|| self.cf_id.clone()),
            status: self.status.clone(),
            ssl_status: self.ssl_status.clone(),
            ownership_txt_name: self.ownership_txt_name.clone(),
            ownership_txt_value: self.ownership_txt_value.clone(),
            ssl_txt_name: self.ssl_txt_name.clone(),
            ssl_txt_value: self.ssl_txt_value.clone(),
            verification_errors: self.verification_errors.clone(),
        }
    }
}

/// Abstract Cloudflare for SaaS Custom Hostnames API client (implemented by `LiveCloudflareApiClient`
/// in production and mockable in unit/integration tests).
#[async_trait]
pub trait CloudflareSaasApi: Send + Sync {
    fn zone_id(&self) -> &str;

    /// Creates a Cloudflare Custom Hostname (idempotently falling back to `GET` if it already
    /// exists in the zone, e.g. Cloudflare error `1406` / HTTP 409).
    async fn create_custom_hostname(
        &self,
        hostname: &str,
        method: DcvValidationMethod,
    ) -> Result<CloudflareHostnameSnapshot>;

    /// Looks up the live Cloudflare Custom Hostname state by exact hostname.
    async fn get_custom_hostname_by_name(
        &self,
        hostname: &str,
    ) -> Result<Option<CloudflareHostnameSnapshot>>;

    /// Deletes a Cloudflare Custom Hostname by its Cloudflare UUID (idempotent on 404).
    async fn delete_custom_hostname(&self, cf_id: &str) -> Result<()>;
}

/// Live pure-Rust Cloudflare API v4 client.
#[derive(Clone)]
pub struct LiveCloudflareApiClient {
    api_token: String,
    zone_id: String,
}

impl LiveCloudflareApiClient {
    pub fn new(api_token: String, zone_id: String) -> Result<Self> {
        let token = api_token.trim().to_string();
        let zone = zone_id.trim().to_string();
        if token.is_empty() || token.eq_ignore_ascii_case("UNSET") {
            bail!("CLOUDFLARE_API_TOKEN is empty or UNSET");
        }
        validate_cf_id(&zone)?;
        if token.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            bail!("CLOUDFLARE_API_TOKEN contains invalid control/whitespace characters");
        }
        Ok(Self {
            api_token: token,
            zone_id: zone,
        })
    }

    /// Constructs a live Cloudflare API client if BOTH `CLOUDFLARE_API_TOKEN` and
    /// `CLOUDFLARE_ZONE_ID` are configured (and neither is the `"UNSET"` sentinel).
    pub fn from_env() -> Option<Self> {
        let token = std::env::var("CLOUDFLARE_API_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("UNSET"))?;
        let zone_id = std::env::var("CLOUDFLARE_ZONE_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("UNSET"))?;
        match Self::new(token, zone_id) {
            Ok(client) => Some(client),
            Err(e) => {
                tracing::warn!("ignoring invalid Cloudflare API configuration: {e:#}");
                None
            }
        }
    }

    async fn https_request(
        &self,
        method: &str,
        path: &str,
        json_body: Option<&str>,
    ) -> Result<(u16, Vec<u8>)> {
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
            TcpStream::connect((CLOUDFLARE_API_HOST, 443)),
        )
        .await
        .map_err(|_| anyhow!("connect to {CLOUDFLARE_API_HOST} timed out"))??;
        let server_name = rustls::pki_types::ServerName::try_from(CLOUDFLARE_API_HOST)?;
        let mut tls = tokio::time::timeout(
            Duration::from_secs(10),
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| anyhow!("TLS handshake with {CLOUDFLARE_API_HOST} timed out"))??;

        let raw_req = if let Some(body) = json_body {
            format!(
                "{method} {path} HTTP/1.1\r\n\
                 Host: {CLOUDFLARE_API_HOST}\r\n\
                 Authorization: Bearer {}\r\n\
                 Accept: application/json\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 User-Agent: solid-hosted-daemon\r\n\
                 Connection: close\r\n\r\n\
                 {body}",
                self.api_token,
                body.len()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\n\
                 Host: {CLOUDFLARE_API_HOST}\r\n\
                 Authorization: Bearer {}\r\n\
                 Accept: application/json\r\n\
                 User-Agent: solid-hosted-daemon\r\n\
                 Connection: close\r\n\r\n",
                self.api_token
            )
        };
        tls.write_all(raw_req.as_bytes()).await?;

        let mut buf = Vec::new();
        let mut tmp = [0u8; 8192];
        let read_res = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let n = tls.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                if buf.len().saturating_add(n) > MAX_CLOUDFLARE_RESPONSE_BYTES {
                    bail!("Cloudflare API response exceeds 2 MiB cap");
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok::<_, anyhow::Error>(())
        })
        .await;
        match read_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => bail!("reading response from {CLOUDFLARE_API_HOST} timed out"),
        }

        let split = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow!("malformed HTTP response from {CLOUDFLARE_API_HOST}"))?;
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
}

#[async_trait]
impl CloudflareSaasApi for LiveCloudflareApiClient {
    fn zone_id(&self) -> &str {
        &self.zone_id
    }

    async fn create_custom_hostname(
        &self,
        hostname: &str,
        method: DcvValidationMethod,
    ) -> Result<CloudflareHostnameSnapshot> {
        let host = validate_hostname_param(hostname)?;
        let path = format!("/client/v4/zones/{}/custom_hostnames", self.zone_id);
        let payload = serde_json::json!({
            "hostname": host,
            "ssl": {
                "method": method.cloudflare_api_method(),
                "type": "dv",
                "settings": {
                    "min_tls_version": "1.2"
                }
            }
        })
        .to_string();
        let (status, body) = self.https_request("POST", &path, Some(&payload)).await?;
        let v: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| anyhow!("invalid JSON from Cloudflare POST custom_hostnames ({status}): {e}"))?;

        if v.get("success").and_then(|b| b.as_bool()) == Some(true) {
            return parse_cloudflare_hostname_value(&v["result"]);
        }

        // Duplicate custom hostname already exists in Cloudflare (HTTP 409 or error code 1406) ->
        // fetch and return the live record idempotently!
        let is_duplicate = status == 409
            || v.get("errors")
                .and_then(|e| e.as_array())
                .map(|arr| {
                    arr.iter()
                        .any(|item| item.get("code").and_then(|c| c.as_u64()) == Some(1406))
                })
                .unwrap_or(false);
        if is_duplicate {
            if let Some(existing) = self.get_custom_hostname_by_name(&host).await? {
                return Ok(existing);
            }
        }

        bail!(
            "Cloudflare POST custom_hostnames failed (HTTP {status}): {}",
            summarize_cf_errors(&v)
        );
    }

    async fn get_custom_hostname_by_name(
        &self,
        hostname: &str,
    ) -> Result<Option<CloudflareHostnameSnapshot>> {
        let host = validate_hostname_param(hostname)?;
        let path = format!(
            "/client/v4/zones/{}/custom_hostnames?hostname={}",
            self.zone_id,
            url_encode(&host)
        );
        let (status, body) = self.https_request("GET", &path, None).await?;
        let v: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| anyhow!("invalid JSON from Cloudflare GET custom_hostnames ({status}): {e}"))?;

        if v.get("success").and_then(|b| b.as_bool()) != Some(true) {
            bail!(
                "Cloudflare GET custom_hostnames failed (HTTP {status}): {}",
                summarize_cf_errors(&v)
            );
        }

        let Some(arr) = v.get("result").and_then(|r| r.as_array()) else {
            return Ok(None);
        };
        for item in arr {
            if item
                .get("hostname")
                .and_then(|h| h.as_str())
                .map(|h| h.trim().trim_end_matches('.').eq_ignore_ascii_case(&host))
                .unwrap_or(false)
            {
                return Ok(Some(parse_cloudflare_hostname_value(item)?));
            }
        }
        Ok(None)
    }

    async fn delete_custom_hostname(&self, cf_id: &str) -> Result<()> {
        let clean_id = validate_cf_id(cf_id)?;
        let path = format!(
            "/client/v4/zones/{}/custom_hostnames/{}",
            self.zone_id, clean_id
        );
        let (status, body) = self.https_request("DELETE", &path, None).await?;
        if status == 404 {
            return Ok(());
        }
        let v: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| anyhow!("invalid JSON from Cloudflare DELETE custom_hostnames ({status}): {e}"))?;
        if v.get("success").and_then(|b| b.as_bool()) == Some(true) {
            return Ok(());
        }
        // Cloudflare error 1436: custom hostname not found -> already deleted.
        let not_found = v
            .get("errors")
            .and_then(|e| e.as_array())
            .map(|arr| {
                arr.iter()
                    .any(|item| item.get("code").and_then(|c| c.as_u64()) == Some(1436))
            })
            .unwrap_or(false);
        if not_found {
            return Ok(());
        }
        bail!(
            "Cloudflare DELETE custom_hostnames/{clean_id} failed (HTTP {status}): {}",
            summarize_cf_errors(&v)
        );
    }
}

/// Parses a single Cloudflare Custom Hostname JSON object (`result` or `result[i]`).
pub fn parse_cloudflare_hostname_value(
    val: &serde_json::Value,
) -> Result<CloudflareHostnameSnapshot> {
    let cf_id = val
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Cloudflare custom hostname object missing 'id'"))?
        .to_string();
    let hostname = val
        .get("hostname")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Cloudflare custom hostname object missing 'hostname'"))?;
    let status = val
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "pending".to_string());
    let ssl_status = val
        .pointer("/ssl/status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "pending_validation".to_string());

    let ownership_txt_name = val
        .pointer("/ownership_verification/name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let ownership_txt_value = val
        .pointer("/ownership_verification/value")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut ssl_txt_name = None;
    let mut ssl_txt_value = None;
    if let Some(records) = val
        .pointer("/ssl/validation_records")
        .and_then(|v| v.as_array())
    {
        for rec in records {
            let n = rec
                .get("txt_name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let v = rec
                .get("txt_value")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let (Some(n), Some(v)) = (n, v) {
                ssl_txt_name = Some(n.to_string());
                ssl_txt_value = Some(v.to_string());
                break;
            }
        }
    }

    let mut verification_errors = Vec::new();
    if let Some(errs) = val.get("verification_errors").and_then(|v| v.as_array()) {
        for e in errs {
            if verification_errors.len() >= MAX_VERIFICATION_ERRORS {
                break;
            }
            if let Some(s) = e.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                verification_errors.push(truncate_chars(s, MAX_VERIFICATION_ERROR_CHARS));
            }
        }
    }
    if let Some(errs) = val
        .pointer("/ssl/validation_errors")
        .and_then(|v| v.as_array())
    {
        for e in errs {
            if verification_errors.len() >= MAX_VERIFICATION_ERRORS {
                break;
            }
            let msg = e
                .get("message")
                .and_then(|v| v.as_str())
                .or_else(|| e.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(m) = msg {
                let t = truncate_chars(m, MAX_VERIFICATION_ERROR_CHARS);
                if !verification_errors.contains(&t) {
                    verification_errors.push(t);
                }
            }
        }
    }

    Ok(CloudflareHostnameSnapshot {
        cf_id,
        hostname,
        status,
        ssl_status,
        ownership_txt_name,
        ownership_txt_value,
        ssl_txt_name,
        ssl_txt_value,
        verification_errors,
    })
}

fn validate_hostname_param(raw: &str) -> Result<String> {
    let clean = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 253
        || !clean.contains('.')
        || !clean
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        bail!("invalid custom hostname '{raw}'");
    }
    Ok(clean)
}

fn validate_cf_id(raw: &str) -> Result<&str> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.len() > 128
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid Cloudflare identifier '{raw}'");
    }
    Ok(clean)
}

fn summarize_cf_errors(v: &serde_json::Value) -> String {
    if let Some(arr) = v.get("errors").and_then(|e| e.as_array()) {
        let parts: Vec<String> = arr
            .iter()
            .filter_map(|item| {
                let code = item.get("code").and_then(|c| c.as_u64());
                let msg = item.get("message").and_then(|m| m.as_str());
                match (code, msg) {
                    (Some(c), Some(m)) => Some(format!("[{c}] {m}")),
                    (None, Some(m)) => Some(m.to_string()),
                    _ => None,
                }
            })
            .collect();
        if !parts.is_empty() {
            return parts.join("; ");
        }
    }
    "unknown Cloudflare API error".to_string()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_active_and_pending_cloudflare_custom_hostname_responses() {
        let active_json = serde_json::json!({
            "id": "88b7402e-e395-4356-a9d4-3c0c8d2f8c2b",
            "hostname": "bounty.fortitude.grexie.com",
            "status": "active",
            "ownership_verification": {
                "type": "txt",
                "name": "_cf-custom-hostname.bounty.fortitude.grexie.com",
                "value": "88b7402e-e395-4356-a9d4-3c0c8d2f8c2b"
            },
            "ssl": {
                "status": "active",
                "method": "txt",
                "type": "dv",
                "validation_records": [
                    {
                        "txt_name": "_acme-challenge.bounty.fortitude.grexie.com",
                        "txt_value": "dcv-token-123"
                    }
                ]
            }
        });
        let snap = parse_cloudflare_hostname_value(&active_json).unwrap();
        assert_eq!(snap.cf_id, "88b7402e-e395-4356-a9d4-3c0c8d2f8c2b");
        assert_eq!(snap.hostname, "bounty.fortitude.grexie.com");
        assert_eq!(snap.status, "active");
        assert_eq!(snap.ssl_status, "active");
        assert_eq!(
            snap.ownership_txt_name.as_deref(),
            Some("_cf-custom-hostname.bounty.fortitude.grexie.com")
        );
        assert_eq!(
            snap.ownership_txt_value.as_deref(),
            Some("88b7402e-e395-4356-a9d4-3c0c8d2f8c2b")
        );
        assert_eq!(
            snap.ssl_txt_name.as_deref(),
            Some("_acme-challenge.bounty.fortitude.grexie.com")
        );
        assert_eq!(snap.ssl_txt_value.as_deref(), Some("dcv-token-123"));
        assert!(snap.verification_errors.is_empty());

        let pending_json = serde_json::json!({
            "id": "11111111-2222-3333-4444-555555555555",
            "hostname": "App.Example.Org.",
            "status": "pending",
            "verification_errors": ["custom hostname does not CNAME to this zone."],
            "ssl": {
                "status": "pending_validation",
                "validation_errors": [
                    { "message": "DNS record not found" }
                ]
            }
        });
        let snap2 = parse_cloudflare_hostname_value(&pending_json).unwrap();
        assert_eq!(snap2.hostname, "app.example.org");
        assert_eq!(snap2.status, "pending");
        assert_eq!(snap2.ssl_status, "pending_validation");
        assert_eq!(snap2.verification_errors.len(), 2);

        // Rejects header/query injection in hostname or ID.
        assert!(validate_hostname_param("evil.com\r\nX-Inject: 1").is_err());
        assert!(validate_hostname_param("evil.com/path").is_err());
        assert!(validate_cf_id("../zones/other").is_err());
    }
}
