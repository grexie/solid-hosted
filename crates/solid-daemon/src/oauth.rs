//! MCP OAuth 2.1 + PKCE (RFC 9728, RFC 8414, RFC 7591) backed by Solid Hosted Passkeys.
//!
//! Security hardening (SOLID-002):
//! - Zero inline `<script>` or `<style>` execution on `/oauth/authorize`; strict CSP
//!   (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'`)
//! - Request payload passed via HTML/JSON-escaped `<script id="oauth-req" type="application/json">`
//!   parsed by static `/oauth/authorize.js`, and all dynamic DOM updates use `.textContent` (never `.innerHTML`).
//! - Registered `client_id` + exact `redirect_uri` match + mandatory PKCE `S256` enforced on
//!   `/oauth/authorize`, `/oauth/approve`, AND `/oauth/token` (requiring `client_id`, `redirect_uri`, `code_verifier`).
//! - Single-use authorization codes consumed atomically via DynamoDB conditional `DeleteItem` (`SOLID-002`).
//! - `/oauth/register` enforces per-IP rate limiting, bounded storage, valid `redirect_uris`, and 30-day TTL.

use crate::api::resolve_caller;
use crate::passkey::PasskeyAuth;
use crate::{json_resp, SolidDaemon};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::Full;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solid_hosted_egress::constant_time_eq;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const AUTH_CODE_TTL_SECS: u64 = 300;
const OAUTH_CLIENT_TTL_SECS: u64 = 30 * 24 * 3600; // 30 days
const MAX_OAUTH_CLIENTS: usize = 4096;
const MAX_OAUTH_CODES: usize = 8192;
const MAX_REDIRECT_URIS_PER_CLIENT: usize = 10;
const REGISTER_RATE_LIMIT_PER_MIN: usize = 10;
const REGISTER_RATE_WINDOW: Duration = Duration::from_secs(60);

const OAUTH_AUTHORIZE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

const OAUTH_AUTHORIZE_CSS: &str = r#"body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display",sans-serif; background:#fbfbfd; color:#1d1d1f; display:grid; place-items:center; min-height:100vh; padding:24px; }
.card { background:#fff; border:1px solid rgba(0,0,0,0.08); border-radius:28px; padding:36px; max-width:460px; width:100%; box-shadow:0 20px 60px rgba(0,0,0,0.08); }
.mark { width:36px; height:36px; border-radius:10px; background:#1d1d1f; color:#fff; display:inline-grid; place-items:center; font-weight:700; margin-bottom:14px; }
h1 { margin:0 0 8px; font-size:24px; letter-spacing:-0.03em; }
p { margin:0 0 18px; color:#6e6e73; font-size:14.5px; line-height:1.5; }
.box { background:#f5f5f7; border-radius:14px; padding:14px 16px; font-size:13px; margin-bottom:20px; word-break:break-all; }
.cb-meta { color:#6e6e73; margin-top:6px; font-size:12px; }
.btn { width:100%; padding:13px 20px; border-radius:980px; border:none; font-size:15px; font-weight:600; cursor:pointer; background:#0071e3; color:#fff; font-family:inherit; }
.btn:hover { background:#0077ed; }
.btn-sub { margin-top:10px; background:#f5f5f7; color:#1d1d1f; }
.hidden { display:none; }
.err { color:#d70015; font-size:13px; margin-top:12px; display:none; }
.err.visible { display:block; }
"#;

const OAUTH_AUTHORIZE_JS: &str = r#"(() => {
  const reqNode = document.getElementById("oauth-req");
  const OAUTH_REQ = reqNode ? JSON.parse(reqNode.textContent || "{}") : {};
  let signedIn = false;

  function b64uToBytes(s) {
    const p = "=".repeat((4 - (s.length % 4)) % 4);
    const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + p);
    return Uint8Array.from(b, (c) => c.charCodeAt(0));
  }
  function bytesToB64u(buf) {
    const b = new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  function showErr(m) {
    const e = document.getElementById("err");
    if (!e) return;
    e.textContent = m;
    e.classList.add("visible");
  }

  async function checkMe() {
    const who = document.getElementById("who");
    const btnApprove = document.getElementById("btn-approve");
    const btnSwitch = document.getElementById("btn-switch");
    try {
      const r = await fetch("/api/auth/me", { credentials: "same-origin" });
      if (r.ok) {
        const me = await r.json();
        signedIn = true;
        who.textContent = "";
        who.appendChild(document.createTextNode("Signed in as "));
        const strong = document.createElement("strong");
        strong.textContent = "@" + String(me.user?.username || "");
        who.appendChild(strong);
        who.appendChild(
          document.createTextNode(
            " (" + String(me.org?.org_name || "") + " · " + String(me.user?.role || "") + ")"
          )
        );
        btnApprove.textContent = "Approve & Connect MCP";
        btnSwitch.classList.remove("hidden");
        return;
      }
    } catch (_) {}
    signedIn = false;
    who.textContent = "Not signed in yet — tap below to authenticate with your Passkey.";
  }

  async function passkeySignIn() {
    const opts = await (await fetch("/api/auth/login/options", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{}"
    })).json();
    const cred = await navigator.credentials.get({
      publicKey: { ...opts, challenge: b64uToBytes(opts.challenge) }
    });
    const vr = await fetch("/api/auth/login/verify", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challenge: opts.challenge,
        id: cred.id,
        client_data_json: bytesToB64u(cred.response.clientDataJSON),
        authenticator_data: bytesToB64u(cred.response.authenticatorData),
        signature: bytesToB64u(cred.response.signature)
      })
    });
    if (!vr.ok) {
      const d = await vr.json();
      throw new Error(d.error || "Passkey login failed");
    }
    signedIn = true;
  }

  async function approve() {
    const r = await fetch("/oauth/approve", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(OAUTH_REQ)
    });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || "Approval failed");
    window.location.href = d.redirect_to;
  }

  document.getElementById("btn-approve").addEventListener("click", async () => {
    try {
      if (!signedIn) await passkeySignIn();
      await approve();
    } catch (e) {
      showErr(e.message || String(e));
    }
  });
  document.getElementById("btn-switch").addEventListener("click", async () => {
    try {
      await passkeySignIn();
      await approve();
    } catch (e) {
      showErr(e.message || String(e));
    }
  });
  checkMe();
})();
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub created_at_epoch_s: u64,
    #[serde(default)]
    pub expires_at_epoch_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthAuthCode {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub org_id: String,
    pub user_id: String,
    pub expires_at_epoch_s: u64,
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Clone, Default)]
pub struct OAuthStore {
    clients: Arc<RwLock<HashMap<String, OAuthClient>>>,
    codes: Arc<RwLock<HashMap<String, OAuthAuthCode>>>,
    reg_rate_limits: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
}

impl OAuthStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow_register(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut map = self.reg_rate_limits.lock().unwrap();
        if map.len() > 4096 {
            map.retain(|_, q| {
                q.back()
                    .map(|t| now.duration_since(*t) < REGISTER_RATE_WINDOW)
                    .unwrap_or(false)
            });
            if map.len() > 4096 {
                map.clear();
            }
        }
        let q = map.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= REGISTER_RATE_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= REGISTER_RATE_LIMIT_PER_MIN {
            return false;
        }
        q.push_back(now);
        true
    }

    pub fn upsert_client(&self, c: OAuthClient) {
        let now = now_s();
        let mut map = self.clients.write().unwrap();
        if map.len() >= MAX_OAUTH_CLIENTS {
            map.retain(|_, v| v.expires_at_epoch_s == 0 || v.expires_at_epoch_s >= now);
            if map.len() >= MAX_OAUTH_CLIENTS {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, v)| v.created_at_epoch_s)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(c.client_id.clone(), c);
    }

    pub fn get_client(&self, id: &str) -> Option<OAuthClient> {
        let now = now_s();
        self.clients
            .read()
            .unwrap()
            .get(id)
            .filter(|c| c.expires_at_epoch_s == 0 || c.expires_at_epoch_s >= now)
            .cloned()
    }

    pub fn insert_code(&self, c: OAuthAuthCode) {
        let now = now_s();
        let mut map = self.codes.write().unwrap();
        if map.len() >= MAX_OAUTH_CODES {
            map.retain(|_, v| v.expires_at_epoch_s >= now);
            if map.len() >= MAX_OAUTH_CODES {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at_epoch_s)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(c.code.clone(), c);
    }

    /// Atomically removes and returns an authorization code once (in-memory single-use guarantee).
    pub fn consume_code(&self, code: &str) -> Option<OAuthAuthCode> {
        self.codes.write().unwrap().remove(code)
    }
}

async fn load_registered_client(daemon: &SolidDaemon, client_id: &str) -> Option<OAuthClient> {
    let trimmed = client_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(c) = daemon.oauth.get_client(trimmed) {
        return Some(c);
    }
    if let Some(store) = &daemon.control_store {
        if let Ok(Some(c)) = store
            .load_json_item::<OAuthClient>(&format!("OAUTH_CLIENT#{trimmed}"), "OAUTH_CLIENT")
            .await
        {
            if c.expires_at_epoch_s == 0 || c.expires_at_epoch_s >= now_s() {
                daemon.oauth.upsert_client(c.clone());
                return Some(c);
            }
        }
    }
    None
}

fn validate_pkce_challenge_s256(challenge: &str, method: &str) -> Result<(), &'static str> {
    if method != "S256" {
        return Err("code_challenge_method must be 'S256'");
    }
    if challenge.len() < 43
        || challenge.len() > 128
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("valid S256 PKCE code_challenge (43..=128 base64url chars) is required");
    }
    Ok(())
}

pub fn unauthorized_mcp_response() -> hyper::Response<Full<Bytes>> {
    let base = public_base_url();
    hyper::Response::builder()
        .status(401)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .header(
            "www-authenticate",
            format!(
                r#"Bearer realm="solid-hosted", resource_metadata="{base}/.well-known/oauth-protected-resource""#
            ),
        )
        .body(Full::new(Bytes::from_static(
            br#"{"jsonrpc":"2.0","error":{"code":-32001,"message":"Unauthorized: authenticate via OAuth Passkey flow or Bearer sh_live_... token"}}"#,
        )))
        .unwrap()
}

pub async fn maybe_handle_oauth_route(
    daemon: &SolidDaemon,
    method: &hyper::Method,
    path: &str,
    query: &str,
    headers: &hyper::HeaderMap,
    body: Bytes,
) -> Option<hyper::Response<Full<Bytes>>> {
    maybe_handle_oauth_route_with_ip(
        daemon,
        method,
        path,
        query,
        headers,
        body,
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    )
    .await
}

pub async fn maybe_handle_oauth_route_with_ip(
    daemon: &SolidDaemon,
    method: &hyper::Method,
    path: &str,
    query: &str,
    headers: &hyper::HeaderMap,
    body: Bytes,
    client_ip: IpAddr,
) -> Option<hyper::Response<Full<Bytes>>> {
    let base = public_base_url();

    // 0. Static non-inline JS & CSS assets for `/oauth/authorize` (eliminating `unsafe-inline` CSP!)
    if path == "/oauth/authorize.js" && method == hyper::Method::GET {
        return Some(
            hyper::Response::builder()
                .status(200)
                .header("content-type", "application/javascript; charset=utf-8")
                .header("cache-control", "public, max-age=300")
                .header("x-content-type-options", "nosniff")
                .body(Full::new(Bytes::from_static(OAUTH_AUTHORIZE_JS.as_bytes())))
                .unwrap(),
        );
    }
    if path == "/oauth/authorize.css" && method == hyper::Method::GET {
        return Some(
            hyper::Response::builder()
                .status(200)
                .header("content-type", "text/css; charset=utf-8")
                .header("cache-control", "public, max-age=300")
                .header("x-content-type-options", "nosniff")
                .body(Full::new(Bytes::from_static(OAUTH_AUTHORIZE_CSS.as_bytes())))
                .unwrap(),
        );
    }

    // 1. RFC 9728 Protected Resource Metadata
    if (path == "/.well-known/oauth-protected-resource"
        || path == "/.well-known/oauth-protected-resource/mcp")
        && method == hyper::Method::GET
    {
        return Some(json_resp(
            200,
            &serde_json::json!({
                "resource": format!("{base}/mcp"),
                "authorization_servers": [base],
                "bearer_methods_supported": ["header"],
                "scopes_supported": [
                    "apps:read", "apps:write", "apps:deploy",
                    "env:app", "env:org", "storage:write",
                    "domains:write", "users:manage", "debug:read", "billing:checkout"
                ]
            })
            .to_string(),
        ));
    }

    // 2. RFC 8414 Authorization Server Metadata (+ OpenID discovery alias)
    if (path == "/.well-known/oauth-authorization-server"
        || path == "/.well-known/openid-configuration")
        && method == hyper::Method::GET
    {
        return Some(json_resp(
            200,
            &serde_json::json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/oauth/authorize"),
                "token_endpoint": format!("{base}/oauth/token"),
                "registration_endpoint": format!("{base}/oauth/register"),
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
                "scopes_supported": [
                    "apps:read", "apps:write", "apps:deploy",
                    "env:app", "env:org", "storage:write",
                    "domains:write", "users:manage", "debug:read", "billing:checkout"
                ]
            })
            .to_string(),
        ));
    }

    // 3. RFC 7591 Dynamic Client Registration (rate-limited, bounded, strict redirect_uris, 30-day TTL)
    if path == "/oauth/register" && method == hyper::Method::POST {
        if !daemon.oauth.allow_register(client_ip) {
            return Some(json_resp(
                429,
                r#"{"error":"rate_limit_exceeded","error_description":"too many client registrations; retry later"}"#,
            ));
        }
        #[derive(Deserialize)]
        struct RegReq {
            #[serde(default)]
            client_name: Option<String>,
            #[serde(default)]
            redirect_uris: Vec<String>,
        }
        let Ok(req) = serde_json::from_slice::<RegReq>(&body) else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_client_metadata","error_description":"invalid JSON body"}"#,
            ));
        };
        if req.redirect_uris.is_empty() || req.redirect_uris.len() > MAX_REDIRECT_URIS_PER_CLIENT {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_redirect_uri","error_description":"1..=10 valid redirect_uris required"}"#,
            ));
        }
        for uri in &req.redirect_uris {
            if !is_allowed_redirect_uri(uri) {
                return Some(json_resp(
                    400,
                    r#"{"error":"invalid_redirect_uri","error_description":"redirect_uri uses disallowed scheme or syntax"}"#,
                ));
            }
        }
        let now = now_s();
        let exp = now.saturating_add(OAUTH_CLIENT_TTL_SECS);
        let client_id = format!("cid_{}", PasskeyAuth::random_hex(12));
        let clean_name: String = req
            .client_name
            .unwrap_or_else(|| "MCP Client".to_string())
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        let client = OAuthClient {
            client_id: client_id.clone(),
            client_name: if clean_name.is_empty() {
                "MCP Client".to_string()
            } else {
                clean_name
            },
            redirect_uris: req.redirect_uris,
            created_at_epoch_s: now,
            expires_at_epoch_s: exp,
        };
        daemon.oauth.upsert_client(client.clone());
        if let Some(store) = &daemon.control_store {
            let _ = store
                .save_json_item_with_ttl(
                    &format!("OAUTH_CLIENT#{client_id}"),
                    "OAUTH_CLIENT",
                    &client,
                    exp,
                )
                .await;
        }
        return Some(json_resp(
            201,
            &serde_json::json!({
                "client_id": client.client_id,
                "client_name": client.client_name,
                "redirect_uris": client.redirect_uris,
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
                "client_id_issued_at": client.created_at_epoch_s,
                "client_id_expires_at": client.expires_at_epoch_s
            })
            .to_string(),
        ));
    }

    // 4. OAuth Authorize Page (Passkey-only consent UI; enforces registered client_id, exact redirect_uri, PKCE S256)
    if path == "/oauth/authorize" && method == hyper::Method::GET {
        let params = parse_form_or_query(query);
        let response_type = params
            .get("response_type")
            .map(String::as_str)
            .unwrap_or("code");
        if response_type != "code" {
            return Some(json_resp(
                400,
                r#"{"error":"unsupported_response_type","error_description":"only response_type=code is supported"}"#,
            ));
        }
        let client_id = params.get("client_id").cloned().unwrap_or_default();
        let redirect_uri = params.get("redirect_uri").cloned().unwrap_or_default();
        let state = params.get("state").cloned().unwrap_or_default();
        let raw_scope = params.get("scope").cloned().unwrap_or_default();
        let code_challenge = params.get("code_challenge").cloned().unwrap_or_default();
        let code_challenge_method = params
            .get("code_challenge_method")
            .cloned()
            .unwrap_or_default();

        let requested_scopes = filter_supported_scopes(&raw_scope);

        let Some(client) = load_registered_client(daemon, &client_id).await else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_client","error_description":"unregistered or expired client_id"}"#,
            ));
        };
        if !is_allowed_redirect_uri(&redirect_uri)
            || !client.redirect_uris.iter().any(|u| u == &redirect_uri)
        {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_request","error_description":"redirect_uri is not registered for this client_id"}"#,
            ));
        }
        if let Err(desc) = validate_pkce_challenge_s256(&code_challenge, &code_challenge_method) {
            return Some(json_resp(
                400,
                &serde_json::json!({
                    "error": "invalid_request",
                    "error_description": desc
                })
                .to_string(),
            ));
        }

        let html = render_authorize_html(
            &client.client_id,
            &client.client_name,
            &redirect_uri,
            &state,
            &requested_scopes.join(" "),
            &code_challenge,
            &code_challenge_method,
        );
        return Some(
            hyper::Response::builder()
                .status(200)
                .header("content-type", "text/html; charset=utf-8")
                .header("cache-control", "no-store")
                .header("content-security-policy", OAUTH_AUTHORIZE_CSP)
                .header("x-content-type-options", "nosniff")
                .header("x-frame-options", "DENY")
                .header("referrer-policy", "no-referrer")
                .body(Full::new(Bytes::from(html.into_bytes())))
                .unwrap(),
        );
    }

    // 5. OAuth Approve (called by Passkey-signed-in user on /oauth/authorize -> issues one-time code)
    if path == "/oauth/approve" && method == hyper::Method::POST {
        if let Err(resp) = crate::api::enforce_cookie_mutation_csrf_if_cookie(headers, false) {
            return Some(resp);
        }
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(401, r#"{"error":"sign in with your Passkey first"}"#));
        };
        #[derive(Deserialize)]
        struct ApproveReq {
            client_id: String,
            redirect_uri: String,
            #[serde(default)]
            state: String,
            #[serde(default)]
            scope: String,
            code_challenge: String,
            code_challenge_method: String,
        }
        let Ok(req) = serde_json::from_slice::<ApproveReq>(&body) else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_request","error_description":"invalid approve payload (client_id, redirect_uri, code_challenge, code_challenge_method required)"}"#,
            ));
        };
        let approved_scopes = match parse_and_validate_scopes(&req.scope) {
            Ok(s) => s,
            Err(bad) => {
                return Some(json_resp(
                    400,
                    &serde_json::json!({
                        "error": "invalid_scope",
                        "error_description": format!("unsupported OAuth scope '{bad}'")
                    })
                    .to_string(),
                ));
            }
        };
        let Some(client) = load_registered_client(daemon, &req.client_id).await else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_client","error_description":"unregistered or expired client_id"}"#,
            ));
        };
        if !is_allowed_redirect_uri(&req.redirect_uri)
            || !client.redirect_uris.iter().any(|u| u == &req.redirect_uri)
        {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_request","error_description":"redirect_uri is not registered for this client_id"}"#,
            ));
        }
        if let Err(desc) =
            validate_pkce_challenge_s256(&req.code_challenge, &req.code_challenge_method)
        {
            return Some(json_resp(
                400,
                &serde_json::json!({
                    "error": "invalid_request",
                    "error_description": desc
                })
                .to_string(),
            ));
        }

        let code = format!("ac_{}", PasskeyAuth::random_hex(24));
        let exp = now_s().saturating_add(AUTH_CODE_TTL_SECS);
        let rec = OAuthAuthCode {
            code: code.clone(),
            client_id: client.client_id,
            redirect_uri: req.redirect_uri.clone(),
            code_challenge: req.code_challenge,
            code_challenge_method: req.code_challenge_method,
            org_id: ctx.org.account_id.clone(),
            user_id: ctx.user.user_id.clone(),
            expires_at_epoch_s: exp,
            scopes: approved_scopes,
        };
        if let Some(store) = &daemon.control_store {
            if let Err(e) = store
                .save_json_item_with_ttl(
                    &format!("OAUTH_CODE#{code}"),
                    "OAUTH_CODE",
                    &rec,
                    exp.saturating_add(60),
                )
                .await
            {
                tracing::error!("failed to persist OAuth auth code: {e:#}");
                return Some(json_resp(
                    500,
                    r#"{"error":"server_error","error_description":"failed to issue authorization code"}"#,
                ));
            }
        } else {
            daemon.oauth.insert_code(rec);
        }

        let sep = if req.redirect_uri.contains('?') { "&" } else { "?" };
        let redirect_to = if req.state.is_empty() {
            format!("{}{sep}code={code}", req.redirect_uri)
        } else {
            format!(
                "{}{sep}code={code}&state={}",
                req.redirect_uri,
                url_encode(&req.state)
            )
        };
        return Some(json_resp(
            200,
            &serde_json::json!({ "redirect_to": redirect_to }).to_string(),
        ));
    }

    // 6. OAuth Token Exchange (`POST /oauth/token`, mandatory client_id + redirect_uri + PKCE S256 + atomic single-use!)
    if path == "/oauth/token" && method == hyper::Method::POST {
        let params: HashMap<String, String> =
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                v.as_object()
                    .map(|m| {
                        m.iter()
                            .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                parse_form_or_query(&String::from_utf8_lossy(&body))
            };

        let grant = params.get("grant_type").map(|s| s.as_str()).unwrap_or("");
        if grant != "authorization_code" {
            return Some(json_resp(
                400,
                r#"{"error":"unsupported_grant_type","error_description":"only authorization_code is supported"}"#,
            ));
        }
        let code = params.get("code").map(|s| s.as_str()).unwrap_or("");
        let client_id = params.get("client_id").map(|s| s.as_str()).unwrap_or("");
        let redirect_uri = params.get("redirect_uri").map(|s| s.as_str()).unwrap_or("");
        let verifier = params.get("code_verifier").map(|s| s.as_str()).unwrap_or("");

        if code.is_empty() || client_id.is_empty() || redirect_uri.is_empty() || verifier.is_empty()
        {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_request","error_description":"code, client_id, redirect_uri, and code_verifier are all required"}"#,
            ));
        }

        // SOLID-002: Atomically consume authorization code (conditional DynamoDB DeleteItem in cluster mode,
        // or atomic HashMap::remove in single-node/test mode). Guarantees zero cross-replica replay!
        let rec_opt = if let Some(store) = &daemon.control_store {
            let _ = daemon.oauth.consume_code(code);
            store
                .consume_json_item_atomic::<OAuthAuthCode>(&format!("OAUTH_CODE#{code}"), "OAUTH_CODE")
                .await
                .ok()
                .flatten()
        } else {
            daemon.oauth.consume_code(code)
        };

        let Some(rec) = rec_opt else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_grant","error_description":"invalid or already used authorization code"}"#,
            ));
        };
        if now_s() > rec.expires_at_epoch_s {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_grant","error_description":"authorization code expired"}"#,
            ));
        }
        if client_id != rec.client_id {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_grant","error_description":"client_id mismatch"}"#,
            ));
        }
        if redirect_uri != rec.redirect_uri {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_grant","error_description":"redirect_uri mismatch"}"#,
            ));
        }
        if rec.code_challenge_method != "S256" || !verify_pkce_s256(verifier, &rec.code_challenge) {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_grant","error_description":"PKCE S256 verification failed"}"#,
            ));
        }

        // SOLID-002: Hydrate user & org from DynamoDB on cold replicas before issuing the MCP token!
        if daemon.accounts.get_user(&rec.user_id).is_none() {
            if let Some(store) = &daemon.control_store {
                if let Ok(Some(u)) = store.load_user(&rec.user_id).await {
                    daemon.accounts.upsert_user(u);
                }
            }
        }
        if daemon.accounts.get_account(&rec.org_id).is_none() {
            if let Some(store) = &daemon.control_store {
                if let Ok(Some(acc)) = store.load_account(&rec.org_id).await {
                    daemon.accounts.upsert_account(acc);
                }
            }
        }
        let Some(user) = daemon.accounts.get_user(&rec.user_id).filter(|u| u.enabled) else {
            return Some(json_resp(
                400,
                r#"{"error":"access_denied","error_description":"user disabled or not found"}"#,
            ));
        };

        let client_name = load_registered_client(daemon, &rec.client_id)
            .await
            .map(|c| c.client_name)
            .unwrap_or_else(|| "MCP OAuth Client".into());
        let requested_scopes = if rec.scopes.is_empty() {
            None
        } else {
            Some(rec.scopes.as_slice())
        };
        let (raw_token, tok_rec) = daemon.passkey.build_mcp_token_with_scopes(
            &rec.org_id,
            &user,
            format!("{client_name} (OAuth)"),
            requested_scopes,
        );
        if let Some(store) = &daemon.control_store {
            if let Err(e) = store.save_mcp_token(&tok_rec).await {
                tracing::error!("oauth token persistence failed: {e:#}");
                return Some(json_resp(
                    503,
                    r#"{"error":"temporarily_unavailable","error_description":"auth store write failed"}"#,
                ));
            }
        }
        daemon.accounts.upsert_mcp_token(tok_rec.clone());
        return Some(json_resp(
            200,
            &serde_json::json!({
                "access_token": raw_token,
                "token_type": "Bearer",
                "expires_in": 2_592_000,
                "scope": tok_rec.scopes.join(" ")
            })
            .to_string(),
        ));
    }

    None
}

pub fn verify_pkce_s256(code_verifier: &str, expected_challenge: &str) -> bool {
    if code_verifier.len() < 43
        || code_verifier.len() > 128
        || !code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let digest = Sha256::digest(code_verifier.as_bytes());
    let computed = B64U.encode(digest);
    constant_time_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

pub fn is_allowed_redirect_uri(uri: &str) -> bool {
    if uri.is_empty()
        || uri.len() > 2048
        || uri.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || uri.contains('#')
        || uri.contains('\\')
    {
        return false;
    }
    let Ok(parsed) = uri.parse::<http::Uri>() else {
        return false;
    };
    let Some(scheme) = parsed.scheme_str() else {
        return false;
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    let Some(authority) = parsed.authority() else {
        return false;
    };
    // SOLID-002: Strictly reject ANY `@` userinfo in authority (blocks `http://localhost:@evil.com/cb`!).
    if authority.as_str().contains('@') {
        return false;
    }
    let host_lower = authority.host().to_ascii_lowercase();
    if host_lower.is_empty() {
        return false;
    }
    match scheme_lower.as_str() {
        "http" => {
            matches!(host_lower.as_str(), "localhost" | "127.0.0.1" | "[::1]")
        }
        "https" => {
            let trimmed = host_lower.trim_end_matches('.');
            if trimmed.is_empty()
                || trimmed.contains('*')
                || trimmed.starts_with('[')
                || trimmed.parse::<IpAddr>().is_ok()
                || solid_hosted_egress::is_forbidden_hostname(&host_lower)
                || !trimmed.contains('.')
            {
                return false;
            }
            trimmed.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        }
        "vscode" | "antigravity" | "cursor" => {
            !host_lower.contains('*') && !parsed.path().contains("..")
        }
        _ => false,
    }
}

pub(crate) fn public_base_url() -> String {
    std::env::var("SOLID_PUBLIC_URL")
        .unwrap_or_else(|_| "https://solid.grexie.com".to_string())
        .trim_end_matches('/')
        .to_string()
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_form_or_query(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(url_decode(k), url_decode(v));
        }
    }
    map
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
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

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Escapes JSON for safe embedding inside `<script type="application/json">` (SOLID-002):
/// eliminates `</script>`, HTML comment openings, and JS line separators.
pub fn json_escape_for_script_tag(json: &str) -> String {
    json.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('/', "\\/")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn filter_supported_scopes(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split_whitespace() {
        let s = part.trim();
        if solid_hosted_common::ALL_SUPPORTED_OAUTH_SCOPES.contains(&s)
            && !out.iter().any(|x| x == s)
        {
            out.push(s.to_string());
        }
    }
    out
}

fn parse_and_validate_scopes(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in raw.split_whitespace() {
        let s = part.trim();
        if s.is_empty() {
            continue;
        }
        if !solid_hosted_common::ALL_SUPPORTED_OAUTH_SCOPES.contains(&s) {
            return Err(s.to_string());
        }
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

fn render_authorize_html(
    client_id: &str,
    client_name: &str,
    redirect_uri: &str,
    state: &str,
    scope: &str,
    code_challenge: &str,
    code_challenge_method: &str,
) -> String {
    let payload_json = json_escape_for_script_tag(
        &serde_json::json!({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "state": state,
            "scope": scope,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
        })
        .to_string(),
    );
    let esc_name = html_escape(client_name);
    let esc_redir = html_escape(redirect_uri);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Authorize MCP Access — Solid Hosted</title>
<link rel="stylesheet" href="/oauth/authorize.css" />
</head>
<body>
  <div class="card">
    <div class="mark">S</div>
    <h1>Connect {esc_name}</h1>
    <p>Authorize this AI agent to access <strong>Solid Hosted MCP</strong> using your Passkey identity and organisation RBAC role.</p>
    <div class="box">
      <div id="who">Checking Passkey session…</div>
      <div class="cb-meta">Callback: {esc_redir}</div>
    </div>
    <button id="btn-approve" class="btn" type="button">Sign in with Passkey &amp; Authorize</button>
    <button id="btn-switch" class="btn btn-sub hidden" type="button">Use a Different Passkey</button>
    <div id="err" class="err"></div>
  </div>
  <script id="oauth-req" type="application/json">{payload_json}</script>
  <script src="/oauth/authorize.js" defer></script>
</body>
</html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_vector_matches_rfc7636() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verify_pkce_s256(verifier, challenge));
        assert!(!verify_pkce_s256("wrong-verifier", challenge));
        assert!(!verify_pkce_s256("short", challenge));
    }

    #[test]
    fn authorize_html_escapes_script_breakout_and_has_no_inline_script_or_innerhtml() {
        let html = render_authorize_html(
            "cid_1",
            "<img src=x onerror=alert(1)>",
            "https://app.example/cb",
            "</script><script>alert(1)</script>",
            "apps:read debug:read",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "S256",
        );
        assert!(!html.contains("</script><script>"));
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("\\u003c\\/script\\u003e"));
        assert!(html.contains(r#"<script id="oauth-req" type="application/json">"#));
        assert!(html.contains(r#"<script src="/oauth/authorize.js" defer></script>"#));
        assert!(!OAUTH_AUTHORIZE_JS.contains("innerHTML"));
        assert!(!OAUTH_AUTHORIZE_CSP.contains("unsafe-inline"));
    }
}
