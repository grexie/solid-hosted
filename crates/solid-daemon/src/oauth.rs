//! MCP OAuth 2.1 + PKCE (RFC 9728, RFC 8414, RFC 7591, Client ID Metadata Documents)
//! backed by Solid Hosted Passkeys with one-click Passkey onboarding & 40-day Starter trial.
//!
//! Security hardening (SOLID-002):
//! - Zero inline `<script>` or `<style>` execution on `/oauth/authorize` and `/oauth/signup`; strict CSP
//!   (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'`)
//! - Request payload passed via HTML/JSON-escaped `<script id="oauth-req" type="application/json">`
//!   parsed by static `/oauth/authorize.js`, and all dynamic DOM updates use `.textContent` (never `.innerHTML`).
//! - Registered `client_id` (RFC 7591 DCR or SSRF-checked HTTPS CIMD) + exact `redirect_uri` match
//!   + mandatory PKCE `S256` enforced on `/oauth/authorize`, `/oauth/approve`, `/oauth/signup/*`, AND `/oauth/token`.
//! - Single-use authorization codes consumed atomically via DynamoDB conditional `DeleteItem` (`SOLID-002`).
//! - Dynamic OAuth clients & MCP connections are automatically terminated and removed after 3 months
//!   (`INACTIVE_CONNECTION_TTL_SECS`, 90 days) of inactivity.

use crate::api::resolve_caller;
use crate::passkey::{PasskeyAuth, RegisterOptionsReq, RegisterVerifyReq};
use crate::{json_resp, SolidDaemon};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::Full;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solid_hosted_common::{
    generate_three_word_slug, INACTIVE_CONNECTION_TTL_SECS, INACTIVE_TOUCH_THROTTLE_SECS,
    TRIAL_SCOPED_OAUTH_SCOPES,
};
use solid_hosted_egress::constant_time_eq;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const AUTH_CODE_TTL_SECS: u64 = 300;
const SIGNUP_TICKET_TTL_SECS: u64 = 600;
pub const OAUTH_CLIENT_TTL_SECS: u64 = INACTIVE_CONNECTION_TTL_SECS as u64; // 90 days inactivity limit
const CIMD_CACHE_TTL_SECS: u64 = 3_600; // 1 hour metadata cache
const MAX_CIMD_BODY_BYTES: usize = 32 * 1024;
const MAX_OAUTH_CLIENTS: usize = 4096;
const MAX_OAUTH_CODES: usize = 8192;
const MAX_SIGNUP_TICKETS: usize = 4096;
const MAX_REDIRECT_URIS_PER_CLIENT: usize = 10;
const REGISTER_RATE_LIMIT_PER_MIN: usize = 10;
const REGISTER_RATE_WINDOW: Duration = Duration::from_secs(60);

const OAUTH_AUTHORIZE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

const OAUTH_AUTHORIZE_CSS: &str = r#"body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display",sans-serif; background:#fbfbfd; color:#1d1d1f; display:grid; place-items:center; min-height:100vh; padding:24px; }
@media (prefers-color-scheme: dark) {
  body { background:#0c0c0f; color:#f5f5f7; }
  .card { background:#18181d; border-color:rgba(255,255,255,0.12); box-shadow:0 20px 60px rgba(0,0,0,0.45); }
  .mark { background:#f5f5f7; color:#111; }
  p, .cb-meta, .disclosure, label { color:#a1a1aa; }
  .box, .disclosure-box { background:#23232a; }
  .field-input { background:#121217; border-color:rgba(255,255,255,0.16); color:#f5f5f7; }
  .btn-sub { background:#23232a; color:#f5f5f7; }
}
.card { background:#fff; border:1px solid rgba(0,0,0,0.08); border-radius:28px; padding:34px; max-width:480px; width:100%; box-shadow:0 20px 60px rgba(0,0,0,0.08); box-sizing:border-box; }
.mark { width:36px; height:36px; border-radius:10px; background:#1d1d1f; color:#fff; display:inline-grid; place-items:center; font-weight:700; margin-bottom:14px; }
h1 { margin:0 0 8px; font-size:24px; letter-spacing:-0.03em; }
p { margin:0 0 16px; color:#515154; font-size:14.5px; line-height:1.55; }
.box { background:#f5f5f7; border-radius:14px; padding:14px 16px; font-size:13px; margin-bottom:16px; word-break:break-word; }
.disclosure-box { background:#f5f5f7; border-radius:14px; padding:14px 16px; font-size:13px; line-height:1.5; margin-bottom:18px; }
.disclosure-box ul { margin:8px 0 0; padding-left:18px; }
.disclosure-box li { margin:4px 0; }
.cb-meta { color:#6e6e73; margin-top:6px; font-size:12px; word-break:break-all; }
.scopes-meta { color:#6e6e73; margin-top:6px; font-size:12px; }
.fields { display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-bottom:16px; }
@media (max-width: 520px) { .fields { grid-template-columns:1fr; } }
label { display:block; font-size:12px; font-weight:600; color:#515154; margin-bottom:5px; }
.field-input { width:100%; box-sizing:border-box; padding:10px 12px; border-radius:10px; border:1px solid rgba(0,0,0,0.16); background:#fff; color:#1d1d1f; font-size:14px; font-family:inherit; }
.btn { width:100%; padding:13px 20px; border-radius:980px; border:none; font-size:15px; font-weight:600; cursor:pointer; background:#0071e3; color:#fff; font-family:inherit; }
.btn:hover { background:#0077ed; }
.btn:disabled { opacity:0.6; cursor:default; }
.btn-sub { margin-top:10px; background:#f5f5f7; color:#1d1d1f; }
.hidden { display:none; }
.err { color:#d70015; font-size:13px; margin-top:12px; display:none; }
.err.visible { display:block; }
.ok { color:#1a7f37; font-size:13.5px; margin-top:12px; display:none; font-weight:500; }
.ok.visible { display:block; }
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
  function clearErr() {
    const e = document.getElementById("err");
    if (!e) return;
    e.textContent = "";
    e.classList.remove("visible");
  }
  function showOk(m) {
    const o = document.getElementById("ok");
    if (!o) return;
    o.textContent = m;
    o.classList.add("visible");
  }

  const orgInput = document.getElementById("org-name");
  const userInput = document.getElementById("username");
  if (orgInput && OAUTH_REQ.suggested_org_name) {
    orgInput.value = String(OAUTH_REQ.suggested_org_name);
  }
  if (userInput && OAUTH_REQ.suggested_username) {
    userInput.value = String(OAUTH_REQ.suggested_username);
  }

  async function checkMe() {
    const who = document.getElementById("who");
    const onboardPanel = document.getElementById("onboard-panel");
    const btnPrimary = document.getElementById("btn-primary");
    const btnSecondary = document.getElementById("btn-secondary");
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
        if (onboardPanel) onboardPanel.classList.add("hidden");
        btnPrimary.textContent = "Approve & connect " + String(OAUTH_REQ.client_name || "agent");
        btnSecondary.textContent = "Use a different Passkey";
        btnSecondary.classList.remove("hidden");
        return;
      }
    } catch (_) {}
    signedIn = false;
    who.textContent = "New to Solid Hosted? Create an account in one tap with your Passkey — no credit card required.";
    if (onboardPanel) onboardPanel.classList.remove("hidden");
    btnPrimary.textContent = "Create account & connect with Passkey";
    btnSecondary.textContent = "Sign in with existing Passkey";
    btnSecondary.classList.remove("hidden");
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
      throw new Error(d.error || "Passkey sign-in failed");
    }
    signedIn = true;
  }

  async function approveExisting() {
    const r = await fetch("/oauth/approve", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(OAUTH_REQ)
    });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error_description || d.error || "Authorisation failed");
    if (d.redirect_to) {
      window.location.href = d.redirect_to;
    } else {
      showOk("Connected! You may now return to your AI agent.");
    }
  }

  async function oneClickPasskeySignUp() {
    const orgName = orgInput ? orgInput.value.trim() : "";
    const username = userInput ? userInput.value.trim() : "";
    const optResp = await fetch("/oauth/signup/options", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        ...OAUTH_REQ,
        org_name: orgName || OAUTH_REQ.suggested_org_name,
        username: username || OAUTH_REQ.suggested_username
      })
    });
    const opts = await optResp.json();
    if (!optResp.ok) {
      throw new Error(opts.error_description || opts.error || "Could not start Passkey sign-up");
    }
    const pubKey = {
      ...opts,
      challenge: b64uToBytes(opts.challenge),
      user: {
        ...opts.user,
        id: b64uToBytes(opts.user.id)
      }
    };
    const cred = await navigator.credentials.create({ publicKey: pubKey });
    const verResp = await fetch("/oauth/signup/verify", {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challenge: opts.challenge,
        id: cred.id,
        client_data_json: bytesToB64u(cred.response.clientDataJSON),
        attestation_object: bytesToB64u(cred.response.attestationObject)
      })
    });
    const vd = await verResp.json();
    if (!verResp.ok) {
      throw new Error(vd.error_description || vd.error || "Passkey account creation failed");
    }
    if (vd.redirect_to) {
      window.location.href = vd.redirect_to;
    } else {
      showOk("Account created with your 40-day Starter trial and agent connected! You may return to your AI agent.");
    }
  }

  document.getElementById("btn-primary").addEventListener("click", async () => {
    clearErr();
    try {
      if (signedIn) {
        await approveExisting();
      } else {
        await oneClickPasskeySignUp();
      }
    } catch (e) {
      showErr(e.message || String(e));
    }
  });
  document.getElementById("btn-secondary").addEventListener("click", async () => {
    clearErr();
    try {
      await passkeySignIn();
      await approveExisting();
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
    /// Last authenticated or OAuth use timestamp (Unix seconds); defaults to `created_at_epoch_s`.
    #[serde(default)]
    pub last_used_at: Option<i64>,
    /// True when loaded from an HTTPS Client ID Metadata Document (cached ephemerally, not a DCR record).
    #[serde(default)]
    pub is_cimd: bool,
}

impl OAuthClient {
    pub fn effective_last_used_at(&self) -> i64 {
        self.last_used_at.unwrap_or(self.created_at_epoch_s as i64)
    }

    pub fn is_inactive_expired(&self, now_s: u64) -> bool {
        if self.is_cimd {
            return self.expires_at_epoch_s > 0 && now_s >= self.expires_at_epoch_s;
        }
        (now_s as i64).saturating_sub(self.effective_last_used_at()) >= INACTIVE_CONNECTION_TTL_SECS
            || (self.expires_at_epoch_s > 0 && now_s >= self.expires_at_epoch_s)
    }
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
    /// True when issued during one-click Passkey trial sign-up (mint restricted `trial_scoped` token).
    #[serde(default)]
    pub trial_scoped: bool,
    #[serde(default)]
    pub client_name: Option<String>,
}

/// Short-lived single-use ticket created by the unauthenticated MCP fallback tool
/// `solid_hosted_start_signup` (`CLOUD-002`).
///
/// Security invariants:
/// - Never accepts or binds an unauthenticated client-supplied `Mcp-Session-Id`.
/// - Stores only the SHA-256 digest of the single-use `poll_token` exchange secret.
/// - Does NOT activate any session on `/oauth/approve` or `/oauth/signup/verify`; a fresh
///   CSPRNG `mcpsess_*` is minted and bound ONLY when the initiating agent presents
///   `(poll_id, poll_token)` and atomically consumes `SIGNUP_CLAIM#<poll_id>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignupTicketRecord {
    pub ticket_id: String,
    pub poll_id: String,
    #[serde(default)]
    pub poll_token_sha256: String,
    #[serde(default)]
    pub session_id: String,
    pub client_name: String,
    pub created_at_epoch_s: u64,
    pub expires_at_epoch_s: u64,
    pub completed: bool,
    #[serde(default)]
    pub claimed: bool,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub bound_token_sha256: Option<String>,
    #[serde(default)]
    pub bound_token_expires_at_epoch_s: u64,
}

/// Secondary DynamoDB lookup index (`pk = SIGNUP_POLL#<poll_id>`, `sk = SIGNUP_POLL`) so
/// multi-replica ECS tasks can poll signup status regardless of which replica created the ticket.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignupPollIndexRecord {
    poll_id: String,
    ticket_id: String,
    poll_token_sha256: String,
    expires_at_epoch_s: u64,
}

/// Single-use claim envelope (`pk = SIGNUP_CLAIM#<poll_id>`, `sk = SIGNUP_CLAIM`) created when
/// the user finishes Passkey sign-up/approval and consumed atomically once upon `(poll_id, poll_token)`
/// exchange to mint a brand-new authenticated `mcpsess_*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignupClaimRecord {
    ticket_id: String,
    poll_id: String,
    poll_token_sha256: String,
    token_sha256: String,
    token_expires_at_epoch_s: u64,
    expires_at_epoch_s: u64,
}

pub(crate) enum ClaimSignupOutcome {
    NotFoundOrExpired,
    InvalidPollToken,
    Pending(SignupTicketRecord),
    Claimed { session_id: String },
    AlreadyClaimed,
    StorageError,
}

/// Returns `true` iff `sid` matches the server-minted `mcpsess_<hex>` format (at least 128 bits
/// of CSPRNG hex entropy). Rejects arbitrary client-supplied session strings.
pub fn is_valid_server_mcp_session_id(sid: &str) -> bool {
    let Some(hex_part) = sid.strip_prefix("mcpsess_") else {
        return false;
    };
    hex_part.len() >= 32
        && hex_part.len() <= 96
        && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct McpSessionBinding {
    session_id: String,
    token_sha256: String,
    expires_at_epoch_s: u64,
}

#[derive(Clone, Default)]
pub struct OAuthStore {
    clients: Arc<RwLock<HashMap<String, OAuthClient>>>,
    codes: Arc<RwLock<HashMap<String, OAuthAuthCode>>>,
    signup_tickets: Arc<RwLock<HashMap<String, SignupTicketRecord>>>,
    signup_claims: Arc<RwLock<HashMap<String, SignupClaimRecord>>>,
    mcp_sessions: Arc<RwLock<HashMap<String, String>>>, // session_id -> token_sha256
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
            map.retain(|_, v| !v.is_inactive_expired(now));
            if map.len() >= MAX_OAUTH_CLIENTS {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, v)| v.effective_last_used_at())
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(c.client_id.clone(), c);
    }

    pub fn get_client_at(&self, id: &str, now_s_val: u64) -> Option<OAuthClient> {
        self.clients
            .read()
            .unwrap()
            .get(id)
            .filter(|c| !c.is_inactive_expired(now_s_val))
            .cloned()
    }

    pub fn get_client(&self, id: &str) -> Option<OAuthClient> {
        self.get_client_at(id, now_s())
    }

    pub fn remove_client(&self, id: &str) -> Option<OAuthClient> {
        self.clients.write().unwrap().remove(id)
    }

    /// Touches `last_used_at` and extends `expires_at_epoch_s` by `OAUTH_CLIENT_TTL_SECS` (90 days)
    /// for a dynamic OAuth client. Returns `(updated_client, should_persist)` where `should_persist`
    /// is throttled to at most once per `INACTIVE_TOUCH_THROTTLE_SECS` (1 hour).
    pub fn touch_client(&self, id: &str, now_s_val: u64) -> Option<(OAuthClient, bool)> {
        let mut map = self.clients.write().unwrap();
        let client = map.get_mut(id)?;
        if client.is_cimd || client.is_inactive_expired(now_s_val) {
            return None;
        }
        let prev = client.effective_last_used_at();
        let now_i64 = now_s_val as i64;
        let should_persist = client.last_used_at.is_none()
            || now_i64.saturating_sub(prev) >= INACTIVE_TOUCH_THROTTLE_SECS as i64;
        if client.last_used_at.is_none() || now_i64 > prev {
            client.last_used_at = Some(now_i64);
            client.expires_at_epoch_s = now_s_val.saturating_add(OAUTH_CLIENT_TTL_SECS);
        }
        Some((client.clone(), should_persist))
    }

    /// Removes dynamically registered OAuth clients inactive for >= 90 days (unless active tokens
    /// still exist for that client) as well as expired CIMD cache entries.
    pub fn purge_inactive_clients<F>(&self, now_s_val: u64, has_active_tokens: F) -> Vec<OAuthClient>
    where
        F: Fn(&str) -> bool,
    {
        let mut map = self.clients.write().unwrap();
        let to_remove: Vec<String> = map
            .iter()
            .filter(|(cid, c)| c.is_inactive_expired(now_s_val) && !has_active_tokens(cid))
            .map(|(cid, _)| cid.clone())
            .collect();
        let mut removed = Vec::with_capacity(to_remove.len());
        for cid in to_remove {
            if let Some(c) = map.remove(&cid) {
                if !c.is_cimd {
                    removed.push(c);
                }
            }
        }
        removed
    }

    /// Prunes expired transient auth codes and signup tickets from memory.
    pub fn prune_expired_transient(&self, now_s_val: u64) {
        self.codes
            .write()
            .unwrap()
            .retain(|_, c| c.expires_at_epoch_s > now_s_val);
        self.signup_tickets
            .write()
            .unwrap()
            .retain(|_, t| t.expires_at_epoch_s > now_s_val);
        self.signup_claims
            .write()
            .unwrap()
            .retain(|_, c| c.expires_at_epoch_s > now_s_val);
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

    pub fn upsert_signup_ticket(&self, ticket: SignupTicketRecord) {
        let now = now_s();
        let mut map = self.signup_tickets.write().unwrap();
        if map.len() >= MAX_SIGNUP_TICKETS {
            map.retain(|_, v| v.expires_at_epoch_s >= now);
            if map.len() >= MAX_SIGNUP_TICKETS {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, v)| v.created_at_epoch_s)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(ticket.ticket_id.clone(), ticket);
    }

    pub fn get_signup_ticket(&self, ticket_id: &str) -> Option<SignupTicketRecord> {
        let now = now_s();
        self.signup_tickets
            .read()
            .unwrap()
            .get(ticket_id)
            .filter(|t| t.expires_at_epoch_s >= now)
            .cloned()
    }

    pub fn get_signup_ticket_by_poll(&self, poll_id: &str) -> Option<SignupTicketRecord> {
        let now = now_s();
        self.signup_tickets
            .read()
            .unwrap()
            .values()
            .find(|t| t.poll_id == poll_id && t.expires_at_epoch_s >= now)
            .cloned()
    }

    fn insert_signup_claim(&self, claim: SignupClaimRecord) -> bool {
        let now = now_s();
        let mut map = self.signup_claims.write().unwrap();
        if map.len() >= MAX_SIGNUP_TICKETS {
            map.retain(|_, v| v.expires_at_epoch_s >= now);
        }
        if map.contains_key(&claim.poll_id) {
            return false;
        }
        map.insert(claim.poll_id.clone(), claim);
        true
    }

    fn consume_signup_claim(&self, poll_id: &str) -> Option<SignupClaimRecord> {
        let now = now_s();
        self.signup_claims
            .write()
            .unwrap()
            .remove(poll_id)
            .filter(|c| c.expires_at_epoch_s >= now)
    }

    pub fn bind_mcp_session(&self, session_id: String, token_sha256: String) {
        self.mcp_sessions
            .write()
            .unwrap()
            .insert(session_id, token_sha256);
    }

    pub fn get_mcp_session_token_sha256(&self, session_id: &str) -> Option<String> {
        self.mcp_sessions.read().unwrap().get(session_id).cloned()
    }

    pub fn unbind_mcp_session_by_token_sha256(&self, token_sha256: &str) {
        self.mcp_sessions
            .write()
            .unwrap()
            .retain(|_, h| h != token_sha256);
    }
}

/// Validates and parses an HTTPS Client ID Metadata Document JSON payload.
/// Strictly requires exact `doc.client_id == expected_client_id` and valid `redirect_uris`.
pub fn validate_and_parse_cimd_document(
    expected_client_id: &str,
    body: &[u8],
) -> Result<OAuthClient, &'static str> {
    if body.len() > MAX_CIMD_BODY_BYTES {
        return Err("Client ID Metadata Document exceeds maximum allowed size");
    }
    #[derive(Deserialize)]
    struct CimdDoc {
        client_id: String,
        #[serde(default)]
        client_name: Option<String>,
        #[serde(default)]
        redirect_uris: Vec<String>,
    }
    let doc: CimdDoc =
        serde_json::from_slice(body).map_err(|_| "invalid Client ID Metadata Document JSON")?;
    if doc.client_id != expected_client_id {
        return Err("Client ID Metadata Document client_id does not match URL");
    }
    if doc.redirect_uris.is_empty() || doc.redirect_uris.len() > MAX_REDIRECT_URIS_PER_CLIENT {
        return Err("Client ID Metadata Document must contain 1..=10 valid redirect_uris");
    }
    for uri in &doc.redirect_uris {
        if !is_allowed_redirect_uri(uri) {
            return Err("Client ID Metadata Document contains a disallowed redirect_uri");
        }
    }
    let clean_name: String = doc
        .client_name
        .unwrap_or_else(|| "MCP Client".to_string())
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    let now = now_s();
    Ok(OAuthClient {
        client_id: doc.client_id,
        client_name: if clean_name.is_empty() {
            "MCP Client".to_string()
        } else {
            clean_name
        },
        redirect_uris: doc.redirect_uris,
        created_at_epoch_s: now,
        expires_at_epoch_s: now.saturating_add(CIMD_CACHE_TTL_SECS),
        last_used_at: Some(now as i64),
        is_cimd: true,
    })
}

/// Safely fetches an HTTPS Client ID Metadata Document through SSRF protections
/// (`validate_external_https_443_target`, pinned resolved IP, no redirects, 32 KiB cap).
pub async fn fetch_cimd_client(client_id: &str) -> Result<OAuthClient, &'static str> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if client_id.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("client_id URL contains disallowed characters");
    }
    let (uri, addrs) = solid_hosted_egress::validate_external_https_443_target(client_id)
        .await
        .map_err(|_| "client_id URL failed SSRF validation")?;
    let host = uri
        .host()
        .ok_or("client_id URL missing host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let authority = uri
        .authority()
        .map(|a| a.as_str())
        .ok_or("client_id URL missing authority")?;
    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let pinned_ip = *addrs
        .first()
        .ok_or("client_id resolved to zero allowed IP addresses")?;

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "failed to initialise TLS configuration")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let target = std::net::SocketAddr::new(pinned_ip, 443);
    let tcp = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(target))
        .await
        .map_err(|_| "timed out connecting to Client ID Metadata Document host")?
        .map_err(|_| "failed connecting to Client ID Metadata Document host")?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| "invalid TLS server name")?;
    let mut tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS handshake timed out")?
        .map_err(|_| "TLS handshake failed")?;

    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: solid-daemon/1.0\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_secs(5), tls.write_all(req.as_bytes()))
        .await
        .map_err(|_| "timed out writing metadata request")?
        .map_err(|_| "failed writing metadata request")?;

    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = tls
                .read(&mut tmp)
                .await
                .map_err(|_| "failed reading Client ID Metadata Document")?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > MAX_CIMD_BODY_BYTES + 16_384 {
                return Err("Client ID Metadata Document exceeds maximum allowed size");
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| "timed out reading Client ID Metadata Document")??;

    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response from Client ID Metadata Document endpoint")?;
    let header_str = String::from_utf8_lossy(&buf[..split]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(502);
    if !(200..300).contains(&status) {
        return Err("Client ID Metadata Document endpoint returned non-2xx status");
    }
    let raw_body = &buf[split + 4..];
    let body = if header_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        crate::decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    validate_and_parse_cimd_document(client_id, &body)
}

pub(crate) async fn touch_oauth_client_if_dynamic(
    daemon: &SolidDaemon,
    client_id: &str,
    now_s_val: u64,
) {
    if let Some((updated, should_persist)) = daemon.oauth.touch_client(client_id, now_s_val) {
        if should_persist && !updated.is_cimd {
            if let Some(store) = &daemon.control_store {
                let _ = store
                    .save_json_item_with_ttl(
                        &format!("OAUTH_CLIENT#{}", updated.client_id),
                        "OAUTH_CLIENT",
                        &updated,
                        updated.expires_at_epoch_s,
                    )
                    .await;
            }
        }
    }
}

pub(crate) async fn load_registered_client(
    daemon: &SolidDaemon,
    client_id: &str,
) -> Option<OAuthClient> {
    let trimmed = client_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    let now = now_s();
    if let Some(c) = daemon.oauth.get_client_at(trimmed, now) {
        return Some(c);
    }
    // Check if an expired dynamic client was sitting in memory and evict it cleanly.
    let stale_client = daemon.oauth.clients.read().unwrap().get(trimmed).cloned();
    if let Some(removed) = stale_client {
        if removed.is_inactive_expired(now) && !removed.is_cimd {
            daemon.oauth.remove_client(trimmed);
            if let Some(store) = &daemon.control_store {
                let _ = store.delete_oauth_client(trimmed).await;
            }
            return None;
        }
    }
    // Client ID Metadata Documents: `client_id` is an `https://` URL.
    if trimmed.starts_with("https://") {
        if let Ok(cimd) = fetch_cimd_client(trimmed).await {
            daemon.oauth.upsert_client(cimd.clone());
            return Some(cimd);
        }
        return None;
    }
    if let Some(store) = &daemon.control_store {
        if let Ok(Some(c)) = store
            .load_json_item::<OAuthClient>(&format!("OAUTH_CLIENT#{trimmed}"), "OAUTH_CLIENT")
            .await
        {
            if !c.is_inactive_expired(now) {
                daemon.oauth.upsert_client(c.clone());
                return Some(c);
            } else {
                let _ = store.delete_oauth_client(trimmed).await;
            }
        }
    }
    None
}

pub(crate) async fn load_signup_ticket(
    daemon: &SolidDaemon,
    ticket_id: &str,
) -> Option<SignupTicketRecord> {
    if let Some(store) = &daemon.control_store {
        if let Ok(Some(t)) = store
            .load_json_item_consistent::<SignupTicketRecord>(
                &format!("SIGNUP_TICKET#{ticket_id}"),
                "SIGNUP_TICKET",
            )
            .await
        {
            if t.expires_at_epoch_s >= now_s() {
                daemon.oauth.upsert_signup_ticket(t.clone());
                return Some(t);
            }
        }
        return None;
    }
    daemon.oauth.get_signup_ticket(ticket_id)
}

pub(crate) async fn load_signup_ticket_by_poll(
    daemon: &SolidDaemon,
    poll_id: &str,
) -> Option<SignupTicketRecord> {
    if let Some(store) = &daemon.control_store {
        let idx = store
            .load_json_item_consistent::<SignupPollIndexRecord>(
                &format!("SIGNUP_POLL#{poll_id}"),
                "SIGNUP_POLL",
            )
            .await
            .ok()??;
        if idx.expires_at_epoch_s < now_s() || idx.poll_id != poll_id {
            return None;
        }
        let ticket = store
            .load_json_item_consistent::<SignupTicketRecord>(
                &format!("SIGNUP_TICKET#{}", idx.ticket_id),
                "SIGNUP_TICKET",
            )
            .await
            .ok()??;
        if ticket.expires_at_epoch_s >= now_s() && ticket.poll_id == poll_id {
            daemon.oauth.upsert_signup_ticket(ticket.clone());
            return Some(ticket);
        }
        return None;
    }
    daemon.oauth.get_signup_ticket_by_poll(poll_id)
}

/// Creates a new unauthenticated signup ticket with server-generated CSPRNG `ticket_id`,
/// `poll_id`, and single-use `poll_token` exchange secret (`CLOUD-002`).
///
/// Persists BOTH `SIGNUP_TICKET#<ticket_id>` and `SIGNUP_POLL#<poll_id>` to DynamoDB so
/// multi-replica ECS tasks can poll and claim the ticket seamlessly. Returns `(ticket, raw_poll_token)`.
pub(crate) async fn create_signup_ticket(
    daemon: &SolidDaemon,
    client_name: String,
) -> Result<(SignupTicketRecord, String), &'static str> {
    let now = now_s();
    let clean_name: String = client_name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect();
    let poll_token = format!("spt_{}", PasskeyAuth::random_hex(24));
    let poll_token_sha256 = PasskeyAuth::sha256_hex(&poll_token);
    let ticket = SignupTicketRecord {
        ticket_id: format!("st_{}", PasskeyAuth::random_hex(16)),
        poll_id: format!("sp_{}", PasskeyAuth::random_hex(16)),
        poll_token_sha256: poll_token_sha256.clone(),
        session_id: String::new(),
        client_name: if clean_name.is_empty() {
            "AI Agent".to_string()
        } else {
            clean_name
        },
        created_at_epoch_s: now,
        expires_at_epoch_s: now.saturating_add(SIGNUP_TICKET_TTL_SECS),
        completed: false,
        claimed: false,
        org_id: None,
        user_id: None,
        bound_token_sha256: None,
        bound_token_expires_at_epoch_s: 0,
    };
    if let Some(store) = &daemon.control_store {
        let ttl = ticket.expires_at_epoch_s.saturating_add(60);
        if let Err(e) = store
            .save_json_item_with_ttl(
                &format!("SIGNUP_TICKET#{}", ticket.ticket_id),
                "SIGNUP_TICKET",
                &ticket,
                ttl,
            )
            .await
        {
            tracing::error!("failed persisting SIGNUP_TICKET to DynamoDB: {e:#}");
            return Err("failed to persist sign-up ticket");
        }
        let poll_idx = SignupPollIndexRecord {
            poll_id: ticket.poll_id.clone(),
            ticket_id: ticket.ticket_id.clone(),
            poll_token_sha256,
            expires_at_epoch_s: ticket.expires_at_epoch_s,
        };
        if let Err(e) = store
            .save_json_item_with_ttl(
                &format!("SIGNUP_POLL#{}", ticket.poll_id),
                "SIGNUP_POLL",
                &poll_idx,
                ttl,
            )
            .await
        {
            tracing::error!("failed persisting SIGNUP_POLL index to DynamoDB: {e:#}");
            let _ = store
                .delete_json_item(&format!("SIGNUP_TICKET#{}", ticket.ticket_id), "SIGNUP_TICKET")
                .await;
            return Err("failed to persist sign-up poll index");
        }
    }
    daemon.oauth.upsert_signup_ticket(ticket.clone());
    Ok((ticket, poll_token))
}

/// Marks a signup ticket completed after browser Passkey sign-up or approval (`CLOUD-002`).
///
/// Crucially does NOT bind any pre-known `Mcp-Session-Id`; instead creates an atomic single-use
/// `SIGNUP_CLAIM#<poll_id>` record that can only be exchanged for a brand-new server-minted
/// `mcpsess_*` by presenting `(poll_id, poll_token)`.
async fn complete_signup_ticket(
    daemon: &SolidDaemon,
    ticket: &mut SignupTicketRecord,
    org_id: &str,
    user_id: &str,
    token_sha256: &str,
    token_expires_at_epoch_s: u64,
) -> Result<(), (u16, &'static str)> {
    if ticket.completed || ticket.claimed {
        return Err((400, "Sign-up ticket has already been used."));
    }
    if ticket.poll_token_sha256.is_empty() {
        return Err((400, "Sign-up ticket is missing exchange secret."));
    }
    let claim = SignupClaimRecord {
        ticket_id: ticket.ticket_id.clone(),
        poll_id: ticket.poll_id.clone(),
        poll_token_sha256: ticket.poll_token_sha256.clone(),
        token_sha256: token_sha256.to_string(),
        token_expires_at_epoch_s,
        expires_at_epoch_s: ticket.expires_at_epoch_s,
    };
    if let Some(store) = &daemon.control_store {
        let ttl = ticket.expires_at_epoch_s.saturating_add(60);
        match store
            .save_json_item_if_absent_with_ttl(
                &format!("SIGNUP_CLAIM#{}", ticket.poll_id),
                "SIGNUP_CLAIM",
                &claim,
                ttl,
            )
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return Err((400, "Sign-up ticket has already been used."));
            }
            Err(e) => {
                tracing::error!("failed persisting SIGNUP_CLAIM to DynamoDB: {e:#}");
                return Err((503, "Sign-up state storage temporarily unavailable."));
            }
        }
    } else if !daemon.oauth.insert_signup_claim(claim) {
        return Err((400, "Sign-up ticket has already been used."));
    }

    ticket.completed = true;
    ticket.org_id = Some(org_id.to_string());
    ticket.user_id = Some(user_id.to_string());
    ticket.bound_token_sha256 = Some(token_sha256.to_string());
    ticket.bound_token_expires_at_epoch_s = token_expires_at_epoch_s;
    daemon.oauth.upsert_signup_ticket(ticket.clone());
    if let Some(store) = &daemon.control_store {
        if let Err(e) = store
            .save_json_item_with_ttl(
                &format!("SIGNUP_TICKET#{}", ticket.ticket_id),
                "SIGNUP_TICKET",
                ticket,
                ticket.expires_at_epoch_s.saturating_add(60),
            )
            .await
        {
            tracing::error!("failed updating completed SIGNUP_TICKET in DynamoDB: {e:#}");
            return Err((503, "Sign-up state storage temporarily unavailable."));
        }
    }
    Ok(())
}

/// Polls and (when completed) atomically claims a signup ticket using its single-use `poll_token`,
/// minting a brand-new 192-bit CSPRNG `mcpsess_*` that was never exposed prior to claim (`CLOUD-002`).
pub(crate) async fn claim_completed_signup_ticket(
    daemon: &SolidDaemon,
    poll_id: &str,
    poll_token: &str,
) -> ClaimSignupOutcome {
    let Some(mut ticket) = load_signup_ticket_by_poll(daemon, poll_id).await else {
        return ClaimSignupOutcome::NotFoundOrExpired;
    };
    let provided_hash = PasskeyAuth::sha256_hex(poll_token);
    if ticket.poll_token_sha256.is_empty()
        || !solid_hosted_egress::constant_time_eq(
            provided_hash.as_bytes(),
            ticket.poll_token_sha256.as_bytes(),
        )
    {
        return ClaimSignupOutcome::InvalidPollToken;
    }
    if ticket.claimed {
        return ClaimSignupOutcome::AlreadyClaimed;
    }
    if !ticket.completed {
        return ClaimSignupOutcome::Pending(ticket);
    }

    // Atomically consume the single-use claim envelope (cross-replica safe via DynamoDB conditional DeleteItem).
    let claim = if let Some(store) = &daemon.control_store {
        match store
            .consume_json_item_atomic::<SignupClaimRecord>(
                &format!("SIGNUP_CLAIM#{poll_id}"),
                "SIGNUP_CLAIM",
            )
            .await
        {
            Ok(Some(c)) => {
                let _ = daemon.oauth.consume_signup_claim(poll_id);
                c
            }
            Ok(None) => return ClaimSignupOutcome::AlreadyClaimed,
            Err(e) => {
                tracing::error!("failed consuming SIGNUP_CLAIM from DynamoDB: {e:#}");
                return ClaimSignupOutcome::StorageError;
            }
        }
    } else {
        let Some(c) = daemon.oauth.consume_signup_claim(poll_id) else {
            return ClaimSignupOutcome::AlreadyClaimed;
        };
        c
    };

    if claim.expires_at_epoch_s < now_s()
        || !solid_hosted_egress::constant_time_eq(
            provided_hash.as_bytes(),
            claim.poll_token_sha256.as_bytes(),
        )
    {
        return ClaimSignupOutcome::NotFoundOrExpired;
    }

    // Mint a brand-new server-side CSPRNG session ID (192 bits) ONLY at exchange time.
    let fresh_sid = format!("mcpsess_{}", PasskeyAuth::random_hex(24));
    if let Err(()) = bind_mcp_session_durable(
        daemon,
        &fresh_sid,
        &claim.token_sha256,
        claim.token_expires_at_epoch_s,
    )
    .await
    {
        return ClaimSignupOutcome::StorageError;
    }

    ticket.claimed = true;
    ticket.session_id = fresh_sid.clone();
    daemon.oauth.upsert_signup_ticket(ticket.clone());
    if let Some(store) = &daemon.control_store {
        let _ = store
            .save_json_item_with_ttl(
                &format!("SIGNUP_TICKET#{}", ticket.ticket_id),
                "SIGNUP_TICKET",
                &ticket,
                ticket.expires_at_epoch_s.saturating_add(60),
            )
            .await;
        let _ = store
            .delete_json_item(&format!("SIGNUP_POLL#{poll_id}"), "SIGNUP_POLL")
            .await;
    }
    ClaimSignupOutcome::Claimed {
        session_id: fresh_sid,
    }
}

pub(crate) async fn resolve_mcp_session_token_sha256(
    daemon: &SolidDaemon,
    session_id: &str,
) -> Option<String> {
    if !is_valid_server_mcp_session_id(session_id) {
        return None;
    }
    if let Some(h) = daemon.oauth.get_mcp_session_token_sha256(session_id) {
        return Some(h);
    }
    if let Some(store) = &daemon.control_store {
        if let Ok(Some(b)) = store
            .load_json_item_consistent::<McpSessionBinding>(
                &format!("MCP_SESSION#{session_id}"),
                "MCP_SESSION",
            )
            .await
        {
            if b.expires_at_epoch_s == 0 || b.expires_at_epoch_s > now_s() {
                daemon
                    .oauth
                    .bind_mcp_session(session_id.to_string(), b.token_sha256.clone());
                return Some(b.token_sha256);
            }
        }
    }
    None
}

async fn bind_mcp_session_durable(
    daemon: &SolidDaemon,
    session_id: &str,
    token_sha256: &str,
    expires_at_epoch_s: u64,
) -> Result<(), ()> {
    if let Some(store) = &daemon.control_store {
        let binding = McpSessionBinding {
            session_id: session_id.to_string(),
            token_sha256: token_sha256.to_string(),
            expires_at_epoch_s,
        };
        let ttl = if expires_at_epoch_s > 0 {
            expires_at_epoch_s
        } else {
            now_s().saturating_add(OAUTH_CLIENT_TTL_SECS)
        };
        if let Err(e) = store
            .save_json_item_with_ttl(
                &format!("MCP_SESSION#{session_id}"),
                "MCP_SESSION",
                &binding,
                ttl,
            )
            .await
        {
            tracing::error!("failed persisting MCP_SESSION binding to DynamoDB: {e:#}");
            return Err(());
        }
    }
    daemon
        .oauth
        .bind_mcp_session(session_id.to_string(), token_sha256.to_string());
    Ok(())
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
        .header("content-security-policy", crate::API_DEFAULT_CSP)
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
        .header("strict-transport-security", crate::DEFAULT_HSTS)
        .header(
            "www-authenticate",
            format!(
                r#"Bearer realm="solid-hosted", resource_metadata="{base}/.well-known/oauth-protected-resource""#
            ),
        )
        .body(Full::new(Bytes::from_static(
            br#"{"jsonrpc":"2.0","error":{"code":-32001,"message":"Unauthorised: authenticate via the Passkey OAuth flow or a Bearer sh_live_... token"}}"#,
        )))
        .unwrap()
}

pub fn unauthorized_inactive_mcp_response() -> hyper::Response<Full<Bytes>> {
    let base = public_base_url();
    hyper::Response::builder()
        .status(401)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .header("content-security-policy", crate::API_DEFAULT_CSP)
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
        .header("strict-transport-security", crate::DEFAULT_HSTS)
        .header(
            "www-authenticate",
            format!(
                r#"Bearer realm="solid-hosted", error="invalid_token", error_description="Connection terminated after 3 months of inactivity", resource_metadata="{base}/.well-known/oauth-protected-resource""#
            ),
        )
        .body(Full::new(Bytes::from_static(
            br#"{"jsonrpc":"2.0","error":{"code":-32001,"message":"This connection was terminated after 3 months of inactivity. Please reconnect."}}"#,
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

    // 0. Static non-inline JS & CSS assets for `/oauth/authorize` and `/oauth/signup`
    if path == "/oauth/authorize.js" && method == hyper::Method::GET {
        return Some(
            hyper::Response::builder()
                .status(200)
                .header("content-type", "application/javascript; charset=utf-8")
                .header("cache-control", "public, max-age=300")
                .header("content-security-policy", crate::API_DEFAULT_CSP)
                .header("x-content-type-options", "nosniff")
                .header("x-frame-options", "DENY")
                .header("referrer-policy", "no-referrer")
                .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
                .header("strict-transport-security", crate::DEFAULT_HSTS)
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
                .header("content-security-policy", crate::API_DEFAULT_CSP)
                .header("x-content-type-options", "nosniff")
                .header("x-frame-options", "DENY")
                .header("referrer-policy", "no-referrer")
                .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
                .header("strict-transport-security", crate::DEFAULT_HSTS)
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
                "scopes_supported": solid_hosted_common::ALL_SUPPORTED_OAUTH_SCOPES
            })
            .to_string(),
        ));
    }

    // 2. RFC 8414 Authorization Server Metadata (+ Client ID Metadata Document support)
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
                "client_id_metadata_document_supported": true,
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
                "scopes_supported": solid_hosted_common::ALL_SUPPORTED_OAUTH_SCOPES
            })
            .to_string(),
        ));
    }

    // 3. RFC 7591 Dynamic Client Registration (rate-limited, bounded, strict redirect_uris, 90-day inactivity TTL)
    if path == "/oauth/register" && method == hyper::Method::POST {
        if !daemon.oauth.allow_register(client_ip) {
            return Some(json_resp(
                429,
                r#"{"error":"rate_limit_exceeded","error_description":"too many client registrations; please retry later"}"#,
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
            last_used_at: Some(now as i64),
            is_cimd: false,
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
                "client_id_expires_at": client.expires_at_epoch_s,
                "inactivity_ttl_days": solid_hosted_common::INACTIVE_CONNECTION_TTL_DAYS
            })
            .to_string(),
        ));
    }

    // 4a. Fallback Browser Sign-Up Page (`GET /oauth/signup?ticket=...`) for MCP clients without OAuth
    if path == "/oauth/signup" && method == hyper::Method::GET {
        let params = parse_form_or_query(query);
        let ticket_id = params.get("ticket").map(String::as_str).unwrap_or("");
        let Some(ticket) = load_signup_ticket(daemon, ticket_id).await else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_request","error_description":"Sign-up link is invalid or has expired. Ask your agent to start sign-up again."}"#,
            ));
        };
        if ticket.completed {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_request","error_description":"This sign-up link has already been used."}"#,
            ));
        }
        let html = render_authorize_html(
            "",
            &ticket.client_name,
            "",
            "",
            &TRIAL_SCOPED_OAUTH_SCOPES.join(" "),
            "",
            "",
            Some(&ticket.ticket_id),
            daemon.config.trial_config.duration_days,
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
                .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
                .header("strict-transport-security", crate::DEFAULT_HSTS)
                .body(Full::new(Bytes::from(html.into_bytes())))
                .unwrap(),
        );
    }

    // 4b. OAuth Authorize Page (One-click Passkey onboarding OR existing Passkey consent UI)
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

        let display_scope = if requested_scopes.is_empty() {
            TRIAL_SCOPED_OAUTH_SCOPES.join(" ")
        } else {
            requested_scopes.join(" ")
        };

        let html = render_authorize_html(
            &client.client_id,
            &client.client_name,
            &redirect_uri,
            &state,
            &display_scope,
            &code_challenge,
            &code_challenge_method,
            None,
            daemon.config.trial_config.duration_days,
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
                .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
                .header("strict-transport-security", crate::DEFAULT_HSTS)
                .body(Full::new(Bytes::from(html.into_bytes())))
                .unwrap(),
        );
    }

    // 4c. One-click Passkey Sign-Up Options (`POST /oauth/signup/options`)
    if path == "/oauth/signup/options" && method == hyper::Method::POST {
        if !daemon.oauth.allow_register(client_ip) {
            return Some(json_resp(
                429,
                r#"{"error":"rate_limit_exceeded","error_description":"Too many sign-up attempts; please try again shortly."}"#,
            ));
        }
        #[derive(Deserialize)]
        struct OAuthSignupOptsReq {
            #[serde(default)]
            client_id: String,
            #[serde(default)]
            redirect_uri: String,
            #[serde(default)]
            state: String,
            #[serde(default)]
            scope: String,
            #[serde(default)]
            code_challenge: String,
            #[serde(default)]
            code_challenge_method: String,
            #[serde(default)]
            ticket: Option<String>,
            #[serde(default)]
            org_name: Option<String>,
            #[serde(default)]
            username: Option<String>,
        }
        let Ok(req) = serde_json::from_slice::<OAuthSignupOptsReq>(&body) else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_request","error_description":"invalid JSON payload"}"#,
            ));
        };

        let oauth_ctx = if let Some(ticket_id) = req.ticket.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let Some(t) = load_signup_ticket(daemon, ticket_id).await else {
                return Some(json_resp(
                    400,
                    r#"{"error":"invalid_request","error_description":"Sign-up ticket is invalid or has expired."}"#,
                ));
            };
            if t.completed {
                return Some(json_resp(
                    400,
                    r#"{"error":"invalid_request","error_description":"Sign-up ticket has already been used."}"#,
                ));
            }
            serde_json::json!({
                "mode": "ticket",
                "ticket_id": t.ticket_id,
                "client_name": t.client_name,
            })
        } else {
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
            serde_json::json!({
                "mode": "oauth",
                "client_id": client.client_id,
                "client_name": client.client_name,
                "redirect_uri": req.redirect_uri,
                "state": req.state,
                "scopes": approved_scopes,
                "code_challenge": req.code_challenge,
                "code_challenge_method": req.code_challenge_method,
            })
        };

        let suggested = generate_three_word_slug();
        let org_name = req
            .org_name
            .as_deref()
            .map(str::trim)
            .filter(|s| s.len() >= 2 && s.len() <= 48)
            .map(String::from)
            .unwrap_or_else(|| suggested.clone());
        let username = req
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| s.len() >= 2 && s.len() <= 40)
            .map(String::from)
            .unwrap_or_else(|| "owner".to_string());

        match daemon.passkey.begin_register(
            RegisterOptionsReq {
                org_name: Some(org_name),
                username: Some(username),
                handle: None,
                invite_token: None,
            },
            &daemon.accounts,
        ) {
            Ok(opts) => {
                if let Some(ch) = opts.get("challenge").and_then(|v| v.as_str()) {
                    daemon.passkey.attach_oauth_context(ch, oauth_ctx);
                    if let Some(store) = &daemon.control_store {
                        if let Some(stored) = daemon.passkey.take_stored_challenge(ch, true) {
                            if let Err(e) = store
                                .save_json_item_with_ttl(
                                    &format!("AUTH_CHALLENGE#{ch}"),
                                    "CHALLENGE",
                                    &stored,
                                    stored.expires_at_epoch_s.saturating_add(60),
                                )
                                .await
                            {
                                tracing::error!("failed to persist oauth signup challenge: {e:#}");
                                return Some(json_resp(
                                    503,
                                    r#"{"error":"temporarily_unavailable","error_description":"Authentication store temporarily unavailable."}"#,
                                ));
                            }
                        }
                    }
                }
                return Some(json_resp(200, &opts.to_string()));
            }
            Err(e) => {
                return Some(json_resp(
                    400,
                    &serde_json::json!({
                        "error": "invalid_request",
                        "error_description": e.to_string()
                    })
                    .to_string(),
                ));
            }
        }
    }

    // 4d. One-click Passkey Sign-Up Verify (`POST /oauth/signup/verify`) — atomic!
    if path == "/oauth/signup/verify" && method == hyper::Method::POST {
        if !daemon.oauth.allow_register(client_ip) {
            return Some(json_resp(
                429,
                r#"{"error":"rate_limit_exceeded","error_description":"Too many sign-up attempts; please try again shortly."}"#,
            ));
        }
        let Ok(req) = serde_json::from_slice::<RegisterVerifyReq>(&body) else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_request","error_description":"invalid registration verification JSON"}"#,
            ));
        };
        if let Some(store) = &daemon.control_store {
            match store
                .consume_json_item_atomic::<crate::passkey::StoredPasskeyChallenge>(
                    &format!("AUTH_CHALLENGE#{}", req.challenge),
                    "CHALLENGE",
                )
                .await
            {
                Ok(Some(stored)) if stored.is_register && now_s() <= stored.expires_at_epoch_s => {
                    daemon.passkey.restore_stored_challenge(stored);
                }
                Ok(_) => {
                    return Some(json_resp(
                        400,
                        r#"{"error":"invalid_request","error_description":"Invalid or expired WebAuthn challenge."}"#,
                    ));
                }
                Err(e) => {
                    tracing::error!("oauth signup challenge consume failed: {e:#}");
                    return Some(json_resp(
                        503,
                        r#"{"error":"temporarily_unavailable","error_description":"Authentication store temporarily unavailable."}"#,
                    ));
                }
            }
        }

        let (mut verified, oauth_ctx_opt) = match daemon
            .passkey
            .verify_register_without_commit_with_context(req, &daemon.accounts)
        {
            Ok(pair) => pair,
            Err(e) => {
                let msg = e.to_string();
                let code = if msg.starts_with("conflict:") { 409 } else { 400 };
                return Some(json_resp(
                    code,
                    &serde_json::json!({ "error": "invalid_request", "error_description": msg })
                        .to_string(),
                ));
            }
        };

        let Some(oauth_ctx) = oauth_ctx_opt else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_request","error_description":"Challenge was not created for OAuth sign-up."}"#,
            ));
        };

        let now = now_s();
        // Enforce duplicate-trial, IP daily signup limit, and global trial ceiling atomically
        // BEFORE persisting anything!
        let trial_granted = match daemon
            .prepare_trial_grant_for_registration(&mut verified, client_ip, now)
            .await
        {
            Ok(granted) => granted,
            Err((code, msg)) => {
                return Some(json_resp(
                    code,
                    &serde_json::json!({ "error": "access_denied", "error_description": msg })
                        .to_string(),
                ));
            }
        };

        // Persist account, user, credential, and session BEFORE committing locally.
        if let Some(store) = &daemon.control_store {
            match store.create_credential(&verified.credential).await {
                Ok(true) => {}
                Ok(false) => {
                    return Some(json_resp(
                        409,
                        r#"{"error":"invalid_request","error_description":"This Passkey is already registered. Please sign in with your existing Passkey instead."}"#,
                    ));
                }
                Err(e) => {
                    tracing::error!("oauth signup credential write failed: {e:#}");
                    return Some(json_resp(
                        503,
                        r#"{"error":"temporarily_unavailable","error_description":"Authentication storage temporarily unavailable."}"#,
                    ));
                }
            }
            if let Err(e) = store.create_account_unique(&verified.account).await {
                let _ = store
                    .delete_credential(&verified.credential.credential_id)
                    .await;
                tracing::error!("oauth signup account write failed: {e:#}");
                return Some(json_resp(
                    503,
                    r#"{"error":"temporarily_unavailable","error_description":"Authentication storage temporarily unavailable."}"#,
                ));
            }
            if let Err(e) = store.save_user(&verified.user).await {
                let _ = store
                    .delete_credential(&verified.credential.credential_id)
                    .await;
                tracing::error!("oauth signup user write failed: {e:#}");
                return Some(json_resp(
                    503,
                    r#"{"error":"temporarily_unavailable","error_description":"Authentication storage temporarily unavailable."}"#,
                ));
            }
            if let Err(e) = store.save_session(&verified.session_record).await {
                let _ = store
                    .delete_credential(&verified.credential.credential_id)
                    .await;
                tracing::error!("oauth signup session write failed: {e:#}");
                return Some(json_resp(
                    503,
                    r#"{"error":"temporarily_unavailable","error_description":"Authentication storage temporarily unavailable."}"#,
                ));
            }
        }

        let ok = match daemon.passkey.commit_register(verified, &daemon.accounts) {
            Ok(v) => v,
            Err(e) => {
                return Some(json_resp(
                    409,
                    &serde_json::json!({ "error": "invalid_request", "error_description": e.to_string() })
                        .to_string(),
                ));
            }
        };

        let mode = oauth_ctx
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("oauth");
        let trial_info = ok.account.trial_slot().map(|s| {
            serde_json::json!({
                "granted": trial_granted,
                "slot_id": s.slot_id,
                "tier": s.tier,
                "expires_at_epoch_s": s.paid_through_epoch_s,
                "grace_until_epoch_s": s.grace_until_epoch_s,
            })
        });
        let cookie = format!(
            "solid_session={}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=2592000",
            ok.session_token
        );

        if mode == "ticket" {
            let ticket_id = oauth_ctx
                .get("ticket_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let Some(mut ticket) = load_signup_ticket(daemon, ticket_id).await else {
                return Some(json_resp(
                    400,
                    r#"{"error":"invalid_request","error_description":"Sign-up ticket expired."}"#,
                ));
            };
            if ticket.completed {
                return Some(json_resp(
                    400,
                    r#"{"error":"invalid_request","error_description":"Sign-up ticket was already used."}"#,
                ));
            }
            let trial_exp = ok
                .account
                .trial_slot()
                .map(|s| s.paid_through_epoch_s)
                .unwrap_or(0);
            let (_raw, tok_rec) = daemon.passkey.build_trial_scoped_mcp_token(
                &ok.account.account_id,
                &ok.user,
                ticket.client_name.clone(),
                format!("ticket:{}", ticket.ticket_id),
                None,
                trial_exp,
            );
            if let Some(store) = &daemon.control_store {
                if let Err(e) = store.save_mcp_token(&tok_rec).await {
                    tracing::error!("oauth signup ticket token save failed: {e:#}");
                    return Some(json_resp(
                        503,
                        r#"{"error":"temporarily_unavailable","error_description":"Token storage temporarily unavailable."}"#,
                    ));
                }
            }
            daemon.accounts.upsert_mcp_token(tok_rec.clone());
            if let Err((code, desc)) = complete_signup_ticket(
                daemon,
                &mut ticket,
                &ok.account.account_id,
                &ok.user.user_id,
                &tok_rec.token_sha256,
                tok_rec.expires_at_epoch_s,
            )
            .await
            {
                return Some(json_resp(
                    code,
                    &serde_json::json!({
                        "error": if code == 400 { "invalid_request" } else { "temporarily_unavailable" },
                        "error_description": desc,
                    })
                    .to_string(),
                ));
            }
            let body_json = serde_json::json!({
                "status": "connected",
                "org_id": ok.account.account_id,
                "org_name": ok.account.handle,
                "username": ok.user.username,
                "client_name": ticket.client_name,
                "trial": trial_info,
            })
            .to_string();
            return Some(
                hyper::Response::builder()
                    .status(200)
                    .header("content-type", "application/json; charset=utf-8")
                    .header("cache-control", "no-store")
                    .header("content-security-policy", crate::API_DEFAULT_CSP)
                    .header("x-content-type-options", "nosniff")
                    .header("x-frame-options", "DENY")
                    .header("referrer-policy", "no-referrer")
                    .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
                    .header("strict-transport-security", crate::DEFAULT_HSTS)
                    .header("set-cookie", cookie)
                    .body(Full::new(Bytes::from(body_json)))
                    .unwrap(),
            );
        }

        // Standard OAuth mode: issue single-use `trial_scoped` authorization code & return `redirect_to`!
        let client_id = oauth_ctx
            .get("client_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let client_name = oauth_ctx
            .get("client_name")
            .and_then(|v| v.as_str())
            .map(String::from);
        let redirect_uri = oauth_ctx
            .get("redirect_uri")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let state = oauth_ctx
            .get("state")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let code_challenge = oauth_ctx
            .get("code_challenge")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let code_challenge_method = oauth_ctx
            .get("code_challenge_method")
            .and_then(|v| v.as_str())
            .unwrap_or("S256")
            .to_string();
        let requested_scopes: Vec<String> = oauth_ctx
            .get("scopes")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let code = format!("ac_{}", PasskeyAuth::random_hex(24));
        let exp = now.saturating_add(AUTH_CODE_TTL_SECS);
        let rec = OAuthAuthCode {
            code: code.clone(),
            client_id: client_id.clone(),
            redirect_uri: redirect_uri.clone(),
            code_challenge,
            code_challenge_method,
            org_id: ok.account.account_id.clone(),
            user_id: ok.user.user_id.clone(),
            expires_at_epoch_s: exp,
            scopes: requested_scopes,
            trial_scoped: true,
            client_name,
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
                tracing::error!("failed to persist OAuth auth code on signup: {e:#}");
                return Some(json_resp(
                    500,
                    r#"{"error":"server_error","error_description":"failed to issue authorisation code"}"#,
                ));
            }
        } else {
            daemon.oauth.insert_code(rec);
        }
        touch_oauth_client_if_dynamic(daemon, &client_id, now).await;

        let sep = if redirect_uri.contains('?') { "&" } else { "?" };
        let redirect_to = if state.is_empty() {
            format!("{redirect_uri}{sep}code={code}")
        } else {
            format!("{redirect_uri}{sep}code={code}&state={}", url_encode(&state))
        };
        let body_json = serde_json::json!({
            "redirect_to": redirect_to,
            "org_id": ok.account.account_id,
            "org_name": ok.account.handle,
            "username": ok.user.username,
            "trial": trial_info,
        })
        .to_string();
        return Some(
            hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json; charset=utf-8")
                .header("cache-control", "no-store")
                .header("content-security-policy", crate::API_DEFAULT_CSP)
                .header("x-content-type-options", "nosniff")
                .header("x-frame-options", "DENY")
                .header("referrer-policy", "no-referrer")
                .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
                .header("strict-transport-security", crate::DEFAULT_HSTS)
                .header("set-cookie", cookie)
                .body(Full::new(Bytes::from(body_json)))
                .unwrap(),
        );
    }

    // 5. OAuth Approve (called by existing Passkey-signed-in user -> issues one-time code or completes ticket,
    //    NEVER granting a duplicate trial!)
    if path == "/oauth/approve" && method == hyper::Method::POST {
        if let Err(resp) = crate::api::enforce_cookie_mutation_csrf_if_cookie(headers, false) {
            return Some(resp);
        }
        let Some(ctx) = resolve_caller(daemon, headers).await else {
            return Some(json_resp(
                401,
                r#"{"error":"Please sign in with your Passkey first."}"#,
            ));
        };
        #[derive(Deserialize)]
        struct ApproveReq {
            #[serde(default)]
            client_id: String,
            #[serde(default)]
            redirect_uri: String,
            #[serde(default)]
            state: String,
            #[serde(default)]
            scope: String,
            #[serde(default)]
            code_challenge: String,
            #[serde(default)]
            code_challenge_method: String,
            #[serde(default)]
            ticket: Option<String>,
        }
        let Ok(req) = serde_json::from_slice::<ApproveReq>(&body) else {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_request","error_description":"invalid approve payload"}"#,
            ));
        };
        let now = now_s();

        // Ticket approval path for existing Passkey accounts (no duplicate trial granted).
        if let Some(ticket_id) = req.ticket.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let Some(mut ticket) = load_signup_ticket(daemon, ticket_id).await else {
                return Some(json_resp(
                    400,
                    r#"{"error":"invalid_request","error_description":"Sign-up ticket is invalid or has expired."}"#,
                ));
            };
            if ticket.completed {
                return Some(json_resp(
                    400,
                    r#"{"error":"invalid_request","error_description":"Sign-up ticket has already been used."}"#,
                ));
            }
            let is_trial_only =
                ctx.org.has_active_trial(now) && !ctx.org.has_active_paid_slot(now);
            let (_raw, mut tok_rec) = if is_trial_only {
                let trial_exp = ctx
                    .org
                    .trial_slot()
                    .map(|s| s.paid_through_epoch_s)
                    .unwrap_or(0);
                daemon.passkey.build_trial_scoped_mcp_token(
                    &ctx.org.account_id,
                    &ctx.user,
                    ticket.client_name.clone(),
                    format!("ticket:{}", ticket.ticket_id),
                    None,
                    trial_exp,
                )
            } else {
                let (raw, mut rec) = daemon.passkey.build_mcp_token_with_scopes(
                    &ctx.org.account_id,
                    &ctx.user,
                    format!("{} (MCP)", ticket.client_name),
                    None,
                );
                rec.client_name = Some(ticket.client_name.clone());
                rec.bound_client_id = Some(format!("ticket:{}", ticket.ticket_id));
                (raw, rec)
            };
            tok_rec.last_used_at = Some(now as i64);
            if let Some(store) = &daemon.control_store {
                if let Err(e) = store.save_mcp_token(&tok_rec).await {
                    tracing::error!("oauth approve ticket token save failed: {e:#}");
                    return Some(json_resp(
                        503,
                        r#"{"error":"temporarily_unavailable","error_description":"Token storage temporarily unavailable."}"#,
                    ));
                }
            }
            daemon.accounts.upsert_mcp_token(tok_rec.clone());
            if let Err((code, desc)) = complete_signup_ticket(
                daemon,
                &mut ticket,
                &ctx.org.account_id,
                &ctx.user.user_id,
                &tok_rec.token_sha256,
                tok_rec.expires_at_epoch_s,
            )
            .await
            {
                return Some(json_resp(
                    code,
                    &serde_json::json!({
                        "error": if code == 400 { "invalid_request" } else { "temporarily_unavailable" },
                        "error_description": desc,
                    })
                    .to_string(),
                ));
            }
            return Some(json_resp(
                200,
                &serde_json::json!({
                    "status": "connected",
                    "client_name": ticket.client_name
                })
                .to_string(),
            ));
        }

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

        let trial_only = ctx.org.has_active_trial(now) && !ctx.org.has_active_paid_slot(now);
        let code = format!("ac_{}", PasskeyAuth::random_hex(24));
        let exp = now.saturating_add(AUTH_CODE_TTL_SECS);
        let rec = OAuthAuthCode {
            code: code.clone(),
            client_id: client.client_id.clone(),
            redirect_uri: req.redirect_uri.clone(),
            code_challenge: req.code_challenge,
            code_challenge_method: req.code_challenge_method,
            org_id: ctx.org.account_id.clone(),
            user_id: ctx.user.user_id.clone(),
            expires_at_epoch_s: exp,
            scopes: approved_scopes,
            trial_scoped: trial_only,
            client_name: Some(client.client_name),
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
                    r#"{"error":"server_error","error_description":"failed to issue authorisation code"}"#,
                ));
            }
        } else {
            daemon.oauth.insert_code(rec);
        }
        touch_oauth_client_if_dynamic(daemon, &client.client_id, now).await;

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
                r#"{"error":"invalid_grant","error_description":"invalid or already used authorisation code"}"#,
            ));
        };
        let now = now_s();
        if now > rec.expires_at_epoch_s {
            return Some(json_resp(
                400,
                r#"{"error":"invalid_grant","error_description":"authorisation code expired"}"#,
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

        // Hydrate user & org from DynamoDB on cold replicas before issuing the MCP token.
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
        let org = daemon.accounts.get_account(&rec.org_id);

        let client_name = rec
            .client_name
            .clone()
            .or_else(|| daemon.oauth.get_client(&rec.client_id).map(|c| c.client_name))
            .unwrap_or_else(|| "MCP OAuth Client".into());
        touch_oauth_client_if_dynamic(daemon, &rec.client_id, now).await;

        let requested_scopes = if rec.scopes.is_empty() {
            None
        } else {
            Some(rec.scopes.as_slice())
        };
        let issue_trial_scoped = rec.trial_scoped
            || org
                .as_ref()
                .map(|o| o.has_active_trial(now) && !o.has_active_paid_slot(now))
                .unwrap_or(false);

        let (raw_token, mut tok_rec) = if issue_trial_scoped {
            let trial_exp = org
                .as_ref()
                .and_then(|o| o.trial_slot())
                .map(|s| s.paid_through_epoch_s)
                .unwrap_or(0);
            daemon.passkey.build_trial_scoped_mcp_token(
                &rec.org_id,
                &user,
                client_name,
                rec.client_id.clone(),
                requested_scopes,
                trial_exp,
            )
        } else {
            let (raw, mut tok) = daemon.passkey.build_mcp_token_with_scopes(
                &rec.org_id,
                &user,
                format!("{client_name} (OAuth)"),
                requested_scopes,
            );
            tok.client_name = Some(client_name);
            tok.bound_client_id = Some(rec.client_id.clone());
            (raw, tok)
        };
        tok_rec.last_used_at = Some(now as i64);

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
        let expires_in = tok_rec
            .inactive_expires_at()
            .saturating_sub(now as i64)
            .max(1) as u64;
        return Some(json_resp(
            200,
            &serde_json::json!({
                "access_token": raw_token,
                "token_type": "Bearer",
                "expires_in": expires_in,
                "scope": tok_rec.scopes.join(" "),
                "trial_scoped": tok_rec.trial_scoped,
                "inactivity_ttl_days": solid_hosted_common::INACTIVE_CONNECTION_TTL_DAYS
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
        "vscode" | "antigravity" | "cursor" | "claude" => {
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

#[allow(clippy::too_many_arguments)]
fn render_authorize_html(
    client_id: &str,
    client_name: &str,
    redirect_uri: &str,
    state: &str,
    scope: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    ticket: Option<&str>,
    trial_days: u64,
) -> String {
    let suggested_org = generate_three_word_slug();
    let suggested_user = "owner";
    let payload_json = json_escape_for_script_tag(
        &serde_json::json!({
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uri": redirect_uri,
            "state": state,
            "scope": scope,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
            "ticket": ticket,
            "suggested_org_name": suggested_org,
            "suggested_username": suggested_user,
        })
        .to_string(),
    );
    let esc_name = html_escape(client_name);
    let esc_redir = html_escape(redirect_uri);
    let esc_scopes = html_escape(scope);
    let callback_html = if !redirect_uri.is_empty() {
        format!(r#"<div class="cb-meta">Callback: {esc_redir}</div>"#)
    } else {
        String::new()
    };
    format!(
        r#"<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Authorise MCP Access — Solid Hosted</title>
<link rel="stylesheet" href="/oauth/authorize.css" />
</head>
<body>
  <div class="card">
    <div class="mark">S</div>
    <h1>Connect {esc_name}</h1>
    <p>Authorise <strong>{esc_name}</strong> to access <strong>Solid Hosted MCP</strong> using your Passkey.</p>
    <div class="box">
      <div id="who">Checking Passkey session…</div>
      {callback_html}
      <div class="scopes-meta">Requested scopes: {esc_scopes}</div>
    </div>
    <div id="onboard-panel">
      <div class="disclosure-box">
        <strong>What happens when you continue:</strong>
        <ul>
          <li>Creates your Solid Hosted account with one free <strong>Starter</strong> package slot for <strong>{trial_days} days</strong> from sign-up (no credit card required).</li>
          <li>Trial apps use only the default <code>*.grexie.dev</code> subdomain; custom domains unlock on paid Starter, Pro or Scale packages.</li>
          <li>Connects <strong>{esc_name}</strong> with the trial scopes shown above (scoped to your trial app; you can revoke access anytime).</li>
        </ul>
      </div>
      <div class="fields">
        <div>
          <label for="org-name">Organisation name</label>
          <input id="org-name" class="field-input" type="text" maxlength="48" autocomplete="organization" />
        </div>
        <div>
          <label for="username">Username</label>
          <input id="username" class="field-input" type="text" maxlength="40" autocomplete="username" />
        </div>
      </div>
    </div>
    <button id="btn-primary" class="btn" type="button">Create account &amp; connect with Passkey</button>
    <button id="btn-secondary" class="btn btn-sub" type="button">Sign in with existing Passkey</button>
    <div id="err" class="err"></div>
    <div id="ok" class="ok"></div>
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
            None,
            40,
        );
        assert!(!html.contains("</script><script>"));
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("\\u003c\\/script\\u003e"));
        assert!(html.contains(r#"<script id="oauth-req" type="application/json">"#));
        assert!(html.contains(r#"<script src="/oauth/authorize.js" defer></script>"#));
        assert!(html.contains("40 days"));
        assert!(html.contains("Create account &amp; connect with Passkey"));
        assert!(html.contains("Sign in with existing Passkey"));
        assert!(!OAUTH_AUTHORIZE_JS.contains("innerHTML"));
        assert!(!OAUTH_AUTHORIZE_CSP.contains("unsafe-inline"));
    }

    #[test]
    fn allowed_redirect_uris_include_claude_and_reject_userinfo() {
        assert!(is_allowed_redirect_uri("claude://oauth/callback"));
        assert!(is_allowed_redirect_uri("cursor://oauth/cb"));
        assert!(is_allowed_redirect_uri("antigravity://oauth/cb"));
        assert!(is_allowed_redirect_uri("vscode://solid/cb"));
        assert!(is_allowed_redirect_uri("http://localhost:8765/cb"));
        assert!(is_allowed_redirect_uri("https://claude.ai/api/mcp/auth_callback"));
        assert!(!is_allowed_redirect_uri("http://localhost:@evil.com/cb"));
        assert!(!is_allowed_redirect_uri("javascript:alert(1)"));
    }

    #[test]
    fn cimd_validation_requires_exact_client_id_and_safe_redirects() {
        let ok_doc = br#"{"client_id":"https://agent.example.com/oauth-client.json","client_name":"Claude","redirect_uris":["claude://cb","https://agent.example.com/cb"]}"#;
        let parsed =
            validate_and_parse_cimd_document("https://agent.example.com/oauth-client.json", ok_doc)
                .unwrap();
        assert_eq!(parsed.client_name, "Claude");
        assert!(parsed.is_cimd);

        // Mismatched client_id rejected!
        assert!(validate_and_parse_cimd_document(
            "https://other.example.com/oauth-client.json",
            ok_doc
        )
        .is_err());

        // Bad redirect_uri rejected!
        let bad_doc = br#"{"client_id":"https://agent.example.com/c.json","redirect_uris":["http://evil.com/cb"]}"#;
        assert!(validate_and_parse_cimd_document("https://agent.example.com/c.json", bad_doc).is_err());
    }
}
