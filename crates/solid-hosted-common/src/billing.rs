//! Commercial Organisation, Multi-User RBAC, Passkey Invite/Reset, Env Vars, MCP Tokens,
//! and Stripe Billing models for `solid-hosted`.
//!
//! Pricing model (zero free tier — 100% paid up front):
//! 1. **Base Package (scales linearly with number of apps):**
//!    - `$10 / year per app` (or `$1 / month per app`), scaling 1..500+ apps.
//!    - Includes per app: 50M fuel/month, 50 MB DynamoDB bucket (`solid:db`), 1 GiB egress/month,
//!      BYO S3 `solid-storage` writable VFS, org + app env vars, Cloudflare for SaaS custom domain,
//!      and remote `solid-debug`.
//!    - Plus purchasable **Overage Credit Packs** (`$5`, `$25`, `$100`, `$500`, `$1,000`, `$5,000`, never expire).
//! 2. **Pay-As-You-Go (Prepaid Credits Only — `$0` base subscription):**
//!    - Top up prepaid credits (`$10`, `$25`, `$50`, `$100`, `$500`, `$1,000`, `$5,000`) and pay strictly per metered unit.
//!    - Immediate hard-stop at zero (`402 Payment Required`).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use std::time::{SystemTime, UNIX_EPOCH};

pub const MICROCENTS_PER_USD: u64 = 100_000_000; // $1.00 = 100,000,000 microcents
pub const BASE_APP_ANNUAL_USD_CENTS: u64 = 1_000; // $10.00 / year / app
pub const BASE_APP_MONTHLY_USD_CENTS: u64 = 100; // $1.00 / month / app
pub const BASE_APP_MONTHLY_MIN_APPS: u32 = 5; // Minimum 5 apps ($5/mo) on monthly billing
pub const DEFAULT_SESSION_TTL_SECS: u64 = 2_592_000; // 30 days
pub const DEFAULT_MCP_TOKEN_TTL_SECS: u64 = 2_592_000; // 30 days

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

fn default_auth_epoch() -> u64 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingMode {
    BaseApps,
    Payg,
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

/// Organisation account record (owns apps, billing/credits, and org-level environment variables).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    pub account_id: String,
    /// Organisation display name (set by creator).
    pub handle: String,
    pub billing_mode: BillingMode,
    /// Number of active paid Base Package app slots (`$10/yr` per app).
    pub paid_app_slots: u32,
    /// Prepaid credit balance in microcents (`$1.00 = 100_000_000`) for PAYG and Base overages.
    pub prepaid_microcents: u64,
    /// Tenant IDs (apps) owned by this organisation.
    pub owned_tenants: Vec<String>,
    /// Organisation-level environment variables inherited by all apps in this org (overridable per app).
    #[serde(default)]
    pub env_vars: BTreeMap<String, EnvVarEntry>,
    pub stripe_customer_id: Option<String>,
    pub created_at_epoch_s: u64,
}

impl AccountRecord {
    pub fn can_create_app(&self) -> Result<(), String> {
        let current = self.owned_tenants.len() as u32;
        if current < self.paid_app_slots {
            return Ok(());
        }
        if self.prepaid_microcents >= MICROCENTS_PER_USD {
            return Ok(());
        }
        Err(format!(
            "payment required (zero free tier): org '{}' has {current} apps, {} paid Base app slots, and ${:.2} prepaid credits. Purchase Base App slots ($10/yr/app) or load Pay-As-You-Go credits via Stripe Checkout.",
            self.handle,
            self.paid_app_slots,
            self.prepaid_microcents as f64 / MICROCENTS_PER_USD as f64
        ))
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

/// Scoped bearer token minted by a Passkey-authenticated user for AI agents calling `/mcp`.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
}

/// Authenticated caller context resolved from either a Passkey session cookie or a user MCP token.
#[derive(Debug, Clone)]
pub struct AuthContext {
    pub org: AccountRecord,
    pub user: OrgUser,
    /// `None` for interactive browser Passkey sessions (full user role access);
    /// `Some(scopes)` for Bearer MCP / OAuth tokens (`SOLID-005`).
    pub scopes: Option<Vec<String>>,
}

impl AuthContext {
    pub fn has_scope(&self, required: &str) -> bool {
        match &self.scopes {
            None => true,
            Some(list) => list
                .iter()
                .any(|s| s == "*" || s == "full" || s == "mcp:full" || s == required),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingCatalog {
    pub zero_free_tier: bool,
    pub currency: String,
    pub stripe_configured: bool,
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
    pub fn current(stripe_configured: bool) -> Self {
        Self {
            zero_free_tier: true,
            currency: "usd".to_string(),
            stripe_configured,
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
}

/// Thread-safe store of Organisations, OrgUsers, Passkey Invites, Credentials, Sessions, and MCP tokens.
#[derive(Clone, Default)]
pub struct AccountStore {
    accounts: Arc<RwLock<HashMap<String, AccountRecord>>>,
    users: Arc<RwLock<HashMap<String, OrgUser>>>, // user_id -> OrgUser
    invites: Arc<RwLock<HashMap<String, PasskeyInvite>>>, // invite_token -> PasskeyInvite
    credentials: Arc<RwLock<HashMap<String, PasskeyCredential>>>,
    sessions: Arc<RwLock<HashMap<String, SessionRecord>>>, // token_sha256 -> SessionRecord
    mcp_tokens: Arc<RwLock<HashMap<String, McpTokenRecord>>>,
    processed_stripe_events: Arc<RwLock<HashMap<String, bool>>>,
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
        Some(AuthContext {
            org,
            user,
            scopes: None,
        })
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

    pub fn remove_mcp_token(&self, token_sha256: &str) {
        self.mcp_tokens.write().unwrap().remove(token_sha256);
    }

    pub fn has_mcp_token(&self, token_sha256: &str) -> bool {
        self.mcp_tokens.read().unwrap().contains_key(token_sha256)
    }

    pub fn resolve_mcp_auth(&self, token_sha256: &str) -> Option<AuthContext> {
        let rec = self
            .mcp_tokens
            .read()
            .unwrap()
            .get(token_sha256)
            .filter(|t| !t.revoked)?
            .clone();
        if rec.expires_at_epoch_s == 0 || now_epoch_s() >= rec.expires_at_epoch_s {
            return None;
        }
        let org = self.get_account(&rec.account_id)?;
        let user = self.get_user(&rec.user_id)?;
        if !user.enabled || rec.auth_epoch != user.auth_epoch {
            return None;
        }
        Some(AuthContext {
            org,
            user,
            scopes: Some(rec.scopes),
        })
    }

    pub fn list_mcp_tokens_for_user(&self, user_id: &str) -> Vec<McpTokenRecord> {
        self.mcp_tokens
            .read()
            .unwrap()
            .values()
            .filter(|t| t.user_id == user_id && !t.revoked)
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

    /// RBAC-checked MCP token revocation (SOLID-013):
    /// - Any user may revoke their OWN MCP token.
    /// - Only `Owner` / `Manager` may revoke another org member's token, and ONLY if
    ///   `caller.user.role.can_manage_target_role(target_user.role)` is true.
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
        {
            let mut ev = self.processed_stripe_events.write().unwrap();
            if ev.contains_key(event_id) {
                return self.get_account(account_id);
            }
            ev.insert(event_id.to_string(), true);
        }
        let mut map = self.accounts.write().unwrap();
        let acc = map.get_mut(account_id)?;
        match slots_to_remove {
            Some(n) => {
                acc.paid_app_slots = acc.paid_app_slots.saturating_sub(n);
            }
            None => {
                acc.paid_app_slots = 0;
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

    /// Atomically verifies available paid slots / PAYG credits and attaches `tenant_id`
    /// under the accounts write lock so concurrent requests cannot oversubscribe (`SOLID-007`).
    pub fn try_attach_new_tenant(
        &self,
        account_id: &str,
        tenant_id: &str,
    ) -> Result<AccountRecord, String> {
        let mut map = self.accounts.write().unwrap();
        let acc = map
            .get_mut(account_id)
            .ok_or_else(|| "organisation not found".to_string())?;
        if !acc.owned_tenants.iter().any(|t| t == tenant_id) {
            acc.can_create_app()?;
            acc.owned_tenants.push(tenant_id.to_string());
        }
        Ok(acc.clone())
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
        Some(acc.clone())
    }

    /// Checks whether the organisation has enough paid Base App slots or prepaid PAYG credits
    /// to provision `additional_apps` new apps atomically (used for multi-service stack deploys).
    pub fn can_create_additional_apps(&self, org_id: &str, additional_apps: u32) -> Result<(), String> {
        let Some(acc) = self.get_account(org_id) else {
            return Err("organisation not found".into());
        };
        if additional_apps == 0 {
            return Ok(());
        }
        let projected = (acc.owned_tenants.len() as u32).saturating_add(additional_apps);
        if projected <= acc.paid_app_slots {
            return Ok(());
        }
        if acc.prepaid_microcents >= MICROCENTS_PER_USD {
            return Ok(());
        }
        Err(format!(
            "payment required (zero free tier): org '{}' needs {additional_apps} additional app slot(s) (projected {projected}, paid {}, prepaid ${:.2})",
            acc.handle,
            acc.paid_app_slots,
            acc.prepaid_usd()
        ))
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_user_org_rbac_non_unique_usernames_and_disable_enforcement() {
        let store = AccountStore::new();
        // Same username "alice" allowed in two separate organisations!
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

        // Manager can manage Developer/Viewer, NOT Owner.
        assert!(OrgRole::Manager.can_manage_target_role(OrgRole::Developer));
        assert!(!OrgRole::Manager.can_manage_target_role(OrgRole::Owner));
        assert!(OrgRole::Owner.can_manage_target_role(OrgRole::Manager));

        // Disabling user immediately blocks active sessions.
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

        // Bumping auth_epoch via revoke_all_user_auth rejects sessions on re-enabled user (`SOLID-005`).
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

        // Expired session is rejected (`SOLID-005`).
        store.insert_session(SessionRecord {
            token_sha256: "hash_exp".into(),
            org_id: "org_a".into(),
            user_id: "usr_org_a_alice".into(),
            auth_epoch: 2,
            expires_at_epoch_s: 1,
        });
        assert!(store.resolve_session("hash_exp").is_none());
    }
}
