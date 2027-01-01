//! Passkey-only WebAuthn (FIDO2) authentication with multi-user Organisations,
//! per-org usernames (non-unique across organisations), RBAC, secure one-time invite links,
//! and Owner/Manager Passkey reset + enable/disable controls. Zero email, zero password.

use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine as _;
use p256::ecdsa::signature::Verifier as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solid_hosted_common::{
    AccountRecord, AccountStore, AppsWithoutPackagePolicy, BillingMode, McpTokenRecord, OrgRole,
    OrgUser, PasskeyCredential, PasskeyInvite, SessionRecord, DEFAULT_MCP_TOKEN_TTL_SECS,
    DEFAULT_SESSION_TTL_SECS, TRIAL_SCOPED_OAUTH_SCOPES,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CHALLENGE_TTL: Duration = Duration::from_secs(300);
const CHALLENGE_TTL_SECS: u64 = 300;
const MAX_PENDING_CHALLENGES: usize = 8192;
const INVITE_TTL_SECS: u64 = 7 * 24 * 3600; // 7 days
pub const DELETE_APPROVAL_TTL_SECS: u64 = 15 * 60; // 15 minutes
pub const DELETE_CHALLENGE_TTL_SECS: u64 = 5 * 60; // 5 minutes

const MAX_CBOR_DEPTH: usize = 16;
const MAX_CBOR_CONTAINER_ITEMS: usize = 1024;
const MAX_CBOR_PREALLOC: usize = 256;
const MAX_CBOR_TOTAL_NODES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteAppApproval {
    pub approval_id: String,
    pub org_id: String,
    pub app_id: String,
    /// When `true`, `app_id` identifies a `stack_id` for Passkey-approved stack deletion (SOLID-013).
    #[serde(default)]
    pub is_stack: bool,
    pub domains: Vec<String>,
    pub requested_by_user_id: String,
    pub requested_by_username: String,
    pub source: String,
    pub created_at_epoch_s: u64,
    pub expires_at_epoch_s: u64,
    #[serde(default)]
    pub consumed: bool,
    #[serde(default)]
    pub cancelled: bool,
    #[serde(default)]
    pub approved_by_username: Option<String>,
    #[serde(default)]
    pub approved_at_epoch_s: Option<u64>,
}

/// Serializable pending WebAuthn registration/login challenge persisted to DynamoDB with TTL
/// and consumed atomically via conditional `DeleteItem` across all ECS replicas (SOLID-012).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPasskeyChallenge {
    pub challenge: String,
    pub is_register: bool,
    pub org_id: Option<String>,
    pub org_name: Option<String>,
    pub user_id: Option<String>,
    pub username: Option<String>,
    pub invite_token: Option<String>,
    #[serde(default)]
    pub oauth_context: Option<serde_json::Value>,
    pub expires_at_epoch_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteAppChallenge {
    pub challenge: String,
    pub approval_id: String,
    pub org_id: String,
    pub app_id: String,
    pub user_id: String,
    pub expires_at_epoch_s: u64,
}

#[derive(Clone)]
struct PendingChallenge {
    created_at: Instant,
    org_id: Option<String>,
    org_name: Option<String>,
    user_id: Option<String>,
    username: Option<String>,
    invite_token: Option<String>,
    oauth_context: Option<serde_json::Value>,
}

#[derive(Clone)]
pub struct PasskeyAuth {
    rp_id: String,
    public_url: String,
    allowed_origins: Vec<String>,
    challenges: Arc<Mutex<HashMap<String, PendingChallenge>>>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterOptionsReq {
    /// Organisation display name (when creating a new org).
    #[serde(default)]
    pub org_name: Option<String>,
    /// Username inside the organisation (need NOT be unique across organisations).
    #[serde(default)]
    pub username: Option<String>,
    /// Optional legacy alias for `username`.
    #[serde(default)]
    pub handle: Option<String>,
    /// Optional one-time Passkey invite/reset token issued by an Org Owner or Manager.
    #[serde(default)]
    pub invite_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterVerifyReq {
    pub challenge: String,
    pub id: String,
    pub client_data_json: String,
    pub attestation_object: String,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginVerifyReq {
    pub challenge: String,
    pub id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
}

#[derive(Debug, Serialize)]
pub struct AuthSuccess {
    pub account: AccountRecord,
    pub user: OrgUser,
    pub session_token: String,
    pub session_record: SessionRecord,
    pub credential: PasskeyCredential,
    pub consumed_invite: Option<PasskeyInvite>,
}

impl PasskeyAuth {
    pub fn new(rp_id: impl Into<String>, allowed_origins: Vec<String>) -> Self {
        let rp = rp_id.into();
        let public_url = std::env::var("SOLID_PUBLIC_URL")
            .unwrap_or_else(|_| format!("https://{rp}"));
        Self {
            rp_id: rp,
            public_url,
            allowed_origins,
            challenges: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn from_env() -> Self {
        let rp_id = std::env::var("WEBAUTHN_RP_ID").unwrap_or_else(|_| "solid.grexie.com".into());
        let origins = std::env::var("WEBAUTHN_ORIGINS")
            .ok()
            .map(|s| s.split(',').map(|o| o.trim().to_string()).collect())
            .unwrap_or_else(|| {
                vec![
                    format!("https://{rp_id}"),
                    "http://localhost:8080".into(),
                    "http://127.0.0.1:8080".into(),
                ]
            });
        Self::new(rp_id, origins)
    }

    pub fn invite_signup_url(&self, token: &str) -> String {
        format!("{}/console.html?invite={token}", self.public_url)
    }

    pub fn delete_approval_url(&self, approval_id: &str) -> String {
        format!("{}/console.html?approve_delete={approval_id}", self.public_url)
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Builds WebAuthn `PublicKeyCredentialRequestOptions` for a fresh Passkey step-up confirmation
    /// bound to the signed-in user's registered credentials (falls back to discoverable if empty).
    pub fn build_step_up_options(
        &self,
        challenge: &str,
        user_credentials: &[PasskeyCredential],
    ) -> serde_json::Value {
        let allow_credentials: Vec<serde_json::Value> = user_credentials
            .iter()
            .map(|c| {
                serde_json::json!({
                    "type": "public-key",
                    "id": c.credential_id
                })
            })
            .collect();
        serde_json::json!({
            "challenge": challenge,
            "rpId": self.rp_id,
            "timeout": 120000,
            "userVerification": "required",
            "allowCredentials": allow_credentials
        })
    }

    /// Verifies a fresh WebAuthn Passkey assertion WITHOUT mutating `store` yet (`SOLID-003`, `SOLID-006`).
    pub fn verify_step_up_assertion_without_commit(
        &self,
        req: &LoginVerifyReq,
        expected_org_id: &str,
        expected_user_id: &str,
        store: &AccountStore,
    ) -> Result<(OrgUser, PasskeyCredential)> {
        let mut cred = store
            .get_credential(&req.id)
            .ok_or_else(|| anyhow!("unknown or revoked passkey credential"))?;
        if cred.account_id != expected_org_id || cred.user_id != expected_user_id {
            bail!("passkey does not belong to the signed-in user for this organisation");
        }
        let user = store
            .get_user(&cred.user_id)
            .ok_or_else(|| anyhow!("user for passkey not found"))?;
        if !user.enabled {
            bail!("user '{}' is disabled by organisation administrator", user.username);
        }
        if !user.role.can_deploy_and_edit_apps() {
            bail!("Developer, Manager, or Owner role required to approve app deletion");
        }

        let client_data_bytes = B64U
            .decode(&req.client_data_json)
            .map_err(|e| anyhow!("invalid client_data_json: {e}"))?;
        self.verify_client_data(&client_data_bytes, "webauthn.get", &req.challenge)?;

        let auth_data = B64U
            .decode(&req.authenticator_data)
            .map_err(|e| anyhow!("invalid authenticator_data: {e}"))?;
        if auth_data.len() < 37 {
            bail!("authenticator_data too short");
        }
        let expected_rp_hash = Sha256::digest(self.rp_id.as_bytes());
        if auth_data[..32] != expected_rp_hash[..] {
            bail!("RP ID hash mismatch");
        }
        let flags = auth_data[32];
        if (flags & 0x01) == 0 {
            bail!("user presence (UP) flag not set");
        }
        if (flags & 0x04) == 0 {
            bail!("user verification (UV) flag not set");
        }
        let new_sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
        if (cred.sign_count > 0 || new_sign_count > 0) && new_sign_count <= cred.sign_count {
            bail!("passkey sign_count did not advance");
        }

        let sig_bytes = B64U
            .decode(&req.signature)
            .map_err(|e| anyhow!("invalid signature base64url: {e}"))?;
        let client_data_hash = Sha256::digest(&client_data_bytes);
        let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&client_data_hash);

        verify_passkey_signature(cred.alg, &cred.public_key_hex, &signed_msg, &sig_bytes)?;

        cred.sign_count = new_sign_count;
        Ok((user, cred))
    }

    /// Verifies a fresh WebAuthn Passkey assertion for an already-checked step-up challenge,
    /// ensuring the credential belongs to the expected user & organisation, is enabled, and
    /// cryptographically signs `authData || sha256(clientDataJSON)`.
    pub fn verify_step_up_assertion(
        &self,
        req: &LoginVerifyReq,
        expected_org_id: &str,
        expected_user_id: &str,
        store: &AccountStore,
    ) -> Result<(OrgUser, PasskeyCredential)> {
        let (user, cred) = self.verify_step_up_assertion_without_commit(
            req,
            expected_org_id,
            expected_user_id,
            store,
        )?;
        store.upsert_credential(cred.clone());
        Ok((user, cred))
    }

    fn prune_challenges(map: &mut HashMap<String, PendingChallenge>) {
        let now = Instant::now();
        map.retain(|_, v| now.duration_since(v.created_at) < CHALLENGE_TTL);
        while map.len() >= MAX_PENDING_CHALLENGES {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Atomically removes and returns a newly generated challenge for cluster persistence in DynamoDB
    /// so no stale copy remains in local RAM on Replica A (SOLID-012).
    /// Attaches OAuth / signup-ticket context to a newly minted registration challenge.
    pub fn attach_oauth_context(&self, challenge: &str, ctx: serde_json::Value) -> bool {
        let mut map = self.challenges.lock().unwrap();
        if let Some(p) = map.get_mut(challenge) {
            p.oauth_context = Some(ctx);
            true
        } else {
            false
        }
    }

    pub fn take_stored_challenge(
        &self,
        challenge: &str,
        is_register: bool,
    ) -> Option<StoredPasskeyChallenge> {
        let mut map = self.challenges.lock().unwrap();
        let p = map.remove(challenge)?;
        Some(StoredPasskeyChallenge {
            challenge: challenge.to_string(),
            is_register,
            org_id: p.org_id,
            org_name: p.org_name,
            user_id: p.user_id,
            username: p.username,
            invite_token: p.invite_token,
            oauth_context: p.oauth_context,
            expires_at_epoch_s: now_epoch_s() + CHALLENGE_TTL_SECS,
        })
    }

    pub fn snapshot_stored_challenge(&self, challenge: &str, is_register: bool) -> Option<StoredPasskeyChallenge> {
        let map = self.challenges.lock().unwrap();
        let p = map.get(challenge)?;
        Some(StoredPasskeyChallenge {
            challenge: challenge.to_string(),
            is_register,
            org_id: p.org_id.clone(),
            org_name: p.org_name.clone(),
            user_id: p.user_id.clone(),
            username: p.username.clone(),
            invite_token: p.invite_token.clone(),
            oauth_context: p.oauth_context.clone(),
            expires_at_epoch_s: now_epoch_s() + CHALLENGE_TTL_SECS,
        })
    }

    pub fn restore_stored_challenge(&self, stored: StoredPasskeyChallenge) {
        let mut map = self.challenges.lock().unwrap();
        Self::prune_challenges(&mut map);
        map.insert(
            stored.challenge,
            PendingChallenge {
                created_at: Instant::now(),
                org_id: stored.org_id,
                org_name: stored.org_name,
                user_id: stored.user_id,
                username: stored.username,
                invite_token: stored.invite_token,
                oauth_context: stored.oauth_context,
            },
        );
    }

    pub fn random_b64u(len: usize) -> String {
        let mut buf = vec![0u8; len];
        let _ = getrandom::getrandom(&mut buf);
        B64U.encode(buf)
    }

    pub fn random_hex(len: usize) -> String {
        let mut buf = vec![0u8; len];
        let _ = getrandom::getrandom(&mut buf);
        hex::encode(buf)
    }

    pub fn sha256_hex(input: &str) -> String {
        hex::encode(Sha256::digest(input.as_bytes()))
    }

    /// Validates and prepares a new invited user + one-time Passkey invite link WITHOUT mutating
    /// `store` yet (`SOLID-006`: persist to DynamoDB before committing in-memory state).
    pub fn prepare_invite_user(
        &self,
        org_id: &str,
        raw_username: &str,
        role: OrgRole,
        store: &AccountStore,
    ) -> Result<(OrgUser, PasskeyInvite, String)> {
        let username = sanitize_username(raw_username)?;
        if store.username_exists_in_org(org_id, &username) {
            bail!("username '{username}' already exists in this organisation");
        }
        let now_s = now_epoch_s();
        let user = OrgUser {
            user_id: format!("usr_{}", Self::random_hex(10)),
            org_id: org_id.to_string(),
            username: username.clone(),
            role,
            enabled: true,
            created_at_epoch_s: now_s,
            auth_epoch: 1,
        };
        let invite = PasskeyInvite {
            token: format!("inv_{}", Self::random_hex(24)),
            org_id: org_id.to_string(),
            user_id: user.user_id.clone(),
            username,
            role,
            expires_at_epoch_s: now_s + INVITE_TTL_SECS,
            consumed: false,
        };
        let url = self.invite_signup_url(&invite.token);
        Ok((user, invite, url))
    }

    /// Creates a new invited user inside an org + issues a unique one-time Passkey invite link.
    pub fn invite_user(
        &self,
        org_id: &str,
        raw_username: &str,
        role: OrgRole,
        store: &AccountStore,
    ) -> Result<(OrgUser, PasskeyInvite, String)> {
        let (user, invite, url) = self.prepare_invite_user(org_id, raw_username, role, store)?;
        store.upsert_user(user.clone());
        store.upsert_invite(invite.clone());
        Ok((user, invite, url))
    }

    /// Prepares a user Passkey reset (credential IDs to delete, revoked MCP tokens, epoch-bumped
    /// `OrgUser`, and new one-time invite) WITHOUT mutating `store` yet (`SOLID-006`).
    pub fn prepare_reset_user_passkey(
        &self,
        target: &OrgUser,
        store: &AccountStore,
    ) -> (Vec<String>, Vec<McpTokenRecord>, Option<OrgUser>, PasskeyInvite, String) {
        let (removed_creds, revoked_tokens, updated_user) =
            store.prepare_revoke_all_user_auth(&target.user_id);
        let now_s = now_epoch_s();
        let invite = PasskeyInvite {
            token: format!("inv_{}", Self::random_hex(24)),
            org_id: target.org_id.clone(),
            user_id: target.user_id.clone(),
            username: target.username.clone(),
            role: target.role,
            expires_at_epoch_s: now_s + INVITE_TTL_SECS,
            consumed: false,
        };
        let url = self.invite_signup_url(&invite.token);
        (removed_creds, revoked_tokens, updated_user, invite, url)
    }

    /// Resets a user's Passkey: revokes all existing credentials, sessions, and MCP tokens,
    /// bumps `auth_epoch`, and issues a brand-new unique one-time Passkey signup link.
    pub fn reset_user_passkey(
        &self,
        target: &OrgUser,
        store: &AccountStore,
    ) -> (Vec<String>, Vec<McpTokenRecord>, Option<OrgUser>, PasskeyInvite, String) {
        let (removed_creds, revoked_tokens, updated_user) =
            store.revoke_all_user_auth(&target.user_id);
        let now_s = now_epoch_s();
        let invite = PasskeyInvite {
            token: format!("inv_{}", Self::random_hex(24)),
            org_id: target.org_id.clone(),
            user_id: target.user_id.clone(),
            username: target.username.clone(),
            role: target.role,
            expires_at_epoch_s: now_s + INVITE_TTL_SECS,
            consumed: false,
        };
        store.upsert_invite(invite.clone());
        let url = self.invite_signup_url(&invite.token);
        (removed_creds, revoked_tokens, updated_user, invite, url)
    }

    /// Step 1 of Passkey registration:
    /// - Without `invite_token`: creates a new Organisation + Owner user with chosen `username`.
    /// - With `invite_token`: validates one-time invite/reset token and prepares Passkey for that user.
    pub fn begin_register(
        &self,
        req: RegisterOptionsReq,
        store: &AccountStore,
    ) -> Result<serde_json::Value> {
        let challenge = Self::random_b64u(32);
        let now_s = now_epoch_s();

        let (org_id, org_name, user_id, username, invite_tok) = if let Some(tok) =
            req.invite_token.filter(|s| !s.trim().is_empty())
        {
            let inv = store
                .get_invite(tok.trim())
                .ok_or_else(|| anyhow!("invalid Passkey invite link"))?;
            if inv.consumed {
                bail!("Passkey invite link has already been used");
            }
            if now_s > inv.expires_at_epoch_s {
                bail!("Passkey invite link has expired; ask your org Owner or Manager to reset your link");
            }
            let user = store
                .get_user(&inv.user_id)
                .ok_or_else(|| anyhow!("invited user record missing"))?;
            if !user.enabled {
                bail!("user account is disabled by organisation administrator");
            }
            let org = store
                .get_account(&inv.org_id)
                .ok_or_else(|| anyhow!("organisation not found"))?;
            (
                org.account_id,
                org.handle,
                user.user_id,
                user.username,
                Some(inv.token),
            )
        } else {
            let org_id = format!("org_{}", Self::random_hex(10));
            let user_id = format!("usr_{}", Self::random_hex(10));
            let raw_user = req
                .username
                .or(req.handle)
                .unwrap_or_else(|| format!("owner-{}", &user_id[4..10]));
            let username = sanitize_username(&raw_user)?;
            let org_name = req
                .org_name
                .map(|s| s.trim().chars().take(64).collect::<String>())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("{username}'s org"));
            (org_id, org_name, user_id, username, None)
        };

        let mut map = self.challenges.lock().unwrap();
        Self::prune_challenges(&mut map);
        map.insert(
            challenge.clone(),
            PendingChallenge {
                created_at: Instant::now(),
                org_id: Some(org_id),
                org_name: Some(org_name.clone()),
                user_id: Some(user_id.clone()),
                username: Some(username.clone()),
                invite_token: invite_tok,
                oauth_context: None,
            },
        );

        let display = format!("{username} ({org_name})");
        Ok(serde_json::json!({
            "challenge": challenge,
            "rp": { "name": "Solid Hosted", "id": self.rp_id },
            "user": {
                "id": B64U.encode(user_id.as_bytes()),
                "name": display,
                "displayName": username
            },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": -7 },
                { "type": "public-key", "alg": -8 }
            ],
            "timeout": 120000,
            "attestation": "none",
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "required"
            }
        }))
    }

    /// Step 2a of Passkey registration (returning any attached OAuth signup context):
    /// verifies WebAuthn attestation, COSE key, UV/UP without mutating `store` yet.
    pub fn verify_register_without_commit_with_context(
        &self,
        req: RegisterVerifyReq,
        store: &AccountStore,
    ) -> Result<(AuthSuccess, Option<serde_json::Value>)> {
        let pending = {
            let mut map = self.challenges.lock().unwrap();
            Self::prune_challenges(&mut map);
            map.remove(&req.challenge)
                .ok_or_else(|| anyhow!("invalid or expired WebAuthn challenge"))?
        };
        let oauth_ctx = pending.oauth_context.clone();

        let client_data_bytes = B64U
            .decode(&req.client_data_json)
            .map_err(|e| anyhow!("invalid client_data_json base64url: {e}"))?;
        self.verify_client_data(&client_data_bytes, "webauthn.create", &req.challenge)?;

        let att_bytes = B64U
            .decode(&req.attestation_object)
            .map_err(|e| anyhow!("invalid attestation_object base64url: {e}"))?;
        let auth_data = extract_auth_data_from_attestation(&att_bytes)?;
        let (cred_id_bytes, alg, pubkey_bytes, sign_count) =
            parse_attested_credential_data(&auth_data, &self.rp_id)?;

        let cred_id_b64u = B64U.encode(&cred_id_bytes);
        if !req.id.is_empty() && req.id != cred_id_b64u {
            bail!("credential ID mismatch between response and authData");
        }
        if store.get_credential(&cred_id_b64u).is_some() {
            bail!("conflict: passkey credential_id is already registered");
        }

        let now_s = now_epoch_s();
        let (account, user, consumed_invite) = if let Some(inv_tok) = pending.invite_token {
            let mut inv = store
                .get_invite(&inv_tok)
                .ok_or_else(|| anyhow!("invite token not found"))?;
            if inv.consumed || now_s > inv.expires_at_epoch_s {
                bail!("invite link has already been used or expired");
            }
            inv.consumed = true;
            let account = store
                .get_account(&inv.org_id)
                .ok_or_else(|| anyhow!("organisation not found"))?;
            let user = store
                .get_user(&inv.user_id)
                .ok_or_else(|| anyhow!("invited user not found"))?;
            if !user.enabled {
                bail!("user account is disabled");
            }
            (account, user, Some(inv))
        } else {
            let org_id = pending
                .org_id
                .unwrap_or_else(|| format!("org_{}", Self::random_hex(10)));
            let org_name = pending.org_name.unwrap_or_else(|| org_id.clone());
            let user_id = pending
                .user_id
                .unwrap_or_else(|| format!("usr_{}", Self::random_hex(10)));
            let username = pending.username.unwrap_or_else(|| "owner".into());

            let account = AccountRecord {
                account_id: org_id.clone(),
                handle: org_name,
                billing_mode: BillingMode::Payg,
                paid_app_slots: 0,
                prepaid_microcents: 0,
                owned_tenants: Vec::new(),
                env_vars: BTreeMap::new(),
                stripe_customer_id: None,
                created_at_epoch_s: now_s,
                package_slots: Vec::new(),
                apps_without_package: AppsWithoutPackagePolicy::HardStop,
                trial_granted: false,
                signup_at_epoch_s: now_s,
                audit_log: Vec::new(),
                ..AccountRecord::default()
            };
            let user = OrgUser {
                user_id,
                org_id,
                username,
                role: OrgRole::Owner,
                enabled: true,
                created_at_epoch_s: now_s,
                auth_epoch: 1,
            };
            (account, user, None)
        };

        let cred = PasskeyCredential {
            credential_id: cred_id_b64u,
            account_id: account.account_id.clone(),
            user_id: user.user_id.clone(),
            alg,
            public_key_hex: hex::encode(pubkey_bytes),
            sign_count,
            label: req
                .label
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("{} passkey", user.username)),
            created_at_epoch_s: now_s,
        };

        let session_token = format!("ss_{}", Self::random_hex(32));
        let session_record = SessionRecord {
            token_sha256: Self::sha256_hex(&session_token),
            org_id: account.account_id.clone(),
            user_id: user.user_id.clone(),
            auth_epoch: user.auth_epoch,
            expires_at_epoch_s: now_s + DEFAULT_SESSION_TTL_SECS,
        };

        Ok((
            AuthSuccess {
                account,
                user,
                session_token,
                session_record,
                credential: cred,
                consumed_invite,
            },
            oauth_ctx,
        ))
    }

    pub fn verify_register_without_commit(
        &self,
        req: RegisterVerifyReq,
        store: &AccountStore,
    ) -> Result<AuthSuccess> {
        self.verify_register_without_commit_with_context(req, store)
            .map(|(ok, _)| ok)
    }

    /// Step 2b of Passkey registration: commits the verified credential, account, user, invite,
    /// and session into local `store` (called strictly AFTER DynamoDB `save_credential_unique` succeeds).
    pub fn commit_register(&self, ok: AuthSuccess, store: &AccountStore) -> Result<AuthSuccess> {
        if !store.insert_credential_unique(ok.credential.clone()) {
            bail!("conflict: passkey credential_id is already registered");
        }
        if let Some(inv) = &ok.consumed_invite {
            let _ = store.consume_invite(&inv.token);
        } else {
            store.upsert_account(ok.account.clone());
            store.upsert_user(ok.user.clone());
        }
        store.insert_session(ok.session_record.clone());
        Ok(ok)
    }

    /// Step 2 of Passkey registration (single-node convenience wrapper).
    pub fn finish_register(
        &self,
        req: RegisterVerifyReq,
        store: &AccountStore,
    ) -> Result<AuthSuccess> {
        let verified = self.verify_register_without_commit(req, store)?;
        self.commit_register(verified, store)
    }

    /// Step 1 of Passkey sign-in: discoverable resident key (zero email/password/username required).
    pub fn begin_login(&self) -> serde_json::Value {
        let challenge = Self::random_b64u(32);
        let mut map = self.challenges.lock().unwrap();
        Self::prune_challenges(&mut map);
        map.insert(
            challenge.clone(),
            PendingChallenge {
                created_at: Instant::now(),
                org_id: None,
                org_name: None,
                user_id: None,
                username: None,
                invite_token: None,
                oauth_context: None,
            },
        );
        serde_json::json!({
            "challenge": challenge,
            "rpId": self.rp_id,
            "timeout": 120000,
            "userVerification": "required",
            "allowCredentials": []
        })
    }

    /// Step 2a of Passkey sign-in: verifies WebAuthn signature & checks `user.enabled == true`
    /// WITHOUT mutating `store` yet (`SOLID-003`, `SOLID-006`: callers persist conditional
    /// `save_credential(attribute_exists(pk))` + `save_session` to DynamoDB BEFORE committing).
    pub fn verify_login_without_commit(
        &self,
        req: LoginVerifyReq,
        store: &AccountStore,
    ) -> Result<AuthSuccess> {
        {
            let mut map = self.challenges.lock().unwrap();
            Self::prune_challenges(&mut map);
            map.remove(&req.challenge)
                .ok_or_else(|| anyhow!("invalid or expired WebAuthn challenge"))?;
        }

        let mut cred = store
            .get_credential(&req.id)
            .ok_or_else(|| anyhow!("unknown or revoked passkey credential"))?;

        let user = store
            .get_user(&cred.user_id)
            .ok_or_else(|| anyhow!("user for passkey not found"))?;
        if !user.enabled {
            bail!("user '{}' is disabled by organisation administrator", user.username);
        }

        let client_data_bytes = B64U
            .decode(&req.client_data_json)
            .map_err(|e| anyhow!("invalid client_data_json: {e}"))?;
        self.verify_client_data(&client_data_bytes, "webauthn.get", &req.challenge)?;

        let auth_data = B64U
            .decode(&req.authenticator_data)
            .map_err(|e| anyhow!("invalid authenticator_data: {e}"))?;
        if auth_data.len() < 37 {
            bail!("authenticator_data too short");
        }
        let expected_rp_hash = Sha256::digest(self.rp_id.as_bytes());
        if auth_data[..32] != expected_rp_hash[..] {
            bail!("RP ID hash mismatch");
        }
        let flags = auth_data[32];
        if (flags & 0x01) == 0 {
            bail!("user presence (UP) flag not set");
        }
        if (flags & 0x04) == 0 {
            bail!("user verification (UV) flag not set");
        }
        let new_sign_count =
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
        if (cred.sign_count > 0 || new_sign_count > 0) && new_sign_count <= cred.sign_count {
            bail!("passkey sign_count did not advance");
        }

        let sig_bytes = B64U
            .decode(&req.signature)
            .map_err(|e| anyhow!("invalid signature base64url: {e}"))?;
        let client_data_hash = Sha256::digest(&client_data_bytes);
        let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
        signed_msg.extend_from_slice(&auth_data);
        signed_msg.extend_from_slice(&client_data_hash);

        verify_passkey_signature(cred.alg, &cred.public_key_hex, &signed_msg, &sig_bytes)?;

        cred.sign_count = new_sign_count;

        let account = store
            .get_account(&cred.account_id)
            .ok_or_else(|| anyhow!("organisation not found"))?;
        let session_token = format!("ss_{}", Self::random_hex(32));
        let session_record = SessionRecord {
            token_sha256: Self::sha256_hex(&session_token),
            org_id: account.account_id.clone(),
            user_id: user.user_id.clone(),
            auth_epoch: user.auth_epoch,
            expires_at_epoch_s: now_epoch_s() + DEFAULT_SESSION_TTL_SECS,
        };

        Ok(AuthSuccess {
            account,
            user,
            session_token,
            session_record,
            credential: cred,
            consumed_invite: None,
        })
    }

    /// Step 2b of Passkey sign-in: commits updated credential `sign_count` and session into
    /// local `store` (called strictly AFTER DynamoDB persistence succeeds).
    pub fn commit_login(&self, ok: AuthSuccess, store: &AccountStore) -> AuthSuccess {
        store.upsert_credential(ok.credential.clone());
        store.insert_session(ok.session_record.clone());
        ok
    }

    /// Step 2 of Passkey sign-in (single-node convenience wrapper).
    pub fn finish_login(&self, req: LoginVerifyReq, store: &AccountStore) -> Result<AuthSuccess> {
        let verified = self.verify_login_without_commit(req, store)?;
        Ok(self.commit_login(verified, store))
    }

    /// Mints a per-user scoped bearer token (`sh_live_...`) for connecting AI agents to `POST /mcp`.
    /// Token inherits the user's exact `OrgRole` permissions and stops working if user is disabled/reset.
    pub fn mint_mcp_token(
        &self,
        org_id: &str,
        user: &OrgUser,
        name: String,
        store: &AccountStore,
    ) -> (String, McpTokenRecord) {
        self.mint_mcp_token_with_scopes(org_id, user, name, None, store)
    }

    /// Builds a per-user scoped MCP bearer token record WITHOUT mutating `AccountStore` yet
    /// (`SOLID-006`: persist to DynamoDB first, then commit locally).
    pub fn build_mcp_token_with_scopes(
        &self,
        org_id: &str,
        user: &OrgUser,
        name: String,
        requested_scopes: Option<&[String]>,
    ) -> (String, McpTokenRecord) {
        let raw_token = format!("sh_live_{}", Self::random_hex(24));
        let mut role_scopes: Vec<String> = vec!["apps:read".into(), "debug:read".into()];
        if user.role.can_deploy_and_edit_apps() {
            role_scopes.extend([
                "apps:write".into(),
                "apps:deploy".into(),
                "env:app".into(),
                "storage:write".into(),
                "domains:write".into(),
            ]);
        }
        if user.role.can_manage_org_env() {
            role_scopes.push("env:org".into());
        }
        if user.role.can_manage_users() {
            role_scopes.push("users:manage".into());
        }
        if user.role.can_manage_billing() {
            role_scopes.push("billing:checkout".into());
        }
        let scopes = match requested_scopes {
            Some(req) if !req.is_empty() => role_scopes
                .into_iter()
                .filter(|s| req.iter().any(|r| r == s))
                .collect(),
            _ => role_scopes,
        };
        let now_s = now_epoch_s();
        let rec = McpTokenRecord {
            token_id: format!("tok_{}", Self::random_hex(6)),
            token_sha256: Self::sha256_hex(&raw_token),
            account_id: org_id.to_string(),
            user_id: user.user_id.clone(),
            name: if name.trim().is_empty() {
                format!("{} MCP Token", user.username)
            } else {
                name.trim().chars().take(64).collect()
            },
            scopes,
            created_at_epoch_s: now_s,
            revoked: false,
            auth_epoch: user.auth_epoch,
            expires_at_epoch_s: now_s + DEFAULT_MCP_TOKEN_TTL_SECS,
            last_used_at: Some(now_s as i64),
            trial_scoped: false,
            client_name: None,
            bound_client_id: None,
            bound_app_id: None,
        };
        (raw_token, rec)
    }

    /// Builds a restricted `trial_scoped` MCP bearer token for one-click Passkey onboarding:
    /// - Strictly limited to `TRIAL_SCOPED_OAUTH_SCOPES` (NO `users:manage`, `billing:checkout`,
    ///   `env:org`, `domains:write`, `storage:write`)
    /// - Bound to `bound_client_id` and auto-binds to the first created trial app (`bound_app_id`)
    /// - Expires no later than the trial expiry (`trial_expires_at_epoch_s`).
    pub fn build_trial_scoped_mcp_token(
        &self,
        org_id: &str,
        user: &OrgUser,
        client_name: String,
        bound_client_id: String,
        requested_scopes: Option<&[String]>,
        trial_expires_at_epoch_s: u64,
    ) -> (String, McpTokenRecord) {
        let raw_token = format!("sh_live_{}", Self::random_hex(24));
        let allowed: Vec<String> = TRIAL_SCOPED_OAUTH_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let scopes = match requested_scopes {
            Some(req) if !req.is_empty() => {
                let intersected: Vec<String> = allowed
                    .iter()
                    .filter(|s| req.iter().any(|r| r == *s))
                    .cloned()
                    .collect();
                if intersected.is_empty() {
                    allowed
                } else {
                    intersected
                }
            }
            _ => allowed,
        };
        let now_s = now_epoch_s();
        let default_exp = now_s.saturating_add(DEFAULT_MCP_TOKEN_TTL_SECS);
        let exp = if trial_expires_at_epoch_s > now_s {
            trial_expires_at_epoch_s.min(default_exp)
        } else {
            default_exp
        };
        let clean_client = if client_name.trim().is_empty() {
            "AI Agent".to_string()
        } else {
            client_name.trim().chars().take(64).collect()
        };
        let rec = McpTokenRecord {
            token_id: format!("tok_{}", Self::random_hex(6)),
            token_sha256: Self::sha256_hex(&raw_token),
            account_id: org_id.to_string(),
            user_id: user.user_id.clone(),
            name: format!("{clean_client} (Trial OAuth)"),
            scopes,
            created_at_epoch_s: now_s,
            revoked: false,
            auth_epoch: user.auth_epoch,
            expires_at_epoch_s: exp,
            last_used_at: Some(now_s as i64),
            trial_scoped: true,
            client_name: Some(clean_client),
            bound_client_id: Some(bound_client_id),
            bound_app_id: None,
        };
        (raw_token, rec)
    }

    /// Mints a per-user scoped bearer token intersected with `requested_scopes` (`SOLID-005`).
    pub fn mint_mcp_token_with_scopes(
        &self,
        org_id: &str,
        user: &OrgUser,
        name: String,
        requested_scopes: Option<&[String]>,
        store: &AccountStore,
    ) -> (String, McpTokenRecord) {
        let (raw_token, rec) =
            self.build_mcp_token_with_scopes(org_id, user, name, requested_scopes);
        store.upsert_mcp_token(rec.clone());
        (raw_token, rec)
    }

    fn verify_client_data(
        &self,
        client_data_bytes: &[u8],
        expected_type: &str,
        expected_challenge: &str,
    ) -> Result<()> {
        #[derive(Deserialize)]
        struct ClientData {
            #[serde(rename = "type")]
            kind: String,
            challenge: String,
            origin: String,
            #[serde(rename = "crossOrigin", default)]
            cross_origin: Option<bool>,
        }
        let cd: ClientData = serde_json::from_slice(client_data_bytes)
            .map_err(|e| anyhow!("malformed clientDataJSON: {e}"))?;
        if cd.kind != expected_type {
            bail!("unexpected clientData type '{}' (expected '{}')", cd.kind, expected_type);
        }
        if cd.cross_origin == Some(true) {
            bail!("cross-origin WebAuthn ceremonies are forbidden");
        }
        if cd.challenge != expected_challenge {
            bail!("WebAuthn challenge mismatch");
        }
        // SOLID-012: Exact origin equality (never prefix match, which allows `https://solid.grexie.com.evil.tld`!)
        let exact_rp_origin = format!("https://{}", self.rp_id);
        let origin_ok = self.allowed_origins.iter().any(|o| o == &cd.origin)
            || cd.origin == exact_rp_origin;
        if !origin_ok {
            bail!("disallowed WebAuthn origin '{}'", cd.origin);
        }
        Ok(())
    }
}

pub fn sanitize_username(raw: &str) -> Result<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(32)
        .collect();
    if clean.len() < 2 {
        bail!("username must be at least 2 alphanumeric/dash/underscore characters");
    }
    Ok(clean)
}

fn verify_passkey_signature(
    alg: i32,
    pubkey_hex: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let pk_bytes = hex::decode(pubkey_hex)?;
    match alg {
        -7 => {
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&pk_bytes)
                .map_err(|e| anyhow!("invalid P-256 public key: {e}"))?;
            let sig = p256::ecdsa::DerSignature::try_from(signature)
                .map_err(|e| anyhow!("invalid ES256 DER signature: {e}"))?;
            vk.verify(message, &sig)
                .map_err(|_| anyhow!("ES256 passkey signature verification failed"))?;
            Ok(())
        }
        -8 => {
            let pk_arr: [u8; 32] = pk_bytes
                .try_into()
                .map_err(|_| anyhow!("invalid Ed25519 public key length"))?;
            let sig_arr: [u8; 64] = signature
                .try_into()
                .map_err(|_| anyhow!("invalid Ed25519 signature length"))?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_arr)
                .map_err(|e| anyhow!("invalid Ed25519 key: {e}"))?;
            let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
            vk.verify_strict(message, &sig)
                .map_err(|_| anyhow!("Ed25519 passkey signature verification failed"))?;
            Ok(())
        }
        other => bail!("unsupported COSE algorithm {other}"),
    }
}

fn parse_attested_credential_data(
    auth_data: &[u8],
    rp_id: &str,
) -> Result<(Vec<u8>, i32, Vec<u8>, u32)> {
    if auth_data.len() < 55 {
        bail!("authData too short for attested credential data");
    }
    let expected_rp_hash = Sha256::digest(rp_id.as_bytes());
    if auth_data[..32] != expected_rp_hash[..] {
        bail!("authData RP ID hash mismatch");
    }
    let flags = auth_data[32];
    if (flags & 0x01) == 0 {
        bail!("user presence (UP) flag missing in registration authData");
    }
    if (flags & 0x04) == 0 {
        bail!("user verification (UV) flag missing in registration authData");
    }
    if (flags & 0x40) == 0 {
        bail!("AT (attested credential data) flag missing");
    }
    let sign_count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_end = 55 + cred_len;
    if auth_data.len() <= cred_end {
        bail!("authData truncated inside credentialId");
    }
    let cred_id = auth_data[55..cred_end].to_vec();
    let (alg, pubkey) = parse_cose_public_key(&auth_data[cred_end..])?;
    Ok((cred_id, alg, pubkey, sign_count))
}

#[derive(Debug, Clone)]
enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    #[allow(dead_code)]
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Other,
}

fn decode_cbor(data: &[u8], pos: &mut usize) -> Result<Cbor> {
    let mut remaining_nodes = MAX_CBOR_TOTAL_NODES;
    decode_cbor_bounded(data, pos, 0, &mut remaining_nodes)
}

fn decode_cbor_bounded(
    data: &[u8],
    pos: &mut usize,
    depth: usize,
    remaining_nodes: &mut usize,
) -> Result<Cbor> {
    if depth > MAX_CBOR_DEPTH {
        bail!("CBOR nesting depth exceeds limit ({MAX_CBOR_DEPTH})");
    }
    if *remaining_nodes == 0 {
        bail!("CBOR node count exceeds limit ({MAX_CBOR_TOTAL_NODES})");
    }
    *remaining_nodes -= 1;

    if *pos >= data.len() {
        bail!("unexpected EOF in CBOR");
    }
    let head = data[*pos];
    *pos += 1;
    let major = head >> 5;
    let val = read_cbor_uint(data, pos, head & 0x1f)?;
    match major {
        0 => Ok(Cbor::Int(i64::try_from(val).map_err(|_| anyhow!("CBOR uint overflow"))?)),
        1 => {
            let signed = i64::try_from(val).map_err(|_| anyhow!("CBOR nint overflow"))?;
            Ok(Cbor::Int(
                (-1i64)
                    .checked_sub(signed)
                    .ok_or_else(|| anyhow!("CBOR nint underflow"))?,
            ))
        }
        2 => {
            let n = usize::try_from(val).map_err(|_| anyhow!("CBOR bstr length overflow"))?;
            let end = pos
                .checked_add(n)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| anyhow!("CBOR bstr truncated"))?;
            let out = data[*pos..end].to_vec();
            *pos = end;
            Ok(Cbor::Bytes(out))
        }
        3 => {
            let n = usize::try_from(val).map_err(|_| anyhow!("CBOR tstr length overflow"))?;
            let end = pos
                .checked_add(n)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| anyhow!("CBOR tstr truncated"))?;
            let out = std::str::from_utf8(&data[*pos..end])?.to_string();
            *pos = end;
            Ok(Cbor::Text(out))
        }
        4 => {
            let remaining_bytes = data.len().saturating_sub(*pos);
            let count = usize::try_from(val).map_err(|_| anyhow!("CBOR array length overflow"))?;
            if count > MAX_CBOR_CONTAINER_ITEMS || count > remaining_bytes {
                bail!("CBOR array length {count} exceeds bounds");
            }
            let mut items = Vec::with_capacity(count.min(MAX_CBOR_PREALLOC));
            for _ in 0..count {
                items.push(decode_cbor_bounded(data, pos, depth + 1, remaining_nodes)?);
            }
            Ok(Cbor::Array(items))
        }
        5 => {
            let remaining_bytes = data.len().saturating_sub(*pos);
            let count = usize::try_from(val).map_err(|_| anyhow!("CBOR map length overflow"))?;
            if count > MAX_CBOR_CONTAINER_ITEMS || count > remaining_bytes / 2 {
                bail!("CBOR map length {count} exceeds bounds");
            }
            let mut pairs = Vec::with_capacity(count.min(MAX_CBOR_PREALLOC));
            for _ in 0..count {
                let k = decode_cbor_bounded(data, pos, depth + 1, remaining_nodes)?;
                let v = decode_cbor_bounded(data, pos, depth + 1, remaining_nodes)?;
                pairs.push((k, v));
            }
            Ok(Cbor::Map(pairs))
        }
        6 => decode_cbor_bounded(data, pos, depth + 1, remaining_nodes),
        7 => Ok(Cbor::Other),
        _ => bail!("invalid CBOR major type"),
    }
}

fn read_cbor_uint(data: &[u8], pos: &mut usize, ai: u8) -> Result<u64> {
    match ai {
        0..=23 => Ok(ai as u64),
        24 => {
            let b = *data.get(*pos).ok_or_else(|| anyhow!("CBOR eof"))?;
            *pos += 1;
            Ok(b as u64)
        }
        25 => {
            if *pos + 2 > data.len() {
                bail!("CBOR eof");
            }
            let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos += 2;
            Ok(v)
        }
        26 => {
            if *pos + 4 > data.len() {
                bail!("CBOR eof");
            }
            let v = u32::from_be_bytes(data[*pos..*pos + 4].try_into()?) as u64;
            *pos += 4;
            Ok(v)
        }
        27 => {
            if *pos + 8 > data.len() {
                bail!("CBOR eof");
            }
            let v = u64::from_be_bytes(data[*pos..*pos + 8].try_into()?);
            *pos += 8;
            Ok(v)
        }
        _ => bail!("unsupported CBOR additional info {ai}"),
    }
}

fn extract_auth_data_from_attestation(att_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0;
    let Cbor::Map(pairs) = decode_cbor(att_bytes, &mut pos)? else {
        bail!("attestationObject is not a CBOR map");
    };
    for (k, v) in pairs {
        if let (Cbor::Text(key), Cbor::Bytes(b)) = (k, v) {
            if key == "authData" {
                return Ok(b);
            }
        }
    }
    bail!("attestationObject missing authData field")
}

fn parse_cose_public_key(cose_bytes: &[u8]) -> Result<(i32, Vec<u8>)> {
    let mut pos = 0;
    let Cbor::Map(pairs) = decode_cbor(cose_bytes, &mut pos)? else {
        bail!("COSE key is not a CBOR map");
    };
    let mut kty: Option<i64> = None;
    let mut alg: Option<i64> = None;
    let mut x: Option<Vec<u8>> = None;
    let mut y: Option<Vec<u8>> = None;
    for (k, v) in pairs {
        if let Cbor::Int(key) = k {
            match (key, v) {
                (1, Cbor::Int(n)) => kty = Some(n),
                (3, Cbor::Int(n)) => alg = Some(n),
                (-2, Cbor::Bytes(b)) => x = Some(b),
                (-3, Cbor::Bytes(b)) => y = Some(b),
                _ => {}
            }
        }
    }
    match (kty, alg) {
        (Some(2), Some(-7)) => {
            let xb = x.ok_or_else(|| anyhow!("COSE ES256 key missing x"))?;
            let yb = y.ok_or_else(|| anyhow!("COSE ES256 key missing y"))?;
            if xb.len() != 32 || yb.len() != 32 {
                bail!("COSE P-256 coordinates must be 32 bytes each");
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&xb);
            sec1.extend_from_slice(&yb);
            Ok((-7, sec1))
        }
        (Some(1), Some(-8)) => {
            let xb = x.ok_or_else(|| anyhow!("COSE Ed25519 key missing x"))?;
            if xb.len() != 32 {
                bail!("COSE Ed25519 public key must be 32 bytes");
            }
            Ok((-8, xb))
        }
        other => bail!("unsupported COSE key type/alg: {other:?}"),
    }
}

pub fn extract_cookie(header_val: &str, name: &str) -> Option<String> {
    for part in header_val.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;

    fn synth_attestation(rp_id: &str, cred_id: &[u8], sk: &ed25519_dalek::SigningKey) -> Vec<u8> {
        let pk_bytes = sk.verifying_key().to_bytes();
        let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        cose.extend_from_slice(&pk_bytes);

        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(0x45);
        auth_data.extend_from_slice(&1u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose);

        let mut att = vec![0xa1, 0x68];
        att.extend_from_slice(b"authData");
        att.push(0x58);
        att.push(auth_data.len() as u8);
        att.extend_from_slice(&auth_data);
        att
    }

    #[test]
    fn org_owner_invite_and_passkey_reset_roundtrip() {
        let auth = PasskeyAuth::new("solid.grexie.com", vec!["https://solid.grexie.com".into()]);
        let store = AccountStore::new();

        // 1. Owner registers new org + username "tim"
        let opts = auth
            .begin_register(
                RegisterOptionsReq {
                    org_name: Some("Grexie Labs".into()),
                    username: Some("tim".into()),
                    handle: None,
                    invite_token: None,
                },
                &store,
            )
            .unwrap();
        let ch = opts["challenge"].as_str().unwrap().to_string();
        let sk1 = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let att1 = synth_attestation("solid.grexie.com", b"cred-owner-1", &sk1);
        let cd1 = serde_json::json!({
            "type": "webauthn.create",
            "challenge": ch,
            "origin": "https://solid.grexie.com"
        })
        .to_string();
        let owner = auth
            .finish_register(
                RegisterVerifyReq {
                    challenge: ch,
                    id: B64U.encode(b"cred-owner-1"),
                    client_data_json: B64U.encode(cd1.as_bytes()),
                    attestation_object: B64U.encode(&att1),
                    label: Some("Owner Touch ID".into()),
                },
                &store,
            )
            .unwrap();
        assert_eq!(owner.user.role, OrgRole::Owner);
        assert_eq!(owner.user.username, "tim");

        // 2. Owner invites developer "alice" with a unique Passkey signup link
        let (alice, inv, url) = auth
            .invite_user(&owner.account.account_id, "alice", OrgRole::Developer, &store)
            .unwrap();
        assert!(url.contains(&inv.token));

        // 3. Alice completes Passkey signup using the invite link
        let opts2 = auth
            .begin_register(
                RegisterOptionsReq {
                    org_name: None,
                    username: None,
                    handle: None,
                    invite_token: Some(inv.token.clone()),
                },
                &store,
            )
            .unwrap();
        let ch2 = opts2["challenge"].as_str().unwrap().to_string();
        let sk2 = ed25519_dalek::SigningKey::from_bytes(&[77u8; 32]);
        let att2 = synth_attestation("solid.grexie.com", b"cred-alice-1", &sk2);
        let cd2 = serde_json::json!({
            "type": "webauthn.create",
            "challenge": ch2,
            "origin": "https://solid.grexie.com"
        })
        .to_string();
        let reg_alice = auth
            .finish_register(
                RegisterVerifyReq {
                    challenge: ch2,
                    id: B64U.encode(b"cred-alice-1"),
                    client_data_json: B64U.encode(cd2.as_bytes()),
                    attestation_object: B64U.encode(&att2),
                    label: None,
                },
                &store,
            )
            .unwrap();
        assert_eq!(reg_alice.user.user_id, alice.user_id);
        assert_eq!(reg_alice.user.role, OrgRole::Developer);

        // 4. Owner resets Alice's Passkey -> old credential & session revoked, fresh invite issued
        let (removed, _, _, reset_inv, _) = auth.reset_user_passkey(&alice, &store);
        assert_eq!(removed.len(), 1);
        assert!(store.resolve_session(&reg_alice.session_record.token_sha256).is_none());
        assert!(!reset_inv.consumed);

        // 5. Owner verifies normal cryptographic Passkey login
        let lopts = auth.begin_login();
        let lch = lopts["challenge"].as_str().unwrap().to_string();
        let lcd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": lch,
            "origin": "https://solid.grexie.com"
        })
        .to_string();
        let mut lad = Vec::new();
        lad.extend_from_slice(&Sha256::digest(b"solid.grexie.com"));
        lad.push(0x05);
        lad.extend_from_slice(&2u32.to_be_bytes());
        let mut msg = lad.clone();
        msg.extend_from_slice(&Sha256::digest(lcd.as_bytes()));
        let sig = sk1.sign(&msg);
        let ok = auth
            .finish_login(
                LoginVerifyReq {
                    challenge: lch,
                    id: B64U.encode(b"cred-owner-1"),
                    client_data_json: B64U.encode(lcd.as_bytes()),
                    authenticator_data: B64U.encode(&lad),
                    signature: B64U.encode(sig.to_bytes()),
                },
                &store,
            )
            .unwrap();
        assert_eq!(ok.user.user_id, owner.user.user_id);
    }

    #[test]
    fn passkey_hardening_cbor_bounds_duplicate_cred_exact_origin_and_uv_flag() {
        use ed25519_dalek::Signer as _;

        // 1. CBOR OOM attack: array header declaring u64::MAX elements MUST return Err immediately without allocating!
        let mut oom_arr = vec![0x9b]; // major 4 (array), ai=27 (8-byte uint)
        oom_arr.extend_from_slice(&u64::MAX.to_be_bytes());
        assert!(decode_cbor(&oom_arr, &mut 0).is_err());

        let mut oom_map = vec![0xbb]; // major 5 (map), ai=27 (8-byte uint)
        oom_map.extend_from_slice(&(1u64 << 32).to_be_bytes());
        assert!(decode_cbor(&oom_map, &mut 0).is_err());

        // 2. CBOR stack-overflow attack: 10,000 nested 1-element arrays MUST return Err cleanly!
        let deep_nested = vec![0x81u8; 10_000];
        assert!(decode_cbor(&deep_nested, &mut 0).is_err());

        let deep_tags = vec![0xc0u8; 10_000];
        assert!(decode_cbor(&deep_tags, &mut 0).is_err());

        let auth = PasskeyAuth::new("solid.grexie.com", vec!["https://solid.grexie.com".into()]);
        let store = AccountStore::new();

        // 3. Lookalike origin prefix attack (`https://solid.grexie.com.evil.tld`) MUST be rejected!
        let evil_cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": "ch1",
            "origin": "https://solid.grexie.com.evil.tld"
        })
        .to_string();
        assert!(auth
            .verify_client_data(evil_cd.as_bytes(), "webauthn.get", "ch1")
            .is_err());

        // 4. Register victim credential, then attempt duplicate credential_id overwrite -> rejected!
        let opts1 = auth
            .begin_register(
                RegisterOptionsReq {
                    org_name: Some("Victim".into()),
                    username: Some("victim".into()),
                    handle: None,
                    invite_token: None,
                },
                &store,
            )
            .unwrap();
        let ch1 = opts1["challenge"].as_str().unwrap().to_string();
        let sk = ed25519_dalek::SigningKey::from_bytes(&[99u8; 32]);
        let att = synth_attestation("solid.grexie.com", b"shared-cred-id", &sk);
        let cd1 = serde_json::json!({
            "type": "webauthn.create",
            "challenge": ch1,
            "origin": "https://solid.grexie.com"
        })
        .to_string();
        let victim = auth
            .finish_register(
                RegisterVerifyReq {
                    challenge: ch1,
                    id: B64U.encode(b"shared-cred-id"),
                    client_data_json: B64U.encode(cd1.as_bytes()),
                    attestation_object: B64U.encode(&att),
                    label: None,
                },
                &store,
            )
            .unwrap();

        let opts2 = auth
            .begin_register(
                RegisterOptionsReq {
                    org_name: Some("Attacker".into()),
                    username: Some("attacker".into()),
                    handle: None,
                    invite_token: None,
                },
                &store,
            )
            .unwrap();
        let ch2 = opts2["challenge"].as_str().unwrap().to_string();
        let cd2 = serde_json::json!({
            "type": "webauthn.create",
            "challenge": ch2,
            "origin": "https://solid.grexie.com"
        })
        .to_string();
        let dup_err = auth
            .finish_register(
                RegisterVerifyReq {
                    challenge: ch2,
                    id: B64U.encode(b"shared-cred-id"),
                    client_data_json: B64U.encode(cd2.as_bytes()),
                    attestation_object: B64U.encode(&att),
                    label: None,
                },
                &store,
            )
            .unwrap_err();
        assert!(dup_err.to_string().contains("already registered"));
        assert_eq!(
            store.get_credential(&B64U.encode(b"shared-cred-id")).unwrap().user_id,
            victim.user.user_id
        );

        // 5. Login & step-up assertion with UP=1 but UV=0 (flags = 0x01) MUST be rejected!
        let lopts = auth.begin_login();
        let lch = lopts["challenge"].as_str().unwrap().to_string();
        let lcd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": lch,
            "origin": "https://solid.grexie.com"
        })
        .to_string();
        let mut lad = Vec::new();
        lad.extend_from_slice(&Sha256::digest(b"solid.grexie.com"));
        lad.push(0x01); // UP only, NO UV (0x04)!
        lad.extend_from_slice(&5u32.to_be_bytes());
        let mut msg = lad.clone();
        msg.extend_from_slice(&Sha256::digest(lcd.as_bytes()));
        let sig = sk.sign(&msg);
        let login_req = LoginVerifyReq {
            challenge: lch,
            id: B64U.encode(b"shared-cred-id"),
            client_data_json: B64U.encode(lcd.as_bytes()),
            authenticator_data: B64U.encode(&lad),
            signature: B64U.encode(sig.to_bytes()),
        };
        assert!(auth
            .verify_step_up_assertion(
                &login_req,
                &victim.account.account_id,
                &victim.user.user_id,
                &store
            )
            .is_err());
        assert!(auth.finish_login(login_req, &store).is_err());

        // 6. crossOrigin == true MUST be rejected (`SOLID-011`).
        let cross_cd = serde_json::json!({
            "type": "webauthn.get",
            "challenge": "ch1",
            "origin": "https://solid.grexie.com",
            "crossOrigin": true
        })
        .to_string();
        assert!(auth
            .verify_client_data(cross_cd.as_bytes(), "webauthn.get", "ch1")
            .is_err());

        // 7. sign_count rollback/zeroing when cred.sign_count > 0 MUST be rejected (`SOLID-011`).
        let cred_id = B64U.encode(b"shared-cred-id");
        let mut updated_cred = store.get_credential(&cred_id).unwrap();
        updated_cred.sign_count = 10;
        store.upsert_credential(updated_cred);
        let lopts2 = auth.begin_login();
        let lch2 = lopts2["challenge"].as_str().unwrap().to_string();
        let lcd2 = serde_json::json!({
            "type": "webauthn.get",
            "challenge": lch2,
            "origin": "https://solid.grexie.com"
        })
        .to_string();
        let mut lad_zero = Vec::new();
        lad_zero.extend_from_slice(&Sha256::digest(b"solid.grexie.com"));
        lad_zero.push(0x05); // UP | UV
        lad_zero.extend_from_slice(&0u32.to_be_bytes());
        let mut msg2 = lad_zero.clone();
        msg2.extend_from_slice(&Sha256::digest(lcd2.as_bytes()));
        let sig2 = sk.sign(&msg2);
        assert!(auth
            .finish_login(
                LoginVerifyReq {
                    challenge: lch2,
                    id: cred_id,
                    client_data_json: B64U.encode(lcd2.as_bytes()),
                    authenticator_data: B64U.encode(&lad_zero),
                    signature: B64U.encode(sig2.to_bytes()),
                },
                &store,
            )
            .is_err());
    }
}
