//! Application-level AES-256-GCM envelope encryption & zeroization for tenant secrets
//! stored in control-plane DynamoDB records (`SOLIDHOSTED-003`).
//!
//! - Encrypts write-only tenant & org secret env vars (`EnvVarEntry.secret == true`) and
//!   BYO S3 `S3MountConfig.secret_access_key` with random 96-bit nonces and tenant/field-bound AAD.
//! - Key material is held in a `ZeroizeOnDrop` buffer and derived via domain-separated SHA-256
//!   (or loaded directly from a 64-hex-char 256-bit `SOLID_SECRETS_ENCRYPTION_KEY`).
//! - Ciphertext format: `"enc:v1:<24-hex-nonce>:<hex-ciphertext+tag>"`.
//! - Legacy unencrypted records without the `"enc:v1:"` prefix remain readable for zero-downtime
//!   rolling migration and are transparently encrypted on next write.

use crate::{AccountRecord, HealthWebhookConfig, StackRecord, TenantRecord};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const ENCRYPTED_SECRET_PREFIX: &str = "enc:v1:";
const KEK_DOMAIN_SEP: &[u8] = b"solid-hosted:secrets-kek:v1:";
const AAD_DOMAIN_PREFIX: &str = "solid-hosted:v1:";

/// Explicit dev opt-in allowing control-plane persistence without `SOLID_SECRETS_ENCRYPTION_KEY`.
/// Production MUST NEVER set this variable (`Grok SOLID-001`).
pub fn allow_unsealed_secrets_dev() -> bool {
    std::env::var("SOLID_ALLOW_UNSEALED_SECRETS_DEV").ok().as_deref() == Some("1")
}

/// Returns `true` if `raw` is empty, shorter than `min_len`, or matches a known sentinel /
/// development placeholder such as `"UNSET"`, `"dev-*"`, or `"change-me-*"` (`CLOUD-009`).
/// Shared across `solid-daemon`, `solid-bastion`, and `solid-vnet`.
pub fn is_weak_or_placeholder_secret(raw: &str, min_len: usize) -> bool {
    let tok = raw.trim();
    tok.len() < min_len
        || tok.eq_ignore_ascii_case("UNSET")
        || tok.eq_ignore_ascii_case("dev-admin-token")
        || tok.eq_ignore_ascii_case("change-me-admin-token")
        || tok.eq_ignore_ascii_case("change-me-bastion-egress-secret")
        || tok.eq_ignore_ascii_case("dev-egress-shared-secret")
        || tok.eq_ignore_ascii_case("dev-vnet-shared-secret")
        || tok.eq_ignore_ascii_case("dev-cwasm-hmac-secret")
        || tok.eq_ignore_ascii_case("changeme")
        || tok.eq_ignore_ascii_case("change-me")
        || tok.eq_ignore_ascii_case("placeholder")
        || tok.eq_ignore_ascii_case("secret")
        || tok.eq_ignore_ascii_case("default")
}

/// Typed representation distinguishing plaintext secrets from AES-256-GCM sealed envelopes
/// without relying on magic string prefixes (`SOLID-011`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretValue {
    Plaintext(String),
    Sealed(String),
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        match self {
            Self::Plaintext(s) | Self::Sealed(s) => s.zeroize(),
        }
    }
}

impl SecretValue {
    /// Reconstructs a typed `SecretValue` from a stored field + optional explicit seal flag.
    /// Legacy records lacking the explicit `sealed` boolean fall back to prefix detection once.
    pub fn from_stored(value: impl Into<String>, sealed_flag: Option<bool>) -> Self {
        let s = value.into();
        let is_sealed = match sealed_flag {
            Some(flag) => flag,
            None => s.starts_with(ENCRYPTED_SECRET_PREFIX),
        };
        if is_sealed {
            Self::Sealed(s)
        } else {
            Self::Plaintext(s)
        }
    }

    pub fn is_sealed(&self) -> bool {
        matches!(self, Self::Sealed(_))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Plaintext(s) | Self::Sealed(s) => s.as_str(),
        }
    }
}

#[derive(Debug, Error)]
pub enum SecretsCipherError {
    #[error("malformed encrypted secret envelope")]
    MalformedEnvelope,
    #[error("encrypted secret authentication failed (wrong key, tampered ciphertext, or mismatched tenant/field AAD)")]
    AuthenticationFailed,
    #[error("random nonce generation failed")]
    RngFailed,
    #[error("decrypted secret is not valid UTF-8")]
    InvalidUtf8,
}

/// Application-level AES-256-GCM cipher for sealing tenant & org secrets before DynamoDB persistence.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretsCipher {
    key: [u8; 32],
}

impl SecretsCipher {
    /// Creates a cipher directly from a 32-byte key.
    pub fn from_raw_key(key: [u8; 32]) -> Self {
        Self { key }
    }

    /// Parses a key from a 64-char hex string or derives a 256-bit key via domain-separated SHA-256.
    pub fn from_key_material(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("UNSET") {
            return None;
        }
        if trimmed.len() == 64 {
            if let Ok(bytes) = hex::decode(trimmed) {
                if bytes.len() == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&bytes);
                    return Some(Self { key });
                }
            }
        }
        let mut h = Sha256::new();
        h.update(KEK_DOMAIN_SEP);
        h.update(trimmed.as_bytes());
        let mut key = [0u8; 32];
        key.copy_from_slice(&h.finalize());
        Some(Self { key })
    }

    /// Loads the sealing cipher from `SOLID_SECRETS_ENCRYPTION_KEY`, if configured.
    pub fn from_env() -> Option<Self> {
        let raw = std::env::var("SOLID_SECRETS_ENCRYPTION_KEY").ok()?;
        Self::from_key_material(&raw)
    }

    /// Encrypts `plaintext` with a fresh random 96-bit nonce and `aad_context`-bound AAD.
    /// Never inspects payload prefixes; use `seal_secret` / `SecretValue` for idempotency (`SOLID-011`).
    pub fn seal(&self, aad_context: &str, plaintext: &str) -> Result<String, SecretsCipherError> {
        let mut nonce_bytes = [0u8; 12];
        getrandom::getrandom(&mut nonce_bytes).map_err(|_| SecretsCipherError::RngFailed)?;
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|_| SecretsCipherError::AuthenticationFailed)?;
        let aad = format!("{AAD_DOMAIN_PREFIX}{aad_context}");
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| SecretsCipherError::AuthenticationFailed)?;
        Ok(format!(
            "{ENCRYPTED_SECRET_PREFIX}{}:{}",
            hex::encode(nonce_bytes),
            hex::encode(ct)
        ))
    }

    /// Decrypts a sealed `"enc:v1:"` secret and verifies its GCM tag + `aad_context`.
    /// Legacy plaintext values without `"enc:v1:"` pass through unchanged for zero-downtime migration.
    pub fn unseal(&self, aad_context: &str, stored: &str) -> Result<String, SecretsCipherError> {
        let Some(rest) = stored.strip_prefix(ENCRYPTED_SECRET_PREFIX) else {
            return Ok(stored.to_string());
        };
        let (nonce_hex, ct_hex) = rest
            .split_once(':')
            .ok_or(SecretsCipherError::MalformedEnvelope)?;
        let nonce_bytes =
            hex::decode(nonce_hex).map_err(|_| SecretsCipherError::MalformedEnvelope)?;
        if nonce_bytes.len() != 12 {
            return Err(SecretsCipherError::MalformedEnvelope);
        }
        let ct = hex::decode(ct_hex).map_err(|_| SecretsCipherError::MalformedEnvelope)?;
        let cipher = Aes256Gcm::new_from_slice(&self.key)
            .map_err(|_| SecretsCipherError::AuthenticationFailed)?;
        let aad = format!("{AAD_DOMAIN_PREFIX}{aad_context}");
        #[allow(deprecated)]
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut pt = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| SecretsCipherError::AuthenticationFailed)?;
        let out = String::from_utf8(pt.clone()).map_err(|_| SecretsCipherError::InvalidUtf8);
        pt.zeroize();
        out
    }

    /// Seals a typed `SecretValue` iff it is currently `Plaintext`.
    pub fn seal_secret(
        &self,
        aad_context: &str,
        value: &SecretValue,
    ) -> Result<String, SecretsCipherError> {
        match value {
            SecretValue::Sealed(ct) => Ok(ct.clone()),
            SecretValue::Plaintext(pt) => self.seal(aad_context, pt),
        }
    }

    /// Unseals a typed `SecretValue` iff it is currently `Sealed`.
    pub fn unseal_secret(
        &self,
        aad_context: &str,
        value: &SecretValue,
    ) -> Result<String, SecretsCipherError> {
        match value {
            SecretValue::Plaintext(pt) => Ok(pt.clone()),
            SecretValue::Sealed(ct) => self.unseal(aad_context, ct),
        }
    }

    /// Returns a clone of `rec` with all secret env vars and BYO S3 `secret_access_key`s sealed.
    pub fn seal_tenant_record(&self, rec: &TenantRecord) -> Result<TenantRecord, SecretsCipherError> {
        let mut out = rec.clone();
        for (k, entry) in out.env_vars.iter_mut() {
            if entry.secret {
                let ctx = format!("tenant:{}:env:{k}", out.tenant_id);
                let sv = SecretValue::from_stored(entry.value.clone(), entry.value_sealed);
                entry.value = self.seal_secret(&ctx, &sv)?;
                entry.value_sealed = Some(true);
            }
        }
        for m in out.storage_mounts.iter_mut() {
            if !m.secret_access_key.is_empty() {
                let ctx = format!("tenant:{}:s3:{}", out.tenant_id, m.mount_path);
                let sv = SecretValue::from_stored(
                    m.secret_access_key.clone(),
                    m.secret_access_key_sealed,
                );
                m.secret_access_key = self.seal_secret(&ctx, &sv)?;
                m.secret_access_key_sealed = Some(true);
            }
        }
        if let Some(ref mut wh) = out.health_webhook {
            self.seal_health_webhook(&format!("tenant:{}:health_webhook", out.tenant_id), wh)?;
        }
        let tenant_wh_ctx = format!("tenant:{}:health_webhook", out.tenant_id);
        for wh in out.health_webhooks.iter_mut() {
            self.seal_health_webhook(&tenant_wh_ctx, wh)?;
        }
        Ok(out)
    }

    /// Unseals all secret env vars, BYO S3 `secret_access_key`s, and health webhook headers/secret on a loaded `TenantRecord`.
    pub fn unseal_tenant_record(
        &self,
        rec: &TenantRecord,
    ) -> Result<TenantRecord, SecretsCipherError> {
        let mut out = rec.clone();
        for (k, entry) in out.env_vars.iter_mut() {
            if entry.secret {
                let ctx = format!("tenant:{}:env:{k}", out.tenant_id);
                let sv = SecretValue::from_stored(entry.value.clone(), entry.value_sealed);
                entry.value = self.unseal_secret(&ctx, &sv)?;
                entry.value_sealed = Some(false);
            }
        }
        for m in out.storage_mounts.iter_mut() {
            if !m.secret_access_key.is_empty() {
                let ctx = format!("tenant:{}:s3:{}", out.tenant_id, m.mount_path);
                let sv = SecretValue::from_stored(
                    m.secret_access_key.clone(),
                    m.secret_access_key_sealed,
                );
                m.secret_access_key = self.unseal_secret(&ctx, &sv)?;
                m.secret_access_key_sealed = Some(false);
            }
        }
        if let Some(ref mut wh) = out.health_webhook {
            self.unseal_health_webhook(&format!("tenant:{}:health_webhook", out.tenant_id), wh)?;
        }
        let tenant_wh_ctx = format!("tenant:{}:health_webhook", out.tenant_id);
        for wh in out.health_webhooks.iter_mut() {
            self.unseal_health_webhook(&tenant_wh_ctx, wh)?;
        }
        Ok(out)
    }

    fn seal_health_webhook(
        &self,
        prefix: &str,
        wh: &mut HealthWebhookConfig,
    ) -> Result<(), SecretsCipherError> {
        for (k, hdr) in wh.headers.iter_mut() {
            if !hdr.value.is_empty() {
                let ctx = format!("{prefix}:hdr:{}", k.to_ascii_lowercase());
                let sv = SecretValue::from_stored(hdr.value.clone(), hdr.value_sealed);
                hdr.value = self.seal_secret(&ctx, &sv)?;
                hdr.value_sealed = Some(true);
            }
        }
        if let Some(sec) = wh.secret.as_ref().filter(|s| !s.is_empty()) {
            let ctx = format!("{prefix}:secret");
            let sv = SecretValue::from_stored(sec.clone(), wh.secret_sealed);
            wh.secret = Some(self.seal_secret(&ctx, &sv)?);
            wh.secret_sealed = Some(true);
        }
        Ok(())
    }

    fn unseal_health_webhook(
        &self,
        prefix: &str,
        wh: &mut HealthWebhookConfig,
    ) -> Result<(), SecretsCipherError> {
        for (k, hdr) in wh.headers.iter_mut() {
            if !hdr.value.is_empty() {
                let ctx = format!("{prefix}:hdr:{}", k.to_ascii_lowercase());
                let sv = SecretValue::from_stored(hdr.value.clone(), hdr.value_sealed);
                hdr.value = self.unseal_secret(&ctx, &sv)?;
                hdr.value_sealed = Some(false);
            }
        }
        if let Some(sec) = wh.secret.as_ref().filter(|s| !s.is_empty()) {
            let ctx = format!("{prefix}:secret");
            let sv = SecretValue::from_stored(sec.clone(), wh.secret_sealed);
            wh.secret = Some(self.unseal_secret(&ctx, &sv)?);
            wh.secret_sealed = Some(false);
        }
        Ok(())
    }

    /// Seals sensitive health webhook headers/secret on a `StackRecord`.
    pub fn seal_stack_record(&self, stack: &StackRecord) -> Result<StackRecord, SecretsCipherError> {
        let mut out = stack.clone();
        if let Some(ref mut wh) = out.health_webhook {
            self.seal_health_webhook(&format!("stack:{}:health_webhook", out.stack_id), wh)?;
        }
        let stack_wh_ctx = format!("stack:{}:health_webhook", out.stack_id);
        for wh in out.health_webhooks.iter_mut() {
            self.seal_health_webhook(&stack_wh_ctx, wh)?;
        }
        Ok(out)
    }

    /// Unseals sensitive health webhook headers/secret on a loaded `StackRecord`.
    pub fn unseal_stack_record(
        &self,
        stack: &StackRecord,
    ) -> Result<StackRecord, SecretsCipherError> {
        let mut out = stack.clone();
        if let Some(ref mut wh) = out.health_webhook {
            self.unseal_health_webhook(&format!("stack:{}:health_webhook", out.stack_id), wh)?;
        }
        let stack_wh_ctx = format!("stack:{}:health_webhook", out.stack_id);
        for wh in out.health_webhooks.iter_mut() {
            self.unseal_health_webhook(&stack_wh_ctx, wh)?;
        }
        Ok(out)
    }

    /// Returns a clone of `acc` with all secret `env_vars` and org `health_webhook` secrets sealed.
    pub fn seal_account_record(
        &self,
        acc: &AccountRecord,
    ) -> Result<AccountRecord, SecretsCipherError> {
        let mut out = acc.clone();
        for (k, entry) in out.env_vars.iter_mut() {
            if entry.secret {
                let ctx = format!("org:{}:env:{k}", out.account_id);
                let sv = SecretValue::from_stored(entry.value.clone(), entry.value_sealed);
                entry.value = self.seal_secret(&ctx, &sv)?;
                entry.value_sealed = Some(true);
            }
        }
        if let Some(ref mut wh) = out.health_webhook {
            self.seal_health_webhook(&format!("org:{}:health_webhook", out.account_id), wh)?;
        }
        let org_wh_ctx = format!("org:{}:health_webhook", out.account_id);
        for wh in out.health_webhooks.iter_mut() {
            self.seal_health_webhook(&org_wh_ctx, wh)?;
        }
        Ok(out)
    }

    /// Unseals all secret `env_vars` and org `health_webhook` secrets on a loaded `AccountRecord`.
    pub fn unseal_account_record(
        &self,
        acc: &AccountRecord,
    ) -> Result<AccountRecord, SecretsCipherError> {
        let mut out = acc.clone();
        for (k, entry) in out.env_vars.iter_mut() {
            if entry.secret {
                let ctx = format!("org:{}:env:{k}", out.account_id);
                let sv = SecretValue::from_stored(entry.value.clone(), entry.value_sealed);
                entry.value = self.unseal_secret(&ctx, &sv)?;
                entry.value_sealed = Some(false);
            }
        }
        if let Some(ref mut wh) = out.health_webhook {
            self.unseal_health_webhook(&format!("org:{}:health_webhook", out.account_id), wh)?;
        }
        let org_wh_ctx = format!("org:{}:health_webhook", out.account_id);
        for wh in out.health_webhooks.iter_mut() {
            self.unseal_health_webhook(&org_wh_ctx, wh)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EnvVarEntry, S3MountConfig};

    #[test]
    fn solidhosted_003_envelope_encryption_binds_tenant_aad_and_supports_legacy_plaintext() {
        let cipher = SecretsCipher::from_key_material(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();

        let mut rec = TenantRecord {
            tenant_id: "app_alpha".to_string(),
            ..Default::default()
        };
        rec.env_vars.insert(
            "PUBLIC_URL".to_string(),
            EnvVarEntry {
                value: "https://example.com".to_string(),
                secret: false,
                value_sealed: Some(false),
            },
        );
        rec.env_vars.insert(
            "DB_PASSWORD".to_string(),
            EnvVarEntry {
                value: "super-secret-value-42".to_string(),
                secret: true,
                value_sealed: Some(false),
            },
        );
        rec.env_vars.insert(
            "PREFIX_COLLISION_SECRET".to_string(),
            EnvVarEntry {
                value: "enc:v1:user-literal-secret".to_string(),
                secret: true,
                value_sealed: Some(false),
            },
        );
        rec.storage_mounts.push(S3MountConfig {
            mount_path: "/data".to_string(),
            bucket: "my-bucket".to_string(),
            prefix: String::new(),
            endpoint_url: None,
            region: "eu-west-1".to_string(),
            access_key_id: "AKIAEXAMPLE".to_string(),
            secret_access_key: "byo-s3-secret-key-99".to_string(),
            secret_access_key_sealed: Some(false),
            force_path_style: false,
            readonly: false,
        });

        let sealed = cipher.seal_tenant_record(&rec).unwrap();
        assert_eq!(sealed.env_vars["PUBLIC_URL"].value, "https://example.com");
        assert!(sealed.env_vars["DB_PASSWORD"]
            .value
            .starts_with(ENCRYPTED_SECRET_PREFIX));
        assert_eq!(sealed.env_vars["DB_PASSWORD"].value_sealed, Some(true));
        assert!(!sealed.env_vars["DB_PASSWORD"]
            .value
            .contains("super-secret-value-42"));
        assert_ne!(
            sealed.env_vars["PREFIX_COLLISION_SECRET"].value,
            "enc:v1:user-literal-secret"
        );
        assert!(sealed.storage_mounts[0]
            .secret_access_key
            .starts_with(ENCRYPTED_SECRET_PREFIX));
        assert_eq!(
            sealed.storage_mounts[0].secret_access_key_sealed,
            Some(true)
        );
        assert!(!sealed.storage_mounts[0]
            .secret_access_key
            .contains("byo-s3-secret-key-99"));

        // Round-trip unseal restores exact plaintext, including secrets beginning with `enc:v1:`.
        let unsealed = cipher.unseal_tenant_record(&sealed).unwrap();
        assert_eq!(unsealed.env_vars["DB_PASSWORD"].value, "super-secret-value-42");
        assert_eq!(
            unsealed.env_vars["PREFIX_COLLISION_SECRET"].value,
            "enc:v1:user-literal-secret"
        );
        assert_eq!(
            unsealed.storage_mounts[0].secret_access_key,
            "byo-s3-secret-key-99"
        );

        // Sealing again when already sealed is a no-op via SecretValue::Sealed (`SOLID-011`).
        let resealed = cipher.seal_tenant_record(&sealed).unwrap();
        assert_eq!(
            resealed.env_vars["PREFIX_COLLISION_SECRET"].value,
            sealed.env_vars["PREFIX_COLLISION_SECRET"].value
        );

        // Cross-tenant ciphertext swap MUST fail AAD authentication!
        let mut swapped = sealed.clone();
        swapped.tenant_id = "app_beta".to_string();
        assert!(cipher.unseal_tenant_record(&swapped).is_err());

        // Wrong key MUST fail closed.
        let wrong_cipher = SecretsCipher::from_key_material("different-master-key").unwrap();
        assert!(wrong_cipher.unseal_tenant_record(&sealed).is_err());

        // Legacy plaintext rows without explicit `value_sealed` remain readable (`Some(None)`).
        let mut legacy = rec.clone();
        legacy.env_vars.remove("PREFIX_COLLISION_SECRET");
        let legacy_unsealed = cipher.unseal_tenant_record(&legacy).unwrap();
        assert_eq!(
            legacy_unsealed.env_vars["DB_PASSWORD"].value,
            "super-secret-value-42"
        );
    }
}
