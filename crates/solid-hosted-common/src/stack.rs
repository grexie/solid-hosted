//! Multi-service Stack models (`StackRecord`, `StackServiceRecord`, `StackVolumeMount`,
//! `StackRegistry`) shared across `solid-daemon`, `solid-vnet`, `solid-hosted-dynamodb`,
//! and `solid-storage`.

use serde::{Deserialize, Serialize};
use solid_pkg::StackVnetTopology;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

/// Default S3 folder prefix root for stack volumes:
/// `solid-hosted-stack-volumes/<username>/<stack-id>/<volume-name>`
pub const STACK_VOLUMES_PREFIX_ROOT: &str = "solid-hosted-stack-volumes";

/// Computes the canonical S3 key prefix for a stack volume:
/// `solid-hosted-stack-volumes/<username>/<stack-id>/<volume-name>`
pub fn stack_volume_s3_prefix(username: &str, stack_id: &str, volume_name: &str) -> String {
    let clean_user: String = username
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let user_seg = if clean_user.is_empty() {
        "org".to_string()
    } else {
        clean_user
    };
    format!(
        "{STACK_VOLUMES_PREFIX_ROOT}/{user_seg}/{}/{}",
        stack_id.trim(),
        volume_name.trim()
    )
}

/// Mounted S3-backed stack volume attached to a service's `MountTable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackVolumeMount {
    /// Declared volume name from `solid-stack.yml` top-level `volumes:`.
    pub volume_name: String,
    /// Full S3 key prefix (`solid-hosted-stack-volumes/<username>/<stack-id>/<volume-name>`).
    pub s3_prefix: String,
    /// Absolute VFS target mount path inside the guest (e.g. `"/data"`).
    pub mount_path: String,
    /// Read-only flag (`:ro` in `solid-stack.yml`).
    #[serde(default)]
    pub readonly: bool,
}

/// Deployed service entry belonging to a stack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackServiceRecord {
    /// Service key in `solid-stack.yml`.
    pub service_name: String,
    /// Underlying `TenantRecord.tenant_id` serving this service.
    pub tenant_id: String,
    /// Effective virtual network hostname (`hostname` field or `service_name`).
    pub hostname: String,
    /// Ordered virtual networks attached to this service (first = least precedence).
    pub networks: Vec<String>,
    /// Public `<3-words>.grexie.dev` hostname assigned if connected to `default` network.
    pub public_hostname: Option<String>,
    /// Public ingress port (`Some(80)` when exposed publicly; routes to TLS bind on 443).
    #[serde(default)]
    pub public_port: Option<u16>,
    /// Whether public port 80 routes to a TLS bind (`https://<public_hostname>`).
    #[serde(default)]
    pub tls_routed: bool,
    /// Mounted S3 stack volumes for this service.
    #[serde(default)]
    pub volumes: Vec<StackVolumeMount>,
    /// Active release SHA-256 deployed for this service.
    pub release_sha256: Option<String>,
    /// Whether external egress tunnel is enabled.
    #[serde(default)]
    pub allow_egress_tunnel: bool,
}

/// Persisted multi-service Stack record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackRecord {
    pub stack_id: String,
    pub name: String,
    pub org_id: String,
    /// Username of the deployer / owner used for S3 volume folder pathing.
    pub owner_username: String,
    /// Declared virtual networks in precedence order (first = least precedence).
    pub networks: Vec<String>,
    /// Subset of networks that expose services publicly (e.g. `["default"]`).
    pub public_networks: Vec<String>,
    /// Declared top-level volume names.
    pub volumes: Vec<String>,
    /// Services belonging to this stack (`service_name -> StackServiceRecord`).
    pub services: BTreeMap<String, StackServiceRecord>,
    /// Compiled virtual network routing topology.
    pub topology: StackVnetTopology,
    pub version: u64,
    pub created_at_epoch_s: u64,
    pub updated_at_epoch_s: u64,
    /// Legacy single HTTPS webhook for this stack (merged automatically with `health_webhooks`).
    #[serde(default)]
    pub health_webhook: Option<crate::HealthWebhookConfig>,
    /// Multi-provider HTTPS webhooks receiving one aggregated event for the entire stack on new
    /// stack activations and post-deployment live health transitions.
    #[serde(default)]
    pub health_webhooks: Vec<crate::HealthWebhookConfig>,
}

impl StackRecord {
    /// Returns all configured stack webhooks (merging any legacy single `health_webhook`).
    pub fn all_health_webhooks(&self) -> Vec<crate::HealthWebhookConfig> {
        crate::merge_health_webhooks(&self.health_webhook, &self.health_webhooks)
    }

    /// Returns redacted public views of all configured stack webhooks.
    pub fn health_webhook_views(&self) -> Vec<crate::HealthWebhookPublicView> {
        self.all_health_webhooks()
            .iter()
            .map(crate::HealthWebhookConfig::public_view)
            .collect()
    }

    /// Adds or updates a provider webhook on this stack.
    pub fn upsert_health_webhook(
        &mut self,
        cfg: crate::HealthWebhookConfig,
    ) -> Result<crate::HealthWebhookConfig, String> {
        crate::upsert_health_webhook_in_list(
            &mut self.health_webhook,
            &mut self.health_webhooks,
            cfg,
        )
    }

    /// Removes one matching webhook (by `webhook_id`, `url`, or `name`) or clears all when `None`.
    pub fn remove_health_webhook(
        &mut self,
        selector: Option<&str>,
    ) -> Vec<crate::HealthWebhookConfig> {
        crate::remove_health_webhook_from_list(
            &mut self.health_webhook,
            &mut self.health_webhooks,
            selector,
        )
    }
    /// Resolves a virtual network hostname from `source_service` to the target service's
    /// `(service_name, tenant_id)` honoring network isolation & precedence (first = least precedence).
    pub fn resolve_vnet_tenant(
        &self,
        source_service: &str,
        target_host: &str,
    ) -> Option<(String, String)> {
        let target_svc = self.topology.resolve_target(source_service, target_host)?;
        let svc_rec = self.services.get(&target_svc)?;
        Some((target_svc, svc_rec.tenant_id.clone()))
    }
}

/// Thread-safe registry of deployed stacks.
#[derive(Clone, Default)]
pub struct StackRegistry {
    stacks: Arc<RwLock<HashMap<String, StackRecord>>>,
}

impl StackRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_stack(&self, rec: StackRecord) {
        self.stacks
            .write()
            .unwrap()
            .insert(rec.stack_id.clone(), rec);
    }

    /// Atomically replaces the in-memory stack set with the live control-plane list so
    /// stacks deleted on other replicas are promptly pruned (`SOLID-013`).
    pub fn reconcile_stacks(&self, live: Vec<StackRecord>) {
        let mut map = self.stacks.write().unwrap();
        map.clear();
        for rec in live {
            map.insert(rec.stack_id.clone(), rec);
        }
    }

    pub fn get_stack(&self, stack_id: &str) -> Option<StackRecord> {
        self.stacks.read().unwrap().get(stack_id).cloned()
    }

    pub fn remove_stack(&self, stack_id: &str) -> Option<StackRecord> {
        self.stacks.write().unwrap().remove(stack_id)
    }

    pub fn find_by_org_and_name(&self, org_id: &str, name: &str) -> Option<StackRecord> {
        let lower = name.trim().to_ascii_lowercase();
        self.stacks
            .read()
            .unwrap()
            .values()
            .find(|s| s.org_id == org_id && s.name.to_ascii_lowercase() == lower)
            .cloned()
    }

    pub fn list_for_org(&self, org_id: &str) -> Vec<StackRecord> {
        let mut out: Vec<_> = self
            .stacks
            .read()
            .unwrap()
            .values()
            .filter(|s| s.org_id == org_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn list_all(&self) -> Vec<StackRecord> {
        self.stacks.read().unwrap().values().cloned().collect()
    }
}
