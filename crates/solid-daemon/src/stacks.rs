//! Atomic multi-service stack deployments (`solid-stack.yml` / `solid-stack.yaml`) with
//! two-phase staging, full snapshot rollback on any failure, S3 stack volume provisioning
//! (`solid-hosted-stack-volumes/<username>/<stack-id>/<volume-name>`), random 3-word
//! `grexie.dev` public hostnames, and central `solid-vnet` synchronization.

use crate::passkey::PasskeyAuth;
use crate::{
    extract_release_parts, is_cwasm_filename, CachedRelease, ReleaseManifest, ReleaseMountSpec,
    SolidDaemon,
};
use anyhow::{bail, Result};
use base64::Engine as _;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use solid_hosted_common::{
    generate_unique_public_hostname, is_reserved_platform_hostname, render_env_views,
    stack_volume_s3_prefix, AccountRecord, AuthContext, DcvValidationMethod, EnvVarEntry,
    StackRecord, StackServiceRecord, StackVolumeMount, SubscriptionTier, TenantRecord,
};
use solid_hosted_s3::{release_dir_prefix, release_object_key, validate_release_rel_path, MAX_RELEASE_VFS_FILES};
use solid_pkg::{parse_bind_spec, sanitize_slug, SolidStackManifest};
use solid_vnet::{notify_central_vnet, VnetSyncNotification};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

/// Per-service artifact source for inline/URL stack deployment.
#[derive(Debug, Clone, Deserialize)]
pub struct ServiceArtifactInput {
    #[serde(default)]
    pub solid_base64: Option<String>,
    #[serde(default)]
    pub solid_url: Option<String>,
}

/// Request payload for `POST /api/stacks/deploy` and `POST /api/stacks/deploy/prepare`.
#[derive(Debug, Clone, Deserialize)]
pub struct StackDeployRequest {
    /// Raw `solid-stack.yml` / `solid-stack.yaml` content.
    pub stack_yaml: String,
    /// Optional explicit stack name override.
    #[serde(default)]
    pub name: Option<String>,
    /// Pre-expanded service env maps (e.g. from local `solid deploy` expanding local `env_files`
    /// and system env vars). When absent for a service, the server evaluates `environment:` from YAML.
    #[serde(default)]
    pub resolved_envs: HashMap<String, BTreeMap<String, String>>,
    /// Optional inline base64 or HTTPS URL `.solid` artifacts per service name.
    #[serde(default)]
    pub services_artifacts: HashMap<String, ServiceArtifactInput>,
    /// When `true` (or when artifacts are not all provided inline), opens a staged transaction
    /// and returns per-service single-use binary upload URLs + `tx_id` to be committed atomically.
    #[serde(default)]
    pub create_upload_urls: bool,
    /// Upload ticket lifetime in seconds (60..=900, default 300).
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StagedServiceRelease {
    pub sha256: String,
    #[serde(skip)]
    pub cached: Option<CachedRelease>,
    pub is_newly_staged: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StagedServicePlan {
    pub tenant_id: String,
    pub is_new_tenant: bool,
    pub hostname: String,
    pub networks: Vec<String>,
    pub public_hostname: Option<String>,
    pub custom_domains: Vec<String>,
    pub volumes: Vec<StackVolumeMount>,
    pub env_vars: BTreeMap<String, EnvVarEntry>,
    pub allow_egress_tunnel: bool,
    pub previous_release_sha256: Option<String>,
    pub staged: Option<StagedServiceRelease>,
}

/// In-progress atomic stack deployment transaction.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StackDeployTx {
    pub tx_id: String,
    pub org_id: String,
    pub owner_username: String,
    pub stack_id: String,
    pub stack_name: String,
    pub manifest: SolidStackManifest,
    pub service_plans: BTreeMap<String, StagedServicePlan>,
    pub removed_tenant_ids: Vec<String>,
    pub expires_at_epoch_s: u64,
    pub committed: bool,
    pub aborted: bool,
}

fn seal_stack_tx(
    cipher: &solid_hosted_common::SecretsCipher,
    tx: &StackDeployTx,
) -> Result<StackDeployTx> {
    let mut sealed = tx.clone();
    // SOLID-006: Strip raw YAML environment declarations from persisted `manifest` so secret
    // values declared in `solid-stack.yml` can never be written in plaintext inside `STACK_TX#`.
    sealed.manifest.environment = Default::default();
    for svc in sealed.manifest.services.values_mut() {
        svc.environment = Default::default();
    }
    for (svc_name, plan) in sealed.service_plans.iter_mut() {
        for (k, entry) in plan.env_vars.iter_mut() {
            if entry.secret {
                let ctx = format!("stack_tx:{}:{svc_name}:env:{k}", sealed.tx_id);
                let sv = solid_hosted_common::SecretValue::from_stored(
                    entry.value.clone(),
                    entry.value_sealed,
                );
                entry.value = cipher.seal_secret(&ctx, &sv)?;
                entry.value_sealed = Some(true);
            }
        }
    }
    Ok(sealed)
}

fn unseal_stack_tx(
    cipher: &solid_hosted_common::SecretsCipher,
    tx: &StackDeployTx,
) -> Result<StackDeployTx> {
    let mut unsealed = tx.clone();
    for (svc_name, plan) in unsealed.service_plans.iter_mut() {
        for (k, entry) in plan.env_vars.iter_mut() {
            if entry.secret {
                let ctx = format!("stack_tx:{}:{svc_name}:env:{k}", unsealed.tx_id);
                let sv = solid_hosted_common::SecretValue::from_stored(
                    entry.value.clone(),
                    entry.value_sealed,
                );
                entry.value = cipher.unseal_secret(&ctx, &sv)?;
                entry.value_sealed = Some(false);
            }
        }
    }
    Ok(unsealed)
}

async fn save_stack_tx(daemon: &SolidDaemon, tx: &StackDeployTx) -> Result<()> {
    if let Some(store) = &daemon.control_store {
        // SOLID-006: Fail closed if SecretsCipher is missing; encrypt all secrets BEFORE writing!
        let cipher = store.secrets_cipher().ok_or_else(|| {
            anyhow::anyhow!(
                "refusing to persist STACK_TX# without SOLID_SECRETS_ENCRYPTION_KEY (SOLID-006)"
            )
        })?;
        let sealed = seal_stack_tx(cipher, tx)?;
        store
            .save_json_item_with_ttl(
                &format!("STACK_TX#{}", tx.tx_id),
                "STACK_TX",
                &sealed,
                tx.expires_at_epoch_s.saturating_add(60),
            )
            .await?;
    }
    daemon
        .stack_txs
        .lock()
        .unwrap()
        .insert(tx.tx_id.clone(), tx.clone());
    Ok(())
}

async fn load_stack_tx(daemon: &SolidDaemon, tx_id: &str) -> Result<Option<StackDeployTx>> {
    if let Some(tx) = daemon.stack_txs.lock().unwrap().get(tx_id).cloned() {
        return Ok(Some(tx));
    }
    if let Some(store) = &daemon.control_store {
        if let Some(raw_tx) = store
            .load_json_item_consistent::<StackDeployTx>(&format!("STACK_TX#{tx_id}"), "STACK_TX")
            .await?
        {
            let cipher = store.secrets_cipher().ok_or_else(|| {
                anyhow::anyhow!(
                    "refusing to load STACK_TX# without SOLID_SECRETS_ENCRYPTION_KEY (SOLID-006)"
                )
            })?;
            let tx = unseal_stack_tx(cipher, &raw_tx)?;
            daemon
                .stack_txs
                .lock()
                .unwrap()
                .insert(tx_id.to_string(), tx.clone());
            return Ok(Some(tx));
        }
    }
    Ok(None)
}

/// Summary returned after an atomic stack commit.
#[derive(Debug, Clone, Serialize)]
pub struct StackDeploySummary {
    pub status: String,
    pub stack_id: String,
    pub name: String,
    pub version: u64,
    pub networks: Vec<String>,
    pub public_networks: Vec<String>,
    pub volumes: Vec<String>,
    pub services: BTreeMap<String, StackServiceSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StackServiceSummary {
    pub app_id: String,
    pub hostname: String,
    pub networks: Vec<String>,
    pub public: bool,
    pub public_port: Option<u16>,
    pub tls_routed: bool,
    pub public_hostname: Option<String>,
    pub public_url: Option<String>,
    pub custom_domains: Vec<String>,
    pub release_sha256: Option<String>,
    pub volumes: Vec<StackVolumeMount>,
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn stack_upload_ticket_scope(tx_id: &str, service_name: &str) -> String {
    format!("stack:{tx_id}:{service_name}")
}

/// Evaluates service env vars server-side when the caller did not pre-expand local `env_files`
/// (e.g., direct MCP `solid_hosted_deploy_stack` calls).
fn evaluate_server_side_env(
    manifest: &SolidStackManifest,
    service_name: &str,
) -> Result<BTreeMap<String, String>> {
    let svc = manifest
        .services
        .get(service_name)
        .ok_or_else(|| anyhow::anyhow!("unknown service '{service_name}'"))?;
    let mut env = BTreeMap::new();
    for entry in manifest
        .environment
        .entries()
        .iter()
        .chain(svc.environment.entries().iter())
    {
        let key = entry.key.trim();
        if key.is_empty() {
            continue;
        }
        if let Some(raw) = &entry.value {
            let expanded = solid_pkg::expand_env_value(raw, |k| env.get(k).cloned())?;
            env.insert(key.to_string(), expanded);
        }
    }
    Ok(env)
}

/// Prepares a new atomic stack deployment transaction, validating RBAC, YAML schema, volume
/// references, network topology, and billing capacity WITHOUT modifying any live stack state.
pub async fn prepare_stack_deploy(
    daemon: &SolidDaemon,
    ctx: &AuthContext,
    req: StackDeployRequest,
) -> Result<(String, serde_json::Value)> {
    if !ctx.user.role.can_deploy_and_edit_apps() {
        bail!("forbidden: Developer, Manager, or Owner role required to deploy stacks");
    }
    if ctx.trial_scoped {
        if let Some(bound_app) = &ctx.bound_app_id {
            bail!(
                "forbidden: this trial-scoped agent credential is restricted to app '{bound_app}' and cannot deploy additional stack services"
            );
        }
    }

    let mut manifest = SolidStackManifest::from_yaml_str(&req.stack_yaml)?;
    if ctx.trial_scoped && manifest.services.len() > 1 {
        bail!("forbidden: a trial-scoped agent credential can deploy at most 1 service");
    }
    if let Some(explicit_name) = req.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        manifest.name = Some(explicit_name.to_string());
    }
    let stack_name = manifest.stack_name();
    if stack_name.len() < 2 || stack_name.len() > 48 {
        bail!("stack name '{stack_name}' must be 2..48 URL-safe characters");
    }

    // Hosted stacks MUST use declared top-level S3 stack volumes (never local host bind paths),
    // and any declared `bind` / `ports` MUST be a public port 80 bind (which routes to a TLS bind).
    for (svc_name, svc) in &manifest.services {
        for v in &svc.volumes {
            if v.source.starts_with('.') || v.source.starts_with('/') {
                bail!(
                    "service '{svc_name}' volume '{}' uses a host bind path, which is not permitted on solid-hosted; declare a named volume under top-level 'volumes:'",
                    v.source
                );
            }
        }
        let mut raw_binds = Vec::new();
        if let Some(b) = svc.bind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            raw_binds.push(b);
        }
        for p in &svc.ports {
            let t = p.trim();
            if !t.is_empty() {
                raw_binds.push(t);
            }
        }
        for raw_bind in raw_binds {
            let parsed = parse_bind_spec(raw_bind)?;
            if !parsed.routes_to_tls() {
                bail!(
                    "service '{svc_name}' bind '{raw_bind}' is not permitted on solid-hosted: only public port 80 (which routes to a TLS bind) is allowed"
                );
            }
        }
    }

    let existing_stack = daemon
        .stacks
        .find_by_org_and_name(&ctx.org.account_id, &stack_name);
    let stack_id = existing_stack
        .as_ref()
        .map(|s| s.stack_id.clone())
        .unwrap_or_else(|| format!("stk_{}_{}", sanitize_slug(&stack_name), PasskeyAuth::random_hex(4)));
    // SOLID-013: Preserve original owner_username across multi-user updates so existing S3 stack
    // volume prefixes stay stable rather than migrating under a different user's path.
    let owner_username = existing_stack
        .as_ref()
        .map(|s| s.owner_username.clone())
        .unwrap_or_else(|| ctx.user.username.clone());

    let topo = manifest.topology();
    let mut service_plans = BTreeMap::new();
    let mut reserved_domains: HashSet<String> = HashSet::new();
    let mut new_tenant_count = 0u32;

    for (svc_name, svc_spec) in &manifest.services {
        let existing_svc = existing_stack
            .as_ref()
            .and_then(|s| s.services.get(svc_name));
        let existing_tenant = existing_svc.and_then(|s| daemon.registry.get_tenant(&s.tenant_id));

        let (tenant_id, is_new_tenant) = match existing_svc {
            Some(prev) => (prev.tenant_id.clone(), false),
            None => {
                new_tenant_count += 1;
                (
                    format!(
                        "app_{}_{}_{}",
                        sanitize_slug(&stack_name),
                        sanitize_slug(svc_name),
                        PasskeyAuth::random_hex(4)
                    ),
                    true,
                )
            }
        };

        let is_public = topo.is_service_public(svc_name);
        let public_hostname = if is_public {
            // Preserve existing `.grexie.dev` public hostname across updates so URLs stay stable!
            let reused = existing_svc.and_then(|s| s.public_hostname.clone());
            let chosen = match reused {
                Some(h) => h,
                None => generate_unique_public_hostname(&daemon.registry, &reserved_domains),
            };
            reserved_domains.insert(chosen.clone());
            Some(chosen)
        } else {
            None
        };

        // Build S3 volume mounts: `solid-hosted-stack-volumes/<username>/<stack-id>/<volume-name>`
        let mut volumes = Vec::with_capacity(svc_spec.volumes.len());
        for v in &svc_spec.volumes {
            let prefix = stack_volume_s3_prefix(&owner_username, &stack_id, &v.source);
            volumes.push(StackVolumeMount {
                volume_name: v.source.clone(),
                s3_prefix: prefix,
                mount_path: v.target.clone(),
                readonly: v.read_only,
            });
        }

        // Build env vars (marking any keys listed in `svc_spec.secrets` as write-only secrets).
        let raw_env = if let Some(pre) = req.resolved_envs.get(svc_name) {
            pre.clone()
        } else {
            evaluate_server_side_env(&manifest, svc_name)?
        };
        let secret_keys: HashSet<String> = svc_spec.secrets.iter().cloned().collect();
        let mut env_vars = BTreeMap::new();
        for (k, v) in raw_env {
            crate::mcp::validate_env_key(&k).map_err(|e| anyhow::anyhow!(e))?;
            env_vars.insert(
                k.clone(),
                EnvVarEntry {
                    value: v,
                    secret: secret_keys.contains(&k),
                    value_sealed: Some(false),
                },
            );
        }

        // SOLID-001 + Custom-domain package entitlement check BEFORE staging any artifacts:
        let now_check = now_epoch_s();
        let org_latest = daemon
            .accounts
            .get_account(&ctx.org.account_id)
            .unwrap_or_else(|| ctx.org.clone());
        let mut clean_custom_domains: Vec<String> = Vec::new();
        for cd in &svc_spec.domains {
            let clean = cd.trim().trim_end_matches('.').to_ascii_lowercase();
            if clean.is_empty() {
                continue;
            }
            if is_reserved_platform_hostname(&clean) {
                bail!(
                    "conflict: custom domain '{clean}' on service '{svc_name}' is a reserved platform or internal hostname"
                );
            }
            if let Some(owner_tid) = daemon.registry.find_domain_owner(&clean) {
                if owner_tid != tenant_id {
                    bail!(
                        "conflict: custom domain '{clean}' on service '{svc_name}' is already owned by another app"
                    );
                }
            }
            if let Some(cf_rec) = daemon.cloudflare_saas.get_record(&clean) {
                if cf_rec.tenant_id != tenant_id {
                    bail!(
                        "conflict: custom domain '{clean}' on service '{svc_name}' is already registered to another app"
                    );
                }
            }
            if !clean_custom_domains.contains(&clean) {
                clean_custom_domains.push(clean);
            }
        }
        if !clean_custom_domains.is_empty() {
            if let Some(ref existing_t) = existing_tenant {
                for clean in &clean_custom_domains {
                    daemon
                        .check_custom_domain_entitlement(
                            existing_t,
                            &ctx.org.account_id,
                            clean,
                            now_check,
                        )
                        .map_err(|(_, msg)| anyhow::anyhow!(msg))?;
                }
                if let Some(slot) = org_latest.slot_for_tenant(&existing_t.tenant_id) {
                    let max_d = slot.tier.allowance().max_custom_domains as usize;
                    if clean_custom_domains.len() > max_d {
                        bail!(
                            "Your {} package allows up to {max_d} custom domain(s) per app (service '{svc_name}' declared {}).",
                            slot.tier.allowance().display_name,
                            clean_custom_domains.len()
                        );
                    }
                }
            } else {
                // Prospective new service: determine the slot tier it would receive.
                let next_slot_tier = org_latest
                    .find_unassigned_active_slot_id(now_check, None)
                    .and_then(|sid| org_latest.slot_by_id(&sid).map(|s| s.tier));
                let allowed_max = match next_slot_tier {
                    Some(solid_hosted_common::PackageTier::TrialStarter) => {
                        bail!(
                            "Trial apps use only the default *.grexie.dev subdomain. Move this app to a paid Starter, Pro or Scale package to unlock custom domains."
                        );
                    }
                    Some(paid_tier) => paid_tier.allowance().max_custom_domains as usize,
                    None if org_latest.unmodeled_legacy_base_slots(now_check) > 0 => 1,
                    None if org_latest.allows_payg_fallback() && org_latest.prepaid_microcents > 0 => {
                        usize::MAX
                    }
                    None => {
                        bail!(
                            "Custom domains require an active paid Starter, Pro or Scale package (or Pay-As-You-Go credits)."
                        );
                    }
                };
                if clean_custom_domains.len() > allowed_max {
                    bail!(
                        "Service '{svc_name}' declares {} custom domains, exceeding the limit of {allowed_max} per app for your available package.",
                        clean_custom_domains.len()
                    );
                }
            }
        }

        let previous_release_sha256 = existing_tenant
            .as_ref()
            .and_then(|t| t.active_release_sha256.clone());

        service_plans.insert(
            svc_name.clone(),
            StagedServicePlan {
                tenant_id,
                is_new_tenant,
                hostname: svc_spec.effective_hostname(svc_name),
                networks: svc_spec
                    .effective_networks()
                    .into_iter()
                    .map(|a| a.name)
                    .collect(),
                public_hostname,
                custom_domains: svc_spec.domains.clone(),
                volumes,
                env_vars,
                allow_egress_tunnel: svc_spec.allow_egress,
                previous_release_sha256,
                staged: None,
            },
        );
    }

    // Track services removed from an existing stack so they're atomically cleaned up on commit.
    let mut removed_tenant_ids = Vec::new();
    if let Some(prev) = &existing_stack {
        for (old_svc, old_rec) in &prev.services {
            if !service_plans.contains_key(old_svc) {
                removed_tenant_ids.push(old_rec.tenant_id.clone());
            }
        }
    }

    // Verify paid Base App slots or prepaid PAYG credits for net new services BEFORE staging!
    let net_new = new_tenant_count.saturating_sub(removed_tenant_ids.len() as u32);
    daemon
        .accounts
        .can_create_additional_apps(&ctx.org.account_id, net_new)
        .map_err(|e| anyhow::anyhow!(e))?;

    let tx_id = format!("stx_{}", PasskeyAuth::random_hex(12));
    let ttl = req.ttl_seconds.unwrap_or(300).clamp(60, 900);
    let now = now_epoch_s();
    let exp = now.saturating_add(ttl);

    let base = crate::oauth::public_base_url();
    let mut upload_urls = BTreeMap::new();
    for svc_name in service_plans.keys() {
        let scope = stack_upload_ticket_scope(&tx_id, svc_name);
        let (ticket, _, _) = daemon.mint_deploy_upload_ticket(&scope, ttl);
        upload_urls.insert(
            svc_name.clone(),
            format!("{base}/api/stacks/tx/{tx_id}/upload/{svc_name}/{ticket}"),
        );
    }

    let tx = StackDeployTx {
        tx_id: tx_id.clone(),
        org_id: ctx.org.account_id.clone(),
        owner_username,
        stack_id: stack_id.clone(),
        stack_name: stack_name.clone(),
        manifest,
        service_plans,
        removed_tenant_ids,
        expires_at_epoch_s: exp,
        committed: false,
        aborted: false,
    };

    save_stack_tx(daemon, &tx).await?;

    let info = serde_json::json!({
        "tx_id": tx_id,
        "stack_id": stack_id,
        "name": stack_name,
        "expires_at_epoch_s": exp,
        "expires_in_seconds": ttl,
        "upload_urls": upload_urls,
        "commit_url": format!("{base}/api/stacks/tx/{tx_id}/commit"),
        "abort_url": format!("{base}/api/stacks/tx/{tx_id}/abort"),
    });
    Ok((tx_id, info))
}

/// Validates, compiles, and stages a `.solid` bundle for one service inside `tx_id`
/// WITHOUT mutating any live stack or tenant state.
pub async fn stage_stack_service_binary(
    daemon: &SolidDaemon,
    tx_id: &str,
    service_name: &str,
    solid_bytes: Bytes,
) -> Result<String> {
    let tx = load_stack_tx(daemon, tx_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("stack deploy transaction '{tx_id}' not found"))?;
    if tx.committed || tx.aborted {
        bail!("stack deploy transaction '{tx_id}' is already finalized");
    }
    if now_epoch_s() > tx.expires_at_epoch_s {
        bail!("stack deploy transaction '{tx_id}' expired");
    }
    let plan = tx
        .service_plans
        .get(service_name)
        .ok_or_else(|| anyhow::anyhow!("service '{service_name}' not in stack transaction"))?;
    let tier = daemon
        .registry
        .get_tenant(&plan.tenant_id)
        .map(|t| t.tier)
        .unwrap_or(SubscriptionTier::Starter);
    let (tenant_id, prev_sha) = (plan.tenant_id.clone(), plan.previous_release_sha256.clone());

    let sha256 = hex::encode(Sha256::digest(&solid_bytes));
    let quotas = tier.quotas();

    // 1. Validate & compile BEFORE writing anything to S3!
    //    SOLID-004: validate VFS paths & <= 2048 file count;
    //    SOLID-013: offload `[playground]` compilation behind `compile_sem` + allowlist;
    //    SOLID-014: offload Cranelift JIT to bounded `spawn_blocking` semaphore + disable supervisor/control!
    let (entry_comp_bytes, packed_mounts, maybe_pg) =
        extract_release_parts(&solid_bytes, &quotas)?;
    let playground = daemon
        .build_playground_offloaded(&tenant_id, maybe_pg, &quotas)
        .await?;
    let total_vfs_files: usize = packed_mounts.iter().map(|pm| pm.files.len()).sum();
    if total_vfs_files > MAX_RELEASE_VFS_FILES {
        bail!("release VFS exceeds {MAX_RELEASE_VFS_FILES} total files maximum");
    }
    for pm in &packed_mounts {
        for rel_path in pm.files.keys() {
            let clean_rel = rel_path.trim_start_matches('/');
            if clean_rel.is_empty() || is_cwasm_filename(clean_rel) {
                continue;
            }
            let _ = validate_release_rel_path(clean_rel)?;
        }
    }
    daemon.jit_compilations.fetch_add(1, Ordering::Relaxed);
    let (compiled, cwasm_bytes, exports_http) = daemon
        .compile_and_serialize_offloaded(entry_comp_bytes.clone())
        .await?;
    let signed_cwasm = daemon.sign_cwasm_cache_entry(&sha256, &cwasm_bytes);

    // 2. Stage expanded release files into S3 under `tenants/<tid>/releases/<sha>/`.
    let stage_res: Result<ReleaseManifest> = async {
        daemon
            .artifacts
            .put_release_object(&tenant_id, &sha256, "bundle.solid", solid_bytes.clone())
            .await?;
        daemon
            .artifacts
            .put_release_object(
                &tenant_id,
                &sha256,
                "entry.wasm",
                Bytes::from(entry_comp_bytes),
            )
            .await?;

        let mut mount_specs = Vec::with_capacity(packed_mounts.len());
        for (idx, pm) in packed_mounts.iter().enumerate() {
            let sub_prefix = format!("vfs/{idx}");
            let s3_prefix = release_object_key(&tenant_id, &sha256, &sub_prefix);
            let mut uploads = Vec::new();
            for (rel_path, file_bytes) in &pm.files {
                let clean_rel = rel_path.trim_start_matches('/');
                if clean_rel.is_empty() || is_cwasm_filename(clean_rel) {
                    continue;
                }
                uploads.push((
                    format!("{sub_prefix}/{clean_rel}"),
                    Bytes::from(file_bytes.clone()),
                ));
            }
            for batch in uploads.chunks(16) {
                let mut set = tokio::task::JoinSet::new();
                for (rel, data) in batch {
                    let artifacts = daemon.artifacts.clone();
                    let tid = tenant_id.clone();
                    let sha = sha256.clone();
                    let rel = rel.clone();
                    let data = data.clone();
                    set.spawn(async move {
                        artifacts.put_release_object(&tid, &sha, &rel, data).await
                    });
                }
                while let Some(res) = set.join_next().await {
                    res.map_err(|e| anyhow::anyhow!("vfs upload task failed: {e}"))??;
                }
            }
            mount_specs.push(ReleaseMountSpec {
                target: pm.target.clone(),
                sub_prefix,
                s3_prefix,
                readonly: true,
            });
        }

        daemon
            .artifacts
            .put_csolid(
                &daemon.target_triple,
                &daemon.csolid_cache_tag,
                &sha256,
                Bytes::from(signed_cwasm),
            )
            .await?;

        let manifest = ReleaseManifest {
            version: 1,
            sha256: sha256.clone(),
            exports_http,
            mounts: mount_specs,
            has_playground: playground.is_some(),
        };
        let manifest_bytes = Bytes::from(serde_json::to_vec(&manifest)?);
        daemon
            .artifacts
            .put_release_object(&tenant_id, &sha256, "manifest.json", manifest_bytes)
            .await?;
        Ok(manifest)
    }
    .await;

    let manifest = match stage_res {
        Ok(m) => m,
        Err(e) => {
            if prev_sha.as_deref() != Some(sha256.as_str()) {
                let _ = daemon.artifacts.delete_release_dir(&tenant_id, &sha256).await;
            }
            return Err(e);
        }
    };

    let mounts = daemon
        .build_release_vfs_mounts(&tenant_id, &sha256, &manifest.mounts)
        .await?;
    let cached = CachedRelease {
        component: compiled,
        mounts,
        exports_http,
        playground,
    };

    let mut updated_tx = load_stack_tx(daemon, tx_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("stack deploy transaction '{tx_id}' disappeared"))?;
    if updated_tx.aborted || updated_tx.committed {
        if prev_sha.as_deref() != Some(sha256.as_str()) {
            let _ = daemon.artifacts.delete_release_dir(&tenant_id, &sha256).await;
        }
        bail!("stack deploy transaction '{tx_id}' was already finalized");
    }
    if let Some(plan) = updated_tx.service_plans.get_mut(service_name) {
        let replaced_staged = plan.staged.replace(StagedServiceRelease {
            sha256: sha256.clone(),
            cached: Some(cached),
            is_newly_staged: prev_sha.as_deref() != Some(sha256.as_str()),
        });
        if let Some(old) = replaced_staged {
            if old.is_newly_staged && old.sha256 != sha256 {
                let artifacts = daemon.artifacts.clone();
                let tid = tenant_id.clone();
                tokio::spawn(async move {
                    let _ = artifacts.delete_release_dir(&tid, &old.sha256).await;
                });
            }
        }
    }
    save_stack_tx(daemon, &updated_tx).await?;

    Ok(sha256)
}

/// Verifies a signed stack service upload ticket (`POST /api/stacks/tx/<tx_id>/upload/<svc>/<ticket>`).
pub async fn verify_stack_upload_ticket(
    daemon: &SolidDaemon,
    tx_id: &str,
    service_name: &str,
    ticket: &str,
) -> std::result::Result<(), (u16, &'static str)> {
    let scope = stack_upload_ticket_scope(tx_id, service_name);
    daemon
        .verify_and_consume_deploy_upload_ticket_async(&scope, ticket)
        .await
}

/// Aborts a staged stack deployment transaction owned by `org_id` and rolls back (deletes)
/// ALL newly staged S3 release directories, leaving live stacks and tenants 100% untouched.
/// Enforces strict organisation ownership (SOLID-013).
pub async fn abort_stack_tx(daemon: &SolidDaemon, org_id: &str, tx_id: &str) -> Result<usize> {
    let Some(existing) = load_stack_tx(daemon, tx_id).await? else {
        return Ok(0);
    };
    if existing.org_id != org_id {
        bail!("forbidden: transaction '{tx_id}' belongs to another organisation");
    }
    let mut removed = if let Some(store) = &daemon.control_store {
        daemon.stack_txs.lock().unwrap().remove(tx_id);
        let Some(raw_tx) = store
            .consume_json_item_atomic::<StackDeployTx>(&format!("STACK_TX#{tx_id}"), "STACK_TX")
            .await?
        else {
            return Ok(0);
        };
        if let Some(cipher) = store.secrets_cipher() {
            unseal_stack_tx(cipher, &raw_tx)?
        } else {
            raw_tx
        }
    } else {
        let mut map = daemon.stack_txs.lock().unwrap();
        let Some(tx) = map.remove(tx_id) else {
            return Ok(0);
        };
        tx
    };
    removed.aborted = true;
    cleanup_staged_tx_artifacts(daemon, &removed).await
}

async fn cleanup_staged_tx_artifacts(daemon: &SolidDaemon, tx: &StackDeployTx) -> Result<usize> {
    let mut cleaned = 0usize;
    for plan in tx.service_plans.values() {
        if let Some(staged) = &plan.staged {
            if staged.is_newly_staged {
                let _ = daemon
                    .artifacts
                    .delete_release_dir(&plan.tenant_id, &staged.sha256)
                    .await;
                cleaned += 1;
            }
        }
    }
    Ok(cleaned)
}

/// Atomically commits a staged stack deployment transaction.
///
/// Guarantees all-or-nothing semantics:
/// - Either ALL services, volumes, virtual networks, env vars, and public `grexie.dev` hostnames
///   commit together as a single atomic unit;
/// - OR on ANY error (missing service artifact, quota failure, S3 volume init failure, DynamoDB
///   `TransactWriteItems` failure), the entire deployment rolls back cleanly — restoring live
///   state untouched and deleting all staged S3 releases!
pub async fn commit_stack_tx(
    daemon: &SolidDaemon,
    org_id: &str,
    tx_id: &str,
) -> Result<StackDeploySummary> {
    let _commit_guard = daemon.stack_commit_lock.lock().await;

    let preview = load_stack_tx(daemon, tx_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("stack deploy transaction '{tx_id}' not found"))?;
    if preview.org_id != org_id {
        bail!("forbidden: transaction '{tx_id}' belongs to another organisation");
    }
    if preview.committed {
        bail!("stack deploy transaction '{tx_id}' already committed");
    }
    if preview.aborted {
        bail!("stack deploy transaction '{tx_id}' was already aborted");
    }
    let local_cached: HashMap<String, CachedRelease> = daemon
        .stack_txs
        .lock()
        .unwrap()
        .remove(tx_id)
        .map(|local_tx| {
            local_tx
                .service_plans
                .into_iter()
                .filter_map(|(svc, p)| p.staged.and_then(|s| s.cached.map(|c| (svc, c))))
                .collect()
        })
        .unwrap_or_default();
    let tx = if let Some(store) = &daemon.control_store {
        let raw_tx = store
            .consume_json_item_atomic::<StackDeployTx>(&format!("STACK_TX#{tx_id}"), "STACK_TX")
            .await?
            .ok_or_else(|| anyhow::anyhow!("stack deploy transaction '{tx_id}' already finalized"))?;
        let cipher = store.secrets_cipher().ok_or_else(|| {
            anyhow::anyhow!(
                "refusing to commit STACK_TX# without SOLID_SECRETS_ENCRYPTION_KEY (SOLID-006)"
            )
        })?;
        unseal_stack_tx(cipher, &raw_tx)?
    } else {
        preview
    };

    let commit_res: Result<(StackRecord, Vec<TenantRecord>, AccountRecord, Vec<(String, String)>)> =
        async {
            if now_epoch_s() > tx.expires_at_epoch_s {
                bail!("stack deploy transaction '{tx_id}' expired before commit");
            }

            // 1. Validate EVERY service has a valid release (staged or unchanged previous).
            for (svc_name, plan) in &tx.service_plans {
                if plan.staged.is_none() && plan.previous_release_sha256.is_none() {
                    bail!(
                        "atomic commit aborted: service '{svc_name}' has no uploaded .solid artifact"
                    );
                }
            }

            // 2. Re-check billing/slots under commit lock (hydrating org on cold replicas if needed).
            if daemon.accounts.get_account(&tx.org_id).is_none() {
                if let Some(store) = &daemon.control_store {
                    if let Ok(Some(acc)) = store.load_account_consistent(&tx.org_id).await {
                        daemon.accounts.upsert_account(acc);
                    }
                }
            }
            let Some(mut new_account) = daemon.accounts.get_account(&tx.org_id) else {
                bail!("organisation '{}' not found", tx.org_id);
            };
            let new_count = tx
                .service_plans
                .values()
                .filter(|p| p.is_new_tenant)
                .count() as u32;
            let net_new = new_count.saturating_sub(tx.removed_tenant_ids.len() as u32);
            daemon
                .accounts
                .can_create_additional_apps(&tx.org_id, net_new)
                .map_err(|e| anyhow::anyhow!(e))?;

            // 3. Provision S3 stack volume folders (`solid-hosted-stack-volumes/<username>/<stack-id>/<vol>/`).
            let vol_bucket = daemon.stack_volumes_bucket();
            for vol_name in tx.manifest.volumes.keys() {
                let prefix = stack_volume_s3_prefix(&tx.owner_username, &tx.stack_id, vol_name);
                if let Some((s3_client, default_bucket)) = daemon.artifacts.s3_client_and_bucket() {
                    let bucket = vol_bucket.as_deref().unwrap_or(&default_bucket);
                    solid_storage::ensure_s3_volume_folder(&s3_client, bucket, &prefix).await?;
                } else {
                    daemon.stack_volumes.ensure_volume(&prefix);
                }
            }

            // 4. Construct the complete new `StackRecord` + `TenantRecord`s + updated `AccountRecord`.
            let now = now_epoch_s();
            let prev_stack = daemon.stacks.get_stack(&tx.stack_id);
            let version = prev_stack.as_ref().map(|s| s.version + 1).unwrap_or(1);
            let created_at = prev_stack
                .as_ref()
                .map(|s| s.created_at_epoch_s)
                .unwrap_or(now);

            let topo = tx.manifest.topology();
            let public_networks: Vec<String> = topo
                .network_order
                .iter()
                .filter(|n| topo.network_public.get(*n).copied().unwrap_or(*n == "default"))
                .cloned()
                .collect();

            let mut stack_services = BTreeMap::new();
            let mut new_tenants = Vec::with_capacity(tx.service_plans.len());
            let mut superseded_releases: Vec<(String, String)> = Vec::new();
            // Track newly acquired domain locks & CF registrations so a midway commit failure
            // rolls them all back cleanly without leaking locks (SOLID-001).
            let mut newly_claimed_locks: Vec<(String, String)> = Vec::new();
            let mut newly_registered_cf_hosts: Vec<String> = Vec::new();

            let build_and_persist: Result<(
                StackRecord,
                Vec<TenantRecord>,
                AccountRecord,
                Vec<(String, String)>,
            )> = async {
                // Release slots of removed services BEFORE assigning slots to new services so a
                // stack rename/service replacement reuses freed slots cleanly!
                for removed_tid in &tx.removed_tenant_ids {
                    new_account.owned_tenants.retain(|t| t != removed_tid);
                    new_account.unassign_tenant_slot(removed_tid);
                    if let Some(old_t) = daemon.registry.get_tenant(removed_tid) {
                        if let Some(sha) = old_t.active_release_sha256 {
                            superseded_releases.push((removed_tid.clone(), sha));
                        }
                    }
                }

                for (svc_name, plan) in &tx.service_plans {
                    let active_sha = plan
                        .staged
                        .as_ref()
                        .map(|s| s.sha256.clone())
                        .or_else(|| plan.previous_release_sha256.clone());

                    if let (Some(old_sha), Some(new_sha)) =
                        (&plan.previous_release_sha256, &active_sha)
                    {
                        if old_sha != new_sha {
                            superseded_releases.push((plan.tenant_id.clone(), old_sha.clone()));
                        }
                    }

                    // Ensure owned_tenants contains tenant_id and assign an active package slot if available.
                    if !new_account.owned_tenants.iter().any(|t| t == &plan.tenant_id) {
                        new_account.owned_tenants.push(plan.tenant_id.clone());
                    }
                    let assigned_slot = if let Some(s) = new_account.slot_for_tenant(&plan.tenant_id) {
                        Some(s.clone())
                    } else if let Some(sid) = new_account.find_unassigned_active_slot_id(now, None) {
                        if let Some(slot) = new_account.slot_by_id_mut(&sid) {
                            slot.assigned_tenant_id = Some(plan.tenant_id.clone());
                            Some(slot.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    // Re-verify custom-domain entitlement for the assigned slot BEFORE claiming DOMAIN# or CF certs!
                    if !plan.custom_domains.is_empty() {
                        let clean_cds: Vec<String> = plan
                            .custom_domains
                            .iter()
                            .map(|c| c.trim().trim_end_matches('.').to_ascii_lowercase())
                            .filter(|c| !c.is_empty())
                            .collect();
                        if !clean_cds.is_empty() {
                            if let Some(ref slot) = assigned_slot {
                                if slot.tier == solid_hosted_common::PackageTier::TrialStarter {
                                    bail!(
                                        "Trial apps use only the default *.grexie.dev subdomain. Move this app to a paid Starter, Pro or Scale package to unlock custom domains."
                                    );
                                }
                                let max_d = slot.tier.allowance().max_custom_domains as usize;
                                if clean_cds.len() > max_d {
                                    bail!(
                                        "Your {} package allows up to {max_d} custom domain(s) per app.",
                                        slot.tier.allowance().display_name
                                    );
                                }
                            } else if !new_account.is_tenant_covered_by_legacy_base(&plan.tenant_id, now)
                                && !(new_account.allows_payg_fallback() && new_account.prepaid_microcents > 0)
                            {
                                bail!(
                                    "Custom domains require an active paid Starter, Pro or Scale package (or Pay-As-You-Go credits)."
                                );
                            }
                        }
                    }

                    let existing_tenant = daemon.registry.get_tenant(&plan.tenant_id);
                    let already_owned_by_self = |host: &str| -> bool {
                        existing_tenant
                            .as_ref()
                            .map(|t| {
                                t.domains
                                    .iter()
                                    .chain(t.pending_domains.iter())
                                    .any(|d| d.trim_end_matches('.').eq_ignore_ascii_case(host))
                            })
                            .unwrap_or(false)
                    };
                    let mut domains = Vec::new();
                    let mut pending_domains = existing_tenant
                        .as_ref()
                        .map(|t| t.pending_domains.clone())
                        .unwrap_or_default();
                    if let Some(pub_host) = &plan.public_hostname {
                        let clean_pub = pub_host.trim().trim_end_matches('.').to_ascii_lowercase();
                        // Claim global lock for platform-assigned public hostname.
                        daemon
                            .claim_domain_globally(pub_host, &plan.tenant_id, Some(&tx.org_id), true)
                            .await?;
                        if !already_owned_by_self(&clean_pub) {
                            newly_claimed_locks.push((clean_pub, plan.tenant_id.clone()));
                        }
                        domains.push(pub_host.clone());
                    }
                    // SOLID-001: NEVER blindly bind custom domains from stack YAML into live `domains` /
                    // `domain_index`! Verify global ownership & Cloudflare DCV+SSL active status first;
                    // unverified custom domains are registered as `PendingValidation` in `pending_domains`.
                    for cd in &plan.custom_domains {
                        let clean = cd.trim().trim_end_matches('.').to_ascii_lowercase();
                        if clean.is_empty() {
                            continue;
                        }
                        daemon
                            .claim_domain_globally(&clean, &plan.tenant_id, Some(&tx.org_id), false)
                            .await?;
                        if !already_owned_by_self(&clean) {
                            newly_claimed_locks.push((clean.clone(), plan.tenant_id.clone()));
                        }
                        let already_active_on_self = existing_tenant
                            .as_ref()
                            .map(|t| {
                                t.domains
                                    .iter()
                                    .any(|d| d.trim_end_matches('.').eq_ignore_ascii_case(&clean))
                            })
                            .unwrap_or(false)
                            || daemon
                                .cloudflare_saas
                                .get_record(&clean)
                                .map(|r| r.tenant_id == plan.tenant_id && r.is_active_and_verified())
                                .unwrap_or(false);
                        if already_active_on_self {
                            if !domains.iter().any(|d| d.eq_ignore_ascii_case(&clean)) {
                                domains.push(clean.clone());
                            }
                            pending_domains.retain(|d| !d.eq_ignore_ascii_case(&clean));
                        } else {
                            let mut active_now = false;
                            if daemon.cloudflare_saas.get_record(&clean).is_none() {
                                let mut ch = daemon.cloudflare_saas.prepare_registration(
                                    &plan.tenant_id,
                                    &clean,
                                    DcvValidationMethod::DelegatedDcv,
                                )?;
                                newly_registered_cf_hosts.push(clean.clone());
                                if let Some(cf_api) = &daemon.cloudflare_api {
                                    match cf_api
                                        .create_custom_hostname(
                                            &ch.hostname,
                                            DcvValidationMethod::DelegatedDcv,
                                        )
                                        .await
                                    {
                                        Ok(snap) => {
                                            if let Some((updated, _)) = daemon
                                                .cloudflare_saas
                                                .apply_cloudflare_update(
                                                    &ch.hostname,
                                                    &snap.to_update(),
                                                )
                                            {
                                                ch = updated;
                                            }
                                        }
                                        Err(e) => {
                                            tracing::warn!(
                                                tenant = %plan.tenant_id,
                                                hostname = %ch.hostname,
                                                "stack Cloudflare create_custom_hostname deferred to poller: {e:#}"
                                            );
                                        }
                                    }
                                }
                                active_now = ch.is_active_and_verified();
                                if let Some(store) = &daemon.control_store {
                                    let _ = store.save_custom_hostname(&ch).await;
                                }
                            }
                            if active_now {
                                if !domains.iter().any(|d| d.eq_ignore_ascii_case(&clean)) {
                                    domains.push(clean.clone());
                                }
                                pending_domains.retain(|d| !d.eq_ignore_ascii_case(&clean));
                            } else if !pending_domains
                                .iter()
                                .any(|d| d.eq_ignore_ascii_case(&clean))
                            {
                                pending_domains.push(clean);
                            }
                        }
                    }

                    let tenant = TenantRecord {
                        tenant_id: plan.tenant_id.clone(),
                        tier: existing_tenant
                            .as_ref()
                            .map(|t| t.tier)
                            .unwrap_or(SubscriptionTier::Starter),
                        subscription_active: true,
                        // SOLID-013: Org-owned tenants debit the single shared AccountRecord balance;
                        // NEVER clone `new_account.prepaid_microcents` into each service tenant!
                        prepaid_microcents: 0,
                        domains,
                        pending_domains,
                        active_release_sha256: active_sha.clone(),
                        debug_token: existing_tenant
                            .as_ref()
                            .map(|t| t.debug_token.clone())
                            .unwrap_or_else(|| format!("dbg_{}", PasskeyAuth::random_hex(16))),
                        allow_egress_tunnel: plan.allow_egress_tunnel,
                        period_egress_bytes: existing_tenant
                            .as_ref()
                            .map(|t| t.period_egress_bytes)
                            .unwrap_or(0),
                        period_fuel_consumed: existing_tenant
                            .as_ref()
                            .map(|t| t.period_fuel_consumed)
                            .unwrap_or(0),
                        owner_account_id: Some(tx.org_id.clone()),
                        storage_mounts: existing_tenant
                            .as_ref()
                            .map(|t| t.storage_mounts.clone())
                            .unwrap_or_default(),
                        env_vars: plan.env_vars.clone(),
                        db_storage_bytes: existing_tenant
                            .as_ref()
                            .map(|t| t.db_storage_bytes)
                            .unwrap_or(0),
                        db_storage_mb_billed: existing_tenant
                            .as_ref()
                            .map(|t| t.db_storage_mb_billed)
                            .unwrap_or(0),
                        db_storage_billing_month: existing_tenant
                            .as_ref()
                            .map(|t| t.db_storage_billing_month)
                            .unwrap_or(0),
                        stack_id: Some(tx.stack_id.clone()),
                        stack_service: Some(svc_name.clone()),
                        stack_hostname: Some(plan.hostname.clone()),
                        stack_networks: plan.networks.clone(),
                        stack_volumes: plan.volumes.clone(),
                        assigned_slot_id: assigned_slot.as_ref().map(|s| s.slot_id.clone()),
                        assigned_package_tier: assigned_slot.as_ref().map(|s| s.tier),
                        period_start_epoch_s: existing_tenant
                            .as_ref()
                            .map(|t| t.period_start_epoch_s)
                            .filter(|&ts| ts > 0)
                            .unwrap_or(now),
                        app_period_covered_fuel: existing_tenant
                            .as_ref()
                            .map(|t| t.app_period_covered_fuel)
                            .unwrap_or(0),
                        app_period_covered_egress: existing_tenant
                            .as_ref()
                            .map(|t| t.app_period_covered_egress)
                            .unwrap_or(0),
                        health_sidecar_sha256: existing_tenant
                            .as_ref()
                            .and_then(|t| t.health_sidecar_sha256.clone()),
                        health_state: existing_tenant
                            .as_ref()
                            .map(|t| t.health_state.clone())
                            .unwrap_or_default(),
                        health_webhook: existing_tenant
                            .as_ref()
                            .and_then(|t| t.health_webhook.clone()),
                        health_webhooks: existing_tenant
                            .as_ref()
                            .map(|t| t.health_webhooks.clone())
                            .unwrap_or_default(),
                        redirect_default_domain_to: existing_tenant
                            .as_ref()
                            .and_then(|t| t.redirect_default_domain_to.clone()),
                        expose_solid_hosted_header: existing_tenant
                            .as_ref()
                            .map(|t| t.expose_solid_hosted_header)
                            .unwrap_or(false),
                        last_funds_alert_epoch_s: existing_tenant
                            .as_ref()
                            .map(|t| t.last_funds_alert_epoch_s)
                            .unwrap_or(0),
                        enable_health_ws_endpoint: existing_tenant
                            .as_ref()
                            .map(|t| t.enable_health_ws_endpoint)
                            .unwrap_or(false),
                    };

                    new_tenants.push(tenant);

                    stack_services.insert(
                        svc_name.clone(),
                        StackServiceRecord {
                            service_name: svc_name.clone(),
                            tenant_id: plan.tenant_id.clone(),
                            hostname: plan.hostname.clone(),
                            networks: plan.networks.clone(),
                            public_hostname: plan.public_hostname.clone(),
                            public_port: plan.public_hostname.as_ref().map(|_| 80),
                            tls_routed: plan.public_hostname.is_some(),
                            volumes: plan.volumes.clone(),
                            release_sha256: active_sha,
                            allow_egress_tunnel: plan.allow_egress_tunnel,
                        },
                    );
                }

                let new_stack = StackRecord {
                    stack_id: tx.stack_id.clone(),
                    name: tx.stack_name.clone(),
                    org_id: tx.org_id.clone(),
                    owner_username: tx.owner_username.clone(),
                    networks: topo.network_order.clone(),
                    public_networks,
                    volumes: tx.manifest.volumes.keys().cloned().collect(),
                    services: stack_services,
                    topology: topo,
                    version,
                    created_at_epoch_s: created_at,
                    updated_at_epoch_s: now,
                    health_webhook: prev_stack.as_ref().and_then(|s| s.health_webhook.clone()),
                    health_webhooks: prev_stack
                        .as_ref()
                        .map(|s| s.health_webhooks.clone())
                        .unwrap_or_default(),
                };

                // 4b. PRE-ACTIVATION STACK HEALTH GATE:
                //     A stack deployment is ONLY made live when ALL sidecar-equipped services
                //     report healthy (initial probe + up to 12 auto-backoff retries each, run in
                //     parallel against the staged candidate stack overlay).
                //     If ANY service fails, abort before DynamoDB persistence so the ENTIRE stack
                //     rolls back cleanly to its previous version (and NO webhook is called!).
                let mut candidate_releases: HashMap<String, CachedRelease> = HashMap::new();
                for (svc_name, plan) in &tx.service_plans {
                    if let Some(staged) = &plan.staged {
                        if let Some(cached) = staged
                            .cached
                            .clone()
                            .or_else(|| local_cached.get(svc_name).cloned())
                        {
                            candidate_releases.insert(plan.tenant_id.clone(), cached);
                            continue;
                        }
                    }
                    if let Some(t) = new_tenants.iter().find(|t| t.tenant_id == plan.tenant_id) {
                        if t.active_release_sha256.is_some() {
                            if let Ok(loaded) = daemon.load_cached_release(t).await {
                                candidate_releases.insert(plan.tenant_id.clone(), loaded);
                            }
                        }
                    }
                }

                let sidecar_targets: Vec<(usize, String, String, String, CachedRelease)> = new_tenants
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, t)| {
                        let sidecar_sha = t.health_sidecar_sha256.clone()?;
                        let cand_sha = t.active_release_sha256.clone()?;
                        let cand_rel = candidate_releases.get(&t.tenant_id)?.clone();
                        let svc_name = t
                            .stack_service
                            .clone()
                            .unwrap_or_else(|| t.tenant_id.clone());
                        Some((idx, svc_name, cand_sha, sidecar_sha, cand_rel))
                    })
                    .collect();

                if !sidecar_targets.is_empty() {
                    let mut overlay_map = HashMap::new();
                    for t in &new_tenants {
                        if let Some(rel) = candidate_releases.get(&t.tenant_id) {
                            overlay_map.insert(t.tenant_id.clone(), (t.clone(), rel.clone()));
                        }
                    }
                    let overlay = std::sync::Arc::new(crate::health_sidecar::StagedStackOverlay {
                        stack: Some(new_stack.clone()),
                        candidates: overlay_map,
                    });

                    let mut join_set = tokio::task::JoinSet::new();
                    for (idx, svc_name, cand_sha, sidecar_sha, cand_rel) in sidecar_targets {
                        let d = daemon.clone();
                        let target_rec = new_tenants[idx].clone();
                        let ov = overlay.clone();
                        join_set.spawn(async move {
                            let res = crate::health_sidecar::run_deployment_health_gate(
                                &d,
                                &target_rec,
                                &cand_sha,
                                &cand_rel,
                                &sidecar_sha,
                                Some(ov),
                            )
                            .await;
                            (idx, svc_name, cand_sha, res)
                        });
                    }

                    let mut failed_services: Vec<String> = Vec::new();
                    let mut passed_results: Vec<(
                        usize,
                        String,
                        crate::health_sidecar::HealthCheckOutcome,
                    )> = Vec::new();

                    while let Some(joined) = join_set.join_next().await {
                        match joined {
                            Ok((idx, svc_name, cand_sha, Ok(gate))) => {
                                if gate.passed {
                                    passed_results.push((idx, cand_sha, gate.final_outcome));
                                } else {
                                    failed_services.push(format!(
                                        "{svc_name}: failed after {} attempts ({})",
                                        gate.attempts, gate.final_outcome.detail
                                    ));
                                }
                            }
                            Ok((_, svc_name, _, Err(e))) => {
                                failed_services.push(format!("{svc_name}: {e}"));
                            }
                            Err(e) => {
                                failed_services.push(format!("health check task panicked: {e}"));
                            }
                        }
                    }

                    if !failed_services.is_empty() {
                        failed_services.sort();
                        bail!(
                            "health sidecar check failed for stack '{}': {}",
                            tx.stack_name,
                            failed_services.join("; ")
                        );
                    }

                    let checked_at = solid_hosted_common::now_epoch_s();
                    for (idx, cand_sha, outcome) in passed_results {
                        crate::health_sidecar::apply_outcome_to_state(
                            &mut new_tenants[idx].health_state,
                            &cand_sha,
                            &outcome,
                            checked_at,
                        );
                    }
                }

                // 5. ATOMIC PERSISTENCE FIRST (DynamoDB TransactWriteItems):
                //    If this fails, in-memory live state has NOT been modified at all!
                if let Some(store) = &daemon.control_store {
                    store
                        .commit_stack_atomic(
                            &new_stack,
                            &new_tenants,
                            &tx.removed_tenant_ids,
                            &new_account,
                        )
                        .await?;
                }

                Ok((new_stack, new_tenants, new_account, superseded_releases))
            }
            .await;

            match build_and_persist {
                Ok(v) => Ok(v),
                Err(e) => {
                    // Roll back every newly claimed `DOMAIN#` lock & Cloudflare SaaS registration!
                    for (dom, tid) in &newly_claimed_locks {
                        if let Some(store) = &daemon.control_store {
                            let _ = store.release_domain_lock(dom, tid).await;
                        }
                    }
                    for dom in &newly_registered_cf_hosts {
                        daemon.cloudflare_saas.remove_record(dom);
                    }
                    Err(e)
                }
            }
        }
        .await;

    let (new_stack, new_tenants, new_account, superseded_releases) = match commit_res {
        Ok(v) => v,
        Err(e) => {
            // FULL ROLLBACK: delete every newly staged S3 release directory; live state untouched!
            let cleaned = cleanup_staged_tx_artifacts(daemon, &tx).await.unwrap_or(0);
            tracing::warn!(
                tx_id = %tx.tx_id,
                stack = %tx.stack_name,
                cleaned_staged = cleaned,
                "atomic stack commit failed; rolled back all staged releases: {e:#}"
            );
            return Err(anyhow::anyhow!("stack deploy rolled back atomically: {e}"));
        }
    };

    // 6. Warm local LRU cache (keyed by (tenant_id, sha256) — SOLID-019) and atomically cut over live state.
    {
        let mut cache = daemon.release_cache.lock().unwrap();
        for (svc, plan) in &tx.service_plans {
            if let Some(staged) = &plan.staged {
                if let Some(cached) = staged
                    .cached
                    .clone()
                    .or_else(|| local_cached.get(svc).cloned())
                {
                    cache.put((plan.tenant_id.clone(), staged.sha256.clone()), cached);
                }
            }
        }
    }
    for removed_tid in &tx.removed_tenant_ids {
        if let Some(removed_rec) = daemon.registry.remove_tenant(removed_tid) {
            if let Some(store) = &daemon.control_store {
                for dom in removed_rec
                    .domains
                    .iter()
                    .chain(removed_rec.pending_domains.iter())
                {
                    let _ = store.release_domain_lock(dom, removed_tid).await;
                }
            }
        }
    }
    for t in &new_tenants {
        if let Err(e) = daemon.registry.try_upsert_tenant(t.clone()) {
            tracing::error!(tenant = %t.tenant_id, "domain conflict during stack cutover: {e}");
        }
    }
    daemon.accounts.upsert_account(new_account);
    daemon.stacks.upsert_stack(new_stack.clone());

    // 6b. Deliver ONE single aggregated webhook for the entire stack now that all services are live.
    let prev_ver = if new_stack.version > 1 {
        Some(new_stack.version - 1)
    } else {
        None
    };
    crate::health_sidecar::notify_stack_deployed(daemon, &new_stack, &new_tenants, prev_ver).await;

    // 7. Push-notify central `solid-vnet` router if configured.
    if let Some(vnet_url) = &daemon.config.vnet_router_url {
        notify_central_vnet(
            vnet_url,
            &daemon.config.vnet_shared_secret,
            &VnetSyncNotification::Upsert {
                stack: new_stack.clone(),
            },
        )
        .await;
    }

    // 8. Schedule cleanup of superseded release directories after in-flight drain delay.
    if !superseded_releases.is_empty() {
        let artifacts = daemon.artifacts.clone();
        let delay = daemon.old_release_cleanup_delay;
        let cleanup = async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            for (tid, old_sha) in superseded_releases {
                if let Some((_, bucket)) = artifacts.s3_client_and_bucket() {
                    solid_storage::evict_readonly_client_mounts_under(
                        &bucket,
                        &release_dir_prefix(&tid, &old_sha),
                    );
                }
                let _ = artifacts.delete_release_dir(&tid, &old_sha).await;
            }
        };
        if delay.is_zero() {
            cleanup.await;
        } else {
            tokio::spawn(cleanup);
        }
    }

    Ok(build_stack_summary(&new_stack, daemon))
}

/// Single-shot atomic stack deploy (used by MCP `solid_hosted_deploy_stack` when inline
/// `solid_base64` / `solid_url` artifacts are provided, or when updating stack config/env/networks).
pub async fn deploy_stack_oneshot(
    daemon: &SolidDaemon,
    ctx: &AuthContext,
    req: StackDeployRequest,
) -> Result<serde_json::Value> {
    let wants_upload_urls = req.create_upload_urls;
    let artifacts_map = req.services_artifacts.clone();

    let (tx_id, prep_info) = prepare_stack_deploy(daemon, ctx, req).await?;

    if wants_upload_urls {
        return Ok(prep_info);
    }

    // Stage all inline/URL artifacts; if ANY fails, abort and roll back ALL staged releases!
    for (svc_name, src) in &artifacts_map {
        let bytes_res: Result<Bytes> = async {
            if let Some(url) = src.solid_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let raw = crate::mcp::fetch_solid_https_url(url)
                    .await
                    .map_err(|e| anyhow::anyhow!(e))?;
                Ok(Bytes::from(raw))
            } else if let Some(b64) = src
                .solid_base64
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|e| anyhow::anyhow!("invalid base64 for service '{svc_name}': {e}"))?;
                Ok(Bytes::from(raw))
            } else {
                bail!("service '{svc_name}' artifact must specify solid_base64 or solid_url");
            }
        }
        .await;

        let bytes = match bytes_res {
            Ok(b) => b,
            Err(e) => {
                let _ = abort_stack_tx(daemon, &ctx.org.account_id, &tx_id).await;
                return Err(anyhow::anyhow!(
                    "stack deploy rolled back atomically: {e}"
                ));
            }
        };

        if let Err(e) = stage_stack_service_binary(daemon, &tx_id, svc_name, bytes).await {
            let _ = abort_stack_tx(daemon, &ctx.org.account_id, &tx_id).await;
            return Err(anyhow::anyhow!(
                "stack deploy rolled back atomically (service '{svc_name}' failed): {e}"
            ));
        }
    }

    let summary = commit_stack_tx(daemon, &ctx.org.account_id, &tx_id).await?;
    Ok(serde_json::to_value(summary)?)
}

/// Atomically deletes a stack and all of its services.
pub async fn delete_stack_atomic(
    daemon: &SolidDaemon,
    ctx: &AuthContext,
    stack_id_or_name: &str,
) -> Result<serde_json::Value> {
    if !ctx.user.role.can_deploy_and_edit_apps() {
        bail!("forbidden: Developer, Manager, or Owner role required to delete stacks");
    }
    let _commit_guard = daemon.stack_commit_lock.lock().await;

    let stack = daemon
        .stacks
        .get_stack(stack_id_or_name)
        .filter(|s| s.org_id == ctx.org.account_id)
        .or_else(|| {
            daemon
                .stacks
                .find_by_org_and_name(&ctx.org.account_id, stack_id_or_name)
        })
        .ok_or_else(|| anyhow::anyhow!("stack '{stack_id_or_name}' not found"))?;

    let Some(mut new_account) = daemon.accounts.get_account(&ctx.org.account_id) else {
        bail!("organisation not found");
    };

    let tenant_ids: Vec<String> = stack
        .services
        .values()
        .map(|s| s.tenant_id.clone())
        .collect();
    let mut releases_to_delete = Vec::new();
    for tid in &tenant_ids {
        new_account.owned_tenants.retain(|t| t != tid);
        new_account.unassign_tenant_slot(tid);
        if let Some(t) = daemon.registry.get_tenant(tid) {
            if let Some(sha) = t.active_release_sha256 {
                releases_to_delete.push((tid.clone(), sha));
            }
        }
    }

    if let Some(store) = &daemon.control_store {
        store
            .delete_stack_atomic(&stack.stack_id, &tenant_ids, &new_account)
            .await?;
    }

    for tid in &tenant_ids {
        if let Some(removed) = daemon.registry.remove_tenant(tid) {
            if let Some(store) = &daemon.control_store {
                for dom in removed.domains.iter().chain(removed.pending_domains.iter()) {
                    let _ = store.release_domain_lock(dom, tid).await;
                }
            }
        }
    }
    daemon.accounts.upsert_account(new_account);
    daemon.stacks.remove_stack(&stack.stack_id);

    if let Some(vnet_url) = &daemon.config.vnet_router_url {
        notify_central_vnet(
            vnet_url,
            &daemon.config.vnet_shared_secret,
            &VnetSyncNotification::Remove {
                stack_id: stack.stack_id.clone(),
            },
        )
        .await;
    }

    for (tid, sha) in releases_to_delete {
        let _ = daemon.artifacts.delete_release_dir(&tid, &sha).await;
    }

    Ok(serde_json::json!({
        "deleted": true,
        "stack_id": stack.stack_id,
        "name": stack.name,
        "removed_services": tenant_ids.len()
    }))
}

pub fn build_stack_summary(stack: &StackRecord, daemon: &SolidDaemon) -> StackDeploySummary {
    let mut services = BTreeMap::new();
    for (name, svc) in &stack.services {
        let custom_domains = daemon
            .registry
            .get_tenant(&svc.tenant_id)
            .map(|t| {
                t.domains
                    .into_iter()
                    .filter(|d| svc.public_hostname.as_deref() != Some(d.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        services.insert(
            name.clone(),
            StackServiceSummary {
                app_id: svc.tenant_id.clone(),
                hostname: svc.hostname.clone(),
                networks: svc.networks.clone(),
                public: svc.public_hostname.is_some(),
                public_port: svc.public_port.or_else(|| svc.public_hostname.as_ref().map(|_| 80)),
                tls_routed: svc.tls_routed || svc.public_hostname.is_some(),
                public_hostname: svc.public_hostname.clone(),
                public_url: svc
                    .public_hostname
                    .as_ref()
                    .map(|h| format!("https://{h}")),
                custom_domains,
                release_sha256: svc.release_sha256.clone(),
                volumes: svc.volumes.clone(),
            },
        );
    }
    StackDeploySummary {
        status: "deployed".to_string(),
        stack_id: stack.stack_id.clone(),
        name: stack.name.clone(),
        version: stack.version,
        networks: stack.networks.clone(),
        public_networks: stack.public_networks.clone(),
        volumes: stack.volumes.clone(),
        services,
    }
}

pub fn stack_detail_json(stack: &StackRecord, daemon: &SolidDaemon) -> serde_json::Value {
    let summary = build_stack_summary(stack, daemon);
    let mut svc_envs = BTreeMap::new();
    for (name, svc) in &stack.services {
        if let Some(t) = daemon.registry.get_tenant(&svc.tenant_id) {
            svc_envs.insert(
                name.clone(),
                serde_json::json!({
                    "env_vars": render_env_views(&t.env_vars),
                    "db_storage_bytes": t.db_storage_bytes,
                    "db_storage_mb": format!("{:.4}", t.db_storage_mb()),
                    "health": crate::health_sidecar::health_state_json(daemon, &t),
                }),
            );
        }
    }
    serde_json::json!({
        "stack_id": summary.stack_id,
        "name": summary.name,
        "version": summary.version,
        "owner_username": stack.owner_username,
        "networks": summary.networks,
        "public_networks": summary.public_networks,
        "volumes": summary.volumes,
        "services": summary.services,
        "service_runtime": svc_envs,
        "health_webhook": stack.health_webhook_views().into_iter().next(),
        "health_webhooks": stack.health_webhook_views(),
        "created_at_epoch_s": stack.created_at_epoch_s,
        "updated_at_epoch_s": stack.updated_at_epoch_s,
    })
}
