//! Free Per-App Health Sidecars, Deployment Rollback Gating, Periodic Monitoring,
//! and Post-Deployment / Live-Health Webhooks for `solid-hosted`.
//!
//! Design highlights:
//! - **Free**: zero slot charges, zero fuel/egress/DB billing deductions (both the sidecar
//!   itself and its probe calls to the target app at `http://sidecar/` are unmetered).
//! - **Strictly scoped sandbox**: the sidecar runs with a `10M` gas (`HEALTH_SIDECAR_MAX_FUEL_PER_CALL`)
//!   budget per call, `16 MiB` linear memory cap, `5s` timeout, disabled `solid:supervisor/control`,
//!   and a dedicated `HealthSidecarTunnel` that **ONLY** mounts the target app at `http://sidecar/`
//!   (rejecting all other hosts, HTTPS, raw TCP, and metadata/RFC1918 endpoints).
//! - **Deployment gating & atomic rollback**: when an app (standalone or inside a `solid-stack.yml`
//!   stack) has a health sidecar, a newly deployed release is staged and probed via the sidecar
//!   (initial probe + up to 12 retries with automatic backoff capped at 15s) BEFORE public activation.
//!   If the sidecar still fails after all retries, the entire deployment — including the entire
//!   stack if attached to a stack — is rolled back atomically to the previous version.
//! - **Tier-based periodic monitoring**:
//!   - Starter / Trial Starter / unassigned: once per hour (`3600s`)
//!   - Pro / Legacy Base: once per minute (`60s`)
//!   - Scale: every `15s`
//! - **Webhooks**: never called for unhealthy candidates during deployment; ONLY delivered when:
//!   1. A standalone app or entire stack activates a new deployed version (`deployment.activated` /
//!      `stack.deployment.activated`), or
//!   2. A live app or stack transitions into/out of an unhealthy state after deployment
//!      (`app.health.issue` / `app.health.recovered` / `stack.health.issue` / `stack.health.recovered`).
//!   Apps belonging to a stack always deliver **one aggregated webhook for the entire stack**.

use crate::{
    extract_release_parts, invoke_http_component, is_cwasm_filename, CachedRelease, ReleaseManifest,
    ReleaseMountSpec, SolidDaemon,
};
use anyhow::{bail, Result};
use async_trait::async_trait;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::Full;
use sha2::{Digest, Sha256};
use solid_core::{
    CapabilityCeiling, FsPolicy, NetPolicy, NetworkTunnel, Supervisor, TunnelHttpRequest,
    TunnelHttpResponse, WorkerOutcome, WorkerSpec,
};
use solid_hosted_common::{
    health_check_interval_secs_for_tier, now_epoch_s, AppHealthState, AppHealthStatus,
    HealthWebhookConfig, HealthWebhookHeader, StackRecord, TenantRecord,
    HEALTH_SIDECAR_DEPLOY_BACKOFF_SECS, HEALTH_SIDECAR_DEPLOY_MAX_RETRIES,
    HEALTH_SIDECAR_MAX_FUEL_PER_CALL, HEALTH_SIDECAR_MAX_MEMORY_BYTES, HEALTH_SIDECAR_TIMEOUT_MS,
};
use solid_hosted_s3::{release_dir_prefix, release_object_key, validate_release_rel_path};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

type HmacSha256 = Hmac<Sha256>;

const SIDECAR_LOOPBACK_HOST: &str = "sidecar";
const MAX_PROBES_PER_SIDECAR_CALL: u32 = 8;
const MAX_PROBE_BODY_BYTES: usize = 1024 * 1024;
const MAX_HEALTH_DETAIL_CHARS: usize = 512;
const MAX_WEBHOOK_HEADERS: usize = 16;
const MAX_WEBHOOK_HEADER_VALUE_BYTES: usize = 4096;
const PERIODIC_UNCHANGED_PERSIST_SECS: u64 = 300;
/// Daily reminder cadence for org-wide unconfigured/failing health digests (24 hours).
pub const ORG_HEALTH_DIGEST_INTERVAL_SECS: u64 = 86_400;
/// Cooldown between `app.funds_exhausted` lifecycle webhooks for the same app (6 hours).
pub const FUNDS_ALERT_COOLDOWN_SECS: u64 = 6 * 3_600;
/// Bounded recent event history retained per organisation for `ws://health.solid.internal/?replay=N`
/// and `GET http://health.solid.internal/events`.
const HEALTH_EVENT_RING_CAP: usize = 64;
const HEALTH_EVENT_BROADCAST_CAP: usize = 256;

/// Per-organisation real-time pub/sub hub backing `ws://health.solid.internal/` and
/// `http://health.solid.internal/events` across live Solid Hosted apps (e.g. status pages).
#[derive(Clone, Default)]
pub struct HealthEventHub {
    channels: Arc<std::sync::RwLock<HashMap<String, tokio::sync::broadcast::Sender<Arc<String>>>>>,
    recent: Arc<std::sync::RwLock<HashMap<String, std::collections::VecDeque<serde_json::Value>>>>,
}

impl HealthEventHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self, org_id: &str) -> tokio::sync::broadcast::Receiver<Arc<String>> {
        let mut map = self.channels.write().unwrap();
        let tx = map
            .entry(org_id.to_string())
            .or_insert_with(|| tokio::sync::broadcast::channel(HEALTH_EVENT_BROADCAST_CAP).0);
        tx.subscribe()
    }

    pub fn recent_events(&self, org_id: &str, limit: usize) -> Vec<serde_json::Value> {
        let cap = limit.min(HEALTH_EVENT_RING_CAP);
        if cap == 0 {
            return Vec::new();
        }
        let map = self.recent.read().unwrap();
        let Some(ring) = map.get(org_id) else {
            return Vec::new();
        };
        let skip = ring.len().saturating_sub(cap);
        ring.iter().skip(skip).cloned().collect()
    }

    pub fn publish_local(&self, org_id: &str, payload: &serde_json::Value) {
        {
            let mut recent_map = self.recent.write().unwrap();
            let ring = recent_map.entry(org_id.to_string()).or_default();
            ring.push_back(payload.clone());
            while ring.len() > HEALTH_EVENT_RING_CAP {
                ring.pop_front();
            }
        }
        let tx_opt = { self.channels.read().unwrap().get(org_id).cloned() };
        if let Some(tx) = tx_opt {
            if tx.receiver_count() > 0 {
                if let Ok(text) = serde_json::to_string(payload) {
                    let _ = tx.send(Arc::new(text));
                }
            }
        }
    }
}

/// Returns `true` if at least one app in `org_id` has enabled `ws://health.solid.internal/`.
pub fn org_has_health_ws_endpoint(daemon: &SolidDaemon, org_id: Option<&str>) -> bool {
    let Some(oid) = org_id else {
        return false;
    };
    daemon.registry.list_tenants().into_iter().any(|t| {
        t.owner_account_id.as_deref() == Some(oid) && t.enable_health_ws_endpoint
    })
}

/// Builds a redacted, secret-free live snapshot of an organisation's apps, stacks, and health
/// statuses for `ws://health.solid.internal/` initial greeting and `GET http://health.solid.internal/snapshot`.
pub fn build_org_health_snapshot(
    daemon: &SolidDaemon,
    org_id: &str,
    scope_app_id: Option<&str>,
) -> serde_json::Value {
    let org_name = daemon
        .accounts
        .get_account(org_id)
        .map(|a| a.handle.clone());
    let mut apps_raw: Vec<TenantRecord> = daemon
        .registry
        .list_tenants()
        .into_iter()
        .filter(|t| {
            t.owner_account_id.as_deref() == Some(org_id)
                && scope_app_id.map(|aid| aid == t.tenant_id).unwrap_or(true)
        })
        .collect();
    apps_raw.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
    let apps: Vec<serde_json::Value> = apps_raw
        .iter()
        .map(|t| {
            serde_json::json!({
                "app_id": t.tenant_id,
                "app_name": app_display_name(t),
                "domains": t.domains,
                "urls": app_urls(t),
                "stack_id": t.stack_id,
                "stack_service": t.stack_service,
                "release_sha256": t.active_release_sha256,
                "subscription_active": t.subscription_active,
                "assigned_package_tier": t.assigned_package_tier,
                "health": health_state_json(daemon, t),
            })
        })
        .collect();

    let stacks: Vec<serde_json::Value> = if scope_app_id.is_some() {
        Vec::new()
    } else {
        let mut list: Vec<StackRecord> = daemon
            .stacks
            .list_all()
            .into_iter()
            .filter(|s| s.org_id == org_id)
            .collect();
        list.sort_by(|a, b| a.stack_id.cmp(&b.stack_id));
        list.into_iter()
            .map(|s| {
                let svcs: Vec<serde_json::Value> = s
                    .services
                    .iter()
                    .map(|(name, svc)| {
                        let t = daemon.registry.get_tenant(&svc.tenant_id);
                        serde_json::json!({
                            "service": name,
                            "app_id": svc.tenant_id,
                            "urls": t.as_ref().map(app_urls).unwrap_or_default(),
                            "release_sha256": svc.release_sha256,
                            "health": t.as_ref().map(|r| health_state_json(daemon, r)),
                        })
                    })
                    .collect();
                serde_json::json!({
                    "stack_id": s.stack_id,
                    "stack_name": s.name,
                    "version": s.version,
                    "services": svcs,
                })
            })
            .collect()
    };

    serde_json::json!({
        "event": "org.health.snapshot",
        "timestamp_epoch_s": now_epoch_s(),
        "org_id": org_id,
        "org_name": org_name,
        "scope": if scope_app_id.is_some() { "app" } else { "org" },
        "apps": apps,
        "stacks": stacks,
    })
}

/// Delivers an org/app health or lifecycle webhook payload to all local `ws://health.solid.internal/`
/// sockets AND to any subscribed inbound client WebSockets on apps in `org_id` with
/// `enable_health_ws_endpoint == true`.
pub fn deliver_health_event_locally(
    daemon: &SolidDaemon,
    org_id: &str,
    payload: &serde_json::Value,
) {
    daemon.health_events.publish_local(org_id, payload);

    let event_app_id = payload.get("app_id").and_then(|v| v.as_str());
    let Ok(raw_bytes) = serde_json::to_vec(payload) else {
        return;
    };
    for t in daemon.registry.list_tenants() {
        if t.owner_account_id.as_deref() == Some(org_id) && t.enable_health_ws_endpoint {
            daemon
                .ws_hub
                .broadcast_health_subscribers(&t.tenant_id, event_app_id, &raw_bytes);
        }
    }
}

/// Publishes an org/app health or lifecycle event to local `ws://health.solid.internal/`
/// subscribers, local subscribed app client WebSockets, AND across all live sibling ECS
/// replicas via the authenticated internal mesh (`/v1/internal/ws/health-event`).
pub async fn publish_org_health_event(
    daemon: &SolidDaemon,
    org_id: Option<&str>,
    payload: &serde_json::Value,
) {
    let Some(oid) = org_id.filter(|s| !s.is_empty()) else {
        return;
    };
    deliver_health_event_locally(daemon, oid, payload);
    if org_has_health_ws_endpoint(daemon, Some(oid)) {
        if let Ok(raw_bytes) = serde_json::to_vec(payload) {
            daemon
                .ws_hub
                .fanout_health_event_to_mesh_peers(oid, raw_bytes)
                .await;
        }
    }
}

/// S3 release subdirectory ID for a tenant's health sidecar (`tenants/<id>/releases/sidecar-<sha>/`).
pub fn sidecar_release_key(sha256: &str) -> String {
    format!("sidecar-{sha256}")
}

/// Overlay mapping staged stack service tenants to their candidate records and compiled releases
/// during pre-activation stack health verification so inter-service vnet probes hit candidates.
#[derive(Clone, Default)]
pub(crate) struct StagedStackOverlay {
    pub stack: Option<StackRecord>,
    pub candidates: HashMap<String, (TenantRecord, CachedRelease)>,
}

/// Trigger context for a health sidecar invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthCheckTrigger {
    Deployment,
    Periodic,
    Manual,
    SidecarDeploy,
}

impl HealthCheckTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deployment => "deployment",
            Self::Periodic => "periodic",
            Self::Manual => "manual",
            Self::SidecarDeploy => "sidecar_deploy",
        }
    }
}

/// Result of a single health sidecar execution.
#[derive(Debug, Clone, serde::Serialize)]
pub struct HealthCheckOutcome {
    pub healthy: bool,
    pub status: AppHealthStatus,
    pub http_status: Option<u16>,
    pub detail: String,
    pub fuel_consumed: u64,
    pub latency_ms: u64,
}

/// Result of running the deployment health gate (initial probe + up to 12 auto-backoff retries).
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeploymentHealthReport {
    pub passed: bool,
    pub attempts: u32,
    pub retries: u32,
    pub final_outcome: HealthCheckOutcome,
}

/// Dedicated zero-trust `NetworkTunnel` attached to every health sidecar worker.
/// Strictly permits **only** HTTP requests to `http://sidecar/...`, routing them directly
/// in-process to the target app's candidate or active release with zero billing impact.
struct HealthSidecarTunnel {
    daemon: SolidDaemon,
    target_rec: TenantRecord,
    target_release: CachedRelease,
    staged_overlay: Option<Arc<StagedStackOverlay>>,
    probe_count: AtomicU32,
}

impl HealthSidecarTunnel {
    fn new(
        daemon: SolidDaemon,
        target_rec: TenantRecord,
        target_release: CachedRelease,
        staged_overlay: Option<Arc<StagedStackOverlay>>,
    ) -> Self {
        Self {
            daemon,
            target_rec,
            target_release,
            staged_overlay,
            probe_count: AtomicU32::new(0),
        }
    }
}

#[async_trait]
impl NetworkTunnel for HealthSidecarTunnel {
    async fn send_http(&self, req: TunnelHttpRequest) -> Result<TunnelHttpResponse> {
        let count = self.probe_count.fetch_add(1, Ordering::Relaxed) + 1;
        if count > MAX_PROBES_PER_SIDECAR_CALL {
            bail!(
                "health sidecar exceeded maximum {MAX_PROBES_PER_SIDECAR_CALL} HTTP probes per check"
            );
        }
        if req.body.len() > MAX_PROBE_BODY_BYTES {
            bail!("health sidecar probe request body exceeds {MAX_PROBE_BODY_BYTES} bytes");
        }

        let uri: http::Uri = req
            .uri
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid health sidecar URI '{}': {e}", req.uri))?;
        let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
        if scheme != "http" {
            bail!(
                "health sidecar may only query http://sidecar/ (scheme '{scheme}' is not permitted)"
            );
        }
        let host = uri
            .host()
            .map(solid_core::net::normalize_host)
            .unwrap_or_default();
        if host != SIDECAR_LOOPBACK_HOST {
            bail!(
                "health sidecar may only query http://sidecar/ (host '{host}' is denied)"
            );
        }
        if let Some(port) = uri.port_u16() {
            if port != 80 {
                bail!("health sidecar may only query http://sidecar/ on port 80 (port {port} denied)");
            }
        }
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");

        self.daemon
            .invoke_app_for_health_probe(
                &self.target_rec,
                &self.target_release,
                &req.method,
                path_and_query,
                &req.headers,
                &req.body,
                self.staged_overlay.as_deref(),
            )
            .await
    }
}

fn truncate_detail(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= MAX_HEALTH_DETAIL_CHARS {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(MAX_HEALTH_DETAIL_CHARS - 1).collect();
        s.push('…');
        s
    }
}

/// Evaluates an HTTP response returned by the health sidecar.
/// - `200..=299` is Healthy unless a JSON body explicitly sets `"healthy": false` or an unhealthy `"status"`.
/// - Any other HTTP status is Issue.
fn evaluate_http_sidecar_response(status: u16, body: &[u8]) -> (bool, String) {
    let body_text = String::from_utf8_lossy(body);
    let parsed_json = serde_json::from_slice::<serde_json::Value>(body).ok();
    let mut healthy = (200..=299).contains(&status);
    let mut detail = String::new();

    if let Some(ref val) = parsed_json {
        if let Some(h) = val.get("healthy").and_then(|v| v.as_bool()) {
            if !h {
                healthy = false;
            }
        }
        if let Some(st) = val.get("status").and_then(|v| v.as_str()) {
            let lower = st.trim().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "issue" | "unhealthy" | "error" | "fail" | "failed" | "degraded" | "down" | "critical"
            ) {
                healthy = false;
            }
            detail = st.trim().to_string();
        }
        if let Some(d) = val
            .get("detail")
            .or_else(|| val.get("message"))
            .or_else(|| val.get("error"))
            .and_then(|v| v.as_str())
        {
            let d = d.trim();
            if !d.is_empty() {
                detail = d.to_string();
            }
        }
    }

    if detail.is_empty() {
        let plain = body_text.trim();
        if !plain.is_empty() {
            detail = plain.to_string();
        } else if healthy {
            detail = format!("HTTP {status} OK");
        } else {
            detail = format!("Health sidecar returned HTTP {status}");
        }
    }

    (healthy, truncate_detail(&detail))
}

/// Validates and compiles a free health sidecar `.solid` bundle, stages it under
/// `tenants/<id>/releases/sidecar-<sha256>/`, attaches it to `tenant_id`, runs an immediate
/// free check if the app already has an active release, and persists the updated `TenantRecord`.
pub async fn deploy_health_sidecar(
    daemon: &SolidDaemon,
    tenant_id: &str,
    solid_bytes: Bytes,
) -> Result<(String, AppHealthState)> {
    let mut rec = daemon
        .registry
        .get_tenant(tenant_id)
        .ok_or_else(|| anyhow::anyhow!("app '{tenant_id}' not found"))?;

    let sha256 = hex::encode(Sha256::digest(&solid_bytes));
    let rel_key = sidecar_release_key(&sha256);
    let old_sidecar_sha = rec.health_sidecar_sha256.clone();

    // Validate & compile with bounded sidecar quotas (free — does NOT touch paid billing or quotas).
    let mut sidecar_quotas = solid_hosted_common::SubscriptionTier::Starter.quotas();
    sidecar_quotas.max_fuel_per_request = HEALTH_SIDECAR_MAX_FUEL_PER_CALL;
    sidecar_quotas.max_timeout_ms = HEALTH_SIDECAR_TIMEOUT_MS;
    sidecar_quotas.max_memory_bytes = HEALTH_SIDECAR_MAX_MEMORY_BYTES;

    let (entry_comp_bytes, packed_mounts, _) =
        extract_release_parts(&solid_bytes, &sidecar_quotas)?;
    let total_vfs_files: usize = packed_mounts.iter().map(|pm| pm.files.len()).sum();
    if total_vfs_files > solid_hosted_s3::MAX_RELEASE_VFS_FILES {
        bail!(
            "health sidecar VFS exceeds {} total files maximum",
            solid_hosted_s3::MAX_RELEASE_VFS_FILES
        );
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
    let signed_cwasm = daemon.sign_cwasm_cache_entry(&rel_key, &cwasm_bytes);

    // Stage expanded sidecar under `tenants/<id>/releases/sidecar-<sha256>/`.
    let stage_res: Result<ReleaseManifest> = async {
        daemon
            .artifacts
            .put_release_object(tenant_id, &rel_key, "bundle.solid", solid_bytes.clone())
            .await?;
        daemon
            .artifacts
            .put_release_object(
                tenant_id,
                &rel_key,
                "entry.wasm",
                Bytes::from(entry_comp_bytes),
            )
            .await?;

        let mut mount_specs = Vec::with_capacity(packed_mounts.len());
        for (idx, pm) in packed_mounts.iter().enumerate() {
            let sub_prefix = format!("vfs/{idx}");
            let s3_prefix = release_object_key(tenant_id, &rel_key, &sub_prefix);
            for (rel_path, file_bytes) in &pm.files {
                let clean_rel = rel_path.trim_start_matches('/');
                if clean_rel.is_empty() || is_cwasm_filename(clean_rel) {
                    continue;
                }
                daemon
                    .artifacts
                    .put_release_object(
                        tenant_id,
                        &rel_key,
                        &format!("{sub_prefix}/{clean_rel}"),
                        Bytes::from(file_bytes.clone()),
                    )
                    .await?;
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
                &rel_key,
                Bytes::from(signed_cwasm),
            )
            .await?;

        let manifest = ReleaseManifest {
            version: 1,
            sha256: rel_key.clone(),
            exports_http,
            mounts: mount_specs,
            has_playground: false,
        };
        let manifest_bytes = Bytes::from(serde_json::to_vec(&manifest)?);
        daemon
            .artifacts
            .put_release_object(tenant_id, &rel_key, "manifest.json", manifest_bytes)
            .await?;
        Ok(manifest)
    }
    .await;

    let manifest = match stage_res {
        Ok(m) => m,
        Err(e) => {
            if old_sidecar_sha.as_deref() != Some(sha256.as_str()) {
                let _ = daemon.artifacts.delete_release_dir(tenant_id, &rel_key).await;
            }
            return Err(e);
        }
    };

    let mounts = daemon
        .build_release_vfs_mounts(tenant_id, &rel_key, &manifest.mounts)
        .await?;
    let cached_sidecar = CachedRelease {
        component: compiled,
        mounts,
        exports_http,
        playground: None,
    };
    daemon
        .release_cache
        .lock()
        .unwrap()
        .put((tenant_id.to_string(), rel_key.clone()), cached_sidecar.clone());

    rec.health_sidecar_sha256 = Some(sha256.clone());

    // If the app already has a deployed live release, probe it immediately (free) so the Console
    // immediately displays `Healthy` or `Issue` without waiting for the next periodic tick.
    let prev_status = rec.health_state.status;
    if let Some(active_sha) = rec.active_release_sha256.clone() {
        if let Ok(active_rel) = daemon.load_cached_release(&rec).await {
            let outcome = run_single_health_check(
                daemon,
                &rec,
                &active_sha,
                &active_rel,
                &cached_sidecar,
                HealthCheckTrigger::SidecarDeploy,
                1,
                None,
            )
            .await;
            apply_outcome_to_state(&mut rec.health_state, &active_sha, &outcome, now_epoch_s());
        }
    } else {
        rec.health_state = AppHealthState::default();
    }

    daemon.registry.upsert_tenant(rec.clone());
    if let Some(store) = &daemon.control_store {
        store.save_tenant(&rec).await?;
    }

    // If a live app is immediately discovered to have an Issue, notify the live-health webhook.
    if rec.active_release_sha256.is_some()
        && rec.health_state.status == AppHealthStatus::Issue
        && prev_status != AppHealthStatus::Issue
    {
        notify_live_health_transition(daemon, &rec, prev_status).await;
    }

    // Clean up superseded sidecar directory.
    if let Some(prev_sha) = old_sidecar_sha.filter(|p| p != &sha256) {
        let prev_key = sidecar_release_key(&prev_sha);
        daemon
            .release_cache
            .lock()
            .unwrap()
            .pop(&(tenant_id.to_string(), prev_key.clone()));
        let artifacts = daemon.artifacts.clone();
        let tid = tenant_id.to_string();
        tokio::spawn(async move {
            if let Some((_, bucket)) = artifacts.s3_client_and_bucket() {
                solid_storage::evict_readonly_client_mounts_under(
                    &bucket,
                    &release_dir_prefix(&tid, &prev_key),
                );
            }
            let _ = artifacts.delete_release_dir(&tid, &prev_key).await;
        });
    }

    Ok((sha256, rec.health_state))
}

/// Detaches and deletes an app's health sidecar.
pub async fn delete_health_sidecar(daemon: &SolidDaemon, tenant_id: &str) -> Result<bool> {
    let mut rec = daemon
        .registry
        .get_tenant(tenant_id)
        .ok_or_else(|| anyhow::anyhow!("app '{tenant_id}' not found"))?;
    let prev = rec.health_sidecar_sha256.take();
    rec.health_state = AppHealthState::default();
    daemon.registry.upsert_tenant(rec.clone());
    if let Some(store) = &daemon.control_store {
        store.save_tenant(&rec).await?;
    }
    if let Some(prev_sha) = prev {
        let prev_key = sidecar_release_key(&prev_sha);
        daemon
            .release_cache
            .lock()
            .unwrap()
            .pop(&(tenant_id.to_string(), prev_key.clone()));
        let _ = daemon
            .artifacts
            .delete_release_dir(tenant_id, &prev_key)
            .await;
        return Ok(true);
    }
    Ok(false)
}

/// Loads a compiled health sidecar component from local LRU or S3 (`sidecar-<sha256>`).
pub(crate) async fn load_cached_sidecar(
    daemon: &SolidDaemon,
    tenant_id: &str,
    sidecar_sha: &str,
) -> Result<CachedRelease> {
    let rel_key = sidecar_release_key(sidecar_sha);
    let cache_key = (tenant_id.to_string(), rel_key.clone());
    let tid = tenant_id.to_string();
    let sha_owned = sidecar_sha.to_string();
    daemon
        .load_release_singleflight(cache_key.clone(), move |d| async move {
            load_cached_sidecar_uncached(&d, &tid, &sha_owned, &rel_key, cache_key).await
        })
        .await
}

async fn load_cached_sidecar_uncached(
    daemon: &SolidDaemon,
    tenant_id: &str,
    sidecar_sha: &str,
    rel_key: &str,
    cache_key: (String, String),
) -> Result<CachedRelease> {
    let manifest_bytes = daemon
        .artifacts
        .get_release_object(tenant_id, rel_key, "manifest.json")
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!("health sidecar '{sidecar_sha}' manifest not found for '{tenant_id}'")
        })?;
    let manifest: ReleaseManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.sha256 != rel_key {
        bail!("health sidecar manifest sha256 mismatch for '{tenant_id}'");
    }

    let cached_comp = match daemon
        .artifacts
        .get_csolid(&daemon.target_triple, &daemon.csolid_cache_tag, rel_key)
        .await
    {
        Ok(Some(cwasm)) => match daemon.verify_cwasm_cache_entry(rel_key, &cwasm) {
            Some(verified) => unsafe { daemon.engine.deserialize_component(verified) }.ok(),
            None => None,
        },
        _ => None,
    };

    let component = if let Some(c) = cached_comp {
        c
    } else {
        let entry_wasm = daemon
            .artifacts
            .get_release_object(tenant_id, rel_key, "entry.wasm")
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("health sidecar entry.wasm missing for '{tenant_id}'")
            })?;
        daemon.jit_compilations.fetch_add(1, Ordering::Relaxed);
        let (comp, cwasm_bytes, _) = daemon
            .compile_and_serialize_offloaded(entry_wasm.to_vec())
            .await?;
        let signed = daemon.sign_cwasm_cache_entry(rel_key, &cwasm_bytes);
        let _ = daemon
            .artifacts
            .put_csolid(
                &daemon.target_triple,
                &daemon.csolid_cache_tag,
                rel_key,
                Bytes::from(signed),
            )
            .await;
        comp
    };

    let mounts = daemon
        .build_release_vfs_mounts(tenant_id, rel_key, &manifest.mounts)
        .await?;
    let entry = CachedRelease {
        component,
        mounts,
        exports_http: manifest.exports_http,
        playground: None,
    };
    daemon
        .release_cache
        .lock()
        .unwrap()
        .put(cache_key, entry.clone());
    Ok(entry)
}

/// Runs ONE free health sidecar invocation (strictly bounded to 10M gas / 16 MiB / 5s,
/// mounting ONLY the target app at `http://sidecar/`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_single_health_check(
    daemon: &SolidDaemon,
    target_rec: &TenantRecord,
    target_release_sha: &str,
    target_release: &CachedRelease,
    sidecar_release: &CachedRelease,
    trigger: HealthCheckTrigger,
    attempt: u32,
    staged_overlay: Option<Arc<StagedStackOverlay>>,
) -> HealthCheckOutcome {
    let started = Instant::now();
    let ceiling = CapabilityCeiling {
        allow_host_fs: false,
        allow_raw_net: false,
        allowed_net_rules: None,
        max_fuel: Some(HEALTH_SIDECAR_MAX_FUEL_PER_CALL),
        max_memory_bytes: Some(HEALTH_SIDECAR_MAX_MEMORY_BYTES),
        max_timeout: Some(Duration::from_millis(HEALTH_SIDECAR_TIMEOUT_MS)),
        zero_ambient_authority: false,
    };

    let sup = Supervisor::new_with_ceiling(daemon.engine.clone(), ceiling)
        .with_supervisor_control(false);
    sup.add_extension(Arc::new(solid_crypto::CryptoExtension::default()));

    let tunnel = Arc::new(HealthSidecarTunnel::new(
        daemon.clone(),
        target_rec.clone(),
        target_release.clone(),
        staged_overlay,
    ));
    let fs_policy = if sidecar_release.mounts.is_empty() {
        FsPolicy::Deny
    } else {
        FsPolicy::MountTable(sidecar_release.mounts.clone())
    };
    let env = vec![
        ("SOLID_SIDECAR_URL".to_string(), "http://sidecar/".to_string()),
        ("SOLID_APP_ID".to_string(), target_rec.tenant_id.clone()),
        (
            "SOLID_RELEASE_SHA256".to_string(),
            target_release_sha.to_string(),
        ),
        (
            "SOLID_HEALTH_TRIGGER".to_string(),
            trigger.as_str().to_string(),
        ),
        ("SOLID_HEALTH_ATTEMPT".to_string(), attempt.to_string()),
    ];

    let spec = WorkerSpec::from_component(sidecar_release.component.clone())
        .with_env(env)
        .with_fs_policy(fs_policy)
        .with_net_policy(NetPolicy::Tunnel(tunnel))
        .with_fuel(HEALTH_SIDECAR_MAX_FUEL_PER_CALL)
        .with_timeout(Duration::from_millis(HEALTH_SIDECAR_TIMEOUT_MS))
        .with_max_memory_bytes(HEALTH_SIDECAR_MAX_MEMORY_BYTES)
        .with_capture_stdio(true);

    if sidecar_release.exports_http {
        let headers = vec![
            ("host".to_string(), "health-sidecar.internal".to_string()),
            (
                "x-solid-health-trigger".to_string(),
                trigger.as_str().to_string(),
            ),
            ("x-solid-app-id".to_string(), target_rec.tenant_id.clone()),
            (
                "x-solid-release-sha256".to_string(),
                target_release_sha.to_string(),
            ),
            ("x-solid-attempt".to_string(), attempt.to_string()),
        ];
        let timeout = Duration::from_millis(HEALTH_SIDECAR_TIMEOUT_MS + 1_000);
        match invoke_http_component(&sup, spec, "GET", "/health", &headers, &[], timeout).await {
            Ok(resp) => {
                let (healthy, detail) = evaluate_http_sidecar_response(resp.status, &resp.body);
                HealthCheckOutcome {
                    healthy,
                    status: if healthy {
                        AppHealthStatus::Healthy
                    } else {
                        AppHealthStatus::Issue
                    },
                    http_status: Some(resp.status),
                    detail,
                    fuel_consumed: resp.fuel_consumed,
                    latency_ms: started.elapsed().as_millis() as u64,
                }
            }
            Err(e) => {
                let msg = format!("{e:#}");
                let detail = if msg.to_ascii_lowercase().contains("fuel") {
                    "Health sidecar exceeded 10M gas limit".to_string()
                } else if msg.to_ascii_lowercase().contains("timed out")
                    || msg.to_ascii_lowercase().contains("epoch")
                {
                    "Health sidecar timed out".to_string()
                } else {
                    truncate_detail(&format!("Health sidecar error: {msg}"))
                };
                HealthCheckOutcome {
                    healthy: false,
                    status: AppHealthStatus::Issue,
                    http_status: None,
                    detail,
                    fuel_consumed: HEALTH_SIDECAR_MAX_FUEL_PER_CALL.min(0),
                    latency_ms: started.elapsed().as_millis() as u64,
                }
            }
        }
    } else {
        match sup.run_component(spec).await {
            Ok(report) => {
                let fuel = report.fuel_consumed.unwrap_or(0);
                let healthy = report.outcome == WorkerOutcome::Completed;
                let stdout = String::from_utf8_lossy(&report.stdout);
                let stderr = String::from_utf8_lossy(&report.stderr);
                let detail = if healthy {
                    let s = stdout.trim();
                    if s.is_empty() {
                        "Healthy (exit 0)".to_string()
                    } else {
                        truncate_detail(s)
                    }
                } else {
                    match report.outcome {
                        WorkerOutcome::OutOfFuel => {
                            "Health sidecar exceeded 10M gas limit".to_string()
                        }
                        WorkerOutcome::TimedOut => "Health sidecar timed out".to_string(),
                        _ => {
                            let err_s = stderr.trim();
                            if !err_s.is_empty() {
                                truncate_detail(err_s)
                            } else {
                                format!("Health sidecar exited with {:?}", report.outcome)
                            }
                        }
                    }
                };
                HealthCheckOutcome {
                    healthy,
                    status: if healthy {
                        AppHealthStatus::Healthy
                    } else {
                        AppHealthStatus::Issue
                    },
                    http_status: None,
                    detail,
                    fuel_consumed: fuel,
                    latency_ms: started.elapsed().as_millis() as u64,
                }
            }
            Err(e) => HealthCheckOutcome {
                healthy: false,
                status: AppHealthStatus::Issue,
                http_status: None,
                detail: truncate_detail(&format!("Health sidecar failed: {e:#}")),
                fuel_consumed: 0,
                latency_ms: started.elapsed().as_millis() as u64,
            },
        }
    }
}

pub fn apply_outcome_to_state(
    state: &mut AppHealthState,
    release_sha: &str,
    outcome: &HealthCheckOutcome,
    now_s: u64,
) {
    state.status = outcome.status;
    state.last_checked_at_epoch_s = now_s;
    state.last_http_status = outcome.http_status;
    state.detail = Some(outcome.detail.clone());
    state.last_fuel_consumed = outcome.fuel_consumed;
    state.last_latency_ms = outcome.latency_ms;
    state.checked_release_sha256 = Some(release_sha.to_string());
    if outcome.healthy {
        state.last_healthy_at_epoch_s = now_s;
        state.consecutive_failures = 0;
    } else {
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
    }
}

/// Computes the deployment retry backoff delay list (12 retries with auto-backoff up to 15s,
/// overridable in unit tests via `SolidDaemon::set_health_deploy_backoff_for_tests`).
fn deploy_backoff_schedule(daemon: &SolidDaemon) -> Vec<Duration> {
    if let Some(custom) = daemon.health_deploy_backoff_override.read().unwrap().clone() {
        return custom;
    }
    HEALTH_SIDECAR_DEPLOY_BACKOFF_SECS
        .iter()
        .take(HEALTH_SIDECAR_DEPLOY_MAX_RETRIES as usize)
        .map(|&s| Duration::from_secs(s))
        .collect()
}

/// Runs the pre-activation deployment health gate against a staged candidate release.
///
/// - Executes attempt #1 immediately, then up to 12 retries with automatic exponential backoff.
/// - Never fires any webhook on unhealthy deployment probes (per spec: webhooks are only sent
///   when a live app becomes unhealthy after deployment, or when a new version activates live).
pub(crate) async fn run_deployment_health_gate(
    daemon: &SolidDaemon,
    target_rec: &TenantRecord,
    candidate_sha: &str,
    candidate_release: &CachedRelease,
    sidecar_sha: &str,
    staged_overlay: Option<Arc<StagedStackOverlay>>,
) -> Result<DeploymentHealthReport> {
    let sidecar_release = load_cached_sidecar(daemon, &target_rec.tenant_id, sidecar_sha).await?;
    let schedule = deploy_backoff_schedule(daemon);
    let max_retries = schedule.len() as u32;

    let mut attempt: u32 = 1;
    let mut outcome = run_single_health_check(
        daemon,
        target_rec,
        candidate_sha,
        candidate_release,
        &sidecar_release,
        HealthCheckTrigger::Deployment,
        attempt,
        staged_overlay.clone(),
    )
    .await;

    if outcome.healthy {
        return Ok(DeploymentHealthReport {
            passed: true,
            attempts: attempt,
            retries: 0,
            final_outcome: outcome,
        });
    }

    for (idx, delay) in schedule.into_iter().enumerate() {
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        attempt = (idx as u32) + 2;
        outcome = run_single_health_check(
            daemon,
            target_rec,
            candidate_sha,
            candidate_release,
            &sidecar_release,
            HealthCheckTrigger::Deployment,
            attempt,
            staged_overlay.clone(),
        )
        .await;
        if outcome.healthy {
            return Ok(DeploymentHealthReport {
                passed: true,
                attempts: attempt,
                retries: (idx as u32) + 1,
                final_outcome: outcome,
            });
        }
    }

    Ok(DeploymentHealthReport {
        passed: false,
        attempts: attempt,
        retries: max_retries,
        final_outcome: outcome,
    })
}

/// Runs an immediate on-demand free health check against an app's currently active live release,
/// persists the updated status, and triggers the live-health webhook on status transitions.
pub async fn run_manual_health_check(
    daemon: &SolidDaemon,
    tenant_id: &str,
) -> Result<(AppHealthState, HealthCheckOutcome)> {
    let mut rec = daemon
        .registry
        .get_tenant(tenant_id)
        .ok_or_else(|| anyhow::anyhow!("app '{tenant_id}' not found"))?;
    let sidecar_sha = rec
        .health_sidecar_sha256
        .clone()
        .ok_or_else(|| anyhow::anyhow!("app '{tenant_id}' does not have a health sidecar deployed"))?;
    let active_sha = rec
        .active_release_sha256
        .clone()
        .ok_or_else(|| anyhow::anyhow!("app '{tenant_id}' does not have an active deployed release"))?;

    let sidecar_release = load_cached_sidecar(daemon, tenant_id, &sidecar_sha).await?;
    let active_release = daemon.load_cached_release(&rec).await?;
    let outcome = run_single_health_check(
        daemon,
        &rec,
        &active_sha,
        &active_release,
        &sidecar_release,
        HealthCheckTrigger::Manual,
        1,
        None,
    )
    .await;

    let prev_status = rec.health_state.status;
    apply_outcome_to_state(&mut rec.health_state, &active_sha, &outcome, now_epoch_s());
    daemon.registry.upsert_tenant(rec.clone());
    if let Some(store) = &daemon.control_store {
        store.save_tenant(&rec).await?;
    }

    if should_notify_live_transition(prev_status, rec.health_state.status) {
        notify_live_health_transition(daemon, &rec, prev_status).await;
    }

    Ok((rec.health_state, outcome))
}

fn should_notify_live_transition(prev: AppHealthStatus, next: AppHealthStatus) -> bool {
    (next == AppHealthStatus::Issue && prev != AppHealthStatus::Issue)
        || (next == AppHealthStatus::Healthy && prev == AppHealthStatus::Issue)
}

/// Computes the effective periodic health check interval for a tenant based on its assigned slot tier.
pub fn effective_health_interval_secs(daemon: &SolidDaemon, rec: &TenantRecord) -> u64 {
    let slot_tier = rec
        .owner_account_id
        .as_deref()
        .and_then(|oid| daemon.accounts.get_account(oid))
        .and_then(|org| org.slot_for_tenant(&rec.tenant_id).map(|s| s.tier))
        .or(rec.assigned_package_tier);
    health_check_interval_secs_for_tier(slot_tier)
}

/// Selects the single owning cluster replica for `(shard_key, time_bucket)` using
/// Highest-Random-Weight (Rendezvous) SHA-256 hashing.
///
/// Properties:
/// - **Even cluster distribution:** Apps and stacks spread evenly across all live replicas
///   rather than piling onto a single node.
/// - **Cross-node rotation over time:** Varying `time_bucket` (`now_s / interval`) rotates
///   ownership across replicas on consecutive cadence windows even for a single app.
/// - **Minimal reshuffling on scale/Spot events:** Joining or draining a node only reassigns
///   `~1/N` of shards.
pub fn select_health_owner_replica<'a>(
    replicas: &'a [String],
    shard_key: &str,
    time_bucket: u64,
) -> Option<&'a str> {
    let mut best: Option<([u8; 32], &'a str)> = None;
    for rid in replicas {
        let mut h = Sha256::new();
        h.update(b"solid-health-shard:v1:");
        h.update(shard_key.as_bytes());
        h.update(b":");
        h.update(time_bucket.to_be_bytes());
        h.update(b":");
        h.update(rid.as_bytes());
        let digest: [u8; 32] = h.finalize().into();
        match best {
            None => best = Some((digest, rid.as_str())),
            Some((best_digest, best_rid)) => {
                if digest > best_digest || (digest == best_digest && rid.as_str() > best_rid) {
                    best = Some((digest, rid.as_str()));
                }
            }
        }
    }
    best.map(|(_, rid)| rid)
}

/// Atomically claims the cluster-wide health check lease for `(lease_key, time_bucket)` so
/// **strictly at most one** node executes a health check per app per interval across the entire
/// cluster — even during rolling deploys, autoscaling, or split-brain peer views.
async fn try_claim_health_check_slot(
    daemon: &SolidDaemon,
    lease_key: &str,
    time_bucket: u64,
    now_s: u64,
    interval_secs: u64,
) -> bool {
    if let Some(store) = &daemon.control_store {
        match store
            .claim_health_check_bucket(
                lease_key,
                time_bucket,
                now_s,
                interval_secs,
                &daemon.replica_id,
            )
            .await
        {
            Ok(claimed) => return claimed,
            Err(e) => {
                tracing::warn!(
                    lease_key,
                    "cluster health check lease claim failed; skipping to avoid duplicate probes: {e:#}"
                );
                return false;
            }
        }
    }

    let min_gap = interval_secs.saturating_sub(3).max(1);
    let min_prev_ts = now_s.saturating_sub(min_gap);
    let mut map = daemon.local_health_leases.lock().unwrap();
    if let Some(&(prev_bucket, prev_ts)) = map.get(lease_key) {
        if prev_bucket >= time_bucket || prev_ts > min_prev_ts {
            return false;
        }
    }
    map.insert(lease_key.to_string(), (time_bucket, now_s));
    true
}

/// Executes one sweep of the periodic health sidecar monitor across all live apps with sidecars.
/// - **Distributed across the cluster (no single-node bottleneck, zero duplicates):**
///   1. Rendezvous-hashes each standalone app (`app:<id>`) or whole stack (`stack:<id>`) across
///      all live ECS replicas so every replica shares health-check load evenly and rotates over
///      consecutive cadence windows.
///   2. Atomically claims a per-app DynamoDB lease (`HEALTH_LEASE#app:<id>`) before running the
///      sidecar so **strictly one** health check runs per app per interval across the entire
///      cluster, even during rolling updates, autoscaling, or brief clock skew.
/// - Respects per-tier cadence: Starter/Trial = 1/hr (3600s), Pro = 1/min (60s), Scale = 15s.
/// - Persists immediately on any status transition (and at most every 5 min when unchanged so
///   DynamoDB RCU stays near zero on Scale apps).
/// - Groups apps belonging to the same stack onto the same owning replica so a stack delivers
///   **one aggregated webhook**.
pub async fn run_periodic_health_checks_once(daemon: &SolidDaemon, now_s: u64) -> usize {
    if daemon.is_draining() {
        return 0;
    }

    let replicas = daemon.cluster_replicas();
    let tenants = daemon.registry.list_tenants();
    let mut checked = 0usize;
    let mut stack_transitions: HashMap<String, Vec<String>> = HashMap::new();

    // Compute per-stack minimum cadence so every service in a stack shares the exact same
    // shard owner within a sweep (preserving single aggregated stack webhook delivery).
    let mut stack_min_intervals: HashMap<String, u64> = HashMap::new();
    for rec in &tenants {
        if rec.health_sidecar_sha256.is_none()
            || rec.active_release_sha256.is_none()
            || !rec.subscription_active
        {
            continue;
        }
        if let Some(ref sid) = rec.stack_id {
            let iv = effective_health_interval_secs(daemon, rec).max(1);
            stack_min_intervals
                .entry(sid.clone())
                .and_modify(|cur| *cur = (*cur).min(iv))
                .or_insert(iv);
        }
    }

    for rec in tenants {
        let Some(sidecar_sha) = rec.health_sidecar_sha256.clone() else {
            continue;
        };
        let Some(active_sha) = rec.active_release_sha256.clone() else {
            continue;
        };
        if !rec.subscription_active {
            continue;
        }
        let interval = effective_health_interval_secs(daemon, &rec).max(1);

        // 1. Cluster sharding: only the Rendezvous-selected owner replica handles this shard.
        let (shard_key, shard_bucket) = if let Some(ref sid) = rec.stack_id {
            let siv = stack_min_intervals.get(sid).copied().unwrap_or(interval);
            (format!("stack:{sid}"), now_s / siv)
        } else {
            (format!("app:{}", rec.tenant_id), now_s / interval)
        };
        if select_health_owner_replica(&replicas, &shard_key, shard_bucket)
            != Some(daemon.replica_id.as_str())
        {
            continue;
        }

        // 2. Fast local cadence check before touching any distributed lease.
        if rec.health_state.last_checked_at_epoch_s > 0
            && now_s.saturating_sub(rec.health_state.last_checked_at_epoch_s) < interval
        {
            continue;
        }

        // 3. Atomic cluster-wide deduplication lease: strictly one check per app per interval!
        let app_bucket = now_s / interval;
        let lease_key = format!("app:{}", rec.tenant_id);
        if !try_claim_health_check_slot(daemon, &lease_key, app_bucket, now_s, interval).await {
            continue;
        }

        let Ok(sidecar_release) = load_cached_sidecar(daemon, &rec.tenant_id, &sidecar_sha).await
        else {
            continue;
        };
        let Ok(active_release) = daemon.load_cached_release(&rec).await else {
            continue;
        };

        let outcome = run_single_health_check(
            daemon,
            &rec,
            &active_sha,
            &active_release,
            &sidecar_release,
            HealthCheckTrigger::Periodic,
            1,
            None,
        )
        .await;
        checked += 1;

        // Re-read latest record before saving so we never clobber a concurrent deployment.
        let Some(mut latest) = daemon.registry.get_tenant(&rec.tenant_id) else {
            continue;
        };
        if latest.active_release_sha256.as_deref() != Some(active_sha.as_str()) {
            continue;
        }
        let mut prev_status = latest.health_state.status;
        let prev_checked = latest.health_state.last_checked_at_epoch_s;
        apply_outcome_to_state(&mut latest.health_state, &active_sha, &outcome, now_s);
        daemon.registry.upsert_tenant(latest.clone());

        let mut status_changed = prev_status != latest.health_state.status;
        let persist_periodic = now_s.saturating_sub(prev_checked) >= PERIODIC_UNCHANGED_PERSIST_SECS;
        if (status_changed || persist_periodic) && daemon.control_store.is_some() {
            if let Some(store) = &daemon.control_store {
                // On a status transition, strongly-read DynamoDB once to deduplicate webhooks if
                // a sibling replica already persisted the same transition during membership churn.
                if status_changed {
                    if let Ok(Some(db_rec)) = store.load_tenant_consistent(&latest.tenant_id).await {
                        if db_rec.active_release_sha256.as_deref() == Some(active_sha.as_str()) {
                            prev_status = db_rec.health_state.status;
                            status_changed = prev_status != latest.health_state.status;
                        }
                    }
                }
                if let Err(e) = store.save_tenant(&latest).await {
                    tracing::warn!(tenant = %latest.tenant_id, "failed to persist periodic health state: {e:#}");
                }
            }
        }

        if status_changed && should_notify_live_transition(prev_status, latest.health_state.status)
        {
            if let Some(stack_id) = latest.stack_id.clone() {
                stack_transitions
                    .entry(stack_id)
                    .or_default()
                    .push(latest.tenant_id.clone());
            } else {
                notify_standalone_live_health(daemon, &latest, prev_status).await;
            }
        }
    }

    // Deliver ONE aggregated webhook per stack that had live health state transition(s).
    for (stack_id, changed_tenants) in stack_transitions {
        if let Some(stack) = daemon.stacks.get_stack(&stack_id) {
            notify_stack_live_health(daemon, &stack, &changed_tenants).await;
        }
    }

    // Dispatch any due 24-hour organisation health digests (unconfigured/failing apps).
    let _ = maybe_send_org_daily_health_digests(daemon, now_s).await;

    checked
}

/// Dispatches a daily (`24h`) organisation-wide reminder (`org.health.daily_digest`) to each
/// organisation with an org-wide `health_webhook` configured whenever at least one app in that
/// organisation either has no health sidecar configured (`unconfigured_apps`) or is currently
/// failing (`failing_apps`).
///
/// Uses atomic DynamoDB CAS on `AccountRecord.last_health_digest_epoch_s` so multiple ECS
/// replicas racing at the 24-hour boundary never deliver duplicate daily digests.
pub async fn maybe_send_org_daily_health_digests(daemon: &SolidDaemon, now_s: u64) -> usize {
    if daemon.is_draining() {
        return 0;
    }
    let replicas = daemon.cluster_replicas();
    let day_bucket = now_s / ORG_HEALTH_DIGEST_INTERVAL_SECS;
    let accounts = daemon.accounts.list_accounts();
    let mut sent = 0usize;

    for org in accounts {
        let webhooks = org.all_health_webhooks();
        let has_ws_stream = org_has_health_ws_endpoint(daemon, Some(&org.account_id));
        if webhooks.is_empty() && !has_ws_stream {
            continue;
        }
        if select_health_owner_replica(&replicas, &format!("org-digest:{}", org.account_id), day_bucket)
            != Some(daemon.replica_id.as_str())
        {
            continue;
        }
        if org.last_health_digest_epoch_s > 0
            && now_s.saturating_sub(org.last_health_digest_epoch_s)
                < ORG_HEALTH_DIGEST_INTERVAL_SECS
        {
            continue;
        }

        let mut org_apps: Vec<TenantRecord> = daemon
            .registry
            .list_tenants()
            .into_iter()
            .filter(|t| t.owner_account_id.as_deref() == Some(org.account_id.as_str()))
            .collect();
        org_apps.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));

        let mut failing_apps = Vec::new();
        let mut unconfigured_apps = Vec::new();
        let mut healthy_count = 0usize;
        let mut unknown_count = 0usize;

        for app in &org_apps {
            if app.health_sidecar_sha256.is_none() {
                unconfigured_apps.push(serde_json::json!({
                    "app_id": app.tenant_id,
                    "app_name": app_display_name(app),
                    "domains": app.domains,
                    "urls": app_urls(app),
                    "release_sha256": app.active_release_sha256,
                    "stack_id": app.stack_id,
                    "status": "none",
                }));
            } else {
                match app.health_state.status {
                    AppHealthStatus::Issue => {
                        failing_apps.push(serde_json::json!({
                            "app_id": app.tenant_id,
                            "app_name": app_display_name(app),
                            "domains": app.domains,
                            "urls": app_urls(app),
                            "release_sha256": app.active_release_sha256,
                            "stack_id": app.stack_id,
                            "status": "issue",
                            "detail": app.health_state.detail,
                            "consecutive_failures": app.health_state.consecutive_failures,
                            "last_checked_at_epoch_s": app.health_state.last_checked_at_epoch_s,
                            "last_http_status": app.health_state.last_http_status,
                        }));
                    }
                    AppHealthStatus::Healthy => healthy_count += 1,
                    AppHealthStatus::Unknown => unknown_count += 1,
                }
            }
        }

        // Stay silent when every app in the organisation is configured and healthy.
        if failing_apps.is_empty() && unconfigured_apps.is_empty() {
            continue;
        }

        // Atomically claim the 24-hour digest slot before delivering so sibling ECS replicas
        // cannot emit duplicate reminders.
        let claimed = if let Some(store) = &daemon.control_store {
            match store
                .update_account_cas(&org.account_id, |acc| {
                    if acc.all_health_webhooks().is_empty() && !has_ws_stream {
                        anyhow::bail!("webhook_removed");
                    }
                    if acc.last_health_digest_epoch_s > 0
                        && now_s.saturating_sub(acc.last_health_digest_epoch_s)
                            < ORG_HEALTH_DIGEST_INTERVAL_SECS
                    {
                        anyhow::bail!("digest_already_sent");
                    }
                    acc.last_health_digest_epoch_s = now_s;
                    Ok(())
                })
                .await
            {
                Ok(Some(updated)) => {
                    daemon.accounts.upsert_account(updated);
                    true
                }
                _ => false,
            }
        } else {
            match daemon.accounts.get_account(&org.account_id) {
                Some(mut latest)
                    if (!latest.all_health_webhooks().is_empty() || has_ws_stream)
                        && (latest.last_health_digest_epoch_s == 0
                            || now_s.saturating_sub(latest.last_health_digest_epoch_s)
                                >= ORG_HEALTH_DIGEST_INTERVAL_SECS) =>
                {
                    latest.last_health_digest_epoch_s = now_s;
                    daemon.accounts.upsert_account(latest);
                    true
                }
                _ => false,
            }
        };
        if !claimed {
            continue;
        }

        let payload = serde_json::json!({
            "event": "org.health.daily_digest",
            "timestamp_epoch_s": now_s,
            "org_id": org.account_id,
            "org_name": org.handle,
            "total_apps": org_apps.len(),
            "healthy_count": healthy_count,
            "unknown_count": unknown_count,
            "failing_count": failing_apps.len(),
            "unconfigured_count": unconfigured_apps.len(),
            "failing_apps": failing_apps,
            "unconfigured_apps": unconfigured_apps,
        });

        publish_org_health_event(daemon, Some(&org.account_id), &payload).await;
        let mut any_delivered = has_ws_stream;
        for wh in &webhooks {
            match deliver_health_webhook(
                daemon,
                wh,
                "org.health.daily_digest",
                ("X-Solid-Org-Id", &org.account_id),
                &payload,
            )
            .await
            {
                Ok(_) => {
                    any_delivered = true;
                }
                Err(e) => {
                    tracing::warn!(
                        org_id = %org.account_id,
                        url = %wh.url,
                        "failed to deliver org.health.daily_digest webhook: {e:#}"
                    );
                }
            }
        }
        if any_delivered {
            sent += 1;
        }
    }

    sent
}

// ============================================================================
// Health & Deployment Webhooks (Strict SSRF-Safe, Custom Headers, HMAC-Signed)
// ============================================================================

/// Validates a webhook URL, custom headers, and optional HMAC signing secret.
pub async fn validate_health_webhook_config(
    raw_url: &str,
    headers: &BTreeMap<String, String>,
    secret: Option<&str>,
    allow_loopback: bool,
) -> std::result::Result<HealthWebhookConfig, String> {
    let url = raw_url.trim();
    if url.is_empty() || url.len() > 2048 {
        return Err("webhook url must be 1..=2048 characters".into());
    }
    let uri: http::Uri = url
        .parse()
        .map_err(|e| format!("invalid webhook url: {e}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or("webhook url missing scheme")?
        .to_ascii_lowercase();
    let authority = uri
        .authority()
        .map(|a| a.as_str())
        .ok_or("webhook url missing host")?;
    if authority.contains('@') {
        return Err("webhook url must not include embedded credentials".into());
    }
    let host = uri
        .host()
        .ok_or("webhook url missing host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');

    let is_loopback_host = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);

    if allow_loopback && is_loopback_host {
        if scheme != "http" && scheme != "https" {
            return Err("webhook url must use https:// (or http:// on loopback in tests)".into());
        }
    } else {
        if scheme != "https" {
            return Err("webhook url must use https://".into());
        }
        let (_, addrs) = solid_hosted_egress::validate_external_target(url)
            .await
            .map_err(|e| format!("webhook url host rejected (SSRF protection): {e}"))?;
        if addrs.is_empty() {
            return Err("webhook url host resolved to zero allowed public IP addresses".into());
        }
    }

    if headers.len() > MAX_WEBHOOK_HEADERS {
        return Err(format!(
            "at most {MAX_WEBHOOK_HEADERS} custom webhook headers are allowed"
        ));
    }
    let mut clean_headers = BTreeMap::new();
    for (raw_name, raw_val) in headers {
        let name = raw_name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err("webhook header name must be 1..=128 characters".into());
        }
        if http::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(format!("invalid HTTP webhook header name '{name}'"));
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "upgrade"
                | "te"
                | "content-type"
        ) || lower.starts_with("x-solid-")
        {
            return Err(format!("webhook header '{name}' is reserved by the platform"));
        }
        if raw_val.len() > MAX_WEBHOOK_HEADER_VALUE_BYTES
            || raw_val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(format!(
                "webhook header '{name}' value is invalid or exceeds {MAX_WEBHOOK_HEADER_VALUE_BYTES} bytes"
            ));
        }
        clean_headers.insert(
            name.to_string(),
            HealthWebhookHeader {
                value: raw_val.clone(),
                value_sealed: Some(false),
            },
        );
    }

    let clean_secret = secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    if let Some(ref s) = clean_secret {
        if s.len() > 512 {
            return Err("webhook secret must be at most 512 characters".into());
        }
    }

    Ok(HealthWebhookConfig {
        webhook_id: String::new(),
        name: None,
        url: url.to_string(),
        headers: clean_headers,
        secret: clean_secret,
        secret_sealed: Some(false),
    })
}

/// Validates an optional human-readable webhook provider label (`<= 64` printable chars).
pub fn validate_webhook_name(raw: Option<&str>) -> std::result::Result<Option<String>, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.len() > 64 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("webhook name must be 1..=64 printable characters".into());
    }
    Ok(Some(trimmed.to_string()))
}

fn sign_webhook_payload(secret: &str, timestamp: u64, body: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC-SHA256 accepts any key size");
    mac.update(format!("{timestamp}.").as_bytes());
    mac.update(body);
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("t={timestamp},v1={sig}")
}

/// Delivers a single JSON webhook POST (best-effort, 5s timeout, routed via zero-IAM `solid-egress`
/// in AWS production or pinned HTTPS / test loopback locally).
pub async fn deliver_health_webhook(
    daemon: &SolidDaemon,
    wh: &HealthWebhookConfig,
    event_name: &str,
    scope_header: (&str, &str),
    payload: &serde_json::Value,
) -> Result<u16> {
    let body_bytes = serde_json::to_vec(payload)?;
    let ts = now_epoch_s();

    let mut headers: Vec<(String, String)> = Vec::new();
    headers.push(("Content-Type".to_string(), "application/json".to_string()));
    headers.push(("User-Agent".to_string(), "solid-hosted-webhook/1.0".to_string()));
    headers.push(("X-Solid-Event".to_string(), event_name.to_string()));
    headers.push(("X-Solid-Timestamp".to_string(), ts.to_string()));
    headers.push((scope_header.0.to_string(), scope_header.1.to_string()));
    if let Some(secret) = wh.secret.as_deref().filter(|s| !s.is_empty()) {
        headers.push((
            "X-Solid-Health-Signature".to_string(),
            sign_webhook_payload(secret, ts, &body_bytes),
        ));
    }
    for (k, v) in &wh.headers {
        headers.push((k.clone(), v.value.clone()));
    }

    let uri: http::Uri = wh.url.parse()?;
    let scheme = uri.scheme_str().unwrap_or("https").to_ascii_lowercase();
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("webhook url missing host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);

    // Route public HTTPS webhooks through zero-IAM `solid-egress` when configured in ECS!
    if !is_loopback {
        if let Some(egress_url) = daemon
            .config
            .bastion_egress_url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
        {
            let env = solid_hosted_egress::BastionEgressEnvelope {
                tenant_id: format!("webhook:{}", scope_header.1),
                method: "POST".to_string(),
                uri: wh.url.clone(),
                headers,
                body_b64: solid_hosted_egress::hex_encode(&body_bytes),
            };
            let env_bytes = serde_json::to_vec(&env)?;
            let client = hyper_util::client::legacy::Client::builder(
                hyper_util::rt::TokioExecutor::new(),
            )
            .build_http::<Full<Bytes>>();
            let proxy_req = http::Request::builder()
                .method(http::Method::POST)
                .uri(egress_url)
                .header("content-type", "application/json")
                .header("x-solid-egress-auth", &daemon.config.bastion_egress_secret)
                .header("x-solid-tenant", format!("webhook:{}", scope_header.1))
                .body(Full::new(Bytes::from(env_bytes)))?;
            let resp = tokio::time::timeout(Duration::from_secs(5), client.request(proxy_req))
                .await
                .map_err(|_| anyhow::anyhow!("webhook egress delivery timed out"))??;
            let proxy_status = resp.status();
            let raw = solid_hosted_egress::collect_body_with_limit(resp.into_body(), 256 * 1024)
                .await
                .map_err(|e| anyhow::anyhow!("webhook egress reply read failed: {e}"))?;
            if !proxy_status.is_success() {
                let err_body = String::from_utf8_lossy(&raw);
                bail!(
                    "webhook egress proxy returned HTTP {}: {}",
                    proxy_status.as_u16(),
                    err_body.trim()
                );
            }
            let reply: solid_hosted_egress::BastionEgressReply = serde_json::from_slice(&raw)?;
            return Ok(reply.status);
        }
    }

    // Local / test loopback delivery (explicitly gated by `allow_loopback_health_webhooks`).
    if is_loopback {
        if !daemon.allow_loopback_health_webhooks.load(Ordering::Relaxed) {
            bail!("loopback webhook delivery is disabled");
        }
        let client =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http::<Full<Bytes>>();
        let mut rb = http::Request::builder()
            .method(http::Method::POST)
            .uri(&wh.url);
        for (k, v) in &headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        let req = rb.body(Full::new(Bytes::from(body_bytes)))?;
        let resp = tokio::time::timeout(Duration::from_secs(5), client.request(req))
            .await
            .map_err(|_| anyhow::anyhow!("loopback webhook delivery timed out"))??;
        return Ok(resp.status().as_u16());
    }

    // Direct pinned HTTPS delivery when `bastion_egress_url` is unset (e.g. local dev).
    if scheme != "https" {
        bail!("refusing non-HTTPS webhook delivery to '{host}'");
    }
    let (_, addrs) = solid_hosted_egress::validate_external_target(&wh.url).await?;
    let pinned_ip = *addrs
        .first()
        .ok_or_else(|| anyhow::anyhow!("no allowed IP for webhook host '{host}'"))?;
    let target = std::net::SocketAddr::new(pinned_ip, port);

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let tcp = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(target))
        .await
        .map_err(|_| anyhow::anyhow!("webhook TCP connect timed out"))??;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())?;
    let tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp))
        .await
        .map_err(|_| anyhow::anyhow!("webhook TLS handshake timed out"))??;

    let io = hyper_util::rt::TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let authority = uri.authority().map(|a| a.as_str()).unwrap_or(host);
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let mut rb = http::Request::builder()
        .method(http::Method::POST)
        .uri(pq)
        .header("host", authority);
    for (k, v) in &headers {
        rb = rb.header(k.as_str(), v.as_str());
    }
    let req = rb.body(Full::new(Bytes::from(body_bytes)))?;
    let resp = tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
        .await
        .map_err(|_| anyhow::anyhow!("webhook HTTP send timed out"))??;
    Ok(resp.status().as_u16())
}

/// Fires the standalone-app `deployment.activated` webhook when a new version goes live.
/// Skipped for stack apps (stacks deliver ONE aggregated webhook for the entire stack).
/// Derives a clean human-readable app name from `rec` (e.g. `app_grexie-website_48fb1...` -> `grexie-website`).
pub fn app_display_name(rec: &TenantRecord) -> String {
    if let Some(svc) = rec.stack_service.as_deref().filter(|s| !s.is_empty()) {
        return svc.to_string();
    }
    if let Some(rest) = rec.tenant_id.strip_prefix("app_") {
        if let Some((slug, suffix)) = rest.rsplit_once('_') {
            if !slug.is_empty() && suffix.len() >= 6 && suffix.chars().all(|c| c.is_ascii_hexdigit()) {
                return slug.to_string();
            }
        }
        if !rest.is_empty() {
            return rest.to_string();
        }
    }
    rec.tenant_id.clone()
}

/// Returns canonical `https://<domain>` URLs for all configured domains on an app.
pub fn app_urls(rec: &TenantRecord) -> Vec<String> {
    rec.domains
        .iter()
        .map(|d| format!("https://{}", d.trim()))
        .collect()
}

fn org_info_for_owner(
    daemon: &SolidDaemon,
    org_id: Option<&str>,
) -> (Option<String>, Option<String>, Vec<HealthWebhookConfig>) {
    let Some(oid) = org_id else {
        return (None, None, Vec::new());
    };
    match daemon.accounts.get_account(oid) {
        Some(acc) => (
            Some(acc.account_id.clone()),
            Some(acc.handle.clone()),
            acc.all_health_webhooks(),
        ),
        None => (Some(oid.to_string()), None, Vec::new()),
    }
}

/// Collects deduplicated webhook targets for a standalone app: all app-level provider webhooks
/// plus all owning organisation-wide provider webhooks (deduplicated by URL).
fn collect_standalone_webhooks(
    daemon: &SolidDaemon,
    rec: &TenantRecord,
) -> (Option<String>, Option<String>, Vec<HealthWebhookConfig>) {
    let (org_id, org_name, org_whs) =
        org_info_for_owner(daemon, rec.owner_account_id.as_deref());
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for wh in rec.all_health_webhooks() {
        if seen.insert(wh.url.clone()) {
            out.push(wh);
        }
    }
    for wh in org_whs {
        if seen.insert(wh.url.clone()) {
            out.push(wh);
        }
    }
    (org_id, org_name, out)
}

pub async fn notify_standalone_app_deployed(
    daemon: &SolidDaemon,
    rec: &TenantRecord,
    previous_sha: Option<&str>,
    new_sha: &str,
) {
    if rec.stack_id.is_some() {
        return;
    }
    let (org_id, org_name, webhooks) = collect_standalone_webhooks(daemon, rec);
    let has_ws_stream = org_has_health_ws_endpoint(daemon, org_id.as_deref());
    if webhooks.is_empty() && !has_ws_stream {
        return;
    }
    let payload = serde_json::json!({
        "event": "deployment.activated",
        "timestamp_epoch_s": now_epoch_s(),
        "org_id": org_id,
        "org_name": org_name,
        "app_id": rec.tenant_id,
        "app_name": app_display_name(rec),
        "domains": rec.domains,
        "urls": app_urls(rec),
        "release_sha256": new_sha,
        "previous_release_sha256": previous_sha,
        "health_sidecar_deployed": rec.health_sidecar_sha256.is_some(),
        "health": health_state_json(daemon, rec),
    });
    publish_org_health_event(daemon, org_id.as_deref(), &payload).await;
    for wh in webhooks {
        if let Err(e) = deliver_health_webhook(
            daemon,
            &wh,
            "deployment.activated",
            ("X-Solid-App-Id", &rec.tenant_id),
            &payload,
        )
        .await
        {
            tracing::warn!(
                tenant = %rec.tenant_id,
                url = %wh.url,
                "failed to deliver deployment.activated webhook: {e:#}"
            );
        }
    }
}

/// Collects deduplicated stack webhook targets (all stack-level webhooks, any service-level
/// webhooks, and all owning organisation-wide webhooks, so a stack delivers ONE aggregated
/// webhook per distinct provider endpoint).
fn collect_stack_webhooks(
    daemon: &SolidDaemon,
    stack: &StackRecord,
    tenants: &[TenantRecord],
) -> (Option<String>, Option<String>, Vec<HealthWebhookConfig>) {
    let (org_id, org_name, org_whs) = org_info_for_owner(daemon, Some(&stack.org_id));
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for wh in stack.all_health_webhooks() {
        if seen.insert(wh.url.clone()) {
            out.push(wh);
        }
    }
    for t in tenants {
        for wh in t.all_health_webhooks() {
            if seen.insert(wh.url.clone()) {
                out.push(wh);
            }
        }
    }
    for wh in org_whs {
        if seen.insert(wh.url.clone()) {
            out.push(wh);
        }
    }
    (org_id, org_name, out)
}

/// Fires **ONE aggregated webhook for the entire stack** when a stack deployment activates a new version.
pub async fn notify_stack_deployed(
    daemon: &SolidDaemon,
    stack: &StackRecord,
    tenants: &[TenantRecord],
    previous_version: Option<u64>,
) {
    let (org_id, org_name, webhooks) = collect_stack_webhooks(daemon, stack, tenants);
    let has_ws_stream = org_has_health_ws_endpoint(daemon, org_id.as_deref());
    if webhooks.is_empty() && !has_ws_stream {
        return;
    }
    let mut services = serde_json::Map::new();
    let mut all_urls = Vec::new();
    for (svc_name, svc) in &stack.services {
        let tenant = tenants.iter().find(|t| t.tenant_id == svc.tenant_id);
        let urls = tenant.map(app_urls).unwrap_or_else(|| {
            svc.public_hostname
                .as_ref()
                .map(|h| vec![format!("https://{h}")])
                .unwrap_or_default()
        });
        for u in &urls {
            if !all_urls.contains(u) {
                all_urls.push(u.clone());
            }
        }
        services.insert(
            svc_name.clone(),
            serde_json::json!({
                "app_id": svc.tenant_id,
                "app_name": tenant.map(app_display_name).unwrap_or_else(|| svc_name.clone()),
                "hostname": svc.hostname,
                "domains": tenant.map(|t| t.domains.clone()).unwrap_or_default(),
                "urls": urls,
                "public_url": svc.public_hostname.as_ref().map(|h| format!("https://{h}")),
                "release_sha256": svc.release_sha256,
                "health_sidecar_deployed": tenant.map(|t| t.health_sidecar_sha256.is_some()).unwrap_or(false),
                "health": tenant.map(|t| health_state_json(daemon, t)).unwrap_or(serde_json::Value::Null),
            }),
        );
    }
    let payload = serde_json::json!({
        "event": "stack.deployment.activated",
        "timestamp_epoch_s": now_epoch_s(),
        "org_id": org_id,
        "org_name": org_name,
        "stack_id": stack.stack_id,
        "stack_name": stack.name,
        "urls": all_urls,
        "version": stack.version,
        "previous_version": previous_version,
        "services": services,
    });
    publish_org_health_event(daemon, org_id.as_deref(), &payload).await;
    for wh in webhooks {
        if let Err(e) = deliver_health_webhook(
            daemon,
            &wh,
            "stack.deployment.activated",
            ("X-Solid-Stack-Id", &stack.stack_id),
            &payload,
        )
        .await
        {
            tracing::warn!(
                stack = %stack.stack_id,
                url = %wh.url,
                "failed to deliver stack.deployment.activated webhook: {e:#}"
            );
        }
    }
}

async fn notify_live_health_transition(
    daemon: &SolidDaemon,
    rec: &TenantRecord,
    prev_status: AppHealthStatus,
) {
    if let Some(stack_id) = &rec.stack_id {
        if let Some(stack) = daemon.stacks.get_stack(stack_id) {
            notify_stack_live_health(daemon, &stack, &[rec.tenant_id.clone()]).await;
            return;
        }
    }
    notify_standalone_live_health(daemon, rec, prev_status).await;
}

async fn notify_standalone_live_health(
    daemon: &SolidDaemon,
    rec: &TenantRecord,
    prev_status: AppHealthStatus,
) {
    let (org_id, org_name, webhooks) = collect_standalone_webhooks(daemon, rec);
    let has_ws_stream = org_has_health_ws_endpoint(daemon, org_id.as_deref());
    if webhooks.is_empty() && !has_ws_stream {
        return;
    }
    let event = if rec.health_state.status == AppHealthStatus::Issue {
        "app.health.issue"
    } else {
        "app.health.recovered"
    };
    let payload = serde_json::json!({
        "event": event,
        "timestamp_epoch_s": now_epoch_s(),
        "org_id": org_id,
        "org_name": org_name,
        "app_id": rec.tenant_id,
        "app_name": app_display_name(rec),
        "domains": rec.domains,
        "urls": app_urls(rec),
        "release_sha256": rec.active_release_sha256,
        "previous_status": prev_status.as_str(),
        "status": rec.health_state.status.as_str(),
        "health": health_state_json(daemon, rec),
    });
    publish_org_health_event(daemon, org_id.as_deref(), &payload).await;
    for wh in webhooks {
        if let Err(e) = deliver_health_webhook(
            daemon,
            &wh,
            event,
            ("X-Solid-App-Id", &rec.tenant_id),
            &payload,
        )
        .await
        {
            tracing::warn!(
                tenant = %rec.tenant_id,
                url = %wh.url,
                event = event,
                "failed to deliver standalone live health webhook: {e:#}"
            );
        }
    }
}

/// Fires **ONE aggregated webhook for the entire stack** when any live service transitions health.
async fn notify_stack_live_health(
    daemon: &SolidDaemon,
    stack: &StackRecord,
    changed_app_ids: &[String],
) {
    let tenants: Vec<TenantRecord> = stack
        .services
        .values()
        .filter_map(|svc| daemon.registry.get_tenant(&svc.tenant_id))
        .collect();
    let (org_id, org_name, webhooks) = collect_stack_webhooks(daemon, stack, &tenants);
    let has_ws_stream = org_has_health_ws_endpoint(daemon, org_id.as_deref());
    if webhooks.is_empty() && !has_ws_stream {
        return;
    }
    let any_issue = tenants
        .iter()
        .any(|t| t.health_sidecar_sha256.is_some() && t.health_state.status == AppHealthStatus::Issue);
    let event = if any_issue {
        "stack.health.issue"
    } else {
        "stack.health.recovered"
    };
    let mut services = serde_json::Map::new();
    let mut all_urls = Vec::new();
    for (svc_name, svc) in &stack.services {
        let tenant = tenants.iter().find(|t| t.tenant_id == svc.tenant_id);
        let urls = tenant.map(app_urls).unwrap_or_else(|| {
            svc.public_hostname
                .as_ref()
                .map(|h| vec![format!("https://{h}")])
                .unwrap_or_default()
        });
        for u in &urls {
            if !all_urls.contains(u) {
                all_urls.push(u.clone());
            }
        }
        services.insert(
            svc_name.clone(),
            serde_json::json!({
                "app_id": svc.tenant_id,
                "app_name": tenant.map(app_display_name).unwrap_or_else(|| svc_name.clone()),
                "domains": tenant.map(|t| t.domains.clone()).unwrap_or_default(),
                "urls": urls,
                "public_url": svc.public_hostname.as_ref().map(|h| format!("https://{h}")),
                "release_sha256": svc.release_sha256,
                "changed": changed_app_ids.iter().any(|id| id == &svc.tenant_id),
                "health_sidecar_deployed": tenant.map(|t| t.health_sidecar_sha256.is_some()).unwrap_or(false),
                "health": tenant.map(|t| health_state_json(daemon, t)).unwrap_or(serde_json::Value::Null),
            }),
        );
    }
    let payload = serde_json::json!({
        "event": event,
        "timestamp_epoch_s": now_epoch_s(),
        "org_id": org_id,
        "org_name": org_name,
        "stack_id": stack.stack_id,
        "stack_name": stack.name,
        "urls": all_urls,
        "version": stack.version,
        "status": if any_issue { "issue" } else { "healthy" },
        "changed_app_ids": changed_app_ids,
        "services": services,
    });
    publish_org_health_event(daemon, org_id.as_deref(), &payload).await;
    for wh in webhooks {
        if let Err(e) = deliver_health_webhook(
            daemon,
            &wh,
            event,
            ("X-Solid-Stack-Id", &stack.stack_id),
            &payload,
        )
        .await
        {
            tracing::warn!(
                stack = %stack.stack_id,
                url = %wh.url,
                event = event,
                "failed to deliver stack live health webhook: {e:#}"
            );
        }
    }
}

/// Fires an app lifecycle webhook (`app.created`, `app.package_changed`, `app.deleted`,
/// `app.funds_exhausted`, etc.) to both the app's webhook (if configured) and its owning
/// organisation's webhook (deduplicated by URL). Always includes `org_id`, `org_name`,
/// `app_id`, `app_name`, `domains`, and `urls`.
pub async fn notify_app_lifecycle(
    daemon: &SolidDaemon,
    rec: &TenantRecord,
    event: &str,
    details: serde_json::Value,
) {
    let (org_id, org_name, webhooks) = collect_standalone_webhooks(daemon, rec);
    let has_ws_stream = org_has_health_ws_endpoint(daemon, org_id.as_deref());
    if webhooks.is_empty() && !has_ws_stream {
        return;
    }
    let payload = serde_json::json!({
        "event": event,
        "timestamp_epoch_s": now_epoch_s(),
        "org_id": org_id,
        "org_name": org_name,
        "app_id": rec.tenant_id,
        "app_name": app_display_name(rec),
        "domains": rec.domains,
        "urls": app_urls(rec),
        "stack_id": rec.stack_id,
        "assigned_package_tier": rec.assigned_package_tier,
        "subscription_active": rec.subscription_active,
        "release_sha256": rec.active_release_sha256,
        "details": details,
    });
    publish_org_health_event(daemon, org_id.as_deref(), &payload).await;
    for wh in webhooks {
        if let Err(e) = deliver_health_webhook(
            daemon,
            &wh,
            event,
            ("X-Solid-App-Id", &rec.tenant_id),
            &payload,
        )
        .await
        {
            tracing::warn!(
                tenant = %rec.tenant_id,
                url = %wh.url,
                event = event,
                "failed to deliver app lifecycle webhook: {e:#}"
            );
        }
    }
}

/// Rate-limited `app.funds_exhausted` lifecycle webhook (at most once per 6 hours per app).
/// Returns `true` if the alert was claimed and dispatched (or `false` if suppressed by cooldown
/// or if no app/org webhook is configured).
pub async fn notify_app_funds_exhausted(
    daemon: &SolidDaemon,
    rec: &TenantRecord,
    reason: &str,
    detail: &str,
    now_s: u64,
) -> bool {
    let (org_id, _, webhooks) = collect_standalone_webhooks(daemon, rec);
    if webhooks.is_empty() && !org_has_health_ws_endpoint(daemon, org_id.as_deref()) {
        return false;
    }
    let Some(mut latest) = daemon.registry.get_tenant(&rec.tenant_id) else {
        return false;
    };
    if latest.last_funds_alert_epoch_s > 0
        && now_s.saturating_sub(latest.last_funds_alert_epoch_s) < FUNDS_ALERT_COOLDOWN_SECS
    {
        return false;
    }
    latest.last_funds_alert_epoch_s = now_s;
    daemon.registry.upsert_tenant(latest.clone());
    if let Some(store) = &daemon.control_store {
        let _ = store.save_tenant(&latest).await;
    }
    notify_app_lifecycle(
        daemon,
        &latest,
        "app.funds_exhausted",
        serde_json::json!({
            "reason": reason,
            "detail": truncate_detail(detail),
        }),
    )
    .await;
    true
}

/// Non-blocking hot-path wrapper for `notify_app_funds_exhausted` so visitor HTTP 503 responses
/// never wait on outbound webhook delivery.
pub fn spawn_notify_app_funds_exhausted(
    daemon: &SolidDaemon,
    rec: &TenantRecord,
    reason: &'static str,
    detail: String,
    now_s: u64,
) {
    let (org_id, _, webhooks) = collect_standalone_webhooks(daemon, rec);
    if webhooks.is_empty() && !org_has_health_ws_endpoint(daemon, org_id.as_deref()) {
        return;
    }
    let Some(mut latest) = daemon.registry.get_tenant(&rec.tenant_id) else {
        return;
    };
    if latest.last_funds_alert_epoch_s > 0
        && now_s.saturating_sub(latest.last_funds_alert_epoch_s) < FUNDS_ALERT_COOLDOWN_SECS
    {
        return;
    }
    latest.last_funds_alert_epoch_s = now_s;
    daemon.registry.upsert_tenant(latest.clone());
    let daemon_bg = daemon.clone();
    tokio::spawn(async move {
        if let Some(store) = &daemon_bg.control_store {
            let _ = store.save_tenant(&latest).await;
        }
        notify_app_lifecycle(
            &daemon_bg,
            &latest,
            "app.funds_exhausted",
            serde_json::json!({
                "reason": reason,
                "detail": truncate_detail(&detail),
            }),
        )
        .await;
    });
}

/// Canonical JSON view of an app's health sidecar configuration and current status.
pub fn health_state_json(daemon: &SolidDaemon, rec: &TenantRecord) -> serde_json::Value {
    let deployed = rec.health_sidecar_sha256.is_some();
    let interval_secs = effective_health_interval_secs(daemon, rec);
    let st = &rec.health_state;
    let webhook_views = rec.health_webhook_views();
    serde_json::json!({
        "sidecar_deployed": deployed,
        "sidecar_sha256": rec.health_sidecar_sha256,
        "free": true,
        "max_fuel_per_call": HEALTH_SIDECAR_MAX_FUEL_PER_CALL,
        "check_interval_secs": interval_secs,
        "deploy_max_retries": HEALTH_SIDECAR_DEPLOY_MAX_RETRIES,
        "status": if deployed { st.status.as_str() } else { "none" },
        "last_checked_at_epoch_s": st.last_checked_at_epoch_s,
        "last_healthy_at_epoch_s": st.last_healthy_at_epoch_s,
        "last_http_status": st.last_http_status,
        "detail": st.detail,
        "consecutive_failures": st.consecutive_failures,
        "last_fuel_consumed": st.last_fuel_consumed,
        "last_latency_ms": st.last_latency_ms,
        "checked_release_sha256": st.checked_release_sha256,
        "last_rollback_release_sha256": st.last_rollback_release_sha256,
        "last_rollback_at_epoch_s": st.last_rollback_at_epoch_s,
        "last_rollback_reason": st.last_rollback_reason,
        "webhook": webhook_views.first(),
        "webhooks": webhook_views,
        "enable_health_ws_endpoint": rec.enable_health_ws_endpoint,
        "health_stream_endpoint": rec
            .enable_health_ws_endpoint
            .then_some("ws://health.solid.internal/"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DaemonConfig, InMemoryLedgerSink};
    use solid_hosted_common::{SubscriptionTier, TenantRegistry};
    use solid_hosted_s3::InMemoryArtifactRepo;
    use solid_pkg::SolidArtifact;

    fn test_solid(wat: &str, name: &str) -> Bytes {
        let art = SolidArtifact::build_from_bytes(wat.as_bytes(), name, None, None).unwrap();
        Bytes::from(art.to_bytes().unwrap())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sidecar_tunnel_mounts_only_target_app_at_http_sidecar_and_is_free() {
        let registry = TenantRegistry::new();
        let daemon = SolidDaemon::new(
            DaemonConfig::default(),
            registry.clone(),
            Arc::new(InMemoryArtifactRepo::new()),
            SolidDaemon::default_sqlite_buckets().unwrap(),
            None,
            Arc::new(InMemoryLedgerSink::default()),
        )
        .unwrap();

        registry.upsert_tenant(TenantRecord {
            tenant_id: "app_sidecar_target".into(),
            tier: SubscriptionTier::Starter,
            subscription_active: true,
            prepaid_microcents: 50_000_000,
            domains: vec!["target.grexie.dev".into()],
            ..TenantRecord::default()
        });

        let app_bytes = test_solid(r#"(module (func (export "run") (nop)))"#, "target");
        daemon
            .deploy_release("app_sidecar_target", app_bytes)
            .await
            .unwrap();
        let rec = registry.get_tenant("app_sidecar_target").unwrap();
        let rel = daemon.load_cached_release(&rec).await.unwrap();
        let fuel_before = rec.period_fuel_consumed;
        let prepaid_before = rec.prepaid_microcents;

        let tunnel = HealthSidecarTunnel::new(daemon.clone(), rec.clone(), rel, None);

        // 1. Valid `http://sidecar/` request reaches the target app and returns 200 with zero billing.
        let ok_resp = tunnel
            .send_http(TunnelHttpRequest {
                method: "GET".into(),
                uri: "http://sidecar/healthz?probe=1".into(),
                headers: vec![],
                body: Bytes::new(),
            })
            .await
            .expect("http://sidecar/ must succeed");
        assert_eq!(ok_resp.status, 200);

        let rec_after = registry.get_tenant("app_sidecar_target").unwrap();
        assert_eq!(
            rec_after.period_fuel_consumed, fuel_before,
            "health sidecar probe must not consume billable tenant fuel"
        );
        assert_eq!(
            rec_after.prepaid_microcents, prepaid_before,
            "health sidecar probe must not deduct prepaid credits"
        );

        // 2. Any other host, scheme, non-80 port, IMDS IP, or raw TCP is strictly rejected.
        for forbidden_uri in [
            "http://example.com/",
            "https://sidecar/healthz",
            "http://sidecar:8080/healthz",
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1/",
            "http://target.grexie.dev/",
        ] {
            let err = tunnel
                .send_http(TunnelHttpRequest {
                    method: "GET".into(),
                    uri: forbidden_uri.into(),
                    headers: vec![],
                    body: Bytes::new(),
                })
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("http://sidecar/"),
                "expected http://sidecar/ restriction error for {forbidden_uri}, got: {err}"
            );
        }

        // Raw TCP must be rejected by default NetworkTunnel impl.
        assert!(tunnel.connect_tcp("sidecar", 80).await.is_err());

        // 3. Per-check probe limit (8 probes max) enforced strictly.
        let tunnel2 = HealthSidecarTunnel::new(
            daemon.clone(),
            rec.clone(),
            daemon.load_cached_release(&rec).await.unwrap(),
            None,
        );
        for _ in 0..MAX_PROBES_PER_SIDECAR_CALL {
            tunnel2
                .send_http(TunnelHttpRequest {
                    method: "GET".into(),
                    uri: "http://sidecar/".into(),
                    headers: vec![],
                    body: Bytes::new(),
                })
                .await
                .unwrap();
        }
        let over = tunnel2
            .send_http(TunnelHttpRequest {
                method: "GET".into(),
                uri: "http://sidecar/".into(),
                headers: vec![],
                body: Bytes::new(),
            })
            .await
            .unwrap_err();
        assert!(over.to_string().contains("exceeded maximum"));
    }
}
