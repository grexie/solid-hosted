#![recursion_limit = "256"]
//! `solid-daemon` — Multi-tenant AWS ECS Fargate ARM64 host daemon for `solid-hosted`.
//!
//! Features:
//! - Wasmtime pooling allocator + dedicated OS epoch ticker thread
//! - Amazon S3 `.solid` bundle & precompiled `.csolid` JIT cache (zero JIT on request #1)
//! - Per-tenant bounded queues (`429 Too Many Requests` under burst load; zero cross-tenant starvation)
//! - Zero free tier — 100% paid up front (`402 Payment Required` when unpaid/exhausted)
//! - Cost-controlled DynamoDB subscription buckets via `solid-db` `GuardedDb` + per-tenant RCU/WCU token buckets
//! - Mandatory zero-trust external egress via `BastionEgressTunnel` (zero VPC/ECS/IMDS origination)
//! - Tenant-scoped remote `solid-debug` & Prometheus/JSON metric telemetry
//! - AWS Fargate Spot `SIGTERM` graceful drain + synchronous usage ledger flush

pub mod api;
pub mod cloudflare_api;
pub mod error_page;
pub mod health_sidecar;
pub mod mcp;
pub mod oauth;
pub mod passkey;
pub mod playground;
pub mod stacks;
pub mod stripe;
pub mod ws;

use anyhow::{bail, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use lru::LruCache;
use solid_core::{
    CapabilityCeiling, DebugHub, EmbeddedFs, FsPolicy, MeteringConfig, MountEntry, NetPolicy,
    SolidEngine, Supervisor, WorkerSpec,
};
use solid_db::{DbExtension, DbProvider, GuardedDb, SqliteDbProvider, WorkerDbState};
use solid_hosted_common::{
    hash_trial_identifier, is_custom_domain_hostname, is_reserved_platform_hostname, now_epoch_s,
    AccountRecord, AccountStore, AppDiagnosticCode, AppUnavailabilityDiagnostic,
    AppsWithoutPackagePolicy, CloudflareSaasConfig, CloudflareSaasError, CloudflareSaasState,
    CustomHostnameRecord, DcvValidationMethod, PackageSlotRecord, PackageTier, SlotStatus,
    StackRegistry, SubscriptionTier, TenantRecord, TenantRegistry, TierQuotas, TrialClaimRecord,
    TrialConfig, UsageDelta, SECONDS_PER_BILLING_MONTH, SECONDS_PER_DAY,
};
use solid_hosted_dynamodb::{
    ControlPlaneStore, ControlPlaneVersion, ControlVersionBump, DynamoDbBucketProvider,
};
use solid_hosted_egress::{constant_time_eq, BastionEgressTunnel};
use solid_hosted_s3::{
    current_target_triple, release_dir_prefix, release_object_key, ArtifactRepository,
};
use solid_pkg::{is_solid_bundle, load_solid_bundle_bytes, PackedBundle, PackedMount, SolidArtifact};
use solid_vnet::{
    validate_vnet_path_and_query, LocalVnetDispatcher, StackVnetBackend, StackVnetTunnel,
    VNET_AUTH_HEADER, VNET_HOPS_HEADER, VNET_TARGET_TENANT_HEADER,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use wasmtime::component::Component;
use wasmtime::{Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig};

pub const WASMTIME_CACHE_TAG: &str = "wasmtime-50";
pub const MAX_TENANT_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024; // 8 MiB inbound cap (SOLID-010)
pub const MAX_GUEST_RESPONSE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB outbound guest cap (supports 17-32+ MiB CLI tarballs)
pub const DEFAULT_PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=()";
pub const API_DEFAULT_CSP: &str = "default-src 'none'; frame-ancestors 'none'";
pub const DEFAULT_HSTS: &str = "max-age=31536000; includeSubDomains";
const CWASM_HMAC_MAGIC: &[u8; 4] = b"SCW1";
const AUTH_MISS_CACHE_TTL: Duration = Duration::from_secs(5);
const AUTH_MISS_CACHE_MAX: usize = 4096;
const AUTH_DDB_LOOKUP_MAX_PER_SEC: usize = 50;

/// Typed invocation origin separating external internet requests from host-internal WebSocket
/// lifecycle callbacks (`/_solid/ws/*`) and stack virtual-network calls (`solid-vnet`) (SOLID-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvocationOrigin {
    External,
    InternalWs,
    InternalVnet,
}

/// Zero-allocation `SurfaceBackend` completely disabling `solid:ui/surface@0.1.0` RGBA buffers
/// inside multi-tenant `solid-daemon` and `PlaygroundHost` workers (SOLID-010).
#[derive(Debug, Default)]
pub struct DisabledSurfaceBackend;

impl solid_ui::SurfaceBackend for DisabledSurfaceBackend {
    fn is_headless(&self) -> bool {
        true
    }
    fn platform_name(&self) -> &'static str {
        "disabled"
    }
    fn create_surface(&self, _title: &str, _width: u32, _height: u32) -> std::result::Result<u64, String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
    fn destroy_surface(&self, _window_id: u64) -> std::result::Result<(), String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
    fn surface_info(&self, _window_id: u64) -> std::result::Result<solid_ui::SurfaceInfo, String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
    fn present_rgba(
        &self,
        _window_id: u64,
        _width: u32,
        _height: u32,
        _rgba: &[u8],
        _dirty: Option<solid_ui::Rect>,
    ) -> std::result::Result<(), String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
    fn read_rgba(&self, _window_id: u64) -> std::result::Result<Vec<u8>, String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
    fn poll_input(&self, _window_id: u64) -> std::result::Result<Option<solid_ui::InputEvent>, String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
    fn set_title(&self, _window_id: u64, _title: &str) -> std::result::Result<(), String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
    fn set_cursor(&self, _window_id: u64, _cursor: solid_ui::CursorIcon) -> std::result::Result<(), String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
    fn get_clipboard(&self) -> std::result::Result<String, String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
    fn set_clipboard(&self, _text: &str) -> std::result::Result<(), String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
    fn inject_input(&self, _event: solid_ui::InputEvent) -> std::result::Result<(), String> {
        Err("solid:ui/surface is disabled in multi-tenant solid-hosted workers".to_string())
    }
}

/// Memory-bounded wrapper around `solid_ui::DomBackend` capping window count, node count,
/// and total widget string payload in multi-tenant workers (SOLID-010).
struct BoundedDomBackend {
    inner: solid_ui::DomBackend,
    window_count: Mutex<usize>,
}

impl BoundedDomBackend {
    const MAX_WINDOWS: usize = 4;
    const MAX_NODES: usize = 256;
    const MAX_TREE_BYTES: usize = 64 * 1024;

    fn new() -> Self {
        Self {
            inner: solid_ui::DomBackend::new(),
            window_count: Mutex::new(0),
        }
    }
}

impl solid_ui::UiBackend for BoundedDomBackend {
    fn platform(&self) -> solid_ui::TargetPlatform {
        self.inner.platform()
    }
    fn create_window(&self, title: String, width: u32, height: u32) -> std::result::Result<u64, String> {
        if title.len() > 256 {
            return Err("window title exceeds 256 bytes".to_string());
        }
        let mut cnt = self.window_count.lock().unwrap();
        if *cnt >= Self::MAX_WINDOWS {
            return Err(format!("maximum UI windows ({}) exceeded", Self::MAX_WINDOWS));
        }
        let id = self.inner.create_window(title, width.min(4096), height.min(4096))?;
        *cnt += 1;
        Ok(id)
    }
    fn close_window(&self, window_id: u64) -> std::result::Result<(), String> {
        self.inner.close_window(window_id)?;
        let mut cnt = self.window_count.lock().unwrap();
        *cnt = cnt.saturating_sub(1);
        Ok(())
    }
    fn set_tree(
        &self,
        window_id: u64,
        root_id: String,
        nodes: Vec<solid_ui::WidgetNode>,
    ) -> std::result::Result<(), String> {
        if nodes.len() > Self::MAX_NODES {
            return Err(format!("maximum UI widget nodes ({}) exceeded", Self::MAX_NODES));
        }
        let bytes: usize = nodes
            .iter()
            .map(|n| {
                n.id.len()
                    + n.children.iter().map(|c| c.len()).sum::<usize>()
                    + n.props.iter().map(|p| p.key.len() + p.value.len()).sum::<usize>()
            })
            .sum();
        if bytes > Self::MAX_TREE_BYTES {
            return Err(format!("UI widget tree exceeds {} byte limit", Self::MAX_TREE_BYTES));
        }
        self.inner.set_tree(window_id, root_id, nodes)
    }
    fn update_props(
        &self,
        window_id: u64,
        widget_id: String,
        props: Vec<solid_ui::Prop>,
    ) -> std::result::Result<(), String> {
        let bytes: usize = props.iter().map(|p| p.key.len() + p.value.len()).sum();
        if bytes > 8192 {
            return Err("UI widget props exceed 8 KiB limit".to_string());
        }
        self.inner.update_props(window_id, widget_id, props)
    }
    fn poll_event(&self, window_id: u64) -> std::result::Result<Option<solid_ui::UiEvent>, String> {
        self.inner.poll_event(window_id)
    }
    fn render_dom(&self, window_id: u64) -> std::result::Result<String, String> {
        self.inner.render_dom(window_id)
    }
}

/// Builds a sandboxed `UiExtension` with `solid:ui/surface` completely disabled and DOM widgets bounded.
pub fn build_sandboxed_ui_extension() -> solid_ui::UiExtension {
    solid_ui::UiExtension::new(solid_ui::UiBroker::direct(Arc::new(BoundedDomBackend::new())))
        .with_surface(Arc::new(DisabledSurfaceBackend))
}

/// Parses `SOLID_BILLING_EXEMPT_TENANTS` (comma-separated tenant IDs; defaults to `"solid-official"`).
pub fn billing_exempt_tenants_from_env() -> HashSet<String> {
    match std::env::var("SOLID_BILLING_EXEMPT_TENANTS") {
        Ok(raw) => raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => HashSet::from(["solid-official".to_string()]),
    }
}

/// Polling interval for the background Cloudflare for SaaS custom hostname DCV/SSL promoter
/// (`SOLID_CUSTOM_HOSTNAME_POLL_INTERVAL_SECS`, default 30s, clamped 10..=300s).
pub fn custom_hostname_poll_interval_secs() -> u64 {
    std::env::var("SOLID_CUSTOM_HOSTNAME_POLL_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|v| v.clamp(10, 300))
        .unwrap_or(30)
}

/// Configuration for `SolidDaemon`.
#[derive(Clone)]
pub struct DaemonConfig {
    pub bind_addr: SocketAddr,
    pub admin_token: String,
    pub bastion_egress_url: Option<String>,
    pub bastion_egress_secret: String,
    /// Optional central `solid-vnet` routing service URL (e.g. `http://vnet.solid-hosted.mesh:8445`).
    /// When `None`, stack virtual network calls are dispatched in-process on this daemon.
    pub vnet_router_url: Option<String>,
    /// Shared secret authenticating internal `solid-daemon` <-> `solid-vnet` calls.
    pub vnet_shared_secret: String,
    /// Optional dedicated HMAC-SHA256 secret authenticating precompiled `.cwasm` cache entries
    /// (MUST be explicitly configured and distinct from `admin_token` in production — `CLOUD-009`).
    pub cwasm_hmac_secret: Option<String>,
    /// Optional dedicated S3 bucket for stack volumes (defaults to `SOLID_S3_BUCKET`).
    pub stack_volumes_bucket: Option<String>,
    pub pooling_max_instances: u32,
    pub csolid_lru_capacity: usize,
    /// Platform-owned tenants exempt from synchronous DynamoDB CAS billing debits (default: `solid-official`).
    pub billing_exempt_tenants: HashSet<String>,
    /// Server-side configuration for the automatic 40-day Starter free trial & abuse guardrails.
    pub trial_config: TrialConfig,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:8080".parse().unwrap(),
            // SOLIDHOSTED-001: Fail closed by default; callers must configure a real token.
            admin_token: String::new(),
            bastion_egress_url: None,
            bastion_egress_secret: String::new(),
            vnet_router_url: None,
            vnet_shared_secret: "dev-vnet-shared-secret".to_string(),
            cwasm_hmac_secret: None,
            stack_volumes_bucket: None,
            pooling_max_instances: 64,
            csolid_lru_capacity: 64,
            billing_exempt_tenants: billing_exempt_tenants_from_env(),
            trial_config: TrialConfig::from_env(),
        }
    }
}

/// Availability evaluation result for a tenant app (computed BEFORE invoking Wasm).
#[derive(Debug, Clone)]
pub enum AppAvailability {
    Available,
    Unavailable {
        public_kind: error_page::PublicUnavailableKind,
        diagnostic: AppUnavailabilityDiagnostic,
    },
}

/// Summary produced by `SolidDaemon::sweep_expired_slots_and_trials_at`.
#[derive(Debug, Clone, Default)]
pub struct SweepReport {
    pub moved_to_grace: usize,
    pub expired_slots: usize,
    pub purged_trial_apps: usize,
    pub closed_websockets: usize,
    pub removed_inactive_tokens: usize,
    pub removed_inactive_oauth_clients: usize,
}

/// Re-export canonical weak/placeholder secret checker shared across `solid-daemon`,
/// `solid-bastion`, and `solid-vnet` (`CLOUD-009`).
pub use solid_hosted_common::is_weak_or_placeholder_secret;

/// Resolves `ADMIN_API_TOKEN`, failing closed in production (`has_prod_store == true`)
/// whenever the token is missing, blank, weak, or left at a known placeholder/`UNSET` (`SOLIDHOSTED-001` / `CLOUD-009`).
pub fn resolve_admin_token(raw: Option<&str>, has_prod_store: bool) -> Result<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        Some(tok) if has_prod_store && is_weak_or_placeholder_secret(tok, 32) => {
            bail!(
                "fatal: ADMIN_API_TOKEN must be a strong (>=32 char) non-placeholder secret in production"
            );
        }
        Some(tok) if !has_prod_store && tok.eq_ignore_ascii_case("UNSET") => {
            let mut rnd = [0u8; 24];
            getrandom::getrandom(&mut rnd)
                .map_err(|e| anyhow::anyhow!("failed generating ephemeral dev admin token: {e}"))?;
            Ok(format!("ephemeral-dev-{}", hex::encode(rnd)))
        }
        Some(tok) => Ok(tok.to_string()),
        None if has_prod_store => {
            bail!("fatal: ADMIN_API_TOKEN must be explicitly set in production");
        }
        None => {
            let mut rnd = [0u8; 24];
            getrandom::getrandom(&mut rnd)
                .map_err(|e| anyhow::anyhow!("failed generating ephemeral dev admin token: {e}"))?;
            Ok(format!("ephemeral-dev-{}", hex::encode(rnd)))
        }
    }
}

/// Resolves `EGRESS_SHARED_SECRET`, failing closed whenever running in production
/// (`has_prod_store == true`) OR when `BASTION_EGRESS_URL` is configured, and rejecting
/// reuse of `ADMIN_API_TOKEN` (`CLOUD-009`).
pub fn resolve_egress_shared_secret(
    raw: Option<&str>,
    admin_token: &str,
    has_prod_store: bool,
    has_egress_url: bool,
) -> Result<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty());
    let must_enforce = has_prod_store || has_egress_url;
    match trimmed {
        Some(sec) if must_enforce && is_weak_or_placeholder_secret(sec, 32) => {
            bail!(
                "fatal: EGRESS_SHARED_SECRET must be a strong (>=32 char) non-placeholder secret in production or when BASTION_EGRESS_URL is set"
            );
        }
        Some(sec)
            if must_enforce
                && !admin_token.trim().is_empty()
                && constant_time_eq(sec.as_bytes(), admin_token.trim().as_bytes()) =>
        {
            bail!(
                "fatal: EGRESS_SHARED_SECRET must be distinct from ADMIN_API_TOKEN in production"
            );
        }
        Some(sec) if !must_enforce && sec.eq_ignore_ascii_case("UNSET") => Ok(String::new()),
        Some(sec) => Ok(sec.to_string()),
        None if must_enforce => {
            bail!(
                "fatal: EGRESS_SHARED_SECRET must be explicitly set in production or when BASTION_EGRESS_URL is set"
            );
        }
        None => Ok(String::new()),
    }
}

/// Resolves `VNET_SHARED_SECRET`, failing closed in production (`has_prod_store == true`)
/// and enforcing strict separation from `ADMIN_API_TOKEN` and `EGRESS_SHARED_SECRET` (`SOLID-019` / `CLOUD-009`).
pub fn resolve_vnet_shared_secret(
    raw: Option<&str>,
    admin_token: &str,
    egress_secret: &str,
    has_prod_store: bool,
) -> Result<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        Some(sec) if has_prod_store && is_weak_or_placeholder_secret(sec, 32) => {
            bail!(
                "fatal: VNET_SHARED_SECRET must be a strong (>=32 char) non-placeholder secret in production"
            );
        }
        Some(sec)
            if has_prod_store
                && !admin_token.trim().is_empty()
                && constant_time_eq(sec.as_bytes(), admin_token.trim().as_bytes()) =>
        {
            bail!("fatal: VNET_SHARED_SECRET must be distinct from ADMIN_API_TOKEN in production");
        }
        Some(sec)
            if has_prod_store
                && !egress_secret.trim().is_empty()
                && constant_time_eq(sec.as_bytes(), egress_secret.trim().as_bytes()) =>
        {
            bail!(
                "fatal: VNET_SHARED_SECRET must be distinct from EGRESS_SHARED_SECRET in production"
            );
        }
        Some(sec) if !has_prod_store && sec.eq_ignore_ascii_case("UNSET") => {
            Ok("dev-vnet-shared-secret".to_string())
        }
        Some(sec) => Ok(sec.to_string()),
        None if has_prod_store => {
            bail!("fatal: VNET_SHARED_SECRET must be explicitly set as a distinct secret in production");
        }
        None => Ok("dev-vnet-shared-secret".to_string()),
    }
}

/// Resolves `CWASM_HMAC_SECRET`, failing closed in production (`has_prod_store == true`) when
/// missing, weak, `"UNSET"`, or equal to `ADMIN_API_TOKEN`, `EGRESS_SHARED_SECRET`, or
/// `VNET_SHARED_SECRET` (`CLOUD-009`).
///
/// In non-production dev/test mode, returns `Ok(None)` when unset or `"UNSET"` so `SolidDaemon`
/// uses its process-local CSPRNG `ephemeral_cwasm_hmac_key` (NEVER falling back to `admin_token`).
pub fn resolve_cwasm_hmac_secret(
    raw: Option<&str>,
    admin_token: &str,
    egress_secret: &str,
    vnet_secret: &str,
    has_prod_store: bool,
) -> Result<Option<String>> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        Some(sec) if has_prod_store && is_weak_or_placeholder_secret(sec, 32) => {
            bail!(
                "fatal: CWASM_HMAC_SECRET must be a strong (>=32 char) non-placeholder secret in production"
            );
        }
        Some(sec)
            if has_prod_store
                && !admin_token.trim().is_empty()
                && constant_time_eq(sec.as_bytes(), admin_token.trim().as_bytes()) =>
        {
            bail!("fatal: CWASM_HMAC_SECRET must be distinct from ADMIN_API_TOKEN in production");
        }
        Some(sec)
            if has_prod_store
                && !egress_secret.trim().is_empty()
                && constant_time_eq(sec.as_bytes(), egress_secret.trim().as_bytes()) =>
        {
            bail!(
                "fatal: CWASM_HMAC_SECRET must be distinct from EGRESS_SHARED_SECRET in production"
            );
        }
        Some(sec)
            if has_prod_store
                && !vnet_secret.trim().is_empty()
                && constant_time_eq(sec.as_bytes(), vnet_secret.trim().as_bytes()) =>
        {
            bail!(
                "fatal: CWASM_HMAC_SECRET must be distinct from VNET_SHARED_SECRET in production"
            );
        }
        Some(sec) if !has_prod_store && sec.eq_ignore_ascii_case("UNSET") => Ok(None),
        Some(sec) => Ok(Some(sec.to_string())),
        None if has_prod_store => {
            bail!("fatal: CWASM_HMAC_SECRET must be explicitly set in production");
        }
        None => Ok(None),
    }
}

/// Defense-in-depth validator asserting all 4 production secrets (`ADMIN_API_TOKEN`,
/// `EGRESS_SHARED_SECRET`, `VNET_SHARED_SECRET`, `CWASM_HMAC_SECRET`) are pairwise distinct
/// (`CLOUD-009`).
pub fn validate_distinct_prod_secrets(
    admin_token: &str,
    egress_secret: &str,
    vnet_secret: &str,
    cwasm_hmac_secret: Option<&str>,
    has_prod_store: bool,
) -> Result<()> {
    if !has_prod_store {
        return Ok(());
    }
    let cwasm = cwasm_hmac_secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("fatal: CWASM_HMAC_SECRET must be explicitly set in production"))?;
    let named: [(&str, &str); 4] = [
        ("ADMIN_API_TOKEN", admin_token.trim()),
        ("EGRESS_SHARED_SECRET", egress_secret.trim()),
        ("VNET_SHARED_SECRET", vnet_secret.trim()),
        ("CWASM_HMAC_SECRET", cwasm),
    ];
    for i in 0..named.len() {
        for j in (i + 1)..named.len() {
            if !named[i].1.is_empty()
                && constant_time_eq(named[i].1.as_bytes(), named[j].1.as_bytes())
            {
                bail!(
                    "fatal: {} and {} must be distinct secrets in production",
                    named[i].0,
                    named[j].0
                );
            }
        }
    }
    Ok(())
}

/// Cached precompiled `.cwasm` artifact + S3/VFS mounts ready for sub-ms instantiation.
#[derive(Clone)]
pub(crate) struct CachedRelease {
    pub(crate) component: Component,
    pub(crate) mounts: Vec<MountEntry>,
    pub(crate) exports_http: bool,
    pub(crate) playground: Option<Arc<playground::PlaygroundHost>>,
}

/// Persisted root release manifest stored at `tenants/<id>/releases/<sha256>/manifest.json`.
/// Lets stateless ECS replicas fetch ONLY `manifest.json` (~300 B) + `.cwasm` (never the full `.solid` archive)
/// to know what to run and which S3 VFS directories to mount (excluding `.cwasm`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ReleaseManifest {
    pub(crate) version: u32,
    pub(crate) sha256: String,
    pub(crate) exports_http: bool,
    pub(crate) mounts: Vec<ReleaseMountSpec>,
    #[serde(default)]
    pub(crate) has_playground: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ReleaseMountSpec {
    pub(crate) target: String,
    /// Relative sub-prefix inside the release directory (e.g. `vfs/0`, `vfs/1`).
    pub(crate) sub_prefix: String,
    /// Full S3 key prefix (`tenants/<id>/releases/<sha256>/vfs/<idx>`).
    pub(crate) s3_prefix: String,
    pub(crate) readonly: bool,
}

/// Fingerprint of the runtime quotas currently bound into a cached `TenantRuntime`.
/// When an app's effective package tier or DB storage limit changes (slot assign/swap/upgrade/
/// downgrade or credit top-up), the daemon refreshes `GuardedDb` and concurrency semaphores
/// in place without touching the tenant's underlying DynamoDB storage bucket table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuntimeQuotaKey {
    db_storage_limit_bytes: u64,
    db_max_rcu_bits: u64,
    db_max_wcu_bits: u64,
    max_queue_depth: usize,
    max_concurrent_workers: usize,
}

impl RuntimeQuotaKey {
    fn from_quotas(quotas: &TierQuotas, db_storage_limit_bytes: u64) -> Self {
        Self {
            db_storage_limit_bytes,
            db_max_rcu_bits: quotas.db_max_rcu_per_sec.to_bits(),
            db_max_wcu_bits: quotas.db_max_wcu_per_sec.to_bits(),
            max_queue_depth: quotas.max_queue_depth,
            max_concurrent_workers: quotas.max_concurrent_workers,
        }
    }
}

/// Per-tenant runtime isolation context: bounded queue semaphore, `GuardedDb`, and `DebugHub`.
struct TenantRuntime {
    queue_sem: Arc<Semaphore>,
    exec_sem: Arc<Semaphore>,
    db: GuardedDb,
    quota_key: RuntimeQuotaKey,
    debug_hub: DebugHub,
}

/// Pluggable sink for flushing buffered `UsageDelta`s (DynamoDB in prod, in-memory vec in tests).
#[async_trait::async_trait]
pub trait LedgerSink: Send + Sync + 'static {
    async fn flush(&self, deltas: &[UsageDelta]) -> Result<()>;
}

pub struct ControlPlaneLedgerSink(pub ControlPlaneStore);

/// Safety-net full control-plane sync interval (10 minutes) guarding against rolling-deploy
/// overlap with older replicas or out-of-band DynamoDB edits.
const CONTROL_SAFETY_NET_SYNC_INTERVAL: Duration = Duration::from_secs(600);
/// One-shot settle delay after a version bump so rare DynamoDB GSI propagation lag never leaves
/// a replica stale beyond one background tick (zero reads when idle).
const CONTROL_GSI_SETTLE_DELAY: Duration = Duration::from_secs(10);
/// Per-replica ceiling on miss-triggered control-plane version checks from external unknown hosts.
const DOMAIN_MISS_SYNC_MAX_PER_SEC: usize = 20;
/// Minimum interval between DynamoDB `MCPTOKEN#` / `OAUTH_CLIENT#` inactivity sweeps per replica
/// (1 hour; avoids querying `sk-pk-index` every 60s across every replica for 90-day inactivity TTLs).
pub const INACTIVE_CONNECTION_SWEEP_INTERVAL_SECS: u64 = 3600;

#[derive(Debug)]
struct ControlSyncState {
    initialized: bool,
    last_version: ControlPlaneVersion,
    last_full_sync: Instant,
    settle_recheck: Option<(ControlVersionBump, Instant)>,
}

impl Default for ControlSyncState {
    fn default() -> Self {
        Self {
            initialized: false,
            last_version: ControlPlaneVersion::default(),
            last_full_sync: Instant::now(),
            settle_recheck: None,
        }
    }
}

#[async_trait::async_trait]
impl LedgerSink for ControlPlaneLedgerSink {
    async fn flush(&self, deltas: &[UsageDelta]) -> Result<()> {
        self.0.flush_usage_deltas(deltas).await?;
        self.0.record_meter_deltas_batch(deltas).await?;
        Ok(())
    }
}

#[derive(Default)]
pub struct InMemoryLedgerSink {
    pub flushed: Mutex<Vec<UsageDelta>>,
}

#[async_trait::async_trait]
impl LedgerSink for InMemoryLedgerSink {
    async fn flush(&self, deltas: &[UsageDelta]) -> Result<()> {
        self.flushed.lock().unwrap().extend_from_slice(deltas);
        Ok(())
    }
}

/// Builds a Wasmtime `Engine` configured with the Pooling Allocation Strategy for high-density
/// multi-tenant Fargate execution (reuses pre-allocated linear memory slots, no mmap churn).
pub fn build_pooling_engine(max_instances: u32) -> Result<Engine> {
    let mut pool = PoolingAllocationConfig::default();
    pool.total_component_instances(max_instances.max(8));
    pool.total_core_instances(max_instances.max(8) * 4);
    pool.total_memories(max_instances.max(8) * 2);
    pool.total_tables(max_instances.max(8) * 4);
    pool.max_memory_size(64 * 1024 * 1024);

    let mut cfg = Config::new();
    cfg.wasm_component_model(true);
    cfg.consume_fuel(true);
    cfg.epoch_interruption(true);
    cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    Engine::new(&cfg).map_err(|e| anyhow::anyhow!("failed to initialize Wasmtime pooling engine: {e}"))
}

/// Core multi-tenant `solid-daemon` service state.
#[derive(Clone)]
pub struct SolidDaemon {
    pub config: DaemonConfig,
    pub engine: SolidEngine,
    pub registry: TenantRegistry,
    pub artifacts: Arc<dyn ArtifactRepository>,
    pub db_buckets: Arc<HashMap<SubscriptionTier, Arc<dyn DbProvider>>>,
    pub control_store: Option<ControlPlaneStore>,
    pub ledger_sink: Arc<dyn LedgerSink>,
    pub cloudflare_saas: CloudflareSaasState,
    pub cloudflare_api: Option<Arc<dyn cloudflare_api::CloudflareSaasApi>>,
    pub accounts: AccountStore,
    pub stacks: StackRegistry,
    pub stack_volumes: solid_storage::InMemoryStackVolumeStore,
    pub passkey: passkey::PasskeyAuth,
    pub oauth: oauth::OAuthStore,
    pub stripe: stripe::StripeClient,
    pub ws_hub: ws::WsHub,
    pub health_events: health_sidecar::HealthEventHub,
    pub replica_id: String,
    ephemeral_cwasm_hmac_key: String,
    pub(crate) target_triple: String,
    pub(crate) csolid_cache_tag: String,
    pub(crate) old_release_cleanup_delay: Duration,
    /// Keyed by `(tenant_id, sha256)` so deleting Tenant A never evicts Tenant B's identical bundle (SOLID-019).
    pub(crate) release_cache: Arc<Mutex<LruCache<(String, String), CachedRelease>>>,
    /// Single-flight detached loader channels keyed by `(tenant_id, sha256)` so concurrent cold
    /// requests share ONE S3 fetch / Cranelift compile and client disconnects (15s gateway timeout)
    /// NEVER cancel or discard an in-flight `.cwasm` compilation before caching to RAM & S3.
    pub(crate) release_inflight: Arc<
        Mutex<
            HashMap<
                (String, String),
                tokio::sync::watch::Receiver<Option<std::result::Result<CachedRelease, String>>>,
            >,
        >,
    >,
    /// Bounded semaphore gating CPU-heavy Cranelift compilations offloaded to `spawn_blocking` (SOLID-014).
    pub(crate) compile_sem: Arc<Semaphore>,
    tenant_runtimes: Arc<RwLock<HashMap<String, Arc<TenantRuntime>>>>,
    used_upload_tickets: Arc<Mutex<HashMap<String, u64>>>,
    delete_approvals: Arc<Mutex<HashMap<String, passkey::DeleteAppApproval>>>,
    delete_challenges: Arc<Mutex<HashMap<String, passkey::DeleteAppChallenge>>>,
    auth_miss_cache: Arc<Mutex<HashMap<String, Instant>>>,
    auth_ddb_window: Arc<Mutex<VecDeque<Instant>>>,
    domain_miss_sync_window: Arc<Mutex<VecDeque<Instant>>>,
    control_sync_state: Arc<tokio::sync::Mutex<ControlSyncState>>,
    pub(crate) stack_txs: Arc<Mutex<HashMap<String, stacks::StackDeployTx>>>,
    pub(crate) stack_commit_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) health_deploy_backoff_override: Arc<RwLock<Option<Vec<Duration>>>>,
    pub(crate) allow_loopback_health_webhooks: Arc<AtomicBool>,
    /// Sorted, deduplicated list of active cluster `replica_id`s (always includes `self.replica_id`),
    /// refreshed every 10s by `sync_ws_mesh_peers` for Rendezvous-hashed health check sharding.
    pub(crate) cluster_replicas: Arc<RwLock<Vec<String>>>,
    /// Atomic in-memory health lease map `(lease_key -> (bucket, checked_at_epoch_s))` used when
    /// `control_store` is absent (local dev / multi-node unit tests).
    pub(crate) local_health_leases: Arc<Mutex<HashMap<String, (u64, u64)>>>,
    /// Epoch-seconds timestamp of the last inactivity sweep executed by `sweep_expired_slots_and_trials_at`
    /// (throttles `MCPTOKEN#` / `OAUTH_CLIENT#` GSI scans to once per hour per replica).
    last_inactive_sweep_epoch_s: Arc<AtomicU64>,
    draining: Arc<AtomicBool>,
    in_flight: Arc<AtomicU64>,
    pub(crate) jit_compilations: Arc<AtomicU64>,
    csolid_cache_hits: Arc<AtomicU64>,
}

impl SolidDaemon {
    pub fn new(
        config: DaemonConfig,
        registry: TenantRegistry,
        artifacts: Arc<dyn ArtifactRepository>,
        db_buckets: HashMap<SubscriptionTier, Arc<dyn DbProvider>>,
        control_store: Option<ControlPlaneStore>,
        ledger_sink: Arc<dyn LedgerSink>,
    ) -> Result<Self> {
        let engine = SolidEngine::new(
            MeteringConfig::default()
                .with_fuel(50_000_000)
                .with_epoch_interval(Duration::from_millis(10))
                .with_max_memory_bytes(64 * 1024 * 1024),
        )?;
        let cap = NonZeroUsize::new(config.csolid_lru_capacity.max(8)).unwrap();

        let ws_hub = ws::WsHub::new();
        ws_hub.set_mesh_secret(config.vnet_shared_secret.clone());
        let mut rid_bytes = [0u8; 8];
        let _ = getrandom::getrandom(&mut rid_bytes);
        let replica_id = format!("rep_{}", hex::encode(rid_bytes));
        let mut hmac_bytes = [0u8; 32];
        let _ = getrandom::getrandom(&mut hmac_bytes);
        let ephemeral_cwasm_hmac_key = hex::encode(hmac_bytes);

        Ok(Self {
            config,
            engine,
            registry,
            artifacts,
            db_buckets: Arc::new(db_buckets),
            control_store,
            ledger_sink,
            cloudflare_saas: CloudflareSaasState::new(CloudflareSaasConfig {
                zone_id: std::env::var("CLOUDFLARE_ZONE_ID").ok().filter(|s| !s.is_empty()),
                fallback_origin: std::env::var("CLOUDFLARE_FALLBACK_ORIGIN")
                    .unwrap_or_else(|_| "solid.grexie.com".to_string()),
                dcv_delegation_target: std::env::var("CLOUDFLARE_DCV_DELEGATION_TARGET")
                    .ok()
                    .filter(|s| !s.is_empty()),
                enterprise_plan: std::env::var("CLOUDFLARE_ENTERPRISE")
                    .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE"))
                    .unwrap_or(false),
                ..CloudflareSaasConfig::default()
            }),
            cloudflare_api: cloudflare_api::LiveCloudflareApiClient::from_env()
                .map(|c| Arc::new(c) as Arc<dyn cloudflare_api::CloudflareSaasApi>),
            accounts: AccountStore::new(),
            stacks: StackRegistry::new(),
            stack_volumes: solid_storage::InMemoryStackVolumeStore::new(),
            passkey: passkey::PasskeyAuth::from_env(),
            oauth: oauth::OAuthStore::new(),
            stripe: stripe::StripeClient::from_env(),
            ws_hub,
            health_events: health_sidecar::HealthEventHub::new(),
            replica_id: replica_id.clone(),
            ephemeral_cwasm_hmac_key,
            target_triple: current_target_triple(),
            csolid_cache_tag: host_csolid_cache_tag(),
            old_release_cleanup_delay: Duration::from_secs(20),
            release_cache: Arc::new(Mutex::new(LruCache::new(cap))),
            release_inflight: Arc::new(Mutex::new(HashMap::new())),
            compile_sem: Arc::new(Semaphore::new(2)),
            tenant_runtimes: Arc::new(RwLock::new(HashMap::new())),
            used_upload_tickets: Arc::new(Mutex::new(HashMap::new())),
            delete_approvals: Arc::new(Mutex::new(HashMap::new())),
            delete_challenges: Arc::new(Mutex::new(HashMap::new())),
            auth_miss_cache: Arc::new(Mutex::new(HashMap::new())),
            auth_ddb_window: Arc::new(Mutex::new(VecDeque::new())),
            domain_miss_sync_window: Arc::new(Mutex::new(VecDeque::new())),
            control_sync_state: Arc::new(tokio::sync::Mutex::new(ControlSyncState::default())),
            stack_txs: Arc::new(Mutex::new(HashMap::new())),
            stack_commit_lock: Arc::new(tokio::sync::Mutex::new(())),
            health_deploy_backoff_override: Arc::new(RwLock::new(None)),
            allow_loopback_health_webhooks: Arc::new(AtomicBool::new(false)),
            cluster_replicas: Arc::new(RwLock::new(vec![replica_id.clone()])),
            local_health_leases: Arc::new(Mutex::new(HashMap::new())),
            last_inactive_sweep_epoch_s: Arc::new(AtomicU64::new(0)),
            draining: Arc::new(AtomicBool::new(false)),
            in_flight: Arc::new(AtomicU64::new(0)),
            jit_compilations: Arc::new(AtomicU64::new(0)),
            csolid_cache_hits: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Returns the sorted list of live cluster `replica_id`s (always containing `self.replica_id`).
    pub fn cluster_replicas(&self) -> Vec<String> {
        let mut list = self.cluster_replicas.read().unwrap().clone();
        if !list.iter().any(|r| r == &self.replica_id) {
            list.push(self.replica_id.clone());
            list.sort();
            list.dedup();
        }
        list
    }

    /// Updates the known live cluster `replica_id` ring (sorted & deduplicated, always keeping
    /// `self.replica_id` unless draining).
    pub fn set_cluster_replicas(&self, mut replicas: Vec<String>) {
        if !self.is_draining() && !replicas.iter().any(|r| r == &self.replica_id) {
            replicas.push(self.replica_id.clone());
        }
        replicas.sort();
        replicas.dedup();
        *self.cluster_replicas.write().unwrap() = replicas;
    }

    /// Shares an atomic in-memory health check lease store across multiple simulated `SolidDaemon`
    /// replicas in cluster tests (mirrors DynamoDB `claim_health_check_bucket` in production).
    pub fn set_shared_health_leases_for_tests(
        &mut self,
        leases: Arc<Mutex<HashMap<String, (u64, u64)>>>,
    ) {
        self.local_health_leases = leases;
    }

    pub fn stack_volumes_bucket(&self) -> Option<String> {
        self.config
            .stack_volumes_bucket
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.artifacts.s3_client_and_bucket().map(|(_, b)| b))
    }

    /// Helper constructing local SQLite-backed tier buckets for testing/dev.
    pub fn default_sqlite_buckets() -> Result<HashMap<SubscriptionTier, Arc<dyn DbProvider>>> {
        let mut map: HashMap<SubscriptionTier, Arc<dyn DbProvider>> = HashMap::new();
        for tier in [
            SubscriptionTier::Starter,
            SubscriptionTier::Builder,
            SubscriptionTier::Pro,
        ] {
            map.insert(tier, Arc::new(SqliteDbProvider::in_memory()?));
        }
        Ok(map)
    }

    /// Helper constructing AWS DynamoDB subscription-tier bucket providers for production ECS.
    pub fn aws_dynamodb_buckets(
        client: aws_sdk_dynamodb::Client,
    ) -> HashMap<SubscriptionTier, Arc<dyn DbProvider>> {
        let mut map: HashMap<SubscriptionTier, Arc<dyn DbProvider>> = HashMap::new();
        for tier in [
            SubscriptionTier::Starter,
            SubscriptionTier::Builder,
            SubscriptionTier::Pro,
        ] {
            map.insert(
                tier,
                Arc::new(DynamoDbBucketProvider::new(
                    client.clone(),
                    tier.dynamodb_bucket_table(),
                )),
            );
        }
        map
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub fn in_flight_count(&self) -> u64 {
        self.in_flight.load(Ordering::Acquire)
    }

    pub fn jit_compilation_count(&self) -> u64 {
        self.jit_compilations.load(Ordering::Relaxed)
    }

    pub fn target_triple(&self) -> &str {
        &self.target_triple
    }

    pub fn csolid_cache_tag(&self) -> &str {
        &self.csolid_cache_tag
    }

    pub fn clear_release_cache(&self) {
        self.release_cache.lock().unwrap().clear();
    }

    pub fn csolid_cache_hit_count(&self) -> u64 {
        self.csolid_cache_hits.load(Ordering::Relaxed)
    }

    // ---- SOLID-013: Auth-miss negative cache & DDB lookup rate limiter ----

    pub(crate) fn is_auth_miss_cached(&self, hash: &str) -> bool {
        let now = Instant::now();
        let mut cache = self.auth_miss_cache.lock().unwrap();
        if let Some(&exp) = cache.get(hash) {
            if now < exp {
                return true;
            }
            cache.remove(hash);
        }
        false
    }

    pub(crate) fn record_auth_miss(&self, hash: &str) {
        let now = Instant::now();
        let mut cache = self.auth_miss_cache.lock().unwrap();
        if cache.len() >= AUTH_MISS_CACHE_MAX {
            cache.retain(|_, &mut exp| now < exp);
            if cache.len() >= AUTH_MISS_CACHE_MAX {
                cache.clear();
            }
        }
        cache.insert(hash.to_string(), now + AUTH_MISS_CACHE_TTL);
    }

    pub(crate) fn allow_auth_ddb_lookup(&self) -> bool {
        let now = Instant::now();
        let mut win = self.auth_ddb_window.lock().unwrap();
        while let Some(&front) = win.front() {
            if now.duration_since(front) >= Duration::from_secs(1) {
                win.pop_front();
            } else {
                break;
            }
        }
        if win.len() >= AUTH_DDB_LOOKUP_MAX_PER_SEC {
            return false;
        }
        win.push_back(now);
        true
    }

    pub(crate) fn allow_domain_miss_sync(&self) -> bool {
        let now = Instant::now();
        let mut win = self.domain_miss_sync_window.lock().unwrap();
        while let Some(&front) = win.front() {
            if now.duration_since(front) >= Duration::from_secs(1) {
                win.pop_front();
            } else {
                break;
            }
        }
        if win.len() >= DOMAIN_MISS_SYNC_MAX_PER_SEC {
            return false;
        }
        win.push_back(now);
        true
    }

    // ---- SOLID-014 & SOLID-019: Offloaded Cranelift JIT + HMAC-authenticated `.cwasm` cache ----

    pub(crate) async fn compile_and_serialize_offloaded(
        &self,
        entry_comp_bytes: Vec<u8>,
    ) -> Result<(Component, Vec<u8>, bool)> {
        let _permit = self
            .compile_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("compile semaphore closed"))?;
        let engine = self.engine.clone();
        tokio::task::spawn_blocking(move || {
            let compiled = engine.compile_component(&entry_comp_bytes)?;
            let cwasm_bytes = engine.serialize_component(&compiled)?;
            let exports_http = Supervisor::new_with_ceiling(
                engine,
                CapabilityCeiling::sandboxed(),
            )
            .with_supervisor_control(false)
            .component_exports_http(&compiled);
            Ok::<_, anyhow::Error>((compiled, cwasm_bytes, exports_http))
        })
        .await
        .map_err(|e| anyhow::anyhow!("compile task panicked: {e}"))?
    }

    pub fn sign_cwasm_cache_entry(&self, sha256: &str, raw_cwasm: &[u8]) -> Vec<u8> {
        let tag = compute_cwasm_hmac(
            &self.cwasm_hmac_secret(),
            &self.target_triple,
            &self.csolid_cache_tag,
            sha256,
            raw_cwasm,
        );
        let mut out = Vec::with_capacity(CWASM_HMAC_MAGIC.len() + tag.len() + raw_cwasm.len());
        out.extend_from_slice(CWASM_HMAC_MAGIC);
        out.extend_from_slice(&tag);
        out.extend_from_slice(raw_cwasm);
        out
    }

    /// Verifies `SCW1` magic + HMAC-SHA256 before returning the raw `.cwasm` payload for
    /// `unsafe deserialize_component` (SOLID-019). Returns `None` on unsigned or tampered blobs!
    pub fn verify_cwasm_cache_entry<'a>(&self, sha256: &str, blob: &'a [u8]) -> Option<&'a [u8]> {
        if blob.len() < CWASM_HMAC_MAGIC.len() + 32 {
            return None;
        }
        if &blob[..4] != CWASM_HMAC_MAGIC {
            return None;
        }
        let provided_tag = &blob[4..36];
        let raw_cwasm = &blob[36..];
        let expected_tag = compute_cwasm_hmac(
            &self.cwasm_hmac_secret(),
            &self.target_triple,
            &self.csolid_cache_tag,
            sha256,
            raw_cwasm,
        );
        if constant_time_eq(provided_tag, &expected_tag) {
            Some(raw_cwasm)
        } else {
            None
        }
    }

    pub fn cwasm_hmac_secret(&self) -> String {
        if let Some(ref configured) = self.config.cwasm_hmac_secret {
            let tok = configured.trim();
            if !tok.is_empty() && !tok.eq_ignore_ascii_case("UNSET") {
                return tok.to_string();
            }
        }
        if let Ok(env_val) = std::env::var("CWASM_HMAC_SECRET") {
            let tok = env_val.trim();
            if !tok.is_empty() && !tok.eq_ignore_ascii_case("UNSET") {
                return tok.to_string();
            }
        }
        // CLOUD-009: NEVER fall back to `admin_token` or `"UNSET"`! In non-prod/test mode
        // without an explicit secret, use the CSPRNG process-ephemeral 32-byte key.
        self.ephemeral_cwasm_hmac_key.clone()
    }

    // ---- SOLID-001: Globally unique domain locks & DCV-gated custom domain activation ----

    /// Claims a globally unique domain lock for `tenant_id` (enforcing reserved platform domain
    /// rules, in-memory registry & Cloudflare SaaS collision checks, and atomic DynamoDB
    /// `DOMAIN#<host>` `attribute_not_exists(pk)` lock).
    pub async fn claim_domain_globally(
        &self,
        raw_hostname: &str,
        tenant_id: &str,
        org_id: Option<&str>,
        allow_platform_public_subdomain: bool,
    ) -> Result<()> {
        let clean = raw_hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            bail!("invalid empty hostname");
        }
        if !allow_platform_public_subdomain && is_reserved_platform_hostname(&clean) {
            bail!("reserved: hostname '{clean}' is a reserved platform or internal domain");
        }
        if let Some(existing_tid) = self.registry.find_domain_owner(&clean) {
            if existing_tid != tenant_id {
                bail!("conflict: hostname '{clean}' is already owned by another app");
            }
        }
        if let Some(cf_rec) = self.cloudflare_saas.get_record(&clean) {
            if cf_rec.tenant_id != tenant_id {
                bail!("conflict: hostname '{clean}' is already registered to another app");
            }
        }
        if let Some(store) = &self.control_store {
            if !store.acquire_domain_lock(&clean, tenant_id, org_id).await? {
                bail!("conflict: hostname '{clean}' is already locked by another tenant");
            }
        }
        Ok(())
    }

    pub fn is_billing_exempt(&self, tenant_id: &str) -> bool {
        self.config.billing_exempt_tenants.contains(tenant_id)
    }

    pub fn trial_hash_salt(&self) -> String {
        std::env::var("SOLID_TRIAL_HASH_SALT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                let tok = self.config.admin_token.trim();
                if tok.is_empty() {
                    None
                } else {
                    Some(tok.to_string())
                }
            })
            .unwrap_or_else(|| self.ephemeral_cwasm_hmac_key.clone())
    }

    /// Evaluates whether a newly registering organisation is eligible for the automatic 40-day
    /// Starter free trial, enforces per-IP daily signup rate limits and global active trial cap,
    /// and atomically attaches the `TrialStarter` slot + permanent anti-duplicate-trial claim hashes.
    ///
    /// - Invited members joining an existing org (`consumed_invite.is_some()`) NEVER get a second trial.
    /// - Returns `Err((429, ...))` when the source IP exceeds `max_signups_per_ip_per_day`.
    pub async fn prepare_trial_grant_for_registration(
        &self,
        ok: &mut passkey::AuthSuccess,
        client_ip: IpAddr,
        now_s: u64,
    ) -> std::result::Result<bool, (u16, String)> {
        if ok.consumed_invite.is_some() {
            return Ok(false);
        }
        let cfg = &self.config.trial_config;
        let salt = self.trial_hash_salt();
        let day_bucket = now_s / SECONDS_PER_DAY;
        let ip_hash = hash_trial_identifier(&salt, "ip", &client_ip.to_string());

        // 1. Per-IP daily signup rate limit (org creation + trial activation).
        if cfg.max_signups_per_ip_per_day > 0 {
            let ip_allowed = if let Some(store) = &self.control_store {
                store
                    .try_consume_ip_signup_atomic(
                        day_bucket,
                        &ip_hash,
                        cfg.max_signups_per_ip_per_day,
                        now_s.saturating_add(2 * SECONDS_PER_DAY),
                    )
                    .await
                    .unwrap_or(true)
            } else {
                self.accounts.try_consume_ip_signup(
                    day_bucket,
                    &ip_hash,
                    cfg.max_signups_per_ip_per_day,
                )
            };
            if !ip_allowed {
                return Err((
                    429,
                    "Too many accounts have been created from this network today. Please try again tomorrow.".to_string(),
                ));
            }
        }

        if cfg.require_card {
            return Ok(false);
        }

        // 2. Anti-duplicate-trial check (salted SHA-256 hash of credential ID & original user ID).
        let cred_hash = hash_trial_identifier(&salt, "cred", &ok.credential.credential_id);
        let user_hash = hash_trial_identifier(&salt, "user", &ok.user.user_id);

        let already_claimed = if let Some(store) = &self.control_store {
            store.has_trial_claim(&cred_hash).await.unwrap_or(false)
                || self.accounts.has_trial_claim(&cred_hash)
        } else {
            self.accounts.has_trial_claim(&cred_hash)
        };
        if already_claimed {
            return Ok(false);
        }

        // 3. Enforce global active trial ceiling (`max_active_global`).
        if self.accounts.count_active_trials(now_s) >= cfg.max_active_global {
            return Ok(false);
        }

        // 4. Atomically claim trial hashes before granting the TrialStarter slot.
        let cred_claim = TrialClaimRecord {
            claim_hash: cred_hash.clone(),
            kind: "cred".to_string(),
            claimed_at_epoch_s: now_s,
        };
        let user_claim = TrialClaimRecord {
            claim_hash: user_hash.clone(),
            kind: "user".to_string(),
            claimed_at_epoch_s: now_s,
        };
        if let Some(store) = &self.control_store {
            match store.claim_trial_unique(&cred_claim).await {
                Ok(true) => {
                    let _ = store.claim_trial_unique(&user_claim).await;
                }
                Ok(false) => return Ok(false),
                Err(e) => {
                    tracing::error!("trial claim persistence failed: {e:#}");
                    return Err((503, "Temporary authentication store error.".to_string()));
                }
            }
        }
        self.accounts.record_trial_claim(cred_claim);
        self.accounts.record_trial_claim(user_claim);

        // 5. Create the org's single 40-day TrialStarter slot atomically on `ok.account`.
        let slot_id = format!("slot_trial_{}", passkey::PasskeyAuth::random_hex(8));
        let slot = PackageSlotRecord::new_trial(&ok.account.account_id, slot_id.clone(), now_s, cfg);
        ok.account.trial_granted = true;
        ok.account.signup_at_epoch_s = now_s;
        ok.account.apps_without_package = AppsWithoutPackagePolicy::HardStop;
        ok.account.package_slots.push(slot.clone());
        let ev = ok.account.record_audit(
            Some(ok.user.user_id.clone()),
            Some(ok.user.username.clone()),
            "trial_granted",
            serde_json::json!({
                "slot_id": slot_id,
                "tier": "trial_starter",
                "duration_days": cfg.duration_days,
                "expires_at_epoch_s": slot.paid_through_epoch_s,
                "grace_until_epoch_s": slot.grace_until_epoch_s
            }),
            now_s,
        );
        if let Some(store) = &self.control_store {
            let _ = store.save_audit_event(&ev).await;
        }
        Ok(true)
    }

    /// Evaluates whether a tenant app may serve public traffic right now (`now_s`), checking
    /// trial expiry, package slot status, custom-domain trial restrictions, org fallback policy,
    /// and monthly allowance ceilings BEFORE loading or invoking any Wasm module (zero Wasm / zero fuel).
    pub fn evaluate_app_availability(
        &self,
        rec: &TenantRecord,
        incoming_host: Option<&str>,
        now_s: u64,
    ) -> AppAvailability {
        use crate::error_page::{PublicUnavailableKind, UsageLimitSubtype};

        if self.is_billing_exempt(&rec.tenant_id) {
            return AppAvailability::Available;
        }

        if let Some(org_id) = rec.owner_account_id.as_deref() {
            let Some(org) = self.accounts.get_account(org_id) else {
                return AppAvailability::Unavailable {
                    public_kind: PublicUnavailableKind::NoActivePlan,
                    diagnostic: AppUnavailabilityDiagnostic {
                        code: AppDiagnosticCode::NoActivePlan,
                        http_status: 402,
                        message: "The owning organisation could not be found.".to_string(),
                        started_at_epoch_s: None,
                        expires_at_epoch_s: None,
                        grace_until_epoch_s: None,
                        next_reset_epoch_s: None,
                        usage: serde_json::json!({}),
                        limits: serde_json::json!({}),
                        available_actions: vec!["choose_package".to_string()],
                    },
                };
            };

            let anchor = org.signup_at_epoch_s.max(org.created_at_epoch_s);

            if let Some(slot) = org.slot_for_tenant(&rec.tenant_id) {
                let eff_status = slot.effective_status(now_s);
                let mut slot_view = slot.clone();
                slot_view.maybe_reset_period(now_s);
                let mut rec_view = rec.clone();
                rec_view.maybe_reset_period(slot.started_at_epoch_s.max(anchor), now_s);
                let allowance = slot_view.allowance();
                let next_reset = slot_view.next_period_reset_epoch_s(now_s);

                if eff_status != SlotStatus::Active {
                    if slot.tier == PackageTier::TrialStarter {
                        return AppAvailability::Unavailable {
                            public_kind: PublicUnavailableKind::TrialEnded,
                            diagnostic: AppUnavailabilityDiagnostic {
                                code: AppDiagnosticCode::TrialEnded,
                                http_status: 402,
                                message: "Your 40-day Starter trial has ended. Assign a paid Starter, Pro or Scale package slot (or enable Pay-As-You-Go fallback with prepaid credits) to restore this app in-place.".to_string(),
                                started_at_epoch_s: Some(slot.started_at_epoch_s),
                                expires_at_epoch_s: Some(slot.paid_through_epoch_s),
                                grace_until_epoch_s: Some(slot.grace_until_epoch_s),
                                next_reset_epoch_s: None,
                                usage: serde_json::json!({
                                    "fuel_consumed": slot_view.period_fuel_consumed,
                                    "egress_bytes": slot_view.period_egress_bytes,
                                    "db_storage_bytes": rec.db_storage_bytes
                                }),
                                limits: serde_json::json!({
                                    "fuel_per_month": allowance.included_fuel_per_month,
                                    "egress_bytes_per_month": allowance.included_egress_bytes_per_month,
                                    "db_storage_bytes": allowance.included_db_storage_bytes,
                                    "custom_domains": allowance.max_custom_domains
                                }),
                                available_actions: vec![
                                    "purchase_package".to_string(),
                                    "assign_paid_slot".to_string(),
                                    "enable_payg_fallback".to_string(),
                                ],
                            },
                        };
                    }
                    // Paid slot in Grace / Expired / Cancelled: check org PAYG fallback if enabled & funded.
                    if !(org.allows_payg_fallback() && org.prepaid_microcents > 0 && rec.subscription_active) {
                        return AppAvailability::Unavailable {
                            public_kind: PublicUnavailableKind::NoActivePlan,
                            diagnostic: AppUnavailabilityDiagnostic {
                                code: AppDiagnosticCode::NoActivePlan,
                                http_status: 402,
                                message: "This app's assigned package slot is no longer active. Renew the package, assign another active slot, or enable Pay-As-You-Go credits.".to_string(),
                                started_at_epoch_s: Some(slot.started_at_epoch_s),
                                expires_at_epoch_s: Some(slot.paid_through_epoch_s),
                                grace_until_epoch_s: Some(slot.grace_until_epoch_s),
                                next_reset_epoch_s: None,
                                usage: serde_json::json!({
                                    "fuel_consumed": slot_view.period_fuel_consumed,
                                    "egress_bytes": slot_view.period_egress_bytes,
                                    "db_storage_bytes": rec.db_storage_bytes
                                }),
                                limits: serde_json::json!({
                                    "fuel_per_month": allowance.included_fuel_per_month,
                                    "egress_bytes_per_month": allowance.included_egress_bytes_per_month,
                                    "db_storage_bytes": allowance.included_db_storage_bytes
                                }),
                                available_actions: vec![
                                    "purchase_package".to_string(),
                                    "assign_paid_slot".to_string(),
                                    "enable_payg_fallback".to_string(),
                                ],
                            },
                        };
                    }
                } else {
                    // Active slot! Enforce trial custom-domain block on request path too.
                    if slot.tier == PackageTier::TrialStarter {
                        if let Some(h) = incoming_host {
                            if is_custom_domain_hostname(h) {
                                return AppAvailability::Unavailable {
                                    public_kind: PublicUnavailableKind::NoActivePlan,
                                    diagnostic: AppUnavailabilityDiagnostic {
                                        code: AppDiagnosticCode::NoActivePlan,
                                        http_status: 402,
                                        message: "Trial apps use only the default *.grexie.dev subdomain and cannot serve custom domains. Move this app to a paid Starter, Pro or Scale package to enable custom domains.".to_string(),
                                        started_at_epoch_s: Some(slot.started_at_epoch_s),
                                        expires_at_epoch_s: Some(slot.paid_through_epoch_s),
                                        grace_until_epoch_s: Some(slot.grace_until_epoch_s),
                                        next_reset_epoch_s: next_reset,
                                        usage: serde_json::json!({}),
                                        limits: serde_json::json!({ "custom_domains": 0 }),
                                        available_actions: vec!["purchase_package".to_string(), "assign_paid_slot".to_string()],
                                    },
                                };
                            }
                        }
                    }

                    if !rec.subscription_active {
                        return AppAvailability::Unavailable {
                            public_kind: PublicUnavailableKind::NoActivePlan,
                            diagnostic: AppUnavailabilityDiagnostic {
                                code: AppDiagnosticCode::NoActivePlan,
                                http_status: 402,
                                message: "This app is currently paused.".to_string(),
                                started_at_epoch_s: Some(slot.started_at_epoch_s),
                                expires_at_epoch_s: Some(slot.paid_through_epoch_s),
                                grace_until_epoch_s: Some(slot.grace_until_epoch_s),
                                next_reset_epoch_s: next_reset,
                                usage: serde_json::json!({}),
                                limits: serde_json::json!({}),
                                available_actions: vec!["assign_paid_slot".to_string()],
                            },
                        };
                    }

                    let rem_fuel = allowance
                        .included_fuel_per_month
                        .saturating_sub(slot_view.period_fuel_consumed)
                        .min(
                            allowance
                                .included_fuel_per_month
                                .saturating_sub(rec_view.app_period_covered_fuel),
                        );
                    let rem_egress = allowance
                        .included_egress_bytes_per_month
                        .saturating_sub(slot_view.period_egress_bytes)
                        .min(
                            allowance
                                .included_egress_bytes_per_month
                                .saturating_sub(rec_view.app_period_covered_egress),
                        );
                    let can_pay_overage =
                        allowance.allows_overage_credits && org.prepaid_microcents > 0;
                    let retry_after_secs = next_reset.map(|r| r.saturating_sub(now_s));

                    if rem_fuel == 0 && !can_pay_overage {
                        return AppAvailability::Unavailable {
                            public_kind: PublicUnavailableKind::UsageLimitReached(
                                UsageLimitSubtype::MonthlyAllowance { retry_after_secs },
                            ),
                            diagnostic: AppUnavailabilityDiagnostic {
                                code: AppDiagnosticCode::FuelLimitReached,
                                http_status: 402,
                                message: "This app has reached its monthly compute fuel allowance.".to_string(),
                                started_at_epoch_s: Some(slot_view.period_start_epoch_s),
                                expires_at_epoch_s: (slot.paid_through_epoch_s > 0)
                                    .then_some(slot.paid_through_epoch_s),
                                grace_until_epoch_s: (slot.grace_until_epoch_s > 0)
                                    .then_some(slot.grace_until_epoch_s),
                                next_reset_epoch_s: next_reset,
                                usage: serde_json::json!({
                                    "fuel_consumed": slot_view.period_fuel_consumed,
                                    "app_covered_fuel": rec_view.app_period_covered_fuel
                                }),
                                limits: serde_json::json!({
                                    "fuel_per_month": allowance.included_fuel_per_month,
                                    "allows_overage_credits": allowance.allows_overage_credits
                                }),
                                available_actions: if slot.tier.is_trial() {
                                    vec!["purchase_package".to_string(), "assign_paid_slot".to_string()]
                                } else {
                                    vec!["upgrade_slot".to_string(), "top_up_credits".to_string()]
                                },
                            },
                        };
                    }

                    if rem_egress == 0 && !can_pay_overage {
                        return AppAvailability::Unavailable {
                            public_kind: PublicUnavailableKind::UsageLimitReached(
                                UsageLimitSubtype::MonthlyAllowance { retry_after_secs },
                            ),
                            diagnostic: AppUnavailabilityDiagnostic {
                                code: AppDiagnosticCode::EgressLimitReached,
                                http_status: 402,
                                message: "This app has reached its monthly outbound egress allowance.".to_string(),
                                started_at_epoch_s: Some(slot_view.period_start_epoch_s),
                                expires_at_epoch_s: (slot.paid_through_epoch_s > 0)
                                    .then_some(slot.paid_through_epoch_s),
                                grace_until_epoch_s: (slot.grace_until_epoch_s > 0)
                                    .then_some(slot.grace_until_epoch_s),
                                next_reset_epoch_s: next_reset,
                                usage: serde_json::json!({
                                    "egress_bytes": slot_view.period_egress_bytes,
                                    "app_covered_egress": rec_view.app_period_covered_egress
                                }),
                                limits: serde_json::json!({
                                    "egress_bytes_per_month": allowance.included_egress_bytes_per_month,
                                    "allows_overage_credits": allowance.allows_overage_credits
                                }),
                                available_actions: if slot.tier.is_trial() {
                                    vec!["purchase_package".to_string(), "assign_paid_slot".to_string()]
                                } else {
                                    vec!["upgrade_slot".to_string(), "top_up_credits".to_string()]
                                },
                            },
                        };
                    }

                    let db_limit = rec.effective_db_storage_limit_bytes_with_account(Some(&org), now_s);
                    if db_limit > 0 && rec.db_storage_bytes > db_limit {
                        return AppAvailability::Unavailable {
                            public_kind: PublicUnavailableKind::UsageLimitReached(
                                UsageLimitSubtype::StorageLimit,
                            ),
                            diagnostic: AppUnavailabilityDiagnostic {
                                code: AppDiagnosticCode::DbStorageLimitReached,
                                http_status: 402,
                                message: "This app has reached its solid:db storage limit.".to_string(),
                                started_at_epoch_s: Some(slot_view.period_start_epoch_s),
                                expires_at_epoch_s: None,
                                grace_until_epoch_s: None,
                                next_reset_epoch_s: None,
                                usage: serde_json::json!({ "db_storage_bytes": rec.db_storage_bytes }),
                                limits: serde_json::json!({ "db_storage_limit_bytes": db_limit }),
                                available_actions: if slot.tier.is_trial() {
                                    vec!["purchase_package".to_string(), "assign_paid_slot".to_string()]
                                } else {
                                    vec!["upgrade_slot".to_string(), "top_up_credits".to_string()]
                                },
                            },
                        };
                    }

                    return AppAvailability::Available;
                }
            }

            // No explicit PackageSlotRecord assigned to this app.
            if org.is_tenant_covered_by_legacy_base(&rec.tenant_id, now_s) {
                if !rec.subscription_active {
                    return AppAvailability::Unavailable {
                        public_kind: PublicUnavailableKind::NoActivePlan,
                        diagnostic: AppUnavailabilityDiagnostic {
                            code: AppDiagnosticCode::NoActivePlan,
                            http_status: 402,
                            message: "This app's subscription is not active.".to_string(),
                            started_at_epoch_s: None,
                            expires_at_epoch_s: None,
                            grace_until_epoch_s: None,
                            next_reset_epoch_s: None,
                            usage: serde_json::json!({}),
                            limits: serde_json::json!({}),
                            available_actions: vec!["purchase_package".to_string()],
                        },
                    };
                }
                let mut rec_view = rec.clone();
                rec_view.maybe_reset_period(anchor, now_s);
                let legacy = PackageTier::BaseLegacy.allowance();
                let next_reset = rec_view
                    .period_start_epoch_s
                    .saturating_add(SECONDS_PER_BILLING_MONTH);
                let retry_after_secs = Some(next_reset.saturating_sub(now_s));
                if rec_view.period_fuel_consumed >= legacy.included_fuel_per_month
                    && org.prepaid_microcents == 0
                {
                    return AppAvailability::Unavailable {
                        public_kind: PublicUnavailableKind::UsageLimitReached(
                            UsageLimitSubtype::MonthlyAllowance { retry_after_secs },
                        ),
                        diagnostic: AppUnavailabilityDiagnostic {
                            code: AppDiagnosticCode::FuelLimitReached,
                            http_status: 402,
                            message: "This app has reached its monthly fuel allowance with zero overage credits.".to_string(),
                            started_at_epoch_s: Some(rec_view.period_start_epoch_s),
                            expires_at_epoch_s: None,
                            grace_until_epoch_s: None,
                            next_reset_epoch_s: Some(next_reset),
                            usage: serde_json::json!({ "fuel_consumed": rec_view.period_fuel_consumed }),
                            limits: serde_json::json!({ "fuel_per_month": legacy.included_fuel_per_month }),
                            available_actions: vec!["top_up_credits".to_string(), "purchase_package".to_string()],
                        },
                    };
                }
                return AppAvailability::Available;
            }

            if org.allows_payg_fallback() {
                if org.prepaid_microcents == 0 {
                    return AppAvailability::Unavailable {
                        public_kind: PublicUnavailableKind::NoActivePlan,
                        diagnostic: AppUnavailabilityDiagnostic {
                            code: AppDiagnosticCode::PaygCapacityExhausted,
                            http_status: 402,
                            message: "Your Pay-As-You-Go credit balance has been exhausted. Top up credits or assign a Starter, Pro or Scale package slot.".to_string(),
                            started_at_epoch_s: None,
                            expires_at_epoch_s: None,
                            grace_until_epoch_s: None,
                            next_reset_epoch_s: None,
                            usage: serde_json::json!({ "prepaid_microcents": 0 }),
                            limits: serde_json::json!({}),
                            available_actions: vec!["top_up_credits".to_string(), "purchase_package".to_string()],
                        },
                    };
                }
                if !rec.subscription_active {
                    return AppAvailability::Unavailable {
                        public_kind: PublicUnavailableKind::NoActivePlan,
                        diagnostic: AppUnavailabilityDiagnostic {
                            code: AppDiagnosticCode::NoActivePlan,
                            http_status: 402,
                            message: "This app is currently paused.".to_string(),
                            started_at_epoch_s: None,
                            expires_at_epoch_s: None,
                            grace_until_epoch_s: None,
                            next_reset_epoch_s: None,
                            usage: serde_json::json!({}),
                            limits: serde_json::json!({}),
                            available_actions: vec!["purchase_package".to_string(), "top_up_credits".to_string()],
                        },
                    };
                }
                return AppAvailability::Available;
            }

            // HardStop fallback & no active package slot!
            if let Some(trial) = org.trial_slot() {
                if !trial.is_usable_for_traffic(now_s) && !org.has_active_paid_slot(now_s) {
                    return AppAvailability::Unavailable {
                        public_kind: PublicUnavailableKind::TrialEnded,
                        diagnostic: AppUnavailabilityDiagnostic {
                            code: AppDiagnosticCode::TrialEnded,
                            http_status: 402,
                            message: "Your 40-day Starter trial has ended. Choose a Starter, Pro or Scale package or enable Pay-As-You-Go credits.".to_string(),
                            started_at_epoch_s: Some(trial.started_at_epoch_s),
                            expires_at_epoch_s: Some(trial.paid_through_epoch_s),
                            grace_until_epoch_s: Some(trial.grace_until_epoch_s),
                            next_reset_epoch_s: None,
                            usage: serde_json::json!({}),
                            limits: serde_json::json!({}),
                            available_actions: vec!["purchase_package".to_string(), "enable_payg_fallback".to_string()],
                        },
                    };
                }
            }

            return AppAvailability::Unavailable {
                public_kind: PublicUnavailableKind::NoActivePlan,
                diagnostic: AppUnavailabilityDiagnostic {
                    code: AppDiagnosticCode::NoActivePlan,
                    http_status: 402,
                    message: "This app does not have an assigned package slot and organisation fallback is set to Hard stop.".to_string(),
                    started_at_epoch_s: None,
                    expires_at_epoch_s: None,
                    grace_until_epoch_s: None,
                    next_reset_epoch_s: None,
                    usage: serde_json::json!({}),
                    limits: serde_json::json!({}),
                    available_actions: vec![
                        "assign_paid_slot".to_string(),
                        "purchase_package".to_string(),
                        "enable_payg_fallback".to_string(),
                    ],
                },
            };
        }

        // Standalone tenant (no owner_account_id)
        if !rec.subscription_active {
            return AppAvailability::Unavailable {
                public_kind: PublicUnavailableKind::NoActivePlan,
                diagnostic: AppUnavailabilityDiagnostic {
                    code: AppDiagnosticCode::NoActivePlan,
                    http_status: 402,
                    message: "This app does not have an active plan.".to_string(),
                    started_at_epoch_s: None,
                    expires_at_epoch_s: None,
                    grace_until_epoch_s: None,
                    next_reset_epoch_s: None,
                    usage: serde_json::json!({}),
                    limits: serde_json::json!({}),
                    available_actions: vec!["purchase_package".to_string()],
                },
            };
        }
        let mut rec_view = rec.clone();
        rec_view.maybe_reset_period(rec.period_start_epoch_s, now_s);
        let next_reset = rec_view
            .period_start_epoch_s
            .saturating_add(SECONDS_PER_BILLING_MONTH);
        let retry_after_secs = Some(next_reset.saturating_sub(now_s));
        if rec_view.period_fuel_consumed >= 50_000_000 && rec.prepaid_microcents == 0 {
            return AppAvailability::Unavailable {
                public_kind: PublicUnavailableKind::UsageLimitReached(
                    UsageLimitSubtype::MonthlyAllowance { retry_after_secs },
                ),
                diagnostic: AppUnavailabilityDiagnostic {
                    code: AppDiagnosticCode::FuelLimitReached,
                    http_status: 402,
                    message: "This app has reached its monthly fuel allowance.".to_string(),
                    started_at_epoch_s: Some(rec_view.period_start_epoch_s),
                    expires_at_epoch_s: None,
                    grace_until_epoch_s: None,
                    next_reset_epoch_s: Some(next_reset),
                    usage: serde_json::json!({ "fuel_consumed": rec_view.period_fuel_consumed }),
                    limits: serde_json::json!({ "fuel_per_month": 50_000_000 }),
                    available_actions: vec!["top_up_credits".to_string()],
                },
            };
        }
        AppAvailability::Available
    }

    /// Server-side custom-domain entitlement enforcement (REST, MCP, CLI, stacks):
    /// - `TrialStarter` allows **0 custom domains** (default `*.grexie.dev` only).
    /// - Paid `Starter` (1), `Pro` (1), `Scale` (3), `BaseLegacy` (1).
    /// Checked BEFORE acquiring any domain lock or creating a Cloudflare certificate!
    pub fn check_custom_domain_entitlement(
        &self,
        rec: &TenantRecord,
        org_id: &str,
        adding_hostname: &str,
        now_s: u64,
    ) -> std::result::Result<(), (u16, String)> {
        if self.is_billing_exempt(&rec.tenant_id) {
            return Ok(());
        }
        let Some(org) = self.accounts.get_account(org_id) else {
            return Ok(());
        };
        let clean_new = solid_hosted_common::normalize_domain_key(adding_hostname);
        let existing_custom = rec.custom_domains_all();
        let already_attached = existing_custom.iter().any(|d| d == &clean_new);

        if let Some(slot) = org.slot_for_tenant(&rec.tenant_id) {
            if !slot.is_usable_for_traffic(now_s) {
                return Err((
                    402,
                    if slot.tier.is_trial() {
                        "Your 40-day Starter trial has ended. Move this app to a paid Starter, Pro or Scale package to configure custom domains.".to_string()
                    } else {
                        "This app's package slot is no longer active. Assign an active paid package to configure custom domains.".to_string()
                    },
                ));
            }
            let allowance = slot.allowance();
            if allowance.max_custom_domains == 0 {
                return Err((
                    402,
                    "Trial apps use only the default *.grexie.dev subdomain. Move this app to a paid Starter, Pro or Scale package to unlock custom domains.".to_string(),
                ));
            }
            let current_count = existing_custom.len() as u32;
            if !already_attached && current_count >= allowance.max_custom_domains {
                return Err((
                    402,
                    format!(
                        "Your {} package includes up to {} custom domain(s) per app (currently {}). Upgrade to Scale for up to 3 custom domains per app, or remove an existing custom domain first.",
                        allowance.display_name, allowance.max_custom_domains, current_count
                    ),
                ));
            }
            return Ok(());
        }

        if org.is_tenant_covered_by_legacy_base(&rec.tenant_id, now_s) {
            let max_d = PackageTier::BaseLegacy.allowance().max_custom_domains;
            let current_count = existing_custom.len() as u32;
            if !already_attached && current_count >= max_d {
                return Err((
                    402,
                    format!(
                        "Your legacy Base package includes up to {max_d} custom domain per app. Move to a Scale package for up to 3 custom domains."
                    ),
                ));
            }
            return Ok(());
        }

        if org.allows_payg_fallback() && org.prepaid_microcents > 0 {
            return Ok(());
        }

        Err((
            402,
            "An active paid Starter, Pro or Scale package (or Pay-As-You-Go fallback with prepaid credits) is required to attach custom domains.".to_string(),
        ))
    }

    /// Assigns (or swaps) a package slot onto `app_id` atomically, checking same-org ownership,
    /// custom-domain downgrade limits, in-place restoration of stopped/grace apps, and audit logging.
    #[allow(clippy::too_many_arguments)]
    pub async fn assign_app_package(
        &self,
        org_id: &str,
        app_id: &str,
        slot_id: Option<&str>,
        tier: Option<PackageTier>,
        swap_with_app_id: Option<&str>,
        remove_excess_domains: bool,
        actor: Option<(&str, &str)>,
        now_s: u64,
    ) -> std::result::Result<serde_json::Value, (u16, String)> {
        let Some(mut rec) = self.registry.get_tenant(app_id) else {
            return Err((404, format!("App '{app_id}' was not found.")));
        };
        if rec.owner_account_id.as_deref() != Some(org_id) {
            return Err((
                403,
                "Forbidden: you cannot assign a package slot to an app outside your organisation.".to_string(),
            ));
        }
        let Some(org) = self.accounts.get_account(org_id) else {
            return Err((404, "Organisation not found.".to_string()));
        };

        let resolved_slot_id = if let Some(sid) = slot_id.map(str::trim).filter(|s| !s.is_empty()) {
            // Verify slot belongs to this org (reject cross-org assignment cleanly!).
            if org.slot_by_id(sid).is_none() {
                return Err((
                    404,
                    format!("Package slot '{sid}' was not found in your organisation."),
                ));
            }
            sid.to_string()
        } else if let Some(t) = tier {
            org.find_unassigned_active_slot_id(now_s, Some(t))
                .ok_or_else(|| {
                    (
                        409,
                        format!(
                            "No unassigned active {} package slot is available in your organisation.",
                            t.display_name()
                        ),
                    )
                })?
        } else {
            return Err((400, "Please specify either 'slot_id' or 'tier'.".to_string()));
        };

        let target_slot = org
            .slot_by_id(&resolved_slot_id)
            .ok_or_else(|| (404, format!("Package slot '{resolved_slot_id}' not found.")))?;
        let target_max_domains = target_slot.allowance().max_custom_domains;
        let existing_custom = rec.custom_domains_all();
        if (existing_custom.len() as u32) > target_max_domains {
            if !remove_excess_domains {
                return Err((
                    409,
                    format!(
                        "This app currently has {} custom domain(s), but {} allows at most {}. Remove the excess custom domain(s) first or pass remove_excess_domains: true to confirm removal.",
                        existing_custom.len(),
                        target_slot.tier.display_name(),
                        target_max_domains
                    ),
                ));
            }
            // Remove excess custom domains (keep up to `target_max_domains`).
            let to_remove: Vec<String> = existing_custom
                .iter()
                .skip(target_max_domains as usize)
                .cloned()
                .collect();
            for dom in &to_remove {
                rec.domains
                    .retain(|d| !solid_hosted_common::normalize_domain_key(d).eq_ignore_ascii_case(dom));
                rec.pending_domains
                    .retain(|d| !solid_hosted_common::normalize_domain_key(d).eq_ignore_ascii_case(dom));
                self.cloudflare_saas.remove_record(dom);
                if let Some(store) = &self.control_store {
                    let _ = store.release_domain_lock(dom, app_id).await;
                }
            }
            rec.reconcile_default_domain_redirect();
        }

        // Also check swapped app's custom-domain compatibility if swapping!
        let mut swapped_app_rec: Option<TenantRecord> = None;
        if let Some(other_id) = target_slot
            .assigned_tenant_id
            .as_deref()
            .filter(|id| *id != app_id)
        {
            if swap_with_app_id != Some(other_id) {
                return Err((
                    409,
                    format!(
                        "Package slot '{resolved_slot_id}' is currently assigned to app '{other_id}'. Pass swap_with_app_id: '{other_id}' to swap atomically."
                    ),
                ));
            }
            if let Some(other_t) = self.registry.get_tenant(other_id) {
                let other_new_max = org
                    .slot_for_tenant(app_id)
                    .map(|s| s.allowance().max_custom_domains)
                    .unwrap_or(0);
                if other_t.custom_domain_count() > other_new_max && !remove_excess_domains {
                    return Err((
                        409,
                        format!(
                            "Cannot swap: app '{other_id}' has {} custom domain(s) which exceeds the swapped slot's limit ({other_new_max}).",
                            other_t.custom_domain_count()
                        ),
                    ));
                }
                swapped_app_rec = Some(other_t);
            }
        }

        let actor_uid = actor.map(|(u, _)| u.to_string());
        let actor_uname = actor.map(|(_, n)| n.to_string());
        let action_name = if swap_with_app_id.is_some() {
            "slot_swapped"
        } else {
            "slot_assigned"
        };

        let mut assigned_slot_out: Option<PackageSlotRecord> = None;
        let mut swapped_info_out: Option<(String, Option<String>)> = None;
        let mut audit_ev_out = None;

        let updated_org = if let Some(store) = &self.control_store {
            match store
                .update_account_cas(org_id, |acc| {
                    let (slot, swapped) = acc
                        .assign_slot_to_tenant(&resolved_slot_id, app_id, swap_with_app_id, now_s)
                        .map_err(|e| anyhow::anyhow!(e))?;
                    let ev = acc.record_audit(
                        actor_uid.clone(),
                        actor_uname.clone(),
                        action_name,
                        serde_json::json!({
                            "app_id": app_id,
                            "slot_id": slot.slot_id,
                            "tier": slot.tier,
                            "swapped_with": swapped.as_ref().map(|(o, _)| o)
                        }),
                        now_s,
                    );
                    assigned_slot_out = Some(slot);
                    swapped_info_out = swapped;
                    audit_ev_out = Some(ev);
                    Ok(())
                })
                .await
            {
                Ok(Some(a)) => a,
                Ok(None) => return Err((404, "Organisation not found.".to_string())),
                Err(e) => {
                    let msg = e.to_string();
                    let code = if msg.contains("forbidden") {
                        403
                    } else if msg.contains("conflict") {
                        409
                    } else {
                        400
                    };
                    return Err((code, msg));
                }
            }
        } else {
            let mut acc = org.clone();
            let (slot, swapped) = acc
                .assign_slot_to_tenant(&resolved_slot_id, app_id, swap_with_app_id, now_s)
                .map_err(|e| {
                    let code = if e.contains("forbidden") {
                        403
                    } else if e.contains("conflict") {
                        409
                    } else {
                        400
                    };
                    (code, e)
                })?;
            acc.record_audit(
                actor_uid,
                actor_uname,
                action_name,
                serde_json::json!({
                    "app_id": app_id,
                    "slot_id": slot.slot_id,
                    "tier": slot.tier,
                    "swapped_with": swapped.as_ref().map(|(o, _)| o)
                }),
                now_s,
            );
            assigned_slot_out = Some(slot);
            swapped_info_out = swapped;
            acc
        };

        let assigned_slot = assigned_slot_out.unwrap();
        // In-place upgrade/assignment automatically restores a stopped/grace app!
        rec.assigned_slot_id = Some(assigned_slot.slot_id.clone());
        rec.assigned_package_tier = Some(assigned_slot.tier);
        rec.subscription_active = true;
        if rec.period_start_epoch_s == 0 {
            rec.period_start_epoch_s = assigned_slot.period_start_epoch_s;
        }
        if let Some(store) = &self.control_store {
            if let Err(e) = store.save_tenant(&rec).await {
                tracing::error!("save_tenant after slot assign failed: {e:#}");
                return Err((503, "Temporary control-plane persistence error.".to_string()));
            }
            if let Some(ev) = &audit_ev_out {
                let _ = store.save_audit_event(ev).await;
            }
        }
        self.accounts.upsert_account(updated_org.clone());
        self.registry.upsert_tenant(rec.clone());
        self.refresh_tenant_runtime_quotas(&rec);
        health_sidecar::notify_app_lifecycle(
            self,
            &rec,
            "app.package_changed",
            serde_json::json!({
                "action": "assigned",
                "slot_id": assigned_slot.slot_id,
                "tier": assigned_slot.tier,
                "swapped_with": swapped_info_out.as_ref().map(|(o, _)| o),
            }),
        )
        .await;

        if let (Some((other_tid, other_new_sid)), Some(mut other_t)) =
            (&swapped_info_out, swapped_app_rec)
        {
            other_t.assigned_slot_id = other_new_sid.clone();
            other_t.assigned_package_tier = other_new_sid
                .as_deref()
                .and_then(|sid| updated_org.slot_by_id(sid))
                .map(|s| s.tier);
            if other_t.assigned_slot_id.is_none() && !updated_org.allows_payg_fallback() {
                other_t.subscription_active = false;
                self.ws_hub
                    .close_tenant(other_tid, 4002, "app temporarily unavailable");
            }
            if let Some(store) = &self.control_store {
                let _ = store.save_tenant(&other_t).await;
            }
            self.registry.upsert_tenant(other_t.clone());
            self.refresh_tenant_runtime_quotas(&other_t);
        }

        Ok(serde_json::json!({
            "app_id": app_id,
            "slot": assigned_slot,
            "swapped_with": swapped_info_out.map(|(other, sid)| serde_json::json!({
                "app_id": other,
                "new_slot_id": sid
            })),
            "subscription_active": rec.subscription_active
        }))
    }

    /// Unassigns any package slot from `app_id` without resetting slot usage or expiry.
    pub async fn unassign_app_package(
        &self,
        org_id: &str,
        app_id: &str,
        actor: Option<(&str, &str)>,
        now_s: u64,
    ) -> std::result::Result<serde_json::Value, (u16, String)> {
        let Some(mut rec) = self.registry.get_tenant(app_id) else {
            return Err((404, format!("App '{app_id}' was not found.")));
        };
        if rec.owner_account_id.as_deref() != Some(org_id) {
            return Err((403, "Forbidden: app belongs to another organisation.".to_string()));
        }
        let actor_uid = actor.map(|(u, _)| u.to_string());
        let actor_uname = actor.map(|(_, n)| n.to_string());
        let mut released_slot: Option<PackageSlotRecord> = None;
        let mut audit_ev = None;

        let updated_org = if let Some(store) = &self.control_store {
            match store
                .update_account_cas(org_id, |acc| {
                    released_slot = acc.unassign_tenant_slot(app_id);
                    if let Some(ref s) = released_slot {
                        audit_ev = Some(acc.record_audit(
                            actor_uid.clone(),
                            actor_uname.clone(),
                            "slot_unassigned",
                            serde_json::json!({ "app_id": app_id, "slot_id": s.slot_id, "tier": s.tier }),
                            now_s,
                        ));
                    }
                    Ok(())
                })
                .await
            {
                Ok(Some(a)) => a,
                Ok(None) => return Err((404, "Organisation not found.".to_string())),
                Err(e) => return Err((503, e.to_string())),
            }
        } else {
            let Some(mut acc) = self.accounts.get_account(org_id) else {
                return Err((404, "Organisation not found.".to_string()));
            };
            released_slot = acc.unassign_tenant_slot(app_id);
            if let Some(ref s) = released_slot {
                acc.record_audit(
                    actor_uid,
                    actor_uname,
                    "slot_unassigned",
                    serde_json::json!({ "app_id": app_id, "slot_id": s.slot_id, "tier": s.tier }),
                    now_s,
                );
            }
            acc
        };

        rec.assigned_slot_id = None;
        rec.assigned_package_tier = None;
        if !updated_org.allows_payg_fallback()
            && !updated_org.is_tenant_covered_by_legacy_base(app_id, now_s)
        {
            rec.subscription_active = false;
            self.ws_hub
                .close_tenant(app_id, 4002, "app temporarily unavailable");
        }
        if let Some(store) = &self.control_store {
            let _ = store.save_tenant(&rec).await;
            if let Some(ev) = &audit_ev {
                let _ = store.save_audit_event(ev).await;
            }
        }
        self.accounts.upsert_account(updated_org.clone());
        self.registry.upsert_tenant(rec.clone());
        self.refresh_tenant_runtime_quotas(&rec);
        health_sidecar::notify_app_lifecycle(
            self,
            &rec,
            "app.package_changed",
            serde_json::json!({
                "action": "unassigned",
                "released_slot_id": released_slot.as_ref().map(|s| s.slot_id.clone()),
                "previous_tier": released_slot.as_ref().map(|s| s.tier),
            }),
        )
        .await;

        Ok(serde_json::json!({
            "app_id": app_id,
            "released_slot": released_slot,
            "apps_without_package": updated_org.apps_without_package
        }))
    }

    /// Updates the organisation's `apps_without_package` fallback setting (`HardStop` vs `PaygCredits`),
    /// restoring unassigned apps when switching to `PaygCredits` with positive balance or stopping
    /// unassigned apps & closing WebSockets when switching to `HardStop`.
    pub async fn set_org_fallback_policy(
        &self,
        org_id: &str,
        policy: AppsWithoutPackagePolicy,
        actor: Option<(&str, &str)>,
        now_s: u64,
    ) -> std::result::Result<AccountRecord, (u16, String)> {
        let actor_uid = actor.map(|(u, _)| u.to_string());
        let actor_uname = actor.map(|(_, n)| n.to_string());
        let mut audit_ev = None;

        let updated = if let Some(store) = &self.control_store {
            match store
                .update_account_cas(org_id, |acc| {
                    let prev = acc.apps_without_package;
                    acc.apps_without_package = policy;
                    audit_ev = Some(acc.record_audit(
                        actor_uid.clone(),
                        actor_uname.clone(),
                        "fallback_changed",
                        serde_json::json!({ "previous": prev, "current": policy }),
                        now_s,
                    ));
                    Ok(())
                })
                .await
            {
                Ok(Some(a)) => a,
                Ok(None) => return Err((404, "Organisation not found.".to_string())),
                Err(e) => return Err((503, e.to_string())),
            }
        } else {
            self.accounts
                .set_org_fallback(org_id, policy, actor_uid, actor_uname)
                .ok_or_else(|| (404, "Organisation not found.".to_string()))?
        };

        if let (Some(store), Some(ev)) = (&self.control_store, &audit_ev) {
            let _ = store.save_audit_event(ev).await;
        }
        self.accounts.upsert_account(updated.clone());

        // Apply fallback policy immediately to apps without an active assigned slot.
        for tid in &updated.owned_tenants {
            let has_active_slot = updated
                .slot_for_tenant(tid)
                .map(|s| s.is_usable_for_traffic(now_s))
                .unwrap_or(false)
                || updated.is_tenant_covered_by_legacy_base(tid, now_s);
            if has_active_slot {
                continue;
            }
            if let Some(mut t) = self.registry.get_tenant(tid) {
                let should_be_active =
                    policy == AppsWithoutPackagePolicy::PaygCredits && updated.prepaid_microcents > 0;
                if t.subscription_active != should_be_active {
                    t.subscription_active = should_be_active;
                    if !should_be_active {
                        self.ws_hub
                            .close_tenant(tid, 4002, "app temporarily unavailable");
                    }
                    if let Some(store) = &self.control_store {
                        let _ = store.save_tenant(&t).await;
                    }
                    self.registry.upsert_tenant(t);
                }
            }
        }

        Ok(updated)
    }

    /// Prorated immediate upgrade for a paid package slot (`Starter -> Pro`, `Starter -> Scale`, `Pro -> Scale`).
    pub async fn upgrade_package_slot(
        &self,
        org_id: &str,
        slot_id: &str,
        target_tier: PackageTier,
        preview_only: bool,
        actor: Option<(&str, &str)>,
        now_s: u64,
    ) -> std::result::Result<serde_json::Value, (u16, String)> {
        let Some(org) = self.accounts.get_account(org_id) else {
            return Err((404, "Organisation not found.".to_string()));
        };
        let Some(slot) = org.slot_by_id(slot_id).cloned() else {
            return Err((404, format!("Package slot '{slot_id}' not found.")));
        };
        let preview = crate::stripe::preview_slot_upgrade(&slot, target_tier, now_s)
            .map_err(|e| (400, e))?;
        if preview_only {
            return Ok(serde_json::json!({
                "preview": true,
                "upgrade": preview
            }));
        }

        if let Err(e) = self.stripe.apply_subscription_upgrade(&slot, target_tier).await {
            return Err((502, format!("Stripe upgrade failed: {e}")));
        }

        let actor_uid = actor.map(|(u, _)| u.to_string());
        let actor_uname = actor.map(|(_, n)| n.to_string());
        let mut updated_slot_out = None;
        let mut audit_ev = None;

        let updated_org = if let Some(store) = &self.control_store {
            match store
                .update_account_cas(org_id, |acc| {
                    let s = acc
                        .slot_by_id_mut(slot_id)
                        .ok_or_else(|| anyhow::anyhow!("slot not found"))?;
                    let old_tier = s.tier;
                    s.tier = target_tier;
                    s.scheduled_downgrade_tier = None;
                    s.cancel_at_period_end = false;
                    updated_slot_out = Some(s.clone());
                    audit_ev = Some(acc.record_audit(
                        actor_uid.clone(),
                        actor_uname.clone(),
                        "slot_upgraded",
                        serde_json::json!({
                            "slot_id": slot_id,
                            "from_tier": old_tier,
                            "to_tier": target_tier,
                            "prorated_cents": preview.prorated_cents
                        }),
                        now_s,
                    ));
                    Ok(())
                })
                .await
            {
                Ok(Some(a)) => a,
                Ok(None) => return Err((404, "Organisation not found.".to_string())),
                Err(e) => return Err((503, e.to_string())),
            }
        } else {
            let mut acc = org.clone();
            let s = acc
                .slot_by_id_mut(slot_id)
                .ok_or_else(|| (404, "Slot not found.".to_string()))?;
            let old_tier = s.tier;
            s.tier = target_tier;
            s.scheduled_downgrade_tier = None;
            s.cancel_at_period_end = false;
            updated_slot_out = Some(s.clone());
            acc.record_audit(
                actor_uid,
                actor_uname,
                "slot_upgraded",
                serde_json::json!({
                    "slot_id": slot_id,
                    "from_tier": old_tier,
                    "to_tier": target_tier,
                    "prorated_cents": preview.prorated_cents
                }),
                now_s,
            );
            acc
        };

        let updated_slot = updated_slot_out.unwrap();
        if let (Some(store), Some(ev)) = (&self.control_store, &audit_ev) {
            let _ = store.save_audit_event(ev).await;
        }
        self.accounts.upsert_account(updated_org);

        if let Some(ref tid) = updated_slot.assigned_tenant_id {
            if let Some(mut t) = self.registry.get_tenant(tid) {
                t.assigned_package_tier = Some(target_tier);
                if let Some(store) = &self.control_store {
                    let _ = store.save_tenant(&t).await;
                }
                self.registry.upsert_tenant(t.clone());
                self.refresh_tenant_runtime_quotas(&t);
            }
        }

        Ok(serde_json::json!({
            "upgraded": true,
            "slot": updated_slot,
            "preview": preview
        }))
    }

    /// Scheduled period-end downgrade or cancellation for a paid package slot.
    #[allow(clippy::too_many_arguments)]
    pub async fn downgrade_package_slot(
        &self,
        org_id: &str,
        slot_id: &str,
        target_tier: Option<PackageTier>,
        cancel_at_period_end: bool,
        preview_only: bool,
        actor: Option<(&str, &str)>,
        now_s: u64,
    ) -> std::result::Result<serde_json::Value, (u16, String)> {
        let Some(org) = self.accounts.get_account(org_id) else {
            return Err((404, "Organisation not found.".to_string()));
        };
        let Some(slot) = org.slot_by_id(slot_id).cloned() else {
            return Err((404, format!("Package slot '{slot_id}' not found.")));
        };
        let assigned_custom = slot
            .assigned_tenant_id
            .as_deref()
            .and_then(|tid| self.registry.get_tenant(tid))
            .map(|t| t.custom_domain_count())
            .unwrap_or(0);
        let preview = crate::stripe::preview_slot_downgrade(
            &slot,
            target_tier,
            cancel_at_period_end,
            assigned_custom,
        )
        .map_err(|e| (400, e))?;
        if preview_only {
            return Ok(serde_json::json!({
                "preview": true,
                "downgrade": preview
            }));
        }

        if cancel_at_period_end {
            if let Err(e) = self
                .stripe
                .apply_subscription_period_end_change(&slot, true)
                .await
            {
                return Err((502, format!("Stripe cancellation update failed: {e}")));
            }
        }

        let actor_uid = actor.map(|(u, _)| u.to_string());
        let actor_uname = actor.map(|(_, n)| n.to_string());
        let mut updated_slot_out = None;
        let mut audit_ev = None;

        let updated_org = if let Some(store) = &self.control_store {
            match store
                .update_account_cas(org_id, |acc| {
                    let (sched_tier, eff_at) = {
                        let s = acc
                            .slot_by_id_mut(slot_id)
                            .ok_or_else(|| anyhow::anyhow!("slot not found"))?;
                        s.cancel_at_period_end = cancel_at_period_end;
                        s.scheduled_downgrade_tier =
                            if cancel_at_period_end { None } else { target_tier };
                        updated_slot_out = Some(s.clone());
                        (s.scheduled_downgrade_tier, s.paid_through_epoch_s)
                    };
                    audit_ev = Some(acc.record_audit(
                        actor_uid.clone(),
                        actor_uname.clone(),
                        "slot_downgraded",
                        serde_json::json!({
                            "slot_id": slot_id,
                            "scheduled_tier": sched_tier,
                            "cancel_at_period_end": cancel_at_period_end,
                            "effective_at_epoch_s": eff_at
                        }),
                        now_s,
                    ));
                    Ok(())
                })
                .await
            {
                Ok(Some(a)) => a,
                Ok(None) => return Err((404, "Organisation not found.".to_string())),
                Err(e) => return Err((503, e.to_string())),
            }
        } else {
            let mut acc = org.clone();
            let (sched_tier, eff_at) = {
                let s = acc
                    .slot_by_id_mut(slot_id)
                    .ok_or_else(|| (404, "Slot not found.".to_string()))?;
                s.cancel_at_period_end = cancel_at_period_end;
                s.scheduled_downgrade_tier = if cancel_at_period_end { None } else { target_tier };
                updated_slot_out = Some(s.clone());
                (s.scheduled_downgrade_tier, s.paid_through_epoch_s)
            };
            acc.record_audit(
                actor_uid,
                actor_uname,
                "slot_downgraded",
                serde_json::json!({
                    "slot_id": slot_id,
                    "scheduled_tier": sched_tier,
                    "cancel_at_period_end": cancel_at_period_end,
                    "effective_at_epoch_s": eff_at
                }),
                now_s,
            );
            acc
        };

        if let (Some(store), Some(ev)) = (&self.control_store, &audit_ev) {
            let _ = store.save_audit_event(ev).await;
        }
        self.accounts.upsert_account(updated_org);

        Ok(serde_json::json!({
            "scheduled": true,
            "slot": updated_slot_out,
            "preview": preview
        }))
    }

    /// Background expiry, grace-period, and post-grace trial cleanup sweeper (runs every 60s
    /// and is callable directly with an explicit timestamp in tests):
    /// - Active -> Grace at `paid_through_epoch_s` (40d for trial): stops app, closes WebSockets,
    ///   retains bundle, config, DB data, and `*.grexie.dev` hostname for the 7-day grace window.
    /// - Grace -> Expired at `grace_until_epoch_s` (47d for trial): permanently deletes expired
    ///   trial apps (tenant record, release artifacts, domain locks, DB data; NEVER deletes user
    ///   BYO S3 bucket contents; retains anti-duplicate-trial claim record).
    pub async fn sweep_expired_slots_and_trials_at(&self, now_s: u64) -> SweepReport {
        let mut report = SweepReport::default();
        let all_accounts = self.accounts.list_accounts();

        for mut org in all_accounts {
            let mut org_dirty = false;
            let mut apps_to_stop: Vec<String> = Vec::new();
            let mut trial_apps_to_purge: Vec<String> = Vec::new();
            let mut new_audit_events = Vec::new();
            let payg_active = org.allows_payg_fallback() && org.prepaid_microcents > 0;

            for slot in &mut org.package_slots {
                let eff = slot.effective_status(now_s);
                if eff == slot.status {
                    // Even if already Expired, ensure any lingering assigned trial app is purged.
                    if eff == SlotStatus::Expired && slot.tier == PackageTier::TrialStarter {
                        if let Some(tid) = slot.assigned_tenant_id.take() {
                            if !payg_active {
                                trial_apps_to_purge.push(tid);
                                org_dirty = true;
                            }
                        }
                    }
                    continue;
                }
                let prev = slot.status;
                slot.status = eff;
                org_dirty = true;

                match eff {
                    SlotStatus::Grace => {
                        report.moved_to_grace += 1;
                        if let Some(ref tid) = slot.assigned_tenant_id {
                            if !payg_active {
                                apps_to_stop.push(tid.clone());
                            }
                        }
                        new_audit_events.push((
                            if slot.tier.is_trial() {
                                "trial_expired_grace"
                            } else {
                                "slot_expired_grace"
                            },
                            serde_json::json!({
                                "slot_id": slot.slot_id,
                                "tier": slot.tier,
                                "previous_status": prev,
                                "grace_until_epoch_s": slot.grace_until_epoch_s,
                                "app_id": slot.assigned_tenant_id
                            }),
                        ));
                    }
                    SlotStatus::Expired => {
                        report.expired_slots += 1;
                        if slot.tier == PackageTier::TrialStarter {
                            if let Some(tid) = slot.assigned_tenant_id.take() {
                                if !payg_active {
                                    trial_apps_to_purge.push(tid.clone());
                                }
                                new_audit_events.push((
                                    "trial_app_purged",
                                    serde_json::json!({
                                        "slot_id": slot.slot_id,
                                        "app_id": tid
                                    }),
                                ));
                            }
                        } else if let Some(ref tid) = slot.assigned_tenant_id {
                            if !payg_active {
                                apps_to_stop.push(tid.clone());
                            }
                            new_audit_events.push((
                                "slot_expired",
                                serde_json::json!({
                                    "slot_id": slot.slot_id,
                                    "tier": slot.tier,
                                    "app_id": tid
                                }),
                            ));
                        }
                    }
                    _ => {}
                }
            }

            if !org_dirty && apps_to_stop.is_empty() && trial_apps_to_purge.is_empty() {
                continue;
            }

            let mut recorded_audit_events = Vec::new();
            for (action, details) in new_audit_events {
                let ev = org.record_audit(None, None, action, details, now_s);
                if let Some(store) = &self.control_store {
                    let _ = store.save_audit_event(&ev).await;
                }
                recorded_audit_events.push(ev);
            }
            org.sync_paid_app_slots_counter(now_s);

            for tid in &apps_to_stop {
                report.closed_websockets +=
                    self.ws_hub
                        .close_tenant(tid, 4002, "app temporarily unavailable");
                if let Some(mut t) = self.registry.get_tenant(tid) {
                    if t.subscription_active {
                        t.subscription_active = false;
                        if let Some(store) = &self.control_store {
                            let _ = store.save_tenant(&t).await;
                        }
                        self.registry.upsert_tenant(t.clone());
                        let _ = health_sidecar::notify_app_funds_exhausted(
                            self,
                            &t,
                            "package_expired_or_grace",
                            "Package slot entered grace or expired with no active PAYG credit fallback",
                            now_s,
                        )
                        .await;
                    }
                }
            }

            for tid in &trial_apps_to_purge {
                report.closed_websockets +=
                    self.ws_hub
                        .close_tenant(tid, 4002, "app temporarily unavailable");
                org.owned_tenants.retain(|x| x != tid);
                if let Some(tenant) = self.registry.remove_tenant(tid) {
                    report.purged_trial_apps += 1;
                    // Drop runtime (releases GuardedDb handle; never touches user BYO S3 buckets!).
                    self.tenant_runtimes.write().unwrap().remove(tid);
                    for dom in tenant.domains.iter().chain(tenant.pending_domains.iter()) {
                        self.cleanup_cloudflare_custom_hostname_best_effort(dom)
                            .await;
                        self.cloudflare_saas.remove_record(dom);
                        if let Some(store) = &self.control_store {
                            let _ = store.release_domain_lock(dom, tid).await;
                            let _ = store.delete_custom_hostname(dom).await;
                        }
                    }
                    if let Some(sha) = tenant.active_release_sha256.as_deref() {
                        self.release_cache
                            .lock()
                            .unwrap()
                            .pop(&(tid.clone(), sha.to_string()));
                        let _ = self.artifacts.delete_release_dir(tid, sha).await;
                    }
                    if let Some(store) = &self.control_store {
                        let _ = store.delete_tenant_atomic(tid, &org).await;
                    }
                    health_sidecar::notify_app_lifecycle(
                        self,
                        &tenant,
                        "app.deleted",
                        serde_json::json!({ "reason": "trial_expired_purged" }),
                    )
                    .await;
                }
            }

            if let Some(store) = &self.control_store {
                let slot_updates: HashMap<String, (SlotStatus, Option<String>)> = org
                    .package_slots
                    .iter()
                    .map(|s| (s.slot_id.clone(), (s.status, s.assigned_tenant_id.clone())))
                    .collect();
                let purged_ids = trial_apps_to_purge.clone();
                let audits = recorded_audit_events;
                if let Ok(Some(fresh_org)) = store
                    .update_account_cas(&org.account_id, |acc| {
                        for slot in &mut acc.package_slots {
                            if let Some((status, assigned)) = slot_updates.get(&slot.slot_id) {
                                slot.status = *status;
                                slot.assigned_tenant_id = assigned.clone();
                            }
                        }
                        for tid in &purged_ids {
                            acc.owned_tenants.retain(|x| x != tid);
                        }
                        for ev in &audits {
                            if !acc.audit_log.iter().any(|x| x.event_id == ev.event_id) {
                                acc.audit_log.push(ev.clone());
                            }
                        }
                        acc.sync_paid_app_slots_counter(now_s);
                        Ok(())
                    })
                    .await
                {
                    org = fresh_org;
                }
            }
            self.accounts.upsert_account(org);
        }

        // Throttle DynamoDB `MCPTOKEN#` / `OAUTH_CLIENT#` inactivity queries to once per hour
        // per replica (90-day inactivity TTL does not need 60-second polling across every replica).
        let should_sweep_inactive = {
            let prev = self.last_inactive_sweep_epoch_s.load(Ordering::Relaxed);
            if prev == 0 || now_s.saturating_sub(prev) >= INACTIVE_CONNECTION_SWEEP_INTERVAL_SECS {
                self.last_inactive_sweep_epoch_s
                    .compare_exchange(prev, now_s.max(1), Ordering::SeqCst, Ordering::Relaxed)
                    .is_ok()
            } else {
                false
            }
        };
        if should_sweep_inactive {
            let (removed_tokens, removed_clients) = self.sweep_inactive_connections_at(now_s).await;
            report.removed_inactive_tokens = removed_tokens;
            report.removed_inactive_oauth_clients = removed_clients;
        }

        report
    }

    /// Returns the org's `AccountRecord` with the latest durable `BALANCE#<account_id>` overlaid
    /// via a single tiny (0.5 RCU) eventually-consistent `GetItem` when DynamoDB is configured,
    /// ensuring Console UI & MCP status views always show exact live credits across replicas.
    pub(crate) async fn fresh_org_with_live_balance(
        &self,
        fallback: &AccountRecord,
    ) -> AccountRecord {
        let mut org = self
            .accounts
            .get_account(&fallback.account_id)
            .unwrap_or_else(|| fallback.clone());
        if let Some(store) = &self.control_store {
            if let Ok(Some(bal)) = store.load_balance_item(&org.account_id, false).await {
                org.prepaid_microcents = bal;
                self.accounts.set_org_prepaid_balance(&org.account_id, bal);
            }
        }
        org
    }

    /// Background cleanup pass terminating and removing any MCP/API token, OAuth token,
    /// fallback MCP session binding, or dynamically registered OAuth client inactive for
    /// >= 3 months (`INACTIVE_CONNECTION_TTL_SECS`, 90 days).
    /// Bumps DynamoDB `CONTROL#VERSION` ONLY when at least one expired record is removed.
    pub async fn sweep_inactive_connections_at(&self, now_s: u64) -> (usize, usize) {
        let mut ddb_removed_hashes = std::collections::HashSet::new();
        let mut ddb_removed_clients = std::collections::HashSet::new();

        if let Some(store) = &self.control_store {
            if let Ok((_, _, hashes, clients)) =
                store.purge_inactive_connections_and_clients(now_s).await
            {
                for h in hashes {
                    self.accounts.remove_mcp_token(&h);
                    self.oauth.unbind_mcp_session_by_token_sha256(&h);
                    ddb_removed_hashes.insert(h);
                }
                for cid in clients {
                    self.oauth.remove_client(&cid);
                    ddb_removed_clients.insert(cid);
                }
            }
        }

        let local_removed_tokens = self.accounts.purge_inactive_mcp_tokens(now_s);
        for tok in &local_removed_tokens {
            self.oauth.unbind_mcp_session_by_token_sha256(&tok.token_sha256);
            if !ddb_removed_hashes.contains(&tok.token_sha256) {
                if let Some(store) = &self.control_store {
                    let _ = store.delete_mcp_token(&tok.token_sha256).await;
                }
                ddb_removed_hashes.insert(tok.token_sha256.clone());
            }
        }

        let local_removed_clients = self.oauth.purge_inactive_clients(now_s, |cid| {
            self.accounts.has_active_tokens_for_client(cid, now_s)
        });
        for cli in &local_removed_clients {
            if !ddb_removed_clients.contains(&cli.client_id) {
                if let Some(store) = &self.control_store {
                    let _ = store.delete_oauth_client(&cli.client_id).await;
                }
                ddb_removed_clients.insert(cli.client_id.clone());
            }
        }

        self.oauth.prune_expired_transient(now_s);

        (ddb_removed_hashes.len(), ddb_removed_clients.len())
    }

    /// Injects a custom `CloudflareSaasApi` implementation (used by tests to mock Cloudflare API v4).
    pub fn with_cloudflare_api(
        mut self,
        api: Arc<dyn cloudflare_api::CloudflareSaasApi>,
    ) -> Self {
        self.cloudflare_api = Some(api);
        self
    }

    /// Registers a custom hostname for `rec` strictly in `PendingValidation` / `pending_domains`
    /// after verifying package custom-domain entitlement and acquiring a global domain lock.
    /// When `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ZONE_ID` are configured, immediately provisions
    /// (or fetches) the Cloudflare for SaaS Custom Hostname so real TXT/DCV instructions are
    /// returned — and automatically promotes to active routing if Cloudflare already reports BOTH
    /// `status == "active"` AND `ssl.status == "active"`.
    /// Traffic is NEVER routed to `hostname` in `domain_index` until BOTH Cloudflare status and
    /// SSL status are `"active"`!
    pub async fn register_pending_custom_domain(
        &self,
        mut rec: TenantRecord,
        org_id: &str,
        hostname: &str,
        method: DcvValidationMethod,
    ) -> std::result::Result<CustomHostnameRecord, (u16, String)> {
        let clean = solid_hosted_common::normalize_domain_key(hostname);
        // If this app ALREADY owns `clean` in `pending_domains`, refresh its live status from
        // Cloudflare idempotently instead of failing with a 409 conflict.
        if !clean.is_empty()
            && rec
                .pending_domains
                .iter()
                .any(|d| solid_hosted_common::normalize_domain_key(d) == clean)
        {
            if let Ok(Some((refreshed, _))) = self.sync_custom_hostname_from_cloudflare(&clean).await {
                return Ok(refreshed);
            }
            if let Some(existing) = self.cloudflare_saas.get_record(&clean) {
                return Ok(existing);
            }
        }

        // Enforce package custom-domain allowance (TrialStarter = 0, Starter = 1, Pro = 1, Scale = 3)
        // BEFORE acquiring any domain lock or creating a Cloudflare certificate!
        self.check_custom_domain_entitlement(&rec, org_id, hostname, now_epoch_s())?;

        if let Err(e) = self
            .claim_domain_globally(hostname, &rec.tenant_id, Some(org_id), false)
            .await
        {
            let msg = e.to_string();
            let code = if msg.starts_with("conflict:") {
                409
            } else if msg.starts_with("reserved:") {
                403
            } else {
                400
            };
            return Err((code, msg));
        }

        let mut ch = match self
            .cloudflare_saas
            .prepare_registration(&rec.tenant_id, hostname, method)
        {
            Ok(ch) => ch,
            Err(e) => {
                if let Some(store) = &self.control_store {
                    let _ = store.release_domain_lock(hostname, &rec.tenant_id).await;
                }
                let code = match e {
                    CloudflareSaasError::AlreadyRegistered(_) => 409,
                    CloudflareSaasError::ReservedHostname(_) => 403,
                    CloudflareSaasError::IssuanceRateLimited(_) => 429,
                    _ => 400,
                };
                return Err((code, e.to_string()));
            }
        };

        // Provision (or fetch existing) Cloudflare for SaaS Custom Hostname immediately when
        // Cloudflare API credentials are configured so callers receive real TXT/DCV records.
        if let Some(cf_api) = &self.cloudflare_api {
            match cf_api.create_custom_hostname(&ch.hostname, method).await {
                Ok(snap) => {
                    if let Some((updated, _)) = self
                        .cloudflare_saas
                        .apply_cloudflare_update(&ch.hostname, &snap.to_update())
                    {
                        ch = updated;
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        tenant = %rec.tenant_id,
                        hostname = %ch.hostname,
                        "Cloudflare create_custom_hostname deferred to background poller: {e:#}"
                    );
                }
            }
        }

        if ch.is_active_and_verified() {
            if !rec
                .domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&ch.hostname))
            {
                rec.domains.push(ch.hostname.clone());
            }
            rec.pending_domains
                .retain(|d| !d.eq_ignore_ascii_case(&ch.hostname));
            self.registry
                .try_upsert_tenant(rec.clone())
                .map_err(|e| (409, e.to_string()))?;
            if let Some(store) = &self.control_store {
                let _ = store.save_tenant(&rec).await;
                let _ = store.save_custom_hostname(&ch).await;
            }
            tracing::info!(
                tenant = %rec.tenant_id,
                hostname = %ch.hostname,
                "custom domain was already active in Cloudflare; promoted immediately"
            );
            health_sidecar::notify_app_lifecycle(
                self,
                &rec,
                "app.domain.activated",
                serde_json::json!({
                    "hostname": ch.hostname,
                    "cloudflare_id": ch.cloudflare_id,
                }),
            )
            .await;
            return Ok(ch);
        }

        // Store ONLY in `pending_domains` (NEVER in live `domains` / `domain_index` while PendingValidation!)
        if !rec
            .pending_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&ch.hostname))
            && !rec.domains.iter().any(|d| d.eq_ignore_ascii_case(&ch.hostname))
        {
            rec.pending_domains.push(ch.hostname.clone());
            self.registry.upsert_tenant(rec.clone());
            if let Some(store) = &self.control_store {
                let _ = store.save_tenant(&rec).await;
            }
        }
        if let Some(store) = &self.control_store {
            let _ = store.save_custom_hostname(&ch).await;
        }
        Ok(ch)
    }

    /// Promotes a verified (`status == Active && ssl_status == "active"`) `CustomHostnameRecord`
    /// from its owning tenant's `pending_domains` into active routable `domains`, persisting
    /// `TENANT#` and emitting an `app.domain.activated` lifecycle event.
    /// Returns `Ok(true)` if the tenant record was updated/promoted, `Ok(false)` if already active
    /// or not yet verified.
    async fn promote_verified_custom_hostname_if_needed(
        &self,
        ch: &CustomHostnameRecord,
    ) -> Result<bool> {
        if !ch.is_active_and_verified() {
            return Ok(false);
        }
        let Some(mut rec) = self.registry.get_tenant(&ch.tenant_id) else {
            return Ok(false);
        };
        let already_in_domains = rec
            .domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&ch.hostname));
        let still_in_pending = rec
            .pending_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&ch.hostname));
        if already_in_domains && !still_in_pending {
            return Ok(false);
        }
        if !already_in_domains {
            rec.domains.push(ch.hostname.clone());
        }
        rec.pending_domains
            .retain(|d| !d.eq_ignore_ascii_case(&ch.hostname));
        self.registry
            .try_upsert_tenant(rec.clone())
            .map_err(|e| anyhow::anyhow!(e))?;
        if let Some(store) = &self.control_store {
            store.save_tenant(&rec).await?;
        }
        tracing::info!(
            tenant = %rec.tenant_id,
            hostname = %ch.hostname,
            cloudflare_id = ?ch.cloudflare_id,
            "automatically promoted verified custom domain to live routing"
        );
        health_sidecar::notify_app_lifecycle(
            self,
            &rec,
            "app.domain.activated",
            serde_json::json!({
                "hostname": ch.hostname,
                "cloudflare_id": ch.cloudflare_id,
            }),
        )
        .await;
        Ok(true)
    }

    /// Updates Cloudflare DCV & SSL status for a pending custom hostname.
    /// Promotes the hostname from `pending_domains` into active routable `domains` ONLY when
    /// BOTH `cf_status == "active"` AND `ssl_status == "active"`, failing closed on collision!
    pub async fn sync_custom_hostname_dcv_status(
        &self,
        hostname: &str,
        cf_status: &str,
        ssl_status: &str,
    ) -> Result<Option<CustomHostnameRecord>> {
        let Some(updated) = self
            .cloudflare_saas
            .update_dcv_status(hostname, cf_status, ssl_status)
        else {
            return Ok(None);
        };
        if let Some(store) = &self.control_store {
            let _ = store.save_custom_hostname(&updated).await;
        }
        let _ = self
            .promote_verified_custom_hostname_if_needed(&updated)
            .await?;
        Ok(Some(updated))
    }

    /// Polls Cloudflare API v4 for a single custom hostname, provisioning it in Cloudflare if
    /// missing, applying updated TXT/DCV/status fields, and automatically promoting it from
    /// `pending_domains` into active `domains` as soon as BOTH `status == "active"` AND
    /// `ssl.status == "active"`.
    /// Returns `Ok(Some((record, promoted)))`, or `Ok(None)` if unknown locally.
    pub async fn sync_custom_hostname_from_cloudflare(
        &self,
        hostname: &str,
    ) -> Result<Option<(CustomHostnameRecord, bool)>> {
        let clean = solid_hosted_common::normalize_domain_key(hostname);
        if clean.is_empty() {
            return Ok(None);
        }

        // Self-heal if a tenant lists `clean` in `pending_domains` without a cached `CustomHostnameRecord`.
        let ch = match self.cloudflare_saas.get_record(&clean) {
            Some(rec) => rec,
            None => {
                let owner = self.registry.list_tenants().into_iter().find(|t| {
                    t.pending_domains
                        .iter()
                        .any(|d| solid_hosted_common::normalize_domain_key(d) == clean)
                });
                let Some(tenant) = owner else {
                    return Ok(None);
                };
                match self.cloudflare_saas.prepare_registration(
                    &tenant.tenant_id,
                    &clean,
                    DcvValidationMethod::DelegatedDcv,
                ) {
                    Ok(created) => created,
                    Err(_) => match self.cloudflare_saas.get_record(&clean) {
                        Some(r) => r,
                        None => return Ok(None),
                    },
                }
            }
        };

        // Self-heal if `CUSTOM_HOST#` was already marked Active/active while tenant still had it pending.
        if ch.is_active_and_verified() {
            let promoted = self.promote_verified_custom_hostname_if_needed(&ch).await?;
            return Ok(Some((ch, promoted)));
        }

        let Some(cf_api) = &self.cloudflare_api else {
            return Ok(Some((ch, false)));
        };

        let snapshot = match cf_api.get_custom_hostname_by_name(&clean).await? {
            Some(snap) => snap,
            None => {
                // Pending custom domain has not been created in Cloudflare yet (e.g. registered
                // before CLOUDFLARE_API_TOKEN was configured or during a transient outage).
                cf_api
                    .create_custom_hostname(&clean, ch.validation_method)
                    .await?
            }
        };

        let Some((updated, changed)) = self
            .cloudflare_saas
            .apply_cloudflare_update(&clean, &snapshot.to_update())
        else {
            return Ok(None);
        };

        if changed || updated.is_active_and_verified() {
            if let Some(store) = &self.control_store {
                let _ = store.save_custom_hostname(&updated).await;
            }
        }
        let promoted = self
            .promote_verified_custom_hostname_if_needed(&updated)
            .await?;
        Ok(Some((updated, promoted)))
    }

    async fn try_claim_cf_poll_slot(&self, now_s: u64, interval_secs: u64) -> bool {
        let bucket = now_s / interval_secs.max(1);
        if let Some(store) = &self.control_store {
            match store
                .claim_health_check_bucket(
                    "cf_custom_hostnames_poll",
                    bucket,
                    now_s,
                    interval_secs,
                    &self.replica_id,
                )
                .await
            {
                Ok(claimed) => return claimed,
                Err(e) => {
                    tracing::warn!(
                        "Cloudflare custom hostname poll lease claim failed: {e:#}"
                    );
                    return false;
                }
            }
        }

        let min_gap = interval_secs.saturating_sub(3).max(1);
        let min_prev_ts = now_s.saturating_sub(min_gap);
        let mut map = self.local_health_leases.lock().unwrap();
        if let Some(&(prev_bucket, prev_ts)) = map.get("cf_custom_hostnames_poll") {
            if prev_bucket >= bucket || prev_ts > min_prev_ts {
                return false;
            }
        }
        map.insert("cf_custom_hostnames_poll".to_string(), (bucket, now_s));
        true
    }

    /// Runs one automatic Cloudflare for SaaS DCV/SSL polling sweep across all pending custom
    /// hostnames.
    /// - Returns `0` immediately with ZERO DynamoDB or Cloudflare API calls when no pending
    ///   hostnames exist or when `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ZONE_ID` are not set.
    /// - Coordinates across ECS replicas via an atomic DynamoDB bucket lease so strictly ONE
    ///   replica polls Cloudflare per interval.
    /// - Automatically promotes every hostname whose Cloudflare `status == "active"` AND
    ///   `ssl.status == "active"` into live `domains`.
    pub async fn poll_pending_custom_hostnames_once(&self, now_s: u64) -> usize {
        if self.is_draining() || self.cloudflare_api.is_none() {
            return 0;
        }
        let interval_secs = custom_hostname_poll_interval_secs();

        // Collect all pending hostnames from both `cloudflare_saas` records and tenant `pending_domains`.
        let mut candidates: Vec<String> = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for rec in self.cloudflare_saas.list_pending() {
            let clean = solid_hosted_common::normalize_domain_key(&rec.hostname);
            if clean.is_empty() {
                continue;
            }
            // Skip orphaned `CUSTOM_HOST#` records whose tenant no longer exists or already
            // routes the hostname as active in `domains` (not in `pending_domains`).
            let still_pending_on_tenant = self
                .registry
                .get_tenant(&rec.tenant_id)
                .map(|t| {
                    t.pending_domains
                        .iter()
                        .any(|d| solid_hosted_common::normalize_domain_key(d) == clean)
                        || !t
                            .domains
                            .iter()
                            .any(|d| solid_hosted_common::normalize_domain_key(d) == clean)
                })
                .unwrap_or(false);
            if still_pending_on_tenant && seen.insert(clean.clone()) {
                candidates.push(clean);
            }
        }
        for tenant in self.registry.list_tenants() {
            for dom in &tenant.pending_domains {
                let clean = solid_hosted_common::normalize_domain_key(dom);
                if clean.is_empty() || !seen.insert(clean.clone()) {
                    continue;
                }
                // If a record previously reached Failed (e.g. validation_timed_out), re-poll at
                // a slower 10-minute cadence so it still recovers automatically once DNS is fixed.
                if let Some(cf_rec) = self.cloudflare_saas.get_record(&clean) {
                    if matches!(
                        cf_rec.status,
                        solid_hosted_common::CustomHostnameStatus::Failed(_)
                    ) && now_s.saturating_sub(cf_rec.last_polled_epoch_s) < 600
                    {
                        continue;
                    }
                    if matches!(
                        cf_rec.status,
                        solid_hosted_common::CustomHostnameStatus::Deleted
                    ) {
                        continue;
                    }
                }
                candidates.push(clean);
            }
        }

        if candidates.is_empty() {
            return 0;
        }

        if !self.try_claim_cf_poll_slot(now_s, interval_secs).await {
            return 0;
        }

        candidates.sort();
        let mut polled = 0usize;
        let mut promoted_count = 0usize;
        for host in candidates.into_iter().take(25) {
            if self.is_draining() {
                break;
            }
            match self.sync_custom_hostname_from_cloudflare(&host).await {
                Ok(Some((_, promoted))) => {
                    polled += 1;
                    if promoted {
                        promoted_count += 1;
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(
                        hostname = %host,
                        "automatic Cloudflare custom hostname poll failed: {e:#}"
                    );
                }
            }
        }
        if promoted_count > 0 {
            tracing::info!(
                polled,
                promoted = promoted_count,
                "completed automatic Cloudflare custom hostname promotion sweep"
            );
        }
        polled
    }

    /// Best-effort deletion of a Cloudflare Custom Hostname when a domain or app is removed.
    /// Never fails the caller; skips non-custom (default `*.grexie.dev`) hostnames.
    pub async fn cleanup_cloudflare_custom_hostname_best_effort(&self, hostname: &str) {
        let Some(cf_api) = &self.cloudflare_api else {
            return;
        };
        let clean = solid_hosted_common::normalize_domain_key(hostname);
        if clean.is_empty() || !is_custom_domain_hostname(&clean) {
            return;
        }
        let cf_id = match self
            .cloudflare_saas
            .get_record(&clean)
            .and_then(|r| r.cloudflare_id)
        {
            Some(id) => Some(id),
            None => cf_api
                .get_custom_hostname_by_name(&clean)
                .await
                .ok()
                .flatten()
                .map(|s| s.cf_id),
        };
        if let Some(id) = cf_id {
            if let Err(e) = cf_api.delete_custom_hostname(&id).await {
                tracing::warn!(
                    hostname = %clean,
                    cloudflare_id = %id,
                    "best-effort Cloudflare custom hostname delete failed: {e:#}"
                );
            }
        }
    }

    /// Mints a short-lived, single-use, app-scoped HMAC-SHA256 upload ticket so CLI tools
    /// and AI agents can stream raw binary `.solid` artifacts (up to 32 MiB) directly via
    /// `POST /api/apps/<app_id>/deploy-upload/<ticket>` without inline base64 over MCP or
    /// exposing bearer tokens in upload scripts.
    ///
    /// Tickets are verifiable statelessly across all auto-scaled ECS Fargate replicas sharing
    /// `admin_token`.
    pub fn mint_deploy_upload_ticket(&self, app_id: &str, ttl_secs: u64) -> (String, u64, u64) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ttl = ttl_secs.clamp(60, 900);
        let exp = now.saturating_add(ttl);
        let nonce = passkey::PasskeyAuth::random_hex(16);
        let mac_hex = compute_deploy_upload_mac(&self.config.admin_token, app_id, exp, &nonce);
        (format!("{exp}.{nonce}.{mac_hex}"), exp, ttl)
    }

    /// Verifies signature, `app_id` binding, expiration, and single-use replay protection
    /// atomically across all ECS replicas via DynamoDB `UPLOAD_TICKET#<nonce>` (SOLID-019).
    pub async fn verify_and_consume_deploy_upload_ticket_async(
        &self,
        app_id: &str,
        ticket: &str,
    ) -> std::result::Result<(), (u16, &'static str)> {
        let (nonce, exp) = self.verify_deploy_upload_ticket_sig_and_exp(app_id, ticket)?;
        if let Some(store) = &self.control_store {
            match store.consume_upload_ticket_atomic(&nonce, exp).await {
                Ok(true) => return Ok(()),
                Ok(false) => return Err((409, "deploy upload ticket already used")),
                Err(_) => return Err((503, "unable to verify upload ticket state")),
            }
        }
        self.consume_upload_ticket_local(&nonce, exp)
    }

    /// Synchronous ticket verification for single-node / in-memory unit tests.
    pub fn verify_and_consume_deploy_upload_ticket(
        &self,
        app_id: &str,
        ticket: &str,
    ) -> std::result::Result<(), (u16, &'static str)> {
        let (nonce, exp) = self.verify_deploy_upload_ticket_sig_and_exp(app_id, ticket)?;
        self.consume_upload_ticket_local(&nonce, exp)
    }

    fn verify_deploy_upload_ticket_sig_and_exp(
        &self,
        app_id: &str,
        ticket: &str,
    ) -> std::result::Result<(String, u64), (u16, &'static str)> {
        let mut parts = ticket.split('.');
        let (Some(exp_str), Some(nonce), Some(mac_hex), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err((401, "malformed deploy upload ticket"));
        };
        if nonce.len() != 32
            || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
            || mac_hex.len() != 64
        {
            return Err((401, "malformed deploy upload ticket"));
        }
        let exp = exp_str
            .parse::<u64>()
            .map_err(|_| (401, "malformed deploy upload ticket"))?;
        let provided_mac =
            hex::decode(mac_hex).map_err(|_| (401, "malformed deploy upload ticket"))?;
        if provided_mac.len() != 32 {
            return Err((401, "malformed deploy upload ticket"));
        }

        if !verify_deploy_upload_mac(&self.config.admin_token, app_id, exp, nonce, &provided_mac) {
            return Err((401, "invalid deploy upload ticket signature"));
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > exp {
            return Err((401, "deploy upload ticket expired"));
        }
        Ok((nonce.to_string(), exp))
    }

    fn consume_upload_ticket_local(
        &self,
        nonce: &str,
        exp: u64,
    ) -> std::result::Result<(), (u16, &'static str)> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut used = self.used_upload_tickets.lock().unwrap();
        used.retain(|_, &mut ts| ts >= now);
        if used.contains_key(nonce) {
            return Err((409, "deploy upload ticket already used"));
        }
        if used.len() >= 10_000 {
            if let Some(oldest_key) = used
                .iter()
                .min_by_key(|(_, &ts)| ts)
                .map(|(k, _)| k.clone())
            {
                used.remove(&oldest_key);
            }
        }
        used.insert(nonce.to_string(), exp);
        Ok(())
    }

    /// Builds the structured response returned by MCP (`solid_hosted_create_deploy_upload`)
    /// and REST (`POST /api/apps/<app_id>/deploy-upload`).
    pub fn deploy_upload_ticket_response(&self, app_id: &str, ttl_secs: u64) -> serde_json::Value {
        let (ticket, exp, ttl) = self.mint_deploy_upload_ticket(app_id, ttl_secs);
        let base = crate::oauth::public_base_url();
        let upload_url = format!("{base}/api/apps/{app_id}/deploy-upload/{ticket}");
        serde_json::json!({
            "app_id": app_id,
            "upload_url": upload_url,
            "method": "POST",
            "content_type": "application/octet-stream",
            "expires_at_epoch_s": exp,
            "expires_in_seconds": ttl,
            "max_bytes": 32 * 1024 * 1024,
            "single_use": true,
            "curl_example": format!(
                "curl -fsS -X POST -H 'Content-Type: application/octet-stream' --data-binary @app.solid '{upload_url}'"
            )
        })
    }

    /// Graceful AWS Fargate Spot `SIGTERM` drain sequence:
    /// 1. Mark unready immediately (`/readyz -> 503`) so `bastion` stops routing new traffic.
    /// 2. Drain all in-flight bounded worker requests up to `max_wait`.
    /// 3. Synchronously flush all buffered usage & prepaid overage deltas to `ledger_sink`.
    pub async fn begin_spot_drain(&self, max_wait: Duration) -> Result<usize> {
        self.draining.store(true, Ordering::Release);
        self.ws_hub.close_all("node draining for Spot reclamation");
        if let Some(ref ctrl) = self.control_store {
            let _ = ctrl.delete_ws_mesh_peer(&self.replica_id).await;
        }
        tracing::info!("solid-daemon entering graceful Spot drain (readyz=503)");

        let deadline = Instant::now() + max_wait;
        while self.in_flight.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let remaining = self.in_flight.load(Ordering::Acquire);
        if remaining > 0 {
            tracing::warn!(remaining, "Spot drain deadline reached with in-flight requests");
        }

        let deltas = self.registry.drain_usage_deltas();
        let count = deltas.len();
        if !deltas.is_empty() {
            self.ledger_sink.flush(&deltas).await?;
            tracing::info!(flushed_tenants = count, "flushed metered usage deltas on drain");
        }
        Ok(count)
    }

    /// Resolves the active `PackageTier` for `rec` from the owning organisation's live slot
    /// assignment (falling back to `rec.assigned_package_tier` when no org record is present).
    pub fn effective_package_tier_for_tenant(&self, rec: &TenantRecord) -> Option<PackageTier> {
        let org = rec
            .owner_account_id
            .as_deref()
            .and_then(|oid| self.accounts.get_account(oid));
        rec.effective_package_tier_with_account(org.as_ref(), now_epoch_s())
    }

    /// Resolves the effective runtime `TierQuotas` (fuel/req, timeout, memory, concurrency,
    /// DB RCU/WCU, DB storage ceiling) for `rec` from its active package tier.
    pub fn effective_quotas_for_tenant(&self, rec: &TenantRecord) -> TierQuotas {
        let org = rec
            .owner_account_id
            .as_deref()
            .and_then(|oid| self.accounts.get_account(oid));
        rec.effective_quotas_with_account(org.as_ref(), now_epoch_s())
    }

    /// Refreshes the cached `TenantRuntime` immediately after a package slot assignment, swap,
    /// upgrade, downgrade, or unassignment (only if a runtime entry already exists).
    pub(crate) fn refresh_tenant_runtime_quotas(&self, rec: &TenantRecord) {
        if self
            .tenant_runtimes
            .read()
            .unwrap()
            .contains_key(&rec.tenant_id)
        {
            let _ = self.get_or_init_tenant_runtime(rec);
        }
    }

    /// Computes the effective DB storage limit for `rec`, consulting the owning organisation's
    /// assigned package slot (TrialStarter 10 MB hard cap, Starter 10 MB, Pro 50 MB, Scale 250 MB)
    /// and shared `AccountRecord.prepaid_microcents` (SOLID-013).
    pub fn effective_db_storage_limit_for_tenant(&self, rec: &TenantRecord) -> u64 {
        let org = rec
            .owner_account_id
            .as_deref()
            .and_then(|oid| self.accounts.get_account(oid));
        rec.effective_db_storage_limit_bytes_with_account(org.as_ref(), now_epoch_s())
    }

    pub(crate) fn get_or_init_tenant_runtime(&self, rec: &TenantRecord) -> Arc<TenantRuntime> {
        let quotas = self.effective_quotas_for_tenant(rec);
        let target_limit = self.effective_db_storage_limit_for_tenant(rec);
        let target_key = RuntimeQuotaKey::from_quotas(&quotas, target_limit);
        if let Some(rt) = self.tenant_runtimes.read().unwrap().get(&rec.tenant_id) {
            if rt.quota_key == target_key {
                return rt.clone();
            }
        }
        let mut guard = self.tenant_runtimes.write().unwrap();
        if let Some(rt) = guard.get(&rec.tenant_id) {
            if rt.quota_key == target_key {
                return rt.clone();
            }
        }
        // Keep `db_buckets` keyed by `rec.tier` (storage bucket affinity) so upgrading,
        // downgrading, or swapping package slots never relocates or orphans existing `solid:db` data.
        let provider = self
            .db_buckets
            .get(&rec.tier)
            .expect("tier bucket provider configured")
            .clone();
        let mut policy = quotas.db_policy(&rec.tenant_id);
        policy.max_storage_bytes = target_limit;
        let db = GuardedDb::new(provider, policy);
        // Preserve existing `DebugHub` always, and preserve bounded semaphores when only the DB
        // storage limit changed (e.g. credit top-up). When queue/concurrency limits change (e.g.
        // Starter <-> Pro <-> Scale), construct fresh semaphores matching the new package tier.
        let (queue_sem, exec_sem, debug_hub) = if let Some(prev) = guard.get(&rec.tenant_id) {
            let same_concurrency = prev.quota_key.max_queue_depth == target_key.max_queue_depth
                && prev.quota_key.max_concurrent_workers == target_key.max_concurrent_workers;
            if same_concurrency {
                (
                    prev.queue_sem.clone(),
                    prev.exec_sem.clone(),
                    prev.debug_hub.clone(),
                )
            } else {
                (
                    Arc::new(Semaphore::new(quotas.max_queue_depth.max(1))),
                    Arc::new(Semaphore::new(quotas.max_concurrent_workers.max(1))),
                    prev.debug_hub.clone(),
                )
            }
        } else {
            (
                Arc::new(Semaphore::new(quotas.max_queue_depth.max(1))),
                Arc::new(Semaphore::new(quotas.max_concurrent_workers.max(1))),
                DebugHub::new(),
            )
        };
        let rt = Arc::new(TenantRuntime {
            queue_sem,
            exec_sem,
            db,
            quota_key: target_key,
            debug_hub,
        });
        guard.insert(rec.tenant_id.clone(), rt.clone());
        rt
    }

    /// Records exact Wasmtime `fuel_consumed` (plus `solid:db` RCU/WCU and I/O byte costs) and
    /// MB/month storage usage after a worker invocation.
    /// Storage and compute/DB overages above included plan allocations are drawn atomically from
    /// the organisation's shared prepaid credits (`SOLID-005`, `SOLID-013`).
    /// Fails closed with `(402, msg)` on `BillingError::PaymentRequired` or `(503, msg)` on
    /// transient billing persistence errors — NEVER silently ignores overage failures!
    async fn record_db_metering(
        &self,
        rec: &TenantRecord,
        rt: &TenantRuntime,
        wasm_fuel: u64,
        io_bytes: usize,
        quotas: &TierQuotas,
    ) -> std::result::Result<(), (u16, String)> {
        let db_delta = rt.db.take_usage_delta().await;
        // SOLID-013: Meter exact Wasmtime `fuel_consumed` returned by `invoke_http_request` /
        // `run_component` (no fixed 50k placeholder or wall-time heuristic), plus DB RCU/WCU & I/O!
        let db_fuel = (db_delta.rcu_consumed * 2_000.0 + db_delta.wcu_consumed * 5_000.0) as u64;
        let io_fuel = (io_bytes as u64).saturating_mul(10);
        let effective_fuel = wasm_fuel
            .saturating_add(db_fuel)
            .saturating_add(io_fuel)
            .min(quotas.max_fuel_per_request);

        self.registry.record_request_usage(
            &rec.tenant_id,
            effective_fuel,
            db_delta.rcu_consumed,
            db_delta.wcu_consumed,
            false,
        );

        // Platform-exempt tenants (default: `solid-official`) skip synchronous DynamoDB CAS billing
        // debits so burst public documentation/asset traffic never triggers 503 persistence contention.
        if self.is_billing_exempt(&rec.tenant_id) {
            return Ok(());
        }

        let compute_cost = self
            .registry
            .authorize_and_charge_compute_with_org(
                &rec.tenant_id,
                effective_fuel,
                db_delta.rcu_consumed,
                db_delta.wcu_consumed,
                Some(&self.accounts),
            )
            .map_err(|e| (402, e.to_string()))?;

        if compute_cost > 0 {
            if let Some(store) = &self.control_store {
                if let Some(org_id) = &rec.owner_account_id {
                    match store
                        .debit_account_overage_atomic(org_id, compute_cost)
                        .await
                    {
                        Ok(Some(new_balance)) => {
                            self.accounts.set_org_prepaid_balance(org_id, new_balance);
                        }
                        Ok(None) => {
                            self.accounts.refund_org_overage(org_id, compute_cost);
                            return Err((
                                402,
                                format!(
                                    "payment required: organisation '{org_id}' not found for compute overage debit"
                                ),
                            ));
                        }
                        Err(e) => {
                            self.accounts.refund_org_overage(org_id, compute_cost);
                            let msg = e.to_string();
                            if msg.contains("insufficient") {
                                if let Ok(Some(fresh_bal)) =
                                    store.load_account_balance_consistent(org_id).await
                                {
                                    self.accounts.set_org_prepaid_balance(org_id, fresh_bal);
                                }
                                return Err((402, format!("payment required: {msg}")));
                            }
                            tracing::error!(
                                tenant = %rec.tenant_id,
                                org = %org_id,
                                "durable compute overage debit failed: {e:#}"
                            );
                            return Err((503, "temporary billing persistence error".to_string()));
                        }
                    }
                } else {
                    match store
                        .debit_tenant_overage_atomic(&rec.tenant_id, compute_cost, None)
                        .await
                    {
                        Ok(Some(updated_tenant)) => {
                            self.registry.upsert_tenant(updated_tenant);
                        }
                        Ok(None) => {
                            self.registry
                                .refund_tenant_overage(&rec.tenant_id, compute_cost);
                            return Err((
                                402,
                                format!(
                                    "payment required: tenant '{}' not found for overage debit",
                                    rec.tenant_id
                                ),
                            ));
                        }
                        Err(e) => {
                            self.registry
                                .refund_tenant_overage(&rec.tenant_id, compute_cost);
                            let msg = e.to_string();
                            if msg.contains("insufficient") {
                                if let Ok(Some(fresh)) =
                                    store.load_tenant_consistent(&rec.tenant_id).await
                                {
                                    self.registry.upsert_tenant(fresh);
                                }
                                return Err((402, format!("payment required: {msg}")));
                            }
                            tracing::error!(
                                tenant = %rec.tenant_id,
                                "durable standalone tenant compute overage debit failed: {e:#}"
                            );
                            return Err((503, "temporary billing persistence error".to_string()));
                        }
                    }
                }
            }
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let storage_cost = self
            .registry
            .record_db_storage_usage_with_org(
                &rec.tenant_id,
                db_delta.storage_bytes,
                now,
                Some(&self.accounts),
            )
            .map_err(|e| {
                tracing::warn!(
                    tenant = %rec.tenant_id,
                    storage_bytes = db_delta.storage_bytes,
                    "solid:db storage overage metering rejected (402): {e}"
                );
                (402, e.to_string())
            })?;

        if storage_cost > 0 {
            if let Some(store) = &self.control_store {
                if let Some(org_id) = &rec.owner_account_id {
                    // SOLID-005: Debit DB storage overage atomically on `BALANCE#<org_id>`.
                    match store
                        .debit_account_overage_atomic(org_id, storage_cost)
                        .await
                    {
                        Ok(Some(new_balance)) => {
                            self.accounts.set_org_prepaid_balance(org_id, new_balance);
                        }
                        Ok(None) => {
                            self.accounts.refund_org_overage(org_id, storage_cost);
                            return Err((
                                402,
                                format!(
                                    "payment required: organisation '{org_id}' not found for storage overage debit"
                                ),
                            ));
                        }
                        Err(e) => {
                            self.accounts.refund_org_overage(org_id, storage_cost);
                            let msg = e.to_string();
                            if msg.contains("insufficient") {
                                if let Ok(Some(fresh_bal)) =
                                    store.load_account_balance_consistent(org_id).await
                                {
                                    self.accounts.set_org_prepaid_balance(org_id, fresh_bal);
                                }
                                return Err((402, format!("payment required: {msg}")));
                            }
                            tracing::error!(
                                tenant = %rec.tenant_id,
                                org = %org_id,
                                "durable storage overage debit failed: {e:#}"
                            );
                            return Err((503, "temporary billing persistence error".to_string()));
                        }
                    }
                    if let Some(updated_tenant) = self.registry.get_tenant(&rec.tenant_id) {
                        let _ = store
                            .debit_tenant_overage_atomic(
                                &rec.tenant_id,
                                0,
                                Some((
                                    updated_tenant.db_storage_billing_month,
                                    updated_tenant.db_storage_mb_billed,
                                    updated_tenant.db_storage_bytes,
                                )),
                            )
                            .await;
                    }
                } else if let Some(updated_tenant) = self.registry.get_tenant(&rec.tenant_id) {
                    match store
                        .debit_tenant_overage_atomic(
                            &rec.tenant_id,
                            storage_cost,
                            Some((
                                updated_tenant.db_storage_billing_month,
                                updated_tenant.db_storage_mb_billed,
                                updated_tenant.db_storage_bytes,
                            )),
                        )
                        .await
                    {
                        Ok(Some(t)) => {
                            self.registry.upsert_tenant(t);
                        }
                        Ok(None) => {
                            self.registry
                                .refund_tenant_overage(&rec.tenant_id, storage_cost);
                            return Err((
                                402,
                                format!("payment required: tenant '{}' not found", rec.tenant_id),
                            ));
                        }
                        Err(e) => {
                            self.registry
                                .refund_tenant_overage(&rec.tenant_id, storage_cost);
                            let msg = e.to_string();
                            if msg.contains("insufficient") {
                                if let Ok(Some(fresh)) =
                                    store.load_tenant_consistent(&rec.tenant_id).await
                                {
                                    self.registry.upsert_tenant(fresh);
                                }
                                return Err((402, format!("payment required: {msg}")));
                            }
                            return Err((503, "temporary billing persistence error".to_string()));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Deploy / ingest a portable `.solid` artifact or multi-VFS `.solid` bundle for `tenant_id`:
    /// 1. Validates and compiles the entry Wasm component BEFORE modifying live state.
    /// 2. Stages the new release cleanly under `tenants/<id>/releases/<new_sha>/`:
    ///    - `bundle.solid` (original uploaded archive)
    ///    - `entry.wasm` (extracted WASI Preview 2 component for CPU-flag `.cwasm` regeneration)
    ///    - `vfs/<idx>/<rel_path>` (all expanded VFS mounts, excluding any `.cwasm`/`.csolid` files)
    ///    - `cache/cwasm/<target>/<wasmtime-cpu_hash>/<new_sha>.cwasm` (7-day S3 TTL)
    ///    - `release.json` (written last as atomic commit marker)
    ///    If any staging step fails, the existing release keeps serving untouched and the partial
    ///    staging directory is deleted.
    /// 3. Atomically swaps `active_release_sha256` to `<new_sha>` in memory + DynamoDB.
    /// 4. After a brief in-flight drain grace window, deletes the old release directory
    ///    `tenants/<id>/releases/<old_sha>/` (and any legacy `<old_sha>.solid`).
    pub async fn deploy_release(&self, tenant_id: &str, solid_bytes: Bytes) -> Result<String> {
        use sha2::{Digest, Sha256};

        let mut rec = self
            .registry
            .authorize_paid_execution(tenant_id)
            .map_err(|e| anyhow::anyhow!(e))?;

        let sha256 = hex::encode(Sha256::digest(&solid_bytes));
        let old_sha = rec.active_release_sha256.clone();
        let quotas = self.effective_quotas_for_tenant(&rec);

        // 1. Validate & compile BEFORE touching S3 or disrupting the active release!
        //    SOLID-004: validate VFS paths & <= 2,048 file count;
        //    SOLID-013: offload `[playground]` compilation behind `compile_sem` + allowlist;
        //    SOLID-014: offload Cranelift JIT to bounded `spawn_blocking` semaphore + disable supervisor/control;
        //    SOLID-019: HMAC-authenticate `.cwasm` before storing in S3!
        let (entry_comp_bytes, packed_mounts, maybe_pg) =
            extract_release_parts(&solid_bytes, &quotas)?;
        let playground = self
            .build_playground_offloaded(tenant_id, maybe_pg, &quotas)
            .await?;
        let total_vfs_files: usize = packed_mounts.iter().map(|pm| pm.files.len()).sum();
        if total_vfs_files > solid_hosted_s3::MAX_RELEASE_VFS_FILES {
            anyhow::bail!(
                "release VFS exceeds {} total files maximum",
                solid_hosted_s3::MAX_RELEASE_VFS_FILES
            );
        }
        for pm in &packed_mounts {
            for rel_path in pm.files.keys() {
                let clean_rel = rel_path.trim_start_matches('/');
                if clean_rel.is_empty() || is_cwasm_filename(clean_rel) {
                    continue;
                }
                let _ = solid_hosted_s3::validate_release_rel_path(clean_rel)?;
            }
        }
        self.jit_compilations.fetch_add(1, Ordering::Relaxed);
        let (compiled, cwasm_bytes, exports_http) = self
            .compile_and_serialize_offloaded(entry_comp_bytes.clone())
            .await?;
        let signed_cwasm = self.sign_cwasm_cache_entry(&sha256, &cwasm_bytes);

        // 2. Stage full expanded release under `tenants/<id>/releases/<sha256>/`.
        let stage_res: Result<ReleaseManifest> = async {
            // 2a. Store original `.solid` archive inside the release directory.
            self.artifacts
                .put_release_object(tenant_id, &sha256, "bundle.solid", solid_bytes.clone())
                .await?;

            // 2b. Store extracted entry `.wasm` so replicas can regenerate `.cwasm` on CPU-flag
            //     change or after the 7-day `.cwasm` TTL without fetching the full `.solid` bundle.
            self.artifacts
                .put_release_object(
                    tenant_id,
                    &sha256,
                    "entry.wasm",
                    Bytes::from(entry_comp_bytes),
                )
                .await?;

            // 2c. Expand every embedded VFS mount into S3 under `vfs/<idx>/...`, strictly
            //     excluding `.cwasm` / `.csolid` files.
            let mut mount_specs = Vec::with_capacity(packed_mounts.len());
            for (idx, pm) in packed_mounts.iter().enumerate() {
                let sub_prefix = format!("vfs/{idx}");
                let s3_prefix = release_object_key(tenant_id, &sha256, &sub_prefix);
                let mut uploads = Vec::new();
                for (rel_path, file_bytes) in &pm.files {
                    let clean_rel = rel_path.trim_start_matches('/');
                    if clean_rel.is_empty() || is_cwasm_filename(clean_rel) {
                        continue;
                    }
                    uploads.push((format!("{sub_prefix}/{clean_rel}"), Bytes::from(file_bytes.clone())));
                }
                // Upload VFS files with bounded concurrency (16 at a time) for fast staging.
                for batch in uploads.chunks(16) {
                    let mut set = tokio::task::JoinSet::new();
                    for (rel, data) in batch {
                        let artifacts = self.artifacts.clone();
                        let tid = tenant_id.to_string();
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

            // 2d. Store HMAC-signed precompiled `.cwasm` keyed by target triple + CPU flags hash (7-day S3 TTL).
            self.artifacts
                .put_csolid(
                    &self.target_triple,
                    &self.csolid_cache_tag,
                    &sha256,
                    Bytes::from(signed_cwasm),
                )
                .await?;

            // 2e. Write root `manifest.json` LAST as the readiness marker for this release directory.
            let manifest = ReleaseManifest {
                version: 1,
                sha256: sha256.clone(),
                exports_http,
                mounts: mount_specs,
                has_playground: playground.is_some(),
            };
            let manifest_bytes = Bytes::from(serde_json::to_vec(&manifest)?);
            self.artifacts
                .put_release_object(tenant_id, &sha256, "manifest.json", manifest_bytes)
                .await?;
            Ok(manifest)
        }
        .await;

        let manifest = match stage_res {
            Ok(m) => m,
            Err(e) => {
                // Clean up partial staging directory without touching the live `old_sha`.
                if old_sha.as_deref() != Some(sha256.as_str()) {
                    let _ = self.artifacts.delete_release_dir(tenant_id, &sha256).await;
                }
                return Err(e);
            }
        };

        // 3. Build supervisor VFS mounts (S3-backed in prod, excluding `.cwasm`) & candidate release.
        let mounts = self
            .build_release_vfs_mounts(tenant_id, &sha256, &manifest.mounts)
            .await?;

        let candidate_release = CachedRelease {
            component: compiled,
            mounts,
            exports_http,
            playground,
        };

        // 3b. Pre-activation Health Sidecar Gate:
        //     If a health sidecar is assigned to this app, the candidate release MUST pass
        //     health checks (initial probe + up to 12 auto-backoff retries) BEFORE becoming public.
        //     If all retries fail, roll back cleanly to `old_sha` without firing any webhook!
        if let Some(sidecar_sha) = rec.health_sidecar_sha256.clone() {
            let gate = health_sidecar::run_deployment_health_gate(
                self,
                &rec,
                &sha256,
                &candidate_release,
                &sidecar_sha,
                None,
            )
            .await?;

            if !gate.passed {
                if old_sha.as_deref() != Some(sha256.as_str()) {
                    let _ = self.artifacts.delete_release_dir(tenant_id, &sha256).await;
                }
                rec.health_state.last_rollback_release_sha256 = Some(sha256.clone());
                rec.health_state.last_rollback_at_epoch_s = Some(now_epoch_s());
                rec.health_state.last_rollback_reason = Some(gate.final_outcome.detail.clone());
                self.registry.upsert_tenant(rec.clone());
                if let Some(store) = &self.control_store {
                    let _ = store.save_tenant(&rec).await;
                }
                tracing::warn!(
                    tenant = %tenant_id,
                    failed_sha256 = %sha256,
                    previous_sha256 = ?old_sha,
                    attempts = gate.attempts,
                    detail = %gate.final_outcome.detail,
                    "deployment failed health sidecar checks; rolled back to previous release"
                );
                anyhow::bail!(
                    "deployment rolled back to previous release: health sidecar failed after {} attempts ({})",
                    gate.attempts,
                    gate.final_outcome.detail
                );
            }

            health_sidecar::apply_outcome_to_state(
                &mut rec.health_state,
                &sha256,
                &gate.final_outcome,
                now_epoch_s(),
            );
        }

        // Warm local LRU keyed by `(tenant_id, sha256)` so sibling tenants never collide (SOLID-019).
        self.release_cache
            .lock()
            .unwrap()
            .put((tenant_id.to_string(), sha256.clone()), candidate_release);

        // 4. Atomic cutover to the new release.
        rec.active_release_sha256 = Some(sha256.clone());
        self.registry.upsert_tenant(rec.clone());
        if let Some(store) = &self.control_store {
            store.save_tenant(&rec).await?;
        }

        // 4b. Notify deployment-activated webhook (standalone app -> app webhook;
        //     stack-attached app -> one aggregated stack webhook).
        if let Some(stack_id) = rec.stack_id.as_deref() {
            if let Some(mut stack) = self.stacks.get_stack(stack_id) {
                let prev_ver = stack.version;
                if let Some(svc_name) = rec.stack_service.as_deref() {
                    if let Some(svc) = stack.services.get_mut(svc_name) {
                        svc.release_sha256 = Some(sha256.clone());
                    }
                }
                stack.updated_at_epoch_s = now_epoch_s();
                self.stacks.upsert_stack(stack.clone());
                let stack_tenants: Vec<TenantRecord> = stack
                    .services
                    .values()
                    .filter_map(|s| self.registry.get_tenant(&s.tenant_id))
                    .collect();
                health_sidecar::notify_stack_deployed(self, &stack, &stack_tenants, Some(prev_ver))
                    .await;
            }
        } else {
            health_sidecar::notify_standalone_app_deployed(self, &rec, old_sha.as_deref(), &sha256)
                .await;
        }

        // 5. Evict old release for THIS tenant only from local LRU and delete its S3 directory after in-flight drain.
        if let Some(prev_sha) = old_sha.filter(|prev| prev != &sha256) {
            self.release_cache
                .lock()
                .unwrap()
                .pop(&(tenant_id.to_string(), prev_sha.clone()));
            let artifacts = self.artifacts.clone();
            let tid = tenant_id.to_string();
            let delay = self.old_release_cleanup_delay;
            let cleanup = async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if let Some((_, bucket)) = artifacts.s3_client_and_bucket() {
                    solid_storage::evict_readonly_client_mounts_under(
                        &bucket,
                        &release_dir_prefix(&tid, &prev_sha),
                    );
                }
                match artifacts.delete_release_dir(&tid, &prev_sha).await {
                    Ok(n) => tracing::info!(
                        tenant = %tid,
                        old_sha256 = %prev_sha,
                        deleted_objects = n,
                        "deleted superseded release directory after swap"
                    ),
                    Err(e) => tracing::warn!(
                        tenant = %tid,
                        old_sha256 = %prev_sha,
                        "failed to delete superseded release directory: {e:#}"
                    ),
                }
            };
            if delay.is_zero() {
                cleanup.await;
            } else {
                tokio::spawn(cleanup);
            }
        }

        tracing::info!(
            tenant = %tenant_id,
            sha256 = %sha256,
            vfs_mounts = manifest.mounts.len(),
            cache_tag = %self.csolid_cache_tag,
            "deployed expanded .solid release + precompiled .cwasm to S3"
        );
        Ok(sha256)
    }

    pub(crate) async fn build_release_vfs_mounts(
        &self,
        tenant_id: &str,
        sha256: &str,
        mount_specs: &[ReleaseMountSpec],
    ) -> Result<Vec<MountEntry>> {
        // SOLID-004: Strictly verify every manifest mount prefix belongs to `tenants/<tid>/releases/<sha>/vfs/...`
        // so a tampered `manifest.json` can NEVER mount arbitrary S3 prefixes or `entry.wasm`!
        for m in mount_specs {
            let clean_sub = solid_hosted_s3::validate_release_rel_path(&m.sub_prefix)?;
            if !clean_sub.starts_with("vfs/") {
                anyhow::bail!("invalid release mount sub_prefix '{}'", m.sub_prefix);
            }
            let expected_key =
                solid_hosted_s3::try_release_object_key(tenant_id, sha256, &clean_sub)?;
            if m.s3_prefix != expected_key {
                anyhow::bail!(
                    "manifest s3_prefix mismatch: expected '{expected_key}', got '{}'",
                    m.s3_prefix
                );
            }
        }
        if let Some((s3_client, bucket)) = self.artifacts.s3_client_and_bucket() {
            Ok(mount_specs
                .iter()
                .map(|m| {
                    solid_storage::build_readonly_s3_client_mount_entry(
                        s3_client.clone(),
                        bucket.clone(),
                        m.s3_prefix.clone(),
                        m.target.clone(),
                    )
                })
                .collect())
        } else {
            // In-memory test backend fallback: build read-only EmbeddedFs from stored VFS objects,
            // excluding `.cwasm` / `.csolid` files.
            let mut out = Vec::with_capacity(mount_specs.len());
            for m in mount_specs {
                let files = self
                    .artifacts
                    .list_release_objects(tenant_id, sha256, &m.sub_prefix)
                    .await?;
                let filtered: Vec<(String, Vec<u8>)> = files
                    .into_iter()
                    .filter(|(rel, _)| !is_cwasm_filename(rel))
                    .map(|(rel, b)| (rel, b.to_vec()))
                    .collect();
                let fs = EmbeddedFs::from_files(
                    filtered.iter().map(|(k, v)| (k.as_str(), v.clone())),
                );
                out.push(MountEntry::new(&m.target, Arc::new(fs), true));
            }
            Ok(out)
        }
    }

    /// Host-internal WebSocket lifecycle invocation (`/_solid/ws/{connect,message,disconnect}`).
    /// Passes typed `InvocationOrigin::InternalWs` so ONLY host-originated WS callbacks can
    /// reach `/_solid/ws/*` and emit `x-solid-ws-*` control headers (SOLID-003).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn execute_tenant_http_internal_ws(
        &self,
        host: &str,
        method: &str,
        path_and_query: &str,
        client_ip: IpAddr,
        filtered_headers: &[(String, String)],
        body: &[u8],
    ) -> hyper::Response<Full<Bytes>> {
        if self.is_draining() {
            return json_resp(
                503,
                &serde_json::json!({"error": "worker node draining for Spot reclamation"}).to_string(),
            );
        }
        let mut rec_opt = self.registry.resolve_domain(host);
        if rec_opt.is_none() && self.control_store.is_some() && self.allow_domain_miss_sync() {
            self.sync_tenants_from_control_plane().await;
            rec_opt = self.registry.resolve_domain(host);
        }
        let Some(rec) = rec_opt else {
            return json_resp(
                404,
                &serde_json::json!({"error": format!("no solid-hosted app registered for host '{host}'")})
                    .to_string(),
            );
        };
        let mut h = hyper::HeaderMap::new();
        for (k, v) in filtered_headers {
            if let (Ok(hn), Ok(hv)) = (
                hyper::header::HeaderName::from_bytes(k.as_bytes()),
                hyper::header::HeaderValue::from_str(v),
            ) {
                h.append(hn, hv);
            }
        }
        self.execute_tenant_record(
            rec,
            host,
            method,
            path_and_query,
            client_ip,
            &h,
            body,
            0,
            InvocationOrigin::InternalWs,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_filtered_tenant_http(
        &self,
        sup: &Supervisor,
        spec: WorkerSpec,
        rec: &TenantRecord,
        host: &str,
        method: &str,
        path_and_query: &str,
        guest_headers: &[(String, String)],
        body: &[u8],
        rt: &TenantRuntime,
        quotas: &solid_hosted_common::TierQuotas,
        app_csp: Option<&str>,
        started: Instant,
        origin: InvocationOrigin,
    ) -> hyper::Response<Full<Bytes>> {
        let read_timeout = Duration::from_millis(quotas.max_timeout_ms.saturating_add(2_000));
        let is_head = method.eq_ignore_ascii_case("HEAD");
        let invoke_res = match invoke_http_component(
            sup,
            spec.clone(),
            method,
            path_and_query,
            guest_headers,
            body,
            read_timeout,
        )
        .await
        {
            Ok(resp) => Ok(resp),
            Err(head_err) if is_head => {
                // SOLID-012: If a guest traps or produces a stream mismatch on HEAD, fall back
                // cleanly to GET and strip the body per RFC 9110 §9.3.2 instead of returning 502.
                invoke_http_component(
                    sup,
                    spec,
                    "GET",
                    path_and_query,
                    guest_headers,
                    body,
                    read_timeout,
                )
                .await
                .map_err(|_| head_err)
            }
            Err(e) => Err(e),
        };
        let accept_hdr = guest_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("accept"))
            .map(|(_, v)| v.as_str());
        match invoke_res {
            Ok(mut guest_resp) => {
                let io_bytes = body.len().saturating_add(guest_resp.body.len());
                if let Err((status, msg)) = self
                    .record_db_metering(rec, rt, guest_resp.fuel_consumed, io_bytes, quotas)
                    .await
                {
                    if status == 402 {
                        let now_402 = now_epoch_s();
                        health_sidecar::spawn_notify_app_funds_exhausted(
                            self,
                            rec,
                            "metering_limit_or_funds_exhausted",
                            msg.clone(),
                            now_402,
                        );
                        let kind = self.classify_metering_402_kind(rec, &msg, now_402);
                        let validated_host =
                            error_page::resolve_validated_tenant_host(&rec.domains, host);
                        return error_page::build_unavailable_response(
                            kind,
                            &validated_host,
                            method,
                            accept_hdr,
                        );
                    }
                    return json_resp(status, &serde_json::json!({"error": msg}).to_string());
                }
                if is_head {
                    let body_len = guest_resp.body.len();
                    guest_resp.body.clear();
                    if body_len > 0
                        && !guest_resp
                            .forwarded_headers
                            .iter()
                            .any(|(k, _)| k == "content-length")
                    {
                        guest_resp
                            .forwarded_headers
                            .push(("content-length".to_string(), body_len.to_string()));
                    }
                }
                rt.debug_hub.emit(
                    0,
                    "http.request",
                    serde_json::json!({
                        "host": host,
                        "method": method,
                        "path": path_and_query,
                        "status": guest_resp.status,
                        "fuel_consumed": guest_resp.fuel_consumed,
                        "elapsed_ms": started.elapsed().as_secs_f64() * 1000.0
                    }),
                );
                let mut builder = hyper::Response::builder()
                    .status(guest_resp.status)
                    .header("content-type", guest_resp.content_type)
                    .header("x-content-type-options", "nosniff")
                    .header("x-frame-options", "DENY")
                    .header("referrer-policy", "no-referrer");
                if !guest_resp
                    .forwarded_headers
                    .iter()
                    .any(|(k, _)| k == "permissions-policy")
                {
                    builder = builder.header("permissions-policy", DEFAULT_PERMISSIONS_POLICY);
                }
                if !guest_resp
                    .forwarded_headers
                    .iter()
                    .any(|(k, _)| k == "strict-transport-security")
                {
                    builder = builder.header("strict-transport-security", DEFAULT_HSTS);
                }
                if rec.expose_solid_hosted_header {
                    builder = builder.header("x-solid-hosted", "ecs-fargate");
                }

                let default_csp = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'wasm-unsafe-eval'; frame-src 'self' data:; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
                let guest_csp_idx = guest_resp
                    .forwarded_headers
                    .iter()
                    .position(|(k, _)| k == "content-security-policy");
                let enforce_platform_csp_directives = is_platform_host(host);
                if let Some(idx) = guest_csp_idx {
                    if enforce_platform_csp_directives {
                        let (_, val) = &mut guest_resp.forwarded_headers[idx];
                        *val = harden_platform_csp(val, path_and_query);
                    }
                } else {
                    let raw_csp = app_csp.filter(|s| !s.is_empty()).unwrap_or(default_csp);
                    let final_csp = if enforce_platform_csp_directives {
                        harden_platform_csp(raw_csp, path_and_query)
                    } else {
                        raw_csp.to_string()
                    };
                    builder = builder.header("content-security-policy", final_csp);
                }
                for (k, v) in guest_resp.forwarded_headers {
                    if let (Ok(hn), Ok(hv)) = (
                        hyper::header::HeaderName::from_bytes(k.as_bytes()),
                        hyper::header::HeaderValue::from_str(&v),
                    ) {
                        builder = builder.header(hn, hv);
                    }
                }
                for cookie in guest_resp.set_cookie_headers {
                    if let Ok(hv) = hyper::header::HeaderValue::from_str(&cookie) {
                        builder = builder.header(hyper::header::SET_COOKIE, hv);
                    }
                }
                // SOLID-003: ONLY forward `x-solid-ws-*` control headers on host-originated WS lifecycle invocations!
                if origin == InvocationOrigin::InternalWs {
                    for (k, v) in guest_resp.ws_control_headers {
                        if let (Ok(hn), Ok(hv)) = (
                            hyper::header::HeaderName::from_bytes(k.as_bytes()),
                            hyper::header::HeaderValue::from_str(&v),
                        ) {
                            builder = builder.header(hn, hv);
                        }
                    }
                }
                builder.body(Full::new(Bytes::from(guest_resp.body))).unwrap()
            }
            Err(e) => json_resp(502, &serde_json::json!({"error": e.to_string()}).to_string()),
        }
    }

    /// Loads a tenant's active precompiled `.cwasm` release from local LRU or S3.
    ///
    /// For expanded releases (v0.3.0+), cold replicas fetch ONLY `manifest.json` (~300 B) +
    /// HMAC-authenticated `.cwasm` (never the multi-MB `bundle.solid` archive!), mounting VFS
    /// prefixes directly from S3 (excluding `.cwasm`). If `.cwasm` expired (7-day TTL), failed
    /// HMAC authentication, or CPU flags changed, it regenerates `.cwasm` from `entry.wasm` on a
    /// bounded `spawn_blocking` thread and backfills S3 automatically.
    ///
    /// Legacy pre-v0.3.0 releases without `manifest.json` seamlessly fall back to `{sha256}.solid`.
    /// Overrides deployment health-gate retry backoff schedule in unit/integration tests.
    pub fn set_health_deploy_backoff_for_tests(&self, delays: Vec<Duration>) {
        *self.health_deploy_backoff_override.write().unwrap() = Some(delays);
    }

    /// Enables local loopback webhook delivery (`http://127.0.0.1:...`) in unit/integration tests.
    pub fn set_allow_loopback_health_webhooks_for_tests(&self, allow: bool) {
        self.allow_loopback_health_webhooks
            .store(allow, Ordering::Relaxed);
    }

    /// Executes an in-process HTTP probe against `target_release` (staged candidate or active live)
    /// on behalf of `target_rec`'s free health sidecar (`http://sidecar/...`).
    /// Completely free: zero fuel/egress/DB billing deduction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn invoke_app_for_health_probe(
        &self,
        rec: &TenantRecord,
        release: &CachedRelease,
        method: &str,
        path_and_query: &str,
        headers: &[(String, String)],
        body: &[u8],
        staged_overlay: Option<&health_sidecar::StagedStackOverlay>,
    ) -> Result<solid_core::TunnelHttpResponse> {
        self.invoke_app_for_health_probe_with_hops(
            rec,
            release,
            method,
            path_and_query,
            headers,
            body,
            staged_overlay,
            0,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_app_for_health_probe_with_hops(
        &self,
        rec: &TenantRecord,
        release: &CachedRelease,
        method: &str,
        path_and_query: &str,
        headers: &[(String, String)],
        body: &[u8],
        staged_overlay: Option<&health_sidecar::StagedStackOverlay>,
        vnet_hops: u8,
    ) -> Result<solid_core::TunnelHttpResponse> {
        if vnet_hops > 4 {
            bail!("health probe stack vnet hop limit exceeded");
        }
        let rt = self.get_or_init_tenant_runtime(rec);
        let quotas = self.effective_quotas_for_tenant(rec);
        let probe_timeout_ms = quotas.max_timeout_ms.min(4_000);
        let ceiling = CapabilityCeiling {
            allow_host_fs: false,
            allow_raw_net: false,
            allowed_net_rules: None,
            max_fuel: Some(quotas.max_fuel_per_request),
            max_memory_bytes: Some(quotas.max_memory_bytes),
            max_timeout: Some(Duration::from_millis(probe_timeout_ms)),
            zero_ambient_authority: false,
        };

        let sup = Supervisor::new_with_ceiling(self.engine.clone(), ceiling)
            .with_supervisor_control(false);
        sup.add_extension(Arc::new(solid_crypto::CryptoExtension::default()));
        sup.add_extension(Arc::new(DbExtension::new(rt.db.clone())));
        sup.add_extension(Arc::new(build_sandboxed_ui_extension()));

        // Wire stack vnet if this app belongs to a stack (resolving against staged candidates
        // when probing a pre-activation stack deployment!).
        let inner_tunnel: Option<Arc<dyn solid_core::NetworkTunnel>> = if let (
            Some(stack_id),
            Some(svc_name),
        ) = (&rec.stack_id, &rec.stack_service)
        {
            let stack_opt = staged_overlay
                .and_then(|ov| ov.stack.clone())
                .filter(|s| s.stack_id == *stack_id)
                .or_else(|| self.stacks.get_stack(stack_id));
            if let Some(stack) = stack_opt {
                let backend = if let Some(ov) = staged_overlay {
                    StackVnetBackend::Embedded(Arc::new(StagedOverlayVnetDispatcher {
                        daemon: self.clone(),
                        overlay: Arc::new(ov.clone()),
                    }))
                } else {
                    StackVnetBackend::Embedded(Arc::new(DaemonVnetDispatcher(self.clone())))
                };
                Some(Arc::new(StackVnetTunnel::new(
                    stack,
                    svc_name.clone(),
                    vnet_hops,
                    backend,
                    None,
                )) as Arc<dyn solid_core::NetworkTunnel>)
            } else {
                None
            }
        } else {
            None
        };

        let net_policy = match inner_tunnel {
            Some(t) => NetPolicy::Tunnel(t),
            None => NetPolicy::Deny,
        };

        let mut all_mounts = release.mounts.clone();
        let vol_bucket = self.stack_volumes_bucket();
        for svol in &rec.stack_volumes {
            if let Some((s3_client, default_bucket)) = self.artifacts.s3_client_and_bucket() {
                let bucket = vol_bucket.as_deref().unwrap_or(&default_bucket);
                all_mounts.push(solid_storage::build_iam_s3_volume_mount_entry(
                    s3_client,
                    bucket.to_string(),
                    svol.s3_prefix.clone(),
                    svol.mount_path.clone(),
                    svol.readonly,
                ));
            } else {
                all_mounts.push(self.stack_volumes.mount_entry(
                    &svol.s3_prefix,
                    &svol.mount_path,
                    svol.readonly,
                ));
            }
        }
        let fs_policy = if all_mounts.is_empty() {
            FsPolicy::Deny
        } else {
            FsPolicy::MountTable(all_mounts)
        };

        let mut merged_env: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        if let Some(org_id) = &rec.owner_account_id {
            if let Some(org) = self.accounts.get_account(org_id) {
                for (k, entry) in &org.env_vars {
                    merged_env.insert(k.clone(), entry.value.clone());
                }
            }
        }
        for (k, entry) in &rec.env_vars {
            merged_env.insert(k.clone(), entry.value.clone());
        }
        let worker_env: Vec<(String, String)> = merged_env.into_iter().collect();

        let db_for_worker = rt.db.clone();
        let spec = WorkerSpec::from_component(release.component.clone())
            .with_env(worker_env)
            .with_fs_policy(fs_policy)
            .with_net_policy(net_policy)
            .with_fuel(quotas.max_fuel_per_request)
            .with_timeout(Duration::from_millis(probe_timeout_ms))
            .with_max_memory_bytes(quotas.max_memory_bytes)
            .with_capture_stdio(true)
            .with_state_init(move |st| st.insert_extension(WorkerDbState::new(db_for_worker.clone())));

        if release.exports_http {
            let mut guest_headers: Vec<(String, String)> = headers
                .iter()
                .filter(|(k, _)| !k.to_ascii_lowercase().starts_with("x-solid-"))
                .cloned()
                .collect();
            if !guest_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("host"))
            {
                let host = rec
                    .domains
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "sidecar".to_string());
                guest_headers.push(("host".to_string(), host));
            }
            guest_headers.push(("x-solid-health-probe".to_string(), "1".to_string()));
            let resp = invoke_http_component(
                &sup,
                spec,
                method,
                path_and_query,
                &guest_headers,
                body,
                Duration::from_millis(probe_timeout_ms + 1_000),
            )
            .await?;
            let mut resp_headers = Vec::with_capacity(resp.forwarded_headers.len() + 1);
            resp_headers.push(("content-type".to_string(), resp.content_type));
            resp_headers.extend(resp.forwarded_headers);
            Ok(solid_core::TunnelHttpResponse {
                status: resp.status,
                headers: resp_headers,
                body: Bytes::from(resp.body),
            })
        } else {
            let report = sup.run_component(spec).await?;
            let status = if report.outcome == solid_core::WorkerOutcome::Completed {
                200
            } else {
                500
            };
            Ok(solid_core::TunnelHttpResponse {
                status,
                headers: vec![("content-type".to_string(), "text/plain; charset=utf-8".to_string())],
                body: Bytes::from(report.stdout),
            })
        }
    }

    /// Runs a detached single-flight loader for `(tenant_id, cache_id)` backed by `release_cache`
    /// and `release_inflight`. Even if the caller's HTTP request future is dropped mid-compile
    /// (e.g. 15s proxy timeout), the detached `tokio::spawn` task runs to completion, persists
    /// `.cwasm` to S3, and populates `release_cache` for all subsequent requests.
    pub(crate) async fn load_release_singleflight<F, Fut>(
        &self,
        cache_key: (String, String),
        loader: F,
    ) -> Result<CachedRelease>
    where
        F: FnOnce(SolidDaemon) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<CachedRelease>> + Send + 'static,
    {
        if let Some(hit) = self.release_cache.lock().unwrap().get(&cache_key).cloned() {
            self.csolid_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(hit);
        }

        let mut rx = {
            let mut inflight = self.release_inflight.lock().unwrap();
            if let Some(hit) = self.release_cache.lock().unwrap().get(&cache_key).cloned() {
                self.csolid_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(hit);
            }
            if let Some(existing) = inflight.get(&cache_key) {
                existing.clone()
            } else {
                let (tx, rx) = tokio::sync::watch::channel(None);
                inflight.insert(cache_key.clone(), rx.clone());
                let daemon = self.clone();
                let key_owned = cache_key.clone();
                tokio::spawn(async move {
                    struct CleanupGuard {
                        map: Arc<
                            Mutex<
                                HashMap<
                                    (String, String),
                                    tokio::sync::watch::Receiver<
                                        Option<std::result::Result<CachedRelease, String>>,
                                    >,
                                >,
                            >,
                        >,
                        key: (String, String),
                    }
                    impl Drop for CleanupGuard {
                        fn drop(&mut self) {
                            if let Ok(mut g) = self.map.lock() {
                                g.remove(&self.key);
                            }
                        }
                    }
                    let _cleanup = CleanupGuard {
                        map: daemon.release_inflight.clone(),
                        key: key_owned,
                    };
                    let res = loader(daemon).await.map_err(|e| format!("{e:#}"));
                    let _ = tx.send(Some(res));
                });
                rx
            }
        };

        loop {
            if let Some(res) = rx.borrow_and_update().clone() {
                return res.map_err(|m| anyhow::anyhow!(m));
            }
            if rx.changed().await.is_err() {
                anyhow::bail!("release loader task terminated before completing");
            }
        }
    }

    pub(crate) async fn load_cached_release(&self, rec: &TenantRecord) -> Result<CachedRelease> {
        let sha = rec
            .active_release_sha256
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("tenant '{}' has no deployed release", rec.tenant_id))?
            .to_string();
        let cache_key = (rec.tenant_id.clone(), sha.clone());
        let rec_owned = rec.clone();
        self.load_release_singleflight(cache_key, move |daemon| async move {
            daemon.load_cached_release_uncached(&rec_owned, &sha).await
        })
        .await
    }

    async fn load_cached_release_uncached(
        &self,
        rec: &TenantRecord,
        sha: &str,
    ) -> Result<CachedRelease> {
        let cache_key = (rec.tenant_id.clone(), sha.to_string());
        let quotas = self.effective_quotas_for_tenant(rec);

        // Fast path: expanded release (`tenants/<id>/releases/<sha>/manifest.json` + `.cwasm`).
        if let Some(manifest_bytes) = self
            .artifacts
            .get_release_object(&rec.tenant_id, sha, "manifest.json")
            .await?
        {
            let manifest: ReleaseManifest = serde_json::from_slice(&manifest_bytes)?;
            if manifest.sha256 != sha {
                anyhow::bail!("release manifest sha256 mismatch for {}", rec.tenant_id);
            }
            let cached_comp = match self
                .artifacts
                .get_csolid(&self.target_triple, &self.csolid_cache_tag, sha)
                .await
            {
                Ok(Some(cwasm)) => match self.verify_cwasm_cache_entry(sha, &cwasm) {
                    Some(verified_raw) => {
                        // SAFETY: Verified with HMAC-SHA256 bound to `(secret, target, cache_tag, sha256)`
                        // produced by our trusted deploy pipeline before invoking `deserialize_component`.
                        match unsafe { self.engine.deserialize_component(verified_raw) } {
                            Ok(comp) => {
                                self.csolid_cache_hits.fetch_add(1, Ordering::Relaxed);
                                Some(comp)
                            }
                            Err(e) => {
                                tracing::warn!(
                                    sha = %sha,
                                    cache_tag = %self.csolid_cache_tag,
                                    err = %e,
                                    "cached .cwasm incompatible with host CPU; regenerating from entry.wasm"
                                );
                                None
                            }
                        }
                    }
                    None => {
                        tracing::warn!(
                            sha = %sha,
                            cache_tag = %self.csolid_cache_tag,
                            "cached .cwasm failed HMAC authentication or missing SCW1 prefix; recompiling from entry.wasm"
                        );
                        None
                    }
                },
                Ok(None) => None,
                Err(e) => {
                    tracing::warn!(
                        sha = %sha,
                        cache_tag = %self.csolid_cache_tag,
                        "s3 .cwasm read failed ({e:#}); regenerating from entry.wasm"
                    );
                    None
                }
            };

            let component = if let Some(comp) = cached_comp {
                comp
            } else {
                tracing::info!(
                    tenant = %rec.tenant_id,
                    sha = %sha,
                    cache_tag = %self.csolid_cache_tag,
                    "cwasm miss/expired/unauthenticated; compiling from entry.wasm & backfilling"
                );
                self.jit_compilations.fetch_add(1, Ordering::Relaxed);
                let entry_wasm = self
                    .artifacts
                    .get_release_object(&rec.tenant_id, sha, "entry.wasm")
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("release {sha} entry.wasm missing in S3"))?;
                let (comp, serialized, _) = self
                    .compile_and_serialize_offloaded(entry_wasm.to_vec())
                    .await?;
                let signed = self.sign_cwasm_cache_entry(sha, &serialized);
                let _ = self
                    .artifacts
                    .put_csolid(
                        &self.target_triple,
                        &self.csolid_cache_tag,
                        sha,
                        Bytes::from(signed),
                    )
                    .await;
                comp
            };

            let mounts = self
                .build_release_vfs_mounts(&rec.tenant_id, sha, &manifest.mounts)
                .await?;
            let playground = if manifest.has_playground
                && playground::is_playground_allowed_for_tenant(&rec.tenant_id)
            {
                if let Some(bundle_bytes) = self
                    .artifacts
                    .get_release_object(&rec.tenant_id, sha, "bundle.solid")
                    .await?
                {
                    let (_, _, maybe_pg) = extract_entry_and_mounts(&bundle_bytes, &quotas)?;
                    self.build_playground_offloaded(&rec.tenant_id, maybe_pg, &quotas)
                        .await?
                } else {
                    None
                }
            } else {
                None
            };
            let cached = CachedRelease {
                component,
                mounts,
                exports_http: manifest.exports_http,
                playground,
            };
            self.release_cache
                .lock()
                .unwrap()
                .put(cache_key, cached.clone());
            return Ok(cached);
        }

        // Legacy fallback path for releases deployed before expanded S3 layout.
        let solid_bytes = self
            .artifacts
            .get_solid(&rec.tenant_id, sha)
            .await?
            .ok_or_else(|| anyhow::anyhow!("release {sha} missing in S3"))?;
        let (entry_bytes, mounts, maybe_pg) = extract_entry_and_mounts(&solid_bytes, &quotas)?;
        let playground = self
            .build_playground_offloaded(&rec.tenant_id, maybe_pg, &quotas)
            .await?;

        let cached_comp = match self
            .artifacts
            .get_csolid(&self.target_triple, &self.csolid_cache_tag, sha)
            .await
        {
            Ok(Some(csolid)) => match self.verify_cwasm_cache_entry(sha, &csolid) {
                Some(verified_raw) => {
                    // SAFETY: Verified with HMAC-SHA256 before invoking `deserialize_component`.
                    match unsafe { self.engine.deserialize_component(verified_raw) } {
                        Ok(comp) => {
                            self.csolid_cache_hits.fetch_add(1, Ordering::Relaxed);
                            Some(comp)
                        }
                        Err(e) => {
                            tracing::warn!(
                                sha = %sha,
                                cache_tag = %self.csolid_cache_tag,
                                err = %e,
                                "cached .cwasm incompatible with host CPU; recompiling from legacy .solid"
                            );
                            None
                        }
                    }
                }
                None => {
                    tracing::warn!(
                        sha = %sha,
                        cache_tag = %self.csolid_cache_tag,
                        "legacy cached .cwasm failed HMAC authentication; recompiling from legacy .solid"
                    );
                    None
                }
            },
            Ok(None) => None,
            Err(e) => {
                tracing::warn!(
                    sha = %sha,
                    cache_tag = %self.csolid_cache_tag,
                    "s3 .cwasm read failed ({e:#}); recompiling from legacy .solid"
                );
                None
            }
        };

        let (component, exports_http) = if let Some(comp) = cached_comp {
            let eh = Supervisor::new_with_ceiling(
                self.engine.clone(),
                CapabilityCeiling::sandboxed(),
            )
            .with_supervisor_control(false)
            .component_exports_http(&comp);
            (comp, eh)
        } else {
            tracing::warn!(sha = %sha, cache_tag = %self.csolid_cache_tag, "cwasm cache miss; compiling & backfilling");
            self.jit_compilations.fetch_add(1, Ordering::Relaxed);
            let (comp, serialized, eh) = self.compile_and_serialize_offloaded(entry_bytes).await?;
            let signed = self.sign_cwasm_cache_entry(sha, &serialized);
            let _ = self
                .artifacts
                .put_csolid(
                    &self.target_triple,
                    &self.csolid_cache_tag,
                    sha,
                    Bytes::from(signed),
                )
                .await;
            (comp, eh)
        };

        let cached = CachedRelease {
            component,
            mounts,
            exports_http,
            playground,
        };
        self.release_cache
            .lock()
            .unwrap()
            .put(cache_key, cached.clone());
        Ok(cached)
    }

    /// Syncs tenant, stack, & Passkey account records from DynamoDB control plane across auto-scaled ECS replicas.
    /// Heartbeats this ECS replica's private VPC URL into `solid-hosted-control` and refreshes
    /// `self.ws_hub.mesh_peers` with all other active replicas so WebSocket frames & `/v1/request`
    /// RPCs route seamlessly across auto-scaled replicas.
    pub async fn sync_ws_mesh_peers(&self, self_mesh_url: Option<&str>) {
        let Some(ref ctrl) = self.control_store else {
            return;
        };
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let heartbeat_url = self_mesh_url
            .map(str::to_string)
            .unwrap_or_else(|| format!("peer://{}", self.replica_id));
        if let Err(e) = ctrl
            .upsert_ws_mesh_peer(&self.replica_id, &heartbeat_url, now_ms)
            .await
        {
            tracing::warn!("ws mesh peer heartbeat failed: {e:#}");
        }
        match ctrl.list_ws_mesh_peers(45_000, now_ms).await {
            Ok(all_peers) => {
                let mut replica_ids: Vec<String> =
                    all_peers.iter().map(|(rid, _)| rid.clone()).collect();
                replica_ids.push(self.replica_id.clone());
                self.set_cluster_replicas(replica_ids);

                let peers: Vec<String> = all_peers
                    .into_iter()
                    .filter(|(rid, url)| {
                        rid != &self.replica_id
                            && self_mesh_url != Some(url.as_str())
                            && (url.starts_with("http://") || url.starts_with("https://"))
                    })
                    .map(|(_, url)| url)
                    .collect();
                self.ws_hub.set_mesh_peers(peers);
            }
            Err(e) => {
                tracing::warn!("ws mesh peer list failed: {e:#}");
            }
        }
    }

    /// Startup migration backfill: ensures every persisted tenant's active & pending domains have
    /// corresponding DynamoDB `DOMAIN#<host>` lock items (ignoring already-present locks via
    /// conditional `attribute_not_exists(pk) OR tenant_id = :tid`) (`SOLID-001`).
    pub async fn backfill_domain_locks(&self) -> usize {
        let Some(store) = &self.control_store else {
            return 0;
        };
        let mut tenants = self.registry.list_tenants();
        tenants.sort_by(|a, b| a.tenant_id.cmp(&b.tenant_id));
        let mut backfilled = 0usize;
        for t in tenants {
            for dom in t.domains.iter().chain(t.pending_domains.iter()) {
                let clean = dom.trim().trim_end_matches('.').to_ascii_lowercase();
                if clean.is_empty() {
                    continue;
                }
                match store
                    .acquire_domain_lock(&clean, &t.tenant_id, t.owner_account_id.as_deref())
                    .await
                {
                    Ok(true) => backfilled += 1,
                    Ok(false) => {
                        tracing::warn!(
                            tenant = %t.tenant_id,
                            domain = %clean,
                            "startup domain lock backfill skipped: already locked by another tenant"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            tenant = %t.tenant_id,
                            domain = %clean,
                            "startup domain lock backfill error: {e:#}"
                        );
                    }
                }
            }
        }
        if backfilled > 0 {
            tracing::info!(
                backfilled_locks = backfilled,
                "verified/backfilled DynamoDB DOMAIN# uniqueness locks on startup"
            );
        }
        backfilled
    }

    /// Synchronizes tenants, meters, stacks, custom hostnames, and account state from DynamoDB.
    /// Reads only the singleton `CONTROL#VERSION` item (~0.5 RCU eventually consistent) and skips
    /// all category queries when nothing changed, falling back to a low-frequency 10-minute
    /// safety-net sync for rolling deploys and out-of-band edits.
    pub async fn sync_tenants_from_control_plane(&self) {
        let Some(store) = &self.control_store else {
            return;
        };
        let mut state = self.control_sync_state.lock().await;
        let remote_opt = match store.load_control_version().await {
            Ok(v) => Some(v.unwrap_or_default()),
            Err(e) => {
                tracing::warn!("control-plane version check failed: {e:#}");
                if state.initialized {
                    return;
                }
                None
            }
        };

        let now = Instant::now();
        let is_full_sync = !state.initialized
            || now.duration_since(state.last_full_sync) >= CONTROL_SAFETY_NET_SYNC_INTERVAL;

        let mut changed = ControlVersionBump::default();
        if let Some(remote) = remote_opt {
            if state.initialized {
                changed.tenants = remote.tenants != state.last_version.tenants;
                changed.meters = remote.meters != state.last_version.meters;
                changed.stacks = remote.stacks != state.last_version.stacks;
                changed.custom_hostnames =
                    remote.custom_hostnames != state.last_version.custom_hostnames;
                changed.accounts = remote.accounts != state.last_version.accounts;
            }
        }

        let mut due_settle = ControlVersionBump::default();
        if let Some((pending, due_at)) = state.settle_recheck {
            if now >= due_at {
                due_settle = pending;
                state.settle_recheck = None;
            }
        }

        let need_tenants = is_full_sync || changed.tenants || due_settle.tenants;
        let need_meters = is_full_sync || changed.meters || due_settle.meters;
        let need_stacks = is_full_sync || changed.stacks || due_settle.stacks;
        let need_custom_hostnames =
            is_full_sync || changed.custom_hostnames || due_settle.custom_hostnames;
        let need_accounts = is_full_sync || changed.accounts || due_settle.accounts;

        if !(need_tenants
            || need_meters
            || need_stacks
            || need_custom_hostnames
            || need_accounts)
        {
            return;
        }

        let mut all_ok = true;
        if need_tenants {
            match store.load_all_tenants().await {
                Ok(tenants) => {
                    self.registry.reconcile_tenants(tenants);
                    if let Some(remote) = remote_opt {
                        state.last_version.tenants = remote.tenants;
                        state.last_version.meters = remote.meters;
                    }
                }
                Err(e) => {
                    all_ok = false;
                    tracing::warn!("control-plane tenant sync failed: {e:#}");
                }
            }
        } else if need_meters {
            match store.load_all_meters().await {
                Ok(meters) => {
                    self.registry.merge_meters(&meters);
                    if let Some(remote) = remote_opt {
                        state.last_version.meters = remote.meters;
                    }
                }
                Err(e) => {
                    all_ok = false;
                    tracing::warn!("control-plane meter sync failed: {e:#}");
                }
            }
        }

        if need_stacks {
            match store.load_all_stacks().await {
                Ok(stacks) => {
                    self.stacks.reconcile_stacks(stacks);
                    if let Some(remote) = remote_opt {
                        state.last_version.stacks = remote.stacks;
                    }
                }
                Err(e) => {
                    all_ok = false;
                    tracing::warn!("control-plane stack sync failed: {e:#}");
                }
            }
        }

        if need_custom_hostnames {
            match store.load_all_custom_hostnames().await {
                Ok(hostnames) => {
                    for ch in hostnames {
                        self.cloudflare_saas.upsert_record(ch);
                    }
                    if let Some(remote) = remote_opt {
                        state.last_version.custom_hostnames = remote.custom_hostnames;
                    }
                }
                Err(e) => {
                    all_ok = false;
                    tracing::warn!("control-plane custom hostname sync failed: {e:#}");
                }
            }
        }

        if need_accounts {
            match store.hydrate_account_store(&self.accounts).await {
                Ok(()) => {
                    if let Some(remote) = remote_opt {
                        state.last_version.accounts = remote.accounts;
                    }
                }
                Err(e) => {
                    all_ok = false;
                    tracing::warn!("control-plane account store sync failed: {e:#}");
                }
            }
        }

        if let Some(remote) = remote_opt {
            if all_ok {
                state.last_version.version = remote.version;
            }
        }
        if is_full_sync && all_ok {
            state.initialized = true;
            state.last_full_sync = now;
        }
        if changed.any() {
            let mut merged = state.settle_recheck.map(|(b, _)| b).unwrap_or_default();
            merged.merge(changed);
            state.settle_recheck = Some((merged, Instant::now() + CONTROL_GSI_SETTLE_DELAY));
        }
    }

    fn delete_approval_status(rec: &passkey::DeleteAppApproval, now_s: u64) -> &'static str {
        if rec.consumed {
            "deleted"
        } else if rec.cancelled {
            "cancelled"
        } else if now_s > rec.expires_at_epoch_s {
            "expired"
        } else {
            "pending_passkey_approval"
        }
    }

    /// Creates a 15-minute Passkey-gated deletion approval for a standalone app (used by both MCP and dashboard).
    pub async fn create_delete_app_approval(
        &self,
        ctx: &solid_hosted_common::AuthContext,
        app_id: &str,
        source: &str,
    ) -> Result<passkey::DeleteAppApproval> {
        if !ctx.user.role.can_deploy_and_edit_apps() {
            anyhow::bail!("forbidden: Developer, Manager, or Owner role required to delete apps");
        }
        let Some(rec) = self.registry.get_tenant(app_id) else {
            anyhow::bail!("app '{app_id}' not found");
        };
        if rec.owner_account_id.as_deref() != Some(ctx.org.account_id.as_str()) {
            anyhow::bail!("forbidden: app '{app_id}' is not owned by your organisation");
        }
        if let Some(stack_id) = rec.stack_id.as_deref() {
            anyhow::bail!(
                "app '{app_id}' belongs to deployed stack '{stack_id}'; delete the stack instead"
            );
        }
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let approval = passkey::DeleteAppApproval {
            approval_id: format!("del_{}", passkey::PasskeyAuth::random_hex(16)),
            org_id: ctx.org.account_id.clone(),
            app_id: rec.tenant_id.clone(),
            is_stack: false,
            domains: rec.domains.clone(),
            requested_by_user_id: ctx.user.user_id.clone(),
            requested_by_username: ctx.user.username.clone(),
            source: source.to_string(),
            created_at_epoch_s: now_s,
            expires_at_epoch_s: now_s + passkey::DELETE_APPROVAL_TTL_SECS,
            consumed: false,
            cancelled: false,
            approved_by_username: None,
            approved_at_epoch_s: None,
        };
        if let Some(store) = &self.control_store {
            store
                .save_json_item_with_ttl(
                    &format!("DELETE_APPROVAL#{}", approval.approval_id),
                    "APPROVAL",
                    &approval,
                    approval.expires_at_epoch_s,
                )
                .await?;
        }
        self.delete_approvals
            .lock()
            .unwrap()
            .insert(approval.approval_id.clone(), approval.clone());
        Ok(approval)
    }

    /// Creates a 15-minute Passkey-gated deletion approval for an entire multi-service stack
    /// (SOLID-013: closes parity bypass where stack deletion bypassed Passkey step-up!).
    pub async fn create_delete_stack_approval(
        &self,
        ctx: &solid_hosted_common::AuthContext,
        stack_ref: &str,
        source: &str,
    ) -> Result<passkey::DeleteAppApproval> {
        if !ctx.user.role.can_deploy_and_edit_apps() {
            anyhow::bail!("forbidden: Developer, Manager, or Owner role required to delete stacks");
        }
        let stack = self
            .stacks
            .get_stack(stack_ref)
            .filter(|s| s.org_id == ctx.org.account_id)
            .or_else(|| {
                self.stacks
                    .find_by_org_and_name(&ctx.org.account_id, stack_ref)
            })
            .ok_or_else(|| anyhow::anyhow!("stack '{stack_ref}' not found"))?;
        let mut domains = Vec::new();
        for svc in stack.services.values() {
            if let Some(pub_host) = &svc.public_hostname {
                if !domains.iter().any(|x: &String| x.eq_ignore_ascii_case(pub_host)) {
                    domains.push(pub_host.clone());
                }
            }
            if let Some(tenant) = self.registry.get_tenant(&svc.tenant_id) {
                for d in tenant.domains.iter().chain(tenant.pending_domains.iter()) {
                    if !domains.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                        domains.push(d.clone());
                    }
                }
            }
        }
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let approval = passkey::DeleteAppApproval {
            approval_id: format!("del_{}", passkey::PasskeyAuth::random_hex(16)),
            org_id: ctx.org.account_id.clone(),
            app_id: stack.stack_id.clone(),
            is_stack: true,
            domains,
            requested_by_user_id: ctx.user.user_id.clone(),
            requested_by_username: ctx.user.username.clone(),
            source: source.to_string(),
            created_at_epoch_s: now_s,
            expires_at_epoch_s: now_s + passkey::DELETE_APPROVAL_TTL_SECS,
            consumed: false,
            cancelled: false,
            approved_by_username: None,
            approved_at_epoch_s: None,
        };
        if let Some(store) = &self.control_store {
            store
                .save_json_item_with_ttl(
                    &format!("DELETE_APPROVAL#{}", approval.approval_id),
                    "APPROVAL",
                    &approval,
                    approval.expires_at_epoch_s,
                )
                .await?;
        }
        self.delete_approvals
            .lock()
            .unwrap()
            .insert(approval.approval_id.clone(), approval.clone());
        Ok(approval)
    }

    pub async fn load_delete_app_approval(
        &self,
        approval_id: &str,
    ) -> Option<passkey::DeleteAppApproval> {
        if let Some(store) = &self.control_store {
            if let Ok(Some(rec)) = store
                .load_json_item::<passkey::DeleteAppApproval>(
                    &format!("DELETE_APPROVAL#{approval_id}"),
                    "APPROVAL",
                )
                .await
            {
                self.delete_approvals
                    .lock()
                    .unwrap()
                    .insert(rec.approval_id.clone(), rec.clone());
                return Some(rec);
            }
        }
        self.delete_approvals
            .lock()
            .unwrap()
            .get(approval_id)
            .cloned()
    }

    pub fn delete_approval_json(&self, rec: &passkey::DeleteAppApproval) -> serde_json::Value {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let status = Self::delete_approval_status(rec, now_s);
        serde_json::json!({
            "approval_id": rec.approval_id,
            "approval_url": self.passkey.delete_approval_url(&rec.approval_id),
            "status": status,
            "app_id": rec.app_id,
            "is_stack": rec.is_stack,
            "domains": rec.domains,
            "requested_by": rec.requested_by_username,
            "source": rec.source,
            "created_at_epoch_s": rec.created_at_epoch_s,
            "expires_at_epoch_s": rec.expires_at_epoch_s,
            "approved_by": rec.approved_by_username,
            "approved_at_epoch_s": rec.approved_at_epoch_s
        })
    }

    /// Step 1 of Passkey confirmation for an app or stack deletion approval (used by both MCP link & dashboard).
    pub async fn begin_delete_app_passkey_options(
        &self,
        ctx: &solid_hosted_common::AuthContext,
        approval_id: &str,
    ) -> Result<serde_json::Value> {
        if !ctx.user.role.can_deploy_and_edit_apps() {
            anyhow::bail!("forbidden: Developer, Manager, or Owner role required");
        }
        let Some(rec) = self.load_delete_app_approval(approval_id).await else {
            anyhow::bail!("delete approval '{approval_id}' not found");
        };
        if rec.org_id != ctx.org.account_id {
            anyhow::bail!("forbidden: delete approval belongs to another organisation");
        }
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        match Self::delete_approval_status(&rec, now_s) {
            "pending_passkey_approval" => {}
            other => anyhow::bail!("delete approval is no longer pending (status: {other})"),
        }
        if rec.is_stack {
            if self.stacks.get_stack(&rec.app_id).is_none() {
                anyhow::bail!("stack '{}' no longer exists", rec.app_id);
            }
        } else if self.registry.get_tenant(&rec.app_id).is_none() {
            anyhow::bail!("app '{}' no longer exists", rec.app_id);
        }

        let challenge = passkey::PasskeyAuth::random_b64u(32);
        let ch_rec = passkey::DeleteAppChallenge {
            challenge: challenge.clone(),
            approval_id: rec.approval_id.clone(),
            org_id: ctx.org.account_id.clone(),
            app_id: rec.app_id.clone(),
            user_id: ctx.user.user_id.clone(),
            expires_at_epoch_s: now_s + passkey::DELETE_CHALLENGE_TTL_SECS,
        };
        if let Some(store) = &self.control_store {
            store
                .save_json_item_with_ttl(
                    &format!("DELETE_CHALLENGE#{challenge}"),
                    "CHALLENGE",
                    &ch_rec,
                    ch_rec.expires_at_epoch_s,
                )
                .await?;
        } else {
            let mut map = self.delete_challenges.lock().unwrap();
            map.retain(|_, v| v.expires_at_epoch_s >= now_s);
            map.insert(challenge.clone(), ch_rec);
        }
        let mut user_creds = self.accounts.credentials_for_user(&ctx.user.user_id);
        if user_creds.is_empty() {
            if let Some(store) = &self.control_store {
                let _ = store.hydrate_account_store(&self.accounts).await;
                user_creds = self.accounts.credentials_for_user(&ctx.user.user_id);
            }
        }
        Ok(self.passkey.build_step_up_options(&challenge, &user_creds))
    }

    /// Step 2 of Passkey confirmation: verifies the fresh WebAuthn assertion and atomically deletes the app or stack.
    pub async fn confirm_delete_app_with_passkey(
        &self,
        ctx: &solid_hosted_common::AuthContext,
        approval_id: &str,
        req: &passkey::LoginVerifyReq,
    ) -> Result<serde_json::Value> {
        if !ctx.user.role.can_deploy_and_edit_apps() {
            anyhow::bail!("forbidden: Developer, Manager, or Owner role required");
        }
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // SOLID-012: Atomically consume the single-use challenge across replicas via conditional DeleteItem!
        let ch_rec = if let Some(store) = &self.control_store {
            let _ = self.delete_challenges.lock().unwrap().remove(&req.challenge);
            store
                .consume_json_item_atomic::<passkey::DeleteAppChallenge>(
                    &format!("DELETE_CHALLENGE#{}", req.challenge),
                    "CHALLENGE",
                )
                .await?
        } else {
            self.delete_challenges.lock().unwrap().remove(&req.challenge)
        }
        .ok_or_else(|| anyhow::anyhow!("invalid or expired WebAuthn delete challenge"))?;

        if now_s > ch_rec.expires_at_epoch_s {
            anyhow::bail!("WebAuthn delete challenge has expired; please try again");
        }
        if ch_rec.approval_id != approval_id
            || ch_rec.org_id != ctx.org.account_id
            || ch_rec.user_id != ctx.user.user_id
        {
            anyhow::bail!("forbidden: WebAuthn challenge does not match this delete approval");
        }

        let Some(mut approval) = self.load_delete_app_approval(approval_id).await else {
            anyhow::bail!("delete approval '{approval_id}' not found");
        };
        if approval.org_id != ctx.org.account_id || approval.app_id != ch_rec.app_id {
            anyhow::bail!("forbidden: delete approval mismatch");
        }
        match Self::delete_approval_status(&approval, now_s) {
            "pending_passkey_approval" => {}
            other => anyhow::bail!("delete approval is no longer pending (status: {other})"),
        }

        // SOLID-003: ALWAYS perform a strongly consistent (`consistent_read(true)`) DynamoDB
        // lookup of `CRED#` and `USER#` before step-up verification — never trust stale RAM!
        if let Some(store) = &self.control_store {
            if !store
                .load_credential_into_store(&req.id, &self.accounts)
                .await?
            {
                anyhow::bail!("unknown or revoked passkey credential");
            }
        }
        let (approver, updated_cred) = self.passkey.verify_step_up_assertion_without_commit(
            req,
            &ctx.org.account_id,
            &ctx.user.user_id,
            &self.accounts,
        )?;
        if let Some(store) = &self.control_store {
            if !store.save_credential(&updated_cred).await? {
                self.accounts
                    .remove_credential(&updated_cred.credential_id);
                anyhow::bail!("unknown or revoked passkey credential");
            }
        }
        self.accounts.upsert_credential(updated_cred);

        // Handle Passkey-confirmed stack deletion (SOLID-013) without deadlocking `stack_commit_lock`.
        if approval.is_stack {
            let stack_res =
                crate::stacks::delete_stack_atomic(self, ctx, &approval.app_id).await?;
            approval.consumed = true;
            approval.approved_by_username = Some(approver.username.clone());
            approval.approved_at_epoch_s = Some(now_s);
            if let Some(store) = &self.control_store {
                let _ = store
                    .save_json_item_with_ttl(
                        &format!("DELETE_APPROVAL#{}", approval.approval_id),
                        "APPROVAL",
                        &approval,
                        approval.expires_at_epoch_s,
                    )
                    .await;
            }
            self.delete_approvals
                .lock()
                .unwrap()
                .insert(approval.approval_id.clone(), approval.clone());
            let used_apps = self
                .accounts
                .get_account(&ctx.org.account_id)
                .map(|a| a.owned_tenants.len())
                .unwrap_or(0);
            let paid_app_slots = self
                .accounts
                .get_account(&ctx.org.account_id)
                .map(|a| a.paid_app_slots)
                .unwrap_or(0);
            return Ok(serde_json::json!({
                "deleted": true,
                "is_stack": true,
                "stack_id": approval.app_id,
                "app_id": approval.app_id,
                "domains": approval.domains,
                "approved_by": approver.username,
                "approval_id": approval.approval_id,
                "stack": stack_res,
                "used_apps": used_apps,
                "paid_app_slots": paid_app_slots
            }));
        }

        let _guard = self.stack_commit_lock.lock().await;

        let Some(tenant) = self.registry.get_tenant(&approval.app_id) else {
            anyhow::bail!("app '{}' not found", approval.app_id);
        };
        if tenant.owner_account_id.as_deref() != Some(ctx.org.account_id.as_str()) {
            anyhow::bail!("forbidden: app is not owned by your organisation");
        }
        if let Some(stack_id) = tenant.stack_id.as_deref() {
            anyhow::bail!(
                "app '{}' belongs to deployed stack '{stack_id}'; delete the stack instead",
                approval.app_id
            );
        }

        let Some(mut new_account) = self.accounts.get_account(&ctx.org.account_id) else {
            anyhow::bail!("organisation not found");
        };
        new_account.owned_tenants.retain(|t| t != &approval.app_id);

        if let Some(store) = &self.control_store {
            store
                .delete_tenant_atomic(&approval.app_id, &new_account)
                .await?;
            for dom in tenant.domains.iter().chain(tenant.pending_domains.iter()) {
                let _ = store.release_domain_lock(dom, &approval.app_id).await;
            }
        }
        for dom in tenant.domains.iter().chain(tenant.pending_domains.iter()) {
            self.cleanup_cloudflare_custom_hostname_best_effort(dom)
                .await;
            self.cloudflare_saas.remove_record(dom);
            if let Some(store) = &self.control_store {
                let _ = store.delete_custom_hostname(dom).await;
            }
        }

        self.registry.remove_tenant(&approval.app_id);
        self.tenant_runtimes.write().unwrap().remove(&approval.app_id);
        if let Some(sha) = tenant.active_release_sha256.as_deref() {
            self.release_cache
                .lock()
                .unwrap()
                .pop(&(approval.app_id.clone(), sha.to_string()));
            let _ = self.artifacts.delete_release_dir(&approval.app_id, sha).await;
        }
        self.accounts.upsert_account(new_account.clone());

        approval.consumed = true;
        approval.approved_by_username = Some(approver.username.clone());
        approval.approved_at_epoch_s = Some(now_s);
        if let Some(store) = &self.control_store {
            let _ = store
                .save_json_item_with_ttl(
                    &format!("DELETE_APPROVAL#{}", approval.approval_id),
                    "APPROVAL",
                    &approval,
                    approval.expires_at_epoch_s,
                )
                .await;
        }
        self.delete_approvals
            .lock()
            .unwrap()
            .insert(approval.approval_id.clone(), approval.clone());

        health_sidecar::notify_app_lifecycle(
            self,
            &tenant,
            "app.deleted",
            serde_json::json!({
                "reason": "user_deleted",
                "approved_by": approver.username,
                "approval_id": approval.approval_id,
            }),
        )
        .await;

        Ok(serde_json::json!({
            "deleted": true,
            "is_stack": false,
            "app_id": approval.app_id,
            "domains": tenant.domains,
            "approved_by": approver.username,
            "approval_id": approval.approval_id,
            "used_apps": new_account.owned_tenants.len(),
            "paid_app_slots": new_account.paid_app_slots
        }))
    }

    pub async fn cancel_delete_app_approval(
        &self,
        ctx: &solid_hosted_common::AuthContext,
        approval_id: &str,
    ) -> Result<serde_json::Value> {
        if !ctx.user.role.can_deploy_and_edit_apps() {
            anyhow::bail!("forbidden: Developer, Manager, or Owner role required");
        }
        let Some(mut rec) = self.load_delete_app_approval(approval_id).await else {
            anyhow::bail!("delete approval '{approval_id}' not found");
        };
        if rec.org_id != ctx.org.account_id {
            anyhow::bail!("forbidden: delete approval belongs to another organisation");
        }
        if rec.consumed {
            anyhow::bail!("app has already been deleted");
        }
        rec.cancelled = true;
        if let Some(store) = &self.control_store {
            let ttl_epoch_s = rec
                .expires_at_epoch_s
                .max(solid_hosted_common::now_epoch_s().saturating_add(3600));
            let _ = store
                .save_json_item_with_ttl(
                    &format!("DELETE_APPROVAL#{}", rec.approval_id),
                    "APPROVAL",
                    &rec,
                    ttl_epoch_s,
                )
                .await;
        }
        self.delete_approvals
            .lock()
            .unwrap()
            .insert(rec.approval_id.clone(), rec.clone());
        Ok(self.delete_approval_json(&rec))
    }

    /// Executes an incoming tenant HTTP request inside a strictly metered, bounded-queue sandbox.
    pub async fn execute_tenant_http(
        &self,
        host: &str,
        method: &str,
        path_and_query: &str,
    ) -> hyper::Response<Full<Bytes>> {
        self.execute_tenant_http_with_context(
            host,
            method,
            path_and_query,
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &[],
        )
        .await
    }

    pub async fn execute_tenant_http_with_context(
        &self,
        host: &str,
        method: &str,
        path_and_query: &str,
        client_ip: IpAddr,
        body: &[u8],
    ) -> hyper::Response<Full<Bytes>> {
        self.execute_tenant_http_full(host, method, path_and_query, client_ip, None, body)
            .await
    }

    pub async fn execute_tenant_http_full(
        &self,
        host: &str,
        method: &str,
        path_and_query: &str,
        client_ip: IpAddr,
        accept_encoding: Option<&str>,
        body: &[u8],
    ) -> hyper::Response<Full<Bytes>> {
        let mut headers = hyper::HeaderMap::new();
        if let Some(ae) = accept_encoding {
            if let Ok(val) = hyper::header::HeaderValue::from_str(ae) {
                headers.insert(hyper::header::ACCEPT_ENCODING, val);
            }
        }
        self.execute_tenant_http_with_headers(host, method, path_and_query, client_ip, &headers, body)
            .await
    }

    pub async fn execute_tenant_http_with_headers(
        &self,
        host: &str,
        method: &str,
        path_and_query: &str,
        client_ip: IpAddr,
        incoming_headers: &hyper::HeaderMap,
        body: &[u8],
    ) -> hyper::Response<Full<Bytes>> {
        if self.is_draining() {
            return json_resp(
                503,
                &serde_json::json!({"error": "worker node draining for Spot reclamation"}).to_string(),
            );
        }

        let mut rec_opt = self.registry.resolve_domain(host);
        if rec_opt.is_none() && self.control_store.is_some() && self.allow_domain_miss_sync() {
            self.sync_tenants_from_control_plane().await;
            rec_opt = self.registry.resolve_domain(host);
        }
        let Some(rec) = rec_opt else {
            return json_resp(
                404,
                &serde_json::json!({"error": format!("no solid-hosted app registered for host '{host}'")})
                    .to_string(),
            );
        };

        self.execute_tenant_record(
            rec,
            host,
            method,
            path_and_query,
            client_ip,
            incoming_headers,
            body,
            0,
            InvocationOrigin::External,
        )
        .await
    }

    /// Executes an internal stack virtual network call targeting `tenant_id` directly
    /// (allowing internal-only stack services with no public domain to be invoked over `solid-vnet`).
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_tenant_by_id(
        &self,
        tenant_id: &str,
        host: &str,
        method: &str,
        path_and_query: &str,
        client_ip: IpAddr,
        incoming_headers: &hyper::HeaderMap,
        body: &[u8],
        vnet_hops: u8,
    ) -> hyper::Response<Full<Bytes>> {
        if self.is_draining() {
            return json_resp(
                503,
                &serde_json::json!({"error": "worker node draining for Spot reclamation"}).to_string(),
            );
        }
        let mut rec_opt = self.registry.get_tenant(tenant_id);
        if rec_opt.is_none() && self.control_store.is_some() {
            self.sync_tenants_from_control_plane().await;
            rec_opt = self.registry.get_tenant(tenant_id);
        }
        let Some(rec) = rec_opt else {
            return json_resp(
                404,
                &serde_json::json!({"error": format!("tenant '{tenant_id}' not found")}).to_string(),
            );
        };
        self.execute_tenant_record(
            rec,
            host,
            method,
            path_and_query,
            client_ip,
            incoming_headers,
            body,
            vnet_hops,
            InvocationOrigin::InternalVnet,
        )
        .await
    }

    fn classify_metering_402_kind(
        &self,
        rec: &TenantRecord,
        msg: &str,
        now_s: u64,
    ) -> error_page::PublicUnavailableKind {
        use error_page::{PublicUnavailableKind, UsageLimitSubtype};
        let lower = msg.to_ascii_lowercase();
        if lower.contains("storage") {
            return PublicUnavailableKind::UsageLimitReached(UsageLimitSubtype::StorageLimit);
        }
        if lower.contains("hardstop") || lower.contains("payg") || lower.contains("no longer active") {
            return PublicUnavailableKind::NoActivePlan;
        }
        let retry_after_secs = rec
            .owner_account_id
            .as_deref()
            .and_then(|oid| self.accounts.get_account(oid))
            .and_then(|org| org.slot_for_tenant(&rec.tenant_id).cloned())
            .and_then(|slot| slot.next_period_reset_epoch_s(now_s))
            .map(|r| r.saturating_sub(now_s));
        PublicUnavailableKind::UsageLimitReached(UsageLimitSubtype::MonthlyAllowance {
            retry_after_secs,
        })
    }

    fn maybe_default_domain_redirect(
        rec: &TenantRecord,
        host: &str,
        path_and_query: &str,
    ) -> Option<hyper::Response<Full<Bytes>>> {
        let clean_host = solid_hosted_common::normalize_domain_key(host);
        if clean_host.is_empty() || solid_hosted_common::is_custom_domain_hostname(&clean_host) {
            return None;
        }
        let target = rec.active_default_domain_redirect_target()?;
        let safe_pq = if path_and_query.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", path_and_query.trim_start_matches('/'))
        };
        let location = format!("https://{target}{safe_pq}");
        let mut builder = hyper::Response::builder()
            .status(308)
            .header("location", location)
            .header("cache-control", "public, max-age=300");
        if rec.expose_solid_hosted_header {
            builder = builder.header("x-solid-hosted", "ecs-fargate");
        }
        Some(builder.body(Full::new(Bytes::new())).unwrap())
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_tenant_record(
        &self,
        rec: TenantRecord,
        host: &str,
        method: &str,
        path_and_query: &str,
        client_ip: IpAddr,
        incoming_headers: &hyper::HeaderMap,
        body: &[u8],
        vnet_hops: u8,
        origin: InvocationOrigin,
    ) -> hyper::Response<Full<Bytes>> {
        Box::pin(self.execute_tenant_record_inner(
            rec,
            host,
            method,
            path_and_query,
            client_ip,
            incoming_headers,
            body,
            vnet_hops,
            origin,
        ))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_tenant_record_inner(
        &self,
        rec: TenantRecord,
        host: &str,
        method: &str,
        path_and_query: &str,
        client_ip: IpAddr,
        incoming_headers: &hyper::HeaderMap,
        body: &[u8],
        vnet_hops: u8,
        origin: InvocationOrigin,
    ) -> hyper::Response<Full<Bytes>> {
        // SOLID-003: Defense-in-depth — NEVER allow External or Vnet requests to hit `/_solid/*`!
        if origin != InvocationOrigin::InternalWs && is_reserved_internal_path(path_and_query) {
            return json_resp(404, r#"{"error":"not found"}"#);
        }

        // When direct default-subdomain routing (`*.grexie.dev` / `*.solid.grexie.com`) is
        // disabled for an app, redirect external/WS traffic straight to the configured active
        // custom domain without executing Wasm or consuming fuel.
        if matches!(
            origin,
            InvocationOrigin::External | InvocationOrigin::InternalWs
        ) {
            if let Some(resp) = Self::maybe_default_domain_redirect(&rec, host, path_and_query) {
                return resp;
            }
        }

        // Check app availability BEFORE calling `load_cached_release` or instantiating Wasm
        // (zero Wasm invocation, zero fuel consumed; returns neutral public HTTP 503!).
        let now_s = now_epoch_s();
        let accept_hdr = incoming_headers.get("accept").and_then(|v| v.to_str().ok());
        if let AppAvailability::Unavailable {
            public_kind,
            diagnostic,
        } = self.evaluate_app_availability(&rec, Some(host), now_s)
        {
            health_sidecar::spawn_notify_app_funds_exhausted(
                self,
                &rec,
                "app_unavailable_billing",
                diagnostic.message,
                now_s,
            );
            let validated_host = error_page::resolve_validated_tenant_host(&rec.domains, host);
            return error_page::build_unavailable_response_at(
                public_kind,
                &validated_host,
                method,
                accept_hdr,
                now_s,
                None,
            );
        }

        let rt = self.get_or_init_tenant_runtime(&rec);

        // Per-tenant bounded queue check — returns 429 cleanly without starving sibling tenants!
        let Ok(_queue_permit) = rt.queue_sem.clone().try_acquire_owned() else {
            self.registry
                .record_request_usage(&rec.tenant_id, 0, 0.0, 0.0, true);
            return json_resp(
                429,
                &serde_json::json!({"error": "tenant bounded queue full (429 Too Many Requests)"})
                    .to_string(),
            );
        };

        self.in_flight.fetch_add(1, Ordering::AcqRel);
        struct InFlightGuard(Arc<AtomicU64>);
        impl Drop for InFlightGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let _inflight = InFlightGuard(self.in_flight.clone());

        let _exec_permit = match rt.exec_sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                return json_resp(503, r#"{"error":"tenant executor closed"}"#);
            }
        };

        let release = match self.load_cached_release(&rec).await {
            Ok(r) => r,
            Err(e) => {
                return json_resp(502, &serde_json::json!({"error": e.to_string()}).to_string());
            }
        };

        // If the deployed `.solid` bundle enables `[playground]` and the tenant is allowlisted,
        // handle `/api/playground/*` inside the zero-trust metered sandbox.
        if let Some(pg) = &release.playground {
            if playground::is_playground_allowed_for_tenant(&rec.tenant_id) {
                let clean_path = path_and_query.split('?').next().unwrap_or(path_and_query);
                if clean_path == "/api/playground/limits" && method.eq_ignore_ascii_case("GET") {
                    return pg.limits_response();
                }
                if clean_path == "/api/playground/run" && method.eq_ignore_ascii_case("POST") {
                    self.registry
                        .record_request_usage(&rec.tenant_id, 100_000, 0.0, 0.0, false);
                    return pg.handle_run(client_ip, body).await;
                }
                if clean_path == "/api/playground/compile" && method.eq_ignore_ascii_case("POST") {
                    self.registry
                        .record_request_usage(&rec.tenant_id, 250_000, 0.0, 0.0, false);
                    return pg.handle_compile(client_ip, body).await;
                }
            }
        }

        let quotas = self.effective_quotas_for_tenant(&rec);
        let ceiling = CapabilityCeiling {
            allow_host_fs: false,
            allow_raw_net: false,
            allowed_net_rules: None,
            max_fuel: Some(quotas.max_fuel_per_request),
            max_memory_bytes: Some(quotas.max_memory_bytes),
            max_timeout: Some(Duration::from_millis(quotas.max_timeout_ms)),
            zero_ambient_authority: false,
        };

        // SOLID-014: Explicitly disable `solid:supervisor/control` in multi-tenant workers!
        // SOLID-010: Disable `solid:ui/surface` and cap DOM widgets!
        let sup = Supervisor::new_with_ceiling(self.engine.clone(), ceiling)
            .with_supervisor_control(false);
        sup.add_extension(Arc::new(solid_crypto::CryptoExtension::default()));
        sup.add_extension(Arc::new(DbExtension::new(rt.db.clone())));
        sup.add_extension(Arc::new(build_sandboxed_ui_extension()));

        // Mandatory zero-trust networking: NEVER InheritRaw!
        // Stack services get `StackVnetTunnel` (routing vnet hostnames through central `solid-vnet`
        // or embedded dispatcher) with optional fallback to `BastionEgressTunnel`.
        let egress_fallback: Option<Arc<dyn solid_core::NetworkTunnel>> = if rec.allow_egress_tunnel
        {
            self.config.bastion_egress_url.as_ref().map(|url| {
                let mut tunnel = BastionEgressTunnel::new(
                    rec.tenant_id.clone(),
                    url.clone(),
                    self.config.bastion_egress_secret.clone(),
                    self.registry.clone(),
                )
                .with_accounts(self.accounts.clone());
                if let Some(store) = &self.control_store {
                    tunnel = tunnel.with_overage_debitor(Arc::new(store.clone()));
                }
                Arc::new(tunnel) as Arc<dyn solid_core::NetworkTunnel>
            })
        } else {
            None
        };

        let inner_tunnel: Option<Arc<dyn solid_core::NetworkTunnel>> = if let (
            Some(stack_id),
            Some(svc_name),
        ) = (&rec.stack_id, &rec.stack_service)
        {
            if let Some(stack) = self.stacks.get_stack(stack_id) {
                let backend = match &self.config.vnet_router_url {
                    Some(url) if !url.trim().is_empty() => StackVnetBackend::CentralService {
                        router_url: url.clone(),
                        shared_secret: self.config.vnet_shared_secret.clone(),
                    },
                    _ => StackVnetBackend::Embedded(Arc::new(DaemonVnetDispatcher(self.clone()))),
                };
                Some(Arc::new(StackVnetTunnel::new(
                    stack,
                    svc_name.clone(),
                    vnet_hops,
                    backend,
                    egress_fallback,
                )) as Arc<dyn solid_core::NetworkTunnel>)
            } else {
                egress_fallback
            }
        } else {
            egress_fallback
        };
        // Always wrap with tenant-scoped `WsControlTunnel` so apps can query & push on their own
        // key-filtered active WebSockets via `http://solid-ws.internal/v1/*` and (when opted in)
        // connect to `ws://health.solid.internal/` / `http://health.solid.internal/*`, while
        // keeping `inner_tunnel` (stack vnet + optional `BastionEgressTunnel`) intact for external services.
        let net_policy = NetPolicy::Tunnel(Arc::new(
            ws::WsControlTunnel::new(rec.tenant_id.clone(), self.ws_hub.clone(), inner_tunnel)
                .with_health_stream(
                    self.clone(),
                    rec.owner_account_id.clone(),
                    rec.enable_health_ws_endpoint,
                ),
        ));

        // Combine embedded read-only bundle mounts + platform S3 stack volumes + BYO S3 `solid-storage` mounts!
        let mut all_mounts = release.mounts.clone();
        let vol_bucket = self.stack_volumes_bucket();
        for svol in &rec.stack_volumes {
            if let Some((s3_client, default_bucket)) = self.artifacts.s3_client_and_bucket() {
                let bucket = vol_bucket.as_deref().unwrap_or(&default_bucket);
                all_mounts.push(solid_storage::build_iam_s3_volume_mount_entry(
                    s3_client,
                    bucket.to_string(),
                    svol.s3_prefix.clone(),
                    svol.mount_path.clone(),
                    svol.readonly,
                ));
            } else {
                all_mounts.push(self.stack_volumes.mount_entry(
                    &svol.s3_prefix,
                    &svol.mount_path,
                    svol.readonly,
                ));
            }
        }
        // SOLID-004: Route BYO S3 requests through zero-IAM `solid-egress` proxy (or IP-pinned
        // HTTPS-443 connector locally), NEVER directly from the IAM-privileged `solid-daemon` VPC!
        let byo_s3_egress = self
            .config
            .bastion_egress_url
            .as_ref()
            .filter(|u| !u.trim().is_empty())
            .map(|url| solid_storage::ByoS3EgressConfig {
                egress_url: url.clone(),
                shared_secret: self.config.bastion_egress_secret.clone(),
                tenant_id: rec.tenant_id.clone(),
            });
        let byo_s3_metering = solid_storage::ByoS3Metering {
            tenant_id: rec.tenant_id.clone(),
            registry: Arc::new(self.registry.clone()),
            accounts: Arc::new(self.accounts.clone()),
            overage_debitor: self.control_store.as_ref().map(|s| {
                Arc::new(s.clone()) as Arc<dyn solid_hosted_common::OverageDebitor>
            }),
        };
        for s3_cfg in &rec.storage_mounts {
            match solid_storage::build_s3_mount_entry_with_egress_and_metering(
                s3_cfg,
                byo_s3_egress.clone(),
                Some(byo_s3_metering.clone()),
            ) {
                Ok(entry) => all_mounts.push(entry),
                Err(e) => tracing::warn!(
                    tenant = %rec.tenant_id,
                    mount = %s3_cfg.mount_path,
                    "failed to mount BYO S3 solid-storage bucket: {e:#}"
                ),
            }
        }
        let fs_policy = if all_mounts.is_empty() {
            FsPolicy::Deny
        } else {
            FsPolicy::MountTable(all_mounts)
        };

        // Merge organisation-level env vars with app-level overrides (both public & write-only secrets).
        let mut merged_env: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        if let Some(org_id) = &rec.owner_account_id {
            if let Some(org) = self.accounts.get_account(org_id) {
                for (k, entry) in &org.env_vars {
                    merged_env.insert(k.clone(), entry.value.clone());
                }
            }
        }
        for (k, entry) in &rec.env_vars {
            merged_env.insert(k.clone(), entry.value.clone());
        }
        let app_csp = merged_env.get("CONTENT_SECURITY_POLICY").cloned();
        let worker_env: Vec<(String, String)> = merged_env.into_iter().collect();

        let db_for_worker = rt.db.clone();
        let spec = WorkerSpec::from_component(release.component.clone())
            .with_env(worker_env)
            .with_fs_policy(fs_policy)
            .with_net_policy(net_policy)
            .with_fuel(quotas.max_fuel_per_request)
            .with_timeout(Duration::from_millis(quotas.max_timeout_ms))
            .with_max_memory_bytes(quotas.max_memory_bytes)
            .with_capture_stdio(true)
            .with_state_init(move |st| st.insert_extension(WorkerDbState::new(db_for_worker.clone())));

        let started = Instant::now();
        if release.exports_http {
            let mut guest_headers = match filter_guest_request_headers(
                incoming_headers,
                &self.config.admin_token,
                &rec.debug_token,
            ) {
                Ok(h) => h,
                Err(_) => {
                    return json_resp(
                        431,
                        r#"{"error":"request header fields exceed platform limit"}"#,
                    );
                }
            };
            // SOLID-011: All client-supplied IP & `x-solid-*` headers were stripped above;
            // now inject a single host-verified `x-solid-client-ip` derived from trusted peer/Cloudflare edge,
            // plus host-originated `x-solid-ws-*` metadata headers on InternalWs lifecycle invocations.
            guest_headers.push(("x-solid-client-ip".to_string(), client_ip.to_string()));
            if origin == InvocationOrigin::InternalWs {
                for hdr in [
                    "x-solid-ws-event",
                    "x-solid-ws-connection-id",
                    "x-solid-ws-path",
                    "x-solid-ws-opcode",
                    "x-solid-ws-key",
                ] {
                    if let Some(val) = incoming_headers.get(hdr).and_then(|v| v.to_str().ok()) {
                        guest_headers.push((hdr.to_string(), val.to_string()));
                    }
                }
            }
            self.invoke_filtered_tenant_http(
                &sup,
                spec,
                &rec,
                host,
                method,
                path_and_query,
                &guest_headers,
                body,
                &rt,
                &quotas,
                app_csp.as_deref(),
                started,
                origin,
            )
            .await
        } else {
            match sup.run_component(spec).await {
                Ok(report) => {
                    let fuel = report.fuel_consumed.unwrap_or(0);
                    let io_bytes = body.len().saturating_add(report.stdout.len());
                    if let Err((status, msg)) = self
                        .record_db_metering(&rec, &rt, fuel, io_bytes, &quotas)
                        .await
                    {
                        if status == 402 {
                            let now_402 = now_epoch_s();
                            health_sidecar::spawn_notify_app_funds_exhausted(
                                self,
                                &rec,
                                "metering_limit_or_funds_exhausted",
                                msg.clone(),
                                now_402,
                            );
                            let kind = self.classify_metering_402_kind(&rec, &msg, now_402);
                            let validated_host =
                                error_page::resolve_validated_tenant_host(&rec.domains, host);
                            return error_page::build_unavailable_response(
                                kind,
                                &validated_host,
                                method,
                                accept_hdr,
                            );
                        }
                        return json_resp(status, &serde_json::json!({"error": msg}).to_string());
                    }
                    rt.debug_hub.emit(
                        0,
                        "worker.run",
                        serde_json::json!({
                            "outcome": format!("{:?}", report.outcome),
                            "fuel_consumed": fuel,
                            "elapsed_ms": report.elapsed.as_secs_f64() * 1000.0
                        }),
                    );
                    let body = serde_json::json!({
                        "outcome": format!("{:?}", report.outcome),
                        "fuel_consumed": report.fuel_consumed,
                        "elapsed_ms": report.elapsed.as_secs_f64() * 1000.0,
                        "stdout": String::from_utf8_lossy(&report.stdout),
                    });
                    let mut resp = json_resp(200, &body.to_string());
                    if rec.expose_solid_hosted_header {
                        resp.headers_mut().insert(
                            hyper::header::HeaderName::from_static("x-solid-hosted"),
                            hyper::header::HeaderValue::from_static("ecs-fargate"),
                        );
                    }
                    resp
                }
                Err(e) => json_resp(500, &serde_json::json!({"error": e.to_string()}).to_string()),
            }
        }
    }

    /// Starts the HTTP server serving tenant domains, `/healthz`, `/readyz`, `/metrics`,
    /// `/v1/admin/*` deploy/tenant control plane, and tenant-scoped `/v1/tenants/:id/debug/*`.
    pub async fn serve(self) -> Result<()> {
        let listener = TcpListener::bind(self.config.bind_addr).await?;
        let actual = listener.local_addr()?;
        let self_mesh_url = ws::discover_ecs_self_mesh_url(actual.port()).await;
        tracing::info!(
            replica_id = %self.replica_id,
            self_mesh_url = ?self_mesh_url,
            "solid-daemon listening on http://{actual}"
        );
        self.sync_ws_mesh_peers(self_mesh_url.as_deref()).await;

        // Periodic usage delta flusher + version-gated DynamoDB control-plane & WS mesh peer sync.
        let daemon_flush = self.clone();
        let mesh_url_bg = self_mesh_url.clone();
        tokio::spawn(async move {
            let period = Duration::from_secs(10);
            let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            loop {
                interval.tick().await;
                if daemon_flush.is_draining() {
                    break;
                }
                let deltas = daemon_flush.registry.drain_usage_deltas();
                if !deltas.is_empty() {
                    if let Err(e) = daemon_flush.ledger_sink.flush(&deltas).await {
                        tracing::warn!("periodic ledger flush failed: {e:#}");
                    }
                }
                daemon_flush.sync_tenants_from_control_plane().await;
                daemon_flush.sync_ws_mesh_peers(mesh_url_bg.as_deref()).await;
            }
        });

        // Background trial & package slot expiry/grace/cleanup sweeper (every 60 seconds).
        let daemon_sweep = self.clone();
        tokio::spawn(async move {
            let period = Duration::from_secs(60);
            let mut interval =
                tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            loop {
                interval.tick().await;
                if daemon_sweep.is_draining() {
                    break;
                }
                let rep = daemon_sweep
                    .sweep_expired_slots_and_trials_at(now_epoch_s())
                    .await;
                if rep.moved_to_grace > 0
                    || rep.expired_slots > 0
                    || rep.purged_trial_apps > 0
                    || rep.removed_inactive_tokens > 0
                    || rep.removed_inactive_oauth_clients > 0
                {
                    tracing::info!(
                        moved_to_grace = rep.moved_to_grace,
                        expired_slots = rep.expired_slots,
                        purged_trial_apps = rep.purged_trial_apps,
                        closed_websockets = rep.closed_websockets,
                        removed_inactive_tokens = rep.removed_inactive_tokens,
                        removed_inactive_oauth_clients = rep.removed_inactive_oauth_clients,
                        "completed trial, package & inactivity expiry sweep"
                    );
                }
            }
        });

        // Background periodic health sidecar monitor (ticks every 15s; honours per-tier cadences:
        // Scale=15s, Pro=60s, Starter/Trial=3600s; free & zero billing impact).
        let daemon_health = self.clone();
        tokio::spawn(async move {
            let period = Duration::from_secs(15);
            let mut interval =
                tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            loop {
                interval.tick().await;
                if daemon_health.is_draining() {
                    break;
                }
                let checked =
                    health_sidecar::run_periodic_health_checks_once(&daemon_health, now_epoch_s())
                        .await;
                if checked > 0 {
                    tracing::debug!(checked, "completed periodic health sidecar sweep");
                }
            }
        });

        // Background automatic Cloudflare for SaaS custom hostname DCV/SSL poller & promoter
        // (first check 5s after startup, then every 30s; cluster-deduplicated via DynamoDB lease;
        // zero API/DB calls when no pending custom hostnames exist).
        let daemon_cf = self.clone();
        tokio::spawn(async move {
            let period = Duration::from_secs(custom_hostname_poll_interval_secs());
            let mut interval = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(5),
                period,
            );
            loop {
                interval.tick().await;
                if daemon_cf.is_draining() {
                    break;
                }
                let polled = daemon_cf
                    .poll_pending_custom_hostnames_once(now_epoch_s())
                    .await;
                if polled > 0 {
                    tracing::debug!(polled, "completed automatic Cloudflare custom hostname poll");
                }
            }
        });

        // Graceful shutdown on SIGTERM (AWS Fargate Spot 2-minute reclamation window) or Ctrl-C.
        let shutdown_fut = async {
            #[cfg(unix)]
            {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .expect("install SIGTERM handler");
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = sigterm.recv() => {},
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
        };
        tokio::pin!(shutdown_fut);

        let max_conns = std::env::var("SOLID_MAX_CONNECTIONS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(2048);
        let conn_sem = Arc::new(Semaphore::new(max_conns));

        loop {
            tokio::select! {
                _ = &mut shutdown_fut => {
                    let _ = self.begin_spot_drain(Duration::from_secs(90)).await;
                    break;
                }
                accept_res = listener.accept() => {
                    let (stream, peer_addr) = match accept_res {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        tracing::warn!(max_conns, "solid-daemon connection cap reached; rejecting connection");
                        drop(stream);
                        continue;
                    };
                    let peer_ip = peer_addr.ip();
                    let d = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let svc = service_fn(move |req| {
                            let d = d.clone();
                            async move {
                                Ok::<_, std::convert::Infallible>(
                                    d.handle_http_with_peer(req, peer_ip).await,
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .keep_alive(true)
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(15))
                            .max_headers(100)
                            .serve_connection(TokioIo::new(stream), svc)
                            .with_upgrades()
                            .await;
                    });
                }
            }
        }
        Ok(())
    }

    pub async fn handle_http(
        &self,
        req: hyper::Request<hyper::body::Incoming>,
    ) -> hyper::Response<Full<Bytes>> {
        self.handle_http_with_peer(req, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
    }

    pub async fn handle_http_with_peer(
        &self,
        req: hyper::Request<hyper::body::Incoming>,
        peer_ip: IpAddr,
    ) -> hyper::Response<Full<Bytes>> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let pq = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        let host = req
            .headers()
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let auth = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        // SOLID-011: Derive client IP strictly from trusted peer / ALB rightmost XFF / verified Cloudflare CIDRs!
        let client_ip = resolve_verified_client_ip(req.headers(), peer_ip);
        let admin_bearer = format!("Bearer {}", self.config.admin_token);
        let is_admin_authed = !self.config.admin_token.is_empty()
            && constant_time_eq(auth.as_bytes(), admin_bearer.as_bytes());
        // SOLID-013 / SOLIDHOSTED-002: Internal/operator endpoints (`/metrics`, `/v1/admin/*`,
        // `/v1/internal/*`, `/_solid/healthz`, `/healthz`, `/readyz`) are strictly restricted to
        // direct (non-edge-proxied) private/loopback/mesh callers and NEVER exposed via Cloudflare/ALB
        // edge forwarding, empty Host headers, or public IP literals!
        let is_proxied_from_edge = is_request_proxied_from_edge(req.headers());
        let is_internal_host = !is_proxied_from_edge
            && is_private_or_loopback_ip(peer_ip)
            && is_internal_health_host(&host);
        let is_debug_host = is_platform_host_for_request(&host, is_proxied_from_edge) || is_internal_host;

        // SOLID-011: Daemon health endpoint moved to `/_solid/healthz` on internal hosts only
        // (counters only returned to authenticated admins), and `/healthz` + `/readyz` are ONLY
        // intercepted for internal/IP/ALB probe hosts so guest `/healthz` routes are never shadowed!
        if path == "/_solid/healthz" && is_internal_host {
            if is_admin_authed {
                return json_resp(
                    200,
                    &serde_json::json!({
                        "status": "ok",
                        "service": "solid-daemon",
                        "draining": self.is_draining(),
                        "in_flight": self.in_flight_count(),
                        "csolid_hits": self.csolid_cache_hit_count(),
                        "jit_compilations": self.jit_compilation_count()
                    })
                    .to_string(),
                );
            }
            return json_resp(
                200,
                &serde_json::json!({
                    "status": "ok",
                    "draining": self.is_draining()
                })
                .to_string(),
            );
        }

        if is_internal_host {
            if path == "/healthz" {
                return json_resp(
                    200,
                    &serde_json::json!({
                        "status": "ok",
                        "draining": self.is_draining()
                    })
                    .to_string(),
                );
            }
            if path == "/readyz" {
                if self.is_draining() {
                    return json_resp(503, r#"{"ready":false,"reason":"draining"}"#);
                }
                return json_resp(200, r#"{"ready":true}"#);
            }
        } else if (path == "/readyz" || path == "/healthz") && is_internal_health_host(&host) {
            let hdr_vals = |name: &str| -> String {
                req.headers()
                    .get_all(name)
                    .iter()
                    .map(|v| v.to_str().unwrap_or("<non-utf8>"))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            tracing::warn!(
                peer_ip = %peer_ip,
                host = %host,
                is_proxied_from_edge = is_proxied_from_edge,
                x_forwarded_proto = %hdr_vals("x-forwarded-proto"),
                x_forwarded_for = %hdr_vals("x-forwarded-for"),
                x_real_ip = %hdr_vals("x-real-ip"),
                forwarded = %hdr_vals("forwarded"),
                cf_ray = %hdr_vals("cf-ray"),
                x_envoy_internal = %hdr_vals("x-envoy-internal"),
                "internal health probe rejected as non-internal"
            );
        }

        // SOLID-013: Control-plane & internal endpoints are strictly isolated to internal/mesh/loopback
        // hosts (NEVER exposed on public `solid.grexie.com` or tenant custom domains) with constant-time auth!
        if is_internal_host && path == "/metrics" {
            if !is_admin_authed {
                return json_resp(401, r#"{"error":"unauthorized"}"#);
            }
            let tenants = self.registry.list_tenants();
            let total_db_bytes: u64 = tenants.iter().map(|t| t.db_storage_bytes).sum();
            let prom = format!(
                "solid_hosted_in_flight {}\nsolid_hosted_csolid_cache_hits_total {}\nsolid_hosted_jit_compilations_total {}\nsolid_hosted_tenants_total {}\nsolid_hosted_stacks_total {}\nsolid_hosted_db_storage_bytes {}\n",
                self.in_flight_count(),
                self.csolid_cache_hit_count(),
                self.jit_compilation_count(),
                tenants.len(),
                self.stacks.list_all().len(),
                total_db_bytes
            );
            return hyper::Response::builder()
                .status(200)
                .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
                .body(Full::new(Bytes::from(prom)))
                .unwrap();
        }

        // Cross-replica WebSocket mesh internal RPC endpoints (`/v1/internal/ws/*`)
        if path.starts_with("/v1/internal/ws/") {
            if !is_internal_host {
                return json_resp(404, r#"{"error":"not found"}"#);
            }
            let mesh_auth = req
                .headers()
                .get(ws::WS_MESH_AUTH_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if self.config.vnet_shared_secret.is_empty()
                || !constant_time_eq(
                    mesh_auth.as_bytes(),
                    self.config.vnet_shared_secret.as_bytes(),
                )
            {
                return json_resp(401, r#"{"error":"unauthorized internal ws mesh call"}"#);
            }
            let Ok(body_bytes) = api::collect_body_bounded(req.into_body(), 1024 * 1024).await
            else {
                return json_resp(413, r#"{"error":"internal ws payload too large"}"#);
            };
            if path == "/v1/internal/ws/health-event" && method == hyper::Method::POST {
                let query = pq.split_once('?').map(|(_, q)| q).unwrap_or("");
                let mut org_id = String::new();
                for pair in query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "org_id" {
                            org_id = v.to_string();
                        }
                    }
                }
                if org_id.is_empty() {
                    return json_resp(400, r#"{"error":"missing org_id"}"#);
                }
                let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&body_bytes) else {
                    return json_resp(400, r#"{"error":"invalid health event JSON"}"#);
                };
                health_sidecar::deliver_health_event_locally(self, &org_id, &payload);
                return json_resp(200, r#"{"delivered":true}"#);
            }
            let (st, resp_bytes) = self
                .ws_hub
                .handle_internal_ws_mesh_http(method.as_str(), &pq, body_bytes)
                .await;
            return hyper::Response::builder()
                .status(st)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(resp_bytes)))
                .unwrap();
        }

        // Internal stack virtual network execution endpoint called by the central `solid-vnet`
        // service: `<METHOD> /v1/internal/stack-exec<path_and_query>` with `X-Solid-Vnet-Target-Tenant`
        // (or legacy `/v1/internal/stack-exec/<tenant_id><optional_subpath>`). (SOLID-020)
        if path == "/v1/internal/stack-exec" || path.starts_with("/v1/internal/stack-exec/") {
            if !is_internal_host {
                return json_resp(404, r#"{"error":"not found"}"#);
            }
            let vnet_auth = req
                .headers()
                .get(VNET_AUTH_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if self.config.vnet_shared_secret.is_empty()
                || !constant_time_eq(
                    vnet_auth.as_bytes(),
                    self.config.vnet_shared_secret.as_bytes(),
                )
            {
                return json_resp(401, r#"{"error":"unauthorized internal vnet execution"}"#);
            }
            let header_tid = req
                .headers()
                .get(VNET_TARGET_TENANT_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let (tid, sub_path) = if let Some(tid) = header_tid {
                let sp = path.strip_prefix("/v1/internal/stack-exec").unwrap_or("/");
                (tid, if sp.is_empty() { "/" } else { sp }.to_string())
            } else if let Some(rest) = path.strip_prefix("/v1/internal/stack-exec/") {
                match rest.find('/') {
                    Some(idx) => (rest[..idx].to_string(), rest[idx..].to_string()),
                    None => (rest.to_string(), "/".to_string()),
                }
            } else {
                return json_resp(400, r#"{"error":"missing vnet target tenant"}"#);
            };
            if tid.is_empty() || tid.contains('/') || tid.contains("..") {
                return json_resp(400, r#"{"error":"invalid vnet target tenant"}"#);
            }
            let raw_forward_pq = match req.uri().query() {
                Some(q) if !q.is_empty() => format!("{sub_path}?{q}"),
                _ => sub_path,
            };
            let forward_pq = match validate_vnet_path_and_query(&raw_forward_pq) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(400, &serde_json::json!({"error": e.to_string()}).to_string());
                }
            };
            let hops = req
                .headers()
                .get(VNET_HOPS_HEADER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(1);
            let target_host = req
                .headers()
                .get(solid_vnet::VNET_TARGET_HOST_HEADER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or(&tid)
                .to_string();
            let incoming_headers = req.headers().clone();
            let Ok(req_body) =
                api::collect_body_bounded(req.into_body(), MAX_TENANT_REQUEST_BODY_BYTES).await
            else {
                return json_resp(413, r#"{"error":"vnet request payload too large"}"#);
            };
            return self
                .execute_tenant_by_id(
                    &tid,
                    &target_host,
                    method.as_str(),
                    &forward_pq,
                    client_ip,
                    &incoming_headers,
                    &req_body,
                    hops,
                )
                .await;
        }

        // Control plane: POST /v1/admin/tenants (register/update paid tenant; internal host only)
        if is_internal_host && path == "/v1/admin/tenants" && method == hyper::Method::POST {
            if !is_admin_authed {
                return json_resp(401, r#"{"error":"unauthorized"}"#);
            }
            let Ok(body) = api::collect_body_bounded(req.into_body(), 256 * 1024).await else {
                return json_resp(413, r#"{"error":"request payload too large"}"#);
            };
            let Ok(rec) = serde_json::from_slice::<TenantRecord>(&body) else {
                return json_resp(400, r#"{"error":"invalid TenantRecord JSON"}"#);
            };
            // SOLID-001: Fail closed on cross-tenant domain collision!
            for dom in &rec.domains {
                if let Err(e) = self
                    .claim_domain_globally(
                        dom,
                        &rec.tenant_id,
                        rec.owner_account_id.as_deref(),
                        true,
                    )
                    .await
                {
                    return json_resp(
                        409,
                        &serde_json::json!({"error": e.to_string()}).to_string(),
                    );
                }
            }
            if let Err(e) = self.registry.try_upsert_tenant(rec.clone()) {
                return json_resp(409, &serde_json::json!({"error": e.to_string()}).to_string());
            }
            if let Some(store) = &self.control_store {
                let _ = store.save_tenant(&rec).await;
            }
            return json_resp(200, &serde_json::to_string(&rec).unwrap());
        }

        // Control plane: POST /v1/admin/custom-hostnames/sync (Cloudflare DCV & SSL poller/webhook activation; internal host only)
        if is_internal_host
            && path == "/v1/admin/custom-hostnames/sync"
            && method == hyper::Method::POST
        {
            if !is_admin_authed {
                return json_resp(401, r#"{"error":"unauthorized"}"#);
            }
            let Ok(body) = api::collect_body_bounded(req.into_body(), 64 * 1024).await else {
                return json_resp(413, r#"{"error":"request payload too large"}"#);
            };
            #[derive(serde::Deserialize)]
            struct SyncDcvReq {
                hostname: String,
                status: String,
                ssl_status: String,
            }
            let Ok(parsed) = serde_json::from_slice::<SyncDcvReq>(&body) else {
                return json_resp(400, r#"{"error":"invalid DCV sync JSON"}"#);
            };
            return match self
                .sync_custom_hostname_dcv_status(&parsed.hostname, &parsed.status, &parsed.ssl_status)
                .await
            {
                Ok(Some(ch)) => json_resp(200, &serde_json::to_string(&ch).unwrap()),
                Ok(None) => json_resp(404, r#"{"error":"custom hostname not found"}"#),
                Err(e) => json_resp(409, &serde_json::json!({"error": e.to_string()}).to_string()),
            };
        }

        // Control plane: POST /v1/admin/tenants/<id>/deploy & custom-hostnames (internal host only)
        if is_internal_host {
            if let Some(rest) = path.strip_prefix("/v1/admin/tenants/") {
                if let Some(tid) = rest.strip_suffix("/deploy") {
                    if method == hyper::Method::POST {
                        if !is_admin_authed {
                            return json_resp(401, r#"{"error":"unauthorized"}"#);
                        }
                        let Ok(body) =
                            api::collect_body_bounded(req.into_body(), 32 * 1024 * 1024).await
                        else {
                            return json_resp(413, r#"{"error":"deploy artifact too large"}"#);
                        };
                        return match self.deploy_release(tid, body).await {
                            Ok(sha) => json_resp(
                                200,
                                &serde_json::json!({
                                    "tenant_id": tid,
                                    "sha256": sha,
                                    "precompiled_csolid": true
                                })
                                .to_string(),
                            ),
                            Err(e) => json_resp(
                                400,
                                &serde_json::json!({"error": e.to_string()}).to_string(),
                            ),
                        };
                    }
                }
                if let Some(tid) = rest.strip_suffix("/custom-hostnames") {
                    if !is_admin_authed {
                        return json_resp(401, r#"{"error":"unauthorized"}"#);
                    }
                    if method == hyper::Method::GET {
                        let list = self.cloudflare_saas.list_for_tenant(tid);
                        return json_resp(
                            200,
                            &serde_json::json!({
                                "tenant_id": tid,
                                "custom_hostnames": list,
                                "estimated_monthly_cost_cents": self.cloudflare_saas.estimated_monthly_cost_cents()
                            })
                            .to_string(),
                        );
                    }
                    if method == hyper::Method::POST {
                        let Ok(rec) = self.registry.authorize_paid_execution(tid) else {
                            return json_resp(
                                402,
                                r#"{"error":"payment required before adding custom hostname"}"#,
                            );
                        };
                        let Ok(body) =
                            api::collect_body_bounded(req.into_body(), 64 * 1024).await
                        else {
                            return json_resp(413, r#"{"error":"request payload too large"}"#);
                        };
                        #[derive(serde::Deserialize)]
                        struct AddHostReq {
                            hostname: String,
                            #[serde(default = "default_dcv")]
                            validation_method: DcvValidationMethod,
                        }
                        fn default_dcv() -> DcvValidationMethod {
                            DcvValidationMethod::DelegatedDcv
                        }
                        let Ok(parsed) = serde_json::from_slice::<AddHostReq>(&body) else {
                            return json_resp(400, r#"{"error":"invalid custom hostname JSON"}"#);
                        };
                        let org_id = rec
                            .owner_account_id
                            .clone()
                            .unwrap_or_else(|| "admin".to_string());
                        return match self
                            .register_pending_custom_domain(
                                rec,
                                &org_id,
                                &parsed.hostname,
                                parsed.validation_method,
                            )
                            .await
                        {
                            Ok(ch) => json_resp(201, &serde_json::to_string(&ch).unwrap()),
                            Err((code, msg)) => {
                                json_resp(code, &serde_json::json!({"error": msg}).to_string())
                            }
                        };
                    }
                }
            }
        }

        // Tenant-scoped remote `solid-debug` & metric telemetry:
        // GET /v1/tenants/<id>/debug/{metrics,events,workers} (platform/internal hosts only; constant-time auth)
        if is_debug_host {
            if let Some(rest) = path.strip_prefix("/v1/tenants/") {
                if let Some((tid, sub)) = rest.split_once("/debug/") {
                    let Some(rec) = self.registry.get_tenant(tid) else {
                        return json_resp(404, r#"{"error":"tenant not found"}"#);
                    };
                    let expected = format!("Bearer {}", rec.debug_token);
                    if rec.debug_token.is_empty()
                        || !constant_time_eq(auth.as_bytes(), expected.as_bytes())
                    {
                        return json_resp(401, r#"{"error":"unauthorized tenant debug token"}"#);
                    }
                    let rt = self.get_or_init_tenant_runtime(&rec);
                    return match sub {
                        "metrics" => json_resp(
                            200,
                            &serde_json::to_string(&rt.debug_hub.metrics()).unwrap(),
                        ),
                        "workers" => json_resp(
                            200,
                            &serde_json::to_string(&rt.debug_hub.list_workers()).unwrap(),
                        ),
                        "events" => json_resp(
                            200,
                            &serde_json::to_string(&rt.debug_hub.recent_events(0, 100)).unwrap(),
                        ),
                        _ => json_resp(404, r#"{"error":"unknown debug endpoint"}"#),
                    };
                }
            }
        }

        // SOLID-003: Reject ANY external HTTP or WebSocket request targeting reserved `/_solid/*` paths!
        if is_reserved_internal_path(&pq) {
            return json_resp(404, r#"{"error":"not found"}"#);
        }

        // Lambda-model WebSocket upgrade (`$connect`, `$message`, `$disconnect`):
        // Host holds the idle TCP socket; Wasm runs ONLY on discrete events!
        if ws::is_websocket_upgrade(req.headers()) {
            if let Some(rec) = self.registry.resolve_domain(&host) {
                if let Some(resp) = Self::maybe_default_domain_redirect(&rec, &host, &pq) {
                    return resp;
                }
            }
            return ws::handle_websocket_upgrade(self.clone(), req, host, pq, client_ip).await;
        }

        // MCP OAuth 2.1 + PKCE (`/.well-known/oauth-*`, `/oauth/*`) backed by Passkeys.
        // Scoped strictly to the Solid platform host (`solid.grexie.com`) so tenant apps
        // and custom domains (e.g. `pinot.grexie.com`) own their own `/.well-known/*` and `/oauth/*`.
        if is_platform_host_for_request(&host, is_proxied_from_edge)
            && (path.starts_with("/.well-known/oauth-")
                || path == "/.well-known/openid-configuration"
                || path.starts_with("/oauth/"))
        {
            let headers = req.headers().clone();
            let query = req.uri().query().unwrap_or("").to_string();
            let Ok(body) = api::collect_body_bounded(req.into_body(), 64 * 1024).await else {
                return json_resp(413, r#"{"error":"request too large"}"#);
            };
            if let Some(resp) = oauth::maybe_handle_oauth_route_with_ip(
                self, &method, &path, &query, &headers, body, client_ip,
            )
            .await
            {
                return resp;
            }
            return json_resp(404, r#"{"error":"unknown oauth endpoint"}"#);
        }

        // Commercial Passkey Auth, Multi-User Org RBAC, Env Vars, BYO S3 `solid-storage`,
        // Stripe Billing, Passkey-gated App Deletion Approvals, and Streamable HTTP MCP Server
        // (`/mcp`, `/api/auth/*`, `/api/org/*`, `/api/apps/*`, `/api/delete-approvals/*`,
        // `/api/stacks/*`, `/api/billing/*`).
        // Scoped strictly to the Solid platform host (`solid.grexie.com`) so tenant apps and
        // custom domains can host their own `/mcp`, `/api/*`, and webhook routes untouched.
        if is_platform_host_for_request(&host, is_proxied_from_edge) && is_platform_api_path(&path) {
            let headers = req.headers().clone();
            let max_bytes = if path.ends_with("/deploy")
                || path.ends_with("/health-sidecar")
                || path.contains("/deploy-upload/")
                || path.contains("/health-sidecar/upload/")
                || path.contains("/upload/")
                || path == "/mcp"
            {
                32 * 1024 * 1024
            } else {
                256 * 1024
            };
            let Ok(body) = api::collect_body_bounded(req.into_body(), max_bytes).await else {
                return json_resp(413, r#"{"error":"request payload too large"}"#);
            };
            if let Some(resp) = api::maybe_handle_platform_route_with_ip(
                self, &method, &path, &headers, body, client_ip,
            )
            .await
            {
                return resp;
            }
            return json_resp(404, r#"{"error":"unknown platform endpoint"}"#);
        }

        // Multi-tenant domain execution path: public port-80 HTTP requests on public domains
        // (indicated by `X-Forwarded-Proto: http` from the edge/ALB, unless already TLS-terminated
        // at Cloudflare as indicated by `CF-Visitor: {"scheme":"https"}`) route strictly to TLS (HTTPS 443).
        let incoming_headers = req.headers().clone();
        let cf_visitor_https = incoming_headers
            .get("cf-visitor")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.contains("\"https\""))
            .unwrap_or(false);
        let is_plain_http_edge = !cf_visitor_https
            && incoming_headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .map(|p| p.trim().eq_ignore_ascii_case("http"))
                .unwrap_or(false);
        if is_plain_http_edge
            && !host.is_empty()
            && !is_platform_host_for_request(&host, is_proxied_from_edge)
        {
            let clean_host = host.split(':').next().unwrap_or(&host).trim();
            // SOLIDHOSTED-005: Only issue a 308 HTTPS redirect for registered tenant domains;
            // unregistered Host headers fall through to 404 (prevents open redirect).
            if let Some(rec) = (!clean_host.is_empty())
                .then(|| self.registry.resolve_domain(clean_host))
                .flatten()
            {
                if let Some(resp) = Self::maybe_default_domain_redirect(&rec, clean_host, &pq) {
                    return resp;
                }
                let location = format!("https://{clean_host}{pq}");
                return hyper::Response::builder()
                    .status(308)
                    .header("location", location)
                    .header("strict-transport-security", "max-age=31536000; includeSubDomains")
                    .header("cache-control", "no-store")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
        }

        // Clone incoming headers so the central exclusion policy filters platform/hop-by-hop/routing headers.
        // SOLID-010 & SOLID-020: Preserve request bodies for POST, PUT, PATCH, and DELETE with a strict
        // streaming cap (returning 413 Payload Too Large rather than unboundedly collecting into RAM).
        let req_body = if matches!(
            method,
            hyper::Method::POST
                | hyper::Method::PUT
                | hyper::Method::PATCH
                | hyper::Method::DELETE
        ) {
            match api::collect_body_bounded(req.into_body(), MAX_TENANT_REQUEST_BODY_BYTES).await {
                Ok(b) => b,
                Err(_) => {
                    return json_resp(413, r#"{"error":"request payload too large"}"#);
                }
            }
        } else {
            Bytes::new()
        };
        self.execute_tenant_http_with_headers(
            &host,
            method.as_str(),
            &pq,
            client_ip,
            &incoming_headers,
            &req_body,
        )
        .await
    }
}

struct StagedOverlayVnetDispatcher {
    daemon: SolidDaemon,
    overlay: Arc<health_sidecar::StagedStackOverlay>,
}

#[async_trait::async_trait]
impl LocalVnetDispatcher for StagedOverlayVnetDispatcher {
    async fn dispatch_to_tenant(
        &self,
        tenant_id: &str,
        method: &str,
        path_and_query: &str,
        headers: &[(String, String)],
        body: &[u8],
        hops: u8,
    ) -> Result<solid_core::TunnelHttpResponse> {
        if let Some((cand_rec, cand_rel)) = self.overlay.candidates.get(tenant_id) {
            return self
                .daemon
                .invoke_app_for_health_probe_with_hops(
                    cand_rec,
                    cand_rel,
                    method,
                    path_and_query,
                    headers,
                    body,
                    Some(self.overlay.as_ref()),
                    hops,
                )
                .await;
        }
        DaemonVnetDispatcher(self.daemon.clone())
            .dispatch_to_tenant(tenant_id, method, path_and_query, headers, body, hops)
            .await
    }
}

struct DaemonVnetDispatcher(SolidDaemon);

#[async_trait::async_trait]
impl LocalVnetDispatcher for DaemonVnetDispatcher {
    async fn dispatch_to_tenant(
        &self,
        tenant_id: &str,
        method: &str,
        path_and_query: &str,
        headers: &[(String, String)],
        body: &[u8],
        hops: u8,
    ) -> Result<solid_core::TunnelHttpResponse> {
        let mut hmap = hyper::HeaderMap::new();
        for (k, v) in headers {
            if let (Ok(hn), Ok(hv)) = (
                hyper::header::HeaderName::from_bytes(k.as_bytes()),
                hyper::header::HeaderValue::from_str(v),
            ) {
                hmap.append(hn, hv);
            }
        }
        let resp = self
            .0
            .execute_tenant_by_id(
                tenant_id,
                tenant_id,
                method,
                path_and_query,
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                &hmap,
                body,
                hops,
            )
            .await;
        let status = resp.status().as_u16();
        let resp_headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|val| (k.as_str().to_ascii_lowercase(), val.to_string()))
            })
            .collect();
        let resp_body = resp.into_body().collect().await?.to_bytes();
        Ok(solid_core::TunnelHttpResponse {
            status,
            headers: resp_headers,
            body: resp_body,
        })
    }
}

pub(crate) fn is_cwasm_filename(path: &str) -> bool {
    path.split('/').any(|seg| {
        let lower = seg.to_ascii_lowercase();
        lower.ends_with(".cwasm") || lower.ends_with(".csolid")
    })
}

pub(crate) fn extract_release_parts(
    raw: &[u8],
    _quotas: &TierQuotas,
) -> Result<(
    Vec<u8>,
    Vec<PackedMount>,
    Option<(PackedBundle, solid_pkg::PlaygroundSection)>,
)> {
    if is_solid_bundle(raw) {
        let bundle: PackedBundle = load_solid_bundle_bytes(raw)?
            .ok_or_else(|| anyhow::anyhow!("corrupt .solid bundle"))?;
        bundle.verify(None)?;
        let entry = bundle.entry_artifact()?;
        let mounts = bundle.mounts.clone();
        let pg = bundle
            .manifest
            .playground
            .clone()
            .filter(|p| p.enabled)
            .map(|p| (bundle, p));
        Ok((entry.component_bytes, mounts, pg))
    } else if SolidArtifact::is_solid_envelope(raw) {
        let art = SolidArtifact::from_bytes(raw)?;
        Ok((art.component_bytes, Vec::new(), None))
    } else {
        bail!("uploaded artifact is neither a .solid envelope nor a .solid bundle")
    }
}

fn extract_entry_and_mounts(
    raw: &[u8],
    _quotas: &TierQuotas,
) -> Result<(
    Vec<u8>,
    Vec<solid_core::MountEntry>,
    Option<(PackedBundle, solid_pkg::PlaygroundSection)>,
)> {
    if is_solid_bundle(raw) {
        let bundle: PackedBundle = load_solid_bundle_bytes(raw)?
            .ok_or_else(|| anyhow::anyhow!("corrupt .solid bundle"))?;
        bundle.verify(None)?;
        let entry = bundle.entry_artifact()?;
        let mounts = bundle.build_mount_entries();
        let pg = bundle
            .manifest
            .playground
            .clone()
            .filter(|p| p.enabled)
            .map(|p| (bundle, p));
        Ok((entry.component_bytes, mounts, pg))
    } else if SolidArtifact::is_solid_envelope(raw) {
        let art = SolidArtifact::from_bytes(raw)?;
        Ok((art.component_bytes, Vec::new(), None))
    } else {
        bail!("uploaded artifact is neither a .solid envelope nor a .solid bundle")
    }
}

impl SolidDaemon {
    pub(crate) async fn build_playground_offloaded(
        &self,
        tenant_id: &str,
        pg_input: Option<(PackedBundle, solid_pkg::PlaygroundSection)>,
        quotas: &TierQuotas,
    ) -> Result<Option<Arc<playground::PlaygroundHost>>> {
        let Some((bundle, pg_cfg)) = pg_input else {
            return Ok(None);
        };
        if !pg_cfg.enabled || !playground::is_playground_allowed_for_tenant(tenant_id) {
            return Ok(None);
        }
        let _permit = self
            .compile_sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("compile semaphore closed"))?;
        let quotas_c = quotas.clone();
        let host = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::task::spawn_blocking(move || {
                playground::PlaygroundHost::from_bundle(&bundle, pg_cfg, &quotas_c)
            }),
        )
        .await
        .map_err(|_| anyhow::anyhow!("playground host initialization timed out"))?
        .map_err(|e| anyhow::anyhow!("playground compile task panicked: {e}"))??;
        Ok(Some(Arc::new(host)))
    }
}

fn is_console_path(path_and_query: &str) -> bool {
    let path = path_and_query
        .split('?')
        .next()
        .unwrap_or(path_and_query)
        .trim_end_matches('/');
    path.eq_ignore_ascii_case("/console")
        || path.eq_ignore_ascii_case("/console.html")
        || path.to_ascii_lowercase().starts_with("/console/")
}

fn is_oauth_authorize_path(path_and_query: &str) -> bool {
    let path = path_and_query
        .split('?')
        .next()
        .unwrap_or(path_and_query)
        .trim_end_matches('/');
    path.eq_ignore_ascii_case("/oauth/authorize")
}

/// Hardens the `Content-Security-Policy` header served on platform hosts (`solid.grexie.com`):
/// - Always guarantees `frame-ancestors 'none'` and `form-action 'self'`.
/// - On `/oauth/authorize` (`SOLID-009`), enforces strict `script-src 'self'` (stripping ALL
///   third-origin script allowances including `https://hello.grexie.com` and `https://p.grexie.com`,
///   and keeping `connect-src 'self'` clean with zero external scripts).
/// - On `/console.html` and `/console/*`, strictly blocks analytics (`p.grexie.com`) and arbitrary
///   third-party origins while allowing first-party Grexie Support (`https://hello.grexie.com` /
///   `wss://hello.grexie.com`) for the live support chat widget.
pub fn harden_platform_csp(raw_csp: &str, path_and_query: &str) -> String {
    let is_oauth = is_oauth_authorize_path(path_and_query);
    let is_console = !is_oauth && is_console_path(path_and_query);
    if !is_oauth && !is_console {
        return ensure_platform_csp_directives(raw_csp);
    }

    let mut directives: Vec<(String, String)> = Vec::new();
    for raw_part in raw_csp.split(';') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let mut iter = part.splitn(2, char::is_whitespace);
        let name = iter.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = iter.next().unwrap_or("").trim().to_string();
        if name.is_empty() {
            continue;
        }
        if name == "script-src" || name == "script-src-elem" || name == "script-src-attr" {
            continue;
        }
        if name == "style-src" && is_console {
            let mut tokens: Vec<String> = vec!["'self'".to_string()];
            if val
                .split_whitespace()
                .any(|t| t.eq_ignore_ascii_case("'unsafe-inline'"))
            {
                tokens.push("'unsafe-inline'".to_string());
            }
            tokens.push("https://hello.grexie.com".to_string());
            directives.push((name, tokens.join(" ")));
            continue;
        }
        if name == "connect-src" {
            let clean_val = if is_console {
                "'self' https://hello.grexie.com wss://hello.grexie.com".to_string()
            } else {
                "'self'".to_string()
            };
            directives.push((name, clean_val));
            continue;
        }
        directives.push((name, val));
    }

    if is_console {
        directives.push((
            "script-src".to_string(),
            "'self' https://hello.grexie.com".to_string(),
        ));
        if !directives.iter().any(|(k, _)| k == "style-src") {
            directives.push((
                "style-src".to_string(),
                "'self' 'unsafe-inline' https://hello.grexie.com".to_string(),
            ));
        }
        if !directives.iter().any(|(k, _)| k == "connect-src") {
            directives.push((
                "connect-src".to_string(),
                "'self' https://hello.grexie.com wss://hello.grexie.com".to_string(),
            ));
        }
    } else {
        directives.push(("script-src".to_string(), "'self'".to_string()));
        if !directives.iter().any(|(k, _)| k == "connect-src") {
            directives.push(("connect-src".to_string(), "'self'".to_string()));
        }
    }
    if !directives.iter().any(|(k, _)| k == "object-src") {
        directives.push(("object-src".to_string(), "'none'".to_string()));
    }
    if !directives.iter().any(|(k, _)| k == "base-uri") {
        directives.push(("base-uri".to_string(), "'none'".to_string()));
    }
    if !directives.iter().any(|(k, _)| k == "frame-ancestors") {
        directives.push(("frame-ancestors".to_string(), "'none'".to_string()));
    }
    if !directives.iter().any(|(k, _)| k == "form-action") {
        directives.push(("form-action".to_string(), "'self'".to_string()));
    }

    directives
        .into_iter()
        .map(|(k, v)| if v.is_empty() { k } else { format!("{k} {v}") })
        .collect::<Vec<_>>()
        .join("; ")
}

fn ensure_platform_csp_directives(raw_csp: &str) -> String {
    let lower = raw_csp.to_ascii_lowercase();
    let mut out = raw_csp.trim().trim_end_matches(';').to_string();
    if !lower.contains("frame-ancestors") {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str("frame-ancestors 'none'");
    }
    if !lower.contains("form-action") {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str("form-action 'self'");
    }
    out
}

struct GuestHttpResponse {
    status: u16,
    content_type: String,
    forwarded_headers: Vec<(String, String)>,
    set_cookie_headers: Vec<String>,
    ws_control_headers: Vec<(String, String)>,
    body: Vec<u8>,
    fuel_consumed: u64,
}

const MAX_GUEST_SET_COOKIES: usize = 16;
const MAX_GUEST_SET_COOKIE_BYTES: usize = 4096;

/// Sanitizes a guest `Set-Cookie` response header before forwarding to the client:
/// - Rejects control characters, empty/malformed name=value pairs, and oversized values.
/// - Strictly blocks setting Solid's platform cookie (`solid_session`, case-insensitive).
/// - Strips any `Domain=` attribute so tenant cookies are strictly host-only (scoped solely
///   to the tenant's exact origin, eliminating cross-tenant cookie tossing across
///   `*.solid.grexie.com` or parent custom domains).
fn sanitize_guest_set_cookie(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_GUEST_SET_COOKIE_BYTES
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let mut parts = trimmed.split(';');
    let first = parts.next()?.trim();
    let (name, _val) = first.split_once('=')?;
    let name_trimmed = name.trim();
    if !is_valid_header_name(name_trimmed)
        || name_trimmed.eq_ignore_ascii_case(SOLID_SESSION_COOKIE_NAME)
    {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    out.push_str(first);
    for attr in parts {
        let attr_t = attr.trim();
        if attr_t.is_empty() {
            continue;
        }
        let attr_key = attr_t
            .split_once('=')
            .map(|(k, _)| k.trim())
            .unwrap_or(attr_t);
        // Strip `Domain` so browsers enforce host-only isolation per tenant origin.
        if attr_key.eq_ignore_ascii_case("domain") {
            continue;
        }
        out.push_str("; ");
        out.push_str(attr_t);
    }
    Some(out)
}

pub fn is_forwarded_guest_header(name: &str) -> bool {
    matches!(
        name,
        "cache-control"
            | "content-encoding"
            | "content-security-policy"
            // DOCS-014 & SOLID-011: Security headers emitted by tenant apps (Fortitude, Fortscan, Grants)
            | "permissions-policy"
            | "strict-transport-security"
            | "cross-origin-opener-policy"
            | "cross-origin-resource-policy"
            | "vary"
            | "etag"
            | "last-modified"
            | "location"
            // RFC 9728 OAuth 2.1 / MCP discovery, Streamable HTTP session, and rate-limit headers
            | "www-authenticate"
            | "mcp-session-id"
            | "retry-after"
            | "x-ratelimit-limit"
            | "x-ratelimit-remaining"
            | "x-ratelimit-reset"
            // Anonymous, credential-free CORS headers only; `access-control-allow-credentials`
            // is intentionally never forwarded.
            | "access-control-allow-origin"
            | "access-control-allow-methods"
            | "access-control-allow-headers"
            | "access-control-max-age"
            | "access-control-expose-headers"
    )
}

/// Returns `true` if `path_and_query` resolves to the reserved host-internal `/_solid` namespace
/// (handling percent-encoding, double-encoding, backslashes, repeated slashes, and dot segments).
/// Used to reject external HTTP/WS spoofing of `/_solid/ws/*` (SOLID-003).
pub fn is_reserved_internal_path(path_and_query: &str) -> bool {
    let raw_path = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_query);
    let mut cur = raw_path.to_string();
    for _ in 0..2 {
        let mut decoded = String::with_capacity(cur.len());
        let bytes = cur.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                        decoded.push(val as char);
                        i += 3;
                        continue;
                    }
                }
            }
            decoded.push(bytes[i] as char);
            i += 1;
        }
        cur = decoded;
    }
    let normalized = cur.replace('\\', "/");
    let mut segments: Vec<String> = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segments.pop();
        } else {
            segments.push(seg.to_ascii_lowercase());
        }
    }
    segments.first().map(|s| s == "_solid").unwrap_or(false)
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn ipv6_in_cidr(ip: Ipv6Addr, net: Ipv6Addr, prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

/// Returns `true` if `ip` belongs to official Cloudflare IPv4 or IPv6 edge ranges.
pub fn is_cloudflare_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            const CF_V4: &[(Ipv4Addr, u32)] = &[
                (Ipv4Addr::new(173, 245, 48, 0), 20),
                (Ipv4Addr::new(103, 21, 244, 0), 22),
                (Ipv4Addr::new(103, 22, 200, 0), 22),
                (Ipv4Addr::new(103, 31, 4, 0), 22),
                (Ipv4Addr::new(141, 101, 64, 0), 18),
                (Ipv4Addr::new(108, 162, 192, 0), 18),
                (Ipv4Addr::new(190, 93, 240, 0), 20),
                (Ipv4Addr::new(188, 114, 96, 0), 20),
                (Ipv4Addr::new(197, 234, 240, 0), 22),
                (Ipv4Addr::new(198, 41, 128, 0), 17),
                (Ipv4Addr::new(162, 158, 0, 0), 15),
                (Ipv4Addr::new(104, 16, 0, 0), 13),
                (Ipv4Addr::new(104, 24, 0, 0), 14),
                (Ipv4Addr::new(172, 64, 0, 0), 13),
                (Ipv4Addr::new(131, 0, 72, 0), 22),
            ];
            CF_V4.iter().any(|&(net, pfx)| ipv4_in_cidr(v4, net, pfx))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_cloudflare_ip(IpAddr::V4(mapped));
            }
            const CF_V6: &[(Ipv6Addr, u32)] = &[
                (Ipv6Addr::new(0x2400, 0xcb00, 0, 0, 0, 0, 0, 0), 32),
                (Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0), 32),
                (Ipv6Addr::new(0x2803, 0xf800, 0, 0, 0, 0, 0, 0), 32),
                (Ipv6Addr::new(0x2405, 0xb500, 0, 0, 0, 0, 0, 0), 32),
                (Ipv6Addr::new(0x2405, 0x8100, 0, 0, 0, 0, 0, 0), 32),
                (Ipv6Addr::new(0x2a06, 0x98c0, 0, 0, 0, 0, 0, 0), 29),
                (Ipv6Addr::new(0x2c0f, 0xf248, 0, 0, 0, 0, 0, 0), 32),
            ];
            CF_V6.iter().any(|&(net, pfx)| ipv6_in_cidr(v6, net, pfx))
        }
    }
}

/// Returns `true` if `peer_ip` is an internal VPC/ALB or loopback proxy trusted to append
/// the real client peer IP to the rightmost slot of `X-Forwarded-For`.
fn is_trusted_proxy_peer(peer_ip: IpAddr) -> bool {
    match peer_ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                mapped.is_loopback() || mapped.is_private()
            } else {
                v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00
            }
        }
    }
}

/// Resolves the host-verified client IP address for rate-limiting and `x-solid-client-ip` injection
/// (SOLID-011):
/// - Ignores client-spoofable leftmost `X-Forwarded-For` entries and untrusted `CF-Connecting-IP`!
/// - When the direct TCP peer is a trusted VPC/ALB proxy, extracts the RIGHTMOST IP appended by
///   ALB to `X-Forwarded-For`.
/// - ONLY trusts `CF-Connecting-IP` when that ALB-observed peer (or direct peer) belongs to
///   official Cloudflare IPv4/IPv6 edge CIDR ranges.
pub fn resolve_verified_client_ip(headers: &hyper::HeaderMap, peer_ip: IpAddr) -> IpAddr {
    if is_trusted_proxy_peer(peer_ip) {
        let rightmost_xff: Option<IpAddr> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .next_back()
            .and_then(|s| s.parse::<IpAddr>().ok());

        if let Some(alb_peer) = rightmost_xff {
            if is_cloudflare_ip(alb_peer) {
                if let Some(cf_ip) = headers
                    .get("cf-connecting-ip")
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .and_then(|s| s.parse::<IpAddr>().ok())
                {
                    return cf_ip;
                }
            }
            return alb_peer;
        }
        return peer_ip;
    }

    if is_cloudflare_ip(peer_ip) {
        if let Some(cf_ip) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(|s| s.parse::<IpAddr>().ok())
        {
            return cf_ip;
        }
    }

    peer_ip
}

fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_private_or_loopback_ip(IpAddr::V4(v4)))
        }
    }
}

/// Returns `true` ONLY if `host` represents a non-empty loopback, private VPC/ALB IP literal,
/// or ECS Service Connect mesh hostname (`SOLIDHOSTED-002`: rejects empty Host and public IPs).
fn is_internal_health_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let bare = if trimmed.starts_with('[') {
        trimmed
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    } else {
        trimmed
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase()
    };
    if bare.is_empty() {
        return false;
    }
    if bare == "localhost"
        || bare.ends_with(".solid-hosted.mesh")
        || bare.ends_with(".internal")
    {
        return true;
    }
    bare.parse::<IpAddr>()
        .map(is_private_or_loopback_ip)
        .unwrap_or(false)
}

const MAX_FORWARDED_HEADER_COUNT: usize = 128;
const MAX_FORWARDED_HEADER_BYTES: usize = 32 * 1024;
const SOLID_SESSION_COOKIE_NAME: &str = "solid_session";

fn platform_host_from_env() -> String {
    std::env::var("WEBAUTHN_RP_ID")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("SOLID_PUBLIC_URL").ok().and_then(|u| {
                u.trim()
                    .strip_prefix("https://")
                    .or_else(|| u.trim().strip_prefix("http://"))
                    .map(|rest| rest.split('/').next().unwrap_or(rest))
                    .map(|auth| {
                        if auth.starts_with('[') {
                            auth.split(']').next().unwrap_or(auth).to_string() + "]"
                        } else {
                            auth.split(':').next().unwrap_or(auth).to_string()
                        }
                        .to_ascii_lowercase()
                    })
                    .filter(|s| !s.is_empty())
            })
        })
        .unwrap_or_else(|| "solid.grexie.com".to_string())
}

fn is_request_proxied_from_edge(headers: &hyper::HeaderMap) -> bool {
    for name in [
        "cf-ray",
        "cf-connecting-ip",
        "cf-connecting-ipv6",
        "true-client-ip",
        "forwarded",
    ] {
        if headers.contains_key(name) {
            return true;
        }
    }

    if headers.contains_key("x-real-ip") {
        let mut saw_any = false;
        for val in headers.get_all("x-real-ip") {
            let Ok(s) = val.to_str() else {
                return true;
            };
            let entry = s.trim();
            if entry.is_empty() {
                return true;
            }
            let Ok(ip) = entry.parse::<IpAddr>() else {
                return true;
            };
            if !is_private_or_loopback_ip(ip) {
                return true;
            }
            saw_any = true;
        }
        if !saw_any {
            return true;
        }
    }

    if headers.contains_key("x-forwarded-proto") {
        for val in headers.get_all("x-forwarded-proto") {
            let Ok(s) = val.to_str() else {
                return true;
            };
            if !s.trim().eq_ignore_ascii_case("http") {
                return true;
            }
        }
    }

    if headers.contains_key("x-forwarded-for") {
        let mut saw_any = false;
        for val in headers.get_all("x-forwarded-for") {
            let Ok(s) = val.to_str() else {
                return true;
            };
            for part in s.split(',') {
                let entry = part.trim();
                if entry.is_empty() {
                    return true;
                }
                let Ok(ip) = entry.parse::<IpAddr>() else {
                    return true;
                };
                if !is_private_or_loopback_ip(ip) {
                    return true;
                }
                saw_any = true;
            }
        }
        if !saw_any {
            return true;
        }
    }

    false
}

fn is_platform_host_for_request(host: &str, is_proxied_from_edge: bool) -> bool {
    let trimmed = host.trim();
    let bare = if trimmed.starts_with('[') {
        trimmed
            .split(']')
            .next()
            .map(|s| format!("{s}]"))
            .unwrap_or_default()
            .to_ascii_lowercase()
    } else {
        trimmed
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_ascii_lowercase()
    };
    bare == platform_host_from_env()
        || (!is_proxied_from_edge
            && (bare == "localhost" || bare == "127.0.0.1" || bare == "[::1]"))
}

fn is_platform_host(host: &str) -> bool {
    is_platform_host_for_request(host, false)
}

fn is_platform_api_path(path: &str) -> bool {
    path == "/mcp"
        || path.starts_with("/api/auth/")
        || path.starts_with("/api/org/")
        || path == "/api/apps"
        || path.starts_with("/api/apps/")
        || path.starts_with("/api/delete-approvals/")
        || path == "/api/stacks"
        || path.starts_with("/api/stacks/")
        || path.starts_with("/api/billing/")
        || path.starts_with("/api/webhooks/")
}

/// Central case-insensitive exclusion policy for request headers forwarded to guest
/// `wasi:http/incoming-handler` components. Every end-to-end application header passes
/// through (including custom headers, repeated values, and tenant webhook signatures
/// such as `Stripe-Signature`) unless excluded here because it controls routing, framing,
/// hop-by-hop transport, proxy identity, or Solid security.
fn is_excluded_request_header(
    name_lower: &str,
    connection_tokens: &std::collections::HashSet<String>,
) -> bool {
    if name_lower.is_empty() || name_lower.starts_with(':') {
        return true;
    }
    if name_lower.starts_with("x-solid-") {
        return true;
    }
    if matches!(
        name_lower,
        // Routing authority (host-controlled as `Host: localhost`).
        "host"
            // Framing & hop-by-hop headers (RFC 9110 §7.6.1; host sets Content-Length & Connection).
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "expect"
            // Proxy / client identity consumed by ALB, Cloudflare, and Solid.
            | "cf-connecting-ip"
            | "cf-connecting-ipv6"
            | "true-client-ip"
            | "x-real-ip"
            | "x-forwarded-for"
            | "x-forwarded-host"
            | "x-forwarded-port"
            | "x-forwarded-proto"
            | "forwarded"
            // WebSocket handshake headers terminated by host `ws.rs`.
            | "sec-websocket-key"
            | "sec-websocket-accept"
            | "sec-websocket-version"
            | "sec-websocket-extensions"
            | "sec-websocket-protocol"
    ) {
        return true;
    }
    connection_tokens.contains(name_lower)
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_header_value(val: &str) -> bool {
    val.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Returns true if an `Authorization` header carries a credential consumed or reserved by Solid
/// (`admin_token`, tenant `debug_token`, `sh_live_...` MCP token, or `dbg_...` debug token).
/// All application-owned `Authorization` schemes and tokens pass through untouched.
fn is_platform_authorization(val: &str, admin_token: &str, tenant_debug_token: &str) -> bool {
    let mut parts = val.trim().splitn(2, char::is_whitespace);
    let Some(scheme) = parts.next() else {
        return false;
    };
    let Some(rest) = parts.next() else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let cred = rest.trim();
    if cred.is_empty() {
        return false;
    }
    if cred.starts_with("sh_live_") || cred.starts_with("dbg_") {
        return true;
    }
    (!admin_token.is_empty() && constant_time_eq(cred.as_bytes(), admin_token.as_bytes()))
        || (!tenant_debug_token.is_empty()
            && constant_time_eq(cred.as_bytes(), tenant_debug_token.as_bytes()))
}

/// Removes Solid's `solid_session` cookie crumb while preserving all app-owned cookies in order.
fn strip_platform_cookies(raw: &str) -> Option<String> {
    let kept: Vec<&str> = raw
        .split(';')
        .map(str::trim)
        .filter(|crumb| {
            if crumb.is_empty() {
                return false;
            }
            let name = crumb.split_once('=').map_or(*crumb, |(k, _)| k.trim());
            !name.eq_ignore_ascii_case(SOLID_SESSION_COOKIE_NAME)
        })
        .collect();
    (!kept.is_empty()).then(|| kept.join("; "))
}

fn collect_connection_tokens(headers: &hyper::HeaderMap) -> std::collections::HashSet<String> {
    let mut tokens = std::collections::HashSet::new();
    for val in headers.get_all("connection") {
        for raw_tok in val.as_bytes().split(|&b| b == b',') {
            let trimmed = raw_tok.trim_ascii();
            if let Ok(s) = std::str::from_utf8(trimmed) {
                let lower = s.to_ascii_lowercase();
                if is_valid_header_name(&lower) {
                    tokens.insert(lower);
                }
            }
        }
    }
    tokens
}

/// Filters incoming HTTP request headers into an ordered list of `(lowercase_name, value)` pairs
/// safe to forward to a tenant's `wasi:http/incoming-handler` component. Preserves repeated header
/// lines and never mutates or logs credential values.
pub(crate) fn filter_guest_request_headers(
    headers: &hyper::HeaderMap,
    admin_token: &str,
    tenant_debug_token: &str,
) -> Result<Vec<(String, String)>, ()> {
    let connection_tokens = collect_connection_tokens(headers);
    let mut out = Vec::new();
    let mut total_bytes = 0usize;

    for (name, value) in headers.iter() {
        let name_lower = name.as_str().to_ascii_lowercase();
        if !is_valid_header_name(&name_lower)
            || is_excluded_request_header(&name_lower, &connection_tokens)
        {
            continue;
        }
        let Ok(raw_val) = value.to_str() else {
            continue;
        };
        if !is_valid_header_value(raw_val) {
            continue;
        }
        let final_val = if name_lower == "authorization" {
            if is_platform_authorization(raw_val, admin_token, tenant_debug_token) {
                continue;
            }
            raw_val.to_string()
        } else if name_lower == "cookie" {
            match strip_platform_cookies(raw_val) {
                Some(v) if is_valid_header_value(&v) => v,
                _ => continue,
            }
        } else {
            raw_val.to_string()
        };

        if out.len() >= MAX_FORWARDED_HEADER_COUNT {
            return Err(());
        }
        // Account for `name: value\r\n`.
        let line_bytes = name_lower
            .len()
            .saturating_add(2)
            .saturating_add(final_val.len())
            .saturating_add(2);
        total_bytes = total_bytes.saturating_add(line_bytes);
        if total_bytes > MAX_FORWARDED_HEADER_BYTES {
            return Err(());
        }
        out.push((name_lower, final_val));
    }

    Ok(out)
}

#[cfg(test)]
fn build_guest_http_request(
    method: &str,
    path_and_query: &str,
    forwarded_headers: &[(String, String)],
    content_len: usize,
) -> Result<String> {
    if !is_valid_header_name(method)
        || path_and_query.is_empty()
        || path_and_query.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        bail!("invalid request line for guest HTTP invocation");
    }
    let mut raw = format!("{method} {path_and_query} HTTP/1.1\r\nHost: localhost\r\n");
    for (name, val) in forwarded_headers {
        if is_valid_header_name(name) && is_valid_header_value(val) {
            raw.push_str(name);
            raw.push_str(": ");
            raw.push_str(val);
            raw.push_str("\r\n");
        }
    }
    raw.push_str(&format!(
        "Content-Length: {content_len}\r\nConnection: close\r\n\r\n"
    ));
    Ok(raw)
}

/// Invokes a tenant `wasi:http/incoming-handler` component directly in-process via
/// `Supervisor::invoke_http_request` — ZERO ephemeral `127.0.0.1:0` TCP sockets (`SOLID-020`),
/// strict response byte cap (`SOLID-010`), and exact Wasmtime `fuel_consumed` (`SOLID-013`).
async fn invoke_http_component(
    supervisor: &Supervisor,
    spec: WorkerSpec,
    method: &str,
    path_and_query: &str,
    forwarded_headers: &[(String, String)],
    req_body: &[u8],
    read_timeout: Duration,
) -> Result<GuestHttpResponse> {
    if !is_valid_header_name(method)
        || path_and_query.is_empty()
        || path_and_query.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        bail!("invalid request line for guest HTTP invocation");
    }
    let clean_headers: Vec<(String, String)> = forwarded_headers
        .iter()
        .filter(|(k, v)| is_valid_header_name(k) && is_valid_header_value(v))
        .cloned()
        .collect();

    let output = tokio::time::timeout(
        read_timeout,
        supervisor.invoke_http_request(
            &spec,
            method,
            path_and_query,
            &clean_headers,
            req_body,
            MAX_GUEST_RESPONSE_BYTES,
        ),
    )
    .await
    .map_err(|_| anyhow::anyhow!("guest HTTP component timed out"))??;

    let mut content_type = "application/octet-stream".to_string();
    let mut out_forwarded_headers = Vec::new();
    let mut set_cookie_headers = Vec::new();
    let mut ws_control_headers = Vec::new();
    for (k, v) in output.headers {
        let key_lower = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key_lower == "content-type" {
            content_type = val;
        } else if key_lower == "set-cookie" {
            if set_cookie_headers.len() < MAX_GUEST_SET_COOKIES {
                if let Some(sanitized) = sanitize_guest_set_cookie(&val) {
                    set_cookie_headers.push(sanitized);
                }
            }
        } else if is_forwarded_guest_header(&key_lower) {
            out_forwarded_headers.push((key_lower, val));
        } else if matches!(
            key_lower.as_str(),
            "x-solid-ws-key"
                | "x-solid-ws-target-key"
                | "x-solid-ws-target-conn"
                | "x-solid-ws-target"
                | "x-solid-ws-broadcast"
        ) {
            ws_control_headers.push((key_lower, val));
        }
    }

    if output.body.len() > MAX_GUEST_RESPONSE_BYTES {
        bail!(
            "guest HTTP response body exceeded {} byte platform limit",
            MAX_GUEST_RESPONSE_BYTES
        );
    }

    Ok(GuestHttpResponse {
        status: output.status,
        content_type,
        forwarded_headers: out_forwarded_headers,
        set_cookie_headers,
        ws_control_headers,
        body: output.body,
        fuel_consumed: output.fuel_consumed,
    })
}

pub(crate) fn decode_chunked(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_str = std::str::from_utf8(&raw[pos..pos + crlf])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let Ok(sz) = usize::from_str_radix(sz_str, 16) else {
            break;
        };
        pos += crlf + 2;
        if sz == 0 {
            break;
        }
        let end = (pos + sz).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = (end + 2).min(raw.len());
    }
    out
}

fn host_csolid_cache_tag() -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(WASMTIME_CACHE_TAG.as_bytes());
    h.update(b"|");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"|");
    h.update(std::env::consts::OS.as_bytes());
    if let Ok(cpuinfo) = std::fs::read_to_string("/proc/cpuinfo") {
        let mut features: Vec<&str> = cpuinfo
            .lines()
            .map(str::trim)
            .filter(|l| {
                l.starts_with("CPU implementer")
                    || l.starts_with("CPU architecture")
                    || l.starts_with("CPU variant")
                    || l.starts_with("CPU part")
                    || l.starts_with("Features")
                    || l.starts_with("flags")
            })
            .collect();
        features.sort_unstable();
        features.dedup();
        for line in features {
            h.update(b"|");
            h.update(line.as_bytes());
        }
    }
    let digest = hex::encode(h.finalize());
    format!("{WASMTIME_CACHE_TAG}-{}", &digest[..12])
}

fn compute_cwasm_hmac(
    secret: &str,
    target_triple: &str,
    cache_tag: &str,
    sha256: &str,
    raw_cwasm: &[u8],
) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    let mut kh = Sha256::new();
    kh.update(b"solid-cwasm-hmac-v1:");
    kh.update(secret.as_bytes());
    let key: [u8; 32] = kh.finalize().into();
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("HMAC key");
    mac.update(target_triple.as_bytes());
    mac.update(b"|");
    mac.update(cache_tag.as_bytes());
    mac.update(b"|");
    mac.update(sha256.as_bytes());
    mac.update(b"|");
    mac.update(raw_cwasm);
    mac.finalize().into_bytes().into()
}

fn deploy_upload_hmac_key(admin_token: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"solid-deploy-upload-v1:");
    h.update(admin_token.as_bytes());
    h.finalize().into()
}

fn compute_deploy_upload_mac(admin_token: &str, app_id: &str, exp: u64, nonce: &str) -> String {
    use hmac::{Hmac, Mac};
    let key = deploy_upload_hmac_key(admin_token);
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).expect("HMAC key");
    mac.update(format!("{app_id}:{exp}:{nonce}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn verify_deploy_upload_mac(
    admin_token: &str,
    app_id: &str,
    exp: u64,
    nonce: &str,
    provided_mac: &[u8],
) -> bool {
    use hmac::{Hmac, Mac};
    let key = deploy_upload_hmac_key(admin_token);
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key).expect("HMAC key");
    mac.update(format!("{app_id}:{exp}:{nonce}").as_bytes());
    mac.verify_slice(provided_mac).is_ok()
}

pub(crate) fn json_resp(status: u16, body: &str) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .header("content-security-policy", API_DEFAULT_CSP)
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("permissions-policy", DEFAULT_PERMISSIONS_POLICY)
        .header("strict-transport-security", DEFAULT_HSTS)
        .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{HeaderName, HeaderValue};

    #[test]
    fn forwards_end_to_end_custom_duplicate_and_mixed_case_headers() {
        let mut h = hyper::HeaderMap::new();
        h.insert(
            HeaderName::from_static("accept"),
            HeaderValue::from_static("text/html, text/markdown;q=0.5"),
        );
        h.insert(
            HeaderName::from_static("accept-encoding"),
            HeaderValue::from_static("gzip, br"),
        );
        h.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        h.insert(
            HeaderName::from_static("origin"),
            HeaderValue::from_static("https://app.example"),
        );
        h.insert(
            HeaderName::from_static("if-none-match"),
            HeaderValue::from_static("\"etag-123\""),
        );
        h.insert(
            HeaderName::from_static("range"),
            HeaderValue::from_static("bytes=0-10"),
        );
        h.append(
            HeaderName::from_bytes(b"X-Custom-Multi").unwrap(),
            HeaderValue::from_static("first"),
        );
        h.append(
            HeaderName::from_bytes(b"x-custom-multi").unwrap(),
            HeaderValue::from_static("second"),
        );

        let out = filter_guest_request_headers(&h, "adm-secret", "dbg-tenant").unwrap();
        assert!(out.contains(&("accept".into(), "text/html, text/markdown;q=0.5".into())));
        assert!(out.contains(&("accept-encoding".into(), "gzip, br".into())));
        assert!(out.contains(&("content-type".into(), "application/json".into())));
        assert!(out.contains(&("origin".into(), "https://app.example".into())));
        assert!(out.contains(&("if-none-match".into(), "\"etag-123\"".into())));
        assert!(out.contains(&("range".into(), "bytes=0-10".into())));
        let multis: Vec<&str> = out
            .iter()
            .filter(|(k, _)| k == "x-custom-multi")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(multis, vec!["first", "second"]);

        let raw = build_guest_http_request("GET", "/items?raw=1", &out, 0).unwrap();
        assert!(raw.starts_with("GET /items?raw=1 HTTP/1.1\r\nHost: localhost\r\n"));
        assert!(raw.contains("x-custom-multi: first\r\n"));
        assert!(raw.contains("x-custom-multi: second\r\n"));
        assert!(raw.ends_with("Content-Length: 0\r\nConnection: close\r\n\r\n"));
    }

    #[test]
    fn excludes_routing_proxy_solid_hop_by_hop_and_dynamic_connection_headers() {
        let mut h = hyper::HeaderMap::new();
        h.insert("host", HeaderValue::from_static("evil.example"));
        h.insert("content-length", HeaderValue::from_static("999"));
        h.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("proxy-authorization", HeaderValue::from_static("Basic xyz"));
        h.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
        h.insert("te", HeaderValue::from_static("trailers"));
        h.insert("trailer", HeaderValue::from_static("X-Trailer"));
        h.insert("upgrade", HeaderValue::from_static("websocket"));
        h.insert("expect", HeaderValue::from_static("100-continue"));
        h.insert("sec-websocket-key", HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="));
        h.insert("sec-websocket-protocol", HeaderValue::from_static("chat"));
        h.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.1"));
        h.insert("cf-connecting-ipv6", HeaderValue::from_static("2001:db8::1"));
        h.insert("true-client-ip", HeaderValue::from_static("198.51.100.2"));
        h.insert("x-real-ip", HeaderValue::from_static("198.51.100.3"));
        h.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.4"));
        h.insert("x-forwarded-host", HeaderValue::from_static("foo.example"));
        h.insert("x-forwarded-port", HeaderValue::from_static("443"));
        h.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        h.insert("forwarded", HeaderValue::from_static("for=198.51.100.5"));
        h.insert("stripe-signature", HeaderValue::from_static("t=1,v1=tenant_sig"));
        h.insert("x-solid-hosted", HeaderValue::from_static("spoof"));
        h.insert("x-solid-tunnel", HeaderValue::from_static("spoof"));
        h.insert("x-solid-egress-auth", HeaderValue::from_static("spoof"));
        h.insert("x-solid-ws-broadcast", HeaderValue::from_static("true"));
        h.insert(
            "connection",
            HeaderValue::from_static("Keep-Alive, X-Dynamic-Hop, x-other-hop"),
        );
        h.insert("x-dynamic-hop", HeaderValue::from_static("secret-hop"));
        h.insert("X-Other-Hop", HeaderValue::from_static("secret-hop-2"));
        h.insert("x-app-keep", HeaderValue::from_static("visible"));

        let out = filter_guest_request_headers(&h, "adm-secret", "dbg-tenant").unwrap();
        assert_eq!(
            out,
            vec![
                ("stripe-signature".into(), "t=1,v1=tenant_sig".into()),
                ("x-app-keep".into(), "visible".into()),
            ]
        );
    }

    #[test]
    fn platform_host_matching_scopes_solid_billing_webhook() {
        assert!(is_platform_host("solid.grexie.com"));
        assert!(is_platform_host("SOLID.GREXIE.COM:443"));
        assert!(is_platform_host("solid.grexie.com."));
        assert!(is_platform_host("localhost:8080"));
        assert!(is_platform_host("127.0.0.1:8080"));
        assert!(is_platform_host("[::1]:8080"));
        assert!(!is_platform_host("fortitude.grexie.com"));
        assert!(!is_platform_host("app.solid.grexie.com"));
        assert!(!is_platform_host("tenant.example.com"));
    }

    #[test]
    fn isolates_platform_auth_and_cookies_while_preserving_app_credentials() {
        // Platform Bearer tokens must be stripped.
        for platform_auth in [
            "Bearer adm-secret",
            "bearer adm-secret",
            "Bearer dbg-tenant",
            "Bearer dbg_other_tenant_1234",
            "Bearer sh_live_0123456789abcdef",
            "BEARER sh_live_fedcba",
        ] {
            let mut h = hyper::HeaderMap::new();
            h.insert("authorization", HeaderValue::from_static(platform_auth));
            let out = filter_guest_request_headers(&h, "adm-secret", "dbg-tenant").unwrap();
            assert!(out.is_empty(), "expected platform auth to be stripped: {platform_auth}");
        }

        // App-owned Authorization headers must pass through untouched.
        for app_auth in [
            "Bearer app_jwt_synthetic_token",
            "Basic dXNlcjpwYXNz",
            "DPoP app_dpop_proof",
        ] {
            let mut h = hyper::HeaderMap::new();
            h.insert("authorization", HeaderValue::from_static(app_auth));
            let out = filter_guest_request_headers(&h, "adm-secret", "dbg-tenant").unwrap();
            assert_eq!(out, vec![("authorization".into(), app_auth.into())]);
        }

        // Strip only `solid_session` cookie crumb; keep app cookies across repeated lines.
        let mut h = hyper::HeaderMap::new();
        h.append(
            "cookie",
            HeaderValue::from_static("app_a=1; solid_session=ss_secret; app_b=two"),
        );
        h.append(
            "cookie",
            HeaderValue::from_static("SOLID_SESSION=ss_upper"),
        );
        h.append("cookie", HeaderValue::from_static("theme=dark"));
        let out = filter_guest_request_headers(&h, "adm-secret", "dbg-tenant").unwrap();
        let cookies: Vec<&str> = out
            .iter()
            .filter(|(k, _)| k == "cookie")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(cookies, vec!["app_a=1; app_b=two", "theme=dark"]);
    }

    #[test]
    fn enforces_header_size_limit_and_rejects_control_bytes() {
        let mut big = hyper::HeaderMap::new();
        let val = "x".repeat(4000);
        for i in 0..10 {
            let name = HeaderName::from_bytes(format!("x-big-{i}").as_bytes()).unwrap();
            big.insert(name, HeaderValue::from_str(&val).unwrap());
        }
        assert!(filter_guest_request_headers(&big, "adm", "dbg").is_err());

        let mut many = hyper::HeaderMap::new();
        for i in 0..129 {
            let name = HeaderName::from_bytes(format!("x-h-{i}").as_bytes()).unwrap();
            many.insert(name, HeaderValue::from_static("1"));
        }
        assert!(filter_guest_request_headers(&many, "adm", "dbg").is_err());

        let raw = build_guest_http_request(
            "GET",
            "/",
            &[("x-bad".into(), "ok\r\nX-Injected: 1".into())],
            0,
        )
        .unwrap();
        assert!(!raw.contains("X-Injected"));
        assert!(!raw.contains("x-bad"));
        assert!(build_guest_http_request("GET\r\nX-Evil: 1", "/", &[], 0).is_err());
        assert!(build_guest_http_request("GET", "/\r\nX-Evil: 1", &[], 0).is_err());

        // Non-UTF-8 token inside Connection must not bypass valid sibling token exclusions.
        let mut mixed_conn = hyper::HeaderMap::new();
        mixed_conn.insert(
            "connection",
            HeaderValue::from_bytes(b"X-Hop-Valid, \x80bad").unwrap(),
        );
        mixed_conn.insert("x-hop-valid", HeaderValue::from_static("strip-me"));
        mixed_conn.insert("x-keep-me", HeaderValue::from_static("ok"));
        let filtered = filter_guest_request_headers(&mixed_conn, "adm", "dbg").unwrap();
        assert_eq!(filtered, vec![("x-keep-me".into(), "ok".into())]);
    }

    #[test]
    fn guest_forwarded_headers_stay_minimal() {
        assert!(is_forwarded_guest_header("vary"));
        assert!(is_forwarded_guest_header("cache-control"));
        assert!(is_forwarded_guest_header("content-encoding"));
        assert!(is_forwarded_guest_header("permissions-policy"));
        assert!(is_forwarded_guest_header("strict-transport-security"));
        assert!(is_forwarded_guest_header("cross-origin-opener-policy"));
        assert!(is_forwarded_guest_header("cross-origin-resource-policy"));
        assert!(is_forwarded_guest_header("access-control-allow-origin"));
        assert!(is_forwarded_guest_header("access-control-allow-methods"));
        assert!(is_forwarded_guest_header("access-control-allow-headers"));
        assert!(is_forwarded_guest_header("access-control-max-age"));
        assert!(is_forwarded_guest_header("access-control-expose-headers"));
        assert!(is_forwarded_guest_header("www-authenticate"));
        assert!(is_forwarded_guest_header("mcp-session-id"));
        assert!(is_forwarded_guest_header("retry-after"));
        assert!(!is_forwarded_guest_header("access-control-allow-credentials"));
        // `set-cookie` bypasses generic passthrough and goes exclusively through `sanitize_guest_set_cookie`.
        assert!(!is_forwarded_guest_header("set-cookie"));
        assert!(!is_forwarded_guest_header("authorization"));
        assert!(!is_forwarded_guest_header("x-forwarded-for"));
    }

    #[test]
    fn sanitizes_guest_set_cookie_for_host_only_isolation() {
        assert_eq!(
            sanitize_guest_set_cookie(
                "fortscan_session=tok123; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800"
            )
            .as_deref(),
            Some("fortscan_session=tok123; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800")
        );
        // Domain attribute is stripped to prevent cross-tenant cookie tossing onto *.solid.grexie.com / parent domains.
        assert_eq!(
            sanitize_guest_set_cookie(
                "app_sess=abc; Domain=.solid.grexie.com; Path=/; HttpOnly; Secure"
            )
            .as_deref(),
            Some("app_sess=abc; Path=/; HttpOnly; Secure")
        );
        assert_eq!(
            sanitize_guest_set_cookie("app_sess=abc; domain=grexie.com; SameSite=Strict").as_deref(),
            Some("app_sess=abc; SameSite=Strict")
        );
        // Platform session cookie name is strictly blocked (case-insensitive).
        assert!(sanitize_guest_set_cookie("solid_session=hijack; Path=/; HttpOnly").is_none());
        assert!(sanitize_guest_set_cookie("SOLID_SESSION=hijack; Path=/").is_none());
        // Malformed / CRLF injection attempts are rejected.
        assert!(sanitize_guest_set_cookie("a=1\r\nX-Injected: 1").is_none());
        assert!(sanitize_guest_set_cookie("noequals").is_none());
        assert!(sanitize_guest_set_cookie("=emptyname").is_none());
    }

    #[test]
    fn deploy_upload_ticket_verifies_app_binding_expiry_and_single_use() {
        let daemon = SolidDaemon::new(
            DaemonConfig {
                admin_token: "test-upload-signing-secret".into(),
                ..DaemonConfig::default()
            },
            TenantRegistry::new(),
            Arc::new(solid_hosted_s3::InMemoryArtifactRepo::new()),
            SolidDaemon::default_sqlite_buckets().unwrap(),
            None,
            Arc::new(InMemoryLedgerSink::default()),
        )
        .unwrap();

        let (ticket, _exp, ttl) = daemon.mint_deploy_upload_ticket("app_demo_1234", 300);
        assert_eq!(ttl, 300);

        // Wrong app_id fails signature verification without consuming the valid ticket.
        assert_eq!(
            daemon.verify_and_consume_deploy_upload_ticket("app_other_9999", &ticket),
            Err((401, "invalid deploy upload ticket signature"))
        );

        // First use for bound app_id succeeds.
        assert_eq!(
            daemon.verify_and_consume_deploy_upload_ticket("app_demo_1234", &ticket),
            Ok(())
        );

        // Replay is rejected with 409 Conflict.
        assert_eq!(
            daemon.verify_and_consume_deploy_upload_ticket("app_demo_1234", &ticket),
            Err((409, "deploy upload ticket already used"))
        );

        // Expired ticket signed with the real key is rejected with 401.
        let expired_nonce = "0123456789abcdef0123456789abcdef";
        let expired_mac = compute_deploy_upload_mac(
            "test-upload-signing-secret",
            "app_demo_1234",
            1,
            expired_nonce,
        );
        let expired_ticket = format!("1.{expired_nonce}.{expired_mac}");
        assert_eq!(
            daemon.verify_and_consume_deploy_upload_ticket("app_demo_1234", &expired_ticket),
            Err((401, "deploy upload ticket expired"))
        );

        // Tampered / malformed tickets are rejected with 401.
        assert_eq!(
            daemon.verify_and_consume_deploy_upload_ticket("app_demo_1234", "not-a-ticket"),
            Err((401, "malformed deploy upload ticket"))
        );

        // TTL clamping works cleanly.
        let (_, _, min_ttl) = daemon.mint_deploy_upload_ticket("app_demo_1234", 5);
        assert_eq!(min_ttl, 60);
        let (_, _, max_ttl) = daemon.mint_deploy_upload_ticket("app_demo_1234", 99_999);
        assert_eq!(max_ttl, 900);
    }

    #[tokio::test]
    async fn mcp_and_http_deploy_upload_ticket_flow_enforces_rbac_and_single_use() {
        use solid_hosted_common::{AccountRecord, BillingMode, OrgRole, OrgUser};

        let daemon = SolidDaemon::new(
            DaemonConfig {
                admin_token: "test-upload-signing-secret".into(),
                ..DaemonConfig::default()
            },
            TenantRegistry::new(),
            Arc::new(solid_hosted_s3::InMemoryArtifactRepo::new()),
            SolidDaemon::default_sqlite_buckets().unwrap(),
            None,
            Arc::new(InMemoryLedgerSink::default()),
        )
        .unwrap();

        let org = AccountRecord {
            account_id: "org_test".into(),
            handle: "testorg".into(),
            billing_mode: BillingMode::BaseApps,
            paid_app_slots: 2,
            stripe_customer_id: None,
            prepaid_microcents: 0,
            owned_tenants: vec!["app_demo_1234".into()],
            env_vars: Default::default(),
            created_at_epoch_s: 1,
            ..AccountRecord::default()
        };
        daemon.accounts.upsert_account(org.clone());

        let dev_user = OrgUser {
            user_id: "usr_dev".into(),
            org_id: "org_test".into(),
            username: "dev".into(),
            role: OrgRole::Developer,
            enabled: true,
            created_at_epoch_s: 1,
            auth_epoch: 1,
        };
        let viewer_user = OrgUser {
            user_id: "usr_view".into(),
            org_id: "org_test".into(),
            username: "viewer".into(),
            role: OrgRole::Viewer,
            enabled: true,
            created_at_epoch_s: 1,
            auth_epoch: 1,
        };
        daemon.registry.upsert_tenant(TenantRecord {
            tenant_id: "app_demo_1234".into(),
            tier: SubscriptionTier::Starter,
            subscription_active: true,
            prepaid_microcents: 0,
            domains: vec!["demo.solid.grexie.com".into()],
            active_release_sha256: None,
            debug_token: "dbg_test".into(),
            allow_egress_tunnel: false,
            period_egress_bytes: 0,
            owner_account_id: Some("org_test".into()),
            storage_mounts: vec![],
            env_vars: Default::default(),
            ..TenantRecord::default()
        });

        let dev_ctx = solid_hosted_common::AuthContext::from_session(org.clone(), dev_user);
        let viewer_ctx = solid_hosted_common::AuthContext::from_session(org, viewer_user);

        // Viewer is denied by RBAC.
        let req_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "solid_hosted_create_deploy_upload",
                "arguments": { "app_id": "app_demo_1234" }
            }
        });
        let (st, val) =
            mcp::handle_mcp_jsonrpc(&daemon, &viewer_ctx, &serde_json::to_vec(&req_body).unwrap())
                .await;
        assert_eq!(st, 200);
        assert_eq!(val["result"]["isError"], true);

        // Developer mints a direct upload ticket via MCP.
        let (st, val) =
            mcp::handle_mcp_jsonrpc(&daemon, &dev_ctx, &serde_json::to_vec(&req_body).unwrap())
                .await;
        assert_eq!(st, 200);
        assert_eq!(val["result"]["isError"], false);
        let upload_url = val["result"]["structuredContent"]["upload_url"]
            .as_str()
            .unwrap()
            .to_string();
        let path = upload_url
            .strip_prefix("https://solid.grexie.com")
            .unwrap()
            .to_string();

        // Fallback via solid_hosted_deploy_solid(solid_base64="create_upload_url") also works.
        let fallback_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "solid_hosted_deploy_solid",
                "arguments": { "app_id": "app_demo_1234", "solid_base64": "create_upload_url" }
            }
        });
        let (st2, val2) = mcp::handle_mcp_jsonrpc(
            &daemon,
            &dev_ctx,
            &serde_json::to_vec(&fallback_req).unwrap(),
        )
        .await;
        assert_eq!(st2, 200);
        assert_eq!(val2["result"]["isError"], false);
        assert!(val2["result"]["structuredContent"]["upload_url"]
            .as_str()
            .unwrap()
            .contains("/api/apps/app_demo_1234/deploy-upload/"));

        // First upload hits the route without any Authorization header and fails only on invalid .solid bytes (400),
        // proving the ticket authenticated and reached `deploy_release`.
        let empty_headers = hyper::HeaderMap::new();
        let resp = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            &path,
            &empty_headers,
            Bytes::from_static(b"not-a-valid-solid-file"),
        )
        .await
        .expect("route handled");
        assert_eq!(resp.status(), 400);

        // Replaying the exact same ticket URL returns 409 Conflict.
        let replay = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            &path,
            &empty_headers,
            Bytes::from_static(b"not-a-valid-solid-file"),
        )
        .await
        .expect("route handled");
        assert_eq!(replay.status(), 409);
    }

    #[tokio::test]
    async fn expanded_multi_vfs_release_loads_only_manifest_and_cwasm_and_cleans_old_dir() {
        let repo = Arc::new(solid_hosted_s3::InMemoryArtifactRepo::new());
        let mut daemon = SolidDaemon::new(
            DaemonConfig::default(),
            TenantRegistry::new(),
            repo.clone(),
            SolidDaemon::default_sqlite_buckets().unwrap(),
            None,
            Arc::new(InMemoryLedgerSink::default()),
        )
        .unwrap();
        daemon.old_release_cleanup_delay = Duration::ZERO;

        daemon.registry.upsert_tenant(TenantRecord {
            tenant_id: "app_multi".into(),
            tier: SubscriptionTier::Starter,
            subscription_active: true,
            prepaid_microcents: 0,
            domains: vec!["multi.solid.grexie.com".into()],
            active_release_sha256: None,
            debug_token: "dbg_multi".into(),
            allow_egress_tunnel: false,
            period_egress_bytes: 0,
            owner_account_id: None,
            storage_mounts: vec![],
            env_vars: Default::default(),
            ..TenantRecord::default()
        });

        // Build two distinct valid minimal Wasm component `.solid` bundles with 2 VFS mounts each,
        // including a `.cwasm` file inside a mount to verify `.cwasm` is strictly excluded from VFS.
        let tmp = std::env::temp_dir().join(format!(
            "solid_daemon_release_test_{}",
            passkey::PasskeyAuth::random_hex(6)
        ));
        let dir_a1 = tmp.join("a1");
        let dir_a2 = tmp.join("a2");
        let dir_b1 = tmp.join("b1");
        std::fs::create_dir_all(&dir_a1).unwrap();
        std::fs::create_dir_all(&dir_a2).unwrap();
        std::fs::create_dir_all(&dir_b1).unwrap();
        std::fs::write(dir_a1.join("index.html"), b"<h1>v1</h1>").unwrap();
        std::fs::write(dir_a1.join("secret.cwasm"), b"should-never-be-in-vfs").unwrap();
        std::fs::write(dir_a2.join("cfg.json"), b"{\"v\":1}").unwrap();
        std::fs::write(dir_b1.join("index.html"), b"<h1>v2</h1>").unwrap();

        // Minimal valid empty WebAssembly Component binary: magic + component version 0x0d 0x00 0x01 0x00
        let min_component_v1: &[u8] = b"\x00asm\x0d\x00\x01\x00";
        let min_component_v2: &[u8] = b"\x00asm\x0d\x00\x01\x00\x00\x03\x01a\x00";
        let entry_v1 = tmp.join("entry_v1.solid");
        let entry_v2 = tmp.join("entry_v2.solid");
        let art1 = SolidArtifact::build_from_bytes(min_component_v1, "app-v1", None, None).unwrap();
        let art2 = SolidArtifact::build_from_bytes(min_component_v2, "app-v2", None, None).unwrap();
        std::fs::write(&entry_v1, art1.to_bytes().unwrap()).unwrap();
        std::fs::write(&entry_v2, art2.to_bytes().unwrap()).unwrap();

        let bundle1_path = tmp.join("b1.solid");
        let bundle2_path = tmp.join("b2.solid");
        solid_pkg::bundle_solids(
            "app-v1",
            &entry_v1,
            &[] as &[std::path::PathBuf],
            &[
                (dir_a1.clone(), "/public".into(), true),
                (dir_a2.clone(), "/config".into(), true),
            ],
            &bundle1_path,
            None,
        )
        .unwrap();
        solid_pkg::bundle_solids(
            "app-v2",
            &entry_v2,
            &[] as &[std::path::PathBuf],
            &[(dir_b1.clone(), "/public".into(), true)],
            &bundle2_path,
            None,
        )
        .unwrap();

        let b1_bytes = Bytes::from(std::fs::read(&bundle1_path).unwrap());
        let b2_bytes = Bytes::from(std::fs::read(&bundle2_path).unwrap());
        let _ = std::fs::remove_dir_all(&tmp);

        // 1. Deploy v1 -> expands bundle.solid, entry.wasm, vfs/0, vfs/1, manifest.json, and .cwasm
        let sha1 = daemon.deploy_release("app_multi", b1_bytes).await.unwrap();
        assert!(repo.get_release_object("app_multi", &sha1, "bundle.solid").await.unwrap().is_some());
        assert!(repo.get_release_object("app_multi", &sha1, "entry.wasm").await.unwrap().is_some());
        assert!(repo.get_release_object("app_multi", &sha1, "manifest.json").await.unwrap().is_some());
        assert!(repo.get_release_object("app_multi", &sha1, "vfs/0/index.html").await.unwrap().is_some());
        assert!(repo.get_release_object("app_multi", &sha1, "vfs/1/cfg.json").await.unwrap().is_some());
        // `.cwasm` inside VFS must NEVER be uploaded to VFS!
        assert!(repo.get_release_object("app_multi", &sha1, "vfs/0/secret.cwasm").await.unwrap().is_none());

        // 2. Cold load (clear local LRU) loads ONLY manifest.json + .cwasm, NEVER bundle.solid!
        daemon.release_cache.lock().unwrap().clear();
        let rec1 = daemon.registry.get_tenant("app_multi").unwrap();
        let jit_before = daemon.jit_compilation_count();
        let loaded = daemon.load_cached_release(&rec1).await.unwrap();
        assert_eq!(loaded.mounts.len(), 2);
        assert_eq!(daemon.jit_compilation_count(), jit_before); // zero JIT on cold .cwasm hit!

        // 3. Simulate CPU flags change (new cache tag) -> regenerates .cwasm automatically from entry.wasm!
        daemon.release_cache.lock().unwrap().clear();
        daemon.csolid_cache_tag = "wasmtime-50-newcpuflags".into();
        let loaded2 = daemon.load_cached_release(&rec1).await.unwrap();
        assert_eq!(loaded2.mounts.len(), 2);
        assert_eq!(daemon.jit_compilation_count(), jit_before + 1);
        assert!(repo
            .get_csolid(&daemon.target_triple, "wasmtime-50-newcpuflags", &sha1)
            .await
            .unwrap()
            .is_some());

        // 4. Failed replacement leaves v1 active and intact!
        assert!(daemon
            .deploy_release("app_multi", Bytes::from_static(b"corrupt-solid"))
            .await
            .is_err());
        assert_eq!(
            daemon.registry.get_tenant("app_multi").unwrap().active_release_sha256.as_deref(),
            Some(sha1.as_str())
        );
        assert!(repo.get_release_object("app_multi", &sha1, "manifest.json").await.unwrap().is_some());

        // 5. Valid replacement swaps to v2 and deletes v1's entire directory!
        let sha2 = daemon.deploy_release("app_multi", b2_bytes).await.unwrap();
        assert_ne!(sha1, sha2);
        assert_eq!(
            daemon.registry.get_tenant("app_multi").unwrap().active_release_sha256.as_deref(),
            Some(sha2.as_str())
        );
        assert!(repo.get_release_object("app_multi", &sha2, "manifest.json").await.unwrap().is_some());
        assert!(repo.get_release_object("app_multi", &sha2, "vfs/0/index.html").await.unwrap().is_some());
        // Old v1 directory is completely deleted!
        assert!(repo.get_release_object("app_multi", &sha1, "manifest.json").await.unwrap().is_none());
        assert!(repo.get_release_object("app_multi", &sha1, "bundle.solid").await.unwrap().is_none());
        assert!(repo.get_release_object("app_multi", &sha1, "vfs/0/index.html").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn delete_app_requires_fresh_webauthn_passkey_approval_for_both_mcp_and_dashboard() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
        use base64::Engine as _;
        use p256::ecdsa::signature::Signer as _;
        use sha2::{Digest, Sha256};
        use solid_hosted_common::{
            AccountRecord, BillingMode, OrgRole, OrgUser, PasskeyCredential,
        };

        let daemon = SolidDaemon::new(
            DaemonConfig {
                admin_token: "test-admin".into(),
                ..DaemonConfig::default()
            },
            TenantRegistry::new(),
            Arc::new(solid_hosted_s3::InMemoryArtifactRepo::new()),
            SolidDaemon::default_sqlite_buckets().unwrap(),
            None,
            Arc::new(InMemoryLedgerSink::default()),
        )
        .unwrap();

        let sk = p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let pub_hex = hex::encode(sk.verifying_key().to_encoded_point(false).as_bytes());
        let cred_id = B64U.encode(b"test-del-passkey-1");

        let org = AccountRecord {
            account_id: "org_deltest".into(),
            handle: "Del Test Org".into(),
            billing_mode: BillingMode::BaseApps,
            paid_app_slots: 1,
            prepaid_microcents: 0,
            owned_tenants: vec!["app_throwaway".into()],
            env_vars: std::collections::BTreeMap::new(),
            stripe_customer_id: None,
            created_at_epoch_s: 1,
            ..AccountRecord::default()
        };
        let user = OrgUser {
            user_id: "usr_owner1".into(),
            org_id: "org_deltest".into(),
            username: "tim".into(),
            role: OrgRole::Owner,
            enabled: true,
            created_at_epoch_s: 1,
            auth_epoch: 1,
        };
        let cred = PasskeyCredential {
            credential_id: cred_id.clone(),
            account_id: "org_deltest".into(),
            user_id: "usr_owner1".into(),
            public_key_hex: pub_hex,
            alg: -7,
            sign_count: 1,
            label: "Touch ID".into(),
            created_at_epoch_s: 1,
        };
        daemon.accounts.upsert_account(org);
        daemon.accounts.upsert_user(user.clone());
        daemon.accounts.upsert_credential(cred);
        let (mcp_token, _) =
            daemon
                .passkey
                .mint_mcp_token("org_deltest", &user, "agent".into(), &daemon.accounts);

        daemon.registry.upsert_tenant(TenantRecord {
            tenant_id: "app_throwaway".into(),
            owner_account_id: Some("org_deltest".into()),
            domains: vec!["throwaway.grexie.dev".into()],
            subscription_active: true,
            ..TenantRecord::default()
        });

        let mut auth_headers = hyper::HeaderMap::new();
        auth_headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {mcp_token}")).unwrap(),
        );

        // 1. Direct DELETE /api/apps/app_throwaway MUST be rejected with 403 Passkey required.
        let resp = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::DELETE,
            "/api/apps/app_throwaway",
            &auth_headers,
            Bytes::new(),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 403);
        assert!(daemon.registry.get_tenant("app_throwaway").is_some());

        // 2. MCP solid_hosted_delete_app creates a pending Passkey approval URL and does NOT delete!
        let ctx = api::resolve_caller(&daemon, &auth_headers).await.unwrap();
        let mcp_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "solid_hosted_delete_app",
                "arguments": { "app_id": "app_throwaway" }
            }
        });
        let (mcp_status, rpc) =
            mcp::handle_mcp_jsonrpc(&daemon, &ctx, mcp_body.to_string().as_bytes()).await;
        assert_eq!(mcp_status, 200);
        let payload_str = rpc["result"]["content"][0]["text"].as_str().unwrap();
        let payload: serde_json::Value = serde_json::from_str(payload_str).unwrap();
        assert_eq!(payload["status"], "pending_passkey_approval");
        let approval_id = payload["approval_id"].as_str().unwrap().to_string();
        assert!(payload["approval_url"].as_str().unwrap().contains(&approval_id));
        assert!(daemon.registry.get_tenant("app_throwaway").is_some());

        // 3. Request fresh WebAuthn Passkey challenge options via HTTP platform router.
        let options_path = format!("/api/delete-approvals/{approval_id}/options");
        let confirm_path = format!("/api/delete-approvals/{approval_id}/confirm");
        assert!(is_platform_api_path(&format!("/api/delete-approvals/{approval_id}")));
        assert!(is_platform_api_path(&options_path));
        assert!(is_platform_api_path(&confirm_path));

        let opts_resp = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            &options_path,
            &auth_headers,
            Bytes::from_static(b"{}"),
        )
        .await
        .unwrap();
        assert_eq!(opts_resp.status(), 200);
        let opts_bytes = opts_resp.into_body().collect().await.unwrap().to_bytes();
        let opts: serde_json::Value = serde_json::from_slice(&opts_bytes).unwrap();
        let challenge = opts["challenge"].as_str().unwrap().to_string();
        assert_eq!(opts["userVerification"], "required");

        // 4. Sign real WebAuthn ES256 assertion over authData || sha256(clientDataJSON).
        let client_data = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://solid.grexie.com"
        })
        .to_string();
        let mut auth_data = Sha256::digest(daemon.passkey.rp_id().as_bytes()).to_vec();
        auth_data.push(0x05); // UP | UV
        auth_data.extend_from_slice(&2u32.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        let sig: p256::ecdsa::DerSignature = sk.sign(&signed);

        let verify_body = serde_json::json!({
            "challenge": challenge,
            "id": cred_id,
            "client_data_json": B64U.encode(client_data.as_bytes()),
            "authenticator_data": B64U.encode(&auth_data),
            "signature": B64U.encode(sig.as_bytes()),
        });

        let del_resp = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            &confirm_path,
            &auth_headers,
            Bytes::from(verify_body.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(del_resp.status(), 200);
        let del_bytes = del_resp.into_body().collect().await.unwrap().to_bytes();
        let del_res: serde_json::Value = serde_json::from_slice(&del_bytes).unwrap();
        assert_eq!(del_res["deleted"], true);
        assert_eq!(del_res["used_apps"], 0);
        assert!(daemon.registry.get_tenant("app_throwaway").is_none());
        assert!(daemon.registry.resolve_domain("throwaway.grexie.dev").is_none());
        assert_eq!(
            daemon.accounts.get_account("org_deltest").unwrap().owned_tenants.len(),
            0
        );

        // 5. Replaying the same approval/challenge fails cleanly with 400 JSON.
        let replay_resp = api::maybe_handle_platform_route(
            &daemon,
            &hyper::Method::POST,
            &confirm_path,
            &auth_headers,
            Bytes::from(verify_body.to_string()),
        )
        .await
        .unwrap();
        assert_eq!(replay_resp.status(), 400);
    }

    #[test]
    fn solidhosted_001_and_002_fail_closed_admin_token_and_strict_internal_host_gate() {
        // SOLIDHOSTED-001: production fails closed on missing, placeholder, or short tokens
        assert!(resolve_admin_token(None, true).is_err());
        assert!(resolve_admin_token(Some(""), true).is_err());
        assert!(resolve_admin_token(Some("dev-admin-token"), true).is_err());
        assert!(resolve_admin_token(Some("change-me-admin-token"), true).is_err());
        assert!(resolve_admin_token(Some("short"), true).is_err());
        assert_eq!(
            resolve_admin_token(Some("prod-strong-admin-token-0123456789"), true).unwrap(),
            "prod-strong-admin-token-0123456789"
        );
        // Non-production generates a unique ephemeral token rather than a static hardcoded literal
        let dev_a = resolve_admin_token(None, false).unwrap();
        let dev_b = resolve_admin_token(None, false).unwrap();
        assert_ne!(dev_a, dev_b);
        assert!(dev_a.starts_with("ephemeral-dev-"));
        assert!(DaemonConfig::default().admin_token.is_empty());

        // SOLIDHOSTED-002: reject empty Host and public IP literals; allow loopback/private/mesh only
        assert!(!is_internal_health_host(""));
        assert!(!is_internal_health_host("   "));
        assert!(!is_internal_health_host("1.2.3.4"));
        assert!(!is_internal_health_host("54.12.34.56:8080"));
        assert!(!is_internal_health_host("[2606:4700::1]:443"));
        assert!(!is_internal_health_host("solid.grexie.com"));
        assert!(is_internal_health_host("127.0.0.1:8080"));
        assert!(is_internal_health_host("[::1]:8080"));
        assert!(is_internal_health_host("172.31.10.42:8080"));
        assert!(is_internal_health_host("localhost:8080"));
        assert!(is_internal_health_host("daemon.solid-hosted.mesh:8080"));
    }

    #[tokio::test]
    async fn solidhosted_005_plain_http_redirect_rejects_unregistered_hosts_and_allows_registered() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let registry = TenantRegistry::new();
        registry.upsert_tenant(TenantRecord {
            tenant_id: "app_redir".to_string(),
            tier: SubscriptionTier::Starter,
            subscription_active: true,
            domains: vec!["registered.example.com".to_string()],
            ..Default::default()
        });
        let daemon = SolidDaemon::new(
            DaemonConfig {
                admin_token: "test-strong-admin-token-0123456789".to_string(),
                ..DaemonConfig::default()
            },
            registry,
            Arc::new(solid_hosted_s3::InMemoryArtifactRepo::new()),
            HashMap::new(),
            None,
            Arc::new(InMemoryLedgerSink::default()),
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let d_srv = daemon.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, peer) = listener.accept().await.unwrap();
                let d = d_srv.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req| {
                        let d = d.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                d.handle_http_with_peer(req, peer.ip()).await,
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        async fn raw_http(addr: SocketAddr, req: &str) -> String {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }

        // 1. Unregistered Host over plain HTTP MUST NOT return a 308 open redirect (returns 404).
        let unreg = raw_http(
            addr,
            "GET /evil?next=1 HTTP/1.1\r\nHost: attacker.example.org\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(unreg.starts_with("HTTP/1.1 404"), "unexpected: {unreg}");
        assert!(!unreg.to_ascii_lowercase().contains("\r\nlocation:"));

        // 2. Registered tenant Host over plain HTTP still upgrades cleanly via 308 HTTPS redirect.
        let reg = raw_http(
            addr,
            "GET /hello?a=1 HTTP/1.1\r\nHost: registered.example.com\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(reg.starts_with("HTTP/1.1 308"), "unexpected: {reg}");
        assert!(
            reg.contains("location: https://registered.example.com/hello?a=1"),
            "unexpected: {reg}"
        );

        // 3. SOLIDHOSTED-002: edge-proxied request with loopback/private Host MUST NOT reach /metrics.
        let proxied = raw_http(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Forwarded-For: 203.0.113.5\r\nAuthorization: Bearer test-strong-admin-token-0123456789\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(proxied.starts_with("HTTP/1.1 404"), "unexpected: {proxied}");

        let _ = srv.await;
    }

    #[tokio::test]
    async fn ecs_service_connect_envoy_internal_health_and_edge_proxy_isolation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let daemon = SolidDaemon::new(
            DaemonConfig {
                admin_token: "test-strong-admin-token-0123456789".to_string(),
                ..DaemonConfig::default()
            },
            TenantRegistry::new(),
            Arc::new(solid_hosted_s3::InMemoryArtifactRepo::new()),
            HashMap::new(),
            None,
            Arc::new(InMemoryLedgerSink::default()),
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let d_srv = daemon.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..7 {
                let (stream, peer) = listener.accept().await.unwrap();
                let d = d_srv.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req| {
                        let d = d.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                d.handle_http_with_peer(req, peer.ip()).await,
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        async fn raw_http(addr: SocketAddr, req: &str) -> String {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }

        // 1. ECS Service Connect Envoy loopback hop forwarding ALB health check (`XFF: 172.31.10.2`, `XFP: http`) -> 200 {"ready":true}!
        let sc_ready = raw_http(
            addr,
            "GET /readyz HTTP/1.1\r\nHost: 172.31.34.75:8080\r\nX-Forwarded-For: 172.31.10.2\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(sc_ready.starts_with("HTTP/1.1 200"), "unexpected: {sc_ready}");
        assert!(sc_ready.contains(r#"{"ready":true}"#), "unexpected body: {sc_ready}");

        // 2. Public IP anywhere in X-Forwarded-For -> treated as edge-proxied, internal /metrics MUST be blocked (404)!
        let edge_metrics = raw_http(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Forwarded-For: 127.0.0.1, 203.0.113.5\r\nX-Forwarded-Proto: http\r\nAuthorization: Bearer test-strong-admin-token-0123456789\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(edge_metrics.starts_with("HTTP/1.1 404"), "unexpected: {edge_metrics}");

        // 3. `X-Forwarded-Proto: https` even with private X-Forwarded-For -> treated as edge-proxied, /readyz blocked (404)!
        let edge_https_ready = raw_http(
            addr,
            "GET /readyz HTTP/1.1\r\nHost: 172.31.34.75:8080\r\nX-Forwarded-For: 172.31.10.2\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(edge_https_ready.starts_with("HTTP/1.1 404"), "unexpected: {edge_https_ready}");

        // 4. Service Connect Envoy attaching `X-Forwarded-Proto: http` WITHOUT `X-Forwarded-For` -> 200 {"ready":true}!
        let sc_xfp_only = raw_http(
            addr,
            "GET /readyz HTTP/1.1\r\nHost: 172.31.18.71:8080\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(sc_xfp_only.starts_with("HTTP/1.1 200"), "unexpected: {sc_xfp_only}");
        assert!(sc_xfp_only.contains(r#"{"ready":true}"#), "unexpected body: {sc_xfp_only}");

        // 5. Private `X-Real-Ip: 172.31.1.2` -> 200 {"ready":true}!
        let sc_xreal_priv = raw_http(
            addr,
            "GET /readyz HTTP/1.1\r\nHost: 172.31.18.71:8080\r\nX-Real-Ip: 172.31.1.2\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(sc_xreal_priv.starts_with("HTTP/1.1 200"), "unexpected: {sc_xreal_priv}");

        // 6. Public `X-Real-Ip: 203.0.113.9` -> blocked (404)!
        let edge_xreal_pub = raw_http(
            addr,
            "GET /readyz HTTP/1.1\r\nHost: 172.31.18.71:8080\r\nX-Real-Ip: 203.0.113.9\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(edge_xreal_pub.starts_with("HTTP/1.1 404"), "unexpected: {edge_xreal_pub}");

        // 7. IPv4-mapped IPv6 private address `::ffff:172.31.10.2` in X-Forwarded-For -> 200 {"ready":true}!
        let sc_v4mapped = raw_http(
            addr,
            "GET /readyz HTTP/1.1\r\nHost: 172.31.18.71:8080\r\nX-Forwarded-For: ::ffff:172.31.10.2\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(sc_v4mapped.starts_with("HTTP/1.1 200"), "unexpected: {sc_v4mapped}");

        let _ = srv.await;
    }
}
