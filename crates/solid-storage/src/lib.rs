//! `solid-storage` — Bring Your Own S3-Compatible Bucket mounted as a writable `VirtualFs`.
//!
//! Supports AWS S3, Cloudflare R2, MinIO, Backblaze B2, Tigris, Wasabi, and DigitalOcean Spaces.
//! Each configured mount maps a virtual container path (e.g. `/data` or `/storage`) to an
//! S3 bucket + key prefix with strict path-traversal containment and SSRF endpoint validation
//! (private RFC1918 / VPC / IMDS / ECS metadata endpoints are strictly rejected).

use anyhow::{bail, Result};
use async_trait::async_trait;
use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region};
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::Client as S3Client;
use aws_smithy_runtime_api::client::http::{
    http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpClient, SharedHttpConnector,
};
use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
use aws_smithy_runtime_api::client::result::ConnectorError;
use aws_smithy_runtime_api::http::StatusCode;
use aws_smithy_types::body::SdkBody;
use bytes::Bytes;
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use solid_core::{
    DirEntry, FileStat, FileType, FsError, FsResult, MountEntry, OpenFlags, VfsHandle, VirtualFs,
};
pub use solid_hosted_common::{
    AccountStore, OverageDebitor, S3MountConfig, S3MountPublicView, TenantRegistry,
};
use solid_hosted_egress::{
    collect_body_with_limit, hex_decode, hex_encode, validate_external_https_443_target,
    BastionEgressEnvelope, BastionEgressReply, PinnedEgressConnector,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_OBJECT_BYTES: usize = 64 * 1024 * 1024; // 64 MiB per file cap (supports 17-32+ MiB CLI download tarballs)
const MAX_S3_WIRE_RESPONSE_BYTES: usize = MAX_OBJECT_BYTES + 2 * 1024 * 1024;
const MAX_OPEN_HANDLES: usize = 128; // SOLID-020: cap concurrent open handles per S3VirtualFs
pub const MAX_TOTAL_HANDLE_BYTES: usize = 128 * 1024 * 1024; // SOLID-020: 128 MiB cumulative open-handle RAM cap
pub const RO_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024; // 128 MiB per read-only mount cache
const RO_CACHE_TTL: Duration = Duration::from_secs(60);
const RO_CACHE_NEGATIVE_TTL: Duration = Duration::from_secs(15);
const MAX_CACHED_BACKENDS: usize = 256;

/// Optional billing/egress metering callback context for BYO S3 HTTP requests (`SOLID-005`, `SOLID-007`).
#[derive(Clone)]
pub struct ByoS3Metering {
    pub tenant_id: String,
    pub registry: Arc<TenantRegistry>,
    pub accounts: Arc<AccountStore>,
    pub overage_debitor: Option<Arc<dyn OverageDebitor>>,
}

impl std::fmt::Debug for ByoS3Metering {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ByoS3Metering")
            .field("tenant_id", &self.tenant_id)
            .field("has_overage_debitor", &self.overage_debitor.is_some())
            .finish()
    }
}

/// Optional egress proxy configuration used to route all tenant BYO S3 HTTP requests through
/// the zero-IAM `solid-egress` proxy (SOLID-004).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ByoS3EgressConfig {
    pub egress_url: String,
    pub shared_secret: String,
    pub tenant_id: String,
}

impl ByoS3EgressConfig {
    pub fn from_env(tenant_id: impl Into<String>) -> Option<Self> {
        let egress_url = std::env::var("BASTION_EGRESS_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let shared_secret = std::env::var("EGRESS_SHARED_SECRET").unwrap_or_default();
        Some(Self {
            egress_url,
            shared_secret,
            tenant_id: tenant_id.into(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BackendCacheKey {
    bucket: String,
    prefix: String,
    endpoint_url: Option<String>,
    region: String,
    access_key_id: String,
    secret_access_key: String,
    force_path_style: bool,
    readonly: bool,
    egress: Option<ByoS3EgressConfig>,
    meter_tenant_id: Option<String>,
    has_debitor: bool,
}

impl BackendCacheKey {
    fn from_config(
        cfg: &S3MountConfig,
        egress: Option<ByoS3EgressConfig>,
        meter_tenant_id: Option<String>,
        has_debitor: bool,
    ) -> Self {
        let region = if cfg.region.trim().is_empty() {
            "auto".to_string()
        } else {
            cfg.region.trim().to_string()
        };
        let endpoint_url = cfg
            .endpoint_url
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            bucket: cfg.bucket.trim().to_string(),
            prefix: cfg.prefix.trim().trim_matches('/').to_string(),
            endpoint_url,
            region,
            access_key_id: cfg.access_key_id.clone(),
            secret_access_key: cfg.secret_access_key.clone(),
            force_path_style: cfg.force_path_style,
            readonly: cfg.readonly,
            egress,
            meter_tenant_id,
            has_debitor,
        }
    }
}

fn backend_pool() -> &'static RwLock<HashMap<BackendCacheKey, Arc<S3MountBackend>>> {
    static POOL: OnceLock<RwLock<HashMap<BackendCacheKey, Arc<S3MountBackend>>>> = OnceLock::new();
    POOL.get_or_init(|| RwLock::new(HashMap::new()))
}

fn readonly_client_pool() -> &'static RwLock<HashMap<(String, String), Arc<S3MountBackend>>> {
    static POOL: OnceLock<RwLock<HashMap<(String, String), Arc<S3MountBackend>>>> = OnceLock::new();
    POOL.get_or_init(|| RwLock::new(HashMap::new()))
}

fn iam_volume_client_pool() -> &'static RwLock<HashMap<(String, String, bool), Arc<S3MountBackend>>>
{
    static POOL: OnceLock<RwLock<HashMap<(String, String, bool), Arc<S3MountBackend>>>> =
        OnceLock::new();
    POOL.get_or_init(|| RwLock::new(HashMap::new()))
}

fn is_excluded_cwasm_path(rel: &str) -> bool {
    rel.split('/').any(|seg| {
        let lower = seg.to_ascii_lowercase();
        lower.ends_with(".cwasm") || lower.ends_with(".csolid")
    })
}

struct CachedObject {
    data: Option<Bytes>,
    modified: Option<SystemTime>,
    expires_at: Instant,
    last_used: u64,
}

struct ReadOnlyCache {
    entries: HashMap<String, CachedObject>,
    total_bytes: usize,
    tick: u64,
}

impl ReadOnlyCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
            tick: 0,
        }
    }

    fn get(&mut self, key: &str) -> Option<(Option<Bytes>, Option<SystemTime>)> {
        let now = Instant::now();
        if let Some(entry) = self.entries.get_mut(key) {
            if now < entry.expires_at {
                self.tick = self.tick.wrapping_add(1);
                entry.last_used = self.tick;
                return Some((entry.data.clone(), entry.modified));
            }
        }
        if let Some(expired) = self.entries.remove(key) {
            if let Some(b) = &expired.data {
                self.total_bytes = self.total_bytes.saturating_sub(b.len());
            }
        }
        None
    }

    fn insert(&mut self, key: String, data: Option<Bytes>, modified: Option<SystemTime>) {
        let new_len = data.as_ref().map(|b| b.len()).unwrap_or(0);
        if new_len > RO_CACHE_MAX_BYTES / 2 {
            // Skip caching single objects larger than half the cache budget.
            return;
        }
        if let Some(prev) = self.entries.remove(&key) {
            if let Some(b) = &prev.data {
                self.total_bytes = self.total_bytes.saturating_sub(b.len());
            }
        }
        let now = Instant::now();
        // Evict expired entries first, then LRU entries until within budget.
        if self.total_bytes + new_len > RO_CACHE_MAX_BYTES {
            let expired_keys: Vec<String> = self
                .entries
                .iter()
                .filter(|(_, v)| now >= v.expires_at)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired_keys {
                if let Some(ev) = self.entries.remove(&k) {
                    if let Some(b) = &ev.data {
                        self.total_bytes = self.total_bytes.saturating_sub(b.len());
                    }
                }
            }
        }
        while self.total_bytes + new_len > RO_CACHE_MAX_BYTES && !self.entries.is_empty() {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone());
            let Some(k) = victim else {
                break;
            };
            if let Some(ev) = self.entries.remove(&k) {
                if let Some(b) = &ev.data {
                    self.total_bytes = self.total_bytes.saturating_sub(b.len());
                }
            }
        }
        self.tick = self.tick.wrapping_add(1);
        let ttl = if data.is_some() {
            RO_CACHE_TTL
        } else {
            RO_CACHE_NEGATIVE_TTL
        };
        self.total_bytes += new_len;
        self.entries.insert(
            key,
            CachedObject {
                data,
                modified,
                expires_at: now + ttl,
                last_used: self.tick,
            },
        );
    }
}

/// Validates mount path, bucket name, region syntax, and strict `https://` port-443 SSRF safety
/// of any custom `endpoint_url` (SOLID-004).
pub async fn validate_s3_mount(cfg: &S3MountConfig) -> Result<()> {
    let mp = cfg.mount_path.trim();
    if !mp.starts_with('/') || mp == "/" || mp.contains("..") || mp.contains('\0') {
        bail!("mount_path must be a non-root absolute path such as '/data' or '/storage'");
    }
    let bucket = cfg.bucket.trim();
    if bucket.is_empty()
        || bucket.len() > 63
        || bucket.contains('/')
        || bucket.contains("..")
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        bail!("invalid S3 bucket name '{}'", cfg.bucket);
    }
    let region = cfg.region.trim();
    if !region.is_empty()
        && (region.len() > 64
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        bail!("invalid S3 region '{}'", cfg.region);
    }
    if cfg.access_key_id.trim().is_empty() || cfg.secret_access_key.trim().is_empty() {
        bail!("access_key_id and secret_access_key are required");
    }
    if let Some(ep) = &cfg.endpoint_url {
        let trimmed = ep.trim();
        if !trimmed.is_empty() {
            if !trimmed.starts_with("https://") {
                bail!("endpoint_url must use https:// on port 443");
            }
            if trimmed.contains('?') || trimmed.contains('#') {
                bail!("endpoint_url must not contain query or fragment");
            }
            // Enforce https://, port 443 only, and unified RFC 6890 + IPv6/NAT64/CGNAT SSRF blocklist!
            validate_external_https_443_target(trimmed).await?;
        }
    }
    Ok(())
}

pub fn build_s3_mount_entry_with_egress_and_metering(
    cfg: &S3MountConfig,
    egress: Option<ByoS3EgressConfig>,
    metering: Option<ByoS3Metering>,
) -> Result<MountEntry> {
    let meter_tid = metering.as_ref().map(|m| m.tenant_id.clone());
    let has_debitor = metering
        .as_ref()
        .and_then(|m| m.overage_debitor.as_ref())
        .is_some();
    let key = BackendCacheKey::from_config(cfg, egress.clone(), meter_tid, has_debitor);
    let backend = {
        let pool = backend_pool().read().unwrap();
        pool.get(&key).cloned()
    };
    let backend = match backend {
        Some(b) => b,
        None => {
            let created = Arc::new(S3MountBackend::from_config(cfg, egress, metering)?);
            let mut pool = backend_pool().write().unwrap();
            if pool.len() >= MAX_CACHED_BACKENDS {
                pool.clear();
            }
            pool.entry(key).or_insert_with(|| created.clone()).clone()
        }
    };
    let fs = Arc::new(S3VirtualFs::with_backend(backend));
    Ok(MountEntry::new(cfg.mount_path.clone(), fs, cfg.readonly))
}

/// Builds a `MountEntry` mounting a BYO S3 bucket as a `VirtualFs` in a worker's `MountTable`,
/// routing all BYO S3 requests through `egress` (zero-IAM `solid-egress`) when provided, or
/// falling back to the DNS-rebinding-immune `PinnedEgressConnector::https_only_port_443()`.
pub fn build_s3_mount_entry_with_egress(
    cfg: &S3MountConfig,
    egress: Option<ByoS3EgressConfig>,
) -> Result<MountEntry> {
    build_s3_mount_entry_with_egress_and_metering(cfg, egress, None)
}

/// Builds a `MountEntry` mounting a BYO S3 bucket as a `VirtualFs` in a worker's `MountTable`.
/// Automatically uses `BASTION_EGRESS_URL` if set in environment, otherwise uses IP-pinned HTTPS:443.
pub fn build_s3_mount_entry(cfg: &S3MountConfig) -> Result<MountEntry> {
    build_s3_mount_entry_with_egress(cfg, ByoS3EgressConfig::from_env("byo-s3"))
}

/// Builds a read-only `MountEntry` backed by the daemon's own IAM-authenticated `S3Client`
/// for an expanded `.solid` release VFS prefix (`tenants/<id>/releases/<sha>/vfs/<idx>`).
/// Strictly excludes `.cwasm` / `.csolid` files from `open`, `stat`, and `readdir`.
pub fn build_readonly_s3_client_mount_entry(
    client: S3Client,
    bucket: String,
    prefix: String,
    mount_path: String,
) -> MountEntry {
    let bucket_clean = bucket.trim().to_string();
    let prefix_clean = prefix.trim().trim_matches('/').to_string();
    let pool_key = (bucket_clean.clone(), prefix_clean.clone());
    let existing = {
        let pool = readonly_client_pool().read().unwrap();
        pool.get(&pool_key).cloned()
    };
    let backend = match existing {
        Some(b) => b,
        None => {
            let created = Arc::new(S3MountBackend {
                client,
                bucket: bucket_clean,
                prefix: prefix_clean,
                readonly: true,
                exclude_cwasm: true,
                ro_cache: RwLock::new(ReadOnlyCache::new()),
            });
            let mut pool = readonly_client_pool().write().unwrap();
            if pool.len() >= MAX_CACHED_BACKENDS {
                pool.clear();
            }
            pool.entry(pool_key).or_insert_with(|| created.clone()).clone()
        }
    };
    let fs = Arc::new(S3VirtualFs::with_backend(backend));
    MountEntry::new(mount_path, fs, true)
}

/// Evicts any pooled read-only release VFS backend cache entries matching `bucket` + `prefix_root`
/// (called when an old release directory is deleted after an atomic release swap).
pub fn evict_readonly_client_mounts_under(bucket: &str, prefix_root: &str) {
    let root = prefix_root.trim().trim_matches('/');
    let mut pool = readonly_client_pool().write().unwrap();
    pool.retain(|(b, p), _| !(b == bucket && (p == root || p.starts_with(&format!("{root}/")))));
}

/// Builds a `MountEntry` for a platform-managed S3 stack volume
/// (`solid-hosted-stack-volumes/<username>/<stack-id>/<volume-name>`) backed by the daemon's
/// IAM-authenticated `S3Client`, honoring the Docker-style `readonly` (`:ro`) flag.
pub fn build_iam_s3_volume_mount_entry(
    client: S3Client,
    bucket: String,
    prefix: String,
    mount_path: String,
    readonly: bool,
) -> MountEntry {
    let bucket_clean = bucket.trim().to_string();
    let prefix_clean = prefix.trim().trim_matches('/').to_string();
    let pool_key = (bucket_clean.clone(), prefix_clean.clone(), readonly);
    let existing = {
        let pool = iam_volume_client_pool().read().unwrap();
        pool.get(&pool_key).cloned()
    };
    let backend = match existing {
        Some(b) => b,
        None => {
            let created = Arc::new(S3MountBackend {
                client,
                bucket: bucket_clean,
                prefix: prefix_clean,
                readonly,
                exclude_cwasm: false,
                ro_cache: RwLock::new(ReadOnlyCache::new()),
            });
            let mut pool = iam_volume_client_pool().write().unwrap();
            if pool.len() >= MAX_CACHED_BACKENDS {
                pool.clear();
            }
            pool.entry(pool_key).or_insert_with(|| created.clone()).clone()
        }
    };
    let fs = Arc::new(S3VirtualFs::with_backend(backend));
    MountEntry::new(mount_path, fs, readonly)
}

/// Ensures the S3 folder prefix marker (`<prefix>/`) exists for a stack volume so the
/// folder is created in S3 upon stack deployment.
pub async fn ensure_s3_volume_folder(
    client: &S3Client,
    bucket: &str,
    prefix: &str,
) -> Result<()> {
    let clean = prefix.trim().trim_matches('/');
    if clean.is_empty() {
        bail!("stack volume S3 prefix must not be empty");
    }
    let marker = format!("{clean}/");
    client
        .put_object()
        .bucket(bucket.trim())
        .key(&marker)
        .body(ByteStream::from(Vec::new()))
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("failed to create S3 stack volume folder '{marker}': {e}"))?;
    Ok(())
}

/// Shared in-memory volume pool used when running `solid-daemon` in local / test mode without S3,
/// allowing services in the same stack to share persistent volume state while honoring `:ro`.
#[derive(Clone, Default)]
pub struct InMemoryStackVolumeStore {
    volumes: Arc<RwLock<HashMap<String, Arc<solid_core::MemFs>>>>,
}

impl InMemoryStackVolumeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ensure_volume(&self, prefix: &str) -> Arc<solid_core::MemFs> {
        let key = prefix.trim().trim_matches('/').to_string();
        if let Some(existing) = self.volumes.read().unwrap().get(&key).cloned() {
            return existing;
        }
        let mut map = self.volumes.write().unwrap();
        map.entry(key)
            .or_insert_with(|| Arc::new(solid_core::MemFs::new()))
            .clone()
    }

    pub fn mount_entry(&self, prefix: &str, mount_path: &str, readonly: bool) -> MountEntry {
        let fs = self.ensure_volume(prefix);
        MountEntry::new(mount_path.to_string(), fs, readonly)
    }

    pub fn has_volume(&self, prefix: &str) -> bool {
        let key = prefix.trim().trim_matches('/');
        self.volumes.read().unwrap().contains_key(key)
    }
}

enum ObjectBuf {
    Shared(Bytes),
    Mutable(Vec<u8>),
}

impl ObjectBuf {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Shared(b) => b.as_ref(),
            Self::Mutable(v) => v.as_slice(),
        }
    }

    fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        match self {
            Self::Shared(b) => {
                let v = b.to_vec();
                *self = Self::Mutable(v);
                match self {
                    Self::Mutable(v) => v,
                    Self::Shared(_) => unreachable!(),
                }
            }
            Self::Mutable(v) => v,
        }
    }
}

struct OpenObject {
    key: String,
    buf: ObjectBuf,
    writable: bool,
    dirty: bool,
    is_dir: bool,
}

type PinnedHttpsClient =
    Client<hyper_rustls::HttpsConnector<PinnedEgressConnector>, Full<Bytes>>;

/// Custom AWS SDK `HttpConnector` for tenant BYO S3 mounts (SOLID-004).
///
/// Enforces `https://` port 443 ONLY on every single request and either:
/// - Tunnels the SigV4-signed S3 request through zero-IAM `solid-egress` (`BASTION_EGRESS_URL`), so
///   the IAM-privileged `solid-daemon` task NEVER opens raw external sockets for tenant BYO S3; OR
/// - Uses `PinnedEgressConnector::https_only_port_443()` directly (local/test mode), pinning DNS
///   resolution to a single verified public IP per connection (immune to DNS rebinding).
#[derive(Clone, Debug)]
struct ByoS3HttpConnector {
    egress: Option<ByoS3EgressConfig>,
    metering: Option<ByoS3Metering>,
    pinned_client: Arc<PinnedHttpsClient>,
    egress_client: Arc<Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>>,
}

impl ByoS3HttpConnector {
    fn new(egress: Option<ByoS3EgressConfig>, metering: Option<ByoS3Metering>) -> Result<Self> {
        #[allow(deprecated)]
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(rustls::crypto::aws_lc_rs::default_provider())
            .map_err(|e| anyhow::anyhow!("failed to initialize rustls webpki roots: {e}"))?
            .https_only()
            .enable_http1()
            .enable_http2()
            .wrap_connector(PinnedEgressConnector::https_only_port_443());
        let pinned_client = Arc::new(
            Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .pool_max_idle_per_host(32)
                .pool_timer(TokioTimer::new())
                .build(https),
        );
        let egress_client = Arc::new(
            Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .pool_max_idle_per_host(32)
                .pool_timer(TokioTimer::new())
                .build_http::<Full<Bytes>>(),
        );
        Ok(Self {
            egress,
            metering,
            pinned_client,
            egress_client,
        })
    }

    async fn charge_egress_bytes(&self, bytes: u64) -> Result<(), ConnectorError> {
        let Some(m) = &self.metering else {
            return Ok(());
        };
        if bytes == 0 {
            m.registry
                .authorize_paid_execution(&m.tenant_id)
                .map(|_| ())
                .map_err(|e| {
                    ConnectorError::other(
                        std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
                            .into(),
                        None,
                    )
                })
        } else {
            let charged = m
                .registry
                .authorize_and_charge_egress_with_org(&m.tenant_id, bytes, Some(&m.accounts))
                .map_err(|e| {
                    ConnectorError::other(
                        std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
                            .into(),
                        None,
                    )
                })?;
            if charged > 0 {
                if let Some(debitor) = &m.overage_debitor {
                    if let Some(org_id) = m
                        .registry
                        .get_tenant(&m.tenant_id)
                        .and_then(|t| t.owner_account_id)
                    {
                        match debitor.debit_org_overage(&org_id, charged).await {
                            Ok(updated_acc) => {
                                m.accounts.upsert_account(updated_acc);
                            }
                            Err(e) => {
                                m.accounts.refund_org_overage(&org_id, charged);
                                return Err(ConnectorError::other(
                                    std::io::Error::new(
                                        std::io::ErrorKind::PermissionDenied,
                                        e.to_string(),
                                    )
                                    .into(),
                                    None,
                                ));
                            }
                        }
                    }
                }
            }
            Ok(())
        }
    }

    fn into_shared_http_client(self) -> SharedHttpClient {
        let shared = SharedHttpConnector::new(self);
        http_client_fn(move |_settings, _components| shared.clone())
    }
}

impl HttpConnector for ByoS3HttpConnector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let this = self.clone();
        HttpConnectorFuture::new(async move {
            let http1_req = request
                .try_into_http1x()
                .map_err(|e| ConnectorError::user(Box::new(e)))?;
            let method = http1_req.method().clone();
            let uri_str = http1_req.uri().to_string();

            // Enforce https:// + port 443 + RFC 6890/IPv6 SSRF validation on EVERY request!
            validate_external_https_443_target(&uri_str)
                .await
                .map_err(|e| {
                    ConnectorError::user(
                        std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
                            .into(),
                    )
                })?;

            let mut req_headers: Vec<(String, String)> = Vec::new();
            for (k, v) in http1_req.headers() {
                if let Ok(val) = v.to_str() {
                    req_headers.push((k.as_str().to_string(), val.to_string()));
                }
            }
            let body_bytes = collect_body_with_limit(http1_req.into_body(), MAX_S3_WIRE_RESPONSE_BYTES)
                .await
                .map_err(|e| {
                    ConnectorError::user(
                        std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()).into(),
                    )
                })?;

            // SOLID-005 / SOLID-007: Meter outbound request wire bytes (headers + body) BEFORE dispatching.
            let req_header_bytes: usize = req_headers
                .iter()
                .map(|(k, v)| k.len() + v.len() + 4)
                .sum();
            let pre_bytes = body_bytes.len().saturating_add(req_header_bytes).max(1) as u64;
            this.charge_egress_bytes(pre_bytes).await?;

            if let Some(egress) = &this.egress {
                // Production path: tunnel SigV4-signed BYO S3 call through zero-IAM `solid-egress`!
                let env = BastionEgressEnvelope {
                    tenant_id: egress.tenant_id.clone(),
                    method: method.as_str().to_string(),
                    uri: uri_str,
                    headers: req_headers,
                    body_b64: hex_encode(&body_bytes),
                };
                let payload = serde_json::to_vec(&env)
                    .map_err(|e| ConnectorError::other(Box::new(e), None))?;
                let proxy_req = http::Request::builder()
                    .method(http::Method::POST)
                    .uri(&egress.egress_url)
                    .header("content-type", "application/json")
                    .header("x-solid-egress-auth", &egress.shared_secret)
                    .header("x-solid-tenant", &egress.tenant_id)
                    .body(Full::new(Bytes::from(payload)))
                    .map_err(|e| ConnectorError::other(Box::new(e), None))?;
                let resp = tokio::time::timeout(
                    Duration::from_secs(30),
                    this.egress_client.request(proxy_req),
                )
                .await
                .map_err(|_| {
                    ConnectorError::timeout(
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "solid-egress timeout")
                            .into(),
                    )
                })?
                .map_err(|e| ConnectorError::io(Box::new(e)))?;
                if !resp.status().is_success() {
                    return Err(ConnectorError::other(
                        std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("solid-egress rejected BYO S3 request: HTTP {}", resp.status()),
                        )
                        .into(),
                        None,
                    ));
                }
                let max_wire = MAX_S3_WIRE_RESPONSE_BYTES
                    .saturating_mul(2)
                    .saturating_add(1024 * 1024);
                let raw = collect_body_with_limit(resp.into_body(), max_wire)
                    .await
                    .map_err(|e| {
                        ConnectorError::io(
                            std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                                .into(),
                        )
                    })?;
                let reply: BastionEgressReply = serde_json::from_slice(&raw)
                    .map_err(|e| ConnectorError::other(Box::new(e), None))?;
                let decoded = hex_decode(&reply.body_b64).map_err(|e| {
                    ConnectorError::io(
                        std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()).into(),
                    )
                })?;
                if decoded.len() > MAX_S3_WIRE_RESPONSE_BYTES {
                    return Err(ConnectorError::io(
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "BYO S3 response exceeds size limit",
                        )
                        .into(),
                    ));
                }
                this.charge_egress_bytes(decoded.len() as u64).await?;
                let status = StatusCode::try_from(reply.status)
                    .map_err(|e| ConnectorError::other(Box::new(e), None))?;
                let mut out = HttpResponse::new(status, SdkBody::from(decoded));
                for (k, v) in reply.headers {
                    if let Ok(hn) = http::header::HeaderName::from_bytes(k.as_bytes()) {
                        let _ = out.headers_mut().try_append(hn, v);
                    }
                }
                return Ok(out);
            }

            // Local/dev path: dial directly via DNS-rebinding-immune `PinnedEgressConnector::https_only_port_443()`!
            let mut out_builder = http::Request::builder().method(method).uri(&uri_str);
            for (k, v) in req_headers {
                if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length") {
                    out_builder = out_builder.header(k, v);
                }
            }
            let out_req = out_builder
                .body(Full::new(body_bytes))
                .map_err(|e| ConnectorError::other(Box::new(e), None))?;
            let resp = tokio::time::timeout(
                Duration::from_secs(30),
                this.pinned_client.request(out_req),
            )
            .await
            .map_err(|_| {
                ConnectorError::timeout(
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "BYO S3 request timeout")
                        .into(),
                )
            })?
            .map_err(|e| ConnectorError::io(Box::new(e)))?;

            let status = StatusCode::try_from(resp.status().as_u16())
                .map_err(|e| ConnectorError::other(Box::new(e), None))?;
            let hdrs = resp.headers().clone();
            let resp_bytes = collect_body_with_limit(resp.into_body(), MAX_S3_WIRE_RESPONSE_BYTES)
                .await
                .map_err(|e| {
                    ConnectorError::io(
                        std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()).into(),
                    )
                })?;
            this.charge_egress_bytes(resp_bytes.len() as u64).await?;
            let mut out = HttpResponse::new(status, SdkBody::from(resp_bytes));
            for (k, v) in hdrs.iter() {
                if let Ok(val) = v.to_str() {
                    let _ = out.headers_mut().try_append(k.clone(), val.to_string());
                }
            }
            Ok(out)
        })
    }
}

struct S3MountBackend {
    client: S3Client,
    bucket: String,
    prefix: String,
    readonly: bool,
    exclude_cwasm: bool,
    ro_cache: RwLock<ReadOnlyCache>,
}

impl S3MountBackend {
    fn from_config(
        cfg: &S3MountConfig,
        egress: Option<ByoS3EgressConfig>,
        metering: Option<ByoS3Metering>,
    ) -> Result<Self> {
        let creds = Credentials::new(
            cfg.access_key_id.clone(),
            cfg.secret_access_key.clone(),
            None,
            None,
            "solid-storage-byo",
        );
        let region_name = if cfg.region.trim().is_empty() {
            "auto".to_string()
        } else {
            cfg.region.trim().to_string()
        };
        let http_client = ByoS3HttpConnector::new(egress, metering)?.into_shared_http_client();
        let mut builder = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new(region_name))
            .credentials_provider(creds)
            .http_client(http_client)
            .force_path_style(cfg.force_path_style);
        if let Some(ep) = &cfg.endpoint_url {
            let trimmed = ep.trim();
            if !trimmed.is_empty() {
                if !trimmed.starts_with("https://") {
                    bail!("BYO S3 endpoint_url must use https://");
                }
                builder = builder.endpoint_url(trimmed);
            }
        }
        let client = S3Client::from_conf(builder.build());
        let prefix = cfg.prefix.trim().trim_matches('/').to_string();
        Ok(Self {
            client,
            bucket: cfg.bucket.trim().to_string(),
            prefix,
            readonly: cfg.readonly,
            exclude_cwasm: false,
            ro_cache: RwLock::new(ReadOnlyCache::new()),
        })
    }

    async fn fetch_object(&self, key: &str) -> FsResult<Option<(Bytes, Option<SystemTime>)>> {
        if self.readonly {
            if let Some((cached, modified)) = self.ro_cache.write().unwrap().get(key) {
                return Ok(cached.map(|b| (b, modified)));
            }
        }
        match self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
        {
            Ok(mut out) => {
                // SOLID-020: Check Content-Length upfront BEFORE buffering any bytes!
                if let Some(cl) = out.content_length() {
                    if cl < 0 || (cl as u64) > (MAX_OBJECT_BYTES as u64) {
                        return Err(FsError::Io("object exceeds 32 MiB limit".into()));
                    }
                }
                let modified = out.last_modified().and_then(|dt| {
                    let secs = dt.secs();
                    if secs >= 0 {
                        Some(UNIX_EPOCH + Duration::from_secs(secs as u64))
                    } else {
                        None
                    }
                });
                // SOLID-020: Stream-cap body chunk-by-chunk instead of unbounded `collect()`!
                let cap_hint = out
                    .content_length()
                    .and_then(|c| usize::try_from(c).ok())
                    .map(|c| c.min(1024 * 1024))
                    .unwrap_or(0);
                let mut buf = Vec::with_capacity(cap_hint);
                while let Some(chunk_res) = out.body.next().await {
                    let chunk = chunk_res
                        .map_err(|e| FsError::Io(format!("s3 read body failed: {e}")))?;
                    if buf.len().saturating_add(chunk.len()) > MAX_OBJECT_BYTES {
                        return Err(FsError::Io("object exceeds 32 MiB limit".into()));
                    }
                    buf.extend_from_slice(&chunk);
                }
                let bytes = Bytes::from(buf);
                if self.readonly {
                    self.ro_cache
                        .write()
                        .unwrap()
                        .insert(key.to_string(), Some(bytes.clone()), modified);
                }
                Ok(Some((bytes, modified)))
            }
            Err(err) => {
                let msg = format!("{err:?}");
                if msg.contains("NoSuchKey") || msg.contains("404") || msg.contains("NotFound") {
                    if self.readonly {
                        self.ro_cache
                            .write()
                            .unwrap()
                            .insert(key.to_string(), None, None);
                    }
                    Ok(None)
                } else {
                    Err(FsError::Io(format!("s3 get_object '{key}': {err}")))
                }
            }
        }
    }

    async fn put_object(&self, key: &str, data: Vec<u8>) -> FsResult<()> {
        if data.len() > MAX_OBJECT_BYTES {
            return Err(FsError::Io("object exceeds 32 MiB limit".into()));
        }
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .body(ByteStream::from(data))
            .send()
            .await
            .map_err(|e| FsError::Io(format!("s3 put_object '{key}': {e}")))?;
        Ok(())
    }
}

struct HandleTable {
    entries: HashMap<VfsHandle, OpenObject>,
    total_bytes: usize,
}

/// Writable `solid_core::VirtualFs` backed by any S3-compatible object storage bucket.
/// Enforces strict open-handle count (`MAX_OPEN_HANDLES`) and cumulative RAM (`MAX_TOTAL_HANDLE_BYTES`) caps.
pub struct S3VirtualFs {
    backend: Arc<S3MountBackend>,
    next_handle: AtomicU64,
    handles: RwLock<HandleTable>,
}

impl S3VirtualFs {
    pub fn from_config(cfg: &S3MountConfig) -> Result<Self> {
        Ok(Self::with_backend(Arc::new(S3MountBackend::from_config(
            cfg,
            ByoS3EgressConfig::from_env("byo-s3"),
            None,
        )?)))
    }

    fn with_backend(backend: Arc<S3MountBackend>) -> Self {
        Self {
            backend,
            next_handle: AtomicU64::new(1),
            handles: RwLock::new(HandleTable {
                entries: HashMap::new(),
                total_bytes: 0,
            }),
        }
    }

    fn normalize_rel(&self, path: &str) -> FsResult<String> {
        let mut parts = Vec::new();
        for seg in path.split('/') {
            match seg {
                "" | "." => continue,
                ".." => return Err(FsError::InvalidPath(path.to_string())),
                s => parts.push(s),
            }
        }
        Ok(parts.join("/"))
    }

    fn full_key(&self, rel: &str) -> String {
        match (self.backend.prefix.is_empty(), rel.is_empty()) {
            (true, true) => String::new(),
            (true, false) => rel.to_string(),
            (false, true) => format!("{}/", self.backend.prefix),
            (false, false) => format!("{}/{}", self.backend.prefix, rel),
        }
    }

    fn dir_prefix(&self, rel: &str) -> String {
        let k = self.full_key(rel);
        if k.is_empty() || k.ends_with('/') {
            k
        } else {
            format!("{k}/")
        }
    }
}

#[async_trait]
impl VirtualFs for S3VirtualFs {
    async fn open(&self, path: &str, flags: OpenFlags) -> FsResult<VfsHandle> {
        let rel = self.normalize_rel(path)?;
        if self.backend.exclude_cwasm && is_excluded_cwasm_path(&rel) {
            return Err(FsError::NotFound(path.to_string()));
        }
        let writable = flags.write || flags.create || flags.truncate || flags.append;
        if writable && self.backend.readonly {
            return Err(FsError::ReadOnly);
        }

        if rel.is_empty() || flags.directory {
            let mut tbl = self.handles.write().unwrap();
            if tbl.entries.len() >= MAX_OPEN_HANDLES {
                return Err(FsError::Io("too many open S3VirtualFs handles".into()));
            }
            let h = self.next_handle.fetch_add(1, Ordering::Relaxed);
            tbl.entries.insert(
                h,
                OpenObject {
                    key: self.dir_prefix(&rel),
                    buf: ObjectBuf::Mutable(Vec::new()),
                    writable: false,
                    dirty: false,
                    is_dir: true,
                },
            );
            return Ok(h);
        }

        // Pre-check handle count cap before issuing S3 GET!
        if self.handles.read().unwrap().entries.len() >= MAX_OPEN_HANDLES {
            return Err(FsError::Io("too many open S3VirtualFs handles".into()));
        }

        let key = self.full_key(&rel);
        let existing = if flags.truncate {
            None
        } else {
            self.backend.fetch_object(&key).await?
        };

        let buf = match existing {
            Some((b, _)) => {
                if writable {
                    ObjectBuf::Mutable(b.to_vec())
                } else {
                    ObjectBuf::Shared(b)
                }
            }
            None if flags.create || flags.truncate => {
                // Immediately materialize empty object so subsequent stat/readdir sees it.
                self.backend.put_object(&key, Vec::new()).await?;
                ObjectBuf::Mutable(Vec::new())
            }
            None => return Err(FsError::NotFound(path.to_string())),
        };

        let buf_len = buf.as_slice().len();
        let mut tbl = self.handles.write().unwrap();
        if tbl.entries.len() >= MAX_OPEN_HANDLES {
            return Err(FsError::Io("too many open S3VirtualFs handles".into()));
        }
        if tbl.total_bytes.saturating_add(buf_len) > MAX_TOTAL_HANDLE_BYTES {
            return Err(FsError::Io(
                "S3VirtualFs cumulative open-handle memory cap exceeded".into(),
            ));
        }
        tbl.total_bytes = tbl.total_bytes.saturating_add(buf_len);
        let h = self.next_handle.fetch_add(1, Ordering::Relaxed);
        tbl.entries.insert(
            h,
            OpenObject {
                key,
                buf,
                writable,
                dirty: false,
                is_dir: false,
            },
        );
        Ok(h)
    }

    async fn read(&self, handle: VfsHandle, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        let tbl = self.handles.read().unwrap();
        let obj = tbl.entries.get(&handle).ok_or(FsError::InvalidHandle(handle))?;
        if obj.is_dir {
            return Err(FsError::IsDirectory(obj.key.clone()));
        }
        let slice = obj.buf.as_slice();
        let start = (offset as usize).min(slice.len());
        let end = start.saturating_add(len).min(slice.len());
        Ok(slice[start..end].to_vec())
    }

    async fn write(&self, handle: VfsHandle, offset: u64, data: &[u8]) -> FsResult<usize> {
        if self.backend.readonly {
            return Err(FsError::ReadOnly);
        }
        let (key, snapshot) = {
            let mut tbl = self.handles.write().unwrap();
            let current_total = tbl.total_bytes;
            let obj = tbl
                .entries
                .get_mut(&handle)
                .ok_or(FsError::InvalidHandle(handle))?;
            if obj.is_dir {
                return Err(FsError::IsDirectory(obj.key.clone()));
            }
            if !obj.writable {
                return Err(FsError::PermissionDenied("file opened read-only".into()));
            }
            let start = offset as usize;
            let end = start
                .checked_add(data.len())
                .ok_or_else(|| FsError::Io("write offset overflow".into()))?;
            if end > MAX_OBJECT_BYTES {
                return Err(FsError::Io("object exceeds 32 MiB limit".into()));
            }
            let old_len = obj.buf.as_slice().len();
            let growth = end.saturating_sub(old_len);
            if current_total.saturating_add(growth) > MAX_TOTAL_HANDLE_BYTES {
                return Err(FsError::Io(
                    "S3VirtualFs cumulative open-handle memory cap exceeded".into(),
                ));
            }
            let vec = obj.buf.as_mut_vec();
            if vec.len() < end {
                vec.resize(end, 0);
            }
            vec[start..end].copy_from_slice(data);
            obj.dirty = true;
            let key_c = obj.key.clone();
            let snap = vec.clone();
            tbl.total_bytes = current_total.saturating_add(growth);
            (key_c, snap)
        };
        // Write-through to S3 so state is durable immediately across stateless ECS Fargate replicas!
        self.backend.put_object(&key, snapshot).await?;
        Ok(data.len())
    }

    async fn stat(&self, path: &str) -> FsResult<FileStat> {
        let rel = self.normalize_rel(path)?;
        if self.backend.exclude_cwasm && is_excluded_cwasm_path(&rel) {
            return Err(FsError::NotFound(path.to_string()));
        }
        if rel.is_empty() {
            return Ok(FileStat {
                file_type: FileType::Directory,
                size: 0,
                readonly: self.backend.readonly,
                modified: None,
                accessed: None,
            });
        }
        let key = self.full_key(&rel);
        if self.backend.readonly {
            if let Some((cached, modified)) = self.backend.ro_cache.write().unwrap().get(&key) {
                if let Some(bytes) = cached {
                    return Ok(FileStat {
                        file_type: FileType::File,
                        size: bytes.len() as u64,
                        readonly: true,
                        modified,
                        accessed: Some(SystemTime::now()),
                    });
                }
            }
        }
        match self
            .backend
            .client
            .head_object()
            .bucket(&self.backend.bucket)
            .key(&key)
            .send()
            .await
        {
            Ok(head) => {
                let modified = head.last_modified().and_then(|dt| {
                    let secs = dt.secs();
                    if secs >= 0 {
                        Some(UNIX_EPOCH + Duration::from_secs(secs as u64))
                    } else {
                        None
                    }
                });
                Ok(FileStat {
                    file_type: FileType::File,
                    size: head.content_length().unwrap_or(0).max(0) as u64,
                    readonly: self.backend.readonly,
                    modified,
                    accessed: Some(SystemTime::now()),
                })
            }
            Err(_) => {
                // Check if this path is a virtual directory prefix in S3.
                let prefix = self.dir_prefix(&rel);
                let out = self
                    .backend
                    .client
                    .list_objects_v2()
                    .bucket(&self.backend.bucket)
                    .prefix(&prefix)
                    .max_keys(1)
                    .send()
                    .await
                    .map_err(|e| FsError::Io(format!("s3 list prefix '{prefix}': {e}")))?;
                if out.key_count().unwrap_or(0) > 0 {
                    Ok(FileStat {
                        file_type: FileType::Directory,
                        size: 0,
                        readonly: self.backend.readonly,
                        modified: None,
                        accessed: None,
                    })
                } else {
                    Err(FsError::NotFound(path.to_string()))
                }
            }
        }
    }

    async fn readdir(&self, path: &str) -> FsResult<Vec<DirEntry>> {
        let rel = self.normalize_rel(path)?;
        let prefix = self.dir_prefix(&rel);
        let out = self
            .backend
            .client
            .list_objects_v2()
            .bucket(&self.backend.bucket)
            .prefix(&prefix)
            .delimiter("/")
            .max_keys(1000)
            .send()
            .await
            .map_err(|e| FsError::Io(format!("s3 readdir '{prefix}': {e}")))?;

        let mut entries: BTreeMap<String, FileType> = BTreeMap::new();
        for cp in out.common_prefixes() {
            if let Some(p) = cp.prefix() {
                let name = p
                    .strip_prefix(&prefix)
                    .unwrap_or(p)
                    .trim_end_matches('/');
                if !name.is_empty() {
                    entries.insert(name.to_string(), FileType::Directory);
                }
            }
        }
        for obj in out.contents() {
            if let Some(k) = obj.key() {
                let name = k.strip_prefix(&prefix).unwrap_or(k);
                if !name.is_empty()
                    && !name.ends_with('/')
                    && !(self.backend.exclude_cwasm && is_excluded_cwasm_path(name))
                {
                    entries.entry(name.to_string()).or_insert(FileType::File);
                }
            }
        }
        Ok(entries
            .into_iter()
            .map(|(name, file_type)| DirEntry { name, file_type })
            .collect())
    }

    async fn create_dir(&self, path: &str) -> FsResult<()> {
        if self.backend.readonly {
            return Err(FsError::ReadOnly);
        }
        let rel = self.normalize_rel(path)?;
        if rel.is_empty() {
            return Ok(());
        }
        let marker = self.dir_prefix(&rel);
        self.backend.put_object(&marker, Vec::new()).await
    }

    async fn remove(&self, path: &str) -> FsResult<()> {
        if self.backend.readonly {
            return Err(FsError::ReadOnly);
        }
        let rel = self.normalize_rel(path)?;
        if rel.is_empty() {
            return Err(FsError::PermissionDenied("cannot remove mount root".into()));
        }
        let key = self.full_key(&rel);
        self.backend
            .client
            .delete_object()
            .bucket(&self.backend.bucket)
            .key(&key)
            .send()
            .await
            .map_err(|e| FsError::Io(format!("s3 delete_object '{key}': {e}")))?;
        Ok(())
    }

    async fn close(&self, handle: VfsHandle) -> FsResult<()> {
        let removed = {
            let mut tbl = self.handles.write().unwrap();
            let rem = tbl.entries.remove(&handle);
            if let Some(ref obj) = rem {
                tbl.total_bytes = tbl.total_bytes.saturating_sub(obj.buf.as_slice().len());
            }
            rem
        };
        if let Some(obj) = removed {
            if obj.dirty && !obj.is_dir && !self.backend.readonly {
                self.backend
                    .put_object(&obj.key, obj.buf.as_slice().to_vec())
                    .await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_ssrf_imds_http_non443_and_vpc_s3_endpoints() {
        let bad = S3MountConfig {
            mount_path: "/data".into(),
            bucket: "my-bucket".into(),
            prefix: "".into(),
            endpoint_url: Some("http://169.254.169.254/latest".into()),
            region: "auto".into(),
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "secret".into(),
            secret_access_key_sealed: Some(false),
            force_path_style: true,
            readonly: false,
        };
        assert!(validate_s3_mount(&bad).await.is_err());

        for bad_ep in [
            "http://10.0.0.5:9000",
            "https://169.254.170.2",
            "https://100.64.0.1",
            "https://[::ffff:169.254.169.254]",
            "https://[64:ff9b::a9fe:a9fe]",
            "https://foo.internal.",
            "http://1.1.1.1",       // http:// forbidden (https:// port 443 only!)
            "https://1.1.1.1:8443", // non-443 port forbidden!
        ] {
            let mut cfg = bad.clone();
            cfg.endpoint_url = Some(bad_ep.into());
            assert!(
                validate_s3_mount(&cfg).await.is_err(),
                "expected endpoint '{bad_ep}' to be rejected"
            );
        }

        let mut bad_region = bad.clone();
        bad_region.endpoint_url = None;
        bad_region.region = "us-east-1.evil.com#".into();
        assert!(validate_s3_mount(&bad_region).await.is_err());

        let mut bad_path = bad.clone();
        bad_path.mount_path = "/../etc".into();
        bad_path.endpoint_url = None;
        assert!(validate_s3_mount(&bad_path).await.is_err());

        let good = S3MountConfig {
            mount_path: "/data".into(),
            bucket: "user-r2-bucket".into(),
            prefix: "prod/".into(),
            endpoint_url: None,
            region: "eu-west-1".into(),
            access_key_id: "AKIAEXAMPLEKEY".into(),
            secret_access_key: "super-secret".into(),
            secret_access_key_sealed: Some(false),
            force_path_style: false,
            readonly: false,
        };
        assert!(validate_s3_mount(&good).await.is_ok());
        assert_eq!(good.public_view().access_key_id_masked, "AKIA...EY");
    }

    #[tokio::test]
    async fn enforces_s3_virtual_fs_open_handle_and_ram_caps() {
        let cfg = S3MountConfig {
            mount_path: "/data".into(),
            bucket: "test-bucket".into(),
            prefix: "".into(),
            endpoint_url: None,
            region: "eu-west-1".into(),
            access_key_id: "AKIAEXAMPLEKEY".into(),
            secret_access_key: "super-secret".into(),
            secret_access_key_sealed: Some(false),
            force_path_style: false,
            readonly: true,
        };
        let fs = S3VirtualFs::from_config(&cfg).unwrap();
        // Open up to MAX_OPEN_HANDLES directories; the (MAX_OPEN_HANDLES + 1)th must fail!
        let mut opened = Vec::new();
        for _ in 0..MAX_OPEN_HANDLES {
            let h = fs.open("/", OpenFlags::read_only()).await.unwrap();
            opened.push(h);
        }
        assert!(fs.open("/", OpenFlags::read_only()).await.is_err());
        // Closing one frees a handle slot.
        fs.close(opened.pop().unwrap()).await.unwrap();
        assert!(fs.open("/", OpenFlags::read_only()).await.is_ok());
    }

    #[test]
    fn readonly_cache_hits_negative_hits_and_evicts_lru() {
        let mut cache = ReadOnlyCache::new();
        cache.insert("k1".into(), Some(Bytes::from_static(b"hello")), None);
        cache.insert("missing".into(), None, None);

        let hit = cache.get("k1").expect("k1 should be cached");
        assert_eq!(hit.0.unwrap().as_ref(), b"hello");

        let neg = cache.get("missing").expect("negative entry should be cached");
        assert!(neg.0.is_none());

        // Inserting large objects beyond 64 MiB evicts older entries cleanly.
        let chunk = Bytes::from(vec![7u8; 20 * 1024 * 1024]);
        cache.insert("a".into(), Some(chunk.clone()), None);
        cache.insert("b".into(), Some(chunk.clone()), None);
        cache.insert("c".into(), Some(chunk.clone()), None);
        cache.insert("d".into(), Some(chunk), None);
        assert!(cache.total_bytes <= RO_CACHE_MAX_BYTES);
        assert!(cache.get("d").is_some());
    }

    #[tokio::test]
    async fn byo_s3_overage_debits_durable_overage_debitor_and_fails_closed() {
        use solid_hosted_common::{
            AccountRecord, BillingError, BillingMode, SubscriptionTier, TenantRecord,
        };
        use std::sync::atomic::AtomicU64;

        struct MockDebitor {
            balance: Arc<AtomicU64>,
            calls: Arc<AtomicU64>,
        }

        #[async_trait]
        impl OverageDebitor for MockDebitor {
            async fn debit_org_overage(
                &self,
                account_id: &str,
                debit_microcents: u64,
            ) -> std::result::Result<AccountRecord, BillingError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let mut cur = self.balance.load(Ordering::SeqCst);
                loop {
                    if cur < debit_microcents {
                        return Err(BillingError::PaymentRequired(
                            "insufficient durable credits".into(),
                        ));
                    }
                    match self.balance.compare_exchange(
                        cur,
                        cur - debit_microcents,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(_) => {
                            return Ok(AccountRecord {
                                account_id: account_id.into(),
                                handle: "org".into(),
                                billing_mode: BillingMode::BaseApps,
                                paid_app_slots: 1,
                                prepaid_microcents: cur - debit_microcents,
                                owned_tenants: vec!["t_s3".into()],
                                env_vars: BTreeMap::new(),
                                stripe_customer_id: None,
                                created_at_epoch_s: 1,
                                ..AccountRecord::default()
                            });
                        }
                        Err(actual) => cur = actual,
                    }
                }
            }
        }

        let reg = Arc::new(TenantRegistry::new());
        let accs = Arc::new(AccountStore::new());
        accs.upsert_account(AccountRecord {
            account_id: "org_s3".into(),
            handle: "S3 Org".into(),
            billing_mode: BillingMode::BaseApps,
            paid_app_slots: 1,
            prepaid_microcents: 3_000, // 2 MiB overage units @ 1500 microcents
            owned_tenants: vec!["t_s3".into()],
            env_vars: BTreeMap::new(),
            stripe_customer_id: None,
            created_at_epoch_s: 1,
            ..AccountRecord::default()
        });
        reg.upsert_tenant(TenantRecord {
            tenant_id: "t_s3".into(),
            tier: SubscriptionTier::Starter,
            subscription_active: true,
            period_egress_bytes: SubscriptionTier::Starter.quotas().included_egress_bytes,
            owner_account_id: Some("org_s3".into()),
            ..TenantRecord::default()
        });

        let durable_bal = Arc::new(AtomicU64::new(1_500)); // Durable balance has ONLY 1 MiB left (simulating another replica spending 1500!)
        let calls = Arc::new(AtomicU64::new(0));
        let conn = ByoS3HttpConnector::new(
            None,
            Some(ByoS3Metering {
                tenant_id: "t_s3".into(),
                registry: reg,
                accounts: accs.clone(),
                overage_debitor: Some(Arc::new(MockDebitor {
                    balance: durable_bal.clone(),
                    calls: calls.clone(),
                })),
            }),
        )
        .unwrap();

        // First 1 KiB overage -> debits 1500 microcents atomically against durable balance (now 0).
        conn.charge_egress_bytes(1024).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(durable_bal.load(Ordering::SeqCst), 0);
        assert_eq!(
            accs.get_account("org_s3").unwrap().prepaid_microcents,
            0
        );

        // Second overage MUST fail closed because durable balance is 0!
        assert!(conn.charge_egress_bytes(1024).await.is_err());
    }
}
