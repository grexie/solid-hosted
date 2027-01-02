//! `solid-vnet` — Central virtual network routing service and `NetworkTunnel` adapter
//! for `solid-stack.yml` multi-service stacks on `solid-hosted`.
//!
//! Responsibilities:
//! - Enforces strict stack network isolation: a service can ONLY reach sibling services that
//!   share at least one declared virtual network in the same stack.
//! - Enforces virtual network naming precedence: networks listed FIRST have LEAST precedence
//!   (later networks override earlier ones on hostname collisions), while `<hostname>.<network>`
//!   explicitly targets a specific attached network.
//! - Routes internal inter-service HTTP calls through the central `solid-vnet` router service
//!   (`http://vnet.solid-hosted.mesh:8445` over ECS Service Connect) across auto-scaled
//!   `solid-daemon` ECS Fargate replicas (or in-process in single-node/test mode).
//! - Falls through non-vnet external hostnames to `BastionEgressTunnel` if `allow_egress_tunnel`
//!   is enabled, or denies them otherwise.
//! - Enforces loop protection (`MAX_VNET_HOPS = 16`).

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use solid_core::{NetworkTunnel, TunnelHttpRequest, TunnelHttpResponse};
use solid_hosted_common::{StackRecord, StackRegistry};
use solid_hosted_dynamodb::ControlPlaneStore;
use solid_hosted_egress::{collect_body_with_limit, constant_time_eq, hex_decode, hex_encode};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const DEFAULT_MAX_VNET_CONNECTIONS: usize = 1024;
const VNET_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const VNET_CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

type PooledVnetHttpClient = Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>;

fn shared_vnet_http_client() -> &'static PooledVnetHttpClient {
    static CLIENT: OnceLock<PooledVnetHttpClient> = OnceLock::new();
    CLIENT.get_or_init(|| {
        Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(64)
            .pool_timer(TokioTimer::new())
            .build_http::<Full<Bytes>>()
    })
}

const VNET_SAFETY_NET_SYNC_INTERVAL: Duration = Duration::from_secs(600);
const VNET_GSI_SETTLE_DELAY: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct VnetSyncState {
    initialized: bool,
    last_stacks_version: u64,
    last_full_sync: Instant,
    settle_recheck_at: Option<Instant>,
}

impl Default for VnetSyncState {
    fn default() -> Self {
        Self {
            initialized: false,
            last_stacks_version: 0,
            last_full_sync: Instant::now(),
            settle_recheck_at: None,
        }
    }
}

/// Maximum recursive inter-service hops allowed inside a stack virtual network.
pub const MAX_VNET_HOPS: u8 = 16;

/// Header carrying the shared internal secret between `solid-daemon` and `solid-vnet`.
pub const VNET_AUTH_HEADER: &str = "x-solid-vnet-auth";
pub const VNET_HOPS_HEADER: &str = "x-solid-vnet-hops";
pub const VNET_STACK_HEADER: &str = "x-solid-vnet-stack";
pub const VNET_SOURCE_SERVICE_HEADER: &str = "x-solid-vnet-source-service";
pub const VNET_TARGET_HOST_HEADER: &str = "x-solid-vnet-target-host";
pub const VNET_TARGET_TENANT_HEADER: &str = "x-solid-vnet-target-tenant";

const MAX_VNET_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_VNET_ENVELOPE_BYTES: usize = 34 * 1024 * 1024;

fn percent_decode_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Strictly validates a virtual-network `path_and_query` before forwarding (SOLID-003 & SOLID-019):
/// - Rejects control chars, CR/LF, NUL, and backslashes.
/// - Rejects `..` and `.` path-traversal dot segments (both raw AND percent-decoded, e.g. `%2e%2e`).
/// - Rejects reserved internal paths (`/_solid/*`, `/v1/internal/*`, `/v1/admin/*`).
pub fn validate_vnet_path_and_query(raw: &str) -> Result<String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) || raw.contains('\\') {
        bail!("invalid vnet path: contains control characters or backslash");
    }
    let pq = if raw.is_empty() {
        "/".to_string()
    } else if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("/{raw}")
    };
    let path_only = pq.split('?').next().unwrap_or(&pq);
    let decoded1 = percent_decode_path(path_only);
    let decoded2 = percent_decode_path(&decoded1);
    for candidate in [path_only, decoded1.as_str(), decoded2.as_str()] {
        if candidate.bytes().any(|b| b < 0x20 || b == 0x7f) || candidate.contains('\\') {
            bail!("invalid vnet path: decoded path contains control characters or backslash");
        }
        for seg in candidate.split('/') {
            if seg == ".." || seg == "." {
                bail!("vnet path traversal segment ('{seg}') is forbidden");
            }
        }
        let normalized = candidate
            .split('/')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("/")
            .to_ascii_lowercase();
        if normalized == "_solid"
            || normalized.starts_with("_solid/")
            || normalized.starts_with("v1/internal/")
            || normalized == "v1/internal"
            || normalized.starts_with("v1/admin/")
            || normalized == "v1/admin"
        {
            bail!("vnet access to reserved internal path '/{normalized}' is forbidden");
        }
    }
    Ok(pq)
}

/// Wire request sent from `StackVnetTunnel` (`solid-daemon`) to the central `solid-vnet` router.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VnetRouteRequest {
    pub stack_id: String,
    pub source_service: String,
    pub target_host: String,
    pub method: String,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
    pub body_hex: String,
    #[serde(default)]
    pub hops: u8,
}

/// Wire response returned by `solid-vnet` back to the calling service's `StackVnetTunnel`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VnetRouteResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_hex: String,
    pub resolved_service: String,
    pub resolved_tenant_id: String,
}

/// Push-sync notification sent by `solid-daemon` to `solid-vnet` on atomic stack commit/delete.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum VnetSyncNotification {
    Upsert { stack: StackRecord },
    Remove { stack_id: String },
}

/// In-process dispatcher trait used when `solid-daemon` runs without an external `solid-vnet` URL
/// (single-node deployments and integration tests).
#[async_trait]
pub trait LocalVnetDispatcher: Send + Sync + 'static {
    async fn dispatch_to_tenant(
        &self,
        tenant_id: &str,
        method: &str,
        path_and_query: &str,
        headers: &[(String, String)],
        body: &[u8],
        hops: u8,
    ) -> Result<TunnelHttpResponse>;
}

/// Backend transport used by `StackVnetTunnel` to deliver resolved inter-service calls.
#[derive(Clone)]
pub enum StackVnetBackend {
    /// Forward to the central `solid-vnet` routing service over internal ECS Service Connect HTTP.
    CentralService {
        router_url: String,
        shared_secret: String,
    },
    /// Dispatch directly to the local `SolidDaemon` (embedded single-node / test mode).
    Embedded(Arc<dyn LocalVnetDispatcher>),
}

/// `solid_core::NetworkTunnel` attached to every service worker in a deployed `solid-stack.yml`.
///
/// Intercepts calls targeting virtual network hostnames (according to stack network isolation
/// and precedence) and routes them through the central `solid-vnet` service (or embedded
/// dispatcher). Non-vnet hosts optionally fall through to `BastionEgressTunnel`.
pub struct StackVnetTunnel {
    pub stack: StackRecord,
    pub source_service: String,
    pub hops: u8,
    pub backend: StackVnetBackend,
    pub egress_fallback: Option<Arc<dyn NetworkTunnel>>,
    pub max_response_bytes: usize,
}

impl StackVnetTunnel {
    pub fn new(
        stack: StackRecord,
        source_service: impl Into<String>,
        hops: u8,
        backend: StackVnetBackend,
        egress_fallback: Option<Arc<dyn NetworkTunnel>>,
    ) -> Self {
        Self {
            stack,
            source_service: source_service.into(),
            hops,
            backend,
            egress_fallback,
            max_response_bytes: 16 * 1024 * 1024,
        }
    }
}

#[async_trait]
impl NetworkTunnel for StackVnetTunnel {
    async fn send_http(&self, req: TunnelHttpRequest) -> Result<TunnelHttpResponse> {
        let uri: http::Uri = req.uri.parse().context("invalid outbound URI")?;
        let host = uri
            .host()
            .ok_or_else(|| anyhow::anyhow!("outbound URI missing host"))?
            .to_ascii_lowercase();
        let path_and_query = validate_vnet_path_and_query(
            uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/"),
        )?;

        // Check whether `host` resolves inside this stack's virtual networks for `source_service`.
        if let Some((_target_svc, target_tenant_id)) =
            self.stack.resolve_vnet_tenant(&self.source_service, &host)
        {
            if self.hops >= MAX_VNET_HOPS {
                bail!(
                    "stack virtual network hop limit ({MAX_VNET_HOPS}) exceeded calling '{host}' from '{}'",
                    self.source_service
                );
            }
            let next_hops = self.hops.saturating_add(1);
            return match &self.backend {
                StackVnetBackend::Embedded(dispatcher) => {
                    dispatcher
                        .dispatch_to_tenant(
                            &target_tenant_id,
                            &req.method,
                            &path_and_query,
                            &req.headers,
                            &req.body,
                            next_hops,
                        )
                        .await
                }
                StackVnetBackend::CentralService {
                    router_url,
                    shared_secret,
                } => {
                    let route_req = VnetRouteRequest {
                        stack_id: self.stack.stack_id.clone(),
                        source_service: self.source_service.clone(),
                        target_host: host,
                        method: req.method,
                        path_and_query,
                        headers: req.headers,
                        body_hex: hex_encode(&req.body),
                        hops: self.hops,
                    };
                    let endpoint = format!("{}/v1/vnet/route", router_url.trim_end_matches('/'));
                    let client = shared_vnet_http_client();
                    let http_req = http::Request::builder()
                        .method(http::Method::POST)
                        .uri(&endpoint)
                        .header("content-type", "application/json")
                        .header(VNET_AUTH_HEADER, shared_secret)
                        .body(Full::new(Bytes::from(serde_json::to_vec(&route_req)?)))?;
                    let resp = tokio::time::timeout(
                        std::time::Duration::from_secs(30),
                        client.request(http_req),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("central solid-vnet router timed out"))?
                    .context("central solid-vnet router unreachable")?;
                    if !resp.status().is_success() {
                        let status = resp.status();
                        let err_body = collect_body_with_limit(resp.into_body(), 16 * 1024)
                            .await
                            .unwrap_or_default();
                        bail!(
                            "solid-vnet router rejected request (HTTP {status}): {}",
                            String::from_utf8_lossy(&err_body)
                        );
                    }
                    let max_wire = self
                        .max_response_bytes
                        .saturating_mul(2)
                        .saturating_add(1024 * 1024);
                    let body_bytes = collect_body_with_limit(resp.into_body(), max_wire).await?;
                    let reply: VnetRouteResponse = serde_json::from_slice(&body_bytes)?;
                    let decoded = hex_decode(&reply.body_hex)?;
                    if decoded.len() > self.max_response_bytes {
                        bail!("vnet response exceeds max_response_bytes");
                    }
                    Ok(TunnelHttpResponse {
                        status: reply.status,
                        headers: reply.headers,
                        body: Bytes::from(decoded),
                    })
                }
            };
        }

        // Not a virtual network host reachable by this service -> fall back to external egress if permitted.
        if let Some(fallback) = &self.egress_fallback {
            fallback.send_http(req).await
        } else {
            bail!(
                "outbound host '{host}' is not reachable on stack '{}' virtual networks for service '{}' and external egress is disabled",
                self.stack.name,
                self.source_service
            )
        }
    }
}

/// Central virtual network router service (`solid-vnet`).
///
/// Runs as a dedicated ECS Fargate service (`vnet.solid-hosted.mesh:8445`) so stack services
/// executing on any auto-scaled `solid-daemon` replica can route internal virtual network calls
/// consistently with strict network isolation and naming precedence.
#[derive(Clone)]
pub struct StackVnetRouter {
    pub stacks: StackRegistry,
    pub upstream_daemon_url: String,
    pub shared_secret: String,
    pub control_store: Option<ControlPlaneStore>,
    sync_state: Arc<tokio::sync::Mutex<VnetSyncState>>,
}

impl StackVnetRouter {
    pub fn new(
        stacks: StackRegistry,
        upstream_daemon_url: impl Into<String>,
        shared_secret: impl Into<String>,
        control_store: Option<ControlPlaneStore>,
    ) -> Self {
        Self {
            stacks,
            upstream_daemon_url: upstream_daemon_url.into(),
            shared_secret: shared_secret.into(),
            control_store,
            sync_state: Arc::new(tokio::sync::Mutex::new(VnetSyncState::default())),
        }
    }

    /// Synchronizes stack topology from DynamoDB when `CONTROL#VERSION.stacks_version` changed
    /// (1 eventually-consistent `GetItem` when idle, 0 Scans, targeted `sk-pk-index` Query on change).
    pub async fn sync_from_control_plane(&self) {
        let Some(store) = &self.control_store else {
            return;
        };
        let mut state = self.sync_state.lock().await;
        let remote_stacks = match store.load_control_version().await {
            Ok(v) => Some(v.unwrap_or_default().stacks),
            Err(e) => {
                tracing::warn!("solid-vnet version check failed: {e:#}");
                if state.initialized {
                    return;
                }
                None
            }
        };

        let now = Instant::now();
        let is_full_sync = !state.initialized
            || now.duration_since(state.last_full_sync) >= VNET_SAFETY_NET_SYNC_INTERVAL;
        let changed = match remote_stacks {
            Some(ver) if state.initialized => ver != state.last_stacks_version,
            _ => false,
        };
        let settle_due = match state.settle_recheck_at {
            Some(due_at) if now >= due_at => {
                state.settle_recheck_at = None;
                true
            }
            _ => false,
        };

        if !(is_full_sync || changed || settle_due) {
            return;
        }

        match store.load_all_stacks().await {
            Ok(list) => {
                self.stacks.reconcile_stacks(list);
                if let Some(ver) = remote_stacks {
                    state.last_stacks_version = ver;
                }
                if is_full_sync {
                    state.initialized = true;
                    state.last_full_sync = now;
                }
                if changed {
                    state.settle_recheck_at = Some(Instant::now() + VNET_GSI_SETTLE_DELAY);
                }
            }
            Err(e) => {
                tracing::warn!("solid-vnet stack sync failed: {e:#}");
            }
        }
    }

    /// Resolves and dispatches an inter-service virtual network call to `upstream_daemon_url`.
    pub async fn route_request(&self, req: VnetRouteRequest) -> Result<VnetRouteResponse> {
        if req.hops >= MAX_VNET_HOPS {
            bail!("stack virtual network hop limit ({MAX_VNET_HOPS}) exceeded");
        }

        let mut stack_opt = self.stacks.get_stack(&req.stack_id);
        if stack_opt.is_none() {
            if let Some(store) = &self.control_store {
                if let Ok(Some(loaded)) = store.load_stack(&req.stack_id).await {
                    self.stacks.upsert_stack(loaded.clone());
                    stack_opt = Some(loaded);
                }
            }
        }
        let stack = stack_opt
            .ok_or_else(|| anyhow::anyhow!("unknown stack '{}'", req.stack_id))?;

        let (resolved_service, resolved_tenant_id) = stack
            .resolve_vnet_tenant(&req.source_service, &req.target_host)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "host '{}' is not reachable from service '{}' in stack '{}' (check network membership)",
                    req.target_host,
                    req.source_service,
                    stack.name
                )
            })?;

        let decoded_body = hex_decode(&req.body_hex)?;
        if decoded_body.len() > MAX_VNET_BODY_BYTES {
            bail!("vnet request body exceeds {} byte cap", MAX_VNET_BODY_BYTES);
        }
        let next_hops = req.hops.saturating_add(1);
        let pq = validate_vnet_path_and_query(&req.path_and_query)?;
        // Pass `resolved_tenant_id` strictly via authenticated header `X-Solid-Vnet-Target-Tenant`
        // rather than interpolating it into a URL path subject to proxy dot-segment normalization (SOLID-019).
        let target_url = format!(
            "{}/v1/internal/stack-exec{pq}",
            self.upstream_daemon_url.trim_end_matches('/')
        );

        let method = http::Method::from_bytes(req.method.as_bytes())
            .context("invalid HTTP method in vnet route request")?;
        let mut builder = http::Request::builder()
            .method(method)
            .uri(&target_url)
            .header(VNET_AUTH_HEADER, &self.shared_secret)
            .header(VNET_HOPS_HEADER, next_hops.to_string())
            .header(VNET_STACK_HEADER, &req.stack_id)
            .header(VNET_SOURCE_SERVICE_HEADER, &req.source_service)
            .header(VNET_TARGET_HOST_HEADER, &req.target_host)
            .header(VNET_TARGET_TENANT_HEADER, &resolved_tenant_id);

        for (k, v) in &req.headers {
            let lower = k.to_ascii_lowercase();
            if lower == "host"
                || lower == "content-length"
                || lower == "transfer-encoding"
                || lower == "connection"
                || lower.starts_with("x-solid-")
            {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                http::header::HeaderName::from_bytes(k.as_bytes()),
                http::header::HeaderValue::from_str(v),
            ) {
                builder = builder.header(hn, hv);
            }
        }

        let http_req = builder.body(Full::new(Bytes::from(decoded_body)))?;
        let client = shared_vnet_http_client();
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            client.request(http_req),
        )
        .await
        .map_err(|_| anyhow::anyhow!("upstream solid-daemon timed out at {target_url}"))?
        .with_context(|| format!("upstream solid-daemon unreachable at {target_url}"))?;

        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                let lower = k.as_str().to_ascii_lowercase();
                if lower == "transfer-encoding" || lower == "connection" {
                    return None;
                }
                v.to_str().ok().map(|val| (lower, val.to_string()))
            })
            .collect();
        let resp_body = collect_body_with_limit(resp.into_body(), MAX_VNET_BODY_BYTES).await?;

        Ok(VnetRouteResponse {
            status,
            headers,
            body_hex: hex_encode(&resp_body),
            resolved_service,
            resolved_tenant_id,
        })
    }

    pub async fn handle_http(
        &self,
        req: hyper::Request<hyper::body::Incoming>,
    ) -> hyper::Response<Full<Bytes>> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();

        if path == "/healthz" || path == "/readyz" {
            return json_resp(
                200,
                &serde_json::json!({
                    "status": "ok",
                    "service": "solid-vnet",
                    "stacks": self.stacks.list_all().len()
                })
                .to_string(),
            );
        }

        let auth = req
            .headers()
            .get(VNET_AUTH_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if self.shared_secret.is_empty()
            || auth.is_empty()
            || !constant_time_eq(auth.as_bytes(), self.shared_secret.as_bytes())
        {
            return json_resp(401, r#"{"error":"unauthorized solid-vnet request"}"#);
        }

        let Ok(body) = collect_body_with_limit(req.into_body(), MAX_VNET_ENVELOPE_BYTES).await else {
            return json_resp(413, r#"{"error":"request body too large or invalid"}"#);
        };

        if path == "/v1/vnet/sync" && method == hyper::Method::POST {
            let Ok(note) = serde_json::from_slice::<VnetSyncNotification>(&body) else {
                return json_resp(400, r#"{"error":"invalid VnetSyncNotification JSON"}"#);
            };
            match note {
                VnetSyncNotification::Upsert { stack } => {
                    self.stacks.upsert_stack(stack);
                }
                VnetSyncNotification::Remove { stack_id } => {
                    self.stacks.remove_stack(&stack_id);
                }
            }
            return json_resp(200, r#"{"ok":true}"#);
        }

        if path == "/v1/vnet/route" && method == hyper::Method::POST {
            let Ok(route_req) = serde_json::from_slice::<VnetRouteRequest>(&body) else {
                return json_resp(400, r#"{"error":"invalid VnetRouteRequest JSON"}"#);
            };
            return match self.route_request(route_req).await {
                Ok(reply) => json_resp(200, &serde_json::to_string(&reply).unwrap()),
                Err(e) => {
                    let msg = e.to_string();
                    let code = if msg.contains("forbidden") || msg.contains("traversal") {
                        403
                    } else if msg.contains("not reachable") || msg.contains("unknown stack") {
                        404
                    } else if msg.contains("hop limit") {
                        508
                    } else {
                        502
                    };
                    json_resp(code, &serde_json::json!({"error": msg}).to_string())
                }
            };
        }

        json_resp(404, r#"{"error":"unknown solid-vnet endpoint"}"#)
    }

    /// Runs the standalone central `solid-vnet` HTTP server with periodic DynamoDB sync.
    pub async fn serve(self, bind: SocketAddr) -> Result<()> {
        let listener = TcpListener::bind(bind).await?;
        tracing::info!(
            "solid-vnet central stack router listening on http://{} -> upstream {}",
            listener.local_addr()?,
            self.upstream_daemon_url
        );

        // Background version-gated control-plane sync so all solid-vnet replicas stay convergent.
        let syncer = self.clone();
        tokio::spawn(async move {
            let period = Duration::from_secs(10);
            let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            loop {
                interval.tick().await;
                syncer.sync_from_control_plane().await;
            }
        });

        let max_conns = std::env::var("VNET_MAX_CONNECTIONS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_VNET_CONNECTIONS);
        let conn_sem = Arc::new(Semaphore::new(max_conns));

        loop {
            let (stream, _) = listener.accept().await?;
            let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                tracing::warn!(max_conns, "solid-vnet connection cap reached; rejecting connection");
                drop(stream);
                continue;
            };
            let router = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let svc = service_fn(move |req| {
                    let router = router.clone();
                    async move { Ok::<_, std::convert::Infallible>(router.handle_http(req).await) }
                });
                let conn = http1::Builder::new()
                    .keep_alive(true)
                    .timer(TokioTimer::new())
                    .header_read_timeout(VNET_HEADER_READ_TIMEOUT)
                    .max_headers(100)
                    .serve_connection(TokioIo::new(stream), svc);
                let _ = tokio::time::timeout(VNET_CONN_IDLE_TIMEOUT, conn).await;
            });
        }
    }
}

/// Best-effort notification pushing a stack update/delete to an external `solid-vnet` router.
pub async fn notify_central_vnet(
    router_url: &str,
    shared_secret: &str,
    notification: &VnetSyncNotification,
) {
    let endpoint = format!("{}/v1/vnet/sync", router_url.trim_end_matches('/'));
    let Ok(payload) = serde_json::to_vec(notification) else {
        return;
    };
    let Ok(req) = http::Request::builder()
        .method(http::Method::POST)
        .uri(&endpoint)
        .header("content-type", "application/json")
        .header(VNET_AUTH_HEADER, shared_secret)
        .body(Full::new(Bytes::from(payload)))
    else {
        return;
    };
    let client = shared_vnet_http_client();
    let _ = tokio::time::timeout(Duration::from_secs(3), client.request(req)).await;
}

fn json_resp(status: u16, body: &str) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
        .unwrap()
}

/// Resolves `VNET_SHARED_SECRET` at `solid-vnet` startup, failing closed in production
/// (`is_prod == true`) when missing, `< 32` chars, `"UNSET"`, or a known dev/placeholder
/// sentinel (`SOLID-019` / `CLOUD-009`).
pub fn resolve_vnet_shared_secret(raw: Option<&str>, is_prod: bool) -> Result<String> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty());
    match trimmed {
        Some(sec) if is_prod && solid_hosted_common::is_weak_or_placeholder_secret(sec, 32) => {
            bail!(
                "fatal: VNET_SHARED_SECRET must be a strong (>=32 char) non-placeholder secret in production"
            );
        }
        Some(sec) if !is_prod && sec.eq_ignore_ascii_case("UNSET") => {
            Ok("dev-vnet-shared-secret".to_string())
        }
        Some(sec) => Ok(sec.to_string()),
        None if is_prod => {
            bail!(
                "fatal: VNET_SHARED_SECRET must be explicitly configured as a dedicated secret (>=32 chars) in production"
            );
        }
        None => Ok("dev-vnet-shared-secret".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use solid_hosted_common::StackServiceRecord;
    use solid_pkg::SolidStackManifest;
    use std::collections::BTreeMap;

    #[test]
    fn cloud_009_vnet_shared_secret_fails_closed_in_prod() {
        for bad in [
            None,
            Some(""),
            Some("   "),
            Some("UNSET"),
            Some("unset"),
            Some("dev-vnet-shared-secret"),
            Some("change-me-bastion-egress-secret"),
            Some("dev-egress-shared-secret"),
            Some("placeholder"),
            Some("too-short-vnet-secret-31-chars!"), // 31 chars (< 32)
        ] {
            assert!(
                resolve_vnet_shared_secret(bad, true).is_err(),
                "expected resolve_vnet_shared_secret({bad:?}, true) to fail closed"
            );
        }
        let strong = "prod-vnet-shared-secret-0123456789abcdef";
        assert_eq!(resolve_vnet_shared_secret(Some(strong), true).unwrap(), strong);
        assert_eq!(
            resolve_vnet_shared_secret(None, false).unwrap(),
            "dev-vnet-shared-secret"
        );
        assert_eq!(
            resolve_vnet_shared_secret(Some("UNSET"), false).unwrap(),
            "dev-vnet-shared-secret"
        );
    }

    struct EchoDispatcher;

    #[async_trait]
    impl LocalVnetDispatcher for EchoDispatcher {
        async fn dispatch_to_tenant(
            &self,
            tenant_id: &str,
            method: &str,
            path_and_query: &str,
            _headers: &[(String, String)],
            _body: &[u8],
            hops: u8,
        ) -> Result<TunnelHttpResponse> {
            Ok(TunnelHttpResponse {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
                body: Bytes::from(format!("{tenant_id}:{method}:{path_and_query}:hops={hops}")),
            })
        }
    }

    #[tokio::test]
    async fn enforces_network_isolation_precedence_and_hop_limit() {
        let yaml = r#"
name: mesh-test
networks:
  low: {}
  high: {}
  default: {}
services:
  web:
    solid: ./web.solid
    networks:
      - default
      - low
      - high
  api_a:
    solid: ./a.solid
    hostname: api
    networks:
      - low
  api_b:
    solid: ./b.solid
    hostname: api
    networks:
      - high
  secret_db:
    solid: ./db.solid
    networks:
      - low
"#;
        let m = SolidStackManifest::from_yaml_str(yaml).unwrap();
        let topo = m.topology();
        let mut services = BTreeMap::new();
        for (name, svc) in &m.services {
            services.insert(
                name.clone(),
                StackServiceRecord {
                    service_name: name.clone(),
                    tenant_id: format!("t_{name}"),
                    hostname: svc.effective_hostname(name),
                    networks: svc.effective_networks().into_iter().map(|n| n.name).collect(),
                    public_hostname: None,
                    public_port: None,
                    tls_routed: false,
                    volumes: vec![],
                    release_sha256: None,
                    allow_egress_tunnel: false,
                },
            );
        }
        let stack = StackRecord {
            stack_id: "stk_1".into(),
            name: "mesh-test".into(),
            org_id: "org_1".into(),
            owner_username: "tim".into(),
            networks: topo.network_order.clone(),
            public_networks: vec!["default".into()],
            volumes: vec![],
            services,
            topology: topo,
            version: 1,
            created_at_epoch_s: 1,
            updated_at_epoch_s: 1,
            health_webhook: None,
            health_webhooks: Vec::new(),
        };

        let web_tunnel = StackVnetTunnel::new(
            stack.clone(),
            "web",
            0,
            StackVnetBackend::Embedded(Arc::new(EchoDispatcher)),
            None,
        );

        // `high` has higher precedence than `low` (first = least precedence) -> resolves `api` to `api_b`!
        let r = web_tunnel
            .send_http(TunnelHttpRequest {
                method: "GET".into(),
                uri: "http://api/hello".into(),
                headers: vec![],
                body: Bytes::new(),
            })
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&r.body), "t_api_b:GET:/hello:hops=1");

        // Explicit network qualification reaches `api.low` -> `api_a`!
        let r2 = web_tunnel
            .send_http(TunnelHttpRequest {
                method: "GET".into(),
                uri: "http://api.low/v1".into(),
                headers: vec![],
                body: Bytes::new(),
            })
            .await
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&r2.body), "t_api_a:GET:/v1:hops=1");

        // `api_b` is only on `high`, so it MUST NOT reach `secret_db` (only on `low`)!
        let api_b_tunnel = StackVnetTunnel::new(
            stack.clone(),
            "api_b",
            0,
            StackVnetBackend::Embedded(Arc::new(EchoDispatcher)),
            None,
        );
        assert!(api_b_tunnel
            .send_http(TunnelHttpRequest {
                method: "GET".into(),
                uri: "http://secret_db/".into(),
                headers: vec![],
                body: Bytes::new(),
            })
            .await
            .is_err());

        // Hop limit prevents infinite loops!
        let looped = StackVnetTunnel::new(
            stack.clone(),
            "web",
            MAX_VNET_HOPS,
            StackVnetBackend::Embedded(Arc::new(EchoDispatcher)),
            None,
        );
        assert!(looped
            .send_http(TunnelHttpRequest {
                method: "GET".into(),
                uri: "http://api/loop".into(),
                headers: vec![],
                body: Bytes::new(),
            })
            .await
            .is_err());

        // SOLID-019 & SOLID-003: Path traversal (`..`, `%2e%2e`) and `/_solid/` MUST be rejected!
        for bad_path in [
            "/../other-tenant/secret",
            "/foo/%2e%2e/bar",
            "/foo/..%2fbar",
            "/_solid/ws/message?connection_id=victim",
            "/%5fsolid/ws/connect",
            "/v1/internal/stack-exec",
            "/v1/admin/tenants",
        ] {
            assert!(
                validate_vnet_path_and_query(bad_path).is_err(),
                "expected vnet path '{bad_path}' to be rejected"
            );
            assert!(
                web_tunnel
                    .send_http(TunnelHttpRequest {
                        method: "GET".into(),
                        uri: format!("http://api{bad_path}"),
                        headers: vec![],
                        body: Bytes::new(),
                    })
                    .await
                    .is_err(),
                "expected tunnel to reject '{bad_path}'"
            );
        }
    }
}
