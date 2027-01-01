//! Lambda-Model WebSocket Engine for `solid-hosted` (RFC 6455).
//!
//! Instead of holding a Wasmtime `Store` and linear memory slot open indefinitely for each
//! connected WebSocket client, `solid-daemon` terminates and holds the idle WebSocket TCP
//! connection in Rust/Tokio (~a few KB per socket) and invokes the tenant's precompiled
//! `.csolid` component ephemerally per lifecycle event:
//!
//! - `$connect`    -> `POST /_solid/ws/connect?connection_id=<id>&path=<orig_path>`
//! - `$message`    -> `POST /_solid/ws/message?connection_id=<id>&opcode=text|binary` (body = frame)
//! - `$disconnect` -> `POST /_solid/ws/disconnect?connection_id=<id>`
//!
//! WebSocket `Ping`/`Pong` keepalives are answered directly by the host with zero Wasm wakeups.
//! Responses from `$connect`/`$message` can reply directly to the sender (non-empty body) or
//! broadcast to all active sockets of that tenant (`X-Solid-Ws-Broadcast: true`).

use crate::passkey::PasskeyAuth;
use crate::SolidDaemon;
use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use solid_core::{NetworkTunnel, TunnelHttpRequest, TunnelHttpResponse, TunnelStream};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME_BYTES: usize = 512 * 1024; // 512 KiB per frame/message cap
const MAX_WS_CONTROL_PAYLOAD_BYTES: usize = 125; // RFC 6455 §5.5 control frame limit
const MAX_WS_FRAGMENTS: usize = 64; // Cap fragmented message count (SOLID-019)
pub const MAX_WS_CONNS_PER_TENANT: usize = 256; // SOLID-019 per-tenant connection cap
pub const MAX_WS_CONNS_TOTAL: usize = 2048; // SOLID-019 global per-replica connection cap
pub const DEFAULT_WS_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const WS_MAX_MESSAGES_PER_SEC: usize = 60;
const WS_INTERNAL_HOST: &str = "solid-ws.internal";
pub const HEALTH_INTERNAL_HOST: &str = "health.solid.internal";
pub const WS_MESH_AUTH_HEADER: &str = "x-solid-mesh-secret";

#[derive(Debug, Clone)]
pub enum OutboundWsFrame {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    Pong(Vec<u8>),
    Close(u16, String),
}

#[derive(Clone)]
struct WsConnEntry {
    tx: mpsc::Sender<OutboundWsFrame>,
    key: Option<String>,
    /// When `true`, host automatically forwards live org/app health & lifecycle webhook frames
    /// to this connected client WebSocket (only permitted when app enabled `health.solid.internal`).
    health_subscribed: bool,
    /// Optional app filter (`Some(app_id)` for app-only scope, `None` for full org scope).
    health_scope_app_id: Option<String>,
}

/// Tracks active host-managed WebSocket connections per tenant with optional application
/// routing keys (e.g. `pinotd:<user_id>`, `chat:<user_id>`) so apps can filter active
/// connections by key, push outbound frames from any HTTP/WS handler, and correlate RPC replies.
#[derive(Clone, Default)]
pub struct WsHub {
    /// tenant_id -> (connection_id -> WsConnEntry)
    connections: Arc<RwLock<HashMap<String, HashMap<String, WsConnEntry>>>>,
    /// (tenant_id, req_id) -> (expected_sender_key, oneshot reply channel) for host-awaited RPC over WS
    pending_requests: Arc<Mutex<HashMap<(String, String), (String, oneshot::Sender<Vec<u8>>)>>>,
    /// Private VPC URLs of sibling `solid-daemon` ECS replicas (e.g. `http://172.31.12.34:8080`)
    mesh_peers: Arc<RwLock<Vec<String>>>,
    /// Shared secret authenticating internal `/v1/internal/ws/*` cross-replica mesh RPCs
    mesh_secret: Arc<RwLock<String>>,
}

impl WsHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_mesh_peers(&self, peers: Vec<String>) {
        *self.mesh_peers.write().unwrap() = peers;
    }

    pub fn mesh_peers(&self) -> Vec<String> {
        self.mesh_peers.read().unwrap().clone()
    }

    pub fn set_mesh_secret(&self, secret: String) {
        *self.mesh_secret.write().unwrap() = secret;
    }

    pub fn mesh_secret(&self) -> String {
        self.mesh_secret.read().unwrap().clone()
    }

    pub fn has_key_local(&self, tenant_id: &str, key: &str) -> bool {
        let map = self.connections.read().unwrap();
        map.get(tenant_id)
            .map(|tmap| tmap.values().any(|e| e.key.as_deref() == Some(key)))
            .unwrap_or(false)
    }

    /// Atomically checks per-tenant and global connection caps before registering a connection (SOLID-019).
    pub fn try_register(
        &self,
        tenant_id: &str,
        conn_id: &str,
        tx: mpsc::Sender<OutboundWsFrame>,
    ) -> Result<(), &'static str> {
        self.try_register_with_limits(
            tenant_id,
            conn_id,
            tx,
            MAX_WS_CONNS_PER_TENANT,
            MAX_WS_CONNS_TOTAL,
        )
    }

    pub fn try_register_with_limits(
        &self,
        tenant_id: &str,
        conn_id: &str,
        tx: mpsc::Sender<OutboundWsFrame>,
        max_per_tenant: usize,
        max_total: usize,
    ) -> Result<(), &'static str> {
        let mut map = self.connections.write().unwrap();
        let total: usize = map.values().map(|m| m.len()).sum();
        if total >= max_total {
            return Err("global websocket connection cap reached");
        }
        let tmap = map.entry(tenant_id.to_string()).or_default();
        if tmap.len() >= max_per_tenant {
            return Err("tenant websocket connection cap reached");
        }
        tmap.insert(
            conn_id.to_string(),
            WsConnEntry {
                tx,
                key: None,
                health_subscribed: false,
                health_scope_app_id: None,
            },
        );
        Ok(())
    }

    pub fn register(
        &self,
        tenant_id: &str,
        conn_id: &str,
        tx: mpsc::Sender<OutboundWsFrame>,
    ) {
        let _ = self.try_register(tenant_id, conn_id, tx);
    }

    pub fn set_key(&self, tenant_id: &str, conn_id: &str, key: String) -> bool {
        let trimmed = key.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return false;
        }
        let mut map = self.connections.write().unwrap();
        if let Some(entry) = map.get_mut(tenant_id).and_then(|m| m.get_mut(conn_id)) {
            entry.key = Some(trimmed.to_string());
            return true;
        }
        false
    }

    pub fn get_key(&self, tenant_id: &str, conn_id: &str) -> Option<String> {
        let map = self.connections.read().unwrap();
        map.get(tenant_id)
            .and_then(|m| m.get(conn_id))
            .and_then(|e| e.key.clone())
    }

    pub fn set_health_subscribed(
        &self,
        tenant_id: &str,
        conn_id: &str,
        subscribed: bool,
        scope_app_id: Option<String>,
    ) -> bool {
        let mut map = self.connections.write().unwrap();
        if let Some(entry) = map.get_mut(tenant_id).and_then(|m| m.get_mut(conn_id)) {
            entry.health_subscribed = subscribed;
            entry.health_scope_app_id = if subscribed { scope_app_id } else { None };
            return true;
        }
        false
    }

    /// Pushes a JSON text frame to every active client WebSocket on `tenant_id` that subscribed
    /// to the `health.solid.internal` live event stream.
    pub fn broadcast_health_subscribers(
        &self,
        tenant_id: &str,
        event_app_id: Option<&str>,
        payload_bytes: &[u8],
    ) -> usize {
        let targets: Vec<mpsc::Sender<OutboundWsFrame>> = {
            let map = self.connections.read().unwrap();
            map.get(tenant_id)
                .map(|tmap| {
                    tmap.values()
                        .filter(|e| {
                            e.health_subscribed
                                && match (&e.health_scope_app_id, event_app_id) {
                                    (Some(wanted), Some(ev_id)) => wanted == ev_id,
                                    (Some(_), None) => false,
                                    (None, _) => true,
                                }
                        })
                        .map(|e| e.tx.clone())
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut sent = 0usize;
        for tx in targets {
            if tx
                .try_send(OutboundWsFrame::Text(payload_bytes.to_vec()))
                .is_ok()
            {
                sent += 1;
            }
        }
        sent
    }

    /// Fans out an org/app health or lifecycle webhook event to all live sibling ECS replicas
    /// over the authenticated internal mesh (`/v1/internal/ws/health-event`).
    pub async fn fanout_health_event_to_mesh_peers(&self, org_id: &str, payload_bytes: Vec<u8>) {
        let peers = self.mesh_peers();
        if peers.is_empty() {
            return;
        }
        let secret = self.mesh_secret();
        let pq = format!(
            "/v1/internal/ws/health-event?org_id={}",
            percent_encode_query_val(org_id, false)
        );
        let mut join_set = tokio::task::JoinSet::new();
        for peer in peers {
            let p_pq = pq.clone();
            let p_sec = secret.clone();
            let p_body = payload_bytes.clone();
            join_set.spawn(async move {
                let _ = mesh_http_call(
                    &peer,
                    "POST",
                    &p_pq,
                    &p_sec,
                    p_body,
                    Duration::from_millis(800),
                )
                .await;
            });
        }
        while join_set.join_next().await.is_some() {}
    }

    pub fn unregister(&self, tenant_id: &str, conn_id: &str) {
        let mut map = self.connections.write().unwrap();
        if let Some(tmap) = map.get_mut(tenant_id) {
            tmap.remove(conn_id);
            if tmap.is_empty() {
                map.remove(tenant_id);
            }
        }
    }

    pub fn active_count(&self, tenant_id: &str) -> usize {
        self.connections
            .read()
            .unwrap()
            .get(tenant_id)
            .map(|m| m.len())
            .unwrap_or(0)
    }

    pub fn total_active(&self) -> usize {
        self.connections
            .read()
            .unwrap()
            .values()
            .map(|m| m.len())
            .sum()
    }

    /// Lists active connections for `tenant_id`, optionally filtered by exact `key` or `prefix`.
    pub fn list_connections(
        &self,
        tenant_id: &str,
        exact_key: Option<&str>,
        key_prefix: Option<&str>,
    ) -> Vec<(String, Option<String>)> {
        let map = self.connections.read().unwrap();
        let Some(tmap) = map.get(tenant_id) else {
            return Vec::new();
        };
        tmap.iter()
            .filter(|(_, entry)| match (exact_key, key_prefix) {
                (Some(k), _) => entry.key.as_deref() == Some(k),
                (None, Some(pref)) => entry
                    .key
                    .as_deref()
                    .map(|ek| ek.starts_with(pref))
                    .unwrap_or(false),
                (None, None) => true,
            })
            .map(|(cid, entry)| (cid.clone(), entry.key.clone()))
            .collect()
    }

    pub fn is_frame_within_limit(frame: &OutboundWsFrame) -> bool {
        match frame {
            OutboundWsFrame::Text(b) | OutboundWsFrame::Binary(b) => b.len() <= MAX_WS_FRAME_BYTES,
            OutboundWsFrame::Pong(b) => b.len() <= 125,
            OutboundWsFrame::Close(_, _) => true,
        }
    }

    pub fn send_to(&self, tenant_id: &str, conn_id: &str, frame: OutboundWsFrame) -> bool {
        if !Self::is_frame_within_limit(&frame) {
            return false;
        }
        let map = self.connections.read().unwrap();
        if let Some(entry) = map.get(tenant_id).and_then(|m| m.get(conn_id)) {
            return entry.tx.try_send(frame).is_ok();
        }
        false
    }

    /// Sends `frame` to every active connection of `tenant_id` tagged with exact `key`.
    pub fn send_to_key(&self, tenant_id: &str, key: &str, frame: OutboundWsFrame) -> usize {
        if !Self::is_frame_within_limit(&frame) {
            return 0;
        }
        let map = self.connections.read().unwrap();
        let Some(tmap) = map.get(tenant_id) else {
            return 0;
        };
        let mut sent = 0;
        for entry in tmap.values() {
            if entry.key.as_deref() == Some(key) && entry.tx.try_send(frame.clone()).is_ok() {
                sent += 1;
            }
        }
        sent
    }

    pub fn broadcast(&self, tenant_id: &str, frame: OutboundWsFrame) -> usize {
        if !Self::is_frame_within_limit(&frame) {
            return 0;
        }
        let map = self.connections.read().unwrap();
        let Some(tmap) = map.get(tenant_id) else {
            return 0;
        };
        let mut sent = 0;
        for entry in tmap.values() {
            if entry.tx.try_send(frame.clone()).is_ok() {
                sent += 1;
            }
        }
        sent
    }

    pub fn register_request_waiter(
        &self,
        tenant_id: &str,
        req_id: &str,
        expected_key: &str,
    ) -> oneshot::Receiver<Vec<u8>> {
        let (tx, rx) = oneshot::channel();
        self.pending_requests.lock().unwrap().insert(
            (tenant_id.to_string(), req_id.to_string()),
            (expected_key.to_string(), tx),
        );
        rx
    }

    pub fn resolve_request_waiter(
        &self,
        tenant_id: &str,
        req_id: &str,
        sender_key: Option<&str>,
        payload: Vec<u8>,
    ) -> bool {
        let mut guard = self.pending_requests.lock().unwrap();
        let lookup = (tenant_id.to_string(), req_id.to_string());
        let matches = guard
            .get(&lookup)
            .map(|(expected, _)| sender_key == Some(expected.as_str()))
            .unwrap_or(false);
        if !matches {
            return false;
        }
        if let Some((_, tx)) = guard.remove(&lookup) {
            return tx.send(payload).is_ok();
        }
        false
    }

    pub fn cancel_request_waiter(&self, tenant_id: &str, req_id: &str) {
        self.pending_requests
            .lock()
            .unwrap()
            .remove(&(tenant_id.to_string(), req_id.to_string()));
    }

    /// Gracefully closes all live WebSocket connections on AWS Fargate Spot `SIGTERM` drain.
    pub fn close_all(&self, reason: &str) {
        let map = self.connections.read().unwrap();
        for tmap in map.values() {
            for entry in tmap.values() {
                let _ = entry
                    .tx
                    .try_send(OutboundWsFrame::Close(1001, reason.to_string()));
            }
        }
    }

    /// Closes all active WebSocket connections belonging to a specific tenant (e.g. on trial/slot
    /// expiry or hard stop) and returns the number of connections signalled.
    pub fn close_tenant(&self, tenant_id: &str, code: u16, reason: &str) -> usize {
        let map = self.connections.read().unwrap();
        let Some(tmap) = map.get(tenant_id) else {
            return 0;
        };
        let mut closed = 0;
        for entry in tmap.values() {
            if entry
                .tx
                .try_send(OutboundWsFrame::Close(code, reason.to_string()))
                .is_ok()
            {
                closed += 1;
            }
        }
        closed
    }

    /// Cluster-wide `list_connections`: combines local sockets with all live sibling ECS replicas.
    pub async fn list_connections_cluster(
        &self,
        tenant_id: &str,
        exact_key: Option<&str>,
        key_prefix: Option<&str>,
    ) -> Vec<(String, Option<String>)> {
        let mut results = self.list_connections(tenant_id, exact_key, key_prefix);
        let peers = self.mesh_peers();
        if peers.is_empty() {
            return results;
        }
        let secret = self.mesh_secret();
        let mut pq = format!(
            "/v1/internal/ws/connections?tenant_id={}",
            percent_encode_query_val(tenant_id, false)
        );
        if let Some(k) = exact_key {
            pq.push_str(&format!("&key={}", percent_encode_query_val(k, false)));
        } else if let Some(pref) = key_prefix {
            pq.push_str(&format!("&prefix={}", percent_encode_query_val(pref, false)));
        }

        let mut join_set = tokio::task::JoinSet::new();
        for peer in peers {
            let p_pq = pq.clone();
            let p_sec = secret.clone();
            join_set.spawn(async move {
                mesh_http_call(&peer, "GET", &p_pq, &p_sec, Vec::new(), Duration::from_millis(500))
                    .await
            });
        }
        let mut seen: std::collections::HashSet<String> =
            results.iter().map(|(cid, _)| cid.clone()).collect();
        while let Some(Ok(Ok((200, body)))) = join_set.join_next().await {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) {
                if let Some(arr) = val["connections"].as_array() {
                    for c in arr {
                        if let Some(cid) = c["connection_id"].as_str() {
                            if seen.insert(cid.to_string()) {
                                let k = c["key"].as_str().map(|s| s.to_string());
                                results.push((cid.to_string(), k));
                            }
                        }
                    }
                }
            }
        }
        results
    }

    /// Cluster-wide `send_to`: checks local `WsHub` first, then forwards across sibling ECS replicas.
    pub async fn send_to_cluster(
        &self,
        tenant_id: &str,
        conn_id: &str,
        frame: OutboundWsFrame,
    ) -> bool {
        if self.send_to(tenant_id, conn_id, frame.clone()) {
            return true;
        }
        let peers = self.mesh_peers();
        if peers.is_empty() {
            return false;
        }
        let (opcode, payload) = match frame {
            OutboundWsFrame::Text(b) => ("text", b),
            OutboundWsFrame::Binary(b) => ("binary", b),
            _ => return false,
        };
        let secret = self.mesh_secret();
        let pq = format!(
            "/v1/internal/ws/send?tenant_id={}&connection_id={}&opcode={opcode}",
            percent_encode_query_val(tenant_id, false),
            percent_encode_query_val(conn_id, false),
        );
        let mut join_set = tokio::task::JoinSet::new();
        for peer in peers {
            let p_pq = pq.clone();
            let p_sec = secret.clone();
            let p_body = payload.clone();
            join_set.spawn(async move {
                mesh_http_call(&peer, "POST", &p_pq, &p_sec, p_body, Duration::from_millis(800))
                    .await
            });
        }
        while let Some(Ok(Ok((200, body)))) = join_set.join_next().await {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                if v["sent"].as_u64().unwrap_or(0) > 0 {
                    return true;
                }
            }
        }
        false
    }

    /// Cluster-wide `send_to_key`: delivers locally AND forwards to all sibling ECS replicas.
    pub async fn send_to_key_cluster(
        &self,
        tenant_id: &str,
        key: &str,
        frame: OutboundWsFrame,
    ) -> usize {
        let mut total = self.send_to_key(tenant_id, key, frame.clone());
        let peers = self.mesh_peers();
        if peers.is_empty() {
            return total;
        }
        let (opcode, payload) = match frame {
            OutboundWsFrame::Text(b) => ("text", b),
            OutboundWsFrame::Binary(b) => ("binary", b),
            _ => return total,
        };
        let secret = self.mesh_secret();
        let pq = format!(
            "/v1/internal/ws/send?tenant_id={}&key={}&opcode={opcode}",
            percent_encode_query_val(tenant_id, false),
            percent_encode_query_val(key, false),
        );
        let mut join_set = tokio::task::JoinSet::new();
        for peer in peers {
            let p_pq = pq.clone();
            let p_sec = secret.clone();
            let p_body = payload.clone();
            join_set.spawn(async move {
                mesh_http_call(&peer, "POST", &p_pq, &p_sec, p_body, Duration::from_millis(800))
                    .await
            });
        }
        while let Some(Ok(Ok((200, body)))) = join_set.join_next().await {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                total += v["sent"].as_u64().unwrap_or(0) as usize;
            }
        }
        total
    }

    /// Cluster-wide `broadcast`: delivers locally AND forwards to all sibling ECS replicas.
    pub async fn broadcast_cluster(&self, tenant_id: &str, frame: OutboundWsFrame) -> usize {
        let mut total = self.broadcast(tenant_id, frame.clone());
        let peers = self.mesh_peers();
        if peers.is_empty() {
            return total;
        }
        let (opcode, payload) = match frame {
            OutboundWsFrame::Text(b) => ("text", b),
            OutboundWsFrame::Binary(b) => ("binary", b),
            _ => return total,
        };
        let secret = self.mesh_secret();
        let pq = format!(
            "/v1/internal/ws/send?tenant_id={}&opcode={opcode}",
            percent_encode_query_val(tenant_id, false),
        );
        let mut join_set = tokio::task::JoinSet::new();
        for peer in peers {
            let p_pq = pq.clone();
            let p_sec = secret.clone();
            let p_body = payload.clone();
            join_set.spawn(async move {
                mesh_http_call(&peer, "POST", &p_pq, &p_sec, p_body, Duration::from_millis(800))
                    .await
            });
        }
        while let Some(Ok(Ok((200, body)))) = join_set.join_next().await {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                total += v["sent"].as_u64().unwrap_or(0) as usize;
            }
        }
        total
    }

    /// Execute a host-awaited RPC (`/v1/request`) strictly on the local replica.
    pub async fn request_local(
        &self,
        tenant_id: &str,
        key: &str,
        req_id: &str,
        body: Vec<u8>,
        timeout_ms: u64,
    ) -> (u16, Vec<u8>) {
        let rx = self.register_request_waiter(tenant_id, req_id, key);
        let sent = self.send_to_key(tenant_id, key, OutboundWsFrame::Text(body));
        if sent == 0 {
            self.cancel_request_waiter(tenant_id, req_id);
            return (
                404,
                serde_json::json!({ "sent": 0, "error": "no active connection for key" })
                    .to_string()
                    .into_bytes(),
            );
        }
        match tokio::time::timeout(Duration::from_millis(timeout_ms), rx).await {
            Ok(Ok(reply_bytes)) => (200, reply_bytes),
            _ => {
                self.cancel_request_waiter(tenant_id, req_id);
                (
                    202,
                    serde_json::json!({ "status": "pending", "sent": sent, "req_id": req_id })
                        .to_string()
                        .into_bytes(),
                )
            }
        }
    }

    /// Cluster-wide host-awaited RPC (`/v1/request`): runs locally if `key` is connected here,
    /// otherwise proxies cleanly to whichever sibling ECS replica holds `key`!
    pub async fn request_cluster(
        &self,
        tenant_id: &str,
        key: &str,
        req_id: &str,
        body: Vec<u8>,
        timeout_ms: u64,
    ) -> (u16, Vec<u8>) {
        if self.has_key_local(tenant_id, key) {
            return self
                .request_local(tenant_id, key, req_id, body, timeout_ms)
                .await;
        }
        let peers = self.mesh_peers();
        if peers.is_empty() {
            return (
                404,
                serde_json::json!({ "sent": 0, "error": "no active connection for key" })
                    .to_string()
                    .into_bytes(),
            );
        }
        let secret = self.mesh_secret();
        let pq = format!(
            "/v1/internal/ws/request?tenant_id={}&key={}&req_id={}&timeout_ms={timeout_ms}",
            percent_encode_query_val(tenant_id, false),
            percent_encode_query_val(key, false),
            percent_encode_query_val(req_id, false),
        );
        let call_timeout = Duration::from_millis(timeout_ms.saturating_add(400));
        let mut join_set = tokio::task::JoinSet::new();
        for peer in peers {
            let p_pq = pq.clone();
            let p_sec = secret.clone();
            let p_body = body.clone();
            join_set.spawn(async move {
                mesh_http_call(&peer, "POST", &p_pq, &p_sec, p_body, call_timeout).await
            });
        }
        let mut pending_fallback: Option<(u16, Vec<u8>)> = None;
        while let Some(Ok(Ok((status, resp_body)))) = join_set.join_next().await {
            if status == 200 {
                return (200, resp_body);
            }
            if status == 202 && pending_fallback.is_none() {
                pending_fallback = Some((202, resp_body));
            }
        }
        pending_fallback.unwrap_or_else(|| {
            (
                404,
                serde_json::json!({ "sent": 0, "error": "no active connection for key" })
                    .to_string()
                    .into_bytes(),
            )
        })
    }

    /// Internal HTTP handler mounted at `/v1/internal/ws/*` for authenticated sibling ECS replicas.
    pub async fn handle_internal_ws_mesh_http(
        &self,
        method: &str,
        path_and_query: &str,
        body: Bytes,
    ) -> (u16, Vec<u8>) {
        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, q),
            None => (path_and_query, ""),
        };
        let params = parse_query_params(query);
        let Some(tenant_id) = params.get("tenant_id").filter(|t| !t.is_empty()) else {
            return (
                400,
                serde_json::json!({ "error": "missing tenant_id" })
                    .to_string()
                    .into_bytes(),
            );
        };

        match (method, path) {
            ("GET", "/v1/internal/ws/connections") => {
                let exact_key = params.get("key").map(String::as_str);
                let prefix = params.get("prefix").map(String::as_str);
                let conns: Vec<serde_json::Value> = self
                    .list_connections(tenant_id, exact_key, prefix)
                    .into_iter()
                    .map(|(cid, key)| serde_json::json!({ "connection_id": cid, "key": key }))
                    .collect();
                (
                    200,
                    serde_json::json!({
                        "active": conns.len(),
                        "connections": conns,
                    })
                    .to_string()
                    .into_bytes(),
                )
            }
            ("POST", "/v1/internal/ws/send") => {
                if body.len() > MAX_WS_FRAME_BYTES {
                    return (
                        413,
                        serde_json::json!({ "error": "WS frame exceeds 512 KiB cap" })
                            .to_string()
                            .into_bytes(),
                    );
                }
                let is_bin = params
                    .get("opcode")
                    .map(|s| s.eq_ignore_ascii_case("binary"))
                    .unwrap_or(false);
                let frame = if is_bin {
                    OutboundWsFrame::Binary(body.to_vec())
                } else {
                    OutboundWsFrame::Text(body.to_vec())
                };
                let sent = if let Some(cid) = params.get("connection_id") {
                    usize::from(self.send_to(tenant_id, cid, frame))
                } else if let Some(key) = params.get("key") {
                    self.send_to_key(tenant_id, key, frame)
                } else {
                    self.broadcast(tenant_id, frame)
                };
                (
                    200,
                    serde_json::json!({ "sent": sent }).to_string().into_bytes(),
                )
            }
            ("POST", "/v1/internal/ws/request") => {
                if body.len() > MAX_WS_FRAME_BYTES {
                    return (
                        413,
                        serde_json::json!({ "error": "WS request frame exceeds 512 KiB cap" })
                            .to_string()
                            .into_bytes(),
                    );
                }
                let Some(key) = params.get("key").filter(|k| !k.is_empty()) else {
                    return (
                        400,
                        serde_json::json!({ "error": "missing key" })
                            .to_string()
                            .into_bytes(),
                    );
                };
                let Some(req_id) = params.get("req_id").filter(|r| !r.is_empty()) else {
                    return (
                        400,
                        serde_json::json!({ "error": "missing req_id" })
                            .to_string()
                            .into_bytes(),
                    );
                };
                let timeout_ms = params
                    .get("timeout_ms")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(1400)
                    .clamp(100, 1800);
                self.request_local(tenant_id, key, req_id, body.to_vec(), timeout_ms)
                    .await
            }
            _ => (
                404,
                serde_json::json!({ "error": "unknown internal ws mesh endpoint" })
                    .to_string()
                    .into_bytes(),
            ),
        }
    }
}

/// Discovers this `solid-daemon` task's private VPC IPv4 address for cross-replica WebSocket mesh
/// routing (honoring `SOLID_MESH_SELF_URL` first, or querying `ECS_CONTAINER_METADATA_URI_V4`).
pub async fn discover_ecs_self_mesh_url(bind_port: u16) -> Option<String> {
    if let Ok(explicit) = std::env::var("SOLID_MESH_SELF_URL") {
        let trimmed = explicit.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let meta_uri = std::env::var("ECS_CONTAINER_METADATA_URI_V4").ok()?;
    let trimmed = meta_uri.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: hyper::Uri = trimmed.parse().ok()?;
    let host = parsed.host()?;
    let port = parsed.port_u16().unwrap_or(80);
    let base = format!("http://{host}:{port}");
    let pq = parsed
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let (status, body) =
        mesh_http_call(&base, "GET", pq, "", Vec::new(), Duration::from_secs(2))
            .await
            .ok()?;
    if status != 200 {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let ip = v["Networks"]
        .as_array()?
        .first()?
        .get("IPv4Addresses")?
        .as_array()?
        .first()?
        .as_str()?;
    Some(format!("http://{ip}:{bind_port}"))
}

async fn mesh_http_call(
    base_url: &str,
    method: &str,
    path_and_query: &str,
    mesh_secret: &str,
    body: Vec<u8>,
    timeout: Duration,
) -> anyhow::Result<(u16, Vec<u8>)> {
    let parsed: hyper::Uri = base_url.parse()?;
    let host = parsed
        .host()
        .ok_or_else(|| anyhow::anyhow!("mesh peer missing host"))?
        .to_string();
    let port = parsed.port_u16().unwrap_or(80);
    let authority = format!("{host}:{port}");
    let pq = path_and_query.to_string();
    let m = method.to_string();
    let secret = mesh_secret.to_string();

    tokio::time::timeout(timeout, async move {
        let tcp = tokio::net::TcpStream::connect(&authority).await?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut builder = hyper::Request::builder()
            .method(m.as_str())
            .uri(pq)
            .header("host", authority)
            .header("content-type", "application/json");
        if !secret.is_empty() {
            builder = builder.header(WS_MESH_AUTH_HEADER, secret);
        }
        let req = builder.body(Full::new(Bytes::from(body)))?;
        let resp = sender.send_request(req).await?;
        let status = resp.status().as_u16();
        use http_body_util::BodyExt as _;
        let resp_bytes = resp.into_body().collect().await?.to_bytes().to_vec();
        Ok::<_, anyhow::Error>((status, resp_bytes))
    })
    .await
    .map_err(|_| anyhow::anyhow!("mesh peer call timed out"))?
}

/// Context enabling the virtual `ws://health.solid.internal/` & `http://health.solid.internal/`
/// live event stream for an opted-in Solid Hosted app (e.g. a status page).
#[derive(Clone)]
struct HealthStreamCtx {
    daemon: SolidDaemon,
    org_id: Option<String>,
    enabled: bool,
}

/// Tenant-scoped in-process virtual control plane (`http://solid-ws.internal/v1/*` and, when
/// opted-in for an app, `ws://health.solid.internal/` + `http://health.solid.internal/*`)
/// allowing ANY Solid WASI Preview 2 guest app (even with `allow_egress_tunnel: false`)
/// to manage its own WebSockets and subscribe to live org/app health & deployment streams,
/// while transparently forwarding all other hosts to `inner` (stack vnet / `BastionEgressTunnel`)
/// so status page apps can simultaneously monitor external web services.
pub struct WsControlTunnel {
    tenant_id: String,
    ws_hub: WsHub,
    inner: Option<Arc<dyn NetworkTunnel>>,
    health_stream: Option<HealthStreamCtx>,
}

impl WsControlTunnel {
    pub fn new(
        tenant_id: String,
        ws_hub: WsHub,
        inner: Option<Arc<dyn NetworkTunnel>>,
    ) -> Self {
        Self {
            tenant_id,
            ws_hub,
            inner,
            health_stream: None,
        }
    }

    pub fn with_health_stream(
        mut self,
        daemon: SolidDaemon,
        org_id: Option<String>,
        enabled: bool,
    ) -> Self {
        self.health_stream = Some(HealthStreamCtx {
            daemon,
            org_id,
            enabled,
        });
        self
    }

    fn json_response(status: u16, body: serde_json::Value) -> TunnelHttpResponse {
        TunnelHttpResponse {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: Bytes::from(body.to_string()),
        }
    }
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if !k.is_empty() {
                out.insert(percent_decode(k), percent_decode(v));
            }
        }
    }
    out
}

fn percent_encode_query_val(input: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let safe = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && b == b'/');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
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
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Runs an in-process RFC 6455 WebSocket server over a `tokio::io::DuplexStream` backing
/// `ws://health.solid.internal/` for an opted-in Solid Hosted app.
async fn serve_health_internal_ws(
    io: tokio::io::DuplexStream,
    daemon: SolidDaemon,
    org_id: String,
    app_id: String,
) {
    let (mut reader, mut writer) = tokio::io::split(io);

    // 1. Read HTTP/1.1 WebSocket Upgrade request headers (up to 16 KiB).
    let mut req_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        match tokio::time::timeout(Duration::from_secs(5), reader.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => return,
            Ok(Ok(n)) => {
                req_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if req_buf.len() > 16 * 1024 {
                    return;
                }
            }
            Ok(Err(_)) => return,
        }
    };

    let Ok(hdr_text) = std::str::from_utf8(&req_buf[..header_end - 4]) else {
        return;
    };
    let mut lines = hdr_text.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let req_target = req_line.split_whitespace().nth(1).unwrap_or("/");
    let query_str = req_target.split_once('?').map(|(_, q)| q).unwrap_or("");
    let params = parse_query_params(query_str);

    let mut ws_key: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(v.trim().to_string());
            }
        }
    }
    let Some(ws_key) = ws_key.filter(|k| !k.is_empty()) else {
        let _ = writer
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return;
    };

    let scope_app_id = params
        .get("scope")
        .filter(|s| s.eq_ignore_ascii_case("app"))
        .map(|_| app_id.clone());
    let send_snapshot = params
        .get("snapshot")
        .map(|v| !(v == "0" || v.eq_ignore_ascii_case("false")))
        .unwrap_or(true);
    let replay_count: usize = params
        .get("replay")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0)
        .min(64);
    let event_filter: Option<std::collections::HashSet<String>> = params
        .get("events")
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_ascii_lowercase())
                .filter(|x| !x.is_empty())
                .collect::<std::collections::HashSet<_>>()
        })
        .filter(|s| !s.is_empty());

    // Subscribe BEFORE building the snapshot so no event is lost between snapshot and live stream.
    let mut rx = daemon.health_events.subscribe(&org_id);

    // 2. Complete RFC 6455 Upgrade handshake.
    let accept = compute_ws_accept(&ws_key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nX-Solid-Health-Stream: org\r\n\r\n"
    );
    if writer.write_all(resp.as_bytes()).await.is_err() || writer.flush().await.is_err() {
        return;
    }

    // 3. Send initial live org/app snapshot frame (redacted, zero secrets).
    if send_snapshot {
        let snap = crate::health_sidecar::build_org_health_snapshot(
            &daemon,
            &org_id,
            scope_app_id.as_deref(),
        );
        if let Ok(bytes) = serde_json::to_vec(&snap) {
            if write_ws_frame(&mut writer, 0x1, &bytes).await.is_err() {
                return;
            }
        }
    }

    let matches_filters = |val: &serde_json::Value| -> bool {
        if let Some(ref only_app) = scope_app_id {
            if val.get("app_id").and_then(|v| v.as_str()) != Some(only_app.as_str()) {
                return false;
            }
        }
        if let Some(ref allowed) = event_filter {
            let ev = val
                .get("event")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !allowed.contains(&ev) {
                return false;
            }
        }
        true
    };

    // 4. Optional recent event replay.
    if replay_count > 0 {
        for ev in daemon.health_events.recent_events(&org_id, replay_count) {
            if matches_filters(&ev) {
                if let Ok(bytes) = serde_json::to_vec(&ev) {
                    if write_ws_frame(&mut writer, 0x1, &bytes).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    // 5. Stream live events and handle client control frames (`Ping`, `Close`, `"snapshot"`).
    loop {
        tokio::select! {
            recv_res = rx.recv() => {
                match recv_res {
                    Ok(frame_text) => {
                        let send_it = if scope_app_id.is_some() || event_filter.is_some() {
                            serde_json::from_str::<serde_json::Value>(&frame_text)
                                .map(|v| matches_filters(&v))
                                .unwrap_or(false)
                        } else {
                            true
                        };
                        if send_it && write_ws_frame(&mut writer, 0x1, frame_text.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            client_frame = read_ws_frame(&mut reader) => {
                match client_frame {
                    Ok(Some(f)) => match f.opcode {
                        0x8 => {
                            let _ = write_ws_frame(&mut writer, 0x8, &1000u16.to_be_bytes()).await;
                            break;
                        }
                        0x9 => {
                            let capped = &f.payload[..f.payload.len().min(MAX_WS_CONTROL_PAYLOAD_BYTES)];
                            if write_ws_frame(&mut writer, 0xA, capped).await.is_err() {
                                break;
                            }
                        }
                        0x1 => {
                            let txt = String::from_utf8_lossy(&f.payload);
                            if txt.trim().eq_ignore_ascii_case("snapshot")
                                || txt.contains("\"snapshot\"")
                            {
                                let snap = crate::health_sidecar::build_org_health_snapshot(
                                    &daemon,
                                    &org_id,
                                    scope_app_id.as_deref(),
                                );
                                if let Ok(bytes) = serde_json::to_vec(&snap) {
                                    if write_ws_frame(&mut writer, 0x1, &bytes).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        _ => {}
                    },
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
}

#[async_trait]
impl NetworkTunnel for WsControlTunnel {
    async fn connect_tcp(&self, host: &str, port: u16) -> anyhow::Result<Box<dyn TunnelStream>> {
        let clean_host = solid_core::net::normalize_host(host);
        if clean_host == HEALTH_INTERNAL_HOST {
            let Some(ref hctx) = self.health_stream else {
                anyhow::bail!("ws://health.solid.internal/ is not available for this app");
            };
            if !hctx.enabled {
                anyhow::bail!(
                    "ws://health.solid.internal/ is disabled for app '{}'; enable it in the Solid Hosted Console or via MCP solid_hosted_set_health_stream",
                    self.tenant_id
                );
            }
            if port != 80 {
                anyhow::bail!(
                    "ws://health.solid.internal/ only supports ws:// on port 80 (port {port} denied)"
                );
            }
            let Some(org_id) = hctx.org_id.clone() else {
                anyhow::bail!("app '{}' does not belong to an organisation", self.tenant_id);
            };
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let daemon = hctx.daemon.clone();
            let app_id = self.tenant_id.clone();
            tokio::spawn(async move {
                serve_health_internal_ws(server_io, daemon, org_id, app_id).await;
            });
            return Ok(Box::new(client_io));
        }
        match &self.inner {
            Some(inner) => inner.connect_tcp(host, port).await,
            None => anyhow::bail!("outbound TCP/WebSocket egress is disabled for tenant '{}'", self.tenant_id),
        }
    }

    async fn send_http(&self, req: TunnelHttpRequest) -> anyhow::Result<TunnelHttpResponse> {
        let parsed: hyper::Uri = req
            .uri
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid outgoing URI: {e}"))?;
        let host = parsed.host().unwrap_or("").to_ascii_lowercase();
        if host == HEALTH_INTERNAL_HOST {
            let Some(ref hctx) = self.health_stream else {
                return Ok(Self::json_response(
                    403,
                    serde_json::json!({ "error": "health.solid.internal is not available for this app" }),
                ));
            };
            if !hctx.enabled {
                return Ok(Self::json_response(
                    403,
                    serde_json::json!({
                        "error": "health.solid.internal is disabled for this app; enable it in the Solid Hosted Console or via MCP solid_hosted_set_health_stream"
                    }),
                ));
            }
            let Some(ref org_id) = hctx.org_id else {
                return Ok(Self::json_response(
                    404,
                    serde_json::json!({ "error": "app is not owned by an organisation" }),
                ));
            };
            let path = parsed.path();
            let params = parse_query_params(parsed.query().unwrap_or(""));
            let method = req.method.to_ascii_uppercase();
            return match (method.as_str(), path) {
                ("GET", "/") | ("GET", "/snapshot") | ("GET", "/v1/snapshot") => {
                    let scope_app = params
                        .get("scope")
                        .filter(|s| s.eq_ignore_ascii_case("app"))
                        .map(|_| self.tenant_id.as_str());
                    let snap = crate::health_sidecar::build_org_health_snapshot(
                        &hctx.daemon,
                        org_id,
                        scope_app,
                    );
                    Ok(Self::json_response(200, snap))
                }
                ("GET", "/events") | ("GET", "/v1/events") => {
                    let limit = params
                        .get("limit")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(50)
                        .clamp(1, 64);
                    let mut events = hctx.daemon.health_events.recent_events(org_id, limit);
                    if params
                        .get("scope")
                        .map(|s| s.eq_ignore_ascii_case("app"))
                        .unwrap_or(false)
                    {
                        events.retain(|e| {
                            e.get("app_id").and_then(|v| v.as_str())
                                == Some(self.tenant_id.as_str())
                        });
                    }
                    Ok(Self::json_response(
                        200,
                        serde_json::json!({ "org_id": org_id, "events": events }),
                    ))
                }
                ("POST", "/subscribe") | ("POST", "/v1/subscribe") => {
                    let cid = params
                        .get("connection_id")
                        .map(String::as_str)
                        .unwrap_or("");
                    let scope_app = params
                        .get("scope")
                        .filter(|s| s.eq_ignore_ascii_case("app"))
                        .map(|_| self.tenant_id.clone());
                    let ok = self.ws_hub.set_health_subscribed(
                        &self.tenant_id,
                        cid,
                        true,
                        scope_app.clone(),
                    );
                    if ok
                        && params
                            .get("snapshot")
                            .map(|v| !(v == "0" || v.eq_ignore_ascii_case("false")))
                            .unwrap_or(true)
                    {
                        let snap = crate::health_sidecar::build_org_health_snapshot(
                            &hctx.daemon,
                            org_id,
                            scope_app.as_deref(),
                        );
                        if let Ok(bytes) = serde_json::to_vec(&snap) {
                            let _ = self
                                .ws_hub
                                .send_to(&self.tenant_id, cid, OutboundWsFrame::Text(bytes));
                        }
                    }
                    Ok(Self::json_response(
                        if ok { 200 } else { 404 },
                        serde_json::json!({ "subscribed": ok, "connection_id": cid }),
                    ))
                }
                ("POST", "/unsubscribe") | ("POST", "/v1/unsubscribe") => {
                    let cid = params
                        .get("connection_id")
                        .map(String::as_str)
                        .unwrap_or("");
                    let ok = self
                        .ws_hub
                        .set_health_subscribed(&self.tenant_id, cid, false, None);
                    Ok(Self::json_response(
                        if ok { 200 } else { 404 },
                        serde_json::json!({ "subscribed": false, "ok": ok }),
                    ))
                }
                _ => Ok(Self::json_response(
                    404,
                    serde_json::json!({ "error": "unknown health.solid.internal endpoint" }),
                )),
            };
        }

        if host != WS_INTERNAL_HOST {
            return match &self.inner {
                Some(inner) => inner.send_http(req).await,
                None => anyhow::bail!("outbound egress is disabled for tenant '{}'", self.tenant_id),
            };
        }

        let path = parsed.path();
        let params = parse_query_params(parsed.query().unwrap_or(""));
        let method = req.method.to_ascii_uppercase();

        match (method.as_str(), path) {
            ("GET", "/v1/connections") => {
                let exact_key = params.get("key").map(String::as_str);
                let prefix = params.get("prefix").map(String::as_str);
                let conns: Vec<serde_json::Value> = self
                    .ws_hub
                    .list_connections_cluster(&self.tenant_id, exact_key, prefix)
                    .await
                    .into_iter()
                    .map(|(cid, key)| serde_json::json!({ "connection_id": cid, "key": key }))
                    .collect();
                Ok(Self::json_response(
                    200,
                    serde_json::json!({
                        "active": conns.len(),
                        "connections": conns,
                    }),
                ))
            }
            ("POST", "/v1/tag") => {
                let cid = params.get("connection_id").map(String::as_str).unwrap_or("");
                let key = params.get("key").map(String::as_str).unwrap_or("");
                let ok = self.ws_hub.set_key(&self.tenant_id, cid, key.to_string());
                Ok(Self::json_response(
                    if ok { 200 } else { 404 },
                    serde_json::json!({ "ok": ok }),
                ))
            }
            ("POST", "/v1/send") => {
                if req.body.len() > MAX_WS_FRAME_BYTES {
                    return Ok(Self::json_response(
                        413,
                        serde_json::json!({ "error": "WS frame exceeds 512 KiB cap" }),
                    ));
                }
                let is_bin = params
                    .get("opcode")
                    .map(|s| s.eq_ignore_ascii_case("binary"))
                    .unwrap_or(false);
                let frame = if is_bin {
                    OutboundWsFrame::Binary(req.body.to_vec())
                } else {
                    OutboundWsFrame::Text(req.body.to_vec())
                };
                let sent = if let Some(cid) = params.get("connection_id") {
                    usize::from(
                        self.ws_hub
                            .send_to_cluster(&self.tenant_id, cid, frame)
                            .await,
                    )
                } else if let Some(key) = params.get("key") {
                    self.ws_hub
                        .send_to_key_cluster(&self.tenant_id, key, frame)
                        .await
                } else {
                    self.ws_hub.broadcast_cluster(&self.tenant_id, frame).await
                };
                Ok(Self::json_response(200, serde_json::json!({ "sent": sent })))
            }
            ("POST", "/v1/request") => {
                if req.body.len() > MAX_WS_FRAME_BYTES {
                    return Ok(Self::json_response(
                        413,
                        serde_json::json!({ "error": "WS request frame exceeds 512 KiB cap" }),
                    ));
                }
                let Some(key) = params.get("key").filter(|k| !k.is_empty()) else {
                    return Ok(Self::json_response(
                        400,
                        serde_json::json!({ "error": "missing key parameter" }),
                    ));
                };
                let Some(req_id) = params.get("req_id").filter(|r| !r.is_empty()) else {
                    return Ok(Self::json_response(
                        400,
                        serde_json::json!({ "error": "missing req_id parameter" }),
                    ));
                };
                let timeout_ms = params
                    .get("timeout_ms")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(1400)
                    .clamp(100, 1800);
                let (status, resp_bytes) = self
                    .ws_hub
                    .request_cluster(&self.tenant_id, key, req_id, req.body.to_vec(), timeout_ms)
                    .await;
                Ok(TunnelHttpResponse {
                    status,
                    headers: vec![("content-type".into(), "application/json".into())],
                    body: Bytes::from(resp_bytes),
                })
            }
            _ => Ok(Self::json_response(
                404,
                serde_json::json!({ "error": "unknown solid-ws.internal endpoint" }),
            )),
        }
    }
}

pub fn is_websocket_upgrade(headers: &hyper::HeaderMap) -> bool {
    let upgrade_ws = headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let has_key = headers.contains_key("sec-websocket-key");
    upgrade_ws && has_key
}

/// Computes RFC 6455 `Sec-WebSocket-Accept` header value.
pub fn compute_ws_accept(sec_websocket_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_websocket_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_websocket_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1_digest(&input);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Handles an HTTP `Upgrade: websocket` request using the Lambda-model `$connect/$message/$disconnect`
/// lifecycle so the tenant's `.solid` Wasm component runs ONLY on discrete events.
pub async fn handle_websocket_upgrade(
    daemon: SolidDaemon,
    req: hyper::Request<hyper::body::Incoming>,
    host: String,
    orig_path: String,
    client_ip: IpAddr,
) -> hyper::Response<Full<Bytes>> {
    if daemon.is_draining() {
        return crate::json_resp(503, r#"{"error":"node draining for Spot reclamation"}"#);
    }
    let Some(rec) = daemon.registry.resolve_domain(&host) else {
        return crate::json_resp(404, r#"{"error":"no solid-hosted app registered for host"}"#);
    };
    let now_s = solid_hosted_common::now_epoch_s();
    if let crate::AppAvailability::Unavailable {
        public_kind,
        diagnostic,
    } = daemon.evaluate_app_availability(&rec, Some(&host), now_s)
    {
        crate::health_sidecar::spawn_notify_app_funds_exhausted(
            &daemon,
            &rec,
            "app_unavailable_billing",
            diagnostic.message,
            now_s,
        );
        let validated_host =
            crate::error_page::resolve_validated_tenant_host(&rec.domains, &host);
        let accept = req.headers().get("accept").and_then(|v| v.to_str().ok());
        return crate::error_page::build_unavailable_response_at(
            public_kind,
            &validated_host,
            "GET",
            accept,
            now_s,
            None,
        );
    }

    // SOLID-003: Never allow external WebSocket upgrades targeting reserved `/_solid/` paths!
    if crate::is_reserved_internal_path(&orig_path) {
        return crate::json_resp(404, r#"{"error":"not found"}"#);
    }

    // SOLID-019: Enforce per-tenant and global WS connection caps BEFORE upgrading to 101!
    if daemon.ws_hub.total_active() >= MAX_WS_CONNS_TOTAL
        || daemon.ws_hub.active_count(&rec.tenant_id) >= MAX_WS_CONNS_PER_TENANT
    {
        return crate::json_resp(
            429,
            r#"{"error":"websocket connection limit reached"}"#,
        );
    }

    let Some(ws_key) = req
        .headers()
        .get("sec-websocket-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
    else {
        return crate::json_resp(400, r#"{"error":"missing Sec-WebSocket-Key"}"#);
    };
    let accept = compute_ws_accept(&ws_key);
    let conn_id = format!("ws_{}", PasskeyAuth::random_hex(12));
    let tenant_id = rec.tenant_id.clone();

    let connect_headers = match crate::filter_guest_request_headers(
        req.headers(),
        &daemon.config.admin_token,
        &rec.debug_token,
    ) {
        Ok(h) => h,
        Err(_) => {
            return crate::json_resp(
                431,
                r#"{"error":"request header fields exceed platform limit"}"#,
            );
        }
    };

    // Reserve slot atomically BEFORE sending 101 Switching Protocols to prevent cap race!
    let (tx, rx) = mpsc::channel::<OutboundWsFrame>(256);
    if let Err(msg) = daemon.ws_hub.try_register(&tenant_id, &conn_id, tx.clone()) {
        return crate::json_resp(429, &serde_json::json!({"error": msg}).to_string());
    }

    let on_upgrade = hyper::upgrade::on(req);
    let conn_id_for_task = conn_id.clone();
    let daemon_for_task = daemon.clone();
    let tenant_for_task = tenant_id.clone();
    tokio::spawn(async move {
        let Ok(upgraded) = on_upgrade.await else {
            daemon_for_task
                .ws_hub
                .unregister(&tenant_for_task, &conn_id_for_task);
            return;
        };
        run_ws_connection(
            daemon_for_task,
            upgraded,
            host,
            tenant_for_task,
            conn_id_for_task,
            orig_path,
            client_ip,
            connect_headers,
            tx,
            rx,
        )
        .await;
    });

    hyper::Response::builder()
        .status(101)
        .header("upgrade", "websocket")
        .header("connection", "Upgrade")
        .header("sec-websocket-accept", accept)
        .header("x-solid-ws-model", "lambda-ephemeral")
        .header("x-solid-ws-connection-id", conn_id)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn run_ws_connection(
    daemon: SolidDaemon,
    upgraded: hyper::upgrade::Upgraded,
    host: String,
    tenant_id: String,
    conn_id: String,
    orig_path: String,
    client_ip: IpAddr,
    connect_headers: Vec<(String, String)>,
    tx: mpsc::Sender<OutboundWsFrame>,
    mut rx: mpsc::Receiver<OutboundWsFrame>,
) {
    let io = TokioIo::new(upgraded);
    let (mut reader, mut writer) = tokio::io::split(io);

    // Writer task owns outbound RFC 6455 frame serialization (server frames are unmasked).
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            match frame {
                OutboundWsFrame::Text(payload) => {
                    if write_ws_frame(&mut writer, 0x1, &payload).await.is_err() {
                        break;
                    }
                }
                OutboundWsFrame::Binary(payload) => {
                    if write_ws_frame(&mut writer, 0x2, &payload).await.is_err() {
                        break;
                    }
                }
                OutboundWsFrame::Pong(payload) => {
                    let capped = &payload[..payload.len().min(MAX_WS_CONTROL_PAYLOAD_BYTES)];
                    if write_ws_frame(&mut writer, 0xA, capped).await.is_err() {
                        break;
                    }
                }
                OutboundWsFrame::Close(code, reason) => {
                    let mut p = code.to_be_bytes().to_vec();
                    let reason_bytes = reason.as_bytes();
                    let max_reason = MAX_WS_CONTROL_PAYLOAD_BYTES.saturating_sub(2);
                    p.extend_from_slice(&reason_bytes[..reason_bytes.len().min(max_reason)]);
                    let _ = write_ws_frame(&mut writer, 0x8, &p).await;
                    break;
                }
            }
        }
    });

    // 1. Ephemeral `$connect` invocation receives the filtered upgrade application headers;
    //    drop them immediately afterward so they are never retained or replayed on `$message`/`$disconnect`.
    //    SOLID-003: Uses typed `InvocationOrigin::InternalWs` so ONLY host-originated WS lifecycle
    //    calls can hit `/_solid/ws/*` and emit `x-solid-ws-*` control headers!
    let connect_pq = format!(
        "/_solid/ws/connect?connection_id={conn_id}&path={}",
        percent_encode_query_val(&orig_path, true)
    );
    let mut connect_ws_headers = connect_headers;
    connect_ws_headers.retain(|(k, _)| !k.to_ascii_lowercase().starts_with("x-solid-ws-"));
    connect_ws_headers.push(("x-solid-ws-event".into(), "connect".into()));
    connect_ws_headers.push(("x-solid-ws-connection-id".into(), conn_id.clone()));
    connect_ws_headers.push(("x-solid-ws-path".into(), orig_path.clone()));
    let connect_resp = daemon
        .execute_tenant_http_internal_ws(
            &host,
            "POST",
            &connect_pq,
            client_ip,
            &connect_ws_headers,
            &[],
        )
        .await;
    drop(connect_ws_headers);
    let connect_status = connect_resp.status().as_u16();
    // SOLID-019: Close connection on ANY guest `$connect` HTTP error (`>= 400`), including 404/500!
    if connect_status >= 400 {
        let (close_code, reason) = match connect_status {
            402 | 503 => (4002, "app temporarily unavailable"),
            401 | 403 => (1008, "connection rejected"),
            404 => (1008, "websocket route not found"),
            _ => (1011, "websocket connect handler failed"),
        };
        let _ = tx
            .send(OutboundWsFrame::Close(close_code, reason.into()))
            .await;
        daemon.ws_hub.unregister(&tenant_id, &conn_id);
        drop(tx);
        let _ = writer_task.await;
        return;
    }
    if let Some(ws_key_hdr) = connect_resp
        .headers()
        .get("x-solid-ws-key")
        .and_then(|v| v.to_str().ok())
    {
        daemon
            .ws_hub
            .set_key(&tenant_id, &conn_id, ws_key_hdr.to_string());
    }
    // Optional automatic org/app health event subscription for connected client sockets when
    // the app has opted in to `ws://health.solid.internal/` and returns `X-Solid-WS-Health-Stream: 1|org|app`.
    if let Some(sub_hdr) = connect_resp
        .headers()
        .get("x-solid-ws-health-stream")
        .and_then(|v| v.to_str().ok())
    {
        let lower = sub_hdr.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "1" | "true" | "org" | "app") {
            if let Some(rec_now) = daemon.registry.get_tenant(&tenant_id) {
                if rec_now.enable_health_ws_endpoint {
                    let scope_app = if lower == "app" {
                        Some(tenant_id.clone())
                    } else {
                        None
                    };
                    daemon.ws_hub.set_health_subscribed(
                        &tenant_id,
                        &conn_id,
                        true,
                        scope_app.clone(),
                    );
                    if let Some(ref oid) = rec_now.owner_account_id {
                        let snap = crate::health_sidecar::build_org_health_snapshot(
                            &daemon,
                            oid,
                            scope_app.as_deref(),
                        );
                        if let Ok(bytes) = serde_json::to_vec(&snap) {
                            let _ = tx.send(OutboundWsFrame::Text(bytes)).await;
                        }
                    }
                }
            }
        }
    }
    {
        let connect_target_key = connect_resp
            .headers()
            .get("x-solid-ws-target-key")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let connect_target_conn = connect_resp
            .headers()
            .get("x-solid-ws-target-conn")
            .or_else(|| connect_resp.headers().get("x-solid-ws-target"))
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let connect_broadcast = connect_resp
            .headers()
            .get("x-solid-ws-broadcast")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
            .unwrap_or(false);
        let connect_is_binary = connect_resp
            .headers()
            .get("x-solid-ws-opcode")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.eq_ignore_ascii_case("binary"))
            .unwrap_or(false);
        use http_body_util::BodyExt as _;
        let welcome = connect_resp
            .into_body()
            .collect()
            .await
            .map(|b| b.to_bytes().to_vec())
            .unwrap_or_default();
        if !welcome.is_empty() && welcome.len() <= MAX_WS_FRAME_BYTES {
            let out_frame = if connect_is_binary {
                OutboundWsFrame::Binary(welcome)
            } else {
                OutboundWsFrame::Text(welcome)
            };
            if let Some(tk) = connect_target_key {
                daemon
                    .ws_hub
                    .send_to_key_cluster(&tenant_id, &tk, out_frame)
                    .await;
            } else if let Some(tc) = connect_target_conn {
                daemon
                    .ws_hub
                    .send_to_cluster(&tenant_id, &tc, out_frame)
                    .await;
            } else if connect_broadcast {
                daemon
                    .ws_hub
                    .broadcast_cluster(&tenant_id, out_frame)
                    .await;
            } else {
                let _ = tx.send(out_frame).await;
            }
        }
    }

    // 2. Host-owned idle read loop with idle timeout, message rate cap, and RFC 6455 fragmentation support!
    let mut frag_opcode: Option<u8> = None;
    let mut frag_buf: Vec<u8> = Vec::new();
    let mut frag_count: usize = 0;
    let mut msg_window: std::collections::VecDeque<std::time::Instant> =
        std::collections::VecDeque::new();

    loop {
        let frame = match tokio::time::timeout(DEFAULT_WS_IDLE_TIMEOUT, read_ws_frame(&mut reader))
            .await
        {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                let code = if e.kind() == std::io::ErrorKind::InvalidData {
                    1002
                } else {
                    1006
                };
                let _ = tx
                    .send(OutboundWsFrame::Close(code, "protocol error".into()))
                    .await;
                break;
            }
            Err(_) => {
                let _ = tx
                    .send(OutboundWsFrame::Close(1001, "idle timeout".into()))
                    .await;
                break;
            }
        };

        // Control frames (0x8..=0xF) may arrive interleaved with fragmented data frames,
        // MUST have FIN=true and payload <= 125 bytes (enforced inside read_ws_frame).
        match frame.opcode {
            0x8 => {
                let _ = tx.send(OutboundWsFrame::Close(1000, "bye".into())).await;
                break;
            }
            0x9 => {
                // Ping -> answer RFC 6455 Pong (0xA) directly on host WITHOUT waking Wasm!
                let _ = tx.try_send(OutboundWsFrame::Pong(frame.payload));
                continue;
            }
            0xA => {
                continue;
            }
            0x0 | 0x1 | 0x2 => {}
            _ => {
                let _ = tx
                    .send(OutboundWsFrame::Close(1002, "unsupported opcode".into()))
                    .await;
                break;
            }
        }

        // Reassemble fragmented RFC 6455 messages with strict byte & fragment-count caps.
        let (msg_opcode, msg_payload) = if frame.opcode == 0x0 {
            let Some(orig_op) = frag_opcode else {
                let _ = tx
                    .send(OutboundWsFrame::Close(
                        1002,
                        "unexpected continuation frame".into(),
                    ))
                    .await;
                break;
            };
            frag_count += 1;
            if frag_count > MAX_WS_FRAGMENTS
                || frag_buf.len().saturating_add(frame.payload.len()) > MAX_WS_FRAME_BYTES
            {
                let _ = tx
                    .send(OutboundWsFrame::Close(1009, "message too large".into()))
                    .await;
                break;
            }
            frag_buf.extend_from_slice(&frame.payload);
            if !frame.fin {
                continue;
            }
            frag_opcode = None;
            frag_count = 0;
            (orig_op, std::mem::take(&mut frag_buf))
        } else if !frame.fin {
            if frag_opcode.is_some() {
                let _ = tx
                    .send(OutboundWsFrame::Close(
                        1002,
                        "interleaved fragmented message".into(),
                    ))
                    .await;
                break;
            }
            frag_opcode = Some(frame.opcode);
            frag_count = 1;
            frag_buf = frame.payload;
            continue;
        } else {
            if frag_opcode.is_some() {
                let _ = tx
                    .send(OutboundWsFrame::Close(
                        1002,
                        "unterminated fragmented message".into(),
                    ))
                    .await;
                break;
            }
            (frame.opcode, frame.payload)
        };

        // Per-connection inbound message rate cap (SOLID-019)
        let now = std::time::Instant::now();
        while let Some(&front) = msg_window.front() {
            if now.duration_since(front) >= Duration::from_secs(1) {
                msg_window.pop_front();
            } else {
                break;
            }
        }
        if msg_window.len() >= WS_MAX_MESSAGES_PER_SEC {
            let _ = tx
                .send(OutboundWsFrame::Close(1008, "message rate limit exceeded".into()))
                .await;
            break;
        }
        msg_window.push_back(now);

        let current_key = daemon.ws_hub.get_key(&tenant_id, &conn_id);
        // Fast-path RPC resolution for awaited `/v1/request` calls when a final JSON reply arrives
        // Strictly bound to connections tagged with the request's expected routing key!
        if msg_opcode == 0x1 {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&msg_payload) {
                let is_final = v.get("final").and_then(|b| b.as_bool()).unwrap_or(false)
                    || matches!(
                        v.get("type").and_then(|t| t.as_str()),
                        Some("infer_done" | "infer_error" | "firewater_result" | "rpc_reply")
                    );
                if is_final {
                    if let Some(rid) = v.get("req_id").and_then(|r| r.as_str()) {
                        daemon.ws_hub.resolve_request_waiter(
                            &tenant_id,
                            rid,
                            current_key.as_deref(),
                            msg_payload.clone(),
                        );
                    }
                }
            }
        }
        // Text (0x1) or Binary (0x2) -> wake ephemeral metered Wasm `$message` handler!
        let op_str = if msg_opcode == 0x1 { "text" } else { "binary" };
        let msg_pq = match &current_key {
            Some(k) => format!(
                "/_solid/ws/message?connection_id={conn_id}&opcode={op_str}&key={}",
                percent_encode_query_val(k, false)
            ),
            None => format!("/_solid/ws/message?connection_id={conn_id}&opcode={op_str}"),
        };
        let mut msg_headers = vec![
            ("x-solid-ws-event".into(), "message".into()),
            ("x-solid-ws-connection-id".into(), conn_id.clone()),
            ("x-solid-ws-path".into(), orig_path.clone()),
            ("x-solid-ws-opcode".into(), op_str.into()),
        ];
        if let Some(k) = &current_key {
            msg_headers.push(("x-solid-ws-key".into(), k.clone()));
        }
        let resp = daemon
            .execute_tenant_http_internal_ws(
                &host,
                "POST",
                &msg_pq,
                client_ip,
                &msg_headers,
                &msg_payload,
            )
            .await;
        let st = resp.status().as_u16();
        if st == 402 || st == 503 {
            let _ = tx
                .send(OutboundWsFrame::Close(
                    4002,
                    "app temporarily unavailable".into(),
                ))
                .await;
            break;
        }
        if st == 401 || st == 403 {
            let _ = tx
                .send(OutboundWsFrame::Close(1008, "unauthorized".into()))
                .await;
            break;
        }
        if let Some(ws_key_hdr) = resp
            .headers()
            .get("x-solid-ws-key")
            .and_then(|v| v.to_str().ok())
        {
            daemon
                .ws_hub
                .set_key(&tenant_id, &conn_id, ws_key_hdr.to_string());
        }
        let target_key = resp
            .headers()
            .get("x-solid-ws-target-key")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let target_conn = resp
            .headers()
            .get("x-solid-ws-target-conn")
            .or_else(|| resp.headers().get("x-solid-ws-target"))
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let broadcast = resp
            .headers()
            .get("x-solid-ws-broadcast")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
            .unwrap_or(false);
        use http_body_util::BodyExt as _;
        let body = resp
            .into_body()
            .collect()
            .await
            .map(|b| b.to_bytes().to_vec())
            .unwrap_or_default();
        if st < 400 && !body.is_empty() && body.len() <= MAX_WS_FRAME_BYTES {
            let out_frame = if msg_opcode == 0x1 {
                OutboundWsFrame::Text(body)
            } else {
                OutboundWsFrame::Binary(body)
            };
            if let Some(tk) = target_key {
                daemon
                    .ws_hub
                    .send_to_key_cluster(&tenant_id, &tk, out_frame)
                    .await;
            } else if let Some(tc) = target_conn {
                daemon
                    .ws_hub
                    .send_to_cluster(&tenant_id, &tc, out_frame)
                    .await;
            } else if broadcast {
                daemon
                    .ws_hub
                    .broadcast_cluster(&tenant_id, out_frame)
                    .await;
            } else if tx.send(out_frame).await.is_err() {
                break;
            }
        }
    }

    // 3. Cleanup & ephemeral `$disconnect` invocation
    let last_key = daemon.ws_hub.get_key(&tenant_id, &conn_id);
    daemon.ws_hub.unregister(&tenant_id, &conn_id);
    drop(tx);
    let _ = writer_task.await;
    if !daemon.is_draining() {
        let disc_pq = match &last_key {
            Some(k) => format!(
                "/_solid/ws/disconnect?connection_id={conn_id}&key={}",
                percent_encode_query_val(k, false)
            ),
            None => format!("/_solid/ws/disconnect?connection_id={conn_id}"),
        };
        let mut disc_headers = vec![
            ("x-solid-ws-event".into(), "disconnect".into()),
            ("x-solid-ws-connection-id".into(), conn_id.clone()),
            ("x-solid-ws-path".into(), orig_path.clone()),
        ];
        if let Some(k) = &last_key {
            disc_headers.push(("x-solid-ws-key".into(), k.clone()));
        }
        let _ = daemon
            .execute_tenant_http_internal_ws(&host, "POST", &disc_pq, client_ip, &disc_headers, &[])
            .await;
    }
}

struct InboundWsFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

async fn read_ws_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<InboundWsFrame>> {
    let mut head = [0u8; 2];
    match reader.read_exact(&mut head).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let fin = (head[0] & 0x80) != 0;
    let rsv = head[0] & 0x70;
    if rsv != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "non-zero WebSocket RSV bits without negotiated extension",
        ));
    }
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    // RFC 6455 §5.1: ALL client-to-server frames MUST be masked!
    if !masked {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unmasked client WebSocket frame violates RFC 6455",
        ));
    }
    let len_code = (head[1] & 0x7F) as u64;
    let payload_len = match len_code {
        0..=125 => len_code as usize,
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await?;
            let raw = u64::from_be_bytes(ext);
            usize::try_from(raw).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "websocket frame length overflow",
                )
            })?
        }
        _ => unreachable!(),
    };
    // RFC 6455 §5.5: Control frames (opcode >= 0x8) MUST NOT be fragmented and MUST be <= 125 bytes!
    if opcode >= 0x8 && (!fin || payload_len > MAX_WS_CONTROL_PAYLOAD_BYTES) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid WebSocket control frame (fragmented or > 125 bytes)",
        ));
    }
    if payload_len > MAX_WS_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "websocket frame exceeds 512 KiB cap",
        ));
    }
    let mut mask = [0u8; 4];
    reader.read_exact(&mut mask).await?;
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await?;
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Ok(Some(InboundWsFrame {
        fin,
        opcode,
        payload,
    }))
}

async fn write_ws_frame<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F));
    if payload.len() < 126 {
        header.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        header.push(126);
        header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    writer.write_all(&header).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

/// Pure-Rust FIPS 180-4 SHA-1 solely for RFC 6455 `Sec-WebSocket-Accept` handshake.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_websocket_accept_vector() {
        // Canonical test vector from RFC 6455 Section 1.3
        let accept = compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn ws_connect_header_filter_keeps_app_headers_and_strips_handshake_and_platform() {
        use hyper::header::{HeaderName, HeaderValue};
        let mut h = hyper::HeaderMap::new();
        h.insert("host", HeaderValue::from_static("app.example.com"));
        h.insert("upgrade", HeaderValue::from_static("websocket"));
        h.insert("connection", HeaderValue::from_static("Upgrade, X-Hop-Ws"));
        h.insert("x-hop-ws", HeaderValue::from_static("drop-hop"));
        h.insert("sec-websocket-key", HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="));
        h.insert("sec-websocket-version", HeaderValue::from_static("13"));
        h.insert("sec-websocket-protocol", HeaderValue::from_static("app-v1"));
        h.insert("sec-websocket-extensions", HeaderValue::from_static("permessage-deflate"));
        h.insert("origin", HeaderValue::from_static("https://app.example.com"));
        h.insert("stripe-signature", HeaderValue::from_static("t=1,v1=sig"));
        h.append(
            HeaderName::from_static("x-app-ws"),
            HeaderValue::from_static("one"),
        );
        h.append(
            HeaderName::from_static("x-app-ws"),
            HeaderValue::from_static("two"),
        );
        h.append(
            "authorization",
            HeaderValue::from_static("Bearer sh_live_platform"),
        );
        h.append(
            "authorization",
            HeaderValue::from_static("Bearer app_ws_jwt"),
        );
        h.insert(
            "cookie",
            HeaderValue::from_static("solid_session=ss_plat; app_ws=ok"),
        );
        h.insert("x-solid-ws-broadcast", HeaderValue::from_static("true"));

        let out = crate::filter_guest_request_headers(&h, "adm-secret", "dbg_tenant").unwrap();
        assert_eq!(
            out,
            vec![
                ("origin".into(), "https://app.example.com".into()),
                ("stripe-signature".into(), "t=1,v1=sig".into()),
                ("x-app-ws".into(), "one".into()),
                ("x-app-ws".into(), "two".into()),
                ("authorization".into(), "Bearer app_ws_jwt".into()),
                ("cookie".into(), "app_ws=ok".into()),
            ]
        );
    }

    #[tokio::test]
    async fn ws_control_tunnel_filters_and_pushes_by_key_with_tenant_isolation() {
        let hub = WsHub::new();
        let (tx_u1, mut rx_u1) = mpsc::channel(8);
        let (tx_u2, mut rx_u2) = mpsc::channel(8);
        let (tx_other_tenant, mut rx_other) = mpsc::channel(8);
        hub.register("tenant-a", "ws_1", tx_u1);
        hub.register("tenant-a", "ws_2", tx_u2);
        hub.register("tenant-b", "ws_3", tx_other_tenant);
        assert!(hub.set_key("tenant-a", "ws_1", "pinotd:user_alice".into()));
        assert!(hub.set_key("tenant-a", "ws_2", "pinotd:user_bob".into()));
        assert!(hub.set_key("tenant-b", "ws_3", "pinotd:user_alice".into()));

        let tunnel = WsControlTunnel::new("tenant-a".into(), hub.clone(), None);

        // 1. Filter connections by exact key -> only tenant-a's alice connection!
        let resp = tunnel
            .send_http(TunnelHttpRequest {
                method: "GET".into(),
                uri: "http://solid-ws.internal/v1/connections?key=pinotd%3Auser_alice".into(),
                headers: vec![],
                body: Bytes::new(),
            })
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["active"], 1);
        assert_eq!(v["connections"][0]["connection_id"], "ws_1");

        // 2. Push outbound message strictly to tenant-a's `pinotd:user_alice` key!
        let send_resp = tunnel
            .send_http(TunnelHttpRequest {
                method: "POST".into(),
                uri: "http://solid-ws.internal/v1/send?key=pinotd%3Auser_alice".into(),
                headers: vec![],
                body: Bytes::from_static(br#"{"type":"infer","prompt":"hi"}"#),
            })
            .await
            .unwrap();
        assert_eq!(send_resp.status, 200);
        let sv: serde_json::Value = serde_json::from_slice(&send_resp.body).unwrap();
        assert_eq!(sv["sent"], 1);

        match rx_u1.try_recv().unwrap() {
            OutboundWsFrame::Text(b) => assert_eq!(b, br#"{"type":"infer","prompt":"hi"}"#),
            _ => panic!("expected text frame"),
        }
        assert!(rx_u2.try_recv().is_err(), "bob must not receive alice's message");
        assert!(rx_other.try_recv().is_err(), "tenant-b must stay isolated");

        // 3. `/v1/request` binds waiter to expected key (rejects cross-key spoofing)
        let hub_bg = hub.clone();
        let reply_task = tokio::spawn(async move {
            let _ = rx_u1.recv().await.unwrap();
            // Bob attempting to spoof Alice's req_id MUST be rejected!
            assert!(!hub_bg.resolve_request_waiter(
                "tenant-a",
                "req_42",
                Some("pinotd:user_bob"),
                br#"{"spoofed":true}"#.to_vec(),
            ));
            // Alice's real connection resolves it cleanly!
            assert!(hub_bg.resolve_request_waiter(
                "tenant-a",
                "req_42",
                Some("pinotd:user_alice"),
                br#"{"type":"infer_done","req_id":"req_42","text":"ok"}"#.to_vec(),
            ));
        });
        let rpc_resp = tunnel
            .send_http(TunnelHttpRequest {
                method: "POST".into(),
                uri: "http://solid-ws.internal/v1/request?key=pinotd%3Auser_alice&req_id=req_42&timeout_ms=1000".into(),
                headers: vec![],
                body: Bytes::from_static(br#"{"type":"infer","req_id":"req_42","prompt":"hi"}"#),
            })
            .await
            .unwrap();
        reply_task.await.unwrap();
        assert_eq!(rpc_resp.status, 200);
        let rv: serde_json::Value = serde_json::from_slice(&rpc_resp.body).unwrap();
        assert_eq!(rv["text"], "ok");

        // 4. External hosts remain blocked when allow_egress_tunnel is false (inner == None)
        let blocked = tunnel
            .send_http(TunnelHttpRequest {
                method: "GET".into(),
                uri: "https://example.com/".into(),
                headers: vec![],
                body: Bytes::new(),
            })
            .await;
        assert!(blocked.is_err());
    }

    #[tokio::test]
    async fn cross_replica_ws_mesh_routes_connections_sends_and_rpcs() {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;

        async fn spawn_mesh_server(hub: WsHub, secret: String) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let h = hub.clone();
                    let sec = secret.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                            let h = h.clone();
                            let sec = sec.clone();
                            async move {
                                let hdr_sec = req
                                    .headers()
                                    .get(WS_MESH_AUTH_HEADER)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                if hdr_sec != sec {
                                    return Ok::<_, std::convert::Infallible>(
                                        hyper::Response::builder()
                                            .status(401)
                                            .body(Full::new(Bytes::from_static(b"{}")))
                                            .unwrap(),
                                    );
                                }
                                let method = req.method().as_str().to_string();
                                let pq = req
                                    .uri()
                                    .path_and_query()
                                    .map(|p| p.as_str())
                                    .unwrap_or("/")
                                    .to_string();
                                use http_body_util::BodyExt as _;
                                let body = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|b| b.to_bytes())
                                    .unwrap_or_default();
                                let (st, resp_bytes) =
                                    h.handle_internal_ws_mesh_http(&method, &pq, body).await;
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(st)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(resp_bytes)))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            });
            format!("http://{addr}")
        }

        let secret = "mesh-test-secret".to_string();
        let hub_a = WsHub::new();
        let hub_b = WsHub::new();
        hub_a.set_mesh_secret(secret.clone());
        hub_b.set_mesh_secret(secret.clone());

        let url_a = spawn_mesh_server(hub_a.clone(), secret.clone()).await;
        let url_b = spawn_mesh_server(hub_b.clone(), secret.clone()).await;
        hub_a.set_mesh_peers(vec![url_b]);
        hub_b.set_mesh_peers(vec![url_a]);

        // Node (`sentinel`) connected to Replica A; Browser connected to Replica B!
        let (tx_node, mut rx_node) = mpsc::channel(8);
        let (tx_browser, mut rx_browser) = mpsc::channel(8);
        hub_a.register("app_vineyard", "ws_node_a", tx_node);
        assert!(hub_a.set_key(
            "app_vineyard",
            "ws_node_a",
            "node:u1:relay_sentinel".into()
        ));
        hub_b.register("app_vineyard", "ws_browser_b", tx_browser);
        assert!(hub_b.set_key(
            "app_vineyard",
            "ws_browser_b",
            "client:u1:ws_browser_b".into()
        ));

        // 1. Replica B discovers Replica A's node via `list_connections_cluster`
        let listed = hub_b
            .list_connections_cluster("app_vineyard", None, Some("node:u1:"))
            .await;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].1.as_deref(), Some("node:u1:relay_sentinel"));

        // 2. Replica B forwards `search_request` to Replica A's `relay_sentinel`
        let sent = hub_b
            .send_to_key_cluster(
                "app_vineyard",
                "node:u1:relay_sentinel",
                OutboundWsFrame::Text(br#"{"type":"search_request","query":"fortitude"}"#.to_vec()),
            )
            .await;
        assert_eq!(sent, 1);
        match rx_node.recv().await.unwrap() {
            OutboundWsFrame::Text(b) => {
                assert_eq!(b, br#"{"type":"search_request","query":"fortitude"}"#);
            }
            _ => panic!("expected text frame on Replica A"),
        }

        // 3. Replica A forwards `search_result` directly back to Replica B's `ws_browser_b`
        let ok = hub_a
            .send_to_cluster(
                "app_vineyard",
                "ws_browser_b",
                OutboundWsFrame::Text(br#"{"type":"search_result","seq":0}"#.to_vec()),
            )
            .await;
        assert!(ok);
        match rx_browser.recv().await.unwrap() {
            OutboundWsFrame::Text(b) => {
                assert_eq!(b, br#"{"type":"search_result","seq":0}"#);
            }
            _ => panic!("expected text frame on Replica B"),
        }

        // 4. Replica B executes fast-path `/v1/request` RPC against Replica A's node!
        let hub_a_bg = hub_a.clone();
        let reply_task = tokio::spawn(async move {
            let _ = rx_node.recv().await.unwrap();
            assert!(hub_a_bg.resolve_request_waiter(
                "app_vineyard",
                "mcp_99",
                Some("node:u1:relay_sentinel"),
                br#"{"type":"rpc_reply","req_id":"mcp_99","ok":true}"#.to_vec(),
            ));
        });
        let (st, resp_bytes) = hub_b
            .request_cluster(
                "app_vineyard",
                "node:u1:relay_sentinel",
                "mcp_99",
                br#"{"type":"rpc_request","req_id":"mcp_99","op":"dht_stats"}"#.to_vec(),
                1000,
            )
            .await;
        reply_task.await.unwrap();
        assert_eq!(st, 200);
        let rv: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(rv["ok"], true);
    }
}
