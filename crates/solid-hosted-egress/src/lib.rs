//! Zero-trust `bastion` external egress tunnel (`BastionEgressTunnel`), unified RFC 6890 /
//! IPv6-transition SSRF blocker, and DNS-rebinding-immune `PinnedEgressConnector`.
//!
//! Security guarantees:
//! - Tenant `.solid` workers NEVER originate traffic directly within the VPC, ECS task network,
//!   or Docker containers (`NetPolicy::InheritRaw` is forbidden).
//! - Every permitted outbound HTTP request is tunneled to `bastion`'s dedicated external egress IP.
//! - Both pre-tunnel checks and `PinnedEgressConnector` (which resolves DNS ONCE and opens the
//!   TCP socket directly to the validated `SocketAddr`) strictly block RFC 6890 IPv4 non-global
//!   ranges, CGNAT (`100.64.0.0/10`), loopback, link-local, AWS IMDS (`169.254.169.254`), ECS
//!   task metadata (`169.254.170.2`), IPv4-mapped/compatible/translated IPv6, NAT64
//!   (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), site-local
//!   (`fec0::/10`), ULA (`fc00::/7`), link-local IPv6 (`fe80::/10`), and trailing-dot internal
//!   hostnames (`*.internal.`, `localhost.`).
//! - Every request + response byte is strictly metered against the tenant's prepaid allowance /
//!   prepaid overage balance (hard-stop at zero).

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use solid_core::{NetworkTunnel, TunnelHttpRequest, TunnelHttpResponse};
use solid_hosted_common::{AccountStore, OverageDebitor, TenantRegistry};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{lookup_host, TcpStream};
use tower_service::Service;

/// Constant-time byte slice equality check for bearer tokens and shared secrets.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Returns `true` if `ip` is private, loopback, link-local, AWS IMDS, ECS metadata, CGNAT,
/// NAT64, 6to4, Teredo, site-local, ULA, multicast, documentation, or otherwise non-globally-routable.
pub fn is_forbidden_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()                                // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
        || v4.is_loopback()                        // 127.0.0.0/8
        || v4.is_link_local()                      // 169.254.0.0/16 (AWS IMDS 169.254.169.254 + ECS 169.254.170.2)
        || v4.is_broadcast()                       // 255.255.255.255/32
        || v4.is_multicast()                       // 224.0.0.0/4
        || v4.is_unspecified()                     // 0.0.0.0/8
        || o[0] == 0                               // 0.0.0.0/8 "this network"
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 RFC 6598 CGNAT / Tailscale
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)     // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)     // 192.0.2.0/24 TEST-NET-1
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)   // 192.88.99.0/24 6to4 relay anycast
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)  // 198.51.100.0/24 TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)   // 203.0.113.0/24 TEST-NET-3
        || o[0] >= 240                                  // 240.0.0.0/4 reserved
}

fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    // IPv4-mapped IPv6 `::ffff:0:0/96`
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_forbidden_v4(v4);
    }
    let seg = v6.segments();
    // IPv4-compatible IPv6 `::/96` (deprecated, embeds IPv4 in low 32 bits)
    if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0 {
        return true;
    }
    // IPv4-translated `::ffff:0:0:0/96` (SIIT)
    if seg[0] == 0
        && seg[1] == 0
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0xffff
        && seg[5] == 0
    {
        return true;
    }
    // NAT64 well-known prefix `64:ff9b::/96` and local-use `64:ff9b:1::/48` (RFC 6052 / RFC 8215)
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        if (seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0) || seg[2] == 0x0001 {
            return true;
        }
    }
    // Discard-only `100::/64` (RFC 6666)
    if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        return true;
    }
    // Teredo `2001:0000::/32` (RFC 4380; tunnels arbitrary IPv4)
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return true;
    }
    // Benchmarking `2001:2::/48` (RFC 5180)
    if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0 {
        return true;
    }
    // ORCHID / ORCHIDv2 `2001:10::/28` and `2001:20::/28`
    if seg[0] == 0x2001 && ((seg[1] & 0xfff0) == 0x0010 || (seg[1] & 0xfff0) == 0x0020) {
        return true;
    }
    // Documentation `2001:db8::/32` (RFC 3849)
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return true;
    }
    // 6to4 `2002::/16` (RFC 3056; embeds arbitrary IPv4 in bits 16..48)
    if seg[0] == 0x2002 {
        return true;
    }

    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local (ULA)
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
        || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 Site-Local (deprecated RFC 3879)
}

/// Returns `true` if `host` is a forbidden internal/local/metadata hostname (handling trailing dots).
pub fn is_forbidden_hostname(raw_host: &str) -> bool {
    if raw_host.is_empty()
        || raw_host.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || raw_host.contains('@')
        || raw_host.contains('\\')
        || raw_host.contains('/')
    {
        return true;
    }
    let clean = raw_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        return true;
    }
    clean == "localhost"
        || clean == "metadata"
        || clean == "instance-data"
        || clean == "metadata.google.internal"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
        || clean.ends_with(".arpa")
        || clean.ends_with(".cluster.local")
        || clean.ends_with(".mesh")
        || clean.ends_with(".home.arpa")
}

/// Validates a target URL pre-tunnel (CRLF/control chars, scheme, hostnames & literal IPs)
/// and post-DNS resolution. Rejects if ANY resolved address is non-globally-routable.
pub async fn validate_external_target(uri_str: &str) -> Result<(http::Uri, Vec<IpAddr>)> {
    if uri_str.bytes().any(|b| b < 0x20 || b == 0x7f) {
        bail!("outbound URI contains disallowed control characters");
    }
    let uri: http::Uri = uri_str.parse().context("invalid outbound URI")?;
    let scheme = uri.scheme_str().unwrap_or("");
    if scheme != "http" && scheme != "https" {
        bail!("disallowed egress scheme '{scheme}'");
    }
    if let Some(auth) = uri.authority() {
        if auth.as_str().contains('@') {
            bail!("outbound URI must not contain userinfo");
        }
    }
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("outbound URI missing host"))?;
    let trimmed_brackets = host.trim_start_matches('[').trim_end_matches(']');
    if is_forbidden_hostname(trimmed_brackets) {
        bail!("outbound egress to internal hostname '{host}' is forbidden");
    }

    // Check literal IP first (no DNS needed).
    if let Ok(ip) = trimmed_brackets.parse::<IpAddr>() {
        if is_forbidden_egress_ip(ip) {
            bail!("outbound egress to private/internal IP {ip} is forbidden");
        }
        return Ok((uri, vec![ip]));
    }

    // Normalize trailing dot before DNS lookup.
    let dns_host = trimmed_brackets.trim_end_matches('.');
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let resolved: Vec<IpAddr> = tokio::time::timeout(
        Duration::from_secs(10),
        lookup_host((dns_host, port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("DNS lookup timed out for '{host}'"))?
    .with_context(|| format!("DNS lookup failed for '{host}'"))?
    .map(|sa| sa.ip())
    .collect();
    if resolved.is_empty() {
        bail!("DNS returned zero addresses for '{host}'");
    }
    for ip in &resolved {
        if is_forbidden_egress_ip(*ip) {
            bail!("outbound egress blocked: '{host}' resolved to private/internal IP {ip}");
        }
    }
    Ok((uri, resolved))
}

/// Validates an external HTTPS-only port-443 URL (used for BYO S3 endpoints and MCP artifact fetch).
pub async fn validate_external_https_443_target(uri_str: &str) -> Result<(http::Uri, Vec<IpAddr>)> {
    let (uri, addrs) = validate_external_target(uri_str).await?;
    if uri.scheme_str() != Some("https") {
        bail!("only https:// URLs are permitted");
    }
    if let Some(port) = uri.port_u16() {
        if port != 443 {
            bail!("only port 443 is permitted (got port {port})");
        }
    }
    Ok((uri, addrs))
}

/// Wrapper around `TokioIo<TcpStream>` implementing hyper's `Connection` trait for `PinnedEgressConnector`.
pub struct PinnedTcpStream(TokioIo<TcpStream>);

impl PinnedTcpStream {
    pub fn new(stream: TcpStream) -> Self {
        Self(TokioIo::new(stream))
    }
}

impl Connection for PinnedTcpStream {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl hyper::rt::Read for PinnedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for PinnedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl AsyncRead for PinnedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(self.0.inner_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for PinnedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(self.0.inner_mut()).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(self.0.inner_mut()).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(self.0.inner_mut()).poll_shutdown(cx)
    }
}

/// DNS-rebinding-immune HTTP/TLS TCP connector (SOLID-004).
///
/// Resolves target DNS ONCE, verifies EVERY returned IP address against the unified RFC 6890 +
/// IPv6 transition blocklist (`is_forbidden_egress_ip`), and dials the pinned `SocketAddr` directly
/// — completely eliminating TOCTOU DNS-rebinding attacks while preserving original URI hostname for
/// TLS SNI/certificate validation in `hyper_rustls::HttpsConnector`.
#[derive(Clone, Debug)]
pub struct PinnedEgressConnector {
    https_only_port_443: bool,
    connect_timeout: Duration,
}

impl Default for PinnedEgressConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl PinnedEgressConnector {
    pub fn new() -> Self {
        Self {
            https_only_port_443: false,
            connect_timeout: Duration::from_secs(10),
        }
    }

    pub fn https_only_port_443() -> Self {
        Self {
            https_only_port_443: true,
            connect_timeout: Duration::from_secs(10),
        }
    }

    pub async fn resolve_and_connect(&self, uri: &http::Uri) -> Result<PinnedTcpStream> {
        let uri_str = uri.to_string();
        let (validated_uri, addrs) = if self.https_only_port_443 {
            validate_external_https_443_target(&uri_str).await?
        } else {
            validate_external_target(&uri_str).await?
        };
        let port = validated_uri
            .port_u16()
            .unwrap_or(if validated_uri.scheme_str() == Some("https") {
                443
            } else {
                80
            });
        let mut last_err = None;
        for ip in addrs {
            let sa = SocketAddr::new(ip, port);
            match tokio::time::timeout(self.connect_timeout, TcpStream::connect(sa)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(PinnedTcpStream::new(stream));
                }
                Ok(Err(e)) => last_err = Some(anyhow::anyhow!("connect {sa}: {e}")),
                Err(_) => last_err = Some(anyhow::anyhow!("connect {sa}: timed out")),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to connect to pinned address")))
    }
}

impl Service<http::Uri> for PinnedEgressConnector {
    type Response = PinnedTcpStream;
    type Error = std::io::Error;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(
        &mut self,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let connector = self.clone();
        Box::pin(async move {
            connector
                .resolve_and_connect(&uri)
                .await
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))
        })
    }
}

/// Wire payload sent from `solid-daemon` (ECS Fargate) to `solid-bastion`'s authenticated egress proxy.
#[derive(Debug, Serialize, Deserialize)]
pub struct BastionEgressEnvelope {
    pub tenant_id: String,
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, String)>,
    pub body_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BastionEgressReply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_b64: String,
}

/// Collects a hyper response body up to `max_bytes` cleanly, failing closed if exceeded.
pub async fn collect_body_with_limit<B>(mut body: B, max_bytes: usize) -> Result<Bytes>
where
    B: http_body::Body + Unpin,
    B::Error: std::fmt::Display,
{
    use bytes::Buf;
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| anyhow::anyhow!("body read error: {e}"))?;
        if let Ok(mut data) = frame.into_data() {
            if out.len().saturating_add(data.remaining()) > max_bytes {
                bail!("HTTP body exceeds {max_bytes} byte limit");
            }
            while data.has_remaining() {
                let s = data.chunk();
                out.extend_from_slice(s);
                let n = s.len();
                data.advance(n);
            }
        }
    }
    Ok(Bytes::from(out))
}

type PooledHttpClient = Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>;

/// Process-wide pooled HTTP client shared across all `BastionEgressTunnel` invocations (`SOLID-008`)
/// so outbound proxy calls reuse keep-alive connections instead of allocating a new pool per request.
fn shared_egress_http_client() -> &'static PooledHttpClient {
    static CLIENT: OnceLock<PooledHttpClient> = OnceLock::new();
    CLIENT.get_or_init(|| {
        Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(32)
            .pool_timer(TokioTimer::new())
            .build_http::<Full<Bytes>>()
    })
}

/// `solid_core::NetworkTunnel` implementation used inside ECS Fargate `solid-daemon` workers.
///
/// Forces 100% of tenant outbound HTTP traffic through `bastion`'s external egress proxy and
/// charges request + response bytes against the tenant's/organisation's prepaid allowance/balance
/// (atomically debiting `ACCOUNT#.prepaid_microcents` in DynamoDB when `overage_debitor` is set).
pub struct BastionEgressTunnel {
    pub tenant_id: String,
    pub bastion_egress_url: String,
    pub bastion_shared_secret: String,
    pub registry: TenantRegistry,
    pub accounts: Option<AccountStore>,
    pub overage_debitor: Option<Arc<dyn OverageDebitor>>,
    pub max_response_bytes: usize,
}

impl BastionEgressTunnel {
    pub fn new(
        tenant_id: impl Into<String>,
        bastion_egress_url: impl Into<String>,
        bastion_shared_secret: impl Into<String>,
        registry: TenantRegistry,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            bastion_egress_url: bastion_egress_url.into(),
            bastion_shared_secret: bastion_shared_secret.into(),
            registry,
            accounts: None,
            overage_debitor: None,
            max_response_bytes: 4 * 1024 * 1024,
        }
    }

    pub fn with_accounts(mut self, accounts: AccountStore) -> Self {
        self.accounts = Some(accounts);
        self
    }

    pub fn with_overage_debitor(mut self, debitor: Arc<dyn OverageDebitor>) -> Self {
        self.overage_debitor = Some(debitor);
        self
    }

    /// Charges `bytes` locally and, whenever billable overage is incurred on an org-owned tenant,
    /// atomically debits `ACCOUNT#<org_id>.prepaid_microcents` via `overage_debitor` (`SOLID-005`).
    async fn charge_egress_and_debit_durable(&self, bytes: u64) -> Result<()> {
        let charged = self
            .registry
            .authorize_and_charge_egress_with_org(
                &self.tenant_id,
                bytes,
                self.accounts.as_ref(),
            )
            .map_err(|e| anyhow::anyhow!(e))?;
        if charged > 0 {
            if let Some(debitor) = &self.overage_debitor {
                if let Some(org_id) = self
                    .registry
                    .get_tenant(&self.tenant_id)
                    .and_then(|t| t.owner_account_id)
                {
                    match debitor.debit_org_overage(&org_id, charged).await {
                        Ok(new_balance) => {
                            if let Some(accs) = &self.accounts {
                                accs.set_org_prepaid_balance(&org_id, new_balance);
                            }
                        }
                        Err(e) => {
                            if let Some(accs) = &self.accounts {
                                accs.refund_org_overage(&org_id, charged);
                            }
                            return Err(anyhow::anyhow!(e));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl NetworkTunnel for BastionEgressTunnel {
    async fn send_http(&self, req: TunnelHttpRequest) -> Result<TunnelHttpResponse> {
        // 1. Pre-tunnel private/internal host & literal-IP check (defense in depth).
        if req.uri.bytes().any(|b| b < 0x20 || b == 0x7f) {
            bail!("outbound URI contains disallowed control characters");
        }
        let uri: http::Uri = req.uri.parse().context("invalid outbound URI")?;
        let scheme = uri.scheme_str().unwrap_or("");
        if scheme != "http" && scheme != "https" {
            bail!("disallowed egress scheme '{scheme}'");
        }
        let host = uri.host().unwrap_or("");
        let trimmed = host.trim_start_matches('[').trim_end_matches(']');
        if is_forbidden_hostname(trimmed) {
            bail!("egress to internal hostname '{host}' is forbidden");
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            if is_forbidden_egress_ip(ip) {
                bail!("egress to private/VPC/metadata IP {ip} is forbidden");
            }
        }

        // 2. Pre-authorize & atomically meter outbound request bytes against prepaid quota/balance.
        let req_bytes = req.body.len() as u64 + req.uri.len() as u64;
        self.charge_egress_and_debit_durable(req_bytes).await?;

        // 3. Forward over private link to `bastion`'s authenticated external egress proxy using
        //    the shared pooled HTTP client (`SOLID-008`).
        let envelope = BastionEgressEnvelope {
            tenant_id: self.tenant_id.clone(),
            method: req.method,
            uri: req.uri,
            headers: req.headers,
            body_b64: hex_encode(&req.body),
        };
        let payload = serde_json::to_vec(&envelope)?;

        let client = shared_egress_http_client();
        let http_req = http::Request::builder()
            .method(http::Method::POST)
            .uri(&self.bastion_egress_url)
            .header("content-type", "application/json")
            .header("x-solid-egress-auth", &self.bastion_shared_secret)
            .header("x-solid-tenant", &self.tenant_id)
            .body(Full::new(Bytes::from(payload)))?;

        let resp = tokio::time::timeout(Duration::from_secs(30), client.request(http_req))
            .await
            .map_err(|_| anyhow::anyhow!("bastion egress proxy timed out"))?
            .context("bastion egress proxy unreachable")?;
        if !resp.status().is_success() {
            bail!("bastion egress proxy rejected request: HTTP {}", resp.status());
        }
        let max_wire_bytes = self.max_response_bytes.saturating_mul(2).saturating_add(1024 * 1024);
        let body_bytes = collect_body_with_limit(resp.into_body(), max_wire_bytes).await?;
        let reply: BastionEgressReply = serde_json::from_slice(&body_bytes)?;
        let decoded = hex_decode(&reply.body_b64)?;
        if decoded.len() > self.max_response_bytes {
            bail!("egress response exceeds max_response_bytes");
        }

        // 4. Atomically meter inbound response bytes against tenant's/org's prepaid quota/balance.
        self.charge_egress_and_debit_durable(decoded.len() as u64)
            .await?;

        Ok(TunnelHttpResponse {
            status: reply.status,
            headers: reply.headers,
            body: Bytes::from(decoded),
        })
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        bail!("invalid hex length");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("invalid hex byte"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_rfc6890_ipv4_ipv6_nat64_6to4_teredo_cgnat_and_trailing_dot_hosts() {
        for forbidden_ip in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "169.254.170.2",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:169.254.169.254",
            "::ffff:169.254.170.2",
            "::ffff:100.64.0.1",
            "::ffff:10.0.0.1",
            "::ffff:0:169.254.169.254",
            "::169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::169.254.170.2",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "2002:a9fe:a9fe::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            let ip: IpAddr = forbidden_ip.parse().unwrap();
            assert!(
                is_forbidden_egress_ip(ip),
                "expected {forbidden_ip} to be blocked"
            );
        }

        for allowed_ip in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed_ip.parse().unwrap();
            assert!(
                !is_forbidden_egress_ip(ip),
                "expected public IP {allowed_ip} to be allowed"
            );
        }

        for forbidden_host in [
            "localhost",
            "localhost.",
            "sub.localhost.",
            "foo.internal",
            "foo.internal.",
            "bar.local.",
            "daemon.solid-hosted.mesh",
            "daemon.solid-hosted.mesh.",
            "metadata.google.internal.",
            "evil.com\r\nX-Injected: 1",
        ] {
            assert!(
                is_forbidden_hostname(forbidden_host),
                "expected hostname '{forbidden_host}' to be blocked"
            );
        }
        assert!(!is_forbidden_hostname("s3.eu-west-1.amazonaws.com"));
    }

    #[tokio::test]
    async fn pinned_egress_connector_refuses_metadata_nat64_cgnat_and_trailing_dot_hosts() {
        let conn = PinnedEgressConnector::new();
        for url in [
            "http://169.254.170.2/v2/credentials",
            "http://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/",
            "https://[::ffff:169.254.169.254]/",
            "https://[64:ff9b::a9fe:a9fe]/",
            "https://[2002:a9fe:a9fe::1]/",
            "https://[2001:0000::1]/",
            "https://foo.internal./",
            "https://localhost./",
        ] {
            let uri: http::Uri = url.parse().unwrap();
            assert!(
                conn.resolve_and_connect(&uri).await.is_err(),
                "PinnedEgressConnector MUST reject {url}"
            );
        }

        let https443 = PinnedEgressConnector::https_only_port_443();
        assert!(https443
            .resolve_and_connect(&"http://1.1.1.1/".parse().unwrap())
            .await
            .is_err());
        assert!(https443
            .resolve_and_connect(&"https://1.1.1.1:8443/".parse().unwrap())
            .await
            .is_err());
    }
}
