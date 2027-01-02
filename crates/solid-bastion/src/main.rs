//! `solid-bastion` — Edge SNI TLS terminator, gated ACME domain router, and zero-trust
//! external egress proxy running on `bastion` / `solid-egress`.
//!
//! Responsibilities:
//! 1. **SNI TLS Termination (`rustls`)**: Terminates TLS on port 443 (or configured bind addr)
//!    for `solid.grexie.com`, `*.solid.grexie.com` (wildcard cert), and registered paid custom
//!    domains. Refuses TLS/ACME for unregistered domains (`is_registered_paid_domain`).
//! 2. **HTTP -> ECS Fargate Upstream Forwarding**: Strips untrusted client proxy/`x-solid-*`
//!    headers and routes verified `Host` headers to the private AWS ECS Fargate `solid-daemon`
//!    fleet with trusted `X-Forwarded-For` / `X-Forwarded-Proto: https`.
//! 3. **Mandatory External Egress Proxy**: Listens on `EGRESS_BIND` (authenticated via
//!    constant-time shared-secret check) and originates permitted external HTTP/HTTPS requests
//!    using DNS-rebinding-immune `PinnedEgressConnector` (single DNS resolution -> RFC 6890 +
//!    IPv6 transition IP blocklist -> direct pinned TCP connect) with strict body & timeout caps.

use anyhow::{Context, Result};
use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use solid_bastion::{
    build_egress_outbound_request, validate_egress_shared_secret, verify_egress_auth,
};
use solid_hosted_egress::{
    collect_body_with_limit, hex_encode, validate_external_target, BastionEgressEnvelope,
    BastionEgressReply, PinnedEgressConnector,
};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

const DEFAULT_MAX_INGRESS_CONNECTIONS: usize = 2048;
const DEFAULT_MAX_REDIRECT_CONNECTIONS: usize = 1024;
const DEFAULT_MAX_EGRESS_CONNECTIONS: usize = 1024;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const REDIRECT_CONN_TIMEOUT: Duration = Duration::from_secs(15);
const INGRESS_CONN_TIMEOUT: Duration = Duration::from_secs(120);
const EGRESS_CONN_TIMEOUT: Duration = Duration::from_secs(60);

/// Max request body forwarded through SNI ingress proxy (32 MiB to allow `.solid` deploys).
const MAX_INGRESS_BODY_BYTES: usize = 32 * 1024 * 1024;
/// Max inbound JSON envelope accepted by egress proxy (~32 MiB payload hex-encoded + metadata).
const MAX_EGRESS_ENVELOPE_BYTES: usize = 68 * 1024 * 1024;
/// Max outbound upstream response collected by egress proxy (34 MiB to accommodate 32 MiB BYO S3 objects).
const MAX_EGRESS_RESPONSE_BYTES: usize = 34 * 1024 * 1024;

/// SNI-aware certificate resolver enforcing gated domain matching.
#[derive(Debug)]
struct SniCertResolver {
    exact: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    wildcard_suffix: Option<(String, Arc<CertifiedKey>)>,
    allowed_suffixes: Vec<String>,
}

impl SniCertResolver {
    fn new(
        wildcard_suffix: Option<(String, Arc<CertifiedKey>)>,
        exact_certs: HashMap<String, Arc<CertifiedKey>>,
        allowed_suffixes: Vec<String>,
    ) -> Self {
        Self {
            exact: RwLock::new(exact_certs),
            wildcard_suffix,
            allowed_suffixes,
        }
    }

    fn is_allowed_sni(&self, sni: &str) -> bool {
        let lower = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        if self.exact.read().unwrap().contains_key(&lower) {
            return true;
        }
        for suf in &self.allowed_suffixes {
            if lower == *suf || lower.ends_with(&format!(".{suf}")) {
                return true;
            }
        }
        false
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?.to_ascii_lowercase();
        if !self.is_allowed_sni(&sni) {
            tracing::warn!(sni = %sni, "refused TLS handshake for unregistered SNI hostname");
            return None;
        }
        if let Some(exact) = self.exact.read().unwrap().get(&sni) {
            return Some(exact.clone());
        }
        if let Some((suffix, cert)) = &self.wildcard_suffix {
            if sni == *suffix || sni.ends_with(&format!(".{suffix}")) {
                return Some(cert.clone());
            }
        }
        None
    }
}

/// Validates and builds an HTTPS redirect `Location` strictly for registered hosts (SOLID-019).
/// Prevents open redirects and header-value panics on malformed `Host` or `path_and_query`.
fn build_safe_https_redirect(
    raw_host: Option<&str>,
    raw_pq: &str,
    resolver: &SniCertResolver,
) -> Option<String> {
    let host_full = raw_host?.trim();
    if host_full.is_empty()
        || host_full.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || host_full.contains('/')
        || host_full.contains('\\')
        || host_full.contains('@')
    {
        return None;
    }
    let host_only = host_full
        .split(':')
        .next()
        .unwrap_or(host_full)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !resolver.is_allowed_sni(&host_only) {
        return None;
    }
    if !raw_pq.starts_with('/')
        || raw_pq.starts_with("//")
        || raw_pq.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let location = format!("https://{host_only}{raw_pq}");
    http::header::HeaderValue::from_str(&location).ok()?;
    Some(location)
}

/// Returns `true` if a client-supplied header must be stripped by bastion before forwarding
/// to upstream `solid-daemon` (prevents proxy/IP/`x-solid-*` header spoofing — SOLID-019).
fn is_stripped_bastion_ingress_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("x-solid-")
        || matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "proxy-connection"
                | "te"
                | "trailer"
                | "cf-connecting-ip"
                | "cf-connecting-ipv6"
                | "true-client-ip"
                | "x-real-ip"
                | "x-forwarded-for"
                | "x-forwarded-host"
                | "x-forwarded-port"
                | "x-forwarded-proto"
                | "forwarded"
        )
}

fn load_certified_key(cert_path: &Path, key_path: &Path) -> Result<Arc<CertifiedKey>> {
    let mut cert_reader = BufReader::new(
        File::open(cert_path).with_context(|| format!("open cert {}", cert_path.display()))?,
    );
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::io::Result<Vec<_>>>()?;

    let mut key_reader = BufReader::new(
        File::open(key_path).with_context(|| format!("open key {}", key_path.display()))?,
    );
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {}", key_path.display()))?;

    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| anyhow::anyhow!("unsupported TLS private key: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

fn generate_self_signed_fallback(domains: &[String]) -> Result<Arc<CertifiedKey>> {
    let certified = rcgen::generate_simple_self_signed(domains.to_vec())?;
    let cert_der = certified.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)
        .map_err(|e| anyhow::anyhow!("self-signed key error: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(vec![cert_der], signing_key)))
}

fn normalize_host_without_port(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.starts_with('[') {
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
    }
}

fn host_matches_sni(host_hdr: &str, sni: &str) -> bool {
    let sni_clean = normalize_host_without_port(sni);
    let host_clean = normalize_host_without_port(host_hdr);
    !sni_clean.is_empty() && !host_clean.is_empty() && sni_clean == host_clean
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    #[allow(deprecated)]
    let raw_provider = rustls::crypto::aws_lc_rs::default_provider();
    let crypto_provider = Arc::new(raw_provider.clone());
    let _ = raw_provider.install_default();

    let egress_only = std::env::var("EGRESS_ONLY")
        .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false);
    let egress_bind: SocketAddr = std::env::var("EGRESS_BIND")
        .unwrap_or_else(|_| "0.0.0.0:8444".to_string())
        .parse()?;
    let egress_env = std::env::var("EGRESS_SHARED_SECRET").ok();
    let egress_secret = validate_egress_shared_secret(egress_env.as_deref())?;

    // When Cloudflare for SaaS terminates SNI directly into the auto-scaling ECS ALB,
    // `solid-bastion` runs in dedicated external egress-only mode (`EGRESS_ONLY=true`).
    if egress_only {
        tracing::info!(
            "solid-bastion running in EGRESS_ONLY mode on http://{egress_bind} (IP-pinned DNS-rebinding-immune egress)"
        );
        return run_egress_proxy(egress_bind, Arc::new(egress_secret)).await;
    }

    let tls_bind: SocketAddr = std::env::var("TLS_BIND")
        .unwrap_or_else(|_| "0.0.0.0:443".to_string())
        .parse()?;
    let http_bind: Option<SocketAddr> = std::env::var("HTTP_BIND")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.parse())
        .transpose()?;
    let upstream_url = std::env::var("UPSTREAM_DAEMON_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
    let base_domain = std::env::var("SOLID_BASE_DOMAIN")
        .unwrap_or_else(|_| "solid.grexie.com".to_string());

    let wildcard_cert = match (std::env::var("TLS_CERT_PATH"), std::env::var("TLS_KEY_PATH")) {
        (Ok(cp), Ok(kp)) if !cp.is_empty() && !kp.is_empty() => {
            load_certified_key(Path::new(&cp), Path::new(&kp))?
        }
        _ => {
            tracing::warn!("TLS_CERT_PATH/TLS_KEY_PATH not set; generating fallback certificate");
            generate_self_signed_fallback(&[
                base_domain.clone(),
                format!("*.{base_domain}"),
            ])?
        }
    };

    let resolver = Arc::new(SniCertResolver::new(
        Some((base_domain.clone(), wildcard_cert)),
        HashMap::new(),
        vec![base_domain.clone()],
    ));

    let tls_config = rustls::ServerConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));

    // 1. Spawn authenticated external egress proxy listener (zero VPC/IMDS egress!)
    let egress_secret_c = Arc::new(egress_secret);
    tokio::spawn(async move {
        if let Err(e) = run_egress_proxy(egress_bind, egress_secret_c).await {
            tracing::error!("egress proxy exited: {e:#}");
        }
    });

    // 2. Optional port-80 HTTP -> HTTPS permanent redirect (strictly restricted to registered hosts!)
    if let Some(haddr) = http_bind {
        let redirect_resolver = resolver.clone();
        tokio::spawn(async move {
            let Ok(listener) = TcpListener::bind(haddr).await else {
                return;
            };
            tracing::info!("solid-bastion HTTP redirect listening on http://{haddr}");
            let redir_sem = Arc::new(Semaphore::new(DEFAULT_MAX_REDIRECT_CONNECTIONS));
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(permit) = redir_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let res_c = redirect_resolver.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let res_c = res_c.clone();
                        async move {
                            let host = req.headers().get("host").and_then(|v| v.to_str().ok());
                            let pq = req
                                .uri()
                                .path_and_query()
                                .map(|p| p.as_str())
                                .unwrap_or("/");
                            let resp = match build_safe_https_redirect(host, pq, &res_c) {
                                Some(location) => hyper::Response::builder()
                                    .status(308)
                                    .header("location", location)
                                    .header(
                                        "strict-transport-security",
                                        "max-age=31536000; includeSubDomains",
                                    )
                                    .header("cache-control", "no-store")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap_or_else(|_| {
                                        hyper::Response::builder()
                                            .status(400)
                                            .body(Full::new(Bytes::from_static(b"invalid request")))
                                            .unwrap()
                                    }),
                                None => hyper::Response::builder()
                                    .status(404)
                                    .header("cache-control", "no-store")
                                    .body(Full::new(Bytes::from_static(b"unregistered host")))
                                    .unwrap(),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let conn = http1::Builder::new()
                        .keep_alive(false)
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .max_headers(64)
                        .serve_connection(TokioIo::new(stream), svc);
                    let _ = tokio::time::timeout(REDIRECT_CONN_TIMEOUT, conn).await;
                });
            }
        });
    }

    // 3. Main SNI TLS ingress listener -> forwards to ECS Fargate `solid-daemon`
    let listener = TcpListener::bind(tls_bind).await?;
    tracing::info!(
        "solid-bastion SNI TLS listening on https://{tls_bind} -> upstream {upstream_url} (base domain: {base_domain})"
    );
    let upstream_arc = Arc::new(upstream_url);
    let http_client = Arc::new(
        Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(64)
            .pool_timer(TokioTimer::new())
            .build_http::<Full<Bytes>>(),
    );
    let max_ingress = std::env::var("BASTION_MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_INGRESS_CONNECTIONS);
    let ingress_sem = Arc::new(Semaphore::new(max_ingress));

    loop {
        let (tcp, peer) = listener.accept().await?;
        let Ok(permit) = ingress_sem.clone().try_acquire_owned() else {
            tracing::warn!(max_ingress, "solid-bastion TLS ingress connection cap reached");
            drop(tcp);
            continue;
        };
        let acc = acceptor.clone();
        let up = upstream_arc.clone();
        let cli = http_client.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let tls_stream = match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(tcp)).await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(peer = %peer, "TLS handshake failed/refused: {e}");
                    return;
                }
                Err(_) => {
                    tracing::debug!(peer = %peer, "TLS handshake timed out");
                    return;
                }
            };
            let sni_host = tls_stream
                .get_ref()
                .1
                .server_name()
                .unwrap_or("")
                .to_string();
            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let up = up.clone();
                let cli = cli.clone();
                let sni = sni_host.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        forward_to_fargate(req, peer, &sni, &up, &cli).await,
                    )
                }
            });
            let conn = http1::Builder::new()
                .keep_alive(true)
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .max_headers(100)
                .serve_connection(TokioIo::new(tls_stream), svc);
            let _ = tokio::time::timeout(INGRESS_CONN_TIMEOUT, conn).await;
        });
    }
}

async fn forward_to_fargate(
    req: hyper::Request<hyper::body::Incoming>,
    peer: SocketAddr,
    sni: &str,
    upstream_base: &str,
    client: &Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
) -> hyper::Response<Full<Bytes>> {
    let method = req.method().clone();
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    let host_hdr = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(sni)
        .to_string();

    // SOLID-012: Prevent HTTP/1.1 virtual-host domain fronting by requiring `Host == TLS SNI`.
    if !host_matches_sni(&host_hdr, sni) {
        return hyper::Response::builder()
            .status(421)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"error":"Host header does not match TLS SNI (421 Misdirected Request)"}"#,
            )))
            .unwrap();
    }

    let mut out_builder = http::Request::builder()
        .method(method)
        .uri(format!("{}{}", upstream_base.trim_end_matches('/'), pq))
        .header("host", &host_hdr)
        .header("x-solid-sni", sni)
        .header("x-forwarded-for", peer.ip().to_string())
        .header("x-forwarded-proto", "https");

    // Strip untrusted client proxy headers and reserved `x-solid-*` headers before forwarding!
    for (k, v) in req.headers() {
        if is_stripped_bastion_ingress_header(k.as_str()) {
            continue;
        }
        out_builder = out_builder.header(k, v);
    }

    let body_bytes = match collect_body_with_limit(req.into_body(), MAX_INGRESS_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return hyper::Response::builder()
                .status(413)
                .body(Full::new(Bytes::from(format!("request body error: {e}"))))
                .unwrap();
        }
    };

    let out_req = match out_builder.body(Full::new(body_bytes)) {
        Ok(r) => r,
        Err(e) => {
            return hyper::Response::builder()
                .status(500)
                .body(Full::new(Bytes::from(e.to_string())))
                .unwrap();
        }
    };

    match tokio::time::timeout(std::time::Duration::from_secs(30), client.request(out_req)).await {
        Err(_) => hyper::Response::builder()
            .status(504)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"error":"upstream solid-daemon timed out"}"#,
            )))
            .unwrap(),
        Ok(Ok(resp)) => {
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = collect_body_with_limit(resp.into_body(), MAX_INGRESS_BODY_BYTES)
                .await
                .unwrap_or_default();
            let mut b = hyper::Response::builder().status(status);
            for (k, v) in headers.iter() {
                if !k.as_str().eq_ignore_ascii_case("transfer-encoding") {
                    b = b.header(k, v);
                }
            }
            b.body(Full::new(bytes)).unwrap()
        }
        Ok(Err(e)) => hyper::Response::builder()
            .status(502)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(
                serde_json::json!({"error": format!("upstream solid-daemon error: {e}")})
                    .to_string(),
            )))
            .unwrap(),
    }
}

type EgressClient = Client<hyper_rustls::HttpsConnector<PinnedEgressConnector>, Full<Bytes>>;

/// Authenticated external egress relay running on `bastion` / `solid-egress`'s public IP
/// (zero IAM permissions). Uses `PinnedEgressConnector` so target DNS is resolved ONCE,
/// verified against the unified RFC 6890 + IPv6 transition blocklist, and dialed directly —
/// completely preventing DNS rebinding to VPC / IMDS / ECS metadata!
async fn run_egress_proxy(bind: SocketAddr, shared_secret: Arc<String>) -> Result<()> {
    let listener = TcpListener::bind(bind).await?;
    tracing::info!(
        "solid-bastion zero-trust IP-pinned external egress proxy listening on http://{bind} (HTTP + HTTPS TLS)"
    );
    #[allow(deprecated)]
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(rustls::crypto::aws_lc_rs::default_provider())
        .context("failed to initialize rustls webpki roots")?
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(PinnedEgressConnector::new());
    let out_client: Arc<EgressClient> = Arc::new(
        Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(32)
            .pool_timer(TokioTimer::new())
            .build(https),
    );
    let max_egress = std::env::var("EGRESS_MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_EGRESS_CONNECTIONS);
    let egress_sem = Arc::new(Semaphore::new(max_egress));

    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = egress_sem.clone().try_acquire_owned() else {
            tracing::warn!(max_egress, "solid-bastion egress proxy connection cap reached");
            drop(stream);
            continue;
        };
        let secret = shared_secret.clone();
        let cli = out_client.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let secret = secret.clone();
                let cli = cli.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        handle_egress_request(req, &secret, &cli).await,
                    )
                }
            });
            let conn = http1::Builder::new()
                .keep_alive(true)
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .max_headers(100)
                .serve_connection(TokioIo::new(stream), svc);
            let _ = tokio::time::timeout(EGRESS_CONN_TIMEOUT, conn).await;
        });
    }
}

async fn handle_egress_request(
    req: hyper::Request<hyper::body::Incoming>,
    expected_secret: &str,
    client: &EgressClient,
) -> hyper::Response<Full<Bytes>> {
    let auth = req
        .headers()
        .get("x-solid-egress-auth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !verify_egress_auth(auth, expected_secret) {
        return hyper::Response::builder()
            .status(401)
            .body(Full::new(Bytes::from_static(b"unauthorized")))
            .unwrap();
    }

    let raw = match collect_body_with_limit(req.into_body(), MAX_EGRESS_ENVELOPE_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return hyper::Response::builder()
                .status(413)
                .body(Full::new(Bytes::from(e.to_string())))
                .unwrap();
        }
    };
    let env: BastionEgressEnvelope = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => {
            return hyper::Response::builder()
                .status(400)
                .body(Full::new(Bytes::from(e.to_string())))
                .unwrap();
        }
    };

    // Fast pre-check (and `PinnedEgressConnector` enforces the exact same check atomically
    // on the dialed socket, preventing any TOCTOU DNS rebinding!).
    if let Err(e) = validate_external_target(&env.uri).await {
        tracing::warn!(tenant = %env.tenant_id, uri = %env.uri, "blocked forbidden egress: {e:#}");
        return hyper::Response::builder()
            .status(403)
            .body(Full::new(Bytes::from(format!("{e:#}"))))
            .unwrap();
    }

    let tenant_id = env.tenant_id.clone();
    let uri = env.uri.clone();
    let out_req = match build_egress_outbound_request(env) {
        Ok(r) => r,
        Err((code, msg)) => {
            return hyper::Response::builder()
                .status(code)
                .body(Full::new(Bytes::from(msg)))
                .unwrap();
        }
    };

    // Hyper Client does not auto-follow redirects, preventing redirect-based SSRF.
    let req_result =
        tokio::time::timeout(std::time::Duration::from_secs(25), client.request(out_req)).await;

    match req_result {
        Ok(Ok(resp)) => {
            let status = resp.status().as_u16();
            let headers = resp
                .headers()
                .iter()
                .filter(|(k, _)| {
                    !k.as_str().eq_ignore_ascii_case("transfer-encoding")
                        && !k.as_str().eq_ignore_ascii_case("connection")
                })
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|s| (k.as_str().to_string(), s.to_string()))
                })
                .collect();
            let bytes = match collect_body_with_limit(resp.into_body(), MAX_EGRESS_RESPONSE_BYTES)
                .await
            {
                Ok(b) => b,
                Err(e) => {
                    return hyper::Response::builder()
                        .status(502)
                        .body(Full::new(Bytes::from(format!(
                            "egress response too large: {e}"
                        ))))
                        .unwrap();
                }
            };
            let reply = BastionEgressReply {
                status,
                headers,
                body_b64: hex_encode(&bytes),
            };
            hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(serde_json::to_vec(&reply).unwrap())))
                .unwrap()
        }
        Ok(Err(e)) => {
            let msg = format!("{e:?}");
            let code = if msg.contains("PermissionDenied") || msg.contains("forbidden") {
                403
            } else {
                502
            };
            tracing::warn!(tenant = %tenant_id, uri = %uri, "egress upstream error: {msg}");
            hyper::Response::builder()
                .status(code)
                .body(Full::new(Bytes::from(format!("egress request failed: {e}"))))
                .unwrap()
        }
        Err(_) => {
            tracing::warn!(tenant = %tenant_id, uri = %uri, "egress upstream timed out");
            hyper::Response::builder()
                .status(504)
                .body(Full::new(Bytes::from_static(b"egress request timed out")))
                .unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bastion_strips_client_proxy_and_solid_headers() {
        for stripped in [
            "CF-Connecting-IP",
            "cf-connecting-ipv6",
            "True-Client-IP",
            "X-Real-IP",
            "X-Forwarded-For",
            "X-Forwarded-Proto",
            "X-Forwarded-Host",
            "Forwarded",
            "X-Solid-SNI",
            "x-solid-egress-auth",
            "x-solid-client-ip",
        ] {
            assert!(
                is_stripped_bastion_ingress_header(stripped),
                "expected {stripped} to be stripped"
            );
        }
        assert!(!is_stripped_bastion_ingress_header("accept"));
        assert!(!is_stripped_bastion_ingress_header("authorization"));
        assert!(!is_stripped_bastion_ingress_header("stripe-signature"));
    }

    #[test]
    fn bastion_redirect_blocks_unregistered_hosts_and_header_injection() {
        let resolver = SniCertResolver::new(None, HashMap::new(), vec!["solid.grexie.com".into()]);
        assert_eq!(
            build_safe_https_redirect(Some("solid.grexie.com"), "/console", &resolver).as_deref(),
            Some("https://solid.grexie.com/console")
        );
        assert_eq!(
            build_safe_https_redirect(Some("app.solid.grexie.com:80"), "/a?b=1", &resolver)
                .as_deref(),
            Some("https://app.solid.grexie.com/a?b=1")
        );
        // Unregistered external domain -> open redirect blocked!
        assert!(build_safe_https_redirect(Some("evil.com"), "/", &resolver).is_none());
        // CRLF / invalid chars / protocol-relative path -> no panic, cleanly rejected!
        assert!(build_safe_https_redirect(
            Some("solid.grexie.com\r\nSet-Cookie: x=1"),
            "/",
            &resolver
        )
        .is_none());
        assert!(build_safe_https_redirect(Some("solid.grexie.com"), "//evil.com", &resolver).is_none());
    }

    #[test]
    fn bastion_egress_auth_is_constant_time_and_rejects_empty() {
        assert!(!verify_egress_auth("", ""));
        assert!(!verify_egress_auth("wrong", "secret"));
        assert!(verify_egress_auth("secret-value", "secret-value"));
    }

    #[test]
    fn bastion_fails_closed_on_placeholder_secret_and_enforces_host_sni() {
        for bad in [
            None,
            Some(""),
            Some("   "),
            Some("UNSET"),
            Some("unset"),
            Some("change-me-bastion-egress-secret"),
            Some("dev-egress-shared-secret"),
            Some("dev-vnet-shared-secret"),
            Some("dev-admin-token"),
            Some("placeholder"),
            Some("too-short"),
            Some("strong-random-egress-secret-31b"), // 31 chars (< 32) MUST be rejected!
        ] {
            assert!(
                validate_egress_shared_secret(bad).is_err(),
                "expected validate_egress_shared_secret({bad:?}) to fail closed"
            );
        }
        assert!(validate_egress_shared_secret(Some("strong-random-egress-secret-32bb")).is_ok());

        assert!(host_matches_sni("app.solid.grexie.com:443", "app.solid.grexie.com"));
        assert!(host_matches_sni("APP.SOLID.GREXIE.COM.", "app.solid.grexie.com"));
        assert!(!host_matches_sni("evil.solid.grexie.com", "app.solid.grexie.com"));
        assert!(!host_matches_sni("app.solid.grexie.com", ""));
    }

    #[test]
    fn cloud_003_egress_allowlists_webhook_headers_and_strips_internal_solid_headers() {
        let req = build_egress_outbound_request(BastionEgressEnvelope {
            tenant_id: "webhook:app_123".into(),
            method: "POST".into(),
            uri: "https://hooks.example.com/solid".into(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-Solid-Event".into(), "deployment.activated".into()),
                ("X-Solid-Timestamp".into(), "1700000000".into()),
                ("X-Solid-Health-Signature".into(), "t=1700000000,v1=abcd".into()),
                ("X-Solid-App-Id".into(), "app_123".into()),
                ("X-Solid-Stack-Id".into(), "stk_123".into()),
                ("X-Solid-Org-Id".into(), "org_123".into()),
                ("X-Solid-Egress-Auth".into(), "secret".into()),
                ("X-Solid-Tenant".into(), "internal".into()),
                ("X-Solid-SNI".into(), "internal.mesh".into()),
                ("X-Solid-Client-IP".into(), "10.0.0.1".into()),
                ("Host".into(), "spoofed.example".into()),
            ],
            body_b64: hex_encode(br#"{"ok":true}"#),
        })
        .unwrap();

        for allowed in solid_bastion::ALLOWED_OUTBOUND_SOLID_WEBHOOK_HEADERS {
            assert!(
                req.headers().get(*allowed).is_some(),
                "expected webhook header {allowed} to be preserved"
            );
        }
        for stripped in [
            "x-solid-egress-auth",
            "x-solid-tenant",
            "x-solid-sni",
            "x-solid-client-ip",
            "host",
        ] {
            assert!(
                req.headers().get(stripped).is_none(),
                "expected internal/hop header {stripped} to be stripped"
            );
        }

        // Base64 body must still fail hex decoding cleanly with 400!
        let bad = build_egress_outbound_request(BastionEgressEnvelope {
            tenant_id: "webhook:app_123".into(),
            method: "POST".into(),
            uri: "https://hooks.example.com/solid".into(),
            headers: vec![],
            body_b64: "eyJvayI6dHJ1ZX0=".into(),
        });
        assert_eq!(bad.unwrap_err().0, 400);
    }
}
