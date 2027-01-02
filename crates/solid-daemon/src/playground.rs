//! Zero-trust metered sandbox playground engine for `.solid` bundles declaring `[playground] enabled = true`.
//!
//! Enables hosted bundles like `solid-website.solid` (`https://solid.grexie.com`) to run interactive
//! live metered examples with zero host FS access, zero raw sockets, per-IP rate limiting (honoring
//! Cloudflare `CF-Connecting-IP`), and strict fuel/epoch/memory bounds.

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::Full;
use serde::{Deserialize, Serialize};
use solid_core::{
    CapabilityCeiling, EmbeddedFs, FsPolicy, MemFs, MeteringConfig, MountEntry, NetPolicy,
    NetworkTunnel, SolidEngine, Supervisor, TunnelHttpRequest, TunnelHttpResponse, WorkerOutcome,
    WorkerSpec,
};
use solid_hosted_common::TierQuotas;
use solid_pkg::{PackedBundle, PlaygroundSection, SolidArtifact};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use wasmtime::component::Component;

pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
const MAX_SOURCE_BYTES: usize = 48 * 1024;
const MAX_OUTPUT_BYTES: usize = 32 * 1024;
const MAX_SYNTHETIC_HTTP_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_INPUT_LEN: usize = 256;
const RATE_LIMIT_MAX_REQ: usize = 45;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_IPS: usize = 4096;
const MAX_CONCURRENT_COMPILES: usize = 2;

#[derive(Debug, Deserialize)]
pub struct PlaygroundCompileRequest {
    pub language: String,
    pub code: String,
    #[serde(default)]
    pub fuel: Option<u64>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct PlaygroundCompileResponse {
    pub ok: bool,
    pub language: String,
    pub outcome: String,
    pub fuel_budget: u64,
    pub fuel_consumed: Option<u64>,
    pub compile_ms: f64,
    pub run_ms: f64,
    pub wasm_bytes: usize,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
    pub policy: PlaygroundPolicySummary,
}

#[derive(Debug, Deserialize)]
pub struct PlaygroundRunRequest {
    pub example: String,
    #[serde(default)]
    pub input: Option<String>,
    #[serde(default)]
    pub input2: Option<String>,
    #[serde(default)]
    pub fuel: Option<u64>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct PlaygroundRunResponse {
    pub example: String,
    pub outcome: String,
    pub fuel_budget: u64,
    pub fuel_consumed: Option<u64>,
    pub elapsed_ms: f64,
    pub network_egress_bytes: u64,
    pub stdout: String,
    pub stderr: String,
    pub dom_html: Option<String>,
    pub policy: PlaygroundPolicySummary,
}

#[derive(Debug, Serialize)]
pub struct PlaygroundPolicySummary {
    pub fs_policy: String,
    pub net_policy: String,
    pub max_memory_bytes: usize,
    pub timeout_ms: u64,
    pub host_fs_blocked: bool,
    pub raw_sockets_blocked: bool,
}

struct MockPlaygroundTunnel;

fn is_playground_mock_host(uri: &str) -> bool {
    let rest = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("https://"))
        .unwrap_or(uri);
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    matches!(
        host.as_str(),
        "api.solid.internal"
            | "vault.internal.mesh"
            | "demo.solid.internal"
            | "echo.solid.internal"
    )
}

#[async_trait]
impl NetworkTunnel for MockPlaygroundTunnel {
    async fn send_http(&self, req: TunnelHttpRequest) -> anyhow::Result<TunnelHttpResponse> {
        if !is_playground_mock_host(&req.uri) {
            anyhow::bail!(
                "outbound HTTP to '{}' is disabled in the website playground (only built-in playground mock services are permitted)",
                req.uri
            );
        }
        let body = serde_json::json!({
            "via": "solid-network-tunnel",
            "upstream_simulated": true,
            "method": req.method,
            "uri": req.uri,
            "request_bytes": req.body.len(),
            "status": "routed-cleanly",
            "host_sockets_opened": 0
        })
        .to_string();
        Ok(TunnelHttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("x-solid-tunnel".into(), "sandbox-mock".into()),
            ],
            body: Bytes::from(body),
        })
    }
}

struct IpRateLimiter {
    buckets: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl IpRateLimiter {
    fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap();
        if map.len() > MAX_TRACKED_IPS {
            map.retain(|_, q| {
                q.back()
                    .map(|t| now.duration_since(*t) < RATE_LIMIT_WINDOW)
                    .unwrap_or(false)
            });
            if map.len() > MAX_TRACKED_IPS {
                map.clear();
            }
        }
        let q = map.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= RATE_LIMIT_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= RATE_LIMIT_MAX_REQ {
            return false;
        }
        q.push_back(now);
        true
    }
}

pub struct PlaygroundHost {
    supervisor: Supervisor,
    snippet_supervisor: Supervisor,
    epoch_only_supervisor: Supervisor,
    epoch_loop_component: Option<Component>,
    config: PlaygroundSection,
    allowed: HashSet<String>,
    semaphore: Arc<Semaphore>,
    compile_semaphore: Arc<Semaphore>,
    rate_limiter: IpRateLimiter,
    demo_ed25519_pk_hex: String,
    modules: HashMap<String, Component>,
}

/// Returns `true` only if `[playground]` execution is explicitly allowlisted for `tenant_id`
/// via `SOLID_PLAYGROUND_ALLOWLIST` (comma-separated tenant IDs, or `*` for dev) (`SOLID-013`).
pub fn is_playground_allowed_for_tenant(tenant_id: &str) -> bool {
    let raw = std::env::var("SOLID_PLAYGROUND_ALLOWLIST")
        .ok()
        .or_else(|| std::env::var("SOLID_PLAYGROUND_ALLOWED_TENANTS").ok())
        .unwrap_or_default();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed == "*" || (!trimmed.is_empty() && trimmed == tenant_id) {
            return true;
        }
    }
    false
}

/// Clamps untrusted `[playground]` manifest limits strictly against the tenant's `TierQuotas` (SOLID-010).
pub fn clamp_playground_config(
    mut config: PlaygroundSection,
    quotas: &TierQuotas,
) -> PlaygroundSection {
    config.max_fuel = config.max_fuel.clamp(1_000, quotas.max_fuel_per_request);
    config.max_memory_bytes = config
        .max_memory_bytes
        .clamp(1024 * 1024, quotas.max_memory_bytes);
    config.max_timeout_ms = config.max_timeout_ms.clamp(10, quotas.max_timeout_ms);
    config.max_concurrent = config
        .max_concurrent
        .clamp(1, quotas.max_concurrent_workers.min(16));
    config
}

impl PlaygroundHost {
    pub fn from_bundle(
        bundle: &PackedBundle,
        raw_config: PlaygroundSection,
        quotas: &TierQuotas,
    ) -> Result<Self> {
        let config = clamp_playground_config(raw_config, quotas);
        let metering = MeteringConfig {
            fuel: Some(config.max_fuel),
            epoch_interval: Some(Duration::from_millis(10)),
            max_memory_bytes: Some(config.max_memory_bytes),
        };
        let engine = SolidEngine::new(metering)?;
        let ceiling = CapabilityCeiling {
            allow_host_fs: false,
            allow_raw_net: false,
            allowed_net_rules: None,
            max_fuel: Some(config.max_fuel),
            max_memory_bytes: Some(config.max_memory_bytes),
            max_timeout: Some(Duration::from_millis(config.max_timeout_ms)),
            zero_ambient_authority: false,
        };
        // SOLID-014: Explicitly disable `solid:supervisor/control` on all Playground supervisors!
        let supervisor = Supervisor::new_with_ceiling(engine.clone(), ceiling.clone())
            .with_supervisor_control(false);
        // Dedicated zero-module supervisor for untrusted user snippets (cannot see bundled demo modules).
        let snippet_supervisor =
            Supervisor::new_with_ceiling(engine.clone(), ceiling).with_supervisor_control(false);

        let demo_sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let demo_ed25519_pk_hex = hex::encode(demo_sk.verifying_key().to_bytes());
        let keystore = solid_crypto::KeyStore::new();
        keystore.insert_ed25519("demo-validator", demo_sk);
        supervisor.add_extension(Arc::new(solid_crypto::CryptoExtension::new(
            solid_crypto::CryptoFuelCosts::default(),
            keystore,
        )));

        let registry = solid_onnx::ModelRegistry::new();
        let mut model_bytes = b"SOLIDML1".to_vec();
        model_bytes.extend_from_slice(&0.42f32.to_le_bytes());
        model_bytes.extend_from_slice(&0.15f32.to_le_bytes());
        registry.register("risk-scorer-v1", model_bytes);
        supervisor.add_extension(Arc::new(solid_onnx::MlExtension::new(
            registry,
            solid_onnx::MlBounds {
                max_concurrent_inferences: 2,
                max_tensor_bytes: 64 * 1024,
                compute_timeout: Duration::from_millis(200),
                fuel_per_compute: 50_000,
            },
            Arc::new(solid_onnx::MockOnnxBackend),
            solid_onnx::MlPolicy::AllowModels(vec!["risk-scorer-v1".into()]),
        )));

        // SOLID-010: Disable `solid:ui/surface` RGBA allocations and cap DOM widget memory!
        supervisor.add_extension(Arc::new(crate::build_sandboxed_ui_extension()));

        let allowed: HashSet<String> = config.allowed_modules.iter().cloned().collect();
        let mut modules = HashMap::new();
        let mut epoch_loop_bytes: Option<Vec<u8>> = None;
        for name in &allowed {
            if let Some(raw) = bundle.modules.get(name) {
                let comp_bytes = if SolidArtifact::is_solid_envelope(raw) {
                    SolidArtifact::from_bytes(raw)?.component_bytes
                } else {
                    SolidArtifact::build_from_bytes(raw, name, None, None)?.component_bytes
                };
                if name == "workers/loop.solid" {
                    epoch_loop_bytes = Some(comp_bytes.clone());
                }
                let comp = engine.compile_component(&comp_bytes)?;
                modules.insert(name.clone(), comp);
            }
        }

        let epoch_engine = SolidEngine::new(MeteringConfig {
            fuel: None,
            epoch_interval: Some(Duration::from_millis(10)),
            max_memory_bytes: Some(config.max_memory_bytes),
        })?;
        let epoch_only_supervisor = Supervisor::new_with_ceiling(
            epoch_engine.clone(),
            CapabilityCeiling {
                allow_host_fs: false,
                allow_raw_net: false,
                allowed_net_rules: None,
                max_fuel: None,
                max_memory_bytes: Some(config.max_memory_bytes),
                max_timeout: Some(Duration::from_millis(config.max_timeout_ms)),
                zero_ambient_authority: false,
            },
        )
        .with_supervisor_control(false);
        let epoch_loop_component = epoch_loop_bytes
            .as_deref()
            .map(|b| epoch_engine.compile_component(b))
            .transpose()?;

        let permits = config.max_concurrent.clamp(1, 16);
        Ok(Self {
            supervisor,
            snippet_supervisor,
            epoch_only_supervisor,
            epoch_loop_component,
            config,
            allowed,
            semaphore: Arc::new(Semaphore::new(permits)),
            compile_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_COMPILES)),
            rate_limiter: IpRateLimiter::new(),
            demo_ed25519_pk_hex,
            modules,
        })
    }

    pub fn config(&self) -> &PlaygroundSection {
        &self.config
    }

    pub fn limits_response(&self) -> hyper::Response<Full<Bytes>> {
        let info = serde_json::json!({
            "max_fuel": self.config.max_fuel,
            "max_timeout_ms": self.config.max_timeout_ms,
            "max_memory_bytes": self.config.max_memory_bytes,
            "max_concurrent": self.config.max_concurrent,
            "rate_limit_per_minute": RATE_LIMIT_MAX_REQ,
            "host_fs": false,
            "raw_network": false,
            "languages": ["typescript", "rust", "go", "c", "cpp", "swift", "java", "python", "cs", "vb", "ruby"],
            "hosted_on": "solid-hosted-ecs-fargate"
        });
        pg_json(200, &info.to_string())
    }

    pub async fn handle_run(
        &self,
        client_ip: IpAddr,
        body_bytes: &[u8],
    ) -> hyper::Response<Full<Bytes>> {
        if !self.rate_limiter.allow(client_ip) {
            return pg_json(
                429,
                &serde_json::json!({"error": "rate limit exceeded (45 runs/min); please wait"})
                    .to_string(),
            );
        }
        if body_bytes.len() > MAX_REQUEST_BODY_BYTES {
            return pg_json(413, r#"{"error":"request body exceeds 16 KiB limit"}"#);
        }
        let parsed: PlaygroundRunRequest = match serde_json::from_slice(body_bytes) {
            Ok(r) => r,
            Err(e) => {
                return pg_json(
                    400,
                    &serde_json::json!({"error": format!("invalid request JSON: {e}")}).to_string(),
                );
            }
        };
        match self.execute(parsed).await {
            Ok(res) => pg_json(200, &serde_json::to_string(&res).unwrap()),
            Err((code, msg)) => pg_json(code, &serde_json::json!({"error": msg}).to_string()),
        }
    }

    pub async fn handle_compile(
        &self,
        client_ip: IpAddr,
        body_bytes: &[u8],
    ) -> hyper::Response<Full<Bytes>> {
        if !self.rate_limiter.allow(client_ip) {
            return pg_json(
                429,
                &serde_json::json!({"error": "rate limit exceeded (45 runs/min); please wait"})
                    .to_string(),
            );
        }
        if body_bytes.len() > MAX_REQUEST_BODY_BYTES {
            return pg_json(413, r#"{"error":"request body exceeds 64 KiB limit"}"#);
        }
        let parsed: PlaygroundCompileRequest = match serde_json::from_slice(body_bytes) {
            Ok(r) => r,
            Err(e) => {
                return pg_json(
                    400,
                    &serde_json::json!({"error": format!("invalid request JSON: {e}")}).to_string(),
                );
            }
        };
        match self.compile_and_execute(parsed).await {
            Ok(res) => pg_json(200, &serde_json::to_string(&res).unwrap()),
            Err((code, msg)) => pg_json(code, &serde_json::json!({"error": msg}).to_string()),
        }
    }

    pub async fn compile_and_execute(
        &self,
        req: PlaygroundCompileRequest,
    ) -> Result<PlaygroundCompileResponse, (u16, String)> {
        let lang = solid_compiler::Language::parse_name(&req.language).ok_or_else(|| {
            (
                400,
                format!(
                    "unsupported language '{}'; expected one of: typescript, rust, go, c, cpp, swift, java, python, cs, vb, ruby",
                    req.language
                ),
            )
        })?;
        if req.code.len() > MAX_SOURCE_BYTES {
            return Err((
                413,
                format!("source code exceeds {} bytes limit", MAX_SOURCE_BYTES),
            ));
        }

        let _permit = self
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| (429, "sandbox concurrency limit reached; retry shortly".to_string()))?;

        let fuel_budget = req
            .fuel
            .unwrap_or(self.config.max_fuel.min(1_000_000))
            .clamp(1_000, self.config.max_fuel);
        let timeout_ms = req
            .timeout_ms
            .unwrap_or(self.config.max_timeout_ms.min(200))
            .clamp(10, self.config.max_timeout_ms);

        let policy_summary = PlaygroundPolicySummary {
            fs_policy: "FsPolicy::Deny (zero host FS)".to_string(),
            net_policy: "NetPolicy::Deny (zero sockets)".to_string(),
            max_memory_bytes: self.config.max_memory_bytes,
            timeout_ms,
            host_fs_blocked: true,
            raw_sockets_blocked: true,
        };

        // SOLID-014: Offload synchronous solid_compiler + Cranelift JIT to a bounded
        // `spawn_blocking` pool so untrusted snippet compiles NEVER starve Tokio async workers!
        let _compile_permit = self
            .compile_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                (
                    429,
                    "compiler pool busy; please retry shortly".to_string(),
                )
            })?;

        let compile_started = Instant::now();
        let code_owned = req.code.clone();
        let engine_for_compile = self.snippet_supervisor.engine().clone();
        let compile_join = tokio::task::spawn_blocking(move || {
            let component_bytes =
                match solid_compiler::compile_snippet_to_component(lang, &code_owned, "snippet") {
                    Ok(bytes) => bytes,
                    Err(err) => return Ok(Err(err.to_string())),
                };
            let wasm_bytes = component_bytes.len();
            let component = engine_for_compile
                .compile_component(&component_bytes)
                .map_err(|e| format!("component compilation failed: {e}"))?;
            Ok::<Result<(Component, usize), String>, String>(Ok((component, wasm_bytes)))
        })
        .await
        .map_err(|e| (500, format!("compiler task failed: {e}")))?
        .map_err(|e| (500, e))?;

        let compile_ms = compile_started.elapsed().as_secs_f64() * 1000.0;
        let (component, wasm_bytes) = match compile_join {
            Ok(pair) => pair,
            Err(compile_err) => {
                return Ok(PlaygroundCompileResponse {
                    ok: false,
                    language: lang.display_name().to_string(),
                    outcome: "CompileError".to_string(),
                    fuel_budget,
                    fuel_consumed: None,
                    compile_ms,
                    run_ms: 0.0,
                    wasm_bytes: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    error: Some(compile_err),
                    policy: policy_summary,
                });
            }
        };
        drop(_compile_permit);

        let spec = WorkerSpec::from_component(component.clone())
            .with_args(vec![format!("snippet.{}", lang.display_name())])
            .with_fs_policy(FsPolicy::Deny)
            .with_net_policy(NetPolicy::Deny)
            .with_fuel(fuel_budget)
            .with_timeout(Duration::from_millis(timeout_ms))
            .with_max_memory_bytes(self.config.max_memory_bytes)
            .with_capture_stdio(true);

        if self.snippet_supervisor.component_exports_http(&component) {
            let (status, body, elapsed, fuel_used) =
                run_synthetic_http_component(&self.snippet_supervisor, spec, "/")
                    .await
                    .map_err(|e| (500, format!("sandbox HTTP execution failed: {e}")))?;
            let rendered = format!("GET / HTTP/1.1\n\nHTTP/1.1 {status}\n\n{body}");
            return Ok(PlaygroundCompileResponse {
                ok: (200..400).contains(&status),
                language: lang.display_name().to_string(),
                outcome: "Completed".to_string(),
                fuel_budget,
                fuel_consumed: fuel_used,
                compile_ms,
                run_ms: elapsed.as_secs_f64() * 1000.0,
                wasm_bytes,
                stdout: truncate_utf8(rendered.as_bytes(), MAX_OUTPUT_BYTES),
                stderr: String::new(),
                error: None,
                policy: policy_summary,
            });
        }

        let report = self
            .snippet_supervisor
            .run_component(spec)
            .await
            .map_err(|e| (500, format!("sandbox execution failed: {e}")))?;

        let stdout = truncate_utf8(&report.stdout, MAX_OUTPUT_BYTES);
        let stderr = truncate_utf8(&report.stderr, MAX_OUTPUT_BYTES);
        let (ok, outcome) = match report.outcome {
            WorkerOutcome::Completed => (true, "Completed".to_string()),
            WorkerOutcome::OutOfFuel => (false, "OutOfFuel".to_string()),
            WorkerOutcome::TimedOut => (false, "TimedOut".to_string()),
            WorkerOutcome::Cancelled => (false, "Cancelled".to_string()),
            WorkerOutcome::Trapped(msg) => (false, format!("Trapped: {msg}")),
        };

        Ok(PlaygroundCompileResponse {
            ok,
            language: lang.display_name().to_string(),
            outcome,
            fuel_budget,
            fuel_consumed: report.fuel_consumed,
            compile_ms,
            run_ms: report.elapsed.as_secs_f64() * 1000.0,
            wasm_bytes,
            stdout,
            stderr,
            error: None,
            policy: policy_summary,
        })
    }

    pub async fn execute(&self, req: PlaygroundRunRequest) -> Result<PlaygroundRunResponse, (u16, String)> {
        let module_key = map_example_to_module(&req.example)
            .ok_or_else(|| (400, format!("unknown example '{}'", req.example)))?;
        if !self.allowed.contains(module_key) {
            return Err((403, format!("example '{}' is not enabled in playground", req.example)));
        }
        let component = self
            .modules
            .get(module_key)
            .cloned()
            .ok_or_else(|| (404, format!("module '{}' not bundled", module_key)))?;

        let _permit = self
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| (429, "sandbox concurrency limit reached; retry shortly".to_string()))?;

        let fuel_budget = req
            .fuel
            .unwrap_or(self.config.max_fuel.min(1_000_000))
            .clamp(1_000, self.config.max_fuel);
        let timeout_ms = req
            .timeout_ms
            .unwrap_or(self.config.max_timeout_ms.min(150))
            .clamp(10, self.config.max_timeout_ms);

        let clean_input = req.input.as_deref().map(sanitize_input);
        let clean_input2 = req.input2.as_deref().map(sanitize_input);

        let ephemeral_mem = Arc::new(MemFs::new());
        let demo_assets = Arc::new(EmbeddedFs::from_files([
            (
                "banner.txt",
                Bytes::from_static(b"Solid Live Metered Sandbox - Zero-Extraction EmbeddedFs\n"),
            ),
            (
                "system.txt",
                Bytes::from_static(
                    b"Sandboxed Solid Agent Policy: FsPolicy::MountTable + NetPolicy::Deny",
                ),
            ),
            (
                "info.json",
                Bytes::from_static(
                    br#"{"service":"solid-api-server","runtime":"wasip2","sandbox":"ephemeral"}"#,
                ),
            ),
            (
                "rules.json",
                Bytes::from_static(
                    br#"{"upstream":"http://api.solid.internal","allow_paths":["/v1/status","/v1/health","/v1/echo"]}"#,
                ),
            ),
        ]));

        let mounts = vec![
            MountEntry::new("/tmp", ephemeral_mem, false),
            MountEntry::new("/public", demo_assets.clone(), true),
            MountEntry::new("/prompts", demo_assets.clone(), true),
            MountEntry::new("/data", demo_assets.clone(), true),
            MountEntry::new("/etc/proxy", demo_assets, true),
        ];

        let (net_policy, net_label) = match req.example.as_str() {
            "client" | "proxy" | "tunnel" => (
                NetPolicy::Tunnel(Arc::new(MockPlaygroundTunnel)),
                "NetPolicy::Tunnel(MockSandboxTunnel — 0 host sockets)".to_string(),
            ),
            _ => (NetPolicy::Deny, "NetPolicy::Deny".to_string()),
        };

        let policy_summary = PlaygroundPolicySummary {
            fs_policy: "FsPolicy::MountTable(ephemeral MemFs + ro EmbeddedFs)".to_string(),
            net_policy: net_label,
            max_memory_bytes: self.config.max_memory_bytes,
            timeout_ms,
            host_fs_blocked: true,
            raw_sockets_blocked: true,
        };

        if self.supervisor.component_exports_http(&component) {
            let path = clean_input
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| match req.example.as_str() {
                    "proxy" => "/v1/status".to_string(),
                    _ => "/api/info".to_string(),
                });
            let safe_path = if path.starts_with('/') {
                path
            } else {
                format!("/{path}")
            };

            let spec = WorkerSpec::from_component(component.clone())
                .with_fs_policy(FsPolicy::MountTable(mounts))
                .with_net_policy(net_policy)
                .with_fuel(fuel_budget)
                .with_timeout(Duration::from_millis(timeout_ms))
                .with_max_memory_bytes(self.config.max_memory_bytes);

            let (status, body, elapsed, fuel_used) =
                run_synthetic_http_component(&self.supervisor, spec, &safe_path)
                    .await
                    .map_err(|e| (500, e.to_string()))?;

            return Ok(PlaygroundRunResponse {
                example: req.example,
                outcome: "Completed".to_string(),
                fuel_budget,
                fuel_consumed: fuel_used,
                elapsed_ms: elapsed.as_secs_f64() * 1000.0,
                network_egress_bytes: 0,
                stdout: format!(
                    "GET {safe_path} HTTP/1.1\n\nHTTP/1.1 {status}\ncontent-type: application/json\n\n{body}"
                ),
                stderr: String::new(),
                dom_html: None,
                policy: policy_summary,
            });
        }

        if req.example == "timeout" {
            if let Some(loop_comp) = &self.epoch_loop_component {
                let spec = WorkerSpec::from_component(loop_comp.clone())
                    .with_fs_policy(FsPolicy::Deny)
                    .with_net_policy(NetPolicy::Deny)
                    .with_timeout(Duration::from_millis(timeout_ms))
                    .with_max_memory_bytes(self.config.max_memory_bytes)
                    .with_capture_stdio(true);
                let report = self
                    .epoch_only_supervisor
                    .run_component(spec)
                    .await
                    .map_err(|e| (500, e.to_string()))?;
                let outcome = match report.outcome {
                    WorkerOutcome::TimedOut => "TimedOut".to_string(),
                    WorkerOutcome::Completed => "Completed".to_string(),
                    WorkerOutcome::OutOfFuel => "OutOfFuel".to_string(),
                    WorkerOutcome::Cancelled => "Cancelled".to_string(),
                    WorkerOutcome::Trapped(m) => format!("Trapped: {m}"),
                };
                return Ok(PlaygroundRunResponse {
                    example: req.example,
                    outcome,
                    fuel_budget,
                    fuel_consumed: None,
                    elapsed_ms: report.elapsed.as_secs_f64() * 1000.0,
                    network_egress_bytes: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    dom_html: None,
                    policy: policy_summary,
                });
            }
        }

        let mut args = vec![req.example.clone()];
        match req.example.as_str() {
            "cli" => args.push(clean_input.unwrap_or_else(|| "Solid Developer".to_string())),
            "agent" => args.push(
                clean_input.unwrap_or_else(|| "audit multi-tenant worker isolation".to_string()),
            ),
            "client" => {
                let target = clean_input
                    .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
                    .unwrap_or_else(|| "http://api.solid.internal/v1/status".to_string());
                args.push(target);
            }
            "tunnel" => {
                args.push("http://vault.internal.mesh/v1/relay".to_string());
                args.push(
                    clean_input
                        .unwrap_or_else(|| r#"{"event":"telemetry","tenant":"demo"}"#.to_string()),
                );
            }
            "blockchain" => {
                args.push(clean_input.unwrap_or_else(|| "solid:block:height=1048576".to_string()))
            }
            "ml" => args.push(clean_input.unwrap_or_else(|| "0.25,0.80,1.50,2.25".to_string())),
            "ui" => {
                args.push(clean_input.unwrap_or_else(|| "Solid Control Center".to_string()));
                let pct = clean_input2
                    .and_then(|s| s.parse::<u32>().ok())
                    .map(|n| n.min(100).to_string())
                    .unwrap_or_else(|| "78".to_string());
                args.push(pct);
            }
            _ => {}
        }

        let spec = WorkerSpec::from_component(component)
            .with_args(args)
            .with_env(vec![(
                "SOLID_DEMO_ED25519_PK".to_string(),
                self.demo_ed25519_pk_hex.clone(),
            )])
            .with_fs_policy(FsPolicy::MountTable(mounts))
            .with_net_policy(net_policy)
            .with_fuel(fuel_budget)
            .with_timeout(Duration::from_millis(timeout_ms))
            .with_max_memory_bytes(self.config.max_memory_bytes)
            .with_capture_stdio(true);

        let report = self
            .supervisor
            .run_component(spec)
            .await
            .map_err(|e| (500, e.to_string()))?;

        let raw_stdout = truncate_utf8(&report.stdout, MAX_OUTPUT_BYTES);
        let stderr = truncate_utf8(&report.stderr, MAX_OUTPUT_BYTES);

        let (stdout, dom_html) = extract_playground_dom_markers(&raw_stdout);

        let outcome = match report.outcome {
            WorkerOutcome::Completed => "Completed".to_string(),
            WorkerOutcome::OutOfFuel => "OutOfFuel".to_string(),
            WorkerOutcome::TimedOut => "TimedOut".to_string(),
            WorkerOutcome::Cancelled => "Cancelled".to_string(),
            WorkerOutcome::Trapped(msg) => format!("Trapped: {msg}"),
        };

        Ok(PlaygroundRunResponse {
            example: req.example,
            outcome,
            fuel_budget,
            fuel_consumed: report.fuel_consumed,
            elapsed_ms: report.elapsed.as_secs_f64() * 1000.0,
            network_egress_bytes: report.network_egress_bytes,
            stdout,
            stderr,
            dom_html,
            policy: policy_summary,
        })
    }
}

/// Extracts optional `solid:ui` DOM HTML delimited by `__SOLID_DOM_START__` and
/// `__SOLID_DOM_END__`, searching for `__SOLID_DOM_END__` strictly AFTER `__SOLID_DOM_START__`
/// (`SOLID-004`) so reversed/malformed markers can NEVER trigger a slice-index panic.
pub fn extract_playground_dom_markers(raw_stdout: &str) -> (String, Option<String>) {
    const START_MARKER: &str = "__SOLID_DOM_START__";
    const END_MARKER: &str = "__SOLID_DOM_END__";
    if let Some(s) = raw_stdout.find(START_MARKER) {
        let after_start = s + START_MARKER.len();
        if let Some(rel_end) = raw_stdout[after_start..].find(END_MARKER) {
            let before = raw_stdout[..s].trim().to_string();
            let html = raw_stdout[after_start..after_start + rel_end]
                .trim()
                .to_string();
            return (before, Some(html));
        }
    }
    (raw_stdout.to_string(), None)
}

fn map_example_to_module(example: &str) -> Option<&'static str> {
    match example {
        "cli" => Some("workers/cli.solid"),
        "agent" => Some("workers/agent.solid"),
        "client" => Some("workers/client.solid"),
        "server" => Some("workers/server.solid"),
        "proxy" => Some("workers/proxy.solid"),
        "tunnel" => Some("workers/tunnel.solid"),
        "blockchain" => Some("workers/blockchain.solid"),
        "ml" => Some("workers/ml.solid"),
        "ui" => Some("workers/ui.solid"),
        "fuel-limit" => Some("workers/loop.solid"),
        "timeout" => Some("workers/loop.solid"),
        _ => None,
    }
}

fn sanitize_input(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_INPUT_LEN)
        .collect()
}

fn truncate_utf8(bytes: &[u8], max: usize) -> String {
    if bytes.len() <= max {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        let mut s = String::from_utf8_lossy(&bytes[..max]).into_owned();
        s.push_str("\n... [output truncated at 32 KiB]");
        s
    }
}

/// Executes a playground `wasi:http/incoming-handler` snippet directly in-process via
/// `Supervisor::invoke_http_request` — ZERO ephemeral `127.0.0.1:0` TCP sockets (`SOLID-020`),
/// strict response cap (`SOLID-010`), and exact Wasmtime `fuel_consumed` (`SOLID-013`).
async fn run_synthetic_http_component(
    supervisor: &Supervisor,
    spec: WorkerSpec,
    path: &str,
) -> Result<(u16, String, Duration, Option<u64>)> {
    let started = Instant::now();
    let output = tokio::time::timeout(
        Duration::from_millis(500),
        supervisor.invoke_http_request(
            &spec,
            "GET",
            path,
            &[],
            &[],
            MAX_SYNTHETIC_HTTP_RESPONSE_BYTES,
        ),
    )
    .await
    .map_err(|_| anyhow::anyhow!("synthetic HTTP component timed out"))??;
    let elapsed = started.elapsed();
    let body = String::from_utf8_lossy(&output.body).into_owned();
    Ok((output.status, body, elapsed, Some(output.fuel_consumed)))
}

fn pg_json(status: u16, body: &str) -> hyper::Response<Full<Bytes>> {
    hyper::Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("cache-control", "no-store")
        .header("content-security-policy", crate::API_DEFAULT_CSP)
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header("referrer-policy", "no-referrer")
        .header("permissions-policy", crate::DEFAULT_PERMISSIONS_POLICY)
        .header("strict-transport-security", crate::DEFAULT_HSTS)
        .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
        .unwrap()
}
