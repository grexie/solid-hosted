---
name: solid
description: Build, run, sandbox, meter, and package portable WASI Preview 2 (wasip2) applications in 22 languages plus Grexie Pages using Solid (`solid-core`, `solid-pkg`, `solid-crypto`, `solid-onnx`, `solid-ui`, and the unified `solid` CLI). Use when compiling with `solid build --<lang>`, creating `.solid` HTTP/CLI components, configuring `solid.toml`, embedding `solid-core` in Rust, setting up virtual filesystems (`VirtualFs`/`MountTable`), `NetworkTunnel` egress proxies, privilege attenuation, cryptographic/ML/UI WIT interfaces, Docker self-hosting, or packaging signed AOT executables with `solid pkg`.
---

# Solid — Agent Development Skill

**5-Minute Quickstart:** `https://solid.grexie.com/quickstart`  
**Repository:** `https://github.com/grexie/solid`  
**Language:** Pure Rust (no `cgo` / C shims)  
**Runtime:** `wasmtime` 50 + `wasmtime-wasi` + `wasmtime-wasi-http` + `tokio`  
**Guest Contract:** WASI Preview 2 (`wasip2`) / WebAssembly Component Model  
**Official Multi-Arch Docker Images (`linux/arm64`, `linux/amd64`):** `ghcr.io/grexie/solid-builder:0.9` and `ghcr.io/grexie/solid-runtime:0.9`

---

## 1. Mental Model & Packaging Terminology

Solid separates portable WebAssembly artefacts from ahead-of-time native executables:

1. **Portable `.solid` component / bundle (`solid build --<lang> . -o app.solid` or `solid pkg --bundle solid.toml -o app.solid`)** — Architecture-independent WASI Preview 2 component (plus optional embedded read-only VFS and `solid.toml` manifest). Runs identically on macOS, Linux, Windows (WSL/Docker), and Solid Hosted.
2. **Ahead-of-time native precompilation (`--precompile` / `solid pkg` `.cwasm` / `.csolid`)** — Passing `--precompile` embeds Wasmtime ahead-of-time compiled native machine code (`.cwasm`) for the current OS and CPU architecture inside the `.solid` artefact for zero-JIT startup. `solid pkg` automatically ahead-of-time cross-compiles every bundled `.solid` component into target-architecture native CPU machine code (`.cwasm`) for ANY `--platform` (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `darwin/amd64`, `windows/amd64`, `windows/arm64`) while preserving all embedded VFS mounts and optional Ed25519 signatures. Solid Hosted maintains an equivalent `.csolid` native cache on ECS Fargate ARM64.
3. **Signed self-booting native executable (`solid pkg app.solid -o dist/app [--platform linux/amd64] [--sign-key <hex>]` or `solid pkg solid.toml -o dist/app`)** — Ahead-of-time compiles all `.solid` modules into target native CPU machine code (`.cwasm`, zero JIT) and embeds them alongside any `EmbeddedFs` VFS mounts and optional Ed25519 signature onto the target platform's minimal Solid runtime binary. Supports full HTTP (`wasi:http/incoming-handler`), outbound `fetch()` (`wasi:http/outgoing-handler`), inbound & outbound WebSockets (`solid:net/websocket`), VFS mounts (`SOLID_MOUNT`), environment variables, `solid:db`, and runtime metering limits.
4. **Zero-LLVM native CLI packagers (`pkg-<platform>.solid-plugin`)** — Assemble bare-metal standalone machine-code executables (with zero runtime stub) for simple CLI-only workloads (stdout/exit code) targeting `linux/arm64`, `linux/amd64`, `darwin/arm64`, `darwin/amd64`, `windows/amd64`, and `windows/arm64`. Apps that use HTTP, WebSockets, embedded VFS, or Ed25519 signing automatically compile to target native AOT machine code (`.cwasm`) with embedded runtime and VFS.

---

## 2. Installing the CLI & All 23 Plugins

Prebuilt binaries are published for **macOS Apple silicon (`darwin-arm64`)**, **macOS Intel (`darwin-amd64`)**, **Linux ARM64 (`linux-arm64`)**, and **Linux x86_64 (`linux-amd64`)**, alongside all 23 portable `.solid-plugin` compiler/site plugins (22 languages + Grexie Pages):

```bash
curl -fsSL https://solid.grexie.com/install.sh | sh
export PATH="$HOME/.local/bin:$HOME/.solid:$PATH"
solid --version && solid plugins
```

Honours custom `SOLID_HOME` (default `~/.solid`). On Windows, run inside WSL 2 or build in Docker with `ghcr.io/grexie/solid-builder:0.9`.

---

## 3. Compiling in 22 Languages + Grexie Pages

Solid includes zero-LLVM compiler plugins for 22 languages plus Grexie Pages (`https://solid.grexie.com/langs/`):

- **Direct HTTP, Streaming, JSON/Form, Outbound `fetch()`, and WebSockets (All 22 Languages):** Export `async function handleRequest(req: Request, res: Response)` in TypeScript (or `async def handle_request()` in Python, `pub async fn handle_request()` in Rust, `handleRequest`/`handle_request`/`HandleRequest`/`HANDLE-REQUEST` across all languages) and Solid compiles directly to `wasi:http/incoming-handler@0.2.0`:
  - **Streaming HTTP & Query/Headers:** `req.method`, `req.path`, `req.url`, `req.query.get(...)`, `req.headers.get(...)`, `req.body.getReader().read()`, `res.status(...)`, `res.headers.set/append(...)`, `res.write(...)` in TypeScript, and universal `http_method`, `http_path`, `http_url`, `http_query`, `http_header`, `http_body_read`, `http_set_status`, `http_set_header`, `http_append_header`, `http_write` across all 22 languages.
  - **Body-Stream JSON & Form Codecs:** `await req.json()`, `res.json(...)`, `await req.formData()`, `res.form(...)`, `res.writeFormField(...)`, `JSON.parse`/`JSON.stringify`, `URLSearchParams`, `FormData` in TypeScript, plus `http_body_json`, `http_write_json`, `http_body_form`, `http_write_form`, `http_write_form_field`, `json_*`, `form_*`, `url_encode`/`url_decode` across all 22 languages.
  - **Outbound HTTP (`wasi:http/outgoing-handler@0.2.0`):** Full WHATWG `fetch(input, init?)` / `Request` / `Response` / `Headers` in TypeScript, and `fetch`, `http_get`, `http_post`, `http_put`, `http_patch`, `http_delete`, `http_head`, `http_request`, `http_fetch_*` across all 22 languages (strictly governed by `NetPolicy` — blocked in the website playground except built-in mock services).
  - **Inbound & Outbound WebSockets (`solid:net/websocket@0.1.0`):** RFC 6455 inbound handlers (`onWsConnect`, `onWsMessage`, `onWsDisconnect`, `wsBroadcast`, `wsSendTo`, `wsSetKey`) and outbound client (`new WebSocket(url, headers?)` / `ws_connect`, `ws_send`, `ws_recv`, `ws_close`) across all 22 languages.
  - **Supported directly:** `--typescript` (`--ts`), `--rust`, `--go`, `--c`, `--cpp`, `--java`, `--python`, `--fortran` (`--f90`), `--haskell` (`--hs`), `--ruby`, `--swift`, `--cs` (`--csharp`), `--vb` (`--visual-basic`), `--cobol` (`--cob`), `--kotlin` (`--kt`), `--zig`, `--erlang` (`--erl`), `--lua`, `--pascal` (`--pas`), `--ada`.
- **Cross-Language IR Linker (`--link <lang:path>`):** Link modules written in different languages into one WASI component. Mathematical array/logic languages (**APL** `--apl` and **Prolog** `--prolog`) serve HTTP via a minimal wrapper linked directly to their IR:
  ```bash
  solid build --typescript server.ts --link apl:calc.apl -o app.solid
  solid build --typescript server.ts --link prolog:rules.pl -o app.solid
  ```
- **Grexie Pages (`--pages`):** Compiles a Markdown + CSS site directory directly into an HTTP server component:
  ```bash
  solid build --pages . -o app.solid
  ```

---

## 4. Unified `solid` CLI Reference

```bash
# Compile any of the 22 languages or Grexie Pages to a portable .solid component
solid build --typescript . -o app.solid [--precompile] [--sign-key <64-hex-seed>]
solid build --rust . -o app.solid
solid build --python . -o app.solid
solid build --pages . -o app.solid

# Cross-language linking (e.g. TypeScript HTTP wrapper + APL or Prolog logic)
solid build --typescript server.ts --link apl:calc.apl -o app.solid

# Run a .solid component, .wasm, .wat, solid.toml, or language project directly
solid run app.solid --bind 127.0.0.1:8080 [--fuel 10000000] [--timeout-ms 2000] [--max-memory 33554432] [--sandbox]
solid run --typescript .

# Package a precompiled .solid component or solid.toml into a signed self-booting executable
solid keygen
solid build --typescript . --precompile -o app.solid
solid pkg app.solid -o dist/solid-app --sign-key "$SOLID_SIGNING_KEY"
SOLID_TRUSTED_KEY="ed25519:<public-key-hex>" ./dist/solid-app

# Build a portable runtime-less multi-VFS .solid bundle for Solid Hosted
solid pkg --bundle solid.toml -o release.solid

# Deploy a single .solid app or solid-stack.yml to Solid Hosted via Passkey OAuth 2.1
solid deploy app.solid

# Inspect metadata, AOT cache, and signature of a .solid or packaged executable
solid inspect app.solid
solid inspect dist/solid-app
```

### Runtime Environment Overrides (Packaged Executables & Containers)
Packaged HTTP executables (`solid pkg app.solid -o solid-app`) honour these environment variables at startup and handle `SIGTERM` cleanly for graceful container shutdown:
- `SOLID_BIND` / `PORT` — listening address (defaults to `0.0.0.0:$PORT` or `0.0.0.0:8080`).
- `SOLID_TRUSTED_KEY` — Ed25519 public key (`ed25519:<hex>`) required to verify the embedded package signature on startup.
- `SOLID_MOUNT` — comma-separated host-to-guest directory mounts (e.g. `/data:/data` or `/data:/content:rw,/run/secrets:/secrets:ro`).
- `SOLID_FUEL_DEFAULT` — per-request Wasm fuel limit (e.g. `10000000`).
- `SOLID_TIMEOUT_MS` — per-request wall-clock epoch timeout in milliseconds (e.g. `2000`).
- `SOLID_EPOCH_INTERVAL_MS` — epoch ticker granularity in milliseconds (default `10`).
- `SOLID_MAX_MEMORY_BYTES` — per-instance Wasm linear memory cap in bytes (e.g. `33554432`).

---

## 5. `solid.toml` Manifest Schema

```toml
[app]
name = "my-app"
entry = "supervisor.solid"
mode = "auto"              # "cli" | "gui" | "dom" | "auto"
http_bind = "0.0.0.0:8080" # optional; used when entry exports wasi:http/incoming-handler

[metering]
fuel_default = 10_000_000
epoch_interval_ms = 10
timeout_ms = 2_000
max_memory_bytes = 33_554_432

[embed]
modules = ["workers/auth.solid"]
mounts = [
  { source = "assets/", target = "/public", readonly = true },
]

[signing]
public_key = "ed25519:<64-hex>"
```

---

## 6. Embedding `solid-core` in Rust

```rust
use solid_core::{
    CapabilityCeiling, FsPolicy, MemFs, MeteringConfig, MountEntry,
    NetPolicy, SolidEngine, Supervisor, WorkerOutcome, WorkerSpec,
};
use std::{sync::Arc, time::Duration};

let engine = SolidEngine::new(
    MeteringConfig::default()
        .with_fuel(5_000_000)
        .with_epoch_interval(Duration::from_millis(10))
        .with_max_memory_bytes(16 * 1024 * 1024),
)?;

let root = Supervisor::new_root(engine);
let tenant = root.child_supervisor(CapabilityCeiling::sandboxed())?;

let mem_fs = Arc::new(MemFs::new());
mem_fs.insert_file("hello.txt", b"isolated tenant data");

let spec = WorkerSpec::from_bytes(wasm_bytes)
    .with_fs_policy(FsPolicy::MountTable(vec![
        MountEntry::new("/data", mem_fs, false),
    ]))
    .with_net_policy(NetPolicy::Deny)
    .with_fuel(1_000_000)
    .with_timeout(Duration::from_millis(200))
    .with_capture_stdio(true);

let report = tenant.run_component(spec).await?;
assert_eq!(report.outcome, WorkerOutcome::Completed);
```

---

## 7. Optional WIT Domain Interfaces

Fetch exact WIT specs from `https://solid.grexie.com/wit/{supervisor,websocket,db,crypto,ml,ui}.wit`:

| Crate | WIT Interface | Key Capabilities |
| :--- | :--- | :--- |
| `solid-core` | `solid:supervisor/control@0.1.0` | `spawn`, `spawn-interval`, `add-fuel`, `set-deadline`, `cancel`, `status`, `send-message`, `recv-message` |
| `solid-core` | `solid:net/websocket@0.1.0` | Outbound RFC 6455 WebSocket `connect`, `send-text`, `send-binary`, `recv`, `close` under `NetPolicy` |
| `solid-db` | `solid:db/kv@0.1.0` | Guarded DynamoDB-style `get`, `put`, `query`, `transact-write` with RCU/WCU metering |
| `solid-crypto` | `solid:crypto/primitives@0.1.0` | `sha256`, `sha512`, `keccak256`, `blake3`, `ed25519-verify`, `secp256k1-verify`, host-managed `sign` |
| `solid-onnx` | `solid:ml/inference@0.1.0` | SHA-256 verified ONNX `load-model`, `set-input`, `compute`, `get-output` under `MlPolicy` |
| `solid-ui` | `solid:ui/widgets@0.1.0` | Declarative cross-platform UI (`DomBackend`, `HeadlessMockBackend`, native desktop/mobile) |

---

## 8. Solid Hosted Observability: Free Health Sidecars, Webhooks & `ws://health.solid.internal/`

When deploying `.solid` apps or `solid-stack.yml` stacks to **Solid Hosted** (`https://solid.grexie.com`, see `https://solid.grexie.com/skill/hosted/SKILL.md`):

- **Free Health Sidecars (`http://sidecar/`):** Attach an optional free `.solid` health sidecar (10M gas/call, mounts only the target app at `http://sidecar/`) to gate deployments (up to 12 auto-backoff retries with automatic app/stack rollback on failure) and run cluster-distributed, strictly deduplicated live checks (Starter: 1/hr, Pro: 1/min, Scale: 15s).
- **Multi-Provider Org, App & Stack Webhooks:** Attach up to 16 HTTPS webhook providers per organisation, app, or stack (with write-only AES-256-GCM encrypted headers, optional HMAC signing, ephemeral 15-minute `webhooks:write` keys via `solid_hosted_create_webhook_token`, 24-hour `org.health.daily_digest` reminders, and app lifecycle events: `app.created`, `deployment.activated`, `app.package_changed`, `app.funds_exhausted`, `app.deleted`).
- **Live Internal Event Stream (`ws://health.solid.internal/`):** Opt any app in via Console or MCP (`solid_hosted_set_health_stream`) to stream live org/app health, deployment, and lifecycle events over `ws://health.solid.internal/` (plus `GET http://health.solid.internal/snapshot`, `GET http://health.solid.internal/events`, and `X-Solid-WS-Health-Stream: 1` for connected browser clients). Works alongside `allow_egress_tunnel: true` so a Solid status page app can also poll external non-Solid web services via `fetch()`.

---

## 9. Security Best Practices

1. Never grant `FsPolicy::InheritHost` or `NetPolicy::InheritRaw` to untrusted workers — always use `CapabilityCeiling::sandboxed()`.
2. Always enable all three metering dimensions (`fuel`, `timeout_ms`/`epoch_interval_ms`, `max_memory_bytes`).
3. Never commit Ed25519 signing keys or pass them via Docker `--build-arg`; use Docker BuildKit `--mount=type=secret,id=solid_signing_key` instead.
4. Keep ML models supervisor-registered with verified SHA-256 digests (`ModelRegistry::register_verified`).
5. Isolate `solid:ui` `DomBackend` HTML inside `<iframe sandbox="" srcdoc="...">`.
