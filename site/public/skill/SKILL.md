---
name: solid
description: Build, run, sandbox, meter, and package portable WASI Preview 2 (wasip2) applications in 22 languages plus Grexie Pages using Solid (`solid-core`, `solid-pkg`, `solid-crypto`, `solid-onnx`, `solid-ui`, and the unified `solid` CLI). Use when compiling with `solid build --<lang>`, creating `.solid` HTTP/CLI components, configuring `solid.toml`, embedding `solid-core` in Rust, setting up virtual filesystems (`VirtualFs`/`MountTable`), `NetworkTunnel` egress proxies, privilege attenuation, cryptographic/ML/UI WIT interfaces, Docker self-hosting, or packaging offline signed native AOT executables with `solid pkg`.
---

# Solid — Agent Development Skill

**5-Minute Quickstart:** `https://solid.grexie.com/quickstart`  
**Repository:** `https://github.com/grexie/solid`  
**Language:** Pure Rust (no `cgo` / C shims)  
**Runtime:** `wasmtime` 50 + composable capability-gated WASI Preview 2 runtime pieces  
**Guest Contract:** WASI Preview 2 (`wasip2`) / WebAssembly Component Model  
**Official Multi-Arch Docker Images (`linux/arm64`, `linux/amd64`):** `ghcr.io/grexie/solid-builder:0.9` and `ghcr.io/grexie/solid-runtime:0.9`

---

## 1. Mental Model: Portable `.solid`, `solid run` (JIT), and Offline Native `solid pkg`

Solid separates portable WebAssembly artefacts from ahead-of-time native executables:

1. **Portable `.solid` component / bundle (`solid build --<lang> . -o app.solid` or `solid pkg --bundle solid.toml -o app.solid`)** — Architecture-independent WASI Preview 2 component (plus optional embedded read-only VFS and `solid.toml` manifest). Runs identically on macOS, Linux, Windows (WSL/Docker), and Solid Hosted.
2. **Local development with `solid run` (`jit` vs `precompiled .cwasm`)** — Running a portable `.solid` component with `solid run app.solid` intentionally compiles it on the fly via Wasmtime JIT and logs `(jit)` so local edit-compile-run loops stay fast and architecture-independent without rebuilding. Passing `--precompile` (`solid build --<lang> . --precompile -o app.solid`) embeds a host-target `.cwasm` slice inside the `.solid` file so `solid run` boots directly from native code and logs `(precompiled .cwasm)`. Solid Hosted maintains an equivalent `.csolid` native cache on ECS Fargate ARM64.
3. **Offline native ahead-of-time packaging (`solid pkg`)** — `solid pkg` **always** produces native machine code **offline with zero network access** (never downloading a runtime at build time and never falling back to JIT):
   - **Automatic bare-metal fast path:** Simple CLI-only apps that write to stdout and return an exit code (no HTTP, WebSockets, VFS, S3, crypto, ML, UI, or signing) are assembled into tiny zero-runtime native executables via the bare-metal assembler embedded in `pkg-<platform>.solid-plugin`:
     `Packaged dist/hello: bare-metal (target=linux/amd64)`
   - **Composable native AOT + embedded runtime:** All other apps (HTTP, WebSockets, outbound `fetch()`, VFS mounts, S3 storage, crypto, ML/ONNX, UI, or Ed25519-signed apps) are ahead-of-time compiled via Cranelift into target `.cwasm` machine code and linked via the bundled offline `solid-lld` linker against **only the required signed runtime pieces** inside the installed `pkg-<platform>.solid-plugin` (`core`, `net-tcp-tls`, `outbound-http`, `inbound-http`, `vfs`, `s3`, `crypto`, `ml-onnx`, `ui`):
     `Packaged dist/app: native AOT + embedded runtime (target=linux/amd64, capabilities=core,net-tcp-tls,inbound-http)`
   - **Least-privilege security guarantee:** Unused capabilities are never linked into the binary. A runtime-backed CLI executable contains **zero networking code** (no HTTP client/server, WebSocket stack, TLS, sockets, or DNS crates).

---

## 2. Installing the CLI, Versioned Downloads & Target Plugins

Every download from `https://solid.grexie.com/downloads/` carries its release version in the filename and is served as immutable (`Cache-Control: public, max-age=31536000, immutable`), verified fail-closed against Ed25519-signed `SHA256SUMS-<ver>.txt.sig`. Prebuilt CLI binaries (bundling standalone `solid-lld`) are published for **macOS Apple silicon (`darwin-arm64`)**, **macOS Intel (`darwin-amd64`)**, **Linux ARM64 (`linux-arm64`)**, and **Linux x86_64 (`linux-amd64`)**:

```bash
# Install the latest release (resolves /downloads/latest.json):
# installs solid, solid-lld, all 23 language/site plugins, and your host pkg-<platform>.solid-plugin
curl -fsSL https://solid.grexie.com/install.sh | sh
export PATH="$HOME/.local/bin:$HOME/.solid:$PATH"
solid --version && solid plugins

# Install a specific pinned release (including older versions):
curl -fsSL https://solid.grexie.com/install.sh | SOLID_VERSION=0.9.2 sh

# Install additional cross-compilation platform plugins (strictly matched to your CLI's version):
solid plugins install pkg-linux-amd64 pkg-darwin-arm64 pkg-windows-amd64 pkg-windows-arm64

# Air-gapped / offline plugin install from a local release directory:
solid plugins install --from /path/to/solid-release pkg-windows-amd64
```

| `--platform` | Download token | Installed plugin file |
|---|---|---|
| `linux/amd64` | `linux-amd64` | `pkg-linux-amd64.solid-plugin` |
| `linux/arm64` | `linux-arm64` | `pkg-linux-arm64.solid-plugin` |
| `darwin/amd64` | `darwin-amd64` | `pkg-darwin-amd64.solid-plugin` |
| `darwin/arm64` | `darwin-arm64` | `pkg-darwin-arm64.solid-plugin` |
| `windows/amd64` | `windows-amd64` | `pkg-windows-amd64.solid-plugin` |
| `windows/arm64` | `windows-arm64` | `pkg-windows-arm64.solid-plugin` |

Versioned download URLs (with `0.9.2` as an example):
- Discovery pointer (`max-age=60`): `https://solid.grexie.com/downloads/latest.json`
- CLI tarballs: `https://solid.grexie.com/downloads/solid-<platform>-0.9.2.tar.gz`
- Platform packaging plugins: `https://solid.grexie.com/downloads/solid-pkg-<platform>-0.9.2.tar.gz`
- Language & Grexie Pages bundle: `https://solid.grexie.com/downloads/solid-plugins-0.9.2.tar.gz`
- Individual language plugin: `https://solid.grexie.com/downloads/solid-plugin-<lang>-0.9.2.solid-plugin`
- Browser Wasm compiler: `https://solid.grexie.com/downloads/solid-compiler-<lang>-0.9.2.wasm`
- Signed checksums: `https://solid.grexie.com/downloads/SHA256SUMS-0.9.2.txt` and `SHA256SUMS-0.9.2.txt.sig`

Honours custom `SOLID_HOME` (default `~/.solid`). On Windows, run inside WSL 2 or build offline in Docker with `ghcr.io/grexie/solid-builder:0.9` (which already includes `solid-lld`, all 23 language/site plugins, and all 6 signed `pkg-<platform>.solid-plugin` plugins).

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
solid build --typescript . -o app.solid [--precompile] [--sign-key-file .solid-signing.key]
solid build --rust . -o app.solid
solid build --python . -o app.solid
solid build --pages . -o app.solid

# Cross-language linking (e.g. TypeScript HTTP wrapper + APL or Prolog logic)
solid build --typescript server.ts --link apl:calc.apl -o app.solid

# Run a .solid component, .wasm, .wat, solid.toml, or language project directly
# Logs `(jit)` for portable .solid components, `(precompiled .cwasm)` for --precompile artefacts
solid run app.solid --bind 127.0.0.1:8080 [--fuel 10000000] [--timeout-ms 2000] [--max-memory 33554432] [--sandbox]
solid run --typescript .

# Generate an Ed25519 signing key directly to a chmod 0600 file (keep out of git via .gitignore)
solid keygen -o .solid-signing.key

# Package offline into a signed native ahead-of-time executable (defaults to host platform)
solid pkg app.solid -o dist/solid-app --sign-key-file .solid-signing.key
SOLID_TRUSTED_KEY="ed25519:<public-key-hex>" ./dist/solid-app

# Cross-package offline for any installed target platform with capability attribution
solid pkg app.solid --platform linux/amd64 -o dist/solid-app-linux --verbose
solid pkg app.solid --platform windows/amd64 -o dist/solid-app   # writes dist/solid-app.exe

# Explicitly override capability pieces (shared dependencies added automatically;
# refused if a capability required by any component or manifest setting is missing)
solid pkg app.solid --capabilities outbound-http,vfs -o dist/solid-app

# Explicit local stub override (verified for target arch + required capabilities before linking)
solid pkg app.solid --platform linux/amd64 --stub /path/to/local/stub -o dist/solid-app

# Build a portable runtime-less multi-VFS .solid bundle for Solid Hosted
solid pkg --bundle solid.toml -o release.solid

# Deploy a single .solid app or solid-stack.yml to Solid Hosted via Passkey OAuth 2.1
solid deploy app.solid

# Inspect target triple, AOT/.cwasm status, packaging mode, runtime version/hash, tier,
# capabilities, modules, mounts, and signatures (human or CI-friendly --json)
solid inspect app.solid
solid inspect dist/solid-app
solid inspect --json dist/solid-app
```

### User-Supplied `--stub <local-path>` Verification
When `--stub <local-path>` is supplied, `solid pkg` inspects the binary locally before writing any output:
1. Validates the executable header (ELF `e_machine`, Mach-O `cputype`, or PE `Machine`) matches `--platform`.
2. Checks the stub's supported capabilities (from an embedded `SOLID_STUB_CAPS_V1:` marker, embedded `SOLIDPKG` metadata, an adjacent `<stub>.caps` file, or a full `solid` CLI binary) and rejects the stub if any capability required by the application is missing, naming the missing capability, component, and WIT import or manifest setting.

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
- **Multi-Provider Org, App & Stack Webhooks:** Attach up to 16 HTTPS webhook providers per organisation, app, or stack (with write-only AES-256-GCM encrypted headers, optional HMAC signing, ephemeral 15-minute `webhooks:write` tokens via `solid_hosted_create_webhook_token`, 24-hour `org.health.daily_digest` reminders, and app lifecycle events: `app.created`, `deployment.activated`, `app.package_changed`, `app.funds_exhausted`, `app.deleted`).
- **Live Internal Event Stream (`ws://health.solid.internal/`):** Opt any app in via Console or MCP (`solid_hosted_set_health_stream`) to stream live org/app health, deployment, and lifecycle events over `ws://health.solid.internal/` (plus `GET http://health.solid.internal/snapshot`, `GET http://health.solid.internal/events`, and `X-Solid-WS-Health-Stream: 1` for connected browser clients). Works alongside `allow_egress_tunnel: true` so a Solid status page app can also poll external non-Solid web services via `fetch()`.

---

## 9. Security Best Practices

1. Never grant `FsPolicy::InheritHost` or `NetPolicy::InheritRaw` to untrusted workers — always use `CapabilityCeiling::sandboxed()`.
2. Always enable all three metering dimensions (`fuel`, `timeout_ms`/`epoch_interval_ms`, `max_memory_bytes`).
3. Never commit Ed25519 signing keys (`.solid-signing.key` belongs in `.gitignore`) or pass them via Docker `--build-arg`; use `--sign-key-file` locally and Docker BuildKit `--mount=type=secret,id=solid_signing_key` in container builds.
4. Keep ML models supervisor-registered with verified SHA-256 digests (`ModelRegistry::register_verified`).
5. Isolate `solid:ui` `DomBackend` HTML inside `<iframe sandbox="" srcdoc="...">`.
