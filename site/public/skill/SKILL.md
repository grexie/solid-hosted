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
2. **Ahead-of-time native precompilation (`--precompile` / `.cwasm` / `.csolid`)** — Passing `--precompile` embeds Wasmtime ahead-of-time compiled native machine code (`.cwasm`) for the current OS and CPU architecture inside the `.solid` artefact for zero-JIT startup. Solid Hosted maintains an equivalent `.csolid` native cache on ECS Fargate ARM64.
3. **Signed self-booting executable (`solid pkg app.solid -o dist/app --sign-key <hex>` or `solid pkg solid.toml -o dist/app`)** — Uses the **stub + trailer** pattern: appends the `.solid` bundle (including any embedded `.cwasm` native code and `EmbeddedFs` static assets) and optional Ed25519 signature to the Solid runtime stub. Supports full HTTP (`wasi:http/incoming-handler`), VFS mounts (`SOLID_MOUNT`), environment variables, `solid:db`, and runtime metering limits.
4. **Zero-LLVM native CLI packagers (`pkg-<platform>.solid-plugin`)** — Assemble standalone machine-code executables for simple CLI-only workloads (stdout/exit code) targeting `linux/arm64`, `linux/amd64`, `darwin/arm64`, `darwin/amd64`, `windows/amd64`, and `windows/arm64`. For HTTP servers, use the stub + trailer `.cwasm` path (`solid build --precompile` + `solid pkg`).

---

## 2. Installing the CLI & All 23 Plugins

Prebuilt binaries are published for **macOS Apple silicon (`darwin-arm64`)**, **Linux ARM64 (`linux-arm64`)**, and **Linux x86_64 (`linux-amd64`)**, alongside all 23 portable `.solid-plugin` compiler/site plugins (22 languages + Grexie Pages):

```bash
curl -fsSL https://solid.grexie.com/install.sh | sh
export PATH="$HOME/.local/bin:$HOME/.solid:$PATH"
solid --version && solid plugins
```

Honours custom `SOLID_HOME` (default `~/.solid`). On Windows, run inside WSL 2 or build in Docker with `ghcr.io/grexie/solid-builder:0.9`.

---

## 3. Compiling in 22 Languages + Grexie Pages

Solid includes zero-LLVM compiler plugins for 22 languages plus Grexie Pages (`https://solid.grexie.com/langs/`):

- **Direct HTTP (`wasi:http/incoming-handler@0.2.0`):** Export a `handle_request` / `handleRequest` / `HandleRequest` / `HANDLE-REQUEST` function returning `String` (or `DISPLAY` in COBOL) and Solid automatically generates a WASI Preview 2 HTTP server component:
  - `--typescript` (`--ts`), `--rust`, `--go`, `--c`, `--cpp`, `--java`, `--python`, `--fortran` (`--f90`), `--haskell` (`--hs`), `--ruby`, `--swift`, `--cs` (`--csharp`), `--vb` (`--visual-basic`), `--cobol` (`--cob`), `--kotlin` (`--kt`), `--zig`, `--erlang` (`--erl`), `--lua`, `--pascal` (`--pas`), `--ada`.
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

Fetch exact WIT specs from `https://solid.grexie.com/wit/{supervisor,db,crypto,ml,ui}.wit`:

| Crate | WIT Interface | Key Capabilities |
| :--- | :--- | :--- |
| `solid-core` | `solid:supervisor/control@0.1.0` | `spawn`, `spawn-interval`, `add-fuel`, `set-deadline`, `cancel`, `status`, `send-message`, `recv-message` |
| `solid-db` | `solid:db/kv@0.1.0` | Guarded DynamoDB-style `get`, `put`, `query`, `transact-write` with RCU/WCU metering |
| `solid-crypto` | `solid:crypto/primitives@0.1.0` | `sha256`, `sha512`, `keccak256`, `blake3`, `ed25519-verify`, `secp256k1-verify`, host-managed `sign` |
| `solid-onnx` | `solid:ml/inference@0.1.0` | SHA-256 verified ONNX `load-model`, `set-input`, `compute`, `get-output` under `MlPolicy` |
| `solid-ui` | `solid:ui/widgets@0.1.0` | Declarative cross-platform UI (`DomBackend`, `HeadlessMockBackend`, native desktop/mobile) |

---

## 8. Security Best Practices

1. Never grant `FsPolicy::InheritHost` or `NetPolicy::InheritRaw` to untrusted workers — always use `CapabilityCeiling::sandboxed()`.
2. Always enable all three metering dimensions (`fuel`, `timeout_ms`/`epoch_interval_ms`, `max_memory_bytes`).
3. Never commit Ed25519 signing keys or pass them via Docker `--build-arg`; use Docker BuildKit `--mount=type=secret,id=solid_signing_key` instead.
4. Keep ML models supervisor-registered with verified SHA-256 digests (`ModelRegistry::register_verified`).
5. Isolate `solid:ui` `DomBackend` HTML inside `<iframe sandbox="" srcdoc="...">`.
