# Solid Multi-Language Compilers & Bindings

- **Architecture:** Shared `LanguageFrontend` trait + Canonical `IrType` / `IrProgram` + Compact WASI Preview 2 Backend
- **Languages:** 22 pure-Rust frontends (TypeScript, Rust, Go, C, C++, Swift, Java, Python, C#, Visual Basic, Ruby, Fortran, Haskell, APL, COBOL, Kotlin, Zig, Erlang, Lua, Pascal, Ada, Prolog) + Grexie Pages
- **Toolchain:** Zero LLVM, zero JVM, zero CLR, zero external runtimes; includes signed composable offline platform runtime plugins (`pkg-<platform>.solid-plugin`) + standalone `solid-lld`
- **Packaging:** Offline ahead-of-time native packaging (`solid pkg`) linking only required runtime capability pieces + deduplicated language runtime references
- **Interactive Playground:** Lazy-loaded immutable per-language browser Wasm compilers (`/downloads/solid-compiler-<lang>-<ver>.wasm`) + metered backend sandbox (`/api/playground/compile`)

## Overview

Solid embeds a unified, pure-Rust multi-language compiler infrastructure directly inside the `solid` CLI. Rather than maintaining twenty-two separate compilers or bundling heavy external toolchains like LLVM, V8, or a JVM, every language frontend parses its native project tree and idioms into **one canonical type system (`IrType`)** and **one canonical intermediate representation (`IrProgram`)**.

A single compact WebAssembly backend compiles canonical IR directly into validated WASI Preview 2 (`wasip2`) components with deterministic memory layout, minimal binary size, and zero ambient host authority.

## Supported Languages

Click any language specification below to inspect its packaging standard, type mappings, Solid manifest integration, differences from the official compiler, and live runnable code snippets.

{{LANG_GRID}}

## Unified Compiler Architecture

```text
  TypeScript, Rust, Go, Zig        ─┐
  C, C++, Swift, Kotlin, Java      ─┤
  Python, Ruby, Lua, C#, VB        ─┼─► LanguageFrontend ─► Canonical IrProgram
  Fortran, Haskell, Erlang, APL    ─┤                           │
  COBOL, Pascal, Ada, Prolog       ─┘                 Cross-Language IR Linker
                                                                │
                                                      Compact Core Wasm Codegen
                                                                │
                                                     WASI Preview 2 Component
                                                                │
                                                  .solid Artifact + Runtime Stub
                                                   (deduped on `solid pkg`)
```

### Shared Canonical Type System (`IrType`)

All twenty-two languages map their native primitive and composite types onto one canonical ABI so modules written in different languages can interoperate without marshaling across multiple language runtimes:

| Canonical Solid IR Type | Core Wasm Representation | Notes |
| --- | --- | --- |
| `IrType::Number` | `f64` | IEEE-754 double precision (`number` in TS, `f64`/`float64`/`double`/`float` across languages) |
| `IrType::BigInt` | `i64` | 64-bit signed integer (`bigint`, `i64`, `int64`, `long`, `Long`) |
| `IrType::Int32` | `i32` | 32-bit signed integer (`i32`, `int32`, `int`, `Integer`) |
| `IrType::Boolean` | `i32` (`0` or `1`) | Strict boolean semantics |
| `IrType::String` | `i32` (len-prefixed UTF-8 heap ptr) | Immutable UTF-8 strings in shared bump-allocated linear memory |
| `IrType::Array<T>` | `i32` (`[len, cap, data_ptr]`) | Contiguous typed growable arrays |
| `IrType::Object` / `IrType::Class` | `i32` (aligned field record) | Deterministic field offsets and class tags |
| `IrType::Union` | Unboxed scalar, nullable ptr, or tagged box | Discriminated unions & optionals with zero dynamic `any` |

## Universal HTTP, Streaming, JSON/Form, Outbound `fetch()`, and WebSockets (All 22 Languages)

Every Solid language frontend shares one canonical networking and codec surface lowered directly to compact WASI Preview 2 (`wasi:http/incoming-handler@0.2.0`, `wasi:http/outgoing-handler@0.2.0`, and `solid:net/websocket@0.1.0`):

- **Async handlers:** `async`/`await` supported natively in TypeScript (`async function handleRequest(req: Request, res: Response)`), Python (`async def`/`await`), Rust (`async fn`/`.await`), C# (`async Task<T>`/`await`), Swift (`async throws`/`try await`), Kotlin (`suspend fun`), Visual Basic (`Async Function`/`Await`), and C++ (`co_await`).
- **Inbound HTTP & streaming:** Request method, path, full URL, URL-decoded query params (`http_query`), request headers (`http_header`), streaming request reads (`http_body_read`), response status (`http_set_status`), set/append headers (`http_set_header`/`http_append_header`), and streaming response writes (`http_write`).
- **Body-stream JSON & Form codecs:** Pure-Wasm RFC-8259 JSON (`http_body_json`, `http_write_json`, `json_get`, `json_has`, `json_set`, `json_set_num`, `json_set_bool`, `json_escape`) and `application/x-www-form-urlencoded` Form (`http_body_form`, `http_write_form`, `http_write_form_field`, `form_get`, `form_append`, `url_encode`, `url_decode`) across all 22 languages.
- **Outbound HTTP (`fetch`):** Full WHATWG `fetch()`, `Request`, `Response`, `Headers`, `URLSearchParams`, `FormData`, and `ReadableStream` in TypeScript, plus `fetch`, `http_get`, `http_post`, `http_put`, `http_patch`, `http_delete`, `http_head`, `http_request`, and `http_fetch_*` across all 22 languages. Enforced strictly by `NetPolicy` (disabled in the website playground except for built-in internal mock services).
- **Inbound & Outbound WebSockets:** RFC 6455 inbound handlers (`on_ws_connect`/`on_ws_message`/`on_ws_disconnect`, `ws_broadcast`, `ws_send_to`, `ws_set_key`) and outbound client (`new WebSocket(...)` / `ws_connect`, `ws_send`, `ws_recv`, `ws_close`) across all 22 languages.

## Plugin Architecture: `.solid-plugin` Language Hosts & `.csolid` Cache

Each of the 22 language compilers is individually compiled into a standalone WASI Preview 2 **Language Host Plugin** (`<lang>.solid-plugin`) placed in the same directory as the `solid` runtime binary:

```text
bin/
├── solid
├── typescript.solid-plugin   ├── rust.solid-plugin      ├── go.solid-plugin
├── c.solid-plugin            ├── cpp.solid-plugin       ├── swift.solid-plugin
├── java.solid-plugin         ├── python.solid-plugin    ├── cs.solid-plugin
├── vb.solid-plugin           ├── ruby.solid-plugin      ├── fortran.solid-plugin
├── haskell.solid-plugin      ├── apl.solid-plugin       ├── cobol.solid-plugin
├── kotlin.solid-plugin       ├── zig.solid-plugin       ├── erlang.solid-plugin
├── lua.solid-plugin          ├── pascal.solid-plugin    ├── ada.solid-plugin
├── prolog.solid-plugin       └── pages.solid-plugin
```

Solid cleanly separates **plugin discovery** from **on-demand Wasmtime compilation and execution**:

1. **Fast Header-Only Enumeration:** Every `.solid-plugin` embeds a compact JSON `PluginManifestMeta` header (`protocol`, `kind`, `language`, `cli_flags`, `extensions`, `manifests`, `description`) at the front of the file. Running `solid --help` never touches plugins at all, and `solid plugins` enumerates all installed plugins in microseconds by reading only ~300 bytes per header — **without reading Wasm payloads or initializing Wasmtime**.
2. **On-Demand Wasmtime Compilation & `.csolid` Cache in `tmp`:** When `solid build --<lang>` or `solid run --<lang>` actually invokes a language host, Solid compiles ONLY that plugin with Wasmtime and atomically caches the precompiled native artifact as `<name>-<sha16>-<os>-<arch>-wt50.csolid` (with `CSOLID01` magic + source & payload SHA-256 verification) in `tmp/solid-csolid-cache/`. Subsequent invocations deserialize the `.csolid` in milliseconds; watch mode keeps the component hot in memory across every incremental rebuild.
3. **Sandboxed & Extensible for Future Plugins:** Every `.solid-plugin` executes inside Solid's own Wasmtime `Supervisor` with `NetPolicy::Deny` (a compiler plugin can never make outbound network calls). Future plugin kinds (linters, formatters, deployers, code generators) use the exact same `.solid-plugin` envelope, header enumeration, `.csolid` cache, and `solid plugins <name> [args...]` execution path.

```bash
# Fast header-only enumeration of all installed .solid-plugin files
solid plugins

# Optionally pre-warm all plugins into .csolid files in tmp
solid plugins --warm

# Inspect any .solid-plugin manifest or .csolid cache file
solid inspect ./ruby.solid-plugin
```

## Watch-and-Reload Development (`solid run --<lang>`)

Every language supports instant incremental watch-and-reload execution:

```bash
solid run --typescript .
solid run --rust .
solid run --java .
solid run --ruby .
```

The watcher tracks SHA-256 content fingerprints across all resolved source files, project manifests, and newly added files:

1. **Incremental Recompilation:** Only recompiles when content hashes change.
2. **Last-Good Build Retention:** If a save introduces a syntax or type error (such as an implicit `any` in TypeScript), Solid prints the diagnostic and **retains the last successful build** without tearing down the running service.
3. **Atomic Restart:** Execution restarts only after the replacement WASI Preview 2 component compiles and validates cleanly.
4. **Single-Shot Mode:** Pass `--once` to compile and execute once without watching (ideal for CI and tests).

## Runtime Stub Deduplication in `solid pkg`

Each language `.solid` artifact embeds a small deterministic language runtime reference stub (`SRT1` section with SHA-256 digest and version). When `solid pkg` or `solid bundle` merges multiple `.solid` artifacts into a single portable bundle or self-booting executable (`SOLARC02`), identical language runtime stubs are **automatically deduplicated into a shared archive runtime table** and stripped from individual module envelopes.

Inspect any artifact or bundle to verify deduplication:

```bash
solid inspect dist/my-bundle.solid
```

## Multi-Language Projects Without Runtime Bridges

Because every frontend lowers into `IrProgram`, Solid's IR linker (`link_ir_programs`) can combine modules authored in TypeScript, Rust, Python, Go, or Ruby into one WASI Preview 2 component with shared linear memory, shared function tables, and zero FFI boundary overhead.

## Browser-Runnable Lazy-Loaded Compilers

Every runnable snippet on these documentation pages supports two execution modes:

- **Run in Browser (Wasm):** Lazy-loads ONLY the active language's immutable versioned compiler binary (`/downloads/solid-compiler-<lang>-<ver>.wasm`, resolved from `/downloads/latest.json`), compiles your code directly in your browser tab, and executes the resulting Wasm module locally via a lightweight JS WASI Preview 2 shim. Experimenting with Ruby never downloads the C++ or TypeScript compiler frontend.
- **Run in Metered Sandbox:** Sends your code to `POST /api/playground/compile`, compiles it to a validated WASI Preview 2 component on Solid's backend, and runs it inside an isolated `FsPolicy::Deny` + `NetPolicy::Deny` sandbox reporting exact Wasmtime fuel consumption and wall-clock execution time.
