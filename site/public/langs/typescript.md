# TypeScript (`solid build --typescript`)

- **CLI Flag:** `--typescript` (alias `--ts`)
- **Packaging Standard:** npm `package.json` (`exports`, `imports`, `source`, `module`, `main`, `types`, `node_modules`) + `tsconfig.json` (`paths`, `baseUrl`, `rootDir`, `extends`)
- **Solid Manifest Integration:** Embedded under `package.json`'s `"solid"` key (JSON object or TOML string), or sibling `solid.toml`
- **Strict Type Rule:** `any` is **explicitly rejected** (both explicit annotations and implicit unannotated parameters)
- **Numeric Representation:** `number` compiles directly to IEEE-754 `f64`
- **Browser Wasm Compiler:** `/compilers/solid-typescript.wasm` (lazy-loaded on demand)

## Overview

Solid's TypeScript compiler parses an entire npm / `package.json` + `tsconfig.json` TypeScript module tree using pure Rust (`oxc_parser`), resolves imports across local files and `node_modules`, traverses and evaluates static types (interfaces, aliases, generics, utility types, discriminated unions, intersections, mapped/conditional types, classes, enums, tuples, closures), and compiles directly into a compact `.solid` WASI Preview 2 artifact — with zero Node.js, V8, or QuickJS runtime bundled.

## Packaging & Solid Manifest

Solid supports standard npm package resolution (`exports` conditions `["solid", "types", "import", "module", "default"]`, `source`, `module`, `main`, `index.ts`, `node_modules`, and `tsconfig.json` path aliases). You can place your entire `solid.toml` configuration directly under the `"solid"` key of `package.json`:

```json
{
  "name": "@acme/pricing-engine",
  "version": "1.0.0",
  "type": "module",
  "main": "./src/index.ts",
  "exports": {
    ".": {
      "solid": "./src/index.ts",
      "import": "./src/index.ts"
    }
  },
  "solid": {
    "app": {
      "name": "pricing-engine",
      "mode": "cli"
    },
    "metering": {
      "fuel_default": 5000000,
      "max_memory_bytes": 8388608
    },
    "embed": {
      "mounts": [
        { "source": "data/", "target": "/data", "readonly": true }
      ]
    }
  }
}
```

## Type Mapping & Specifications

| TypeScript Type | Solid Canonical IR (`IrType`) | Wasm Type / Representation |
| --- | --- | --- |
| `number` | `IrType::Number` | `f64` (IEEE-754 double) |
| `bigint` | `IrType::BigInt` | `i64` |
| `boolean` | `IrType::Boolean` | `i32` (`0` or `1`) |
| `string` | `IrType::String` | UTF-8 length-prefixed heap pointer (`i32`) |
| `T[]`, `Array<T>`, `ReadonlyArray<T>` | `IrType::Array(T)` | Contiguous typed growable array (`i32`) |
| `[T1, T2, ...]` | `IrType::Tuple(...)` | Packed field record (`i32`) |
| `interface` / `type` object / `class` | `IrType::Object` / `IrType::Class` | Deterministic struct layout with class tags |
| `A \| B` (discriminated / nullable) | `IrType::Union` | Unboxed scalar, nullable ptr, or tagged box |
| `any` | **Compile Error** | Explicitly forbidden by Solid |

## Async HTTP Server, Streaming, JSON/Form, WHATWG `fetch()`, and WebSockets

Export `async function handleRequest(req: Request, res: Response): Promise<void>` (or `async function handleRequest(req: Request): Promise<Response>`) to compile directly to a `wasi:http/incoming-handler@0.2.0` component:

```ts
export async function handleRequest(req: Request, res: Response): Promise<void> {
  // URL-decoded query params & headers
  const who: string = req.query.get("name") || "Solid";
  const auth: string = req.headers.get("authorization");

  // Streaming request body reader (`ReadableStream`)
  const reader = req.body.getReader();
  const firstChunk = await reader.read(1024);

  // Body-stream JSON & URL-encoded Form codecs
  const payload = await req.json(); // or await req.formData()
  const item: string = payload.get("item");

  // Outbound WHATWG fetch() via wasi:http/outgoing-handler@0.2.0
  const upstream = await fetch("https://api.example.com/v1/echo", {
    method: "POST",
    headers: { "content-type": "application/json", "x-auth": auth },
    body: JSON.stringify({ who, item }),
  });
  const upData = await upstream.json();

  // Streaming response status, headers, and body
  res.status(upstream.ok ? 200 : 502);
  res.headers.set("x-upstream-status", String(upstream.status));
  res.json({ ok: true, who, upstream: upData.get("status"), chunkBytes: firstChunk.value.length });
}
```

### Inbound & Outbound WebSockets

- **Inbound WebSockets** (RFC 6455, identical across `solid run`, Docker, and Solid Hosted): export `onWsConnect`, `onWsMessage`, and `onWsDisconnect`, and use `wsBroadcast(msg)`, `wsSendTo(connId, msg)`, `wsSetKey(key, val)`, and `wsCloseConn()`.
- **Outbound WebSockets** (`solid:net/websocket@0.1.0`, gated by `NetPolicy` — blocked in the website playground): use `const ws = new WebSocket("wss://echo.example.com"); ws.send("ping"); const reply = await ws.recv(); ws.close();`.

## CLI Usage

```bash
# Build a compact .solid artifact (or portable .solid bundle if package.json has "solid")
solid build --typescript . -o app.solid

# Ahead-of-time compile to native CPU machine code + embedded VFS for any target platform
solid pkg app.solid --platform linux/amd64 -o dist/app-linux-amd64

# Watch files, incrementally recompile, retain last-good build on error, and auto-reload
solid run --typescript .

# Compile and run once without watching
solid run --typescript . --once
```

## Runnable Examples

Edit either example below and click **Run in Browser (Wasm)** to lazy-load `solid-typescript.wasm` locally, or **Run in Metered Sandbox** to execute on Solid's zero-trust Wasmtime backend.

```run-typescript title="src/pricing.ts"
interface LineItem {
  sku: string;
  unitPrice: number;
  qty: number;
}

type Discount =
  | { kind: "percent"; rate: number }
  | { kind: "flat"; amount: number };

function applyDiscount(subtotal: number, d: Discount): number {
  if (d.kind === "percent") {
    return subtotal * (1 - d.rate);
  }
  return Math.max(0, subtotal - d.amount);
}

const items: LineItem[] = [
  { sku: "SOLID-CORE", unitPrice: 49.5, qty: 2 },
  { sku: "WASI-EDGE", unitPrice: 19.25, qty: 4 },
];

let subtotal: number = 0;
for (let i: number = 0; i < items.length; i++) {
  subtotal += items[i].unitPrice * items[i].qty;
}

const total = applyDiscount(subtotal, { kind: "percent", rate: 0.15 });
console.log("Items:", items.length);
console.log("Subtotal:", subtotal.toFixed(2));
console.log("Discounted total:", total.toFixed(2));
```

Try uncommenting an `any` annotation below to verify Solid's strict zero-`any` enforcement:

```run-typescript title="src/generics-and-strictness.ts"
interface Box<T> {
  label: string;
  value: T;
}

function summarize<T>(boxes: Box<number>[]): number {
  let acc: number = 0;
  for (let i: number = 0; i < boxes.length; i++) {
    acc += boxes[i].value;
  }
  return acc;
}

const metrics: Box<number>[] = [
  { label: "cpu", value: 12.5 },
  { label: "mem", value: 37.5 },
  { label: "net", value: 50.0 },
];

// Try changing `number` to `any` — Solid rejects it at compile time!
console.log("Total score:", summarize<number>(metrics));
```

## Differences from Official TypeScript (`tsc` / Node.js)

| Aspect | Official `tsc` + Node.js | Solid `--typescript` |
| --- | --- | --- |
| `any` type | Permitted (or warned) | **Hard compile error** (explicit & implicit) |
| Runtime engine | Ships V8 / Node (~90 MB) | Compiles ahead-of-time to compact Wasm (a few KiB) |
| `eval` / `Function` / dynamic prototypes | Supported dynamically | Disallowed for deterministic static compilation & security |
| `number` arithmetic | Boxed/JIT JS double | Direct Wasm `f64` instructions |
| Modules & packaging | Runtime `node_modules` resolution | Statically bundled at compile time into one `.solid` artifact |
| Ambient host access | Full OS filesystem & network | Controlled by Solid `FsPolicy`, `NetPolicy`, and `CapabilityCeiling` |
