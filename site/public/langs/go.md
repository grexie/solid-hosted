# Go (`solid build --go`)

- **CLI Flag:** `--go`
- **Packaging Standard:** Go Modules (`go.mod` with `module`, `replace` local paths, multi-file packages)
- **Solid Manifest Integration:** Sibling `solid.toml` in module root
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2
- **Browser Wasm Compiler:** `/compilers/solid-go.wasm` (lazy-loaded on demand)

## Overview

Solid's `--go` compiler translates Go module trees (`go.mod`, multi-file `package main` and local `replace` packages) directly into compact WASI Preview 2 components — without embedding the multi-megabyte Go garbage collector or scheduler.

## Packaging Standard (`go.mod`)

```go
module github.com/acme/solid-metrics

go 1.23

replace github.com/acme/shared => ../shared
```

All `.go` files in the module root (excluding `*_test.go`) and local `replace` paths are automatically discovered and watched by `solid run --go .`.

## Type Mapping

| Go Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `float64`, `float32` | `IrType::Number` | `f64` |
| `int`, `int64`, `uint64` | `IrType::BigInt` | `i64` |
| `int32`, `uint32`, `rune`, `byte` | `IrType::Int32` | `i32` |
| `bool` | `IrType::Boolean` | `i32` |
| `string` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `[]T` | `IrType::Array(T)` | Contiguous slice/array (`i32`) |
| `type Foo struct { ... }` | `IrType::Class` | Deterministic struct + receiver methods |

## CLI Usage

```bash
solid build --go . -o metrics.solid
solid run --go .
```

## Runnable Examples

```run-go title="main.go"
package main

import "fmt"

type Metric struct {
    Name  string
    Value float64
}

func sumValues(xs []float64) float64 {
    total := 0.0
    for i := 0; i < len(xs); i++ {
        total += xs[i]
    }
    return total
}

func main() {
    readings := []float64{14.5, 22.0, 18.5, 25.0}
    total := sumValues(readings)
    avg := total / float64(len(readings))
    fmt.Println("Readings:", len(readings))
    fmt.Println("Total:", total)
    fmt.Println("Average:", avg)
}
```

## Differences from Official Go (`gc` / TinyGo)

| Aspect | Official Go (`go build`) | Solid `--go` |
| --- | --- | --- |
| Binary size | ~2–5 MB (GC + runtime) | A few KiB (zero GC runtime embedded) |
| Goroutines & channels | M:N runtime scheduler | Single-threaded deterministic WASI P2 worker (scale via Solid `Supervisor` workers) |
| Reflection (`reflect`) | Runtime reflection | Statically compiled types only |
| Standard library | Full `net/http`, `os`, etc. | Solid WASI P2 + `fmt` / `math` / `strings` builtins |
| Dynamic `any` / `interface{}` | Supported | Strictly typed structs, primitives, and slices |
