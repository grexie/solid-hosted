# Rust (`solid build --rust`)

- **CLI Flag:** `--rust`
- **Packaging Standard:** Cargo (`Cargo.toml` with `[package]`, local path `[dependencies]`, `src/main.rs` / `src/lib.rs`)
- **Solid Manifest Integration:** `[package.metadata.solid]` inside `Cargo.toml`, or sibling `solid.toml`
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero LLVM)
- **Browser Wasm Compiler:** `/compilers/solid-rust.wasm` (lazy-loaded on demand)

## Overview

Solid's `--rust` compiler provides a fast, zero-LLVM, Solid-focused Rust dialect that feels like Rust (`fn`, `struct`, `impl`, `let mut`, `for .. in`, `println!`, `format!`, typed slices/Vecs) while compiling instantaneously straight into Solid's canonical IR and WASI Preview 2 component format.

> **Why not LLVM for `solid build --rust`?** Solid's embedded compiler prioritizes millisecond incremental builds, tiny deterministic `.solid` artifacts, browser-runnable Wasm compilation, and seamless cross-language IR linking with TypeScript, Go, Python, and Ruby — without requiring a 2 GB LLVM toolchain. For full `rustc` crate ecosystems, you can still compile with `cargo build --target wasm32-wasip2` and pass the `.wasm` to `solid build`.

## Packaging & Solid Manifest

Solid reads standard `Cargo.toml` manifests, resolves local path dependencies (`dep = { path = "../lib" }`), and extracts Solid runtime configuration directly from `[package.metadata.solid]`:

```toml
[package]
name = "order-matcher"
version = "0.1.0"
edition = "2021"

[dependencies]
math-lib = { path = "../math-lib" }

[package.metadata.solid.app]
name = "order-matcher"
mode = "cli"

[package.metadata.solid.metering]
fuel_default = 2_000_000
max_memory_bytes = 8_388_608
```

## Type Mapping

| Rust Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `f64`, `f32` | `IrType::Number` | `f64` |
| `i64`, `u64`, `isize`, `usize` | `IrType::BigInt` | `i64` |
| `i32`, `u32`, `i16`, `u8` | `IrType::Int32` | `i32` |
| `bool` | `IrType::Boolean` | `i32` |
| `String`, `&str` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `Vec<T>`, `&[T]` | `IrType::Array(T)` | Growable typed array (`i32`) |
| `struct` + `impl` | `IrType::Class` | Deterministic struct + methods |

## CLI Usage

```bash
solid build --rust . -o order-matcher.solid
solid run --rust .
solid run --rust . --once
```

## Runnable Examples

```run-rust title="src/main.rs"
struct Vector2 {
    x: f64,
    y: f64,
}

impl Vector2 {
    fn magnitude_sq(self) -> f64 {
        return self.x * self.x + self.y * self.y;
    }
}

fn fibonacci(n: i64) -> i64 {
    if n <= 1 {
        return n;
    }
    let mut a: i64 = 0;
    let mut b: i64 = 1;
    let mut i: i64 = 2;
    while i <= n {
        let next = a + b;
        a = b;
        b = next;
        i += 1;
    }
    return b;
}

fn main() {
    let v = Vector2 { x: 3.0, y: 4.0 };
    println!("Vector |v|^2 = {}", v.magnitude_sq());
    println!("fib(12) = {}", fibonacci(12));
}
```

## Differences from Official `rustc` (LLVM)

| Aspect | Official `rustc` | Solid `--rust` |
| --- | --- | --- |
| Backend | LLVM codegen + linker | Direct Solid IR -> compact Wasm encoder |
| Borrow checker & lifetimes | Full NLL lifetime inference | Simplified value/bump-arena semantics for deterministic Wasm |
| Macros & proc-macros | Full `macro_rules!` & proc-macros | Built-in `println!`, `eprintln!`, `format!`, `vec!` |
| `unsafe` / raw pointers | Allowed | Disallowed — memory safety guaranteed by Wasm sandbox |
| Cold compile time | Seconds | Single-digit milliseconds (also runs in-browser!) |
| Cross-language linking | C-ABI FFI required | Native zero-overhead Solid IR linking |
