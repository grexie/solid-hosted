# APL (`solid build --apl`)

- **CLI Flag:** `--apl`
- **Packaging Standard:** APL scripts & workspaces (`*.apl`, `*.aplf`, `*.apln`, `*.dyalog`, optional sibling `solid.toml`)
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero Dyalog / GNU APL interpreter)
- **Browser Wasm Compiler:** `/compilers/solid-apl.wasm` (lazy-loaded on demand)

## Overview

Solid's `--apl` compiler compiles classic APL ("A Programming Language") with authentic **right-to-left evaluation**, Unicode glyphs (`←`, `×`, `÷`, `⍳`, `⍴`, `≢`, `⌈`, `⌊`, `⍟`, `○`, `¯`, `⍝`, `⋄`, `⎕`), numeric strand vectors (`3 7 2 9`), reductions (`+/`, `×/`, `⌈/`, `⌊/`), and direct functions (dfns `{ ... }` with `⍺`, `⍵`, `∇`, and guards `:`) directly into KiB-sized WASI Preview 2 components — and can assemble them straight into ~17 KB native ARM64/x86-64 machine-code executables via `solid pkg`.

## CLI Usage

```bash
solid build --apl main.apl -o app.solid
solid run --apl main.apl
solid pkg app.solid --platform linux/arm64 -o app
```

## Runnable Examples

```run-apl title="main.apl"
⍝ Semantic conformance: right-to-left, iota (1-based), reductions, and recursive dfns
⎕ ← 2×3+4
⎕ ← +/⍳10
⎕ ← ×/⍳5
⎕ ← ⌈/3 7 2 9
⎕ ← ⌊/3 7 2 9

fib ← {
  ⍵ ≤ 1 : ⍵
  (∇ ⍵ - 1) + (∇ ⍵ - 2)
}
⎕ ← 'fib 10 = ' , fib 10
```
