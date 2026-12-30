# Haskell (`solid build --haskell`)

- **CLI Flag:** `--haskell` (alias `--hs`)
- **Packaging Standard:** Cabal (`*.cabal`), Stack / Hpack (`package.yaml`, `stack.yaml`), recursive `**/*.hs`
- **Solid Manifest Integration:** Sibling `solid.toml` in project root
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero GHC / RTS)
- **Browser Wasm Compiler:** `/compilers/solid-haskell.wasm` (lazy-loaded on demand)

## Overview

Solid's `--haskell` compiler compiles functional Haskell programs (`data` records, type signatures, multi-clause pattern matching, guards, `let ... in ...`, `where`, `if/then/else`, `case/of`, `do` blocks with `putStrLn` / `print`, `$` application, `++` concatenation, and Prelude math/list builtins) ahead-of-time into KiB-sized WASI Preview 2 components without GHC's runtime system.

## Packaging Standard (`*.cabal` / `package.yaml`)

```yaml
name: solid-calc
version: 0.1.0
```

Solid discovers the package name from `*.cabal` or `package.yaml` (plus optional sibling `solid.toml`) and compiles all `.hs` modules in the project tree.

## Type Mapping

| Haskell Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `Int`, `Integer` | `IrType::BigInt` | `i64` |
| `Double`, `Float` | `IrType::Number` | `f64` |
| `Bool` (`True`, `False`) | `IrType::Boolean` | `i32` |
| `String`, `Char` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `[T]` | `IrType::Array(T)` | Contiguous typed array (`i32`) |
| `data Record = Record { ... }` | `IrType::Class` | Deterministic struct + field accessors |
| `IO ()` | `IrType::Void` | WASI stdout/stderr action |

## CLI Usage

```bash
solid build --haskell . -o calc.solid
solid run --haskell .
```

## Runnable Examples

```run-haskell title="app/Main.hs"
module Main where

data Point = Point { px :: Double, py :: Double } deriving (Show)

fib :: Int -> Int
fib 0 = 0
fib 1 = 1
fib n = fib (n - 1) + fib (n - 2)

classify :: Int -> String
classify n
  | n < 0     = "negative"
  | n == 0    = "zero"
  | otherwise = "positive"

norm :: Point -> Double
norm p = sqrt (px p ^ 2 + py p ^ 2)

main :: IO ()
main = do
  let pt = Point 3.0 4.0
  putStrLn $ "fib(10) = " ++ show (fib 10)
  putStrLn $ "classify(42) = " ++ classify 42
  putStrLn $ "norm(3,4) = " ++ show (norm pt)
```
