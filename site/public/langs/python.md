# Python (`solid build --python`)

- **CLI Flag:** `--python`
- **Packaging Standard:** PEP 621 `pyproject.toml` (`[project]`, `[tool.solid]`, `src/` or package layout)
- **Solid Manifest Integration:** `[tool.solid]` table inside `pyproject.toml`, or sibling `solid.toml`
- **Strict Type Rule:** `Any` (`typing.Any`) is **explicitly rejected**
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero CPython)
- **Browser Wasm Compiler:** `/compilers/solid-python.wasm` (lazy-loaded on demand)

## Overview

Solid's `--python` compiler compiles cleanly typed, indentation-scoped Python (`def`, `class`, `f"..."` strings, `for .. in range(...)`, lists, math, `print`) ahead-of-time into compact WASI Preview 2 components — without shipping CPython or Pyodide (which weigh 10–30 MB).

## Packaging & Solid Manifest (`pyproject.toml`)

```toml
[project]
name = "risk-model"
version = "0.2.0"
requires-python = ">=3.11"

[tool.solid.app]
name = "risk-model"
mode = "cli"

[tool.solid.metering]
fuel_default = 3_000_000
max_memory_bytes = 8_388_608
```

## Type Mapping

| Python Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `float` | `IrType::Number` | `f64` |
| `int` | `IrType::BigInt` | `i64` |
| `bool` | `IrType::Boolean` | `i32` |
| `str` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `list[T]` | `IrType::Array(T)` | Contiguous typed array (`i32`) |
| `class` | `IrType::Class` | Deterministic struct + methods |
| `Any` (`typing.Any`) | **Compile Error** | Explicitly forbidden by Solid |

## CLI Usage

```bash
solid build --python . -o risk-model.solid
solid run --python .
```

## Runnable Examples

```run-python title="src/main.py"
def weighted_score(values: list[float], weights: list[float]) -> float:
    total: float = 0.0
    for i in range(len(values)):
        total = total + values[i] * weights[i]
    return total

def main() -> None:
    scores: list[float] = [0.85, 0.92, 0.78]
    weights: list[float] = [0.5, 0.3, 0.2]
    result: float = weighted_score(scores, weights)
    print(f"Samples: {len(scores)}")
    print(f"Weighted score: {result}")

main()
```

## Differences from Official Python (`CPython`)

| Aspect | Official CPython | Solid `--python` |
| --- | --- | --- |
| Runtime | Dynamic bytecode VM (~15–30 MB) | Ahead-of-time compact Wasm (a few KiB) |
| `typing.Any` & dynamic monkey-patching | Allowed | **Explicitly rejected** for strict static typing |
| C extensions (`ctypes`, native `.so`) | Host native ABI | Replaced by portable WIT interfaces (`solid:ml`, `solid:crypto`, `solid:ui`) |
| `eval` / `exec` / metaclasses | Dynamic runtime execution | Disallowed for deterministic metered sandboxing |
| Numeric performance | Boxed `PyObject*` | Native Wasm `f64` / `i64` register instructions |
