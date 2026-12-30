# C (`solid build --c`)

- **CLI Flag:** `--c`
- **Packaging Standard:** `CMakeLists.txt`, `meson.build`, `vcpkg.json`, or `Makefile` (`include/` + `src/`)
- **Solid Manifest Integration:** Sibling `solid.toml` in project root
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero LLVM / Clang)
- **Browser Wasm Compiler:** `/compilers/solid-c.wasm` (lazy-loaded on demand)

## Overview

Solid's `--c` compiler compiles Solid-focused C source trees (`CMakeLists.txt`, `meson.build`, `Makefile`, `src/*.c`, `include/*.h`) directly into deterministic, memory-safe WASI Preview 2 components with zero LLVM, Clang, or libc runtime overhead.

## Packaging Standard (`CMakeLists.txt`)

```cmake
cmake_minimum_required(VERSION 3.24)
project(signal_filter C)

set(CMAKE_C_STANDARD 17)
add_executable(signal_filter
    src/filter.c
    src/main.c
)
target_include_directories(signal_filter PRIVATE include)
```

Solid inspects `CMakeLists.txt`, `meson.build`, `vcpkg.json`, or `Makefile` to determine project name, source files, and header include paths, falling back to `src/` and root `*.c` files.

## Type Mapping

| C Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `double`, `float` | `IrType::Number` | `f64` |
| `long`, `long long`, `int64_t`, `size_t` | `IrType::BigInt` | `i64` |
| `int`, `int32_t`, `short`, `char` | `IrType::Int32` | `i32` |
| `bool`, `_Bool` | `IrType::Boolean` | `i32` |
| `const char*`, `char*` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `struct Name { ... }` | `IrType::Class` | Deterministic struct layout |

## CLI Usage

```bash
solid build --c . -o signal-filter.solid
solid run --c .
```

## Runnable Examples

```run-c title="src/main.c"
#include <stdio.h>

double clamp(double v, double lo, double hi) {
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

int main() {
    double sum = 0.0;
    for (int i = 1; i <= 5; i++) {
        double scaled = clamp(i * 25.0, 0.0, 100.0);
        sum += scaled;
    }
    printf("Clamped total: %f\n", sum);
    printf("Mean: %f\n", sum / 5.0);
    return 0;
}
```

## Differences from Official C (`clang` / `gcc`)

| Aspect | Official `clang` / `gcc` | Solid `--c` |
| --- | --- | --- |
| Toolchain | Requires LLVM/Clang + wasi-libc | Embedded pure-Rust compiler inside `solid` |
| Raw pointer arithmetic & UB | Allowed (unchecked memory) | Replaced by safe structured values, arrays, and strings |
| Preprocessor | Full textual macro expansion | `#include` resolution + `#define` constants |
| `malloc` / `free` | Manual heap management | Solid deterministic bump allocator inside bounded Wasm linear memory |
| Output artifact | Native ELF/Mach-O or raw `.wasm` | Signed/portable `.solid` WASI P2 component + deduped runtime stub |
