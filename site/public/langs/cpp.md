# C++ (`solid build --cpp`)

- **CLI Flag:** `--cpp`
- **Packaging Standard:** `CMakeLists.txt`, `vcpkg.json`, `meson.build`, or `Makefile` (`include/` + `src/`)
- **Solid Manifest Integration:** Sibling `solid.toml` in project root
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero LLVM)
- **Browser Wasm Compiler:** `/compilers/solid-cpp.wasm` (lazy-loaded on demand)

## Overview

Solid's `--cpp` frontend brings modern C++ ergonomics (`class`, `struct`, `namespace`, `auto`, `std::string`, `std::vector`, `std::cout << ...`) directly to Solid's shared IR and WASI Preview 2 component pipeline without linking `libstdc++` or invoking LLVM.

## Packaging Standard (`CMakeLists.txt` + `vcpkg.json`)

```cmake
cmake_minimum_required(VERSION 3.24)
project(physics_step CXX)

set(CMAKE_CXX_STANDARD 20)
add_executable(physics_step
    src/body.cpp
    src/main.cpp
)
```

## Type Mapping

| C++ Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `double`, `float` | `IrType::Number` | `f64` |
| `int64_t`, `long long`, `size_t` | `IrType::BigInt` | `i64` |
| `int`, `int32_t` | `IrType::Int32` | `i32` |
| `bool` | `IrType::Boolean` | `i32` |
| `std::string`, `const char*` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `std::vector<T>` | `IrType::Array(T)` | Contiguous growable array (`i32`) |
| `class` / `struct` | `IrType::Class` | Deterministic object + methods |

## CLI Usage

```bash
solid build --cpp . -o physics.solid
solid run --cpp .
```

## Runnable Examples

```run-cpp title="src/main.cpp"
#include <iostream>

class Particle {
public:
    double pos;
    double vel;

    double step(double dt) {
        pos = pos + vel * dt;
        return pos;
    }
};

int main() {
    Particle p;
    p.pos = 0.0;
    p.vel = 9.8;
    for (int tick = 1; tick <= 4; tick++) {
        double nextPos = p.step(0.5);
        std::cout << "tick " << tick << " -> pos=" << nextPos << std::endl;
    }
    return 0;
}
```

## Differences from Official C++ (`clang++` / `g++`)

| Aspect | Official C++20 | Solid `--cpp` |
| --- | --- | --- |
| Backend | LLVM / GCC + `libstdc++` | Embedded pure-Rust Solid IR -> compact Wasm |
| Template metaprogramming & SFINAE | Full Turing-complete templates | Focused concrete classes, functions, and typed containers |
| Exceptions & RTTI | Stack unwinding tables | Deterministic control flow with zero unwinding bloat |
| Pointer arithmetic & UB | Permitted | Disallowed for safe deterministic sandboxing |
| Binary size | Hundreds of KiB to MBs | A few KiB per `.solid` component |
