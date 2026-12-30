# Zig (`solid build --zig`)

- **CLI Flag:** `--zig`
- **Packaging Standard:** Zig projects & files (`build.zig`, `*.zig`, optional sibling `solid.toml`)
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero LLVM)
- **Browser Wasm Compiler:** `/compilers/solid-zig.wasm` (lazy-loaded on demand)

## Overview

Solid's `--zig` compiler lowers Zig functions, `const`/`var`, `struct` methods, `while`/`for` loops, `@sqrt`/`@abs`/`@intToFloat` builtins, and `std.debug.print` directly to compact WASI Preview 2 components and native executables.

## CLI Usage

```bash
solid build --zig main.zig -o app.solid
solid run --zig main.zig
```

## Runnable Examples

```run-zig title="main.zig"
const std = @import("std");

const Vec2 = struct {
    x: f64,
    y: f64,

    pub fn dot(self: Vec2, other: Vec2) f64 {
        return self.x * other.x + self.y * other.y;
    }
};

fn fib(n: i64) i64 {
    if (n <= 1) return n;
    return fib(n - 1) + fib(n - 2);
}

pub fn main() void {
    const a = Vec2{ .x = 3.0, .y = 4.0 };
    const b = Vec2{ .x = 2.0, .y = 5.0 };
    std.debug.print("Zig OK! dot={} fib(10)={}\n", .{ a.dot(b), fib(10) });
}
```
