# Kotlin (`solid build --kotlin`)

- **CLI Flag:** `--kotlin` (alias `--kt`)
- **Packaging Standard:** Kotlin scripts & Gradle projects (`*.kt`, `build.gradle.kts`, optional sibling `solid.toml`)
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero JVM / Kotlinc)
- **Browser Wasm Compiler:** `/compilers/solid-kotlin.wasm` (lazy-loaded on demand)

## Overview

Solid's `--kotlin` compiler lowers idiomatic Kotlin (`fun`, `val`/`var`, `data class`, `when`, inclusive/exclusive ranges `1..10`, string templates `"$x"`, `println`) directly to compact WASI Preview 2 components with zero JVM startup overhead.

## CLI Usage

```bash
solid build --kotlin Main.kt -o app.solid
solid run --kotlin Main.kt
```

## Runnable Examples

```run-kotlin title="Main.kt"
data class Vec2(val x: Double, val y: Double)

fun fib(n: Int): Int = if (n <= 1) n else fib(n - 1) + fib(n - 2)

fun main() {
    var sum = 0
    for (i in 1..10) {
        sum += i
    }
    val v = Vec2(3.0, 4.0)
    println("Kotlin OK! sum=$sum fib(10)=${fib(10)} v=(${v.x},${v.y})")
}
```
