# Java (`solid build --java`)

- **CLI Flag:** `--java`
- **Packaging Standard:** Modern **Gradle** (`settings.gradle.kts` / `settings.gradle` multi-project `include(...)`, `build.gradle.kts` / `build.gradle`, `src/main/java/**/*.java`), with Maven `pom.xml` fallback
- **Solid Manifest Integration:** Sibling `solid.toml` in Gradle project root
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero JVM)
- **Browser Wasm Compiler:** `/compilers/solid-java.wasm` (lazy-loaded on demand)

## Overview

Solid's `--java` frontend embraces modern Gradle project layouts (`settings.gradle.kts`, `build.gradle.kts`, `src/main/java/**/*.java`) and compiles Java classes, methods, fields, arrays, and control flow ahead-of-time into a tiny WASI Preview 2 `.solid` artifact — with **zero JVM**, zero bytecode interpreter, and instant microsecond cold starts.

## Packaging Standard (Modern Gradle)

```kotlin
// settings.gradle.kts
rootProject.name = "ledger-engine"
include(":core", ":app")
```

```kotlin
// build.gradle.kts
plugins {
    application
}

application {
    mainClass.set("com.acme.ledger.Main")
}
```

Solid automatically resolves `rootProject.name`, multi-project `include(":subproject")` source trees (`src/main/java`), and `application { mainClass }`.

## Type Mapping

| Java Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `double`, `float` | `IrType::Number` | `f64` |
| `long` | `IrType::BigInt` | `i64` |
| `int`, `short`, `byte`, `char` | `IrType::Int32` | `i32` |
| `boolean` | `IrType::Boolean` | `i32` |
| `String` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `T[]`, `List<T>` | `IrType::Array(T)` | Contiguous typed array (`i32`) |
| `class` / `record` | `IrType::Class` | Deterministic struct + methods |

## CLI Usage

```bash
solid build --java . -o ledger-engine.solid
solid run --java .
```

## Runnable Examples

```run-java title="src/main/java/com/acme/Main.java"
public class Main {
    static double compound(double principal, double rate, int years) {
        double amount = principal;
        for (int y = 0; y < years; y++) {
            amount = amount * (1.0 + rate);
        }
        return amount;
    }

    public static void main(String[] args) {
        double result = compound(1000.0, 0.05, 5);
        System.out.println("Initial principal: 1000");
        System.out.println("After 5 years @ 5%: " + result);
    }
}
```

## Differences from Official Java (`javac` + JVM)

| Aspect | Official `javac` + HotSpot JVM | Solid `--java` |
| --- | --- | --- |
| Runtime | Multi-hundred MB JVM + JIT warm-up | Ahead-of-time compact Wasm (a few KiB, sub-millisecond cold start) |
| Reflection & dynamic classloading | Supported at runtime | Disallowed — all classes resolved statically at compile time |
| Exceptions (`try`/`catch`) | Checked/unchecked heap exceptions | Deterministic return values and Wasm traps |
| Garbage collector | Generational / ZGC heap pauses | Bounded Wasm linear memory with deterministic fuel metering |
| Packaging | Fat JARs / jlink images | Portable `.solid` bundles with deduplicated runtime stubs |
