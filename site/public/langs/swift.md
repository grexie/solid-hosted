# Swift (`solid build --swift`)

- **CLI Flag:** `--swift`
- **Packaging Standard:** Swift Package Manager (`Package.swift`, `Sources/<Target>/*.swift`, local `.package(path:)`)
- **Solid Manifest Integration:** Sibling `solid.toml` in package root
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero LLVM / SwiftC)
- **Browser Wasm Compiler:** `/compilers/solid-swift.wasm` (lazy-loaded on demand)

## Overview

Solid's `--swift` frontend compiles Swift Package Manager projects (`Package.swift` + `Sources/<Target>/*.swift`) directly into compact WASI Preview 2 components without requiring Xcode, SwiftC, or LLVM.

## Packaging Standard (`Package.swift`)

```swift
// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "TelemetryWorker",
    dependencies: [
        .package(path: "../SharedMath")
    ],
    targets: [
        .executableTarget(name: "TelemetryWorker")
    ]
)
```

Solid discovers target sources under `Sources/<Target>/` and local `.package(path:)` dependencies automatically.

## Type Mapping

| Swift Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `Double`, `Float` | `IrType::Number` | `f64` |
| `Int`, `Int64`, `UInt64` | `IrType::BigInt` | `i64` |
| `Int32`, `UInt32` | `IrType::Int32` | `i32` |
| `Bool` | `IrType::Boolean` | `i32` |
| `String` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `[T]` / `Array<T>` | `IrType::Array(T)` | Contiguous typed array (`i32`) |
| `struct` / `class` | `IrType::Class` | Deterministic struct + methods |

## CLI Usage

```bash
solid build --swift . -o telemetry.solid
solid run --swift .
```

## Runnable Examples

```run-swift title="Sources/TelemetryWorker/main.swift"
struct Reading {
    var label: String
    var celsius: Double

    func toFahrenheit() -> Double {
        return self.celsius * 1.8 + 32.0
    }
}

func average(values: [Double]) -> Double {
    var sum: Double = 0.0
    for v in values {
        sum += v
    }
    return sum / Double(values.count)
}

let sensor = Reading(label: "core-0", celsius: 25.0)
print("Sensor \(sensor.label): \(sensor.toFahrenheit()) F")
let temps: [Double] = [21.0, 24.5, 26.5, 28.0]
print("Mean temp: \(average(values: temps)) C")
```

## Differences from Official Swift (`swiftc`)

| Aspect | Official `swiftc` | Solid `--swift` |
| --- | --- | --- |
| Backend | LLVM + Swift stdlib / Foundation | Embedded pure-Rust Solid IR -> compact Wasm |
| Memory management | ARC reference counting | Deterministic bump-arena memory inside bounded Wasm sandbox |
| Protocols & existential boxes | Runtime witness tables | Concrete static dispatch via Solid canonical types |
| Apple SDK / Foundation | macOS / iOS frameworks | Solid WASI Preview 2 + `solid:ui` portable UI |
| Cross-platform builds | Requires Swift toolchain per OS | Works identically on Linux, macOS, Windows, and inside the browser |
