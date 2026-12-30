# C# (`solid build --cs`)

- **CLI Flag:** `--cs` (alias `--csharp`)
- **Packaging Standard:** Modern SDK-style `*.csproj` (`<AssemblyName>`, `<ProjectReference>`, implicit `**/*.cs` glob)
- **Solid Manifest Integration:** Sibling `solid.toml` in project root
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero .NET CLR / Mono)
- **Browser Wasm Compiler:** `/compilers/solid-cs.wasm` (lazy-loaded on demand)

## Overview

Solid's `--cs` compiler reads modern SDK-style `*.csproj` projects, follows `<ProjectReference>` dependencies, and compiles C# classes, methods, `$"..."` interpolated strings, arrays, and `Console.WriteLine` directly into compact WASI Preview 2 components — with zero .NET CLR or Mono Wasm runtime overhead.

## Packaging Standard (`*.csproj`)

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net9.0</TargetFramework>
    <AssemblyName>invoice-worker</AssemblyName>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="../Shared/Shared.csproj" />
  </ItemGroup>
</Project>
```

## Type Mapping

| C# Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `double`, `float`, `decimal` | `IrType::Number` | `f64` |
| `long`, `ulong` | `IrType::BigInt` | `i64` |
| `int`, `uint`, `short`, `byte` | `IrType::Int32` | `i32` |
| `bool` | `IrType::Boolean` | `i32` |
| `string` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `T[]`, `List<T>` | `IrType::Array(T)` | Contiguous typed array (`i32`) |
| `class` / `struct` / `record` | `IrType::Class` | Deterministic struct + methods |

## CLI Usage

```bash
solid build --cs . -o invoice-worker.solid
solid run --cs .
```

## Runnable Examples

```run-cs title="Program.cs"
using System;

public class Invoice {
    public double Subtotal;
    public double TaxRate;

    public double Total() {
        return Subtotal * (1.0 + TaxRate);
    }
}

public class Program {
    public static void Main(string[] args) {
        Invoice inv = new Invoice();
        inv.Subtotal = 240.0;
        inv.TaxRate = 0.08;
        Console.WriteLine($"Subtotal: {inv.Subtotal}");
        Console.WriteLine($"Total with tax: {inv.Total()}");
    }
}
```

## Differences from Official C# (`dotnet` / Roslyn + CLR)

| Aspect | Official .NET (`dotnet`) | Solid `--cs` |
| --- | --- | --- |
| Runtime | Ships CLR / Mono Wasm (~2–20 MB) | Ahead-of-time compact Wasm (a few KiB) |
| `dynamic` keyword & reflection | Runtime DLR / reflection | Disallowed — strictly static types |
| Async/Task thread pool | CLR `ThreadPool` | Single-threaded deterministic WASI P2 workers |
| NuGet native packages | Host/CLR dependencies | Local `<ProjectReference>` + Solid WIT capabilities |
| Packaging | Assemblies + `.dll`s | Single `.solid` artifact with deduped runtime stub |
