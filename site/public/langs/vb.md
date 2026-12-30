# Visual Basic (`solid build --vb`)

- **CLI Flag:** `--vb` (alias `--visual-basic`)
- **Packaging Standard:** Modern SDK-style `*.vbproj` (`<AssemblyName>`, `<RootNamespace>`, `<ProjectReference>`, implicit `**/*.vb` glob)
- **Solid Manifest Integration:** Sibling `solid.toml` in project root
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero .NET CLR)
- **Browser Wasm Compiler:** `/compilers/solid-vb.wasm` (lazy-loaded on demand)

## Overview

Solid's `--vb` frontend compiles Visual Basic `.NET` (`Module`, `Class`, `Sub`, `Function`, `Dim ... As ...`, `If ... Then ... End If`, `For ... Next`, `While ... End While`, `Console.WriteLine`) directly into Solid's canonical IR and WASI Preview 2 component binary.

## Packaging Standard (`*.vbproj`)

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net9.0</TargetFramework>
    <AssemblyName>payroll-calc</AssemblyName>
  </PropertyGroup>
</Project>
```

## Type Mapping

| Visual Basic Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `Double`, `Single`, `Decimal` | `IrType::Number` | `f64` |
| `Long` | `IrType::BigInt` | `i64` |
| `Integer`, `Short`, `Byte` | `IrType::Int32` | `i32` |
| `Boolean` | `IrType::Boolean` | `i32` |
| `String` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `Class` / `Structure` | `IrType::Class` | Deterministic struct + methods |

## CLI Usage

```bash
solid build --vb . -o payroll-calc.solid
solid run --vb .
```

## Runnable Examples

```run-vb title="Program.vb"
Module Program
    Function ComputeBonus(salary As Double, rate As Double) As Double
        Return salary * rate
    End Function

    Sub Main()
        Dim baseSalary As Double = 85000.0
        Dim bonus As Double = ComputeBonus(baseSalary, 0.12)
        Dim total As Double = baseSalary + bonus
        Console.WriteLine("Base Salary: " & baseSalary)
        Console.WriteLine("Bonus (12%): " & bonus)
        Console.WriteLine("Total Comp: " & total)
    End Sub
End Module
```

## Differences from Official Visual Basic (`vbc` + .NET CLR)

| Aspect | Official `vbc` + .NET CLR | Solid `--vb` |
| --- | --- | --- |
| `Option Strict` | Optional (allows late-bound `Object`) | Always strictly typed (no late binding) |
| Runtime | .NET CLR runtime required | Compact standalone WASI P2 `.solid` binary |
| Case sensitivity | Case-insensitive identifiers/keywords | Case-insensitive keywords & structured syntax |
| COM / Windows Forms | Windows-only | Portable across Linux, macOS, Windows, and Web via `solid:ui` |
