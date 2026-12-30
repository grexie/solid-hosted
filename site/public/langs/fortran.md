# Fortran (`solid build --fortran`)

- **CLI Flag:** `--fortran` (alias `--f90`)
- **Packaging Standard:** Fortran Package Manager (`fpm.toml`, recursive `**/*.f90`, `*.f95`, `*.f03`, `*.f08`, `*.f`, `*.for`)
- **Solid Manifest Integration:** Sibling `solid.toml` in project root
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero gfortran / LLVM)
- **Browser Wasm Compiler:** `/compilers/solid-fortran.wasm` (lazy-loaded on demand)

## Overview

Solid's `--fortran` compiler brings modern free-form Fortran 90/95/2003/2008 (`program`, `module`, `contains`, `function` / `result(...)`, `subroutine`, `type :: ...`, `do` loops, `select case`, 1-based arrays, math intrinsics, and `print *`) directly to Solid's canonical IR and compact WASI Preview 2 component pipeline.

## Packaging Standard (`fpm.toml`)

```toml
name = "solid-numerics"
version = "0.1.0"
```

Solid reads `name` from `fpm.toml` (plus optional sibling `solid.toml`) and compiles all Fortran source files in the project directory.

## Type Mapping

| Fortran Type | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `integer`, `integer(4)`, `integer(8)` | `IrType::BigInt` | `i64` |
| `real`, `real(8)`, `double precision` | `IrType::Number` | `f64` |
| `logical` (`.true.`, `.false.`) | `IrType::Boolean` | `i32` |
| `character(len=*)` | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `dimension(N)` / `[a, b, c]` | `IrType::Array(T)` | Contiguous typed array (`i32`, 1-based indexing) |
| `type :: Name ... end type` | `IrType::Class` | Deterministic struct with `%` field access |

## CLI Usage

```bash
solid build --fortran . -o numerics.solid
solid run --fortran .
```

## Runnable Examples

```run-fortran title="app/main.f90"
module geom
  implicit none
  type :: Point
    real(8) :: x
    real(8) :: y
  end type Point
contains
  real(8) function norm(p) result(r)
    type(Point), intent(in) :: p
    r = sqrt(p%x ** 2 + p%y ** 2)
  end function norm
end module geom

program demo
  use geom
  implicit none
  integer :: i, total = 0
  type(Point) :: pt

  do i = 1, 10
    total = total + i
  end do

  pt = Point(3.0d0, 4.0d0)
  print *, "sum(1..10) =", total
  print *, "norm(3,4)  =", norm(pt)
  print *, "fib(10)    =", fib(10)
contains
  recursive integer function fib(n) result(res)
    integer, intent(in) :: n
    if (n <= 1) then
      res = n
    else
      res = fib(n - 1) + fib(n - 2)
    end if
  end function fib
end program demo
```
