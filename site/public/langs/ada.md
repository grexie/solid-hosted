# Ada (`solid build --ada`)

- **CLI Flag:** `--ada`
- **Packaging Standard:** Ada / GNAT programs (`*.adb`, `*.ads`, `*.ada`, `*.gpr`, optional sibling `solid.toml`)
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero GNAT / GCC)
- **Browser Wasm Compiler:** `/compilers/solid-ada.wasm` (lazy-loaded on demand)

## Overview

Solid's `--ada` compiler compiles strongly-typed Ada procedures, nested functions, records, `for I in A .. B loop`, `if/elsif/else`, `case`, attributes (`Integer'Image`, `'Length`), `&` string concatenation, and `Ada.Text_IO.Put_Line` directly to compact WASI Preview 2 components.

## CLI Usage

```bash
solid build --ada main.adb -o app.solid
solid run --ada main.adb
```

## Runnable Examples

```run-ada title="main.adb"
with Ada.Text_IO; use Ada.Text_IO;

procedure Main is
   function Fib(N : Integer) return Integer is
   begin
      if N <= 1 then
         return N;
      else
         return Fib(N - 1) + Fib(N - 2);
      end if;
   end Fib;

   Sum : Integer := 0;
begin
   for I in 1 .. 10 loop
      Sum := Sum + I;
   end loop;
   Put_Line("Ada OK! sum(1..10)=" & Integer'Image(Sum) & " fib(10)=" & Integer'Image(Fib(10)));
end Main;
```
