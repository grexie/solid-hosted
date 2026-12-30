# Pascal (`solid build --pascal`)

- **CLI Flag:** `--pascal` (alias `--pas`)
- **Packaging Standard:** ISO / Free Pascal programs (`*.pas`, `*.pp`, `*.dpr`, optional sibling `solid.toml`)
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero FPC)
- **Browser Wasm Compiler:** `/compilers/solid-pascal.wasm` (lazy-loaded on demand)

## Overview

Solid's `--pascal` compiler compiles case-insensitive ISO/Free Pascal programs with `program`, `const`, `type ... = record`, `var`, `function`/`procedure`, `for ... to/downto`, `repeat ... until`, `Result` / function-name return assignment, and `WriteLn` directly into compact WASI Preview 2 components.

## CLI Usage

```bash
solid build --pascal demo.pas -o app.solid
solid run --pascal demo.pas
```

## Runnable Examples

```run-pascal title="demo.pas"
program Demo;

function Fib(n: Integer): Integer;
begin
  if n <= 1 then
    Fib := n
  else
    Fib := Fib(n - 1) + Fib(n - 2);
end;

var
  i, total: Integer;
begin
  total := 0;
  for i := 1 to 10 do
    total := total + i;
  WriteLn('Pascal OK! sum(1..10)=', total, ' fib(10)=', Fib(10));
end.
```
