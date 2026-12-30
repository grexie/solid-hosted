# Erlang (`solid build --erlang`)

- **CLI Flag:** `--erlang` (alias `--erl`)
- **Packaging Standard:** Erlang modules & rebar3 projects (`*.erl`, `*.escript`, `rebar.config`, optional sibling `solid.toml`)
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero BEAM VM)
- **Browser Wasm Compiler:** `/compilers/solid-erlang.wasm` (lazy-loaded on demand)

## Overview

Solid's `--erlang` compiler compiles functional Erlang modules with `-module`/`-export`, multi-clause pattern matching, `when` guards, `case`/`if` expressions, `lists:seq`/`lists:sum`/`lists:max`, and `io:format` directly into compact WASI Preview 2 components without BEAM overhead.

## CLI Usage

```bash
solid build --erlang demo.erl -o app.solid
solid run --erlang demo.erl
```

## Runnable Examples

```run-erlang title="demo.erl"
-module(demo).
-export([main/0, fib/1]).

fib(0) -> 0;
fib(1) -> 1;
fib(N) when N > 1 -> fib(N - 1) + fib(N - 2).

classify(X) when X < 0 -> "neg";
classify(0) -> "zero";
classify(_) -> "pos".

main() ->
    S = lists:sum(lists:seq(1, 10)),
    io:format("Erlang OK! sum=~p fib(10)=~p classify(7)=~s~n", [S, fib(10), classify(7)]).
```
