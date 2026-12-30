# Prolog (`solid build --prolog`)

- **CLI Flag:** `--prolog` (alias `--pro`)
- **Packaging Standard:** ISO / SWI-Prolog programs (`*.pl`, `*.pro`, `*.prolog`, optional sibling `solid.toml`)
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero SWI-Prolog)
- **Browser Wasm Compiler:** `/compilers/solid-prolog.wasm` (lazy-loaded on demand)

## Overview

Solid's `--prolog` compiler compiles Prolog facts, unification rules (`grandparent(X, Z) :- parent(X, Y), parent(Y, Z).`), recursive arithmetic predicates (`is`), guards, conditionals `(Cond -> Then ; Else)`, and `write`/`writeln`/`format` directly to compact WASI Preview 2 components and native machine-code executables.

## CLI Usage

```bash
solid build --prolog demo.pl -o app.solid
solid run --prolog demo.pl
```

## Runnable Examples

```run-prolog title="demo.pl"
fib(0, 0).
fib(1, 1).
fib(N, R) :-
    N > 1,
    N1 is N - 1,
    N2 is N - 2,
    fib(N1, R1),
    fib(N2, R2),
    R is R1 + R2.

parent(alice, bob).
parent(bob, charlie).
grandparent(X, Z) :- parent(X, Y), parent(Y, Z).

main :-
    fib(10, F),
    (grandparent(alice, charlie) -> GP = 'yes' ; GP = 'no'),
    write('Prolog OK! fib(10)='), write(F),
    write(' grandparent(alice,charlie)='), writeln(GP).

:- initialization(main).
```
