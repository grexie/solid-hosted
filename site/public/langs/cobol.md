# COBOL (`solid build --cobol`)

- **CLI Flag:** `--cobol` (alias `--cob`)
- **Packaging Standard:** COBOL programs & copybooks (`*.cob`, `*.cbl`, `*.cpy`, optional sibling `solid.toml`)
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero GnuCOBOL / LLVM)
- **Browser Wasm Compiler:** `/compilers/solid-cobol.wasm` (lazy-loaded on demand)

## Overview

Solid's `--cobol` compiler compiles classic COBOL (`IDENTIFICATION DIVISION`, `DATA DIVISION`, `WORKING-STORAGE SECTION`, `PROCEDURE DIVISION`, `PIC` data clauses, `PERFORM VARYING`, `COMPUTE`, `ADD`/`SUBTRACT`/`MULTIPLY`/`DIVIDE`, `IF`/`EVALUATE`, `DISPLAY`) directly into compact WASI Preview 2 components and standalone native executables.

## CLI Usage

```bash
solid build --cobol demo.cob -o app.solid
solid run --cobol demo.cob
```

## Runnable Examples

```run-cobol title="demo.cob"
       IDENTIFICATION DIVISION.
       PROGRAM-ID. DEMO.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01 WS-I        PIC 9(4) VALUE 0.
       01 WS-TOTAL    PIC 9(6) VALUE 0.
       01 WS-FACT     PIC 9(8) VALUE 1.
       PROCEDURE DIVISION.
       MAIN-PARA.
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 10
               ADD WS-I TO WS-TOTAL
           END-PERFORM.
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 5
               COMPUTE WS-FACT = WS-FACT * WS-I
           END-PERFORM.
           DISPLAY "COBOL OK! sum(1..10)=" WS-TOTAL " 5!=" WS-FACT.
           STOP RUN.
```
