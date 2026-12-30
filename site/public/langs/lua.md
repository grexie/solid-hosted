# Lua (`solid build --lua`)

- **CLI Flag:** `--lua`
- **Packaging Standard:** Lua 5.4 scripts & modules (`*.lua`, optional sibling `solid.toml`)
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero Lua VM)
- **Browser Wasm Compiler:** `/compilers/solid-lua.wasm` (lazy-loaded on demand)

## Overview

Solid's `--lua` compiler compiles Lua 5.4 scripts with `local`/`function ... end`, 1-based table indexing (`t[1]`, `#t`, `table.insert`), numeric & `ipairs` loops, `..` string concatenation, and `math.*`/`string.*` libraries directly to WASI Preview 2 components and native executables.

## CLI Usage

```bash
solid build --lua main.lua -o app.solid
solid run --lua main.lua
```

## Runnable Examples

```run-lua title="main.lua"
local function fib(n)
    if n <= 1 then
        return n
    end
    return fib(n - 1) + fib(n - 2)
end

local sum = 0
for i = 1, 10 do
    sum = sum + i
end

local nums = {3, 7, 2, 9}
local mx = nums[1]
for i = 2, #nums do
    if nums[i] > mx then
        mx = nums[i]
    end
end

print("Lua OK! sum=" .. tostring(sum) .. " fib(10)=" .. tostring(fib(10)) .. " max=" .. tostring(mx))
```
