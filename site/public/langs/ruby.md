# Ruby (`solid build --ruby`)

- **CLI Flag:** `--ruby`
- **Packaging Standard:** Bundler (`Gemfile` with local `path:` gems, `*.gemspec`, `lib/**/*.rb`, `bin/*` / `main.rb`)
- **Solid Manifest Integration:** Sibling `solid.toml` in gem/app root
- **Compiler Backend:** Pure-Rust Solid frontend -> Canonical `IrProgram` -> Compact WASI P2 (Zero CRuby / mruby VM)
- **Browser Wasm Compiler:** `/compilers/solid-ruby.wasm` (lazy-loaded on demand — ~900 KiB uncompressed, zero TypeScript/C++ weight!)

## Overview

Solid's `--ruby` compiler brings expressive Ruby (`def`/`end`, `class`, `#{...}` string interpolation, `if`/`elsif`/`else`/`end`, `while`, `puts`, arrays) to Solid's canonical IR and compact WASI Preview 2 component pipeline — with zero CRuby interpreter overhead and instant browser-side compilation via the lazy-loaded `solid-ruby.wasm` frontend.

## Packaging Standard (Bundler `Gemfile` + `*.gemspec`)

```ruby
# Gemfile
source "https://rubygems.org"

gem "solid_math", path: "../solid_math"
```

```ruby
# pricing.gemspec
Gem::Specification.new do |spec|
  spec.name = "pricing"
  spec.version = "0.1.0"
  spec.files = Dir["lib/**/*.rb"]
end
```

Solid discovers `lib/**/*.rb`, local `path:` gem dependencies from `Gemfile`, and entry files (`main.rb`, `app.rb`, or `lib/<gem>.rb`).

## Type Mapping

| Ruby Value / Expression | Solid Canonical IR (`IrType`) | Wasm Representation |
| --- | --- | --- |
| `Float` literals / arithmetic | `IrType::Number` | `f64` |
| `Integer` | `IrType::BigInt` | `i64` |
| `true` / `false` | `IrType::Boolean` | `i32` |
| `String` (`"..."`, `#{expr}`) | `IrType::String` | UTF-8 heap ptr (`i32`) |
| `Array` (`[...]`) | `IrType::Array(T)` | Contiguous typed array (`i32`) |
| `class ... end` | `IrType::Class` | Deterministic struct + methods |

## CLI Usage

```bash
solid build --ruby . -o pricing.solid
solid run --ruby .
```

## Runnable Examples

```run-ruby title="lib/main.rb"
class Account
  def initialize(owner, balance)
    @owner = owner
    @balance = balance
  end

  def deposit(amount)
    @balance = @balance + amount
    return @balance
  end
end

def factorial(n)
  result = 1
  i = 2
  while i <= n
    result = result * i
    i = i + 1
  end
  return result
end

acct = Account.new("Ada", 150.5)
updated = acct.deposit(49.5)
puts "Updated balance: #{updated}"
puts "6! = #{factorial(6)}"
```

## Differences from Official Ruby (`CRuby` / YARV)

| Aspect | Official CRuby | Solid `--ruby` |
| --- | --- | --- |
| Runtime | CRuby VM + GC (~15+ MB) | Ahead-of-time compact Wasm (a few KiB) |
| Metaprogramming (`eval`, `method_missing`, open classes) | Dynamic runtime dispatch | Static ahead-of-time class & method layout |
| Type discipline | Fully dynamic duck typing | Static type inference into canonical Solid IR |
| Native C gems | Host OS shared libraries | Portable WIT capabilities (`solid:crypto`, `solid:ml`, `solid:ui`) |
| Browser playground footprint | ~15 MB Wasm VM | ~900 KiB lazy-loaded `solid-ruby.wasm` compiler |
