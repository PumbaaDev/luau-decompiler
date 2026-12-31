# luau-decompiler

[![CI](https://github.com/PumbaaDev/luau-decompiler/actions/workflows/ci.yml/badge.svg)](https://github.com/PumbaaDev/luau-decompiler/actions/workflows/ci.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/License-AGPL--3.0--only-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-stable-orange.svg?logo=rust&logoColor=white)](https://www.rust-lang.org)

A fast, fully-offline **Luau & Lua 5.1 bytecode decompiler**, disassembler, CFG exporter, browser WASM playground, Python/C bindings, and companion obfuscator, written in Rust.

Feed it compiled Luau bytecode (v3 through v14) or standard Lua 5.1 bytecode and get readable source back. Everything runs 100% locally: no cloud API, no network calls, no telemetry.

## What's New in v0.4.0

- **100% Client-Side Browser WASM Playground (`crates/luau-wasm` + `web/`):** Decompile, disassemble, and explore interactive Control-Flow Graphs (`elkjs` + SVG + CodeMirror 6) directly in the browser with Web Worker watchdog termination, strict CSP, and zero server uploads.
- **Python Bindings (`crates/luau-py` / `python/`):** Native `abi3-py39` PyO3 package (`luau_decompiler`) that copies input buffers cleanly before releasing the GIL, exposing `decompile()`, `disassemble()`, `info()`, `cfg_json()`, `cfg_dot()`, and `cfg_mermaid()`.
- **C ABI / FFI (`crates/luau-ffi`):** Stable C header (`include/luau_decompiler.h`) with panic boundaries (`catch_unwind`), explicit allocator-safe `luau_string_free()`, and adversarial input caps.
- **Configurable Output Toggles & CFG Exports:**
  - `--types` (`--types-env auto|roblox|generic`) for inferred Luau type annotations
  - `--string-interp format|concat` for string interpolation recovery
  - `--naming default|oracle` for lexical-verified identifier naming
  - `--cfg-json`, `--cfg-dot`, and `--cfg-mermaid` (with `--proto` and `--cfg-max-blocks`)
- **Lua 5.1 Bytecode Support:** Parses and transcodes standard Lua 5.1 chunks alongside Luau v3 through v14.
- **Hardened for Untrusted Input:** `DecodeLimits::adversarial()`, amortized `DecompileBudget` work caps, RAII `DepthGuard` recursion caps, `BoundedWriter` output caps, `cargo-fuzz` targets (`fuzz/`), and `17/17` adversarial crasher regression tests.

## Highlights

- **99.855% semantically clean across 21,438 real-world scripts.** Measured across a large multi-game corpus plus CoreScripts, PlayerModule, and open-source Luau modules: `21,407 / 21,438` clean (`31` remaining defects, **`0` crashes**, **`0` timeouts**).
- **Verified by semantic round-trip testing.** The synthetic suite runs the original Luau script, compiles it, decompiles it, **executes the recovered source**, and requires byte-identical output (`47 / 47` pass).
- **1,800 automated Rust tests passing (`0` failures).** `1,635` `luau-core` library tests, `76` integration/crasher tests, `45` CLI tests, `26` compiler/obfuscator tests, `11` C FFI tests, `7` WASM unit tests, plus `9/9` web ABI tests and live WASM smoke tests.
- **Luau v3 through v14 + Lua 5.1.** Full instruction coverage including AUX-carrying opcodes, measured opcode maps, and opcode-shuffled bytecode detection with explicit provenance headers (see [V10_V14_BYTECODE_SUPPORT.md](V10_V14_BYTECODE_SUPPORT.md)).
- **Companion obfuscator (`luau-protect`):** Control-flow flattening, constant encryption, operand encoding, identifier renaming, and junk insertion.

## Install & Build

Current version: **0.4.0** (`AGPL-3.0-only`).

Build from source (requires a [Rust toolchain](https://rustup.rs)):

```sh
git clone https://github.com/PumbaaDev/luau-decompiler
cd luau-decompiler
cargo build --release -p luau-cli
```

The CLI binary lands at `target/release/luau-decompiler`.

## CLI Usage

```sh
# Decompile a single bytecode file to stdout
luau-decompiler script.luac

# Write decompiled source to a file
luau-decompiler script.luac -o script.lua

# Enable inferred type annotations, string interpolation, and naming mode
luau-decompiler script.luac --types --types-env roblox --string-interp format --naming oracle

# Export a Control-Flow Graph (JSON, Graphviz DOT, or Mermaid)
luau-decompiler script.luac --cfg-json --proto 0 --cfg-max-blocks 500
luau-decompiler script.luac --cfg-dot --proto 0 -o cfg.dot
luau-decompiler script.luac --cfg-mermaid --proto 0 -o cfg.mmd

# Disassemble with debug info (local names, line numbers)
luau-decompiler disassemble script.luac --debug-info

# Dump chunk metadata as JSON
luau-decompiler info script.luac --json

# Batch-decompile a folder, or watch a folder for incoming chunks
luau-decompiler batch ./bytecode --out-dir ./out
luau-decompiler watch ./drop --out-dir ./out

# Validate syntax or diff two Luau sources
luau-decompiler validate script.lua
luau-decompiler compare original.lua decompiled.lua
```

Run `luau-decompiler --help` (or `<subcommand> --help`) for all flags.

## Python Usage (`luau-decompiler`)

Build locally with [maturin](https://www.maturin.rs/):

```sh
maturin develop --release
```

```python
import luau_decompiler

data = open("script.luac", "rb").read()
source = luau_decompiler.decompile(data, types=True, string_interp="format", naming="oracle")
disasm = luau_decompiler.disassemble(data, show_debug=True)
cfg = luau_decompiler.cfg_mermaid(data, proto=0, max_blocks=500)
```

## Browser WASM Playground (`web/`)

Build the WASM core (with remapped paths) and run the static Vite app locally:

```sh
rustup target add wasm32-unknown-unknown
cargo build --manifest-path crates/luau-wasm/Cargo.toml --target wasm32-unknown-unknown --profile wasm-release
cp crates/luau-wasm/target/wasm32-unknown-unknown/wasm-release/luau_wasm.wasm web/public/assets/luau_wasm.wasm
cd web && npm ci && npm run build
```

Everything executes in sandboxed Web Workers (`decompile_worker` + `elk_worker`) with strict Content-Security-Policy headers and zero network exfiltration. See [web/README.md](web/README.md) for details.

## C FFI (`crates/luau-ffi`)

Build the native library and link against `crates/luau-ffi/include/luau_decompiler.h`:

```sh
cargo build --release -p luau-ffi
```

See [crates/luau-ffi/README.md](crates/luau-ffi/README.md) and [crates/luau-ffi/examples/decompile.c](crates/luau-ffi/examples/decompile.c).

## Try It End-to-End

Both demos run against files already in this repository with no external Luau toolchain required.

### 1. Run the in-memory decompiler demo

```sh
cargo run -p luau-core --example decompile_demo
```

Output:

```lua
for i = 1, 10 do
    local function closure()
        return i
    end
    local tbl = {
        run = closure
    }
    tbl.run()
end
```

### 2. Protect a script with `luau-protect`

```sh
cargo run --release -p luau-compiler -- crates/luau-compiler/tests/fixtures/hello.lua -o hello.protected.lua
```

Add `--max` to enable every protection pass.

## Correctness & Verification

Decompilation is lossy by nature, so "looks plausible" is treated as an insufficient standard. Quality is measured by two complementary gates:

1. **Semantic round-trip suite (`47 / 47`):** Runs original Luau programs, compiles them, decompiles the bytecode, executes the recovered source, and requires byte-identical output. (Requires an external Luau interpreter binary; skips cleanly in bare `cargo test`.)
2. **Sound semantic checker (`decompiler::semantic_check`):** Asserts structural correctness invariants across real-world bytecode (`name_body_mismatch`, `undefined_local`, `functions_dropped`, `calls_not_emitted`, `declared_never_assigned`, `discarded_table_write`, `property_called_as_method`).
3. **In-repo automated test suite (`1,800` tests):** Runs cleanly on bare `cargo test --workspace` plus `cargo test --manifest-path crates/luau-wasm/Cargo.toml`, covering parser/lifter/emitter unit suites, adversarial crasher regressions (`tests/crasher_regression.rs`), malformed bytecode fuzz inputs, toggles, CFG escaping, C FFI, and WASM wire ABI.

For opcode-shuffled bytecode without a measured opcode database entry, every remapped decode includes an explicit provenance header reporting which opcodes were detector-pinned vs completed by bijection so unverified inference is never silent.

## Project Layout

| Path | What it is |
|------|------------|
| `crates/luau-core` | Core decompiler engine - Luau v3-v14 & Lua 5.1 parsers, opcode mapping, CFG/SSA analysis, lifter, toggles, emitter, resource limits. |
| `crates/luau-cli` | Command-line interface (`luau-decompiler`) supporting decompile, disassemble, info, CFG exports, batch, watch, validate, and compare. |
| `crates/luau-wasm` | `wasm32-unknown-unknown` build & bounded wire ABI for client-side browser execution. |
| `crates/luau-py` | PyO3 `abi3-py39` native Python bindings (`python/luau_decompiler`). |
| `crates/luau-ffi` | Stable C ABI (`include/luau_decompiler.h`) for C, C++, Go, or other FFI hosts. |
| `crates/luau-compiler` | Companion Luau protector/obfuscator (`luau-protect`). |
| `web/` | Static browser playground (Preact + CodeMirror 6 + ELK interactive CFG viewer + Web Workers). |
| `fuzz/` | `cargo-fuzz` libFuzzer harnesses (`fuzz_raw_bytes`, `fuzz_structured_bytecode`). |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the internal pipeline diagram and module map, and [SECURITY.md](SECURITY.md) for the threat model, resource caps, and vulnerability reporting policy.

## License & Attribution

Licensed under **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)**.

- Full license text: [LICENSE](LICENSE)
- Attribution notice (AGPL-3.0 Section 7(b)): [NOTICE](NOTICE)
- Plain-language summary: [LICENSING.md](LICENSING.md)

## Contributing

Issues and pull requests are welcome - see [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Minimal bytecode repros (compiled chunk plus expected Luau source) are the fastest way to get a lifter bug fixed.
