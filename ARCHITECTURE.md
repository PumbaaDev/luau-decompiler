# Architecture

## Pipeline

```text
.luac bytes
   |
   v
Parser      crates/luau-core/src/parser/      header, strings, protos, constants;
   |                                          opcode-map detection and database;
   |                                          caps from src/limits.rs
   v
Analysis    crates/luau-core/src/analysis/    CFG, boolean idioms, value regions
   |
   v
Lifter      .../src/decompiler/lifter/        register-tracking lift to an AST
   |
   v
Structurer  .../src/analysis/structuring.rs   if / loop / short-circuit shapes
   |
   v
Emitter     .../src/decompiler/emit.rs        Luau source text
```

The stages are a map of responsibility, not a strict one-way chain: the lifter
calls the structuring and analysis code while it walks a proto. There is no
separate SSA intermediate form.

`src/disasm/` is a second consumer of the parser that prints instructions
without lifting.

**Fallbacks.** The target design is three tiers per proto: (1) structured code,
(2) a `while true` state machine, (3) a sanitized disassembly stub. Today the
lifter falls back between lifting strategies, emits comment markers when it hits
a depth or statement limit, and can replace a proto with a stub when the work
budget trips. The state-machine tier is planned. See [SECURITY.md](SECURITY.md).

## Crates and modules

| Path | Role |
|---|---|
| `crates/luau-core` | Library: parser, analysis, lifter, emitter, disassembler. Nearly all logic. |
| `crates/luau-cli` | The `luau-decompiler` binary (decompile, batch, watch and more). |
| `crates/luau-compiler` | `luau-protect`, a source protector (anti-decompile compiler). |
| `crates/luau-wasm` | Planned WASM build for the browser playground. |
| `crates/luau-py` | PyO3 bindings for the PyPI package `luau-decompiler`. A standalone workspace, so `cargo test --workspace` does not build it. |
| `fuzz` | cargo-fuzz targets `fuzz_raw_bytes` and `fuzz_structured_bytecode`. |
| `web` | Vite playground front end. |
| `opmap_db` | Measured opcode maps; one is compiled into `luau-core`. |

## Web playground flow (design)

```text
UI thread                         Web Worker                  WASM (luau-core)
---------                         ----------                  ----------------
read file (size check)
  |-- postMessage(bytes) ------->  receive
  |   start watchdog timer           |-- call decompile ----->  run
  |                                  |<-- source or error ----  return
  |<-- postMessage(result) --------  reply
  |
  '-- on timeout: worker.terminate(), then start a fresh worker
```

The UI thread never runs the decompiler, so a slow input cannot freeze the page.
Nothing is uploaded: all work happens in the browser.

## Python binding flow

```text
Python thread (holds GIL)
  |  bytes, bytearray or memoryview
  |  check size cap (8 MiB)
  |  copy into an owned Vec<u8>     (another thread cannot mutate it)
  v
py.detach()  ==== GIL released ====  dedicated decode thread (32 MiB stack)
  |                                  runs luau-core (pure Rust)
  |  join                            other Python threads keep running
  v
GIL re-acquired: return str
                 core error -> ValueError
                 panic      -> RuntimeError
```
