# Security Policy

## Reporting a vulnerability

- **Preferred (private):** open a GitHub security advisory at
  <https://github.com/PumbaaDev/luau-decompiler/security/advisories/new>.
- **Public:** for issues with no security impact, use
  [GitHub issues](https://github.com/PumbaaDev/luau-decompiler/issues).
  Do not post a working denial-of-service input in a public issue.

Please include the version or commit, the exact command or API call, the
bytecode version, and the smallest input that reproduces the problem. Only
share bytecode that you have the right to share.

Fixes are made against the latest release and the default branch. Older
releases are not patched.

## Threat model

Every `.luac` input is untrusted. It can be hand-crafted by an attacker and it
does not have to come from a real compiler. A crash, out-of-memory abort, stack
overflow, hang or unbounded output caused by a crafted input counts as a
security bug.

| Threat | Description |
|---|---|
| OOM bomb | Declared counts (strings, protos, instructions, constants) far larger than the file can hold, to force a huge allocation. |
| Expansion bomb | A small input that produces very large output, for example a long string referenced many times. |
| Deep recursion | Deeply nested protos, tables or expressions that exhaust the stack. |
| Pathological CFG | Jump patterns that drive control-flow analysis and structuring into very slow or non-terminating work. |

Wrong decompiled output is a correctness bug, not a vulnerability. Decompiled
source comes from untrusted input: review it before you run it.

## Defenses in the code today

Resource caps live in `crates/luau-core/src/limits.rs`.

| Defense | Behaviour | Where it applies |
|---|---|---|
| Declared counts | Allocation hints are capped by the bytes left in the input. | Parser |
| `DecodeLimits` | Default caps: 32 MiB input, per-proto instruction and constant counts, proto count. | Parser |
| `max_nesting_depth = 128` | Deeper statements become a `[DEPTH CAP]` comment; the CFG walk stops descending. | Emitter, CFG walk |
| Output cap | Default 16 MiB, checked after the source has been assembled, so it does not bound peak memory. | `decompile` and `decompile_with_options` |
| `DecompileBudget` | Amortized 1024-tick check, ticked once per proto. A tripped budget replaces a proto with a sanitized stub. | `decompile` and `decompile_with_options` |
| Lifter limits | Proto nesting depth 40, 50,000 statements per decompilation, 20 MiB source ceiling. | Lifter |
| Python input cap | 8 MiB, checked before the buffer is copied. | `crates/luau-py` |
| No networking | The core library and CLI contain no networking code. Decompilation is local. | All |

The parser caps and depth guards apply to every decode. The output cap and work
budget do not: `decompile_with_plan`, which the CLI uses for database-entry,
opcode-cache and batch decodes, installs neither. The CLI gets them only when it
falls back to `decompile`.

## Planned hardening (not in place yet)

Do not rely on any item in this list.

- A step budget that is small enough to trip on hostile input. The default is
  2^40 steps and it is counted once per proto.
- A way to set the cancel flag from a host. `DecompileBudget::with_cancel`
  exists but no entry point uses it.
- Enforcing `max_total_instructions`, which is defined but not checked.
- `BoundedWriter` as the real output sink, so the cap is enforced while
  writing. The type exists but is unused.
- Applying `DecodeLimits::adversarial()` in untrusted hosts.
- The full three-tier fallback: structured code, then a `while true` state
  machine, then a sanitized disassembly stub.
- A 2 MiB input cap at every FFI entry point. Current caps are larger.
- A rule that logs never contain secrets, enforced in review.

## If you run it as a service

The decompiler is not a sandbox. If you expose it to untrusted users, run it in
a separate process with an input size limit, a memory limit and a wall-clock
timeout that kills the process.
