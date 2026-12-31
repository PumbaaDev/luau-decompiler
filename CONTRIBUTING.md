# Contributing

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). Report
vulnerabilities as described in [SECURITY.md](SECURITY.md). Licensing is
explained in [LICENSING.md](LICENSING.md). For a map of the code, see
[ARCHITECTURE.md](ARCHITECTURE.md).

## Setup

```sh
rustup toolchain install stable
cargo build --release          # binary: target/release/luau-decompiler
cargo test --workspace
```

On Windows, stop any running `luau-decompiler.exe` before rebuilding, or the
link step fails on a locked file.

## Checks before a pull request

Run these for any change to the parser, lifter, structurer or emitter, and
paste the results into the pull request.

1. **Workspace tests:** `cargo test --workspace` passes.
2. **Fresh binary:** the built executable is newer than every source file.
3. **No new em-dashes:** the change adds zero U+2014 characters.

When you measure output quality, start from an empty output directory and
check that the run reports `resumed=0`.

## Fuzzing

Fuzz targets live in `fuzz/` and need a nightly toolchain.

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --locked
cargo +nightly fuzz run fuzz_raw_bytes -- -rss_limit_mb=512 -max_total_time=60
cargo +nightly fuzz run fuzz_structured_bytecode -- -rss_limit_mb=512 -max_total_time=60
```

`.github/workflows/fuzz-nightly.yml` runs both targets every night.

Turn every crash you fix into a regression test.

## Pull requests

- One logical change per pull request, with a test that fails without it.
- Commit and PR titles use `<type>: <description>` (`fix`, `feat`, `test`,
  `docs`, `perf`, `refactor`, `chore`, `ci`).
- Fill in the pull request template.
- Leave crate `include` allowlists alone unless the change is about packaging.
- Pin every GitHub Action to a full commit SHA with a version comment.

## Style

- Run `cargo fmt` on the files you change.
- Do not use em-dashes (U+2014) anywhere: code, comments, docs or output.
- Every new `.rs` file starts with these two lines:

  ```rust
  // SPDX-License-Identifier: AGPL-3.0-only
  // Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler
  ```

  See [LICENSING.md](LICENSING.md) for how this relates to the root `LICENSE`.
