// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Link settings for the wasm module.

/// The default wasm stack is 1 MiB, less than the 2 MiB the recursive lifter
/// and emitter caps in `DecodeLimits::adversarial` are sized for.
const STACK_BYTES: u32 = 8 * 1024 * 1024;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // A build script, not `.cargo/config.toml`: cargo reads that file from the
    // working directory, so it is ignored under `--manifest-path`.
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32") {
        println!("cargo:rustc-link-arg-cdylib=-zstack-size={STACK_BYTES}");
    }
}
