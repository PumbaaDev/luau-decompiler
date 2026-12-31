// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler
//
// Structured-bytecode fuzz target: drives the options/budget path (the one the
// CLI and the wasm playground use) so the amortised step budget, the nesting
// caps and the per-proto degradation tiers are exercised on arbitrary input.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let opts = luau_core::DecompileOptions::default();
    let budget = luau_core::limits::DecompileBudget::new(4_000_000);
    let result = luau_core::limits::with_budget(budget, || {
        luau_core::decompile_with_options(data, &opts)
    });
    // Either tier of output is fine; what matters is bounded termination.
    let _ = result;
});