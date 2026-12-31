// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler
//
// Raw-byte fuzz target: every arbitrary byte string goes straight through the
// parser + decompiler. The decode limits, bounded readers and graceful
// degradation tiers must keep this total (never panic, never OOM).
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = luau_core::decompile(data);
});