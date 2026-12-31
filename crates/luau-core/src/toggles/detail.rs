// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! One decompile with the facts a UI shows next to the source.

use anyhow::Result;

use crate::{limits, DecompileOptions};

/// What [`decompile_detail`] returns.
#[derive(Clone, Debug)]
pub struct DecompileDetail {
    pub source: String,
    /// The listing from [`crate::disassemble_with_options`]; empty when the
    /// chunk could not be listed (a warning says why).
    pub disasm: String,
    pub warnings: Vec<String>,
    pub luau_version: u8,
    pub protos: usize,
    pub input_bytes: usize,
    /// Always 0 on `wasm32-unknown-unknown`, which has no clock.
    pub elapsed_ms: u128,
    pub degraded_protos: usize,
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn timed<R>(job: impl FnOnce() -> R) -> (R, u128) {
    let started = std::time::Instant::now();
    let out = job();
    (out, started.elapsed().as_millis())
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn timed<R>(job: impl FnOnce() -> R) -> (R, u128) {
    (job(), 0)
}

/// [`crate::decompile_with_options`] plus the listing, warnings and counts.
pub fn decompile_detail(bytecode: &[u8], opts: &DecompileOptions<'_>) -> Result<DecompileDetail> {
    let (source, elapsed_ms) = timed(|| crate::decompile_with_options(bytecode, opts));
    let source = source?;
    // Read before anything else decodes on this thread.
    let mut warnings = super::take_warnings();
    let degraded_protos = super::degraded_count();
    let protos = super::proto_count();
    if degraded_protos > 0 {
        warnings.push(format!(
            "{degraded_protos} function(s) were truncated or replaced by a stub"
        ));
    }
    if source.contains("-- [DEPTH CAP]") {
        warnings.push("output hit the nesting depth cap".to_string());
    }
    let listing = limits::with_limits(opts.limits, || {
        crate::disassemble_with_options(bytecode, true, opts)
    });
    let disasm = listing.unwrap_or_else(|e| {
        warnings.push(format!("disassembly unavailable: {e:#}"));
        String::new()
    });
    let luau_version = crate::bytecode_version(bytecode)
        .or_else(|| bytecode.first().copied())
        .unwrap_or(0);
    Ok(DecompileDetail {
        source,
        disasm,
        warnings,
        luau_version,
        protos,
        input_bytes: bytecode.len(),
        elapsed_ms,
        degraded_protos,
    })
}
