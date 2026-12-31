// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! p7_w19: a multi-assignment into table fields needs two registers per
//! target (the table object and the call result), not one.
//!
//! The deobf-tools `7d` and `7d18d293e752690a` bytecode holds an 82-result
//! `Equip_4:FireServer(x)` call whose results are stored into 82
//! `slots.resultN` fields. After the copy-local fold left ~96 live locals in
//! that function, `table_spill` counted 96 + 82 = 178 registers and left the
//! locals alone, but Luau needs 96 + 82 + 82 = 260 (cap 255) and rejected the
//! output with `Out of registers when trying to allocate 82 registers`.
//!
//! Real bytecode is not committed: each test skips when its file is absent
//! (override the directory with `LUAU_DEOBF_DIR`), and the compile check
//! skips when `luau-compile` is absent (override with `LUAU_COMPILE`).
//! Red check: run with `LUAU_NO_SPILL_ASSIGN_TARGET_REGS=1` and both fail.

use luau_core::{decompile_with_options, DecompileOptions};
use std::path::PathBuf;
use std::process::Command;

fn corpus_dir() -> PathBuf {
    std::env::var_os("LUAU_DEOBF_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:/Projects/token-saver/decompiler/corpus_bench/deobf-tools"))
}

fn luau_compile() -> Option<PathBuf> {
    std::env::var_os("LUAU_COMPILE").map(PathBuf::from).filter(|p| p.exists())
}

fn check(name: &str) {
    let Ok(bytes) = std::fs::read(corpus_dir().join(name)) else {
        eprintln!("SKIP: {name} absent");
        return;
    };
    let src = decompile_with_options(&bytes, &DecompileOptions::default()).expect("decompile");
    // The wide call is still emitted (nothing dropped) ...
    assert!(src.contains(":FireServer("), "{name}: FireServer call lost");
    // ... and the file now compiles.
    let Some(exe) = luau_compile() else {
        eprintln!("SKIP: luau-compile absent");
        return;
    };
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("wide_assign_cap_{name}.lua"));
    std::fs::write(&tmp, &src).unwrap();
    let out = Command::new(exe).arg(&tmp).output().expect("run luau-compile");
    assert!(
        out.status.success(),
        "{name}: luau-compile rejected the output: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn deobf_7d_compiles() {
    check("7d.luac");
}

#[test]
fn deobf_7d18_compiles() {
    check("7d18d293e752690a.luac");
}
