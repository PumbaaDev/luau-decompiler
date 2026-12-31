// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Parallel, incremental batch driver.
//!
//! ── WHY ──────────────────────────────────────────────────────────────────
//! The old driver decoded one file at a time and, for every file, re-read the
//! whole opcode-evidence pool, re-loaded the measured-permutation database from
//! disk and appended to the pool again. On a 5,394-script corpus that was
//! 757 s. This driver keeps the exact same decode (same plan, same prior, same
//! files out) and removes the repeated work:
//!
//!   * every script is read and SHA-256'd once, in parallel;
//!   * the database is loaded once, the pool is read once (and only when some
//!     script actually falls back to detection);
//!   * decoding runs on a sized rayon pool. The core keeps its opcode state in
//!     thread-locals (see `GroundTruthGuard`), so concurrent decodes of
//!     different builds cannot see each other's map;
//!   * byte-identical inputs are decoded once and the output copied;
//!   * the semantic check runs on the same pool;
//!   * `BATCH_MANIFEST.json` records `(name, sha256)` per script, and
//!     `--incremental` copies the previous output for every script whose bytes
//!     are unchanged instead of decoding it again.
//!
//! ── WHAT MAKES REUSE SAFE ────────────────────────────────────────────────
//! A previous output is reused only when ALL of these hold:
//!   1. the decompiler executable is byte-identical (its SHA-256 matches), so
//!      a lifter change can never leak an old decode into a new run;
//!   2. the measured database (path, bytes) and `--opmap-db-entry` are the same;
//!   3. `--disasm` is the same;
//!   4. the script's bytes are the same (SHA-256);
//!   5. the old output file still exists;
//!   6. either that script was decoded from an EXACT database entry (its output
//!      does not depend on any other script), or the whole input set is
//!      unchanged (the pooled prior it was decoded with is the same).
//! Anything else is decoded again. Rule 6 matters: a detector-decoded script
//! reads a prior pooled from the whole folder, so one changed script can change
//! its neighbours.

use super::{
    describe_opmap_source, opmap_db_cmd, run_manifest, summarise_semantics, DbSelection,
};
use anyhow::{Context, Result};
use luau_core::parser::consensus::{self, BallotBox, ConsensusConfig};
use luau_core::parser::opmap_db::{DbEntry, DbLookup, OpmapDb};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Name of the manifest written into every run folder.
pub const MANIFEST_NAME: &str = "BATCH_MANIFEST.json";
/// Copy of the newest manifest kept in the base folder, so `--incremental` with
/// no path finds the previous run without being told where it was.
pub const LATEST_NAME: &str = "BATCH_MANIFEST.latest.json";
const SCHEMA: u32 = 1;

pub struct BatchOptions {
    /// Worker threads; 0 = one per logical CPU.
    pub jobs: usize,
    /// Reuse unchanged outputs from the previous run's manifest.
    pub incremental: bool,
    /// Manifest to read for `--incremental` (default: `<base>/BATCH_MANIFEST.latest.json`).
    pub manifest_in: Option<PathBuf>,
}

#[derive(Serialize, Deserialize, Clone)]
struct FileRecord {
    /// File name inside the input folder.
    name: String,
    stem: String,
    sha256: String,
    bytes: usize,
    /// `ok`, `failed` or `not_a_program`.
    status: String,
    /// Decoded from an exact measured database entry: output depends on this
    /// script alone.
    exact: bool,
    /// Failure text or compiler diagnostic, when there is one.
    note: String,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    schema: u32,
    input: String,
    run_dir: String,
    exe_sha256: String,
    db: String,
    disasm: bool,
    pool_fingerprint: String,
    files: Vec<FileRecord>,
    // Run statistics (informational).
    jobs: usize,
    reused: usize,
    duplicates: usize,
    decoded: usize,
    wall_secs: f64,
}

struct Input {
    name: String,
    stem: String,
    data: Vec<u8>,
    sha: String,
}

/// What happened to one input.
#[derive(Clone)]
struct Outcome {
    status: &'static str,
    exact: bool,
    note: String,
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Mirrors `resolve_db_entry` in main.rs, but against a database that was
/// loaded once. `Ok(None)` for everything except a verified hit; the one hard
/// error is a named `--opmap-db-entry` that does not fit.
fn resolve_entry(
    db: &DbSelection,
    loaded: Option<&OpmapDb>,
    data: &[u8],
) -> Result<Option<DbEntry>> {
    let Some(loaded) = loaded else {
        return Ok(None);
    };
    let Ok(chunk) = luau_core::parser::parse(data) else {
        return Ok(None);
    };
    if let Some(ref id) = db.entry_id {
        loaded.lookup_by_id(&chunk, id)?;
        return Ok(loaded.get(id).cloned());
    }
    match loaded.lookup(&chunk) {
        DbLookup::Hit { ref entry_id, .. } => Ok(loaded.get(entry_id).cloned()),
        _ => Ok(None),
    }
}

/// The decode itself. Same plans the serial driver used.
fn decode(data: &[u8], exact: Option<&DbEntry>, book: Option<&BallotBox>) -> Result<String> {
    if let Some(entry) = exact {
        return luau_core::decompile_with_plan(
            data,
            &luau_core::DecodePlan { prior: None, exact: Some(entry) },
        )
        .map(|(src, _)| src);
    }
    let prior = match (book, luau_core::observe_ballot(data)) {
        (Some(book), Some(probe)) => {
            let resolved = book.resolve_for(&probe, &ConsensusConfig::default());
            if resolved.is_empty() {
                None
            } else {
                Some(resolved.map)
            }
        }
        _ => None,
    };
    luau_core::decompile_with_plan(
        data,
        &luau_core::DecodePlan { prior: prior.as_ref(), exact: None },
    )
    .map(|(src, _)| src)
}

fn load_manifest(path: &Path) -> Option<Manifest> {
    let text = fs::read_to_string(path).ok()?;
    let m: Manifest = serde_json::from_str(&text).ok()?;
    (m.schema == SCHEMA).then_some(m)
}

/// A leading 0 byte is not a version: Luau writes it, then a compiler
/// diagnostic, when the SOURCE failed to compile.
fn not_a_program_note(data: &[u8]) -> String {
    String::from_utf8_lossy(&data[1..])
        .trim_matches(|c: char| c.is_control() || c == '\u{0}')
        .to_string()
}

pub fn run(
    input: &Path,
    out_dir: Option<&Path>,
    extensions: &str,
    disasm: bool,
    store: Option<&PathBuf>,
    db: &DbSelection,
    opts: &BatchOptions,
) -> Result<()> {
    let base = out_dir.map(|p| p.to_path_buf()).unwrap_or_else(|| input.join("decompiled"));

    // Read the previous manifest BEFORE the run folder is prepared: preparing
    // prunes old `run_*` folders, and the manifest names one of them.
    let manifest_path = opts.manifest_in.clone().unwrap_or_else(|| base.join(LATEST_NAME));
    let prev = if opts.incremental { load_manifest(&manifest_path) } else { None };
    if opts.incremental {
        match &prev {
            Some(p) => eprintln!(
                "Incremental: previous manifest {} ({} files, run {})",
                manifest_path.display(),
                p.files.len(),
                p.run_dir
            ),
            None => eprintln!(
                "Incremental: no usable manifest at {} -> full run",
                manifest_path.display()
            ),
        }
    }

    let out = run_manifest::prepare_run_dir(&base, 3)?;
    let wall = Instant::now();
    let started_at = run_manifest::run_timestamp_human();
    eprintln!("Batch: {} → {}", input.display(), out.display());

    let jobs = if opts.jobs == 0 {
        std::thread::available_parallelism().map_or(4, |n| n.get())
    } else {
        opts.jobs
    };
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        // Decompiling recurses; give workers more than the 2 MiB default.
        .stack_size(32 << 20)
        .build()
        .context("building worker pool")?;
    eprintln!("Workers: {jobs}");

    let files = super::bytecode_files(input, extensions)?;

    // The default pool is run-local (a stale pool from an older binary would
    // mix opcode maps across builds). A store the caller named is theirs, and
    // keeps accumulating exactly as it did.
    let local_pool = out.join(".opmap_pool.jsonl");
    let user_store = store.is_some();
    let store_path: PathBuf = store.cloned().unwrap_or_else(|| local_pool.clone());

    // Fingerprints that decide whether an old output is still valid.
    let exe_sha = std::env::current_exe()
        .ok()
        .and_then(|p| fs::read(p).ok())
        .map(|b| sha256_hex(&b))
        .unwrap_or_else(|| "unknown".into());
    let db_desc = match &db.path {
        Some(p) => format!(
            "{}|{}|{}",
            p.display(),
            fs::read(p).map(|b| sha256_hex(&b)).unwrap_or_else(|_| "missing".into()),
            db.entry_id.as_deref().unwrap_or("")
        ),
        None => "none".into(),
    };
    let compatible = prev.as_ref().is_some_and(|p| {
        p.exe_sha256 == exe_sha && p.exe_sha256 != "unknown" && p.db == db_desc && p.disasm == disasm
    });
    if prev.is_some() && !compatible {
        eprintln!(
            "Incremental: previous run used a different build / database / --disasm -> nothing reused"
        );
    }

    // ── 1. read + hash ──────────────────────────────────────────────────────
    let t = Instant::now();
    let read: Vec<(PathBuf, Option<Vec<u8>>)> = pool.install(|| {
        files
            .par_iter()
            .map(|p| (p.clone(), fs::read(p).ok()))
            .collect()
    });
    let mut inputs: Vec<Input> = Vec::with_capacity(read.len());
    let mut unreadable = 0u32;
    let hashes: Vec<Option<String>> = pool.install(|| {
        read.par_iter()
            .map(|(_, d)| d.as_ref().map(|d| sha256_hex(d)))
            .collect()
    });
    for ((path, data), sha) in read.into_iter().zip(hashes) {
        let (Some(data), Some(sha)) = (data, sha) else {
            unreadable += 1;
            continue;
        };
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("out").to_string();
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
        inputs.push(Input { name, stem, data, sha });
    }
    let read_secs = t.elapsed().as_secs_f64();

    // Roblox v10-v14 chunks need these two switches before ANY parse, and
    // setting them from worker threads would race. Same values the serial
    // driver set lazily on the first v10-14 file; both are version-gated inside
    // the parser, so setting them for a mixed folder changes nothing for v3-9.
    if inputs.iter().any(|i| matches!(i.data.first(), Some(10..=14))) {
        if std::env::var_os("LUAU_ALLOW_V10PLUS").is_none() {
            std::env::set_var("LUAU_ALLOW_V10PLUS", "1");
        }
        if std::env::var_os("LUAU_V10PLUS_RAW").is_none() {
            std::env::set_var("LUAU_V10PLUS_RAW", "1");
        }
    }

    // Fingerprint of the whole input set: the pooled prior depends on it.
    let pool_fp = {
        let mut shas: Vec<&str> = inputs.iter().map(|i| i.sha.as_str()).collect();
        shas.sort_unstable();
        let mut h = Sha256::new();
        for s in shas {
            h.update(s.as_bytes());
            h.update(b"\n");
        }
        if user_store {
            h.update(fs::read(&store_path).unwrap_or_default());
        }
        hex(&h.finalize())
    };
    let same_input_set = compatible && prev.as_ref().is_some_and(|p| p.pool_fingerprint == pool_fp);

    // ── 2. decide: reuse / duplicate / decode ───────────────────────────────
    // by (name, sha) first, then by sha alone (same bytes decode the same
    // whatever they are called).
    let mut by_name: HashMap<(&str, &str), &FileRecord> = HashMap::new();
    let mut by_sha: HashMap<&str, &FileRecord> = HashMap::new();
    if let (Some(p), true) = (prev.as_ref(), compatible) {
        for r in &p.files {
            by_name.insert((r.name.as_str(), r.sha256.as_str()), r);
            by_sha.entry(r.sha256.as_str()).or_insert(r);
        }
    }
    let prev_dir = prev.as_ref().map(|p| PathBuf::from(&p.run_dir));

    let n = inputs.len();
    let mut outcomes: Vec<Option<Outcome>> = vec![None; n];
    let mut reused = 0usize;
    let mut leader_of: HashMap<&str, usize> = HashMap::new();
    let mut followers: Vec<(usize, usize)> = Vec::new(); // (follower, leader)
    let mut to_decode: Vec<usize> = Vec::new();

    for (i, inp) in inputs.iter().enumerate() {
        // Not a program: nothing to decode, never reusable output.
        if inp.data.first() == Some(&0) {
            let note = not_a_program_note(&inp.data);
            eprintln!(
                "  not a program: {} -- source failed to compile in-game: {}",
                inp.stem, note
            );
            outcomes[i] = Some(Outcome { status: "not_a_program", exact: false, note });
            continue;
        }
        if let Some(&l) = leader_of.get(inp.sha.as_str()) {
            followers.push((i, l));
            continue;
        }
        leader_of.insert(inp.sha.as_str(), i);

        let old = by_name
            .get(&(inp.name.as_str(), inp.sha.as_str()))
            .copied()
            .or_else(|| by_sha.get(inp.sha.as_str()).copied());
        if let (Some(rec), Some(pd)) = (old, prev_dir.as_ref()) {
            let usable_status = rec.status == "ok" || rec.status == "failed";
            let independent = rec.exact || same_input_set;
            if usable_status && independent {
                if rec.status == "failed" {
                    outcomes[i] = Some(Outcome {
                        status: "failed",
                        exact: rec.exact,
                        note: rec.note.clone(),
                    });
                    reused += 1;
                    continue;
                }
                let src = pd.join(format!("{}.lua", rec.stem));
                let dst = out.join(format!("{}.lua", inp.stem));
                if fs::copy(&src, &dst).is_ok() {
                    if disasm {
                        let _ = fs::copy(
                            pd.join(format!("{}.disasm", rec.stem)),
                            out.join(format!("{}.disasm", inp.stem)),
                        );
                    }
                    outcomes[i] = Some(Outcome { status: "ok", exact: rec.exact, note: String::new() });
                    reused += 1;
                    continue;
                }
            }
        }
        to_decode.push(i);
    }

    // ── 3. measured-database lookup, once per script that needs a decode ────
    let loaded_db: Option<OpmapDb> = match &db.path {
        Some(p) => Some(opmap_db_cmd::load(p)?),
        None => None,
    };
    let t = Instant::now();
    let resolved: Vec<Result<Option<DbEntry>>> = pool.install(|| {
        to_decode
            .par_iter()
            .map(|&i| resolve_entry(db, loaded_db.as_ref(), &inputs[i].data))
            .collect()
    });
    let resolve_secs = t.elapsed().as_secs_f64();

    // ── 4. pooled prior: only if someone needs it (or the caller owns a store) ─
    let needs_pool = resolved.iter().any(|r| matches!(r, Ok(None)));
    let t = Instant::now();
    let book: Option<BallotBox> = if needs_pool || user_store {
        // The prior is pooled over EVERY script in the folder, as before.
        let ballots: Vec<Option<consensus::Ballot>> = pool.install(|| {
            inputs
                .par_iter()
                .map(|i| {
                    if i.data.first() == Some(&0) {
                        None
                    } else {
                        luau_core::observe_ballot(&i.data)
                    }
                })
                .collect()
        });
        let mut lines = String::new();
        for b in ballots.iter().flatten() {
            lines.push_str(&consensus::encode_ballot(b));
            lines.push('\n');
        }
        if let Some(parent) = store_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        {
            use std::io::Write;
            if let Ok(mut fh) =
                fs::OpenOptions::new().create(true).append(true).open(&store_path)
            {
                let _ = fh.write_all(lines.as_bytes());
            }
        }
        let text = fs::read_to_string(&store_path).unwrap_or_default();
        Some(consensus::decode_book(&text))
    } else {
        None
    };
    let pool_secs = t.elapsed().as_secs_f64();

    // ── 5. decode + write, biggest first for load balance ───────────────────
    let t = Instant::now();
    let mut order: Vec<usize> = (0..to_decode.len()).collect();
    order.sort_by_key(|&k| std::cmp::Reverse(inputs[to_decode[k]].data.len()));
    let done: Vec<(usize, Outcome, Option<std::io::Error>)> = pool.install(|| {
        order
            .par_iter()
            .map(|&k| {
                let i = to_decode[k];
                let inp = &inputs[i];
                let r = match &resolved[k] {
                    Err(e) => Err(anyhow::anyhow!("{e:#}")),
                    Ok(entry) => decode(&inp.data, entry.as_ref(), book.as_ref()),
                };
                let exact = matches!(&resolved[k], Ok(Some(_)));
                let res = match r {
                    Ok(source) => {
                        let werr = fs::write(out.join(format!("{}.lua", inp.stem)), &source).err();
                        if werr.is_none() && disasm {
                            if let Ok(text) = luau_core::disassemble(&inp.data, true) {
                                let _ = fs::write(out.join(format!("{}.disasm", inp.stem)), &text);
                            }
                        }
                        (Outcome { status: "ok", exact, note: String::new() }, werr)
                    }
                    Err(e) => (
                        Outcome { status: "failed", exact, note: format!("{e:#}") },
                        None,
                    ),
                };
                (i, res.0, res.1)
            })
            .collect()
    });
    let decoded = done.len();
    for (i, o, werr) in done {
        if let Some(e) = werr {
            return Err(anyhow::anyhow!("writing {}.lua: {e}", inputs[i].stem));
        }
        outcomes[i] = Some(o);
    }
    let decode_secs = t.elapsed().as_secs_f64();

    // ── 6. byte-identical duplicates share their leader's result ────────────
    let duplicates = followers.len();
    for &(f, l) in &followers {
        let lo = outcomes[l].clone().unwrap_or(Outcome {
            status: "failed",
            exact: false,
            note: "leader missing".into(),
        });
        if lo.status == "ok" {
            let src = out.join(format!("{}.lua", inputs[l].stem));
            let dst = out.join(format!("{}.lua", inputs[f].stem));
            fs::copy(&src, &dst).with_context(|| format!("copying duplicate {}", dst.display()))?;
            if disasm {
                let _ = fs::copy(
                    out.join(format!("{}.disasm", inputs[l].stem)),
                    out.join(format!("{}.disasm", inputs[f].stem)),
                );
            }
        }
        outcomes[f] = Some(lo);
    }

    let mut ok = 0u32;
    let mut fail = unreadable;
    let mut not_a_program = 0u32;
    for o in outcomes.iter().flatten() {
        match o.status {
            "ok" => ok += 1,
            "not_a_program" => not_a_program += 1,
            _ => fail += 1,
        }
    }

    let elapsed = wall.elapsed();
    if not_a_program > 0 {
        eprintln!(
            "Done: {} ok, {} failed, {} not a program ({:.1}s)  [{}/{} decodable]",
            ok, fail, not_a_program, elapsed.as_secs_f64(), ok, ok + fail
        );
    } else {
        eprintln!("Done: {} ok, {} failed ({:.1}s)", ok, fail, elapsed.as_secs_f64());
    }
    eprintln!(
        "Phases: read+hash {:.2}s | db-lookup {:.2}s | pool {:.2}s | decode {:.2}s | \
         decoded {} reused {} duplicates {}",
        read_secs, resolve_secs, pool_secs, decode_secs, decoded, reused, duplicates
    );

    // ── 7. semantic check on the same pool ──────────────────────────────────
    let t = Instant::now();
    let semantic = pool.install(|| summarise_semantics(&out));
    if let Some(s) = &semantic {
        let pct = if s.files_checked > 0 {
            100.0 * s.files_clean as f64 / s.files_checked as f64
        } else {
            0.0
        };
        eprintln!(
            "Semantic: {}/{} clean ({:.1}%), {} defects",
            s.files_clean, s.files_checked, pct, s.total_defects
        );
    }
    let semantic_secs = t.elapsed().as_secs_f64();

    // ── 8. manifests ────────────────────────────────────────────────────────
    let records: Vec<FileRecord> = inputs
        .iter()
        .zip(outcomes.iter())
        .map(|(inp, o)| {
            let o = o.clone().unwrap_or(Outcome {
                status: "failed",
                exact: false,
                note: "no outcome".into(),
            });
            FileRecord {
                name: inp.name.clone(),
                stem: inp.stem.clone(),
                sha256: inp.sha.clone(),
                bytes: inp.data.len(),
                status: o.status.to_string(),
                exact: o.exact,
                note: o.note,
            }
        })
        .collect();
    let total_wall = wall.elapsed().as_secs_f64();
    let manifest = Manifest {
        schema: SCHEMA,
        input: input.display().to_string(),
        run_dir: out.display().to_string(),
        exe_sha256: exe_sha,
        db: db_desc,
        disasm,
        pool_fingerprint: pool_fp,
        files: records,
        jobs,
        reused,
        duplicates,
        decoded,
        wall_secs: total_wall,
    };
    let json = serde_json::to_string_pretty(&manifest)?;
    fs::write(out.join(MANIFEST_NAME), &json)
        .with_context(|| format!("writing {}", out.join(MANIFEST_NAME).display()))?;
    fs::write(base.join(LATEST_NAME), &json)
        .with_context(|| format!("writing {}", base.join(LATEST_NAME).display()))?;
    eprintln!(
        "Timing: total {:.1}s (decode path {:.1}s, semantic {:.1}s)",
        total_wall,
        elapsed.as_secs_f64(),
        semantic_secs
    );

    let (version, commit, dirty) = run_manifest::collect_build_info();
    let info = run_manifest::RunInfo {
        input: input.to_path_buf(),
        out_dir: out.clone(),
        started: started_at,
        decompiler_version: version,
        git_commit: commit,
        git_dirty: dirty,
        opmap_source: describe_opmap_source(Some(&store_path), db),
        total_inputs: (ok + fail + not_a_program) as usize,
        ok,
        failed: fail,
        not_a_program,
        elapsed_secs: elapsed.as_secs_f64(),
        semantic,
    };
    let md = run_manifest::write_manifest(&info)?;
    eprintln!("Manifest: {}", md.display());
    eprintln!("Batch manifest: {}", out.join(MANIFEST_NAME).display());
    Ok(())
}
