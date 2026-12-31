// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Crasher regression: crafted adversarial inputs must never panic, abort or
//! run away on a 2 MiB stack. Each fixture is a whole bytecode container, and
//! each test asserts WHY the decode ended (the specific error, or a bounded
//! result), so that a fixture the parser rejects early cannot pass vacuously.

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use luau_core::limits::{DecodeLimits, LimitError};
use luau_core::{DecompileOptions, TypesEnv};

/// Long enough for a debug build on a loaded machine; an exponential
/// regression runs for years.
const TIMEOUT: Duration = Duration::from_secs(120);

/// Run one fixture on a 2 MiB stack (the WASM / PyO3 guest stack size) and
/// require that it RETURNS in time.
fn on_2mb_stack<T: Send + 'static>(name: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    on_stack(name, 2 * 1024 * 1024, f)
}

fn on_stack<T: Send + 'static>(
    name: &str,
    stack_bytes: usize,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = mpsc::channel();
    let handle = thread::Builder::new()
        .stack_size(stack_bytes)
        .spawn(move || {
            let _ = tx.send(f());
        })
        .unwrap_or_else(|e| panic!("{name}: spawn failed: {e}"));
    match rx.recv_timeout(TIMEOUT) {
        Ok(out) => out,
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("{name}: still running after {TIMEOUT:?}"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = handle.join();
            panic!("{name}: panicked")
        }
    }
}

fn limit_error(err: &anyhow::Error) -> &LimitError {
    err.chain()
        .find_map(|e| e.downcast_ref::<LimitError>())
        .unwrap_or_else(|| panic!("not a limit error: {err:#}"))
}

// ── Luau containers ──

// Opcodes below 58 have the same number upstream and internally, so these
// chunks take the canonical decode path (no shuffle detection).
const LOADN: u32 = 4;
const LOADK: u32 = 5;
const GETGLOBAL: u32 = 7;
const SETGLOBAL: u32 = 8;
const NEWCLOSURE: u32 = 19;
const RETURN: u32 = 22;
const MINUS: u32 = 51;
const LENGTH: u32 = 52;

fn abc(op: u32, a: u32, b: u32, c: u32) -> u32 {
    op | a << 8 | b << 16 | c << 24
}

fn ad(op: u32, a: u32, d: u32) -> u32 {
    op | a << 8 | (d & 0xFFFF) << 16
}

/// `return` with no values.
fn ret() -> u32 {
    abc(RETURN, 0, 1, 0)
}

fn varint(out: &mut Vec<u8>, mut v: usize) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

#[derive(Default)]
struct P {
    code: Vec<u32>,
    /// 1-based string-table indices, each one a string constant.
    constants: Vec<usize>,
    children: Vec<usize>,
    /// 1-based string-table index, 0 for none.
    debug_name: usize,
}

/// A v5 container: the first version with the userdata remap list.
fn chunk(strings: &[&[u8]], protos: &[P], main: usize) -> Vec<u8> {
    let mut v = vec![5, 1];
    varint(&mut v, strings.len());
    for s in strings {
        varint(&mut v, s.len());
        v.extend_from_slice(s);
    }
    v.push(0); // userdata remap terminator
    varint(&mut v, protos.len());
    for p in protos {
        // maxstack, params, upvalues, vararg, flags, type info size
        v.extend_from_slice(&[64, 0, 0, 0, 0, 0]);
        varint(&mut v, p.code.len());
        for w in &p.code {
            v.extend_from_slice(&w.to_le_bytes());
        }
        varint(&mut v, p.constants.len());
        for &s in &p.constants {
            v.push(3);
            varint(&mut v, s);
        }
        varint(&mut v, p.children.len());
        for &c in &p.children {
            varint(&mut v, c);
        }
        v.push(0); // line defined
        varint(&mut v, p.debug_name);
        v.extend_from_slice(&[0, 0]); // no line info, no debug info
    }
    varint(&mut v, main);
    v
}

fn one_proto(code: Vec<u32>) -> Vec<u8> {
    chunk(
        &[],
        &[P {
            code,
            ..P::default()
        }],
        0,
    )
}

/// One proto holding `K0 = strings[0]`, loaded by every instruction.
fn repeated_constant(string: &[u8], loads: usize) -> Vec<u8> {
    let mut code = vec![ad(LOADK, 0, 0); loads];
    code.push(ret());
    chunk(
        &[string],
        &[P {
            code,
            constants: vec![1],
            debug_name: 1,
            ..P::default()
        }],
        0,
    )
}

fn decompile(data: Vec<u8>, name: &str) -> anyhow::Result<String> {
    on_2mb_stack(name, move || luau_core::decompile(&data))
}

#[test]
fn overlong_leb128_terminates() {
    // The string-table count is seven bytes long.
    let mut data = vec![5u8, 1];
    data.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]);
    let err = decompile(data, "overlong_leb128").expect_err("overlong varint");
    assert!(format!("{err:#}").contains("varint too large"), "{err:#}");
}

#[test]
fn huge_declared_counts_terminate() {
    // Proto count claims 0xFFFFFFFF with no bytes behind it.
    let mut data = vec![5u8, 1, 0, 0];
    data.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
    let err = decompile(data, "huge_counts").expect_err("lying count");
    assert!(
        matches!(limit_error(&err), LimitError::TooManyProtos { .. }),
        "{err:#}"
    );
}

#[test]
fn bogus_linegaplog2_is_an_error_not_a_panic() {
    let mut data = one_proto(vec![ret()]);
    // Tail of the fixture: [line-info flag][debug-info flag][main index].
    let flag = data.len() - 3;
    data.splice(flag..=flag, [1u8, 0xFF]);
    let err = decompile(data, "bogus_linegaplog2").expect_err("bad gap");
    assert!(format!("{err:#}").contains("linegaplog2"), "{err:#}");
}

#[test]
fn non_utf8_debug_strings_degrade_instead_of_failing() {
    let data = chunk(
        &[&[0xFF, 0xFE, 0xFD], &[0xC3, 0xA9]],
        &[P {
            code: vec![ret()],
            debug_name: 1,
            ..P::default()
        }],
        0,
    );
    let parsed = luau_core::parser::parse(&data).expect("lossy strings parse");
    assert_eq!(parsed.strings.len(), 2);
    assert_eq!(parsed.protos[0].debug_name.as_deref(), Some("\u{fffd}\u{fffd}\u{fffd}"));
    decompile(data, "non_utf8").expect("decompiles");
}

#[test]
fn truncated_instruction_word_terminates() {
    let mut data = one_proto(vec![ret()]);
    // version, types, strings, userdata, count, six header bytes, size_code,
    // then two of the four instruction bytes.
    data.truncate(5 + 6 + 1 + 2);
    let err = decompile(data, "truncated_word").expect_err("cut word");
    assert!(format!("{err:#}").contains("unexpected end"), "{err:#}");
}

#[test]
fn deeply_nested_protos_terminate() {
    // main -> 1 -> 2 -> ... -> 300, each storing a closure of the next in a
    // global, so the lifter really descends and nothing is dead code. The
    // proto count and the child indices above 127 need two bytes each.
    const DEPTH: usize = 300;
    // Release frames (what the WASM and PyO3 hosts run) fit 2 MiB. Unoptimized
    // lifter frames are far larger and overflow it well before its depth cap.
    const STACK: usize = if cfg!(debug_assertions) {
        64 * 1024 * 1024
    } else {
        2 * 1024 * 1024
    };
    let protos: Vec<P> = (0..=DEPTH)
        .map(|i| {
            if i < DEPTH {
                P {
                    code: vec![ad(NEWCLOSURE, 0, 0), abc(SETGLOBAL, 0, 0, 0), 0, ret()],
                    constants: vec![1],
                    children: vec![i + 1],
                    ..P::default()
                }
            } else {
                P {
                    code: vec![ret()],
                    ..P::default()
                }
            }
        })
        .collect();
    let data = chunk(&[b"g"], &protos, 0);
    let parsed = luau_core::parser::parse(&data).expect("parses");
    assert_eq!(parsed.protos.len(), DEPTH + 1);
    assert_eq!(parsed.protos[DEPTH - 1].child_protos, vec![DEPTH as u32]);

    let text = on_stack("deep_protos", STACK, move || luau_core::decompile(&data))
        .expect("decompiles");
    // The lifter stops descending at its own cap and says what it left out.
    let functions = text.matches("function").count();
    assert!((20..=130).contains(&functions), "{functions}:\n{text}");
    assert!(text.contains("dropped functions"), "{text}");
    assert!(text.len() < 4 * 1024 * 1024, "{} bytes", text.len());
}

#[test]
fn cyclic_proto_refs_terminate() {
    // Proto 0 and proto 1 create closures of each other.
    let protos: Vec<P> = (0..2)
        .map(|i| P {
            code: vec![ad(NEWCLOSURE, 0, 0), ret()],
            children: vec![1 - i],
            ..P::default()
        })
        .collect();
    let data = chunk(&[], &protos, 0);
    assert_eq!(luau_core::parser::parse(&data).expect("parses").protos.len(), 2);
    let out = on_2mb_stack("cyclic_protos", move || {
        luau_core::decompile(&data).map_err(|e| format!("{e:#}"))
    });
    let text = out.unwrap_or_else(|e| e);
    assert!(text.len() < 4 * 1024 * 1024, "{} bytes", text.len());
}

#[test]
fn output_bomb_hits_the_cap_cleanly() {
    // `g = "aaaa..."`, far longer than the cap.
    let data = chunk(
        &[&[b'a'; 200], b"g"],
        &[P {
            code: vec![ad(LOADK, 0, 0), abc(SETGLOBAL, 0, 0, 0), 1, ret()],
            constants: vec![1, 2],
            ..P::default()
        }],
        0,
    );
    let open = decompile(data.clone(), "output_open").expect("fits the default cap");
    assert!(open.len() > 200, "{open}");
    let opts = DecompileOptions {
        limits: DecodeLimits {
            max_output_bytes: 64,
            ..DecodeLimits::default()
        },
        ..DecompileOptions::default()
    };
    let err = on_2mb_stack("output_bomb", move || {
        luau_core::decompile_with_options(&data, &opts)
    })
    .expect_err("over the cap");
    assert!(
        matches!(limit_error(&err), LimitError::OutputTooLarge { .. }),
        "{err:#}"
    );
}

/// `UnOp::Negate` used to be typed by cloning its operand twice, so 40 nested
/// negations needed 2^40 nodes.
#[test]
fn negate_tower_with_types_is_linear() {
    const LEVELS: usize = 41;
    // `local g = #g`, then R0 = -R0 over and over: the lifter folds that into
    // one assignment to the local, which the type pass has to walk.
    let store = [abc(SETGLOBAL, 0, 0, 0), 0];
    let mut code = vec![abc(GETGLOBAL, 0, 0, 0), 0, abc(LENGTH, 0, 0, 0)];
    code.extend([store, store].concat());
    code.extend(std::iter::repeat(abc(MINUS, 0, 0, 0)).take(LEVELS));
    code.extend([store, store].concat());
    code.push(ret());
    let data = chunk(
        &[b"g"],
        &[P {
            code,
            constants: vec![1],
            ..P::default()
        }],
        0,
    );
    let opts = DecompileOptions {
        types: true,
        types_env: TypesEnv::Generic,
        limits: DecodeLimits::adversarial(),
        ..DecompileOptions::default()
    };
    let out = on_2mb_stack("negate_tower", move || {
        luau_core::decompile_with_options(&data, &opts)
    })
    .expect("decompiles");
    // The annotation proves the type pass ran and solved every definition.
    assert!(out.contains("local g: number"), "{out}");
    assert!(out.contains(&"-(".repeat(LEVELS - 2)), "no tower:\n{out}");
}

#[test]
fn luau_string_clone_bomb_is_refused() {
    // 400 references to one 64 KiB string: 25 MiB of copies from 67 KiB.
    let long = vec![b'a'; 64 * 1024];
    let data = chunk(
        &[&long],
        &[P {
            code: vec![ret()],
            constants: vec![1; 400],
            ..P::default()
        }],
        0,
    );
    let err = decompile(data, "string_clone_bomb").expect_err("bomb");
    assert!(
        matches!(limit_error(&err), LimitError::OutputTooLarge { .. }),
        "{err:#}"
    );
}

// ── Disassembly and CFG export ──

#[test]
fn disasm_constant_repetition_stays_small() {
    // 2,000 lines naming one 64 KiB constant would be 128 MiB uncut.
    const LOADS: usize = 2_000;
    let data = repeated_constant(&vec![b'A'; 64 * 1024], LOADS);

    let listing = {
        let data = data.clone();
        on_2mb_stack("disasm_bomb", move || luau_core::disassemble(&data, true))
    }
    .expect("lists");
    assert!(listing.len() < LOADS * 512 + 4096, "{} bytes", listing.len());
    assert!(listing.lines().all(|l| l.len() < 512));
    assert_eq!(listing.matches("LOADK").count(), LOADS);

    let tight = DecompileOptions {
        limits: DecodeLimits {
            max_output_bytes: 4096,
            ..DecodeLimits::default()
        },
        ..DecompileOptions::default()
    };
    let cut = {
        let data = data.clone();
        on_2mb_stack("disasm_cap", move || {
            luau_core::disassemble_with_options(&data, true, &tight)
        })
    }
    .expect("a cut listing is still Ok");
    assert!(cut.len() <= 4096, "{} bytes", cut.len());
    assert!(cut.contains("[TRUNCATED]"), "{cut}");

    let (json, refused) = on_2mb_stack("cfg_bomb", move || {
        let json = luau_core::cfg_json(&data, 0, 0);
        let small = DecodeLimits {
            max_output_bytes: 4096,
            ..DecodeLimits::default()
        };
        let refused = luau_core::limits::with_limits(small, || luau_core::cfg_json(&data, 0, 0));
        (json, refused)
    });
    let json = json.expect("exports");
    assert!(json.len() < 1_001 * 512 + 4096, "{} bytes", json.len());
    assert!(json.contains("omitted"), "per-block cap did not apply");
    let err = refused.expect_err("over the output cap");
    assert!(
        matches!(limit_error(&err), LimitError::OutputTooLarge { .. }),
        "{err:#}"
    );
}

/// Every backslash the DOT export writes must be its own `\l` or `\"`, and
/// every quoted string must close on its line.
fn assert_dot_strings_close(dot: &str) {
    for line in dot.lines() {
        let mut chars = line.chars();
        let mut inside = false;
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    let next = chars.next();
                    assert!(inside && matches!(next, Some('l' | '"')), "stray \\ in: {line}");
                }
                '"' => inside = !inside,
                _ => {}
            }
        }
        assert!(!inside, "unterminated string: {line}");
    }
}

#[test]
fn cfg_dot_trailing_backslash_cannot_eat_the_quote() {
    let data = repeated_constant(b"name\\", 1);
    let dot = on_2mb_stack("cfg_dot", move || luau_core::cfg_dot(&data, 0, 0)).expect("exports");
    assert!(dot.contains("label=\"proto 0: name&#92;\";"), "{dot}");
    assert_dot_strings_close(&dot);
}

#[test]
fn cfg_mermaid_init_directive_is_inert() {
    let data = repeated_constant(b"%%{init: {'securityLevel':'loose'}}%%", 1);
    let graph = on_2mb_stack("cfg_mermaid", move || luau_core::cfg_mermaid(&data, 0, 0))
        .expect("exports");
    assert!(graph.contains("securityLevel"), "payload missing:\n{graph}");
    assert!(!graph.contains("%%{"), "{graph}");
}

// ── Sinks and stubs ──

#[test]
fn bounded_writer_takes_non_utf8_bytes() {
    use std::io::Write as _;
    let mut sink = luau_core::limits::BoundedWriter::new(6);
    // Lone continuation bytes and a cut multi-byte sequence.
    sink.write_all(&[0xFF, 0x80, 0xC3]).expect("fits");
    sink.write_all(&[0x28, 0xF0, 0x9F]).expect("fills");
    assert_eq!(sink.written(), 6);
    let err = sink.write(&[0x80]).expect_err("full");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(sink.written(), 6);
}

#[test]
fn tier3_stub_name_cannot_break_out_of_the_comment() {
    let hostile = "f]===]\nos.execute()\r--[===[ ]====] ]]";
    let stub = luau_core::limits::tier3_stub(Some(hostile), &[0, 1], 2);
    assert!(stub.starts_with("--[===[ "), "{stub}");
    assert!(stub.ends_with("]===]\n"), "{stub}");
    assert_eq!(stub.matches("]===]").count(), 1, "{stub}");
    // The name stays on the comment's first line.
    let first = stub.lines().next().unwrap_or_default();
    assert!(first.contains("os.execute()"), "{stub}");
    assert!(!first.contains(']'), "{stub}");
}

// ── Lua 5.1 containers ──

// lopcodes.h numbers.
const OP51_MOVE: u32 = 0;
const OP51_LOADNIL: u32 = 3;
const OP51_GETUPVAL: u32 = 4;
const OP51_SETUPVAL: u32 = 8;
const OP51_RETURN: u32 = 30;
const OP51_CLOSURE: u32 = 36;

fn word51(op: u32, a: u32, b: u32) -> u32 {
    op | a << 6 | b << 23
}

struct F {
    nups: u8,
    code: Vec<u32>,
    child: Option<Box<F>>,
}

fn chunk51(main: &F) -> Vec<u8> {
    fn int(o: &mut Vec<u8>, v: usize) {
        o.extend_from_slice(&(v as i32).to_le_bytes());
    }
    fn put(o: &mut Vec<u8>, f: &F) {
        o.extend_from_slice(&0u64.to_le_bytes()); // no source name
        int(o, 0);
        int(o, 0);
        o.extend_from_slice(&[f.nups, 0, 0, 250]);
        int(o, f.code.len());
        for w in &f.code {
            o.extend_from_slice(&w.to_le_bytes());
        }
        int(o, 0); // constants
        int(o, usize::from(f.child.is_some()));
        if let Some(c) = &f.child {
            put(o, c);
        }
        for _ in 0..3 {
            int(o, 0); // line info, locals, upvalue names
        }
    }
    let mut out = b"\x1bLuaQ\x00\x01\x04\x08\x04\x08\x00".to_vec();
    put(&mut out, main);
    out
}

#[test]
fn lua51_loadnil_amplification_is_refused() {
    // Each 4-byte LOADNIL expands to 256 instructions: 512,000 from 8 KiB.
    let mut code = vec![word51(OP51_LOADNIL, 0, 255); 2_000];
    code.push(word51(OP51_RETURN, 0, 1));
    let data = chunk51(&F {
        nups: 0,
        code,
        child: None,
    });
    let opts = DecompileOptions {
        limits: DecodeLimits::adversarial(),
        ..DecompileOptions::default()
    };
    let err = on_2mb_stack("loadnil_bomb", move || {
        luau_core::decompile_with_options(&data, &opts)
    })
    .expect_err("bomb");
    assert!(
        matches!(limit_error(&err), LimitError::TooManyInstructions { .. }),
        "{err:#}"
    );
}

#[test]
fn lua51_shared_closure_chain_is_linear() {
    // Every level creates its child twice and passes its upvalue down, so an
    // unmemoized "does this closure assign it" walk visits 2^60 functions.
    const LEVELS: usize = 60;
    let closure = word51(OP51_CLOSURE, 1, 0);
    let capture = word51(OP51_GETUPVAL, 0, 0);
    let ret51 = word51(OP51_RETURN, 0, 1);
    let mut f = F {
        nups: 1,
        code: vec![word51(OP51_SETUPVAL, 0, 0), ret51],
        child: None,
    };
    for _ in 0..LEVELS {
        f = F {
            nups: 1,
            code: vec![closure, capture, closure, capture, ret51],
            child: Some(Box::new(f)),
        };
    }
    let main = F {
        nups: 0,
        code: vec![closure, word51(OP51_MOVE, 0, 0), ret51],
        child: Some(Box::new(f)),
    };
    let data = chunk51(&main);
    let parsed = on_2mb_stack("upval_chain", move || luau_core::parser::parse(&data))
        .expect("transcodes");
    assert_eq!(parsed.protos.len(), LEVELS + 2);
    // The write 61 levels down makes main capture R0 by reference: Luau
    // CAPTURE (70), kind REF (1), register 0.
    let main = &parsed.protos[parsed.main_proto as usize];
    assert!(main.code.contains(&abc(70, 1, 0, 0)), "{:?}", main.code);
}
