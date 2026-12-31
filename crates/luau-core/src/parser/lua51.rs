// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! PUC-Rio Lua 5.1 bytecode (`\x1bLuaQ`) reader and transcoder.
//!
//! A Lua 5.1 chunk starts `1b 4c 75 61 51`: the ESC byte, `Lua`, then the
//! version byte 0x51. The Luau reader takes byte 0 as its version, so these
//! files used to fail as "unsupported bytecode version 27": 27 is just 0x1b.
//! They are not Luau at all.
//!
//! This module reads the 5.1 container and TRANSCODES each function into the
//! same [`Chunk`]/[`Proto`] model the Luau reader produces, written in
//! *canonical* (upstream `luau-compile`) opcode numbering. Callers route such a
//! chunk down the existing canonical-Luau path (no shuffle detection, real
//! NOT/MINUS/LENGTH semantics), so the lifter and emitter are reused unchanged.
//!
//! The translation follows the Lua 5.1 VM (`lvm.c`), not luac's habits, because
//! the corpus that needed this was produced by a tool that randomises fields the
//! VM ignores and plants unreachable junk:
//!
//! * Only reachable instructions are transcoded (walked from pc 0 with the VM's
//!   own successor rules); unreachable junk is dropped.
//! * EQ/LT/LE/TEST/TESTSET/TFORLOOP never execute the following word: the VM
//!   reads only its sBx (`dojump(L, pc, GETARG_sBx(*pc)); pc++`). They become
//!   one Luau conditional jump, which is exact. The next word is transcoded as
//!   an instruction only if some other jump reaches it.
//! * Any instruction whose fall-through is not the next transcoded instruction
//!   gets an explicit JUMP, so control flow never depends on layout.
//! * TAILCALL becomes `CALL A B 0; RETURN A 0` (5.1's following RETURN is not
//!   always `RETURN A 0` in this corpus).
//! * Paired numeric/generic for loops become FORNPREP/FORNLOOP and
//!   FORGPREP/FORGLOOP; any loop instruction that is not cleanly paired is
//!   emulated instruction by instruction (exact, just less structured).
//! * RK constant operands use Luau K-forms where they exist (GETTABLEKS,
//!   GETTABLEN, SETTABLEKS, SETTABLEN, ADDK.., JUMPXEQK*) and otherwise are
//!   loaded into scratch registers just above the proto's frame.

use anyhow::{bail, Context, Result};

use super::opcodes::LuauOpcode;
use super::opmap::OpcodeMap;
use super::types::*;

/// The four signature bytes every PUC-Rio Lua chunk starts with.
pub const LUA_SIGNATURE: &[u8; 4] = b"\x1bLua";
/// Lua 5.1's version byte.
pub const LUA51_VERSION: u8 = 0x51;
/// `Chunk.version` given to a transcoded chunk: the canonical Luau container
/// version whose opcode layout the transcoder writes.
pub const TRANSCODED_VERSION: u8 = 6;

/// Does `data` start with the PUC-Rio Lua signature (any Lua version)?
pub fn is_lua_signature(data: &[u8]) -> bool {
    data.len() >= 4 && &data[..4] == LUA_SIGNATURE
}

/// Does `data` look like a Lua 5.1 chunk (`\x1bLuaQ`)?
pub fn is_lua51(data: &[u8]) -> bool {
    is_lua_signature(data) && data.get(4) == Some(&LUA51_VERSION)
}

/// Translate an internal (Roblox-layout) opcode to its canonical Luau number.
const fn canon(op: LuauOpcode) -> u32 {
    let internal = op as u8;
    let mut c = 0u16;
    while c < 256 {
        if OpcodeMap::canonical_luau_to_internal(c as u8) == internal {
            return c as u32;
        }
        c += 1;
    }
    panic!("internal opcode has no canonical Luau number");
}

const OP_LOADNIL: u32 = canon(LuauOpcode::LoadNil);
const OP_LOADB: u32 = canon(LuauOpcode::LoadB);
const OP_LOADN: u32 = canon(LuauOpcode::LoadN);
const OP_LOADK: u32 = canon(LuauOpcode::LoadK);
const OP_LOADKX: u32 = canon(LuauOpcode::LoadKX);
const OP_MOVE: u32 = canon(LuauOpcode::Move);
const OP_GETGLOBAL: u32 = canon(LuauOpcode::GetGlobal);
const OP_SETGLOBAL: u32 = canon(LuauOpcode::SetGlobal);
const OP_GETUPVAL: u32 = canon(LuauOpcode::GetUpval);
const OP_SETUPVAL: u32 = canon(LuauOpcode::SetUpval);
const OP_CLOSEUPVALS: u32 = canon(LuauOpcode::CloseUpvals);
const OP_GETTABLE: u32 = canon(LuauOpcode::GetTable);
const OP_SETTABLE: u32 = canon(LuauOpcode::SetTable);
const OP_GETTABLEKS: u32 = canon(LuauOpcode::GetTableKS);
const OP_SETTABLEKS: u32 = canon(LuauOpcode::SetTableKS);
const OP_GETTABLEN: u32 = canon(LuauOpcode::GetTableN);
const OP_SETTABLEN: u32 = canon(LuauOpcode::SetTableN);
const OP_NEWCLOSURE: u32 = canon(LuauOpcode::NewClosure);
const OP_NAMECALL: u32 = canon(LuauOpcode::NameCall);
const OP_CALL: u32 = canon(LuauOpcode::Call);
const OP_RETURN: u32 = canon(LuauOpcode::Return);
const OP_JUMP: u32 = canon(LuauOpcode::Jump);
const OP_JUMPBACK: u32 = canon(LuauOpcode::JumpBack);
const OP_JUMPX: u32 = canon(LuauOpcode::JumpX);
const OP_JUMPIF: u32 = canon(LuauOpcode::JumpIf);
const OP_JUMPIFNOT: u32 = canon(LuauOpcode::JumpIfNot);
const OP_JUMPIFEQ: u32 = canon(LuauOpcode::JumpIfEq);
const OP_JUMPIFLE: u32 = canon(LuauOpcode::JumpIfLE);
const OP_JUMPIFLT: u32 = canon(LuauOpcode::JumpIfLT);
const OP_JUMPIFNOTEQ: u32 = canon(LuauOpcode::JumpIfNotEq);
const OP_JUMPIFNOTLE: u32 = canon(LuauOpcode::JumpIfNotLE);
const OP_JUMPIFNOTLT: u32 = canon(LuauOpcode::JumpIfNotLT);
const OP_JUMPXEQKNIL: u32 = canon(LuauOpcode::JumpXEqKNil);
const OP_JUMPXEQKB: u32 = canon(LuauOpcode::JumpXEqKB);
const OP_JUMPXEQKN: u32 = canon(LuauOpcode::JumpXEqKN);
const OP_JUMPXEQKS: u32 = canon(LuauOpcode::JumpXEqKS);
const OP_ADD: u32 = canon(LuauOpcode::Add);
const OP_ADDK: u32 = canon(LuauOpcode::AddK);
const OP_CONCAT: u32 = canon(LuauOpcode::Concat);
const OP_NOT: u32 = canon(LuauOpcode::Not);
const OP_MINUS: u32 = canon(LuauOpcode::Minus);
const OP_LENGTH: u32 = canon(LuauOpcode::Length);
const OP_NEWTABLE: u32 = canon(LuauOpcode::NewTable);
const OP_SETLIST: u32 = canon(LuauOpcode::SetList);
const OP_FORNPREP: u32 = canon(LuauOpcode::ForNPrep);
const OP_FORNLOOP: u32 = canon(LuauOpcode::ForNLoop);
const OP_FORGPREP: u32 = canon(LuauOpcode::ForGPrep);
const OP_FORGLOOP: u32 = canon(LuauOpcode::ForGLoop);
const OP_GETVARARGS: u32 = canon(LuauOpcode::GetVarargs);
const OP_PREPVARARGS: u32 = canon(LuauOpcode::PrepVarargs);
const OP_CAPTURE: u32 = canon(LuauOpcode::Capture);

/// Luau CAPTURE kinds.
const CAPTURE_VAL: u32 = 0;
const CAPTURE_REF: u32 = 1;
const CAPTURE_UPVAL: u32 = 2;

/// Lua 5.1 opcodes (lopcodes.h order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Op51 {
    Move = 0,
    LoadK,
    LoadBool,
    LoadNil,
    GetUpval,
    GetGlobal,
    GetTable,
    SetGlobal,
    SetUpval,
    SetTable,
    NewTable,
    SelfOp,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    Unm,
    Not,
    Len,
    Concat,
    Jmp,
    Eq,
    Lt,
    Le,
    Test,
    TestSet,
    Call,
    TailCall,
    Return,
    ForLoop,
    ForPrep,
    TForLoop,
    SetList,
    Close,
    Closure,
    Vararg,
}

impl Op51 {
    pub fn from_u8(v: u8) -> Option<Op51> {
        if v <= Op51::Vararg as u8 {
            // SAFETY-free: match on the contiguous discriminant range.
            Some(OPS51[v as usize])
        } else {
            None
        }
    }
}

const OPS51: [Op51; 38] = [
    Op51::Move,
    Op51::LoadK,
    Op51::LoadBool,
    Op51::LoadNil,
    Op51::GetUpval,
    Op51::GetGlobal,
    Op51::GetTable,
    Op51::SetGlobal,
    Op51::SetUpval,
    Op51::SetTable,
    Op51::NewTable,
    Op51::SelfOp,
    Op51::Add,
    Op51::Sub,
    Op51::Mul,
    Op51::Div,
    Op51::Mod,
    Op51::Pow,
    Op51::Unm,
    Op51::Not,
    Op51::Len,
    Op51::Concat,
    Op51::Jmp,
    Op51::Eq,
    Op51::Lt,
    Op51::Le,
    Op51::Test,
    Op51::TestSet,
    Op51::Call,
    Op51::TailCall,
    Op51::Return,
    Op51::ForLoop,
    Op51::ForPrep,
    Op51::TForLoop,
    Op51::SetList,
    Op51::Close,
    Op51::Closure,
    Op51::Vararg,
];

// ── Lua 5.1 instruction fields (lopcodes.h) ──
const MAXARG_SBX: i32 = (1 << 17) - 1; // 131071
const BITRK: u32 = 1 << 8;
/// LFIELDS_PER_FLUSH
const FIELDS_PER_FLUSH: u32 = 50;

#[inline]
fn op_of(w: u32) -> u8 {
    (w & 0x3F) as u8
}
#[inline]
fn a_of(w: u32) -> u32 {
    (w >> 6) & 0xFF
}
#[inline]
fn c_of(w: u32) -> u32 {
    (w >> 14) & 0x1FF
}
#[inline]
fn b_of(w: u32) -> u32 {
    (w >> 23) & 0x1FF
}
#[inline]
fn bx_of(w: u32) -> u32 {
    w >> 14
}
#[inline]
fn sbx_of(w: u32) -> i32 {
    bx_of(w) as i32 - MAXARG_SBX
}

/// `luaO_fb2int`: Lua 5.1's "floating point byte" table-size encoding.
pub fn fb2int(x: u32) -> u32 {
    let e = (x >> 3) & 31;
    if e == 0 {
        x
    } else {
        ((x & 7) + 8).checked_shl(e - 1).unwrap_or(u32::MAX)
    }
}

/// A parsed (not yet transcoded) Lua 5.1 function.
#[derive(Debug, Clone)]
pub struct Proto51 {
    pub source: Option<String>,
    pub line_defined: i64,
    pub last_line_defined: i64,
    pub nups: u8,
    pub num_params: u8,
    pub is_vararg: u8,
    pub max_stack: u8,
    pub code: Vec<u32>,
    pub constants: Vec<Constant>,
    pub protos: Vec<Proto51>,
    pub line_info: Vec<i64>,
    pub locvars: Vec<(String, i64, i64)>,
    pub upvalue_names: Vec<String>,
}

/// Header facts that change how the rest of the chunk is read.
#[derive(Debug, Clone, Copy)]
struct Header {
    little_endian: bool,
    int_size: usize,
    size_t_size: usize,
    number_size: usize,
    integral: bool,
}

/// Nesting limit for child functions. luac's own limit (LUAI_MAXCCALLS) is
/// 200; a hostile file could otherwise recurse until the stack overflows.
const MAX_DEPTH: usize = 200;

struct Reader<'a> {
    data: &'a [u8],
    off: usize,
    h: Header,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8]> {
        match self.off.checked_add(n) {
            Some(end) if end <= self.data.len() => {
                let s = &self.data[self.off..end];
                self.off = end;
                Ok(s)
            }
            _ => Err(anyhow::Error::new(super::partial::Truncated(format!(
                "unexpected end of Lua 5.1 bytecode reading {} at offset {}",
                what, self.off
            )))),
        }
    }

    fn uint(&mut self, n: usize, what: &str) -> Result<u64> {
        let b = self.take(n, what)?;
        let mut v: u64 = 0;
        if self.h.little_endian {
            for (i, &x) in b.iter().enumerate() {
                v |= (x as u64) << (8 * i);
            }
        } else {
            for &x in b {
                v = (v << 8) | x as u64;
            }
        }
        Ok(v)
    }

    fn u8(&mut self, what: &str) -> Result<u8> {
        Ok(self.take(1, what)?[0])
    }

    /// A C `int` (sign-extended from its declared size).
    fn int(&mut self, what: &str) -> Result<i64> {
        let n = self.h.int_size;
        let v = self.uint(n, what)?;
        let shift = 64 - 8 * n as u32;
        Ok(((v << shift) as i64) >> shift)
    }

    /// A non-negative element count; bounded by what the input could hold.
    fn count(&mut self, what: &str, min_bytes: usize) -> Result<usize> {
        let v = self.int(what)?;
        if v < 0 {
            bail!("negative {} count {} at offset {}", what, v, self.off);
        }
        let v = v as u64;
        let room = (self.data.len() - self.off) as u64 / min_bytes.max(1) as u64;
        if v > room {
            bail!(
                "{} count {} exceeds the {} bytes left at offset {}",
                what,
                v,
                self.data.len() - self.off,
                self.off
            );
        }
        Ok(v as usize)
    }

    fn string(&mut self, what: &str) -> Result<Option<String>> {
        let n = self.uint(self.h.size_t_size, what)?;
        if n == 0 {
            return Ok(None);
        }
        let n = usize::try_from(n).ok().filter(|&n| n <= self.data.len() - self.off);
        let Some(n) = n else {
            bail!("{} length runs past the end at offset {}", what, self.off);
        };
        let bytes = self.take(n, what)?;
        // Stored with its terminating NUL; same lossy policy as the Luau reader.
        let body = &bytes[..n - 1];
        Ok(Some(String::from_utf8_lossy(body).into_owned()))
    }

    fn number(&mut self) -> Result<f64> {
        let n = self.h.number_size;
        let raw = self.uint(n, "number constant")?;
        Ok(match (self.h.integral, n) {
            (false, 8) => f64::from_bits(raw),
            (false, 4) => f32::from_bits(raw as u32) as f64,
            (true, _) => {
                let shift = 64 - 8 * n as u32;
                (((raw << shift) as i64) >> shift) as f64
            }
            _ => bail!("unsupported lua_Number size {}", n),
        })
    }

    fn header(data: &'a [u8]) -> Result<Self> {
        if !is_lua_signature(data) {
            bail!("not a Lua chunk (missing \\x1bLua signature)");
        }
        if data.len() < 12 {
            bail!("Lua 5.1 header truncated ({} bytes)", data.len());
        }
        let version = data[4];
        if version != LUA51_VERSION {
            bail!(
                "PUC-Rio Lua bytecode version 0x{:02x} is not supported (only Lua 5.1, 0x51)",
                version
            );
        }
        let format = data[5];
        if format != 0 {
            bail!("Lua 5.1 chunk has non-official format byte {}", format);
        }
        let little_endian = match data[6] {
            1 => true,
            0 => false,
            e => bail!("Lua 5.1 header: bad endianness flag {}", e),
        };
        let int_size = data[7] as usize;
        let size_t_size = data[8] as usize;
        let insn_size = data[9] as usize;
        let number_size = data[10] as usize;
        let integral = data[11] != 0;
        if !matches!(int_size, 2 | 4 | 8) || !matches!(size_t_size, 4 | 8) {
            bail!(
                "Lua 5.1 header: unsupported int/size_t sizes {}/{}",
                int_size,
                size_t_size
            );
        }
        if insn_size != 4 {
            bail!("Lua 5.1 header: unsupported instruction size {}", insn_size);
        }
        if !matches!(number_size, 4 | 8) {
            bail!("Lua 5.1 header: unsupported lua_Number size {}", number_size);
        }
        Ok(Reader {
            data,
            off: 12,
            h: Header {
                little_endian,
                int_size,
                size_t_size,
                number_size,
                integral,
            },
        })
    }

    fn function(&mut self, depth: usize) -> Result<Proto51> {
        if depth > MAX_DEPTH {
            bail!("Lua 5.1 functions nested deeper than {}", MAX_DEPTH);
        }
        let source = self.string("source name")?;
        let line_defined = self.int("linedefined")?;
        let last_line_defined = self.int("lastlinedefined")?;
        let nups = self.u8("nups")?;
        let num_params = self.u8("numparams")?;
        let is_vararg = self.u8("is_vararg")?;
        let max_stack = self.u8("maxstacksize")?;

        let ncode = self.count("instruction", 4)?;
        let mut code = Vec::with_capacity(ncode);
        for _ in 0..ncode {
            code.push(self.uint(4, "instruction")? as u32);
        }

        let nk = self.count("constant", 1)?;
        let mut constants = Vec::with_capacity(nk);
        for i in 0..nk {
            let t = self.u8("constant type")?;
            let k = match t {
                0 => Constant::Nil,
                1 => Constant::Boolean(self.u8("boolean constant")? != 0),
                3 => Constant::Number(self.number()?),
                4 => Constant::String(self.string("string constant")?.unwrap_or_default()),
                other => bail!("constant {}: unknown Lua 5.1 constant type {}", i, other),
            };
            constants.push(k);
        }

        let np = self.count("child function", 1)?;
        let mut protos = Vec::with_capacity(np);
        for i in 0..np {
            protos.push(
                self.function(depth + 1)
                    .with_context(|| format!("reading child function {}", i))?,
            );
        }

        let nline = self.count("line info", self.h.int_size)?;
        let mut line_info = Vec::with_capacity(nline);
        for _ in 0..nline {
            line_info.push(self.int("line info")?);
        }
        let nloc = self.count("local variable", 1)?;
        let mut locvars = Vec::with_capacity(nloc);
        for _ in 0..nloc {
            let name = self.string("local name")?.unwrap_or_default();
            let s = self.int("local startpc")?;
            let e = self.int("local endpc")?;
            locvars.push((name, s, e));
        }
        let nupn = self.count("upvalue name", 1)?;
        let mut upvalue_names = Vec::with_capacity(nupn);
        for _ in 0..nupn {
            upvalue_names.push(self.string("upvalue name")?.unwrap_or_default());
        }

        Ok(Proto51 {
            source,
            line_defined,
            last_line_defined,
            nups,
            num_params,
            is_vararg,
            max_stack,
            code,
            constants,
            protos,
            line_info,
            locvars,
            upvalue_names,
        })
    }
}

/// Read a Lua 5.1 chunk into its raw (untranslated) main function.
pub fn read(data: &[u8]) -> Result<Proto51> {
    let mut r = Reader::header(data)?;
    let main = r.function(0).context("reading Lua 5.1 main function")?;
    if r.off != data.len() {
        log::debug!(
            "Lua 5.1 chunk has {} trailing bytes after the main function",
            data.len() - r.off
        );
    }
    Ok(main)
}

/// Parse a Lua 5.1 chunk and transcode it into the Luau [`Chunk`] model, in
/// canonical Luau opcode numbering (see the module docs).
pub fn parse(data: &[u8]) -> Result<Chunk> {
    let main = read(data)?;
    let mut protos = Vec::new();
    let main_idx = flatten(&main, &mut protos, 0)?;
    Ok(Chunk {
        version: TRANSCODED_VERSION,
        types_version: 0,
        strings: Vec::new(),
        protos,
        main_proto: main_idx,
    })
}

/// Children first (post-order), like the Luau compiler, so every child index
/// is smaller than its parent's.
fn flatten(p: &Proto51, out: &mut Vec<Proto>, depth: usize) -> Result<u32> {
    if depth > MAX_DEPTH {
        bail!("Lua 5.1 functions nested deeper than {}", MAX_DEPTH);
    }
    let mut children = Vec::with_capacity(p.protos.len());
    for (i, c) in p.protos.iter().enumerate() {
        children.push(
            flatten(c, out, depth + 1).with_context(|| format!("child function {}", i))?,
        );
    }
    let t = transcode(p, &children).with_context(|| {
        format!(
            "transcoding Lua 5.1 function at line {} (flattened index {})",
            p.line_defined,
            out.len()
        )
    })?;
    out.push(t);
    Ok((out.len() - 1) as u32)
}

// ─────────────────────────────── analysis ───────────────────────────────

/// Registers an instruction writes, as an inclusive range (`hi == 255` for
/// "to the top of the frame").
fn writes(w: u32) -> Option<(u32, u32)> {
    let a = a_of(w);
    let b = b_of(w);
    let c = c_of(w);
    let op = Op51::from_u8(op_of(w))?;
    use Op51::*;
    Some(match op {
        Move | LoadK | LoadBool | GetUpval | GetGlobal | GetTable | NewTable | Add | Sub
        | Mul | Div | Mod | Pow | Unm | Not | Len | Concat | Closure | TestSet | ForPrep => {
            (a, a)
        }
        LoadNil => {
            if b >= a {
                (a, b.min(255))
            } else {
                (b.min(255), b.min(255))
            }
        }
        SelfOp => (a, (a + 1).min(255)),
        Call => {
            if c == 0 {
                (a, 255)
            } else {
                (a, (a + c.saturating_sub(2)).max(a).min(255))
            }
        }
        TailCall => (a, 255),
        Vararg => {
            if b == 0 {
                (a, 255)
            } else {
                (a, (a + b.saturating_sub(2)).max(a).min(255))
            }
        }
        TForLoop => ((a + 2).min(255), (a + 2 + c).min(255)),
        ForLoop => (a, (a + 3).min(255)),
        SetGlobal | SetUpval | SetTable | Jmp | Eq | Lt | Le | Test | Return | SetList
        | Close => return None,
    })
}

fn writes_reg(w: u32, r: u32) -> bool {
    writes(w).is_some_and(|(lo, hi)| lo <= r && r <= hi)
}

/// Does `p` (or anything it closes over transitively) assign upvalue `u`?
fn proto_writes_upval(p: &Proto51, u: u32, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return true;
    }
    let code = &p.code;
    for (i, &w) in code.iter().enumerate() {
        match Op51::from_u8(op_of(w)) {
            Some(Op51::SetUpval) if b_of(w) == u => return true,
            Some(Op51::Closure) => {
                let bx = bx_of(w) as usize;
                if let Some(child) = p.protos.get(bx) {
                    for j in 0..child.nups as usize {
                        if let Some(&pw) = code.get(i + 1 + j) {
                            if op_of(pw) == Op51::GetUpval as u8
                                && b_of(pw) == u
                                && proto_writes_upval(child, j as u32, depth + 1)
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// VM successors of the instruction at `i` (lvm.c semantics).
fn successors(p: &Proto51, i: usize) -> Result<Vec<i64>> {
    let code = &p.code;
    let w = code[i];
    let Some(op) = Op51::from_u8(op_of(w)) else {
        bail!("pc {}: opcode {} is not a Lua 5.1 opcode", i, op_of(w));
    };
    let i64i = i as i64;
    let skip_target = |i: usize| -> Result<i64> {
        let Some(&nw) = code.get(i + 1) else {
            bail!("pc {}: conditional at the end of the code has no jump word", i);
        };
        Ok(i as i64 + 2 + sbx_of(nw) as i64)
    };
    use Op51::*;
    Ok(match op {
        Jmp => vec![i64i + 1 + sbx_of(w) as i64],
        Eq | Lt | Le | Test | TestSet | TForLoop => vec![skip_target(i)?, i64i + 2],
        LoadBool => {
            if c_of(w) != 0 {
                vec![i64i + 2]
            } else {
                vec![i64i + 1]
            }
        }
        ForLoop => vec![i64i + 1 + sbx_of(w) as i64, i64i + 1],
        ForPrep => vec![i64i + 1 + sbx_of(w) as i64],
        Return | TailCall => vec![],
        Closure => {
            let bx = bx_of(w) as usize;
            let Some(child) = p.protos.get(bx) else {
                bail!("pc {}: CLOSURE child index {} out of range ({})", i, bx, p.protos.len());
            };
            // The `nups` capture pseudo-words follow the CLOSURE. A damaged
            // function can end before they all do (the VM would read past the
            // code); the captures that exist are the only ones there are, so
            // control falls off the end -- clamp to the sink, never past it.
            vec![(i64i + 1 + child.nups as i64).min(code.len() as i64)]
        }
        SetList if c_of(w) == 0 => vec![i64i + 2],
        _ => vec![i64i + 1],
    })
}

// ─────────────────────────────── emission ───────────────────────────────

#[derive(Debug, Clone, Copy)]
enum Tgt {
    /// The first transcoded instruction of an original pc (`n` = the sink).
    Orig(usize),
    /// A local label bound inside one instruction's emulation.
    Label(usize),
}

#[derive(Debug, Clone, Copy)]
enum FixKind {
    /// Conditional / loop jump: 16-bit D.
    D16,
    /// Plain jump: JUMP, JUMPBACK or JUMPX picked once the distance is known.
    Plain,
    /// LOADB's 8-bit skip in C.
    LoadBC,
}

struct Emitter {
    code: Vec<u32>,
    lines: Vec<i32>,
    fixups: Vec<(usize, FixKind, Tgt)>,
    labels: Vec<Option<usize>>,
    line: i32,
    scratch_used: u32,
}

#[inline]
fn abc(op: u32, a: u32, b: u32, c: u32) -> u32 {
    op | (a & 0xFF) << 8 | (b & 0xFF) << 16 | (c & 0xFF) << 24
}

impl Emitter {
    fn word(&mut self, w: u32) -> usize {
        self.code.push(w);
        self.lines.push(self.line);
        self.code.len() - 1
    }
    fn abc(&mut self, op: u32, a: u32, b: u32, c: u32) -> usize {
        self.word(abc(op, a, b, c))
    }
    fn ad(&mut self, op: u32, a: u32, d: i32) -> usize {
        self.word(op | (a & 0xFF) << 8 | ((d as i16 as u16 as u32) << 16))
    }
    fn jump_to(&mut self, op: u32, a: u32, kind: FixKind, t: Tgt) -> usize {
        let at = self.ad(op, a, 0);
        self.fixups.push((at, kind, t));
        at
    }
    fn plain_jump(&mut self, t: Tgt) -> usize {
        self.jump_to(OP_JUMP, 0, FixKind::Plain, t)
    }
    fn new_label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }
    fn bind(&mut self, l: usize) {
        self.labels[l] = Some(self.code.len());
    }
}

/// An RK operand: a register or a constant index.
#[derive(Debug, Clone, Copy)]
enum Rk {
    Reg(u32),
    K(u32),
}

struct Ctx<'p> {
    p: &'p Proto51,
    em: Emitter,
    /// First scratch register (just above the 5.1 frame).
    scratch: u32,
}

impl<'p> Ctx<'p> {
    fn rk(&self, x: u32, pc: usize) -> Result<Rk> {
        if x & BITRK != 0 {
            let k = x & !BITRK;
            if (k as usize) >= self.p.constants.len() {
                bail!(
                    "pc {}: constant index {} out of range ({} constants)",
                    pc,
                    k,
                    self.p.constants.len()
                );
            }
            Ok(Rk::K(k))
        } else {
            Ok(Rk::Reg(x))
        }
    }

    fn k(&self, k: u32, pc: usize) -> Result<&'p Constant> {
        self.p.constants.get(k as usize).ok_or_else(|| {
            anyhow::anyhow!(
                "pc {}: constant index {} out of range ({} constants)",
                pc,
                k,
                self.p.constants.len()
            )
        })
    }

    fn scratch_reg(&mut self, n: u32) -> Result<u32> {
        let r = self.scratch + n;
        if r > 255 {
            bail!("no scratch register: frame uses {} registers", self.scratch);
        }
        self.em.scratch_used = self.em.scratch_used.max(n + 1);
        Ok(r)
    }

    /// Load constant `k` into register `dst`.
    fn load_const(&mut self, dst: u32, k: u32, pc: usize) -> Result<()> {
        match self.k(k, pc)? {
            Constant::Nil => {
                self.em.abc(OP_LOADNIL, dst, 0, 0);
            }
            Constant::Boolean(v) => {
                self.em.abc(OP_LOADB, dst, *v as u32, 0);
            }
            _ => {
                if k <= i16::MAX as u32 {
                    self.em.ad(OP_LOADK, dst, k as i32);
                } else {
                    self.em.abc(OP_LOADKX, dst, 0, 0);
                    self.em.word(k);
                }
            }
        }
        Ok(())
    }

    /// The register holding `x`, loading a constant into scratch `n` if needed.
    fn reg(&mut self, x: Rk, n: u32, pc: usize) -> Result<u32> {
        match x {
            Rk::Reg(r) => Ok(r),
            Rk::K(k) => {
                let s = self.scratch_reg(n)?;
                self.load_const(s, k, pc)?;
                Ok(s)
            }
        }
    }

    fn string_k(&self, x: Rk) -> Option<u32> {
        match x {
            Rk::K(k) if matches!(self.p.constants.get(k as usize), Some(Constant::String(_))) => {
                Some(k)
            }
            _ => None,
        }
    }

    /// `t[n]` with an integer constant 1..=256 (GETTABLEN/SETTABLEN form).
    fn small_index_k(&self, x: Rk) -> Option<u32> {
        match x {
            Rk::K(k) => match self.p.constants.get(k as usize) {
                Some(Constant::Number(n)) if n.fract() == 0.0 && *n >= 1.0 && *n <= 256.0 => {
                    Some(*n as u32 - 1)
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn number_k(&self, x: Rk) -> Option<u32> {
        match x {
            Rk::K(k) if matches!(self.p.constants.get(k as usize), Some(Constant::Number(_))) => {
                Some(k)
            }
            _ => None,
        }
    }
}

/// Plan for a SELF whose NAMECALL is deferred to just before its CALL.
#[derive(Debug, Clone, Copy)]
struct DeferredSelf {
    a: u32,
    b: u32,
    k: u32,
}

/// Transcode one Lua 5.1 function into a Luau [`Proto`].
fn transcode(p: &Proto51, children: &[u32]) -> Result<Proto> {
    let code = &p.code;
    let n = code.len();
    if n == 0 {
        bail!("function has no code");
    }

    // ── 1. reachability, with the VM's successor rules ──
    let mut reach = vec![false; n];
    let mut to_sink = false;
    let mut stack = vec![0usize];
    while let Some(i) = stack.pop() {
        if reach[i] {
            continue;
        }
        reach[i] = true;
        for s in successors(p, i)? {
            if s == n as i64 {
                to_sink = true; // falls/jumps off the end: append a RETURN
            } else if s < 0 || s > n as i64 {
                bail!("pc {}: jump target {} outside the code (0..{})", i, s, n);
            } else if !reach[s as usize] {
                stack.push(s as usize);
            }
        }
    }
    let order: Vec<usize> = (0..n).filter(|&i| reach[i]).collect();
    // The next transcoded original pc after each one (for fall-through checks).
    let mut next_reach = vec![n; n + 1];
    {
        let mut nx = n;
        for i in (0..n).rev() {
            next_reach[i] = nx;
            if reach[i] {
                nx = i;
            }
        }
    }

    // ── 2. loop pairing ──
    // numeric: FORPREP p -> FORLOOP t (same A) whose back edge is p+1, and the
    // body never writes the 5.1 loop registers A..A+3 (the Luau layout puts
    // the index at A+3, so a body write to it would change the iteration).
    let mut numeric_prep: Vec<Option<usize>> = vec![None; n]; // p -> t
    let mut numeric_loop: Vec<Option<usize>> = vec![None; n]; // t -> p
    let mut prep_count = vec![0u32; n];
    for &i in &order {
        if Op51::from_u8(op_of(code[i])) == Some(Op51::ForPrep) {
            let t = i as i64 + 1 + sbx_of(code[i]) as i64;
            if (0..n as i64).contains(&t) {
                prep_count[t as usize] += 1;
            }
        }
    }
    for &i in &order {
        let w = code[i];
        if Op51::from_u8(op_of(w)) != Some(Op51::ForPrep) {
            continue;
        }
        let a = a_of(w);
        let t = i as i64 + 1 + sbx_of(w) as i64;
        if t <= i as i64 || t >= n as i64 {
            continue;
        }
        let t = t as usize;
        let tw = code[t];
        let paired = Op51::from_u8(op_of(tw)) == Some(Op51::ForLoop)
            && a_of(tw) == a
            && t as i64 + 1 + sbx_of(tw) as i64 == i as i64 + 1
            && prep_count[t] == 1
            && a + 3 <= 255
            && (i + 1..t).all(|j| !reach[j] || (a..=a + 3).all(|r| !writes_reg(code[j], r)));
        if paired {
            numeric_prep[i] = Some(t);
            numeric_loop[t] = Some(i);
        }
    }
    // generic: TFORLOOP t with body start L = t+2+sBx(w[t+1]); the word at L-1
    // is a reachable JMP whose target is t (the loop entry).
    let mut generic_entry: Vec<Option<usize>> = vec![None; n]; // e -> t
    let mut generic_loop: Vec<Option<usize>> = vec![None; n]; // t -> L
    for &t in &order {
        let w = code[t];
        if Op51::from_u8(op_of(w)) != Some(Op51::TForLoop) || t + 1 >= n {
            continue;
        }
        let l = t as i64 + 2 + sbx_of(code[t + 1]) as i64;
        let e = l - 1;
        if e < 0 || e >= t as i64 || c_of(w) == 0 {
            continue;
        }
        let e = e as usize;
        let ew = code[e];
        if reach[e]
            && Op51::from_u8(op_of(ew)) == Some(Op51::Jmp)
            && e as i64 + 1 + sbx_of(ew) as i64 == t as i64
            && generic_entry[e].is_none()
        {
            generic_entry[e] = Some(t);
            generic_loop[t] = Some(l as usize);
        }
    }

    // ── 3. SELF deferral ──
    // Luau's NAMECALL sits directly before its CALL with the arguments already
    // placed; 5.1's SELF sits before the arguments. Moving it is exact when
    // nothing in between writes A, A+1 or the object register, and no jump
    // enters or leaves the window.
    let mut deferred_at_call: Vec<Option<DeferredSelf>> = vec![None; n];
    let mut self_deferred = vec![false; n];
    let mut jump_edges: Vec<(usize, usize)> = Vec::new(); // (from, to) non-fallthrough
    for &i in &order {
        let succ = successors(p, i)?;
        let natural = next_reach[i];
        for s in succ {
            let s = s as usize;
            if s != natural {
                jump_edges.push((i, s));
            }
        }
    }
    for &i in &order {
        let w = code[i];
        if Op51::from_u8(op_of(w)) != Some(Op51::SelfOp) {
            continue;
        }
        let a = a_of(w);
        let b = b_of(w);
        let c = c_of(w);
        if c & BITRK == 0 || a + 1 > 255 {
            continue;
        }
        let k = c & !BITRK;
        if !matches!(p.constants.get(k as usize), Some(Constant::String(_))) {
            continue;
        }
        // The matching CALL: first transcoded CALL/TAILCALL with the same A.
        let Some(&j) = order.iter().find(|&&j| {
            j > i
                && matches!(
                    Op51::from_u8(op_of(code[j])),
                    Some(Op51::Call | Op51::TailCall)
                )
                && a_of(code[j]) == a
        }) else {
            continue;
        };
        if deferred_at_call[j].is_some() {
            continue;
        }
        let clean_writes = order.iter().filter(|&&x| x > i && x < j).all(|&x| {
            !writes_reg(code[x], a)
                && !writes_reg(code[x], a + 1)
                && !writes_reg(code[x], b)
                && !matches!(
                    Op51::from_u8(op_of(code[x])),
                    Some(Op51::Return | Op51::TailCall)
                )
        });
        let inside = |x: usize| x > i && x <= j;
        let clean_edges = jump_edges.iter().all(|&(f, t)| {
            let f_in = f > i && f < j;
            // no jump leaves the window, none enters it from outside
            (f_in && inside(t)) || (!f_in && !inside(t)) || (f == i && t == i + 1)
        });
        // the window must be straight-line reachable from the SELF itself
        let falls_in = next_reach[i] <= j;
        if clean_writes && clean_edges && falls_in {
            deferred_at_call[j] = Some(DeferredSelf { a, b, k });
            self_deferred[i] = true;
        }
    }

    // ── 4. capture kinds ──
    // VAL when the captured register has exactly one reachable write site and
    // no closure assigns it through its upvalue; REF otherwise (always exact).
    let mut write_sites = vec![0u32; 256];
    for &i in &order {
        if let Some((lo, hi)) = writes(code[i]) {
            for r in lo..=hi {
                write_sites[r as usize] += 1;
            }
        }
    }
    let mut upval_written_by_child = vec![false; 256];
    for &i in &order {
        let w = code[i];
        if Op51::from_u8(op_of(w)) != Some(Op51::Closure) {
            continue;
        }
        if let Some(child) = p.protos.get(bx_of(w) as usize) {
            for j in 0..child.nups as usize {
                if let Some(&pw) = code.get(i + 1 + j) {
                    let r = b_of(pw) as usize;
                    if op_of(pw) != Op51::GetUpval as u8
                        && r < 256
                        && proto_writes_upval(child, j as u32, 1)
                    {
                        upval_written_by_child[r] = true;
                    }
                }
            }
        }
    }

    // ── 5. emit ──
    let scratch = p.max_stack as u32;
    let mut cx = Ctx {
        p,
        em: Emitter {
            code: Vec::with_capacity(n + n / 4 + 4),
            lines: Vec::with_capacity(n + n / 4 + 4),
            fixups: Vec::new(),
            labels: Vec::new(),
            line: 0,
            scratch_used: 0,
        },
        scratch,
    };
    let is_vararg = p.is_vararg & 2 != 0;
    if is_vararg {
        cx.em.abc(OP_PREPVARARGS, p.num_params as u32, 0, 0);
    }
    let mut pc_map = vec![usize::MAX; n + 1];

    for &i in &order {
        let w = code[i];
        pc_map[i] = cx.em.code.len();
        cx.em.line = p.line_info.get(i).copied().unwrap_or(0) as i32;
        let a = a_of(w);
        let b = b_of(w);
        let c = c_of(w);
        let op = Op51::from_u8(op_of(w)).expect("validated by successors()");
        // Where control goes when this instruction "falls through" (None:
        // it never does). Checked against the next transcoded pc below.
        let mut fall: Option<usize> = Some(i + 1);

        // Luau register/count fields are 8 bits; 5.1's B and C are 9. A value
        // above 255 where the VM reads a register or count cannot be valid
        // 5.1 code and would be silently masked, so refuse it.
        {
            use Op51::*;
            let reg_b = matches!(
                op,
                Move | GetTable | SelfOp | Unm | Not | Len | Concat | TestSet | Call | TailCall
                    | Return | Vararg | SetList
            );
            let reg_c = matches!(op, Concat | Call);
            if (reg_b && b > 255) || (reg_c && c > 255) {
                bail!("pc {}: {:?} field B={} C={} exceeds 8 bits", i, op, b, c);
            }
            if op == Closure && bx_of(w) > i16::MAX as u32 {
                bail!("pc {}: CLOSURE child index {} exceeds Luau's 16-bit D", i, bx_of(w));
            }
        }

        if let Some(d) = deferred_at_call[i] {
            cx.em.abc(OP_NAMECALL, d.a, d.b, 0);
            cx.em.word(d.k);
        }

        use Op51::*;
        match op {
            Move => {
                cx.em.abc(OP_MOVE, a, b, 0);
            }
            LoadK => {
                cx.load_const(a, bx_of(w), i)?;
            }
            LoadBool => {
                if c != 0 {
                    let at = cx.em.abc(OP_LOADB, a, (b != 0) as u32, 0);
                    cx.em.fixups.push((at, FixKind::LoadBC, Tgt::Orig(i + 2)));
                    fall = None;
                } else {
                    cx.em.abc(OP_LOADB, a, (b != 0) as u32, 0);
                }
            }
            LoadNil => {
                let (lo, hi) = if b >= a { (a, b) } else { (b, b) };
                for r in lo..=hi.min(255) {
                    cx.em.abc(OP_LOADNIL, r, 0, 0);
                }
            }
            // An index at or past `nups` is undefined in the 5.1 VM (it reads
            // past `cl->upvals`), yet reachable instances occur in the
            // deobf-tools corpus (e.g. `SETUPVAL 9 0` in a main chunk, which
            // has no upvalues). It is passed through as written: the lifter
            // names an unknown slot generically. Only an index that cannot be
            // encoded in Luau's 8-bit B is refused.
            GetUpval | SetUpval => {
                if b > 255 {
                    bail!("pc {}: {:?} upvalue index {} exceeds 8 bits", i, op, b);
                }
                if b >= p.nups as u32 {
                    log::debug!("pc {}: {:?} {} past the function's {} upvalues", i, op, b, p.nups);
                }
                let o = if op == GetUpval { OP_GETUPVAL } else { OP_SETUPVAL };
                cx.em.abc(o, a, b, 0);
            }
            GetGlobal | SetGlobal => {
                let k = bx_of(w);
                if !matches!(cx.k(k, i)?, Constant::String(_)) {
                    bail!("pc {}: global name constant {} is not a string", i, k);
                }
                let o = if op == GetGlobal { OP_GETGLOBAL } else { OP_SETGLOBAL };
                cx.em.abc(o, a, 0, 0);
                cx.em.word(k);
            }
            GetTable => {
                let key = cx.rk(c, i)?;
                if let Some(k) = cx.string_k(key) {
                    cx.em.abc(OP_GETTABLEKS, a, b, 0);
                    cx.em.word(k);
                } else if let Some(idx) = cx.small_index_k(key) {
                    cx.em.abc(OP_GETTABLEN, a, b, idx);
                } else {
                    let kr = cx.reg(key, 0, i)?;
                    cx.em.abc(OP_GETTABLE, a, b, kr);
                }
            }
            SetTable => {
                let key = cx.rk(b, i)?;
                let val = cx.rk(c, i)?;
                let v = cx.reg(val, 0, i)?;
                if let Some(k) = cx.string_k(key) {
                    cx.em.abc(OP_SETTABLEKS, v, a, 0);
                    cx.em.word(k);
                } else if let Some(idx) = cx.small_index_k(key) {
                    cx.em.abc(OP_SETTABLEN, v, a, idx);
                } else {
                    let kr = cx.reg(key, 1, i)?;
                    cx.em.abc(OP_SETTABLE, v, a, kr);
                }
            }
            NewTable => {
                let arr = fb2int(b);
                let hash = fb2int(c);
                let hb = if hash == 0 {
                    0
                } else {
                    (32 - (hash - 1).leading_zeros()).min(254) + 1
                };
                cx.em.abc(OP_NEWTABLE, a, hb, 0);
                cx.em.word(arr);
            }
            SelfOp => {
                if !self_deferred[i] {
                    // Exact general form: s = obj; R(A) = s[key]; R(A+1) = s.
                    if a + 1 > 255 {
                        bail!("pc {}: SELF target register {} out of range", i, a);
                    }
                    let key = cx.rk(c, i)?;
                    let s = cx.scratch_reg(0)?;
                    cx.em.abc(OP_MOVE, s, b, 0);
                    if let Some(k) = cx.string_k(key) {
                        cx.em.abc(OP_GETTABLEKS, a, s, 0);
                        cx.em.word(k);
                    } else {
                        let kr = cx.reg(key, 1, i)?;
                        cx.em.abc(OP_GETTABLE, a, s, kr);
                    }
                    cx.em.abc(OP_MOVE, a + 1, s, 0);
                }
            }
            Add | Sub | Mul | Div | Mod | Pow => {
                let delta = op as u32 - Add as u32; // ADD..POW share order in both sets
                let lhs = cx.rk(b, i)?;
                let rhs = cx.rk(c, i)?;
                match (lhs, cx.number_k(rhs)) {
                    (Rk::Reg(rb), Some(k)) => {
                        cx.em.abc(OP_ADDK + delta, a, rb, k);
                    }
                    _ => {
                        let rb = cx.reg(lhs, 0, i)?;
                        let rc = cx.reg(rhs, 1, i)?;
                        cx.em.abc(OP_ADD + delta, a, rb, rc);
                    }
                }
            }
            Unm => {
                cx.em.abc(OP_MINUS, a, b, 0);
            }
            Not => {
                cx.em.abc(OP_NOT, a, b, 0);
            }
            Len => {
                cx.em.abc(OP_LENGTH, a, b, 0);
            }
            Concat => {
                cx.em.abc(OP_CONCAT, a, b, c);
            }
            Jmp => {
                if let Some(t) = generic_entry[i] {
                    let ta = a_of(code[t]);
                    cx.em.jump_to(OP_FORGPREP, ta, FixKind::D16, Tgt::Orig(t));
                } else {
                    let t = (i as i64 + 1 + sbx_of(w) as i64) as usize;
                    cx.em.plain_jump(Tgt::Orig(t));
                }
                fall = None;
            }
            Eq | Lt | Le => {
                let t = (i as i64 + 2 + sbx_of(code[i + 1]) as i64) as usize;
                let lhs = cx.rk(b, i)?;
                let rhs = cx.rk(c, i)?;
                fall = Some(i + 2);
                if a > 1 {
                    // `cmp == A` can never hold: never jumps.
                } else {
                    let want = a == 1; // jump when the comparison is `want`
                    emit_compare(&mut cx, op, lhs, rhs, want, Tgt::Orig(t), i)?;
                }
            }
            Test => {
                let t = (i as i64 + 2 + sbx_of(code[i + 1]) as i64) as usize;
                fall = Some(i + 2);
                // jumps when isfalse(R(A)) != C
                match c {
                    0 => {
                        cx.em.jump_to(OP_JUMPIFNOT, a, FixKind::D16, Tgt::Orig(t));
                    }
                    1 => {
                        cx.em.jump_to(OP_JUMPIF, a, FixKind::D16, Tgt::Orig(t));
                    }
                    _ => {
                        cx.em.plain_jump(Tgt::Orig(t));
                        fall = None;
                    }
                }
            }
            TestSet => {
                let t = (i as i64 + 2 + sbx_of(code[i + 1]) as i64) as usize;
                fall = Some(i + 2);
                // if isfalse(R(B)) != C { R(A) = R(B); jump }
                match c {
                    0 => {
                        cx.em.jump_to(OP_JUMPIFNOT, b, FixKind::D16, Tgt::Orig(i + 2));
                    }
                    1 => {
                        cx.em.jump_to(OP_JUMPIF, b, FixKind::D16, Tgt::Orig(i + 2));
                    }
                    _ => {}
                }
                cx.em.abc(OP_MOVE, a, b, 0);
                cx.em.plain_jump(Tgt::Orig(t));
                if c > 1 {
                    fall = None;
                }
            }
            Call => {
                cx.em.abc(OP_CALL, a, b, c);
            }
            TailCall => {
                cx.em.abc(OP_CALL, a, b, 0);
                cx.em.abc(OP_RETURN, a, 0, 0);
                fall = None;
            }
            Return => {
                cx.em.abc(OP_RETURN, a, b, 0);
                fall = None;
            }
            ForPrep => {
                let t = (i as i64 + 1 + sbx_of(w) as i64) as usize;
                if let Some(lt) = numeric_prep[i] {
                    // Luau base A+1: limit, step, index(+loop var) = 5.1's
                    // A+1, A+2, A+3 once the start value is copied up.
                    cx.em.abc(OP_MOVE, a + 3, a, 0);
                    cx.em.jump_to(OP_FORNPREP, a + 1, FixKind::D16, Tgt::Orig(lt + 1));
                } else {
                    // R(A) -= R(A+2); jump to the FORLOOP.
                    if a + 2 > 255 {
                        bail!("pc {}: FORPREP base register {} out of range", i, a);
                    }
                    cx.em.abc(OP_ADD + 1, a, a, a + 2);
                    cx.em.plain_jump(Tgt::Orig(t));
                }
                fall = None;
            }
            ForLoop => {
                let body = (i as i64 + 1 + sbx_of(w) as i64) as usize;
                if let Some(pp) = numeric_loop[i] {
                    cx.em.jump_to(OP_FORNLOOP, a + 1, FixKind::D16, Tgt::Orig(pp + 1));
                } else {
                    emulate_forloop(&mut cx, a, body, i)?;
                }
            }
            TForLoop => {
                let t = (i as i64 + 2 + sbx_of(code[i + 1]) as i64) as usize;
                fall = Some(i + 2);
                if let Some(l) = generic_loop[i] {
                    cx.em.jump_to(OP_FORGLOOP, a, FixKind::D16, Tgt::Orig(l));
                    cx.em.word(c);
                } else {
                    emulate_tforloop(&mut cx, a, c, t, i)?;
                    fall = None;
                }
            }
            SetList => {
                let block = if c == 0 {
                    *code
                        .get(i + 1)
                        .ok_or_else(|| anyhow::anyhow!("pc {}: SETLIST C=0 has no count word", i))?
                } else {
                    c
                };
                fall = Some(if c == 0 { i + 2 } else { i + 1 });
                if a + 1 > 255 {
                    bail!("pc {}: SETLIST table register {} out of range", i, a);
                }
                let count = if b == 0 { 0 } else { b + 1 };
                if count > 255 {
                    bail!("pc {}: SETLIST of {} values does not fit Luau's C", i, b);
                }
                let start = (block.max(1) as u64 - 1) * FIELDS_PER_FLUSH as u64 + 1;
                cx.em.abc(OP_SETLIST, a, a + 1, count);
                cx.em.word(start.min(u32::MAX as u64) as u32);
            }
            Close => {
                cx.em.abc(OP_CLOSEUPVALS, a, 0, 0);
            }
            Closure => {
                let bx = bx_of(w) as usize;
                let child = &p.protos[bx]; // range-checked in successors()
                cx.em.ad(OP_NEWCLOSURE, a, bx as i32);
                let nu = child.nups as usize;
                let mut captured = nu;
                for j in 0..nu {
                    let Some(&pw) = code.get(i + 1 + j) else {
                        // Truncated capture list (see `successors`): keep the
                        // closure and the captures that are really there.
                        captured = j;
                        super::partial::note(format!(
                            "pc {}: CLOSURE of function {} needs {} captured upvalues but the \
                             code ends after {}; the missing captures were not emitted",
                            i, bx, nu, j
                        ));
                        break;
                    };
                    let r = b_of(pw);
                    if op_of(pw) == Op51::GetUpval as u8 {
                        if r > 255 {
                            bail!("pc {}: closure captures upvalue index {}", i, r);
                        }
                        cx.em.abc(OP_CAPTURE, CAPTURE_UPVAL, r, 0);
                    } else {
                        // lvm.c: anything else is a MOVE (capture the local).
                        if r > 255 {
                            bail!("pc {}: closure captures register {}", i, r);
                        }
                        let by_ref = write_sites[r as usize] > 1
                            || upval_written_by_child[r as usize]
                            || r == a;
                        let kind = if by_ref { CAPTURE_REF } else { CAPTURE_VAL };
                        cx.em.abc(OP_CAPTURE, kind, r, 0);
                    }
                }
                fall = Some((i + 1 + captured).min(n));
            }
            Vararg => {
                cx.em.abc(OP_GETVARARGS, a, b, 0);
            }
        }

        if let Some(f) = fall {
            if next_reach[i] != f {
                cx.em.plain_jump(Tgt::Orig(f));
            }
        }
    }

    // The sink: falling off the end of 5.1 code is undefined; luac never does
    // it, but a jump to `n` must land somewhere.
    pc_map[n] = cx.em.code.len();
    if to_sink {
        cx.em.abc(OP_RETURN, 0, 1, 0);
    }
    // Unmapped (dropped) pcs resolve to the next transcoded instruction.
    for k in (0..n).rev() {
        if pc_map[k] == usize::MAX {
            pc_map[k] = pc_map[k + 1];
        }
    }

    // ── 6. resolve jumps ──
    let fixups = std::mem::take(&mut cx.em.fixups);
    for (at, kind, t) in fixups {
        let target = match t {
            Tgt::Orig(o) => {
                if o > n {
                    bail!("jump to pc {} outside the code", o);
                }
                if o < n && !reach[o] {
                    bail!("internal: jump to untranscoded pc {}", o);
                }
                pc_map[o]
            }
            Tgt::Label(l) => cx.em.labels[l].expect("label bound"),
        };
        let d = target as i64 - (at as i64 + 1);
        let w = cx.em.code[at];
        match kind {
            FixKind::D16 => {
                if d < i16::MIN as i64 || d > i16::MAX as i64 {
                    bail!("conditional jump distance {} does not fit Luau's 16-bit D", d);
                }
                cx.em.code[at] = (w & 0xFFFF) | ((d as i16 as u16 as u32) << 16);
            }
            FixKind::Plain => {
                cx.em.code[at] = if d >= i16::MIN as i64 && d <= i16::MAX as i64 {
                    let op = if d < 0 { OP_JUMPBACK } else { OP_JUMP };
                    op | ((d as i16 as u16 as u32) << 16)
                } else if d >= -(1 << 23) && d < (1 << 23) {
                    OP_JUMPX | ((d as i32 as u32) << 8)
                } else {
                    bail!("jump distance {} does not fit Luau's 24-bit E", d);
                };
            }
            FixKind::LoadBC => {
                if !(0..=255).contains(&d) {
                    bail!("LOADBOOL skip distance {} does not fit Luau's 8-bit C", d);
                }
                cx.em.code[at] = (w & 0x00FF_FFFF) | ((d as u32) << 24);
            }
        }
    }

    let max_stack = p.max_stack as u32 + cx.em.scratch_used;
    if max_stack > 255 {
        bail!("frame of {} registers plus scratch exceeds 255", p.max_stack);
    }

    // ── 7. debug info ──
    let debug_info = if p.locvars.is_empty() && p.upvalue_names.is_empty() {
        None
    } else {
        // 5.1 locvars carry no register: a local's register is the number of
        // earlier locals still active where it starts (declaration order).
        let mut locals = Vec::with_capacity(p.locvars.len());
        for (idx, (name, s, e)) in p.locvars.iter().enumerate() {
            let reg = p.locvars[..idx]
                .iter()
                .filter(|(_, ps, pe)| *ps <= *s && *pe > *s)
                .count();
            if reg > 255 {
                continue;
            }
            let map = |x: i64| pc_map[x.clamp(0, n as i64) as usize] as u32;
            locals.push(LocalVar {
                name: name.clone(),
                start_pc: map(*s),
                end_pc: map(*e),
                reg: reg as u8,
            });
        }
        Some(DebugInfo {
            locals,
            upvalue_names: p.upvalue_names.clone(),
        })
    };
    let line_info = if p.line_info.is_empty() {
        None
    } else {
        Some(LineInfo {
            line_gap_log2: 0,
            lines: cx.em.lines.clone(),
        })
    };

    Ok(Proto {
        max_stack_size: max_stack as u8,
        num_params: p.num_params,
        num_upvalues: p.nups,
        is_vararg,
        flags: 0,
        typeinfo: None,
        code: cx.em.code,
        constants: p.constants.clone(),
        child_protos: children.to_vec(),
        line_defined: p.line_defined.max(0) as u32,
        debug_name: None,
        line_info,
        debug_info,
    })
}

/// EQ/LT/LE: jump to `t` when `lhs <op> rhs` equals `want`.
fn emit_compare(cx: &mut Ctx<'_>, op: Op51, lhs: Rk, rhs: Rk, want: bool, t: Tgt, pc: usize) -> Result<()> {
    if op == Op51::Eq {
        // One register against a nil/boolean/number/string constant: the
        // constant-compare forms (equality is symmetric for these types).
        let pair = match (lhs, rhs) {
            (Rk::Reg(r), Rk::K(k)) | (Rk::K(k), Rk::Reg(r)) => Some((r, k)),
            _ => None,
        };
        if let Some((r, k)) = pair {
            let not = if want { 0 } else { 1u32 << 31 };
            let form = match cx.k(k, pc)? {
                Constant::Nil => Some((OP_JUMPXEQKNIL, not)),
                Constant::Boolean(v) => Some((OP_JUMPXEQKB, not | *v as u32)),
                Constant::Number(_) if k < (1 << 24) => Some((OP_JUMPXEQKN, not | k)),
                Constant::String(_) if k < (1 << 24) => Some((OP_JUMPXEQKS, not | k)),
                _ => None,
            };
            if let Some((o, aux)) = form {
                cx.em.jump_to(o, r, FixKind::D16, t);
                cx.em.word(aux);
                return Ok(());
            }
        }
    }
    let rb = cx.reg(lhs, 0, pc)?;
    let rc = cx.reg(rhs, 1, pc)?;
    let o = match (op, want) {
        (Op51::Eq, true) => OP_JUMPIFEQ,
        (Op51::Eq, false) => OP_JUMPIFNOTEQ,
        (Op51::Lt, true) => OP_JUMPIFLT,
        (Op51::Lt, false) => OP_JUMPIFNOTLT,
        (Op51::Le, true) => OP_JUMPIFLE,
        (Op51::Le, false) => OP_JUMPIFNOTLE,
        _ => unreachable!("emit_compare is only called for EQ/LT/LE"),
    };
    cx.em.jump_to(o, rb, FixKind::D16, t);
    cx.em.word(rc);
    Ok(())
}

/// An unpaired FORLOOP, instruction for instruction (lvm.c OP_FORLOOP):
/// `R(A) += R(A+2); if (0 < step ? idx <= limit : limit <= idx)
///  { R(A+3) = R(A); jump body }`.
fn emulate_forloop(cx: &mut Ctx<'_>, a: u32, body: usize, pc: usize) -> Result<()> {
    if a + 3 > 255 {
        bail!("pc {}: FORLOOP base register {} out of range", pc, a);
    }
    let zero = cx.scratch_reg(0)?;
    let pos = cx.em.new_label();
    let take = cx.em.new_label();
    let exit = Tgt::Orig(pc + 1);
    cx.em.abc(OP_ADD, a, a, a + 2);
    cx.em.ad(OP_LOADN, zero, 0);
    cx.em.jump_to(OP_JUMPIFLT, zero, FixKind::D16, Tgt::Label(pos));
    cx.em.word(a + 2);
    // step <= 0: continue while limit <= idx
    cx.em.jump_to(OP_JUMPIFNOTLE, a + 1, FixKind::D16, exit);
    cx.em.word(a);
    cx.em.plain_jump(Tgt::Label(take));
    cx.em.bind(pos);
    // step > 0: continue while idx <= limit
    cx.em.jump_to(OP_JUMPIFNOTLE, a, FixKind::D16, exit);
    cx.em.word(a + 1);
    cx.em.bind(take);
    cx.em.abc(OP_MOVE, a + 3, a, 0);
    cx.em.plain_jump(Tgt::Orig(body));
    Ok(())
}

/// An unpaired TFORLOOP, instruction for instruction (lvm.c OP_TFORLOOP):
/// call `R(A)(R(A+1), R(A+2))` into `R(A+3..A+2+C)`; if `R(A+3) ~= nil` then
/// `R(A+2) = R(A+3)` and jump, else fall to `pc + 2`.
fn emulate_tforloop(cx: &mut Ctx<'_>, a: u32, c: u32, t: usize, pc: usize) -> Result<()> {
    if a + 5 > 255 || c + 1 > 255 {
        bail!("pc {}: TFORLOOP registers out of range (A={}, C={})", pc, a, c);
    }
    cx.em.abc(OP_MOVE, a + 3, a, 0);
    cx.em.abc(OP_MOVE, a + 4, a + 1, 0);
    cx.em.abc(OP_MOVE, a + 5, a + 2, 0);
    cx.em.abc(OP_CALL, a + 3, 3, c + 1);
    cx.em.jump_to(OP_JUMPXEQKNIL, a + 3, FixKind::D16, Tgt::Orig(pc + 2));
    cx.em.word(0);
    cx.em.abc(OP_MOVE, a + 2, a + 3, 0);
    cx.em.plain_jump(Tgt::Orig(t));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::opmap::OpcodeMap;

    /// `05dd62e4e4798f47_w.luac` from the deobf-tools corpus would do, but a
    /// hand-assembled chunk keeps the test independent of the corpus. This is
    /// what `luac -s` emits for:
    ///
    /// ```lua
    /// local t = {}
    /// for i = 1, 3 do t[i] = i * 2 end
    /// print(t[2], "ok")
    /// ```
    fn sample_chunk() -> Vec<u8> {
        fn ins(op: u32, a: u32, b: u32, c: u32) -> u32 {
            op | a << 6 | c << 14 | b << 23
        }
        fn insx(op: u32, a: u32, bx: u32) -> u32 {
            op | a << 6 | bx << 14
        }
        fn sbx(op: u32, a: u32, s: i32) -> u32 {
            insx(op, a, (s + MAXARG_SBX) as u32)
        }
        let k = |i: u32| i | BITRK;
        // constants: 0=1, 1=3, 2=2, 3="print", 4="ok"
        let code = vec![
            ins(10, 0, 0, 0),           // 0 NEWTABLE 0 0 0
            insx(1, 1, 0),              // 1 LOADK 1 K0(1)
            insx(1, 2, 1),              // 2 LOADK 2 K1(3)
            insx(1, 3, 0),              // 3 LOADK 3 K0(1)
            sbx(32, 1, 1),              // 4 FORPREP 1 -> 6
            ins(14, 5, 4, k(2)),        // 5 MUL 5 4 K2(2)
            ins(9, 0, 4, 5),            // 6 SETTABLE 0 4 5   (unreachable order fix below)
            sbx(31, 1, -3),             // 7 FORLOOP 1 -> 5
            insx(5, 1, 3),              // 8 GETGLOBAL 1 "print"
            ins(6, 2, 0, k(2)),         // 9 GETTABLE 2 0 K2(2)
            insx(1, 3, 4),              // 10 LOADK 3 "ok"
            ins(28, 1, 3, 1),           // 11 CALL 1 3 1
            ins(30, 0, 1, 0),           // 12 RETURN 0 1
        ];
        // FORPREP at 4 must target the FORLOOP at 7: sBx = 7 - 5 = 2.
        let mut code = code;
        code[4] = sbx(32, 1, 2);
        // FORLOOP at 7 jumps back to 5: sBx = 5 - 8 = -3 (already).
        let mut out = Vec::new();
        out.extend_from_slice(b"\x1bLuaQ\x00\x01\x04\x08\x04\x08\x00");
        let put_int = |o: &mut Vec<u8>, v: i32| o.extend_from_slice(&v.to_le_bytes());
        let put_str = |o: &mut Vec<u8>, s: &str| {
            o.extend_from_slice(&((s.len() + 1) as u64).to_le_bytes());
            o.extend_from_slice(s.as_bytes());
            o.push(0);
        };
        put_str(&mut out, "=sample");
        put_int(&mut out, 0);
        put_int(&mut out, 0);
        out.extend_from_slice(&[0, 0, 2, 6]); // nups, params, vararg, maxstack
        put_int(&mut out, code.len() as i32);
        for w in &code {
            out.extend_from_slice(&w.to_le_bytes());
        }
        put_int(&mut out, 5);
        for n in [1.0f64, 3.0, 2.0] {
            out.push(3);
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.push(4);
        put_str(&mut out, "print");
        out.push(4);
        put_str(&mut out, "ok");
        put_int(&mut out, 0); // protos
        put_int(&mut out, 0); // lineinfo
        put_int(&mut out, 0); // locvars
        put_int(&mut out, 0); // upvalues
        out
    }

    #[test]
    fn signature_detection() {
        let c = sample_chunk();
        assert!(is_lua_signature(&c));
        assert!(is_lua51(&c));
        assert!(!is_lua51(&[6, 3, 0]));
        assert!(!is_lua51(b"\x1bLuaR\x00"));
    }

    #[test]
    fn reads_header_constants_and_code() {
        let p = read(&sample_chunk()).unwrap();
        assert_eq!(p.source.as_deref(), Some("=sample"));
        assert_eq!(p.code.len(), 13);
        assert_eq!(p.constants.len(), 5);
        assert!(matches!(p.constants[3], Constant::String(ref s) if s == "print"));
        assert!(matches!(p.constants[1], Constant::Number(n) if n == 3.0));
        assert_eq!(p.max_stack, 6);
        assert_eq!(p.is_vararg, 2);
    }

    #[test]
    fn transcodes_to_canonical_luau() {
        let chunk = parse(&sample_chunk()).unwrap();
        assert_eq!(chunk.version, TRANSCODED_VERSION);
        assert_eq!(chunk.protos.len(), 1);
        assert_eq!(chunk.main_proto, 0);
        // Every word walks cleanly under the canonical table.
        assert!(OpcodeMap::is_canonical_luau(&chunk));
        let code = &chunk.protos[0].code;
        let ops: Vec<u32> = code.iter().map(|w| w & 0xFF).collect();
        // PREPVARARGS first (main chunk is vararg), a numeric loop pair, the
        // GETGLOBAL with its AUX name and a GETTABLEN for t[2].
        assert_eq!(ops[0], OP_PREPVARARGS);
        assert!(ops.contains(&OP_FORNPREP) && ops.contains(&OP_FORNLOOP));
        assert!(ops.contains(&OP_GETTABLEN));
        let gi = ops.iter().position(|&o| o == OP_GETGLOBAL).unwrap();
        assert_eq!(code[gi + 1], 3, "GETGLOBAL AUX is the 5.1 constant index of \"print\"");
        // MUL with a number constant becomes MULK.
        assert!(ops.contains(&(OP_ADDK + 2)));
    }

    #[test]
    fn decompiles_end_to_end() {
        let src = crate::decompile(&sample_chunk()).unwrap();
        assert!(src.contains("print"), "{src}");
        assert!(src.contains("\"ok\""), "{src}");
        assert!(src.contains("for "), "{src}");
    }

    #[test]
    fn fb2int_matches_lua51() {
        assert_eq!(fb2int(0), 0);
        assert_eq!(fb2int(7), 7);
        assert_eq!(fb2int(8), 8);
        assert_eq!(fb2int(9), 9);
        assert_eq!(fb2int(16), 16);
        assert_eq!(fb2int(17), 18);
    }

    #[test]
    fn rejects_other_lua_versions_clearly() {
        let mut c = sample_chunk();
        c[4] = 0x52;
        let e = read(&c).unwrap_err().to_string();
        assert!(e.contains("0x52"), "{e}");
    }

    /// Crash shape p3e_w2 (08f2abac): a CLOSURE whose capture pseudo-words run
    /// past the end of the function (the child declares 3 upvalues, the code
    /// holds only 2 more words). The VM would read past the code; the
    /// transcoder used to refuse the whole file with "jump target N outside
    /// the code". It must keep every real statement, emit the captures that
    /// exist, and say so.
    #[test]
    fn closure_capture_list_running_past_the_code_is_clamped_not_fatal() {
        fn ins(op: u32, a: u32, b: u32, c: u32) -> u32 {
            op | a << 6 | c << 14 | b << 23
        }
        fn insx(op: u32, a: u32, bx: u32) -> u32 {
            op | a << 6 | bx << 14
        }
        let put_int = |o: &mut Vec<u8>, v: i32| o.extend_from_slice(&v.to_le_bytes());
        let put_str = |o: &mut Vec<u8>, s: &str| {
            o.extend_from_slice(&((s.len() + 1) as u64).to_le_bytes());
            o.extend_from_slice(s.as_bytes());
            o.push(0);
        };
        let function = |o: &mut Vec<u8>,
                        nups: u8,
                        vararg: u8,
                        maxstack: u8,
                        code: &[u32],
                        consts: &[(f64, Option<&str>)],
                        child: Option<&dyn Fn(&mut Vec<u8>)>| {
            put_str(o, "=clamp");
            put_int(o, 0);
            put_int(o, 0);
            o.extend_from_slice(&[nups, 0, vararg, maxstack]);
            put_int(o, code.len() as i32);
            for w in code {
                o.extend_from_slice(&w.to_le_bytes());
            }
            put_int(o, consts.len() as i32);
            for (n, text) in consts {
                match text {
                    Some(t) => {
                        o.push(4);
                        put_str(o, t);
                    }
                    None => {
                        o.push(3);
                        o.extend_from_slice(&n.to_le_bytes());
                    }
                }
            }
            put_int(o, child.is_some() as i32);
            if let Some(c) = child {
                c(o);
            }
            put_int(o, 0); // lineinfo
            put_int(o, 0); // locvars
            put_int(o, 0); // upvalue names
        };
        let mut chunk = Vec::new();
        chunk.extend_from_slice(b"\x1bLuaQ\x00\x01\x04\x08\x04\x08\x00");
        let main_code = [
            insx(1, 0, 0),    // 0 LOADK R0 K0 (= 7)
            insx(7, 0, 1),    // 1 SETGLOBAL R0 K1 ("kept")
            insx(36, 1, 0),   // 2 CLOSURE R1 child0 (3 upvalues declared)
            ins(0, 0, 0, 0),  // 3 MOVE (capture R0)
            ins(30, 0, 1, 0), // 4 RETURN 0 1  -- only 2 capture words exist
        ];
        function(&mut chunk, 0, 2, 3, &main_code, &[(7.0, None), (0.0, Some("kept"))], Some(&|o: &mut Vec<u8>| {
            function(o, 3, 0, 2, &[ins(30, 0, 1, 0)], &[], None);
        }));

        let parsed = parse(&chunk).expect("a clamped capture list must parse");
        assert_eq!(parsed.protos.len(), 2);
        let src = crate::decompile(&chunk).expect("decompile must not fail");
        assert!(src.contains("[PARTIAL DECODE]"), "marker missing:\n{src}");
        assert!(src.contains("kept = 7"), "the real SETGLOBAL statement was dropped:\n{src}");
    }

    /// p3g_w4 (deobf-tools `-- invalid lvalue: ("Frame").Name = ..` family,
    /// 922 lines): the capture overwrites the register that held
    /// `Instance.new(..)` with a string constant, then writes fields through
    /// it. Reaching definitions on the raw 5.1 code (1c49c23f pc 931 ->
    /// pc 1219) prove the VM indexes the STRING there, so the faithful lift is
    /// the statement `("Frame").Name = "Credit"`, not a comment (a dropped
    /// statement) and not a write to the earlier Instance (a fabricated one).
    ///
    /// ```text
    /// 0 GETGLOBAL 0 "game"         4 CALL 1 2 2       (result is dead)
    /// 1 GETGLOBAL 1 "Instance"     5 LOADK 1 "Frame"  (clobbers it)
    /// 2 GETTABLE 1 1 K"new"        6 SETTABLE 1 K"Name" K"Credit"
    /// 3 LOADK 2 "TextLabel"        7 SETTABLE 1 K"Parent" 0
    ///                              8 RETURN 0 1
    /// ```
    #[test]
    fn write_through_a_string_valued_register_is_a_statement_not_a_comment() {
        fn ins(op: u32, a: u32, b: u32, c: u32) -> u32 {
            op | a << 6 | c << 14 | b << 23
        }
        fn insx(op: u32, a: u32, bx: u32) -> u32 {
            op | a << 6 | bx << 14
        }
        let k = |i: u32| i | BITRK;
        let consts = ["Instance", "new", "TextLabel", "Frame", "Name", "Credit", "Parent", "game"];
        let code = [
            insx(5, 0, 7),         // GETGLOBAL R0 "game"
            insx(5, 1, 0),         // GETGLOBAL R1 "Instance"
            ins(6, 1, 1, k(1)),    // GETTABLE R1 R1 K"new"
            insx(1, 2, 2),         // LOADK R2 "TextLabel"
            ins(28, 1, 2, 2),      // CALL R1 2 2
            insx(1, 1, 3),         // LOADK R1 "Frame"
            ins(9, 1, k(4), k(5)), // SETTABLE R1 K"Name" K"Credit"
            ins(9, 1, k(6), 0),    // SETTABLE R1 K"Parent" R0
            ins(30, 0, 1, 0),      // RETURN 0 1
        ];
        let mut chunk = Vec::new();
        chunk.extend_from_slice(b"\x1bLuaQ\x00\x01\x04\x08\x04\x08\x00");
        let put_int = |o: &mut Vec<u8>, v: i32| o.extend_from_slice(&v.to_le_bytes());
        let put_str = |o: &mut Vec<u8>, s: &str| {
            o.extend_from_slice(&((s.len() + 1) as u64).to_le_bytes());
            o.extend_from_slice(s.as_bytes());
            o.push(0);
        };
        put_str(&mut chunk, "=strroot");
        put_int(&mut chunk, 0);
        put_int(&mut chunk, 0);
        chunk.extend_from_slice(&[0, 0, 2, 4]); // nups, params, vararg, maxstack
        put_int(&mut chunk, code.len() as i32);
        for w in &code {
            chunk.extend_from_slice(&w.to_le_bytes());
        }
        put_int(&mut chunk, consts.len() as i32);
        for s in consts {
            chunk.push(4);
            put_str(&mut chunk, s);
        }
        for _ in 0..4 {
            put_int(&mut chunk, 0); // protos, lineinfo, locvars, upvalue names
        }

        let src = crate::decompile(&chunk).expect("decompile");
        assert!(!src.contains("invalid lvalue"), "write commented out:\n{src}");
        assert!(src.contains("(\"Frame\").Name = \"Credit\""), "{src}");
        assert!(src.contains("(\"Frame\").Parent = game"), "{src}");
        // The dead CALL stays as a call statement (no call dropped) and is
        // not bound to the writes (no fabricated `new.Name = ..`).
        assert!(src.contains("Instance.new(\"TextLabel\")"), "{src}");
        assert!(
            !src.lines().any(|l| l.contains(".Name = \"Credit\"") && !l.contains("(\"Frame\").Name")),
            "write re-rooted on something other than the string:\n{src}"
        );
        // Each `(`-led statement after another statement carries the `;`
        // disambiguator, or Luau would read it as a call on the line above.
        for line in src.lines().filter(|l| l.contains("(\"Frame\").")) {
            assert!(line.trim_start().starts_with(";("), "missing ';': {line}\n{src}");
        }
    }

    /// p6_w13 (08f2abac.luac, 552 sites): a transcoded 5.1 chunk is an exact
    /// decode, so `SUB A=0 B=R0 C=R0` is the statement `g = g - g`, not a
    /// misidentified passthrough opcode to drop behind a comment.
    /// ```text
    /// 0 GETGLOBAL 0 "g"   1 SUB 0 R0 R0   2 SETGLOBAL 0 "g"   3 RETURN 0 1
    /// ```
    #[test]
    fn self_arithmetic_in_a_lua51_chunk_is_a_real_statement() {
        fn ins(op: u32, a: u32, b: u32, c: u32) -> u32 {
            op | a << 6 | c << 14 | b << 23
        }
        fn insx(op: u32, a: u32, bx: u32) -> u32 {
            op | a << 6 | bx << 14
        }
        let code = [
            insx(5, 0, 0),    // GETGLOBAL R0 "g"
            ins(13, 0, 0, 0), // SUB R0 R0 R0
            insx(7, 0, 0),    // SETGLOBAL R0 "g"
            ins(30, 0, 1, 0), // RETURN 0 1
        ];
        let mut chunk = Vec::new();
        chunk.extend_from_slice(b"\x1bLuaQ\x00\x01\x04\x08\x04\x08\x00");
        let put_int = |o: &mut Vec<u8>, v: i32| o.extend_from_slice(&v.to_le_bytes());
        let put_str = |o: &mut Vec<u8>, s: &str| {
            o.extend_from_slice(&((s.len() + 1) as u64).to_le_bytes());
            o.extend_from_slice(s.as_bytes());
            o.push(0);
        };
        put_str(&mut chunk, "=selfarith");
        put_int(&mut chunk, 0);
        put_int(&mut chunk, 0);
        chunk.extend_from_slice(&[0, 0, 2, 2]); // nups, params, vararg, maxstack
        put_int(&mut chunk, code.len() as i32);
        for w in &code {
            chunk.extend_from_slice(&w.to_le_bytes());
        }
        put_int(&mut chunk, 1);
        chunk.push(4);
        put_str(&mut chunk, "g");
        for _ in 0..4 {
            put_int(&mut chunk, 0); // protos, lineinfo, locvars, upvalue names
        }

        let src = crate::decompile(&chunk).expect("decompile");
        assert!(!src.contains("lifter error"), "statement replaced by a comment:\n{src}");
        assert!(src.contains("g - g"), "g = g - g was dropped:\n{src}");
    }

    #[test]
    fn truncated_input_errors_not_panics() {
        let c = sample_chunk();
        for cut in 0..c.len() {
            let _ = parse(&c[..cut]);
        }
    }
}
