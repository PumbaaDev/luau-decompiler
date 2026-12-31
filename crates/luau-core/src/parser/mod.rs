// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

pub mod alignment;
pub mod consensus;
pub mod fingerprint;
pub mod ground_truth;
pub mod known_shuffles;
pub mod lua51;
pub mod opcodes;
pub mod opmap;
pub mod opmap_db;
pub mod partial;
pub mod probe;
#[cfg(test)]
pub mod test_fixtures;
pub mod types;
pub mod v10plus;

use anyhow::{bail, Context, Result};
use crate::limits::{self, DecodeLimits, LimitError};
use types::*;

/// Bytes of string-table text the reader may copy into constants and debug
/// records, per input byte. A string reference costs one or two bytes of input
/// but copies the whole string, so without a cumulative cap a small chunk (one
/// long string, very many references) expands into hundreds of gigabytes.
const STRING_CLONE_PER_INPUT_BYTE: usize = 16;
/// Floor of that cap, so that small chunks are never near it.
const MIN_STRING_CLONE_BYTES: usize = 16 * 1024 * 1024;
/// Ceiling of that cap, whatever the input size.
const MAX_STRING_CLONE_BYTES: usize = 256 * 1024 * 1024;

/// An empty `Vec` with room for `capacity` elements, or an ordinary error where
/// `Vec::with_capacity` would abort the process.
fn reserved<T>(capacity: usize, what: &str) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(capacity)
        .map_err(|e| anyhow::anyhow!("cannot reserve memory for {capacity} {what}: {e}"))?;
    Ok(v)
}

/// The fewest bytes one proto can occupy in a container of `version`.
fn min_proto_bytes(version: u8) -> usize {
    // maxstack, params, upvalues, vararg; then one byte each for size_code,
    // size_k, size_p, line_defined, debug name, line-info flag, debug-info flag.
    let mut n = 11;
    if version >= 4 {
        n += 2; // flags, type-info size
    }
    if version == 11 {
        n += 1; // feedback slot count
    }
    if version >= 12 {
        n += 1; // proto size prefix
    }
    n
}

/// Main entry point: parse raw Luau bytecode into a Chunk
pub fn parse(data: &[u8]) -> Result<Chunk> {
    // Before any dispatch: the input cap covers the Lua 5.1 path too.
    limits::check_input_limits(data)?;
    // PUC-Rio Lua chunks start `\x1bLua`; read as Luau their ESC byte looks like
    // "version 27". Lua 5.1 is transcoded into this same model (canonical Luau
    // numbering); other Lua versions get a clear error from the same reader.
    if lua51::is_lua_signature(data) {
        return lua51::parse(data);
    }
    let mut reader = BytecodeReader::new(data);
    reader.read_chunk()
}

/// Low-level bytecode reader with cursor tracking
struct BytecodeReader<'a> {
    data: &'a [u8],
    offset: usize,
    limits: DecodeLimits,
    /// Instructions declared by the protos read so far.
    total_instructions: usize,
    /// String-table bytes copied so far, and the most this input may copy.
    cloned_bytes: usize,
    clone_cap: usize,
}

impl<'a> BytecodeReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            offset: 0,
            limits: limits::current_limits(),
            total_instructions: 0,
            cloned_bytes: 0,
            clone_cap: data
                .len()
                .saturating_mul(STRING_CLONE_PER_INPUT_BYTE)
                .clamp(MIN_STRING_CLONE_BYTES, MAX_STRING_CLONE_BYTES),
        }
    }

    /// An owned copy of a string-table entry, charged against the clone cap.
    fn copy_string(&mut self, s: &str) -> Result<String> {
        self.cloned_bytes = self.cloned_bytes.saturating_add(s.len());
        if self.cloned_bytes > self.clone_cap {
            return Err(anyhow::Error::new(LimitError::OutputTooLarge {
                len: self.cloned_bytes,
                max_output_bytes: self.clone_cap,
            })
            .context("string-table references expand past the copy cap"));
        }
        Ok(s.to_owned())
    }

    /// Bytes left to read.
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.offset)
    }

    /// The end offset of an `n`-byte read at the cursor, or an error when the
    /// input does not hold that many bytes. Checked, so a length read off the
    /// bytecode can never wrap the cursor (on 32-bit targets too).
    fn end_of(&self, n: usize, what: &str) -> Result<usize> {
        match self.offset.checked_add(n) {
            Some(end) if end <= self.data.len() => Ok(end),
            _ => Err(anyhow::Error::new(partial::Truncated(format!(
                "unexpected end of bytecode reading {} at offset {}",
                what, self.offset
            )))),
        }
    }

    /// A safe `Vec::with_capacity` hint for `count` elements that each occupy
    /// at least `min_bytes` of input.
    ///
    /// Every count in the format (strings, constants, instructions, protos,
    /// locals...) is read off the bytecode itself, so a malformed input can
    /// claim four billion of anything. Pre-allocating that asks the allocator
    /// for terabytes, and an allocation failure ABORTS the process, which no
    /// caller can catch. Capping the hint by what the remaining input could
    /// possibly hold changes nothing for valid bytecode (its counts are always
    /// backed by bytes) and turns a lying count into an ordinary
    /// end-of-input error when the loop runs out of bytes.
    fn capacity_for(&self, count: usize, min_bytes: usize) -> usize {
        count.min(self.remaining() / min_bytes.max(1))
    }

    fn read_byte(&mut self) -> Result<u8> {
        if self.offset >= self.data.len() {
            return Err(anyhow::Error::new(partial::Truncated(format!(
                "unexpected end of bytecode at offset {}",
                self.offset
            ))));
        }
        let b = self.data[self.offset];
        self.offset += 1;
        Ok(b)
    }

    fn read_u32(&mut self) -> Result<u32> {
        self.end_of(4, "u32")?;
        let val = u32::from_le_bytes([
            self.data[self.offset],
            self.data[self.offset + 1],
            self.data[self.offset + 2],
            self.data[self.offset + 3],
        ]);
        self.offset += 4;
        Ok(val)
    }

    fn read_f64(&mut self) -> Result<f64> {
        self.end_of(8, "f64")?;
        let val = f64::from_le_bytes([
            self.data[self.offset],
            self.data[self.offset + 1],
            self.data[self.offset + 2],
            self.data[self.offset + 3],
            self.data[self.offset + 4],
            self.data[self.offset + 5],
            self.data[self.offset + 6],
            self.data[self.offset + 7],
        ]);
        self.offset += 8;
        Ok(val)
    }

    fn read_f32(&mut self) -> Result<f32> {
        self.end_of(4, "f32")?;
        let val = f32::from_le_bytes([
            self.data[self.offset],
            self.data[self.offset + 1],
            self.data[self.offset + 2],
            self.data[self.offset + 3],
        ]);
        self.offset += 4;
        Ok(val)
    }

    /// Read a variable-length integer (LEB128-style encoding used by Luau)
    fn read_varint(&mut self) -> Result<u32> {
        let mut result: u32 = 0;
        let mut shift = 0u32;
        loop {
            let byte = self.read_byte()?;
            // A fifth continuation byte reaches shift 35. `wrapping_shl` is
            // exactly what `<<` has always done here in release builds (the
            // shift amount masked to 5 bits), so valid output is unchanged,
            // and a debug build no longer panics on the overlong varint.
            result |= ((byte & 0x7F) as u32).wrapping_shl(shift);
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 35 {
                bail!("varint too large at offset {}", self.offset);
            }
        }
        Ok(result)
    }

    /// Read a 64-bit variable-length integer (LEB128-style). Used by the
    /// LBC_CONSTANT_INTEGER magnitude (v8+) and the per-proto `cost` field
    /// (v12+), both of which the Luau VM reads with `readVarInt64`.
    fn read_varint64(&mut self) -> Result<u64> {
        let mut result: u64 = 0;
        let mut shift = 0u32;
        loop {
            let byte = self.read_byte()?;
            result |= ((byte & 0x7F) as u64) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift > 63 {
                bail!("varint64 too large at offset {}", self.offset);
            }
        }
        Ok(result)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.end_of(n, &format!("{} bytes", n))?;
        let slice = &self.data[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    /// Read the string table used by the bytecode
    fn read_string_table(&mut self) -> Result<Vec<String>> {
        let count = self.read_varint()? as usize;
        // Each entry is at least its one-byte length varint.
        let mut strings = reserved(self.capacity_for(count, 1), "strings")?;
        for _ in 0..count {
            let len = self.read_varint()? as usize;
            let bytes = self.read_bytes(len)?;
            // Luau strings can contain arbitrary bytes, but we try UTF-8
            let s = String::from_utf8_lossy(bytes).into_owned();
            strings.push(s);
        }
        Ok(strings)
    }

    /// Read a string reference (index into string table, 0 = none)
    fn read_string_ref(&mut self, strings: &[String]) -> Result<Option<String>> {
        let idx = self.read_varint()? as usize;
        if idx == 0 {
            return Ok(None);
        }
        Ok(Some(match strings.get(idx - 1) {
            Some(s) => self.copy_string(s)?,
            None => format!("<invalid_string_{}>", idx),
        }))
    }

    /// Read a single constant from the constant table
    fn read_constant(&mut self, strings: &[String], version: u8) -> Result<Constant> {
        let tag = self.read_byte()?;
        match tag {
            0 => Ok(Constant::Nil),
            1 => {
                let val = self.read_byte()?;
                Ok(Constant::Boolean(val != 0))
            }
            2 => {
                let val = self.read_f64()?;
                Ok(Constant::Number(val))
            }
            3 => {
                // String reference
                let idx = self.read_varint()? as usize;
                let s = match strings.get(idx.wrapping_sub(1)) {
                    Some(s) => self.copy_string(s)?,
                    None => format!("<invalid_string_{}>", idx),
                };
                Ok(Constant::String(s))
            }
            4 => {
                // Import - encoded as a u32 with packed path
                let val = self.read_u32()?;
                Ok(Constant::Import(val))
            }
            5 => {
                // LBC_CONSTANT_TABLE - basic form: just a list of key constant
                // indices. Each field is initialized to nil / 0.0 at runtime,
                // and SETTABLEKS instructions fill in the values afterwards.
                let len = self.read_varint()? as usize;
                let mut entries = Vec::with_capacity(self.capacity_for(len, 1));
                for _ in 0..len {
                    let key = self.read_varint()? as i32;
                    entries.push((key, None));
                }
                Ok(Constant::Table(entries))
            }
            6 => {
                // Closure - proto index
                let idx = self.read_varint()?;
                Ok(Constant::Closure(idx))
            }
            7 if version >= 5 => {
                // Vector constant (4 floats, but typically 3 used + padding)
                let x = self.read_f32()?;
                let y = self.read_f32()?;
                let z = self.read_f32()?;
                let w = self.read_f32()?;
                Ok(Constant::Vector(x, y, z, w))
            }
            8 if version >= 7 => {
                // LBC_CONSTANT_TABLE_WITH_CONSTANTS (bytecode v7+):
                // Compile-time-initialized table template. Per entry the
                // compiler writes a varint key constant index followed by
                // a *fixed* little-endian int32 value constant index
                // (or -1 for nil). The Luau VM code is in lvmload.cpp:
                //   int key = readVarInt(...);
                //   int32_t constantIdx = read<int32_t>(...);
                // Without handling the int32, the parser advances by the
                // wrong number of bytes and every subsequent constant /
                // proto member is misaligned - and all named-field table
                // literals decompile as empty `{}`.
                let len = self.read_varint()? as usize;
                // varint key (>= 1 byte) + fixed int32 value index.
                let mut entries = Vec::with_capacity(self.capacity_for(len, 5));
                for _ in 0..len {
                    let key = self.read_varint()? as i32;
                    let constant_idx = self.read_u32()? as i32; // int32, -1 == nil
                    let value = if constant_idx >= 0 {
                        Some(constant_idx)
                    } else {
                        None
                    };
                    entries.push((key, value));
                }
                Ok(Constant::Table(entries))
            }
            9 if version >= 8 => {
                // LBC_CONSTANT_INTEGER (bytecode v8+): a sign byte followed by
                // a varint64 magnitude. The Luau VM stores this as a 64-bit
                // integer; we surface it as a Number, which is faithful for the
                // integer values real code uses (only lossy above 2^53, which
                // does not occur in practice). This matches how the value is
                // consumed downstream and avoids a new Constant variant.
                let is_negative = self.read_byte()? != 0;
                let magnitude = self.read_varint64()?;
                let value = if is_negative {
                    -(magnitude as i128) as f64
                } else {
                    magnitude as f64
                };
                Ok(Constant::Number(value))
            }
            10 if version >= 10 => {
                // LBC_CONSTANT_CLASS_SHAPE (bytecode v10+, Luau Classes): a
                // class-name const index, property count, method count, then
                // one member-name const index per (property + method). Luau
                // classes never appear in the Roblox corpus; we parse the exact
                // byte layout to stay in sync and surface the constant as Nil.
                let _classname_idx = self.read_varint()?;
                // Experimental classes bytecode (version 100, the layout in
                // docs/upstream_luau/lvmload.cpp): two bytes of private-member
                // counts precede the varint counts, and only the PUBLIC member
                // names are serialised. v10-v14 keep the original v10 layout.
                let (num_private_fields, num_private_methods) = if version == 100 {
                    (self.read_byte()? as usize, self.read_byte()? as usize)
                } else {
                    (0, 0)
                };
                let num_properties = self.read_varint()? as usize;
                let num_methods = self.read_varint()? as usize;
                let num_members = num_properties
                    .checked_add(num_methods)
                    .and_then(|n| n.checked_sub(num_private_fields))
                    .and_then(|n| n.checked_sub(num_private_methods));
                let Some(num_members) = num_members else {
                    bail!(
                        "class shape member count is inconsistent at offset {}",
                        self.offset
                    );
                };
                for _ in 0..num_members {
                    let _member_idx = self.read_varint()?;
                }
                Ok(Constant::Nil)
            }
            11 if version >= 13 => {
                // LBC_CONSTANT_VECTORD (bytecode v13+): double-precision vector
                // (4 f64 components). We narrow to the existing f32 Vector
                // representation, which is faithful for the values Luau vectors
                // actually hold.
                let x = self.read_f64()? as f32;
                let y = self.read_f64()? as f32;
                let z = self.read_f64()? as f32;
                let w = self.read_f64()? as f32;
                Ok(Constant::Vector(x, y, z, w))
            }
            _ => {
                bail!(
                    "unknown constant tag {} at offset {} (version {})",
                    tag,
                    self.offset,
                    version
                );
            }
        }
    }

    /// Read a single function prototype
    fn read_proto(&mut self, strings: &[String], version: u8) -> Result<Proto> {
        // v12+ prepends each proto with its total size in bytes (a varint),
        // making each proto self-framing. After parsing the body we seek to
        // `proto_start + proto_size`, which resynchronises past any trailing
        // per-proto section we do not model. Recorded now, applied at the end.
        let proto_size = if version >= 12 {
            Some(self.read_varint()? as usize)
        } else {
            None
        };
        let proto_start = self.offset;

        let max_stack_size = self.read_byte()?;
        let num_params = self.read_byte()?;
        let num_upvalues = self.read_byte()?;
        let is_vararg = self.read_byte()? != 0;

        // Version 4+ has flags
        let flags = if version >= 4 { self.read_byte()? } else { 0 };

        // Type info (version 4+ with types)
        let typeinfo = if version >= 4 {
            let typesize = self.read_varint()? as usize;
            if typesize > 0 {
                Some(self.read_bytes(typesize)?.to_vec())
            } else {
                None
            }
        } else {
            None
        };

        // Instructions
        let size_code = self.read_varint()? as usize;
        // Order matters. A count the input cannot back stays a truncation
        // error (tolerant mode salvages those); a backed count is then held to
        // the per-proto and cumulative caps before anything is allocated.
        self.end_of(size_code.saturating_mul(4), "instructions")?;
        limits::check_proto_limits(size_code, 0)?;
        self.total_instructions = self.total_instructions.saturating_add(size_code);
        if self.total_instructions > self.limits.max_total_instructions {
            return Err(anyhow::Error::new(LimitError::TooManyInstructions {
                count: self.total_instructions,
                max: self.limits.max_total_instructions,
            })
            .context("cumulative instruction count exceeds max_total_instructions"));
        }
        let mut code = reserved(self.capacity_for(size_code, 4), "instructions")?;
        for _ in 0..size_code {
            code.push(self.read_u32()?);
        }

        // v10+ (opt-in) call-feedback opcode normalisation. When call feedback is
        // enabled, the Luau compiler emits CALLFB (opcode 87 = CALL plus one
        // feedback-slot aux word) in place of CALL. The lifter uses the
        // Roblox-canonical opcode map, where 87 is BNOT (no aux), so an
        // un-normalised CALLFB desyncs the instruction stream into plausible
        // garbage. Rewrite each CALLFB to a plain CALL (identical A/B/C operands)
        // and neutralise its feedback aux to a NOP, preserving every instruction
        // offset. Only opcode 87 diverges for this producer -- verified: the
        // feedback-off output of the same source decodes correctly, so every
        // other opcode's length already matches the map. Guarded by version >= 10,
        // so v3-9 (the whole corpus) is byte-identical and cannot regress.
        //
        // This whole fixup assumes UPSTREAM (unshuffled) opcode numbering. Roblox
        // ships v12 to the live client with SHUFFLED opcodes that the opmap DB
        // un-shuffles downstream, so raw opcode 84/87/etc. are NOT the upstream
        // class/CALLFB opcodes there (84 is BAND). Set LUAU_V10PLUS_RAW when the
        // opcodes are shuffled Roblox bytecode (an opmap DB will interpret them):
        // the upstream fixup is skipped and the raw code passes through untouched.
        // Environment first, then a per-call policy (see `v10plus`).
        let raw_v10plus = v10plus::raw_v10plus();
        if version >= 10 && !raw_v10plus {
            const LOP_CALL: u32 = 21;
            const LOP_CALLFB: u8 = 87;
            const LOP_FASTPCALL: u8 = 89;
            const LOP_FASTCALL: u32 = 68;
            let mut j = 0;
            while j < code.len() {
                let raw = (code[j] & 0xFF) as u8;
                match raw {
                    LOP_CALLFB => {
                        code[j] = (code[j] & 0xFFFF_FF00) | LOP_CALL; // CALLFB -> CALL
                        if j + 1 < code.len() {
                            code[j + 1] = 0; // feedback aux word -> NOP
                        }
                        j += 2;
                        continue;
                    }
                    // The other upstream opcodes in the 84-90 range carry an aux
                    // word upstream but are read as no-aux bitwise ops by the
                    // Roblox map (SETUDATAKS 84, NAMECALLUDATA 85, NEWCLASSMEMBER
                    // 86, CMPPROTO 88, NEWCLASS 90). They belong to
                    // Luau classes / typed-userdata / proto-compare, none of which
                    // occur in ordinary game code. We do not model them, and a
                    // no-aux walk over them would desync into garbage -- so refuse
                    // cleanly rather than emit plausible-but-wrong output.
                    // FASTPCALL (89) has FASTCALL's layout and no aux word: rewrite
                    // it to FASTCALL (68) so the lifter skips it like any fastcall.
                    LOP_FASTPCALL => {
                        code[j] = (code[j] & 0xFFFF_FF00) | LOP_FASTCALL;
                        j += 1;
                    }
                    // Every other upstream opcode (userdata-KS 83-85, class
                    // opcodes 86 / 90-94, CMPPROTO 88) is left in UPSTREAM
                    // numbering for `OpcodeMap::upstream_luau` to translate.
                    // The walk must skip AUX words by the UPSTREAM layout
                    // (BytecodeUtils.h getOpLength), or an AUX word whose low
                    // byte happens to be 87 / 89 would be rewritten as code.
                    _ => {
                        let internal = opmap::OpcodeMap::upstream_luau_to_internal(raw);
                        j += if internal != 255
                            && crate::parser::opcodes::LuauOpcode::from_u8(internal).has_aux()
                        {
                            2
                        } else {
                            1
                        };
                    }
                }
            }
        }

        // Constants
        let size_k = self.read_varint()? as usize;
        limits::check_proto_limits(size_code, size_k)?;
        let mut constants = reserved(self.capacity_for(size_k, 1), "constants")?;
        for _ in 0..size_k {
            constants.push(self.read_constant(strings, version)?);
        }

        // Child proto references
        let size_p = self.read_varint()? as usize;
        let mut child_protos = Vec::with_capacity(self.capacity_for(size_p, 1));
        for _ in 0..size_p {
            child_protos.push(self.read_varint()?);
        }

        // Line defined
        let line_defined = self.read_varint()?;

        // Debug name
        let debug_name = self.read_string_ref(strings)?;

        // Line info (optional)
        let line_info = if self.read_byte()? != 0 {
            let linegaplog2 = self.read_byte()?;
            if linegaplog2 >= 32 {
                anyhow::bail!("invalid linegaplog2 value {} (must be < 32)", linegaplog2);
            }

            // Read line offsets (one per instruction, encoded as deltas)
            let mut intervals = Vec::with_capacity(self.capacity_for(size_code, 1));
            for _ in 0..size_code {
                intervals.push(self.read_byte()? as i8 as i32);
            }

            // Read absolute line positions at intervals. The VM computes
            // `((sizecode - 1) >> linegaplog2) + 1` in signed int, which is 0
            // for an empty proto. Unsigned `size_code - 1` underflowed there
            // and asked the allocator for ~2^61 bytes: an uncatchable abort on
            // a 431-byte input. No code means no intervals.
            let interval_size = match size_code.checked_sub(1) {
                Some(last) => (last >> linegaplog2 as usize) + 1,
                None => 0,
            };
            let mut abs_lines = Vec::with_capacity(self.capacity_for(interval_size, 4));
            for _ in 0..interval_size {
                abs_lines.push(self.read_u32()? as i32);
            }

            // Reconstruct full line info
            let mut lines = Vec::with_capacity(size_code);
            let gap = 1usize << linegaplog2 as usize;
            let mut current_line = 0i32;
            for i in 0..size_code {
                if i % gap == 0 {
                    current_line = abs_lines[i / gap];
                }
                // Wrapping, as release builds always did: a corrupt delta run
                // must not panic a debug build.
                current_line = current_line.wrapping_add(intervals[i]);
                lines.push(current_line);
            }

            Some(LineInfo {
                line_gap_log2: linegaplog2,
                lines,
            })
        } else {
            None
        };

        // Debug info (optional)
        let debug_info = if self.read_byte()? != 0 {
            // Local variables
            let size_locals = self.read_varint()? as usize;
            // name ref + start pc + end pc (varints) + register byte.
            self.end_of(size_locals.saturating_mul(4), "local variables")?;
            if size_locals > self.limits.max_constants {
                return Err(anyhow::Error::new(LimitError::TooManyConstants {
                    count: size_locals,
                    max: self.limits.max_constants,
                })
                .context("debug local table exceeds max_constants"));
            }
            let mut locals = reserved(self.capacity_for(size_locals, 4), "local variables")?;
            for _ in 0..size_locals {
                let name = self.read_string_ref(strings)?.unwrap_or_default();
                let start_pc = self.read_varint()?;
                let end_pc = self.read_varint()?;
                let reg = self.read_byte()?;
                locals.push(LocalVar {
                    name,
                    start_pc,
                    end_pc,
                    reg,
                });
            }

            // Upvalue names
            let size_upvalues = self.read_varint()? as usize;
            self.end_of(size_upvalues, "upvalue names")?;
            // A proto's upvalue count is one byte, so it cannot name more.
            if size_upvalues > usize::from(u8::MAX) {
                bail!(
                    "upvalue name count {} exceeds 255 at offset {}",
                    size_upvalues,
                    self.offset
                );
            }
            let mut upvalue_names =
                reserved(self.capacity_for(size_upvalues, 1), "upvalue names")?;
            for _ in 0..size_upvalues {
                upvalue_names.push(self.read_string_ref(strings)?.unwrap_or_default());
            }

            Some(DebugInfo {
                locals,
                upvalue_names,
            })
        } else {
            None
        };

        // Feedback-vector description. In v11 (which is NOT self-framing) it is
        // always present and must be consumed: a varint slot count, then per
        // slot a kind byte (LFT_CALLTARGET = 0) and a varint pc.
        //
        // In v12+ each proto is length-prefixed and the trailing feedback-vector
        // and cost-function sections are OPTIONAL - the Luau compiler emits them
        // only when call-feedback / cost modelling is enabled. Rather than model
        // exactly when each appears, we rely on the self-framing resync below to
        // jump to the precise proto boundary. Verified against v12 chunks
        // compiled with call-feedback both ON (sections present) and OFF
        // (sections absent); both parse to the exact end of file.
        if version == 11 {
            let feedback_slots = self.read_varint()?;
            for _ in 0..feedback_slots {
                let _kind = self.read_byte()?;
                let _pc = self.read_varint()?;
            }
        }

        // v12+ self-framing resync: jump to exactly the byte after this proto.
        // This is the same `offset = protoStartOffset + protoSize` the Luau VM
        // performs, and it absorbs any optional trailing section (feedback
        // vector, cost function) we intentionally skip.
        //
        // The declared size is bytecode, so it is checked before the cursor
        // moves: the parsed body must fit inside it (the optional sections
        // only ever FOLLOW the body), and the proto must end inside the input.
        // A size that pointed backwards would re-read bytes already consumed,
        // letting a small input fan out into quadratic work.
        if version >= 12 {
            if let Some(size) = proto_size {
                let end = proto_start
                    .checked_add(size)
                    .filter(|&end| end >= self.offset && end <= self.data.len());
                let Some(end) = end else {
                    bail!(
                        "proto size {} at offset {} does not frame its body \
                         (body ends at {}, input is {} bytes)",
                        size,
                        proto_start,
                        self.offset,
                        self.data.len()
                    );
                };
                self.offset = end;
            }
        }

        Ok(Proto {
            max_stack_size,
            num_params,
            num_upvalues,
            is_vararg,
            flags,
            typeinfo,
            code,
            constants,
            child_protos,
            line_defined,
            debug_name,
            line_info,
            debug_info,
        })
    }

    /// Read the entire bytecode chunk
    fn read_chunk(&mut self) -> Result<Chunk> {
        // Version byte
        let version = self.read_byte().context("reading version byte")?;

        // Version 0 means the bytecode has a compilation error message
        if version == 0 {
            let len = self.read_varint()?;
            let msg = self.read_bytes(len as usize)?;
            let error_msg = String::from_utf8_lossy(msg);
            bail!("bytecode contains compilation error: {}", error_msg);
        }

        // The CONTAINER for v10-v14 is now implemented in read_proto (verified
        // against the VM loader VM/src/lvmload.cpp): v10 adds the
        // LBC_CONSTANT_CLASS_SHAPE constant kind; v11 adds a per-proto
        // feedback-vector description after debug info; v12 length-prefixes each
        // proto (self-framing) and may serialise a cost function when the proto
        // is flagged LPF_INLINABLE; v13 adds LBC_CONSTANT_VECTORD. v3-v9 decode
        // is byte-identical (every new branch is guarded by version >= 11/12/13).
        //
        // BUT container support alone is NOT enough to DECODE v10+ safely. The
        // lifter models ROBLOX opcode semantics, and upstream Luau diverges in
        // opcode NUMBERING at >= 84: e.g. upstream CALLFB is 87, which the
        // Roblox map reads as BNOT. A v11/v12 chunk compiled with call feedback
        // ON therefore lifts to plausible-but-wrong code (measured 2026-09-21:
        // a call-heavy body collapsed to `local c = c .. c; return c`). There is
        // no reliable structural guard for this because the collision is with a
        // valid opcode. So by DEFAULT we still reject v10+ with a clear error
        // rather than emit garbage. Set LUAU_ALLOW_V10PLUS to opt in when you
        // know the input is safe (compiled with feedback OFF, or genuine Roblox
        // v10+ bytecode whose opcodes match the model) -- feedback-off v12
        // decompiles correctly, verified on multiple samples.
        // Environment first, then a per-call policy (see `v10plus`).
        let allow_v10plus = v10plus::allow_v10plus();
        let max_version = if allow_v10plus { 14 } else { 9 };
        // 100 is upstream's experimental classes version (LBC_VERSION_CLASSES):
        // the v14 container plus the class opcodes. Same opt-in as v10-v14.
        let is_classes_version = version == 100;
        if !((3..=max_version).contains(&version) || (allow_v10plus && is_classes_version)) {
            if (version >= 10 && version <= 14) || is_classes_version {
                bail!(
                    "bytecode version {} parses but the lifter models Roblox \
                     opcodes, which diverge from upstream at opcode >= 84 \
                     (e.g. upstream CALLFB 87 == Roblox BNOT 87); decoding a \
                     feedback-carrying chunk would emit plausible-but-wrong \
                     code. Set LUAU_ALLOW_V10PLUS=1 to force decode when the \
                     input is feedback-off or genuine Roblox v10+ bytecode.",
                    version
                );
            }
            bail!("unsupported bytecode version {} (expected 3-9)", version);
        }

        log::debug!("Bytecode version: {}", version);

        // Types encoding version (version 4+)
        let types_version = if version >= 4 { self.read_byte()? } else { 0 };
        log::debug!("Types encoding version: {}", types_version);

        // String table
        let strings = self.read_string_table().context("reading string table")?;
        log::debug!("String table: {} entries", strings.len());

        // Userdata type remapping (version 5+? - skip if present)
        if version >= 5 {
            loop {
                let idx = self.read_byte()?;
                if idx == 0 {
                    break;
                }
                // Read and discard the string ref for this userdata type
                let _name = self.read_varint()?;
            }
        }

        // Function prototypes
        let proto_count = self.read_varint()? as usize;
        log::debug!("Proto count: {}", proto_count);
        limits::check_chunk_limits(self.data.len(), proto_count)?;

        let mut protos = reserved(
            self.capacity_for(proto_count, min_proto_bytes(version)),
            "protos",
        )?;
        for i in 0..proto_count {
            match self
                .read_proto(&strings, version)
                .with_context(|| format!("reading proto {}", i))
            {
                Ok(proto) => protos.push(proto),
                // Tolerant mode (best-effort decode of a cut/corrupt container):
                // keep every proto that was read completely, drop the damaged
                // tail, and say so. Only truncation-class failures qualify; a
                // structurally invalid proto still fails loudly.
                Err(e) if partial::tolerant() && !protos.is_empty() && partial::is_truncation(&e) => {
                    partial::note(format!(
                        "container is truncated or corrupt: {:#}; recovered {} of {} functions, \
                         the rest were dropped and the last recovered function is decompiled \
                         as the entry point",
                        e,
                        protos.len(),
                        proto_count
                    ));
                    let main_proto = (protos.len() - 1) as u32;
                    return Ok(Chunk { version, types_version, strings, protos, main_proto });
                }
                Err(e) => return Err(e),
            }
        }

        // Main function index
        let main_proto = match self.read_varint() {
            Ok(m) => m,
            Err(e) if partial::tolerant() && !protos.is_empty() && partial::is_truncation(&e) => {
                partial::note(format!(
                    "container ends before the main-function index ({}); all {} functions \
                     were read, the last one is decompiled as the entry point",
                    e,
                    protos.len()
                ));
                (protos.len() - 1) as u32
            }
            Err(e) => return Err(e),
        };
        log::debug!("Main proto index: {}", main_proto);

        Ok(Chunk {
            version,
            types_version,
            strings,
            protos,
            main_proto,
        })
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    fn varint(out: &mut Vec<u8>, mut v: u64) {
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

    /// A v5 chunk: `strings`, then `protos` copies of one proto body.
    fn chunk(strings: &[&[u8]], protos: usize, body: &[u8]) -> Vec<u8> {
        let mut v = vec![5, 1]; // version 5: the userdata remap list exists
        varint(&mut v, strings.len() as u64);
        for s in strings {
            varint(&mut v, s.len() as u64);
            v.extend_from_slice(s);
        }
        v.push(0); // userdata remap terminator
        varint(&mut v, protos as u64);
        for _ in 0..protos {
            v.extend_from_slice(body);
        }
        v.push(0); // main proto
        v
    }

    fn proto_body(code: usize, constant_refs: usize) -> Vec<u8> {
        let mut b = vec![0, 0, 0, 0, 0, 0]; // header + empty type info
        varint(&mut b, code as u64);
        b.extend(std::iter::repeat(0u8).take(code * 4));
        varint(&mut b, constant_refs as u64);
        for _ in 0..constant_refs {
            b.extend_from_slice(&[3, 1]); // string constant, string #1
        }
        b.extend_from_slice(&[0, 0, 0, 0, 0]); // children, line, name, line/debug info
        b
    }

    fn limit_error(err: &anyhow::Error) -> &LimitError {
        err.chain()
            .find_map(|e| e.downcast_ref::<LimitError>())
            .unwrap_or_else(|| panic!("not a limit error: {err:#}"))
    }

    #[test]
    fn string_clone_bomb_is_refused() {
        let long = vec![b'a'; 64 * 1024];
        // 400 references to 64 KiB is 25 MiB of copies from a 66 KiB chunk.
        let data = chunk(&[&long], 1, &proto_body(0, 400));
        let err = parse(&data).expect_err("bomb must be refused");
        assert!(matches!(limit_error(&err), LimitError::OutputTooLarge { .. }), "{err:#}");
        assert!(!partial::is_truncation(&err));
        // The same shape at an ordinary size still parses.
        let data = chunk(&[&long], 1, &proto_body(0, 4));
        assert_eq!(parse(&data).unwrap().protos[0].constants.len(), 4);
    }

    #[test]
    fn cumulative_instruction_cap_bites_across_protos() {
        let data = chunk(&[], 3, &proto_body(4, 0));
        assert!(parse(&data).is_ok());
        let tight = DecodeLimits {
            max_total_instructions: 10,
            ..DecodeLimits::default()
        };
        let err = limits::with_limits(tight, || parse(&data)).expect_err("12 > 10");
        assert!(
            matches!(limit_error(&err), LimitError::TooManyInstructions { count: 12, max: 10 }),
            "{err:#}"
        );
    }

    #[test]
    fn input_cap_covers_the_lua51_dispatch() {
        let tight = DecodeLimits {
            max_input_bytes: 8,
            ..DecodeLimits::default()
        };
        let data = b"\x1bLuaQ\x00\x01\x04\x08\x04\x08\x00".to_vec();
        let err = limits::with_limits(tight, || parse(&data)).expect_err("12 > 8");
        assert!(matches!(limit_error(&err), LimitError::InputTooLarge { .. }), "{err:#}");
    }
}
