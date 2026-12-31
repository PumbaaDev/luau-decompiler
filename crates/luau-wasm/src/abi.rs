// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Raw exports.
//!
//! Byte arguments arrive as `(ptr, len)` pairs the host filled after calling
//! `alloc`; they are only borrowed, and the host frees them. Every string
//! result is a fresh buffer returned as `ptr << 32 | len`, which the host
//! releases with `free`.

use std::alloc::{alloc, dealloc, Layout};
use std::ptr::{self, NonNull};
use std::sync::Once;

use crate::wire::{self, Graph};

/// Largest buffer the host may request through `alloc`.
const MAX_ALLOC_BYTES: u32 = 16 * 1024 * 1024;

#[link(wasm_import_module = "env")]
extern "C" {
    /// The host decodes `(ptr, len)` as the UTF-8 panic message.
    fn host_panic(ptr: *const u8, len: usize);
}

fn install_panic_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let message = info.to_string();
            // SAFETY: the pointer and length describe `message`, which lives
            // for the whole call.
            unsafe { host_panic(message.as_ptr(), message.len()) }
        }));
    });
}

/// Returns null when the request cannot be satisfied or exceeds
/// `MAX_ALLOC_BYTES`. A zero-length request gets a non-null dangling pointer,
/// because the host reads null as failure.
#[export_name = "alloc"]
pub extern "C" fn wire_alloc(len: u32) -> *mut u8 {
    if len > MAX_ALLOC_BYTES {
        return ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(len as usize, 1) else {
        return ptr::null_mut();
    };
    if layout.size() == 0 {
        return NonNull::dangling().as_ptr();
    }
    // SAFETY: the layout has a non-zero size.
    unsafe { alloc(layout) }
}

/// # Safety
///
/// `ptr` and `len` must be exactly one live buffer obtained from `alloc` or
/// returned by a `*_wire` export.
#[export_name = "free"]
pub unsafe extern "C" fn wire_free(ptr: *mut u8, len: u32) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // No allocation can have a length that does not form a layout.
    let Ok(layout) = Layout::from_size_align(len as usize, 1) else {
        return;
    };
    // SAFETY: per the contract above the buffer was allocated with this size
    // and alignment 1.
    unsafe { dealloc(ptr, layout) }
}

/// A null pointer, a zero length, and a range no slice can describe all give an
/// empty slice.
///
/// # Safety
///
/// Unless `len` is zero, `ptr` must point to `len` initialized bytes that stay
/// untouched for `'a`.
unsafe fn borrow<'a>(ptr: *const u8, len: u32) -> &'a [u8] {
    let len = len as usize;
    if ptr.is_null()
        || len == 0
        || len > isize::MAX as usize
        || (ptr as usize).checked_add(len).is_none()
    {
        return &[];
    }
    // SAFETY: non-null, the size fits in `isize` and the range does not wrap
    // (checked above); the caller guarantees the bytes are initialized and
    // stay untouched for `'a`.
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

/// Hand a string to the host. Ownership moves out until `free` is called.
fn pack(text: String) -> i64 {
    let bytes = Box::into_raw(text.into_bytes().into_boxed_slice());
    let len = bytes.len() as u64;
    let ptr = bytes as *mut u8 as usize as u64;
    ((ptr << 32) | len) as i64
}

/// # Safety
///
/// Both `(ptr, len)` pairs must describe initialized buffers.
#[no_mangle]
pub unsafe extern "C" fn decompile_wire(
    bytes_ptr: *const u8,
    bytes_len: u32,
    opts_ptr: *const u8,
    opts_len: u32,
) -> i64 {
    install_panic_hook();
    // SAFETY: guaranteed by the caller; neither slice outlives this call.
    let (bytecode, options) = unsafe { (borrow(bytes_ptr, bytes_len), borrow(opts_ptr, opts_len)) };
    pack(wire::decompile(bytecode, options))
}

/// # Safety
///
/// `(ptr, len)` must describe an initialized buffer.
unsafe fn graph_wire(ptr: *const u8, len: u32, proto: u32, max_blocks: u32, graph: Graph) -> i64 {
    install_panic_hook();
    // SAFETY: guaranteed by the caller; the slice does not outlive this call.
    let bytecode = unsafe { borrow(ptr, len) };
    pack(wire::cfg(bytecode, proto, max_blocks, graph))
}

/// # Safety
///
/// `(bytes_ptr, bytes_len)` must describe an initialized buffer.
#[no_mangle]
pub unsafe extern "C" fn cfg_json_wire(
    bytes_ptr: *const u8,
    bytes_len: u32,
    proto: u32,
    max_blocks: u32,
) -> i64 {
    // SAFETY: forwarded contract.
    unsafe { graph_wire(bytes_ptr, bytes_len, proto, max_blocks, Graph::Json) }
}

/// # Safety
///
/// `(bytes_ptr, bytes_len)` must describe an initialized buffer.
#[no_mangle]
pub unsafe extern "C" fn cfg_dot_wire(
    bytes_ptr: *const u8,
    bytes_len: u32,
    proto: u32,
    max_blocks: u32,
) -> i64 {
    // SAFETY: forwarded contract.
    unsafe { graph_wire(bytes_ptr, bytes_len, proto, max_blocks, Graph::Dot) }
}

/// # Safety
///
/// `(bytes_ptr, bytes_len)` must describe an initialized buffer.
#[no_mangle]
pub unsafe extern "C" fn cfg_mermaid_wire(
    bytes_ptr: *const u8,
    bytes_len: u32,
    proto: u32,
    max_blocks: u32,
) -> i64 {
    // SAFETY: forwarded contract.
    unsafe { graph_wire(bytes_ptr, bytes_len, proto, max_blocks, Graph::Mermaid) }
}

#[no_mangle]
pub extern "C" fn luau_wasm_version() -> i64 {
    install_panic_hook();
    pack(env!("CARGO_PKG_VERSION").to_owned())
}
