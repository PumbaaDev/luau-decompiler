// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! WASM build of the decompiler for the web playground.
//!
//! The contract is `web/src/wasm/abi.ts` and `web/src/wasm/loader.ts`.
//! `abi` owns the raw exports and linear-memory handling; `wire` turns bytes
//! into the JSON documents and is target independent so it can be unit tested.

#[cfg(target_arch = "wasm32")]
mod abi;
#[cfg(any(target_arch = "wasm32", test))]
mod wire;
