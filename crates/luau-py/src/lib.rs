// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 PumbaaDev - https://github.com/PumbaaDev/luau-decompiler

//! Python bindings for `luau-core`, imported as `luau_decompiler._native`.
//!
//! Every function copies its input into an owned buffer, releases the GIL and
//! runs the core on a dedicated thread with a large stack. Input is assumed
//! hostile: every decode runs under [`DecodeLimits::adversarial`] with a fresh
//! [`DecompileBudget`].

use std::any::Any;
use std::fmt::Display;

use luau_core::limits::{self, DecodeLimits, DecompileBudget};
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyMemoryView};

/// Largest bytecode input accepted.
const MAX_INPUT_BYTES: usize = DecodeLimits::adversarial().max_input_bytes;

/// Stack for the decode thread. The core recurses over proto and block nesting,
/// and a Python thread's stack is far smaller than the CLI batch workers' 32 MiB.
const WORKER_STACK_BYTES: usize = 32 * 1024 * 1024;

fn check_size(len: usize) -> PyResult<()> {
    if len > MAX_INPUT_BYTES {
        return Err(PyValueError::new_err(format!(
            "bytecode is {len} bytes; the limit is {MAX_INPUT_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Copy a `bytes`, `bytearray` or `memoryview` into an owned buffer. The size is
/// checked before anything is copied.
fn owned_input(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(bytes) = obj.cast::<PyBytes>() {
        let data = bytes.as_bytes();
        check_size(data.len())?;
        return Ok(data.to_vec());
    }
    if let Ok(array) = obj.cast::<PyByteArray>() {
        check_size(array.len())?;
        return Ok(array.to_vec());
    }
    if obj.cast::<PyMemoryView>().is_ok() {
        // `len()` counts items, not bytes, for a multi-byte format.
        check_size(obj.getattr("nbytes")?.extract()?)?;
        let copy = obj.call_method0("tobytes")?;
        let copy_bytes = copy.cast::<PyBytes>()?.as_bytes();
        // `nbytes` is read from the object, so check what was actually copied.
        check_size(copy_bytes.len())?;
        return Ok(copy_bytes.to_vec());
    }
    Err(PyTypeError::new_err(format!(
        "expected bytes, bytearray or memoryview, not {}",
        obj.get_type().name()?
    )))
}

fn panic_text(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown panic")
}

/// Run `job` under the adversarial caps and a fresh work budget, and cap the
/// text it returns. Both are thread-local, so call this on the decoding thread.
fn hardened<E, F>(input: &[u8], job: F) -> Result<String, String>
where
    E: Display,
    F: FnOnce(&[u8]) -> Result<String, E>,
{
    let caps = DecodeLimits::adversarial();
    limits::with_limits(caps, || {
        limits::check_input_limits(input).map_err(|err| err.to_string())?;
        let budget = DecompileBudget::new(caps.max_steps);
        let text = limits::with_budget(budget, || job(input)).map_err(|err| format!("{err:#}"))?;
        limits::check_output_limits(&text).map_err(|err| err.to_string())?;
        Ok(text)
    })
}

/// Run `job` over the input with the GIL released.
///
/// A core error becomes `ValueError`. A panic becomes `RuntimeError`, so it can
/// be caught with `except Exception` (PyO3's `PanicException` cannot).
fn run_core<E, F>(py: Python<'_>, data: Vec<u8>, job: F) -> PyResult<String>
where
    E: Display,
    F: FnOnce(&[u8]) -> Result<String, E> + Send,
{
    let outcome = py.detach(move || {
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("luau-decompiler".to_owned())
                .stack_size(WORKER_STACK_BYTES)
                .spawn_scoped(scope, move || hardened(&data, job))
                .map(|worker| worker.join())
        })
    });
    match outcome {
        Ok(Ok(Ok(text))) => Ok(text),
        Ok(Ok(Err(message))) => Err(PyValueError::new_err(message)),
        Ok(Err(payload)) => Err(PyRuntimeError::new_err(format!(
            "internal decompiler panic: {}",
            panic_text(payload.as_ref())
        ))),
        Err(err) => Err(PyRuntimeError::new_err(format!(
            "could not start the decompiler thread: {err}"
        ))),
    }
}

/// Validate the keyword options and build the core options from them.
///
/// Unknown values raise `ValueError`, so no option is ever silently ignored.
fn build_options(
    types: bool,
    types_env: &str,
    string_interp: Option<&str>,
    naming: &str,
) -> PyResult<luau_core::DecompileOptions<'static>> {
    let invalid = |e: &dyn Display| PyValueError::new_err(e.to_string());
    Ok(luau_core::DecompileOptions {
        types,
        types_env: types_env
            .parse::<luau_core::TypesEnv>()
            .map_err(|e| invalid(&e))?,
        string_interp: string_interp
            .map(str::parse::<luau_core::StringInterpMode>)
            .transpose()
            .map_err(|e| invalid(&e))?,
        naming: naming
            .parse::<luau_core::NamingMode>()
            .map_err(|e| invalid(&e))?,
        limits: DecodeLimits::adversarial(),
        ..luau_core::DecompileOptions::default()
    })
}

/// Decompile Luau bytecode into Luau source.
#[pyfunction]
#[pyo3(signature = (bytes, *, types=false, types_env="auto", string_interp=None, naming="default"))]
fn decompile(
    py: Python<'_>,
    bytes: &Bound<'_, PyAny>,
    types: bool,
    types_env: &str,
    string_interp: Option<&str>,
    naming: &str,
) -> PyResult<String> {
    let options = build_options(types, types_env, string_interp, naming)?;
    let data = owned_input(bytes)?;
    run_core(py, data, move |input| {
        luau_core::decompile_with_options(input, &options)
    })
}

/// Disassemble Luau bytecode into a readable listing.
#[pyfunction]
#[pyo3(signature = (bytes, show_debug=false))]
fn disassemble(py: Python<'_>, bytes: &Bound<'_, PyAny>, show_debug: bool) -> PyResult<String> {
    let data = owned_input(bytes)?;
    let options = luau_core::DecompileOptions {
        limits: DecodeLimits::adversarial(),
        ..luau_core::DecompileOptions::default()
    };
    run_core(py, data, move |input| {
        luau_core::disassemble_with_options(input, show_debug, &options)
    })
}

/// Control-flow graph of one function as a JSON document.
#[pyfunction]
#[pyo3(signature = (bytes, proto=0, max_blocks=1500))]
fn cfg_json(
    py: Python<'_>,
    bytes: &Bound<'_, PyAny>,
    proto: usize,
    max_blocks: usize,
) -> PyResult<String> {
    let data = owned_input(bytes)?;
    run_core(py, data, move |input| {
        luau_core::cfg_json(input, proto, max_blocks)
    })
}

/// Control-flow graph of one function in Graphviz DOT format.
#[pyfunction]
#[pyo3(signature = (bytes, proto=0, max_blocks=1500))]
fn cfg_dot(
    py: Python<'_>,
    bytes: &Bound<'_, PyAny>,
    proto: usize,
    max_blocks: usize,
) -> PyResult<String> {
    let data = owned_input(bytes)?;
    run_core(py, data, move |input| {
        luau_core::cfg_dot(input, proto, max_blocks)
    })
}

/// Control-flow graph of one function as a Mermaid flowchart.
#[pyfunction]
#[pyo3(signature = (bytes, proto=0, max_blocks=1500))]
fn cfg_mermaid(
    py: Python<'_>,
    bytes: &Bound<'_, PyAny>,
    proto: usize,
    max_blocks: usize,
) -> PyResult<String> {
    let data = owned_input(bytes)?;
    run_core(py, data, move |input| {
        luau_core::cfg_mermaid(input, proto, max_blocks)
    })
}

/// Native Luau bytecode decompiler, disassembler and control-flow graph export.
///
/// Use the `luau_decompiler` package rather than importing this module directly.
#[pymodule(name = "_native", gil_used = true)]
fn luau_decompiler(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    module.add_function(wrap_pyfunction!(decompile, module)?)?;
    module.add_function(wrap_pyfunction!(disassemble, module)?)?;
    module.add_function(wrap_pyfunction!(cfg_json, module)?)?;
    module.add_function(wrap_pyfunction!(cfg_dot, module)?)?;
    module.add_function(wrap_pyfunction!(cfg_mermaid, module)?)?;
    Ok(())
}
