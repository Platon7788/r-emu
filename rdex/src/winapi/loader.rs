//! `LoadLibrary` / `GetModuleHandle` / `GetProcAddress`, resolved against the
//! dump.
//!
//! # What "loading" means here
//!
//! Nothing is loaded. The dump already contains every module that was mapped
//! when it was written, at the address it was mapped at, so `LoadLibraryA` is a
//! *lookup* over [`ProcessTrait::list_modules`](crate::ProcessTrait::list_modules)
//! and returns that address. This is right for the case that matters — dumped
//! code re-resolving a DLL it was already using — and wrong for a module the
//! process never had, which is exactly the case that fails loudly.
//!
//! ## Divergence from Windows
//!
//! - The returned `HMODULE` is the module's base address, which is what a real
//!   `HMODULE` is, so arithmetic on it works. But no reference count is kept
//!   and `FreeLibrary` is not implemented: a module cannot be unloaded because
//!   it was never loaded.
//! - `LoadLibraryA` on a module the dump does not contain **fails the run**
//!   rather than returning `NULL` with `ERROR_MOD_NOT_FOUND`. Returning null
//!   would be faithful, and would also be the exact failure this whole task
//!   exists to eliminate: the guest would take its error path and produce a
//!   confidently wrong answer whose real cause — "the dump does not contain
//!   this DLL" — appears nowhere. `GetModuleHandleA`, whose *documented* purpose
//!   includes probing for a module that may be absent, returns null instead.

use remu64::{EmulatorError, Result};

use super::ApiCall;

/// `HMODULE LoadLibraryA(LPCSTR lpLibFileName)`.
pub fn load_library_a(call: &mut ApiCall<'_>) -> Result<u64> {
    let pointer = call.arg(0)?;
    let name = call.read_c_string(pointer)?;
    resolve_required(call, &name)
}

/// `HMODULE LoadLibraryW(LPCWSTR lpLibFileName)`.
pub fn load_library_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let pointer = call.arg(0)?;
    let name = call.read_wide_string(pointer)?;
    resolve_required(call, &name)
}

/// `HMODULE GetModuleHandleA(LPCSTR lpModuleName)`.
///
/// A null name asks for the main executable, which is the first module in a
/// minidump's module list by definition.
pub fn get_module_handle_a(call: &mut ApiCall<'_>) -> Result<u64> {
    let pointer = call.arg(0)?;
    if pointer == 0 {
        return Ok(main_module(call));
    }
    let name = call.read_c_string(pointer)?;
    Ok(resolve_optional(call, &name))
}

/// `HMODULE GetModuleHandleW(LPCWSTR lpModuleName)`.
pub fn get_module_handle_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let pointer = call.arg(0)?;
    if pointer == 0 {
        return Ok(main_module(call));
    }
    let name = call.read_wide_string(pointer)?;
    Ok(resolve_optional(call, &name))
}

/// `FARPROC GetProcAddress(HMODULE hModule, LPCSTR lpProcName)`.
///
/// Returns the export's **trampoline** address, not an address inside the
/// module. That is the point of the emulated-import mechanism: the guest gets a
/// real, callable, non-null pointer, and calling it lands in the Rust handler.
///
/// ## Divergence from Windows
///
/// - `hModule` is ignored. An emulated import is registered by name only, and
///   the environment does not model which DLL exports what. Two modules
///   exporting the same name would collide; none of the APIs implemented here
///   do.
/// - An export with no registered handler and no [`declare`] fails loudly
///   naming it, rather than returning `NULL` — the same argument as
///   `LoadLibraryA` above. A caller that wants the guest's null path exercised
///   can say so by not declaring the import and catching the error, or model
///   the absence deliberately with its own handler.
/// - Resolution by ordinal (`lpProcName` below `0x10000`) is refused. An
///   ordinal only means something against a real export directory, which this
///   layer does not have, and mapping it to *some* API would be a guess.
///
/// [`declare`]: super::WindowsEnvironment::declare
pub fn get_proc_address(call: &mut ApiCall<'_>) -> Result<u64> {
    let pointer = call.arg(1)?;

    // The Win32 convention: a "pointer" whose high 48 bits are zero is an
    // ordinal, not a string.
    if pointer < 0x1_0000 {
        return Err(call.fail(format!(
            "resolution by ordinal (#{}) needs a real export directory, which an emulated import \
             table does not have",
            pointer
        )));
    }

    let name = call.read_c_string(pointer)?;
    match call.state().trampolines.address_of(&name) {
        Some(address) => Ok(address),
        None => Err(EmulatorError::HookError(format!(
            "GetProcAddress: no emulated import named `{}` — register it with \
             WindowsEnvironment::register, or declare it so the call itself is what fails",
            name
        ))),
    }
}

/// The module list's first entry, which a minidump writes as the process image.
fn main_module(call: &mut ApiCall<'_>) -> u64 {
    call.state()
        .modules
        .first()
        .map_or(0, |module| module.base_address)
}

/// Look up a module, failing the run if the dump does not have it.
fn resolve_required(call: &mut ApiCall<'_>, name: &str) -> Result<u64> {
    match call.state().find_module(name) {
        Some(module) => Ok(module.base_address),
        None => Err(EmulatorError::HookError(format!(
            "{}: the dump's module list has no `{}`. It holds: [{}]",
            call.name,
            name,
            call.state()
                .modules
                .iter()
                .map(|module| module.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Look up a module, reporting absence as `NULL` the way `GetModuleHandle`
/// documents.
fn resolve_optional(call: &mut ApiCall<'_>, name: &str) -> u64 {
    call.state()
        .find_module(name)
        .map_or(0, |module| module.base_address)
}
