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
//!   `HMODULE` is, so arithmetic on it works. But no reference count is kept:
//!   [`free_library`] cannot unload a module that was never loaded, and
//!   [`get_module_handle_ex_w`]'s `GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT`
//!   changes nothing because there is nothing to change.
//! - `LoadLibraryA` on a module the dump does not contain **fails the run**
//!   rather than returning `NULL` with `ERROR_MOD_NOT_FOUND`. Returning null
//!   would be faithful, and would also be the exact failure this whole task
//!   exists to eliminate: the guest would take its error path and produce a
//!   confidently wrong answer whose real cause — "the dump does not contain
//!   this DLL" — appears nowhere. `GetModuleHandleA`, whose *documented* purpose
//!   includes probing for a module that may be absent, returns null instead —
//!   and sets `ERROR_MOD_NOT_FOUND`, which the host does and this shim did not
//!   until the failure codes below were measured.
//!
//! # `LoadLibraryEx`, and why it really is a wrapper
//!
//! The tree implemented the *rarer* of the pair: 84 of the 101 binaries in the
//! coverage sample import `LoadLibraryExW` and 29 import `LoadLibraryW`. The
//! plan's judgement was that the `Ex` form is effectively a wrapper here, and
//! the host confirmed it in the one place it looked like it might not be:
//! `LoadLibraryExW(L"kernel32.dll", NULL, LOAD_LIBRARY_AS_DATAFILE)` on a
//! module that is **already loaded** returns the ordinary mapped base, not a
//! datafile handle with the low bit set. Every module this layer can resolve
//! is already loaded by construction — it came out of a dump — so the datafile
//! path is unreachable rather than ignored. The search-path flags select
//! between directories this layer does not have.
//!
//! `hFile` is the one argument that is not ignorable: the host answers `NULL`
//! with `ERROR_INVALID_PARAMETER` for any non-null value, and so does this.
//!
//! # `GetModuleHandleEx` is not a wrapper
//!
//! It returns `BOOL` through an out-parameter, and
//! `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` turns it into a *reverse* lookup —
//! which module owns this address? — that the CRT's own startup uses. So it
//! gets a real handler and a module→range walk over
//! [`ModuleInfo::base_address`](crate::ModuleInfo) and
//! [`size`](crate::ModuleInfo::size), and the failure paths were measured one
//! by one:
//!
//! | call | result | `GetLastError` |
//! |------|--------|----------------|
//! | a module that is not there | `FALSE`, `*out = NULL` | `ERROR_MOD_NOT_FOUND` |
//! | `phModule == NULL` | `FALSE`, nothing written | `ERROR_INVALID_PARAMETER` |
//! | `FROM_ADDRESS` with a null address | `FALSE`, `*out = NULL` | `ERROR_INVALID_PARAMETER` |
//! | `FROM_ADDRESS` outside every module | `FALSE`, `*out = NULL` | `ERROR_MOD_NOT_FOUND` |
//! | any flag bit outside `0x7` | `FALSE`, `*out = NULL` | `ERROR_INVALID_PARAMETER` |
//!
//! The `*out = NULL` on failure is the load-bearing half. A caller that checks
//! the out-parameter instead of the return value — and plenty do — reads a
//! stale stack slot if the shim leaves it alone, which is the same class of
//! bug as answering with the wrong base.

use remu64::{EmulatorError, Result};

use super::{ApiCall, ShimRefusalReason, WinEnvState, world};

/// `ERROR_MOD_NOT_FOUND`, what the host reports for every module lookup that
/// finds nothing — including `FreeLibrary` of a handle it never issued.
pub const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;

/// `ERROR_INVALID_PARAMETER`, for the argument-shape failures above.
pub const ERROR_INVALID_PARAMETER: u32 = 87;

/// `ERROR_INSUFFICIENT_BUFFER`, for a file name that was cut.
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// `GET_MODULE_HANDLE_EX_FLAG_PIN`.
pub const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x0000_0001;

/// `GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT`.
pub const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x0000_0002;

/// `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS`.
pub const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;

/// The only bits `GetModuleHandleEx` accepts. Measured: `0x80000000` alongside
/// a valid flag is `FALSE` + `ERROR_INVALID_PARAMETER`.
const GET_MODULE_HANDLE_EX_FLAGS: u32 = GET_MODULE_HANDLE_EX_FLAG_PIN
    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT
    | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS;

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

/// `HMODULE LoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags)`.
pub fn load_library_ex_a(call: &mut ApiCall<'_>) -> Result<u64> {
    if let Some(refusal) = check_load_library_ex_file(call)? {
        return Ok(refusal);
    }
    let pointer = call.arg(0)?;
    let name = call.read_c_string(pointer)?;
    resolve_required(call, &name)
}

/// `HMODULE LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags)`.
pub fn load_library_ex_w(call: &mut ApiCall<'_>) -> Result<u64> {
    if let Some(refusal) = check_load_library_ex_file(call)? {
        return Ok(refusal);
    }
    let pointer = call.arg(0)?;
    let name = call.read_wide_string(pointer)?;
    resolve_required(call, &name)
}

/// The one `LoadLibraryEx` argument that is not ignorable.
///
/// `hFile` is documented as reserved and must be `NULL`; the host answers
/// `NULL` + `ERROR_INVALID_PARAMETER` for anything else, measured. `Some(0)`
/// here means "return NULL now", `None` means carry on.
fn check_load_library_ex_file(call: &mut ApiCall<'_>) -> Result<Option<u64>> {
    if call.arg(1)? == 0 {
        return Ok(None);
    }
    call.set_last_error(ERROR_INVALID_PARAMETER)?;
    Ok(Some(0))
}

/// `BOOL FreeLibrary(HMODULE hLibModule)`.
///
/// Nothing is unloaded, because nothing was loaded: the module is in the dump
/// at the address the dump recorded, and unmapping it would destroy memory the
/// rest of the run needs. A handle this environment recognises therefore gets
/// `TRUE` — which is also what a real `FreeLibrary` returns while a reference
/// remains, so a guest cannot tell the two apart — and a handle it does not
/// gets `FALSE` with `ERROR_MOD_NOT_FOUND`, measured for both `NULL` and a
/// made-up value.
///
/// The refusal is the half that matters. 80 binaries call this, and a shim
/// that returned `TRUE` for any pointer at all would tell a guest it had
/// released something that was never there.
pub fn free_library(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg(0)?;
    if handle != 0
        && call
            .state()
            .modules
            .iter()
            .any(|module| module.base_address == handle)
    {
        return Ok(1);
    }
    call.set_last_error(ERROR_MOD_NOT_FOUND)?;
    Ok(0)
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
    resolve_reporting_absence(call, &name)
}

/// `HMODULE GetModuleHandleW(LPCWSTR lpModuleName)`.
pub fn get_module_handle_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let pointer = call.arg(0)?;
    if pointer == 0 {
        return Ok(main_module(call));
    }
    let name = call.read_wide_string(pointer)?;
    resolve_reporting_absence(call, &name)
}

/// `BOOL GetModuleHandleExA(DWORD dwFlags, LPCSTR lpModuleName, HMODULE *phModule)`.
pub fn get_module_handle_ex_a(call: &mut ApiCall<'_>) -> Result<u64> {
    get_module_handle_ex(call, false)
}

/// `BOOL GetModuleHandleExW(DWORD dwFlags, LPCWSTR lpModuleName, HMODULE *phModule)`.
pub fn get_module_handle_ex_w(call: &mut ApiCall<'_>) -> Result<u64> {
    get_module_handle_ex(call, true)
}

/// Both widths of `GetModuleHandleEx`, since only the string read differs.
fn get_module_handle_ex(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let flags = call.arg_u32(0)?;
    let name_or_address = call.arg(1)?;
    let out = call.arg(2)?;

    // Measured first, because the host checks it first: a null out-parameter
    // fails without writing anything, so there is nothing to null out.
    if out == 0 {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }

    let fail = |call: &mut ApiCall<'_>, code: u32| -> Result<u64> {
        call.write_pointer(out, 0)?;
        call.set_last_error(code)?;
        Ok(0)
    };

    if flags & !GET_MODULE_HANDLE_EX_FLAGS != 0 {
        return fail(call, ERROR_INVALID_PARAMETER);
    }

    let base = if flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS != 0 {
        if name_or_address == 0 {
            return fail(call, ERROR_INVALID_PARAMETER);
        }
        module_containing(call.state(), name_or_address)
    } else if name_or_address == 0 {
        Some(main_module(call))
    } else {
        let name = if wide {
            call.read_wide_string(name_or_address)?
        } else {
            call.read_c_string(name_or_address)?
        };
        resolve_optional(call, &name)?
    };

    match base {
        Some(base) => {
            call.write_pointer(out, base)?;
            Ok(1)
        }
        None => fail(call, ERROR_MOD_NOT_FOUND),
    }
}

/// The module whose mapped range contains `address` — the reverse lookup
/// `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` asks for, and the one
/// `RtlLookupFunctionEntry` ([`super::unwind`]) starts from: which image's
/// `.pdata` a `ControlPc` is to be looked up in is this question.
///
/// A module the dump recorded with a zero `size` can only match at its exact
/// base, which is a narrower answer than Windows would give and the safe
/// direction: it fails to find a module rather than claiming an address
/// belongs to one whose extent nobody wrote down.
pub(super) fn module_containing(state: &WinEnvState, address: u64) -> Option<u64> {
    state
        .modules
        .iter()
        .find(|module| {
            address == module.base_address
                || (address > module.base_address && address - module.base_address < module.size)
        })
        .map(|module| module.base_address)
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
    let (module, pointer) = (call.arg(0)?, call.arg(1)?);
    let name = match pointer {
        0..0x1_0000 => format!("#{pointer}"),
        _ => call.read_c_string(pointer)?,
    };
    let found = function(call, module, &name)?;
    if found == 0 {
        call.set_last_error(ERROR_PROC_NOT_FOUND)?;
    }
    Ok(found)
}

/// Where `name`, or `#` and its number, of `module` is; 0 if it has none.
pub(super) fn function(call: &mut ApiCall<'_>, module: u64, name: &str) -> Result<u64> {
    if let Some(found) = world::export(call, module, name)? {
        return Ok(found);
    }

    // The Win32 convention: a "pointer" whose high 48 bits are zero is an
    // ordinal, not a string.
    if let Some(ordinal) = name.strip_prefix('#') {
        return Err(call.fail(format!(
            "resolution by ordinal (#{}) needs a real export directory, which an emulated import \
             table does not have",
            ordinal
        )));
    }

    let address = match call.state().trampolines.address_of(name) {
        Some(address) => Ok(address),
        None if call.state().run_records.assist.is_some() => {
            call.state_mut().trampolines.reserve(name, None)
        }
        None => Err(EmulatorError::HookError(format!(
            "GetProcAddress: no emulated import named `{}` — register it with \
             WindowsEnvironment::register, or declare it so the call itself is what fails",
            name
        ))),
    }?;
    let state = call.state_mut();
    if let Some(module) = state.modules.iter().find(|m| m.base_address == module) {
        let library = module.name.rsplit(['\\', '/']).next().unwrap_or_default();
        state.run_records.bind_library(address, library);
    }
    Ok(address)
}

/// `PVOID RtlPcToFileHeader(PVOID PcValue, PVOID *BaseOfImage)`.
pub fn rtl_pc_to_file_header(call: &mut ApiCall<'_>) -> Result<u64> {
    let (pc, to) = (call.arg(0)?, call.arg(1)?);
    let mut modules = call.state().modules.iter();
    let base = modules
        .find(|module| pc.wrapping_sub(module.base_address) < module.size)
        .map_or(0, |module| module.base_address);
    call.write_pointer(to, base)?;
    Ok(base)
}

/// `DWORD GetModuleFileNameA(HMODULE hModule, LPSTR lpFilename, DWORD nSize)`.
pub fn get_module_file_name_a(call: &mut ApiCall<'_>) -> Result<u64> {
    module_file_name(call, 0, false)
}

/// `DWORD GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize)`.
pub fn get_module_file_name_w(call: &mut ApiCall<'_>) -> Result<u64> {
    module_file_name(call, 0, true)
}

/// The answer is always `C:\` and the module's file name: a directory of the
/// machine rdex runs on must not reach the guest. `first` is the module's argument.
pub(super) fn module_file_name(call: &mut ApiCall<'_>, first: usize, wide: bool) -> Result<u64> {
    let (handle, buffer) = (call.arg(first)?, call.arg(first + 1)?);
    let size = call.arg_u32(first + 2)? as usize;
    let base = if handle == 0 {
        main_module(call)
    } else {
        handle
    };
    let modules = &call.state().modules;
    let Some(module) = modules.iter().find(|module| module.base_address == base) else {
        // The wide form leaves an empty string (measured).
        if wide && size != 0 {
            super::probe_work::write(call.engine(), buffer, &[0, 0])?;
        }
        call.set_last_error(ERROR_MOD_NOT_FOUND)?;
        return Ok(0);
    };
    let file = module.name.rsplit(['\\', '/']).next().unwrap_or_default();
    let path = format!("C:\\{file}");
    let units: Vec<u16> = if wide {
        path.encode_utf16().collect()
    } else {
        path.chars()
            .map(|c| {
                if c.is_ascii() {
                    c as u16
                } else {
                    u16::from(b'?')
                }
            })
            .collect()
    };
    let kept = units.len().min(size.saturating_sub(1));
    let width = if wide { 2 } else { 1 };
    let bytes: Vec<u8> = units[..kept]
        .iter()
        .chain([&0])
        .flat_map(|unit| unit.to_le_bytes().into_iter().take(width))
        .collect();
    if size != 0 {
        super::probe_work::write(call.engine(), buffer, &bytes)?;
    }
    if kept < units.len() {
        call.set_last_error(ERROR_INSUFFICIENT_BUFFER)?;
        return Ok(size as u64);
    }
    call.set_last_error(0)?;
    Ok(kept as u64)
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
    let base = load(call, name)?;
    if base == 0 {
        call.set_last_error(ERROR_MOD_NOT_FOUND)?;
    }
    Ok(base)
}

/// [`resolve_required`] without the last error; 0 if a simulated world has no such module.
pub(super) fn load(call: &mut ApiCall<'_>, name: &str) -> Result<u64> {
    match call.state().find_module(name) {
        Some(module) => {
            let base = module.base_address;
            world::note_module(call, base);
            Ok(base)
        }
        None => {
            if let Some(base) = world::missing_module(call, name) {
                return Ok(base);
            }
            let detail = format!(
                "the dump's module list has no `{}`. It holds: [{}]",
                name,
                call.state()
                    .modules
                    .iter()
                    .map(|module| module.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            Err(call.refuse(ShimRefusalReason::ModuleNotInProcess, detail))
        }
    }
}

/// Resolve a lookup name without assigning last error for an absent module.
pub(super) fn resolve_optional(call: &mut ApiCall<'_>, name: &str) -> Result<Option<u64>> {
    let found = call
        .state()
        .find_module(name)
        .map(|module| module.base_address);
    if let Some(base) = found {
        world::note_module(call, base);
    } else if let Some(base) = world::missing_module(call, name) {
        return Ok(Some(base).filter(|&base| base != 0));
    }
    if found.is_none() && crate::apiset::ApiSetMap::is_contract_name(name) {
        return Err(call.refuse(
            ShimRefusalReason::UnresolvedModuleName,
            "API-set contract cannot be resolved by the module-list lookup",
        ));
    }
    Ok(found)
}
/// Look up a module, reporting absence as `NULL` **with
/// `ERROR_MOD_NOT_FOUND`** the way `GetModuleHandle` does.
///
/// The last-error half was missing. `GetModuleHandleW` is documented as
/// returning `NULL` on failure and nothing else, so the shim returned nothing
/// else — but the host sets `ERROR_MOD_NOT_FOUND`, measured, and code that
/// probes for an optional module routinely reads it to tell "not loaded" from
/// "you passed me something malformed". A stale last error there is a wrong
/// answer arriving through the side door.
fn resolve_reporting_absence(call: &mut ApiCall<'_>, name: &str) -> Result<u64> {
    match resolve_optional(call, name)? {
        Some(base) => Ok(base),
        None => {
            call.set_last_error(ERROR_MOD_NOT_FOUND)?;
            Ok(0)
        }
    }
}
