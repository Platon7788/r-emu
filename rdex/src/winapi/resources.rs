//! `FindResource` / `LoadResource` / `SizeofResource` / `LockResource` /
//! `FreeResource`, answered from the resource directory of the module the
//! guest names, walked in guest memory.
//!
//! # What these return, and why nothing is invented
//!
//! Every value here is an address inside a mapped module, computed the way
//! Windows computes it, so a guest that does arithmetic on one gets the same
//! bytes it would get on the real machine:
//!
//! | call | returns | which is |
//! |---|---|---|
//! | `FindResource[Ex][A/W]` | `HRSRC` | the guest address of the `IMAGE_RESOURCE_DATA_ENTRY` — what Windows returns, not an opaque handle |
//! | `LoadResource` | `HGLOBAL` | `base + entry.OffsetToData`: the address of the bytes |
//! | `LockResource` | `LPVOID` | its argument — `HGLOBAL` has been a pointer since Win32 |
//! | `SizeofResource` | `DWORD` | `entry.Size` |
//! | `FreeResource` | `BOOL` | `0` — documented as obsolete, and `0` is "success" for it |
//!
//! The tree is walked by [`crate::pe_resources::walk_resource_directory`], the
//! same walker the file-side reader uses, reading through the engine's memory
//! at the module base rather than through a slice. That is deliberate: a
//! second parser here would be a second place for the format's three lies
//! (root-relative offsets versus one RVA, the depth, the loop) to be told
//! differently, and `rdex/tests/pe_resources_host_oracle.rs` compares this
//! shim, the reader and the host's own loader on the same DLLs.
//!
//! # The language a `FindResourceW` asks for
//!
//! Windows substitutes the calling thread's UI language and then the user's;
//! this environment has neither, so [`WinEnvState::resource_languages`](crate::WinEnvState#structfield.resource_languages) carries
//! an invented pair — `en-US` twice, [`EMULATED_RESOURCE_LANGUAGES`](crate::pe_resources::EMULATED_RESOURCE_LANGUAGES) — and the
//! fallback order from there is the one the host was measured to follow. See
//! [`crate::pe_resources::language_fallback`] for the order and the
//! measurement.
//!
//! # The failure codes, measured
//!
//! Each was read back from this host's `GetLastError` by the oracle, after a
//! `SetLastError(0)`, on a fixture built to miss at exactly that level:
//!
//! | call | result | `GetLastError` |
//! |---|---|---|
//! | a module with no resource directory | `NULL` | `ERROR_RESOURCE_DATA_NOT_FOUND` (1812) |
//! | a type the module does not have | `NULL` | `ERROR_RESOURCE_TYPE_NOT_FOUND` (1813) |
//! | a name the type does not have | `NULL` | `ERROR_RESOURCE_NAME_NOT_FOUND` (1814) |
//! | an explicit language the name does not have, after the fallback | `NULL` | `ERROR_RESOURCE_LANG_NOT_FOUND` (1815) |
//! | `LoadResource(…, NULL)` / `SizeofResource(…, NULL)` | `NULL` / `0` | `ERROR_INVALID_PARAMETER` (87) |
//! | `LockResource(NULL)` / `FreeResource(NULL)` | `NULL` / `0` | unchanged |
//!
//! # Where this refuses rather than answers
//!
//! * **An `HMODULE` that is not a mapped PE image.** Windows reads the headers
//!   at that address and faults or reads garbage; this fails the run naming
//!   the handle. `NULL` means the process's own image, as it does on Windows.
//! * **An `HRSRC` outside the module `LoadResource` was told it belongs to.**
//!   `LoadResource` adds the entry's RVA to the *module base it was given*,
//!   so an `HRSRC` from another module produces a pointer into the wrong
//!   image on Windows — a silent wrong answer — and is refused here by name.
//! * **A data entry whose bytes run past the module.** `LoadResource` reads
//!   the entry's `OffsetToData` and `Size` and refuses, naming both and the
//!   module's `SizeOfImage`, when the data would end past the image — the
//!   pointer it would otherwise return is what the guest reads `Size` bytes
//!   from. `read_pe_resources` makes the same refusal against the file.
//! * **A resource directory the walker cannot follow** — a loop, a fourth
//!   level, an entry past the directory — fails the run with the walker's
//!   message, which names the offset. Windows' loader would follow the loop.

use remu64::Result;
use remu64::memory::MemoryTrait;

use super::ApiCall;
use super::loader::ERROR_INVALID_PARAMETER;
use crate::pe_image::{directory_slot, mapped_headers};
use crate::pe_resources::{
    PeResource, ResourceId, ResourceMiss, lookup_resource, walk_resource_directory,
};

/// `ERROR_RESOURCE_DATA_NOT_FOUND`: the module has no resource directory.
pub const ERROR_RESOURCE_DATA_NOT_FOUND: u32 = 1812;
/// `ERROR_RESOURCE_TYPE_NOT_FOUND`: no entry of that type.
pub const ERROR_RESOURCE_TYPE_NOT_FOUND: u32 = 1813;
/// `ERROR_RESOURCE_NAME_NOT_FOUND`: the type has no entry of that name.
pub const ERROR_RESOURCE_NAME_NOT_FOUND: u32 = 1814;
/// `ERROR_RESOURCE_LANG_NOT_FOUND`: the name has no entry in a language the
/// fallback reaches.
pub const ERROR_RESOURCE_LANG_NOT_FOUND: u32 = 1815;

/// `IMAGE_DIRECTORY_ENTRY_RESOURCE`.
const RESOURCE_DIRECTORY_INDEX: usize = 2;

impl ResourceMiss {
    /// The `GetLastError` value the host reports for a miss at this level.
    pub fn last_error(self) -> u32 {
        match self {
            ResourceMiss::Type => ERROR_RESOURCE_TYPE_NOT_FOUND,
            ResourceMiss::Name => ERROR_RESOURCE_NAME_NOT_FOUND,
            ResourceMiss::Language => ERROR_RESOURCE_LANG_NOT_FOUND,
        }
    }
}

/// `HRSRC FindResourceA(HMODULE hModule, LPCSTR lpName, LPCSTR lpType)`.
pub fn find_resource_a(call: &mut ApiCall<'_>) -> Result<u64> {
    let module = call.arg(0)?;
    let name = call.arg(1)?;
    let kind = call.arg(2)?;
    find(call, module, kind, name, None, false)
}

/// `HRSRC FindResourceW(HMODULE hModule, LPCWSTR lpName, LPCWSTR lpType)`.
pub fn find_resource_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let module = call.arg(0)?;
    let name = call.arg(1)?;
    let kind = call.arg(2)?;
    find(call, module, kind, name, None, true)
}

/// `HRSRC FindResourceExA(HMODULE hModule, LPCSTR lpType, LPCSTR lpName, WORD wLanguage)`
/// — note the type comes *before* the name, the reverse of `FindResourceA`.
pub fn find_resource_ex_a(call: &mut ApiCall<'_>) -> Result<u64> {
    let module = call.arg(0)?;
    let kind = call.arg(1)?;
    let name = call.arg(2)?;
    let language = call.arg_u32(3)? as u16;
    find(call, module, kind, name, Some(language), false)
}

/// `HRSRC FindResourceExW(HMODULE hModule, LPCWSTR lpType, LPCWSTR lpName, WORD wLanguage)`.
pub fn find_resource_ex_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let module = call.arg(0)?;
    let kind = call.arg(1)?;
    let name = call.arg(2)?;
    let language = call.arg_u32(3)? as u16;
    find(call, module, kind, name, Some(language), true)
}

/// `HGLOBAL LoadResource(HMODULE hModule, HRSRC hResInfo)`: the address of
/// the bytes, `base + IMAGE_RESOURCE_DATA_ENTRY.OffsetToData`.
pub fn load_resource(call: &mut ApiCall<'_>) -> Result<u64> {
    let module = call.arg(0)?;
    let entry = call.arg(1)?;
    if entry == 0 {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    let base = module_base(call, module)?;
    let image = MappedImage::at(call, base)?;
    // `entry - base` rather than `base + size`: the base is a guest value
    // and the sum could wrap; the difference of two `u64`s with `entry >=
    // base` cannot.
    if entry < base || entry - base >= image.size_of_image {
        return Err(call.fail(format!(
            "HRSRC {entry:#x} is not inside the module at {base:#x} ({:#x} bytes) it was said to belong to; LoadResource adds the entry's RVA to that base, so an HRSRC from another module would produce a pointer into the wrong image",
            image.size_of_image
        )));
    }
    let data_rva = call.engine_ref().memory.read_u32(entry)?;
    let size_field = entry.checked_add(4).ok_or_else(|| {
        call.fail(format!(
            "HRSRC {entry:#x} is within four bytes of the end of the address space, so it cannot be an IMAGE_RESOURCE_DATA_ENTRY"
        ))
    })?;
    let size = call.engine_ref().memory.read_u32(size_field)?;
    // The pointer handed back is what the guest reads `size` bytes from, so
    // an entry whose data runs past the image is refused here by name rather
    // than answered with a pointer to whatever is mapped after it.
    if u64::from(data_rva) + u64::from(size) > image.size_of_image {
        return Err(call.fail(format!(
            "the IMAGE_RESOURCE_DATA_ENTRY at HRSRC {entry:#x} points at {size} bytes of data at RVA {data_rva:#x}, which runs past the module at {base:#x} (SizeOfImage {:#x})",
            image.size_of_image
        )));
    }
    Ok(base + u64::from(data_rva))
}

/// `DWORD SizeofResource(HMODULE hModule, HRSRC hResInfo)`:
/// `IMAGE_RESOURCE_DATA_ENTRY.Size`. The module is not consulted — the entry
/// carries the size — which is also true of the host's.
pub fn sizeof_resource(call: &mut ApiCall<'_>) -> Result<u64> {
    let entry = call.arg(1)?;
    if entry == 0 {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    let size_field = entry.checked_add(4).ok_or_else(|| {
        call.fail(format!(
            "HRSRC {entry:#x} is within four bytes of the end of the address space, so it cannot be an IMAGE_RESOURCE_DATA_ENTRY"
        ))
    })?;
    Ok(u64::from(call.engine_ref().memory.read_u32(size_field)?))
}

/// `LPVOID LockResource(HGLOBAL hResData)`: the handle *is* the pointer, and
/// has been since 16-bit Windows went away; `NULL` in is `NULL` out with the
/// last error untouched, measured.
pub fn lock_resource(call: &mut ApiCall<'_>) -> Result<u64> {
    call.arg(0)
}

/// `BOOL FreeResource(HGLOBAL hResData)`: obsolete, does nothing, and returns
/// `0` — which for this one function is the success value. Measured for
/// `NULL` too: `0`, last error untouched.
pub fn free_resource(_call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(0)
}

/// The four `FindResource` forms, once the arguments are in one order.
fn find(
    call: &mut ApiCall<'_>,
    module: u64,
    kind: u64,
    name: u64,
    language: Option<u16>,
    wide: bool,
) -> Result<u64> {
    let kind = resource_id(call, kind, wide)?;
    let name = resource_id(call, name, wide)?;
    let base = module_base(call, module)?;
    let Some(resources) = resources_of(call, base)? else {
        call.set_last_error(ERROR_RESOURCE_DATA_NOT_FOUND)?;
        return Ok(0);
    };
    let languages = call.state().resource_languages;
    match lookup_resource(&resources, &kind, &name, language, languages) {
        Ok(found) => Ok(base + u64::from(found.entry_rva)),
        Err(miss) => {
            call.set_last_error(miss.last_error())?;
            Ok(0)
        }
    }
}

/// Where the data of a resource of the module at `base` is, if there is one.
pub(super) fn data_of(
    call: &mut ApiCall<'_>,
    base: u64,
    kind: &ResourceId,
    name: &ResourceId,
) -> Result<Option<u64>> {
    let Some(resources) = resources_of(call, base)? else {
        return Ok(None);
    };
    let languages = call.state().resource_languages;
    let Ok(found) = lookup_resource(&resources, kind, name, None, languages) else {
        return Ok(None);
    };
    let data = call.read_u32(base + u64::from(found.entry_rva))?;
    Ok(Some(base + u64::from(data)))
}

/// `MAKEINTRESOURCE` (a value whose high word is zero) is an id; anything
/// else is a pointer to a string, and `"#123"` is the id 123 as
/// `FindResource` documents.
fn resource_id(call: &ApiCall<'_>, value: u64, wide: bool) -> Result<ResourceId> {
    if value >> 16 == 0 {
        return Ok(ResourceId::Id(value as u16));
    }
    let text = if wide {
        call.read_wide_string(value)?
    } else {
        call.read_c_string(value)?
    };
    Ok(ResourceId::from_guest_string(&text))
}

/// The module `handle` names: `NULL` is the process's own image, the first in
/// the module list; anything else is taken as a base address and checked to
/// be a mapped PE image when its headers are read.
pub(super) fn module_base(call: &ApiCall<'_>, handle: u64) -> Result<u64> {
    if handle != 0 {
        return Ok(handle);
    }
    call.state()
        .modules
        .first()
        .map(|module| module.base_address)
        .ok_or_else(|| call.fail("hModule is NULL, which means the process's own image, and this environment's module list is empty"))
}

/// The two numbers a resource lookup needs from the headers of a mapped
/// image: where the resource directory is, and how large the image is.
struct MappedImage {
    /// `(rva, size)` of `IMAGE_DIRECTORY_ENTRY_RESOURCE`, or `None` for an
    /// image that declares none.
    resource_directory: Option<(u32, u32)>,
    size_of_image: u64,
}

impl MappedImage {
    /// Read the headers at `base`, refusing anything that is not a PE image
    /// by name — Windows would read whatever is there.
    ///
    /// The walk is [`mapped_headers`]'s, the crate's one PE header walk over
    /// guest memory (hardening wave 5, task 7; this shim used to restate it,
    /// with its own offsets for both widths). A guest-memory fault keeps its
    /// own error type through the walk — `anyhow` downcasts through the
    /// context it added — so the run reports the fault rather than a parse
    /// failure; anything else the walk refuses is this call's failure naming
    /// the handle and the walk's reason.
    fn at(call: &mut ApiCall<'_>, base: u64) -> Result<Self> {
        let result = (|| -> anyhow::Result<Self> {
            let memory = &call.engine_ref().memory;
            let headers = mapped_headers(memory, base)?;
            let resource_directory =
                directory_slot(memory, base, &headers, RESOURCE_DIRECTORY_INDEX)?
                    .filter(|&(rva, size)| rva != 0 && size != 0);
            Ok(Self {
                resource_directory,
                size_of_image: u64::from(headers.size_of_image),
            })
        })();
        result.map_err(|error| match error.downcast::<remu64::EmulatorError>() {
            Ok(fault) => fault,
            Err(error) => {
                let detail =
                    format!("hModule {base:#x} does not point at a mapped PE image: {error:#}");
                if call.state().modules.iter().any(|m| m.base_address == base) {
                    call.fail(detail)
                } else {
                    call.refuse(super::ShimRefusalReason::ModuleNotInProcess, detail)
                }
            }
        })
    }
}

/// The resource tree of the module at `base`, walked in guest memory, or
/// `None` when the image declares no resource directory.
pub(super) fn resources_of(call: &mut ApiCall<'_>, base: u64) -> Result<Option<Vec<PeResource>>> {
    let image = MappedImage::at(call, base)?;
    let Some((rva, size)) = image.resource_directory else {
        return Ok(None);
    };
    let engine = call.engine_ref();
    let mut read_failure = None;
    let walked = walk_resource_directory(rva, size, &mut |rva, buffer| {
        super::probe_work::read(engine, base + u64::from(rva), buffer).map_err(|error| {
            read_failure = Some(error);
            anyhow::anyhow!(
                "guest memory at {:#x} could not be read",
                base + u64::from(rva)
            )
        })
    });
    match walked {
        Ok(resources) => Ok(Some(resources)),
        // A guest-memory fault keeps its own error type, so the run reports
        // the fault rather than a parse failure.
        Err(_) if read_failure.is_some() => Err(read_failure.expect("set on the read path")),
        Err(error) => Err(call.fail(format!(
            "the resource directory of the module at {base:#x} cannot be walked: {error:#}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_miss_maps_to_its_own_error_code() {
        assert_eq!(ResourceMiss::Type.last_error(), 1813);
        assert_eq!(ResourceMiss::Name.last_error(), 1814);
        assert_eq!(ResourceMiss::Language.last_error(), 1815);
    }
}
