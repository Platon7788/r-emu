//! Task R40 (VectRE request R40): `rdex::pe_resources::resource_facts`
//! against the host's own resource loader and version parser, over every
//! image of `System32` (PE32+) and `SysWOW64` (PE32).
//!
//! # What is compared, and against what
//!
//! 1. **The languages.** Each image is mapped by the host as a data file
//!    (`LoadLibraryExW` with `LOAD_LIBRARY_AS_DATAFILE |
//!    LOAD_LIBRARY_AS_IMAGE_RESOURCE`) and enumerated with
//!    `EnumResourceTypesExW` / `EnumResourceNamesExW` /
//!    `EnumResourceLanguagesExW`, flag `RESOURCE_ENUM_LN`. The
//!    `(type, name, language)` triples the host lists must be the leaves
//!    rdex reads, as a multiset, and the per-language, per-type counts
//!    `resource_facts` answers must be the host's triples counted.
//!
//!    Measured on this host, two things the loader does that the file
//!    cannot show, each counted and named rather than compared:
//!    * **Resource redirection.** An image with a companion
//!      `C:\Windows\SystemResources\<name>.mun` is enumerated as that
//!      `.mun`: the host lists the `.mun`'s tree, not the file's (every
//!      one of the 240 such images on 2026-10-20). For those, rdex reads
//!      the `.mun` and that tree is compared instead; the file's own
//!      version block is still compared in 2.
//!    * **A string type spelled `#…`.** The host lists it, but asked for
//!      its names it parses the string as `#<decimal>` and finds none, so
//!      such a type's leaves cannot be asked about; they are left out of
//!      both sides and counted (the Jet ISAM DLLs' `#INCLUDE`).
//! 2. **The `Translation` pairs.** `VerQueryValueW(L"\\VarFileInfo\\Translation")`
//!    over a copy of the very bytes of the `VS_VERSIONINFO` leaf rdex read:
//!    Windows' own parser on the same block, so the comparison is of the
//!    parse. Every "none" is kept apart (no `VarFileInfo`, no
//!    `Translation`), and a block rdex refuses (`PE0301`..`PE0303`) is held
//!    to what the host's parser makes of the same bytes: a `Translation` the
//!    host reads there is counted in a capped bucket — rdex's strictness,
//!    measured (review M3). `GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL, ..)`
//!    is asked too, with the thread's UI language pinned to `en-US` (fix
//!    round 1, review I2: the plain `GetFileVersionInfoW` read a MUI
//!    companion's block on 5,540 of 6,059 images); its buffer begins with
//!    the block it read, and where that is the file's leaf its pairs must
//!    agree. The rest is split into capped buckets by name: the host found
//!    none, the host read another `RT_VERSION` leaf of the file, the host
//!    read a block the file does not hold (a MUI companion's). An image with
//!    no version resource is held to the host reading none.
//!
//!    **The version leaf picked.** The host's `FindResourceW(module, 1,
//!    RT_VERSION)` on the `en-US` thread, over the module mapped as a data
//!    file, must answer the `IMAGE_RESOURCE_DATA_ENTRY` of the leaf rdex
//!    picks; a pick the host served from outside the file's tree (a `.mun`)
//!    is a capped bucket.
//! 3. **The byte seam.** Every image is also read by
//!    `resource_facts_from` through a file-offset mapping written here —
//!    the shape task R31's bounded reader will have — and must answer what
//!    `resource_facts(&PeImage)` answers. A managed image, which
//!    `PeImage::load` refuses (`PE0006`), is compared through the seam
//!    alone.
//!
//! A disagreement is never bucketed: it is red. What could not be compared
//! is in a capped bucket with its reason.
//!
//! # Host requirements
//!
//! **Windows on x86-64.** `RDEX_REQUIRE_RESOURCE_FACTS_ORACLE=1` turns the
//! skip into a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` gains none for this; `tests/` is a separate crate and is
//! exempt, because asking the host's loader is the point.

mod host_files;

use std::sync::atomic::{AtomicUsize, Ordering};

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_RESOURCE_FACTS_ORACLE").as_deref() == Ok("1"),
    )
}

fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_RESOURCE_FACTS_ORACLE=1 but this host is not Windows on x86-64: the resource-facts comparisons did not run, so they verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so its loader cannot be asked for the resource languages and Translation pairs rdex::pe_resources::resource_facts is compared with"
    );
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(ORACLE_SKIPPED.load(Ordering::Relaxed) > before);
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

#[test]
fn a_windows_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_resource_facts_oracle_needs_a_windows_x86_64_host() {
    assert!(!host_can_run_the_oracle());
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use rdex::PeImage;
    use rdex::pe_resources::{
        LANG_ENGLISH_US, PeResource, ResourceFacts, ResourceId, Translations, VersionInfoState,
        find_resource, read_pe_resources_typed, resource_facts, resource_facts_from,
        walk_resource_directory_typed,
    };

    use super::host_files::HostFiles;

    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;
        pub type TypeProc = unsafe extern "system" fn(Handle, *const u16, isize) -> i32;
        pub type NameProc = unsafe extern "system" fn(Handle, *const u16, *const u16, isize) -> i32;
        pub type LangProc =
            unsafe extern "system" fn(Handle, *const u16, *const u16, u16, isize) -> i32;

        unsafe extern "system" {
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn GetLastError() -> u32;
            pub fn SetThreadUILanguage(language: u16) -> u16;
            pub fn EnumResourceTypesExW(
                module: Handle,
                callback: TypeProc,
                param: isize,
                flags: u32,
                language: u16,
            ) -> i32;
            pub fn EnumResourceNamesExW(
                module: Handle,
                kind: *const u16,
                callback: NameProc,
                param: isize,
                flags: u32,
                language: u16,
            ) -> i32;
            pub fn EnumResourceLanguagesExW(
                module: Handle,
                kind: *const u16,
                name: *const u16,
                callback: LangProc,
                param: isize,
                flags: u32,
                language: u16,
            ) -> i32;
            pub fn FindResourceW(module: Handle, name: *const u16, kind: *const u16) -> Handle;
        }

        #[link(name = "version")]
        unsafe extern "system" {
            pub fn GetFileVersionInfoSizeExW(flags: u32, name: *const u16, handle: *mut u32)
            -> u32;
            pub fn GetFileVersionInfoExW(
                flags: u32,
                name: *const u16,
                handle: u32,
                len: u32,
                data: *mut core::ffi::c_void,
            ) -> i32;
            pub fn VerQueryValueW(
                block: *const core::ffi::c_void,
                sub_block: *const u16,
                buffer: *mut *mut core::ffi::c_void,
                len: *mut u32,
            ) -> i32;
        }
    }

    const LOAD_LIBRARY_AS_DATAFILE: u32 = 0x0000_0002;
    const LOAD_LIBRARY_AS_IMAGE_RESOURCE: u32 = 0x0000_0020;
    /// `RESOURCE_ENUM_LN`: the language-neutral module's own resources.
    const RESOURCE_ENUM_LN: u32 = 0x0001;
    /// Where the loader keeps the redirected resources of an inbox image.
    const SYSTEM_RESOURCES: &str = r"C:\Windows\SystemResources";

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A type or name as the host hands it to a callback: an integer when
    /// `IS_INTRESOURCE`, else a NUL-terminated string.
    fn host_id(pointer: *const u16) -> ResourceId {
        let value = pointer as usize;
        if value <= 0xFFFF {
            return ResourceId::Id(value as u16);
        }
        let mut units = Vec::new();
        // SAFETY: the host passes a NUL-terminated string, alive for the
        // callback's duration, when the pointer is not an integer resource.
        unsafe {
            let mut at = pointer;
            while *at != 0 {
                units.push(*at);
                at = at.add(1);
            }
        }
        ResourceId::Name(String::from_utf16_lossy(&units))
    }

    /// `id` as the pointer the host takes back: `MAKEINTRESOURCEW`, or a
    /// string kept alive in `keep`.
    fn host_pointer(id: &ResourceId, keep: &mut Vec<Vec<u16>>) -> *const u16 {
        match id {
            ResourceId::Id(value) => *value as usize as *const u16,
            ResourceId::Name(text) => {
                keep.push(wide(text));
                keep.last().expect("pushed").as_ptr()
            }
        }
    }

    unsafe extern "system" fn on_type(_: win32::Handle, kind: *const u16, param: isize) -> i32 {
        // SAFETY: `param` is the `&mut Vec<ResourceId>` `host_triples` passes.
        let out = unsafe { &mut *(param as *mut Vec<ResourceId>) };
        out.push(host_id(kind));
        1
    }

    unsafe extern "system" fn on_name(
        _: win32::Handle,
        _: *const u16,
        name: *const u16,
        param: isize,
    ) -> i32 {
        // SAFETY: as `on_type`.
        let out = unsafe { &mut *(param as *mut Vec<ResourceId>) };
        out.push(host_id(name));
        1
    }

    unsafe extern "system" fn on_language(
        _: win32::Handle,
        _: *const u16,
        _: *const u16,
        language: u16,
        param: isize,
    ) -> i32 {
        // SAFETY: `param` is the `&mut Vec<u16>` `host_triples` passes.
        let out = unsafe { &mut *(param as *mut Vec<u16>) };
        out.push(language);
        1
    }

    /// A type or name as a sortable key.
    fn key(id: &ResourceId) -> String {
        match id {
            ResourceId::Id(value) => format!("#{value:05}"),
            ResourceId::Name(text) => format!("${text}"),
        }
    }

    /// A string type the host cannot be asked about: it reads `#…` as a
    /// number.
    fn unaskable(type_key: &str) -> bool {
        type_key.starts_with("$#")
    }

    type Triple = (String, String, u16);

    /// The host's `(type, name, language)` triples of the module mapped as
    /// a data file, sorted, without the unaskable types; `Err` with
    /// `GetLastError` when it maps nothing.
    fn host_triples(path: &Path) -> Result<Vec<Triple>, u32> {
        let name = wide(&path.to_string_lossy());
        // SAFETY: `wide` NUL-terminates; the module is freed below.
        let module = unsafe {
            win32::LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
            )
        };
        if module.is_null() {
            // SAFETY: reading the calling thread's last error.
            return Err(unsafe { win32::GetLastError() });
        }
        let mut triples = Vec::new();
        let mut types: Vec<ResourceId> = Vec::new();
        // SAFETY: the callbacks write only into the vectors their `param`
        // names, which outlive every call; an image with no resources makes
        // the enumeration fail, which is an empty list.
        unsafe {
            win32::EnumResourceTypesExW(
                module,
                on_type,
                &mut types as *mut _ as isize,
                RESOURCE_ENUM_LN,
                0,
            );
            for kind in &types {
                if unaskable(&key(kind)) {
                    continue;
                }
                let mut keep = Vec::new();
                let kind_pointer = host_pointer(kind, &mut keep);
                let mut names: Vec<ResourceId> = Vec::new();
                win32::EnumResourceNamesExW(
                    module,
                    kind_pointer,
                    on_name,
                    &mut names as *mut _ as isize,
                    RESOURCE_ENUM_LN,
                    0,
                );
                for name in &names {
                    let name_pointer = host_pointer(name, &mut keep);
                    let mut languages: Vec<u16> = Vec::new();
                    win32::EnumResourceLanguagesExW(
                        module,
                        kind_pointer,
                        name_pointer,
                        on_language,
                        &mut languages as *mut _ as isize,
                        RESOURCE_ENUM_LN,
                        0,
                    );
                    for language in languages {
                        triples.push((key(kind), key(name), language));
                    }
                }
            }
            win32::FreeLibrary(module);
        }
        triples.sort();
        Ok(triples)
    }

    /// `VerQueryValueW(L"\\VarFileInfo\\Translation")` over `block`, copied
    /// into a DWORD-aligned buffer with as much again of zeros behind it
    /// (what `GetFileVersionInfoW` would have left for the ANSI copy): the
    /// pairs, or `None` when the host's parser finds no `Translation`; with
    /// the value's length in bytes.
    fn host_translation(block: &[u8]) -> Option<(Vec<(u16, u16)>, u32)> {
        let mut buffer = vec![0u32; block.len().div_ceil(4) * 2 + 4];
        // SAFETY: `buffer` holds at least `block.len()` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(
                block.as_ptr(),
                buffer.as_mut_ptr().cast::<u8>(),
                block.len(),
            );
        }
        query_translation(buffer.as_ptr().cast())
    }

    fn query_translation(buffer: *const core::ffi::c_void) -> Option<(Vec<(u16, u16)>, u32)> {
        let query = wide("\\VarFileInfo\\Translation");
        let mut value: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: `buffer` is a version block the caller keeps alive; the
        // value pointer the host answers points into it.
        let found = unsafe { win32::VerQueryValueW(buffer, query.as_ptr(), &mut value, &mut len) };
        if found == 0 || value.is_null() {
            return None;
        }
        // SAFETY: `VerQueryValueW` answered `len` bytes at `value`, inside
        // the caller's buffer.
        let bytes = unsafe { std::slice::from_raw_parts(value as *const u8, len as usize) };
        let pairs = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| {
                (
                    u16::from_le_bytes([p[0], p[1]]),
                    u16::from_le_bytes([p[2], p[3]]),
                )
            })
            .collect();
        Some((pairs, len))
    }

    /// `Translation` pairs, `(LANGID, code page)`.
    type Pairs = Vec<(u16, u16)>;

    /// `FILE_VER_GET_NEUTRAL`: the language-neutral file's own version
    /// resource, not a MUI companion's (review I2).
    const FILE_VER_GET_NEUTRAL: u32 = 0x02;

    /// What `GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL, ..)` reads for
    /// `path`: the bytes of the block (its buffer's first `wLength`) and the
    /// pairs `VerQueryValueW` finds there; `None` when the host reads no
    /// version resource.
    fn host_file_version(path: &Path) -> Option<(Vec<u8>, Option<Pairs>)> {
        let name = wide(&path.to_string_lossy());
        let mut handle = 0u32;
        // SAFETY: `wide` NUL-terminates; `handle` is written.
        let size = unsafe {
            win32::GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, name.as_ptr(), &mut handle)
        };
        if size == 0 {
            return None;
        }
        let mut buffer = vec![0u32; (size as usize).div_ceil(4)];
        // SAFETY: the buffer holds `size` bytes, as asked.
        let ok = unsafe {
            win32::GetFileVersionInfoExW(
                FILE_VER_GET_NEUTRAL,
                name.as_ptr(),
                0,
                size,
                buffer.as_mut_ptr().cast(),
            )
        };
        if ok == 0 {
            return None;
        }
        let pairs = query_translation(buffer.as_ptr().cast()).map(|(pairs, _)| pairs);
        // SAFETY: the buffer is `size` bytes long, all initialised.
        let bytes =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), size as usize) };
        let length = usize::from(u16::from_le_bytes([bytes[0], bytes[1]])).min(bytes.len());
        Some((bytes[..length].to_vec(), pairs))
    }

    /// `MAKEINTRESOURCEW(id)`: an integer resource id where a string
    /// pointer goes.
    fn int_resource(id: u16) -> *const u16 {
        usize::from(id) as *const u16
    }

    /// The `RT_VERSION` leaf the host's `FindResourceW(module, 1,
    /// RT_VERSION)` picks on this (`en-US`) thread, for the module mapped as
    /// a data file: the RVA of the `IMAGE_RESOURCE_DATA_ENTRY` it answers,
    /// relative to the mapping's base (review I2, M9). `None` when it finds
    /// none; `Err` when the module does not map.
    fn host_version_pick(path: &Path) -> Result<Option<u64>, u32> {
        let name = wide(&path.to_string_lossy());
        // SAFETY: `wide` NUL-terminates; the module is freed below.
        let module = unsafe {
            win32::LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
            )
        };
        if module.is_null() {
            // SAFETY: reading the calling thread's last error.
            return Err(unsafe { win32::GetLastError() });
        }
        // SAFETY: `MAKEINTRESOURCEW` integers, a live module.
        let found = unsafe { win32::FindResourceW(module, int_resource(1), int_resource(16)) };
        // A data-file mapping's handle carries its kind in the low bits.
        let base = module as usize & !0xFFFF;
        let pick = (!found.is_null()).then(|| (found as usize).wrapping_sub(base) as u64);
        // SAFETY: the module was mapped above.
        unsafe { win32::FreeLibrary(module) };
        Ok(pick)
    }

    // ── The byte seam: a file-offset mapping, the shape R31's reader has ──

    /// A PE file's section table, enough to turn an RVA into the file's
    /// bytes the loader would map there (zeros past a section's raw data).
    struct FileMap<'a> {
        file: &'a [u8],
        size_of_headers: u32,
        /// `(VirtualAddress, mapped size, PointerToRawData, SizeOfRawData)`.
        sections: Vec<(u32, u32, u32, u32)>,
        resource: Option<(u32, u32)>,
    }

    fn u16_at(file: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_le_bytes(file.get(at..at + 2)?.try_into().ok()?))
    }

    fn u32_at(file: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(file.get(at..at + 4)?.try_into().ok()?))
    }

    impl<'a> FileMap<'a> {
        fn parse(file: &'a [u8]) -> Option<Self> {
            let nt = u32_at(file, 0x3c)? as usize;
            if file.get(nt..nt + 4)? != b"PE\0\0" {
                return None;
            }
            let sections = usize::from(u16_at(file, nt + 6)?);
            let optional_size = usize::from(u16_at(file, nt + 20)?);
            let optional = nt + 24;
            let (directories, count_at) = match u16_at(file, optional)? {
                0x10b => (optional + 96, optional + 92),
                0x20b => (optional + 112, optional + 108),
                _ => return None,
            };
            let size_of_headers = u32_at(file, optional + 60)?;
            let count = u32_at(file, count_at)?;
            let resource = (count > 2)
                .then(|| {
                    Some((
                        u32_at(file, directories + 16)?,
                        u32_at(file, directories + 20)?,
                    ))
                })
                .flatten()
                .filter(|&(rva, size)| rva != 0 && size != 0);
            let table = optional + optional_size;
            let mut out = Vec::new();
            for i in 0..sections {
                let at = table + 40 * i;
                let virtual_size = u32_at(file, at + 8)?;
                let rva = u32_at(file, at + 12)?;
                let raw_size = u32_at(file, at + 16)?;
                let raw = u32_at(file, at + 20)?;
                out.push((rva, virtual_size.max(raw_size), raw, raw_size));
            }
            Some(FileMap {
                file,
                size_of_headers,
                sections: out,
                resource,
            })
        }

        /// Fill `buffer` with the bytes at `rva`, or fail where no section
        /// maps them.
        fn read(&self, rva: u32, buffer: &mut [u8]) -> anyhow::Result<()> {
            for (i, byte) in buffer.iter_mut().enumerate() {
                let at = rva
                    .checked_add(i as u32)
                    .ok_or_else(|| anyhow::anyhow!("RVA overflow"))?;
                *byte = self
                    .byte_at(at)
                    .ok_or_else(|| anyhow::anyhow!("RVA {at:#x} is in no section"))?;
            }
            Ok(())
        }

        fn byte_at(&self, rva: u32) -> Option<u8> {
            if rva < self.size_of_headers {
                return self.file.get(rva as usize).copied();
            }
            let &(start, size, raw, raw_size) = self
                .sections
                .iter()
                .find(|(start, size, ..)| rva >= *start && rva - *start < *size)?;
            let offset = rva - start;
            let _ = size;
            if offset >= raw_size {
                return Some(0);
            }
            Some(
                self.file
                    .get((raw as usize).checked_add(offset as usize)?)
                    .copied()
                    .unwrap_or(0),
            )
        }
    }

    /// What one image read through the seam answers: the leaves and the
    /// facts, or the refusal, or `None` when no resource directory.
    fn through_the_seam(
        file: &[u8],
    ) -> Option<Result<(Vec<PeResource>, ResourceFacts), rdex::pe_resources::PeResourceError>> {
        let map = FileMap::parse(file)?;
        let (rva, size) = map.resource?;
        let mut read = |rva: u32, buffer: &mut [u8]| map.read(rva, buffer);
        Some(
            walk_resource_directory_typed(rva, size, &mut read).and_then(|leaves| {
                resource_facts_from(rva, size, &mut read).map(|facts| (leaves, facts))
            }),
        )
    }

    // ── The sweep ────────────────────────────────────────────────────────

    #[derive(Default, Debug)]
    struct Tally {
        images: usize,
        /// Images whose triples and counts were compared with the host's,
        /// of them through the `.mun` the loader redirects to, and through
        /// the seam alone (images `PeImage::load` refuses).
        languages_compared: usize,
        languages_via_mun: usize,
        seam_only: usize,
        leaves: usize,
        most_leaves: usize,
        /// The most name units one tree's leaves carry (against
        /// `MAX_RESOURCE_NAME_UNITS`).
        most_name_units: usize,
        /// Leaves of a `#…` type, left out of both sides.
        unaskable_leaves: usize,
        /// Images whose seam answer was compared with the `PeImage` door's.
        seam_compared: usize,
        /// The parse: version blocks compared with `VerQueryValueW` over
        /// the same bytes, how many listed pairs, how many more than one,
        /// how many had none; images with no version resource.
        parse_compared: usize,
        parse_listed: usize,
        parse_multiple: usize,
        /// The two "none" answers, kept apart (review M8): no `VarFileInfo`,
        /// and a `VarFileInfo` without a `Translation`.
        parse_no_var_file_info: usize,
        parse_no_translation: usize,
        /// No version resource, and the host's `FILE_VER_GET_NEUTRAL` read
        /// none either (review M8); and where it did read one.
        version_absent: usize,
        absent_host_reads: Vec<String>,
        /// `GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL)`: agreements where it
        /// read the file's own block; then, apart (review I2), where it read
        /// none, another leaf of the same file, or bytes the file does not
        /// hold (a MUI companion's block).
        file_api_agreed: usize,
        host_found_none: Vec<String>,
        different_leaf: Vec<String>,
        mui_companion: Vec<String>,
        /// The leaf pick against the host's `FindResourceW`: agreements, and
        /// picks the host served from outside the file's own tree (a `.mun`
        /// or a MUI companion).
        pick_agreed: usize,
        pick_elsewhere: Vec<String>,
        /// Version blocks rdex refuses (PE0301..PE0303) and the host's parser
        /// reads a `Translation` out of (review M3): the strictness, counted.
        refused_host_accepts: Vec<String>,
        /// Version blocks rdex refuses and the host's parser finds no
        /// `Translation` in either.
        refused_host_none: usize,
        /// Left out, with why.
        not_parsed: Vec<String>,
        not_mapped: Vec<String>,
        /// Disagreements: red.
        disagreements: Vec<String>,
    }

    fn rdex_triples(leaves: &[PeResource]) -> Vec<Triple> {
        let mut triples: Vec<Triple> = leaves
            .iter()
            .map(|leaf| (key(&leaf.kind), key(&leaf.name), leaf.language))
            .collect();
        triples.sort();
        triples
    }

    /// The facts' counts as `(language, type) -> leaves`.
    fn counts_of(facts: &ResourceFacts) -> BTreeMap<(u16, String), u32> {
        let mut out = BTreeMap::new();
        for language in &facts.languages {
            let mut sum = 0;
            for kind in &language.types {
                out.insert((language.language, key(&kind.kind)), kind.leaves);
                sum += kind.leaves;
            }
            assert_eq!(
                sum, language.leaves,
                "a language's leaves are its types' sum"
            );
        }
        out
    }

    fn triple_counts(triples: &[Triple]) -> BTreeMap<(u16, String), u32> {
        let mut out = BTreeMap::new();
        for (kind, _, language) in triples {
            *out.entry((*language, kind.clone())).or_insert(0) += 1;
        }
        out
    }

    /// rdex's answer for one file: through `PeImage` when it loads (and
    /// then the seam must agree), else through the seam alone.
    enum Read {
        Answered {
            leaves: Vec<PeResource>,
            facts: ResourceFacts,
            image: Option<Box<PeImage>>,
        },
        NoDirectory,
        Refused(String),
        NotParsed(String),
    }

    fn read_file(bytes: &[u8], shown: &str, tally: &mut Tally) -> Read {
        let seam = through_the_seam(bytes);
        match PeImage::load(bytes) {
            Ok(image) => {
                let facts = resource_facts(&image);
                let leaves = read_pe_resources_typed(&image);
                // The seam must answer what the PeImage door answers.
                match (&seam, &facts, &leaves) {
                    (None, Ok(facts), Ok(leaves)) if leaves.is_empty() => {
                        let _ = facts;
                    }
                    (Some(Ok((seam_leaves, seam_facts))), Ok(facts), Ok(leaves)) => {
                        if seam_leaves != leaves || seam_facts != facts {
                            tally.disagreements.push(format!(
                                "{shown}: the byte seam answers other facts than the PeImage door"
                            ));
                        } else {
                            tally.seam_compared += 1;
                        }
                    }
                    (Some(Err(a)), Err(b), _) if a.code() == b.code() => tally.seam_compared += 1,
                    _ => tally.disagreements.push(format!(
                        "{shown}: the byte seam answers {} and the PeImage door {}",
                        match &seam {
                            None => "no directory".to_owned(),
                            Some(Ok(_)) => "facts".to_owned(),
                            Some(Err(e)) => e.code().to_owned(),
                        },
                        match &facts {
                            Ok(_) => "facts".to_owned(),
                            Err(e) => e.code().to_owned(),
                        }
                    )),
                }
                match (facts, leaves) {
                    (Ok(facts), Ok(leaves)) => Read::Answered {
                        leaves,
                        facts,
                        image: Some(Box::new(image)),
                    },
                    (Err(error), _) | (_, Err(error)) => {
                        Read::Refused(format!("{}: {error}", error.code()))
                    }
                }
            }
            Err(load_error) => match seam {
                Some(Ok((leaves, facts))) => {
                    tally.seam_only += 1;
                    Read::Answered {
                        leaves,
                        facts,
                        image: None,
                    }
                }
                Some(Err(error)) => Read::Refused(format!("{}: {error}", error.code())),
                None if FileMap::parse(bytes).is_some() => Read::NoDirectory,
                None => Read::NotParsed(format!("{load_error:#}")),
            },
        }
    }

    fn sweep(directory: &str, files: &mut HostFiles) -> Tally {
        // The emulated thread's language, so the version leaf both sides
        // pick on a multi-language image is the same one.
        // SAFETY: sets this thread's UI language only.
        unsafe { win32::SetThreadUILanguage(LANG_ENGLISH_US) };
        let mut paths: Vec<PathBuf> = std::fs::read_dir(directory)
            .unwrap_or_else(|e| panic!("listing {directory}: {e}"))
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension().is_some_and(|x| {
                        x.eq_ignore_ascii_case("dll") || x.eq_ignore_ascii_case("exe")
                    })
            })
            .collect();
        paths.sort();
        let mut tally = Tally::default();
        for path in &paths {
            tally.images += 1;
            let shown = path.display().to_string();
            let Some(bytes) = files.read(path) else {
                continue;
            };
            let (leaves, facts, image) = match read_file(&bytes, &shown, &mut tally) {
                Read::Answered {
                    leaves,
                    facts,
                    image,
                } => (leaves, Some(facts), image),
                // No directory: no leaves, no version — nothing for the
                // facts to count, and the host must list nothing.
                Read::NoDirectory => (Vec::new(), None, None),
                Read::Refused(why) => {
                    tally
                        .disagreements
                        .push(format!("{shown}: rdex refused the tree ({why})"));
                    continue;
                }
                Read::NotParsed(why) => {
                    tally.not_parsed.push(format!("{shown}: {why}"));
                    continue;
                }
            };

            // 1. The languages: the file's tree, or the `.mun` the loader
            // redirects to.
            let host = match host_triples(path) {
                Ok(triples) => triples,
                Err(code) => {
                    tally
                        .not_mapped
                        .push(format!("{shown}: GetLastError {code}"));
                    continue;
                }
            };
            let mun = Path::new(SYSTEM_RESOURCES).join(format!(
                "{}.mun",
                path.file_name().expect("a file").to_string_lossy()
            ));
            let compared = if mun.is_file() {
                let Some(mun_bytes) = files.read(&mun) else {
                    continue;
                };
                match read_file(&mun_bytes, &mun.display().to_string(), &mut tally) {
                    Read::Answered { leaves, facts, .. } => {
                        tally.languages_via_mun += 1;
                        Some((leaves, Some(facts)))
                    }
                    other => {
                        tally.disagreements.push(format!(
                            "{shown}: its redirected resources {} could not be read: {}",
                            mun.display(),
                            match other {
                                Read::Refused(why) | Read::NotParsed(why) => why,
                                _ => "no resource directory".to_owned(),
                            }
                        ));
                        continue;
                    }
                }
            } else {
                None
            };
            let (tree_leaves, tree_facts) = match &compared {
                Some((leaves, facts)) => (leaves, facts),
                None => (&leaves, &facts),
            };
            let ours: Vec<Triple> = rdex_triples(tree_leaves)
                .into_iter()
                .filter(|(kind, ..)| {
                    let keep = !unaskable(kind);
                    if !keep {
                        tally.unaskable_leaves += 1;
                    }
                    keep
                })
                .collect();
            if ours != host {
                let only_ours: Vec<_> = ours.iter().filter(|t| !host.contains(t)).take(4).collect();
                let only_host: Vec<_> = host.iter().filter(|t| !ours.contains(t)).take(4).collect();
                tally.disagreements.push(format!(
                    "{shown}: {} leaves read, the host lists {}; only rdex's: {only_ours:?}; only the host's: {only_host:?}",
                    ours.len(),
                    host.len()
                ));
                continue;
            }
            let mut counts = tree_facts.as_ref().map(counts_of).unwrap_or_default();
            counts.retain(|(_, kind), _| !unaskable(kind));
            if counts != triple_counts(&host) {
                tally.disagreements.push(format!(
                    "{shown}: the counts are not the host's triples counted"
                ));
                continue;
            }
            tally.languages_compared += 1;
            tally.leaves += host.len();
            tally.most_leaves = tally.most_leaves.max(tree_leaves.len());
            let units = |id: &ResourceId| match id {
                ResourceId::Name(text) => text.encode_utf16().count(),
                ResourceId::Id(_) => 0,
            };
            let name_units: usize = tree_leaves
                .iter()
                .map(|leaf| units(&leaf.kind) + units(&leaf.name))
                .sum();
            tally.most_name_units = tally.most_name_units.max(name_units);

            // 2. The version leaf rdex picks against the one the host's
            // `FindResourceW` picks on this en-US thread (review I2, M9).
            let version_leaves: Vec<&PeResource> = leaves
                .iter()
                .filter(|leaf| leaf.kind == ResourceId::Id(16))
                .collect();
            let our_pick = find_resource(&leaves, &ResourceId::Id(16), &ResourceId::Id(1), None);
            match host_version_pick(path) {
                Err(code) => tally
                    .not_mapped
                    .push(format!("{shown}: GetLastError {code} asking for its version leaf")),
                Ok(host_pick) => match (our_pick, host_pick) {
                    (None, None) => {}
                    (Some(leaf), Some(at)) if u64::from(leaf.entry_rva) == at => {
                        tally.pick_agreed += 1
                    }
                    (_, Some(at))
                        if !version_leaves
                            .iter()
                            .any(|leaf| u64::from(leaf.entry_rva) == at) =>
                    {
                        tally.pick_elsewhere.push(format!(
                            "{shown}: the host's FindResourceW answered RVA {at:#x}, no RT_VERSION leaf of the file"
                        ))
                    }
                    (ours, host) => tally.disagreements.push(format!(
                        "{shown}: rdex picks the version leaf at {:?}, the host's FindResourceW the one at {host:?}",
                        ours.map(|leaf| leaf.entry_rva)
                    )),
                },
            }

            // 3. The Translation pairs: the host's parser over the file's own
            // block.
            let read_leaf = |data_rva: u32, size: u32| -> Option<Vec<u8>> {
                let mut block = vec![0u8; size as usize];
                match (&image, FileMap::parse(&bytes)) {
                    (Some(image), _) => image
                        .image()
                        .get(data_rva as usize..data_rva as usize + size as usize)
                        .map(|b| block.copy_from_slice(&b))?,
                    (None, Some(map)) => map.read(data_rva, &mut block).ok()?,
                    _ => return None,
                }
                Some(block)
            };
            let Some(facts) = &facts else {
                tally.version_absent += 1;
                continue;
            };
            match &facts.version {
                VersionInfoState::Absent => match host_file_version(path) {
                    None => tally.version_absent += 1,
                    Some((block, pairs)) => tally.absent_host_reads.push(format!(
                        "{shown}: no RT_VERSION #1 in the file; FILE_VER_GET_NEUTRAL read a {}-byte block ({pairs:?})",
                        block.len()
                    )),
                },
                VersionInfoState::Read(info) => {
                    let Some(block) = read_leaf(info.data_rva, info.size) else {
                        tally.disagreements.push(format!(
                            "{shown}: the version leaf rdex read cannot be read back"
                        ));
                        continue;
                    };
                    let ours: Option<Vec<(u16, u16)>> = match &info.translations {
                        Translations::Listed { pairs, .. } => {
                            Some(pairs.iter().map(|p| (p.language, p.code_page)).collect())
                        }
                        _ => None,
                    };
                    let host = host_translation(&block);
                    if ours != host.as_ref().map(|(pairs, _)| pairs.clone()) {
                        tally.disagreements.push(format!(
                            "{shown}: Translation {:?} read; VerQueryValueW over the same bytes answers {host:?}",
                            info.translations
                        ));
                        continue;
                    }
                    tally.parse_compared += 1;
                    match &info.translations {
                        Translations::Listed { pairs, .. } => {
                            tally.parse_listed += 1;
                            if pairs.len() > 1 {
                                tally.parse_multiple += 1;
                            }
                        }
                        Translations::NoVarFileInfo => tally.parse_no_var_file_info += 1,
                        Translations::NoTranslation => tally.parse_no_translation += 1,
                        other => tally
                            .disagreements
                            .push(format!("{shown}: a Translations this oracle does not know: {other:?}")),
                    }
                    // GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL): the file's
                    // own block, or one of three named elsewheres.
                    match host_file_version(path) {
                        Some((host_block, host_pairs)) if block.starts_with(&host_block) => {
                            if host_pairs != ours {
                                tally.disagreements.push(format!(
                                    "{shown}: GetFileVersionInfoExW read the file's own block and its Translation is {host_pairs:?}, rdex's {ours:?}"
                                ));
                                continue;
                            }
                            tally.file_api_agreed += 1;
                        }
                        None => tally.host_found_none.push(format!(
                            "{shown}: rdex reads a version block at RVA {:#x}; FILE_VER_GET_NEUTRAL reads none",
                            info.data_rva
                        )),
                        Some((host_block, _))
                            if version_leaves.iter().any(|leaf| {
                                read_leaf(leaf.data_rva, leaf.size)
                                    .is_some_and(|other| other.starts_with(&host_block))
                            }) =>
                        {
                            tally.different_leaf.push(format!(
                                "{shown}: the host read another RT_VERSION leaf of the file ({} bytes)",
                                host_block.len()
                            ))
                        }
                        Some((host_block, _)) => tally.mui_companion.push(format!(
                            "{shown}: the host read a {}-byte block the file does not hold",
                            host_block.len()
                        )),
                    }
                }
                VersionInfoState::Refused(error)
                    if matches!(error.code(), "PE0301" | "PE0302" | "PE0303") =>
                {
                    // The strictness (review M3): what the host's parser does
                    // with the same bytes.
                    let pick = our_pick.and_then(|leaf| read_leaf(leaf.data_rva, leaf.size));
                    match pick.as_deref().and_then(host_translation) {
                        Some((pairs, len)) => tally.refused_host_accepts.push(format!(
                            "{shown}: refused ({}: {error}); VerQueryValueW reads {len} bytes, {pairs:?}",
                            error.code()
                        )),
                        None => tally.refused_host_none += 1,
                    }
                }
                VersionInfoState::Refused(error) => {
                    tally.disagreements.push(format!(
                        "{shown}: the version block refused ({}: {error})",
                        error.code()
                    ));
                }
                other => tally.disagreements.push(format!(
                    "{shown}: an answer this oracle does not know: {other:?}"
                )),
            }
        }
        tally
    }

    fn report(name: &str, tally: &Tally, files: &HostFiles) {
        eprintln!(
            "{name}: {} images; languages compared on {} ({} of them through the .mun the loader redirects to, {} through the byte seam alone; {} leaves, the most in one tree {} and the most name units {}; {} leaves of a `#` type left out of both sides); the byte seam agreed with the PeImage door on {}; the version leaf pick agreed with FindResourceW on {} and was served elsewhere on {}; Translation parse compared on {} ({} listing pairs, {} more than one, {} with no VarFileInfo, {} with no Translation), {} with no version resource (and {} where FILE_VER_GET_NEUTRAL reads one); refused by rdex: {} where VerQueryValueW reads a Translation, {} where it reads none; GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL) agreed on {}, found none on {}, read another leaf on {}, read a block the file does not hold on {}; could not compare: {} unread, {} not parsed as a PE, {} not mapped by the host; {} disagreements",
            tally.images,
            tally.languages_compared,
            tally.languages_via_mun,
            tally.seam_only,
            tally.leaves,
            tally.most_leaves,
            tally.most_name_units,
            tally.unaskable_leaves,
            tally.seam_compared,
            tally.pick_agreed,
            tally.pick_elsewhere.len(),
            tally.parse_compared,
            tally.parse_listed,
            tally.parse_multiple,
            tally.parse_no_var_file_info,
            tally.parse_no_translation,
            tally.version_absent,
            tally.absent_host_reads.len(),
            tally.refused_host_accepts.len(),
            tally.refused_host_none,
            tally.file_api_agreed,
            tally.host_found_none.len(),
            tally.different_leaf.len(),
            tally.mui_companion.len(),
            files.count(),
            tally.not_parsed.len(),
            tally.not_mapped.len(),
            tally.disagreements.len()
        );
        for line in tally.not_parsed.iter().chain(&tally.not_mapped) {
            eprintln!("  could not compare: {line}");
        }
        for (bucket, lines) in [
            ("pick served elsewhere", &tally.pick_elsewhere),
            ("absent, the host reads one", &tally.absent_host_reads),
            (
                "refused, the host reads a Translation",
                &tally.refused_host_accepts,
            ),
            ("the host found none", &tally.host_found_none),
            ("the host read another leaf", &tally.different_leaf),
        ] {
            for line in lines.iter().take(10) {
                eprintln!("  {bucket}: {line}");
            }
        }
        for line in tally.mui_companion.iter().take(5) {
            eprintln!("  MUI companion: {line}");
        }
    }

    /// The floors and caps of one sweep, measured on this host.
    struct Bounds {
        languages_compared: usize,
        languages_via_mun: usize,
        seam_only: usize,
        parse_listed: usize,
        file_api_agreed: usize,
        pick_agreed: usize,
        /// The could-not-compare bucket: unread, not parsed, not mapped.
        could_not_compare: usize,
        /// The named buckets' caps (review I2, M3, M8).
        pick_elsewhere: usize,
        absent_host_reads: usize,
        refused_host_accepts: usize,
        host_found_none: usize,
        different_leaf: usize,
        mui_companion: usize,
    }

    fn check(name: &str, directory: &str, bounds: Bounds) {
        let mut files = HostFiles::new();
        let tally = sweep(directory, &mut files);
        report(name, &tally, &files);
        assert!(
            tally.disagreements.is_empty(),
            "{name}: {} image(s) where rdex and the host disagree:\n{}",
            tally.disagreements.len(),
            tally.disagreements.join("\n")
        );
        for (what, got, floor) in [
            (
                "languages compared",
                tally.languages_compared,
                bounds.languages_compared,
            ),
            (
                "languages compared through a .mun",
                tally.languages_via_mun,
                bounds.languages_via_mun,
            ),
            (
                "images compared through the byte seam alone",
                tally.seam_only,
                bounds.seam_only,
            ),
            (
                "Translation pairs compared",
                tally.parse_listed,
                bounds.parse_listed,
            ),
            (
                "GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL) agreements",
                tally.file_api_agreed,
                bounds.file_api_agreed,
            ),
            (
                "version leaf picks agreeing with FindResourceW",
                tally.pick_agreed,
                bounds.pick_agreed,
            ),
        ] {
            assert!(
                got >= floor,
                "{name}: {what} on {got} images, below the floor of {floor} measured"
            );
        }
        for (what, lines, cap) in [
            (
                "whose version leaf the host's FindResourceW served from outside the file's tree",
                &tally.pick_elsewhere,
                bounds.pick_elsewhere,
            ),
            (
                "with no version resource where FILE_VER_GET_NEUTRAL reads one",
                &tally.absent_host_reads,
                bounds.absent_host_reads,
            ),
            (
                "whose version block rdex refuses and VerQueryValueW reads a Translation out of",
                &tally.refused_host_accepts,
                bounds.refused_host_accepts,
            ),
            (
                "where rdex reads a version block and FILE_VER_GET_NEUTRAL reads none",
                &tally.host_found_none,
                bounds.host_found_none,
            ),
            (
                "where FILE_VER_GET_NEUTRAL read another RT_VERSION leaf of the file",
                &tally.different_leaf,
                bounds.different_leaf,
            ),
            (
                "where FILE_VER_GET_NEUTRAL read a block the file does not hold (a MUI companion's)",
                &tally.mui_companion,
                bounds.mui_companion,
            ),
        ] {
            assert!(
                lines.len() <= cap,
                "{name}: {} images {what}, above the cap of {cap}:\n{}",
                lines.len(),
                lines.join("\n")
            );
        }
        let could_not = files.count() + tally.not_parsed.len() + tally.not_mapped.len();
        assert!(
            could_not <= bounds.could_not_compare,
            "{name}: {could_not} images could not be compared, above the {} measured: {}; {:?}; {:?}",
            bounds.could_not_compare,
            files.report(),
            tally.not_parsed,
            tally.not_mapped
        );
    }

    #[test]
    fn system32_pe32_plus_resource_facts_are_the_hosts() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        check(
            "System32",
            r"C:\Windows\System32",
            // Measured 2026-10-20: 3,765 images, languages compared on all
            // 3,765 (121 through a .mun, 42 managed images through the seam
            // alone), the parse on 3,717 (each listing pairs, none more than
            // one), GetFileVersionInfoW agreeing on 273 and reading a MUI
            // block on 3,444, nothing left out. The floors are ~90% of that,
            // for the next Windows update; the bucket's cap is as measured.
            // Fix round 1 (review I2, M3, M8), measured 2026-10-20: the leaf
            // pick agreed with FindResourceW on all 3,717 version blocks (0
            // served elsewhere, the .mun images included); 0 NoVarFileInfo, 0
            // NoTranslation; 0 absent where the host reads one; 0 refused;
            // GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL) agreed on 354, found
            // none on 0, read another leaf on 0, and read a block the file
            // does not hold on 3,363 (the flag still takes the strings' block
            // from the MUI companion). Floors ~90%; caps as measured.
            // Re-measured 2026-11-07, after the Windows update of that day
            // (build 26200.9711): 4,194 images (44 managed through the seam
            // alone), the parse on 4,122; FILE_VER_GET_NEUTRAL agreed on 418
            // and read a block the file does not hold on 3,704. Both buckets
            // still add up to the parsed blocks (354 + 3,363 = 3,717 then,
            // 418 + 3,704 = 4,122 now): the cap moved with the images the
            // update added, every other bucket stayed 0 and the floors hold.
            Bounds {
                languages_compared: 3_300,
                languages_via_mun: 100,
                seam_only: 30,
                parse_listed: 3_300,
                file_api_agreed: 320,
                pick_agreed: 3_300,
                could_not_compare: 0,
                pick_elsewhere: 0,
                absent_host_reads: 0,
                refused_host_accepts: 0,
                host_found_none: 0,
                different_leaf: 0,
                // 2026-11-08:403 neutral agrees +3707 MUI =4110 parsed;
                // zero mismatched/refused/elsewhere buckets remain required.
                // 2026-12-09, after build 26300.10248 (KB5135565/6): 4,231
                // images, 432 neutral agrees + 3,713 MUI = 4,145 parsed (the
                // leaf pick agreed on all 4,145). The cap moved with the
                // images the update added; every other bucket stayed 0.
                mui_companion: 3_713,
            },
        );
    }

    #[test]
    fn syswow64_pe32_resource_facts_are_the_hosts() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        check(
            "SysWOW64",
            r"C:\Windows\SysWOW64",
            // Measured 2026-10-20: 2,354 images, languages compared on all
            // 2,354 (119 through a .mun, 11 managed images through the seam
            // alone, 4 leaves of a `#INCLUDE` type left out of both sides),
            // the parse on 2,342 (each listing pairs, none more than one),
            // GetFileVersionInfoW agreeing on 246 and reading a MUI block on
            // 2,096, nothing left out. Fix round 1, measured 2026-10-20: the
            // pick agreed on all 2,342 (0 elsewhere); every other new bucket
            // 0; FILE_VER_GET_NEUTRAL agreed on 267 and read a block the file
            // does not hold on 2,075.
            // Re-measured 2026-11-07, after the Windows update of that day
            // (build 26200.9711): 2,612 images (12 managed through the seam
            // alone), the parse on 2,590; FILE_VER_GET_NEUTRAL agreed on 327
            // and read a block the file does not hold on 2,263 (267 + 2,075 =
            // 2,342 then, 327 + 2,263 = 2,590 now). Six images could not be
            // compared, each an 8,960-byte 16-bit stub the update put here
            // (compobj, ole2, ole2disp, ole2nls, storage, typelib: not a PE
            // image), so that bucket's cap is 6.
            Bounds {
                languages_compared: 2_100,
                languages_via_mun: 100,
                seam_only: 8,
                parse_listed: 2_100,
                file_api_agreed: 240,
                pick_agreed: 2_100,
                could_not_compare: 6,
                pick_elsewhere: 0,
                absent_host_reads: 0,
                refused_host_accepts: 0,
                host_found_none: 0,
                different_leaf: 0,
                // 2026-11-08:329 neutral agrees +2262 MUI =2591 parsed;
                // six non-PE stubs unchanged; no disagreement allowance.
                mui_companion: 2_262,
            },
        );
    }
}
