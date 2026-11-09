//! Task FACADE4 (VectRE R20): `rdex::facts::mapped_sections` — a mapped
//! module's section table out of its headers alone — against the files the
//! modules were mapped from.
//!
//! # What is compared
//!
//! Every DLL of System32 (PE32+) and of SysWOW64 (PE32), mapped into this
//! process **as the memory manager maps an image** (`LoadLibraryExW` with
//! `LOAD_LIBRARY_AS_IMAGE_RESOURCE`: a `SEC_IMAGE` view, its sections at
//! their RVAs, no code run), and three modules this process has loaded to
//! run (`GetModuleHandleW`: `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`).
//! Of each mapping only the header pages — `SizeOfHeaders`, rounded up to the
//! page — are copied into an engine memory at the module's base, so a door
//! that reached past the headers would fail here rather than read the
//! sections. Then:
//!
//! - **against the file on disk:** the answer equals, header for header,
//!   the section headers parsed here out of the file's first bytes (an
//!   independent 40-byte parse: name, `VirtualAddress`, `VirtualSize`,
//!   `SizeOfRawData`, `Characteristics`, and the mapped size by the
//!   loader's rule), and the in-memory table bytes equal the file's;
//! - **against `mapped_headers` plus a parse:** `mapped_headers` over the same
//!   memory names the table this parse reads (`optional_header_rva`,
//!   `section_count`);
//! - **against the loader**, for the three loaded modules and for every
//!   module the door refuses: `PeImage::load` of the file answers the same
//!   sections, field for field (the permission included), or refuses with
//!   the same code.
//!
//! What could not be compared — a file that does not map as an image here,
//! headers past the first 64 KiB of the file — is counted and capped.
//!
//! # Host requirements
//!
//! **Windows on x86-64.** `RDEX_REQUIRE_MAPPED_SECTIONS_ORACLE=1` turns a
//! skip into a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `tests/` is a separate crate, exempt from rdex's `deny(unsafe_code)`:
//! the reference is this host's own image mapping.

/// The sweep's rule: a file is in by its own name, not by its place.
mod host_sample;

use std::sync::atomic::{AtomicUsize, Ordering};

const STRICT: &str = "RDEX_REQUIRE_MAPPED_SECTIONS_ORACLE";

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var(STRICT).as_deref() == Ok("1"),
    )
}

fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{STRICT}=1 but this host is not Windows on x86-64: the mapped section tables were compared with nothing, so this test verified nothing"
        );
    }
    eprintln!("skipping: this host is not Windows on x86-64");
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    assert!(std::panic::catch_unwind(|| oracle_check(false, true)).is_err());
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
fn the_mapped_sections_oracle_needs_a_windows_x86_64_host() {
    assert!(!host_can_run_the_oracle());
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    pub(super) const COMPILED: () = ();

    use std::collections::BTreeMap;
    use std::io::Read as _;
    use std::path::{Path, PathBuf};

    use rdex::facts::{
        MappedSection, MemoryTrait, PeImage, Permission, mapped_headers, mapped_sections,
    };
    use remu64::memory::OwnedMemory;

    use super::host_sample;

    #[allow(non_snake_case)]
    mod win32 {
        use core::ffi::c_void;

        pub type Handle = *mut c_void;
        pub const LOAD_LIBRARY_AS_IMAGE_RESOURCE: u32 = 0x20;

        unsafe extern "system" {
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn GetCurrentProcess() -> Handle;
            pub fn ReadProcessMemory(
                process: Handle,
                address: *const c_void,
                buffer: *mut c_void,
                size: usize,
                read: *mut usize,
            ) -> i32;
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_host(address: u64, size: usize) -> Option<Vec<u8>> {
        let mut buffer = vec![0u8; size];
        let mut read = 0usize;
        // SAFETY: ReadProcessMemory on this process copies into `buffer`,
        // which holds `size` bytes, and fails rather than faults on a page
        // that cannot be read.
        let ok = unsafe {
            win32::ReadProcessMemory(
                win32::GetCurrentProcess(),
                address as *const core::ffi::c_void,
                buffer.as_mut_ptr().cast(),
                size,
                &mut read,
            )
        };
        (ok != 0 && read == size).then_some(buffer)
    }

    /// One section header as this file parses it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Parsed {
        name: String,
        rva: u32,
        virtual_size: u32,
        raw_size: u32,
        characteristics: u32,
        mapped_size: u32,
    }

    /// The table of a PE's first bytes: `(SizeOfHeaders, the table's offset,
    /// its bytes, the headers parsed)`, or why not.
    fn parse_headers(bytes: &[u8]) -> Result<(u32, usize, Vec<u8>, Vec<Parsed>), String> {
        let u16_at = |at: usize| -> Result<u16, String> {
            bytes
                .get(at..at + 2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .ok_or_else(|| format!("no u16 at {at:#x}"))
        };
        let u32_at = |at: usize| -> Result<u32, String> {
            bytes
                .get(at..at + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .ok_or_else(|| format!("no u32 at {at:#x}"))
        };
        if bytes.get(..2) != Some(b"MZ") {
            return Err("no MZ".into());
        }
        let nt = u32_at(0x3c)? as usize;
        if bytes.get(nt..nt + 4) != Some(b"PE\0\0") {
            return Err("no PE signature".into());
        }
        let count = usize::from(u16_at(nt + 6)?);
        let optional_size = usize::from(u16_at(nt + 20)?);
        let optional = nt + 24;
        let section_alignment = u32_at(optional + 0x20)?;
        let size_of_headers = u32_at(optional + 0x3c)?;
        let table = optional + optional_size;
        let table_bytes = bytes
            .get(table..table + 40 * count)
            .ok_or_else(|| format!("the table ends past the {} bytes read", bytes.len()))?
            .to_vec();
        let parsed = table_bytes
            .as_chunks::<40>()
            .0
            .iter()
            .map(|header| {
                let field = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
                let virtual_size = field(8);
                let raw_size = field(16);
                let declared = if virtual_size == 0 {
                    raw_size
                } else {
                    virtual_size
                };
                Parsed {
                    name: String::from_utf8_lossy(&header[..8])
                        .trim_end_matches('\0')
                        .to_string(),
                    rva: field(12),
                    virtual_size,
                    raw_size,
                    characteristics: field(36),
                    mapped_size: declared.next_multiple_of(section_alignment.max(1)),
                }
            })
            .collect();
        Ok((size_of_headers, table, table_bytes, parsed))
    }

    fn of_door(section: &MappedSection) -> Parsed {
        Parsed {
            name: section.name.clone(),
            rva: section.rva,
            virtual_size: section.virtual_size,
            raw_size: section.raw_size,
            characteristics: section.characteristics,
            mapped_size: section.mapped_size,
        }
    }

    /// The loader's sections of a file, in full.
    fn loader_view(section: &MappedSection) -> (Parsed, u32) {
        (of_door(section), section.permission.bits())
    }

    #[derive(Default)]
    struct Tally {
        compared: BTreeMap<&'static str, usize>,
        sections: usize,
        refusals_agreed: BTreeMap<&'static str, usize>,
        could_not: BTreeMap<String, usize>,
        files: usize,
        disagreements: Vec<String>,
    }

    /// The headers of the module mapped at `base`, copied page by page into
    /// an engine memory at the same base: `SizeOfHeaders` rounded up, and
    /// nothing else.
    fn header_memory(base: u64, size_of_headers: u32) -> Option<OwnedMemory> {
        let pages = u64::from(size_of_headers.max(1)).next_multiple_of(0x1000);
        let bytes = read_host(base, pages as usize)?;
        let mut memory = OwnedMemory::new();
        memory
            .map(base, bytes.len(), Permission::READ | Permission::WRITE)
            .ok()?;
        memory.write(base, &bytes).ok()?;
        Some(memory)
    }

    /// One mapping of `file` at `base`.
    fn compare(tally: &mut Tally, label: &'static str, path: &Path, base: u64, full_loader: bool) {
        let shown = path.display().to_string();
        let mut head = vec![0u8; 0x1_0000];
        let read = std::fs::File::open(path).and_then(|mut file| file.read(&mut head));
        let Ok(read) = read else {
            *tally.could_not.entry("file unreadable".into()).or_default() += 1;
            return;
        };
        head.truncate(read);
        let (size_of_headers, table, table_bytes, expected) = match parse_headers(&head) {
            Ok(parsed) => parsed,
            Err(why) => {
                *tally
                    .could_not
                    .entry(format!("this file's own parse: {why}"))
                    .or_default() += 1;
                return;
            }
        };
        let Some(memory) = header_memory(base, size_of_headers) else {
            *tally
                .could_not
                .entry("header pages unreadable".into())
                .or_default() += 1;
            return;
        };
        match mapped_sections(&memory, base) {
            Ok(sections) => {
                let got: Vec<Parsed> = sections.iter().map(of_door).collect();
                if got != expected {
                    tally.disagreements.push(format!(
                        "{shown}: the door answered {got:#x?}, the file's headers are {expected:#x?}"
                    ));
                    return;
                }
                // The table the door read is the file's, byte for byte, and
                // `mapped_headers` names it.
                let headers = mapped_headers(&memory, base).expect("mapped_headers");
                let mut in_memory = vec![0u8; table_bytes.len()];
                let table_rva = table as u64;
                memory.read(base + table_rva, &mut in_memory).unwrap();
                if in_memory != table_bytes
                    || usize::from(headers.section_count) != expected.len()
                    || u64::from(headers.optional_header_rva)
                        + u64::from(u16::from_le_bytes([
                            head[headers.optional_header_rva as usize - 4],
                            head[headers.optional_header_rva as usize - 3],
                        ]))
                        != table_rva
                {
                    tally.disagreements.push(format!(
                        "{shown}: the mapped table or mapped_headers' account of it differs from the file's"
                    ));
                    return;
                }
                if full_loader {
                    let file = std::fs::read(path).unwrap();
                    match PeImage::load(&file) {
                        Ok(image) => {
                            let loader: Vec<(Parsed, u32)> =
                                image.sections().iter().map(loader_view).collect();
                            let door: Vec<(Parsed, u32)> =
                                sections.iter().map(loader_view).collect();
                            if loader != door {
                                tally.disagreements.push(format!(
                                    "{shown}: the door answered {door:#x?}, PeImage::load {loader:#x?}"
                                ));
                                return;
                            }
                        }
                        Err(error) => {
                            *tally
                                .could_not
                                .entry(format!("the loader refused the file: {error}"))
                                .or_default() += 1;
                            return;
                        }
                    }
                }
                *tally.compared.entry(label).or_default() += 1;
                tally.sections += sections.len();
            }
            Err(refused) => {
                // The loader must refuse the file by the same rule.
                let file = std::fs::read(path).unwrap();
                match PeImage::load(&file) {
                    Err(error) => {
                        let loader_code = error
                            .downcast_ref::<rdex::facts::PeLoadError>()
                            .map(|e| e.code());
                        if loader_code == Some(refused.code()) {
                            *tally.refusals_agreed.entry(refused.code()).or_default() += 1;
                        } else {
                            tally.disagreements.push(format!(
                                "{shown}: the door refused {} ({refused}), the loader {loader_code:?} ({error:#})",
                                refused.code()
                            ));
                        }
                    }
                    // Review M6, the stated carve-out: a table running past
                    // `SizeOfHeaders` is refused in memory (PE0327), where
                    // the bytes past the headers are section data, while the
                    // file loader reads the table out of the file.
                    Ok(_) if refused.code() == "PE0327" => {
                        *tally
                            .could_not
                            .entry("PE0327 in memory, loaded from the file (the carve-out)".into())
                            .or_default() += 1;
                    }
                    Ok(_) => tally.disagreements.push(format!(
                        "{shown}: the door refused {} ({refused}) and the loader mapped the file",
                        refused.code()
                    )),
                }
            }
        }
    }

    fn dlls(directory: &str) -> Vec<PathBuf> {
        let mut all: Vec<PathBuf> = std::fs::read_dir(directory)
            .unwrap_or_else(|error| panic!("{directory}: {error}"))
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
                    && path.is_file()
            })
            .collect();
        all.sort();
        all
    }

    fn as_image(tally: &mut Tally, label: &'static str, path: &Path, full_loader: bool) {
        tally.files += 1;
        let name = wide(&path.to_string_lossy());
        // SAFETY: `name` is NUL-terminated; the handle is checked and freed
        // below. LOAD_LIBRARY_AS_IMAGE_RESOURCE maps the file as an image
        // and runs nothing in it.
        let handle = unsafe {
            win32::LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                win32::LOAD_LIBRARY_AS_IMAGE_RESOURCE,
            )
        };
        if handle.is_null() {
            *tally
                .could_not
                .entry("does not map as an image here".into())
                .or_default() += 1;
            return;
        }
        // The low bits of a resource module's handle mark it; the view's
        // base is the handle without them.
        let base = handle as u64 & !3;
        compare(tally, label, path, base, full_loader);
        // SAFETY: the handle LoadLibraryExW returned, released once.
        unsafe { win32::FreeLibrary(handle) };
    }

    #[test]
    fn every_system32_and_syswow64_section_table_is_the_files() {
        let mut tally = Tally::default();
        for name in ["ntdll.dll", "kernel32.dll", "kernelbase.dll"] {
            let wide_name = wide(name);
            // SAFETY: a NUL-terminated name; the module stays loaded.
            let handle = unsafe { win32::GetModuleHandleW(wide_name.as_ptr()) };
            assert!(!handle.is_null(), "{name} is loaded in this process");
            tally.files += 1;
            compare(
                &mut tally,
                "loaded to run",
                &Path::new("C:\\Windows\\System32").join(name),
                handle as u64,
                true,
            );
        }
        // One DLL in SWEEP_MODULUS by a hash of its name, so a DLL a host
        // gains or loses costs that DLL alone (all of them took 155 s in a
        // debug build, almost all of it in the image mappings), and one in
        // LOADER_MODULUS, a subset of those, also against PeImage::load in
        // full.
        for (label, directory) in [
            ("System32 PE32+", "C:\\Windows\\System32"),
            ("SysWOW64 PE32", "C:\\Windows\\SysWOW64"),
        ] {
            for path in dlls(directory) {
                let name = path.file_name().unwrap().to_string_lossy();
                if host_sample::takes(&name, SWEEP_MODULUS) {
                    let full_loader = host_sample::takes(&name, LOADER_MODULUS);
                    as_image(&mut tally, label, &path, full_loader);
                }
            }
        }
        let could_not: usize = tally.could_not.values().sum();
        eprintln!(
            "mapped sections oracle: {} files; compared {:?} ({} sections); refusals the loader shares {:?}; could not compare {could_not} {:?}",
            tally.files, tally.compared, tally.sections, tally.refusals_agreed, tally.could_not
        );
        assert!(
            tally.disagreements.is_empty(),
            "{} disagreement(s), the first:\n{}",
            tally.disagreements.len(),
            tally
                .disagreements
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        let floor = |label: &str| tally.compared.get(label).copied().unwrap_or(0);
        assert_eq!(floor("loaded to run"), 3);
        assert!(
            floor("System32 PE32+") >= FLOOR_SYSTEM32,
            "{:?}",
            tally.compared
        );
        assert!(
            floor("SysWOW64 PE32") >= FLOOR_SYSWOW64,
            "{:?}",
            tally.compared
        );
        assert!(
            could_not <= tally.files / CAP_DIVISOR,
            "{could_not} of {} files could not be compared, above 1 in {CAP_DIVISOR}",
            tally.files
        );
    }

    /// One DLL in how many the sweep maps, and one in how many is also loaded
    /// in full: a multiple, so those are among the mapped.
    const SWEEP_MODULUS: u64 = 5;
    const LOADER_MODULUS: u64 = 50;

    /// The floors: measured 2026-10-20 on Windows 10.0.26200 over every DLL
    /// (3,181 System32, 2,075 SysWOW64, all compared, 33,381 sections),
    /// then set below a fifth of that for the sweep. The sample by name took
    /// 656 and 437 on 2026-11-06, 637 and 415 being a fifth.
    const FLOOR_SYSTEM32: usize = 600;
    const FLOOR_SYSWOW64: usize = 380;
    const CAP_DIVISOR: usize = 50;
}

#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
