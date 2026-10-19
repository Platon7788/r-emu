//! A partial differential oracle for [`rdex::PeImage`], against the Windows
//! loader's own mapping of the same file.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference on the other side of this comparison is the host machine
//! layer — Windows' loader, its dumps, its ABI, its API — and what is being
//! compared is `rdex`'s reading of it. A red case in this file is a
//! **loader / ABI / shim** defect until a *single instruction or short
//! sequence* has been shown to diverge on a bare `remu64::Engine` with no PE
//! and no dump behind it; the instruction oracle for that is
//! `remu64/tests/differential/`, and `docs/CLAIMS.md` draws the line. Fix the
//! machine layer first, and go into `remu64/src/engine` only with that bare
//! reproduction in hand.
//!
//! # What this is, and what it is not
//!
//! Stage 5.6 of `docs/plans/dual-architecture.md` is the full PE-load oracle.
//! This is not it. It is the part that was available while the loader was being
//! written, built deliberately rather than left until the loader had been
//! landed unverified, and it is worth being exact about what it proves.
//!
//! **The reference.** `LoadLibraryExW` with
//! `LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE` asks this host's
//! own memory manager to map a PE as an *image* — sections at their virtual
//! addresses, `.bss` zero-filled, base relocations applied — without preparing
//! it for execution. That is exactly the output of [`PeImage`], produced by the
//! implementation this loader is imitating, over any DLL on the machine.
//!
//! **What it proves:** section placement, the `.bss` zero fill, the raw-data
//! clipping rule, the header copy, and every base relocation in the file, over
//! real images with tens of thousands of relocation sites each — far more than
//! a synthetic fixture can carry, and produced by a linker rather than by the
//! test.
//!
//! **What it does not prove:**
//!
//! - *Page permissions.* An image-resource mapping is created `SEC_IMAGE_NO_EXECUTE`,
//!   so `VirtualQuery` reports this host's protections for a *non-executable*
//!   view, not the ones a real load would give. Section rights are checked
//!   against the documented `PAGE_*` table in `pe_image_test.rs` instead;
//!   comparing them against a real load is 5.6's job.
//! - *The run.* Nothing here executes a byte. It compares the loaded image, as
//!   the plan says such an oracle can.
//! - *Imports.* Nothing here binds an import, and the reference has not bound
//!   one either; that is 5.5, and it needs its own gate.
//!
//! # The base the comparison is made at
//!
//! Not the address the view landed at. Windows relocates an image *section
//! object* once, to the base ASLR assigned the file, and every view of it —
//! including this one, mapped somewhere else entirely — shows that relocated
//! content. The loader records which base that was by **rewriting
//! `OptionalHeader.ImageBase` in the mapped header**, so the reference names
//! its own answer, and this oracle loads the same file at that base and
//! compares.
//!
//! That rewrite is itself a finding this oracle produced: before it,
//! `PeImage` copied the file's header verbatim and a relocated image's own
//! header disagreed with where it was. See
//! `PeImage::rewrite_mapped_image_base`.
//!
//! # Host requirements
//!
//! **Windows on x86-64.** `RDEX_REQUIRE_PE_LOAD_ORACLE=1` turns the skip into a
//! failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about that.
//! `tests/` is a separate crate and is deliberately exempt: calling the host's
//! loader and reading the image it mapped is the entire point of the file.

mod host_files;
mod pe_fixture;

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests here skipped for want of a Windows x86-64 host. Nothing reads
/// it at run time; it exists so a skip is countable rather than only an
/// `eprintln!` `cargo test` swallows.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_PE_LOAD_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that genuinely
/// is Windows. Same shape, and the same reasoning, as
/// `RDEX_REQUIRE_PE_SYMBOLIZER_ORACLE`.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_PE_LOAD_ORACLE=1 but this host is not Windows on x86-64: the loader \
             comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so its loader cannot be asked to map a PE \
         as the reference for rdex::PeImage"
    );
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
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
fn the_pe_load_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. It is what ties this module's `#[cfg]` to the
    /// gate that claims these comparisons are running: the `const _` at the
    /// end of the file names this path under the gate's own condition, so
    /// a host the gate says can run the oracle whose comparisons are
    /// nonetheless not compiled is a named build error rather than a binary
    /// that reports `ok` having compared nothing.
    ///
    /// Measured, not feared: adding one false term to this module's
    /// `#[cfg]` took this file from its full comparison count down to the
    /// three `oracle_check` unit tests, and it still reported `ok` with all
    /// twenty-seven strict-mode variables set.
    pub(super) const COMPILED: () = ();
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use crate::pe_fixture;

    use rdex::PeImage;
    use rdex::pe_image::RelocationKind;

    /// Sections the *host* rewrites after mapping, which are therefore not a
    /// statement about this loader.
    ///
    /// `fothk` is the hotpatch forwarder-thunk section Windows ships in modern
    /// system DLLs. It is a page of `INT3` holding a few `jmp rel32`
    /// instructions, and the kernel rewrites those displacements in the shared
    /// image section to point at a patched copy of the function elsewhere in
    /// memory. Measured on `wintrust.dll`: the file holds
    /// `e9 ab cb ff ff` at RVA 0x5c010 and the host's mapping holds
    /// `e9 ab b0 92 03` — a jump target 60 MB away, which is not in the file
    /// and cannot be derived from it.
    ///
    /// **This is the one exclusion in the comparison, and it is a section
    /// name, not a byte range.** Anything else that differs fails the test.
    const HOST_PATCHED_SECTIONS: &[&str] = &["fothk"];

    /// Which section an RVA fell in, for a difference report.
    fn section_name_at(image: &PeImage, rva: u64) -> String {
        image
            .sections()
            .iter()
            .find(|section| u64::from(section.rva) <= rva && rva < u64::from(section.end_rva()))
            .map(|section| section.name.clone())
            .unwrap_or_else(|| "the headers".to_string())
    }

    /// The modules compared. Chosen to be real, shipped, x64, relocatable, and
    /// **not already loaded into this test process** — see
    /// [`map_as_image_resource`] for why the second condition is load-bearing.
    /// `dbghelp` and `wintrust` are big enough to carry tens of thousands of
    /// relocations each.
    const REFERENCE_MODULES: &[&str] = &[
        "C:\\Windows\\System32\\wintrust.dll",
        "C:\\Windows\\System32\\netapi32.dll",
        "C:\\Windows\\System32\\dbghelp.dll",
        "C:\\Windows\\System32\\winhttp.dll",
    ];

    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;

        #[repr(C)]
        #[derive(Default)]
        pub struct MemoryBasicInformation {
            pub base_address: u64,
            pub allocation_base: u64,
            pub allocation_protect: u32,
            pub partition_id: u16,
            pub _pad: u16,
            pub region_size: usize,
            pub state: u32,
            pub protect: u32,
            pub kind: u32,
            pub _pad2: u32,
        }

        unsafe extern "system" {
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn GetLastError() -> u32;
            pub fn VirtualQuery(
                address: *const u8,
                info: *mut MemoryBasicInformation,
                len: usize,
            ) -> usize;
        }
    }

    /// [`map_as_image_resource`]'s two non-error refusals, as sentinels
    /// outside `GetLastError`'s range.
    const AS_DATAFILE: u32 = u32::MAX;
    const ALREADY_LOADED: u32 = u32::MAX - 1;
    const LOAD_LIBRARY_AS_DATAFILE: u32 = 0x0000_0002;
    const LOAD_LIBRARY_AS_IMAGE_RESOURCE: u32 = 0x0000_0020;
    const MEM_COMMIT: u32 = 0x1000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_GUARD: u32 = 0x100;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The host's image-resource mapping of `path`, and the raw handle to free
    /// it with.
    ///
    /// The handle `LoadLibraryExW` returns for such a mapping is **tagged**:
    /// the low bits carry the mapping kind and the base is the handle with
    /// them masked off. Bit 1 means "mapped as an image resource", and this
    /// asserts it, because a handle with *no* tag is an ordinary loaded module
    /// — which is what comes back for a DLL this process already has, and it
    /// is a completely different reference: its imports are bound to real
    /// addresses, so comparing an image against it would fail everywhere the
    /// IAT lives, for a reason that has nothing to do with this loader.
    ///
    /// The plan's own warning applies here: an oracle whose fixture the OS
    /// quietly declined proves nothing while looking green. A null return is
    /// `Err(GetLastError)`, which the reference-module test turns into a
    /// panic; a **datafile** fallback (tag 1 — the host would not map the
    /// file as an image and mapped it flat instead) is `Err(u32::MAX)`, so
    /// the corpus test can count it by name rather than compare a flat file
    /// against a mapped image.
    fn map_as_image_resource(path: &str) -> Result<(u64, win32::Handle), u32> {
        // SAFETY: `wide` NUL-terminates and the flags are a documented
        // combination; the returned handle is freed by the caller.
        let handle = unsafe {
            win32::LoadLibraryExW(
                wide(path).as_ptr(),
                core::ptr::null_mut(),
                LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
            )
        };
        if handle.is_null() {
            // SAFETY: reading the calling thread's last error.
            return Err(unsafe { win32::GetLastError() });
        }
        let raw = handle as u64;
        if raw & 0xf == 1 {
            // SAFETY: released once.
            unsafe {
                win32::FreeLibrary(handle);
            }
            return Err(AS_DATAFILE);
        }
        if raw & 0xf == 0 {
            // An ordinary module handle: the process has already loaded
            // this DLL, and such a module has its imports bound to real
            // addresses — it is not the reference this file compares
            // against. The reference-module test asserts this never
            // happens to its four; the corpus test counts it by name.
            // SAFETY: released once; the module stays loaded.
            unsafe {
                win32::FreeLibrary(handle);
            }
            return Err(ALREADY_LOADED);
        }
        assert_eq!(raw & 0xf, 2, "`{path}`: unknown handle tag {raw:#x}");
        Ok((raw & !0xfu64, handle))
    }

    /// `VirtualQuery`, as `(region_end, readable)`.
    fn region_at(address: u64, limit: u64) -> (u64, bool) {
        let mut info = win32::MemoryBasicInformation::default();
        // SAFETY: `VirtualQuery` reads the page tables and never dereferences
        // the address.
        let written = unsafe {
            win32::VirtualQuery(
                address as *const u8,
                &mut info,
                core::mem::size_of::<win32::MemoryBasicInformation>(),
            )
        };
        assert!(
            written > 0,
            "VirtualQuery refused {address:#x}, which is inside a view the host just mapped"
        );
        let readable = info.state == MEM_COMMIT
            && info.protect & PAGE_NOACCESS == 0
            && info.protect & PAGE_GUARD == 0;
        ((address + info.region_size as u64).min(limit), readable)
    }

    /// A `u32` out of the host's mapping.
    fn host_u32(address: u64) -> u32 {
        // SAFETY: every caller stays inside a view the loader mapped and
        // `VirtualQuery` reported committed and readable.
        unsafe { core::ptr::read_unaligned(address as *const u32) }
    }

    /// A `u64` out of the host's mapping.
    fn host_u64(address: u64) -> u64 {
        // SAFETY: as [`host_u32`].
        unsafe { core::ptr::read_unaligned(address as *const u64) }
    }

    /// The base the host's *image section* was relocated to, read out of the
    /// mapped header rather than guessed from the view's address — at the
    /// width the file's optional-header magic says (`ImageBase` is eight
    /// bytes at +24 in PE32+, four at +28 in PE32).
    fn mapped_image_base(view: u64, file: &[u8]) -> u64 {
        assert_eq!(
            host_u32(view) & 0xffff,
            0x5a4d,
            "the host mapped something that does not start with MZ"
        );
        let nt = view + u64::from(host_u32(view + 0x3c));
        assert_eq!(host_u32(nt), 0x0000_4550, "the host mapped a non-PE image");
        let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().unwrap()) as usize;
        let magic = u16::from_le_bytes(file[e_lfanew + 0x18..e_lfanew + 0x1a].try_into().unwrap());
        if magic == 0x20b {
            host_u64(nt + 0x18 + 24)
        } else {
            u64::from(host_u32(nt + 0x18 + 28))
        }
    }

    /// `SizeOfImage` from the host's mapped header.
    fn mapped_size_of_image(view: u64) -> u64 {
        let nt = view + u64::from(host_u32(view + 0x3c));
        u64::from(host_u32(nt + 0x18 + 0x38))
    }

    /// What comparing one file's mapping produced.
    struct Mapping {
        /// The base the host's own header reports.
        base: u64,
        /// `TimeDateStamp` from the host's mapped header — a file other
        /// than the one on disk, when it differs from the file's.
        host_time_date_stamp: u32,
        compared_bytes: u64,
        /// Non-`ABSOLUTE` sites our load applied.
        applied_relocations: usize,
        /// Bytes that differed in host-patched sections.
        patched_bytes: u64,
        /// `(section, count, first rva, host byte, our byte)` outside the
        /// host-patched sections.
        unexplained: Vec<(String, u64, u64, u8, u8)>,
        /// Our load refused the file the host mapped.
        refused: Option<String>,
        /// What our load accepted by the loader's rule.
        notes: Vec<String>,
    }

    /// **The comparison.** Our mapping of `file`, byte for byte against the
    /// host's image-resource mapping, at the base the host relocated to.
    fn compare_mapping(path: &str, file: &[u8]) -> Result<Mapping, u32> {
        compare_mapping_with(path, file, |file, base| {
            PeImage::load_at(file, base).map_err(|error| format!("{error:#}"))
        })
    }

    /// [`compare_mapping`] with the loader chosen by the caller — `load_at`
    /// for the strict comparisons, `load_with(LoadOptions::lenient().base(..))`
    /// for the lenient fixtures (wave 6 task 1).
    fn compare_mapping_with(
        path: &str,
        file: &[u8],
        load: impl Fn(&[u8], u64) -> Result<PeImage, String>,
    ) -> Result<Mapping, u32> {
        let (view, handle) = map_as_image_resource(path)?;
        let base = mapped_image_base(view, file);
        let size = mapped_size_of_image(view);
        let mut mapping = Mapping {
            base,
            host_time_date_stamp: host_u32(view + u64::from(host_u32(view + 0x3c)) + 8),
            compared_bytes: 0,
            applied_relocations: 0,
            patched_bytes: 0,
            unexplained: Vec::new(),
            refused: None,
            notes: Vec::new(),
        };

        let ours = match load(file, base) {
            Ok(ours) => ours,
            Err(error) => {
                mapping.refused = Some(error);
                // SAFETY: released once.
                unsafe {
                    win32::FreeLibrary(handle);
                }
                return Ok(mapping);
            }
        };
        mapping.notes = ours.load_notes().iter().map(|n| n.to_string()).collect();
        assert_eq!(
            ours.size_of_image(),
            size,
            "`{path}`: the host reserved {size:#x} bytes for this image and this loader produced {:#x}",
            ours.size_of_image()
        );

        // Walk the view region by region, skipping whatever the memory
        // manager left uncommitted or inaccessible; reading those here
        // would fault this test process, and a dump could not see them
        // either.
        let mut address = view;
        let end = view + size;
        // Every differing byte, grouped by the section it fell in, with
        // the first example. Collected in full rather than stopping at the
        // first: "which sections disagree, and by how much" is the
        // question, and a single RVA cannot answer it.
        let mut differences: BTreeMap<String, (u64, u64, u8, u8)> = BTreeMap::new();
        while address < end {
            let (region_end, readable) = region_at(address, end);
            assert!(
                region_end > address,
                "VirtualQuery made no progress at {address:#x}"
            );
            if readable {
                let rva = address - view;
                let length = (region_end - address) as usize;
                // SAFETY: the region is committed and readable and
                // `length` stays inside it.
                let host = unsafe { core::slice::from_raw_parts(address as *const u8, length) };
                let mine = &ours
                    .image()
                    .get(rva as usize..rva as usize + length)
                    .unwrap()[..];
                for (offset, (host_byte, my_byte)) in host.iter().zip(mine).enumerate() {
                    if host_byte == my_byte {
                        continue;
                    }
                    let at = rva + offset as u64;
                    let entry = differences
                        .entry(section_name_at(&ours, at))
                        .or_insert((0, at, *host_byte, *my_byte));
                    entry.0 += 1;
                }
                mapping.compared_bytes += length as u64;
            }
            address = region_end;
        }
        for (name, (count, first, host_byte, my_byte)) in differences {
            if HOST_PATCHED_SECTIONS.contains(&name.as_str()) {
                mapping.patched_bytes += count;
            } else {
                mapping
                    .unexplained
                    .push((name, count, first, host_byte, my_byte));
            }
        }
        mapping.applied_relocations = ours
            .relocations()
            .iter()
            .filter(|site| site.kind != RelocationKind::Absolute)
            .count();

        // SAFETY: `handle` came from `LoadLibraryExW` and is released once.
        unsafe {
            assert_ne!(win32::FreeLibrary(handle), 0, "FreeLibrary failed");
        }
        Ok(mapping)
    }

    /// **The comparison, on the four reference modules.**
    #[test]
    fn every_mapped_byte_matches_the_windows_loader() {
        if !super::host_can_run_the_oracle() {
            return;
        }

        let mut compared_bytes = 0u64;
        let mut compared_relocations = 0usize;
        let mut patched_bytes = 0u64;

        for path in REFERENCE_MODULES {
            let file = crate::host_files::read_or_panic(path);
            let mapping = compare_mapping(path, &file).unwrap_or_else(|error| {
                panic!(
                    "the host refused to map `{path}` as an image resource (GetLastError = {error}); this oracle's reference is that mapping, so there is nothing to compare against"
                )
            });
            if let Some(refused) = &mapping.refused {
                panic!("`{path}` is a shipped system DLL and this loader refused it: {refused}");
            }
            assert!(
                mapping.unexplained.is_empty(),
                "`{path}`, mapped at {:#x} (the base the host's own header reports), differs \
                 from the Windows loader's mapping in {} section(s) that nothing explains: {:?}. \
                 Each entry is (section, differing bytes, first RVA, host byte, our byte).",
                mapping.base,
                mapping.unexplained.len(),
                mapping.unexplained
            );
            assert!(
                mapping.applied_relocations > 0,
                "`{path}` produced no applicable relocations, so this comparison says nothing \
                 about relocation handling"
            );
            compared_bytes += mapping.compared_bytes;
            compared_relocations += mapping.applied_relocations;
            patched_bytes += mapping.patched_bytes;
        }

        assert!(
            compared_bytes > 1024 * 1024,
            "only {compared_bytes} bytes were compared; the reference modules must have been \
             mapped almost entirely inaccessible, which would make this test vacuous"
        );
        assert!(
            compared_relocations > 2_000,
            "only {compared_relocations} relocations stood behind this comparison; the point of \
             using real DLLs is that a linker supplies far more sites than a fixture can"
        );
        eprintln!(
            "pe-load oracle: {compared_bytes} bytes and {compared_relocations} applied \
             relocations compared against the Windows loader across {} modules; \
             {patched_bytes} byte(s) excluded as host-applied hotpatches",
            REFERENCE_MODULES.len()
        );
        assert!(
            patched_bytes * 1000 < compared_bytes,
            "{patched_bytes} of {compared_bytes} bytes were excluded as host hotpatches. That is \
             too large a share to be thunk rewrites, and an exclusion that grows is an exclusion \
             that is hiding something"
        );
    }

    /// `(Machine, TimeDateStamp, Subsystem)` of a file, or `None` for a
    /// file that is not shaped like a PE — the corpus holds every file in
    /// its directories.
    fn header_of(file: &[u8]) -> Option<(u16, u32, u16)> {
        if file.len() < 0x40 || &file[..2] != b"MZ" {
            return None;
        }
        let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().ok()?) as usize;
        if e_lfanew + 0x18 + 70 > file.len() || &file[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
            return None;
        }
        let at = |offset: usize| e_lfanew + offset;
        Some((
            u16::from_le_bytes(file[at(4)..at(6)].try_into().ok()?),
            u32::from_le_bytes(file[at(8)..at(12)].try_into().ok()?),
            u16::from_le_bytes(file[at(0x18 + 68)..at(0x18 + 70)].try_into().ok()?),
        ))
    }

    /// `IMAGE_SUBSYSTEM_NATIVE`: a kernel-mode image.
    const SUBSYSTEM_NATIVE: u16 = 1;

    /// Every file the loader-parity corpus names: `System32` and
    /// `SysWOW64` `*.dll` (each bounded by `RDEX_LOADER_PARITY_LIMIT`,
    /// default 400) plus every file under each `;`-separated directory in
    /// `RDEX_PE_CORPUS` — the same enumeration `loader_parity_oracle.rs`
    /// makes, so the byte comparison and the export comparison cover the
    /// same files.
    fn corpus() -> Vec<PathBuf> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let limit: usize = std::env::var("RDEX_LOADER_PARITY_LIMIT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(400);
        let mut paths = Vec::new();
        for directory in ["System32", "SysWOW64"] {
            let mut here: Vec<PathBuf> = std::fs::read_dir(Path::new(&root).join(directory))
                .expect("the system directory is readable")
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| {
                    path.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
                })
                .collect();
            here.sort_by_key(|path| path.file_name().map(|n| n.to_string_lossy().to_lowercase()));
            here.truncate(limit);
            paths.extend(here);
        }
        if let Ok(value) = std::env::var("RDEX_PE_CORPUS") {
            for directory in value.split(';').filter(|d| !d.trim().is_empty()) {
                let mut here: Vec<PathBuf> = std::fs::read_dir(directory.trim())
                    .unwrap_or_else(|error| {
                        panic!("RDEX_PE_CORPUS names `{directory}`, which cannot be read: {error}")
                    })
                    .flatten()
                    .map(|entry| entry.path())
                    .filter(|path| path.is_file())
                    .collect();
                here.sort();
                paths.extend(here);
            }
        }
        paths
    }

    /// **The comparison over the corpus, both bitnesses in one process.**
    /// An image-resource mapping needs no matching bitness, so every PE32
    /// and PE32+ file the host will map as an image is compared here —
    /// `Engine.dll` included when `RDEX_PE_CORPUS` names its directory.
    /// A file the host maps that this loader refuses is the implication
    /// broken, except a .NET image, which `PeImage` refuses by design
    /// (`check_not_managed`) and which is tallied by name.
    ///
    /// Two more things are tallied by name rather than compared, both
    /// measured 2026-09-18: a **kernel-mode image** (`Subsystem ==
    /// NATIVE`: `ci.dll`, `BOOTVID.DLL`) differs from the file in scattered
    /// bytes of its code sections — the kernel applies the image's dynamic
    /// relocations (retpoline / import-control transfers) when it maps a
    /// native image, which is not this loader's job; and a DLL the host
    /// mapped **from a different file** than the one on disk
    /// (`comctl32.dll`, SxS-redirected to the WinSxS copy), told by the
    /// mapped header's `TimeDateStamp` differing from the file's.
    #[test]
    fn every_corpus_file_the_host_maps_as_an_image_matches_byte_for_byte() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let mut seen = 0usize;
        let mut not_a_pe = 0usize;
        let mut host_declined: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        let mut as_datafile = Vec::new();
        let mut already_loaded = Vec::new();
        let mut managed = Vec::new();
        let mut native = Vec::new();
        let mut different_file = Vec::new();
        let mut compared = 0usize;
        let mut compared_bytes = 0u64;
        let mut relocated = 0usize;
        let mut applied = 0usize;
        let mut patched_bytes = 0u64;
        let mut refused = Vec::new();
        let mut differing = Vec::new();
        let mut notes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut corpus_seen = Vec::new();
        let mut unread = crate::host_files::HostFiles::new();

        for path in corpus() {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            seen += 1;
            let Some(file) = unread.read(&path) else {
                continue;
            };
            let Some((_, time_date_stamp, subsystem)) = header_of(&file) else {
                not_a_pe += 1;
                continue;
            };
            let path_text = path.display().to_string();
            if std::env::var("RDEX_PE_CORPUS")
                .is_ok_and(|v| path_text.starts_with(v.split(';').next().unwrap_or("").trim()))
            {
                corpus_seen.push(name.clone());
            }
            match compare_mapping(&path_text, &file) {
                Err(AS_DATAFILE) => as_datafile.push(name),
                Err(ALREADY_LOADED) => already_loaded.push(name),
                Err(error) => host_declined.entry(error).or_default().push(name),
                Ok(mapping) => {
                    if mapping.host_time_date_stamp != time_date_stamp {
                        different_file.push(format!(
                            "{name} (file stamp {time_date_stamp:#x}, mapped {:#x})",
                            mapping.host_time_date_stamp
                        ));
                        continue;
                    }
                    if let Some(why) = mapping.refused {
                        if why.contains(".NET/CLI image") {
                            managed.push(name);
                        } else {
                            refused.push(format!("{name}: {why}"));
                        }
                        continue;
                    }
                    if subsystem == SUBSYSTEM_NATIVE {
                        native.push(format!(
                            "{name}: {}",
                            if mapping.unexplained.is_empty() {
                                "byte-identical".to_string()
                            } else {
                                format!("{:?}", mapping.unexplained)
                            }
                        ));
                        continue;
                    }
                    compared += 1;
                    compared_bytes += mapping.compared_bytes;
                    patched_bytes += mapping.patched_bytes;
                    if mapping.applied_relocations > 0 {
                        relocated += 1;
                        applied += mapping.applied_relocations;
                    }
                    if !mapping.unexplained.is_empty() {
                        differing.push(format!(
                            "{name} at {:#x}: {:?}",
                            mapping.base, mapping.unexplained
                        ));
                    }
                    for note in mapping.notes {
                        let code = note[..6].to_string();
                        notes.entry(code).or_default().push(name.clone());
                    }
                }
            }
        }
        eprintln!(
            "pe-load oracle (corpus): {seen} files seen ({}), {not_a_pe} not a PE, {} the host would not map as an image ({} of them mapped as a flat datafile instead), {} already loaded in this process, {} .NET images refused by design, {compared} compared byte for byte ({compared_bytes} bytes, {relocated} relocated by the host with {applied} sites applied, {patched_bytes} hotpatched byte(s) excluded)",
            unread.summary(),
            host_declined.values().map(Vec::len).sum::<usize>() + as_datafile.len(),
            as_datafile.len(),
            already_loaded.len(),
            managed.len(),
        );
        for (error, files) in &host_declined {
            eprintln!("  host GetLastError {error}: {}", files.join(", "));
        }
        if !as_datafile.is_empty() {
            eprintln!(
                "  mapped as a datafile, not an image: {}",
                as_datafile.join(", ")
            );
        }
        if !native.is_empty() {
            eprintln!(
                "  kernel-mode (NATIVE subsystem) images, not compared — the kernel applies their dynamic relocations: {}",
                native.join("; ")
            );
        }
        if !different_file.is_empty() {
            eprintln!(
                "  the host mapped a different file than the one on disk (SxS redirection): {}",
                different_file.join(", ")
            );
        }
        if !already_loaded.is_empty() {
            eprintln!(
                "  already loaded in this process, so no image-resource view to compare: {}",
                already_loaded.join(", ")
            );
        }
        for (code, files) in &notes {
            let mut files = files.clone();
            files.dedup();
            eprintln!("  {code}: {} file(s): {}", files.len(), files.join(", "));
        }
        if !corpus_seen.is_empty() {
            eprintln!(
                "  RDEX_PE_CORPUS files compared: {}",
                corpus_seen.join(", ")
            );
        }
        assert!(
            refused.is_empty(),
            "the host mapped {} file(s) as an image that this loader refused:\n{}",
            refused.len(),
            refused.join("\n")
        );
        assert!(
            differing.is_empty(),
            "{} file(s) differ from the host's mapping outside the host-patched sections:\n{}",
            differing.len(),
            differing.join("\n")
        );
        assert!(
            compared >= 300,
            "only {compared} corpus files were compared; the floor is 300; {}",
            unread.report()
        );
        assert!(
            patched_bytes * 1000 < compared_bytes,
            "{patched_bytes} of {compared_bytes} bytes were excluded as host hotpatches"
        );
    }

    /// **The leniency fixtures under the image-resource mapping**, both
    /// widths in this one process. Measured 2026-09-18 and pinned:
    ///
    /// - The host maps every fixture that carries a `LoadNote` — including
    ///   the unaligned block, the zero `SizeOfBlock`, and the type-`0xb`
    ///   block — as an image resource, **at its preferred base and without
    ///   reading the relocation table**: the mapped header's `ImageBase` is
    ///   the file's, and the relocated site holds the file's bytes. An
    ///   image-resource view of a non-ASLR file is not relocated (the
    ///   reference modules are, because their *section objects* were
    ///   relocated for ASLR when Windows first mapped them), so this
    ///   mapping cannot measure relocation arithmetic — the
    ///   `DONT_RESOLVE_DLL_REFERENCES` load in `loader_parity_oracle.rs`
    ///   does that, with the preferred base reserved.
    /// - Every one of them compares byte for byte with `PeImage::load_at`
    ///   at that base, which carries `PE1003` (the table was not read)
    ///   and the export notes the fixture was built for.
    #[test]
    fn the_leniency_fixtures_map_as_the_host_maps_them() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rdex-pe-image-oracle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut compared = 0usize;
        let mut relocated_by_host = Vec::new();
        for is_64_bit in [true, false] {
            let preferred = if is_64_bit {
                pe_fixture::PREFERRED_BASE_64
            } else {
                pe_fixture::PREFERRED_BASE_32
            };
            for fixture in pe_fixture::leniency_fixtures(is_64_bit) {
                let label = format!("{} ({}-bit)", fixture.name, if is_64_bit { 64 } else { 32 });
                let path = dir.join(format!(
                    "{}-{}.dll",
                    fixture.name,
                    if is_64_bit { 64 } else { 32 }
                ));
                std::fs::write(&path, &fixture.file).unwrap();
                let mapping = compare_mapping(&path.display().to_string(), &fixture.file)
                    .unwrap_or_else(|error| {
                        panic!("{label}: the host would not map the fixture as an image (GetLastError {error}); every fixture is a loadable DLL and the plain ones proved it")
                    });
                assert_eq!(
                    mapping.base, preferred,
                    "{label}: the image-resource view was relocated to {:#x}",
                    mapping.base
                );
                assert!(
                    mapping.refused.is_none(),
                    "{label}: the host mapped it and PeImage::load_at refused: {:?}",
                    mapping.refused
                );
                assert!(
                    mapping.unexplained.is_empty(),
                    "{label}: differs from the host's mapping: {:?}",
                    mapping.unexplained
                );
                assert!(
                    mapping.compared_bytes >= 0x1000,
                    "{label}: only {} bytes compared",
                    mapping.compared_bytes
                );
                if mapping.applied_relocations > 0 {
                    relocated_by_host.push(label.clone());
                }
                if !fixture.probes.is_empty() {
                    assert!(
                        mapping.notes.iter().any(|n| n.starts_with("PE1003")),
                        "{label}: at the preferred base the load must say the table was not read: {:?}",
                        mapping.notes
                    );
                }
                compared += 1;
            }
        }
        assert!(
            relocated_by_host.is_empty(),
            "the image-resource mapping relocated {relocated_by_host:?}; the pinned measurement is that it does not, and the doc comment above has to change with it"
        );
        eprintln!(
            "pe-load oracle (fixtures): {compared} leniency fixtures mapped by the host as image resources at their preferred base, none relocated, all byte-identical to PeImage::load_at"
        );
    }

    /// **`load` and `load_lenient` on every file the host ships** (wave 6
    /// task 1, VectRE item 3): leniency changes nothing about a well-formed
    /// file. Over the reference modules and the same corpus the byte
    /// comparison walks, every file `load` accepts, `load_lenient` accepts
    /// with the **same bytes and the same diagnostics, entry for entry**,
    /// and nothing `Degraded`; every file `load` refuses, `load_lenient`
    /// either refuses with the same variant or accepts naming, as
    /// `Degraded`, exactly the fault `load` refused — tallied by name and
    /// printed, so a corpus file that only loads leniently is a line in the
    /// output rather than a silence.
    #[test]
    fn every_corpus_file_loads_identically_under_load_and_load_lenient() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        use rdex::pe_image::PeLoadError;
        let mut paths: Vec<PathBuf> = REFERENCE_MODULES.iter().map(PathBuf::from).collect();
        paths.extend(corpus());
        let mut identical = 0usize;
        let mut not_a_pe = 0usize;
        let mut both_refused: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut only_lenient: Vec<String> = Vec::new();
        let mut notes: BTreeMap<String, usize> = BTreeMap::new();
        let mut failures = Vec::new();
        let mut unread = crate::host_files::HostFiles::new();
        for path in &paths {
            let Some(file) = unread.read(path) else {
                continue;
            };
            if header_of(&file).is_none() {
                not_a_pe += 1;
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            let strict = PeImage::load_with(&file, rdex::pe_image::LoadOptions::strict());
            let lenient = PeImage::load_lenient(&file);
            match (strict, lenient) {
                (Ok((strict, strict_diagnostics)), Ok((lenient, lenient_diagnostics))) => {
                    if strict.image() != lenient.image() {
                        failures.push(format!("{name}: the bytes differ"));
                    }
                    if strict_diagnostics != lenient_diagnostics {
                        failures.push(format!(
                            "{name}: the diagnostics differ: strict [{strict_diagnostics}] lenient [{lenient_diagnostics}]"
                        ));
                    }
                    if !lenient_diagnostics.degraded().is_empty() {
                        failures.push(format!(
                            "{name}: a file load() accepts has a Degraded entry: {lenient_diagnostics}"
                        ));
                    }
                    let folded: Vec<&str> = strict_diagnostics
                        .notes()
                        .iter()
                        .filter(|entry| entry.code.starts_with("PE1"))
                        .map(|entry| entry.code)
                        .collect();
                    let kept: Vec<&str> =
                        strict.load_notes().iter().map(|note| note.code()).collect();
                    if folded != kept {
                        failures.push(format!(
                            "{name}: load_notes() {kept:?} and the PE1xxx notes of diagnostics() {folded:?} disagree"
                        ));
                    }
                    for entry in lenient_diagnostics.iter() {
                        *notes.entry(entry.code.to_string()).or_default() += 1;
                    }
                    identical += 1;
                }
                (Err(strict), Err(lenient)) => {
                    if strict.code() != lenient.code() {
                        failures.push(format!(
                            "{name}: load() refused {} and load_lenient() refused {}: {lenient}",
                            strict.code(),
                            lenient.code()
                        ));
                    }
                    *both_refused.entry(strict.code()).or_default() += 1;
                }
                (Err(strict), Ok((_, diagnostics))) => {
                    let import_slot = matches!(
                        strict,
                        PeLoadError::DirectoryPastImage { index: 1 | 13, .. }
                    );
                    let named = diagnostics
                        .degraded()
                        .iter()
                        .any(|entry| entry.code == strict.code())
                        || (import_slot && !diagnostics.by_code("PE0017").is_empty());
                    if !named {
                        failures.push(format!(
                            "{name}: load() refused with {} and load_lenient() accepted without a Degraded entry of that code: {diagnostics}",
                            strict.code()
                        ));
                    }
                    if !matches!(
                        strict,
                        PeLoadError::DirectoryPastImage { .. }
                            | PeLoadError::DirectoryZeroRva { .. }
                            | PeLoadError::TruncatedFile { .. }
                    ) {
                        failures.push(format!(
                            "{name}: load_lenient() accepted a file load() refused for a reason no policy covers: {strict}"
                        ));
                    }
                    only_lenient.push(format!("{name}: {}", strict.code()));
                }
                (Ok(_), Err(lenient)) => {
                    failures.push(format!(
                        "{name}: load() accepted and load_lenient() refused: {lenient}"
                    ));
                }
            }
        }
        eprintln!(
            "pe-load oracle (lenient parity): {identical} files identical under load() and load_lenient() (bytes and diagnostics), {}, {not_a_pe} not a PE, {} refused by both, {} accepted only leniently",
            unread.summary(),
            both_refused.values().sum::<usize>(),
            only_lenient.len()
        );
        for (code, count) in &both_refused {
            eprintln!("  refused by both: {code} x {count}");
        }
        if !only_lenient.is_empty() {
            eprintln!(
                "  accepted only by load_lenient(): {}",
                only_lenient.join(", ")
            );
        }
        for (code, count) in &notes {
            eprintln!("  {code}: {count} file(s)");
        }
        assert!(
            failures.is_empty(),
            "{} file(s) load differently under the two policies:\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert!(
            identical >= 300,
            "only {identical} corpus files were compared under both policies; the floor is 300; {}",
            unread.report()
        );
        assert!(
            notes.get("PE0014").copied().unwrap_or(0) >= 100,
            "only {} files carried the PE0014 DVRT note; every Win10+ system DLL declares one (D9)",
            notes.get("PE0014").copied().unwrap_or(0)
        );
    }

    /// What the **memory manager** does with the seven files the lenient
    /// policies exist for (`pe_fixture::lenient_fixtures`, both widths), and
    /// what `load_lenient` does beside it — wave 6 task 1. This leg maps
    /// each as an image resource, which is `MiCreateImageFileMap` and
    /// nothing of `ntdll`'s; the `DONT_RESOLVE_DLL_REFERENCES` leg in
    /// `loader_parity_oracle.rs` is the loader's own answer, and the two
    /// agree on every fixture (measured 2026-09-19, Windows 11 Pro
    /// 10.0.26200, pinned in [`lenient_verdict`]):
    ///
    /// - `broken_chain` (a relocation block for a page past the image): the
    ///   memory manager maps it at the preferred base without reading the
    ///   table; `load` and `load_lenient` both accept it with `PE1003`, byte
    ///   for byte the host's.
    /// - `reloc_slot_past_image`, `iat_past_image` (a directory *slot* past
    ///   `SizeOfImage`, wholly or partly), `import_size_garbled` (an import
    ///   `Size` of `0xffff`): **the memory manager maps all three** — it
    ///   reads no data directory but the certificate table's offset — and
    ///   so does `ntdll` with `DONT_RESOLVE_DLL_REFERENCES` (leg 4 of the
    ///   parity oracle). `load` refuses each (`PE0002`; a header that lies
    ///   about a directory is refused up front, as it always was),
    ///   `load_lenient` drops the size-driven slots whole, keeps the import
    ///   slot (`PE0017`), and matches the host byte for byte. Strict `load`
    ///   is stricter than the loader **by choice**; which slots a full load
    ///   actually reads, and so which `load` should refuse by the loader's
    ///   rule, is Task 9's per-directory oracle.
    /// - the three truncated shapes (`0x10` into a `0x200` declared range;
    ///   exactly `0x200` of `0x400`, a sector boundary; `0x210` of `0x400`,
    ///   inside the last sector): **the memory manager refuses every one as
    ///   an image** — `LoadLibraryExW(LOAD_LIBRARY_AS_IMAGE_RESOURCE)` fell
    ///   back to a flat datafile view (tag 1) — and `ntdll` refuses them
    ///   with `ERROR_BAD_EXE_FORMAT`. A sector-aligned cut is no different.
    ///   `TruncatedFilePolicy::Refuse` (`load`) is therefore the loader's
    ///   rule; `MapWhatIsThere` (`load_lenient`) is an analysis leniency the
    ///   loader does not take, and its `Degraded` entry says so by name. The
    ///   brief expected the opposite; the host overruled it.
    #[test]
    fn the_lenient_fixtures_map_as_the_host_maps_them() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        use rdex::pe_image::LoadOptions;
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rdex-pe-lenient-oracle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut failures = Vec::new();
        let mut measured = Vec::new();
        for (is_64_bit, fixture) in [true, false].into_iter().flat_map(|w| {
            pe_fixture::lenient_fixtures(w)
                .into_iter()
                .map(move |f| (w, f))
        }) {
            let bits = if is_64_bit { 64 } else { 32 };
            let path = dir.join(format!("{}-{bits}.dll", fixture.name));
            std::fs::write(&path, &fixture.file).unwrap();
            let mapping =
                compare_mapping_with(&path.display().to_string(), &fixture.file, |file, base| {
                    PeImage::load_with(file, LoadOptions::lenient().base(base))
                        .map(|(image, _)| image)
                        .map_err(|error| error.to_string())
                });
            let lenient = PeImage::load_lenient(&fixture.file);
            let strict = PeImage::load(&fixture.file);
            let line = match &mapping {
                Ok(mapping) => format!(
                    "host mapped it at {:#x}; {} bytes compared, differences {:?}; ours refused: {:?}; notes {:?}",
                    mapping.base,
                    mapping.compared_bytes,
                    mapping.unexplained,
                    mapping.refused,
                    mapping.notes
                ),
                Err(AS_DATAFILE) => "host mapped it as a flat datafile, not an image".to_string(),
                Err(error) => format!("host refused it with GetLastError {error}"),
            };
            eprintln!("== {} ({bits}-bit): {line}", fixture.name);
            eprintln!(
                "   load(): {}",
                match &strict {
                    Ok(_) => "ok".to_string(),
                    Err(error) => format!("refused: {error:#}"),
                }
            );
            eprintln!(
                "   load_lenient(): {}",
                match &lenient {
                    Ok((_, diagnostics)) =>
                        format!("ok [{}]", diagnostics.to_string().replace('\n', " | ")),
                    Err(error) => format!("refused: {error}"),
                }
            );
            // Task FUZZ-F1 fix round 1: the raw data a short file does not
            // hold is `Truncated` to the chunk view, every byte of every
            // range the load names, and never `Zero` — the host refuses
            // these files, so nothing reads those bytes as zero.
            let truncated_as_truncated = lenient.as_ref().ok().map(|(image, _)| {
                use rdex::byte_source::{ByteSource, Chunk};
                !image.truncated_ranges().is_empty()
                    && image.truncated_ranges().iter().all(|&(rva, len)| {
                        image
                            .chunks(u64::from(rva), u64::from(len))
                            .all(|chunk| matches!(chunk, Chunk::Truncated(_) | Chunk::Held(_)))
                            && matches!(image.chunk_at(u64::from(rva), 1), Chunk::Truncated(_))
                    })
            });
            measured.push((
                format!("{} ({bits}-bit)", fixture.name),
                fixture.name,
                mapping,
                lenient.is_ok(),
                strict.is_ok(),
                truncated_as_truncated,
            ));
        }
        for (label, name, mapping, lenient_ok, strict_ok, truncated_as_truncated) in &measured {
            let verdict = lenient_verdict(name);
            let mut fail = |what: String| failures.push(format!("{label}: {what}"));
            match verdict {
                LenientVerdict::HostMaps { strict_loads } => {
                    let Ok(mapping) = mapping else {
                        fail(format!(
                            "the host was measured to map this file and said {:?}",
                            mapping.as_ref().err()
                        ));
                        continue;
                    };
                    if let Some(refused) = &mapping.refused {
                        fail(format!(
                            "the host mapped it and load_lenient refused: {refused}"
                        ));
                        continue;
                    }
                    if !mapping.unexplained.is_empty() {
                        fail(format!(
                            "load_lenient differs from the host's mapping: {:?}",
                            mapping.unexplained
                        ));
                    }
                    if mapping.compared_bytes < 0x1000 {
                        fail(format!("only {} bytes compared", mapping.compared_bytes));
                    }
                    if !lenient_ok {
                        fail("load_lenient at the preferred base refused it".to_string());
                    }
                    if *strict_ok != strict_loads {
                        fail(format!(
                            "load() was measured to {} this file",
                            if strict_loads { "accept" } else { "refuse" }
                        ));
                    }
                }
                LenientVerdict::HostRefuses {
                    error,
                    lenient_loads,
                } => {
                    if mapping.as_ref().err() != Some(&error) {
                        fail(format!(
                            "the host was measured to refuse with GetLastError {error} and said {:?}",
                            mapping.as_ref().map(|m| m.base)
                        ));
                    }
                    if *lenient_ok != lenient_loads {
                        fail(format!(
                            "load_lenient was measured to {} this file",
                            if lenient_loads { "accept" } else { "refuse" }
                        ));
                    }
                    if *strict_ok {
                        fail("load() accepted a file the host refuses".to_string());
                    }
                    if *truncated_as_truncated != Some(true) {
                        fail(format!(
                            "the chunk view does not answer Truncated over the raw data the file is short of: {truncated_as_truncated:?}"
                        ));
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} lenient fixture verdict(s) differ from what was measured:\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert_eq!(measured.len(), 14, "seven lenient fixtures at two widths");
    }

    /// What the host was measured to do with each lenient fixture.
    enum LenientVerdict {
        /// The image-resource mapping succeeds; `load_lenient` at that base
        /// matches it byte for byte, and `load()` accepts or refuses the
        /// same file as `strict_loads` says.
        HostMaps { strict_loads: bool },
        /// `LoadLibraryExW` will not map the file as an image: `error` is
        /// its `GetLastError`, or [`AS_DATAFILE`] when it fell back to a flat
        /// datafile view instead of failing. `load()` refuses the file too,
        /// and `load_lenient` accepts it iff `lenient_loads`.
        HostRefuses { error: u32, lenient_loads: bool },
    }

    /// Read off the printout of
    /// [`the_lenient_fixtures_map_as_the_host_maps_them`] on 2026-09-19,
    /// the same at both widths.
    fn lenient_verdict(name: &str) -> LenientVerdict {
        match name {
            "broken_chain" => LenientVerdict::HostMaps { strict_loads: true },
            "reloc_slot_past_image" | "iat_past_image" | "import_size_garbled" => {
                LenientVerdict::HostMaps {
                    strict_loads: false,
                }
            }
            "truncated_file" | "truncated_sector_boundary" | "truncated_last_sector" => {
                LenientVerdict::HostRefuses {
                    error: AS_DATAFILE,
                    lenient_loads: true,
                }
            }
            other => panic!("lenient fixture `{other}` has no verdict; measure it and add one"),
        }
    }

    /// The no-oracle rebase check from `pe_image_test.rs`, run over real system
    /// DLLs instead of a fixture.
    ///
    /// The synthetic version carries three relocation sites. This one carries
    /// every site a linker emitted, which is the difference between "the code
    /// path executes" and "the code path executes over the shapes real images
    /// actually contain".
    #[test]
    fn real_dlls_rebase_by_exactly_the_delta_and_nothing_else() {
        if !super::host_can_run_the_oracle() {
            return;
        }

        let mut total_sites = 0u64;
        for path in REFERENCE_MODULES {
            let file = crate::host_files::read_or_panic(path);
            let first = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));
            // A delta with bits set across several bytes. `0x1_0000_0000`
            // would change exactly one byte of each site, and a test whose
            // sites each move by one byte cannot tell a 64-bit add from an
            // 8-bit one.
            let moved_to = first.preferred_base() + 0x0001_2345_6000;
            let second = PeImage::load_at(&file, moved_to).unwrap();
            let delta = moved_to.wrapping_sub(first.preferred_base());

            // The sites are `second`'s: at the preferred base the table is
            // not read, as the loader does not read it (`PE1003`).
            assert!(first.relocations().is_empty());
            let mut covered = vec![false; first.image().len()];
            let (field, width) = first.image_base_field();
            for byte in 0..width {
                covered[field + byte] = true;
            }
            for site in second.relocations() {
                for byte in 0..site.kind.width() {
                    covered[site.rva as usize + byte] = true;
                }
            }

            let mut changed = 0u64;
            let (first_flat, second_flat) = (first.image().to_flat(), second.image().to_flat());
            for (rva, (before, after)) in first_flat.iter().zip(&second_flat).enumerate() {
                if before == after {
                    continue;
                }
                changed += 1;
                assert!(
                    covered[rva],
                    "`{path}`: rebasing changed the byte at RVA {rva:#x}, which no relocation \
                     covers"
                );
            }

            let mut moved = 0u64;
            for site in second.relocations() {
                let at = site.rva as usize;
                match site.kind {
                    RelocationKind::Absolute => assert_eq!(
                        first_flat[at], second_flat[at],
                        "`{path}`: an ABSOLUTE relocation at {at:#x} changed a byte"
                    ),
                    RelocationKind::HighLow => {
                        let before = u32::from_le_bytes(
                            first.image().get(at..at + 4).unwrap()[..]
                                .try_into()
                                .unwrap(),
                        );
                        let after = u32::from_le_bytes(
                            second.image().get(at..at + 4).unwrap()[..]
                                .try_into()
                                .unwrap(),
                        );
                        assert_eq!(after, before.wrapping_add(delta as u32));
                        moved += 1;
                    }
                    RelocationKind::Dir64 => {
                        let before = u64::from_le_bytes(
                            first.image().get(at..at + 8).unwrap()[..]
                                .try_into()
                                .unwrap(),
                        );
                        let after = u64::from_le_bytes(
                            second.image().get(at..at + 8).unwrap()[..]
                                .try_into()
                                .unwrap(),
                        );
                        assert_eq!(
                            after,
                            before.wrapping_add(delta),
                            "`{path}`: the DIR64 site at RVA {:#x} did not move by the delta",
                            site.rva
                        );
                        moved += 1;
                    }
                    other => panic!("`{path}`: a {other:?} site in a shipped x64 DLL"),
                }
            }
            assert!(
                moved > 0 && changed >= moved,
                "`{path}`: {moved} sites moved and {changed} bytes changed; every applied site \
                 must have moved at least one byte under a delta with bits in several of them"
            );
            total_sites += moved;
        }
        assert!(
            total_sites > 2_000,
            "only {total_sites} relocation sites were rebased across the whole reference set; \
             the point of using real DLLs is that a linker supplies far more than a fixture can"
        );
    }

    /// A module read back out of memory is the image `load` mapped (task
    /// FUZZ-F1 fix round 1, M9): `from_mapped_memory` over the image mapped
    /// into an `OwnedMemory` by `map_into`, over `as_memory`, and over a
    /// dump holding only the pages the image holds — on the leniency
    /// fixtures at both widths and on System32 and SysWOW64 DLLs — gives,
    /// section by section, the same extent, the same pages holding
    /// something and the same pages of nothing but zero, and the same bytes.
    /// The headers are left out: `from_mapped_memory` rewrites each
    /// section's raw pointer and size to its own RVA, and that is its
    /// documented answer, not a difference.
    #[test]
    fn a_module_read_back_from_memory_is_the_image_load_mapped() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        use remu64::Permission;
        use remu64::memory::{MemoryTrait, OwnedMemory};

        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        for is_64_bit in [true, false] {
            for fixture in pe_fixture::leniency_fixtures(is_64_bit) {
                files.push((
                    format!("{} ({}-bit)", fixture.name, if is_64_bit { 64 } else { 32 }),
                    fixture.file,
                ));
            }
        }
        let dlls = [
            "System32\\kernelbase.dll",
            "System32\\ntdll.dll",
            "System32\\wintrust.dll",
            "System32\\dbghelp.dll",
            "SysWOW64\\kernelbase.dll",
            "SysWOW64\\ntdll.dll",
        ];
        for dll in dlls {
            let path = format!("{root}\\{dll}");
            let file = crate::host_files::read_or_panic(&path);
            files.push((dll.to_string(), file));
        }

        let mut compared = 0usize;
        let mut pages_held = 0usize;
        let mut failures = Vec::new();
        for (label, file) in &files {
            let image = PeImage::load(file)
                .unwrap_or_else(|error| panic!("{label}: the loader refuses it: {error:#}"));
            let base = image.base();
            let mut mapped = OwnedMemory::new();
            image
                .map_into(&mut mapped)
                .unwrap_or_else(|error| panic!("{label}: map_into: {error:#}"));
            // A dump: the pages the image holds, and nothing else.
            let mut dump = OwnedMemory::new();
            let mut pages: Vec<(u64, u64)> = Vec::new();
            for (rva, bytes) in image.image().extents() {
                let start = u64::from(rva) & !0xFFF;
                let end = (u64::from(rva) + bytes.len() as u64).next_multiple_of(0x1000);
                match pages.last_mut() {
                    Some(last) if start <= last.1 => last.1 = last.1.max(end),
                    _ => pages.push((start, end)),
                }
            }
            for (start, end) in pages {
                dump.map(base + start, (end - start) as usize, Permission::READ)
                    .expect("maps");
            }
            for (rva, bytes) in image.image().extents() {
                dump.write_code(base + u64::from(rva), bytes)
                    .expect("writes");
            }
            let as_memory = image.as_memory();
            let doors: [(&str, &dyn MemoryTrait); 3] = [
                ("map_into", &mapped),
                ("as_memory", &as_memory),
                ("dump", &dump),
            ];
            for (door, memory) in doors {
                let back = match PeImage::from_mapped_memory(memory, base) {
                    Ok(back) => back,
                    Err(error) => {
                        failures.push(format!("{label} via {door}: refused: {error:#}"));
                        continue;
                    }
                };
                compared += 1;
                if back.size_of_image() != image.size_of_image() {
                    failures.push(format!(
                        "{label} via {door}: SizeOfImage {:#x}, the load's {:#x}",
                        back.size_of_image(),
                        image.size_of_image()
                    ));
                }
                let shape = |image: &PeImage| {
                    image
                        .sections()
                        .iter()
                        .map(|s| (s.name.clone(), s.rva, s.mapped_size, s.characteristics))
                        .collect::<Vec<_>>()
                };
                if shape(&back) != shape(&image) {
                    failures.push(format!("{label} via {door}: the section table differs"));
                    continue;
                }
                for section in image.sections() {
                    let mut page = section.rva as usize;
                    let end = section.end_rva() as usize;
                    while page < end {
                        let stop = (page + 0x1000).min(end);
                        let held =
                            |image: &PeImage| image.image().runs(page..stop).next().is_some();
                        let want = image.image().get(page..stop).expect("inside the image");
                        let got = back.image().get(page..stop).expect("inside the image");
                        let nonzero = want.iter().any(|&b| b != 0);
                        // Held versus zero: a page holding something is held
                        // in both; a page the load holds nothing of is held
                        // by nothing read back. (A held page of zero bytes
                        // reads back as zero fill, which reads the same.)
                        if nonzero && !held(&back) {
                            failures.push(format!(
                                "{label} via {door}: `{}` page {page:#x} holds bytes and was read back as zero fill",
                                section.name
                            ));
                        }
                        if !held(&image) && held(&back) {
                            failures.push(format!(
                                "{label} via {door}: `{}` page {page:#x} is zero fill and was read back held",
                                section.name
                            ));
                        }
                        if want != got {
                            let at = want
                                .iter()
                                .zip(got.iter())
                                .position(|(a, b)| a != b)
                                .unwrap_or(0);
                            failures.push(format!(
                                "{label} via {door}: `{}` differs at RVA {:#x}: {:#04x} read back, {:#04x} loaded",
                                section.name,
                                page + at,
                                got[at],
                                want[at]
                            ));
                        }
                        pages_held += usize::from(nonzero);
                        page = stop;
                    }
                }
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert_eq!(
            compared,
            3 * files.len(),
            "every file through every door was compared"
        );
        assert!(
            pages_held > 1_000,
            "only {pages_held} held pages were compared; the System32 DLLs alone hold thousands"
        );
    }
}

/// Task IMAGEBASE-FIXED-COLLISION: what a relocated module's mapped header
/// says its `ImageBase` is, measured on this host's loader, against what
/// `PeImage` serves for the same file at the same base.
///
/// Three ways an image ends up away from its preferred base, each loaded for
/// real (`LoadLibraryExW` with `DONT_RESOLVE_DLL_REFERENCES`: mapped and
/// relocated, nothing run):
///
/// - **a `DYNAMIC_BASE` image**, relocated by the kernel to the base ASLR
///   picked;
/// - **a fixed-base image (no `DYNAMIC_BASE`) whose preferred base is taken**
///   (this process's `kernel32.dll`'s), relocated in user mode by `ntdll`;
/// - **a fixed-base image under Mandatory ASLR**: a child of this binary that
///   turns on `ProcessASLRPolicy.EnableForceRelocateImages` for itself, then
///   loads a fixed-base image whose preferred base is free.
///
/// The live header page, below `SizeOfHeaders`, must equal `PeImage::load_at`'s
/// at the base the module landed at. Each case is loaded with realistic
/// `DllCharacteristics` sets as well as the bare bit (fix round 1, I1): a
/// `/DYNAMICBASE:NO` link still carries `NX_COMPAT` and
/// `TERMINAL_SERVER_AWARE` (`0x8100`), and only bit `0x40` may decide.
#[cfg(all(windows, target_arch = "x86_64"))]
mod image_base {
    pub(super) const COMPILED: () = ();

    use crate::pe_fixture::*;
    use remu64::Permission;
    use remu64::memory::{MemoryTrait, OwnedMemory};

    type Handle = *mut core::ffi::c_void;

    #[allow(non_snake_case)]
    mod win32 {
        use super::Handle;

        #[repr(C)]
        #[derive(Default)]
        pub struct MemoryBasicInformation {
            pub base_address: u64,
            pub allocation_base: u64,
            pub allocation_protect: u32,
            pub partition_id: u16,
            pub _pad: u16,
            pub region_size: usize,
            pub state: u32,
            pub protect: u32,
            pub kind: u32,
            pub _pad2: u32,
        }

        /// `STARTUPINFOEXW` (x64): `STARTUPINFOW` and the attribute list.
        #[repr(C)]
        pub struct StartupInfoExW {
            pub cb: u32,
            pub reserved: *mut u16,
            pub desktop: *mut u16,
            pub title: *mut u16,
            pub numbers: [u32; 8],
            pub show_window: u16,
            pub reserved2_size: u16,
            pub reserved2: *mut u8,
            pub std_input: Handle,
            pub std_output: Handle,
            pub std_error: Handle,
            pub attribute_list: *mut core::ffi::c_void,
        }

        #[repr(C)]
        pub struct ProcessInformation {
            pub process: Handle,
            pub thread: Handle,
            pub process_id: u32,
            pub thread_id: u32,
        }

        unsafe extern "system" {
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn GetLastError() -> u32;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn GetCurrentProcess() -> Handle;
            pub fn VirtualQuery(
                address: *const u8,
                info: *mut MemoryBasicInformation,
                len: usize,
            ) -> usize;
            pub fn InitializeProcThreadAttributeList(
                list: *mut core::ffi::c_void,
                count: u32,
                flags: u32,
                size: *mut usize,
            ) -> i32;
            pub fn UpdateProcThreadAttribute(
                list: *mut core::ffi::c_void,
                flags: u32,
                attribute: usize,
                value: *const core::ffi::c_void,
                size: usize,
                previous: *mut core::ffi::c_void,
                returned: *mut usize,
            ) -> i32;
            pub fn DeleteProcThreadAttributeList(list: *mut core::ffi::c_void);
            pub fn CreateProcessW(
                application: *const u16,
                command_line: *mut u16,
                process_attributes: *const core::ffi::c_void,
                thread_attributes: *const core::ffi::c_void,
                inherit_handles: i32,
                creation_flags: u32,
                environment: *const core::ffi::c_void,
                current_directory: *const u16,
                startup_info: *const StartupInfoExW,
                process_information: *mut ProcessInformation,
            ) -> i32;
            pub fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
            pub fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
            pub fn TerminateProcess(process: Handle, code: u32) -> i32;
            pub fn CloseHandle(handle: Handle) -> i32;
            pub fn GetProcessMitigationPolicy(
                process: Handle,
                policy: i32,
                buffer: *mut core::ffi::c_void,
                len: usize,
            ) -> i32;
        }
    }

    const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x1;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_FREE: u32 = 0x1_0000;
    /// `PROCESS_MITIGATION_POLICY::ProcessASLRPolicy`.
    const PROCESS_ASLR_POLICY: i32 = 1;
    /// `PROCESS_MITIGATION_ASLR_POLICY.EnableForceRelocateImages`.
    const ENABLE_FORCE_RELOCATE_IMAGES: u32 = 0x2;
    const DYNAMIC_BASE: u16 = 0x40;
    /// Fixed-base `DllCharacteristics` sets: none, the usual
    /// `/DYNAMICBASE:NO` link (`TERMINAL_SERVER_AWARE | NX_COMPAT`), and that
    /// with `HIGH_ENTROPY_VA` (fix round 1, I1: a mask other than bit `0x40`
    /// alone must go red here).
    const FIXED_BASE_FLAGS: [u16; 3] = [0, 0x8100, 0x8120];
    /// `DYNAMIC_BASE` sets: the bare bit, and the usual `/DYNAMICBASE` link
    /// (`TERMINAL_SERVER_AWARE | NX_COMPAT | DYNAMIC_BASE | HIGH_ENTROPY_VA`).
    const DYNAMIC_BASE_FLAGS: [u16; 2] = [DYNAMIC_BASE, 0x8160];
    /// The environment variable that makes [`forced_relocation_child`] the
    /// measurement rather than a no-op.
    const CHILD: &str = "RDEX_IMAGE_BASE_FORCED_RELOCATION_CHILD";
    /// A preferred base nothing on this host maps by default (checked free
    /// before each use).
    const FREE_PREFERRED: u64 = 0x0000_0066_6000_0000;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn kernel32_base() -> u64 {
        // SAFETY: a NUL-terminated name; the handle needs no release.
        let base = unsafe { win32::GetModuleHandleW(wide("kernel32.dll").as_ptr()) } as u64;
        assert_ne!(base, 0, "this process has no kernel32.dll");
        base
    }

    fn is_free(base: u64, size: u64) -> bool {
        let mut info = win32::MemoryBasicInformation::default();
        // SAFETY: `VirtualQuery` reads page tables, never the address.
        let written = unsafe {
            win32::VirtualQuery(
                base as *const u8,
                &mut info,
                core::mem::size_of::<win32::MemoryBasicInformation>(),
            )
        };
        written > 0
            && info.state == MEM_FREE
            && info.base_address + info.region_size as u64 >= base + size
    }

    /// A host-loadable x64 DLL preferring `preferred`, with one `DIR64`
    /// relocation at `DATA_RVA` pointing at its own `.text`.
    fn fixture(preferred: u64, dll_characteristics: u16) -> Vec<u8> {
        let mut data = vec![0u8; 0x100];
        data[..8].copy_from_slice(&(preferred + u64::from(TEXT_RVA)).to_le_bytes());
        let mut fixture = Fixture::x64()
            .host_loadable()
            .image_base(preferred)
            .section(Section::text(vec![0xC3; 0x10]))
            // The kernel maps an image whose sections are contiguous.
            .section(Section::rdata(vec![0; 0x10]))
            .section(Section::data(data))
            .reloc_block(DATA_RVA, &[(IMAGE_REL_BASED_DIR64, 0)]);
        fixture.dll_characteristics = dll_characteristics;
        fixture.build()
    }

    /// One real load of a fixture, measured.
    pub(super) struct Live {
        pub file: Vec<u8>,
        pub preferred: u64,
        pub actual: u64,
        /// `OptionalHeader.ImageBase` in the mapped header.
        pub header_image_base: u64,
        /// The relocated slot at `DATA_RVA`.
        pub slot: u64,
        /// Every committed, readable page of the module, copied out at the
        /// address it was loaded at.
        pub memory: OwnedMemory,
    }

    impl Live {
        fn line(&self, case: &str) -> String {
            format!(
                "IMAGEBASE-MEASURE case={case} preferred={:#x} actual={:#x} header={:#x} slot={:#x}",
                self.preferred, self.actual, self.header_image_base, self.slot
            )
        }
    }

    fn load_live(case: &str, preferred: u64, dll_characteristics: u16) -> Live {
        let file = fixture(preferred, dll_characteristics);
        let path =
            std::env::temp_dir().join(format!("rdex_imagebase_{case}_{}.dll", std::process::id()));
        std::fs::write(&path, &file).unwrap();
        // SAFETY: a NUL-terminated path; the flag maps and relocates only.
        let module = unsafe {
            win32::LoadLibraryExW(
                wide(&path.to_string_lossy()).as_ptr(),
                core::ptr::null_mut(),
                DONT_RESOLVE_DLL_REFERENCES,
            )
        };
        assert!(
            !module.is_null(),
            "{case}: this host did not load the fixture: error {}",
            // SAFETY: the calling thread's last error.
            unsafe { win32::GetLastError() }
        );
        let actual = module as u64;
        // SAFETY: inside the module the loader mapped; the header page is
        // committed and readable.
        let header_image_base = unsafe {
            let e_lfanew = core::ptr::read_unaligned((actual + 0x3c) as *const u32);
            core::ptr::read_unaligned((actual + u64::from(e_lfanew) + 0x18 + 0x18) as *const u64)
        };
        // SAFETY: the relocated slot, inside the module's `.data`.
        let slot =
            unsafe { core::ptr::read_unaligned((actual + u64::from(DATA_RVA)) as *const u64) };
        let memory = copy_pages(actual, u64::from(SIZE_OF_IMAGE));
        // SAFETY: the handle came from LoadLibraryExW; released once.
        unsafe { win32::FreeLibrary(module) };
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            slot,
            actual + u64::from(TEXT_RVA),
            "{case}: the loader did not relocate the fixture for {actual:#x}"
        );
        Live {
            file,
            preferred,
            actual,
            header_image_base,
            slot,
            memory,
        }
    }

    fn copy_pages(base: u64, size: u64) -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        let mut address = base;
        while address < base + size {
            let mut info = win32::MemoryBasicInformation::default();
            // SAFETY: `VirtualQuery` reads page tables, never the address.
            let written = unsafe {
                win32::VirtualQuery(
                    address as *const u8,
                    &mut info,
                    core::mem::size_of::<win32::MemoryBasicInformation>(),
                )
            };
            assert!(written > 0, "VirtualQuery refused {address:#x}");
            let end = (address + info.region_size as u64).min(base + size);
            if info.state == MEM_COMMIT && info.protect & 0x101 == 0 {
                // SAFETY: committed, readable, and inside the region.
                let bytes = unsafe {
                    core::slice::from_raw_parts(address as *const u8, (end - address) as usize)
                };
                memory
                    .map(
                        address,
                        bytes.len().next_multiple_of(0x1000),
                        Permission::READ,
                    )
                    .unwrap();
                memory.write_code(address, bytes).unwrap();
            }
            address = end;
        }
        memory
    }

    /// Every way `PeImage` serves this module's header, against the header
    /// the process held: `(door, first differing offset, ours, live)` for
    /// each door that differs.
    fn header_differences(live: &Live) -> Vec<String> {
        let headers = SIZE_OF_HEADERS as usize;
        let mut held = vec![0u8; headers];
        live.memory.read(live.actual, &mut held).unwrap();
        let mut differing = Vec::new();
        let mut compare = |door: &str, ours: &[u8]| {
            if let Some(at) = (0..headers).find(|&i| ours[i] != held[i]) {
                let e_lfanew = u32::from_le_bytes(held[0x3c..0x40].try_into().unwrap()) as usize;
                let field = e_lfanew + 0x18 + 0x18;
                let read =
                    |bytes: &[u8]| u64::from_le_bytes(bytes[field..field + 8].try_into().unwrap());
                differing.push(format!(
                    "{door}: header byte {at:#x} is {:#04x}, the process held {:#04x} (ImageBase served {:#x}, held {:#x})",
                    ours[at],
                    held[at],
                    read(ours),
                    read(&held)
                ));
            }
        };
        let loaded = rdex::PeImage::load_at(&live.file, live.actual).unwrap();
        compare("PeImage::load_at", &loaded.image().get(0..headers).unwrap());
        // `PeImage::from_mapped_memory` over the live pages is compared on
        // the `ImageBase` field only: its header also carries the section
        // raw fields rewritten to the memory layout (measured: `SizeOfRawData`
        // at header byte 0x158 differs in every case), by design. Its
        // `ImageBase` must be the process's (fix round 1, M3).
        let read_back = rdex::PeImage::from_mapped_memory(&live.memory, live.actual).unwrap();
        let (field, width) = read_back.image_base_field();
        let ours = read_back.image().get(field..field + width).unwrap();
        if ours[..] != held[field..field + width] {
            differing.push(format!(
                "PeImage::from_mapped_memory: ImageBase served {:02x?}, the process held {:02x?}",
                &ours[..],
                &held[field..field + width]
            ));
        }
        differing
    }

    /// The fixed-base case, red before the fix: `ntdll` relocated the module
    /// and left the file's `ImageBase` in its header.
    #[test]
    fn a_fixed_base_dll_relocated_over_a_taken_base_is_served_with_the_header_it_kept() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let taken = kernel32_base();
        for flags in FIXED_BASE_FLAGS {
            let case = format!("fixed_taken_{flags:#x}");
            let live = load_live(&case, taken, flags);
            eprintln!("{}", live.line(&case));
            assert_ne!(
                live.actual, taken,
                "{case}: the preferred base was free after all"
            );
            assert_eq!(
                live.header_image_base, taken,
                "measured: a fixed-base DLL (DllCharacteristics {flags:#x}) relocated in user mode keeps its preferred ImageBase in the mapped header; this host wrote {:#x}",
                live.header_image_base
            );
            let differing = header_differences(&live);
            assert!(differing.is_empty(), "{case}: {}", differing.join("\n"));
        }
    }

    /// The `DYNAMIC_BASE` case, which must stay as it is: the kernel relocated
    /// the module and wrote the load base into its header.
    #[test]
    fn a_dynamic_base_dll_is_served_with_its_load_base_in_the_header() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let taken = kernel32_base();
        for flags in DYNAMIC_BASE_FLAGS {
            let case = format!("dynamic_taken_{flags:#x}");
            let live = load_live(&case, taken, flags);
            eprintln!("{}", live.line(&case));
            assert_ne!(
                live.actual, taken,
                "{case}: the preferred base was free after all"
            );
            assert_eq!(
                live.header_image_base, live.actual,
                "measured: a DYNAMIC_BASE DLL's (DllCharacteristics {flags:#x}) mapped header says its load base; this host wrote {:#x}",
                live.header_image_base
            );
            let differing = header_differences(&live);
            assert!(differing.is_empty(), "{case}: {}", differing.join("\n"));
        }
    }

    /// The control: a fixed-base DLL whose preferred base is free lands there
    /// and nothing is rewritten.
    #[test]
    fn a_fixed_base_dll_at_its_free_preferred_base_is_not_moved() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        assert!(
            is_free(FREE_PREFERRED, u64::from(SIZE_OF_IMAGE)),
            "{FREE_PREFERRED:#x} is not free in this process"
        );
        let live = load_live("fixed_free", FREE_PREFERRED, 0);
        eprintln!("{}", live.line("fixed_free"));
        assert_eq!(live.actual, FREE_PREFERRED);
        assert_eq!(live.header_image_base, FREE_PREFERRED);
        let differing = header_differences(&live);
        assert!(differing.is_empty(), "{}", differing.join("\n"));
    }

    /// `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`.
    const PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: usize = 0x0002_0007;
    /// `PROCESS_CREATION_MITIGATION_POLICY_FORCE_RELOCATE_IMAGES_ALWAYS_ON`.
    const FORCE_RELOCATE_IMAGES_ALWAYS_ON: u64 = 0x1 << 8;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const WAIT_OBJECT_0: u32 = 0;

    /// Run [`forced_relocation_child`] in a child of this binary created
    /// with Mandatory ASLR (`FORCE_RELOCATE_IMAGES_ALWAYS_ON`; this host
    /// refuses `SetProcessMitigationPolicy(ProcessASLRPolicy, ..)` at run
    /// time with error 5, so it is a creation attribute), and return what it
    /// wrote. Only the child this creates is ever waited on or terminated.
    pub(super) fn run_forced_relocation_child() -> String {
        let out =
            std::env::temp_dir().join(format!("rdex_imagebase_forced_{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&out);
        let exe = std::env::current_exe().unwrap();
        let mut command_line = wide(&format!(
            "\"{}\" --exact image_base::forced_relocation_child --nocapture --test-threads=1",
            exe.display()
        ));
        let mut environment: Vec<u16> = Vec::new();
        for (key, value) in std::env::vars() {
            if key == CHILD {
                continue;
            }
            environment.extend(format!("{key}={value}").encode_utf16());
            environment.push(0);
        }
        environment.extend(format!("{CHILD}={}", out.display()).encode_utf16());
        environment.extend([0, 0]);
        let (pid, code) = spawn_force_relocated(&mut command_line, Some(environment.as_slice()));
        let written = std::fs::read_to_string(&out).unwrap_or_default();
        let _ = std::fs::remove_file(&out);
        assert_eq!(
            code, 0,
            "the Mandatory ASLR child (pid {pid}) exited {code:#x}; it wrote:\n{written}"
        );
        assert!(
            written.contains("IMAGEBASE-CHILD-DONE"),
            "the child did not finish its measurement:\n{written}"
        );
        written
    }

    /// Create `command_line` as a process with Mandatory ASLR
    /// (`FORCE_RELOCATE_IMAGES_ALWAYS_ON`), with `environment` (a Unicode
    /// block) or this process's, wait for it (two minutes, then terminate
    /// this one child by its handle), and return its pid and exit code.
    fn spawn_force_relocated(command_line: &mut [u16], environment: Option<&[u16]>) -> (u32, u32) {
        let mut size = 0usize;
        // SAFETY: the documented size query (a null list).
        unsafe { win32::InitializeProcThreadAttributeList(core::ptr::null_mut(), 1, 0, &mut size) };
        let mut list = vec![0u64; size.div_ceil(8)];
        let policy: u64 = FORCE_RELOCATE_IMAGES_ALWAYS_ON;
        // SAFETY: `list` is `size` bytes, 8-aligned; `policy` outlives the
        // list, which is deleted below before either is dropped.
        unsafe {
            assert_ne!(
                win32::InitializeProcThreadAttributeList(list.as_mut_ptr().cast(), 1, 0, &mut size),
                0
            );
            assert_ne!(
                win32::UpdateProcThreadAttribute(
                    list.as_mut_ptr().cast(),
                    0,
                    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                    (&policy as *const u64).cast(),
                    8,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                ),
                0
            );
        }
        let startup = win32::StartupInfoExW {
            cb: core::mem::size_of::<win32::StartupInfoExW>() as u32,
            reserved: core::ptr::null_mut(),
            desktop: core::ptr::null_mut(),
            title: core::ptr::null_mut(),
            numbers: [0; 8],
            show_window: 0,
            reserved2_size: 0,
            reserved2: core::ptr::null_mut(),
            std_input: core::ptr::null_mut(),
            std_output: core::ptr::null_mut(),
            std_error: core::ptr::null_mut(),
            attribute_list: list.as_mut_ptr().cast(),
        };
        let mut info = win32::ProcessInformation {
            process: core::ptr::null_mut(),
            thread: core::ptr::null_mut(),
            process_id: 0,
            thread_id: 0,
        };
        // SAFETY: every pointer is to a live, NUL-terminated buffer or a
        // structure of the documented layout; the handles are closed below.
        let created = unsafe {
            win32::CreateProcessW(
                core::ptr::null(),
                command_line.as_mut_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                environment.map_or(core::ptr::null(), |block| block.as_ptr().cast()),
                core::ptr::null(),
                &startup,
                &mut info,
            )
        };
        // SAFETY: the list was initialised above.
        unsafe { win32::DeleteProcThreadAttributeList(list.as_mut_ptr().cast()) };
        assert_ne!(
            created,
            0,
            "CreateProcessW with FORCE_RELOCATE_IMAGES_ALWAYS_ON failed: error {}",
            // SAFETY: the calling thread's last error.
            unsafe { win32::GetLastError() }
        );
        eprintln!("Mandatory ASLR child: pid {}", info.process_id);
        let mut code = 0u32;
        // SAFETY: the handles CreateProcessW returned, each closed once.
        unsafe {
            if win32::WaitForSingleObject(info.process, 120_000) != WAIT_OBJECT_0 {
                win32::TerminateProcess(info.process, 1);
                win32::WaitForSingleObject(info.process, 10_000);
            }
            win32::GetExitCodeProcess(info.process, &mut code);
            win32::CloseHandle(info.thread);
            win32::CloseHandle(info.process);
        }
        (info.process_id, code)
    }

    /// The value of `key=` on the measurement line of `case`.
    fn measured(written: &str, case: &str, key: &str) -> u64 {
        let line = written
            .lines()
            .find(|line| line.contains(&format!("IMAGEBASE-MEASURE case={case} ")))
            .unwrap_or_else(|| panic!("no measurement for {case}:\n{written}"));
        let value = line
            .split_whitespace()
            .find_map(|field| field.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("no {key} in {line}"));
        u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
    }

    /// Mandatory ASLR, measured in a child of this binary created with it.
    #[test]
    fn a_fixed_base_dll_under_mandatory_aslr() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let written = run_forced_relocation_child();
        eprintln!("{written}");
        let differing: Vec<&str> = written
            .lines()
            .filter(|line| line.starts_with("IMAGEBASE-DIFFERS"))
            .collect();
        // Measured 2026-10-19: Mandatory ASLR moves a fixed-base image off a
        // free preferred base, and its header keeps the file's `ImageBase`
        // all the same; a `DYNAMIC_BASE` image's says the load base.
        let at = |case: &str, key: &str| measured(&written, case, key);
        // Every case moved (fix round 1, M2): the free ones by the policy,
        // the taken ones because kernel32 holds their base.
        for case in [
            "forced_fixed_free",
            "forced_fixed_free_nx",
            "forced_fixed_taken",
            "forced_dynamic_taken",
            "forced_dynamic_taken_nx",
        ] {
            assert_ne!(
                at(case, "actual"),
                at(case, "preferred"),
                "{case}: the image stayed at its preferred base, so the child did not measure a moved image"
            );
        }
        for case in [
            "forced_fixed_free",
            "forced_fixed_free_nx",
            "forced_fixed_taken",
        ] {
            assert_eq!(
                at(case, "header"),
                at(case, "preferred"),
                "{case}: a fixed-base image moved under Mandatory ASLR has a header ImageBase other than the file's"
            );
        }
        for case in ["forced_dynamic_taken", "forced_dynamic_taken_nx"] {
            assert_eq!(
                at(case, "header"),
                at(case, "actual"),
                "{case}: a DYNAMIC_BASE image under Mandatory ASLR has a header ImageBase other than its load base"
            );
        }
        assert!(differing.is_empty(), "{}", differing.join("\n"));
    }

    /// [`a_fixed_base_dll_under_mandatory_aslr`]'s child: a no-op unless
    /// [`CHILD`] names the file to write the measurement to.
    #[test]
    fn forced_relocation_child() {
        let Ok(out) = std::env::var(CHILD) else {
            return;
        };
        let mut lines = Vec::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            forced_relocation_measurement(&mut lines)
        }));
        if let Err(payload) = result {
            let why = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            lines.push(format!("IMAGEBASE-CHILD-PANICKED {why}"));
        }
        std::fs::write(&out, lines.join("\n")).unwrap();
    }

    fn forced_relocation_measurement(lines: &mut Vec<String>) {
        let mut now: u32 = 0;
        // SAFETY: a 4-byte PROCESS_MITIGATION_ASLR_POLICY out-buffer.
        let got = unsafe {
            win32::GetProcessMitigationPolicy(
                win32::GetCurrentProcess(),
                PROCESS_ASLR_POLICY,
                (&mut now as *mut u32).cast(),
                4,
            )
        };
        assert_ne!(got, 0);
        lines.push(format!("IMAGEBASE-POLICY aslr_flags={now:#x}"));
        assert_ne!(
            now & ENABLE_FORCE_RELOCATE_IMAGES,
            0,
            "the policy did not take"
        );
        assert!(is_free(FREE_PREFERRED, u64::from(SIZE_OF_IMAGE)));
        for (case, preferred, characteristics) in [
            ("forced_fixed_free", FREE_PREFERRED, 0),
            ("forced_fixed_free_nx", FREE_PREFERRED, 0x8100),
            ("forced_fixed_taken", kernel32_base(), 0),
            ("forced_dynamic_taken", kernel32_base(), DYNAMIC_BASE),
            ("forced_dynamic_taken_nx", kernel32_base(), 0x8160),
        ] {
            let live = load_live(case, preferred, characteristics);
            lines.push(live.line(case));
            for difference in header_differences(&live) {
                lines.push(format!("IMAGEBASE-DIFFERS case={case} {difference}"));
            }
        }
        lines.push("IMAGEBASE-CHILD-DONE".to_string());
    }

    // --- PE32, in a WoW64 child (fix round 1, I2) ---------------------------

    /// A preferred base a WoW64 process does not map by default; the
    /// control's load asserts it was free.
    const FREE_PREFERRED_32: u64 = 0x6660_0000;

    /// Numbers each PE32 child's output file and fixture directory.
    static NEXT32: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// The PE32 twin of [`fixture`]: one `HIGHLOW` site at `DATA_RVA`.
    fn fixture32(preferred: u64, dll_characteristics: u16) -> Vec<u8> {
        let mut data = vec![0u8; 0x100];
        data[..4].copy_from_slice(&((preferred + u64::from(TEXT_RVA)) as u32).to_le_bytes());
        let mut fixture = Fixture::x86()
            .host_loadable()
            .image_base(preferred)
            .section(Section::text(vec![0xC3; 0x10]))
            .section(Section::rdata(vec![0; 0x10]))
            .section(Section::data(data))
            .reloc_block(DATA_RVA, &[(IMAGE_REL_BASED_HIGHLOW, 0)]);
        fixture.dll_characteristics = dll_characteristics;
        fixture.build()
    }

    /// `win32_fixture/imagebase32.rs`, built once for `i686-pc-windows-msvc`.
    fn child32() -> &'static std::path::Path {
        static CHILD32: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        CHILD32.get_or_init(|| {
            let source = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join("win32_fixture")
                .join("imagebase32.rs");
            let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
                .join(format!("rdex-imagebase32-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let exe = dir.join("imagebase32.exe");
            let output = std::process::Command::new("rustc")
                .args(["--edition", "2024", "--target", "i686-pc-windows-msvc", "-O"])
                .args(["-C", "debuginfo=0", "-C", "link-arg=/DEBUG:NONE"])
                .arg(&source)
                .arg("-o")
                .arg(&exe)
                .output()
                .expect("rustc runs");
            assert!(
                output.status.success(),
                "rustc could not build the PE32 image-base child; `rustup target add i686-pc-windows-msvc` (a gate requirement since task R38.2) is what it wants:\n{}{}",
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout)
            );
            exe
        })
    }

    /// Run the PE32 child with `args` after its output file, plainly or under
    /// Mandatory ASLR, and return what it wrote.
    fn run32(args: &[String], forced: bool) -> String {
        // One file per call: the tests here run in parallel, and two of them
        // ask the same question (fix round 1: a shared name lost one answer).
        let out = std::env::temp_dir().join(format!(
            "rdex_imagebase32_{}_{}_{}.txt",
            std::process::id(),
            u8::from(forced),
            NEXT32.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&out);
        let exe = child32();
        let code = if forced {
            let mut line = format!("\"{}\" \"{}\"", exe.display(), out.display());
            for arg in args {
                line.push_str(&format!(" \"{arg}\""));
            }
            spawn_force_relocated(&mut wide(&line), None).1
        } else {
            let status = std::process::Command::new(exe)
                .arg(&out)
                .args(args)
                .status()
                .expect("the PE32 child starts");
            status.code().unwrap_or(-1) as u32
        };
        let written = std::fs::read_to_string(&out).unwrap_or_default();
        let _ = std::fs::remove_file(&out);
        assert!(
            code == 0 && written.contains("IB done"),
            "the PE32 child exited {code:#x} (forced: {forced}) and wrote:\n{written}"
        );
        written
    }

    fn field32<'a>(line: &'a str, key: &str) -> &'a str {
        line.split_whitespace()
            .find_map(|field| field.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("no {key} in {line}"))
    }

    fn hex32(value: &str) -> u64 {
        u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
    }

    /// One PE32 case: its name, preferred base, flags, and what its header
    /// must say (`true`: the load base; `false`: the file's value).
    type Case32 = (&'static str, u64, u16, bool);

    /// Load `cases` in one WoW64 child and hold each to the measured rule and
    /// to `PeImage::load_at`; return the measurement lines.
    fn measure32(cases: &[Case32], forced: bool) -> Vec<String> {
        let dir = std::env::temp_dir().join(format!(
            "rdex_imagebase32_dlls_{}_{}_{}",
            std::process::id(),
            u8::from(forced),
            NEXT32.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut args = vec!["load".to_string()];
        let mut files = Vec::new();
        for (name, preferred, flags, _) in cases {
            let file = fixture32(*preferred, *flags);
            let path = dir.join(format!("{name}.dll"));
            std::fs::write(&path, &file).unwrap();
            args.push(path.display().to_string());
            files.push(file);
        }
        let written = run32(&args, forced);
        let _ = std::fs::remove_dir_all(&dir);
        let policy = written
            .lines()
            .find(|line| line.starts_with("IB policy="))
            .expect("the child reports its policy");
        let aslr = hex32(field32(policy, "policy"));
        assert_eq!(
            aslr & u64::from(ENABLE_FORCE_RELOCATE_IMAGES) != 0,
            forced,
            "the PE32 child's ASLR policy is {aslr:#x}, forced: {forced}"
        );
        let mut measured = vec![policy.to_string()];
        for (index, ((name, preferred, flags, says_load_base), file)) in
            cases.iter().zip(&files).enumerate()
        {
            let line = written
                .lines()
                .find(|line| line.starts_with(&format!("IB dll={index} ")))
                .unwrap_or_else(|| panic!("{name}: no line:\n{written}"));
            assert!(
                !line.contains("error="),
                "{name}: the WoW64 loader refused it: {line}"
            );
            let actual = hex32(field32(line, "actual"));
            let header = hex32(field32(line, "header"));
            let slot = hex32(field32(line, "slot"));
            measured.push(format!(
                "IMAGEBASE32 case={name} flags={flags:#x} forced={forced} preferred={preferred:#x} actual={actual:#x} header={header:#x} slot={slot:#x}"
            ));
            assert_eq!(
                slot,
                actual + u64::from(TEXT_RVA),
                "{name}: the loader did not relocate it"
            );
            let expected = if *says_load_base { actual } else { *preferred };
            assert_eq!(
                header, expected,
                "measured: {name} (PE32, DllCharacteristics {flags:#x}, preferred {preferred:#x}, loaded at {actual:#x}) has ImageBase {header:#x} in its mapped header"
            );
            let live: Vec<u8> = (0..SIZE_OF_HEADERS as usize)
                .map(|i| u8::from_str_radix(&field32(line, "bytes")[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            let loaded = rdex::PeImage::load_at(file, actual).unwrap();
            let ours = loaded.image().get(0..SIZE_OF_HEADERS as usize).unwrap();
            if let Some(at) = (0..live.len()).find(|&i| ours[i] != live[i]) {
                panic!(
                    "{name}: PeImage::load_at's header byte {at:#x} is {:#04x}, the WoW64 process held {:#04x}",
                    ours[at], live[at]
                );
            }
        }
        measured
    }

    /// PE32 in a WoW64 process: a fixed-base DLL over the process's own
    /// `kernel32.dll` keeps the file's `ImageBase`, a `DYNAMIC_BASE` one says
    /// its load base, and a fixed-base DLL at a free base is the control.
    #[test]
    fn pe32_dlls_in_a_wow64_process_keep_or_rewrite_image_base_by_dynamic_base() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let kernel32 = run32(&["kernel32".to_string()], false);
        let taken = hex32(field32(
            kernel32
                .lines()
                .find(|l| l.starts_with("IB kernel32="))
                .unwrap(),
            "kernel32",
        ));
        assert!(
            taken != 0 && taken < 1 << 32,
            "the WoW64 kernel32 at {taken:#x}"
        );
        let measured = measure32(
            &[
                ("fixed_free", FREE_PREFERRED_32, 0, false),
                ("fixed_taken", taken, 0, false),
                ("fixed_taken_nx", taken, 0x8100, false),
                ("dynamic_taken", taken, DYNAMIC_BASE, true),
                ("dynamic_taken_nx", taken, 0x8140, true),
            ],
            false,
        );
        eprintln!("{}", measured.join("\n"));
        let actual = |name: &str| {
            hex32(field32(
                measured
                    .iter()
                    .find(|l| l.contains(&format!("case={name} ")))
                    .unwrap(),
                "actual",
            ))
        };
        assert_eq!(actual("fixed_free"), FREE_PREFERRED_32, "the control moved");
        for name in [
            "fixed_taken",
            "fixed_taken_nx",
            "dynamic_taken",
            "dynamic_taken_nx",
        ] {
            assert_ne!(
                actual(name),
                taken,
                "{name}: the preferred base was free after all"
            );
        }
    }

    /// PE32 under Mandatory ASLR: the WoW64 child is created with
    /// `FORCE_RELOCATE_IMAGES_ALWAYS_ON`, as the PE32+ one is.
    #[test]
    fn pe32_dlls_under_mandatory_aslr() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let kernel32 = run32(&["kernel32".to_string()], false);
        let taken = hex32(field32(
            kernel32
                .lines()
                .find(|l| l.starts_with("IB kernel32="))
                .unwrap(),
            "kernel32",
        ));
        let measured = measure32(
            &[
                ("forced_fixed_free", FREE_PREFERRED_32, 0, false),
                ("forced_fixed_free_nx", FREE_PREFERRED_32, 0x8100, false),
                ("forced_fixed_taken", taken, 0x8100, false),
                ("forced_dynamic_taken", taken, 0x8140, true),
            ],
            true,
        );
        eprintln!("{}", measured.join("\n"));
        for line in &measured[1..] {
            assert_ne!(
                field32(line, "actual"),
                field32(line, "preferred"),
                "under Mandatory ASLR every case moved: {line}"
            );
        }
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED, image_base::COMPILED];
