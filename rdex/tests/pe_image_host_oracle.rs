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
    /// quietly declined proves nothing while looking green. A null return is a
    /// panic naming `GetLastError`, never a skip.
    fn map_as_image_resource(path: &str) -> (u64, win32::Handle) {
        // SAFETY: `wide` NUL-terminates and the flags are a documented
        // combination; the returned handle is freed by the caller.
        let handle = unsafe {
            win32::LoadLibraryExW(
                wide(path).as_ptr(),
                core::ptr::null_mut(),
                LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
            )
        };
        assert!(
            !handle.is_null(),
            "the host refused to map `{path}` as an image resource (GetLastError = {}); this \
             oracle's reference is that mapping, so there is nothing to compare against",
            // SAFETY: reading the calling thread's last error.
            unsafe { win32::GetLastError() }
        );
        let raw = handle as u64;
        assert_eq!(
            raw & 0xf,
            2,
            "`{path}` came back as an ordinary module handle ({raw:#x}) rather than a tagged \
             image-resource mapping. That happens when the process has already loaded the DLL, \
             and such a module has its imports bound to real addresses — it is not the reference \
             this file compares against"
        );
        (raw & !0xfu64, handle)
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
    /// mapped header rather than guessed from the view's address.
    fn mapped_image_base(view: u64) -> u64 {
        assert_eq!(
            host_u32(view) & 0xffff,
            0x5a4d,
            "the host mapped something that does not start with MZ"
        );
        let nt = view + u64::from(host_u32(view + 0x3c));
        assert_eq!(host_u32(nt), 0x0000_4550, "the host mapped a non-PE image");
        host_u64(nt + 0x18 + 24)
    }

    /// `SizeOfImage` from the host's mapped header.
    fn mapped_size_of_image(view: u64) -> u64 {
        let nt = view + u64::from(host_u32(view + 0x3c));
        u64::from(host_u32(nt + 0x18 + 0x38))
    }

    /// **The comparison.** Our mapping of the file, byte for byte against the
    /// host's, at the base the host relocated to.
    #[test]
    fn every_mapped_byte_matches_the_windows_loader() {
        if !super::host_can_run_the_oracle() {
            return;
        }

        let mut compared_bytes = 0u64;
        let mut compared_relocations = 0usize;
        let mut patched_bytes = 0u64;

        for path in REFERENCE_MODULES {
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let (view, handle) = map_as_image_resource(path);
            let base = mapped_image_base(view);
            let size = mapped_size_of_image(view);

            let ours = PeImage::load_at(&file, base).unwrap_or_else(|error| {
                panic!("`{path}` is a shipped system DLL and this loader refused it: {error:#}")
            });
            assert_eq!(
                ours.size_of_image(),
                size,
                "`{path}`: the host reserved {size:#x} bytes for this image and this loader \
                 produced {:#x}",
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
                    let mine = &ours.image()[rva as usize..rva as usize + length];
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
                    compared_bytes += length as u64;
                }
                address = region_end;
            }

            let unexpected: Vec<_> = differences
                .iter()
                .filter(|(name, _)| !HOST_PATCHED_SECTIONS.contains(&name.as_str()))
                .collect();
            assert!(
                unexpected.is_empty(),
                "`{path}`, mapped at {base:#x} (the base the host's own header reports), differs \
                 from the Windows loader's mapping in {} section(s) that nothing explains: {:?}. \
                 Each entry is (differing bytes, first RVA, host byte, our byte).",
                unexpected.len(),
                unexpected
            );
            for (name, (count, first, host_byte, my_byte)) in &differences {
                eprintln!(
                    "  {path}: `{name}` differs in {count} byte(s), first at RVA {first:#x} \
                     (host {host_byte:#04x}, ours {my_byte:#04x}) — a host-applied hotpatch, not \
                     a mapping difference"
                );
                patched_bytes += count;
            }

            let applied = ours
                .relocations()
                .iter()
                .filter(|site| site.kind != RelocationKind::Absolute)
                .count();
            assert!(
                applied > 0,
                "`{path}` produced no applicable relocations, so this comparison says nothing \
                 about relocation handling"
            );
            compared_relocations += applied;

            // SAFETY: `handle` came from `LoadLibraryExW` and is released once.
            unsafe {
                assert_ne!(win32::FreeLibrary(handle), 0, "FreeLibrary failed");
            }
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
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let first = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));
            // A delta with bits set across several bytes. `0x1_0000_0000`
            // would change exactly one byte of each site, and a test whose
            // sites each move by one byte cannot tell a 64-bit add from an
            // 8-bit one.
            let moved_to = first.preferred_base() + 0x0001_2345_6000;
            let second = PeImage::load_at(&file, moved_to).unwrap();
            let delta = moved_to.wrapping_sub(first.preferred_base());

            let mut covered = vec![false; first.image().len()];
            let (field, width) = first.image_base_field();
            for byte in 0..width {
                covered[field + byte] = true;
            }
            for site in first.relocations() {
                let width = match site.kind {
                    RelocationKind::Absolute => 0,
                    RelocationKind::HighLow => 4,
                    RelocationKind::Dir64 => 8,
                };
                for byte in 0..width {
                    covered[site.rva as usize + byte] = true;
                }
            }

            let mut changed = 0u64;
            for (rva, (before, after)) in first.image().iter().zip(second.image()).enumerate() {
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
            for site in first.relocations() {
                let at = site.rva as usize;
                match site.kind {
                    RelocationKind::Absolute => assert_eq!(
                        first.image()[at],
                        second.image()[at],
                        "`{path}`: an ABSOLUTE relocation at {at:#x} changed a byte"
                    ),
                    RelocationKind::HighLow => {
                        let before =
                            u32::from_le_bytes(first.image()[at..at + 4].try_into().unwrap());
                        let after =
                            u32::from_le_bytes(second.image()[at..at + 4].try_into().unwrap());
                        assert_eq!(after, before.wrapping_add(delta as u32));
                        moved += 1;
                    }
                    RelocationKind::Dir64 => {
                        let before =
                            u64::from_le_bytes(first.image()[at..at + 8].try_into().unwrap());
                        let after =
                            u64::from_le_bytes(second.image()[at..at + 8].try_into().unwrap());
                        assert_eq!(
                            after,
                            before.wrapping_add(delta),
                            "`{path}`: the DIR64 site at RVA {:#x} did not move by the delta",
                            site.rva
                        );
                        moved += 1;
                    }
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
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
