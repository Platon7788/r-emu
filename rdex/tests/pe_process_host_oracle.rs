//! Stage 5.6: [`rdex::PeProcess`] against a **real, executable** Windows load of
//! the same file — bytes, page rights, and the exact set of bytes import
//! binding changes.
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
//! # What `pe_image_host_oracle.rs` already proves, measured rather than assumed
//!
//! That file exists and is not rebuilt here. Re-run on this host it reports
//! **4,210,688 bytes and 12,595 applied relocations** compared against the
//! Windows loader across four system DLLs, with fourteen bytes excluded as
//! `fothk` hotpatch thunks. Its reference is
//! `LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE`, and it covers
//! section placement, the `.bss` zero fill, the raw-data clipping rule, the
//! header copy, the `ImageBase` rewrite, and every base relocation in the file.
//!
//! Its own header lists three things it cannot prove. This file closes two of
//! them and states plainly why the third stays open.
//!
//! # What 5.6 adds, and why each addition needed a different reference
//!
//! **1. Page rights.** An image-resource mapping is created `SEC_IMAGE_NO_EXECUTE`.
//! Measured on this host: `VirtualQuery` reports the *whole* view — headers,
//! `.text`, `.rdata`, `.data`, `.reloc` alike — as one `PAGE_READONLY` region.
//! So it can answer no question about rights at all, and
//! [`the_image_resource_reference_still_cannot_answer_a_question_about_page_rights`]
//! asserts that rather than leaving it as prose that could quietly stop being
//! true.
//!
//! The reference that *can* answer it is `LOAD_LIBRARY_AS_DATAFILE`'s opposite:
//! **`DONT_RESOLVE_DLL_REFERENCES`**, which is an ordinary executable image
//! mapping — real per-section protections — with no `DllMain` and no dependent
//! DLLs. Two facts about it were measured before it was chosen, because both
//! were guesses that could have gone either way:
//!
//! - Its IAT is **not snapped**. The loader does not walk the import descriptors
//!   under this flag, so the slots still hold the hint/name RVAs the file wrote.
//!   That is what makes the bisection below possible.
//! - Beyond that it writes **exactly eight bytes** the image-resource mapping
//!   does not: the `/GS` security cookie. No CFG fixup, no `.data` initialiser,
//!   nothing else — see [`Exclusions`], which is where that measurement lives.
//!   So the rights cost eight excluded bytes per image and no more.
//!
//! A methodological note that belongs here rather than in a report, because the
//! same trap is one line away from anyone extending this file. The first
//! measurement of the second point said the two mappings were *identical* over
//! 4,210,688 bytes. It was **vacuous**:
//! `LoadLibraryExW(DATAFILE | IMAGE_RESOURCE)` on a DLL that
//! `DONT_RESOLVE_DLL_REFERENCES` has already loaded hands back **that module**,
//! and masking the handle's tag bits off compared a view against itself. The
//! cookie surfaced only because the oracle went red on a byte the measurement
//! said could not differ. That is why [`map_executable`] asserts the module was
//! not already loaded and that the handle is untagged, and why
//! [`map_image_resource`] asserts that its handle *is* tagged.
//!
//! **2. [`PeProcess`], not [`PeImage`].** The comparison is against the memory
//! `PeProcess::create_memory` hands out — the relocated, owned image behind the
//! page table an engine would run against — so what is checked is
//! `is_mapped`/`permissions`/`read` on the thing a guest sees, not a flat
//! `Vec<u8>` a guest never touches. That is where
//! `characteristics_to_permission` becomes observable: `IMAGE_SCN_MEM_EXECUTE`
//! is checked against what the host actually put in the page table for the same
//! section, rather than against the documented table it was derived from.
//!
//! **3. The synthetic TEB is not comparable, and that is the honest answer.**
//! The OS creates no TEB for a mapped image — a TEB belongs to a thread, and no
//! thread was created here. `PeProcess`'s TEB at `DEFAULT_SYNTHETIC_TEB_BASE` is
//! invented, [`ProcessTrait::teb_is_synthetic`] says so, and there is nothing on
//! the host side to compare it against. This oracle therefore compares the image
//! span and **states** that the TEB span is outside its reach;
//! [`the_synthetic_teb_is_outside_what_any_host_mapping_can_answer`] pins the one
//! thing that *is* checkable — that the TEB does not overlap the image, so no
//! byte of the comparison below is one the TEB invented.
//!
//! # The IAT, bisected rather than blanketed
//!
//! The plan says the IAT must be excluded from the byte comparison because the
//! OS bound it to real `kernel32` addresses and we bound it to INT3
//! trampolines. On this host, with this reference, **that is only half true and
//! the difference matters**: the reference does *not* bind the IAT, so before
//! [`FunctionExecutor::bind_pe_imports`] runs there is nothing to exclude and
//! [`every_mapped_byte_and_every_page_right_match_a_real_windows_load`] compares
//! the import address table byte for byte along with everything else, excluding
//! nothing there — the region the plan calls the most likely to be wrong is the
//! one that gets compared rather than erased.
//!
//! The exclusion is then established the other way round, which is strictly
//! stronger than an exclusion:
//! [`binding_the_imports_changes_exactly_the_import_address_table`] binds, diffs
//! against the same host mapping, and requires that **every** byte that now
//! differs lies inside a slot [`ImportBinding`] says it wrote, and that **every**
//! slot it says it wrote really did change. So the region that a blanket
//! exclusion would have erased is measured to the byte instead — nothing wider
//! than the evidence, which is the lesson the `FXSAVE` erasure window on this
//! branch taught.
//!
//! `HOST_PATCHED_SECTIONS` from the sibling oracle is carried for the same
//! reason it exists there, and the same bound applies: an exclusion whose share
//! of the comparison grows is an exclusion that is hiding something. The two
//! exclusions this file adds of its own — the `/GS` cookie and the delay-load
//! IAT's page rights — are on [`Exclusions`], with the measurement behind each
//! and, in both cases, an assertion that they actually fire.
//!
//! # Import binding still needs its own gate, and this is what is missing
//!
//! `rdex/tests/pe_imports_test.rs` has ten cases. **All ten build their image
//! with `pe_fixture`**, so the reader is checked against a table this repository
//! wrote. They are a good gate on the *writing* half — which table is written,
//! that the lookup table is left alone, idempotence, the width refusal, the
//! ordering against `install_windows_environment` — and none of that has an OS
//! analogue, because no Windows loader writes an INT3 trampoline.
//!
//! What they were not is any gate at all on the *reading* half over linker
//! output. [`the_import_slots_we_read_agree_with_the_linkers_own_iat_directory`]
//! adds one: `IMAGE_DIRECTORY_ENTRY_IAT` is emitted by the linker and is not
//! derived from the descriptor walk [`read_pe_imports`] performs, so requiring
//! every slot we found to fall inside it — and to cover it densely at the width
//! we chose — is an independent statement over hundreds of real imports. A
//! binder that used the wrong thunk width covers half the directory and fails
//! it.
//!
//! **What is still missing, stated rather than papered over.** The obvious
//! stronger check — that each slot the OS bound holds
//! `GetProcAddress(GetModuleHandleW(library), name)` — was built and measured,
//! and it is **contaminated by API sets**: of `kernel32.dll`'s 1,273 named
//! imports, 1,212 match and **61 do not**, every one of them an
//! `api-ms-win-core-*` name where the loader resolved the set to `kernelbase`
//! for its own importer while `GetModuleHandleW` resolves it to `kernel32`.
//! Both answers are correct; they are answers to different questions. An oracle
//! carrying 61 unexplainable exclusions is worse than no oracle, so it is not
//! here, and the gap it would have covered — *that the name we read is the name
//! the OS resolves* — is recorded as open rather than pretended shut.
//!
//! # Host requirements
//!
//! **Windows on x86-64.** `RDEX_REQUIRE_PE_PROCESS_ORACLE=1` turns the skip into
//! a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about that.
//! `tests/` is a separate crate and is deliberately exempt: asking the host's
//! own loader to map an image and reading what it produced is the entire point.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_PE_PROCESS_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that genuinely
/// is Windows. Same shape as `RDEX_REQUIRE_PE_LOAD_ORACLE`'s.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_PE_PROCESS_ORACLE=1 but this host is not Windows on x86-64: the \
             PeProcess comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so its loader cannot be asked to map a PE \
         as the reference for rdex::PeProcess"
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
fn the_pe_process_oracle_needs_a_windows_x86_64_host() {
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
    use std::sync::{Mutex, MutexGuard};

    use rdex::pe_image::RelocationKind;
    use rdex::pe_imports::read_pe_imports;
    use rdex::pe_load_config::{
        DEFAULT_SECURITY_COOKIE_32, DEFAULT_SECURITY_COOKIE_64, read_pe_load_config,
    };
    use rdex::{
        AddressSpaceLayout, FunctionExecutor, PeImage, PeProcess, ProcessArchitecture,
        ProcessTrait, protection_to_permission,
    };
    use remu64::Permission;
    use remu64::memory::MemoryTrait as _;

    /// The page size everything here walks at. `PeProcess` maps through
    /// [`remu64::DEFAULT_PAGE_SIZE`] and Windows' own granularity for
    /// protections is the same 4 KiB, so one walk answers both.
    const PAGE: u64 = remu64::DEFAULT_PAGE_SIZE;

    /// **Every host call in this file takes this first.**
    ///
    /// `cargo test` runs the cases in one binary on parallel threads, and
    /// `LoadLibraryExW` mutates *this process's* module list and address space.
    /// Two cases loading the same DLL at once would each see the other's module
    /// and the "this DLL is not already loaded" precondition below — which is
    /// what makes the reference an unbound one — would fail for a reason that
    /// has nothing to do with the loader under test. The hazard note in
    /// `rdex/tests/winapi_host_oracle.rs` is the same one, and it cost this
    /// branch a merge.
    static HOST_LOADER: Mutex<()> = Mutex::new(());

    /// Take [`HOST_LOADER`], ignoring poisoning: a sibling case that panicked
    /// while holding it has already failed the run, and blocking every other
    /// case behind its corpse would replace one failure with four.
    fn host_loader_lock() -> MutexGuard<'static, ()> {
        HOST_LOADER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Sections the *host* rewrites after mapping, which are therefore not a
    /// statement about this loader. Carried from `pe_image_host_oracle.rs`,
    /// where the `wintrust.dll` measurement behind it is written down.
    const HOST_PATCHED_SECTIONS: &[&str] = &["fothk"];

    /// The modules compared, as `(path, module name)`.
    ///
    /// Real, shipped, x64, relocatable, carrying tens of thousands of
    /// relocations between them, and — the load-bearing condition —
    /// **not already loaded into this test process**, so
    /// `DONT_RESOLVE_DLL_REFERENCES` produces a fresh mapping with an unbound
    /// IAT rather than handing back a module whose imports the loader already
    /// snapped.
    ///
    /// Three of the four are the sibling oracle's; `esent.dll` stands in for its
    /// `dbghelp.dll` deliberately. `dbghelp` is what the Rust standard library
    /// loads to symbolize a panic backtrace, so a developer running with
    /// `RUST_BACKTRACE=1` would find it already in the module list — a flake
    /// that depends on an environment variable, which is the worst kind.
    /// `esent.dll` is larger, is loaded by nothing in a test process, and adds
    /// about 5 MB to the comparison.
    const REFERENCE_MODULES: &[(&str, &str)] = &[
        ("C:\\Windows\\System32\\wintrust.dll", "wintrust.dll"),
        ("C:\\Windows\\System32\\netapi32.dll", "netapi32.dll"),
        ("C:\\Windows\\System32\\winhttp.dll", "winhttp.dll"),
        ("C:\\Windows\\System32\\esent.dll", "esent.dll"),
    ];

    /// 32-bit images, for the X6 experiment. Same names where possible, so the
    /// PE32 answer and the PE32+ answer are about comparable files.
    const WOW64_MODULES: &[(&str, &str)] = &[
        ("C:\\Windows\\SysWOW64\\wintrust.dll", "wintrust.dll"),
        ("C:\\Windows\\SysWOW64\\netapi32.dll", "netapi32.dll"),
        ("C:\\Windows\\SysWOW64\\winhttp.dll", "winhttp.dll"),
    ];

    /// The 32-bit sample the plan names, read from the file that defines it
    /// rather than copied into this one.
    ///
    /// `remu64-coverage/samples/deep32.list` is the 43-binary SysWOW64 sample
    /// `cargo xtask coverage` sweeps, and X6 says to compare against it. Reading
    /// the same file means the oracle's denominator and the coverage tool's are
    /// the same set by construction — a copied list is two facts that must
    /// agree.
    ///
    /// Syntax, from the list's own header: `#` comments, and a leading `?` marks
    /// an entry whose absence is expected on some hosts. A `?` entry that is
    /// missing is skipped and **counted**; a plain entry that is missing is a
    /// failure, because a sample that quietly shrinks is how a floor stops
    /// meaning anything.
    fn deep32_sample() -> Vec<(String, String, bool)> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../remu64-coverage/samples/deep32.list"
        );
        let text = std::fs::read_to_string(path).unwrap_or_else(|error| {
            panic!("the 32-bit sample list `{path}` is unreadable: {error}")
        });
        let entries: Vec<_> = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                let (optional, rest) = match line.strip_prefix('?') {
                    Some(rest) => (true, rest.trim()),
                    None => (false, line),
                };
                let name = rest
                    .rsplit(['/', '\\'])
                    .next()
                    .expect("a path has a last component")
                    .to_string();
                (rest.replace('/', "\\"), name, optional)
            })
            .collect();
        assert!(
            entries.len() >= 40,
            "`{path}` yielded only {} entries; X6's comparison is meant to run over the 43-binary \
             SysWOW64 sample",
            entries.len()
        );
        entries
    }

    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;

        #[repr(C)]
        #[derive(Default, Clone, Copy)]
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
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn GetLastError() -> u32;
            pub fn VirtualQuery(
                address: *const u8,
                info: *mut MemoryBasicInformation,
                len: usize,
            ) -> usize;
        }
    }

    const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x0000_0001;
    const LOAD_LIBRARY_AS_DATAFILE: u32 = 0x0000_0002;
    const LOAD_LIBRARY_AS_IMAGE_RESOURCE: u32 = 0x0000_0020;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_IMAGE: u32 = 0x0100_0000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_GUARD: u32 = 0x100;
    /// `ERROR_BAD_EXE_FORMAT`. The X6 answer turns on this specific value.
    const ERROR_BAD_EXE_FORMAT: u32 = 193;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A module the host has mapped for this test, unmapped when dropped.
    struct HostImage {
        view: u64,
        handle: win32::Handle,
    }

    impl Drop for HostImage {
        fn drop(&mut self) {
            // SAFETY: `handle` came from `LoadLibraryExW` and is released once,
            // here. Released in `Drop` so a failing assertion in the middle of a
            // comparison does not leave the module mapped for the next case.
            unsafe {
                win32::FreeLibrary(self.handle);
            }
        }
    }

    /// The host's **executable** mapping of `path`: real per-section
    /// protections, no `DllMain`, no dependent DLLs, and — measured — an
    /// unbound IAT.
    ///
    /// Every way this can quietly produce a reference that is not the one
    /// intended is turned into a panic, because the plan's named failure mode is
    /// exactly that: a `LoadLibraryExW` that did not do what the test believes
    /// looks green.
    fn map_executable(path: &str, module: &str) -> HostImage {
        // SAFETY: `wide` NUL-terminates; the call only reads the name.
        let already = unsafe { win32::GetModuleHandleW(wide(module).as_ptr()) };
        assert!(
            already.is_null(),
            "`{module}` is already loaded into this test process (at {:#x}), so \
             DONT_RESOLVE_DLL_REFERENCES would hand back that module rather than mapping the file. \
             Such a module has had its imports snapped to real addresses, which is a different \
             reference entirely — see the header of this file",
            already as u64
        );

        // SAFETY: `wide` NUL-terminates and the flag is a documented one; the
        // returned handle is freed by `HostImage::drop`.
        let handle = unsafe {
            win32::LoadLibraryExW(
                wide(path).as_ptr(),
                core::ptr::null_mut(),
                DONT_RESOLVE_DLL_REFERENCES,
            )
        };
        assert!(
            !handle.is_null(),
            "the host refused to map `{path}` as an executable image (GetLastError = {}); this \
             oracle's reference is that mapping, so there is nothing to compare against",
            // SAFETY: reading the calling thread's last error.
            unsafe { win32::GetLastError() }
        );
        let image = HostImage {
            view: handle as u64,
            handle,
        };
        assert_eq!(
            image.view & 0xf,
            0,
            "`{path}` came back as a *tagged* handle ({:#x}). The low bits mean the mapping is a \
             datafile or image-resource view, which has no per-section protections at all — the \
             one thing this file exists to compare",
            image.view
        );

        let info = region_at(image.view);
        assert_eq!(
            info.kind, MEM_IMAGE,
            "`{path}` was mapped with type {:#x} rather than MEM_IMAGE ({MEM_IMAGE:#x}); a \
             non-image mapping is laid out by file offset, not by RVA",
            info.kind
        );
        assert_eq!(
            host_u16(image.view),
            0x5a4d,
            "the host mapped something that does not start with MZ"
        );
        let nt = image.view + u64::from(host_u32(image.view + 0x3c));
        assert_eq!(host_u32(nt), 0x0000_4550, "the host mapped a non-PE image");
        image
    }

    /// The host's **image-resource** mapping of `path` — the sibling oracle's
    /// reference, used here only to assert what it cannot answer, and to answer
    /// the X6 question for a 32-bit image, which is the only mapping that will
    /// take one.
    fn map_image_resource(path: &str) -> HostImage {
        // SAFETY: as `map_executable`.
        let handle = unsafe {
            win32::LoadLibraryExW(
                wide(path).as_ptr(),
                core::ptr::null_mut(),
                LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
            )
        };
        assert!(
            !handle.is_null(),
            "the host refused to map `{path}` as an image resource (GetLastError = {})",
            // SAFETY: reading the calling thread's last error.
            unsafe { win32::GetLastError() }
        );
        let raw = handle as u64;
        assert_eq!(
            raw & 0xf,
            2,
            "`{path}` came back as an ordinary module handle ({raw:#x}) rather than a tagged \
             image-resource mapping"
        );
        HostImage {
            view: raw & !0xfu64,
            handle,
        }
    }

    fn region_at(address: u64) -> win32::MemoryBasicInformation {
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
        assert!(
            info.region_size >= PAGE as usize,
            "VirtualQuery reported a {:#x}-byte region at {address:#x}, which would not advance a \
             page-by-page walk",
            info.region_size
        );
        info
    }

    fn readable(info: &win32::MemoryBasicInformation) -> bool {
        info.state == MEM_COMMIT
            && info.protect & PAGE_NOACCESS == 0
            && info.protect & PAGE_GUARD == 0
    }

    fn host_u16(address: u64) -> u16 {
        // SAFETY: every caller stays inside a view the host loader mapped.
        unsafe { core::ptr::read_unaligned(address as *const u16) }
    }

    fn host_u32(address: u64) -> u32 {
        // SAFETY: as `host_u16`.
        unsafe { core::ptr::read_unaligned(address as *const u32) }
    }

    fn host_u64(address: u64) -> u64 {
        // SAFETY: as `host_u16`.
        unsafe { core::ptr::read_unaligned(address as *const u64) }
    }

    /// One page of the host's mapping, copied out.
    fn host_page(address: u64) -> [u8; PAGE as usize] {
        let mut page = [0u8; PAGE as usize];
        // SAFETY: the caller checked the page is committed and readable, and a
        // page never straddles a region boundary.
        let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, PAGE as usize) };
        page.copy_from_slice(bytes);
        page
    }

    /// `SizeOfImage` out of the host's mapped optional header.
    fn mapped_size_of_image(view: u64) -> u64 {
        let nt = view + u64::from(host_u32(view + 0x3c));
        u64::from(host_u32(nt + 0x18 + 0x38))
    }

    /// Which section an RVA fell in, for a difference report.
    fn section_name_at(image: &PeImage, rva: u64) -> String {
        image
            .sections()
            .iter()
            .find(|section| u64::from(section.rva) <= rva && rva < u64::from(section.end_rva()))
            .map(|section| section.name.clone())
            .unwrap_or_else(|| "the headers or a gap between sections".to_string())
    }

    /// Whether `rva` belongs to no section at all — the address space an image
    /// declares and nothing claims, which `PeImage::map_into` deliberately
    /// leaves unmapped so a guest that touches it faults naming the address.
    fn is_a_gap(image: &PeImage, rva: u64) -> bool {
        let in_headers = image
            .sections()
            .iter()
            .map(|section| u64::from(section.rva))
            .min()
            .is_some_and(|first| rva < first);
        !in_headers
            && !image
                .sections()
                .iter()
                .any(|section| u64::from(section.rva) <= rva && rva < u64::from(section.end_rva()))
    }

    /// One past the last RVA the **file** supplies a byte for, in the mapped
    /// span `rva` falls in. Everything from here to the end of that span is
    /// zero fill.
    ///
    /// - In the header span (RVA 0 up to the first section) that is
    ///   `SizeOfHeaders`, rounded up to a page.
    /// - In a section it is `max(VirtualSize, SizeOfRawData)` past the
    ///   section's start, rounded up to a page and clamped to the span — the
    ///   loader commits whichever of the two reaches further, which is why
    ///   `kernel32.dll`'s `.data` (`VirtualSize 0x1028`, `SizeOfRawData
    ///   0x1000`) comes back with two pages committed and not one.
    ///
    /// Derived from the image's own section table rather than from where the
    /// host stopped committing, so an image that moved the boundary moves this
    /// with it.
    fn file_backed_end(image: &PeImage, rva: u64) -> u64 {
        let first = image
            .sections()
            .iter()
            .map(|section| u64::from(section.rva))
            .min()
            .unwrap_or(0);
        if rva < first {
            return u64::from(image.size_of_headers()).next_multiple_of(PAGE);
        }
        for section in image.sections() {
            let start = u64::from(section.rva);
            let span = u64::from(section.mapped_size);
            if rva >= start && rva < start + span {
                let backed = u64::from(section.virtual_size.max(section.raw_size))
                    .next_multiple_of(PAGE)
                    .min(span);
                return start + backed;
            }
        }
        // An inter-section gap. Nothing is mapped there by `PeProcess`, so no
        // caller reaches this; answering `rva` makes "the file backs this page"
        // false rather than accidentally true.
        rva
    }

    /// The two things a *real* Windows load does to an image that the file
    /// cannot supply, measured on this host and bounded to exactly what differs.
    ///
    /// Neither of these exists for the image-resource mapping
    /// `pe_image_host_oracle.rs` compares against, which is why that file needs
    /// neither. They are the price of a reference that carries page rights, and
    /// the price is 8 bytes and one page per image.
    struct Exclusions {
        /// The eight bytes of `__security_cookie`, at the RVA the image's own
        /// load config names.
        ///
        /// **Measured, not assumed.** All four reference modules ship the same
        /// placeholder `0x0000_2B99_2DDF_A232` in the file, and every executable
        /// load writes a fresh 48-bit random value over it — the byte at
        /// `wintrust.dll`'s RVA `0x76380` read `0xc9`, `0x14` and `0x3b` on
        /// three consecutive runs. Since hardening wave 4 `PeProcess` writes a
        /// cookie of its own over the placeholder — deterministic, so a run is
        /// reproducible, which is the one thing a random value could not be —
        /// so the eight bytes still differ from the host's and the exclusion
        /// stays. What it excludes is a value the host chose at random against
        /// a value we chose on purpose, and neither may be the placeholder:
        /// that positive half is
        /// [`the_security_cookie_is_initialised_at_the_va_the_load_config_names_and_never_to_the_placeholder`],
        /// beside this exclusion rather than inside it.
        ///
        /// The range comes from `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG` rather than
        /// from where the difference was seen, so it is the image's own
        /// statement of where its cookie is, and an image that moved it would
        /// move the exclusion with it. The offset is stated here a second
        /// time, independently of `rdex::pe_load_config`'s table, on purpose:
        /// an exclusion derived through the reader under test would move with
        /// a wrong offset in the reader and hide exactly the bytes the
        /// comparison would otherwise catch.
        cookie: core::ops::Range<u64>,
        /// Spans the host maps **stricter** than the section characteristics
        /// ask, because they hold a delay-load import address table.
        ///
        /// **Bisected across 30 System32 DLLs and 220 sections: this is the
        /// only disagreement that exists.** All 26 of the modules that have a
        /// `.didat` show it — `Characteristics` `0xc0000040`, so the loader's
        /// own table says `PAGE_READWRITE`, and the host maps it
        /// `PAGE_READONLY` — and in all 26 the section holds an
        /// `IMAGE_DELAYLOAD_DESCRIPTOR`'s import-address-table or
        /// module-handle RVA. Every other writable section, `.data` included,
        /// agrees exactly. So the rule is keyed on the delay-load directory
        /// here, not on the name `.didat`, and a section that stopped holding a
        /// delay IAT would stop being forgiven.
        ///
        /// This is a real divergence between
        /// `rdex::characteristics_to_permission` and the Windows loader, not a
        /// measurement artefact: the loader hardens the delay IAT and unprotects
        /// it only while snapping a delay import. It is recorded here rather
        /// than fixed because the fix is not in that function — it is a pure
        /// function of `Characteristics`, and this rule is not — and Stage 5's
        /// non-goals put delay-load out of scope. See the task report.
        delay_load_protected: Vec<core::ops::Range<u64>>,
    }

    impl Exclusions {
        /// `IMAGE_DIRECTORY_ENTRY_LOADCONFIG`.
        const LOAD_CONFIG: usize = 10;
        /// `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`.
        const DELAY_IMPORT: usize = 13;
        /// `SecurityCookie`'s offset in a PE32+ `IMAGE_LOAD_CONFIG_DIRECTORY64`.
        const SECURITY_COOKIE_OFFSET: usize = 0x58;
        /// Bytes of one `IMAGE_DELAYLOAD_DESCRIPTOR`.
        const DELAY_DESCRIPTOR: usize = 32;

        /// Derive both from the image itself. Every way this could quietly come
        /// back empty — and therefore exclude nothing while looking like it
        /// excluded the right thing — is a panic.
        fn measure(image: &PeImage, path: &str) -> Self {
            assert!(
                image.is_64_bit(),
                "`{path}`: the load config is read at its PE32+ offsets here"
            );
            let (config_rva, config_size) = image
                .data_directory(Self::LOAD_CONFIG)
                .unwrap_or_else(|| panic!("`{path}` declares no load config directory"));
            assert!(
                config_size as usize >= Self::SECURITY_COOKIE_OFFSET + 8,
                "`{path}`'s load config is {config_size:#x} bytes, too small to hold SecurityCookie"
            );
            let at = config_rva as usize + Self::SECURITY_COOKIE_OFFSET;
            let cookie_va = u64::from_le_bytes(
                image.image().get(at..at + 8).unwrap()[..]
                    .try_into()
                    .unwrap(),
            );
            assert_ne!(
                cookie_va, 0,
                "`{path}` declares no SecurityCookie, so the byte the host randomises could not be \
                 located and the exclusion below would silently cover nothing"
            );
            let cookie_rva = cookie_va.checked_sub(image.base()).unwrap_or_else(|| {
                panic!(
                    "`{path}`: SecurityCookie {cookie_va:#x} is below the image base {:#x}",
                    image.base()
                )
            });
            assert!(
                cookie_rva + 8 <= image.size_of_image(),
                "`{path}`: SecurityCookie at RVA {cookie_rva:#x} is outside the image"
            );

            let mut delay_load_protected = Vec::new();
            if let Some((delay_rva, delay_size)) = image.data_directory(Self::DELAY_IMPORT) {
                let bytes = image.image().to_flat();
                let mut offset = delay_rva as usize;
                let end = (delay_rva as usize + delay_size as usize).min(bytes.len());
                while offset + Self::DELAY_DESCRIPTOR <= end {
                    let field = |at: usize| {
                        u32::from_le_bytes(bytes[offset + at..offset + at + 4].try_into().unwrap())
                    };
                    // `DllNameRVA` is zero in the terminating descriptor.
                    if field(4) == 0 {
                        break;
                    }
                    for target in [field(8), field(12), field(20), field(24)] {
                        if target == 0 {
                            continue;
                        }
                        if let Some(section) = image
                            .sections()
                            .iter()
                            .find(|section| section.rva <= target && target < section.end_rva())
                        {
                            let span = u64::from(section.rva)..u64::from(section.end_rva());
                            if !delay_load_protected.contains(&span) {
                                delay_load_protected.push(span);
                            }
                        }
                    }
                    offset += Self::DELAY_DESCRIPTOR;
                }
            }

            // Nothing may be excluded on trust. The eight bytes are skipped in
            // the byte comparison, so what is *in* them is pinned here instead:
            // no base relocation touches them, which means our side of the
            // window holds the file's bytes verbatim and the window can contain
            // exactly one thing — the placeholder the linker wrote against the
            // random value the loader wrote. An exclusion whose contents are
            // never checked is a blind spot however narrow it is.
            let untouched = image.relocations().iter().all(|site| {
                let width = site.kind.width() as u64;
                let start = u64::from(site.rva);
                start + width <= cookie_rva || start >= cookie_rva + 8
            });
            assert!(
                untouched,
                "`{path}`: a base relocation lands inside the eight bytes at the /GS cookie (RVA \
                 {cookie_rva:#x}), so excluding them would also excuse a relocation error"
            );

            Exclusions {
                cookie: cookie_rva..cookie_rva + 8,
                delay_load_protected,
            }
        }
    }

    /// The four bytes of a PE32 image's `__security_cookie`, at the RVA its own
    /// load config names — the 32-bit counterpart of [`Exclusions::cookie`],
    /// for the image-resource reference the 32-bit case compares against.
    ///
    /// That reference runs **no loader**, so the host's four bytes are the
    /// file's placeholder, and the difference is entirely ours: since
    /// hardening wave 4 `PeProcess` initialises the cookie, as ntdll would on
    /// an executable load. The window is derived from the directory at the
    /// `winnt.h` PE32 offset rather than from where a difference appeared, and
    /// independently of `rdex::pe_load_config` for the reason on
    /// [`Exclusions::cookie`]. `None` when there is no directory, when its
    /// structure stops before `SecurityCookie`, or when the VA is zero — and
    /// in each of those cases, and whenever the file's cookie is not the
    /// placeholder, the caller requires that the window forgave nothing.
    fn pe32_cookie_window(image: &PeImage, path: &str) -> Option<core::ops::Range<u64>> {
        let (config_rva, _) = image.data_directory(Exclusions::LOAD_CONFIG)?;
        let at = config_rva as usize;
        // The structure's own `Size`, not the directory's: `jscript9.dll`
        // declares a 0x40-byte directory around a 0xC4-byte structure, and
        // Windows reads the cookie out of it.
        let size = u32::from_le_bytes(
            image.image().get(at..at + 4).unwrap()[..]
                .try_into()
                .unwrap(),
        );
        if u64::from(size) < LOAD_CONFIG32_SECURITY_COOKIE + 4 {
            return None;
        }
        let at = at + LOAD_CONFIG32_SECURITY_COOKIE as usize;
        let va = u64::from(u32::from_le_bytes(
            image.image().get(at..at + 4).unwrap()[..]
                .try_into()
                .unwrap(),
        ));
        if va == 0 {
            return None;
        }
        let rva = va.checked_sub(image.base()).unwrap_or_else(|| {
            panic!(
                "`{path}`: PE32 SecurityCookie {va:#x} is below the image base {:#x}",
                image.base()
            )
        });
        assert!(
            rva + 4 <= image.size_of_image(),
            "`{path}`: PE32 SecurityCookie at RVA {rva:#x} is outside the image"
        );
        Some(rva..rva + 4)
    }

    /// A counted difference: how many, where the first one was, and what the two
    /// sides said there.
    #[derive(Clone, Copy)]
    struct Difference {
        count: u64,
        first_rva: u64,
        host: u8,
        ours: u8,
    }

    impl std::fmt::Debug for Difference {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "{} byte(s), first at RVA {:#x} (host {:#04x}, ours {:#04x})",
                self.count, self.first_rva, self.host, self.ours
            )
        }
    }

    // -----------------------------------------------------------------------
    // 1. Bytes and page rights, against a real executable load
    // -----------------------------------------------------------------------

    /// **The comparison.** `PeProcess`'s address space against the host's, at the
    /// base the host chose, byte for byte and page right for page right.
    ///
    /// Three things are excluded and nothing else: `HOST_PATCHED_SECTIONS`, and
    /// the two on [`Exclusions`] — eight bytes of `/GS` cookie and the page
    /// rights of a delay-load import address table. Each of the three is a
    /// measured host behaviour with the measurement written next to it, each is
    /// derived from the image's own directories rather than from where a
    /// difference happened to appear, and each is asserted to have fired.
    ///
    /// **The import address table is not among them.**
    /// `DONT_RESOLVE_DLL_REFERENCES` leaves it unbound, and `PeProcess` does not
    /// bind it either — `bind_pe_imports` is a separate call on
    /// `FunctionExecutor`, which is the next case's subject. So at this point in
    /// the pipeline the plan's most-likely-wrong region is compared rather than
    /// erased.
    #[test]
    fn every_mapped_byte_and_every_page_right_match_a_real_windows_load() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let _guard = host_loader_lock();

        let mut compared_bytes = 0u64;
        let mut compared_pages = 0u64;
        let mut patched_bytes = 0u64;
        let mut gap_pages = 0u64;
        let mut total_cookie_bytes = 0u64;
        let mut total_delay_load_pages = 0u64;
        // Counted per right, because a permission oracle that never saw an
        // executable page has not checked the one mapping that is a judgement
        // call — and the way to know is to check the count, not the word "ok".
        let mut rights_seen: BTreeMap<String, u64> = BTreeMap::new();

        for (path, module) in REFERENCE_MODULES {
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let host = map_executable(path, module);
            let base = host.view;
            let size = mapped_size_of_image(base);

            let process = PeProcess::from_bytes_at(module, &file, base).unwrap_or_else(|error| {
                panic!(
                    "`{path}` is a shipped system DLL and PeProcess refused it at the base the \
                     host chose ({base:#x}): {error:#}"
                )
            });
            assert_eq!(
                process.image().size_of_image(),
                size,
                "`{path}`: the host reserved {size:#x} bytes for this image and PeProcess produced \
                 {:#x}",
                process.image().size_of_image()
            );
            assert_eq!(
                process.base(),
                base,
                "`{path}`: PeProcess was asked for {base:#x} and mapped itself at {:#x}",
                process.base()
            );
            // The header rewrite that building the sibling oracle discovered,
            // now checked against an *executable* load rather than an
            // image-resource one: position-independent code reads this field to
            // find itself.
            let (field, width) = process.image().image_base_field();
            let ours = &process.image().image().get(field..field + width).unwrap()[..];
            // SAFETY: `field` is inside the mapped header, which the host
            // committed.
            let theirs =
                unsafe { core::slice::from_raw_parts((base + field as u64) as *const u8, width) };
            assert_eq!(
                ours, theirs,
                "`{path}`: OptionalHeader.ImageBase in the mapped header disagrees with the host's"
            );

            let memory = process
                .create_memory()
                .unwrap_or_else(|error| panic!("`{path}`: create_memory failed: {error:#}"));
            let exclusions = Exclusions::measure(process.image(), path);

            let mut byte_differences: BTreeMap<String, Difference> = BTreeMap::new();
            let mut right_differences: BTreeMap<String, (u64, u64, String, String)> =
                BTreeMap::new();
            let mut cookie_bytes_forgiven = 0u64;
            let mut delay_load_pages_forgiven = 0u64;

            let mut address = base;
            let end = base + size;
            while address < end {
                let info = region_at(address);
                let region_end = (address + info.region_size as u64).min(end);
                let host_readable = readable(&info);
                let host_committed = info.state == MEM_COMMIT;
                let host_rights = host_committed.then(|| protection_to_permission(info.protect));

                let mut page = address;
                while page < region_end {
                    let rva = page - base;
                    let our_rights = memory.is_mapped(page).then(|| {
                        memory
                            .permissions(page)
                            .expect("a mapped page has permissions")
                    });

                    match (host_rights, our_rights) {
                        (Some(host_rights), Some(our_rights)) => {
                            *rights_seen.entry(format!("{host_rights:?}")).or_default() += 1;
                            // `Permission` is a `bitflags` type with no
                            // `PartialEq`; compare the bits, which is the whole
                            // of it.
                            if host_rights.bits() != our_rights.bits() {
                                // The one measured divergence, forgiven only in
                                // the exact shape it was measured in: a page of
                                // a section that holds a delay-load import
                                // address table, and only where the *host* is
                                // the stricter of the two. A host that suddenly
                                // allowed more than the section table asks is
                                // not this, and is not forgiven.
                                let delay_protected = exclusions
                                    .delay_load_protected
                                    .iter()
                                    .any(|span| span.contains(&rva))
                                    && host_rights.bits() == Permission::READ.bits()
                                    && our_rights.bits()
                                        == (Permission::READ | Permission::WRITE).bits();
                                if delay_protected {
                                    delay_load_pages_forgiven += 1;
                                } else {
                                    let entry = right_differences
                                        .entry(section_name_at(process.image(), rva))
                                        .or_insert((
                                            0,
                                            rva,
                                            format!("{host_rights:?}"),
                                            format!("{our_rights:?}"),
                                        ));
                                    entry.0 += 1;
                                }
                            }
                            compared_pages += 1;
                        }
                        (Some(host_rights), None) => {
                            // The host commits the whole reservation; we map
                            // only what a section claims. That is deliberate,
                            // and the assertion is that it happens *only*
                            // there.
                            assert!(
                                is_a_gap(process.image(), rva),
                                "`{path}`: the host committed RVA {rva:#x} as {host_rights:?} and \
                                 PeProcess mapped nothing there, but that RVA is inside a section. \
                                 Unmapped address space is only correct in the gaps between them"
                            );
                            gap_pages += 1;
                        }
                        (None, Some(our_rights)) => panic!(
                            "`{path}`: PeProcess mapped RVA {rva:#x} as {our_rights:?} and the \
                             host committed nothing there (state {:#x})",
                            info.state
                        ),
                        (None, None) => {}
                    }

                    if host_readable && memory.is_mapped(page) {
                        let theirs = host_page(page);
                        let mut ours = [0u8; PAGE as usize];
                        memory.read(page, &mut ours).unwrap_or_else(|error| {
                            panic!("`{path}`: reading our own mapping at {page:#x}: {error:#}")
                        });
                        for (offset, (host_byte, our_byte)) in
                            theirs.iter().zip(ours.iter()).enumerate()
                        {
                            if host_byte == our_byte {
                                continue;
                            }
                            let at = rva + offset as u64;
                            if exclusions.cookie.contains(&at) {
                                cookie_bytes_forgiven += 1;
                                continue;
                            }
                            let entry = byte_differences
                                .entry(section_name_at(process.image(), at))
                                .or_insert(Difference {
                                    count: 0,
                                    first_rva: at,
                                    host: *host_byte,
                                    ours: *our_byte,
                                });
                            entry.count += 1;
                        }
                        compared_bytes += PAGE;
                    }
                    page += PAGE;
                }
                address += info.region_size as u64;
            }

            // Both categories are reported in one failure rather than one
            // assertion short-circuiting the other. A rights difference and a
            // byte difference in the same image are two findings, and stopping
            // at the first hides the second until it is fixed — which is how a
            // second finding gets attributed to the fix for the first.
            let unexpected: Vec<_> = byte_differences
                .iter()
                .filter(|(name, _)| !HOST_PATCHED_SECTIONS.contains(&name.as_str()))
                .collect();
            assert!(
                right_differences.is_empty() && unexpected.is_empty(),
                "`{path}`, mapped at {base:#x}, disagrees with a real Windows load.\n  page \
                 rights, as (pages, first RVA, host, ours): {right_differences:?}\n  bytes, by \
                 section: {unexpected:?}"
            );
            for (name, difference) in &byte_differences {
                eprintln!(
                    "  {path}: `{name}` differs — {difference:?} — a host-applied hotpatch, not a \
                     mapping difference"
                );
                patched_bytes += difference.count;
            }

            // Both exclusions have to have *fired*. An exclusion that covers
            // nothing looks exactly like a correct comparison until the day the
            // thing it was hiding moves into it.
            assert!(
                cookie_bytes_forgiven > 0,
                "`{path}`: the eight bytes at the /GS cookie (RVA {:#x}) are excluded from this \
                 comparison and not one of them differed. Either the host stopped initialising \
                 `__security_cookie` on an executable load — in which case the exclusion should go \
                 — or the cookie is not where the load config says it is",
                exclusions.cookie.start
            );
            let forgivable: u64 = exclusions
                .delay_load_protected
                .iter()
                .map(|span| (span.end - span.start) / PAGE)
                .sum();
            assert!(
                delay_load_pages_forgiven <= forgivable,
                "`{path}`: {delay_load_pages_forgiven} page(s) were forgiven as delay-load \
                 hardening but only {forgivable} page(s) belong to a section holding a delay-load \
                 import address table"
            );
            total_cookie_bytes += cookie_bytes_forgiven;
            total_delay_load_pages += delay_load_pages_forgiven;
        }

        assert!(
            total_delay_load_pages > 0,
            "not one page was forgiven as delay-load hardening across {} modules. That exclusion \
             was measured over 30 System32 DLLs and holds for all 26 that carry a `.didat`; if it \
             now covers nothing, either the reference set lost its delay-load images or the host \
             stopped hardening them, and the paragraph on `Exclusions::delay_load_protected` is \
             out of date either way",
            REFERENCE_MODULES.len()
        );

        assert!(
            compared_bytes > 4 * 1024 * 1024,
            "only {compared_bytes} bytes were compared, which would make this test vacuous"
        );
        assert!(
            compared_pages > 1024,
            "only {compared_pages} pages had their rights compared"
        );
        for right in [
            Permission::READ,
            Permission::READ | Permission::WRITE,
            Permission::READ | Permission::EXEC,
        ] {
            let key = format!("{right:?}");
            let seen = rights_seen.get(&key).copied().unwrap_or(0);
            assert!(
                seen > 0,
                "not one page came back {key} across {} modules. A page-rights oracle that never \
                 saw this right has not checked it — the counts were {rights_seen:?}",
                REFERENCE_MODULES.len()
            );
        }
        assert!(
            patched_bytes * 1000 < compared_bytes,
            "{patched_bytes} of {compared_bytes} bytes were excluded as host hotpatches. That is \
             too large a share to be thunk rewrites, and an exclusion that grows is an exclusion \
             that is hiding something"
        );
        eprintln!(
            "pe-process oracle: {compared_bytes} bytes and {compared_pages} page rights compared \
             against a real Windows load across {} modules. Excluded: {patched_bytes} byte(s) as \
             host hotpatches and {total_cookie_bytes} as the randomised /GS cookie; \
             {total_delay_load_pages} page right(s) as delay-load hardening. {gap_pages} page(s) \
             left unmapped in inter-section gaps. Rights seen: {rights_seen:?}",
            REFERENCE_MODULES.len()
        );
    }

    // -----------------------------------------------------------------------
    // 2. The IAT exclusion, bisected
    // -----------------------------------------------------------------------

    /// Binding the imports changes **exactly** the slots `ImportBinding` says it
    /// wrote — no other byte of the image moves, and no slot it claims is left
    /// unchanged.
    ///
    /// This is the plan's "the IAT must be excluded from the byte comparison"
    /// turned inside out. Excluding a range asserts nothing about it; measuring
    /// the range asserts everything. A binder that walked the *lookup* table, or
    /// wrote 8 bytes into a 4-byte slot and spilled into its neighbour, or
    /// wrote the same trampoline over an unrelated `.data` pointer, changes the
    /// difference set and is caught here — none of which a blanket exclusion of
    /// `IMAGE_DIRECTORY_ENTRY_IAT` would notice.
    #[test]
    fn binding_the_imports_changes_exactly_the_import_address_table() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let _guard = host_loader_lock();

        let mut bound_total = 0usize;
        let mut changed_bytes_total = 0u64;

        for (path, module) in REFERENCE_MODULES {
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let host = map_executable(path, module);
            let base = host.view;
            let size = mapped_size_of_image(base);

            let process = PeProcess::from_bytes_at(module, &file, base)
                .unwrap_or_else(|error| panic!("`{path}` was refused at {base:#x}: {error:#}"));
            // The same two host-side writes the previous case measured. The
            // cookie is the only one that touches bytes, and it is 8 of them.
            let exclusions = Exclusions::measure(process.image(), path);
            let mut executor = FunctionExecutor::new(&process)
                .unwrap_or_else(|error| panic!("`{path}`: FunctionExecutor::new: {error:#}"));
            executor
                .install_windows_environment()
                .unwrap_or_else(|error| panic!("`{path}`: install_windows_environment: {error:#}"));
            let binding = executor
                .bind_pe_imports(process.image())
                .unwrap_or_else(|error| panic!("`{path}`: bind_pe_imports: {error:#}"));
            assert!(
                binding.len() > 20,
                "`{path}` bound only {} import(s); a real system DLL imports far more, and a \
                 comparison over a handful of slots says nothing about the width",
                binding.len()
            );
            bound_total += binding.len();

            // Every byte a bound slot owns. `PeProcess` refuses PE32, so every
            // slot here is 8 bytes wide — and that is asserted rather than
            // assumed, because the whole X6 bug class is a width that is wrong
            // by four.
            let mut owned_by_a_slot: BTreeMap<u64, &str> = BTreeMap::new();
            for entry in binding.entries() {
                assert_eq!(
                    entry.iat_address,
                    base + u64::from(entry.import.iat_rva),
                    "`{path}`: the bound slot address must be the base plus the IAT RVA"
                );
                for byte in 0..8u64 {
                    owned_by_a_slot.insert(entry.iat_address - base + byte, entry.name.as_str());
                }
            }

            let memory = &executor.vm_context.engine.memory;
            let mut changed: BTreeMap<u64, ()> = BTreeMap::new();
            let mut stray: BTreeMap<String, Difference> = BTreeMap::new();

            let mut address = base;
            let end = base + size;
            while address < end {
                let info = region_at(address);
                let region_end = (address + info.region_size as u64).min(end);
                if readable(&info) {
                    let mut page = address;
                    while page < region_end {
                        if memory.is_mapped(page) {
                            let theirs = host_page(page);
                            let mut ours = [0u8; PAGE as usize];
                            memory.read(page, &mut ours).unwrap_or_else(|error| {
                                panic!("`{path}`: reading our mapping at {page:#x}: {error:#}")
                            });
                            let rva = page - base;
                            for (offset, (host_byte, our_byte)) in
                                theirs.iter().zip(ours.iter()).enumerate()
                            {
                                if host_byte == our_byte {
                                    continue;
                                }
                                let at = rva + offset as u64;
                                if owned_by_a_slot.contains_key(&at) {
                                    changed.insert(at, ());
                                    continue;
                                }
                                if exclusions.cookie.contains(&at) {
                                    continue;
                                }
                                let section = section_name_at(process.image(), at);
                                if HOST_PATCHED_SECTIONS.contains(&section.as_str()) {
                                    continue;
                                }
                                let entry = stray.entry(section).or_insert(Difference {
                                    count: 0,
                                    first_rva: at,
                                    host: *host_byte,
                                    ours: *our_byte,
                                });
                                entry.count += 1;
                            }
                        }
                        page += PAGE;
                    }
                }
                address += info.region_size as u64;
            }

            assert!(
                stray.is_empty(),
                "`{path}`: binding the imports changed {} byte(s) that no bound IAT slot owns: \
                 {stray:?}. The exclusion this oracle makes is exactly the slots ImportBinding \
                 reports, and anything outside them is a write nobody asked for",
                stray.values().map(|d| d.count).sum::<u64>()
            );

            // ...and the other direction: a slot the binder claims it wrote must
            // actually differ from the file's value. A binder that reported a
            // slot and wrote nowhere would otherwise pass the check above by
            // changing nothing at all.
            for entry in binding.entries() {
                let rva = entry.iat_address - base;
                let touched = (0..8u64).any(|byte| changed.contains_key(&(rva + byte)));
                assert!(
                    touched,
                    "`{path}`: `{}`'s slot at RVA {rva:#x} was reported bound to {:#x} and yet not \
                     one of its eight bytes differs from what the host's unbound mapping holds \
                     there",
                    entry.name, entry.trampoline
                );
            }
            changed_bytes_total += changed.len() as u64;
        }

        assert!(
            bound_total > 500,
            "only {bound_total} imports were bound across the whole reference set"
        );
        eprintln!(
            "pe-process oracle: {bound_total} imports bound across {} modules; {changed_bytes_total} \
             byte(s) differ from a real Windows load afterwards and every one of them lies inside a \
             slot ImportBinding names",
            REFERENCE_MODULES.len()
        );
    }

    // -----------------------------------------------------------------------
    // 1b. The security cookie: the positive half of the exclusion above
    // -----------------------------------------------------------------------

    /// `SecurityCookie`'s offset in a PE32+ `IMAGE_LOAD_CONFIG_DIRECTORY64`,
    /// and the Guard fields after it — the host mapping is read at these
    /// directly, so the comparison is against `winnt.h` and not against the
    /// reader's own idea of the layout.
    const LOAD_CONFIG64_SECURITY_COOKIE: u64 = 0x58;
    const LOAD_CONFIG64_GUARD_CF_FUNCTION_TABLE: u64 = 0x80;
    const LOAD_CONFIG64_GUARD_CF_FUNCTION_COUNT: u64 = 0x88;
    const LOAD_CONFIG64_GUARD_FLAGS: u64 = 0x90;
    /// The same three in a PE32 `IMAGE_LOAD_CONFIG_DIRECTORY32`.
    const LOAD_CONFIG32_SECURITY_COOKIE: u64 = 0x3C;
    const LOAD_CONFIG32_GUARD_CF_FUNCTION_COUNT: u64 = 0x54;
    const LOAD_CONFIG32_GUARD_FLAGS: u64 = 0x58;

    /// **The assertion the cookie exclusion was missing.** [`Exclusions`]
    /// forgives the eight bytes at `SecurityCookie` because the host
    /// randomises them; this is what those bytes must hold on each side.
    ///
    /// For each reference module: the host's executable mapping has a cookie
    /// at the VA its (relocated) load config names that is **neither the
    /// placeholder nor zero** — `LdrpInitSecurityCookie` ran, under
    /// `DONT_RESOLVE_DLL_REFERENCES` as under a full load — and `PeProcess`,
    /// opened at the preferred base and again at the host's base, reports a
    /// cookie at the same RVA that is neither the placeholder nor zero, and
    /// the memory it hands out holds that value. The Guard fields, which the
    /// loader does *not* rewrite, are read out of the file by
    /// `read_pe_load_config` and out of the host's mapping by offset, and must
    /// agree — that is the comparison that stands behind the reader rather
    /// than behind the cookie.
    ///
    /// What is deliberately **not** asserted: that our cookie differs from the
    /// host's. It does, with probability `1 - 2^-48`, and the byte comparison
    /// above already requires `cookie_bytes_forgiven > 0`; an assertion that
    /// two independent values are unequal would be a flake with a very long
    /// period, not a check.
    #[test]
    fn the_security_cookie_is_initialised_at_the_va_the_load_config_names_and_never_to_the_placeholder()
     {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let _guard = host_loader_lock();

        let mut compared = 0usize;
        for (path, module) in REFERENCE_MODULES {
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let image = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));
            let config = read_pe_load_config(&image)
                .unwrap_or_else(|error| panic!("`{path}`: read_pe_load_config: {error:#}"))
                .unwrap_or_else(|| panic!("`{path}` declares no load config directory"));
            let cookie_va = config
                .security_cookie_va
                .filter(|&va| va != 0)
                .unwrap_or_else(|| panic!("`{path}` names no SecurityCookie"));
            let cookie_rva = cookie_va - image.base();
            let (config_rva, _) = image
                .data_directory(Exclusions::LOAD_CONFIG)
                .expect("read_pe_load_config found it");
            let file_placeholder = u64::from_le_bytes(
                image
                    .image()
                    .get(cookie_rva as usize..cookie_rva as usize + 8)
                    .unwrap()[..]
                    .try_into()
                    .unwrap(),
            );
            assert_eq!(
                file_placeholder, DEFAULT_SECURITY_COOKIE_64,
                "`{path}`: the file's eight bytes at RVA {cookie_rva:#x} are {file_placeholder:#x}, not the CRT placeholder, so this image is not one whose cookie a loader initialises"
            );

            // The host: the relocated structure names the same RVA, and the
            // loader wrote something over the placeholder.
            let host = map_executable(path, module);
            let base = host.view;
            let structure = base + u64::from(config_rva);
            let host_cookie_va = host_u64(structure + LOAD_CONFIG64_SECURITY_COOKIE);
            assert_eq!(
                host_cookie_va - base,
                cookie_rva,
                "`{path}`: the host's relocated SecurityCookie names RVA {:#x}; the file's names {cookie_rva:#x}",
                host_cookie_va - base
            );
            let host_cookie = host_u64(host_cookie_va);
            assert_ne!(
                host_cookie, DEFAULT_SECURITY_COOKIE_64,
                "`{path}`: the host left the placeholder at {host_cookie_va:#x}, so this mapping did not run LdrpInitSecurityCookie and the exclusion above is excusing nothing"
            );
            assert_ne!(host_cookie, 0, "`{path}`: the host's cookie is zero");

            // The Guard fields are not randomised: file and host agree.
            let host_flags = host_u32(structure + LOAD_CONFIG64_GUARD_FLAGS);
            assert_eq!(
                config.guard_flags,
                Some(host_flags),
                "`{path}`: GuardFlags read from the file disagrees with the host's mapping"
            );
            let host_table = host_u64(structure + LOAD_CONFIG64_GUARD_CF_FUNCTION_TABLE);
            let host_count = host_u64(structure + LOAD_CONFIG64_GUARD_CF_FUNCTION_COUNT);
            let (table, count) = config.guard_cf_function_table.unwrap_or_else(|| {
                panic!("`{path}`'s structure stops before GuardCFFunctionTable")
            });
            assert_eq!(
                (table - image.base(), count),
                (host_table - base, host_count),
                "`{path}`: the CFG function table (RVA, count) read from the file disagrees with the host's mapping"
            );
            assert!(
                count > 0,
                "`{path}` declares an empty CFG table, so the count compares nothing"
            );

            // Ours, at the preferred base.
            let process = PeProcess::open(path)
                .unwrap_or_else(|error| panic!("`{path}`: PeProcess::open: {error:#}"));
            let (va, value) = process.security_cookie().unwrap_or_else(|| {
                panic!(
                    "`{path}`: PeProcess wrote no cookie, and the file holds the placeholder at {cookie_va:#x}"
                )
            });
            assert_eq!(
                va, cookie_va,
                "`{path}`: the cookie was written somewhere else"
            );
            assert_ne!(
                value, DEFAULT_SECURITY_COOKIE_64,
                "`{path}`: PeProcess left the placeholder"
            );
            assert_ne!(value, 0, "`{path}`: PeProcess wrote a zero cookie");
            let memory = process
                .create_memory()
                .unwrap_or_else(|error| panic!("`{path}`: create_memory: {error:#}"));
            assert_eq!(
                memory.read_u64(va).unwrap(),
                value,
                "`{path}`: the memory a guest sees does not hold the cookie security_cookie() reports"
            );

            // Ours, at the host's base: the same VA the host wrote.
            let moved = PeProcess::from_bytes_at(module, &file, base)
                .unwrap_or_else(|error| panic!("`{path}` at {base:#x}: {error:#}"));
            let (moved_va, moved_value) = moved
                .security_cookie()
                .unwrap_or_else(|| panic!("`{path}` at {base:#x}: no cookie written"));
            assert_eq!(
                moved_va, host_cookie_va,
                "`{path}`: at the host's base our cookie VA is not the host's"
            );
            assert_ne!(moved_value, DEFAULT_SECURITY_COOKIE_64);
            assert_ne!(moved_value, 0);
            assert_ne!(
                moved_value, value,
                "`{path}`: two bases, one cookie; the value is meant to fold in the base as two real loads would"
            );
            compared += 1;
        }
        assert_eq!(compared, REFERENCE_MODULES.len());
        eprintln!(
            "load config: {compared} PE32+ images, cookie initialised by the host and by PeProcess at the VA the directory names, neither to the placeholder; GuardFlags and the CFG table agree between file and host"
        );
    }

    /// The PE32 half, from the only host mapping this process can take of a
    /// 32-bit image. `LOAD_LIBRARY_AS_IMAGE_RESOURCE` relocates but does not
    /// run the loader, so the host's four bytes at the (relocated) PE32
    /// `SecurityCookie` still hold the **PE32 placeholder** — which is exactly
    /// the assertion that the 32-bit offsets name the cookie in real linker
    /// output, in both the file and the host's relocated structure. Then
    /// `PeProcess` opens the same file and must write a four-byte cookie there
    /// that is neither the placeholder nor zero, leaving the four bytes after
    /// it as the file had them.
    ///
    /// SafeSEH is asserted present (table and count) because every SysWOW64
    /// image carries it and a PE32 reader that dropped `SEHandlerTable` would
    /// otherwise be invisible here.
    #[test]
    fn a_thirty_two_bit_load_config_names_a_cookie_that_peprocess_initialises_four_bytes_wide() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let _guard = host_loader_lock();

        let mut compared = 0usize;
        for (path, module) in WOW64_MODULES {
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let image = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));
            assert!(!image.is_64_bit(), "`{path}` is meant to be PE32");
            let config = read_pe_load_config(&image)
                .unwrap_or_else(|error| panic!("`{path}`: read_pe_load_config: {error:#}"))
                .unwrap_or_else(|| panic!("`{path}` declares no load config directory"));
            let cookie_va = config
                .security_cookie_va
                .filter(|&va| va != 0)
                .unwrap_or_else(|| panic!("`{path}` names no SecurityCookie"));
            let cookie_rva = cookie_va - image.base();
            let at = cookie_rva as usize;
            let file_cookie = u32::from_le_bytes(
                image.image().get(at..at + 4).unwrap()[..]
                    .try_into()
                    .unwrap(),
            );
            assert_eq!(
                file_cookie, DEFAULT_SECURITY_COOKIE_32,
                "`{path}`: the four bytes at the PE32 SecurityCookie RVA {cookie_rva:#x} are {file_cookie:#x}, not the PE32 placeholder — the 32-bit offset does not name the cookie"
            );
            let after = image.image().get(at + 4..at + 8).unwrap()[..].to_vec();
            let (seh_table, seh_count) = config
                .se_handler_table
                .unwrap_or_else(|| panic!("`{path}`'s structure stops before SEHandlerTable"));
            assert!(
                seh_table != 0 && seh_count > 0,
                "`{path}`: a SysWOW64 image without SafeSEH ({seh_table:#x}, {seh_count})"
            );
            let (config_rva, _) = image
                .data_directory(Exclusions::LOAD_CONFIG)
                .expect("read_pe_load_config found it");

            // The host's relocated structure names the same RVA and, since no
            // loader ran, still holds the placeholder there.
            let host = map_image_resource(path);
            let view = host.view;
            let nt = view + u64::from(host_u32(view + 0x3c));
            let mapped_base = u64::from(host_u32(nt + 0x18 + 28));
            let structure = view + u64::from(config_rva);
            let host_cookie_va = u64::from(host_u32(structure + LOAD_CONFIG32_SECURITY_COOKIE));
            assert_eq!(
                host_cookie_va - mapped_base,
                cookie_rva,
                "`{path}`: the host's relocated PE32 SecurityCookie names RVA {:#x}",
                host_cookie_va - mapped_base
            );
            assert_eq!(
                host_u32(view + cookie_rva),
                DEFAULT_SECURITY_COOKIE_32,
                "`{path}`: an image-resource mapping runs no loader, so the placeholder must still be there"
            );
            assert_eq!(
                config.guard_flags,
                Some(host_u32(structure + LOAD_CONFIG32_GUARD_FLAGS)),
                "`{path}`: PE32 GuardFlags read from the file disagrees with the host's mapping"
            );
            assert_eq!(
                config.guard_cf_function_table.map(|(_, count)| count),
                Some(u64::from(host_u32(
                    structure + LOAD_CONFIG32_GUARD_CF_FUNCTION_COUNT
                ))),
                "`{path}`: PE32 GuardCFFunctionCount read from the file disagrees with the host's mapping"
            );

            let process = PeProcess::from_bytes(module, &file)
                .unwrap_or_else(|error| panic!("`{path}`: PeProcess::from_bytes: {error:#}"));
            let (va, value) = process
                .security_cookie()
                .unwrap_or_else(|| panic!("`{path}`: PeProcess wrote no PE32 cookie"));
            assert_eq!(va, cookie_va);
            assert!(
                value <= u64::from(u32::MAX),
                "`{path}`: a PE32 cookie of {value:#x} does not fit four bytes"
            );
            assert_ne!(value as u32, DEFAULT_SECURITY_COOKIE_32);
            assert_ne!(value, 0);
            let memory = process
                .create_memory()
                .unwrap_or_else(|error| panic!("`{path}`: create_memory: {error:#}"));
            assert_eq!(u64::from(memory.read_u32(va).unwrap()), value);
            let mut after_ours = [0u8; 4];
            memory.read(va + 4, &mut after_ours).unwrap();
            assert_eq!(
                after_ours.to_vec(),
                after,
                "`{path}`: the four bytes after a PE32 cookie were written — the store was eight bytes wide"
            );
            compared += 1;
        }
        assert_eq!(compared, WOW64_MODULES.len());
        eprintln!(
            "load config: {compared} PE32 images, SecurityCookie at the 32-bit offset holds the PE32 placeholder in the file and in the host's relocated mapping, and PeProcess initialises it four bytes wide"
        );
    }

    // -----------------------------------------------------------------------
    // 3. The import slots, against the linker's own IAT directory
    // -----------------------------------------------------------------------

    /// `read_pe_imports` finds slots inside `IMAGE_DIRECTORY_ENTRY_IAT`, and
    /// covers it at the width it chose.
    ///
    /// The directory is emitted by the linker and is not derived from the
    /// descriptor walk, so it is a genuinely independent statement — and the one
    /// `pe_imports_test.rs` cannot make, because a fixture's directory is
    /// written by the same code that reads it. Over four real DLLs this is
    /// several hundred imports of linker output.
    ///
    /// A reader using the wrong thunk width lands half its slots outside the
    /// directory or covers half of it; either fails.
    #[test]
    fn the_import_slots_we_read_agree_with_the_linkers_own_iat_directory() {
        if !super::host_can_run_the_oracle() {
            return;
        }

        /// `IMAGE_DIRECTORY_ENTRY_IAT`.
        const IAT_DIRECTORY: usize = 12;

        let mut total = 0usize;
        for (path, _) in REFERENCE_MODULES {
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let image = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));
            let imports = read_pe_imports(&image)
                .unwrap_or_else(|error| panic!("`{path}`: read_pe_imports: {error:#}"));
            assert!(
                !imports.is_empty(),
                "`{path}` read as importing nothing, so it gates nothing"
            );
            let (directory_rva, directory_size) = image
                .data_directory(IAT_DIRECTORY)
                .unwrap_or_else(|| panic!("`{path}` declares no IAT data directory"));

            let mut slots = std::collections::BTreeSet::new();
            for import in &imports {
                let start = u64::from(import.iat_rva);
                assert!(
                    start >= u64::from(directory_rva)
                        && start + 8 <= u64::from(directory_rva) + u64::from(directory_size),
                    "`{path}`: `{}` was read as owning the slot at RVA {start:#x}, which is \
                     outside the linker's own IAT directory {directory_rva:#x}..{:#x}",
                    import.trampoline_name(),
                    directory_rva + directory_size
                );
                assert!(
                    start.is_multiple_of(8),
                    "`{path}`: `{}`'s slot at RVA {start:#x} is not 8-byte aligned, so it is not a \
                     PE32+ thunk",
                    import.trampoline_name()
                );
                assert!(
                    slots.insert(start),
                    "`{path}`: two imports were read as owning the slot at RVA {start:#x}"
                );
            }

            // Density. The directory holds every slot plus one NUL terminator
            // per descriptor, so slots*8 must be most of it — a 4-byte reader
            // finds half.
            let covered = slots.len() as u64 * 8;
            let declared = u64::from(directory_size);
            assert!(
                covered * 4 >= declared * 3,
                "`{path}`: the linker declares a {declared:#x}-byte IAT and read_pe_imports \
                 accounted for {covered:#x} of it across {} imports. A reader using the wrong \
                 thunk width covers about half",
                imports.len()
            );
            assert!(
                covered <= declared,
                "`{path}`: read_pe_imports accounted for {covered:#x} bytes of a {declared:#x}-byte \
                 IAT directory"
            );
            total += imports.len();
        }
        assert!(
            total > 500,
            "only {total} imports were checked against a linker-emitted IAT directory"
        );
        eprintln!(
            "pe-process oracle: {total} real imports checked against IMAGE_DIRECTORY_ENTRY_IAT"
        );
    }

    // -----------------------------------------------------------------------
    // 4. What the reference cannot answer, asserted rather than described
    // -----------------------------------------------------------------------

    /// The sibling oracle's header says an image-resource mapping cannot answer
    /// a question about page rights. This is that claim as an assertion.
    ///
    /// Measured: the whole view — headers, `.text`, `.rdata`, `.data`, `.reloc`
    /// alike — is one `PAGE_READONLY` region, because the section is created
    /// `SEC_IMAGE_NO_EXECUTE`. If a future Windows changed that, the sentence in
    /// `pe_image_host_oracle.rs` would silently become false; here it fails.
    #[test]
    fn the_image_resource_reference_still_cannot_answer_a_question_about_page_rights() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let _guard = host_loader_lock();

        let mut executable_sections = 0usize;
        for (path, _) in REFERENCE_MODULES {
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let image = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));
            let host = map_image_resource(path);

            for section in image.sections() {
                let info = region_at(host.view + u64::from(section.rva));
                assert_eq!(
                    info.protect & 0xff,
                    PAGE_READONLY,
                    "`{path}`: an image-resource mapping reported {:#x} for section `{}`. This \
                     file and `pe_image_host_oracle.rs` both say such a mapping reports \
                     PAGE_READONLY throughout and is therefore useless for page rights; if that \
                     changed, both files' headers are now wrong",
                    info.protect,
                    section.name
                );
                if section.permission.contains(Permission::EXEC) {
                    executable_sections += 1;
                }
            }
        }
        assert!(
            executable_sections > 0,
            "no executable section was examined, so this says nothing about the interesting case"
        );
    }

    /// The synthetic TEB and PEB have no counterpart on the host, and the one
    /// thing that *is* checkable about them is checked.
    ///
    /// A TEB belongs to a thread and a PEB to a process that ran.
    /// `LoadLibraryExW` creates neither, so there is no host structure for this
    /// image and no comparison to make — the field values, the placement, the
    /// size are all this crate's invention, and `ProcessTrait::teb_is_synthetic`
    /// and `ProcessTrait::synthetic_peb` are the record of that.
    ///
    /// What can be asserted is that the invention did not contaminate the
    /// comparison above: every synthetic span must be disjoint from the image
    /// span, so every byte and every page right compared against the host
    /// belongs to the image and not to a page this crate made up. Written over
    /// *all* the invented ranges rather than over the TEB by name, so that
    /// production item X8 adding a PEB — or anything adding a fourth — is
    /// covered here without this test having to be found and extended.
    #[test]
    fn the_synthetic_structures_are_outside_what_any_host_mapping_can_answer() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let _guard = host_loader_lock();

        for (path, module) in REFERENCE_MODULES {
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let host = map_executable(path, module);
            let process = PeProcess::from_bytes_at(module, &file, host.view)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));

            assert!(
                process.teb_is_synthetic(),
                "`{path}`: a PE has no TEB in it, so PeProcess's must report itself synthetic"
            );
            assert!(
                !process.protections_are_synthetic(),
                "`{path}`: the page rights come from the section table through the same PAGE_* \
                 table the host uses, and this oracle just compared them against the host, so they \
                 are not synthetic"
            );

            assert!(
                process.synthetic_peb().is_some(),
                "`{path}`: a PE has no PEB in it either, so PeProcess must report the one it \
                 built (production item X8)"
            );

            let image_span = process.base()..process.base() + process.image().size_of_image();
            let ranges = ProcessTrait::captured_ranges(&process);
            assert_eq!(
                ranges.len(),
                3,
                "`{path}`: PeProcess owns the image, the TEB and the PEB and nothing else, but \
                 reported {ranges:?}"
            );
            assert_eq!(
                ranges[0],
                (image_span.start, image_span.end),
                "`{path}`: the first captured range must be the whole image span, gaps included"
            );

            for &(start, end) in &ranges[1..] {
                assert!(
                    end <= image_span.start || start >= image_span.end,
                    "`{path}`: a synthetic span at {start:#x}..{end:#x} overlaps the image at \
                     {:#x}..{:#x}, which would mean bytes this crate invented were compared \
                     against the host as if they came from the file",
                    image_span.start,
                    image_span.end
                );
                // And the host has nothing there, which is the whole point.
                let info = region_at(start);
                assert_ne!(
                    info.state, MEM_COMMIT,
                    "`{path}`: something is mapped at the synthetic span's base {start:#x} in \
                     this process. That is not a correctness failure of the loader, but it means \
                     the band and the host's address space are not disjoint here and the \
                     placement should be revisited"
                );
            }

            // The two invented structures must also be disjoint from each
            // other: a PEB whose first bytes are the tail of a TEB would read
            // plausibly at every field.
            let (teb_start, teb_end) = ranges[1];
            let (peb_start, peb_end) = ranges[2];
            assert!(
                peb_end <= teb_start || peb_start >= teb_end,
                "`{path}`: the synthetic PEB at {peb_start:#x}..{peb_end:#x} overlaps the \
                 synthetic TEB at {teb_start:#x}..{teb_end:#x}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // 5. X6: can a 64-bit process get a hardware reference for a 32-bit image?
    // -----------------------------------------------------------------------

    /// **X6, settled by execution.** `LOAD_LIBRARY_AS_IMAGE_RESOURCE` *does* map
    /// a 32-bit `SysWOW64` image from this 64-bit process, with its layout and
    /// its base relocations intact — so the byte-and-relocation half of 5.6
    /// transfers to the PE32 cell unchanged, and this case is that half, running.
    ///
    /// The measurement that made this worth running rather than reasoning about:
    /// the images come back relocated by a **large** delta (preferred base
    /// `0x1000_0000`, mapped base around `0x7000_0000`), so every `HIGHLOW` site
    /// moves in all four bytes. A synthetic PE32 fixture cannot buy that.
    ///
    /// What does **not** transfer is in the sibling case below.
    #[test]
    fn a_thirty_two_bit_image_is_mapped_and_relocated_by_this_sixty_four_bit_host() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let _guard = host_loader_lock();

        let mut compared_bytes = 0u64;
        let mut high_low_sites = 0usize;
        for (path, _) in WOW64_MODULES {
            let file = std::fs::read(path)
                .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
            let host = map_image_resource(path);
            let view = host.view;

            assert_eq!(
                host_u16(view + u64::from(host_u32(view + 0x3c)) + 4),
                0x014c,
                "`{path}` is meant to be an i386 image"
            );
            let nt = view + u64::from(host_u32(view + 0x3c));
            assert_eq!(
                host_u16(nt + 0x18),
                0x010b,
                "`{path}` is meant to carry a PE32 optional header"
            );
            // PE32 keeps ImageBase at optional-header offset 28, four bytes wide.
            let mapped_base = u64::from(host_u32(nt + 0x18 + 28));
            let size = u64::from(host_u32(nt + 0x18 + 0x38));

            let preferred = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));
            assert_ne!(
                mapped_base,
                preferred.preferred_base(),
                "`{path}` came back mapped at its preferred base, so this case would prove nothing \
                 about 32-bit relocation"
            );

            let ours = PeImage::load_at(&file, mapped_base).unwrap_or_else(|error| {
                panic!("`{path}` was refused at the host's base {mapped_base:#x}: {error:#}")
            });
            assert_eq!(
                ours.size_of_image(),
                size,
                "`{path}`: SizeOfImage disagrees"
            );

            let applied: Vec<_> = ours
                .relocations()
                .iter()
                .filter(|site| site.kind != RelocationKind::Absolute)
                .collect();
            assert!(
                applied
                    .iter()
                    .all(|site| site.kind == RelocationKind::HighLow),
                "`{path}` is a 32-bit image, so every applicable relocation must be HIGHLOW"
            );
            assert!(
                applied.len() > 100,
                "`{path}` produced only {} applicable relocations",
                applied.len()
            );
            high_low_sites += applied.len();

            let mut differences: BTreeMap<String, Difference> = BTreeMap::new();
            let mut address = view;
            let end = view + size;
            while address < end {
                let info = region_at(address);
                let region_end = (address + info.region_size as u64).min(end);
                if readable(&info) {
                    let rva = address - view;
                    let length = (region_end - address) as usize;
                    // SAFETY: the region is committed and readable and `length`
                    // stays inside it.
                    let theirs =
                        unsafe { core::slice::from_raw_parts(address as *const u8, length) };
                    let mine = &ours
                        .image()
                        .get(rva as usize..rva as usize + length)
                        .unwrap()[..];
                    for (offset, (host_byte, our_byte)) in theirs.iter().zip(mine).enumerate() {
                        if host_byte == our_byte {
                            continue;
                        }
                        let at = rva + offset as u64;
                        let entry =
                            differences
                                .entry(section_name_at(&ours, at))
                                .or_insert(Difference {
                                    count: 0,
                                    first_rva: at,
                                    host: *host_byte,
                                    ours: *our_byte,
                                });
                        entry.count += 1;
                    }
                    compared_bytes += length as u64;
                }
                address += info.region_size as u64;
            }

            let unexpected: Vec<_> = differences
                .iter()
                .filter(|(name, _)| !HOST_PATCHED_SECTIONS.contains(&name.as_str()))
                .collect();
            assert!(
                unexpected.is_empty(),
                "`{path}`, a 32-bit image mapped at {mapped_base:#x} (delta {:#x}), differs from \
                 the Windows loader's mapping: {unexpected:?}",
                mapped_base.wrapping_sub(preferred.preferred_base())
            );
        }

        assert!(
            compared_bytes > 1024 * 1024,
            "only {compared_bytes} bytes of 32-bit image were compared"
        );
        assert!(
            high_low_sites > 5_000,
            "only {high_low_sites} HIGHLOW sites stood behind the 32-bit comparison"
        );
        eprintln!(
            "X6: {compared_bytes} bytes and {high_low_sites} HIGHLOW relocations of 32-bit images \
             compared against the Windows loader from this 64-bit process"
        );
    }

    /// **X6, the other half, and it is a refusal.** The reference that carries
    /// page rights — an executable mapping — will not take a 32-bit image from a
    /// 64-bit process at all: `LoadLibraryExW` returns `NULL` with
    /// `ERROR_BAD_EXE_FORMAT`.
    ///
    /// So the PE32 cell's page-rights claim cannot be hardware-checked by this
    /// method, and that is a structural break of exactly the kind Stage 6.7
    /// already records for the 32-bit ABI, arriving in the loader instead. It is
    /// asserted here rather than written down, so that if some future Windows
    /// starts accepting it, the plan finds out from a red test rather than from
    /// nobody.
    #[test]
    fn a_thirty_two_bit_image_cannot_be_mapped_executable_from_this_host() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let _guard = host_loader_lock();

        for (path, _) in WOW64_MODULES {
            // SAFETY: `wide` NUL-terminates; a non-null return is freed below.
            let handle = unsafe {
                win32::LoadLibraryExW(
                    wide(path).as_ptr(),
                    core::ptr::null_mut(),
                    DONT_RESOLVE_DLL_REFERENCES,
                )
            };
            // SAFETY: reading the calling thread's last error.
            let error = unsafe { win32::GetLastError() };
            if !handle.is_null() {
                // SAFETY: `handle` came from `LoadLibraryExW`.
                unsafe {
                    win32::FreeLibrary(handle);
                }
                panic!(
                    "this 64-bit process mapped the 32-bit image `{path}` as an executable module. \
                     That contradicts what X6 was told here and makes a page-rights oracle for \
                     PE32 possible — which is good news, and this test is how the plan is supposed \
                     to hear it"
                );
            }
            assert_eq!(
                error, ERROR_BAD_EXE_FORMAT,
                "`{path}` was refused with GetLastError {error} rather than ERROR_BAD_EXE_FORMAT \
                 ({ERROR_BAD_EXE_FORMAT}); the refusal is meant to be about the machine type"
            );
        }
        eprintln!(
            "X6: an executable mapping of a 32-bit image is refused with ERROR_BAD_EXE_FORMAT, so \
             the page-rights half of this oracle does not transfer to the PE32 cell"
        );
    }

    /// **X6's import bullet, against real linkers rather than a fixture.** The
    /// slots `read_pe_imports` reads out of a 32-bit image are 4-byte aligned,
    /// distinct, and account for nearly all of the IAT directory the linker
    /// itself declared.
    ///
    /// The sibling case
    /// [`the_import_slots_we_read_agree_with_the_linkers_own_iat_directory`]
    /// does this at 8 bytes and says a 4-byte reader would find half. This is
    /// the other side of that sentence, and it is the one the width bullet is
    /// about: an 8-byte *walk* over a 32-bit thunk table reads every second
    /// entry, takes each ordinal import's `0x8000_xxxx` for a name RVA, and
    /// lands on slots the linker never declared. The density assertion catches
    /// exactly that — a wrong-width reader accounts for about half the
    /// directory.
    #[test]
    fn a_thirty_two_bit_images_import_slots_agree_with_its_linkers_iat_directory() {
        if !super::host_can_run_the_oracle() {
            return;
        }

        /// `IMAGE_DIRECTORY_ENTRY_IAT`.
        const IAT_DIRECTORY: usize = 12;
        /// `IMAGE_DIRECTORY_ENTRY_IMPORT`.
        const IMPORT_DIRECTORY: usize = 1;

        let mut total = 0usize;
        let mut ordinals = 0usize;
        let mut checked_modules = 0usize;
        let mut imports_none = 0usize;
        let mut without_directory: Vec<String> = Vec::new();
        let sample = deep32_sample();
        for (path, _, optional) in &sample {
            let file = match std::fs::read(path) {
                Ok(file) => file,
                Err(_) if *optional => continue,
                Err(error) => panic!("this host cannot read `{path}`: {error}"),
            };
            let image = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));
            assert!(!image.is_64_bit(), "`{path}` is meant to be a 32-bit image");
            let imports = read_pe_imports(&image)
                .unwrap_or_else(|error| panic!("`{path}`: read_pe_imports: {error:#}"));
            // `ntdll.dll` imports nothing — it is the bottom of the dependency
            // graph. That is the one legitimate way to read as empty, and it is
            // asserted rather than tolerated: an image that *declares* an
            // import directory and reads as importing nothing is a walk that
            // gave up, which is precisely the failure a wrong thunk width
            // produces on some images.
            if imports.is_empty() {
                assert!(
                    image.data_directory(IMPORT_DIRECTORY).is_none(),
                    "`{path}` declares an import directory and read as importing nothing"
                );
                imports_none += 1;
                continue;
            }
            ordinals += imports
                .iter()
                .filter(|import| matches!(import.name, rdex::ImportName::Ordinal(_)))
                .count();

            // A linker is not obliged to emit this directory, and an image
            // without one is skipped from the *density* half only — its slots
            // are still checked for width and distinctness above. Which images
            // those are is printed, so "skipped" cannot mean "unnoticed".
            let Some((directory_rva, directory_size)) = image.data_directory(IAT_DIRECTORY) else {
                without_directory.push(path.clone());
                total += imports.len();
                continue;
            };

            let mut slots = std::collections::BTreeSet::new();
            for import in &imports {
                let start = u64::from(import.iat_rva);
                assert!(
                    start >= u64::from(directory_rva)
                        && start + 4 <= u64::from(directory_rva) + u64::from(directory_size),
                    "`{path}`: `{}` was read as owning the slot at RVA {start:#x}, outside the \
                     linker's own IAT directory {directory_rva:#x}..{:#x}",
                    import.trampoline_name(),
                    directory_rva + directory_size
                );
                assert!(
                    start.is_multiple_of(4),
                    "`{path}`: `{}`'s slot at RVA {start:#x} is not 4-byte aligned, so it is not a \
                     PE32 thunk",
                    import.trampoline_name()
                );
                assert!(
                    slots.insert(start),
                    "`{path}`: two imports were read as owning the slot at RVA {start:#x}"
                );
            }

            // **Density, accounted for exactly rather than by a ratio.** The
            // directory holds every slot plus one 4-byte NUL terminator per
            // descriptor, and then whatever alignment padding the linker added.
            // A ratio would have to be loose enough for `win32u.dll`, whose
            // four imports and one terminator fill 20 of a declared 24 bytes —
            // and that slack is exactly where a half-covering reader would
            // hide. So the terminators are counted instead of estimated.
            let libraries: std::collections::BTreeSet<&str> = imports
                .iter()
                .map(|import| import.library.as_str())
                .collect();
            let covered = slots.len() as u64 * 4;
            let terminators = libraries.len() as u64 * 4;
            let declared = u64::from(directory_size);
            assert!(
                covered + terminators <= declared,
                "`{path}`: read_pe_imports accounted for {covered:#x} bytes of slots plus \
                 {terminators:#x} of terminators inside a {declared:#x}-byte IAT directory"
            );
            assert!(
                declared <= covered + terminators + 16,
                "`{path}`: the linker declares a {declared:#x}-byte IAT; {} imports from {} \
                 librar(ies) account for {covered:#x} of slots and {terminators:#x} of \
                 terminators, leaving more than 16 bytes of it unexplained. A reader using the \
                 8-byte thunk width leaves about half",
                imports.len(),
                libraries.len()
            );
            total += imports.len();
            checked_modules += 1;
        }

        assert!(
            total > 2_000,
            "only {total} 32-bit imports were read across the sample"
        );
        assert!(
            checked_modules >= 35,
            "only {checked_modules} module(s) had their slots checked against a linker-emitted \
             IAT directory; {imports_none} declared no import directory at all and the ones \
             without an IAT directory were {without_directory:?}"
        );
        // `ntdll.dll` is the one image in this sample that imports nothing, and
        // it is at the bottom of the dependency graph. A set larger than that
        // means the walk is giving up on real directories rather than that the
        // sample changed.
        assert!(
            imports_none <= 2,
            "{imports_none} sample module(s) read as importing nothing at all"
        );
        // The ordinal flag is bit 31 at this width, and an image that imported
        // nothing by ordinal would not exercise it. `ws2_32` and friends do.
        assert!(
            ordinals > 0,
            "not one ordinal import was read across the 32-bit sample, so IMAGE_ORDINAL_FLAG32 \
             was never the bit that decided anything"
        );
        eprintln!(
            "X6: {total} real 32-bit imports ({ordinals} by ordinal) read from \
             {checked_modules} modules and checked against IMAGE_DIRECTORY_ENTRY_IAT; \
             {imports_none} module(s) import nothing at all; {without_directory:?} declare no \
             IAT directory"
        );
    }

    /// **X6's last bullet, against real images.** The TLS directory is read at
    /// the image's own width, and reading it at the *other* width is shown to
    /// produce a different answer rather than an error.
    ///
    /// That second half is the point. `IMAGE_TLS_DIRECTORY32` is six fields in
    /// 24 bytes and `IMAGE_TLS_DIRECTORY64` is the same six in 40; a 64-bit
    /// reader run over a 32-bit directory takes `AddressOfCallBacks` from the
    /// bytes that hold `SizeOfZeroFill` and `Characteristics`, and the result is
    /// a *plausible* number, not a fault. So this case reads the same bytes both
    /// ways and requires the answers to differ — an oracle that only checked the
    /// right width would pass just as well against a reader that ignored width
    /// entirely.
    #[test]
    fn a_thirty_two_bit_tls_directory_is_read_at_its_own_width() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        /// `IMAGE_DIRECTORY_ENTRY_TLS`.
        const TLS_DIRECTORY: usize = 9;

        let mut with_tls = 0usize;
        let mut with_callbacks = 0usize;
        let mut disagreed = 0usize;
        let sample = deep32_sample();
        for (path, _, optional) in &sample {
            let file = match std::fs::read(path) {
                Ok(file) => file,
                Err(_) if *optional => continue,
                Err(error) => panic!("this host cannot read `{path}`: {error}"),
            };
            let image = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));
            let Some(tls) = image
                .tls_directory()
                .unwrap_or_else(|error| panic!("`{path}`: tls_directory: {error:#}"))
            else {
                assert!(
                    image.data_directory(TLS_DIRECTORY).is_none(),
                    "`{path}` declares a TLS directory and tls_directory answered None"
                );
                continue;
            };
            with_tls += 1;

            // Every address in the directory is a VA at the base the image was
            // mapped at, and the image is at its preferred base here.
            let base = image.base();
            let end = base + image.size_of_image();
            for (what, address) in [
                ("StartAddressOfRawData", tls.raw_data_start),
                ("EndAddressOfRawData", tls.raw_data_end),
                ("AddressOfIndex", tls.index_address),
            ] {
                assert!(
                    address >= base && address < end,
                    "`{path}`: TLS {what} is {address:#x}, outside the image at {base:#x}..{end:#x}"
                );
                assert!(
                    u32::try_from(address).is_ok(),
                    "`{path}`: TLS {what} is {address:#x}, which a 32-bit image cannot hold"
                );
            }
            assert!(
                tls.template_size().is_some(),
                "`{path}`: EndAddressOfRawData {:#x} is below StartAddressOfRawData {:#x}",
                tls.raw_data_end,
                tls.raw_data_start
            );
            for callback in &tls.callbacks {
                assert!(
                    *callback >= base && *callback < end,
                    "`{path}`: a TLS callback at {callback:#x} is outside the image"
                );
            }
            if !tls.callbacks.is_empty() {
                with_callbacks += 1;
            }

            // The same bytes, read as if this were a PE32+ image. `field(3)` at
            // 8 bytes a step lands at directory offset 24, which in the 32-bit
            // structure is the *tail* — `SizeOfZeroFill` joined to
            // `Characteristics`. That it differs is what makes the width
            // load-bearing rather than decorative.
            let (rva, _) = image
                .data_directory(TLS_DIRECTORY)
                .expect("tls_directory answered Some, so the directory exists");
            let bytes = image.image().to_flat();
            let at = rva as usize;
            if at + 32 + 8 <= bytes.len() {
                let as_64 =
                    u64::from_le_bytes(bytes[at + 24..at + 32].try_into().expect("8 bytes"));
                if as_64 != tls.callbacks_address {
                    disagreed += 1;
                }
            }
        }

        assert!(
            with_tls >= 10,
            "only {with_tls} of the 32-bit sample declare a TLS directory, which would make this \
             case nearly vacuous"
        );
        assert!(
            with_callbacks > 0,
            "not one sample image exposed a TLS callback, so the array walk was never exercised"
        );
        assert!(
            disagreed >= with_tls - 1,
            "only {disagreed} of {with_tls} TLS directories read differently at the wrong width. \
             If reading a PE32 directory as PE32+ gave the same answer, the width would not be \
             load-bearing and this case would be proving nothing"
        );
        eprintln!(
            "X6: {with_tls} real 32-bit TLS directories parsed at their own width \
             ({with_callbacks} with callbacks, none run); {disagreed} of them give a different \
             AddressOfCallBacks when read at the PE32+ layout"
        );
    }

    /// **X6's deliverable.** The address space a 32-bit `PeProcess` builds,
    /// compared byte for byte against a real Windows mapping of the same file,
    /// across the whole `deep32.list` sample.
    ///
    /// This is the sibling of
    /// [`every_mapped_byte_and_every_page_right_match_a_real_windows_load`] with
    /// **one half deliberately missing**, and the missing half is the point of
    /// the name. That case compares bytes *and* page rights against an
    /// executable load. This one compares bytes and relocations only, because
    /// [`a_thirty_two_bit_image_cannot_be_mapped_executable_from_this_host`]
    /// measures that the reference which carries page rights refuses a 32-bit
    /// image with `ERROR_BAD_EXE_FORMAT`. So:
    ///
    /// - **hardware-checked here:** every mapped byte of a real 32-bit system
    ///   DLL, at a base it did not ask for, with every `HIGHLOW` site moved by a
    ///   delta that changes all four bytes;
    /// - **not checked here, and not claimed anywhere:** the page rights
    ///   `PeProcess` gives those bytes. They come from the same
    ///   `characteristics_to_permission` table the 64-bit case verifies against
    ///   the host, which is an argument and not a measurement.
    ///
    /// The `ProcessTrait::protections_are_synthetic` answer is `false` for a
    /// PE32 image as it is for a PE32+ one, and that stays right: the rights are
    /// derived from the section table rather than invented. "Derived rather than
    /// invented" and "checked against Windows" are different claims, and the
    /// tree must not let the first stand in for the second.
    ///
    /// # Why the synthetic bands get moved here, and why that is not a dodge
    ///
    /// The host relocates a 32-bit image-resource mapping to a base near
    /// `0x7000_0000`, which is exactly where `AddressSpaceLayout`'s 32-bit
    /// synthetic bands live — they are up there because a *real* 32-bit image
    /// lives at `0x0040_0000` or `0x1000_0000` and stretches upward, which is
    /// the case the layout is for. So for those modules `PeProcess::from_bytes_at`
    /// refuses the placement naming the overlap, and this case then takes the
    /// route that refusal names: `AddressSpaceLayout::with_synthetic_bands_clear_of`
    /// picks bands clear of the image and `PeProcess::from_bytes_at_in_layout`
    /// builds the process in them. **The refusal is the start of a comparison
    /// here, not the end of one** — where an image's bytes live does not depend
    /// on where its TEB went, so every one of these modules is compared like any
    /// other and the moved bands are themselves asserted clear of the image, of
    /// each other, and of what a 32-bit guest can name.
    ///
    /// Until production item **79** this case stopped at the refusal and counted
    /// the module as skipped, and the floors below were written against a run in
    /// which only two modules needed the rescue. *Which* modules the WoW64 loader
    /// puts across `0x7020_0000` is the loader's answer to where there was room,
    /// not a fact about the files: it was `edgehtml` and `mshtml` when this case
    /// was written, eleven modules two days later, and nine on the very next run
    /// in the same session. A floor written against one run's set is a floor that
    /// fails on the next, which is exactly what happened. Comparing all 43 makes
    /// every figure below depend on the files instead — the three runs that
    /// produced 11, 9 and 9 rescues all reported the same 100,855,808 bytes and
    /// the same 2,083,501 relocation sites.
    ///
    /// That the refusal still fires, and still names a route a caller can take,
    /// is asserted below rather than worked around silently, and
    /// [`a_thirty_two_bit_process_takes_every_band_from_the_layout`] in
    /// `pe_process_test.rs` is where the *unmoved* placement is pinned.
    #[test]
    fn a_thirty_two_bit_pe_process_matches_a_real_windows_mapping_byte_for_byte() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let _guard = host_loader_lock();

        let sample = deep32_sample();
        let mut compared_bytes = 0u64;
        let mut compared_modules = 0usize;
        let mut high_low_sites = 0usize;
        let mut relocated_modules = 0usize;
        let mut gap_pages = 0u64;
        let mut zero_fill_pages = 0u64;
        // The PE32 cookie: how many modules PeProcess initialised one in, and
        // how many bytes that forgave in total — at most four per module, and
        // asserted per module to be exactly the cookie and nothing else.
        let mut cookie_modules = 0usize;
        let mut total_cookie_bytes = 0u64;
        // Modules the *reference* placed on top of a synthetic band, refused by
        // name and then loaded again through the route that refusal names.
        // These are **compared**, so this is a record of which modules
        // exercised the rescue rather than a skip list.
        let mut rescued_from_band_overlap: Vec<String> = Vec::new();
        // The zero-cap bucket production item 79 exists to make impossible:
        // a module that was refused and therefore not compared. This is the
        // shape the old skip had, and it is what hid a comparison shrinking
        // from 41 modules to 32 without a single assertion noticing.
        let mut refused_and_not_compared: Vec<String> = Vec::new();
        // The zero-cap bucket. Every entry that is present on this host and not
        // compared lands here with a reason; the assertion is that it is empty.
        // A skip that is merely counted is how an oracle goes quiet.
        let mut not_measured: Vec<String> = Vec::new();
        // Counted separately, because a `?` entry absent from this Windows SKU
        // is an expected absence rather than a failure to measure.
        let mut optional_absent = 0usize;

        for (path, module, optional) in &sample {
            let file = match std::fs::read(path) {
                Ok(file) => file,
                Err(error) if *optional => {
                    optional_absent += 1;
                    eprintln!("  {path}: absent, and the sample marks it optional ({error})");
                    continue;
                }
                Err(error) => panic!("this host cannot read `{path}`: {error}"),
            };

            let host = map_image_resource(path);
            let view = host.view;
            let nt = view + u64::from(host_u32(view + 0x3c));
            assert_eq!(
                host_u16(nt + 4),
                0x014c,
                "`{path}` is in the 32-bit sample and is not an i386 image"
            );
            assert_eq!(
                host_u16(nt + 0x18),
                0x010b,
                "`{path}` is in the 32-bit sample and does not carry a PE32 optional header"
            );
            // PE32 keeps ImageBase at optional-header offset 28, four bytes
            // wide. Reading it at the PE32+ offset 24 would produce the low half
            // of `BaseOfData` joined to the high half of `ImageBase`, which is
            // X6's first bullet as a wrong number rather than as a crash.
            let mapped_base = u64::from(host_u32(nt + 0x18 + 28));
            let size = mapped_size_of_image(view);

            let preferred = PeImage::load(&file)
                .unwrap_or_else(|error| panic!("`{path}` was refused: {error:#}"));
            assert!(
                !preferred.is_64_bit(),
                "`{path}`: PeImage read a 32-bit file as 64-bit"
            );

            // Whether the base *the host chose* covers one of the layout's own
            // synthetic bands, computed from the layout rather than from a
            // constant, so a band that moves moves this with it.
            let layout = AddressSpaceLayout::for_architecture(ProcessArchitecture::X86)
                .expect("rdex lays out a 32-bit address space");
            let image_span = mapped_base..mapped_base + size;
            let covers_a_band = [layout.teb(), layout.peb()]
                .iter()
                .any(|band| band.base < image_span.end && image_span.start < band.end());

            let process = match PeProcess::from_bytes_at(module, &file, mapped_base) {
                Ok(process) => {
                    assert!(
                        !covers_a_band,
                        "`{path}` at {mapped_base:#x}..{:#x} covers the layout's synthetic TEB or \
                         PEB band and PeProcess mapped it anyway — one of the two would be \
                         holding image bytes",
                        image_span.end
                    );
                    process
                }
                Err(error) => {
                    // **Not a skip, an asserted outcome.** The host puts the
                    // largest SysWOW64 DLLs across `0x7020_0000`, which is
                    // where rdex's 32-bit synthetic TEB goes. That is a
                    // collision no *guest* would produce — a real 32-bit image
                    // is based at `0x0040_0000` or `0x1000_0000`, which is why
                    // the bands are up there in the first place — and it
                    // belongs to this reference, not to the loader. The
                    // refusal is the correct answer and is required to name the
                    // overlap and a route out of it.
                    let message = format!("{error:#}");
                    assert!(
                        covers_a_band,
                        "`{path}` was refused at the host's base {mapped_base:#x} without \
                         covering a synthetic band: {message}"
                    );
                    // The refusal must name something this caller can reach.
                    // `PeProcess::with_teb_base` consumes a `PeProcess`, and
                    // the whole content of this branch is that there is no
                    // `PeProcess` — that was production item 79's defect.
                    assert!(
                        message.contains("AddressSpaceLayout::with_synthetic_bands_clear_of")
                            && message.contains("PeProcess::from_bytes_at_in_layout"),
                        "`{path}`: the overlap refusal must name the route that rescues it, but \
                         said: {message}"
                    );

                    // And then take it. Where the image's bytes live does not
                    // depend on where the TEB went, so this module is compared
                    // like any other from here on.
                    let moved = layout
                        .with_synthetic_bands_clear_of(mapped_base, size)
                        .unwrap_or_else(|error| {
                            panic!(
                                "`{path}` at {mapped_base:#x}..{:#x}: the refusal named a route \
                                 that then refused as well: {error:#}",
                                image_span.end
                            )
                        });

                    // The rescue's own three invariants, measured on real
                    // placements rather than trusted: clear of the image, clear
                    // of each other, and inside what a 32-bit guest can name.
                    for band in [moved.teb(), moved.peb()] {
                        assert!(
                            band.base >= image_span.end || band.end() <= image_span.start,
                            "`{path}`: the rescued {} band at {:#x}..{:#x} is still inside the \
                             image at {mapped_base:#x}..{:#x}",
                            band.name,
                            band.base,
                            band.end(),
                            image_span.end
                        );
                        assert!(
                            band.end() - 1 <= ProcessArchitecture::X86.max_user_address(),
                            "`{path}`: the rescued {} band reaches {:#x}, which a 32-bit guest \
                             could only store truncated",
                            band.name,
                            band.end()
                        );
                    }
                    assert!(
                        moved.teb().end() <= moved.peb().base
                            || moved.peb().end() <= moved.teb().base,
                        "`{path}`: the rescued TEB {:#x}..{:#x} and PEB {:#x}..{:#x} landed on \
                         each other, which is a PEB whose first bytes are the tail of a TEB",
                        moved.teb().base,
                        moved.teb().end(),
                        moved.peb().base,
                        moved.peb().end()
                    );

                    match PeProcess::from_bytes_at_in_layout(module, &file, mapped_base, moved) {
                        Ok(process) => {
                            rescued_from_band_overlap.push(module.clone());
                            process
                        }
                        Err(error) => {
                            refused_and_not_compared
                                .push(format!("{path}: rescued layout refused: {error:#}"));
                            continue;
                        }
                    }
                }
            };

            assert_eq!(
                process.get_architecture(),
                ProcessArchitecture::X86,
                "`{path}`: a PE32 image must report a 32-bit process"
            );
            assert_eq!(
                process.image().size_of_image(),
                size,
                "`{path}`: the host reserved {size:#x} bytes and PeProcess produced {:#x}",
                process.image().size_of_image()
            );

            // The header rewrite, checked against the host at 32 bits: this is
            // the one range of a relocated image that differs from the file for
            // a reason other than a base relocation, and at PE32 it is four
            // bytes at optional-header offset 28 rather than eight at 24.
            let (field, width) = process.image().image_base_field();
            assert_eq!(width, 4, "`{path}`: a PE32 ImageBase field is four bytes");
            let ours = &process.image().image().get(field..field + width).unwrap()[..];
            // SAFETY: `field` is inside the mapped header, which the host
            // committed.
            let theirs =
                unsafe { core::slice::from_raw_parts((view + field as u64) as *const u8, width) };
            assert_eq!(
                ours, theirs,
                "`{path}`: OptionalHeader.ImageBase in the mapped header disagrees with the host's"
            );

            let applied: Vec<_> = process
                .image()
                .relocations()
                .iter()
                .filter(|site| site.kind != RelocationKind::Absolute)
                .collect();
            assert!(
                applied
                    .iter()
                    .all(|site| site.kind == RelocationKind::HighLow),
                "`{path}` is a 32-bit image, so every applicable relocation must be HIGHLOW — a \
                 DIR64 here would mean the relocation walk read the wrong table"
            );
            if mapped_base != preferred.preferred_base() {
                relocated_modules += 1;
                assert!(
                    !applied.is_empty(),
                    "`{path}` moved from {:#x} to {mapped_base:#x} and applied no relocation",
                    preferred.preferred_base()
                );
            }
            high_low_sites += applied.len();

            let memory = process
                .create_memory()
                .unwrap_or_else(|error| panic!("`{path}`: create_memory failed: {error:#}"));
            let cookie_window = pe32_cookie_window(process.image(), path);
            let mut cookie_bytes_forgiven = 0u64;

            let mut differences: BTreeMap<String, Difference> = BTreeMap::new();
            let mut module_bytes = 0u64;
            let mut address = view;
            let end = view + size;
            while address < end {
                let info = region_at(address);
                let region_end = (address + info.region_size as u64).min(end);
                let host_readable = readable(&info);
                let mut page = address;
                while page < region_end {
                    let rva = page - view;
                    let ours_page = process.base() + rva;
                    if !memory.is_mapped(ours_page) {
                        // The host commits the whole reservation; we map only
                        // what a section claims. Correct only in the gaps.
                        assert!(
                            is_a_gap(process.image(), rva),
                            "`{path}`: the host committed RVA {rva:#x} and PeProcess mapped \
                             nothing there, but that RVA is inside a section"
                        );
                        gap_pages += 1;
                        page += PAGE;
                        continue;
                    }
                    if !host_readable {
                        // **The reference's limit, bisected rather than
                        // blanketed.** `LOAD_LIBRARY_AS_DATAFILE |
                        // LOAD_LIBRARY_AS_IMAGE_RESOURCE` commits only the
                        // pages the *file* backs and leaves the rest of each
                        // span `MEM_RESERVE` — measured on this host:
                        // `SysWOW64\kernel32.dll` has `SectionAlignment`
                        // `0x10000`, so its `.text` is committed for `0x6c000`
                        // (its `SizeOfRawData`) inside a `0x70000`-byte span,
                        // and the four pages past it read back as reserved. An
                        // *executable* load commits the whole `SizeOfImage`,
                        // which is why the 64-bit case above never meets this.
                        //
                        // So a page the host does not commit is not a page this
                        // comparison failed to make — it is a page the file has
                        // no bytes for, and the assertion is exactly that: it
                        // lies past what the section's own numbers reach, and
                        // ours holds the zero fill. A page inside the
                        // file-backed extent that the host did not commit goes
                        // to `not_measured`, which must stay empty.
                        let backed_end = file_backed_end(process.image(), rva);
                        if rva < backed_end {
                            not_measured.push(format!(
                                "{path} RVA {rva:#x}: the file backs this page (its span reaches \
                                 {backed_end:#x}) and the host's region is not readable (state \
                                 {:#x}, protect {:#x})",
                                info.state, info.protect
                            ));
                            page += PAGE;
                            continue;
                        }
                        let mut ours = [0u8; PAGE as usize];
                        memory.read(ours_page, &mut ours).unwrap_or_else(|error| {
                            panic!("`{path}`: reading our own mapping at {ours_page:#x}: {error:#}")
                        });
                        assert!(
                            ours.iter().all(|byte| *byte == 0),
                            "`{path}` RVA {rva:#x} is past the {backed_end:#x} bytes the file \
                             backs, so it is zero fill, but PeProcess put {:#04x} there",
                            ours.iter().find(|byte| **byte != 0).copied().unwrap_or(0)
                        );
                        zero_fill_pages += 1;
                        page += PAGE;
                        continue;
                    }
                    let theirs = host_page(page);
                    let mut ours = [0u8; PAGE as usize];
                    memory.read(ours_page, &mut ours).unwrap_or_else(|error| {
                        panic!("`{path}`: reading our own mapping at {ours_page:#x}: {error:#}")
                    });
                    for (offset, (host_byte, our_byte)) in
                        theirs.iter().zip(ours.iter()).enumerate()
                    {
                        if host_byte == our_byte {
                            continue;
                        }
                        let at = rva + offset as u64;
                        if cookie_window
                            .as_ref()
                            .is_some_and(|window| window.contains(&at))
                        {
                            cookie_bytes_forgiven += 1;
                            continue;
                        }
                        let entry = differences
                            .entry(section_name_at(process.image(), at))
                            .or_insert(Difference {
                                count: 0,
                                first_rva: at,
                                host: *host_byte,
                                ours: *our_byte,
                            });
                        entry.count += 1;
                    }
                    module_bytes += PAGE;
                    page += PAGE;
                }
                address += info.region_size as u64;
            }

            let unexpected: Vec<_> = differences
                .iter()
                .filter(|(name, _)| !HOST_PATCHED_SECTIONS.contains(&name.as_str()))
                .collect();
            assert!(
                unexpected.is_empty(),
                "`{path}`, a 32-bit image mapped at {mapped_base:#x} (delta {:#x}), differs from \
                 the Windows loader's mapping: {unexpected:?}",
                mapped_base.wrapping_sub(preferred.preferred_base())
            );

            // The cookie window forgave exactly what PeProcess says it wrote
            // and nothing else. When it wrote, the host's four bytes are the
            // placeholder (no loader ran on an image-resource mapping) and
            // ours are the value it reports; when it did not — no directory,
            // no field, a zero VA, or a cookie the file had already
            // initialised — the window forgave nothing, so an exclusion that
            // exists cannot excuse a byte nothing was written to.
            match (process.security_cookie(), &cookie_window) {
                (Some((va, value)), Some(window)) => {
                    let rva = va - process.base();
                    assert_eq!(
                        rva, window.start,
                        "`{path}`: PeProcess wrote its cookie at RVA {rva:#x}; the load config names {:#x}",
                        window.start
                    );
                    assert!(
                        (1..=4).contains(&cookie_bytes_forgiven),
                        "`{path}`: the four-byte PE32 cookie window forgave {cookie_bytes_forgiven} byte(s)"
                    );
                    assert_eq!(
                        host_u32(view + rva),
                        DEFAULT_SECURITY_COOKIE_32,
                        "`{path}`: the host's image-resource mapping runs no loader, so its cookie must still be the placeholder"
                    );
                    assert_eq!(
                        u64::from(memory.read_u32(va).unwrap()),
                        value,
                        "`{path}`: the memory PeProcess hands out does not hold the cookie it reports"
                    );
                    cookie_modules += 1;
                    total_cookie_bytes += cookie_bytes_forgiven;
                }
                (None, _) => assert_eq!(
                    cookie_bytes_forgiven, 0,
                    "`{path}`: PeProcess wrote no cookie and the window still forgave {cookie_bytes_forgiven} byte(s): the file's cookie is not the placeholder and ours differs from the host's anyway"
                ),
                (Some((va, _)), None) => panic!(
                    "`{path}`: PeProcess wrote a cookie at {va:#x} and this file's own read of the load config found no SecurityCookie to write"
                ),
            }
            assert!(
                module_bytes > 0,
                "`{path}` contributed no compared bytes at all"
            );
            compared_bytes += module_bytes;
            compared_modules += 1;
        }

        // The zero-cap ratchet: nothing present was left unmeasured.
        assert!(
            not_measured.is_empty(),
            "{} page(s) of the 32-bit sample could not be compared, which is the bucket this \
             oracle is not allowed to grow: {not_measured:?}",
            not_measured.len()
        );
        // **The other zero-cap**: a module refused and therefore not compared.
        // Production item 79 removed the only way this could happen, so an
        // entry here is a finding and not a floor to lower.
        assert!(
            refused_and_not_compared.is_empty(),
            "{} sample module(s) were refused and so never compared, which is the bucket that \
             hid this comparison shrinking from 41 modules to 32: {refused_and_not_compared:?}",
            refused_and_not_compared.len()
        );
        // **The ratchet, and it is the whole sample rather than a number that
        // happens to pass.** Every entry in `deep32.list` that is present on
        // this host is compared. An entry that genuinely cannot be is an
        // `optional_absent` — the list marks those with `?`, and it marks none
        // today — or it is a finding.
        assert_eq!(
            compared_modules + optional_absent,
            sample.len(),
            "only {compared_modules} of {} sample entries were compared ({optional_absent} absent \
             and marked optional); every entry present on this host must be compared",
            sample.len()
        );
        // The remaining floors are about different ways the case could still go
        // vacuous with the right *number* of modules: too few bytes, too few
        // relocation sites, or a sample every one of whose members happened to
        // load at its preferred base.
        //
        // **Re-derived for production item 79, and measured three times before
        // being written.** The 48 MiB here before was set against "the ~58 MiB
        // this host produces from the 41 modules it compares". That figure is
        // exactly `100_855_808 - 20_205_568 - 19_820_544 = 60_829_696` — all 43
        // modules less `edgehtml` and `mshtml`, which is the run the X6 commit
        // message reports, so the floor's origin is established rather than
        // guessed. It was simply never met again: later runs put nine more
        // modules across the bands, 32 modules compared 34.3 MiB, and the floor
        // failed. Comparing all 43 removes the dependence on where the loader
        // put anything, because which base a module lands at does not change how
        // many bytes of it the file backs — three runs whose rescue sets were 11,
        // 9 and 9 modules reported byte-identical totals.
        //
        // 88 MiB against the 100,855,808 bytes (96.2 MiB) this host now produces
        // from all 43. The ~8% headroom is for a Windows SKU whose SysWOW64
        // ships smaller copies of these DLLs — `mshtml` and `edgehtml` alone are
        // 38 MB of file and are the entries most likely to differ between SKUs —
        // and not for the comparison quietly shrinking, which the module ratchet
        // above now catches directly.
        assert!(
            compared_bytes > 88 * 1024 * 1024,
            "only {compared_bytes} bytes of 32-bit image were compared against the host"
        );
        // 1.9 M against the 2,083,501 this host produces from all 43, the same
        // ~9% headroom and for the same reason. Before 79 this was 500,000
        // against a 32-module measurement of 666,748; the two ~19 MB browser
        // DLLs the rescue recovered carry most of the difference.
        assert!(
            high_low_sites > 1_900_000,
            "only {high_low_sites} HIGHLOW sites stood behind the comparison"
        );
        assert!(
            relocated_modules >= 40,
            "only {relocated_modules} module(s) were compared at a base they did not ask for; a \
             comparison of unrelocated images says nothing about HIGHLOW"
        );
        // Not a cap on a skip list any more — these modules are compared, so a
        // cap on them caps nothing. What is left worth asserting is the other
        // end: if *every* module needed the rescue, the default placement would
        // never be exercised against a real mapping and half of this case would
        // have gone quiet.
        //
        // There is deliberately **no lower** bound. Whether the loader puts any
        // module across a synthetic band on a given run is the loader's choice,
        // not this host's — it was 11, then 9, then 9 in one session — so a
        // floor here would be a floor on somebody else's decision. The rescue
        // path is covered unconditionally by
        // `an_image_across_a_synthetic_band_is_refused_by_a_route_the_caller_can_actually_take`
        // in `pe_process_test.rs`; the count is reported in the line below so a
        // run that exercised it zero times says so out loud.
        assert!(
            rescued_from_band_overlap.len() < sample.len(),
            "every module needed the rescue, which means the *default* placement is never \
             exercised against a real mapping: {rescued_from_band_overlap:?}"
        );
        // The window must have fired somewhere, or a PE32 cookie that stopped
        // being written would leave this comparison green and quieter.
        // Measured 2026-09-18: 43 of 43 SysWOW64 modules ship the placeholder
        // and get a cookie. A floor of one is what the assertion needs; the
        // count is printed so a drop is visible.
        assert!(
            cookie_modules >= 1,
            "PeProcess initialised a PE32 cookie in none of the {compared_modules} modules compared, so the four-byte window above excused nothing and proves nothing"
        );
        eprintln!(
            "X6: {total_cookie_bytes} byte(s) in {cookie_modules} module(s) forgiven as the four-byte /GS cookie PeProcess initialises and the image-resource reference does not."
        );
        eprintln!(
            "X6: {compared_bytes} bytes of {compared_modules} 32-bit images ({relocated_modules} \
             of them relocated, {high_low_sites} HIGHLOW sites) matched a real Windows mapping \
             through PeProcess. {gap_pages} page(s) left unmapped in inter-section gaps; \
             {zero_fill_pages} page(s) past what the file backs, asserted zero on our side and \
             reserved on the host's; {optional_absent} optional sample entr(ies) absent. \
             {} of them ({rescued_from_band_overlap:?}) were refused at the host's own choice of \
             base, which covers a synthetic band, and compared through the layout that refusal \
             names. Page rights are NOT compared here and are NOT claimed: \
             DONT_RESOLVE_DLL_REFERENCES refuses a 32-bit image from this process.",
            rescued_from_band_overlap.len()
        );
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
