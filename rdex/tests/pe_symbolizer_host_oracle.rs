//! A differential oracle for [`rdex::pe_symbolizer`], against the Windows loader.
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
//! # Why this exists
//!
//! `rdex/src/pe_symbolizer.rs` is 637 lines that parse a PE export directory,
//! an import directory and a debug directory out of guest memory, and until
//! this file it had **no test of any kind** — not a unit test, not an
//! integration test, not a fixture. Everything downstream of it (a trace
//! listing, an import resolver, the symbol column in `remu64-tui`) believes
//! whatever it says.
//!
//! An export directory is exactly the shape of thing a hand-written test
//! cannot check. It is three *parallel* arrays —
//! `AddressOfFunctions`, `AddressOfNames`, `AddressOfNameOrdinals` — and a
//! symbolizer that indexes the wrong one of them produces answers that are
//! plausible, wrong, and **correct for the first entry**, which is the entry a
//! hand-written fixture has. `win64_abi_oracle.rs` records the same lesson one
//! layer down: "a test that expects `0x28` because the implementation computes
//! `0x28` is not a check, it is a copy."
//!
//! # The reference
//!
//! **This host's own loader.** `GetProcAddress` on a really-loaded module is
//! the authoritative answer to "where does this export live", and it is
//! available thousands of times over on any Windows machine, for free, over
//! modules that are already mapped. Every expectation below is produced at run
//! time by calling it. Nothing here asserts an RVA because a fixture says so.
//!
//! The comparison is made **as an RVA**, never as an absolute address: the
//! symbolizer works over a dump's base and the host over its own, so the image
//! is deliberately copied to a *different* base
//! ([`GUEST_BASE`](oracle::GUEST_BASE)) and the answers compared relative to
//! it. A symbolizer that happened to hard-code the host's base would fail here.
//!
//! # The three cases that separate a real symbolizer from a plausible one
//!
//! - **Forwarders.** An export whose function RVA points *inside the export
//!   directory* is not code: it is the string `"NTDLL.RtlAllocateHeap"`, and
//!   the loader resolves it in another module. `kernel32.dll` is mostly these.
//!   [`oracle::no_address_inside_the_export_directory_is_named_as_a_function`]
//!   is the one-way check for it, and
//!   [`oracle::every_forwarder_target_is_where_the_host_resolves_it`] checks
//!   the recorded target against the host's own two-step resolution. Both
//!   found the defect described in the report.
//! - **Ordinal-only exports.** An export with no name at all, reachable only
//!   through `GetProcAddress(module, MAKEINTRESOURCE(ordinal))`.
//!   [`oracle::an_export_with_no_name_is_named_by_its_ordinal_not_its_index`]
//!   asks the host by ordinal and requires the symbolizer's `#n` to be the
//!   *ordinal* — `Base + index`, not `index`.
//! - **The parallel arrays.**
//!   [`oracle::every_named_export_is_where_the_host_puts_it`] is the sweep, and
//!   [`oracle::the_reference_modules_can_expose_the_wrong_export_array`] first
//!   *proves the sweep can see the bug*, by counting — from host answers only
//!   — how many names the wrong-array mistake would misplace. That count is
//!   what chose the module list: `kernel32.dll` alone cannot see it.
//!
//! # What is *not* compared, and why
//!
//! - **PDB symbols.** `pe_symbolizer.rs` also loads `pdb::SymbolData` when a
//!   matching PDB is on disk. The host loader knows nothing about that, so it
//!   is no reference for it: the reference for a PDB is the PDB. Nothing here
//!   touches that path, and it stays untested by this file.
//! - **Nearest-symbol resolution.** The symbolizer resolves an export only at
//!   its *exact* entry address; one byte in, it falls back to module+offset
//!   with no name. `GetProcAddress` answers "where does this name start", never
//!   "what function contains this address", so the host cannot referee a
//!   nearest-symbol rule. What can be checked is that the exact-hit-only
//!   behaviour is the behaviour, which is
//!   [`oracle::an_address_inside_a_function_gets_the_module_and_no_name`].
//! - **The import directory.** A loaded module's IAT holds this process's real
//!   addresses in *other* modules, so the symbols the import path records are
//!   about ntdll's address space rather than about the module under test.
//!   Comparing them would compare the host against itself.
//! - **Which of several aliases comes back.** `EnumProcessModules` and
//!   `K32EnumProcessModules` are the same RVA under two names; the cache is
//!   keyed by address and keeps one. The sweep therefore requires the returned
//!   name to be *an alias* — `GetProcAddress` of it must land on the same
//!   address — rather than requiring a particular spelling.
//!
//! # The direction that matters
//!
//! A symbolizer that says "no symbol" costs an analyst a lookup. A symbolizer
//! that hands back a **confidently wrong name** costs the analysis its
//! conclusion, and a Phase-2 import resolver built on the same export parse
//! writes a pointer to an ASCII string into the IAT and jumps to it. The
//! forwarder cases are written for that direction specifically.
//!
//! # Host requirements
//!
//! **Windows on x86-64**, for the same reason as `winapi_host_oracle.rs`: the
//! entire reference is the loader. `RDEX_REQUIRE_PE_SYMBOLIZER_ORACLE=1` turns
//! the skip into a failure, and `xtask`'s gate sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and nothing here changes that. The
//! `tests/` directory is a separate crate and is deliberately exempt: calling
//! the host's loader, and reading the image it mapped, is the point of this
//! file.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests in this binary have skipped for want of a Windows x86-64
/// host. Nothing reads it at runtime; it exists so a skip is *countable*
/// rather than only an `eprintln!` that `cargo test` swallows.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether this machine can run the comparisons below at all.
///
/// Carries an `allow` for the host builds where nothing calls it: on a Windows
/// x86-64 host the module-level `#[cfg]` has already decided, and a runtime
/// call there would be an always-false condition.
#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_PE_SYMBOLIZER_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised by a unit test on a host
/// that genuinely *is* Windows.
///
/// The default is a quiet skip; a skip and a real pass produce the identical
/// `ok`, and `RDEX_REQUIRE_PE_SYMBOLIZER_ORACLE=1` is the opt-in for whoever
/// needs the difference to be visible. Same shape, and the same reasoning, as
/// `RDEX_REQUIRE_WINAPI_ORACLE`.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_PE_SYMBOLIZER_ORACLE=1 but this host is not Windows on x86-64: the \
             export-directory comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so the real loader's GetProcAddress \
         cannot be called as the reference for the PE symbolizer"
    );
    false
}

/// The path a non-Windows host would take with the opt-in set — the one thing
/// this file cannot otherwise prove on a Windows machine.
///
/// `ORACLE_SKIPPED` is process-global and `cargo test` runs this binary's tests
/// in parallel, so `>` is the invariant this call actually owns.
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

/// The unchanged default: not Windows, no opt-in, a quiet `false`.
#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

/// The opt-in must never fire on a host that can run the cases.
#[test]
fn a_windows_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true));
}

/// On a host that cannot run the oracle, the only thing left to check is that
/// the gate says so, rather than the cases silently not existing.
#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_pe_symbolizer_oracle_needs_a_windows_x86_64_host() {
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
    use std::collections::{BTreeMap, HashMap, HashSet};

    use anyhow::Result;
    use rdex::NameSource;
    use rdex::pe_symbolizer::PeSymbolizer;
    use rdex::process_trait::VmMemory;
    use rdex::symbolizer::{SymbolSource, Symbolizer};
    use rdex::{ModuleInfo, ProcessArchitecture, ProcessTrait};
    use remu64::Permission;
    use remu64::memory::{MemoryTrait as _, OwnedMemory};

    // -----------------------------------------------------------------------
    // The reference: this host's loader.
    // -----------------------------------------------------------------------

    /// The genuine Windows API, declared inline for the same reason
    /// `winapi_host_oracle.rs` declares its own: six functions is a smaller
    /// change than a new dev-dependency.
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
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *mut u8;
            pub fn VirtualQuery(
                address: *const u8,
                info: *mut MemoryBasicInformation,
                len: usize,
            ) -> usize;
            /// `RUNTIME_FUNCTION*`, or null for a pc no `.pdata` entry covers.
            pub fn RtlLookupFunctionEntry(
                control_pc: u64,
                image_base: *mut u64,
                history: *mut core::ffi::c_void,
            ) -> *const [u32; 3];
        }
    }

    const MEM_COMMIT: u32 = 0x1000;
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_GUARD: u32 = 0x100;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The host's base address for `name`, loading the module if this process
    /// does not already have it.
    fn host_module(name: &str) -> u64 {
        // SAFETY: `wide` NUL-terminates, and the handles are module handles
        // that need no release.
        unsafe {
            let already = win32::GetModuleHandleW(wide(name).as_ptr());
            if !already.is_null() {
                return already as u64;
            }
            let loaded = win32::LoadLibraryW(wide(name).as_ptr());
            assert!(
                !loaded.is_null(),
                "this host cannot load `{name}`, so it cannot be a reference module"
            );
            loaded as u64
        }
    }

    /// `GetProcAddress(module, name)`, as a raw address.
    fn host_export(module: u64, name: &str) -> u64 {
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        // SAFETY: `module` came from the loader and `bytes` is NUL-terminated.
        unsafe { win32::GetProcAddress(module as win32::Handle, bytes.as_ptr()) as u64 }
    }

    /// `GetProcAddress(module, MAKEINTRESOURCE(ordinal))` — the by-ordinal
    /// form, which is a pointer whose high bits are zero and whose low word is
    /// the ordinal.
    fn host_export_by_ordinal(module: u64, ordinal: u32) -> u64 {
        // SAFETY: the by-ordinal convention is part of the API contract; the
        // pointer is never dereferenced by the callee.
        unsafe {
            win32::GetProcAddress(module as win32::Handle, ordinal as usize as *const u8) as u64
        }
    }

    // -----------------------------------------------------------------------
    // Reading the host's mapped image.
    // -----------------------------------------------------------------------

    /// A `u16` from this process's own memory.
    fn host_u16(address: u64) -> u16 {
        // SAFETY: every caller stays inside a module image the loader mapped
        // and `VirtualQuery` reported as committed and readable.
        unsafe { core::ptr::read_unaligned(address as *const u16) }
    }

    /// A `u32` from this process's own memory.
    fn host_u32(address: u64) -> u32 {
        // SAFETY: as [`host_u16`].
        unsafe { core::ptr::read_unaligned(address as *const u32) }
    }

    /// A NUL-terminated ASCII string from this process's own memory.
    fn host_cstring(address: u64) -> String {
        let mut out = Vec::new();
        for offset in 0..0x400u64 {
            // SAFETY: as [`host_u16`]; export name strings live in the export
            // directory, well inside the image.
            let byte = unsafe { core::ptr::read_volatile((address + offset) as *const u8) };
            if byte == 0 {
                break;
            }
            out.push(byte);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Where the PE optional header starts, given the module base.
    fn optional_header(base: u64) -> u64 {
        assert_eq!(host_u16(base), 0x5A4D, "the loader mapped a non-MZ image");
        let pe = base + u64::from(host_u32(base + 0x3c));
        assert_eq!(
            host_u32(pe),
            0x0000_4550,
            "the loader mapped a non-PE image"
        );
        let optional = pe + 0x18;
        assert_eq!(
            host_u16(optional),
            0x20b,
            "this oracle compares PE32+ images and the host mapped a PE32 one"
        );
        optional
    }

    /// Data directory `index`, as `(rva, size)`.
    fn data_directory(base: u64, index: u64) -> (u32, u32) {
        let entry = optional_header(base) + 0x70 + index * 8;
        (host_u32(entry), host_u32(entry + 4))
    }

    /// `IMAGE_OPTIONAL_HEADER64.SizeOfImage`, which is the extent the loader
    /// reserved and therefore the module's size as a dump would record it.
    fn size_of_image(base: u64) -> u64 {
        u64::from(host_u32(optional_header(base) + 0x38))
    }

    // -----------------------------------------------------------------------
    // The emulated side.
    // -----------------------------------------------------------------------

    /// Where the copied image goes in the fake process's address space.
    ///
    /// **Deliberately not the host's base.** Every comparison below is made as
    /// an RVA, and copying the image somewhere else is what makes that a real
    /// constraint rather than a coincidence: a symbolizer that returned host
    /// addresses, or that ignored the base it was given, would disagree here
    /// and agree at the host's own base.
    pub const GUEST_BASE: u64 = 0x0000_0002_0000_0000;

    /// remu64's page size, which is the granularity the copy maps at.
    const PAGE: u64 = remu64::DEFAULT_PAGE_SIZE;

    /// A process holding exactly one module: the copied image, at
    /// [`GUEST_BASE`].
    struct ImageProcess {
        name: String,
        size: u64,
    }

    impl ProcessTrait for ImageProcess {
        fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
            None
        }

        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }

        fn list_modules(&self) -> Vec<ModuleInfo> {
            vec![ModuleInfo {
                name: self.name.clone(),
                base_address: GUEST_BASE,
                size: self.size,
                path: None,
            }]
        }

        fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
            None
        }

        fn create_memory(&self) -> Result<VmMemory> {
            Ok(std::sync::Arc::new(OwnedMemory::new()))
        }

        fn get_teb_address(&self) -> Result<u64> {
            Ok(0)
        }

        fn get_architecture(&self) -> ProcessArchitecture {
            ProcessArchitecture::X64
        }
    }

    /// The host's mapped image of `module`, copied page for page into an
    /// `OwnedMemory` at [`GUEST_BASE`].
    ///
    /// This is what a minidump of this process would contain for the module —
    /// the *mapped* image, not the file on disk, which is why the export
    /// directory's RVAs are the ones the loader itself is using.
    ///
    /// Regions the loader left uncommitted, `PAGE_NOACCESS` or guarded are
    /// skipped rather than copied: the point is to reproduce what a dump can
    /// see, and reading them here would fault this test process.
    fn copy_host_image(host_base: u64, size: u64) -> OwnedMemory {
        let mut memory = OwnedMemory::new();
        let end = host_base + size;
        let mut address = host_base;
        let mut copied = 0u64;

        while address < end {
            let mut info = win32::MemoryBasicInformation::default();
            // SAFETY: `VirtualQuery` only reads the page tables; the address is
            // never dereferenced by it.
            let written = unsafe {
                win32::VirtualQuery(
                    address as *const u8,
                    &mut info,
                    core::mem::size_of::<win32::MemoryBasicInformation>(),
                )
            };
            assert!(
                written > 0,
                "VirtualQuery refused {address:#x}, which is inside a module the loader mapped"
            );

            let region_end = (address + info.region_size as u64).min(end);
            let readable = info.state == MEM_COMMIT
                && info.protect & PAGE_NOACCESS == 0
                && info.protect & PAGE_GUARD == 0;

            if readable {
                let length = (region_end - address) as usize;
                // SAFETY: the region is committed and readable, and `length`
                // stays inside it.
                let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, length) };
                let guest = GUEST_BASE + (address - host_base);
                let map_base = guest & !(PAGE - 1);
                let map_size = (guest + length as u64).next_multiple_of(PAGE) - map_base;
                memory
                    .map(
                        map_base,
                        map_size as usize,
                        Permission::READ | Permission::WRITE,
                    )
                    .unwrap_or_else(|error| {
                        panic!("mapping the copied image at {map_base:#x} failed: {error}")
                    });
                memory.write(guest, bytes).unwrap();
                copied += length as u64;
            }

            address = region_end;
        }

        assert!(
            copied >= 0x1000,
            "nothing readable was copied out of the image at {host_base:#x}; the comparisons \
             below would all be vacuous"
        );
        memory
    }

    /// Relocate the copy at [`GUEST_BASE`] for where it now sits, by the
    /// module's own `.reloc` (the sites `PeImage::load_at` walks), so the
    /// copy is what a dump of a process that loaded the module at
    /// `GUEST_BASE` would hold. Since wave 6 task 11 fix round 1 the
    /// symbolizer reads a module's pages as relocated for where they sit;
    /// an unrelocated copy made every VA-derived start (TLS callbacks, the
    /// Guard CF table's own address, vtable slots) fall outside the image —
    /// fix round 2 restores the coverage and compares those names below.
    fn relocate_copy(memory: &mut OwnedMemory, host_base: u64, name: &str) {
        let path = format!("C:\\Windows\\System32\\{name}");
        let file = std::fs::read(&path).unwrap();
        let at_guest = rdex::PeImage::load_at(&file, GUEST_BASE).unwrap();
        let delta = GUEST_BASE.wrapping_sub(host_base);
        let mut fixed = 0usize;
        for site in at_guest.relocations() {
            if site.kind != rdex::RelocationKind::Dir64 {
                continue;
            }
            let address = GUEST_BASE + u64::from(site.rva);
            let mut word = [0u8; 8];
            if memory.read(address, &mut word).is_ok() {
                let value = u64::from_le_bytes(word).wrapping_add(delta);
                memory.write(address, &value.to_le_bytes()).unwrap();
                fixed += 1;
            }
        }
        assert!(
            fixed > 0,
            "{name}: no relocation site of the copy was fixed"
        );
    }

    /// Everything one reference module contributes: the host's view of it, the
    /// copied image, and a symbolizer over that image.
    struct Fixture {
        host_base: u64,
        memory: OwnedMemory,
        symbolizer: PeSymbolizer,
        /// The export directory's `(rva, size)`, which is the range a forwarder
        /// string lives in.
        export_directory: (u32, u32),
        /// `Base` from the export directory: the ordinal of function index 0,
        /// which is **not** always 1.
        ordinal_base: u32,
        /// `NumberOfFunctions`.
        function_count: u32,
        /// Every name in `AddressOfNames`, in table order.
        names: Vec<String>,
    }

    impl Fixture {
        fn new(name: &'static str) -> Self {
            let host_base = host_module(name);
            let size = size_of_image(host_base);
            let mut memory = copy_host_image(host_base, size);
            relocate_copy(&mut memory, host_base, name);
            let symbolizer = PeSymbolizer::new(ImageProcess {
                name: name.to_string(),
                size,
            });

            let export_directory = data_directory(host_base, 0);
            assert!(
                export_directory.0 != 0 && export_directory.1 != 0,
                "`{name}` has no export directory, so it cannot be a reference module"
            );
            let table = host_base + u64::from(export_directory.0);
            let ordinal_base = host_u32(table + 16);
            let function_count = host_u32(table + 20);
            let name_count = host_u32(table + 24);
            let names_rva = host_u32(table + 32);

            // Only the *name strings* are read out of the image here. The
            // ordinal table and the function table are deliberately not: those
            // are the arrays under test, and every expectation below comes from
            // `GetProcAddress` instead.
            let names = (0..name_count)
                .map(|i| {
                    let rva = host_u32(host_base + u64::from(names_rva) + u64::from(i) * 4);
                    host_cstring(host_base + u64::from(rva))
                })
                .collect();

            Self {
                host_base,
                memory,
                symbolizer,
                export_directory,
                ordinal_base,
                function_count,
                names,
            }
        }

        /// The whole image extent, as the loader reserved it.
        fn image_size(&self) -> u64 {
            size_of_image(self.host_base)
        }

        /// Whether `address` is inside this module's image — which is how the
        /// **host** classifies a forwarder: a forwarded export resolves into
        /// some *other* module.
        fn inside_image(&self, address: u64) -> bool {
            address >= self.host_base && address < self.host_base + self.image_size()
        }

        /// What the symbolizer names at `rva`, and the offset it reports.
        /// `None` means it fell back to module+offset with no name.
        fn named_at(&mut self, rva: u64) -> Option<(String, u64)> {
            let memory = &self.memory;
            self.symbolizer
                .resolve_address(memory, GUEST_BASE + rva)
                .and_then(|resolved| {
                    resolved
                        .symbol
                        .name
                        .clone()
                        .map(|name| (name, resolved.offset))
                })
        }

        /// [`named_at`](Self::named_at) with where the name came from.
        fn resolved_at(&mut self, rva: u64) -> Option<(String, u64, SymbolSource)> {
            let memory = &self.memory;
            self.symbolizer
                .resolve_address(memory, GUEST_BASE + rva)
                .and_then(|resolved| {
                    let source = resolved.symbol.source;
                    resolved
                        .symbol
                        .name
                        .clone()
                        .map(|name| (name, resolved.offset, source))
                })
        }

        /// Force the lazy per-module analysis to have run, so a later
        /// `&self`-only helper does not have to.
        fn analyse(&mut self) {
            let _ = self.named_at(0);
        }
    }

    /// The reference modules, chosen by *measurement* rather than by
    /// familiarity — see
    /// [`the_reference_modules_can_expose_the_wrong_export_array`].
    ///
    /// - `kernel32.dll`: 211 forwarders, and the module anyone would reach for
    ///   first. It is also, on this host, **the one module in this list that
    ///   cannot expose an array mix-up at all**: its `AddressOfNameOrdinals` is
    ///   the identity permutation for all 1692 names, so indexing
    ///   `AddressOfFunctions` by name position gives the right answer every
    ///   time. A file that used only kernel32 would have looked thorough and
    ///   checked nothing.
    /// - `ntdll.dll`: 2516 names, an ordinal `Base` of **8**, and a name
    ///   ordering that disagrees with the ordinal ordering almost everywhere.
    /// - `advapi32.dll`: ordinal `Base` **1000**, 96 forwarders — the two
    ///   modules with a non-1 `Base` are what stop a hard-coded 1 passing.
    /// - `shlwapi.dll`: 551 ordinal-only exports and 337 forwarders, which is
    ///   where those two cases get most of their evidence.
    const MODULES: &[&str] = &["kernel32.dll", "ntdll.dll", "advapi32.dll", "shlwapi.dll"];

    // =======================================================================
    // The sweep: every named export, at the RVA the host puts it at
    // =======================================================================

    /// The whole point, over every named, non-forwarded export of every
    /// reference module.
    ///
    /// The comparison is a *round trip through the host*: the symbolizer is
    /// asked what lives at the RVA the loader placed `name` at, and whatever
    /// name it answers must be one the loader places at that same address.
    /// Requiring the exact string would fail on aliases — `EnumProcessModules`
    /// and `K32EnumProcessModules` are one address under two names, and the
    /// address-keyed cache keeps one of them — which would be a fact about the
    /// cache, not about the parse.
    #[test]
    fn every_named_export_is_where_the_host_puts_it() {
        let mut checked = 0usize;

        for &module in MODULES {
            let mut fixture = Fixture::new(module);
            let names = fixture.names.clone();
            let host_base = fixture.host_base;

            for name in &names {
                let host = host_export(host_base, name);
                if host == 0 || !fixture.inside_image(host) {
                    // NULL means the loader refused a name its own table
                    // carries (an API set that resolves nowhere on this SKU);
                    // outside the image means a forwarder, which has its own
                    // cases below.
                    continue;
                }
                let rva = host - host_base;

                let answer = fixture.named_at(rva);
                let Some((found, offset)) = answer else {
                    panic!(
                        "{module}: the host's loader puts `{name}` at RVA {rva:#x} and the \
                         symbolizer names nothing there. Every export it cannot place is a \
                         call the trace shows as a bare address, and an import resolver \
                         built on the same parse has nothing to write into the IAT"
                    );
                };
                assert_eq!(
                    offset, 0,
                    "{module}: `{name}` is at RVA {rva:#x}, which is a function *entry*; the \
                     symbolizer reported `{found}` at offset {offset:#x} there, so it is \
                     naming the address as an interior point of something else"
                );

                let alias = host_export(host_base, &found);
                assert_eq!(
                    alias,
                    host,
                    "{module}: the host puts `{name}` at RVA {rva:#x}; the symbolizer calls \
                     that address `{found}`, and the host puts `{found}` at RVA {:#x}. The \
                     three export arrays are parallel and this is what indexing the wrong \
                     one looks like: a disassembly that names the wrong function, and an \
                     import resolver that binds a call to the wrong code",
                    alias.wrapping_sub(host_base)
                );
                checked += 1;
            }
        }

        assert!(
            checked > 1000,
            "only {checked} named exports were compared; the reference modules are supposed to \
             supply thousands, so something enumerated nothing and this test proved nothing"
        );
    }

    /// Proof that the sweep above **can see** the classic export-table bug,
    /// measured from host answers alone — and the reason the module list is
    /// what it is.
    ///
    /// `AddressOfNames` is sorted by string and `AddressOfNameOrdinals` is
    /// parallel to it; `AddressOfFunctions` is indexed by *ordinal minus
    /// `Base`*, never by name position. A symbolizer that used the name
    /// position directly is right for entry zero and wrong afterwards, which is
    /// why a one-export fixture cannot tell the two apart.
    ///
    /// The count below is derived entirely from the loader:
    /// `GetProcAddress(name)` against
    /// `GetProcAddress(MAKEINTRESOURCE(Base + name_position))`, which is
    /// exactly the answer the wrong array would have produced.
    ///
    /// **This is where the module list came from.** Measured on this host,
    /// `kernel32.dll` has `AddressOfNameOrdinals[i] == i` for all 1692 of its
    /// names — its linker assigned ordinals in name order — so the wrong array
    /// gives the right answer for every single export and a kernel32-only
    /// oracle proves nothing about the arrays. `ntdll`, `advapi32` and
    /// `shlwapi` disagree almost everywhere, and they are here for that.
    #[test]
    fn the_reference_modules_can_expose_the_wrong_export_array() {
        let mut discriminating_modules = 0usize;
        let mut total = 0usize;

        for &module in MODULES {
            let fixture = Fixture::new(module);
            let host_base = fixture.host_base;
            let mut discriminating = 0usize;

            for (position, name) in fixture.names.iter().enumerate() {
                let by_name = host_export(host_base, name);
                let by_position =
                    host_export_by_ordinal(host_base, fixture.ordinal_base + position as u32);
                if by_name != 0 && by_name != by_position {
                    discriminating += 1;
                }
            }

            eprintln!(
                "{module}: {discriminating} of {} names would move if AddressOfFunctions were \
                 indexed by name position (ordinal Base = {})",
                fixture.names.len(),
                fixture.ordinal_base
            );
            total += discriminating;
            if discriminating > fixture.names.len() / 4 {
                discriminating_modules += 1;
            }
        }

        assert!(
            discriminating_modules >= 2,
            "only {discriminating_modules} of the {} reference modules would move a quarter of \
             their names under the wrong-array mistake. The sweep is a check of the parallel \
             arrays only while that is true of more than one of them — a list of modules whose \
             ordinals happen to follow name order (kernel32 is one) makes the sweep vacuous",
            MODULES.len()
        );
        assert!(
            total > 3000,
            "only {total} exports across the whole list would move under the wrong-array \
             mistake; that is too small a margin for the sweep to be resting on"
        );
    }

    // =======================================================================
    // Forwarders
    // =======================================================================

    /// The classification this file uses for a forwarder is the **host's**: an
    /// export whose `GetProcAddress` lands outside the module's own image.
    ///
    /// This first records that such exports exist in quantity — without them
    /// the two cases below would be vacuous — and that the loader never
    /// resolves *any* export into the export directory itself, which is what
    /// makes "a name at an address in the export directory" a provable lie
    /// rather than a stylistic objection.
    #[test]
    fn the_host_never_resolves_an_export_into_the_export_directory() {
        let mut forwarders = 0usize;

        for &module in MODULES {
            let fixture = Fixture::new(module);
            let host_base = fixture.host_base;
            let (export_rva, export_size) = fixture.export_directory;
            let directory = host_base + u64::from(export_rva)
                ..host_base + u64::from(export_rva) + u64::from(export_size);

            for name in &fixture.names {
                let host = host_export(host_base, name);
                if host == 0 {
                    continue;
                }
                assert!(
                    !directory.contains(&host),
                    "{module}: the host resolved `{name}` to {host:#x}, inside its own export \
                     directory. That is the address of a forwarder *string*, and if the loader \
                     itself returned it the premise of the next two cases would be wrong"
                );
                if !fixture.inside_image(host) {
                    forwarders += 1;
                }
            }
        }

        assert!(
            forwarders > 100,
            "only {forwarders} forwarded exports were found across {} modules; kernel32 alone \
             is supposed to have hundreds, so the forwarder cases would be checking nothing",
            MODULES.len()
        );
    }

    /// The one-way check, and the case this file was written for.
    ///
    /// A forwarded export's entry in `AddressOfFunctions` is an RVA *inside the
    /// export directory*, and what is there is the ASCII string
    /// `"NTDLL.RtlAllocateHeap"`. A symbolizer that records that RVA as the
    /// function's address is wrong in the way that looks right: the name is
    /// real, the address is real, and nothing in the module ever executes
    /// there. A Phase-2 import resolver reusing the same parse writes the
    /// address of a string into the IAT and the guest calls it.
    ///
    /// The rule is therefore one-way and needs no per-export bookkeeping:
    /// **nothing in the export directory is a function**, which the case above
    /// establishes from the host.
    #[test]
    fn no_address_inside_the_export_directory_is_named_as_a_function() {
        for &module in MODULES {
            let mut fixture = Fixture::new(module);
            fixture.analyse();
            let (export_rva, export_size) = fixture.export_directory;

            for offset in 0..u64::from(export_size) {
                let rva = u64::from(export_rva) + offset;
                // The directory itself is a data symbol since wave 6 task
                // 11 (`ExportDirectory`, from the data-directory array,
                // measured from its first byte): that names the table, not
                // a function in it.
                if let Some((name, at, source)) = fixture.resolved_at(rva)
                    && !(name == "ExportDirectory"
                        && source == SymbolSource::Image(NameSource::DataDirectory)
                        && at == offset)
                {
                    panic!(
                        "{module}: the symbolizer names RVA {rva:#x} `{name}`, and that address \
                         is inside the export directory — it is the forwarder string \
                         `{}`, not code. A trace that resolves it prints a function that does \
                         not exist, and an import resolver that binds it makes the guest call \
                         an ASCII string",
                        host_cstring(fixture.host_base + rva)
                    );
                }
            }
        }
    }

    /// The information a forwarder actually carries, checked against the host's
    /// own two-step resolution.
    ///
    /// Dropping the bogus address is only half the job: what the export table
    /// really says is "this name lives in *that* module", and that is precisely
    /// what Phase 2 needs in order to bind an import. So the symbolizer records
    /// the forwarder target, and here the target is resolved the way the loader
    /// resolves it — `GetModuleHandleW(target module)` then
    /// `GetProcAddress(target name)` — and required to land on the same address
    /// the loader gave for the forwarded name.
    ///
    /// Targets whose module this host cannot hand back a handle for are
    /// skipped, not asserted: an API-set name like
    /// `api-ms-win-core-processthreads-l1-1-1` is resolved by the loader
    /// through a redirection table that `GetModuleHandleW` does not consult, so
    /// there is no host answer to compare against for those.
    #[test]
    fn every_forwarder_target_is_where_the_host_resolves_it() {
        let mut compared = 0usize;
        let mut unresolvable = 0usize;

        for &module in MODULES {
            let mut fixture = Fixture::new(module);
            fixture.analyse();
            let host_base = fixture.host_base;
            let names = fixture.names.clone();

            for name in &names {
                let host = host_export(host_base, name);
                if host == 0 || fixture.inside_image(host) {
                    continue;
                }

                let Some(target) = fixture.symbolizer.forwarder(GUEST_BASE, name) else {
                    panic!(
                        "{module}: `{name}` is forwarded — the host resolves it to {host:#x}, \
                         outside the module — and the symbolizer recorded no target for it. \
                         The export table says which module the code is in, and losing that is \
                         losing the only thing an import resolver can act on"
                    );
                };
                let target = target.to_string();

                let Some((target_module, target_symbol)) = target.split_once('.') else {
                    panic!(
                        "{module}: `{name}` forwards to `{target}`, which is not of the form \
                         `MODULE.Symbol`; nothing can be resolved from it"
                    );
                };

                let handle = {
                    let dll = format!("{target_module}.dll");
                    // SAFETY: `wide` NUL-terminates and the handle needs no
                    // release.
                    unsafe { win32::GetModuleHandleW(wide(&dll).as_ptr()) as u64 }
                };
                if handle == 0 {
                    unresolvable += 1;
                    continue;
                }

                let resolved = if let Some(digits) = target_symbol.strip_prefix('#') {
                    let ordinal: u32 = digits.parse().unwrap_or_else(|_| {
                        panic!("{module}: `{name}` forwards to `{target}` with a bad ordinal")
                    });
                    host_export_by_ordinal(handle, ordinal)
                } else {
                    host_export(handle, target_symbol)
                };
                if resolved == 0 {
                    unresolvable += 1;
                    continue;
                }

                assert_eq!(
                    resolved, host,
                    "{module}: `{name}` is recorded as forwarding to `{target}`. The host \
                     resolves `{name}` to {host:#x}, and resolving `{target}` the way the \
                     loader does lands on {resolved:#x}. A guest whose import is bound from \
                     the wrong one of those calls a different function than Windows would"
                );
                compared += 1;
            }
        }

        assert!(
            compared > 50,
            "only {compared} forwarder targets could be checked against the host ({unresolvable} \
             had no handle to resolve through); that is too few for this case to mean anything"
        );
    }

    // =======================================================================
    // Ordinals
    // =======================================================================

    /// An export with no name at all is reachable only by ordinal, and the name
    /// the symbolizer invents for it must be the **ordinal** — `Base + index` —
    /// not the index.
    ///
    /// `Base` is read out of the export directory here only to *report* it;
    /// the expectation is the host's: the ordinal a `GetProcAddress` by ordinal
    /// answers with is the ordinal the symbolizer must print. Which exports
    /// have no name is also the host's answer — the set of addresses reachable
    /// by name is collected first, and an ordinal landing outside it is
    /// nameless.
    #[test]
    fn an_export_with_no_name_is_named_by_its_ordinal_not_its_index() {
        let mut nameless = 0usize;
        let mut nameless_with_a_non_trivial_base = 0usize;

        for &module in MODULES {
            let mut fixture = Fixture::new(module);
            fixture.analyse();
            let host_base = fixture.host_base;

            let named: HashSet<u64> = fixture
                .names
                .iter()
                .map(|name| host_export(host_base, name))
                .filter(|&address| address != 0)
                .collect();

            let base = fixture.ordinal_base;
            for index in 0..fixture.function_count {
                let ordinal = base + index;
                let host = host_export_by_ordinal(host_base, ordinal);
                if host == 0 || named.contains(&host) || !fixture.inside_image(host) {
                    continue;
                }
                let rva = host - host_base;

                let answer = fixture.named_at(rva);
                let Some((found, _)) = answer else {
                    panic!(
                        "{module}: ordinal {ordinal} has no name in the export table and the \
                         host places it at RVA {rva:#x}; the symbolizer names nothing there, \
                         so a call to it shows in a trace as a bare address"
                    );
                };
                assert_eq!(
                    found,
                    format!("#{ordinal}"),
                    "{module}: the host answers ordinal {ordinal} with RVA {rva:#x} and the \
                     symbolizer calls that `{found}`. The ordinal is `Base + index` with Base \
                     = {base} here; printing the index instead names an export nobody can look \
                     up, and printing the wrong Base names a different export entirely"
                );
                nameless += 1;
                if base != 1 {
                    nameless_with_a_non_trivial_base += 1;
                }
            }
        }

        assert!(
            nameless > 0,
            "no ordinal-only export was found in any reference module, so this case checked \
             nothing at all — say so rather than letting it pass green"
        );
        assert!(
            nameless_with_a_non_trivial_base > 0,
            "{nameless} ordinal-only exports were compared but every one of them came from a \
             module whose ordinal Base is 1, where `Base + index` and `1 + index` are the same \
             number. A symbolizer that hard-coded 1 instead of reading Base would pass this, so \
             the list needs a module like ntdll (Base 8) or advapi32 (Base 1000) that has one"
        );
    }

    /// What the ordinal base of each reference module actually is on this host,
    /// recorded rather than asserted.
    ///
    /// The case above discriminates `Base + index` from `index` whatever `Base`
    /// is, because `index` is zero-based and every real `Base` is at least 1.
    /// It cannot discriminate a hard-coded `1` from a read of `Base` unless
    /// some reference module has a `Base` other than 1, and whether one does is
    /// a property of this host's Windows build, not of the symbolizer. So this
    /// reports the numbers and says which half of the rule is covered, rather
    /// than pretending to a check it may not have.
    #[test]
    fn the_ordinal_bases_this_host_offers_are_reported() {
        let mut bases = BTreeMap::new();
        for &module in MODULES {
            let fixture = Fixture::new(module);
            bases.insert(module, fixture.ordinal_base);
        }

        let non_trivial: Vec<_> = bases.iter().filter(|&(_, &base)| base != 1).collect();
        if non_trivial.is_empty() {
            eprintln!(
                "every reference module on this host has ordinal Base = 1 ({bases:?}), so \
                 `an_export_with_no_name_is_named_by_its_ordinal_not_its_index` pins \
                 `Base + index` against `index` but cannot pin a read of Base against a \
                 hard-coded 1"
            );
        }

        for (module, base) in &bases {
            assert!(
                *base >= 1,
                "{module} reports ordinal Base {base}; the field is one-based and a zero would \
                 mean this oracle is reading the wrong offset in the export directory"
            );
        }
    }

    // =======================================================================
    // The reverse direction
    // =======================================================================

    /// An address one byte into an export is answered as the function the
    /// **host** says contains it — held to this host's own
    /// `RtlLookupFunctionEntry`, which is the reference for "what function is
    /// this pc in" that `GetProcAddress` never was.
    ///
    /// Until wave 6 task 11 the symbolizer answered only at an export's exact
    /// entry and fell back to module+offset one byte in, because exports are
    /// point symbols and extents came only from a PDB. The function map takes
    /// extents from `.pdata`, so now: where the host's lookup finds a
    /// `RUNTIME_FUNCTION` for the interior address, the symbolizer must answer
    /// with a name and an offset that lands on that entry's `BeginAddress` (or,
    /// for a chained fragment, on the primary the chain names — counted
    /// apart); where the host finds none (a leaf with no unwind entry), the
    /// symbolizer must not claim a function either — no name, or a start a
    /// table names at exactly that address (offset 0).
    #[test]
    fn an_address_inside_a_function_is_the_function_the_host_says_contains_it() {
        for &module in MODULES {
            let mut fixture = Fixture::new(module);
            let host_base = fixture.host_base;
            let names = fixture.names.clone();
            let entries: HashSet<u64> = names
                .iter()
                .map(|name| host_export(host_base, name))
                .filter(|&address| address != 0)
                .collect();
            let (mut held, mut fragments, mut leaves) = (0usize, 0usize, 0usize);

            for name in names.iter().take(400) {
                let host = host_export(host_base, name);
                if host == 0 || !fixture.inside_image(host) {
                    continue;
                }
                let rva = host - host_base;
                let interior = rva + 1;
                if entries.contains(&(host + 1)) {
                    continue;
                }
                let mut image_base = 0u64;
                // SAFETY: a lookup in this process's own function tables; the
                // pc is inside a module the loader mapped.
                let entry = unsafe {
                    win32::RtlLookupFunctionEntry(host + 1, &mut image_base, core::ptr::null_mut())
                };
                let found = fixture.resolved_at(interior);
                if entry.is_null() {
                    leaves += 1;
                    if let Some((symbol, offset, source)) = &found {
                        assert_eq!(
                            *offset, 0,
                            "{module}: no RUNTIME_FUNCTION covers RVA {interior:#x} on this host, and the symbolizer answers `{symbol}`+{offset:#x} from {source:?} — a function extent this host does not have"
                        );
                    }
                    continue;
                }
                // SAFETY: a non-null answer points at a RUNTIME_FUNCTION in the
                // module's `.pdata` or a registered table, three u32s.
                let [begin, _end, unwind] = unsafe { *entry };
                let Some((symbol, offset, source)) = found else {
                    panic!(
                        "{module}: this host's RtlLookupFunctionEntry puts RVA {interior:#x} (one byte into `{name}`) in the function at RVA {begin:#x}, and the symbolizer names nothing there"
                    );
                };
                let start = interior - offset;
                if start == u64::from(begin) {
                    held += 1;
                    continue;
                }
                // A chained fragment: the host answers the fragment, the
                // map the primary it joins.
                let flags = host_u32(host_base + u64::from(unwind & !1)) as u8 >> 3;
                assert!(
                    flags & 4 != 0 || unwind & 1 != 0,
                    "{module}: RVA {interior:#x} is in the RUNTIME_FUNCTION at {begin:#x} on this host, and the symbolizer answers `{symbol}`+{offset:#x} ({source:?}), a function starting at {start:#x}"
                );
                fragments += 1;
            }
            eprintln!(
                "{module}: {held} interiors on the host's own function start, {fragments} in a chained fragment answered as its primary, {leaves} with no RUNTIME_FUNCTION"
            );
            assert!(
                held > 10,
                "{module}: only {held} interior addresses were held to the host's function starts"
            );
        }
    }

    // =======================================================================
    // The module fallback
    // =======================================================================

    /// An address inside the module but not at any export resolves to the
    /// module with no name, and an address outside every module resolves to
    /// nothing.
    ///
    /// This is the frame the cases above sit in: "no name" has to be
    /// distinguishable from "no module", or a caller cannot tell an
    /// unsymbolised address in kernel32 from an address in the heap.
    #[test]
    fn an_address_outside_every_module_resolves_to_nothing() {
        let mut fixture = Fixture::new("kernel32.dll");
        fixture.analyse();
        let size = fixture.image_size();

        let inside = {
            let memory = &fixture.memory;
            fixture
                .symbolizer
                .resolve_address(memory, GUEST_BASE + size - 1)
                .map(|resolved| (resolved.symbol.module.clone(), resolved.symbol.name.clone()))
        };
        let (module, name) = inside.expect(
            "the last byte of the image is inside the module range, so it must resolve to the \
             module even with no symbol there",
        );
        assert_eq!(module, "kernel32.dll");
        assert!(
            name.is_none(),
            "the last byte of the image is not an export entry, so no name may be attached to it"
        );

        let outside = {
            let memory = &fixture.memory;
            fixture
                .symbolizer
                .resolve_address(memory, GUEST_BASE + size)
                .map(|resolved| resolved.symbol.module.clone())
        };
        assert_eq!(
            outside, None,
            "the byte one past SizeOfImage is outside every module this process has, and \
             answering with a module there would attribute foreign code to it"
        );
    }

    // =======================================================================
    // Coverage of the fixture itself
    // =======================================================================

    /// The copied image is a copy, not a reference: the symbolizer must be
    /// reading the guest's memory at [`GUEST_BASE`] and nothing else.
    ///
    /// If it were reading the host's image — through a stale absolute address,
    /// say — corrupting the copy would leave its answers unchanged. Blanking
    /// the export directory in the copy has to lose the symbols.
    #[test]
    fn the_symbolizer_reads_the_copy_and_not_the_host_image() {
        let mut fixture = Fixture::new("kernel32.dll");
        let host_base = fixture.host_base;
        let live = host_export(host_base, "HeapAlloc");
        assert_ne!(live, 0, "this host's kernel32 must export HeapAlloc");

        let (export_rva, export_size) = fixture.export_directory;
        let blanked = vec![0u8; export_size as usize];
        fixture
            .memory
            .write(GUEST_BASE + u64::from(export_rva), &blanked)
            .unwrap();

        let names: HashMap<u64, String> = fixture
            .names
            .iter()
            .take(64)
            .filter_map(|name| {
                let address = host_export(host_base, name);
                (address != 0 && fixture.inside_image(address))
                    .then(|| (address - host_base, name.clone()))
            })
            .collect();
        assert!(!names.is_empty(), "the sample must not be empty");

        // Since wave 6 task 11 the address may still be a function — its
        // `.pdata` entry and its Guard CF entry were not blanked — but no
        // export may name it: the name has to come from the copy. An export
        // that is an import thunk (`jmp [__imp_X]`, most of kernel32's
        // locals) is still named `X`, by the import directory the copy
        // still holds; that is a different table saying the same name.
        for (rva, name) in &names {
            if let Some((found, _, source)) = fixture.resolved_at(*rva)
                && (source == SymbolSource::Image(NameSource::ExportTable)
                    || (found == *name
                        && source != SymbolSource::Image(NameSource::ImportDirectory)))
            {
                panic!(
                    "the export directory was zeroed in the copied image and the symbolizer still names RVA {rva:#x} `{found}` from {source:?} (the host calls it `{name}`), so it is not reading the memory it was handed"
                );
            }
        }
    }

    /// The map the symbolizer built from the relocated copy equals the map
    /// of the file loaded at [`GUEST_BASE`] — every start, every name and
    /// alias, every source — so the names that come from virtual addresses
    /// (TLS callbacks, vtable slots) and from code (import thunks) are
    /// compared here, not only the exports (fix round 2, re-review m2).
    #[test]
    fn the_symbolizers_map_of_the_copy_is_the_files_map_at_the_same_base() {
        let (mut tls, mut vtable, mut thunk) = (0usize, 0usize, 0usize);
        for &module in MODULES {
            let mut fixture = Fixture::new(module);
            fixture.analyse();
            let ours = fixture
                .symbolizer
                .function_map(GUEST_BASE)
                .unwrap_or_else(|| {
                    panic!(
                        "{module}: no function map: {:?}",
                        fixture.symbolizer.map_error(GUEST_BASE)
                    )
                });
            let path = format!("C:\\Windows\\System32\\{module}");
            let file = std::fs::read(&path).unwrap();
            let image = rdex::PeImage::load_at(&file, GUEST_BASE).unwrap();
            let theirs = rdex::FunctionMap::of_with_type_recovery(&image);
            let key = |map: &rdex::FunctionMap| -> Vec<(u32, Vec<String>, String)> {
                map.functions()
                    .iter()
                    .map(|f| (f.start, f.names_at(GUEST_BASE), format!("{:?}", f.source)))
                    .collect()
            };
            let (a, b) = (key(ours), key(&theirs));
            let first = a.iter().zip(&b).find(|(x, y)| x != y);
            assert!(
                a.len() == b.len() && first.is_none(),
                "{module}: the symbolizer's map of the copy has {} functions, the file's at the same base {}; first difference {first:?}",
                a.len(),
                b.len()
            );
            for function in ours.functions() {
                let names =
                    std::iter::once(&function.name).chain(function.aliases.iter().map(|(n, _)| n));
                for name in names {
                    match name {
                        rdex::function_map::Name::TlsCallback { .. } => tls += 1,
                        rdex::function_map::Name::VtableSlot { .. } => vtable += 1,
                        rdex::function_map::Name::ImportThunk { .. } => thunk += 1,
                        _ => {}
                    }
                }
            }
        }
        eprintln!(
            "the symbolizer's maps of the relocated copies equal the files': {tls} TLS callback names, {vtable} vtable-slot names, {thunk} import-thunk names among them"
        );
        assert!(
            tls > 0 && thunk > 0,
            "{tls} TLS callback and {thunk} import-thunk names: the VA- and code-derived names were not compared"
        );
    }

    // =======================================================================
    // Block A: the readers VectRE carried copies of (hardening wave 5, task
    // 7) — exports out of guest memory, the mapped headers and directory
    // slots, and the debug directory, each against the host's own reader of
    // the same mapped module.
    // =======================================================================

    /// `PeImage::load` of the module's file on disk — the file side of the
    /// comparisons below. The four reference modules are System32 DLLs, so
    /// their files sit beside the images the loader mapped.
    fn file_image(name: &str) -> rdex::PeImage {
        let path = format!("C:\\Windows\\System32\\{name}");
        let file = std::fs::read(&path)
            .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
        rdex::PeImage::load(&file).unwrap_or_else(|error| {
            panic!("`{path}` is a shipped system DLL and this loader refused it: {error:#}")
        })
    }

    /// `dbghelp.dll`'s two image helpers, resolved by name: the SDK declares
    /// them but this test links nothing, and a missing export is a named
    /// failure rather than a link error.
    #[allow(non_snake_case)]
    mod dbghelp {
        /// `PIMAGE_NT_HEADERS ImageNtHeader(PVOID Base)`.
        pub type ImageNtHeader = unsafe extern "system" fn(*const core::ffi::c_void) -> *const u8;
        /// `PVOID ImageDirectoryEntryToDataEx(PVOID Base, BOOLEAN MappedAsImage, USHORT DirectoryEntry, PULONG Size, PIMAGE_SECTION_HEADER *FoundHeader)`.
        pub type ImageDirectoryEntryToDataEx = unsafe extern "system" fn(
            *const core::ffi::c_void,
            u8,
            u16,
            *mut u32,
            *mut *const u8,
        ) -> *const u8;
        /// `BOOL SymInitializeW(HANDLE hProcess, PCWSTR UserSearchPath, BOOL fInvadeProcess)`.
        pub type SymInitializeW =
            unsafe extern "system" fn(*const core::ffi::c_void, *const u16, i32) -> i32;
        /// `BOOL SymCleanup(HANDLE hProcess)`.
        pub type SymCleanup = unsafe extern "system" fn(*const core::ffi::c_void) -> i32;
        /// `DWORD SymSetOptions(DWORD SymOptions)`.
        pub type SymSetOptions = unsafe extern "system" fn(u32) -> u32;
        /// `DWORD64 SymLoadModuleExW(HANDLE hProcess, HANDLE hFile, PCWSTR ImageName, PCWSTR ModuleName, DWORD64 BaseOfDll, DWORD DllSize, PMODLOAD_DATA Data, DWORD Flags)`.
        pub type SymLoadModuleExW = unsafe extern "system" fn(
            *const core::ffi::c_void,
            *const core::ffi::c_void,
            *const u16,
            *const u16,
            u64,
            u32,
            *const core::ffi::c_void,
            u32,
        ) -> u64;
        /// `BOOL SymGetModuleInfoW64(HANDLE hProcess, DWORD64 qwAddr, PIMAGEHLP_MODULEW64 ModuleInfo)`.
        pub type SymGetModuleInfoW64 =
            unsafe extern "system" fn(*const core::ffi::c_void, u64, *mut ImagehlpModuleW64) -> i32;

        /// `IMAGEHLP_MODULEW64`, the current (3264-byte) version. dbghelp
        /// checks `SizeOfStruct` against the versions it knows and refuses
        /// any other, so a wrong layout here is a named failure, not a
        /// misread field.
        #[repr(C)]
        pub struct ImagehlpModuleW64 {
            pub size_of_struct: u32,
            pub base_of_image: u64,
            pub image_size: u32,
            pub time_date_stamp: u32,
            pub check_sum: u32,
            pub num_syms: u32,
            pub sym_type: u32,
            pub module_name: [u16; 32],
            pub image_name: [u16; 256],
            pub loaded_image_name: [u16; 256],
            pub loaded_pdb_name: [u16; 256],
            pub cv_sig: u32,
            pub cv_data: [u16; 260 * 3],
            pub pdb_sig: u32,
            pub pdb_sig70: [u8; 16],
            pub pdb_age: u32,
            pub pdb_unmatched: i32,
            pub dbg_unmatched: i32,
            pub line_numbers: i32,
            pub global_symbols: i32,
            pub type_info: i32,
            pub source_indexed: i32,
            pub publics: i32,
            pub machine_type: u32,
            pub reserved: u32,
        }

        /// `SYMOPT_EXACT_SYMBOLS | SYMOPT_IGNORE_NT_SYMPATH | SYMOPT_NO_PROMPTS`:
        /// read the image's own debug directory and consult no symbol server.
        pub const SYM_OPTIONS: u32 = 0x400 | 0x1000 | 0x80000;
    }

    /// dbghelp's own reading of a module's CodeView record: the
    /// `(PdbSig70, PdbAge, CVData)` `SymGetModuleInfoW64` reports after
    /// `SymLoadModuleExW` on the file, with every symbol path switched off so
    /// the answer comes from the image and nowhere else.
    fn host_pdb_key(path: &str, base: u64, size: u32) -> ([u8; 16], u32, String) {
        let sym_initialize = unsafe {
            std::mem::transmute::<u64, dbghelp::SymInitializeW>(dbghelp_export("SymInitializeW"))
        };
        let sym_cleanup = unsafe {
            std::mem::transmute::<u64, dbghelp::SymCleanup>(dbghelp_export("SymCleanup"))
        };
        let sym_set_options = unsafe {
            std::mem::transmute::<u64, dbghelp::SymSetOptions>(dbghelp_export("SymSetOptions"))
        };
        let sym_load = unsafe {
            std::mem::transmute::<u64, dbghelp::SymLoadModuleExW>(dbghelp_export(
                "SymLoadModuleExW",
            ))
        };
        let sym_module_info = unsafe {
            std::mem::transmute::<u64, dbghelp::SymGetModuleInfoW64>(dbghelp_export(
                "SymGetModuleInfoW64",
            ))
        };
        // A handle value dbghelp uses only as a key: it never dereferences
        // it when `fInvadeProcess` is FALSE and no symbols are loaded
        // from a live process.
        let handle = 0x5A5A_0001usize as *const core::ffi::c_void;
        // SAFETY: the exports have the documented signatures; `handle` is a
        // key dbghelp does not dereference; the strings are NUL-terminated;
        // `info` is a live local of the size it declares.
        unsafe {
            sym_set_options(dbghelp::SYM_OPTIONS);
            assert_ne!(
                sym_initialize(handle, wide(".").as_ptr(), 0),
                0,
                "SymInitializeW refused a fresh handle"
            );
            let loaded = sym_load(
                handle,
                core::ptr::null(),
                wide(path).as_ptr(),
                core::ptr::null(),
                base,
                size,
                core::ptr::null(),
                0,
            );
            assert_eq!(
                loaded, base,
                "SymLoadModuleExW did not load `{path}` at {base:#x}"
            );
            let mut info: dbghelp::ImagehlpModuleW64 = std::mem::zeroed();
            info.size_of_struct =
                u32::try_from(std::mem::size_of::<dbghelp::ImagehlpModuleW64>()).unwrap();
            assert_eq!(
                info.size_of_struct, 3264,
                "IMAGEHLP_MODULEW64 is 3264 bytes in the dbghelp this was written against"
            );
            let ok = sym_module_info(handle, base, &mut info);
            assert_ne!(ok, 0, "SymGetModuleInfoW64 refused `{path}` at {base:#x}");
            let cv_data = info.cv_data;
            let end = cv_data
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(cv_data.len());
            let key = (
                info.pdb_sig70,
                info.pdb_age,
                String::from_utf16_lossy(&cv_data[..end]),
            );
            sym_cleanup(handle);
            key
        }
    }

    fn dbghelp_export(name: &str) -> u64 {
        let module = host_module("dbghelp.dll");
        let address = host_export(module, name);
        assert_ne!(
            address, 0,
            "this host's dbghelp.dll does not export {name}, which every dbghelp since Windows 2000 does"
        );
        address
    }

    fn image_nt_header() -> dbghelp::ImageNtHeader {
        // SAFETY: the export has the documented signature the type spells.
        unsafe {
            std::mem::transmute::<u64, dbghelp::ImageNtHeader>(dbghelp_export("ImageNtHeader"))
        }
    }

    fn image_directory_entry_to_data_ex() -> dbghelp::ImageDirectoryEntryToDataEx {
        // SAFETY: as above.
        unsafe {
            std::mem::transmute::<u64, dbghelp::ImageDirectoryEntryToDataEx>(dbghelp_export(
                "ImageDirectoryEntryToDataEx",
            ))
        }
    }

    /// `ImageDirectoryEntryToDataEx(base, TRUE, index, &size, NULL)` as
    /// `(rva, size)`, or `None` when the host returns `NULL`.
    fn host_directory(
        to_data: dbghelp::ImageDirectoryEntryToDataEx,
        host_base: u64,
        index: u16,
    ) -> Option<(u32, u32)> {
        let mut size = 0u32;
        // SAFETY: `host_base` is a module the loader mapped for the life of
        // this process; `size` is a live local; a null FoundHeader is the
        // documented "not wanted".
        let data = unsafe {
            to_data(
                host_base as *const core::ffi::c_void,
                1,
                index,
                &mut size,
                core::ptr::null_mut(),
            )
        };
        if data.is_null() {
            return None;
        }
        let rva = u32::try_from((data as u64).wrapping_sub(host_base))
            .expect("a directory the host hands back is inside its module");
        Some((rva, size))
    }

    /// Item 1: `read_pe_exports_from_memory` on the copied image, entry for
    /// entry the file reader's answer on the same DLL's file, and — the
    /// symbolizer oracle's own discipline — every named local export at the
    /// RVA the host's `GetProcAddress` places it.
    #[test]
    fn exports_from_memory_equal_the_file_reader_and_the_hosts_get_proc_address() {
        use rdex::{PeExportTarget, read_pe_exports, read_pe_exports_from_memory};
        let mut entries_compared = 0usize;
        let mut against_host = 0usize;
        let mut forwarders = 0usize;

        for &module in MODULES {
            let fixture = Fixture::new(module);
            let host_base = fixture.host_base;
            let from_memory = read_pe_exports_from_memory(&fixture.memory, GUEST_BASE)
                .unwrap_or_else(|error| {
                    panic!(
                        "{module}: the memory reader refused a shipped DLL's export directory: {error:#}"
                    )
                });
            let from_file = read_pe_exports(&file_image(module)).unwrap_or_else(|error| {
                panic!(
                    "{module}: the file reader refused a shipped DLL's export directory: {error:#}"
                )
            });
            assert_eq!(
                from_memory.len(),
                from_file.len(),
                "{module}: the memory reader found {} exports and the file reader {}",
                from_memory.len(),
                from_file.len()
            );
            for (index, (memory, file)) in from_memory.iter().zip(&from_file).enumerate() {
                assert_eq!(
                    memory, file,
                    "{module} export {index}: the memory reader says {memory:?}, the file reader {file:?}"
                );
            }
            entries_compared += from_memory.len();

            for export in &from_memory {
                let Some(name) = export.name.as_deref() else {
                    continue;
                };
                let host = host_export(host_base, name);
                match export.target {
                    PeExportTarget::Address { rva } => {
                        if host == 0 {
                            // The loader refused a name its own table carries
                            // (an API set that resolves nowhere on this SKU).
                            continue;
                        }
                        assert_eq!(
                            host.wrapping_sub(host_base),
                            u64::from(rva),
                            "{module}: `{name}` is at RVA {rva:#x} to the memory reader and the host puts it at RVA {:#x}",
                            host.wrapping_sub(host_base)
                        );
                        against_host += 1;
                    }
                    PeExportTarget::ForwardByName { .. }
                    | PeExportTarget::ForwardByOrdinal { .. } => {
                        assert!(
                            host == 0 || !fixture.inside_image(host),
                            "{module}: `{name}` is a forwarder to the memory reader and the host resolves it inside the module, at RVA {:#x}",
                            host.wrapping_sub(host_base)
                        );
                        forwarders += 1;
                    }
                }
            }
        }

        assert!(
            against_host > 1000 && forwarders > 50,
            "only {against_host} named exports and {forwarders} forwarders were compared with the host across {entries_compared} entries; the reference modules are supposed to supply thousands"
        );
        eprintln!(
            "pe_exports_from_memory oracle: {entries_compared} entries equal the file reader's across {} modules; {against_host} named locals at the host's GetProcAddress RVA, {forwarders} forwarders the host resolves outside the module",
            MODULES.len()
        );
    }

    /// Item 2: `mapped_headers` and `mapped_data_directory` on the copied
    /// image equal the file-side `PeImage` accessors on the same DLL and the
    /// host's `ImageNtHeader` / `ImageDirectoryEntryToDataEx` on the really
    /// mapped module, for every index 0..16 and one past.
    #[test]
    fn mapped_headers_and_directories_equal_the_file_side_and_the_hosts_image_helpers() {
        use rdex::{mapped_data_directory, mapped_headers};
        let nt_header = image_nt_header();
        let to_data = image_directory_entry_to_data_ex();
        let mut slots_compared = 0usize;
        let mut slots_present = 0usize;

        for &module in MODULES {
            let fixture = Fixture::new(module);
            let host_base = fixture.host_base;
            let image = file_image(module);
            let headers = mapped_headers(&fixture.memory, GUEST_BASE).unwrap_or_else(|error| {
                panic!("{module}: mapped_headers refused a shipped DLL's headers: {error:#}")
            });

            // The host's view of the same headers.
            // SAFETY: `host_base` is a module the loader mapped.
            let nt = unsafe { nt_header(host_base as *const core::ffi::c_void) } as u64;
            assert_ne!(
                nt, 0,
                "{module}: ImageNtHeader found no PE header at {host_base:#x}"
            );
            let optional = nt + 0x18;
            assert_eq!(
                headers.optional_header_rva,
                u32::try_from(optional - host_base).unwrap(),
                "{module}: optional header RVA"
            );
            assert_eq!(
                headers.section_count,
                host_u16(nt + 6),
                "{module}: NumberOfSections"
            );
            assert_eq!(
                headers.characteristics,
                host_u16(nt + 22),
                "{module}: Characteristics"
            );
            assert_eq!(host_u16(optional), 0x20b, "{module}: PE32+ magic");
            assert!(headers.is_64_bit, "{module}: is_64_bit");
            assert_eq!(
                headers.entry_rva,
                host_u32(optional + 16),
                "{module}: AddressOfEntryPoint"
            );
            assert_eq!(
                headers.size_of_image,
                host_u32(optional + 56),
                "{module}: SizeOfImage"
            );
            assert_eq!(
                headers.number_of_directories,
                host_u32(optional + 108),
                "{module}: NumberOfRvaAndSizes"
            );

            // The file side of the same numbers.
            assert_eq!(headers.is_64_bit, image.is_64_bit());
            assert_eq!(
                image.entry_point().map(|va| va - image.base()),
                (headers.entry_rva != 0).then_some(u64::from(headers.entry_rva)),
                "{module}: the entry point"
            );
            assert_eq!(u64::from(headers.size_of_image), image.size_of_image());
            assert_eq!(usize::from(headers.section_count), image.sections().len());

            for index in 0..=16u16 {
                let mapped = mapped_data_directory(&fixture.memory, GUEST_BASE, usize::from(index))
                    .unwrap_or_else(|error| {
                        panic!("{module}: mapped_data_directory({index}) refused: {error:#}")
                    });
                let host = host_directory(to_data, host_base, index);
                let file = image.data_directory(usize::from(index));
                let file_rva = image.data_directory_rva(usize::from(index));
                slots_compared += 1;
                match mapped {
                    None => {
                        assert_eq!(
                            host, None,
                            "{module} directory {index}: we say none, the host says {host:?}"
                        );
                        assert_eq!(
                            file_rva, None,
                            "{module} directory {index}: we say none, the file has an RVA"
                        );
                    }
                    Some((rva, size)) => {
                        slots_present += 1;
                        assert_eq!(
                            file_rva,
                            (rva != 0).then_some(rva),
                            "{module} directory {index}: the file side's RVA"
                        );
                        assert_eq!(
                            file,
                            (rva != 0 && size != 0).then_some((rva, size)),
                            "{module} directory {index}: the file side's (rva, size)"
                        );
                        if rva != 0 {
                            assert_eq!(
                                host,
                                Some((rva, size)),
                                "{module} directory {index}: we read ({rva:#x}, {size:#x}), ImageDirectoryEntryToDataEx says {host:?}"
                            );
                        }
                    }
                }
            }
        }

        assert!(
            slots_present >= 4 * 6,
            "only {slots_present} directory slots were present across {slots_compared} compared; four system DLLs carry at least six each"
        );
        eprintln!(
            "mapped_headers oracle: the headers of {} modules equal ImageNtHeader's and the file's; {slots_present} of {slots_compared} directory slots present and equal to ImageDirectoryEntryToDataEx and to PeImage::data_directory",
            MODULES.len()
        );
    }

    /// Item 6: the debug directory out of the copied image equals the host's
    /// `ImageDirectoryEntryToDataEx(IMAGE_DIRECTORY_ENTRY_DEBUG)` entry for
    /// entry, equals the file reader's (payloads included), and its CodeView
    /// payload is what `PeSymbolizer::get_pdb_info` reports — one reader now,
    /// so the two cannot differ, and this is the check that they do not.
    #[test]
    fn the_debug_directory_equals_the_hosts_entry_for_entry_and_its_codeview_is_the_symbolizers() {
        use rdex::{DebugPayload, read_pe_debug_directory, read_pe_debug_directory_from_memory};
        let to_data = image_directory_entry_to_data_ex();
        let mut entries_compared = 0usize;
        let mut codeview = 0usize;
        let mut pogo_ranges = 0usize;
        let mut kinds = BTreeMap::new();

        for &module in MODULES {
            let mut fixture = Fixture::new(module);
            let host_base = fixture.host_base;
            let from_memory = read_pe_debug_directory_from_memory(&fixture.memory, GUEST_BASE)
                .unwrap_or_else(|error| {
                    panic!(
                        "{module}: the memory reader refused a shipped DLL's debug directory: {error:#}"
                    )
                });
            let image = file_image(module);
            let from_file = read_pe_debug_directory(&image).unwrap_or_else(|error| {
                panic!(
                    "{module}: the file reader refused a shipped DLL's debug directory: {error:#}"
                )
            });
            assert_eq!(
                from_memory, from_file,
                "{module}: the memory and file readers disagree about the debug directory"
            );

            let (host_rva, host_size) = host_directory(to_data, host_base, 6)
                .unwrap_or_else(|| panic!("{module}: the host finds no debug directory"));
            assert_eq!(
                host_size % 28,
                0,
                "{module}: the host's debug directory is whole entries"
            );
            let host_count = usize::try_from(host_size / 28).unwrap();
            assert_eq!(
                from_memory.len(),
                host_count,
                "{module}: we read {} debug entries, the host holds {host_count}",
                from_memory.len()
            );
            for (index, entry) in from_memory.iter().enumerate() {
                let at = host_base + u64::from(host_rva) + 28 * index as u64;
                assert_eq!(
                    entry.time_date_stamp,
                    host_u32(at + 4),
                    "{module} debug entry {index}: TimeDateStamp"
                );
                assert_eq!(
                    entry.kind,
                    host_u32(at + 12),
                    "{module} debug entry {index}: Type"
                );
                assert_eq!(
                    entry.size,
                    host_u32(at + 16),
                    "{module} debug entry {index}: SizeOfData"
                );
                assert_eq!(
                    entry.rva,
                    host_u32(at + 20),
                    "{module} debug entry {index}: AddressOfRawData"
                );
                assert_eq!(
                    entry.file_offset,
                    host_u32(at + 24),
                    "{module} debug entry {index}: PointerToRawData"
                );
                let decoded = match &entry.payload {
                    DebugPayload::CodeView(_) => "CodeView",
                    DebugPayload::Pogo(ranges) => {
                        assert!(
                            !ranges.is_empty(),
                            "{module} debug entry {index}: a POGO table with no ranges"
                        );
                        // No host reader decodes POGO, but every range the
                        // linker recorded is a piece of some section: a
                        // decode that read the fields at the wrong offset
                        // would name ranges no section holds.
                        for (rva, size, name) in ranges {
                            let end = u64::from(*rva) + u64::from(*size);
                            assert!(
                                image.sections().iter().any(|section| {
                                    *rva >= section.rva
                                        && end
                                            <= u64::from(section.rva)
                                                + u64::from(section.mapped_size)
                                }),
                                "{module} debug entry {index}: POGO range `{name}` ({rva:#x}, {size:#x}) lies in no section of the image"
                            );
                            pogo_ranges += 1;
                        }
                        "Pogo"
                    }
                    DebugPayload::Repro(hash) => {
                        assert_eq!(
                            hash.len(),
                            32,
                            "{module} debug entry {index}: a REPRO hash is 32 bytes"
                        );
                        "Repro"
                    }
                    DebugPayload::VcFeature(_) => "VcFeature",
                    DebugPayload::ExDllCharacteristics(_) => "ExDllCharacteristics",
                    // An entry with no mapped payload (`ILTCG`, `MPX` on
                    // other Windows builds) is `Other(empty)` by contract
                    // and is not a decoder gap; only a payload that was
                    // read and stayed raw is.
                    DebugPayload::Other(_) if entry.size == 0 => "Empty",
                    DebugPayload::Other(_) => "Other",
                    // A payload only in the file (task R30.2): not read by
                    // either door, and named as such.
                    DebugPayload::FileOnly { .. } => "FileOnly",
                    // `DebugPayload` is `#[non_exhaustive]`; `NotRead`
                    // (task R30.2) is a payload this reader could not read,
                    // and a shipped DLL's copy must never produce it.
                    other => panic!(
                        "{module} debug entry {index}: a payload variant this oracle does not know, {other:?}"
                    ),
                };
                *kinds.entry((entry.kind, decoded)).or_insert(0usize) += 1;
                entries_compared += 1;
            }

            fixture.analyse();
            let symbolizer_pdb = fixture
                .symbolizer
                .get_pdb_info(GUEST_BASE)
                .unwrap_or_else(|| panic!("{module}: the symbolizer found no RSDS record"));
            let ours = from_memory
                .iter()
                .find_map(|entry| match &entry.payload {
                    DebugPayload::CodeView(info) => Some(info),
                    _ => None,
                })
                .unwrap_or_else(|| {
                    panic!("{module}: the debug directory reader found no RSDS record")
                });
            assert_eq!(
                ours, symbolizer_pdb,
                "{module}: the CodeView record and the symbolizer's PdbInfo differ"
            );
            assert_eq!(
                fixture.symbolizer.debug_directory_refusal(GUEST_BASE),
                None,
                "{module}: the symbolizer names a debug-directory refusal beside its PdbInfo"
            );
            assert!(
                ours.filename.ends_with(".pdb"),
                "{module}: the RSDS path `{}` does not name a PDB",
                ours.filename
            );
            // The host's own reading of the same record: dbghelp's
            // `SymGetModuleInfoW64` on the file, no symbol server consulted.
            let (host_guid, host_age, host_path) = host_pdb_key(
                &format!("C:\\Windows\\System32\\{module}"),
                host_base,
                u32::try_from(fixture.image_size()).unwrap(),
            );
            assert_eq!(
                ours.guid, host_guid,
                "{module}: the RSDS GUID we read and dbghelp's PdbSig70 differ"
            );
            assert_eq!(
                ours.age, host_age,
                "{module}: the RSDS age we read ({}) and dbghelp's PdbAge ({host_age}) differ — the age is the u32 at offset 20 of the record, after the 16-byte GUID",
                ours.age
            );
            assert_eq!(
                ours.filename, host_path,
                "{module}: the RSDS path we read and dbghelp's CVData differ"
            );
            codeview += 1;
        }

        assert_eq!(
            codeview,
            MODULES.len(),
            "every reference module carries an RSDS record"
        );
        assert!(
            entries_compared >= 2 * MODULES.len(),
            "only {entries_compared} debug entries were compared; a system DLL carries several"
        );
        assert!(
            kinds.keys().all(|&(_, decoded)| decoded != "Other"),
            "a shipped DLL's debug entry was read and stayed raw: {kinds:?} — its type or shape is one the decoder does not know, and the table in pe_debug.rs is out of date"
        );
        assert!(
            pogo_ranges >= 4 * 8,
            "only {pogo_ranges} POGO ranges were checked against the section table; every one of these DLLs is PGO-built with dozens"
        );
        eprintln!(
            "pe_debug oracle: {entries_compared} debug entries across {} modules equal ImageDirectoryEntryToDataEx's, by (type, decoded as) {kinds:?}; {codeview} RSDS records equal the symbolizer's PdbInfo and dbghelp's SymGetModuleInfoW64 (PdbSig70, PdbAge, CVData); {pogo_ranges} POGO ranges each inside a section",
            MODULES.len()
        );
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
