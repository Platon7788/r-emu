//! The seed readers against the host — wave 6, task 2 (VectRE items 9 and
//! 10a; audit decisions D2, D4, D8, D9).
//!
//! # The two legs
//!
//! **Fixtures compiled by the host's own compilers** (D2), where every
//! table's contents are known because we wrote the source and the PDB
//! names every function: `tests/cxx_fixture/src/seeds.c` — two TLS
//! callbacks, three address-taken functions, one `setjmp`, one address-taken
//! import, one `__except` — built for x64 with `/guard:cf /guard:xfg
//! /guard:ehcont` and for x86 with `/guard:cf`; and `seh.c` — every `__try`
//! shape, with `/GS` — built for x64 at `/Od` and `/O2` and for x86. The
//! DLLs are then **really loaded** with `LoadLibraryW`, so the host runs
//! their TLS callbacks (their hit counters are read back through the loaded
//! module), dispatches their `__try` blocks (`seh_simple(NULL)` returns `-1`
//! only if the host walked the scope table this reader reads), and makes
//! the guarded indirect call and the `longjmp`.
//!
//! **Shipped DLLs**, the second leg: the four the other PE oracles compare,
//! plus `shlwapi.dll` and `dbghelp.dll` (the two of the sample that carry TLS
//! callbacks — compared with the loaded module's array through the relocation
//! delta), `appverifUI.dll`, and [`XFG_WITNESS`], the SDK's `dxil.dll`, which
//! carries real XFG hashes (536 of its 544 CFG entries, 2026-11-06). Every
//! CFG, EH-continuation and long-jump entry is held to a code section; every
//! address-taken IAT
//! entry to a data section; every `__C_specific_handler` scope table (the
//! handler resolved through the import thunk to `ntdll`) to its function;
//! and the seed count per kind to a dated floor.
//!
//! # What was measured, and where the host overruled the brief
//!
//! - **The GS data is a suffix.** The brief had `scope_table_of` skip an
//!   8-byte GS prefix before the scope table. `seh_with_gs_buffer`'s handler
//!   data (`__GSHandlerCheck_SEH`, `cl.exe` 14.51 x64 `/Od`) is
//!   `Count = 1`, the record, then `0x61` — the cookie offset with the
//!   `EHandler` bit — as `gshandlerseh.c` reads it *after* the records. The
//!   reader follows the host.
//! - **`/guard:xfg` produces no hashes on this host's compilers.** `cl.exe`
//!   14.44, 14.51 and 14.52 accept it, set `IMAGE_GUARD_XFG_ENABLED`
//!   (`winnt.h` 10.0.28000 calls the flag deprecated) and emit no
//!   `FID_XFG` entry, no hash, and a plain `__guard_dispatch_icall_fptr`
//!   call; the x86 linker refuses it (LNK1246). The XFG hash reader's real
//!   leg is [`XFG_WITNESS`]; the fixture pins the *absence*, so a compiler
//!   that starts emitting them again is a red this file names.
//! - **No image Windows delivers to `System32` carries XFG hashes.** Measured
//!   2026-11-06 over every x64 PE under `System32`: 14 set
//!   `IMAGE_GUARD_XFG_ENABLED` (`ttdrecordcpu.dll`, `wuapi.dll` and
//!   `SIHClient.exe` among them) and none has one `FID_XFG` entry, so the flag
//!   alone is no witness. The `WinSxS` store still holds older builds with
//!   hashes, but their versioned paths are superseded payload, not what runs.
//!   `appverifUI.dll` was this leg's image until the SDK
//!   update of 2026-11-04 replaced it with build 10.1.28000.2705, which has
//!   no XFG; `dxil.dll` is the SDK's too and can change the same way, so a
//!   witness that lost its hashes is a red that says so, not a skip.
//! - **One stride for every Guard table**, from `GuardFlags` bits 28..31: 5
//!   on every CFG image here (2,720 of 2,781 `System32` DLLs). Read at 4,
//!   the EH-continuation table is garbage.
//! - **`GuardCFCheckFunctionPointer` in a loaded module** points at
//!   `ntdll!LdrpValidateUserCallTarget` when the process is CFG-enforced and
//!   at the module's own `_guard_check_icall_nop` otherwise — this test
//!   binary is the latter, and the test accepts either and prints which.
//! - **The x86 SafeSEH table** of the fixtures is one entry,
//!   `__except_handler4`, linked in statically; `SysWOW64\kernel32.dll`'s is
//!   three. All in `.text`.
//! - **`HasAlignment`** (fix round 1, L8): `seh_aligned_gs`, a
//!   `__declspec(align(32))` local under `/GS` with a `__try`, carries
//!   `GS_HANDLER_DATA` `0x45, 0x40, 0x20` at `/Od` and `/O2` — cookie offset
//!   `0x40`, `EHandler`, `HasAlignment`, `AlignedBaseOffset 0x40`,
//!   `Alignment 0x20` — the 12-byte shape.
//! - **`appverifUI.dll` and [`XFG_WITNESS`] are optional** (fix round 1,
//!   L11): absent, each is a named skip in lenient mode and a failure under
//!   the strict variable; every other reference module is a failure by name,
//!   on purpose, as in the other PE oracles.
//!
//! # Host requirements
//!
//! Windows on x86-64, the compilers `cxx_fixture` finds, and the PDB
//! feature for the name comparisons. `RDEX_REQUIRE_PE_SEEDS_ORACLE=1` turns
//! every skip into a failure; `cargo xtask gate` sets it.

mod cxx_fixture;
mod host_files;

use std::sync::atomic::{AtomicUsize, Ordering};

/// The strict-mode variable this file answers to.
const REQUIRE_PE_SEEDS_ORACLE: &str = "RDEX_REQUIRE_PE_SEEDS_ORACLE";

/// The shipped images of the second leg, every one in
/// `structure_census.rs`'s `PE_SAMPLE`: the four the PE oracles share, the
/// two with TLS callbacks, and `appverifUI.dll`, a small CFG image that came
/// here for its XFG hashes and keeps its place for its tables.
const REFERENCE_MODULES: &[(&str, &str)] = &[
    ("C:\\Windows\\System32\\wintrust.dll", "wintrust.dll"),
    ("C:\\Windows\\System32\\netapi32.dll", "netapi32.dll"),
    ("C:\\Windows\\System32\\winhttp.dll", "winhttp.dll"),
    ("C:\\Windows\\System32\\esent.dll", "esent.dll"),
    ("C:\\Windows\\System32\\shlwapi.dll", "shlwapi.dll"),
    ("C:\\Windows\\System32\\dbghelp.dll", "dbghelp.dll"),
    ("C:\\Windows\\System32\\appverifUI.dll", "appverifUI.dll"),
];

/// The image of the XFG leg: real `FID_XFG` entries, each with its hash. Not
/// in [`REFERENCE_MODULES`], by choice: `structure_census.rs` could count it
/// through `PE_SAMPLE_OPTIONAL`, and does not, so that its presence counts stay
/// over the images Windows delivers rather than move with an SDK update. The
/// cost is that a data directory only this image declares goes unclassified.
const XFG_WITNESS: (&str, &str) = (
    "C:\\Program Files (x86)\\Windows Kits\\10\\Redist\\D3D\\x64\\dxil.dll",
    "dxil.dll",
);

/// Modules a host may lack, neither of them part of Windows: `appverifUI.dll`
/// and [`XFG_WITNESS`]. Absent, each is a named skip in lenient mode and a
/// failure under [`REQUIRE_PE_SEEDS_ORACLE`].
const OPTIONAL_MODULES: &[&str] = &["appverifUI.dll", XFG_WITNESS.1];

/// What an optional module that cannot be read costs: a failure naming it
/// under the strict variable, a skip naming it otherwise. An argument rather
/// than [`strict`] so both answers can be exercised on any host.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
fn optional_module_unread(strict: bool, module: &str, path: &str, error: &str) {
    let lost = if module == XFG_WITNESS.1 {
        "the XFG-hash leg of this oracle did not run"
    } else {
        "this image's tables were not compared"
    };
    assert!(
        !strict,
        "{REQUIRE_PE_SEEDS_ORACLE}=1 but `{path}` cannot be read ({error}): {lost}"
    );
    eprintln!("skipping {module}: cannot read `{path}` ({error}); {lost}");
}

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(cfg!(all(windows, target_arch = "x86_64")), strict())
}

/// Whether `RDEX_REQUIRE_PE_SEEDS_ORACLE=1` is set.
fn strict() -> bool {
    std::env::var(REQUIRE_PE_SEEDS_ORACLE).as_deref() == Ok("1")
}

/// The decision behind [`host_can_run_the_oracle`], both inputs as
/// arguments so the strict-mode panic can be exercised on a Windows host.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{REQUIRE_PE_SEEDS_ORACLE}=1 but this host is not Windows on x86-64: the seed-table comparisons against the host's loaded modules did not run, so this test verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so its loader cannot be the reference for the seed tables"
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
fn a_missing_xfg_witness_is_a_failure_by_name_under_the_strict_rule() {
    let (path, module) = XFG_WITNESS;
    let failure = std::panic::catch_unwind(|| optional_module_unread(true, module, path, "gone"))
        .expect_err("strict mode must not skip the XFG witness");
    let text = failure
        .downcast_ref::<String>()
        .expect("a formatted message");
    assert!(
        text.contains(path) && text.contains("XFG-hash leg"),
        "the failure names neither the image nor the leg: {text}"
    );
    optional_module_unread(false, module, path, "gone");
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_oracle_is_skipped_here() {
    assert!(!host_can_run_the_oracle());
}

/// The shim reads scope tables through the one reader — pinned at the
/// source, since a second reader would be invisible to every comparison
/// here.
#[test]
fn the_dispatcher_shim_uses_the_one_scope_table_reader() {
    let shim = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/winapi/exceptions.rs"
    ))
    .expect("the shim's source");
    assert!(
        shim.contains("use crate::pe_exception::read_scope_table;"),
        "winapi/exceptions.rs no longer imports pe_exception::read_scope_table"
    );
    assert!(
        !shim.contains("fn read_scope_table("),
        "winapi/exceptions.rs grew a scope-table reader of its own again; the one in pe_exception.rs is what this oracle measures"
    );
    assert!(
        !shim.contains("use crate::limits::MAX_SCOPE_RECORDS"),
        "the ceiling is enforced in pe_exception.rs; a second import in the shim is a second enforcement to keep in step"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use rdex::pe_exception::{
        HandlerKind, HandlerNames, ScopeTable, gs_handler_data_of, lookup_runtime_function,
        read_pe_exception_directory, read_unwind_info, scope_table_of,
    };
    use rdex::pe_load_config::{
        GuardTable, IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT, IMAGE_GUARD_CF_INSTRUMENTED,
        IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT, IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT,
        IMAGE_GUARD_FLAG_EXPORT_SUPPRESSED, IMAGE_GUARD_FLAG_FID_XFG, IMAGE_GUARD_XFG_ENABLED,
        read_guard_table, read_pe_load_config, read_se_handler_table,
    };
    use rdex::pe_seeds::{EntryKind, Seed, entry_points_with_diagnostics, scope_seeds};
    use rdex::{
        PeExportTarget, PeImage, RUNTIME_FUNCTION_INDIRECT, read_pe_exports, read_pe_imports,
    };

    use crate::cxx_fixture::{self, Built, Target};
    use crate::{REFERENCE_MODULES, REQUIRE_PE_SEEDS_ORACLE};

    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;
        unsafe extern "system" {
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *mut u8;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn GetLastError() -> u32;
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A module the host really loaded — `LoadLibraryW`, so `DllMain` ran and
    /// the TLS callbacks ran — freed on drop.
    struct Loaded {
        handle: win32::Handle,
    }

    impl Loaded {
        fn load(path: &Path) -> Loaded {
            // SAFETY: `wide` NUL-terminates; the handle is freed once, in
            // `Drop`.
            let handle = unsafe { win32::LoadLibraryW(wide(&path.display().to_string()).as_ptr()) };
            assert!(
                !handle.is_null(),
                "LoadLibraryW({}) failed: error {}",
                path.display(),
                // SAFETY: reading this thread's last error.
                unsafe { win32::GetLastError() }
            );
            Loaded { handle }
        }

        fn base(&self) -> u64 {
            self.handle as u64
        }

        fn export(&self, name: &str) -> u64 {
            let name = format!("{name}\0");
            // SAFETY: a NUL-terminated name and a live module handle.
            let address = unsafe { win32::GetProcAddress(self.handle, name.as_ptr()) };
            assert!(
                !address.is_null(),
                "the loaded module does not export {name}"
            );
            address as u64
        }

        /// `count` bytes at `address` inside the loaded module — refused
        /// (a panic naming the range) outside `[base, base + SizeOfImage)`,
        /// the headers' own `SizeOfImage` read first through the one read
        /// that trusts the header page alone.
        fn read(&self, address: u64, count: usize) -> Vec<u8> {
            let end = self.base() + self.size_of_image();
            assert!(
                address >= self.base()
                    && address.checked_add(count as u64).is_some_and(|e| e <= end),
                "read of {count} bytes at {address:#x} is outside the loaded module {:#x}..{end:#x}",
                self.base()
            );
            // SAFETY: the range was just checked to lie inside a module this
            // process has mapped (LoadLibraryW succeeded, the handle is held
            // until `Drop`), and a mapped image's pages are readable.
            unsafe { std::slice::from_raw_parts(address as *const u8, count).to_vec() }
        }

        /// `SizeOfImage` from the header page: the one read made before the
        /// bound exists. The header page of a mapped module is always
        /// readable, and `0x3C` and the optional header sit inside it.
        fn header_u32(&self, offset: u64) -> u32 {
            assert!(
                offset + 4 <= 0x1000,
                "a header field is inside the first page"
            );
            // SAFETY: the first page of a module LoadLibraryW mapped.
            let bytes =
                unsafe { std::slice::from_raw_parts((self.base() + offset) as *const u8, 4) };
            u32::from_le_bytes(bytes.try_into().unwrap())
        }

        fn u32_at(&self, address: u64) -> u32 {
            u32::from_le_bytes(self.read(address, 4).try_into().unwrap())
        }

        fn u64_at(&self, address: u64) -> u64 {
            u64::from_le_bytes(self.read(address, 8).try_into().unwrap())
        }

        /// The loaded module's `SizeOfImage`, from its own headers.
        fn size_of_image(&self) -> u64 {
            let e_lfanew = u64::from(self.header_u32(0x3C));
            u64::from(self.header_u32(e_lfanew + 0x18 + 0x38))
        }

        /// The loaded module's own CFG function table, read through its
        /// load config at the loaded base: `(GuardCFFunctionCount, every
        /// RVA at the declared stride)` — the host's answer to "what is the
        /// table", independent of the file reader (fix round 1, L7).
        fn guard_cf_function_table(&self) -> Option<(u64, Vec<u32>)> {
            let (rva, _) = self.data_directory(10);
            if rva == 0 {
                return None;
            }
            let structure = self.base() + u64::from(rva);
            let size = self.u32_at(structure);
            if size < 0x94 {
                return None;
            }
            let table_va = self.u64_at(structure + 0x80);
            let count = self.u64_at(structure + 0x88);
            let flags = self.u32_at(structure + 0x90);
            let stride = 4 + u64::from(flags >> 28);
            if table_va == 0 {
                return Some((count, Vec::new()));
            }
            let mut rvas = Vec::with_capacity(count as usize);
            for index in 0..count {
                rvas.push(self.u32_at(table_va + index * stride));
            }
            Some((count, rvas))
        }

        /// The `(rva, size)` of data directory `index`, from the loaded
        /// module's own headers (PE32+ only — this process is 64-bit).
        fn data_directory(&self, index: u64) -> (u32, u32) {
            let base = self.base();
            let e_lfanew = u64::from(self.u32_at(base + 0x3C));
            let directories = base + e_lfanew + 0x18 + 0x70;
            (
                self.u32_at(directories + index * 8),
                self.u32_at(directories + index * 8 + 4),
            )
        }

        /// The TLS callback array the *loaded* module holds — walked to its
        /// null the way `LdrpCallTlsInitializers` walks it, as VAs at the
        /// loaded base — or empty for a module without a TLS directory or
        /// with a null `AddressOfCallBacks`.
        fn tls_callbacks(&self) -> Vec<u64> {
            let (rva, _) = self.data_directory(9);
            if rva == 0 {
                return Vec::new();
            }
            let directory = self.base() + u64::from(rva);
            let mut cursor = self.u64_at(directory + 24);
            let mut callbacks = Vec::new();
            if cursor == 0 {
                return callbacks;
            }
            let end = self.base() + self.size_of_image();
            loop {
                assert!(
                    cursor + 8 <= end,
                    "the loaded module's TLS callback array runs past its image"
                );
                let entry = self.u64_at(cursor);
                if entry == 0 {
                    return callbacks;
                }
                callbacks.push(entry);
                assert!(callbacks.len() < 4096, "no null terminator");
                cursor += 8;
            }
        }
    }

    impl Drop for Loaded {
        fn drop(&mut self) {
            // SAFETY: the handle came from `LoadLibraryW` and is released once.
            unsafe {
                win32::FreeLibrary(self.handle);
            }
        }
    }

    /// The base of a module already in this process, or zero.
    fn module_base(name: &str) -> u64 {
        // SAFETY: `wide` NUL-terminates.
        unsafe { win32::GetModuleHandleW(wide(name).as_ptr()) as u64 }
    }

    /// `[base, base + SizeOfImage)` of a module already in this process,
    /// from its header page.
    fn module_range(name: &str) -> Option<std::ops::Range<u64>> {
        let base = module_base(name);
        if base == 0 {
            return None;
        }
        let read = |offset: u64| -> u32 {
            // SAFETY: the first page of a module GetModuleHandleW found.
            let bytes = unsafe { std::slice::from_raw_parts((base + offset) as *const u8, 4) };
            u32::from_le_bytes(bytes.try_into().unwrap())
        };
        let e_lfanew = u64::from(read(0x3C));
        let size = u64::from(read(e_lfanew + 0x18 + 0x38));
        Some(base..base + size)
    }

    // -----------------------------------------------------------------------
    // Names from the PDB
    // -----------------------------------------------------------------------

    /// Every function the PDB names: `rva -> names` for the public and
    /// procedure symbols, and `(rva, len, name)` for the procedures (so a
    /// "lies inside function X" question can be answered).
    #[derive(Default)]
    struct Names {
        at: BTreeMap<u32, Vec<String>>,
        procedures: Vec<(u32, u32, String)>,
        available: bool,
    }

    impl Names {
        #[cfg(feature = "pdb-symbols")]
        fn read(pdb_path: &Path) -> Names {
            use pdb::FallibleIterator as _;
            let file = std::fs::File::open(pdb_path)
                .unwrap_or_else(|error| panic!("opening {}: {error}", pdb_path.display()));
            let mut pdb = pdb::PDB::open(file)
                .unwrap_or_else(|error| panic!("parsing {}: {error}", pdb_path.display()));
            let address_map = pdb.address_map().expect("address map");
            let mut names = Names {
                available: true,
                ..Names::default()
            };
            let mut take = |symbols: &mut pdb::SymbolIter<'_>| {
                while let Some(symbol) = symbols.next().expect("symbol") {
                    match symbol.parse() {
                        Ok(pdb::SymbolData::Public(data)) => {
                            if let Some(rva) = data.offset.to_rva(&address_map) {
                                names
                                    .at
                                    .entry(rva.0)
                                    .or_default()
                                    .push(data.name.to_string().into_owned());
                            }
                        }
                        Ok(pdb::SymbolData::Procedure(data)) => {
                            if let Some(rva) = data.offset.to_rva(&address_map) {
                                let name = data.name.to_string().into_owned();
                                names.at.entry(rva.0).or_default().push(name.clone());
                                names.procedures.push((rva.0, data.len, name));
                            }
                        }
                        _ => {}
                    }
                }
            };
            let globals = pdb.global_symbols().expect("global symbols");
            take(&mut globals.iter());
            let dbi = pdb.debug_information().expect("DBI");
            let mut modules = dbi.modules().expect("modules");
            while let Some(module) = modules.next().expect("module") {
                if let Some(info) = pdb.module_info(&module).expect("module info") {
                    take(&mut info.symbols().expect("module symbols"));
                }
            }
            for names in names.at.values_mut() {
                names.sort();
                names.dedup();
            }
            names
        }

        #[cfg(not(feature = "pdb-symbols"))]
        fn read(_pdb_path: &Path) -> Names {
            eprintln!(
                "built without the pdb-symbols feature: the name comparisons of this oracle are not made"
            );
            Names::default()
        }

        /// Whether the PDB names the function at `rva` `name`.
        fn is(&self, rva: u32, name: &str) -> bool {
            self.at
                .get(&rva)
                .is_some_and(|names| names.iter().any(|n| n == name))
        }

        /// The names at `rva`, for a message.
        fn describe(&self, rva: u32) -> String {
            match self.at.get(&rva) {
                Some(names) => names.join("|"),
                None => "(unnamed)".to_string(),
            }
        }

        /// The RVA of the function called `name`, if the PDB has one.
        fn rva_of(&self, name: &str) -> Option<u32> {
            self.at
                .iter()
                .find(|(_, names)| names.iter().any(|n| n == name))
                .map(|(rva, _)| *rva)
        }

        /// The procedure containing `rva`, by name.
        fn function_containing(&self, rva: u32) -> Option<&str> {
            self.procedures
                .iter()
                .find(|(start, len, _)| *start <= rva && rva < start + len)
                .map(|(_, _, name)| name.as_str())
        }
    }

    /// Build, or skip by name under the strict variable.
    fn build_or_skip(source: &str, target: Target) -> Option<Built> {
        match cxx_fixture::build(source, target) {
            Ok(built) => {
                eprintln!(
                    "{source} for {target:?}: {} ({}), built by {}",
                    built.dll.display(),
                    if built.cached { "cached" } else { "compiled" },
                    built.compiler
                );
                Some(built)
            }
            Err(skip) => {
                skip.require(REQUIRE_PE_SEEDS_ORACLE);
                None
            }
        }
    }

    fn load_image(built: &Built) -> PeImage {
        PeImage::load(&built.bytes())
            .unwrap_or_else(|error| panic!("{} does not load: {error:#}", built.dll.display()))
    }

    fn rva_of(image: &PeImage, seed: &Seed) -> u32 {
        (seed.va - image.base()) as u32
    }

    fn seeds_of_kind(seeds: &[Seed], pick: impl Fn(&EntryKind) -> bool) -> Vec<&Seed> {
        seeds.iter().filter(|seed| pick(&seed.kind)).collect()
    }

    /// The exports a fixture names, by RVA.
    fn export_rvas(image: &PeImage) -> BTreeMap<String, u32> {
        read_pe_exports(image)
            .expect("exports")
            .into_iter()
            .filter_map(|export| match (export.name, export.target) {
                (Some(name), PeExportTarget::Address { rva }) => Some((name, rva)),
                _ => None,
            })
            .collect()
    }

    // -----------------------------------------------------------------------
    // Leg 1a: seeds.c — every table's contents known from the source
    // -----------------------------------------------------------------------

    /// What `seeds.c` puts in each table, checked at one width.
    fn check_seeds_fixture(built: &Built, is_64_bit: bool, xfg_asked: bool) {
        let image = load_image(built);
        assert_eq!(image.is_64_bit(), is_64_bit);
        let names = Names::read(built.pdb.as_ref().expect("a PDB"));
        let (seeds, diagnostics) =
            entry_points_with_diagnostics(&image).expect("every table reads");
        assert!(
            diagnostics.is_empty(),
            "a compiler-built image has no seed outside code: {diagnostics}"
        );
        let exports = export_rvas(&image);
        let width = if is_64_bit { "x64" } else { "x86" };

        // The entry point is DllMain's CRT wrapper.
        let entry = seeds_of_kind(&seeds, |kind| matches!(kind, EntryKind::DllMain));
        assert_eq!(entry.len(), 1, "{width}: one DllMain seed");
        if names.available {
            assert!(
                names.is(rva_of(&image, entry[0]), "_DllMainCRTStartup"),
                "{width}: the DllMain seed is {}",
                names.describe(rva_of(&image, entry[0]))
            );
        }

        // TLS: the two callbacks, in `.CRT$XLB`/`.CRT$XLC` order.
        let tls: Vec<u32> = seeds_of_kind(&seeds, |kind| matches!(kind, EntryKind::TlsCallback))
            .iter()
            .map(|seed| rva_of(&image, seed))
            .collect();
        assert_eq!(
            tls.len(),
            2,
            "{width}: seeds.c registers two TLS callbacks; read {tls:x?}"
        );
        assert_eq!(image.tls_callbacks().expect("reads").len(), 2);
        if names.available {
            assert!(
                names.is(tls[0], "seeds_tls_callback_a")
                    && names.is(tls[1], "seeds_tls_callback_b"),
                "{width}: the TLS callbacks are {} and {}",
                names.describe(tls[0]),
                names.describe(tls[1])
            );
        }

        // CFG: the address-taken functions, unsuppressed; the exports,
        // export-suppressed; both TLS callbacks; every entry a function the
        // PDB names.
        let cf = seeds_of_kind(&seeds, |kind| {
            matches!(kind, EntryKind::GuardCfFunction { .. })
        });
        let cf_rvas: BTreeSet<u32> = cf.iter().map(|seed| rva_of(&image, seed)).collect();
        let flags_of = |rva: u32| {
            cf.iter()
                .find(|seed| rva_of(&image, seed) == rva)
                .map(|seed| match seed.kind {
                    EntryKind::GuardCfFunction { flags, .. } => flags,
                    _ => unreachable!(),
                })
        };
        if names.available {
            for function in ["seeds_target_one", "seeds_target_two", "seeds_target_three"] {
                let rva = names
                    .rva_of(function)
                    .unwrap_or_else(|| panic!("{function} in the PDB"));
                assert!(
                    cf_rvas.contains(&rva),
                    "{width}: address-taken {function} at RVA {rva:#x} is not in the CFG table {cf_rvas:x?}"
                );
                assert_eq!(
                    flags_of(rva),
                    Some(0),
                    "{width}: an address-taken static function is unsuppressed"
                );
            }
            for rva in &cf_rvas {
                assert!(
                    names.at.contains_key(rva),
                    "{width}: CFG entry {rva:#x} is not a function the PDB names"
                );
            }
        }
        for export in [
            "seeds_tls_hits",
            "seeds_call_indirect",
            "seeds_take_import",
            "seeds_longjmp",
            "seeds_except",
        ] {
            let rva = exports[export];
            assert!(
                cf_rvas.contains(&rva),
                "{width}: export {export} is a CFG target"
            );
            assert_eq!(
                flags_of(rva),
                Some(IMAGE_GUARD_FLAG_EXPORT_SUPPRESSED),
                "{width}: the linker marks every export export-suppressed"
            );
        }
        for callback in &tls {
            assert!(
                cf_rvas.contains(callback),
                "{width}: a TLS callback is address-taken"
            );
        }
        assert!(
            !cf_rvas.contains(&exports["seeds_dispatch_table"]),
            "{width}: the exported *data* table is not a CFG target"
        );
        assert!(
            !seeds
                .iter()
                .any(|seed| rva_of(&image, seed) == exports["seeds_dispatch_table"]),
            "{width}: the exported data table is not a seed of any kind"
        );

        // XFG: asked for on x64, and what the compiler did with it.
        let config = read_pe_load_config(&image)
            .expect("reads")
            .expect("a load config");
        let flags = config.guard_flags.expect("GuardFlags covered");
        assert_ne!(flags & IMAGE_GUARD_CF_INSTRUMENTED, 0);
        assert_ne!(flags & IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT, 0);
        assert_eq!(
            config.guard_table_stride(),
            Some(5),
            "{width}: one extra byte per entry"
        );
        let with_hash: Vec<&&Seed> = cf
            .iter()
            .filter(|seed| {
                matches!(
                    seed.kind,
                    EntryKind::GuardCfFunction {
                        xfg_hash: Some(_),
                        ..
                    }
                )
            })
            .collect();
        let flagged = cf
            .iter()
            .filter(|seed| {
                matches!(seed.kind, EntryKind::GuardCfFunction { flags, .. } if flags & IMAGE_GUARD_FLAG_FID_XFG != 0)
            })
            .count();
        if xfg_asked {
            assert_ne!(
                flags & IMAGE_GUARD_XFG_ENABLED,
                0,
                "{width}: /guard:xfg sets IMAGE_GUARD_XFG_ENABLED"
            );
            assert_ne!(
                flags & IMAGE_GUARD_EH_CONTINUATION_TABLE_PRESENT,
                0,
                "{width}: /guard:ehcont declares the EH-continuation table"
            );
            // The measurement this file records: this host's compilers put
            // nothing behind the flag. A compiler that starts emitting
            // hashes turns this red, and that is a finding to file, not a
            // reader defect.
            assert_eq!(
                flagged, 0,
                "{width}: {} emitted {flagged} FID_XFG entries under /guard:xfg; every toolset on this host (14.44, 14.51, 14.52) emitted none on 2026-09-19 — re-measure and update the record",
                built.compiler
            );
            assert!(with_hash.is_empty());
        } else {
            assert_eq!(
                flags & IMAGE_GUARD_XFG_ENABLED,
                0,
                "{width}: no XFG asked for"
            );
            assert_eq!(flagged, 0);
        }

        // The long-jump target: one, inside `seeds_longjmp`.
        let lj = seeds_of_kind(&seeds, |kind| {
            matches!(kind, EntryKind::GuardLongJumpTarget)
        });
        assert_eq!(lj.len(), 1, "{width}: one setjmp in the source");
        let lj_rva = rva_of(&image, lj[0]);
        if names.available {
            assert_eq!(
                names.function_containing(lj_rva),
                Some("seeds_longjmp"),
                "{width}: the long-jump target {lj_rva:#x} is the setjmp return address inside seeds_longjmp"
            );
        }
        assert!(image.is_code_rva(lj_rva));

        // The address-taken IAT entry: the slot of the one import whose
        // address the source takes.
        let iat = seeds_of_kind(&seeds, |kind| {
            matches!(kind, EntryKind::GuardAddressTakenIatEntry)
        });
        assert_eq!(
            iat.len(),
            1,
            "{width}: one address-taken import in the source"
        );
        let imports = read_pe_imports(&image).expect("imports");
        let slot = imports
            .iter()
            .find(|import| import.trampoline_name() == "GetCurrentProcessId")
            .expect("seeds.c imports GetCurrentProcessId")
            .iat_rva;
        assert_eq!(
            rva_of(&image, iat[0]),
            slot,
            "{width}: the address-taken IAT entry is GetCurrentProcessId's slot"
        );
        assert!(!image.is_code_rva(slot), "an IAT slot is data");

        // EH continuation (x64 under /guard:ehcont): the `__except` landing
        // pad of `seeds_except` is one of them — and it is the scope table's
        // JumpTarget, which ties the two tables to each other.
        let eh = seeds_of_kind(&seeds, |kind| {
            matches!(kind, EntryKind::GuardEhContinuation)
        });
        if xfg_asked {
            assert!(
                eh.len() >= 3,
                "{width}: seeds_except's pad and the CRT's: {}",
                eh.len()
            );
            let table = scope_table_of_function(&image, &imports, &names, exports["seeds_except"]);
            let table = table.expect("seeds_except has a __C_specific_handler scope table");
            assert_eq!(table.entries.len(), 1);
            let pad = table.entries[0].except_rva().expect("an __except");
            assert!(
                eh.iter().any(|seed| rva_of(&image, seed) == pad),
                "{width}: the __except landing pad {pad:#x} is an EH continuation; the table has {:x?}",
                eh.iter()
                    .map(|seed| rva_of(&image, seed))
                    .collect::<Vec<_>>()
            );
        } else {
            assert!(eh.is_empty(), "{width}: no /guard:ehcont, no table");
        }

        // SafeSEH (x86): `__except_handler4`, statically linked, in `.text`.
        let seh = seeds_of_kind(&seeds, |kind| matches!(kind, EntryKind::SeHandler));
        if is_64_bit {
            assert!(seh.is_empty());
            assert!(read_se_handler_table(&image).expect("reads").is_empty());
        } else {
            assert_eq!(seh.len(), 1, "{width}: one SafeSEH handler");
            let rva = rva_of(&image, seh[0]);
            assert!(image.is_code_rva(rva));
            if names.available {
                assert!(
                    names.is(rva, "__except_handler4"),
                    "{width}: the SafeSEH handler is {}",
                    names.describe(rva)
                );
            }
        }

        // The exports as seeds, code ones only.
        let exported = seeds_of_kind(&seeds, |kind| matches!(kind, EntryKind::Export { .. }));
        assert_eq!(
            exported.len(),
            exports.len() - 1,
            "{width}: every export but the data table is a seed"
        );

        // Everything is sorted and distinct, and every code seed is in code.
        assert!(seeds.windows(2).all(|pair| pair[0] < pair[1]));
        for seed in &seeds {
            if seed.kind.is_code() {
                assert!(
                    image.is_code_rva(rva_of(&image, seed)),
                    "{seed:x?} is not in code"
                );
            }
        }
    }

    /// The scope table of the function at `rva`, through the fixture's
    /// imports and PDB.
    fn scope_table_of_function(
        image: &PeImage,
        imports: &[rdex::PeImport],
        names: &Names,
        rva: u32,
    ) -> Option<ScopeTable> {
        let table = read_pe_exception_directory(image).expect(".pdata");
        let entry =
            lookup_runtime_function(&table, rva).expect("a RUNTIME_FUNCTION for the function");
        let memory = image.as_memory();
        let info = read_unwind_info(&memory, image.base(), entry.unwind_info).expect("UNWIND_INFO");
        let exports = read_pe_exports(image).expect("exports");
        let symbols = |va: u64| {
            names
                .at
                .get(&((va - image.base()) as u32))
                .and_then(|names| names.first().cloned())
        };
        let handler_names = HandlerNames::new(image, imports, &exports);
        let resolver = |va: u64| handler_names.resolve_with(&symbols, va);
        scope_table_of(&memory, image.base(), &info, &resolver).expect("reads")
    }

    #[test]
    fn seeds_c_x64_under_guard_xfg_ehcont_names_every_table_from_the_source() {
        if !crate::host_can_run_the_oracle() {
            return;
        }
        let Some(built) = build_or_skip("seeds.c", Target::MSVC_X64.with_xfg()) else {
            return;
        };
        check_seeds_fixture(&built, true, true);
        let Some(built) = build_or_skip("seeds.c", Target::MSVC_X64.with_xfg().optimized()) else {
            return;
        };
        check_seeds_fixture(&built, true, true);
    }

    #[test]
    fn seeds_c_x64_without_xfg_and_x86_name_every_table_from_the_source() {
        if !crate::host_can_run_the_oracle() {
            return;
        }
        let Some(built) = build_or_skip("seeds.c", Target::MSVC_X64) else {
            return;
        };
        check_seeds_fixture(&built, true, false);
        let Some(built) = build_or_skip("seeds.c", Target::MSVC_X86) else {
            return;
        };
        check_seeds_fixture(&built, false, false);
    }

    /// The host really loads the fixture: its TLS callbacks run (the
    /// counters say so), its callback array at the loaded base is ours
    /// through the delta, the guarded indirect call and the longjmp and the
    /// `__except` all land where the source says.
    #[test]
    fn the_host_runs_the_fixtures_tls_callbacks_and_dispatches_over_its_tables() {
        if !crate::host_can_run_the_oracle() {
            return;
        }
        let Some(built) = build_or_skip("seeds.c", Target::MSVC_X64.with_xfg()) else {
            return;
        };
        let image = load_image(&built);
        let loaded = Loaded::load(&built.dll);
        let delta = loaded.base().wrapping_sub(image.base());
        eprintln!(
            "seeds.dll: file base {:#x}, loaded at {:#x} (delta {delta:#x})",
            image.base(),
            loaded.base()
        );

        // (a) The callback array, through the relocation delta.
        let ours: Vec<u64> = image
            .tls_callbacks()
            .expect("reads")
            .iter()
            .map(|va| va.wrapping_add(delta))
            .collect();
        assert_eq!(
            ours,
            loaded.tls_callbacks(),
            "the callback array rdex reads, moved by the delta, is not the loaded module's"
        );
        assert_eq!(ours.len(), 2);

        // The host ran them: `seeds_tls_hits` reports each callback's count
        // per reason. `DLL_PROCESS_ATTACH` (1) once each, from LoadLibraryW;
        // a thread started now is `DLL_THREAD_ATTACH` (2) once each more.
        type Hits = unsafe extern "C" fn(*mut i32) -> i32;
        // SAFETY: the export has this signature in `seeds.c`.
        let hits: Hits = unsafe { std::mem::transmute(loaded.export("seeds_tls_hits")) };
        let mut counts = [0i32; 8];
        // SAFETY: an 8-slot buffer, as the function documents.
        let tls_value = unsafe { hits(counts.as_mut_ptr()) };
        assert_eq!(tls_value, 5, "the __declspec(thread) template was applied");
        assert_eq!(
            (counts[1], counts[5]),
            (1, 1),
            "each TLS callback ran once for DLL_PROCESS_ATTACH; counts {counts:?}"
        );
        // A thread started now runs `DLL_THREAD_ATTACH` on both callbacks.
        // The counters are process-wide and libtest may start other test
        // threads between the load and this read (fix round 1, M1), so the
        // pin is the *delta* around the spawn, at least one per callback.
        let before = counts;
        let hits_address = loaded.export("seeds_tls_hits");
        let from_thread = std::thread::spawn(move || {
            // SAFETY: as above; the module stays loaded while this thread runs.
            let hits: Hits = unsafe { std::mem::transmute(hits_address) };
            let mut counts = [0i32; 8];
            // SAFETY: an 8-slot buffer.
            unsafe { hits(counts.as_mut_ptr()) };
            counts
        })
        .join()
        .expect("the thread");
        assert!(
            from_thread[2] - before[2] >= 1 && from_thread[6] - before[6] >= 1,
            "each TLS callback ran for DLL_THREAD_ATTACH on the thread started after the load; before {before:?}, from the thread {from_thread:?}"
        );

        // (b) The CFG check pointer of the loaded module: where it points.
        let config = read_pe_load_config(&image)
            .expect("reads")
            .expect("present");
        let slot = config
            .guard_cf_check_function_pointer_va
            .expect("covered")
            .wrapping_add(delta);
        let target = loaded.u64_at(slot);
        let ntdll = module_base("ntdll.dll");
        let cf = read_guard_table(&image, GuardTable::CfFunction).expect("reads");
        let in_module = target.wrapping_sub(loaded.base());
        let names = Names::read(built.pdb.as_ref().expect("a PDB"));
        if in_module < loaded.size_of_image() {
            let rva = in_module as u32;
            assert!(
                cf.iter().any(|entry| entry.rva == rva),
                "the module's own check function {rva:#x} is in its CFG table"
            );
            eprintln!(
                "GuardCFCheckFunctionPointer -> the module's own {} (this process is not CFG-enforced)",
                names.describe(rva)
            );
        } else {
            let range = module_range("ntdll.dll").expect("ntdll is in every process");
            assert!(
                range.contains(&target),
                "the check function {target:#x} is inside ntdll {range:x?}"
            );
            eprintln!(
                "GuardCFCheckFunctionPointer -> ntdll+{:#x} (this process is CFG-enforced)",
                target - ntdll
            );
        }

        // (c) The guarded indirect call, the longjmp, the __except: the
        // host dispatches over the tables the reader read.
        type IntInt = unsafe extern "C" fn(i32, i32) -> i32;
        type Int = unsafe extern "C" fn(i32) -> i32;
        type Ptr = unsafe extern "C" fn(*const i32) -> i32;
        // SAFETY: the exports have these signatures in `seeds.c`.
        let call_indirect: IntInt =
            unsafe { std::mem::transmute(loaded.export("seeds_call_indirect")) };
        let longjmp: Int = unsafe { std::mem::transmute(loaded.export("seeds_longjmp")) };
        let except: Ptr = unsafe { std::mem::transmute(loaded.export("seeds_except")) };
        // SAFETY: plain calls into the loaded fixture; `seeds_except(NULL)`
        // faults inside its own `__try` and returns.
        unsafe {
            assert_eq!(
                call_indirect(1, 5),
                6,
                "seeds_target_one through the guarded call"
            );
            assert_eq!(call_indirect(2, 5), 10, "seeds_target_two");
            assert_eq!(call_indirect(3, 5), 2, "seeds_target_three");
            assert_eq!(
                longjmp(7),
                107,
                "the longjmp landed on the long-jump target"
            );
            assert_eq!(except(std::ptr::null()), -7, "the __except landing pad ran");
        }
        drop(loaded);
    }

    // -----------------------------------------------------------------------
    // Leg 1b: seh.c — every scope table's shape known from the source
    // -----------------------------------------------------------------------

    /// `(function, __try shapes, handler)` from `seh.c`: `F` a `__finally`,
    /// `E` an `__except`. Whether an `__except(EXCEPTION_EXECUTE_HANDLER)`
    /// gets the constant `1` in `HandlerAddress` or a filter funclet that
    /// returns 1 is the compiler's choice, not the source's — measured: at
    /// `/Od` 14.51 emits `seh_simple$filt$0` for it, at `/O2` the constant
    /// — so the shape says `E` and the test accepts either, naming the
    /// funclet when there is one.
    const SEH_SHAPES: &[(&str, &str, HandlerKind)] = &[
        ("seh_simple", "E", HandlerKind::CSpecificHandler),
        ("seh_filtered", "E", HandlerKind::CSpecificHandler),
        ("seh_finally", "F", HandlerKind::CSpecificHandler),
        ("seh_nested", "EF", HandlerKind::CSpecificHandler),
        ("seh_with_gs_buffer", "E", HandlerKind::GsHandlerCheckSeh),
        ("seh_continue", "E", HandlerKind::CSpecificHandler),
        ("seh_two_blocks", "EE", HandlerKind::CSpecificHandler),
        ("seh_aligned_gs", "E", HandlerKind::GsHandlerCheckSeh),
    ];

    fn check_seh_fixture(built: &Built, optimized: bool) {
        let image = load_image(built);
        let names = Names::read(built.pdb.as_ref().expect("a PDB"));
        let exports = export_rvas(&image);
        let imports = read_pe_imports(&image).expect("imports");
        let pe_exports = read_pe_exports(&image).expect("exports");
        let table = read_pe_exception_directory(&image).expect(".pdata");
        let memory = image.as_memory();
        let base = image.base();
        let symbols = |va: u64| {
            names
                .at
                .get(&((va - base) as u32))
                .and_then(|names| names.first().cloned())
        };
        let handler_names = HandlerNames::new(&image, &imports, &pe_exports);
        let resolver = |va: u64| handler_names.resolve_with(&symbols, va);
        let label = if optimized { "/O2" } else { "/Od" };

        for (function, shape, kind) in SEH_SHAPES {
            let rva = exports[*function];
            let entry = lookup_runtime_function(&table, rva).expect("a RUNTIME_FUNCTION");
            let info = read_unwind_info(&memory, base, entry.unwind_info).expect("UNWIND_INFO");
            let handler = HandlerKind::of(base, &info, &resolver);
            assert_eq!(
                handler.as_ref(),
                Some(kind),
                "{label} {function}: the handler is {}",
                info.handler_rva
                    .map(|rva| names.describe(rva))
                    .unwrap_or_default()
            );
            let scopes = scope_table_of(&memory, base, &info, &resolver)
                .expect("reads")
                .unwrap_or_else(|| panic!("{label} {function} has a scope table"));
            assert_eq!(
                scopes.entries.len(),
                shape.len(),
                "{label} {function}: {} __try blocks in the source, {} scope records: {:x?}",
                shape.len(),
                scopes.entries.len(),
                scopes.entries
            );
            let mut kinds: Vec<char> = scopes
                .entries
                .iter()
                .map(|entry| if entry.is_finally() { 'F' } else { 'E' })
                .collect();
            let mut expected: Vec<char> = shape.chars().collect();
            kinds.sort_unstable();
            expected.sort_unstable();
            assert_eq!(kinds, expected, "{label} {function}: the record kinds");
            for scope in &scopes.entries {
                assert!(
                    entry.begin <= scope.begin && scope.begin < scope.end && scope.end <= entry.end,
                    "{label} {function}: scope {scope:x?} lies inside the function {entry:x?}"
                );
                if let Some(pad) = scope.except_rva() {
                    assert!(
                        entry.begin <= pad && pad < entry.end,
                        "{label} {function}: the landing pad {pad:#x} is inside the function"
                    );
                }
                if let Some(filter) = scope.filter_rva()
                    && names.available
                {
                    let name = names.describe(filter);
                    assert!(
                        name.starts_with(&format!("{function}$filt$")),
                        "{label} {function}: the filter {filter:#x} is `{name}`"
                    );
                    assert!(image.is_code_rva(filter));
                }
                if let Some(handler) = scope.finally_rva()
                    && names.available
                {
                    let name = names.describe(handler);
                    assert!(
                        name.starts_with(&format!("{function}$fin$")),
                        "{label} {function}: the __finally {handler:#x} is `{name}`"
                    );
                    assert!(image.is_code_rva(handler));
                }
            }
            let gs = gs_handler_data_of(&memory, base, &info, &resolver).expect("reads");
            if *kind == HandlerKind::GsHandlerCheckSeh {
                let gs = gs.expect("__GSHandlerCheck_SEH carries GS data after the scope table");
                assert!(gs.is_ehandler, "{label} {function}: EHandler set: {gs:?}");
                assert!(
                    !gs.is_uhandler,
                    "{label} {function}: no __finally, no UHandler: {gs:?}"
                );
                assert_eq!(
                    gs.cookie_offset % 8,
                    0,
                    "{label} {function}: an 8-aligned cookie"
                );
                assert!(gs.cookie_offset > 0, "{label} {function}: {gs:?}");
                if *function == "seh_aligned_gs" {
                    // L8: the over-aligned local realigns the frame, and the
                    // GS data says so — measured 2026-09-19 at /Od and /O2:
                    // `0x45, 0x40, 0x20`.
                    assert_eq!(
                        gs.alignment,
                        Some((0x40, 0x20)),
                        "{label} {function}: HasAlignment with AlignedBaseOffset 0x40, Alignment 0x20: {gs:?}"
                    );
                    assert_eq!(gs.cookie_offset, 0x40, "{label} {function}: {gs:?}");
                    assert_eq!(gs.byte_size(), 12);
                } else {
                    assert!(gs.alignment.is_none(), "{label} {function}: {gs:?}");
                    assert_eq!(gs.byte_size(), 4);
                }
                if !optimized && *function == "seh_with_gs_buffer" {
                    assert_eq!(
                        gs.cookie_offset, 0x60,
                        "{label} {function}: measured 2026-09-19"
                    );
                }
            } else {
                assert_eq!(gs, None, "{label} {function}: no GS data");
            }
        }

        // The plain `__GSHandlerCheck`: GS data alone, no scope table.
        let rva = exports["seh_gs_only"];
        let entry = lookup_runtime_function(&table, rva).expect("a RUNTIME_FUNCTION");
        let info = read_unwind_info(&memory, base, entry.unwind_info).expect("UNWIND_INFO");
        assert_eq!(
            HandlerKind::of(base, &info, &resolver),
            Some(HandlerKind::GsHandlerCheck)
        );
        assert_eq!(
            scope_table_of(&memory, base, &info, &resolver).expect("reads"),
            None
        );
        let gs = gs_handler_data_of(&memory, base, &info, &resolver)
            .expect("reads")
            .expect("GS data");
        assert!(
            !gs.is_ehandler && !gs.is_uhandler,
            "{label} seh_gs_only: {gs:?}"
        );
        if !optimized {
            assert_eq!(
                gs.cookie_offset, 0xA0,
                "{label} seh_gs_only: measured 2026-09-19"
            );
        }

        // The funclets as seeds: one per `X` and per `F`, each named.
        let (seeds, diagnostics) = scope_seeds(&image, &resolver).expect("reads");
        assert!(diagnostics.is_empty(), "{diagnostics}");
        let filters = seeds_of_kind(&seeds, |kind| matches!(kind, EntryKind::ScopeFilter)).len();
        let finallys = seeds_of_kind(&seeds, |kind| matches!(kind, EntryKind::ScopeHandler)).len();
        // `seh_filtered` and `seh_continue` have filters the source wrote;
        // the constant ones may or may not get a funclet (above).
        let expected_finallys = SEH_SHAPES
            .iter()
            .map(|(_, s, _)| s.matches('F').count())
            .sum::<usize>();
        assert!(
            filters >= 2 && finallys >= expected_finallys,
            "{label}: {filters} filters (source: at least 2), {finallys} __finally handlers (source: {expected_finallys}); the CRT's own may add to them"
        );
        eprintln!("{label} seh.dll: {filters} filter seeds, {finallys} __finally seeds");
    }

    #[test]
    fn seh_c_x64_scope_tables_are_the_sources_try_blocks_and_the_gs_data_follows_them() {
        if !crate::host_can_run_the_oracle() {
            return;
        }
        let Some(built) = build_or_skip("seh.c", Target::MSVC_X64) else {
            return;
        };
        check_seh_fixture(&built, false);
        let Some(built) = build_or_skip("seh.c", Target::MSVC_X64.optimized()) else {
            return;
        };
        check_seh_fixture(&built, true);
    }

    /// The host dispatches over the same tables: every `__try` shape in
    /// `seh.c` lands where the source says when the DLL is really loaded and
    /// called with a faulting pointer.
    #[test]
    fn the_host_dispatches_seh_c_over_the_scope_tables_the_reader_reads() {
        if !crate::host_can_run_the_oracle() {
            return;
        }
        let Some(built) = build_or_skip("seh.c", Target::MSVC_X64) else {
            return;
        };
        let loaded = Loaded::load(&built.dll);
        type Ptr = unsafe extern "C" fn(*const i32) -> i32;
        type PtrInt = unsafe extern "C" fn(*const i32, i32) -> i32;
        type PtrOut = unsafe extern "C" fn(*const i32, *mut i32) -> i32;
        // SAFETY: the exports have these signatures in `seh.c`; each faults
        // inside its own `__try` and returns.
        unsafe {
            let simple: Ptr = std::mem::transmute(loaded.export("seh_simple"));
            let filtered: PtrInt = std::mem::transmute(loaded.export("seh_filtered"));
            let finally: PtrOut = std::mem::transmute(loaded.export("seh_finally"));
            let nested: PtrOut = std::mem::transmute(loaded.export("seh_nested"));
            let gs: Ptr = std::mem::transmute(loaded.export("seh_with_gs_buffer"));
            let value = 41i32;
            assert_eq!(simple(std::ptr::null()), -1, "seh_simple caught its fault");
            assert_eq!(simple(&value), 41);
            assert_eq!(
                filtered(&value, 0),
                -2,
                "seh_filtered's filter chose the handler"
            );
            let mut ran = 0i32;
            assert_eq!(finally(&value, &mut ran), 41);
            assert_eq!(ran, 1, "__finally ran normally");
            let mut trace = [0i32; 4];
            assert_eq!(nested(std::ptr::null(), trace.as_mut_ptr()), -3);
            assert_eq!(
                trace,
                [1, -2, 3, 4],
                "inner __except, then the outer __finally"
            );
            assert_eq!(
                gs(std::ptr::null()),
                -4 + 0x05,
                "the /GS function's __except ran"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Leg 2: the shipped DLLs
    // -----------------------------------------------------------------------

    /// Per module: the seed counts measured on 2026-09-19 (the XFG witness
    /// on 2026-11-06), as floors —
    /// `(module, cfg, eh_continuation, tls, scope-handled functions)`.
    /// A Windows update that lowers one is a red that says so, and the
    /// number moves with a date. `dxil.dll` has no function under
    /// `__C_specific_handler`, so its scope floor is 0.
    const FLOORS: &[(&str, usize, usize, usize, usize)] = &[
        ("wintrust.dll", 390, 37, 0, 25),
        ("netapi32.dll", 41, 9, 0, 2),
        ("winhttp.dll", 704, 120, 0, 71),
        ("esent.dll", 3392, 534, 0, 293),
        ("shlwapi.dll", 772, 3, 2, 4),
        ("dbghelp.dll", 3135, 291, 2, 72),
        ("appverifUI.dll", 45, 12, 0, 3),
        ("dxil.dll", 544, 47, 0, 0),
    ];

    /// `FID_XFG` entries [`XFG_WITNESS`](crate::XFG_WITNESS) must carry:
    /// measured 536 on 2026-11-06 (`cargo test -p rdex --test
    /// pe_seeds_host_oracle -- --nocapture`), set about 7% below, as the
    /// frame-facts floors are. The margin only shows once the `dxil.dll` row of
    /// [`FLOORS`] gives way: that row sits at the measurement, as every row
    /// does, so a smaller rebuild is red there first, and by name.
    const FLOOR_XFG_HASHES: usize = 500;

    #[test]
    fn every_shipped_table_lands_in_code_and_the_tls_arrays_are_the_loaded_modules() {
        if !crate::host_can_run_the_oracle() {
            return;
        }
        let mut compared_entries = 0usize;
        let mut compared_scopes = 0usize;
        let mut summary = Vec::new();
        for (path, module) in REFERENCE_MODULES.iter().chain([&crate::XFG_WITNESS]) {
            let file = match crate::host_files::read(path) {
                Ok(file) => file,
                Err(error) if crate::OPTIONAL_MODULES.contains(module) => {
                    // These two come with the Windows SDK, not with
                    // Windows: absent, the image is skipped by name in
                    // lenient mode and is a failure under the strict
                    // variable, like every other host-capability skip here
                    // (fix round 1, L11).
                    crate::optional_module_unread(
                        crate::strict(),
                        module,
                        path,
                        &error.to_string(),
                    );
                    continue;
                }
                Err(error) => panic!("this host cannot read {error}"),
            };
            let image = PeImage::load(&file).unwrap_or_else(|error| panic!("{module}: {error:#}"));
            let loaded = Loaded::load(Path::new(path));
            let delta = loaded.base().wrapping_sub(image.base());
            let (seeds, diagnostics) = entry_points_with_diagnostics(&image)
                .unwrap_or_else(|error| panic!("{module}: {error:#}"));
            assert!(
                diagnostics.is_empty(),
                "{module}: a shipped image has no seed outside code: {diagnostics}"
            );

            // (a) TLS through the delta.
            let ours: Vec<u64> = image
                .tls_callbacks()
                .expect("reads")
                .iter()
                .map(|va| va.wrapping_add(delta))
                .collect();
            let theirs = loaded.tls_callbacks();
            assert_eq!(
                ours, theirs,
                "{module}: the TLS callback array is not the loaded module's"
            );
            let tls = seeds_of_kind(&seeds, |kind| matches!(kind, EntryKind::TlsCallback)).len();
            assert_eq!(tls, ours.len());

            // (b) The CFG table: count against the header, stride 5, every
            // entry in code, the check pointer's target.
            let config = read_pe_load_config(&image)
                .expect("reads")
                .expect("a load config");
            let cf = read_guard_table(&image, GuardTable::CfFunction).expect("reads");
            // The host's copy: the loaded module's own load config at its
            // base, its count and every RVA at its stride — the reader's
            // answer over the file must equal it (fix round 1, L7: the
            // first draft compared the reader's count with the field the
            // reader read it from).
            let (host_count, host_rvas) = loaded
                .guard_cf_function_table()
                .expect("a CFG image's loaded load config");
            assert_eq!(
                cf.len() as u64,
                host_count,
                "{module}: GuardCFFunctionCount of the loaded module"
            );
            assert_eq!(
                cf.iter().map(|entry| entry.rva).collect::<Vec<_>>(),
                host_rvas,
                "{module}: the CFG table read from the file is the loaded module's"
            );
            assert_eq!(config.guard_table_stride(), Some(5), "{module}");
            let flags = config.guard_flags.expect("covered");
            assert_ne!(
                flags & IMAGE_GUARD_CF_LONGJUMP_TABLE_PRESENT,
                0,
                "{module}: the flag is set"
            );
            assert!(
                read_guard_table(&image, GuardTable::LongJumpTarget)
                    .expect("reads")
                    .is_empty(),
                "{module}: ... and the table it names is empty (measured 2026-09-19 on every reference module)"
            );
            for entry in &cf {
                assert!(
                    image.is_code_rva(entry.rva),
                    "{module}: CFG entry {entry:x?} is not in code"
                );
            }
            for entry in read_guard_table(&image, GuardTable::EhContinuation)
                .expect("reads")
                .windows(2)
            {
                assert!(
                    entry[0].rva < entry[1].rva,
                    "{module}: the EH-continuation table is sorted (at stride 5)"
                );
            }
            for entry in read_guard_table(&image, GuardTable::AddressTakenIatEntry).expect("reads")
            {
                assert!(
                    !image.is_code_rva(entry.rva) && u64::from(entry.rva) < image.size_of_image(),
                    "{module}: address-taken IAT entry {entry:x?} is a data slot"
                );
            }
            let slot = config
                .guard_cf_check_function_pointer_va
                .expect("covered")
                .wrapping_add(delta);
            let target = loaded.u64_at(slot);
            let in_module = target.wrapping_sub(loaded.base());
            let ntdll = module_base("ntdll.dll");
            let check = if in_module < loaded.size_of_image() {
                assert!(
                    cf.iter().any(|entry| u64::from(entry.rva) == in_module),
                    "{module}: the module's own check function is in its CFG table"
                );
                format!("module+{in_module:#x}")
            } else {
                let range = module_range("ntdll.dll").expect("ntdll is in every process");
                assert!(
                    range.contains(&target),
                    "{module}: the check function {target:#x} is inside ntdll {range:x?}"
                );
                format!("ntdll+{:#x}", target - ntdll)
            };

            // XFG: the witness's hashes are real; no System32 image here has
            // a hash. `appverifUI.dll` is not pinned either way: which SDK
            // built it decides, and `hashed == flagged` still holds it.
            let hashed = seeds
                .iter()
                .filter(|seed| {
                    matches!(
                        seed.kind,
                        EntryKind::GuardCfFunction {
                            xfg_hash: Some(_),
                            ..
                        }
                    )
                })
                .count();
            let flagged = cf
                .iter()
                .filter(|entry| entry.flags & IMAGE_GUARD_FLAG_FID_XFG != 0)
                .count();
            assert_eq!(
                hashed, flagged,
                "{module}: a hash exactly where the flag is"
            );
            // On every module, so the check is back the day a later SDK
            // gives `appverifUI.dll` its hashes again.
            for seed in &seeds {
                if let EntryKind::GuardCfFunction {
                    xfg_hash: Some(hash),
                    ..
                } = seed.kind
                {
                    assert!(
                        hash != 0 && hash != 0xCCCC_CCCC_CCCC_CCCC,
                        "{module}: {seed:x?}'s hash is padding, not a hash"
                    );
                }
            }
            if *module == crate::XFG_WITNESS.1 {
                assert_ne!(
                    flags & IMAGE_GUARD_XFG_ENABLED,
                    0,
                    "{module}: IMAGE_GUARD_XFG_ENABLED is clear, so this image no longer witnesses the XFG hash reader; find another with real FID_XFG entries"
                );
                assert!(
                    flagged >= FLOOR_XFG_HASHES,
                    "{module}: {flagged} XFG entries, under the floor of {FLOOR_XFG_HASHES} (536 measured 2026-11-06); the XFG hash reader needs an image that has them"
                );
            } else if *module != "appverifUI.dll" {
                assert_eq!(flagged, 0, "{module}: no XFG on this image (2026-09-19)");
            }

            // (c) Every `__C_specific_handler` scope table, the handler
            // resolved through the thunk to ntdll's export.
            let imports = read_pe_imports(&image).expect("imports");
            let exports = read_pe_exports(&image).expect("exports");
            let names = HandlerNames::new(&image, &imports, &exports);
            let resolver = |va: u64| names.resolve(va);
            let memory = image.as_memory();
            let table = read_pe_exception_directory(&image).expect(".pdata");
            let mut handled = 0usize;
            let mut unnamed = 0usize;
            // A handler that resolves to a name no kind knows: counted and
            // printed, never a red — the property that matters is that an
            // unknown name yields no table (fix round 1, M3).
            let mut other: BTreeMap<String, usize> = BTreeMap::new();
            for entry in &table {
                if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
                    continue;
                }
                let info = read_unwind_info(&memory, image.base(), entry.unwind_info)
                    .unwrap_or_else(|error| panic!("{module} {entry:x?}: {error:#}"));
                if info.handler_rva.is_none() {
                    continue;
                }
                match HandlerKind::of(image.base(), &info, &resolver) {
                    Some(HandlerKind::CSpecificHandler) => {
                        let scopes = scope_table_of(&memory, image.base(), &info, &resolver)
                            .unwrap_or_else(|error| panic!("{module} {entry:x?}: {error:#}"))
                            .expect("a scope table");
                        handled += 1;
                        for scope in &scopes.entries {
                            compared_scopes += 1;
                            assert!(
                                scope.begin < scope.end
                                    && image.is_code_rva(scope.begin)
                                    && image.is_code_rva(scope.end - 1),
                                "{module} {entry:x?}: scope {scope:x?} is code"
                            );
                            for funclet in
                                [scope.filter_rva(), scope.finally_rva(), scope.except_rva()]
                                    .into_iter()
                                    .flatten()
                            {
                                assert!(
                                    image.is_code_rva(funclet),
                                    "{module} {entry:x?}: {funclet:#x} of {scope:x?} is code"
                                );
                            }
                        }
                    }
                    Some(HandlerKind::Other(name)) => {
                        assert_eq!(
                            scope_table_of(&memory, image.base(), &info, &resolver)
                                .expect("no table, no error"),
                            None,
                            "{module} {entry:x?}: the handler resolved to `{name}` and a table was read for it"
                        );
                        *other.entry(name).or_default() += 1;
                    }
                    Some(_) => {}
                    None => unnamed += 1,
                }
            }
            let (scope_seed_list, findings) = scope_seeds(&image, &resolver).expect("reads");
            assert!(findings.is_empty(), "{module}: {findings}");
            // That there are any is the floor's to say, per module, in (d).
            assert!(
                scope_seed_list
                    .iter()
                    .all(|seed| image.is_code_rva(rva_of(&image, seed))),
                "{module}: {handled} __C_specific_handler functions, a scope seed outside code"
            );

            // (d) The counts against the dated floors.
            let count = |pick: fn(&EntryKind) -> bool| seeds_of_kind(&seeds, pick).len();
            let cfg = count(|kind| matches!(kind, EntryKind::GuardCfFunction { .. }));
            let eh = count(|kind| matches!(kind, EntryKind::GuardEhContinuation));
            let (_, cfg_floor, eh_floor, tls_floor, scope_floor) = FLOORS
                .iter()
                .find(|(name, ..)| name == module)
                .copied()
                .unwrap_or_else(|| panic!("{module} has no floor"));
            assert!(
                cfg >= cfg_floor && eh >= eh_floor && tls >= tls_floor && handled >= scope_floor,
                "{module}: seeds cfg {cfg} (floor {cfg_floor}), eh {eh} (floor {eh_floor}), tls {tls} (floor {tls_floor}), scope-handled {handled} (floor {scope_floor})"
            );
            compared_entries += cf.len() + eh + tls;
            summary.push(format!(
                "  {module}: {} seeds — cfg {cfg} ({hashed} with XFG hashes), eh-cont {eh}, tls {tls}, exports {}, {handled} __C_specific_handler scope tables ({} funclet seeds), {unnamed} handlers with no name in the file (statically linked __GSHandlerCheck* and C++ handlers, a PDB's job), handlers with a name no kind knows: {}, check pointer -> {check}",
                seeds.len(),
                count(|kind| matches!(kind, EntryKind::Export { .. })),
                scope_seed_list.len(),
                if other.is_empty() { "none".to_string() } else { format!("{other:?}") }
            ));
        }
        eprintln!(
            "seed tables against the host's loaded modules:\n{}",
            summary.join("\n")
        );
        assert!(
            compared_entries > 8_000 && compared_scopes > 400,
            "only {compared_entries} table entries and {compared_scopes} scopes were compared, which would make this test vacuous"
        );
    }
}
