//! What the Windows loader does with an import descriptor that names no
//! library, or has no `FirstThunk` — task R38.2, IMPORT-TERMINATOR-HOSTORACLE.
//!
//! `pe_imports` ends a descriptor chain at an all-zero descriptor only. Until
//! R38 a descriptor with `Name == 0` (or, in the normal directory,
//! `FirstThunk == 0`) refused the whole directory (`NoLibraryName`,
//! `NullFirstThunk`). VectRE asked whether the loader ends the chain there
//! instead, citing ReactOS's `while (Name && FirstThunk)`. That is a
//! hypothesis about another implementation; **this file asks the host**.
//!
//! # The fixtures
//!
//! Ordinary, well-formed descriptor tables from `pe_fixture`'s builders —
//! `[A, Z, B]` or `[Z, A, B]`, where A imports `GetTickCount` from
//! `KERNEL32.dll`, B imports `R38Probe` from a fixture DLL `r38b.dll` that is
//! not in the process before the load (so whether the loader reached it is
//! observable), and Z imports `R38Probe` from a third fixture `r38c.dll` —
//! with one field of Z's descriptor zeroed: `Name`, `FirstThunk`, or both.
//! The delay-load directory gets the same three-descriptor table with Z's
//! `DllNameRVA` or `ImportAddressTableRVA` zeroed.
//!
//! # What is observed
//!
//! Each case runs in a **child process** (this test binary re-run on one
//! test, the case in an environment variable), so a loader that faults on a
//! fixture is a finding — the child's exit status — and not the end of the
//! gate. The child prints one line per observation; the parent pins them.
//!
//! - Normal imports, after `LoadLibraryExW(path, LOAD_WITH_ALTERED_SEARCH_PATH)`:
//!   success or the error; A's slot against `GetProcAddress`; whether
//!   `r38b.dll` and `r38c.dll` are loaded; B's slot against `GetProcAddress`
//!   in `r38b.dll`; Z's slot against the value the file holds.
//! - Delay imports, which the loader does not walk at load time: the load;
//!   then the OS's own resolver, `ResolveDelayLoadedAPI` on B's descriptor
//!   and B's slot (what `__delayLoadHelper2` hands the OS when it is called
//!   through that one slot), and `ResolveDelayLoadsFromDll(base,
//!   "r38b.dll")`, the OS's walk of the chain by library name (what
//!   `__HrLoadAllImportsForDll` does in MSVC's helper).
//!
//! The answer is the host's build's; the `ntdll` build and timestamp are
//! printed with it.
//!
//! Gate: `RDEX_REQUIRE_IMPORT_TERMINATOR_ORACLE=1` turns the
//! Windows-x86-64 skip into a failure; `cargo xtask gate` sets it.

mod dump_fixture;
mod pe_fixture;

/// The strict-mode variable this oracle reads (through
/// `dump_fixture::skip_unless_windows_x64`).
const STRICT: &str = "RDEX_REQUIRE_IMPORT_TERMINATOR_ORACLE";

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_import_terminator_oracle_needs_a_windows_x86_64_host() {
    assert!(dump_fixture::skip_unless_windows_x64(STRICT));
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};

    use crate::dump_fixture::{self, wide};
    use crate::pe_fixture::{
        DATA_RVA, DIRECTORY_IAT, Exported, Fixture, Library, RDATA_RVA, Section, TEXT_RVA, Wanted,
        build_delay_import_blob, build_export_blob, build_import_blob,
    };

    use super::STRICT;

    type Handle = *mut c_void;

    #[allow(non_snake_case)]
    mod ffi {
        use super::Handle;
        use std::ffi::c_void;
        unsafe extern "system" {
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn GetLastError() -> u32;
        }
    }

    /// The environment variable that tells a child which case it runs.
    const CASE: &str = "RDEX_IMPORT_TERMINATOR_CASE";
    /// The directory a child finds its fixtures in.
    const DIR: &str = "RDEX_IMPORT_TERMINATOR_DIR";

    /// The importer's preferred base; the two probe DLLs take their own, so
    /// none of the three is relocated.
    const IMPORTER_BASE: u64 = 0x1_8000_0000;

    const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x8;
    const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x1;

    /// Which field of Z is zero.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Zero {
        /// The control: Z intact, so the chain must reach B.
        None,
        Name,
        FirstThunk,
        Both,
    }

    /// One fixture shape.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Case {
        delay: bool,
        zero: Zero,
        /// Z's index in the chain: 0 (first) or 1 (between A and B).
        position: usize,
        /// Delay imports only: resolve through the OS's walk by library
        /// name (`ResolveDelayLoadsFromDll`) rather than one call through
        /// B's slot (`ResolveDelayLoadedAPI`). Two children, so neither
        /// sees the other's snapped slot.
        walk: bool,
    }

    impl Case {
        fn name(self) -> String {
            format!(
                "{}-{:?}-{}",
                match (self.delay, self.walk) {
                    (false, _) => "normal",
                    (true, false) => "delay-call",
                    (true, true) => "delay-walk",
                },
                self.zero,
                if self.position == 0 {
                    "first"
                } else {
                    "middle"
                }
            )
        }

        fn all() -> Vec<Case> {
            let mut out = Vec::new();
            for (delay, walk) in [(false, false), (true, false), (true, true)] {
                for zero in [Zero::None, Zero::Name, Zero::FirstThunk, Zero::Both] {
                    for position in [0, 1] {
                        out.push(Case {
                            delay,
                            zero,
                            position,
                            walk,
                        });
                    }
                }
            }
            out
        }

        fn parse(name: &str) -> Case {
            Case::all()
                .into_iter()
                .find(|c| c.name() == name)
                .unwrap_or_else(|| panic!("no case `{name}`"))
        }
    }

    /// A fixture DLL exporting `R38Probe` (a `ret`), at its own base.
    fn probe_dll(module: &'static str, base: u64) -> Vec<u8> {
        let exports = build_export_blob(
            RDATA_RVA,
            module,
            1,
            &[(Some("R38Probe"), Exported::Rva(TEXT_RVA))],
        );
        Fixture::x64()
            .host_loadable()
            .image_base(base)
            .section(Section::text(vec![0xC3; 0x10]))
            .exports(&exports)
            .build()
    }

    /// The three libraries in chain order, Z at `position`.
    fn libraries(position: usize) -> Vec<Library> {
        let a = Library::new("KERNEL32.dll", &[Wanted::Name("GetTickCount")]);
        let z = Library::new("r38c.dll", &[Wanted::Name("R38Probe")]);
        let b = Library::new("r38b.dll", &[Wanted::Name("R38Probe")]);
        if position == 0 {
            vec![z, a, b]
        } else {
            vec![a, z, b]
        }
    }

    /// The importer, and `(library, IAT slot RVA, the slot's value in the
    /// file)` per library, in chain order.
    fn importer(case: Case) -> (Vec<u8>, Vec<(&'static str, u32, u64)>) {
        let libraries = libraries(case.position);
        if !case.delay {
            let mut blob = build_import_blob(RDATA_RVA, 8, &libraries);
            let at = case.position * 20;
            if matches!(case.zero, Zero::Name | Zero::Both) {
                blob.bytes[at + 12..at + 16].fill(0);
            }
            if matches!(case.zero, Zero::FirstThunk | Zero::Both) {
                blob.bytes[at + 16..at + 20].fill(0);
            }
            let slots = slots_of(&blob.slots, &blob.bytes, blob.rva);
            let file = Fixture::x64()
                .host_loadable()
                .image_base(IMPORTER_BASE)
                .section(Section::text(vec![0xC3; 0x10]))
                .imports(&blob)
                .directory(DIRECTORY_IAT, blob.iat_rva, blob.iat_size)
                .build();
            (file, slots)
        } else {
            let mut blob = build_delay_import_blob(RDATA_RVA, 8, &libraries);
            // Each descriptor's ModuleHandleRVA: a slot in `.data` the
            // resolver writes the module handle to.
            for index in 0..libraries.len() {
                let at = index * 32 + 8;
                let slot = DATA_RVA + 8 * index as u32;
                blob.bytes[at..at + 4].copy_from_slice(&slot.to_le_bytes());
            }
            // Each IAT slot holds what a linker writes there: the address of
            // the slot's load stub inside the image (here the `ret` at
            // `.text`), not a hint/name RVA — the OS resolver takes a slot
            // that points outside the image for one already resolved and
            // answers it unchanged (measured: the first run of this file).
            let stub = IMPORTER_BASE + u64::from(TEXT_RVA);
            for (_, _, iat) in &blob.slots {
                let at = (iat - blob.rva) as usize;
                blob.bytes[at..at + 8].copy_from_slice(&stub.to_le_bytes());
            }
            let at = case.position * 32;
            if matches!(case.zero, Zero::Name | Zero::Both) {
                blob.bytes[at + 4..at + 8].fill(0);
            }
            if matches!(case.zero, Zero::FirstThunk | Zero::Both) {
                blob.bytes[at + 12..at + 16].fill(0);
            }
            let slots = slots_of(&blob.slots, &blob.bytes, blob.rva);
            let file = Fixture::x64()
                .host_loadable()
                .image_base(IMPORTER_BASE)
                .section(Section::text(vec![0xC3; 0x10]))
                .delay_imports(&blob)
                .section(Section::data(vec![0; 0x40]))
                .build();
            (file, slots)
        }
    }

    fn slots_of(
        slots: &[(&'static str, Wanted, u32)],
        bytes: &[u8],
        rva: u32,
    ) -> Vec<(&'static str, u32, u64)> {
        slots
            .iter()
            .map(|(library, _, slot)| {
                let at = (slot - rva) as usize;
                let value = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
                (*library, *slot, value)
            })
            .collect()
    }

    fn module(name: &str) -> Handle {
        // SAFETY: NUL-terminated by `wide`.
        unsafe { ffi::GetModuleHandleW(wide(name).as_ptr()) }
    }

    fn proc_address(module: Handle, name: &str) -> u64 {
        let c = std::ffi::CString::new(name).unwrap();
        // SAFETY: a module handle this process holds; NUL-terminated name.
        unsafe { ffi::GetProcAddress(module, c.as_ptr() as *const u8) as u64 }
    }

    /// Read the slot at `rva` of the image mapped at `base`.
    fn slot(base: Handle, rva: u32) -> u64 {
        // SAFETY: the slot lies inside the image, mapped until FreeLibrary.
        unsafe { std::ptr::read_unaligned((base as u64 + u64::from(rva)) as *const u64) }
    }

    // --- The child --------------------------------------------------------

    /// What `ResolveDelayLoadedAPI` calls when a DLL does not load; answers
    /// "no address", so the resolver returns its failure.
    unsafe extern "system" fn dll_failure(_reason: u32, _info: *const c_void) -> *const c_void {
        std::ptr::null()
    }

    /// What `ResolveDelayLoadedAPI` calls when no hook supplied an address.
    unsafe extern "system" fn system_failure(_dll: *const u8, _proc: *const u8) -> *const c_void {
        std::ptr::null()
    }

    type ResolveDelayLoadedApi = unsafe extern "system" fn(
        base: Handle,
        descriptor: *const c_void,
        dll_hook: unsafe extern "system" fn(u32, *const c_void) -> *const c_void,
        system_hook: unsafe extern "system" fn(*const u8, *const u8) -> *const c_void,
        thunk: *mut u64,
        flags: u32,
    ) -> *const c_void;
    type ResolveDelayLoadsFromDll =
        unsafe extern "system" fn(base: Handle, dll: *const u8, flags: u32) -> i32;

    fn kernel32_export(name: &str) -> *const c_void {
        let address = proc_address(module("kernel32.dll"), name);
        assert_ne!(address, 0, "kernel32 exports {name}");
        address as *const c_void
    }

    /// Run `case` in this process and print what the host did.
    fn observe(case: Case, dir: &Path) {
        let say = |key: &str, value: String| println!("R38 {key}={value}");
        let path = dir.join("r38imp.dll");
        let wide_path = wide(&path.to_string_lossy());
        // SAFETY: NUL-terminated; released at once.
        let mapped = unsafe {
            ffi::LoadLibraryExW(
                wide_path.as_ptr(),
                std::ptr::null_mut(),
                DONT_RESOLVE_DLL_REFERENCES,
            )
        };
        say("mapped", (!mapped.is_null()).to_string());
        if !mapped.is_null() {
            // SAFETY: released once.
            unsafe { ffi::FreeLibrary(mapped) };
        }
        // SAFETY: NUL-terminated; the module stays loaded for the process.
        let loaded = unsafe {
            ffi::LoadLibraryExW(
                wide_path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_WITH_ALTERED_SEARCH_PATH,
            )
        };
        if loaded.is_null() {
            // SAFETY: no call in between.
            say(
                "loaded",
                format!("error {}", unsafe { ffi::GetLastError() }),
            );
        } else {
            say("loaded", "ok".to_string());
        }
        say("b_loaded", (!module("r38b.dll").is_null()).to_string());
        say("c_loaded", (!module("r38c.dll").is_null()).to_string());
        if loaded.is_null() {
            return;
        }
        let (_, slots) = importer(case);
        let expected = |library: &str| -> u64 {
            let handle = if library == "KERNEL32.dll" {
                module("kernel32.dll")
            } else {
                module(library)
            };
            if handle.is_null() {
                0
            } else {
                proc_address(
                    handle,
                    if library == "KERNEL32.dll" {
                        "GetTickCount"
                    } else {
                        "R38Probe"
                    },
                )
            }
        };
        let z_library = "r38c.dll";
        let z_iat_zeroed = matches!(case.zero, Zero::FirstThunk | Zero::Both);
        for (library, rva, file_value) in &slots {
            let tag = match *library {
                "KERNEL32.dll" => "a",
                "r38b.dll" => "b",
                _ => "z",
            };
            let now = slot(loaded, *rva);
            let state = if now == *file_value {
                "unchanged"
            } else if now != 0 && now == expected(library) {
                "snapped"
            } else {
                "other"
            };
            say(&format!("{tag}_slot"), state.to_string());
        }
        if case.delay && case.walk {
            let from_dll: ResolveDelayLoadsFromDll =
                // SAFETY: the documented signature of kernel32's export.
                unsafe { std::mem::transmute(kernel32_export("ResolveDelayLoadsFromDll")) };
            // SAFETY: the base of a loaded image; a NUL-terminated name.
            let status = unsafe { from_dll(loaded, c"r38b.dll".as_ptr().cast(), 0) };
            say("walk_status", format!("{:#010x}", status as u32));
            let (_, b_rva, b_file) = slots.iter().find(|s| s.0 == "r38b.dll").unwrap();
            let now = slot(loaded, *b_rva);
            say(
                "walk_b_slot",
                if now == *b_file {
                    "unchanged".to_string()
                } else if now != 0 && now == expected("r38b.dll") {
                    "snapped".to_string()
                } else {
                    format!("other {now:#x}")
                },
            );
            say("walk_b_loaded", (!module("r38b.dll").is_null()).to_string());
        } else if case.delay {
            let resolve: ResolveDelayLoadedApi =
                // SAFETY: the documented signature of kernel32's export.
                unsafe { std::mem::transmute(kernel32_export("ResolveDelayLoadedAPI")) };
            let directory = loaded as u64 + u64::from(RDATA_RVA);
            let index_of = |library: &str| {
                libraries(case.position)
                    .iter()
                    .position(|l| l.name == library)
                    .unwrap()
            };
            // Each slot through its own descriptor: one call each, no walk —
            // what `__delayLoadHelper2` hands the OS. Z's only when it has an
            // IAT (a slot at RVA 0 is the headers).
            for (library, rva, _) in &slots {
                if *library == z_library && z_iat_zeroed {
                    continue;
                }
                let tag = match *library {
                    "KERNEL32.dll" => "a",
                    "r38b.dll" => "b",
                    _ => "z",
                };
                let descriptor = directory + 32 * index_of(library) as u64;
                // SAFETY: a descriptor and a slot inside the loaded image;
                // the hooks have the signatures the API documents.
                let got = unsafe {
                    resolve(
                        loaded,
                        descriptor as *const c_void,
                        dll_failure,
                        system_failure,
                        (loaded as u64 + u64::from(*rva)) as *mut u64,
                        0,
                    )
                } as u64;
                say(
                    &format!("call_{tag}_resolved"),
                    (got != 0 && got == expected(library)).to_string(),
                );
            }
        }
    }

    /// The child's entry: a no-op unless the parent named a case.
    #[test]
    fn child() {
        let (Ok(case), Ok(dir)) = (std::env::var(CASE), std::env::var(DIR)) else {
            return;
        };
        observe(Case::parse(&case), Path::new(&dir));
    }

    /// The `ntdll` this host runs: build and link timestamp.
    fn ntdll_identity() -> String {
        #[repr(C)]
        struct OsVersionInfoW {
            size: u32,
            major: u32,
            minor: u32,
            build: u32,
            platform: u32,
            service_pack: [u16; 128],
        }
        unsafe extern "system" {
            fn RtlGetVersion(info: *mut OsVersionInfoW) -> i32;
        }
        let mut info = OsVersionInfoW {
            size: std::mem::size_of::<OsVersionInfoW>() as u32,
            major: 0,
            minor: 0,
            build: 0,
            platform: 0,
            service_pack: [0; 128],
        };
        // SAFETY: a correctly sized, writable OSVERSIONINFOW.
        unsafe { RtlGetVersion(&mut info) };
        let base = module("ntdll.dll") as u64;
        // SAFETY: ntdll's headers are mapped for the life of the process.
        let stamp = unsafe {
            let nt = std::ptr::read_unaligned((base + 0x3c) as *const u32);
            std::ptr::read_unaligned((base + u64::from(nt) + 8) as *const u32)
        };
        format!(
            "ntdll {}.{}.{} TimeDateStamp {stamp:#010x}",
            info.major, info.minor, info.build
        )
    }

    fn scratch(case: Case) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rdex-import-terminator-{}", std::process::id()))
            .join(case.name());
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Run `case` in a child and parse its lines.
    fn run(case: Case) -> (Option<i32>, BTreeMap<String, String>, String) {
        let dir = scratch(case);
        std::fs::write(dir.join("r38imp.dll"), importer(case).0).unwrap();
        std::fs::write(dir.join("r38b.dll"), probe_dll("r38b.dll", 0x1_8010_0000)).unwrap();
        std::fs::write(dir.join("r38c.dll"), probe_dll("r38c.dll", 0x1_8020_0000)).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "host::child", "--nocapture", "--test-threads=1"])
            .env(CASE, case.name())
            .env(DIR, &dir)
            .output()
            .expect("the test binary re-runs itself");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let lines = stdout
            .lines()
            .filter_map(|l| l.find("R38 ").map(|at| &l[at + 4..]))
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        (output.status.code(), lines, stdout)
    }

    /// The tag of a library in the child's lines.
    fn tag(library: &str) -> &'static str {
        match library {
            "KERNEL32.dll" => "a",
            "r38b.dll" => "b",
            _ => "z",
        }
    }

    /// What the host did, pinned case by case (measured on this host's
    /// `ntdll`, printed beside it).
    fn pin_the_host(case: Case, lines: &BTreeMap<String, String>, stdout: &str) {
        let get = |key: &str| lines.get(key).map(String::as_str);
        let name = case.name();
        let yes = |b: bool| if b { "true" } else { "false" };
        assert_eq!(get("mapped"), Some("true"), "{name}: {stdout}");
        // The load itself never refuses: neither a normal descriptor with a
        // field zeroed nor any delay descriptor (the loader does not walk the
        // delay directory).
        assert_eq!(get("loaded"), Some("ok"), "{name}: {stdout}");
        let intact = case.zero == Zero::None;
        let name_zero = matches!(case.zero, Zero::Name | Zero::Both);
        if !case.delay {
            // The loader binds the chain up to Z and not past it: A when it
            // comes first, B never, and r38c.dll (Z's library, when Z still
            // names one) is not even loaded. So it ENDS the chain at Z, for a
            // zero Name, a zero FirstThunk and both, first or in the middle.
            let a_reached = intact || case.position == 1;
            let state = |reached: bool| if reached { "snapped" } else { "unchanged" };
            assert_eq!(get("a_slot"), Some(state(a_reached)), "{name}: {stdout}");
            assert_eq!(get("z_slot"), Some(state(intact)), "{name}: {stdout}");
            assert_eq!(get("b_slot"), Some(state(intact)), "{name}: {stdout}");
            assert_eq!(get("b_loaded"), Some(yes(intact)), "{name}: {stdout}");
            assert_eq!(get("c_loaded"), Some(yes(intact)), "{name}: {stdout}");
            return;
        }
        // The load writes no delay slot and loads neither probe DLL.
        for key in ["a_slot", "b_slot", "z_slot"] {
            assert_eq!(get(key), Some("unchanged"), "{name} {key}: {stdout}");
        }
        assert_eq!(get("b_loaded"), Some("false"), "{name}: {stdout}");
        assert_eq!(get("c_loaded"), Some("false"), "{name}: {stdout}");
        if case.walk {
            // The OS's walk by library name stops at a descriptor that names
            // none — STATUS_DLL_NOT_FOUND, B not reached — and passes over
            // one that has a name and no IAT.
            let status = if name_zero {
                "0xc0000135"
            } else {
                "0x00000000"
            };
            assert_eq!(get("walk_status"), Some(status), "{name}: {stdout}");
            let b = if name_zero { "unchanged" } else { "snapped" };
            assert_eq!(get("walk_b_slot"), Some(b), "{name}: {stdout}");
            assert_eq!(
                get("walk_b_loaded"),
                Some(yes(!name_zero)),
                "{name}: {stdout}"
            );
        } else {
            // One call through a slot resolves through that slot's own
            // descriptor, wherever Z is: A and B always; Z only when intact
            // (with no name it is handed the DOS header as one and fails).
            assert_eq!(get("call_a_resolved"), Some("true"), "{name}: {stdout}");
            assert_eq!(get("call_b_resolved"), Some("true"), "{name}: {stdout}");
            let z = match case.zero {
                Zero::None => Some("true"),
                Zero::Name => Some("false"),
                Zero::FirstThunk | Zero::Both => None,
            };
            assert_eq!(get("call_z_resolved"), z, "{name}: {stdout}");
        }
    }

    /// The libraries whose slots the host bound (normal) or resolved through
    /// one call (delay), in chain order — what rdex must list.
    fn bound_by_the_host(case: Case, lines: &BTreeMap<String, String>) -> Vec<&'static str> {
        libraries(case.position)
            .iter()
            .map(|l| l.name)
            .filter(|library| {
                let key = if case.delay {
                    format!("call_{}_resolved", tag(library))
                } else {
                    format!("{}_slot", tag(library))
                };
                matches!(
                    lines.get(&key).map(String::as_str),
                    Some("snapped" | "true")
                )
            })
            .collect()
    }

    /// One door's answer: the libraries listed, in order, and each entry's
    /// `"<code> <severity>"` and subject.
    type Read = (Vec<String>, Vec<(String, String)>);

    /// rdex's answer for `case`, both backings: the libraries listed, in
    /// order, and the Degraded entries' codes and subjects.
    fn rdex_reads(case: Case) -> Vec<Read> {
        use rdex::PeImage;
        let (file, _) = importer(case);
        let image = PeImage::load(&file).expect("the importer loads in rdex");
        let mut memory = remu64::memory::OwnedMemory::new();
        image.map_into(&mut memory).expect("the importer maps");
        let libraries = |imports: &[rdex::pe_imports::PeImport]| {
            let mut out: Vec<String> = Vec::new();
            for import in imports {
                if out.last() != Some(&import.library) {
                    out.push(import.library.clone());
                }
            }
            out
        };
        let entries = |found: &rdex::diagnostics::Diagnostics| {
            found
                .iter()
                .map(|e| (format!("{} {}", e.code, e.severity), e.subject.clone()))
                .collect::<Vec<_>>()
        };
        if case.delay {
            let (file_imports, file_found) =
                rdex::read_pe_delay_imports_with_diagnostics(&image).expect("the file door reads");
            let (memory_imports, memory_found) =
                rdex::read_pe_delay_imports_from_memory_with_diagnostics(&memory, image.base())
                    .expect("the memory door reads");
            vec![
                (libraries(&file_imports), entries(&file_found)),
                (libraries(&memory_imports), entries(&memory_found)),
            ]
        } else {
            let (file_imports, file_found) =
                rdex::read_pe_imports_with_diagnostics(&image).expect("the file door reads");
            let (memory_imports, notes) =
                rdex::read_pe_imports_from_memory_with_notes_typed(&memory, image.base())
                    .expect("the memory door reads");
            let mut memory_found = rdex::diagnostics::Diagnostics::new();
            for note in &notes {
                memory_found.push(rdex::diagnostics::Refusal::from(note));
            }
            vec![
                (libraries(&file_imports), entries(&file_found)),
                (libraries(&memory_imports), entries(&memory_found)),
            ]
        }
    }

    #[test]
    fn what_the_host_loader_does_with_a_descriptor_that_names_no_library() {
        if dump_fixture::skip_unless_windows_x64(STRICT) {
            return;
        }
        let identity = ntdll_identity();
        let mut measured = Vec::new();
        for case in Case::all() {
            let (code, lines, stdout) = run(case);
            assert_eq!(
                code,
                Some(0),
                "{}: the child exited {code:?}:\n{stdout}",
                case.name()
            );
            pin_the_host(case, &lines, &stdout);
            measured.push(format!("{} {lines:?}", case.name()));
            if case.walk {
                continue;
            }
            // rdex lists what the host bound, and names Z, in both backings.
            let host = bound_by_the_host(case, &lines);
            for (listed, found) in rdex_reads(case) {
                assert_eq!(
                    listed,
                    host,
                    "{}: rdex lists {listed:?}, the host bound {host:?}",
                    case.name()
                );
                let want: Vec<(String, String)> = if case.zero == Zero::None {
                    Vec::new()
                } else {
                    let (code, which) = if case.delay {
                        ("PE0122", "delay-load")
                    } else {
                        ("PE0121", "import")
                    };
                    vec![(
                        format!("{code} degraded"),
                        format!("{which} descriptor {}", case.position),
                    )]
                };
                assert_eq!(found, want, "{}", case.name());
            }
        }
        eprintln!(
            "import terminator oracle ({identity}): {} cases\n{}",
            measured.len(),
            measured.join("\n")
        );
    }
}
