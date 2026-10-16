//! What the Windows loader does with an import descriptor that names no
//! library, or has no `FirstThunk` — task R38.2, IMPORT-TERMINATOR-HOSTORACLE,
//! and its fix round 1 (PE32, review I2; a delay descriptor with no name and
//! no `RVA_BASED` attribute, review M7).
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
//! `DllNameRVA` or `ImportAddressTableRVA` zeroed, or its `DllNameRVA` and
//! its `Attributes` (no `RVA_BASED` bit: review M7), or its IAT and its
//! `Attributes` (the controller's fix-round-1 ruling). Every shape is built
//! twice, as a PE32+ image and as a PE32 one.
//!
//! # What is observed
//!
//! Each case runs in a **child process** — `win32_fixture/imports32.rs`,
//! built by one `rustc --target` call per width (`x86_64-pc-windows-msvc`,
//! and `i686-pc-windows-msvc` for the PE32 images, which only a WoW64
//! process can load) — so a loader that faults on a fixture is a finding,
//! the child's exit status, and not the end of the gate. The child prints
//! one line per observation; the parent pins them.
//!
//! - Normal imports, after `LoadLibraryExW(path, LOAD_WITH_ALTERED_SEARCH_PATH)`:
//!   success or the error; A's slot against `GetProcAddress`; whether
//!   `r38b.dll` and `r38c.dll` are loaded; B's slot against `GetProcAddress`
//!   in `r38b.dll`; Z's slot against the value the file holds.
//! - Delay imports, which the loader does not walk at load time: the load;
//!   then the OS's own resolver, `ResolveDelayLoadedAPI` on each slot's own
//!   descriptor (what `__delayLoadHelper2` hands the OS when it is called
//!   through that one slot), and `ResolveDelayLoadsFromDll(base,
//!   "r38b.dll")`, the OS's walk of the chain by library name (what
//!   `__HrLoadAllImportsForDll` does in MSVC's helper).
//!
//! The answer is the host's build's; the `ntdll` build and timestamp are
//! printed with it.
//!
//! Gate: `RDEX_REQUIRE_IMPORT_TERMINATOR_ORACLE=1` turns the
//! Windows-x86-64 skip into a failure, and a host that cannot build either
//! child (no `i686-pc-windows-msvc` target, say) into one too; `cargo xtask
//! gate` sets it.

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
    use std::process::Command;
    use std::sync::OnceLock;

    use crate::dump_fixture::{self, wide};
    use crate::pe_fixture::{
        DATA_RVA, DIRECTORY_IAT, Exported, Fixture, Library, RDATA_RVA, Section, TEXT_RVA, Wanted,
        build_delay_import_blob, build_export_blob, build_import_blob,
    };

    use super::STRICT;

    type Handle = *mut c_void;

    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> Handle;
    }

    /// Which field of Z is zero.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Zero {
        /// The control: Z intact, so the chain must reach B.
        None,
        Name,
        FirstThunk,
        Both,
        /// Delay-load only: `DllNameRVA` and `Attributes` (no `RVA_BASED`
        /// bit) zero, the IAT and name table intact — review M7.
        NameNoAttributes,
        /// Delay-load only: `ImportAddressTableRVA` and `Attributes` zero, the
        /// name and name table intact (fix round 1, the controller's ruling).
        IatNoAttributes,
    }

    /// One fixture shape.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Case {
        /// A PE32+ image (true) or a PE32 one (false).
        wide: bool,
        delay: bool,
        zero: Zero,
        /// Z's index in the chain: 0 (first) or 1 (between A and B).
        position: usize,
        /// Delay imports only: resolve through the OS's walk by library
        /// name (`ResolveDelayLoadsFromDll`) rather than one call through
        /// each slot (`ResolveDelayLoadedAPI`). Two children, so neither
        /// sees the other's snapped slot.
        walk: bool,
    }

    impl Case {
        fn name(self) -> String {
            format!(
                "{}-{}-{:?}-{}",
                if self.wide { "pe32+" } else { "pe32" },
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
            for wide in [true, false] {
                for (delay, walk) in [(false, false), (true, false), (true, true)] {
                    let mut zeros = vec![Zero::None, Zero::Name, Zero::FirstThunk, Zero::Both];
                    if delay {
                        zeros.push(Zero::NameNoAttributes);
                        zeros.push(Zero::IatNoAttributes);
                    }
                    for zero in zeros {
                        for position in [0, 1] {
                            out.push(Case {
                                wide,
                                delay,
                                zero,
                                position,
                                walk,
                            });
                        }
                    }
                }
            }
            out
        }

        /// The importer's preferred base; the two probe DLLs take their own,
        /// so none of the three is relocated.
        fn importer_base(self) -> u64 {
            if self.wide {
                0x1_8000_0000
            } else {
                0x1000_0000
            }
        }

        fn probe_bases(self) -> (u64, u64) {
            if self.wide {
                (0x1_8010_0000, 0x1_8020_0000)
            } else {
                (0x1010_0000, 0x1020_0000)
            }
        }

        fn slot_bytes(self) -> u32 {
            if self.wide { 8 } else { 4 }
        }

        fn fixture(self) -> Fixture {
            if self.wide {
                Fixture::x64()
            } else {
                Fixture::x86()
            }
        }
    }

    /// A fixture DLL exporting `R38Probe` (a `ret`), at its own base.
    fn probe_dll(case: Case, module: &'static str, base: u64) -> Vec<u8> {
        let exports = build_export_blob(
            RDATA_RVA,
            module,
            1,
            &[(Some("R38Probe"), Exported::Rva(TEXT_RVA))],
        );
        case.fixture()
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
        let width = case.slot_bytes();
        if !case.delay {
            let mut blob = build_import_blob(RDATA_RVA, width, &libraries);
            let at = case.position * 20;
            if matches!(case.zero, Zero::Name | Zero::Both) {
                blob.bytes[at + 12..at + 16].fill(0);
            }
            if matches!(case.zero, Zero::FirstThunk | Zero::Both) {
                blob.bytes[at + 16..at + 20].fill(0);
            }
            let slots = slots_of(case, &blob.slots, &blob.bytes, blob.rva);
            let file = case
                .fixture()
                .host_loadable()
                .image_base(case.importer_base())
                .section(Section::text(vec![0xC3; 0x10]))
                .imports(&blob)
                .directory(DIRECTORY_IAT, blob.iat_rva, blob.iat_size)
                .build();
            (file, slots)
        } else {
            let mut blob = build_delay_import_blob(RDATA_RVA, width, &libraries);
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
            let stub = case.importer_base() + u64::from(TEXT_RVA);
            for (_, _, iat) in &blob.slots {
                let at = (iat - blob.rva) as usize;
                blob.bytes[at..at + width as usize]
                    .copy_from_slice(&stub.to_le_bytes()[..width as usize]);
            }
            let at = case.position * 32;
            if matches!(case.zero, Zero::Name | Zero::Both | Zero::NameNoAttributes) {
                blob.bytes[at + 4..at + 8].fill(0);
            }
            if matches!(
                case.zero,
                Zero::FirstThunk | Zero::Both | Zero::IatNoAttributes
            ) {
                blob.bytes[at + 12..at + 16].fill(0);
            }
            if matches!(case.zero, Zero::NameNoAttributes | Zero::IatNoAttributes) {
                blob.bytes[at..at + 4].fill(0);
            }
            let slots = slots_of(case, &blob.slots, &blob.bytes, blob.rva);
            let file = case
                .fixture()
                .host_loadable()
                .image_base(case.importer_base())
                .section(Section::text(vec![0xC3; 0x10]))
                .delay_imports(&blob)
                .section(Section::data(vec![0; 0x40]))
                .build();
            (file, slots)
        }
    }

    fn slots_of(
        case: Case,
        slots: &[(&'static str, Wanted, u32)],
        bytes: &[u8],
        rva: u32,
    ) -> Vec<(&'static str, u32, u64)> {
        let width = case.slot_bytes() as usize;
        slots
            .iter()
            .map(|(library, _, slot)| {
                let at = (slot - rva) as usize;
                let mut value = [0u8; 8];
                value[..width].copy_from_slice(&bytes[at..at + width]);
                (*library, *slot, u64::from_le_bytes(value))
            })
            .collect()
    }

    fn module(name: &str) -> Handle {
        // SAFETY: NUL-terminated by `wide`.
        unsafe { GetModuleHandleW(wide(name).as_ptr()) }
    }

    /// The tag of a library in the child's lines.
    fn tag(library: &str) -> &'static str {
        match library {
            "KERNEL32.dll" => "a",
            "r38b.dll" => "b",
            _ => "z",
        }
    }

    // --- The children -------------------------------------------------------

    static CHILD64: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    static CHILD32: OnceLock<Result<PathBuf, String>> = OnceLock::new();

    fn scratch_root() -> PathBuf {
        PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("rdex-import-terminator-{}", std::process::id()))
    }

    fn build_child(target: &str, name: &str) -> Result<PathBuf, String> {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("win32_fixture")
            .join("imports32.rs");
        let dir = scratch_root();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let exe = dir.join(name);
        let output = Command::new("rustc")
            .args(["--edition", "2024"])
            .args(["--target", target])
            .arg("-O")
            .args(["-C", "debuginfo=0"])
            .args(["-C", "link-arg=/DEBUG:NONE"])
            .arg(&source)
            .arg("-o")
            .arg(&exe)
            .output()
            .map_err(|error| format!("rustc could not be run at all: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "rustc could not build the import-terminator child for {target}; `rustup target add {target}` for this repo's pinned toolchain is what it wants. rustc exited {} and said:\n{}{}",
                output.status,
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout),
            ));
        }
        Ok(exe)
    }

    /// The child for `case`'s width, or why there is none.
    fn child(case: Case) -> Result<&'static Path, &'static str> {
        let (cell, target, name) = if case.wide {
            (&CHILD64, "x86_64-pc-windows-msvc", "imports64.exe")
        } else {
            (&CHILD32, "i686-pc-windows-msvc", "imports32.exe")
        };
        match cell.get_or_init(|| build_child(target, name)) {
            Ok(exe) => Ok(exe.as_path()),
            Err(why) => Err(why.as_str()),
        }
    }

    /// Run `case` in a child of its width and parse its lines.
    fn run(exe: &Path, case: Case) -> (Option<i32>, BTreeMap<String, String>, String) {
        let dir = scratch_root().join(case.name());
        std::fs::create_dir_all(&dir).unwrap();
        let (file, slots) = importer(case);
        std::fs::write(dir.join("r38imp.dll"), file).unwrap();
        let (b_base, c_base) = case.probe_bases();
        std::fs::write(dir.join("r38b.dll"), probe_dll(case, "r38b.dll", b_base)).unwrap();
        std::fs::write(dir.join("r38c.dll"), probe_dll(case, "r38c.dll", c_base)).unwrap();
        let mode = match (case.delay, case.walk) {
            (false, _) => "normal",
            (true, false) => "call",
            (true, true) => "walk",
        };
        let index_of = |library: &str| {
            libraries(case.position)
                .iter()
                .position(|l| l.name == library)
                .unwrap()
        };
        // Z's slot is called only when it has an IAT (a slot at RVA 0 is the
        // headers), and last, so a resolver that faulted on it would still
        // have answered A and B.
        let z_iat_zeroed = matches!(
            case.zero,
            Zero::FirstThunk | Zero::Both | Zero::IatNoAttributes
        );
        let mut specs: Vec<(bool, String)> = slots
            .iter()
            .map(|(library, rva, value)| {
                let call = !(tag(library) == "z" && z_iat_zeroed);
                (
                    tag(library) == "z",
                    format!(
                        "{}:{rva:x}:{value:x}:{}:{}",
                        tag(library),
                        index_of(library),
                        u8::from(call)
                    ),
                )
            })
            .collect();
        specs.sort_by_key(|(is_z, _)| *is_z);
        let output = Command::new(exe)
            .arg(&dir)
            .arg(mode)
            .arg(format!("{RDATA_RVA:x}"))
            .args(specs.iter().map(|(_, s)| s))
            .output()
            .expect("the import-terminator child starts");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let lines = stdout
            .lines()
            .filter_map(|l| l.strip_prefix("R38 "))
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        (output.status.code(), lines, stdout)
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

    /// What the host did, pinned case by case (measured on this host's
    /// `ntdll`, printed beside it). The same at both widths.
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
        let name_zero = matches!(case.zero, Zero::Name | Zero::Both | Zero::NameNoAttributes);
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
                Zero::Name | Zero::NameNoAttributes => Some("false"),
                Zero::FirstThunk | Zero::Both | Zero::IatNoAttributes => None,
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
        let name = case.name();
        if case.delay {
            let (file_imports, file_found) = rdex::read_pe_delay_imports_with_diagnostics(&image)
                .unwrap_or_else(|e| panic!("{name}: the file door refuses: {e}"));
            let (memory_imports, memory_found) =
                rdex::read_pe_delay_imports_from_memory_with_diagnostics(&memory, image.base())
                    .unwrap_or_else(|e| panic!("{name}: the memory door refuses: {e}"));
            vec![
                (libraries(&file_imports), entries(&file_found)),
                (libraries(&memory_imports), entries(&memory_found)),
            ]
        } else {
            let (file_imports, file_found) = rdex::read_pe_imports_with_diagnostics(&image)
                .unwrap_or_else(|e| panic!("{name}: the file door refuses: {e}"));
            let (memory_imports, notes) =
                rdex::read_pe_imports_from_memory_with_notes_typed(&memory, image.base())
                    .unwrap_or_else(|e| panic!("{name}: the memory door refuses: {e}"));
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
        let strict = std::env::var(STRICT).as_deref() == Ok("1");
        let identity = ntdll_identity();
        // Every case first, printed, then pinned: one run shows every shape.
        let mut runs = Vec::new();
        let mut widths_run = [false, false];
        for case in Case::all() {
            let exe = match child(case) {
                Ok(exe) => exe,
                Err(why) => {
                    assert!(!strict, "{STRICT}=1 and {}: {why}", case.name());
                    eprintln!("import terminator oracle: {} skipped: {why}", case.name());
                    continue;
                }
            };
            widths_run[usize::from(case.wide)] = true;
            let (code, lines, stdout) = run(exe, case);
            runs.push((case, code, lines, stdout));
        }
        eprintln!(
            "import terminator oracle ({identity}): {} cases\n{}",
            runs.len(),
            runs.iter()
                .map(|(case, code, lines, _)| format!("{} exit {code:?} {lines:?}", case.name()))
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert!(
            !strict || widths_run == [true, true],
            "{STRICT}=1 and a width did not run: {widths_run:?} (PE32, PE32+)"
        );
        // The shapes each width measures, floored at the count measured on
        // 2026-10-16 (review of fix round 1, N2): 8 normal, 12 delay-call and
        // 12 delay-walk cases. A shape or a position dropped from `Case::all`
        // is a lost measurement, red here rather than a smaller green run.
        const CASES_PER_WIDTH: usize = 32;
        for (wide, label) in [(false, "PE32"), (true, "PE32+")] {
            let ran = runs.iter().filter(|(case, ..)| case.wide == wide).count();
            if ran == 0 && !strict {
                continue;
            }
            assert!(
                ran >= CASES_PER_WIDTH,
                "{label}: {ran} cases ran, below the floor of {CASES_PER_WIDTH}: a shape or a position was dropped"
            );
        }
        for (case, code, lines, stdout) in &runs {
            let case = *case;
            assert_eq!(
                *code,
                Some(0),
                "{}: the child exited {code:?}:\n{stdout}",
                case.name()
            );
            pin_the_host(case, lines, stdout);
            if case.walk {
                continue;
            }
            // rdex lists what the host bound, and names Z, in both backings.
            let host = bound_by_the_host(case, lines);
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
    }
}
