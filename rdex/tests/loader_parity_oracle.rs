//! Loader parity: `PeImage::load` and `read_pe_exports` accept what the
//! Windows loader accepts, measured against the loader itself — hardening
//! wave 5, task 8.
//!
//! # The finding this closes
//!
//! VectRE's first real input, `Engine.dll` (x86, nProtect-packed, 13,780
//! exports), loads on Windows — `LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)`
//! relocates it and `GetProcAddress` answers every ordinal — and `rdex`
//! refused it twice, both times by a rule the loader does not have: `object`
//! requires a relocation block's `SizeOfBlock` to be a multiple of four
//! (`ntdll` computes `(SizeOfBlock - 8) / 2` and requires nothing else), and
//! `object` resolves the export tables relative to the directory's slice
//! (the loader reads them by RVA, and this file's tables lie two megabytes
//! below its directory).
//!
//! # The principle, and how this file holds `rdex` to it
//!
//! For every PE structure `rdex` reads, the rule is the **Windows loader's**,
//! measured on the host. The implication this file checks is one-directional
//! and it is checked on real files: *the host loads it ⇒ we load it, and we
//! answer every ordinal and name the way `GetProcAddress` does.* The reverse
//! — we load it, the host refuses — is tallied separately with a ceiling of
//! zero, because a file we accept that the loader rejects is a rule we
//! invented.
//!
//! Three legs:
//!
//! 1. **x64, in-process.** Every `*.dll` under `System32` (bounded by
//!    `RDEX_LOADER_PARITY_LIMIT`, default 400, floor 300 mapped) plus every
//!    file under each `;`-separated directory in `RDEX_PE_CORPUS`.
//! 2. **x86, through an i686 child** (`win32_fixture/exports32.rs`, built
//!    like `seh32.rs`): a 64-bit process cannot load a PE32 image, so the
//!    child does, over `SysWOW64` and the same corpus. `Engine.dll` is
//!    measured here when `RDEX_PE_CORPUS` names its directory.
//! 3. **Leniency fixtures.** `pe_fixture::leniency_fixtures` builds one real
//!    DLL file per `LoadNote` code, and the host is asked at both bitnesses
//!    (through children of both widths, so a fault inside `GetProcAddress`
//!    is a measurement rather than a dead test process). **The verdict each
//!    fixture's doc comment carries was measured, not inferred**, and the
//!    test asserts exactly that.
//!
//! # Host requirements
//!
//! Windows on x86-64 with the `i686-pc-windows-msvc` target installed for the
//! pinned toolchain. `RDEX_REQUIRE_LOADER_PARITY_ORACLE=1` turns the skip into
//! a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about that.
//! `tests/` is a separate crate: calling the host's loader is the point.

mod host_files;
mod pe_fixture;

use std::sync::atomic::{AtomicUsize, Ordering};

/// The strict-mode variable; `cargo xtask gate` sets it.
const REQUIRE: &str = "RDEX_REQUIRE_LOADER_PARITY_ORACLE";

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var(REQUIRE).as_deref() == Ok("1"),
        "this host is not Windows on x86-64",
    )
}

/// The decision, with both inputs as arguments so the strict-mode panic can
/// be exercised on a host that genuinely is Windows.
fn oracle_check(capable: bool, strict: bool, why_not: &str) -> bool {
    if capable {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{REQUIRE}=1 but {why_not}: the loader-parity comparisons did not run, so nothing was checked against the Windows loader"
        );
    }
    eprintln!("skipping: {why_not}, so the Windows loader cannot be asked what it accepts");
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true, "a test reason"));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(ORACLE_SKIPPED.load(Ordering::Relaxed) > before);
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false, "a test reason"));
}

#[test]
fn a_capable_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true, "unused"));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_loader_parity_oracle_needs_a_windows_x86_64_host() {
    assert!(!host_can_run_the_oracle());
}

/// The fixtures build at both widths on every host, and each one is what
/// `PeImage` refuses or accepts by the loader's rule — the host-free half of
/// leg 3, so a host that cannot run the oracle still holds the parser to the
/// catalogue.
#[test]
fn every_leniency_fixture_carries_the_codes_it_was_built_for() {
    use rdex::{PeImage, read_pe_exports_with_notes};
    for is_64_bit in [true, false] {
        for fixture in pe_fixture::leniency_fixtures(is_64_bit) {
            let preferred = if is_64_bit {
                pe_fixture::PREFERRED_BASE_64
            } else {
                pe_fixture::PREFERRED_BASE_32
            };
            // The relocation fixtures (the ones with probes) are read away
            // from their base, where the table is walked; the export
            // fixtures carry no relocations and are read where they are.
            let moved = if fixture.probes.is_empty() {
                PeImage::load(&fixture.file)
            } else {
                PeImage::load_at(&fixture.file, preferred + 0x10_0000)
            };
            if let Some(want) = fixture.refused {
                let error = format!("{:#}", moved.expect_err("this fixture is refused by name"));
                assert!(error.contains(want), "fixture `{}`: {error}", fixture.name);
                continue;
            }
            let moved = moved.unwrap_or_else(|error| {
                panic!(
                    "fixture `{}` ({}-bit) refused: {error:#}",
                    fixture.name,
                    if is_64_bit { 64 } else { 32 }
                )
            });
            let mut codes: Vec<&str> = moved.load_notes().iter().map(|note| note.code()).collect();
            let (_, export_notes) = read_pe_exports_with_notes(&moved).unwrap_or_else(|error| {
                panic!("fixture `{}`: exports refused: {error:#}", fixture.name)
            });
            codes.extend(export_notes.iter().map(|note| note.code()));
            for code in fixture.codes {
                assert!(
                    codes.contains(code),
                    "fixture `{}` ({}-bit) was built to carry {code} and carries {codes:?}",
                    fixture.name,
                    if is_64_bit { 64 } else { 32 }
                );
            }
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Ties this module's `#[cfg]` to the gate's condition — see the
    /// `const _` at the end of the file.
    pub(super) const COMPILED: () = ();

    use std::collections::BTreeMap;
    use std::io::{BufRead, Write};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::OnceLock;

    use rdex::{
        LoadNote, PeExportTarget, PeImage, read_pe_exports_from_memory_with_notes,
        read_pe_exports_with_notes,
    };

    use crate::pe_fixture::{self, LeniencyFixture};

    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;
        unsafe extern "system" {
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *mut u8;
            pub fn GetLastError() -> u32;
            pub fn SetLastError(code: u32);
        }
    }

    const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x0000_0001;
    /// `ERROR_PROC_NOT_FOUND`.
    const ERROR_PROC_NOT_FOUND: u32 = 127;
    /// `GetProcAddress` by ordinal on a zero address-table slot.
    const ERROR_INVALID_ORDINAL: u32 = 182;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// What the host said to one `GetProcAddress`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum HostAnswer {
        /// An absolute address.
        Address(u64),
        /// `NULL`, with `GetLastError`.
        Null(u32),
        /// The process asked died before answering, with this exit status.
        Died(#[allow(dead_code)] i32),
    }

    /// One module the host has loaded, wherever that process is.
    trait HostModule {
        fn base(&self) -> u64;
        fn by_ordinal(&mut self, ordinal: u16) -> HostAnswer;
        fn by_name(&mut self, name: &str) -> HostAnswer;
    }

    // -----------------------------------------------------------------------
    // In-process: the x64 leg
    // -----------------------------------------------------------------------

    struct InProcess {
        handle: win32::Handle,
    }

    impl InProcess {
        /// `LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)`, or the error.
        fn load(path: &Path) -> Result<InProcess, u32> {
            // SAFETY: `wide` NUL-terminates; the handle is freed in `Drop`.
            let handle = unsafe {
                win32::LoadLibraryExW(
                    wide(&path.display().to_string()).as_ptr(),
                    core::ptr::null_mut(),
                    DONT_RESOLVE_DLL_REFERENCES,
                )
            };
            if handle.is_null() {
                // SAFETY: reading this thread's last error.
                return Err(unsafe { win32::GetLastError() });
            }
            Ok(InProcess { handle })
        }
    }

    impl Drop for InProcess {
        fn drop(&mut self) {
            // SAFETY: the handle came from `LoadLibraryExW` and is released
            // once.
            unsafe {
                win32::FreeLibrary(self.handle);
            }
        }
    }

    impl HostModule for InProcess {
        fn base(&self) -> u64 {
            self.handle as u64
        }
        fn by_ordinal(&mut self, ordinal: u16) -> HostAnswer {
            // SAFETY: an ordinal in the low word is the documented form.
            let address = unsafe {
                win32::SetLastError(0);
                win32::GetProcAddress(self.handle, ordinal as usize as *const u8)
            };
            answer(address)
        }
        fn by_name(&mut self, name: &str) -> HostAnswer {
            let name = std::ffi::CString::new(name).expect("export names carry no NUL");
            // SAFETY: a NUL-terminated name.
            let address = unsafe {
                win32::SetLastError(0);
                win32::GetProcAddress(self.handle, name.as_ptr().cast())
            };
            answer(address)
        }
    }

    fn answer(address: *mut u8) -> HostAnswer {
        if address.is_null() {
            // SAFETY: reading this thread's last error.
            HostAnswer::Null(unsafe { win32::GetLastError() })
        } else {
            HostAnswer::Address(address as u64)
        }
    }

    // -----------------------------------------------------------------------
    // Through a child: the x86 leg, and every fixture at both widths
    // -----------------------------------------------------------------------

    /// A child of one width, built once per test binary.
    struct ChildExe {
        exe: PathBuf,
    }

    static CHILD32: OnceLock<Result<ChildExe, String>> = OnceLock::new();
    static CHILD64: OnceLock<Result<ChildExe, String>> = OnceLock::new();

    fn scratch_directory() -> PathBuf {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("loader-parity-oracle");
        std::fs::create_dir_all(&root).expect("CARGO_TARGET_TMPDIR must be writable");
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let stale = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .map(|when| {
                        when.elapsed()
                            .map(|age| age > std::time::Duration::from_secs(600))
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                if stale {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        let mine = root.join(format!("run-{}", std::process::id()));
        std::fs::create_dir_all(&mine).expect("the per-run directory must be creatable");
        mine
    }

    /// Cross-compile `win32_fixture/exports32.rs` for `target`, the shape
    /// `seh32_host_oracle.rs` uses.
    fn build_child(target: &str, name: &str) -> Result<ChildExe, String> {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("win32_fixture")
            .join("exports32.rs");
        let exe = scratch_directory().join(name);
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
                "rustc could not build the exports child for {target}; `rustup target add {target}` for this repo's pinned toolchain is what it wants. rustc exited {} and said:\n{}{}",
                output.status,
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout),
            ));
        }
        Ok(ChildExe { exe })
    }

    fn child(is_64_bit: bool) -> Option<&'static ChildExe> {
        let (cell, target, name) = if is_64_bit {
            (&CHILD64, "x86_64-pc-windows-msvc", "exports64.exe")
        } else {
            (&CHILD32, "i686-pc-windows-msvc", "exports32.exe")
        };
        match cell.get_or_init(|| build_child(target, name)) {
            Ok(child) => Some(child),
            Err(reason) => {
                super::oracle_check(false, super::strict(), reason);
                None
            }
        }
    }

    /// One query batch to a child: the load, then every query, answered in
    /// order. The child is one process per module; a fault inside it is the
    /// process's exit status, reported as [`HostAnswer::Died`] for every
    /// unanswered query.
    struct ChildModule {
        base: u64,
        answers: Vec<String>,
        queries: Vec<String>,
        died: Option<i32>,
        reserved: Option<String>,
    }

    /// What a child said to the load alone.
    enum ChildLoad {
        Loaded(ChildModule),
        /// `GetLastError`, and the reserve line if one was asked for.
        Refused(u32, Option<String>),
        /// The child exited without saying whether it loaded: its exit
        /// code, and whether the watchdog killed it (fix round 1, L7).
        Died {
            code: Option<i32>,
            timed_out: bool,
        },
    }

    /// How long one child may take over one module before it is killed
    /// and recorded as `Died { timed_out: true }`.
    const CHILD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

    fn run_child(
        exe: &ChildExe,
        path: &Path,
        reserve: Option<(u64, u64)>,
        queries: Vec<String>,
    ) -> ChildLoad {
        let mut command = Command::new(&exe.exe);
        command.arg(path);
        if let Some((base, size)) = reserve {
            command
                .arg("reserve")
                .arg(format!("{base:#x}"))
                .arg(format!("{size:#x}"));
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the exports child starts");
        let mut stdin = child.stdin.take().expect("piped");
        let stdout = child.stdout.take().expect("piped");
        let sent = queries.clone();
        let writer = std::thread::spawn(move || {
            for query in &sent {
                if writeln!(stdin, "{query}").is_err() {
                    return;
                }
            }
            let _ = writeln!(stdin, "q");
        });
        // The reader runs on its own thread so this one can watch the clock:
        // a module whose load hangs would otherwise hang the leg.
        let reader = std::thread::spawn(move || {
            let mut lines = Vec::new();
            for line in std::io::BufReader::new(stdout).lines() {
                match line {
                    Ok(line) => lines.push(line),
                    Err(_) => break,
                }
            }
            lines
        });
        let started = std::time::Instant::now();
        let mut timed_out = false;
        let status = loop {
            if let Some(status) = child.try_wait().expect("the child is waited on") {
                break status;
            }
            if started.elapsed() > CHILD_TIMEOUT {
                timed_out = true;
                let _ = child.kill();
                break child.wait().expect("the killed child is waited on");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let lines = reader.join().expect("the reader thread ends with the pipe");
        let _ = writer.join();
        let mut lines = lines.into_iter();
        let mut reserved = None;
        let mut first = lines.next();
        if let Some(line) = &first
            && (line.starts_with("reserved") || line.starts_with("reserve-failed"))
        {
            reserved = Some(line.clone());
            first = lines.next();
        }
        let died = (!status.success()).then(|| status.code().unwrap_or(-1));
        if timed_out {
            return ChildLoad::Died {
                code: status.code(),
                timed_out: true,
            };
        }
        let Some(first) = first else {
            return ChildLoad::Died {
                code: status.code(),
                timed_out: false,
            };
        };
        if let Some(error) = first.strip_prefix("error ") {
            return ChildLoad::Refused(error.trim().parse().expect("an error code"), reserved);
        }
        let base = first
            .strip_prefix("base ")
            .unwrap_or_else(|| panic!("the child said `{first}` instead of a base"));
        let base = u64::from_str_radix(base.trim().trim_start_matches("0x"), 16).expect("hex");
        ChildLoad::Loaded(ChildModule {
            base,
            answers: lines.collect(),
            queries,
            died,
            reserved,
        })
    }

    impl ChildModule {
        fn answer_at(&self, index: usize) -> HostAnswer {
            match self.answers.get(index) {
                Some(line) => {
                    let mut words = line.split_whitespace();
                    let _kind = words.next();
                    match words.next() {
                        Some("NULL") => {
                            HostAnswer::Null(words.next().and_then(|w| w.parse().ok()).unwrap_or(0))
                        }
                        Some(hex) => HostAnswer::Address(
                            u64::from_str_radix(hex.trim_start_matches("0x"), 16).expect("hex"),
                        ),
                        None => panic!("the child answered `{line}` to `{}`", self.queries[index]),
                    }
                }
                None => HostAnswer::Died(self.died.unwrap_or(-1)),
            }
        }

        fn bytes_at(&self, index: usize) -> Option<Vec<u8>> {
            let line = self.answers.get(index)?;
            let hex = line.strip_prefix("b ")?.trim();
            Some(
                (0..hex.len() / 2)
                    .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
                    .collect(),
            )
        }
    }

    // -----------------------------------------------------------------------
    // The comparison
    // -----------------------------------------------------------------------

    /// What one module's comparison produced.
    #[derive(Default, Debug)]
    struct ModuleReport {
        ordinals_compared: usize,
        names_compared: usize,
        forwarders: usize,
        forwarders_unresolved: usize,
        zero_entries: usize,
        notes: Vec<LoadNote>,
        /// `(what, ours, host)` disagreements.
        mismatches: Vec<String>,
        /// Names the host could not find on a file carrying PE1008.
        unsorted_misses: usize,
        /// Host answers to entries carrying PE1006, `(ordinal, rva, answer)`.
        past_image: Vec<(u16, u32, HostAnswer)>,
    }

    /// The queries a module needs, in the order the answers come back.
    fn queries_for(exports: &[rdex::PeExport]) -> Vec<String> {
        let mut queries = Vec::new();
        for export in exports {
            queries.push(format!("o {}", export.ordinal));
        }
        // Every name, the aliases too (task R25.3).
        for export in exports {
            for name in export.names() {
                queries.push(format!("n {name}"));
            }
        }
        queries
    }

    /// Compare our reading of `file` (loaded at `base`) with the host's
    /// answers, `answers[i]` being the host's reply to `queries_for(..)[i]`.
    fn compare(
        label: &str,
        image: &PeImage,
        exports: &[rdex::PeExport],
        notes: &[LoadNote],
        base: u64,
        mut host: impl FnMut(usize) -> HostAnswer,
    ) -> ModuleReport {
        let mut report = ModuleReport {
            notes: notes.to_vec(),
            ..ModuleReport::default()
        };
        let size = image.size_of_image();
        let inside = |address: u64| address >= base && address < base + size;
        let unsorted = notes
            .iter()
            .any(|note| matches!(note, LoadNote::ExportNamesNotSorted { .. }));
        let past_image: BTreeMap<u16, u32> = notes
            .iter()
            .filter_map(|note| match note {
                LoadNote::ExportEntryOutsideImage { ordinal, rva } => Some((*ordinal, *rva)),
                _ => None,
            })
            .collect();

        let mut index = 0;
        for export in exports {
            let got = host(index);
            index += 1;
            report.ordinals_compared += 1;
            match &export.target {
                PeExportTarget::Address { rva } => {
                    if let Some(rva) = past_image.get(&export.ordinal) {
                        report.past_image.push((export.ordinal, *rva, got));
                        continue;
                    }
                    if *rva == 0 {
                        report.zero_entries += 1;
                        if !matches!(got, HostAnswer::Null(_)) {
                            report.mismatches.push(format!(
                                "{label}: ordinal {} is a zero entry and the host answered {got:?}",
                                export.ordinal
                            ));
                        }
                        continue;
                    }
                    let expected = base + u64::from(*rva);
                    if got != HostAnswer::Address(expected) {
                        report.mismatches.push(format!(
                            "{label}: ordinal {} is RVA {rva:#x} (VA {expected:#x}) to us and {got:?} to the host",
                            export.ordinal
                        ));
                    }
                }
                _ => {
                    report.forwarders += 1;
                    match got {
                        HostAnswer::Address(address) if inside(address) => {
                            report.mismatches.push(format!(
                                "{label}: ordinal {} forwards to another module to us, and the host answered {address:#x}, inside this one",
                                export.ordinal
                            ));
                        }
                        HostAnswer::Address(_) => {}
                        HostAnswer::Null(_) => report.forwarders_unresolved += 1,
                        HostAnswer::Died(code) => report.mismatches.push(format!(
                            "{label}: the host process died ({code:#x}) resolving forwarder ordinal {}",
                            export.ordinal
                        )),
                    }
                }
            }
        }
        for (export, name) in exports
            .iter()
            .flat_map(|export| export.names().map(move |name| (export, name)))
        {
            let got = host(index);
            index += 1;
            report.names_compared += 1;
            match &export.target {
                PeExportTarget::Address { rva } => {
                    if past_image.contains_key(&export.ordinal) {
                        continue;
                    }
                    let expected = base + u64::from(*rva);
                    if got == HostAnswer::Address(expected) {
                        continue;
                    }
                    if unsorted && matches!(got, HostAnswer::Null(_)) {
                        report.unsorted_misses += 1;
                        continue;
                    }
                    report.mismatches.push(format!(
                        "{label}: `{name}` is RVA {rva:#x} (VA {expected:#x}) to us and {got:?} to the host"
                    ));
                }
                _ => match got {
                    HostAnswer::Address(address) if inside(address) => {
                        report.mismatches.push(format!(
                            "{label}: `{name}` forwards to another module to us, and the host answered {address:#x}, inside this one"
                        ));
                    }
                    HostAnswer::Died(code) => report.mismatches.push(format!(
                        "{label}: the host process died ({code:#x}) resolving forwarder `{name}`"
                    )),
                    _ => {}
                },
            }
        }
        report
    }

    // -----------------------------------------------------------------------
    // The corpus
    // -----------------------------------------------------------------------

    /// `IMAGE_FILE_HEADER.Machine` of a file, or `None` for anything that is
    /// not shaped like a PE at all — the corpus holds every file in its
    /// directories, Unreal packages and logs included.
    fn machine_of(file: &[u8]) -> Option<u16> {
        if file.len() < 0x40 || &file[..2] != b"MZ" {
            return None;
        }
        let e_lfanew = u32::from_le_bytes(file[0x3c..0x40].try_into().ok()?) as usize;
        if e_lfanew + 6 > file.len() || &file[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
            return None;
        }
        Some(u16::from_le_bytes(
            file[e_lfanew + 4..e_lfanew + 6].try_into().ok()?,
        ))
    }

    const MACHINE_AMD64: u16 = 0x8664;
    const MACHINE_I386: u16 = 0x14c;

    /// Two x64 modules the in-process leg always compares, whatever
    /// `RDEX_LOADER_PARITY_LIMIT` cuts the directory listing to — the two
    /// with the most forwarders and the most names in `System32`, and the
    /// two `structure_census.rs` attributes this oracle's share of the PE
    /// sample to. Both are loaded in every process already, so
    /// `LoadLibraryExW` hands back the live module; its export directory
    /// is the file's, relocations never touch it.
    const REFERENCE_MODULES: &[&str] = &[
        "C:\\Windows\\System32\\kernel32.dll",
        "C:\\Windows\\System32\\ntdll.dll",
    ];

    /// The system directory's `*.dll`, sorted by name, the first
    /// `RDEX_LOADER_PARITY_LIMIT` of them (default 400).
    fn system_dlls(directory: &str) -> Vec<PathBuf> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let limit: usize = std::env::var("RDEX_LOADER_PARITY_LIMIT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(400);
        let mut paths: Vec<PathBuf> = std::fs::read_dir(Path::new(&root).join(directory))
            .expect("the system directory is readable")
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
            })
            .collect();
        paths.sort_by_key(|path| path.file_name().map(|n| n.to_string_lossy().to_lowercase()));
        paths.truncate(limit);
        paths
    }

    /// Every file under every directory `RDEX_PE_CORPUS` names.
    fn corpus_files() -> Vec<PathBuf> {
        let Ok(value) = std::env::var("RDEX_PE_CORPUS") else {
            return Vec::new();
        };
        let mut paths = Vec::new();
        for directory in value.split(';').filter(|d| !d.trim().is_empty()) {
            let entries = std::fs::read_dir(directory.trim()).unwrap_or_else(|error| {
                panic!("RDEX_PE_CORPUS names `{directory}`, which cannot be read: {error}")
            });
            let mut here: Vec<PathBuf> = entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.is_file())
                .collect();
            here.sort();
            paths.extend(here);
        }
        paths
    }

    /// A missing native reply is not a Windows refusal and cannot raise the
    /// refusal count. The existing watchdog exemption applies only to a real
    /// timeout. An unexpected exit on a file we accept still fails the gate.
    #[derive(Default)]
    struct LoadFailures {
        refused: BTreeMap<u32, Vec<String>>,
        no_verdict: Vec<String>,
        unexpected: Vec<String>,
    }

    impl LoadFailures {
        fn record(&mut self, name: &str, failure: LoadFailure, ours_accepts: bool) {
            match failure {
                LoadFailure::Refused(code) => {
                    self.refused.entry(code).or_default().push(name.to_owned());
                    if ours_accepts {
                        self.unexpected
                            .push(format!("{name} (GetLastError {code})"));
                    }
                }
                LoadFailure::NoVerdict { code, timed_out } => {
                    let reason = format!("{name} (exit code {code:?}, timed out: {timed_out})");
                    if ours_accepts && !timed_out {
                        self.unexpected.push(reason.clone());
                    }
                    self.no_verdict.push(reason);
                }
            }
        }
    }

    /// The tally of one corpus leg.
    #[derive(Default)]
    struct Tally {
        seen: usize,
        not_a_pe: usize,
        other_bitness: usize,
        /// The files that could not be read (task HOSTREAD).
        unread: crate::host_files::HostFiles,
        load_failures: LoadFailures,
        /// .NET images: the host maps them, `PeImage` refuses them by
        /// design (`check_not_managed`) — counted by name, not a broken
        /// implication.
        managed: Vec<String>,
        /// Images with no relocations (or `RELOCS_STRIPPED`) that the host
        /// mapped **away from their preferred base anyway**, unrelocated —
        /// resource-only DLLs mostly. `PeImage::load_at` refuses to map
        /// such an image wrong; the exports are RVAs either way, so they
        /// are compared through the preferred-base load. Counted by name:
        /// a loader leniency outside this task's catalogue (wave 6 task 1).
        unrelocatable_mapped_elsewhere: Vec<String>,
        mapped: usize,
        ordinals: usize,
        names: usize,
        forwarders: usize,
        forwarders_unresolved: usize,
        zero_entries: usize,
        unsorted_misses: usize,
        past_image: Vec<String>,
        notes: BTreeMap<&'static str, usize>,
        /// Files a note appeared in, by code.
        notes_files: BTreeMap<&'static str, Vec<String>>,
        mismatches: Vec<String>,
        /// The host loaded and we refused: the implication broken.
        we_refused: Vec<String>,
        corpus_seen: Vec<String>,
        /// Every `RDEX_PE_CORPUS` file the host mapped and this leg compared,
        /// with how many exports it carries: the tally line the report
        /// quotes by name (`Engine.dll` 13,780; `clmods.dll` 0).
        corpus_compared: BTreeMap<String, usize>,
        max_blocks: usize,
    }

    impl Tally {
        fn absorb(&mut self, name: &str, blocks: usize, report: &ModuleReport) {
            self.mapped += 1;
            self.ordinals += report.ordinals_compared;
            self.names += report.names_compared;
            self.forwarders += report.forwarders;
            self.forwarders_unresolved += report.forwarders_unresolved;
            self.zero_entries += report.zero_entries;
            self.unsorted_misses += report.unsorted_misses;
            for (ordinal, rva, got) in &report.past_image {
                self.past_image.push(format!(
                    "{name}: ordinal {ordinal} RVA {rva:#x} -> host {got:?}"
                ));
            }
            let mut codes: Vec<&'static str> = report.notes.iter().map(|n| n.code()).collect();
            codes.sort_unstable();
            codes.dedup();
            for code in codes {
                *self.notes.entry(code).or_default() += 1;
                self.notes_files
                    .entry(code)
                    .or_default()
                    .push(name.to_string());
            }
            self.max_blocks = self.max_blocks.max(blocks);
            self.mismatches.extend(report.mismatches.iter().cloned());
        }

        fn print(&self, leg: &str) {
            eprintln!(
                "loader-parity {leg}: {} files seen ({} not a PE, {} the other bitness, {}), {} mapped by the host and compared, {} refused by the host, {} without a host load verdict, {} .NET images refused by design, {} unrelocatable images the host mapped away from their base; {} ordinals and {} names compared with GetProcAddress, {} forwarders ({} the host left unresolved), {} zero entries, {} name misses on unsorted tables, {} entries past the image; most relocation blocks in one file {} (MAX_RELOCATION_BLOCKS {})",
                self.seen,
                self.not_a_pe,
                self.other_bitness,
                self.unread.summary(),
                self.mapped,
                self.load_failures
                    .refused
                    .values()
                    .map(Vec::len)
                    .sum::<usize>(),
                self.load_failures.no_verdict.len(),
                self.managed.len(),
                self.unrelocatable_mapped_elsewhere.len(),
                self.ordinals,
                self.names,
                self.forwarders,
                self.forwarders_unresolved,
                self.zero_entries,
                self.unsorted_misses,
                self.past_image.len(),
                self.max_blocks,
                rdex::MAX_RELOCATION_BLOCKS,
            );
            for (code, files) in &self.load_failures.refused {
                eprintln!(
                    "  host refused {} file(s) with GetLastError {code}: {}",
                    files.len(),
                    files.join(", ")
                );
            }
            for reason in &self.load_failures.no_verdict {
                eprintln!("  no host load verdict: {reason}");
            }
            if self.unread.count() > 0 || !self.unread.cured().is_empty() {
                eprintln!("  {}", self.unread.report());
            }
            if !self.managed.is_empty() {
                eprintln!("  .NET, refused by design: {}", self.managed.join(", "));
            }
            if !self.unrelocatable_mapped_elsewhere.is_empty() {
                eprintln!(
                    "  no relocations, mapped away from base by the host, compared at the preferred base: {}",
                    self.unrelocatable_mapped_elsewhere.join(", ")
                );
            }
            for (code, count) in &self.notes {
                eprintln!(
                    "  {code}: {count} file(s): {}",
                    self.notes_files[code].join(", ")
                );
            }
            for line in &self.past_image {
                eprintln!("  past-image entry: {line}");
            }
            if !self.corpus_seen.is_empty() {
                eprintln!(
                    "  RDEX_PE_CORPUS files this leg saw: {}",
                    self.corpus_seen.join(", ")
                );
            }
            if !self.corpus_compared.is_empty() {
                eprintln!(
                    "  RDEX_PE_CORPUS files the host mapped and this leg compared: {}",
                    self.corpus_compared
                        .iter()
                        .map(|(name, exports)| format!("{name} ({exports} exports)"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
    }

    /// Reported base and per-query answers, or the observed reason no base was returned.
    type HostLoad = Result<(u64, Box<dyn FnMut(usize) -> HostAnswer>), LoadFailure>;

    fn child_answers(load: ChildLoad) -> HostLoad {
        let (_, result) = observe_load(load);
        let module = result?;
        Ok((module.base, Box::new(move |index| module.answer_at(index))))
    }

    fn run_leg(
        paths: &[PathBuf],
        corpus: &[PathBuf],
        machine: u16,
        mut load: impl FnMut(&Path, Vec<String>) -> HostLoad,
    ) -> Tally {
        let mut tally = Tally::default();
        for (path, from_corpus) in paths
            .iter()
            .map(|p| (p, false))
            .chain(corpus.iter().map(|p| (p, true)))
        {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            tally.seen += 1;
            let Some(file) = tally.unread.read(path) else {
                continue;
            };
            match machine_of(&file) {
                None => {
                    tally.not_a_pe += 1;
                    continue;
                }
                Some(m) if m != machine => {
                    tally.other_bitness += 1;
                    continue;
                }
                Some(_) => {}
            }
            if from_corpus {
                tally.corpus_seen.push(name.clone());
            }
            // Our reading first, at the preferred base, so a host refusal
            // of a file we accept can be counted.
            let ours_preferred = PeImage::load(&file).and_then(|image| {
                read_pe_exports_with_notes(&image).map(|(exports, notes)| (image, exports, notes))
            });
            let queries = match &ours_preferred {
                Ok((_, exports, _)) => queries_for(exports),
                Err(_) => Vec::new(),
            };
            let (base, mut host) = match load(path, queries) {
                Ok(loaded) => loaded,
                Err(error) => {
                    tally
                        .load_failures
                        .record(&name, error, ours_preferred.is_ok());
                    continue;
                }
            };
            // The host loaded it: the implication.
            let (image, exports, notes) = match PeImage::load_at(&file, base) {
                Ok(image) => match read_pe_exports_with_notes(&image) {
                    Ok((exports, mut notes)) => {
                        notes.extend(image.load_notes().iter().cloned());
                        (image, exports, notes)
                    }
                    Err(error) => {
                        tally.we_refused.push(format!(
                            "{name}: the host mapped it and read_pe_exports refused: {error:#}"
                        ));
                        continue;
                    }
                },
                Err(error) => {
                    let message = format!("{error:#}");
                    if message.contains(".NET/CLI image") {
                        tally.managed.push(name.clone());
                        continue;
                    }
                    match &ours_preferred {
                        Ok((image, exports, notes)) if !image.is_relocatable() => {
                            tally.unrelocatable_mapped_elsewhere.push(name.clone());
                            (image.clone(), exports.clone(), notes.clone())
                        }
                        _ => {
                            tally.we_refused.push(format!(
                                "{name}: the host mapped it at {base:#x} and PeImage::load_at refused: {message}"
                            ));
                            continue;
                        }
                    }
                }
            };
            // The queries were built from the preferred-base reading; the
            // export list is base-independent, so they match this one.
            if let Ok((_, at_preferred, _)) = &ours_preferred {
                assert_eq!(
                    at_preferred, &exports,
                    "{name}: the export list depends on the base it was read at"
                );
            }
            if from_corpus {
                tally.corpus_compared.insert(name.clone(), exports.len());
            }
            let report = compare(&name, &image, &exports, &notes, base, &mut *host);
            tally.absorb(&name, image.relocation_blocks_walked(), &report);
        }
        tally
    }

    fn assert_leg(tally: &Tally, leg: &str, floor: usize) {
        tally.print(leg);
        assert!(
            tally.we_refused.is_empty(),
            "{leg}: the Windows loader mapped {} file(s) that rdex refused — the implication this oracle exists for:\n{}",
            tally.we_refused.len(),
            tally.we_refused.join("\n")
        );
        assert!(
            tally.mismatches.is_empty(),
            "{leg}: {} export(s) where rdex and GetProcAddress disagree:\n{}",
            tally.mismatches.len(),
            tally
                .mismatches
                .iter()
                .take(40)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert!(
            tally.load_failures.unexpected.is_empty(),
            "{leg}: {} file(s) that rdex loads had a native refusal or an unexpected missing verdict (ceiling 0): {}",
            tally.load_failures.unexpected.len(),
            tally.load_failures.unexpected.join(", ")
        );
        assert!(
            tally.mapped >= floor,
            "{leg}: only {} modules were mapped by the host and compared; the floor is {floor}; {}",
            tally.mapped,
            tally.unread.report()
        );
        assert!(
            tally.max_blocks < rdex::MAX_RELOCATION_BLOCKS as usize / 2,
            "{leg}: a corpus file walked {} relocation blocks, within a factor of two of MAX_RELOCATION_BLOCKS; the ceiling is about to become a refusal of a real file",
            tally.max_blocks
        );
    }

    /// **Leg 1.** Every x64 DLL under `System32` (bounded) and the corpus,
    /// through the x64 child — one process per module, so a module whose
    /// name table faults inside `GetProcAddress` costs one child, not the
    /// leg (fix round 1, L1). The reference modules alone are asked
    /// in-process, through `InProcess`, because they are already here.
    #[test]
    fn x64_corpus_every_module_the_host_loads_is_read_as_get_proc_address_reads_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let Some(exe) = child(true) else {
            return;
        };
        let mut paths: Vec<PathBuf> = REFERENCE_MODULES.iter().map(PathBuf::from).collect();
        for path in system_dlls("System32") {
            if !paths.iter().any(|p| {
                p.file_name().map(|n| n.to_ascii_lowercase())
                    == path.file_name().map(|n| n.to_ascii_lowercase())
            }) {
                paths.push(path);
            }
        }
        let corpus = corpus_files();
        let tally = run_leg(&paths, &corpus, MACHINE_AMD64, |path, queries| {
            if !REFERENCE_MODULES
                .iter()
                .any(|reference| Path::new(reference) == path)
            {
                return child_answers(run_child(exe, path, None, queries));
            }
            let mut module = InProcess::load(path).map_err(LoadFailure::Refused)?;
            let base = module.base();
            let answers: Vec<HostAnswer> = queries
                .iter()
                .map(|query| {
                    let (kind, rest) = query.split_once(' ').unwrap();
                    match kind {
                        "o" => module.by_ordinal(rest.parse().unwrap()),
                        "n" => module.by_name(rest),
                        _ => unreachable!(),
                    }
                })
                .collect();
            Ok((base, Box::new(move |index| answers[index])))
        });
        assert_leg(&tally, "x64 (x64 child)", 300);
    }

    /// **Leg 2.** Every x86 DLL under `SysWOW64` (bounded) and the corpus,
    /// through the i686 child. `Engine.dll` and `clmods.dll` are here when
    /// `RDEX_PE_CORPUS` names their directory, and the tally prints what it
    /// saw, by name, with each file's export count.
    #[test]
    fn x86_corpus_every_module_the_host_loads_is_read_as_get_proc_address_reads_it() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let Some(exe) = child(false) else {
            return;
        };
        let paths = system_dlls("SysWOW64");
        let corpus = corpus_files();
        let tally = run_leg(&paths, &corpus, MACHINE_I386, |path, queries| {
            child_answers(run_child(exe, path, None, queries))
        });
        assert_leg(&tally, "x86 (i686 child)", 300);
        if tally
            .corpus_seen
            .iter()
            .any(|name| name.eq_ignore_ascii_case("Engine.dll"))
        {
            assert!(
                tally
                    .notes_files
                    .get("PE1001")
                    .is_some_and(|files| files.iter().any(|f| f == "Engine.dll")),
                "Engine.dll was compared and carried no PE1001: its unaligned blocks are the finding this task closes"
            );
            assert!(
                tally
                    .notes_files
                    .get("PE1004")
                    .is_some_and(|files| files.iter().any(|f| f == "Engine.dll")),
                "Engine.dll was compared and carried no PE1004"
            );
            assert_eq!(
                tally.corpus_compared.get("Engine.dll").copied(),
                Some(13_780),
                "Engine.dll: the host loads it and GetProcAddress answers 13,780 exports"
            );
        }
        // The second corpus name (plan amendment d175a40): no export
        // directory at all (rva 0, size 0), five virtual-only sections the
        // loader maps zero-filled, 144 aligned relocation blocks. It must be
        // loaded, read as zero exports, and trip no rule the host lacks.
        if tally
            .corpus_seen
            .iter()
            .any(|name| name.eq_ignore_ascii_case("clmods.dll"))
        {
            assert_eq!(
                tally.corpus_compared.get("clmods.dll").copied(),
                Some(0),
                "clmods.dll: the host loads it and it has no export directory, so read_pe_exports answers an empty list; refused: {:?}",
                tally.we_refused
            );
        }
    }

    // -----------------------------------------------------------------------
    // Leg 4 (step 3 iv): the two readers over the whole corpus
    // -----------------------------------------------------------------------

    /// `read_pe_exports` on the file against `read_pe_exports_from_memory`
    /// on the same image mapped into an `OwnedMemory` at the host's base —
    /// the same core over two backings, so what this catches is the
    /// *backings* diverging: page-boundary reads, `SizeOfImage` against the
    /// mapping's length. Both bitnesses, every corpus file `PeImage` loads.
    #[test]
    fn both_export_readers_agree_entry_for_entry_over_the_corpus() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        use remu64::memory::OwnedMemory;
        let mut compared = 0usize;
        let mut entries = 0usize;
        let mut with_notes = 0usize;
        let mut disagreements = Vec::new();
        let mut unmappable = Vec::new();
        let mut unread = crate::host_files::HostFiles::new();
        for path in system_dlls("System32")
            .into_iter()
            .chain(system_dlls("SysWOW64"))
            .chain(corpus_files())
        {
            let Some(file) = unread.read(&path) else {
                continue;
            };
            if machine_of(&file).is_none() {
                continue;
            }
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            let Ok(image) = PeImage::load(&file) else {
                continue;
            };
            let from_file = match read_pe_exports_with_notes(&image) {
                Ok(read) => read,
                Err(_) => continue,
            };
            // One region per section with the section's rights and the
            // gaps unmapped — the backing a dump or a `PeProcess` presents,
            // so a table straddling two sections or a name in a section
            // without READ is what this differential can see (fix round 1,
            // L2). An image `map_into` cannot place (a `SizeOfImage` that is
            // not page-aligned, say) is skipped by name, never unwrapped.
            let mut memory = OwnedMemory::new();
            if let Err(error) = image.map_into(&mut memory) {
                unmappable.push(format!("{name}: {error:#}"));
                continue;
            }
            let from_memory = read_pe_exports_from_memory_with_notes(&memory, image.base())
                .unwrap_or_else(|error| {
                    panic!(
                        "{name}: the file reader answered and the memory reader refused: {error:#}"
                    )
                });
            if from_file != from_memory {
                disagreements.push(format!(
                    "{name}: {} entries / {} notes from the file, {} / {} from memory",
                    from_file.0.len(),
                    from_file.1.len(),
                    from_memory.0.len(),
                    from_memory.1.len()
                ));
            }
            compared += 1;
            entries += from_file.0.len();
            if !from_file.1.is_empty() {
                with_notes += 1;
            }
        }
        eprintln!(
            "loader-parity readers: {compared} images, {entries} export entries, {with_notes} images with notes — the file reader and the memory reader agree entry for entry and note for note ({}); {} image(s) map_into could not place: {}",
            unread.summary(),
            unmappable.len(),
            unmappable.join(", ")
        );
        assert!(disagreements.is_empty(), "{disagreements:?}");
        assert!(
            compared >= 600,
            "only {compared} images compared; the floor is 600; {}",
            unread.report()
        );
    }

    // -----------------------------------------------------------------------
    // Leg 3: the leniency fixtures, host-measured
    // -----------------------------------------------------------------------

    /// A loader refusal is a Windows error. A child that emitted no loader
    /// verdict has no such error; preserve the status and watchdog evidence.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum LoadFailure {
        Refused(u32),
        NoVerdict { code: Option<i32>, timed_out: bool },
    }

    fn observe_load(child: ChildLoad) -> (Option<String>, Result<ChildModule, LoadFailure>) {
        match child {
            ChildLoad::Loaded(mut module) => (module.reserved.take(), Ok(module)),
            ChildLoad::Refused(error, reserved) => (reserved, Err(LoadFailure::Refused(error))),
            ChildLoad::Died { code, timed_out } => {
                (None, Err(LoadFailure::NoVerdict { code, timed_out }))
            }
        }
    }

    #[test]
    fn corpus_watchdog_exemption_is_not_a_windows_error_code() {
        let mut tally = LoadFailures::default();
        for code in [0, 193, u32::MAX - 1, u32::MAX] {
            let error = LoadFailure::Refused(code);
            tally.record("accepted here", error, true);
            tally.record("refused here", error, false);
            assert_eq!(tally.refused[&code], ["accepted here", "refused here"]);
        }
        assert_eq!(tally.unexpected.len(), 4);
        for timed_out in [false, true] {
            for accepted in [false, true] {
                tally.record(
                    "missing",
                    LoadFailure::NoVerdict {
                        code: Some(0),
                        timed_out,
                    },
                    accepted,
                );
            }
        }
        assert_eq!(tally.refused.len(), 4);
        assert_eq!(tally.no_verdict.len(), 4);
        assert_eq!(tally.unexpected.len(), 5);
        assert!(tally.unexpected[4].contains("timed out: false"));
    }

    #[test]
    fn child_status_is_not_a_windows_loader_refusal() {
        let module = ChildModule {
            base: 17,
            answers: Vec::new(),
            queries: Vec::new(),
            died: None,
            reserved: Some("reserved".into()),
        };
        let (reserved, loaded) = observe_load(ChildLoad::Loaded(module));
        assert_eq!(reserved.as_deref(), Some("reserved"));
        assert_eq!(loaded.unwrap().base, 17);
        for code in [0, 193, u32::MAX - 1, u32::MAX] {
            let (reserved, refused) =
                observe_load(ChildLoad::Refused(code, Some("reserved".into())));
            assert_eq!(reserved.as_deref(), Some("reserved"));
            assert_eq!(refused.err(), Some(LoadFailure::Refused(code)));
        }
        for (code, timed_out) in [
            (None, false),
            (Some(0), false),
            (Some(-1), false),
            (Some(37), false),
            (Some(37), true),
        ] {
            let (reserved, missing) = observe_load(ChildLoad::Died { code, timed_out });
            assert_eq!(reserved, None);
            assert_eq!(
                missing.err(),
                Some(LoadFailure::NoVerdict { code, timed_out })
            );
        }
    }

    /// What the host did with one fixture, at one width.
    #[derive(Debug)]
    struct Measured {
        reserved: Option<String>,
        /// The reported base or the reason no base was obtained.
        load: Result<u64, LoadFailure>,
        ordinals: Vec<(u16, HostAnswer)>,
        names: Vec<(String, HostAnswer)>,
        /// `(rva, host bytes, our bytes)`.
        probes: Vec<(u32, Option<Vec<u8>>, Vec<u8>)>,
        /// Our exports at the host's base, `(ordinal, name, target)`.
        exports: Vec<rdex::PeExport>,
        /// Our refusal of the file away from its preferred base, if any.
        refused: Option<String>,
        notes: Vec<String>,
    }

    fn measure(fixture: &LeniencyFixture, is_64_bit: bool, exe: &ChildExe, dir: &Path) -> Measured {
        let bits = if is_64_bit { 64 } else { 32 };
        let path = dir.join(format!("{}-{bits}.dll", fixture.name));
        std::fs::write(&path, &fixture.file).unwrap();
        let preferred = if is_64_bit {
            pe_fixture::PREFERRED_BASE_64
        } else {
            pe_fixture::PREFERRED_BASE_32
        };
        let mut queries: Vec<String> = fixture.ordinals.clone().map(|o| format!("o {o}")).collect();
        queries.extend(fixture.names.iter().map(|n| format!("n {n}")));
        queries.extend(
            fixture
                .probes
                .iter()
                .map(|(rva, len)| format!("b {rva:#x} {len}")),
        );
        // The relocation fixtures reserve their preferred base first, so
        // the loader has to relocate and therefore has to read the table.
        let reserve = (!fixture.probes.is_empty()).then_some((preferred, 0x10_0000));
        let (reserved, observation) = observe_load(run_child(exe, &path, reserve, queries));
        let load = observation
            .as_ref()
            .map(|module| module.base)
            .map_err(|reason| *reason);
        let module = observation.ok();
        let mut measured = Measured {
            reserved,
            load,
            ordinals: Vec::new(),
            names: Vec::new(),
            probes: Vec::new(),
            exports: Vec::new(),
            refused: None,
            notes: Vec::new(),
        };
        let base = load.unwrap_or(preferred + 0x10_0000);
        match PeImage::load_at(&fixture.file, base) {
            Err(error) => measured.refused = Some(format!("{error:#}")),
            Ok(image) => {
                measured.notes = image.load_notes().iter().map(|n| n.to_string()).collect();
                match read_pe_exports_with_notes(&image) {
                    Ok((exports, notes)) => {
                        measured.notes.extend(notes.iter().map(|n| n.to_string()));
                        measured.exports = exports;
                    }
                    Err(error) => measured.refused = Some(format!("exports: {error:#}")),
                }
                if let Some(module) = &module {
                    let mut index = 0;
                    for ordinal in fixture.ordinals.clone() {
                        measured.ordinals.push((ordinal, module.answer_at(index)));
                        index += 1;
                    }
                    for name in &fixture.names {
                        measured
                            .names
                            .push((name.to_string(), module.answer_at(index)));
                        index += 1;
                    }
                    for (rva, len) in &fixture.probes {
                        let host = module.bytes_at(index);
                        index += 1;
                        let ours = image
                            .image()
                            .get(*rva as usize..(*rva + *len) as usize)
                            .unwrap()[..]
                            .to_vec();
                        measured.probes.push((*rva, host, ours));
                    }
                }
            }
        }
        measured
    }

    /// What the host was measured to do, per fixture, and what this file
    /// asserts. Every entry here was **read off the printout** of this
    /// test on 2026-09-18 (Windows 11 Pro 10.0.26200), at both widths.
    enum Verdict {
        /// `LoadLibraryExW` succeeds; every ordinal answers `base + rva`
        /// (the entry past the image included — no bounds check); every
        /// name answers as `names` says; every probed byte range holds
        /// what our load holds.
        Loads {
            names: &'static [(&'static str, Expect)],
            /// The host relocated it (the preferred base was reserved), so
            /// the probes measure `ntdll`'s arithmetic against ours.
            relocated: bool,
        },
        /// `LoadLibraryExW` fails with these codes at 64 and 32 bits, and
        /// `PeImage::load_at` refuses the file naming `refused`.
        Refused { x64: u32, x86: u32 },
    }

    #[derive(Clone, Copy)]
    enum Expect {
        /// `base + rva`, our RVA for that name.
        AtRva,
        /// `NULL` with this `GetLastError`.
        Null(u32),
        /// The asking process dies with `STATUS_ACCESS_VIOLATION`.
        Dies,
    }

    const STATUS_ACCESS_VIOLATION: i32 = 0xC000_0005u32 as i32;

    fn verdict(name: &str) -> Verdict {
        use Expect::*;
        match name {
            // Relocated by the host, block of 0xa bytes read as one entry:
            // the pointer at DATA_RVA moved by the delta on both sides.
            "unaligned_block" => Verdict::Loads {
                names: &[],
                relocated: true,
            },
            // The zero SizeOfBlock is not a terminator. With 0xff bytes after
            // it the x64 loader refuses the file (ERROR_BAD_EXE_FORMAT) and
            // the x86 loader faults inside its walk (ERROR_NOACCESS); with
            // zeros after it both fault (ERROR_NOACCESS) — the x64 loader
            // reads the 0xff header as an impossible block and stops, and
            // reads zero headers as blocks of underflowed size and walks on
            // until it faults.
            "size_zero_terminator" => Verdict::Refused { x64: 193, x86: 998 },
            "size_zero_then_zeros" => Verdict::Refused { x64: 998, x86: 998 },
            "tables_below_directory" | "name_zero" | "entry_past_image" => Verdict::Loads {
                names: &[("Alpha", AtRva), ("Beta", AtRva)],
                relocated: false,
            },
            // The name pointer past the image: ordinals answer, `Alpha`
            // answers, and looking up `Beta` faults inside GetProcAddress.
            "name_pointer_outside" => Verdict::Loads {
                names: &[("Alpha", AtRva), ("Beta", Dies)],
                relocated: false,
            },
            // Three names out of order, `Zeta, Alpha, Mid`: the binary search
            // probes the middle (`Alpha`) first, so `Alpha` and `Mid` are
            // found and `Zeta` — which sorts above both — is missed with
            // ERROR_PROC_NOT_FOUND; by ordinal every slot answers. The
            // hazard PE1008 names, measured.
            "names_unsorted" => Verdict::Loads {
                names: &[
                    ("Zeta", Null(ERROR_PROC_NOT_FOUND)),
                    ("Alpha", AtRva),
                    ("Mid", AtRva),
                ],
                relocated: false,
            },
            // The control: three names in order all answer.
            "names_sorted_three" => Verdict::Loads {
                names: &[("Alpha", AtRva), ("Mid", AtRva), ("Zeta", AtRva)],
                relocated: false,
            },
            "highadj_pair" | "high_low_pair" => Verdict::Loads {
                names: &[],
                relocated: true,
            },
            "unknown_type_0xb" => Verdict::Refused { x64: 193, x86: 193 },
            // ---- task FUZZ-F1 round 1 ----
            // The name tables run on into zero fill: `Alpha` and `Beta`
            // answer, and `MZ` — the name at RVA 0 that a zero pointer
            // names, with ordinal index 0 — answers slot 0's address, as
            // ours does: `Alpha` and `MZ` are two names of slot 0 (task
            // R25.3 asks for `Alpha`, which the reader used to drop).
            "names_into_zero_fill" => Verdict::Loads {
                names: &[("Alpha", AtRva), ("Beta", AtRva), ("MZ", AtRva)],
                relocated: false,
            },
            // A block whose entries run on into zero fill: the host walks the
            // zero entries as no-ops and relocates the pointer, as ours does.
            // ---- task R25.3 ----
            // Two names on slot 0: `GetProcAddress` answers slot 0 for each of
            // them, and slot 1 for `Beta`.
            "names_share_a_slot" => Verdict::Loads {
                names: &[("Alpha", AtRva), ("Beta", AtRva), ("Gamma", AtRva)],
                relocated: false,
            },
            // ---- task R25.4 ----
            // A run of names inside the tables in zero fill (pointer 0,
            // index 0): every name answers slot 0, the run's `MZ` too.
            "names_repeat_in_zero_fill" => Verdict::Loads {
                names: &[
                    ("Alpha", AtRva),
                    ("Beta", AtRva),
                    ("MZ", AtRva),
                    ("Omega", AtRva),
                    ("Zeta", AtRva),
                ],
                relocated: false,
            },
            "block_into_zero_fill" => Verdict::Loads {
                names: &[],
                relocated: true,
            },
            "name_index_past_table" => Verdict::Loads {
                names: &[("Alpha", AtRva), ("Beta", Null(ERROR_PROC_NOT_FOUND))],
                relocated: false,
            },
            // Loads; the mapped header's PointerToRawData for the empty
            // section reads 0 on the host, and on ours.
            "empty_raw_section" => Verdict::Loads {
                names: &[],
                relocated: true,
            },
            // Loads; the host holds the file's 0x200 bytes where the
            // section declared 0x10, and zeros after.
            "raw_size_short_of_a_sector" => Verdict::Loads {
                names: &[],
                relocated: true,
            },
            // ---- fix round 1, measured 2026-09-19 at both widths ----
            // SizeOfBlock 9: loads and relocates; the pointer moved by the
            // delta on both sides, so the walk read the second block at +8.
            // The HIGHADJ addend 0xf000: the host's high half is one above
            // the sign-extended answer — the addend is zero-extended.
            // The truncated file: loads; the sixteen declared bytes, then
            // zeros to the end of the sector, on both sides.
            "size_of_block_9" | "highadj_negative_addend" | "raw_size_truncated_file" => {
                Verdict::Loads {
                    names: &[],
                    relocated: true,
                }
            }
            // Four bytes after the last block: ERROR_NOACCESS from both
            // loaders — a header read there and walked.
            "trailing_four_bytes" => Verdict::Refused { x64: 998, x86: 998 },
            // AddressOfFunctions 0: loads. Ordinal 1 answers `base + 0x5a4d`
            // (`MZ\0\0` read as the first slot), ordinals 2 and 3 are zero
            // slots and answer NULL / ERROR_INVALID_ORDINAL (182), `Alpha`
            // (slot 0) answers `base + 0x5a4d`, `Beta` (slot 1, zero)
            // NULL / ERROR_PROC_NOT_FOUND.
            "functions_rva_zero" => Verdict::Loads {
                names: &[("Alpha", AtRva), ("Beta", Null(ERROR_PROC_NOT_FOUND))],
                relocated: false,
            },
            // A name with no NUL before SizeOfImage: `Alpha` answers, the
            // lookup of `Beta` faults inside GetProcAddress — PE1007's
            // verdict, so PE1013 drops the name as PE1007 does.
            "name_without_nul" => Verdict::Loads {
                names: &[("Alpha", AtRva), ("Beta", Dies)],
                relocated: false,
            },
            // VirtualAddress + Offset above 4 GiB: ERROR_NOACCESS from both
            // loaders. The 32-bit one does not wrap onto the DOS header.
            "page_rva_wraps" => Verdict::Refused { x64: 998, x86: 998 },
            other => panic!("fixture `{other}` has no verdict; measure it and add one"),
        }
    }

    /// **Leg 3.** Each fixture, at both widths, through a child of that
    /// width; every answer printed, and the verdict pinned.
    #[test]
    fn leniency_fixtures_are_accepted_or_refused_as_the_host_accepts_or_refuses_them() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let dir = scratch_directory();
        let mut failures = Vec::new();
        let mut checked = 0usize;
        let mut probed_relocated_bytes = 0usize;
        for is_64_bit in [true, false] {
            let Some(exe) = child(is_64_bit) else {
                return;
            };
            for fixture in pe_fixture::leniency_fixtures(is_64_bit) {
                let bits = if is_64_bit { 64 } else { 32 };
                let label = format!("{} ({bits}-bit)", fixture.name);
                let m = measure(&fixture, is_64_bit, exe, &dir);
                eprintln!("== {label}");
                eprintln!("   reserve: {:?}", m.reserved);
                match m.load {
                    Ok(base) => eprintln!("   host load: loaded at {base:#x}"),
                    Err(LoadFailure::NoVerdict { code, timed_out }) => eprintln!(
                        "   host load: no verdict (exit code {code:?}, timed out: {timed_out})"
                    ),
                    Err(LoadFailure::Refused(error)) => {
                        eprintln!("   host load: refused with GetLastError {error}")
                    }
                }
                for (ordinal, answer) in &m.ordinals {
                    eprintln!("   host ordinal {ordinal}: {answer:?}");
                }
                for (name, answer) in &m.names {
                    eprintln!("   host name `{name}`: {answer:?}");
                }
                for (rva, host, ours) in &m.probes {
                    eprintln!("   bytes at {rva:#x}: host {host:02x?} ours {ours:02x?}");
                }
                for note in &m.notes {
                    eprintln!("   ours: {note}");
                }
                if let Some(refused) = &m.refused {
                    eprintln!("   ours refused: {refused}");
                }

                let mut fail = |what: String| failures.push(format!("{label}: {what}"));
                match verdict(fixture.name) {
                    Verdict::Refused { x64, x86 } => {
                        let expected = if is_64_bit { x64 } else { x86 };
                        if m.load != Err(LoadFailure::Refused(expected)) {
                            fail(format!(
                                "the host was measured to refuse with GetLastError {expected} and said {:?}",
                                m.load
                            ));
                        }
                        let want = fixture
                            .refused
                            .expect("a refused fixture names its refusal");
                        match &m.refused {
                            Some(ours) if ours.contains(want) => {}
                            other => fail(format!(
                                "PeImage::load_at must refuse this file naming `{want}`; it said {other:?}"
                            )),
                        }
                    }
                    Verdict::Loads { names, relocated } => {
                        let Ok(base) = m.load else {
                            fail(format!(
                                "the host was measured to load this file and said {:?}",
                                m.load
                            ));
                            continue;
                        };
                        if let Some(refused) = &m.refused {
                            fail(format!("the host loaded it and rdex refused: {refused}"));
                            continue;
                        }
                        for code in fixture.codes {
                            if !m.notes.iter().any(|n| n.starts_with(code)) {
                                fail(format!("built to carry {code}, carries {:?}", m.notes));
                            }
                        }
                        let preferred = if is_64_bit {
                            pe_fixture::PREFERRED_BASE_64
                        } else {
                            pe_fixture::PREFERRED_BASE_32
                        };
                        if relocated && base == preferred {
                            fail("the preferred base was reserved and the host still mapped there, so nothing was relocated".to_string());
                        }
                        for (ordinal, got) in &m.ordinals {
                            let ours = m.exports.iter().find(|e| e.ordinal == *ordinal);
                            let expected = match ours.map(|e| &e.target) {
                                // A zero slot: NULL / ERROR_INVALID_ORDINAL,
                                // as the corpus leg measures it.
                                Some(PeExportTarget::Address { rva: 0 }) => {
                                    HostAnswer::Null(ERROR_INVALID_ORDINAL)
                                }
                                Some(PeExportTarget::Address { rva }) => {
                                    HostAnswer::Address(base + u64::from(*rva))
                                }
                                other => {
                                    fail(format!("ordinal {ordinal}: ours is {other:?}"));
                                    continue;
                                }
                            };
                            if *got != expected {
                                fail(format!(
                                    "ordinal {ordinal}: host {got:?}, ours {expected:?}"
                                ));
                            }
                        }
                        for (name, got) in &m.names {
                            let Some((_, expect)) = names.iter().find(|(n, _)| n == name) else {
                                fail(format!("`{name}` has no measured expectation"));
                                continue;
                            };
                            let ok = match expect {
                                Expect::AtRva => {
                                    let ours =
                                        m.exports.iter().find(|e| e.names().any(|n| n == name));
                                    match ours.map(|e| &e.target) {
                                        Some(PeExportTarget::Address { rva }) => {
                                            *got == HostAnswer::Address(base + u64::from(*rva))
                                        }
                                        _ => false,
                                    }
                                }
                                Expect::Null(code) => *got == HostAnswer::Null(*code),
                                Expect::Dies => *got == HostAnswer::Died(STATUS_ACCESS_VIOLATION),
                            };
                            if !ok {
                                fail(format!(
                                    "`{name}`: host {got:?}, measured expectation differs"
                                ));
                            }
                        }
                        for (rva, host, ours) in &m.probes {
                            match host {
                                Some(host) if host == ours => {
                                    probed_relocated_bytes += host.len();
                                }
                                other => fail(format!(
                                    "bytes at {rva:#x}: host {other:02x?}, ours {ours:02x?}"
                                )),
                            }
                        }
                    }
                }
                checked += 1;
            }
        }
        assert!(
            failures.is_empty(),
            "{} fixture verdict(s) differ from what was measured:\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert!(
            checked >= 30,
            "only {checked} fixture measurements were checked; fifteen fixtures at two widths"
        );
        assert!(
            probed_relocated_bytes >= 40,
            "only {probed_relocated_bytes} relocated bytes were compared with the host's; HIGH, LOW, HIGHADJ, HIGHLOW and DIR64 sites at both widths are more than that"
        );
        eprintln!(
            "loader-parity fixtures: {checked} fixture measurements at both widths matched their pinned verdicts; {probed_relocated_bytes} bytes at relocated sites compared with the host's"
        );
    }

    // -----------------------------------------------------------------------
    // Leg 4 (wave 6 task 1, fix round 1 M1/L7): the lenient fixtures through
    // ntdll
    // -----------------------------------------------------------------------

    /// What `ntdll` was measured to do with one lenient fixture, at both
    /// widths — the **loader**, not the memory manager alone
    /// (`pe_image_host_oracle.rs` measures that one with an image-resource
    /// mapping).
    enum NtdllVerdict {
        /// `LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)` succeeds at the
        /// preferred base and every probed byte range equals
        /// `load_lenient`'s.
        Loads,
        /// `LoadLibraryExW` fails with these `GetLastError`s at 64 and 32
        /// bits.
        Refuses { x64: u32, x86: u32 },
    }

    /// Read off the printout of
    /// [`lenient_fixtures_load_or_fail_in_ntdll_as_measured`] on 2026-09-19
    /// (Windows 11 Pro 10.0.26200), the same at both widths:
    ///
    /// - `broken_chain`, `reloc_slot_past_image`, `iat_past_image`,
    ///   `import_size_garbled`: **ntdll loads each at its preferred base**
    ///   and the `.data` pointer is the file's. A relocation directory
    ///   slot past `SizeOfImage`, an IAT slot partly past it, an import
    ///   `Size` of `0xffff` — none of them stops the loader. Caveat the
    ///   docs carry: `DONT_RESOLVE_DLL_REFERENCES` skips import snapping,
    ///   so the IAT slot was never *used* by this load; whether a full
    ///   `LoadLibrary` of `iat_past_image` survives `LdrpSnapModule` is
    ///   Task 9's per-directory question.
    /// - the three truncated shapes (`0x10` into a `0x200` declared range;
    ///   exactly `0x200` of `0x400`, a sector boundary; `0x210` of `0x400`,
    ///   inside the last sector): **ntdll refuses all three with
    ///   `ERROR_BAD_EXE_FORMAT` (193)** — a declared raw range the file does
    ///   not hold to the end is refused whether or not the cut is
    ///   sector-aligned. corkami's `truncatedlast` claim does not hold on
    ///   this host.
    fn ntdll_verdict(name: &str) -> NtdllVerdict {
        match name {
            "broken_chain" | "reloc_slot_past_image" | "iat_past_image" | "import_size_garbled" => {
                NtdllVerdict::Loads
            }
            "truncated_file" | "truncated_sector_boundary" | "truncated_last_sector" => {
                NtdllVerdict::Refuses { x64: 193, x86: 193 }
            }
            other => {
                panic!("lenient fixture `{other}` has no ntdll verdict; measure it and add one")
            }
        }
    }

    /// **Leg 4.** Each lenient fixture, at both widths, through a child of
    /// that width with `DONT_RESOLVE_DLL_REFERENCES` and no base reserved:
    /// whether `ntdll` maps the file at all, and if it does, what its
    /// mapping holds at the probed ranges beside `load_lenient`'s. This is
    /// the measurement the docs of `DirectoryPolicy` and
    /// `TruncatedFilePolicy` rest on — the image-resource mapping in
    /// `pe_image_host_oracle.rs` exercises the memory manager only, and
    /// `ntdll` reads directories the memory manager never looks at. Every
    /// measurement is printed before any verdict is read, so a fixture
    /// without a verdict still shows what the host said.
    #[test]
    fn lenient_fixtures_load_or_fail_in_ntdll_as_measured() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        use rdex::pe_image::LoadOptions;
        let dir = scratch_directory();
        let mut failures = Vec::new();
        let mut probed_bytes = 0usize;
        // `(label, name, is_64_bit, what ntdll said, load_lenient accepted)`.
        let mut measured: Vec<(String, &'static str, bool, ChildLoad, bool)> = Vec::new();
        for is_64_bit in [true, false] {
            let Some(exe) = child(is_64_bit) else {
                return;
            };
            let bits = if is_64_bit { 64 } else { 32 };
            let preferred = if is_64_bit {
                pe_fixture::PREFERRED_BASE_64
            } else {
                pe_fixture::PREFERRED_BASE_32
            };
            for fixture in pe_fixture::lenient_fixtures(is_64_bit) {
                let label = format!("{} ({bits}-bit)", fixture.name);
                let path = dir.join(format!("lenient-{}-{bits}.dll", fixture.name));
                std::fs::write(&path, &fixture.file).unwrap();
                let queries: Vec<String> = fixture
                    .probes
                    .iter()
                    .map(|(rva, len)| format!("b {rva:#x} {len}"))
                    .collect();
                let load = run_child(exe, &path, None, queries);
                let ours = PeImage::load_lenient(&fixture.file);
                eprintln!("== {label}");
                match &load {
                    ChildLoad::Loaded(module) => {
                        eprintln!("   ntdll: loaded at {:#x}", module.base)
                    }
                    ChildLoad::Refused(error, _) => {
                        eprintln!("   ntdll: refused with GetLastError {error}")
                    }
                    ChildLoad::Died { code, timed_out } => {
                        eprintln!(
                            "   ntdll: no loader verdict (exit code {code:?}, timed out: {timed_out})"
                        )
                    }
                }
                match &ours {
                    Ok((_, diagnostics)) => eprintln!(
                        "   load_lenient: ok [{}]",
                        diagnostics.to_string().replace('\n', " | ")
                    ),
                    Err(error) => eprintln!("   load_lenient: refused: {error}"),
                }
                if let ChildLoad::Loaded(module) = &load {
                    let options = if module.base == preferred {
                        LoadOptions::lenient()
                    } else {
                        LoadOptions::lenient().base(module.base).relocate(true)
                    };
                    match PeImage::load_with(&fixture.file, options) {
                        Ok((image, _)) => {
                            for (index, (rva, len)) in fixture.probes.iter().enumerate() {
                                let host = module.bytes_at(index);
                                let mine =
                                    image.image().get(*rva as usize..(*rva + *len) as usize).unwrap()[..].to_vec();
                                eprintln!(
                                    "   bytes at {rva:#x}+{len:#x}: host {} ours {}",
                                    host.as_ref()
                                        .map(|h| summarize(h))
                                        .unwrap_or_else(|| "(no answer)".to_string()),
                                    summarize(&mine)
                                );
                                match host {
                                    Some(host) if host == mine => probed_bytes += mine.len(),
                                    other => failures.push(format!(
                                        "{label}: bytes at {rva:#x}+{len:#x}: host {other:02x?}, ours {mine:02x?}"
                                    )),
                                }
                            }
                        }
                        Err(error) => failures.push(format!(
                            "{label}: ntdll loaded it at {:#x} and load_lenient refused there: {error}",
                            module.base
                        )),
                    }
                }
                measured.push((label, fixture.name, is_64_bit, load, ours.is_ok()));
            }
        }
        for (label, name, is_64_bit, load, ours_ok) in &measured {
            let mut fail = |what: String| failures.push(format!("{label}: {what}"));
            match ntdll_verdict(name) {
                NtdllVerdict::Loads => {
                    if !matches!(load, ChildLoad::Loaded(_)) {
                        fail("ntdll was measured to load this file and did not".to_string());
                    }
                    if !ours_ok {
                        fail("load_lenient was measured to accept this file".to_string());
                    }
                }
                NtdllVerdict::Refuses { x64, x86 } => {
                    let expected = if *is_64_bit { x64 } else { x86 };
                    match load {
                        ChildLoad::Refused(error, _) if *error == expected => {}
                        ChildLoad::Refused(error, _) => fail(format!(
                            "ntdll was measured to refuse with GetLastError {expected} and said {error}"
                        )),
                        ChildLoad::Loaded(module) => fail(format!(
                            "ntdll was measured to refuse this file and loaded it at {:#x}",
                            module.base
                        )),
                        ChildLoad::Died { .. } => fail(
                            "ntdll was measured to refuse this file and the child died".to_string(),
                        ),
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} lenient fixture verdict(s) differ from what ntdll was measured to do:\n{}",
            failures.len(),
            failures.join("\n")
        );
        assert_eq!(measured.len(), 14, "seven lenient fixtures at two widths");
        assert!(
            probed_bytes >= 8,
            "only {probed_bytes} bytes of ntdll's mappings were compared with load_lenient's"
        );
        eprintln!(
            "loader-parity lenient fixtures: {} measurements at both widths matched their pinned ntdll verdicts; {probed_bytes} bytes compared with ntdll's mappings",
            measured.len()
        );
    }

    /// A byte range for the printout: the first eight bytes, then how many
    /// of the rest are zero.
    fn summarize(bytes: &[u8]) -> String {
        let head: Vec<String> = bytes.iter().take(8).map(|b| format!("{b:02x}")).collect();
        let zeros = bytes.iter().skip(8).filter(|&&b| b == 0).count();
        format!(
            "[{}{}]",
            head.join(" "),
            if bytes.len() > 8 {
                format!(" … {} more, {zeros} zero", bytes.len() - 8)
            } else {
                String::new()
            }
        )
    }

    // -----------------------------------------------------------------------
    // Leg 5 (task FUZZ-F1 fix round 1): what the host maps where no section
    // is — the states of the chunk view, measured
    // -----------------------------------------------------------------------

    /// The fixtures of leg 5, at one width: `(name, file, probes)` where a
    /// probe is an RVA the host is asked about with `VirtualQuery` and then,
    /// one child per probe, read.
    fn unmapped_fixtures(is_64_bit: bool) -> Vec<(&'static str, Vec<u8>, Vec<u32>)> {
        use pe_fixture::{
            Fixture, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA, IMAGE_SCN_MEM_EXECUTE,
            IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, Section,
        };
        let fixture = || {
            if is_64_bit {
                Fixture::x64()
            } else {
                Fixture::x86()
            }
            .host_loadable()
        };
        let code = || {
            Section::new(
                ".text",
                0x1000,
                IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
                vec![0xC3; 0x10],
            )
        };
        let data = |rva: u32| {
            let mut section = Section::new(
                ".data",
                rva,
                IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
                vec![0x5A; 0x10],
            );
            section.virtual_size = 0x1000;
            section
        };
        vec![
            // A gap of two pages between `.text` (0x1000..0x2000) and
            // `.data` (0x4000..0x5000), and two pages past `.data` before
            // SizeOfImage.
            (
                "gap_between_sections",
                fixture()
                    .size_of_image(0x7000)
                    .section(code())
                    .section(data(0x4000))
                    .build(),
                vec![0x0800, 0x1800, 0x2000, 0x3800, 0x4800, 0x5000, 0x6800],
            ),
            // The control: the same sections, contiguous, SizeOfImage their
            // end.
            (
                "contiguous_sections",
                fixture()
                    .size_of_image(0x3000)
                    .section(code())
                    .section(data(0x2000))
                    .build(),
                vec![0x0800, 0x1800, 0x2800],
            ),
            // A page between the headers' page and the first section.
            (
                "gap_after_headers",
                fixture()
                    .size_of_image(0x4000)
                    .section(Section::new(
                        ".text",
                        0x2000,
                        IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
                        vec![0xC3; 0x10],
                    ))
                    .section(data(0x3000))
                    .build(),
                vec![0x0800, 0x1000, 0x2800],
            ),
            // Only a tail: contiguous sections, SizeOfImage two pages past
            // their end.
            (
                "tail_past_last_section",
                fixture()
                    .size_of_image(0x5000)
                    .section(code())
                    .section(data(0x2000))
                    .build(),
                vec![0x2800, 0x3000, 0x4800],
            ),
        ]
    }

    /// One probe's host answers: the RVA, the `VirtualQuery` line, the read.
    type HostReading = (u32, String, String);

    /// Leg 5's measurement of one fixture at one width: `VirtualQuery` at
    /// each probe and a read of one byte there, each read in a child of its
    /// own (a fault ends the child).
    fn measure_unmapped(
        exe: &ChildExe,
        dir: &Path,
        name: &str,
        bits: u32,
        file: &[u8],
        probes: &[u32],
    ) -> (Result<u64, LoadFailure>, Vec<HostReading>) {
        let path = dir.join(format!("{name}-{bits}.dll"));
        std::fs::write(&path, file).unwrap();
        let queries: Vec<String> = probes.iter().map(|rva| format!("v {rva:#x}")).collect();
        let (_, observation) = observe_load(run_child(exe, &path, None, queries));
        let module = match observation {
            Ok(module) => module,
            Err(reason) => return (Err(reason), Vec::new()),
        };
        let mut answers = Vec::new();
        for (index, &rva) in probes.iter().enumerate() {
            let query = module.answers.get(index).cloned().unwrap_or_default();
            let read = match run_child(exe, &path, None, vec![format!("b {rva:#x} 1")]) {
                ChildLoad::Loaded(module) => match module.bytes_at(0) {
                    Some(bytes) => format!("read {bytes:02x?}"),
                    None => format!("faulted {:#x}", module.died.unwrap_or(-1) as u32),
                },
                ChildLoad::Refused(error, _) => format!("refused {error}"),
                ChildLoad::Died { .. } => "died loading".to_string(),
            };
            answers.push((rva, query, read));
        }
        (Ok(module.base), answers)
    }

    /// Leg 5, pinned (task FUZZ-F1 fix round 1): the host's reading of the
    /// space a PE's sections and headers leave, against the state
    /// `ByteSource` gives it — measured 2026-09-28 at both widths:
    ///
    /// * `contiguous_sections`, `tail_past_last_section`: the headers' page
    ///   past `SizeOfHeaders` and each section's tail are `MEM_COMMIT`,
    ///   readable, zero — ours `Zero`; the space from the last section to
    ///   `SizeOfImage` is `MEM_RESERVE`, no access, and a read faults
    ///   (`0xC0000005`) — ours `Unmapped`.
    /// * `gap_between_sections`, `gap_after_headers`: the host refuses the
    ///   image (`ERROR_BAD_EXE_FORMAT`, 193); ours loads it and answers the
    ///   gap `Unmapped`, never `Zero`.
    #[test]
    fn zero_fill_and_unmapped_space_read_as_the_host_maps_them() {
        use rdex::byte_source::{ByteSource, Chunk};
        if !super::host_can_run_the_oracle() {
            return;
        }
        const MEM_COMMIT: &str = "0x1000";
        const MEM_RESERVE: &str = "0x2000";
        const ERROR_BAD_EXE_FORMAT: u32 = 193;
        let dir = scratch_directory();
        let mut failures = Vec::new();
        let mut measured = 0usize;
        for is_64_bit in [true, false] {
            let Some(exe) = child(is_64_bit) else {
                return;
            };
            let bits = if is_64_bit { 64 } else { 32 };
            for (name, file, probes) in unmapped_fixtures(is_64_bit) {
                let (load, answers) = measure_unmapped(exe, &dir, name, bits, &file, &probes);
                eprintln!("== {name} ({bits}-bit): {load:x?}");
                for (rva, query, read) in &answers {
                    eprintln!("   {rva:#06x}: {query} / {read}");
                }
                let (ours, _) = PeImage::load_lenient(&file)
                    .unwrap_or_else(|error| panic!("{name}: ours refuses it: {error}"));
                let state = |rva: u32| match ours.chunk_at(u64::from(rva), 1) {
                    Chunk::Held(_) => "held",
                    Chunk::Zero(_) => "zero",
                    Chunk::Unmapped(_) => "unmapped",
                    Chunk::Truncated(_) => "truncated",
                    Chunk::Absent(_) => "absent",
                    _ => "a state this oracle does not know",
                };
                let mut fail = |what: String| failures.push(format!("{name} ({bits}-bit): {what}"));
                match load {
                    Err(LoadFailure::NoVerdict { code, timed_out }) => {
                        fail(format!(
                            "no host load verdict (exit code {code:?}, timed out: {timed_out}); no host reading compared"
                        ));
                    }
                    Err(LoadFailure::Refused(error)) => {
                        if error != ERROR_BAD_EXE_FORMAT {
                            fail(format!("the host refused with {error}, measured 193"));
                        }
                        // What the refused image leaves between its spans.
                        for &rva in &probes {
                            let claimed = ours
                                .sections()
                                .iter()
                                .any(|s| s.rva <= rva && rva < s.end_rva())
                                || rva < 0x1000;
                            let want = if claimed { "zero" } else { "unmapped" };
                            if state(rva) != want && state(rva) != "held" {
                                fail(format!(
                                    "{rva:#x}: ours {} where {want} was expected",
                                    state(rva)
                                ));
                            }
                        }
                        measured += 1;
                    }
                    Ok(_) => {
                        for (rva, query, read) in &answers {
                            let words: Vec<&str> = query.split_whitespace().collect();
                            let host_state = words.get(1).copied().unwrap_or("?");
                            let want = if read.starts_with("read") {
                                if host_state != MEM_COMMIT {
                                    fail(format!("{rva:#x}: read {read} from state {host_state}"));
                                }
                                "zero"
                            } else {
                                if host_state != MEM_RESERVE
                                    || !read.starts_with("faulted 0xc0000005")
                                {
                                    fail(format!(
                                        "{rva:#x}: {query} / {read}, measured reserved and faulting"
                                    ));
                                }
                                "unmapped"
                            };
                            let got = state(*rva);
                            if got != want && !(want == "zero" && got == "held") {
                                fail(format!(
                                    "{rva:#x}: ours {got}, the host's reading is {want}"
                                ));
                            }
                            measured += 1;
                        }
                    }
                }
            }
        }
        eprintln!("leg 5: {measured} host readings compared with the chunk view's states");
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert!(
            measured >= 16,
            "leg 5 compared {measured} readings, fewer than the 16 of its four fixtures at both widths"
        );
    }

    /// Task R25.4: an export directory whose declared size runs past
    /// `SizeOfImage`. The host loads the file and answers every name and
    /// ordinal (measured 2026-09-29, both widths); a lenient load keeps the
    /// slot (`PE0135`), so the file reader answers what the host answers —
    /// before, it dropped the slot and answered no exports while the memory
    /// reader, which reads the header's numbers, answered them all.
    #[test]
    fn an_export_directory_size_past_the_image_is_read_as_the_host_reads_it() {
        use crate::pe_fixture::{Exported, RDATA_RVA, TEXT_RVA, aliased_exports};
        if !super::host_can_run_the_oracle() {
            return;
        }
        let dir = scratch_directory();
        for is_64_bit in [true, false] {
            // Slot 2 points at `.rdata` + 0x800: past the directory's own
            // tables and strings, inside the size the header declares. The
            // loader takes an RVA inside that size as a forwarder string
            // (R25 review, item 5), and so must we.
            let mut file = aliased_exports(
                is_64_bit,
                &[
                    Exported::Rva(TEXT_RVA),
                    Exported::Rva(TEXT_RVA + 0x10),
                    Exported::Rva(RDATA_RVA + 0x800),
                ],
                &[(0, "Alpha"), (1, "Beta"), (2, "Tick")],
            );
            let optional_size = if is_64_bit { 112 } else { 96 } + 128;
            let slot = 0x58 + optional_size - 128 + 4;
            file[slot..slot + 4].copy_from_slice(&0x2800_0040u32.to_le_bytes());
            let rdata_header = 0x58 + optional_size + 40;
            let raw = u32::from_le_bytes(
                file[rdata_header + 20..rdata_header + 24]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let forward = b"KERNEL32.GetTickCount ";
            file[raw + 0x800..raw + 0x800 + forward.len()].copy_from_slice(forward);
            let bits = if is_64_bit { 64 } else { 32 };
            let path = dir.join(format!("export_size_past_image-{bits}.dll"));
            std::fs::write(&path, &file).unwrap();
            let Some(exe) = child(is_64_bit) else {
                return;
            };
            let queries = ["o 1", "o 2", "n Alpha", "n Beta", "o 3", "n Tick"]
                .map(String::from)
                .to_vec();
            let ChildLoad::Loaded(module) = run_child(exe, &path, None, queries) else {
                panic!("{bits}-bit: the host did not load the file");
            };
            let (image, diagnostics) = PeImage::load_lenient(&file).expect("lenient");
            assert!(
                !diagnostics.by_code("PE0135").is_empty(),
                "{:?}",
                diagnostics
            );
            let (exports, _) = read_pe_exports_with_notes(&image).expect("the exports read");
            let (from_memory, _) = {
                let mut memory = remu64::memory::OwnedMemory::new();
                image.map_into(&mut memory).unwrap();
                read_pe_exports_from_memory_with_notes(&memory, image.base()).expect("memory")
            };
            assert_eq!(exports, from_memory, "{bits}-bit");
            let base = image.base();
            let expect = [
                base + u64::from(TEXT_RVA),
                base + u64::from(TEXT_RVA + 0x10),
                base + u64::from(TEXT_RVA),
                base + u64::from(TEXT_RVA + 0x10),
            ];
            let ours: Vec<u64> = exports
                .iter()
                .map(|e| match e.target {
                    PeExportTarget::Address { rva } => base + u64::from(rva),
                    _ => 0,
                })
                .collect();
            assert_eq!(ours, [expect[0], expect[1], 0], "{bits}-bit");
            assert_eq!(
                exports[2].target,
                PeExportTarget::ForwardByName {
                    library: "KERNEL32".to_string(),
                    name: "GetTickCount".to_string(),
                },
                "{bits}-bit: an RVA inside the declared size is a forwarder"
            );
            // The host resolved the forwarder: an address outside this
            // module, by ordinal and by name.
            let inside = |address: u64| {
                address >= module.base && address < module.base + image.size_of_image()
            };
            for index in [4, 5] {
                match module.answer_at(index) {
                    HostAnswer::Address(address) if !inside(address) => {}
                    other => panic!("{bits}-bit: query {index}: {other:?}"),
                }
            }
            for (index, want) in expect.iter().enumerate() {
                assert_eq!(
                    module.answer_at(index),
                    HostAnswer::Address(module.base - base + want),
                    "{bits}-bit: query {index}"
                );
            }
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn strict() -> bool {
    std::env::var(REQUIRE).as_deref() == Ok("1")
}

// The comparisons this file's gate claims are running must actually be
// compiled — the same tie every other host oracle in this directory makes.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
