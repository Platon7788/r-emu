//! A differential oracle for the 32-bit process layer, against a **real WoW64
//! process** on this host.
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
//! Stage 6.3 and 6.4 make two claims that nothing in this tree could previously
//! check, because the tree contained no 32-bit process and no 32-bit dump:
//!
//! - **6.3** — `TEB.LastErrorValue` is at `+0x34` in a 32-bit TEB and its
//!   `TlsSlots` array is at `+0xE10` with a 4-byte stride. Every one of those
//!   numbers, used at the wrong width, reads a *live field of the same TEB*.
//!   There is no fault, no refusal, and no wrong-looking answer.
//! - **6.4** — a 32-bit thread's register file is eight GPRs and eight XMMs,
//!   and the XMMs come from `CONTEXT.ExtendedRegisters` rather than from
//!   `CONTEXT.FloatSave`, which in a `CONTEXT_X86` is an x87
//!   `FLOATING_SAVE_AREA` and holds no XMM register at all.
//!
//! and production item **X7** asks a question that can only be answered by
//! taking a dump: which of a WoW64 process's two views does one carry?
//!
//! Task **WOW64-CTX** adds the third: a 64-bit writer's dump records no
//! 32-bit context in its thread list, and
//! `MinidumpLoader::thread_context_of_width(tid, TebWidth::Bits32)` reads it
//! out of the thread's WOW64 CPU area (TEB64 `TlsSlots[1]`), or, for a
//! thread stopped while executing 32-bit code, out of the recorded 64-bit
//! frame's low halves. Both are held to `Wow64GetThreadContext` of the same
//! suspended thread, and a dump that captured the TEB but not the area must
//! refuse by name.
//!
//! # The reference
//!
//! **A 32-bit process this test starts, and Windows' own dump writers.**
//! `rdex/tests/wow64_probe/probe32.rs` is compiled for
//! `i686-pc-windows-msvc` by one `rustc` invocation at test time and run as a
//! child. Inside it — a process that *has* a 32-bit TEB and a 32-bit
//! `kernel32` — it does exactly what `winapi_host_oracle.rs` does for x64:
//! writes a sentinel through the real `SetLastError` and `TlsSetValue` and
//! reports which word of its own TEB moved. Nothing below asserts an offset
//! because a table says so.
//!
//! For the register file, the method is `minidump_host_oracle.rs`'s and is
//! deliberately not reinvented: a whole `CONTEXT` is **chosen**, handed to
//! Windows with `Wow64SetThreadContext`, and then **read back** with
//! `Wow64GetThreadContext` — because Windows edits what it is handed, so the
//! reference is what the OS kept and not what was asked for. Then Windows
//! writes the dump and `rdex` has to recover the same values.
//!
//! # What is *not* compared, and why
//!
//! - **Addresses.** The child's TEB, PEB, image base and module bases are
//!   whatever this run got. They are read from the host at run time on both
//!   sides, never asserted against a literal.
//! - **EIP and ESP are not chosen**, only compared. Setting ESP to a value of
//!   this test's choosing would leave `MiniDumpWriteDump` with no stack to
//!   capture, which is a fact about the fixture rather than about the loader.
//!   They are still checked against the read-back, and a reader using the wrong
//!   structure offset would not find a live ntdll address there by accident.
//! - **Which thread the writers list first.** The comparisons name the child's
//!   main thread by the id the child itself printed.
//!
//! # Host requirements
//!
//! Windows on x86-64, **plus the `i686-pc-windows-msvc` target for the pinned
//! toolchain** — `rustup target add i686-pc-windows-msvc`, which this repo's
//! 1.98.0 toolchain already has. Without either, every case here skips.
//! `RDEX_REQUIRE_WOW64_ORACLE=1` turns the skip into a failure, the same shape
//! as `REMU64_REQUIRE_AVX` and `RDEX_REQUIRE_MINIDUMP_ORACLE`.
//!
//! Everything this file writes — two executables and two dumps, about 200 KB in
//! total — goes under `CARGO_TARGET_TMPDIR`, never `%TEMP%`, for the reason
//! `minidump_host_oracle.rs` gives: a dump truncated by a full system volume
//! reads exactly like a finding about the loader.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` with exactly one `#[allow]`ed block
//! and nothing here changes that. `tests/` is a separate crate and deliberately
//! exempt: starting a 32-bit process, setting its register file, and asking
//! `dbghelp` to dump it is the point of this file.

use std::sync::atomic::{AtomicUsize, Ordering};

/// The dump writer every `rdex` test shares. This file used to keep the last
/// private copy, because it dumps a *child* process; `write_dump_of` is that
/// call, and the one self-dump below is a plain `write_dump`.
mod dump_fixture;

/// Running a child with a deadline, named on failure — the 32-bit dump
/// writer goes through it (G1 fix round 1, M8).
mod child_run;

/// How many cases have skipped. Nothing reads it at runtime; it exists so a
/// skip is *countable* rather than only an `eprintln!` that `cargo test`
/// swallows.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether this machine can run the comparisons below at all.
#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(cfg!(all(windows, target_arch = "x86_64")), strict())
}

/// Whether a skip must be a failure.
fn strict() -> bool {
    std::env::var("RDEX_REQUIRE_WOW64_ORACLE").as_deref() == Ok("1")
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that genuinely
/// *is* Windows.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_WOW64_ORACLE=1 but this host is not Windows on x86-64: a WoW64 process \
             cannot be started here, so the 32-bit TEB offsets and the 32-bit thread context in \
             this file were not measured against anything"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so no WoW64 process can be started as the \
         reference for the 32-bit TEB layout"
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
fn the_wow64_oracle_needs_a_windows_x86_64_host() {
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
    use super::dump_fixture;
    use minidump::Module as _;
    use rdex::minidump_loader::{MinidumpLoader, Wow64View};
    use rdex::process_trait::{ProcessArchitecture, ProcessTrait};
    use rdex::teb_worlds::TebWidth;
    use rdex::thread_context::{ThreadContext, apply_thread_context};
    use rdex::winapi::TebLayout;
    use rdex::wow64_context::{ContextSource, Wow64ContextRefusal};
    use remu64::{Engine, EngineMode, OwnedMemory, Register};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::io::BufRead;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::OnceLock;

    type Handle = *mut c_void;

    /// The genuine Windows API, declared here rather than pulled in as a
    /// dependency for the reason the other two oracles in this directory give:
    /// the whole list is a dozen functions and one structure.
    #[allow(non_snake_case)]
    mod win32 {
        use super::Handle;

        /// `WOW64_CONTEXT`, 716 bytes — the 32-bit `CONTEXT` as a 64-bit
        /// process sees it. Field for field the same structure a `CONTEXT_X86`
        /// in a minidump is, which is exactly what makes it usable as the
        /// reference here.
        ///
        /// The layout is checked at run time by
        /// [`the_wow64_context_layout_is_the_one_windows_uses`], not trusted
        /// because it was typed correctly.
        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct Wow64Context {
            pub context_flags: u32,
            pub dr0: u32,
            pub dr1: u32,
            pub dr2: u32,
            pub dr3: u32,
            pub dr6: u32,
            pub dr7: u32,
            /// `FLOATING_SAVE_AREA`: the 80387 control/status words and the
            /// eight x87 registers. **Not** an FXSAVE image, and so not where
            /// any XMM register lives — the distinction Stage 6.4 is about.
            pub float_save: [u8; 112],
            pub seg_gs: u32,
            pub seg_fs: u32,
            pub seg_es: u32,
            pub seg_ds: u32,
            pub edi: u32,
            pub esi: u32,
            pub ebx: u32,
            pub edx: u32,
            pub ecx: u32,
            pub eax: u32,
            pub ebp: u32,
            pub eip: u32,
            pub seg_cs: u32,
            pub eflags: u32,
            pub esp: u32,
            pub seg_ss: u32,
            /// The 512-byte FXSAVE image. XMM0..7 live at offset 160 inside it
            /// and MXCSR at 24.
            pub extended_registers: [u8; 512],
        }

        impl Default for Wow64Context {
            fn default() -> Self {
                // SAFETY: a plain-old-data register file with no references and
                // no padding invariants; all-zero is a valid bit pattern, and
                // Windows requires the structure zeroed apart from
                // `ContextFlags` anyway.
                unsafe { std::mem::zeroed() }
            }
        }

        unsafe extern "system" {
            pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
            pub fn OpenThread(access: u32, inherit: i32, tid: u32) -> Handle;
            pub fn SuspendThread(thread: Handle) -> u32;
            pub fn Wow64GetThreadContext(thread: Handle, context: *mut Wow64Context) -> i32;
            pub fn Wow64SetThreadContext(thread: Handle, context: *const Wow64Context) -> i32;
            pub fn IsWow64Process(process: Handle, result: *mut i32) -> i32;
            pub fn CloseHandle(handle: Handle) -> i32;
            pub fn GetLastError() -> u32;
        }
    }

    use win32::Wow64Context;

    /// `PROCESS_ALL_ACCESS`.
    const PROCESS_ALL_ACCESS: u32 = 0x001F_0FFF;
    /// `THREAD_ALL_ACCESS`.
    const THREAD_ALL_ACCESS: u32 = 0x001F_03FF;
    /// `WOW64_CONTEXT_ALL`: the i386 CPU bit plus control, integer, segments,
    /// floating point, debug registers and **extended registers**, which is the
    /// one that carries the XMM file. Read off a real dump's own
    /// `ContextFlags`, not out of a header.
    const WOW64_CONTEXT_ALL: u32 = 0x0001_003F;
    /// `MiniDumpNormal`, from the shared fixture. Deliberately the smallest
    /// dump type: the child is idle, and a full-memory dump of it is 12 MB
    /// where this is 20 KB. Nothing below reads the child's memory.
    const MINIDUMP_NORMAL: u32 = dump_fixture::MINIDUMP_NORMAL;

    /// XMM0's offset inside an FXSAVE image.
    const XMM_OFFSET: usize = 160;
    /// MXCSR's offset inside an FXSAVE image.
    const MXCSR_OFFSET: usize = 24;

    // =======================================================================
    // The fixture: a real 32-bit process, a chosen register file, two dumps.
    // =======================================================================

    /// Everything the comparisons are made against.
    pub struct Fixture {
        /// What the probe measured about its own TEB, `key -> value`, exactly
        /// as it printed it.
        measurements: HashMap<String, String>,
        pid: u32,
        tid: u32,
        /// The child's 32-bit register file **as Windows reports it** after the
        /// `Wow64SetThreadContext`. This is the reference, not the values that
        /// were asked for.
        context: Wow64Context,
        /// The dump written by the 32-bit `dbghelp` under `SysWOW64`.
        dump32: PathBuf,
        /// The dump written by this process's 64-bit `dbghelp`.
        dump64: PathBuf,
        /// The same writer with `MiniDumpWithFullMemory`: the TEBs and the
        /// WOW64 CPU area are captured (task WOW64-CTX).
        dump64_full: PathBuf,
        /// The same writer with `MiniDumpNormal` plus the thread's two TEBs
        /// offered as ranges: the TEBs are captured, the CPU area is not
        /// (task WOW64-CTX).
        dump64_teb_only: PathBuf,
    }

    impl Fixture {
        /// One measurement, by key, failing with the whole map when it is
        /// missing — a probe that changed its output should say so rather than
        /// produce a `None` some assertion then treats as a verdict.
        fn measured(&self, key: &str) -> &str {
            self.measurements.get(key).unwrap_or_else(|| {
                panic!(
                    "the probe printed no `{key}`; it printed {:?}",
                    self.measurements
                )
            })
        }

        /// A measurement that is a list of TEB offsets.
        fn offsets(&self, key: &str) -> Vec<u64> {
            let value = self.measured(key);
            if value.is_empty() {
                return Vec::new();
            }
            value
                .split(',')
                .map(|text| {
                    u64::from_str_radix(text.trim_start_matches("0x"), 16)
                        .unwrap_or_else(|_| panic!("`{key}` is not a list of offsets: {value}"))
                })
                .collect()
        }

        fn number(&self, key: &str) -> u64 {
            let value = self.measured(key);
            value
                .parse()
                .unwrap_or_else(|_| panic!("`{key}` is not a number: {value}"))
        }
    }

    /// Why the fixture is not there, when it is not.
    enum NoFixture {
        /// The host cannot build it — no i686 target, say. A skip off strict
        /// mode, a failure under it.
        Skip(String),
        /// Building it panicked — `dump_fixture::write_dump_of` refusing a
        /// dump the OS declined, a probe that printed something unreadable.
        /// Never a skip: the host had everything and something still went
        /// wrong.
        Panicked(String),
    }

    /// The fixture, built once — or the reason it could not be, kept once.
    ///
    /// The panic arm is why this is not a plain `get_or_init(build_fixture)`:
    /// a panic inside `get_or_init` leaves the cell empty, so every one of
    /// this file's two dozen tests would start the child again and panic
    /// again, and the reader would see twenty-four copies of the message
    /// with the first one scrolled off the top. Caught once, the first
    /// panic's message is the one every test quotes.
    static FIXTURE: OnceLock<Result<Fixture, NoFixture>> = OnceLock::new();

    /// The fixture, or `None` after counting a skip.
    ///
    /// A host with no `i686-pc-windows-msvc` target cannot build the probe, and
    /// that is a *skip* rather than a failure — unless `RDEX_REQUIRE_WOW64_ORACLE`
    /// says otherwise, in which case it is the loudest thing in the run. A
    /// fixture that *panicked* while being built is a failure in every mode,
    /// on every test, quoting the panic that was seen first.
    pub fn fixture() -> Option<&'static Fixture> {
        match FIXTURE.get_or_init(|| caught(build_fixture)) {
            Ok(fixture) => Some(fixture),
            Err(NoFixture::Panicked(message)) => panic!(
                "the WoW64 fixture panicked while being built, and this test cannot run without it. The first test to reach it saw: {message}"
            ),
            Err(NoFixture::Skip(reason)) => {
                super::ORACLE_SKIPPED.fetch_add(1, super::Ordering::Relaxed);
                if super::strict() {
                    panic!(
                        "RDEX_REQUIRE_WOW64_ORACLE=1 but the WoW64 fixture could not be built, so \
                         nothing in this file was measured: {reason}"
                    );
                }
                eprintln!("skipping: {reason}");
                None
            }
        }
    }

    /// `build`'s answer, with a panic turned into [`NoFixture::Panicked`]
    /// carrying its message — the shape the cell above keeps.
    fn caught<T>(
        build: impl FnOnce() -> Result<T, String> + std::panic::UnwindSafe,
    ) -> Result<T, NoFixture> {
        match std::panic::catch_unwind(build) {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(reason)) => Err(NoFixture::Skip(reason)),
            Err(payload) => {
                let message = payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "a panic with no message".to_string());
                Err(NoFixture::Panicked(message))
            }
        }
    }

    /// A panic while building is kept as a panic, with its message, and a
    /// refusal is kept as a skip — the two must not blur into each other,
    /// because one of them may be quietly skipped off strict mode and the
    /// other never may.
    #[test]
    fn a_panic_while_building_the_fixture_is_kept_as_one_with_its_message() {
        match caught::<()>(|| panic!("MiniDumpWriteDump(\"x.dmp\", pid 7, 0x0) failed: 0x5")) {
            Err(NoFixture::Panicked(message)) => {
                assert!(message.contains("MiniDumpWriteDump"), "{message}");
            }
            _ => panic!("a panic must be kept as NoFixture::Panicked"),
        }
        match caught::<()>(|| Err("no i686 target".to_string())) {
            Err(NoFixture::Skip(reason)) => assert_eq!(reason, "no i686 target"),
            _ => panic!("a refusal must be kept as NoFixture::Skip"),
        }
        assert!(caught(|| Ok(3)).is_ok_and(|v| v == 3));
    }

    /// The directory this run's executables and dumps live in.
    ///
    /// `CARGO_TARGET_TMPDIR`, not `std::env::temp_dir()` — see the module docs
    /// and `minidump_host_oracle.rs`, which argues it at length. Directories
    /// from earlier runs are swept on the way *in*, because `libtest` has no
    /// teardown and a dump cannot be deleted while a test still has it mapped.
    fn scratch_directory() -> PathBuf {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("wow64-oracle");
        std::fs::create_dir_all(&root).expect("CARGO_TARGET_TMPDIR must be writable");

        if let Ok(entries) = std::fs::read_dir(&root) {
            let hour = std::time::Duration::from_secs(3600);
            for entry in entries.flatten() {
                let stale = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .map(|when| when.elapsed().map(|age| age > hour).unwrap_or(false))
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

    /// Compile the 32-bit probe, or say why not.
    ///
    /// One `rustc` invocation, no cargo, no dependencies: the probe links only
    /// `kernel32` and `ntdll`, both of which any Windows toolchain has. It
    /// takes about half a second.
    fn build_probe(directory: &Path) -> Result<PathBuf, String> {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("wow64_probe")
            .join("probe32.rs");
        let exe = directory.join("probe32.exe");

        let output = Command::new("rustc")
            .arg("--edition")
            .arg("2024")
            .arg("--target")
            .arg("i686-pc-windows-msvc")
            .arg("-O")
            // No PDB. Measured: the probe costs 1.6 MB per run with one and
            // 0.2 MB without, and the 1.4 MB difference is a symbol file for a
            // program nobody will attach a debugger to. These directories are
            // swept on the way *in* rather than deleted after the run —
            // `libtest` has no teardown and a dump cannot be removed while a
            // test still has it mapped — so what a run leaves behind sits in
            // `target/` until the next hour's run clears it.
            //
            // **Both flags, and the linker one is the one that works.**
            // `-C debuginfo=0` alone still leaves a 1.4 MB `.pdb` beside the
            // exe on this toolchain, and so does adding `-C strip=debuginfo`;
            // `/DEBUG:NONE` is what stops the MSVC linker emitting it. Measured
            // rather than assumed, because the first two look like they should
            // have been enough.
            .arg("-C")
            .arg("debuginfo=0")
            .arg("-C")
            .arg("link-arg=/DEBUG:NONE")
            .arg(&source)
            .arg("-o")
            .arg(&exe)
            .output()
            .map_err(|error| format!("rustc could not be run at all: {error}"))?;

        if !output.status.success() {
            return Err(format!(
                "rustc could not build the 32-bit probe for i686-pc-windows-msvc, so no WoW64 \
                 process can be started as the reference. `rustup target add \
                 i686-pc-windows-msvc` for this repo's pinned toolchain is what it wants. rustc \
                 said:\n{}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok(exe)
    }

    /// A child process that is killed when this value is dropped.
    struct Doomed(Child);

    impl Drop for Doomed {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn build_fixture() -> Result<Fixture, String> {
        let directory = scratch_directory();
        let probe = build_probe(&directory)?;
        // Named once. The 64-bit dump is written inside the block below, while
        // the process handle is still open; the 32-bit one after it.
        let dump32 = directory.join("wow64-from32.dmp");
        let dump64 = directory.join("wow64-from64.dmp");
        let dump64_full = directory.join("wow64-from64-full.dmp");
        let dump64_teb_only = directory.join("wow64-from64-teb-only.dmp");

        let mut child = Doomed(
            Command::new(&probe)
                .arg("--wait")
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|error| format!("the 32-bit probe could not be started: {error}"))?,
        );
        let pid = child.0.id();

        // Read the measurements until the probe says it is parked. A probe that
        // died instead reaches EOF, which is an error and not an empty map.
        let mut measurements = HashMap::new();
        {
            let stdout = child.0.stdout.take().expect("stdout was piped");
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let read = reader
                    .read_line(&mut line)
                    .map_err(|error| format!("reading the probe's output failed: {error}"))?;
                if read == 0 {
                    return Err(format!(
                        "the 32-bit probe exited before it was ready; it printed {measurements:?}"
                    ));
                }
                let line = line.trim();
                if line == "ready" {
                    break;
                }
                let (key, value) = line.split_once(' ').unwrap_or((line, ""));
                measurements.insert(key.to_string(), value.to_string());
            }
        }

        let tid: u32 = measurements
            .get("tid")
            .and_then(|text| text.parse().ok())
            .ok_or_else(|| format!("the probe printed no thread id: {measurements:?}"))?;

        // SAFETY: every handle below is checked before use and closed on the way
        // out. The child is this test's own process, started above, and is
        // killed by `Doomed` however this function ends.
        let context = unsafe {
            let process = win32::OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
            if process.is_null() {
                return Err(format!(
                    "OpenProcess on the probe failed: {}",
                    win32::GetLastError()
                ));
            }

            let mut is_wow64 = 0i32;
            win32::IsWow64Process(process, &mut is_wow64);
            if is_wow64 == 0 {
                win32::CloseHandle(process);
                return Err(
                    "the probe is not running under WoW64, so it is not the reference this file \
                     needs — an i686 build that produced a native process would mean this host is \
                     32-bit, which the module gate already excludes"
                        .to_string(),
                );
            }

            let thread = win32::OpenThread(THREAD_ALL_ACCESS, 0, tid);
            if thread.is_null() {
                win32::CloseHandle(process);
                return Err(format!(
                    "OpenThread on the probe's main thread failed: {}",
                    win32::GetLastError()
                ));
            }

            // Suspended and never resumed, so the register file this test
            // chooses is the one both dump writers see.
            if win32::SuspendThread(thread) == u32::MAX {
                win32::CloseHandle(thread);
                win32::CloseHandle(process);
                return Err(format!("SuspendThread failed: {}", win32::GetLastError()));
            }

            let mut context = Wow64Context {
                context_flags: WOW64_CONTEXT_ALL,
                ..Default::default()
            };
            if win32::Wow64GetThreadContext(thread, &mut context) == 0 {
                win32::CloseHandle(thread);
                win32::CloseHandle(process);
                return Err(format!(
                    "Wow64GetThreadContext failed: {}",
                    win32::GetLastError()
                ));
            }

            // The chosen state. EIP and ESP are left as Windows has them — see
            // the module docs — and everything else gets a value no idle thread
            // would hold.
            context.context_flags = WOW64_CONTEXT_ALL;
            context.eax = 0xb000_0001;
            context.ecx = 0xb000_0002;
            context.edx = 0xb000_0003;
            context.ebx = 0xb000_0004;
            context.ebp = 0xb000_0006;
            context.esi = 0xb000_0007;
            context.edi = 0xb000_0008;
            // CF | PF | ZF | IF, plus the hardwired bit 1. Windows sanitises
            // EFLAGS, which is exactly why the read-back below is the reference.
            context.eflags = 0x0000_0247;
            context.extended_registers[MXCSR_OFFSET..MXCSR_OFFSET + 4]
                .copy_from_slice(&0x9fc0u32.to_le_bytes());
            for i in 0..8 {
                let value = ((i as u128) + 1) * 0x0001_0002_0003_0004_0005_0006_0007_0008;
                let at = XMM_OFFSET + i * 16;
                context.extended_registers[at..at + 16].copy_from_slice(&value.to_le_bytes());
            }

            if win32::Wow64SetThreadContext(thread, &context) == 0 {
                win32::CloseHandle(thread);
                win32::CloseHandle(process);
                return Err(format!(
                    "Wow64SetThreadContext failed: {}",
                    win32::GetLastError()
                ));
            }

            // And read it back: what Windows kept is the reference.
            let mut kept = Wow64Context {
                context_flags: WOW64_CONTEXT_ALL,
                ..Default::default()
            };
            let ok = win32::Wow64GetThreadContext(thread, &mut kept);
            let error = win32::GetLastError();
            win32::CloseHandle(thread);
            if ok == 0 {
                win32::CloseHandle(process);
                return Err(format!(
                    "the Wow64GetThreadContext read-back failed: {error}"
                ));
            }

            // The 64-bit view of the same process, from this process's own
            // dbghelp. X7's second question. A dump the OS declines is a
            // panic inside the fixture rather than a skip reason: nothing
            // about this host's capability is in question by this line.
            dump_fixture::write_dump_of(process, pid, &dump64, MINIDUMP_NORMAL);
            // Task WOW64-CTX: the same suspended thread, with the CPU area
            // captured and without it.
            dump_fixture::write_dump_of(
                process,
                pid,
                &dump64_full,
                dump_fixture::MINIDUMP_WITH_FULL_MEMORY,
            );
            // The thread's two TEBs (the TEB64 the 64-bit writer lists,
            // two pages, and the TEB32 `WOW64_TEB_DISTANCE` above it) and
            // nothing else: the CPU area sits at the 64-bit stack's base,
            // which a `MiniDumpNormal` stack capture (RSP up to the base)
            // does not reach.
            let teb64 = {
                let dump = minidump::Minidump::read_path(&dump64)
                    .expect("the normal 64-bit dump was just written");
                let threads = dump
                    .get_stream::<minidump::MinidumpThreadList>()
                    .expect("a thread list");
                threads
                    .threads
                    .iter()
                    .find(|thread| thread.raw.thread_id == tid)
                    .map(|thread| thread.raw.teb)
                    .expect("the probe's thread is listed")
            };
            dump_fixture::write_dump_of_with_ranges(
                process,
                pid,
                &dump64_teb_only,
                MINIDUMP_NORMAL,
                vec![(teb64, 0x3000)],
            );
            win32::CloseHandle(process);

            kept
        };

        // The 32-bit view, written by the probe's own (SysWOW64) dbghelp.
        // With a stall window (G1 fix round 1, M8; a window on progress
        // since the GATEFLAKE-A gate follow-up): the probe takes the
        // machine-wide dump-writer mutex, which may wait up to its own
        // `TIMEOUT`, saying so every 30 s, and fail by name, and then
        // writes. After `WRITER_WORST_CASE` with no CPU in its job and no
        // output it is killed and named rather than waited for. A probe that
        // hangs while still spinning is bounded only by
        // `child_run::DEFAULT_BACKSTOP` (four hours): a 32-bit dump writer
        // has no loop of its own to spin in, so the default is left.
        let mut writer = Command::new(&probe);
        writer
            .arg("--dump")
            .arg(pid.to_string())
            .arg(&dump32)
            .arg(MINIDUMP_NORMAL.to_string());
        let output = match crate::child_run::run(
            writer,
            "the 32-bit dump writer (probe32.exe --dump)",
            dump_fixture::writer_mutex::WRITER_WORST_CASE,
            std::time::Duration::from_secs(60),
        ) {
            crate::child_run::Outcome::Finished(output) => output,
            crate::child_run::Outcome::TimedOut { report, .. }
            | crate::child_run::Outcome::WaitFailed { report, .. } => return Err(report),
            crate::child_run::Outcome::NotStarted(why) => return Err(why),
        };
        if let Some(text) = output.pipes_left_open {
            return Err(text);
        }
        if !output.status.success() {
            return Err(format!(
                "the 32-bit writer failed: {}{}",
                output.stdout, output.stderr
            ));
        }
        check_dump_size(&dump32)?;
        drop(child);

        Ok(Fixture {
            measurements,
            pid,
            tid,
            context,
            dump32,
            dump64,
            dump64_full,
            dump64_teb_only,
        })
    }

    /// A dump written short — because the volume filled up, say — is a finding
    /// about the disk that reads exactly like a finding about the loader.
    /// The 64-bit dump has the same check inside `dump_fixture`; this one is
    /// for the 32-bit dump the probe writes, which the fixture cannot see.
    fn check_dump_size(path: &Path) -> Result<(), String> {
        let written = std::fs::metadata(path)
            .map_err(|error| format!("{path:?} was not written at all: {error}"))?
            .len();
        if written < 0x2000 {
            return Err(format!(
                "the writer reported success but {path:?} is only {written} bytes; the volume \
                 holding it is the first thing to check"
            ));
        }
        Ok(())
    }

    // =======================================================================
    // The structure this file declares must be the one Windows fills in.
    // =======================================================================

    /// `WOW64_CONTEXT` is 716 bytes and its fields sit where this file says.
    ///
    /// Not decoration: every comparison below reads a register out of this
    /// structure, and a field at the wrong offset would compare two values that
    /// are both wrong in the same way. 716 is also the size the thread list of
    /// a real 32-bit dump advertises, which is what makes the two comparable.
    #[test]
    fn the_wow64_context_layout_is_the_one_windows_uses() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        assert_eq!(size_of::<Wow64Context>(), 716);
        let context = Wow64Context::default();
        let base = &context as *const _ as usize;
        let offset = |field: *const u32| field as usize - base;
        assert_eq!(offset(&context.context_flags), 0);
        assert_eq!(offset(&context.seg_gs), 140);
        assert_eq!(offset(&context.edi), 156);
        assert_eq!(offset(&context.eip), 184);
        assert_eq!(offset(&context.eflags), 192);
        assert_eq!(offset(&context.esp), 196);
        assert_eq!(
            &context.extended_registers as *const _ as usize - base,
            204,
            "ExtendedRegisters is where the XMM file is; a wrong offset here would make the \
             float_save/ExtendedRegisters distinction untestable"
        );
    }

    // =======================================================================
    // 6.3 — the 32-bit TEB, found rather than declared
    // =======================================================================

    /// The 32-bit TEB layout rdex uses.
    fn layout() -> TebLayout {
        TebLayout::for_architecture(ProcessArchitecture::X86).unwrap()
    }

    /// The probe is a 32-bit process, which is the premise of everything below.
    #[test]
    fn the_probe_is_a_32_bit_process_with_a_32_bit_teb() {
        let Some(fixture) = fixture() else { return };
        assert_eq!(
            fixture.number("pointer_bytes"),
            layout().pointer_bytes(),
            "the probe reports a {}-byte pointer and rdex's 32-bit layout uses {}",
            fixture.number("pointer_bytes"),
            layout().pointer_bytes()
        );
        assert_ne!(fixture.pid, std::process::id(), "the probe is a child");
    }

    /// `TEB.LastErrorValue`, found by writing a sentinel through the real
    /// `SetLastError` in a real 32-bit process and seeing which word moved.
    #[test]
    fn the_32_bit_last_error_field_is_where_the_host_puts_it() {
        let Some(fixture) = fixture() else { return };
        let hits = fixture.offsets("last_error_hits");
        assert_eq!(
            hits.len(),
            1,
            "the sentinel appears at {hits:x?} in the 32-bit TEB; a search that finds none or \
             several has not located the field"
        );
        assert_eq!(
            hits[0],
            layout().last_error(0),
            "SetLastError wrote TEB+{:#x} in a 32-bit process and rdex looks at TEB+{:#x}. A \
             32-bit guest reads fs:[{:#x}] inline instead of calling GetLastError, so the two \
             must be the same byte — and the x64 offset {:#x} is a *live field* of a 32-bit TEB, \
             which is why this failing quietly was the whole of Stage 6.3",
            hits[0],
            layout().last_error(0),
            hits[0],
            TebLayout::X64.last_error(0)
        );
    }

    /// `TEB.TlsSlots`: where the array starts and how far apart its entries
    /// are, both found rather than declared.
    ///
    /// Two indices, not one: a single hit fixes the base only if the stride is
    /// already known, and at 32 bits the stride is the half of this that
    /// changed.
    #[test]
    fn the_32_bit_tls_slots_are_where_and_how_far_apart_the_host_puts_them() {
        let Some(fixture) = fixture() else { return };
        let first_index = fixture.number("tls_first_index") as u32;
        let second_index = fixture.number("tls_second_index") as u32;
        let first = fixture.offsets("tls_first_hits");
        let second = fixture.offsets("tls_second_hits");
        assert_eq!(first.len(), 1, "the first TLS sentinel is at {first:x?}");
        assert_eq!(second.len(), 1, "the second TLS sentinel is at {second:x?}");
        assert_ne!(
            first_index, second_index,
            "two distinct indices are needed to measure a stride"
        );

        let stride = (second[0] - first[0]) / u64::from(second_index - first_index);
        assert_eq!(
            stride,
            layout().pointer_bytes(),
            "the host's 32-bit TLS slots are {stride} bytes apart and rdex indexes them by {}. A \
             stride of 8 over a 32-bit array reads every other slot and runs off the end of it at \
             index 32",
            layout().pointer_bytes()
        );

        let base = first[0] - stride * u64::from(first_index);
        assert_eq!(
            base,
            layout().tls_slots(0),
            "the host's 32-bit TlsSlots array starts at TEB+{base:#x} and rdex uses TEB+{:#x}; \
             optimised 32-bit code reads fs:[{base:#x} + 4*index] inline",
            layout().tls_slots(0)
        );
        assert_eq!(
            layout().tls_slot(0, first_index),
            first[0],
            "and rdex's own slot arithmetic must land on the byte the host used for that index"
        );
    }

    /// `TLS_MINIMUM_AVAILABLE` is the same 64 at both widths — measured here,
    /// not assumed from the x64 answer. It is the one number in the TEB layout
    /// that does *not* change with the width, and the reason it is not a field
    /// of `TebLayout`.
    #[test]
    fn a_32_bit_process_has_the_same_number_of_inline_tls_slots_as_a_64_bit_one() {
        let Some(fixture) = fixture() else { return };
        let measured = fixture.measured("tls_inline_slots");
        assert_ne!(
            measured,
            "none",
            "this host handed the probe only {} indices, none past the inline array, so the \
             boundary could not be measured",
            fixture.measured("tls_allocated")
        );
        assert_eq!(
            fixture.number("tls_inline_slots"),
            u64::from(rdex::winapi::TLS_MINIMUM_AVAILABLE),
            "the 32-bit inline TlsSlots array holds {measured} entries and rdex backs {}",
            rdex::winapi::TLS_MINIMUM_AVAILABLE
        );
    }

    /// `NtTib.Self`, `ClientId` and `ProcessEnvironmentBlock` — the other three
    /// TEB fields `winapi/` reads, at the offsets a 32-bit TEB really has.
    ///
    /// `ClientId` is asserted with `contains` rather than an exact single hit,
    /// because a 32-bit TEB genuinely holds the pair twice: `RealClientId` at
    /// `+0x6B4` keeps a copy. That is a second live field, which is the point —
    /// a reader at the wrong offset finds a number rather than nothing.
    #[test]
    fn the_other_32_bit_teb_fields_are_where_the_host_puts_them() {
        let Some(fixture) = fixture() else { return };

        assert_eq!(
            fixture.offsets("self_hits"),
            vec![layout().self_pointer(0)],
            "the TEB's own address appears in it exactly once, at NtTib.Self"
        );

        let process = fixture.offsets("client_id_process_hits");
        assert!(
            process.contains(&layout().client_id_process(0)),
            "GetCurrentProcessId's value is at {process:x?} in the 32-bit TEB, which does not \
             include the {:#x} rdex reads",
            layout().client_id_process(0)
        );
        let thread = fixture.offsets("client_id_thread_hits");
        assert!(
            thread.contains(&layout().client_id_thread(0)),
            "GetCurrentThreadId's value is at {thread:x?}, which does not include {:#x}",
            layout().client_id_thread(0)
        );

        assert_eq!(
            fixture.measured("peb_status"),
            "0x0",
            "NtQueryInformationProcess(ProcessBasicInformation) failed in the probe, so the PEB \
             offset is not pinned by anything"
        );
        assert_eq!(
            fixture.offsets("peb_hits"),
            vec![layout().peb(0)],
            "the kernel's PEB base must be the pointer at TEB+{:#x}",
            layout().peb(0)
        );
    }

    /// **Why 6.3 is a defect and not a tidy-up**, measured in the process it is
    /// about.
    ///
    /// A `GetLastError` that reads `TEB+0x68` in a 32-bit process does not
    /// fault and does not refuse. It reads a live word of that same TEB — and
    /// the value it returns, measured right after `SetLastError` was handed a
    /// sentinel, is **zero**: `ERROR_SUCCESS`, reported after a failure. That
    /// is the most dangerous possible answer, and nothing anywhere would say so.
    ///
    /// The x64 `TlsSlots` base is the same story one page further on: `+0x1480`
    /// is `MEM_COMMIT` in a 32-bit process, so an 8-strided TLS read there
    /// succeeds too.
    #[test]
    fn the_x64_teb_offsets_read_a_live_word_of_a_32_bit_teb_rather_than_failing() {
        let Some(fixture) = fixture() else { return };

        for (name, x64, x86) in [
            (
                "LastErrorValue",
                TebLayout::X64.last_error(0),
                layout().last_error(0),
            ),
            (
                "ClientId.UniqueProcess",
                TebLayout::X64.client_id_process(0),
                layout().client_id_process(0),
            ),
            (
                "ProcessEnvironmentBlock",
                TebLayout::X64.peb(0),
                layout().peb(0),
            ),
            (
                "TlsSlots",
                TebLayout::X64.tls_slots(0),
                layout().tls_slots(0),
            ),
        ] {
            assert_ne!(x64, x86, "{name} would not move between the two layouts");
        }

        // The x64 `LastErrorValue` offset, read in the 32-bit process straight
        // after a sentinel went through the real `SetLastError`.
        let word = u64::from_str_radix(
            fixture
                .measured("x64_last_error_word")
                .trim_start_matches("0x"),
            16,
        )
        .expect("a hex word");
        assert_ne!(
            word,
            0xDEAD_1234,
            "TEB+{:#x} held the sentinel after all, which would mean the two layouts agree about \
             LastErrorValue and this whole module is unnecessary",
            TebLayout::X64.last_error(0)
        );
        assert_eq!(
            word,
            0,
            "TEB+{:#x} in a 32-bit process read back {word:#x} rather than the ERROR_SUCCESS this \
             measurement first found. Either value proves the point — the read succeeds and \
             returns the wrong field — but the *zero* is the one worth pinning: a guest that \
             checks GetLastError after a failed call is told the call succeeded",
            TebLayout::X64.last_error(0)
        );

        const MEM_COMMIT: u64 = 0x1000;
        let state = u64::from_str_radix(
            fixture
                .measured("x64_tls_slots_state")
                .trim_start_matches("0x"),
            16,
        )
        .expect("a hex state");
        assert_eq!(
            state,
            MEM_COMMIT,
            "TEB+{:#x} — the x64 TlsSlots base — is state {state:#x} in a 32-bit process. \
             MEM_COMMIT means an 8-strided read of the x64 array succeeds there and returns \
             numbers",
            TebLayout::X64.tls_slots(0)
        );
    }

    // =======================================================================
    // 6.4 — the 32-bit thread context, through a dump Windows wrote
    // =======================================================================

    /// The dump the 32-bit writer produced, loaded by rdex.
    fn loader32() -> MinidumpLoader<'static> {
        let fixture = fixture().expect("checked by the caller");
        MinidumpLoader::load(&fixture.dump32).expect("the 32-bit dump must load")
    }

    /// A dump of a WoW64 process written by a 32-bit writer reports x86, and
    /// rdex reads it as x86.
    #[test]
    fn a_32_bit_written_dump_of_a_wow64_process_is_read_as_x86() {
        let Some(_) = fixture() else { return };
        let loader = loader32();
        assert_eq!(
            ProcessTrait::get_architecture(&loader),
            ProcessArchitecture::X86
        );
        assert_eq!(loader.wow64_view(), Wow64View::Emulated32);
    }

    /// **6.4, against the register file Windows kept.** Eight GPRs, EIP, EFLAGS
    /// and the TEB, out of a `CONTEXT_X86` that `dbghelp` wrote and rdex parsed.
    #[test]
    fn the_32_bit_register_file_survives_the_dump_exactly() {
        let Some(fixture) = fixture() else { return };
        let loader = loader32();
        let recovered = loader
            .get_thread_context(fixture.tid)
            .expect("the dumped thread's context must be recoverable");

        assert_eq!(recovered.architecture(), ProcessArchitecture::X86);
        let kept = &fixture.context;
        assert_eq!(
            recovered.gprs(),
            // Encoding order: EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI. The
            // structure's own order is EDI first, so a reader that copied the
            // struct would have these reversed in pairs.
            [
                u64::from(kept.eax),
                u64::from(kept.ecx),
                u64::from(kept.edx),
                u64::from(kept.ebx),
                u64::from(kept.esp),
                u64::from(kept.ebp),
                u64::from(kept.esi),
                u64::from(kept.edi),
            ]
        );
        assert_eq!(recovered.rip, u64::from(kept.eip));
        assert_eq!(recovered.rsp(), u64::from(kept.esp));
        assert_eq!(recovered.rflags, u64::from(kept.eflags));
        assert_ne!(
            kept.eip, 0,
            "the read-back EIP is a live ntdll address; a zero would mean the reference itself is \
             empty and every comparison above holds vacuously"
        );
    }

    /// **6.4's named defect.** The XMM file and MXCSR come from
    /// `ExtendedRegisters`; `FloatSave` in a `CONTEXT_X86` is an x87
    /// `FLOATING_SAVE_AREA` and holds no XMM register.
    #[test]
    fn the_32_bit_xmm_file_comes_from_extended_registers_and_not_from_float_save() {
        let Some(fixture) = fixture() else { return };
        let kept = &fixture.context;

        let host_xmm: Vec<u128> = (0..8)
            .map(|i| {
                let at = XMM_OFFSET + i * 16;
                u128::from_le_bytes(kept.extended_registers[at..at + 16].try_into().unwrap())
            })
            .collect();
        let host_mxcsr = u32::from_le_bytes(
            kept.extended_registers[MXCSR_OFFSET..MXCSR_OFFSET + 4]
                .try_into()
                .unwrap(),
        );
        assert!(
            host_xmm.iter().any(|value| *value != 0),
            "Windows kept none of the XMM values this test set, so the comparison below could \
             not tell ExtendedRegisters from FloatSave"
        );

        let loader = loader32();
        let recovered = loader.get_thread_context(fixture.tid).unwrap();
        assert_eq!(recovered.xmms().len(), 8, "32-bit mode has eight XMMs");
        assert_eq!(recovered.xmms(), host_xmm.as_slice());
        assert_eq!(recovered.mxcsr, host_mxcsr);

        // And the value a reader that reached for `float_save` would have got
        // is not this one. The FLOATING_SAVE_AREA of a live thread holds the
        // x87 control and status words.
        let from_float_save = u128::from_le_bytes(
            kept.float_save[XMM_OFFSET.min(96)..][..16]
                .try_into()
                .unwrap(),
        );
        assert_ne!(
            recovered.xmms()[0],
            from_float_save,
            "XMM0 must not be what FloatSave holds"
        );
    }

    /// The branch Stage 6.2 recorded and could not then write: a 32-bit
    /// thread's TEB is the **FS** base, and the address is the dump's own.
    #[test]
    fn applying_the_dumped_32_bit_context_puts_the_dumps_teb_in_fs() {
        let Some(fixture) = fixture() else { return };
        let loader = loader32();
        let recovered = loader.get_thread_context(fixture.tid).unwrap();

        let teb =
            u64::from_str_radix(fixture.measured("teb").trim_start_matches("0x"), 16).unwrap();
        assert_eq!(
            recovered.teb, teb,
            "the dump's TEB for this thread must be the one the thread itself read out of \
             fs:[0x18]"
        );
        assert!(
            teb < 0x1_0000_0000,
            "a 32-bit TEB is below 4 GiB; {teb:#x} is the 64-bit one, which is what a dump \
             written from the 64-bit side reports"
        );

        let mut engine: Engine<OwnedMemory> =
            Engine::new_memory(EngineMode::Mode32, OwnedMemory::new());
        apply_thread_context(&mut engine, &recovered);
        assert_eq!(engine.cpu.segments.fs.base, teb);
        assert_eq!(
            engine.cpu.segments.gs.base, 0,
            "the x64 line would have put the TEB on GS, and every fs:[..] afterwards would have \
             resolved against a base of zero without reporting anything"
        );
        assert_eq!(
            engine.reg_read(Register::RAX),
            u64::from(fixture.context.eax)
        );
        assert_eq!(engine.reg_read(Register::R8), 0, "there is no R8 to write");
    }

    // =======================================================================
    // X7 — a WoW64 dump is not simply an x86 dump
    // =======================================================================

    /// **X7's first question, answered by measurement.** Neither writer reports
    /// `PROCESSOR_ARCHITECTURE_IA32_ON_WIN64` (10). The plan expected it to be
    /// the marker of a WoW64 dump; it is not one on this host.
    #[test]
    fn neither_writer_reports_ia32_on_win64_for_a_wow64_process() {
        let Some(fixture) = fixture() else { return };
        const IA32_ON_WIN64: u16 = 10;
        const AMD64: u16 = 9;
        const INTEL: u16 = 0;

        for (path, expected, who) in [
            (&fixture.dump32, INTEL, "the 32-bit writer"),
            (&fixture.dump64, AMD64, "the 64-bit writer"),
        ] {
            let dump = minidump::Minidump::read_path(path).expect("the dump must parse");
            let info = dump
                .get_stream::<minidump::MinidumpSystemInfo>()
                .expect("a dump Windows wrote has a system-info stream");
            let reported = info.raw.processor_architecture;
            assert_ne!(
                reported, IA32_ON_WIN64,
                "{who} reported IA32_ON_WIN64 after all, which would make this file's finding \
                 wrong and `Wow64View` unnecessary"
            );
            assert_eq!(
                reported, expected,
                "{who} reported processor_architecture {reported} for a WoW64 process"
            );
        }
    }

    /// **X7's second question.** A 64-bit writer captures the 64-bit view: the
    /// thread contexts are `CONTEXT_AMD64`, not the 32-bit register file, and
    /// the TEB it reports for the thread is not the one the 32-bit program
    /// reads through FS.
    ///
    /// Both halves are why `Wow64View::NativeOfWow64` is refused rather than
    /// presented: there is no 32-bit register state in the file to present, and
    /// the TEB address in it is the wrong one to hang FS off.
    #[test]
    fn a_64_bit_writer_captures_no_32_bit_context_at_all() {
        let Some(fixture) = fixture() else { return };
        let dump = minidump::Minidump::read_path(&fixture.dump64).unwrap();
        let info = dump.get_stream::<minidump::MinidumpSystemInfo>().unwrap();
        let misc = dump.get_stream::<minidump::MinidumpMiscInfo>().ok();
        let threads = dump
            .get_stream::<minidump::MinidumpThreadList>()
            .expect("threads");

        assert!(!threads.threads.is_empty());
        for thread in threads.threads.iter() {
            let context = thread
                .context(&info, misc.as_ref())
                .expect("every thread of a dump Windows wrote has a context");
            assert!(
                matches!(context.raw, minidump::MinidumpRawContext::Amd64(_)),
                "thread {} of the 64-bit-written dump carries a non-AMD64 context, which would \
                 mean the 32-bit register file is recoverable from it after all",
                thread.raw.thread_id
            );
        }

        // The 32-bit TEB the probe read out of its own `fs:[0x18]`, against the
        // TEB the 64-bit writer records for that same thread.
        //
        // Both are below 4 GiB — a WoW64 thread's *64-bit* TEB is allocated low
        // so that its 32-bit twin can sit beside it, which is worth knowing
        // because "is it above 4 GiB" is the obvious-looking test and is wrong.
        // What separates them is that they are different addresses.
        let probe_teb =
            u64::from_str_radix(fixture.measured("teb").trim_start_matches("0x"), 16).unwrap();
        let dumped = threads
            .threads
            .iter()
            .find(|thread| thread.raw.thread_id == fixture.tid)
            .expect("the probe's main thread is in the dump");
        assert_ne!(
            dumped.raw.teb, probe_teb,
            "the 64-bit writer recorded {:#x} as this thread's TEB and the thread itself reads \
             {probe_teb:#x} out of fs:[0x18]. If these were the same address the native view \
             would carry the 32-bit TEB after all",
            dumped.raw.teb
        );
    }

    /// **X7's third question.** The 64-bit view's module list holds *both*
    /// worlds and lists the image twice, so `find_module` answers `ntdll.dll`
    /// with the 64-bit one — which a 32-bit guest never called.
    #[test]
    fn the_64_bit_view_of_a_wow64_process_holds_both_module_worlds() {
        let Some(fixture) = fixture() else { return };
        let dump = minidump::Minidump::read_path(&fixture.dump64).unwrap();
        let modules = dump
            .get_stream::<minidump::MinidumpModuleList>()
            .expect("modules");

        let paths: Vec<String> = modules
            .iter()
            .map(|module| module.code_file().to_lowercase())
            .collect();
        assert!(
            paths.iter().any(|path| path.contains("\\syswow64\\")),
            "the 64-bit view must contain the SysWOW64 modules: {paths:?}"
        );
        assert!(
            paths.iter().any(|path| path.contains("wow64.dll")),
            "and the 64-bit half of the thunking layer: {paths:?}"
        );

        let probe_entries = paths.iter().filter(|path| path.contains("probe32")).count();
        assert_eq!(
            probe_entries, 2,
            "the image itself is listed twice in the 64-bit view of a WoW64 process — once per \
             loader — so `get_module_by_name` has two answers and returns whichever came first: \
             {paths:?}"
        );

        let ntdlls = paths
            .iter()
            .filter(|path| path.ends_with("ntdll.dll"))
            .count();
        assert_eq!(
            ntdlls, 2,
            "and so is ntdll: the System32 one the 32-bit program never called, and the SysWOW64 \
             one it did: {paths:?}"
        );
    }

    /// The 32-bit view has one world, and its paths are **redirected**: the
    /// SysWOW64 modules are reported under `System32`.
    ///
    /// This is why the decision in [`Wow64View`] is made on the module list's
    /// *contents* and not on its paths — the path cannot tell you which world a
    /// module came from.
    #[test]
    fn the_32_bit_view_reports_its_syswow64_modules_under_system32() {
        let Some(fixture) = fixture() else { return };
        let dump = minidump::Minidump::read_path(&fixture.dump32).unwrap();
        let modules = dump
            .get_stream::<minidump::MinidumpModuleList>()
            .expect("modules");
        let entries: Vec<(String, u64)> = modules
            .iter()
            .map(|module| (module.code_file().to_lowercase(), module.base_address()))
            .collect();

        assert!(
            entries
                .iter()
                .all(|(path, _)| !path.contains("\\syswow64\\")),
            "the 32-bit view sees redirected paths, so none of them says SysWOW64: {entries:?}"
        );
        let ntdll = entries
            .iter()
            .find(|(path, _)| path.ends_with("ntdll.dll"))
            .expect("every process has an ntdll");
        assert!(
            ntdll.0.contains("\\system32\\"),
            "the 32-bit view reports its ntdll under System32: {ntdll:?}"
        );
        assert!(
            ntdll.1 < 0x1_0000_0000,
            "and its base is below 4 GiB, which is the only thing that says it is really the \
             SysWOW64 one: {ntdll:?}"
        );
        assert_eq!(
            entries
                .iter()
                .filter(|(path, _)| path.contains("probe32"))
                .count(),
            1,
            "the image is listed once: {entries:?}"
        );
    }

    /// **X7's decision, gated.** `MinidumpLoader::load` refuses the 64-bit view
    /// of a WoW64 process by name, and the opt-in reads it.
    #[test]
    fn the_64_bit_view_of_a_wow64_process_is_refused_by_name_and_openable_on_purpose() {
        let Some(fixture) = fixture() else { return };

        let error = match MinidumpLoader::load(&fixture.dump64) {
            Ok(_) => panic!(
                "a dump of a 32-bit process taken by a 64-bit writer must not load as an \
                 ordinary x86-64 process"
            ),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains("WoW64") && error.contains("wow64cpu.dll"),
            "the refusal must say what it found, but said: {error}"
        );
        assert!(
            error.contains("load_native_view_of_wow64"),
            "and must name the way in, but said: {error}"
        );

        let loader = MinidumpLoader::load_native_view_of_wow64(&fixture.dump64)
            .expect("the opt-in must open exactly the dump `load` refused");
        assert_eq!(loader.wow64_view(), Wow64View::NativeOfWow64);
        assert_eq!(
            ProcessTrait::get_architecture(&loader),
            ProcessArchitecture::X64,
            "and it presents what the bytes say: the native view"
        );

        // The 32-bit dump of the same process goes through `load` unchanged.
        let ok = MinidumpLoader::load(&fixture.dump32)
            .expect("the 32-bit view is the one rdex presents, and is not refused");
        assert_eq!(ok.wow64_view(), Wow64View::Emulated32);
    }

    /// An ordinary dump — one this repository already takes, of a process that
    /// is not WoW64 — is `Wow64View::Native` and untouched by any of this.
    ///
    /// Without this the refusal above could be firing on every dump and both
    /// halves would still look checked.
    #[test]
    fn a_dump_of_a_process_that_is_not_wow64_is_not_affected() {
        let Some(fixture) = fixture() else { return };
        // This test binary is a 64-bit process; a dump of *it* has no WoW64
        // support DLL in its module list.
        let path = fixture.dump64.with_file_name("native.dmp");
        dump_fixture::write_dump(&path, MINIDUMP_NORMAL, Vec::new());

        let loader = MinidumpLoader::load(&path).expect("and must load without any WoW64 refusal");
        assert_eq!(loader.wow64_view(), Wow64View::Native);
        assert_eq!(
            ProcessTrait::get_architecture(&loader),
            ProcessArchitecture::X64
        );
    }

    /// Task ARCH-AUDIT-2a2 step 0b (d), the owner's O6: the snapshot of each
    /// view says which worlds it holds, and nothing else it answered moves
    /// (width and architecture here; modules, origins and searches are
    /// pinned by the 2a1 parity, Q1 and `old_disk_view.recorded` tests). The
    /// 32-bit writer's dump holds the guest only; the 64-bit writer's both,
    /// each module's world read from its captured header; a dump of this
    /// 64-bit test process one.
    #[test]
    fn each_views_snapshot_says_which_worlds_it_holds_and_answers_as_before() {
        use rdex::DiskImageOptions;
        use rdex::origin::OriginSet;
        use rdex::piece_memory::AddressWidth;
        use rdex::process_snapshot::ProcessWorlds;
        use remu64::memory::MemoryTrait;
        let Some(fixture) = fixture() else { return };
        let files = DiskImageOptions::searching().nt_symbol_path(false);

        let guest = loader32()
            .snapshot(&files)
            .expect("of_minidump, 32-bit writer");
        assert_eq!(guest.worlds(), ProcessWorlds::Wow64GuestOnly);
        assert_eq!(guest.address_width(), AddressWidth::Bits32);
        assert_eq!(guest.architecture(), ProcessArchitecture::X86);

        let native_view = MinidumpLoader::load_native_view_of_wow64(&fixture.dump64_full)
            .expect("the native view");
        let both = native_view
            .snapshot(&files)
            .expect("of_minidump, 64-bit writer");
        assert_eq!(both.worlds(), ProcessWorlds::Wow64Both);
        assert_eq!(both.address_width(), AddressWidth::Bits64);
        assert_eq!(both.architecture(), ProcessArchitecture::X64);
        let guest_modules: Vec<&str> = both
            .modules_in(TebWidth::Bits32)
            .map(|m| m.name.as_str())
            .collect();
        let host_modules: Vec<(&str, u64)> = both
            .modules_in(TebWidth::Bits64)
            .map(|m| (m.name.as_str(), m.base))
            .collect();
        assert!(
            guest_modules
                .iter()
                .any(|name| name.eq_ignore_ascii_case("kernel32.dll")),
            "the 32-bit world's kernel32: {guest_modules:?}"
        );
        assert!(
            host_modules
                .iter()
                .any(|(name, base)| name.eq_ignore_ascii_case("ntdll.dll") && *base >= 1 << 32),
            "the 64-bit world's ntdll above 4 GiB: {host_modules:?}"
        );
        assert!(
            host_modules
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("wow64cpu.dll")),
            "wow64cpu.dll is a 64-bit PE: {host_modules:?}"
        );
        // The 32-bit world of the native view cannot address the 64-bit ntdll.
        let (_, high) = host_modules
            .iter()
            .copied()
            .find(|(_, base)| *base >= 1 << 32)
            .expect("a module above 4 GiB");
        let mut byte = [0u8; 1];
        assert!(
            both.memory(OriginSet::CURRENT)
                .read(high, &mut byte)
                .is_ok()
        );
        assert!(
            both.memory_in(TebWidth::Bits32, OriginSet::CURRENT)
                .read(high, &mut byte)
                .is_err()
        );

        let path = fixture.dump64.with_file_name("native-worlds.dmp");
        dump_fixture::write_dump(&path, MINIDUMP_NORMAL, Vec::new());
        let native = MinidumpLoader::load(&path)
            .expect("a dump of this process")
            .snapshot(&files)
            .expect("of_minidump, native");
        assert_eq!(native.worlds(), ProcessWorlds::Native);
        assert_eq!(native.address_width(), AddressWidth::Bits64);
    }

    // =======================================================================
    // Task WOW64-CTX: the 32-bit context out of a 64-bit writer's dump.
    // =======================================================================

    /// The eight GPRs (encoding order), EIP, ESP, EBP and EFLAGS of a
    /// recovered context against `Wow64GetThreadContext`'s, field by field.
    fn assert_same_32_bit_registers(recovered: &ThreadContext, kept: &Wow64Context, what: &str) {
        assert_eq!(recovered.architecture(), ProcessArchitecture::X86, "{what}");
        assert_eq!(
            recovered.gprs(),
            [
                u64::from(kept.eax),
                u64::from(kept.ecx),
                u64::from(kept.edx),
                u64::from(kept.ebx),
                u64::from(kept.esp),
                u64::from(kept.ebp),
                u64::from(kept.esi),
                u64::from(kept.edi),
            ],
            "{what}: the eight GPRs"
        );
        assert_eq!(recovered.rip, u64::from(kept.eip), "{what}: EIP");
        assert_eq!(recovered.rsp(), u64::from(kept.esp), "{what}: ESP");
        assert_eq!(recovered.gprs()[5], u64::from(kept.ebp), "{what}: EBP");
        assert_eq!(recovered.rflags, u64::from(kept.eflags), "{what}: EFLAGS");
        assert_ne!(kept.eip, 0, "{what}: the reference EIP is empty");
        assert_ne!(kept.esp, 0, "{what}: the reference ESP is empty");
    }

    /// XMM0..7 and MXCSR of a recovered context against the reference's
    /// `ExtendedRegisters`.
    fn assert_same_32_bit_vector_state(recovered: &ThreadContext, kept: &Wow64Context, what: &str) {
        let host_xmm: Vec<u128> = (0..8)
            .map(|i| {
                let at = XMM_OFFSET + i * 16;
                u128::from_le_bytes(kept.extended_registers[at..at + 16].try_into().unwrap())
            })
            .collect();
        let host_mxcsr = u32::from_le_bytes(
            kept.extended_registers[MXCSR_OFFSET..MXCSR_OFFSET + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(recovered.xmms(), host_xmm.as_slice(), "{what}: XMM0..7");
        assert_eq!(recovered.mxcsr, host_mxcsr, "{what}: MXCSR");
    }

    /// **WOW64-CTX, the CPU area.** A 64-bit writer's full dump of the
    /// suspended WOW64 thread carries no 32-bit context in its thread list;
    /// the reader takes it out of the thread's CPU area, and it is the
    /// register file `Wow64GetThreadContext` reported, exactly.
    #[test]
    fn the_32_bit_context_of_a_64_bit_writers_dump_is_the_cpu_areas_and_the_hosts() {
        let Some(fixture) = fixture() else { return };
        let loader = MinidumpLoader::load_native_view_of_wow64(&fixture.dump64_full)
            .expect("the 64-bit view opens on purpose");
        let answer = loader
            .thread_context_of_width(fixture.tid, TebWidth::Bits32)
            .unwrap_or_else(|refusal| panic!("the 32-bit context must be read: {refusal}"));
        let ContextSource::CpuArea {
            teb64, area, flags, ..
        } = answer.source
        else {
            panic!(
                "a thread parked in a wait is in 64-bit code, so the CPU area answers: {:?}",
                answer.source
            );
        };
        // `Wow64SetThreadContext` sets RESET_STATE; the measured bit 1 rides along.
        assert_eq!(
            flags & 1,
            1,
            "Wow64SetThreadContext sets WOW64_CPURESERVED_FLAG_RESET_STATE (flags {flags:#x})"
        );
        eprintln!("WOW64-CTX: teb64 {teb64:#x}, area {area:#x}, flags {flags:#x}");
        assert_same_32_bit_registers(&answer.context, &fixture.context, "CPU area");
        assert_same_32_bit_vector_state(&answer.context, &fixture.context, "CPU area");
        assert_eq!(answer.context.thread_id, fixture.tid);
        assert_eq!(
            answer.context.teb, 0,
            "the TEB is the proven door's, not this one's"
        );

        // The 32-bit writer's own record of the same thread agrees.
        let recorded = loader32()
            .thread_context_of_width(fixture.tid, TebWidth::Bits32)
            .unwrap();
        assert_eq!(recorded.source, ContextSource::Recorded);
        assert_eq!(recorded.context, answer.context);

        // The presented width is what `get_thread_context` reads, TEB aside.
        let native = loader
            .thread_context_of_width(fixture.tid, TebWidth::Bits64)
            .unwrap();
        assert_eq!(native.source, ContextSource::Recorded);
        let mut expected = loader.get_thread_context(fixture.tid).unwrap();
        expected.teb = 0;
        assert_eq!(native.context, expected);

        // Every other thread of the dump is answered too, none refused.
        for tid in loader.thread_ids() {
            if let Err(refusal) = loader.thread_context_of_width(tid, TebWidth::Bits32) {
                panic!("thread {tid} of the full dump was refused: {refusal}");
            }
        }
    }

    /// **WOW64-CTX, refused by name.** A dump that captured the TEBs and not
    /// the CPU area refuses with `PE0209`; one that captured no TEB at all
    /// (`MiniDumpNormal`) refuses with `PE0204` rather than read the
    /// unverified TEB's slot. The 32-bit writer's dump has no 64-bit
    /// context to give: `PE0203`.
    #[test]
    fn a_dump_without_the_cpu_area_refuses_by_name() {
        let Some(fixture) = fixture() else { return };
        let loader = MinidumpLoader::load_native_view_of_wow64(&fixture.dump64_teb_only)
            .expect("the 64-bit view opens on purpose");
        let refusal = loader
            .thread_context_of_width(fixture.tid, TebWidth::Bits32)
            .expect_err("the CPU area is not captured");
        assert!(
            matches!(refusal, Wow64ContextRefusal::AreaNotCaptured { .. }),
            "{refusal}"
        );
        assert_eq!(refusal.code(), "PE0209");

        let normal = MinidumpLoader::load_native_view_of_wow64(&fixture.dump64)
            .expect("the 64-bit view opens on purpose");
        let refusal = normal
            .thread_context_of_width(fixture.tid, TebWidth::Bits32)
            .expect_err("no TEB is captured");
        assert_eq!(refusal.code(), "PE0204", "{refusal}");

        let refusal = loader32()
            .thread_context_of_width(fixture.tid, TebWidth::Bits64)
            .expect_err("a 32-bit writer records no 64-bit context");
        assert_eq!(refusal.code(), "PE0203", "{refusal}");
    }

    /// **WOW64-CTX, `PE0205` on a real dump.** A thread of a process that is
    /// not WoW64, asked for its 32-bit world: its TEB64 proves by its own
    /// self-pointer, and the place a TEB32 sibling would be holds no TEB, so
    /// the reader refuses `NotShownWow64` rather than read whatever is there.
    ///
    /// Until task K2 stage GREEN part 2 that variant was reached only by the
    /// unit tests of `wow64_context.rs`, over memory they build; this is a
    /// dump of this very test process, written by `MiniDumpWriteDump` with
    /// full memory so the TEB is captured.
    #[test]
    fn a_native_thread_asked_for_its_32_bit_world_is_refused_not_shown_wow64() {
        let Some(fixture) = fixture() else { return };
        let path = fixture.dump64.with_file_name("native-full.dmp");
        dump_fixture::write_dump(&path, dump_fixture::MINIDUMP_WITH_FULL_MEMORY, Vec::new());
        let loader = MinidumpLoader::load(&path).expect("a dump of this 64-bit process");
        assert_eq!(loader.wow64_view(), Wow64View::Native);

        // The presented world answers, so the dump and the thread are sound.
        let tid = unsafe { crate::dump_fixture::win32::GetCurrentThreadId() };
        let native = loader
            .thread_context_of_width(tid, TebWidth::Bits64)
            .unwrap_or_else(|refusal| panic!("the presented world must answer: {refusal}"));
        assert_eq!(native.source, ContextSource::Recorded);
        assert_ne!(native.context.rsp(), 0);

        // The 32-bit world of a thread that has none: PE0205, by name.
        let refusal = loader
            .thread_context_of_width(tid, TebWidth::Bits32)
            .expect_err("this process has no 32-bit world");
        assert!(
            matches!(refusal, Wow64ContextRefusal::NotShownWow64 { .. }),
            "{refusal}"
        );
        assert_eq!(refusal.code(), "PE0205");
        // The refusal names the thread and leads with its code, because the
        // object census carries this sentence into its own `PE0191`.
        let said = refusal.to_string();
        assert!(said.starts_with("PE0205"), "{said}");
        assert!(said.contains(&tid.to_string()), "{said}");

        // Every other thread of the dump is refused the same way, none
        // answered: a 64-bit process has one world.
        for other in loader.thread_ids() {
            let refusal = loader
                .thread_context_of_width(other, TebWidth::Bits32)
                .expect_err("no thread of a native process has a 32-bit world");
            assert_eq!(
                refusal.code(),
                if matches!(refusal, Wow64ContextRefusal::Teb64NotProven { .. }) {
                    // A thread whose TEB the writer did not capture is
                    // refused earlier, by name.
                    "PE0204"
                } else {
                    "PE0205"
                },
                "thread {other}: {refusal}"
            );
        }
    }

    /// A WOW64 thread stopped **while executing 32-bit code**, and the dump
    /// a 64-bit writer took of it.
    pub struct SpinFixture {
        tid: u32,
        /// `Wow64GetThreadContext` of the suspended thread.
        context: Wow64Context,
        /// `MiniDumpWithFullMemory` by this process's 64-bit `dbghelp`.
        dump: PathBuf,
    }

    static SPIN_FIXTURE: OnceLock<Result<SpinFixture, NoFixture>> = OnceLock::new();

    /// The spin fixture, or `None` after counting a skip (the same rules as
    /// [`fixture`]).
    fn spin_fixture() -> Option<&'static SpinFixture> {
        match SPIN_FIXTURE.get_or_init(|| caught(build_spin_fixture)) {
            Ok(fixture) => Some(fixture),
            Err(NoFixture::Panicked(message)) => panic!(
                "the WoW64 spin fixture panicked while being built, and this test cannot run without it. The first test to reach it saw: {message}"
            ),
            Err(NoFixture::Skip(reason)) => {
                super::ORACLE_SKIPPED.fetch_add(1, super::Ordering::Relaxed);
                if super::strict() {
                    panic!(
                        "RDEX_REQUIRE_WOW64_ORACLE=1 but the WoW64 spin fixture could not be built, so the compatibility-mode case was measured against nothing: {reason}"
                    );
                }
                eprintln!("skipping: {reason}");
                None
            }
        }
    }

    fn build_spin_fixture() -> Result<SpinFixture, String> {
        let directory = scratch_directory().join("spin");
        std::fs::create_dir_all(&directory)
            .map_err(|error| format!("the spin directory could not be made: {error}"))?;
        let probe = build_probe(&directory)?;
        let dump = directory.join("wow64-spin-from64-full.dmp");
        let mut child = Doomed(
            Command::new(&probe)
                .arg("--spin")
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|error| format!("the 32-bit probe could not be started: {error}"))?,
        );
        let pid = child.0.id();
        let mut tid = None;
        {
            let stdout = child.0.stdout.take().expect("stdout was piped");
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let read = reader
                    .read_line(&mut line)
                    .map_err(|error| format!("reading the probe's output failed: {error}"))?;
                if read == 0 {
                    return Err("the spinning probe exited before it was ready".to_string());
                }
                let line = line.trim();
                if line == "ready" {
                    break;
                }
                if let Some(text) = line.strip_prefix("tid ") {
                    tid = text.parse().ok();
                }
            }
        }
        let tid: u32 = tid.ok_or("the spinning probe printed no thread id")?;
        // SAFETY: every handle is checked before use and closed on the way
        // out; the child is this test's own and is killed by `Doomed`.
        let context = unsafe {
            let process = win32::OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
            if process.is_null() {
                return Err(format!("OpenProcess failed: {}", win32::GetLastError()));
            }
            let thread = win32::OpenThread(THREAD_ALL_ACCESS, 0, tid);
            if thread.is_null() {
                win32::CloseHandle(process);
                return Err(format!("OpenThread failed: {}", win32::GetLastError()));
            }
            if win32::SuspendThread(thread) == u32::MAX {
                win32::CloseHandle(thread);
                win32::CloseHandle(process);
                return Err(format!("SuspendThread failed: {}", win32::GetLastError()));
            }
            let mut context = Wow64Context {
                context_flags: WOW64_CONTEXT_ALL,
                ..Default::default()
            };
            let ok = win32::Wow64GetThreadContext(thread, &mut context);
            let error = win32::GetLastError();
            win32::CloseHandle(thread);
            if ok == 0 {
                win32::CloseHandle(process);
                return Err(format!("Wow64GetThreadContext failed: {error}"));
            }
            dump_fixture::write_dump_of(
                process,
                pid,
                &dump,
                dump_fixture::MINIDUMP_WITH_FULL_MEMORY,
            );
            win32::CloseHandle(process);
            context
        };
        drop(child);
        Ok(SpinFixture { tid, context, dump })
    }

    /// **WOW64-CTX, compatibility mode.** A thread suspended while running
    /// 32-bit code is recorded by the 64-bit writer with the 32-bit code
    /// selector, and its 32-bit registers are that recorded frame's low
    /// halves, not the (stale) CPU area: both against `Wow64GetThreadContext`.
    #[test]
    fn a_thread_stopped_in_32_bit_code_is_read_from_its_recorded_frame() {
        let Some(fixture) = spin_fixture() else {
            return;
        };
        let loader = MinidumpLoader::load_native_view_of_wow64(&fixture.dump)
            .expect("the 64-bit view opens on purpose");
        let answer = loader
            .thread_context_of_width(fixture.tid, TebWidth::Bits32)
            .unwrap_or_else(|refusal| panic!("the 32-bit context must be read: {refusal}"));
        assert_eq!(answer.source, ContextSource::CompatibilityModeFrame);
        assert_same_32_bit_registers(&answer.context, &fixture.context, "compatibility mode");
        assert_same_32_bit_vector_state(&answer.context, &fixture.context, "compatibility mode");
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
