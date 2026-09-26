//! The join: a 32-bit function run **out of a PE file** and **out of a
//! minidump**, against a real 32-bit Windows thread.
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
//! # The gap this closes
//!
//! Two halves of this claim were already hardware-checked and the seam between
//! them had never been executed once:
//!
//! - `rdex/tests/win32_abi_oracle.rs` proves the **32-bit ABI** against
//!   compiler-emitted code, and says in as many words that **`PeProcess` is not
//!   used**: it maps the fixture with `PeImage` into a bare `ProcessTrait` and
//!   gives the guest a TEB address that points at nothing.
//! - `rdex/tests/pe_process_host_oracle.rs` proves the **PE32 loader** — 60 MB
//!   of SysWOW64 matched against the OS — and never runs a function.
//!
//! So the synthetic TEB and PEB a 32-bit [`PeProcess`] builds, the address it
//! maps the image at, and the import trampolines it binds had never carried a
//! call. Neither had a 32-bit dump: `wow64_host_oracle.rs` builds a real WoW64
//! process and dumps it, and compares *fields*, not answers.
//!
//! This file executes both seams. **Nothing here writes an expected number
//! down.** Every expectation is produced by the fixture running natively as a
//! real 32-bit process on this CPU, and printed by it.
//!
//! # Why the reference is a child process and not a mode excursion
//!
//! `win32_abi_oracle.rs` gets its 32-bit reference by far-jumping into a
//! `D/B=1, L=0` code segment inside the 64-bit test process. That works for
//! arithmetic and **cannot** work for anything that reads `FS`, which is the
//! whole of what a loader-provided world is reached through. Measured on this
//! host: a native x64 thread's `KGDT64_R3_CMTEB` (selector `0x53`) is present
//! and 32-bit, and `mov eax, fs:[0x18]` executed through it inside the
//! excursion takes an access violation — the descriptor does not describe a
//! readable 32-bit TEB for a thread that is not WoW64. A callee that reaches
//! the TEB therefore needs a *real* 32-bit thread as its reference, and that is
//! what `rdex/tests/win32_fixture/join32.rs` is: it runs each callee natively,
//! prints the address it called and the answer it got, and then parks so this
//! file can dump it.
//!
//! # What each comparison crosses
//!
//! A comparison that "runs end to end" but arranges the world itself proves
//! nothing new, so every row below carries the [`Seam`]s its answer depends on
//! and [`the_join_crosses_the_seams_it_claims`] is the floor under that. The
//! arithmetic rows cross the weakest seam there is — the image came out of the
//! loader's own address space, at the loader's own page protections — and they
//! are here as the **control**: if a world row disagrees and its arithmetic row
//! agrees, the fault is in the world and not in the bytes or the marshalling.
//!
//! # Host requirements
//!
//! Windows on x86-64, the `i686-pc-windows-msvc` target for the pinned
//! toolchain, the ability to start a WoW64 child process, and a `dbghelp` that
//! writes a full-memory dump. `RDEX_REQUIRE_WIN32_JOIN_ORACLE=1` turns every
//! one of those skips into a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! None in this file. `tests/` is a separate crate and is exempt anyway, but
//! everything here is a child process, a file and `rdex`'s own API — the
//! fixture does the segment reads, inside the 32-bit process where they are
//! ordinary.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many cases have skipped. Nothing reads it at runtime; it exists so a
/// skip is *countable* rather than only an `eprintln!` that `cargo test`
/// swallows for a passing test.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether a skip must be a failure.
fn strict() -> bool {
    std::env::var("RDEX_REQUIRE_WIN32_JOIN_ORACLE").as_deref() == Ok("1")
}

/// The decision behind every gate below, taking both inputs as arguments so the
/// strict-mode panic can be exercised on a host that has the capability.
fn oracle_check(capable: bool, strict: bool, what: &str) -> bool {
    if capable {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_WIN32_JOIN_ORACLE=1 but this host cannot {what}: the comparisons that \
             depend on it did not run, so they verified nothing"
        );
    }
    eprintln!("skipping: this host cannot {what}");
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true, "do the thing"));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false, "do the thing"));
}

#[test]
fn a_capable_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true, "do the thing"));
}

/// On a host the comparisons were compiled away on, the only thing left to
/// check is that the gate says so rather than the cases silently not existing.
#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_join_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !oracle_check(
            cfg!(all(windows, target_arch = "x86_64")),
            strict(),
            "start a 32-bit Windows process"
        ),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

/// Running a child with a deadline, named on failure — the 32-bit dump
/// writer below goes through it (G1 fix round 1, M8).
#[cfg(all(windows, target_arch = "x86_64"))]
mod child_run;

#[cfg(all(windows, target_arch = "x86_64"))]
mod join {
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
    use super::{ORACLE_SKIPPED, Ordering, strict};
    use rdex::minidump_loader::{MinidumpLoader, Wow64View};
    use rdex::win32_call::{Abi, Win32Argument};
    use rdex::{FunctionExecutor, PeProcess, ProcessArchitecture, ProcessTrait, ReturnKind};
    use remu64::memory::MemoryTrait as _;
    use std::collections::{BTreeSet, HashMap};
    use std::io::BufRead;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::OnceLock;

    /// `MiniDumpWithFullMemory`.
    ///
    /// **Not `MiniDumpNormal`**, and the difference is the whole cell.
    /// Measured: a `MiniDumpNormal` dump of the fixture is 14,839 bytes, and
    /// every one of the three calls below fails it with *"Attempted a 1-byte
    /// fetch of an unmapped page"* at the callee's own entry — a normal dump
    /// carries thread stacks and a module list and **no code**. The
    /// full-memory dump of the same process is about 9 MB, and with it no page
    /// is invented: `enable_zero_fill` is deliberately left **off** below and
    /// `synthesized_pages()` is asserted empty, so a page the dump did not
    /// capture is a failed run rather than a zero the filler made up.
    const MINIDUMP_WITH_FULL_MEMORY: u32 = 0x0000_0002;

    /// Which seam a comparison's answer depends on.
    ///
    /// A row that crosses none is scaffolding. Every row below names at least
    /// one, and [`super::join::the_join_crosses_the_seams_it_claims`] is the
    /// floor under the set.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Seam {
        /// The bytes executed came out of the loader's own address space at the
        /// loader's own page rights — `PeProcess` mapping sections from the
        /// section table, or `MinidumpLoader` handing back the dump's captured
        /// pages — and **not** from this test mapping the image itself at
        /// `Permission::ALL`, which is what `win32_abi_oracle.rs` does.
        ///
        /// The weakest seam here, and the arithmetic rows' only one. Its value
        /// is localisation rather than strength: when a world row disagrees and
        /// its arithmetic row agrees, the fault is in the world and not in the
        /// bytes or the marshalling.
        ImageMappedByTheLoader,
        /// The answer contains `PEB.ImageBaseAddress` compared against the
        /// image's own `__ImageBase`, so it is wrong unless the base the loader
        /// mapped at is the base it published.
        BasePublishedByTheLoader,
        /// The image was **moved** off its preferred base, so `__ImageBase`
        /// only reads back as the mapped base if `HIGHLOW` relocations were
        /// applied — and `PEB.ImageBaseAddress` only matches it if the loader
        /// published the base it mapped at rather than the one the file asked
        /// for. At the preferred base those two numbers are equal and the
        /// difference between them is invisible, which is why this row exists
        /// and why its base is chosen by the test on purpose.
        RelocatedByTheLoader,
        /// `FS:[0x18]`/`FS:[0x30]` reached the synthetic TEB `PeProcess` built
        /// and `VMContext` pointed the segment at, and `NtTib.Self` and
        /// `NtTib.ExceptionList` in it were what a 32-bit thread needs.
        SyntheticTeb,
        /// `PEB.ProcessHeap` and `PEB.ImageBaseAddress` were read out of the
        /// synthetic PEB `PeProcess` built, through the pointer its TEB holds.
        SyntheticPeb,
        /// An indirect call through the image's own import address table
        /// reached a trampoline `bind_pe_imports` wrote there, from the
        /// **32-bit** trampoline band, and the emulated `GetProcessHeap`
        /// answered it.
        ImportTrampolines,
        /// `FS` reached the TEB `MinidumpLoader` read out of the dump's thread
        /// list, and the TEB the dumped process really had was captured well
        /// enough to walk.
        DumpTeb,
        /// The PEB the dumped process really had, reached through that TEB.
        DumpPeb,
        /// An indirect call through the dumped image's own already-bound import
        /// address table into the dumped `kernel32`'s real code.
        DumpBoundImport,
        /// A fault under a handler the callee linked at `FS:[0]` reached that
        /// handler through the dispatcher's chain walk, the record accepted
        /// against the thread's stack bounds — the layout's band, where the
        /// record was pushed, **or** the TEB's `StackLimit..StackBase`, which
        /// out of a dump is the dumped thread's own stack (hardening wave 5
        /// task 6, review H1) — and the handler's `RtlUnwind` landed.
        ExceptionChain,
    }

    /// One comparison: what a real 32-bit thread answered, and what the
    /// emulator answered when the world came from the loader under test.
    struct Comparison {
        /// `"PE"` or `"dump"`, for the report.
        source: &'static str,
        callee: &'static str,
        /// What the fixture printed after calling this callee natively.
        native: u32,
        /// `Ok` with the emulated answer, or `Err` with why the run could not
        /// happen at all. **The `Err` bucket is capped at zero** — a harness
        /// whose whole population lands in a could-not-run class is a green
        /// test that measured nothing.
        emulated: Result<u32, String>,
        seams: &'static [Seam],
    }

    impl Comparison {
        fn agrees(&self) -> bool {
            self.emulated
                .as_ref()
                .is_ok_and(|&value| value == self.native)
        }
    }

    // =======================================================================
    // The fixture: one 32-bit program, run once, dumped once.
    // =======================================================================

    /// A child process that is killed when this value is dropped.
    struct Doomed(Child);

    impl Drop for Doomed {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    pub struct Fixture {
        /// What the fixture printed about itself, `key -> value`.
        measurements: HashMap<String, String>,
        /// The fixture's bytes **as they are on disk**, which is what the PE
        /// cell hands to `PeProcess::from_bytes`.
        file: Vec<u8>,
        /// A full-memory dump of the fixture process, written by the fixture's
        /// own (SysWOW64) `dbghelp` so it is the 32-bit view.
        dump: PathBuf,
    }

    impl Fixture {
        fn measured(&self, key: &str) -> &str {
            self.measurements.get(key).unwrap_or_else(|| {
                panic!(
                    "the fixture printed no `{key}`; it printed {:?}",
                    self.measurements
                )
            })
        }

        fn number(&self, key: &str) -> u64 {
            let value = self.measured(key);
            u64::from_str_radix(value.trim_start_matches("0x"), 16)
                .unwrap_or_else(|_| panic!("`{key}` is not a hex number: {value}"))
        }

        /// The four arguments the fixture passed natively, read back rather
        /// than written down here — the two sides cannot drift apart by one
        /// side's literal being edited.
        fn arguments(&self) -> Vec<Win32Argument> {
            (0..4)
                .map(
                    |index| Win32Argument::Integer(self.number(&format!("argument{index}")) as u32),
                )
                .collect()
        }

        /// Where a callee sits inside the image, as an offset from the base —
        /// so the same number locates it at whatever base the PE cell's loader
        /// chose.
        fn rva(&self, callee: &str) -> u64 {
            self.number(&format!("{callee}_rva"))
        }

        /// Where a callee sat in the *running* process, which is where the
        /// dump has it.
        fn va(&self, callee: &str) -> u64 {
            self.number(&format!("{callee}_va"))
        }

        /// What a real 32-bit thread answered for this callee.
        fn native(&self, callee: &str) -> u32 {
            self.number(&format!("{callee}_answer")) as u32
        }
    }

    static FIXTURE: OnceLock<Result<Fixture, String>> = OnceLock::new();

    /// The fixture, or `None` after counting a skip.
    fn fixture() -> Option<&'static Fixture> {
        match FIXTURE.get_or_init(build_fixture) {
            Ok(fixture) => Some(fixture),
            Err(reason) => {
                ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
                if strict() {
                    panic!(
                        "RDEX_REQUIRE_WIN32_JOIN_ORACLE=1 but the join fixture could not be \
                         built or run, so nothing in this file was measured: {reason}"
                    );
                }
                eprintln!("skipping: {reason}");
                None
            }
        }
    }

    /// How long a previous run's directory is left alone before this one sweeps
    /// it.
    ///
    /// **Ten minutes, where every other oracle in this tree uses an hour**, and
    /// the deviation is a disk-space measurement rather than a preference. The
    /// sweep has to happen on the way *in* — `libtest` has no teardown and a
    /// dump cannot be deleted while a test still has it mapped — so the policy
    /// decides the steady-state cost. `wow64_host_oracle.rs` leaves `MiniDumpNormal`
    /// dumps behind, and one of this fixture measured 14,839 bytes; this file
    /// leaves a **9.5 MB full-memory** one, because a normal dump carries no
    /// code. Measured: 35
    /// runs during this task's development left **331 MB** under
    /// `target/tmp/win32-join-oracle`. Ten minutes is still two orders of
    /// magnitude longer than a run takes (about two seconds), so it cannot
    /// remove a directory anything is still using, and it keeps a flake sweep
    /// of two dozen runs from costing a third of a gigabyte.
    const SWEEP_AFTER: std::time::Duration = std::time::Duration::from_secs(600);

    /// The directory this run's executable and dump live in.
    ///
    /// `CARGO_TARGET_TMPDIR`, not `std::env::temp_dir()` — the same choice, for
    /// the same reason, `minidump_host_oracle.rs` argues at length.
    fn scratch_directory() -> PathBuf {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("win32-join-oracle");
        std::fs::create_dir_all(&root).expect("CARGO_TARGET_TMPDIR must be writable");
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let stale = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .map(|when| when.elapsed().map(|age| age > SWEEP_AFTER).unwrap_or(false))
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

    /// Cross-compile the fixture, or say why not.
    ///
    /// One `rustc` invocation, no cargo and no dependency — the same shape
    /// `wow64_host_oracle.rs` and `win32_abi_oracle.rs` use.
    fn build_fixture_exe(directory: &Path) -> Result<PathBuf, String> {
        let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("win32_fixture")
            .join("join32.rs");
        let exe = directory.join("join32.exe");

        let output = Command::new("rustc")
            .args(["--edition", "2024"])
            .args(["--target", "i686-pc-windows-msvc"])
            .arg("-O")
            // No PDB: `-C debuginfo=0` alone still leaves one beside the
            // executable on this toolchain; `/DEBUG:NONE` is what stops the
            // MSVC linker emitting it. Measured by the WoW64 wave, not assumed.
            .args(["-C", "debuginfo=0"])
            .args(["-C", "link-arg=/DEBUG:NONE"])
            // The `seh_unwind` row registers its handler by hand; a SafeSEH
            // image's dispatcher refuses a handler not in the handler
            // table (measured in `seh32_host_oracle.rs`: the first build
            // died at the first fault).
            .args(["-C", "link-arg=/SAFESEH:NO"])
            .arg(&source)
            .arg("-o")
            .arg(&exe)
            .output()
            .map_err(|error| format!("rustc could not be run at all: {error}"))?;

        if !output.status.success() {
            return Err(format!(
                "rustc could not build the 32-bit join fixture for i686-pc-windows-msvc, so \
                 there is no real 32-bit thread to compare against. `rustup target add \
                 i686-pc-windows-msvc` for this repo's pinned toolchain is what it wants. rustc \
                 exited {} and said:\n{}{}",
                output.status,
                String::from_utf8_lossy(&output.stderr),
                String::from_utf8_lossy(&output.stdout),
            ));
        }
        Ok(exe)
    }

    fn build_fixture() -> Result<Fixture, String> {
        let directory = scratch_directory();
        let exe = build_fixture_exe(&directory)?;
        let file = std::fs::read(&exe)
            .map_err(|error| format!("reading the fixture back off disk: {error}"))?;
        let dump = directory.join("join32-full.dmp");

        let mut child = Doomed(
            Command::new(&exe)
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|error| format!("the 32-bit fixture could not be started: {error}"))?,
        );
        let pid = child.0.id();

        // Read the native answers until the fixture says it is parked. A
        // fixture that died instead reaches EOF, which is an error and not an
        // empty map.
        let mut measurements = HashMap::new();
        {
            let stdout = child.0.stdout.take().expect("stdout was piped");
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let read = reader
                    .read_line(&mut line)
                    .map_err(|error| format!("reading the fixture's output failed: {error}"))?;
                if read == 0 {
                    return Err(format!(
                        "the 32-bit fixture exited before it was ready; it printed {measurements:?}"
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

        // The dump is written by a **second copy of the fixture itself**, so
        // the writer is the 32-bit `dbghelp` under SysWOW64 and the dump is the
        // 32-bit view of a WoW64 process. `MinidumpLoader::load` refuses the
        // 64-bit view of one by name, which is X7's decision and not this
        // file's to work around.
        //
        // With a stall window (G1 fix round 1, M8; a window on progress
        // since the GATEFLAKE-A gate follow-up): the writer takes the
        // machine-wide dump-writer mutex, which may wait up to its own 300 s,
        // saying so every 30 s, and fail by name, and then writes. After
        // 600 s with no CPU in its job and no output it is killed and named
        // rather than waited for. A writer that hangs while still spinning
        // is bounded only by `child_run::DEFAULT_BACKSTOP` (four hours): a
        // 32-bit dump writer has no loop of its own to spin in, so the
        // default is left.
        let mut writer = Command::new(&exe);
        writer
            .arg("--dump")
            .arg(pid.to_string())
            .arg(&dump)
            .arg(MINIDUMP_WITH_FULL_MEMORY.to_string());
        let output = match super::child_run::run(
            writer,
            "the 32-bit dump writer (join32.exe --dump)",
            std::time::Duration::from_secs(600),
            std::time::Duration::from_secs(60),
        ) {
            super::child_run::Outcome::Finished(output) => output,
            super::child_run::Outcome::TimedOut { report, .. }
            | super::child_run::Outcome::WaitFailed { report, .. } => return Err(report),
            super::child_run::Outcome::NotStarted(why) => return Err(why),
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
        // A dump written short — because the volume filled up, say — is a
        // finding about the disk that reads exactly like a finding about the
        // loader. A full-memory dump of this fixture is about 9 MB; anything
        // under a megabyte did not capture the image.
        let written = std::fs::metadata(&dump)
            .map_err(|error| format!("{dump:?} was not written at all: {error}"))?
            .len();
        if written < 0x10_0000 {
            return Err(format!(
                "the writer reported success but {dump:?} is only {written} bytes, which cannot \
                 be a full-memory dump; the volume holding it is the first thing to check"
            ));
        }
        drop(child);

        Ok(Fixture {
            measurements,
            file,
            dump,
        })
    }

    // =======================================================================
    // Cell 1 — out of a PE file, through `PeProcess`.
    // =======================================================================

    /// The process the PE cell runs in: `PeProcess::from_bytes`, at the base
    /// **it** chooses from the file's own optional header.
    ///
    /// Nothing here maps a page, writes a TEB field or picks an address — the
    /// environment and the import binding are [`call_out_of_a_pe`]'s, and both
    /// are `rdex`'s own API rather than anything this file arranges. That is
    /// the point of the cell: everything the callee finds was put there by the
    /// loader under test, which is exactly what `win32_abi_oracle.rs` cannot
    /// say, because it maps the image itself at `Permission::ALL` and hands the
    /// guest a TEB address pointing at nothing.
    fn pe_process(fixture: &Fixture) -> PeProcess {
        PeProcess::from_bytes("join32.exe", &fixture.file)
            .expect("PeProcess must load the 32-bit fixture; X6 lifted the PE32 refusal")
    }

    /// Where the relocated row asks the loader to put the image.
    ///
    /// **The one address in this file the test chooses**, and the reason is
    /// stated in [`Seam::RelocatedByTheLoader`]: at the image's preferred base
    /// the base it was mapped at and the base it asked for are the same number,
    /// so `PEB.ImageBaseAddress` cannot tell them apart. Well clear of every
    /// 32-bit band in `AddressSpaceLayout` — the lowest of those is the heap at
    /// `0x7000_0000` — and 64 KiB aligned, which is what a Windows image base
    /// is.
    const RELOCATED_BASE: u64 = 0x0300_0000;

    fn relocated_pe_process(fixture: &Fixture) -> PeProcess {
        PeProcess::from_bytes_at("join32.exe", &fixture.file, RELOCATED_BASE)
            .expect("PeProcess must relocate the 32-bit fixture to a base of the caller's choosing")
    }

    /// One call out of `process`, with `bind` deciding whether the import
    /// address table is bound — the control below runs with it off.
    fn call_out_of_a_pe(
        process: &PeProcess,
        fixture: &Fixture,
        callee: &str,
        bind: bool,
        before_call: impl FnOnce(&mut FunctionExecutor<'_>),
    ) -> Result<u32, String> {
        let mut executor = FunctionExecutor::new(process)
            .map_err(|error| format!("building an executor: {error:#}"))?;
        executor
            .install_windows_environment()
            .map_err(|error| format!("installing the emulated environment: {error:#}"))?;
        if bind {
            executor
                .bind_pe_imports(process.image())
                .map_err(|error| format!("binding this image's imports: {error:#}"))?;
        }
        before_call(&mut executor);
        let outcome = executor
            .execute_win32_function(
                process.base() + fixture.rva(callee),
                Abi::Stdcall32,
                fixture.arguments(),
                ReturnKind::InRegister,
            )
            .map_err(|error| format!("running `{callee}` out of the PE: {error:#}"))?;
        assert!(
            executor.synthesized_pages().is_empty(),
            "`{callee}` ran out of the PE only because the zero-page filler invented {:?}; this \
             cell must touch nothing the loader did not map",
            executor.synthesized_pages()
        );
        Ok(outcome.eax)
    }

    fn pe_comparisons(fixture: &Fixture) -> Vec<Comparison> {
        let process = pe_process(fixture);
        let relocated = relocated_pe_process(fixture);
        assert_ne!(
            relocated.base(),
            relocated.image().preferred_base(),
            "the relocated row must actually have moved the image, or it crosses nothing the row \
             above it does not"
        );
        let mut rows: Vec<Comparison> = [
            ("arithmetic", &[Seam::ImageMappedByTheLoader][..]),
            (
                "loader_world",
                &[
                    Seam::ImageMappedByTheLoader,
                    Seam::BasePublishedByTheLoader,
                    Seam::SyntheticTeb,
                    Seam::SyntheticPeb,
                ][..],
            ),
            (
                "calls_import",
                &[Seam::ImageMappedByTheLoader, Seam::ImportTrampolines][..],
            ),
            (
                "seh_unwind",
                &[
                    Seam::ImageMappedByTheLoader,
                    Seam::SyntheticTeb,
                    Seam::ImportTrampolines,
                    Seam::ExceptionChain,
                ][..],
            ),
        ]
        .into_iter()
        .map(|(callee, seams)| Comparison {
            source: "PE",
            callee,
            native: fixture.native(callee),
            emulated: call_out_of_a_pe(&process, fixture, callee, true, |_| {}),
            seams,
        })
        .collect();
        rows.push(Comparison {
            source: "PE@",
            callee: "loader_world",
            native: fixture.native("loader_world"),
            emulated: call_out_of_a_pe(&relocated, fixture, "loader_world", true, |_| {}),
            seams: &[
                Seam::ImageMappedByTheLoader,
                Seam::BasePublishedByTheLoader,
                Seam::RelocatedByTheLoader,
                Seam::SyntheticTeb,
                Seam::SyntheticPeb,
            ],
        });
        rows
    }

    // =======================================================================
    // Cell 2 — out of a minidump, through `MinidumpLoader`.
    // =======================================================================

    fn call_out_of_a_dump(
        loader: &MinidumpLoader<'static>,
        fixture: &Fixture,
        callee: &str,
        before_call: impl FnOnce(&mut FunctionExecutor<'_>),
    ) -> Result<u32, String> {
        let mut executor = FunctionExecutor::new(loader)
            .map_err(|error| format!("building an executor over the dump: {error:#}"))?;
        before_call(&mut executor);
        let outcome = executor
            .execute_win32_function(
                fixture.va(callee),
                Abi::Stdcall32,
                fixture.arguments(),
                ReturnKind::InRegister,
            )
            .map_err(|error| format!("running `{callee}` out of the dump: {error:#}"))?;
        assert!(
            executor.synthesized_pages().is_empty(),
            "`{callee}` ran out of the dump only because the zero-page filler invented {:?}; \
             `enable_zero_fill` is off here so that a page the dump did not capture is a failed \
             run and not an invented answer",
            executor.synthesized_pages()
        );
        Ok(outcome.eax)
    }

    fn dump_loader(fixture: &Fixture) -> MinidumpLoader<'static> {
        MinidumpLoader::load(&fixture.dump).expect("the 32-bit full-memory dump must load")
    }

    fn dump_comparisons(fixture: &Fixture) -> Vec<Comparison> {
        let loader = dump_loader(fixture);
        [
            ("arithmetic", &[Seam::ImageMappedByTheLoader][..]),
            (
                "loader_world",
                &[Seam::ImageMappedByTheLoader, Seam::DumpTeb, Seam::DumpPeb][..],
            ),
            (
                "calls_import",
                &[Seam::ImageMappedByTheLoader, Seam::DumpBoundImport][..],
            ),
        ]
        .into_iter()
        .map(|(callee, seams)| Comparison {
            source: "dump",
            callee,
            native: fixture.native(callee),
            emulated: call_out_of_a_dump(&loader, fixture, callee, |_| {}),
            seams,
        })
        .chain(std::iter::once(Comparison {
            source: "dump",
            callee: "seh_unwind",
            native: fixture.native("seh_unwind"),
            emulated: call_out_of_a_dump(&loader, fixture, "seh_unwind", |executor| {
                seh_world_over_the_dump(executor, fixture)
            }),
            seams: &[
                Seam::ImageMappedByTheLoader,
                Seam::DumpTeb,
                Seam::ExceptionChain,
            ],
        }))
        .collect()
    }

    /// What the `seh_unwind` row needs over a dump that the other dump rows
    /// do not: the emulated environment (the dispatcher is the
    /// environment's), and the image's `RtlUnwind` slot pointed at the
    /// environment's shim. The dump's IAT holds the dumped `kernel32`'s
    /// real `RtlUnwind`, which ends in an `NtContinue` the environment
    /// cannot service; every other import the row reaches is none. The
    /// slot is found in the file's import table (the same RVA the dumped
    /// image has) and written into the copy-on-write overlay.
    fn seh_world_over_the_dump(executor: &mut FunctionExecutor<'_>, fixture: &Fixture) {
        let environment = executor
            .install_windows_environment()
            .expect("the environment installs over the dump");
        let trampoline = environment
            .trampoline("RtlUnwind")
            .expect("RtlUnwind is registered");
        let image = rdex::PeImage::load(&fixture.file).expect("the fixture is a PE");
        let slot = rdex::read_pe_imports(&image)
            .expect("the fixture's import table reads")
            .into_iter()
            .find(|import| import.trampoline_name() == "RtlUnwind")
            .map(|import| u64::from(import.iat_rva))
            .expect("the fixture imports RtlUnwind");
        executor
            .vm_context
            .engine
            .memory
            .write_u32(fixture.number("image_base") + slot, trampoline as u32)
            .expect("the dumped image's IAT page is in the overlay");
    }

    // =======================================================================
    // Every comparison, run once for the whole test binary.
    // =======================================================================

    static COMPARISONS: OnceLock<Vec<Comparison>> = OnceLock::new();

    fn comparisons() -> Option<&'static [Comparison]> {
        let fixture = fixture()?;
        Some(COMPARISONS.get_or_init(|| {
            let mut rows = pe_comparisons(fixture);
            rows.extend(dump_comparisons(fixture));
            rows
        }))
    }

    /// One line per row, so a failure reads as a table rather than as an
    /// assertion.
    fn report(rows: &[Comparison]) -> String {
        rows.iter()
            .map(|row| match &row.emulated {
                Ok(value) => format!(
                    "  {:<5} {:<13} native {:#010x} emulated {:#010x} {} {:?}",
                    row.source,
                    row.callee,
                    row.native,
                    value,
                    if row.agrees() { "agree" } else { "DIFFER" },
                    row.seams
                ),
                Err(error) => format!(
                    "  {:<5} {:<13} native {:#010x} COULD NOT RUN: {error}",
                    row.source, row.callee, row.native
                ),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    // =======================================================================
    // The comparisons.
    // =======================================================================

    /// **The first cell.** A function loaded from a PE file by `PeProcess`,
    /// called through `execute_win32_function`, answers what a real 32-bit
    /// Windows thread answered.
    #[test]
    fn a_function_runs_out_of_a_pe_file_and_agrees_with_a_real_32_bit_thread() {
        let Some(rows) = comparisons() else {
            return;
        };
        let cell: Vec<&Comparison> = rows
            .iter()
            .filter(|row| row.source.starts_with("PE"))
            .collect();
        assert!(
            cell.len() >= 5,
            "the PE cell must contain at least five comparisons; it has {}",
            cell.len()
        );
        let disagreed: Vec<&&Comparison> = cell.iter().filter(|row| !row.agrees()).collect();
        assert!(
            disagreed.is_empty(),
            "a function run out of a PE file must answer what the real 32-bit thread \
             answered:\n{}",
            report(rows)
        );
        eprintln!("out of a PE file:\n{}", report(rows));
    }

    /// **The second cell.** The same three functions, recovered from a
    /// full-memory minidump of the very process that produced the reference
    /// answers, called out of the dump's own address space.
    #[test]
    fn a_function_runs_out_of_a_minidump_and_agrees_with_a_real_32_bit_thread() {
        let Some(rows) = comparisons() else {
            return;
        };
        let cell: Vec<&Comparison> = rows.iter().filter(|row| row.source == "dump").collect();
        assert!(
            cell.len() >= 4,
            "the dump cell must contain at least four comparisons; it has {}",
            cell.len()
        );
        let disagreed: Vec<&&Comparison> = cell.iter().filter(|row| !row.agrees()).collect();
        assert!(
            disagreed.is_empty(),
            "a function run out of a minidump must answer what the real 32-bit thread \
             answered:\n{}",
            report(rows)
        );
        eprintln!("out of a minidump:\n{}", report(rows));
    }

    /// The dump this cell runs out of is the **32-bit view of a WoW64
    /// process**, and the guest it produces is `Mode32`.
    ///
    /// Stated rather than assumed: a dump that loaded as `Native` would be a
    /// 64-bit guest, `execute_win32_function` would refuse it by name, and
    /// every dump row above would land in the could-not-run bucket the ratchet
    /// caps at zero — but it would do so without ever saying *which* world it
    /// was.
    #[test]
    fn the_dump_the_second_cell_runs_out_of_is_the_32_bit_view() {
        let Some(fixture) = fixture() else {
            return;
        };
        let loader = dump_loader(fixture);
        assert_eq!(loader.wow64_view(), Wow64View::Emulated32);
        assert_eq!(
            ProcessTrait::get_architecture(&loader),
            ProcessArchitecture::X86
        );
        let teb = ProcessTrait::get_teb_address(&loader).expect("the dump names a TEB");
        assert!(
            teb != 0 && teb <= u64::from(u32::MAX),
            "the TEB a 32-bit dump names must be a 32-bit address; it is {teb:#x}"
        );
    }

    /// The premise the `BasePublishedByTheLoader` seam rests on: the linker's
    /// `__ImageBase` really is the base Windows reports for the running image.
    ///
    /// The fixture's world row compares `PEB.ImageBaseAddress` against
    /// `__ImageBase`, and that comparison is only worth anything if
    /// `__ImageBase` is the module base rather than some other linker-chosen
    /// number. The fixture prints both — the symbol and
    /// `GetModuleHandleW(NULL)` — and this requires them to be the same, on the
    /// host, in the same process, before either seam is counted.
    #[test]
    fn the_fixtures_image_base_symbol_is_the_module_handle_windows_reported() {
        let Some(fixture) = fixture() else {
            return;
        };
        assert_eq!(
            fixture.number("image_base"),
            fixture.number("module_handle"),
            "the linker's `__ImageBase` and `GetModuleHandleW(NULL)` must be the same address, or \
             the `PEB.ImageBaseAddress` comparison in `join_loader_world` is comparing the \
             published base against something that is not the module base"
        );
    }

    // =======================================================================
    // The ratchets.
    // =======================================================================

    /// How many comparisons must actually have **run and agreed**, and what the
    /// could-not-run bucket is capped at.
    ///
    /// Four in the PE cell and three in the dump cell — the brief's floor is
    /// two per new mechanism, and the extra rows are the world rows that are
    /// the whole point of each cell. The cap is what stops a harness whose
    /// entire population fell into a skip class from staying green because the
    /// floor was zero.
    /// **Nine** since hardening wave 5 task 6 (2026-09-18): the `seh_unwind`
    /// row in both cells.
    const COMPARISON_FLOOR: usize = 9;
    const COULD_NOT_RUN_CAP: usize = 0;

    #[test]
    fn the_join_ran_the_comparisons_it_claims_and_none_of_them_could_not_run() {
        let Some(rows) = comparisons() else {
            return;
        };
        let could_not_run = rows.iter().filter(|row| row.emulated.is_err()).count();
        // `==` rather than `<=`: the cap is zero, and clippy is right that a
        // `<=` against the minimum of the type is one comparison pretending to
        // be two. The constant stays, because the *number* is the ratchet and a
        // future wave raising it should have to edit a named cap rather than an
        // assertion.
        assert!(
            could_not_run == COULD_NOT_RUN_CAP,
            "{could_not_run} comparison(s) could not run at all, and the cap is \
             {COULD_NOT_RUN_CAP}. A row that could not run measured nothing:\n{}",
            report(rows)
        );
        let agreed = rows.iter().filter(|row| row.agrees()).count();
        assert!(
            agreed >= COMPARISON_FLOOR,
            "only {agreed} end-to-end comparison(s) ran and agreed, and the floor is \
             {COMPARISON_FLOOR}:\n{}",
            report(rows)
        );
    }

    /// The seams that must be crossed by a comparison that ran.
    ///
    /// A floor on *what was joined*, not only on how many rows ran: a wave that
    /// replaced the world rows with three more arithmetic rows would satisfy
    /// the count floor above and cross nothing new, which is exactly the
    /// failure this file exists to make impossible.
    const REQUIRED_SEAMS: &[Seam] = &[
        Seam::ImageMappedByTheLoader,
        Seam::BasePublishedByTheLoader,
        Seam::RelocatedByTheLoader,
        Seam::SyntheticTeb,
        Seam::SyntheticPeb,
        Seam::ImportTrampolines,
        Seam::DumpTeb,
        Seam::DumpPeb,
        Seam::DumpBoundImport,
        Seam::ExceptionChain,
    ];

    #[test]
    fn the_join_crosses_the_seams_it_claims() {
        let Some(rows) = comparisons() else {
            return;
        };
        let crossed: BTreeSet<Seam> = rows
            .iter()
            .filter(|row| row.agrees())
            .flat_map(|row| row.seams.iter().copied())
            .collect();
        let missing: Vec<&Seam> = REQUIRED_SEAMS
            .iter()
            .filter(|seam| !crossed.contains(seam))
            .collect();
        assert!(
            missing.is_empty(),
            "these seams were never crossed by a comparison that ran and agreed: {missing:?}\n{}",
            report(rows)
        );
    }

    // =======================================================================
    // The controls: what makes the rows above worth counting.
    //
    // Each one breaks exactly one thing the loader provided and requires the
    // corresponding row to notice. Without these, a world row that happened to
    // agree for an unrelated reason would look identical to one that agreed
    // because the seam works.
    // =======================================================================

    /// Permuting the arguments must change the answer.
    ///
    /// The cheapest anti-tautology there is: a callee whose answer did not
    /// depend on where its arguments landed would agree with any marshaller,
    /// and every row above would be measuring nothing.
    #[test]
    fn the_same_callee_with_permuted_arguments_disagrees() {
        let Some(fixture) = fixture() else {
            return;
        };
        let process = pe_process(fixture);
        let mut executor = FunctionExecutor::new(&process).expect("executor");
        executor.install_windows_environment().expect("environment");
        executor
            .bind_pe_imports(process.image())
            .expect("bind imports");
        let mut arguments = fixture.arguments();
        arguments.rotate_left(1);
        let outcome = executor
            .execute_win32_function(
                process.base() + fixture.rva("loader_world"),
                Abi::Stdcall32,
                arguments,
                ReturnKind::InRegister,
            )
            .expect("the call itself still runs");
        assert_ne!(
            outcome.eax,
            fixture.native("loader_world"),
            "rotating the arguments must change the answer, or the comparisons above are \
             insensitive to placement"
        );
    }

    /// Blanking `NtTib.Self` in the TEB **the loader built** must make the
    /// world row disagree.
    ///
    /// This is what says the row reads the synthetic TEB rather than happening
    /// to produce the right number: the only thing changed is one field
    /// `PeProcess::create_memory` wrote, and the answer moves by exactly the
    /// bit the fixture flips when `NtTib.Self` does not point at itself.
    #[test]
    fn a_blanked_teb_self_pointer_makes_the_pe_world_row_disagree() {
        let Some(fixture) = fixture() else {
            return;
        };
        let process = pe_process(fixture);
        let teb = process.teb();
        let answer = call_out_of_a_pe(&process, fixture, "loader_world", true, |executor| {
            executor
                .vm_context
                .engine
                .memory
                .write_u32(teb + 0x18, 0)
                .expect("the synthetic TEB is mapped writable");
        })
        .expect("the call still runs; it just reads a TEB that no longer names itself");
        assert_ne!(
            answer,
            fixture.native("loader_world"),
            "with `NtTib.Self` blanked the world row must disagree, or it is not reading the \
             TEB the loader built"
        );
    }

    /// The same, one level further out: blanking the PEB pointer the loader
    /// wrote into the TEB must make the world row disagree.
    #[test]
    fn a_blanked_peb_pointer_makes_the_pe_world_row_disagree() {
        let Some(fixture) = fixture() else {
            return;
        };
        let process = pe_process(fixture);
        let teb = process.teb();
        let answer = call_out_of_a_pe(&process, fixture, "loader_world", true, |executor| {
            executor
                .vm_context
                .engine
                .memory
                .write_u32(teb + 0x30, 0)
                .expect("the synthetic TEB is mapped writable");
        })
        .expect("the call still runs; it just cannot reach a PEB");
        assert_ne!(
            answer,
            fixture.native("loader_world"),
            "with `TEB.ProcessEnvironmentBlock` blanked the world row must disagree, or it is \
             not reading the PEB the loader built"
        );
    }

    /// The import row must depend on the import having been bound.
    ///
    /// Without `bind_pe_imports` the slot still holds what the file has in it —
    /// the hint/name RVA — and the indirect call goes somewhere that is not
    /// code. The run must **fail**, not answer.
    #[test]
    fn an_unbound_import_cannot_be_called() {
        let Some(fixture) = fixture() else {
            return;
        };
        let process = pe_process(fixture);
        let unbound = call_out_of_a_pe(&process, fixture, "calls_import", false, |_| {});
        assert!(
            unbound.is_err(),
            "calling through an unbound import address table must fail; it answered {unbound:?}, \
             which would mean the import row above is not reaching a trampoline at all"
        );
        // And the same call *with* the table bound is the row that agreed
        // above, so the difference between the two is the binding and nothing
        // else.
        let bound = call_out_of_a_pe(&process, fixture, "calls_import", true, |_| {})
            .expect("the bound call runs");
        assert_eq!(bound, fixture.native("calls_import"));
    }

    /// The dump's world row must be reading the dump's own TEB.
    #[test]
    fn a_blanked_teb_self_pointer_makes_the_dump_world_row_disagree() {
        let Some(fixture) = fixture() else {
            return;
        };
        let loader = dump_loader(fixture);
        let teb = ProcessTrait::get_teb_address(&loader).expect("the dump names a TEB");
        let answer = call_out_of_a_dump(&loader, fixture, "loader_world", |executor| {
            executor
                .vm_context
                .engine
                .memory
                .write_u32(teb + 0x18, 0)
                .expect("the dump's TEB page is in the copy-on-write overlay");
        })
        .expect("the call still runs; it just reads a TEB that no longer names itself");
        assert_ne!(
            answer,
            fixture.native("loader_world"),
            "with `NtTib.Self` blanked the dump's world row must disagree, or it is not reading \
             the TEB `MinidumpLoader` reported"
        );
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[join::COMPILED];
