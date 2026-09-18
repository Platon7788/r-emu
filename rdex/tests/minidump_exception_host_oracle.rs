//! A differential oracle for the minidump `ExceptionStream` (6) — a crash
//! dump loads as a crash — against the process that wrote it from inside its
//! own exception handler.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! Same rule as `minidump_host_oracle.rs`: the reference is the host machine
//! layer, and a red case is a loader defect. Nothing here executes an
//! instruction.
//!
//! # Why this exists
//!
//! A crash dump is what an analyst has. `MiniDumpWriteDump` is handed an
//! `ExceptionParam` by WER, by an unhandled-exception filter, by `procdump
//! -e`, and it writes stream 6: the `EXCEPTION_RECORD` and its own copy of the
//! faulting thread's `CONTEXT`, taken *at the fault*. The thread list carries
//! a context for the same thread too — but that one is the state inside the
//! writer's own frames, `RIP` somewhere in `dbghelp`, because the thread that
//! faulted is the thread that is writing the dump. Until hardening wave 3
//! task 6 `rdex` never read stream 6, so `get_thread_context(faulting tid)`
//! answered with the `dbghelp` frame and a crash dump loaded as if nothing
//! had crashed.
//!
//! The comparison needs a dump whose exception this test controls, which
//! means raising one and writing the dump from inside the handler:
//!
//! 1. `AddVectoredExceptionHandler(1, handler)` — first in the chain.
//! 2. `RaiseException(0xE0DE_0001, 0 /* continuable */, 2, [0x1111, 0x2222])`
//!    on the test thread. The code is a private one (`0xE0…`, the customer
//!    bit set, so nothing in the runtime claims it); the two arguments are
//!    what `ExceptionInformation` must carry back.
//! 3. The handler, for that code only, calls `write_dump_with_exception`
//!    with the `EXCEPTION_POINTERS` it was handed and returns
//!    `EXCEPTION_CONTINUE_EXECUTION`, so `RaiseException` returns and the test
//!    goes on. Every other code returns `EXCEPTION_CONTINUE_SEARCH`.
//! 4. `RemoveVectoredExceptionHandler`, then the loader is asked.
//!
//! The expected values are what the test asked the host for — the thread id
//! from `GetCurrentThreadId`, the code and the two arguments — plus one the
//! host decides: the `ExceptionAddress`, which for a software exception is
//! the `RaiseException` site inside `kernelbase.dll`, and which is also the
//! `RIP` of the context in the stream. That equality is the whole point:
//! `get_thread_context(tid).rip == exception().address` holds only if the
//! context came from stream 6, because the thread-list copy's `RIP` is in
//! `dbghelp`. The rule-3 probe that read the thread list instead went red on
//! exactly that assertion (quoted in the wave-3 task-6 report).
//!
//! # Host requirements
//!
//! **Windows on x86-64**: the reference is `dbghelp` and `kernel32`.
//! `RDEX_REQUIRE_MINIDUMP_EXCEPTION_ORACLE=1` turns the skip into a failure,
//! and `xtask`'s gate sets it.
//!
//! The handler runs on the raising thread, synchronously, inside
//! `RaiseException` — so the state it needs (where to write, whether it did)
//! is a `static` the test fills before raising and reads after. The handler
//! is `extern "system"` and must not unwind: a failure inside it is recorded
//! in the same statics and asserted afterwards, never `panic!`ed.
//!
//! The dump is built once in a `OnceLock` on whichever test thread gets there
//! first, and lives in a per-run directory under `CARGO_TARGET_TMPDIR`; see
//! `dump_fixture::dump_directory`. A build that fails is kept as a failure,
//! not retried: every later test fails naming the first failure rather than
//! raising a second exception into a handler that has already counted one
//! (see `fixture()`).
//!
//! # `unsafe`
//!
//! `rdex/src` stays `#![deny(unsafe_code)]`; `tests/` is a separate crate and
//! calling the host is the point of this file.

mod dump_fixture;

/// The strict-mode variable. `cargo xtask gate` sets it; `xtask` has a test
/// that derives `ORACLE_STRICT_ENV` from the sources and fails if a name
/// referenced under `rdex/tests/` is not carried there.
const REQUIRE_MINIDUMP_EXCEPTION_ORACLE: &str = "RDEX_REQUIRE_MINIDUMP_EXCEPTION_ORACLE";

/// Whether this machine can run the comparisons below at all: the shared gate
/// in `dump_fixture`, under this file's own strict variable.
///
/// Carries an `allow` for the host builds where nothing calls it: on a Windows
/// x86-64 host the module-level `#[cfg]` has already decided.
#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    !dump_fixture::skip_unless_windows_x64(REQUIRE_MINIDUMP_EXCEPTION_ORACLE)
}

/// On a host that cannot run the oracle, the only thing left to check is that
/// the gate says so, rather than the cases silently not existing.
#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_minidump_exception_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. It ties this module's `#[cfg]` to the gate that
    /// claims these comparisons are running: the `const _` at the end of the
    /// file names this path under the gate's own condition, so a host the gate
    /// says can run the oracle whose comparisons are nonetheless not compiled
    /// is a named build error rather than a binary that reports `ok` having
    /// compared nothing.
    pub(super) const COMPILED: () = ();

    use rdex::minidump_loader::{ExceptionRecord, MinidumpLoader};
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};

    use super::dump_fixture::{
        self, MINIDUMP_EXCEPTION_INFORMATION, MINIDUMP_NORMAL, write_dump_with_exception,
    };

    // =======================================================================
    // The reference: this host's kernel32 and dbghelp.
    // =======================================================================

    /// `EXCEPTION_RECORD`, from `winnt.h` — **naturally aligned**, unlike the
    /// `minidumpapiset.h` structures the fixture packs to four: `winnt.h` is
    /// not under `pshpack4.h`, so `ExceptionRecord` sits at 8 and the whole
    /// record is 152 bytes. Pinned below.
    #[repr(C)]
    #[allow(non_snake_case)]
    struct EXCEPTION_RECORD {
        ExceptionCode: u32,
        ExceptionFlags: u32,
        ExceptionRecord: *mut EXCEPTION_RECORD,
        ExceptionAddress: *mut c_void,
        NumberParameters: u32,
        ExceptionInformation: [usize; 15],
    }

    const _: () = assert!(std::mem::size_of::<EXCEPTION_RECORD>() == 152);
    const _: () = assert!(std::mem::offset_of!(EXCEPTION_RECORD, ExceptionRecord) == 8);
    const _: () = assert!(std::mem::offset_of!(EXCEPTION_RECORD, ExceptionAddress) == 16);
    const _: () = assert!(std::mem::offset_of!(EXCEPTION_RECORD, ExceptionInformation) == 32);

    /// `EXCEPTION_POINTERS`: the record and the `CONTEXT`. The context is
    /// never dereferenced here — it is handed to `dbghelp` as an opaque
    /// pointer through `MINIDUMP_EXCEPTION_INFORMATION` — so it is declared
    /// as `c_void`.
    #[repr(C)]
    #[allow(non_snake_case)]
    struct EXCEPTION_POINTERS {
        ExceptionRecord: *mut EXCEPTION_RECORD,
        ContextRecord: *mut c_void,
    }

    /// The genuine Windows API, declared here for the same reason the other
    /// oracles declare theirs: the list is four functions.
    #[allow(non_snake_case)]
    mod win32 {
        use super::EXCEPTION_POINTERS;
        use std::ffi::c_void;

        pub type VectoredHandler = unsafe extern "system" fn(*mut EXCEPTION_POINTERS) -> i32;

        unsafe extern "system" {
            pub fn GetCurrentThreadId() -> u32;
            pub fn AddVectoredExceptionHandler(first: u32, handler: VectoredHandler)
            -> *mut c_void;
            pub fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32;
            pub fn RaiseException(code: u32, flags: u32, arguments: u32, list: *const usize);
        }
    }

    /// `EXCEPTION_CONTINUE_EXECUTION`: the handler dealt with it, resume.
    const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
    /// `EXCEPTION_CONTINUE_SEARCH`: not ours, next handler.
    const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

    /// The code this test raises. Bits 31..30 = `11` (error severity), bit 29
    /// set (customer-defined): no component of the runtime raises or claims
    /// it, so a handler that answers it is answering this test.
    const RAISED_CODE: u32 = 0xE0DE_0001;
    /// `RaiseException`'s `dwExceptionFlags`: 0 is continuable, which is what
    /// lets the handler return `EXCEPTION_CONTINUE_EXECUTION` and the test go
    /// on to read the dump.
    ///
    /// This is **not** what the record's `ExceptionFlags` reads back as. The
    /// host adds `EXCEPTION_SOFTWARE_ORIGINATE` (`0x80`) to every record
    /// `RaiseException` builds — measured 2026-09-18 on this project's host:
    /// the first draft asserted `flags == 0` and the stream said `128`. So
    /// the flags are compared against what the *handler* was handed, and
    /// "continuable" is asserted as the one bit it is.
    const RAISED_FLAGS: u32 = 0;
    /// `EXCEPTION_NONCONTINUABLE`: the bit that would make the handler's
    /// `EXCEPTION_CONTINUE_EXECUTION` fatal.
    const EXCEPTION_NONCONTINUABLE: u32 = 1;
    /// The arguments handed to `RaiseException`, which the dump's
    /// `ExceptionInformation` must carry back, and no more of them.
    const RAISED_ARGUMENTS: [usize; 2] = [0x1111, 0x2222];

    // =======================================================================
    // The handler and the statics it talks to the test through
    // =======================================================================

    /// Where the handler writes the dump; set before `RaiseException`.
    static DUMP_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);
    /// Set by the handler once the dump is on disk.
    static DUMP_WRITTEN: AtomicBool = AtomicBool::new(false);
    /// Set by the handler when it saw the code but could not act: no path
    /// (the test did not set one), or `write_dump_with_exception` panicked
    /// (caught — the handler must not unwind through `RaiseException`).
    static HANDLER_FAILED: AtomicBool = AtomicBool::new(false);
    /// The `ExceptionAddress` the handler saw, as the reference for what the
    /// dump must carry. An atomic rather than a lock because the handler runs
    /// inside `RaiseException` and must not take a lock it cannot be sure is
    /// free; `AtomicU64` is native on every x86-64 host, which is the only
    /// kind this module compiles on.
    static SEEN_ADDRESS: AtomicU64 = AtomicU64::new(0);
    /// The `ExceptionFlags` the handler saw — the host's, not
    /// [`RAISED_FLAGS`]; see there.
    static SEEN_FLAGS: AtomicU32 = AtomicU32::new(0);
    /// How many times the handler saw the code — once, or the vectored chain
    /// is doing something this test does not understand.
    static HANDLER_HITS: AtomicU32 = AtomicU32::new(0);

    /// The vectored handler. Answers [`RAISED_CODE`] only — writes the dump
    /// with the pointers it was handed and resumes — and passes everything
    /// else on. Runs on the raising thread, inside `RaiseException`.
    ///
    /// Must not unwind: `extern "system"` aborts on a panic crossing it, and
    /// an abort inside an exception handler is the least informative failure
    /// this test could produce. So the writer call is wrapped in
    /// `catch_unwind` and a failure is a flag the test reads afterwards.
    unsafe extern "system" fn handler(pointers: *mut EXCEPTION_POINTERS) -> i32 {
        // SAFETY: the OS hands a vectored handler a valid `EXCEPTION_POINTERS`
        // whose `ExceptionRecord` is valid for the duration of the call.
        let record = unsafe { &*(*pointers).ExceptionRecord };
        if record.ExceptionCode != RAISED_CODE {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        HANDLER_HITS.fetch_add(1, Ordering::Relaxed);
        SEEN_ADDRESS.store(record.ExceptionAddress as u64, Ordering::Relaxed);
        SEEN_FLAGS.store(record.ExceptionFlags, Ordering::Relaxed);

        let path = match DUMP_PATH.try_lock() {
            Ok(guard) => guard.clone(),
            Err(_) => None,
        };
        let Some(path) = path else {
            HANDLER_FAILED.store(true, Ordering::Relaxed);
            return EXCEPTION_CONTINUE_EXECUTION;
        };

        // SAFETY: a host call with no arguments.
        let thread_id = unsafe { win32::GetCurrentThreadId() };
        let mut info = MINIDUMP_EXCEPTION_INFORMATION {
            ThreadId: thread_id,
            ExceptionPointers: pointers.cast::<c_void>(),
            // The pointers are valid in *this* process: the writer reads them
            // directly rather than through `ReadProcessMemory`.
            ClientPointers: 1,
        };
        let wrote = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            write_dump_with_exception(&path, MINIDUMP_NORMAL, Vec::new(), &mut info);
        }));
        match wrote {
            Ok(()) => DUMP_WRITTEN.store(true, Ordering::Relaxed),
            Err(_) => HANDLER_FAILED.store(true, Ordering::Relaxed),
        }
        EXCEPTION_CONTINUE_EXECUTION
    }

    // =======================================================================
    // The fixture: raise, write from inside the handler, remove
    // =======================================================================

    /// What this test did to the process before the dump was written, as the
    /// host reported it back.
    struct Fixture {
        dump: PathBuf,
        /// The thread that raised and, inside the handler, wrote the dump.
        thread_id: u32,
        /// `EXCEPTION_RECORD::ExceptionAddress` as the handler saw it — the
        /// `RaiseException` site.
        exception_address: u64,
        /// `EXCEPTION_RECORD::ExceptionFlags` as the handler saw it.
        exception_flags: u32,
    }

    impl Fixture {
        fn build() -> Fixture {
            let dump = dump_fixture::dump_directory("rdex-minidump-exception-oracle-")
                .join("exception.dmp");
            *DUMP_PATH.lock().unwrap() = Some(dump.clone());

            // SAFETY: host calls. The handler is installed before the raise
            // and removed after `RaiseException` returns, which it does
            // because the exception is continuable and the handler answers
            // `EXCEPTION_CONTINUE_EXECUTION`; the argument list outlives the
            // call.
            let thread_id = unsafe {
                let thread_id = win32::GetCurrentThreadId();
                let cookie = win32::AddVectoredExceptionHandler(1, handler);
                assert!(!cookie.is_null(), "AddVectoredExceptionHandler failed");
                win32::RaiseException(
                    RAISED_CODE,
                    RAISED_FLAGS,
                    RAISED_ARGUMENTS.len() as u32,
                    RAISED_ARGUMENTS.as_ptr(),
                );
                assert_ne!(
                    win32::RemoveVectoredExceptionHandler(cookie),
                    0,
                    "RemoveVectoredExceptionHandler failed"
                );
                thread_id
            };

            assert_eq!(
                HANDLER_HITS.load(Ordering::Relaxed),
                1,
                "the vectored handler must see the raised exception exactly once"
            );
            assert!(
                !HANDLER_FAILED.load(Ordering::Relaxed),
                "the handler saw the exception but could not write the dump (the writer's own panic message is above, if it got that far)"
            );
            assert!(
                DUMP_WRITTEN.load(Ordering::Relaxed),
                "RaiseException returned but the handler never wrote the dump"
            );
            let exception_address = SEEN_ADDRESS.load(Ordering::Relaxed);
            assert_ne!(
                exception_address, 0,
                "the host reported a null ExceptionAddress for a software exception"
            );
            let exception_flags = SEEN_FLAGS.load(Ordering::Relaxed);
            assert_eq!(
                exception_flags & EXCEPTION_NONCONTINUABLE,
                RAISED_FLAGS,
                "RaiseException was asked for a continuable exception and the handler was handed flags {exception_flags:#x}; had it been noncontinuable, resuming would have been fatal"
            );

            Fixture {
                dump,
                thread_id,
                exception_address,
                exception_flags,
            }
        }

        fn loader(&self) -> MinidumpLoader<'static> {
            MinidumpLoader::load(&self.dump).expect("the dump this test wrote must load")
        }

        /// The record the dump must carry, or a panic that says it carries
        /// none: every comparison below starts here.
        fn record(&self, loader: &MinidumpLoader<'static>) -> ExceptionRecord {
            loader.exception().unwrap_or_else(|| {
                panic!(
                    "the dump was written from inside an exception handler with an ExceptionParam, but exception() is None: the ExceptionStream was not written, or was not read"
                )
            })
        }
    }

    /// Built once — and, if the build fails, *failed* once.
    ///
    /// `OnceLock::get_or_init` leaves the cell empty when its initialiser
    /// panics, so the next test to ask would run [`Fixture::build`] again:
    /// a second `RaiseException` into a handler whose `HANDLER_HITS` already
    /// says one, failing on "must see the raised exception exactly once" — a
    /// diagnosis of the vectored chain, when the only thing wrong is
    /// whatever failed the first time. Then a third, and so on for every
    /// test in the binary, each with its own wrong story. So the first
    /// outcome is what is cached, failure included, and every later test
    /// fails naming it.
    static FIXTURE: OnceLock<Result<Fixture, String>> = OnceLock::new();

    fn fixture() -> &'static Fixture {
        match FIXTURE.get_or_init(|| {
            std::panic::catch_unwind(Fixture::build).map_err(|payload| {
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "a panic that carried no message".to_string())
            })
        }) {
            Ok(fixture) => fixture,
            Err(first) => panic!(
                "the fixture this test reads did not build, and it is not rebuilt (a second RaiseException into the same handler would only produce a second, misleading failure); the first failure was: {first}"
            ),
        }
    }

    /// Where `RaiseException` lives. `kernel32.dll` exports it and forwards
    /// to `kernelbase.dll` on every Windows since 7; a host that resolves
    /// it inside either is answering the question.
    const RAISE_EXCEPTION_HOMES: [&str; 2] = ["kernelbase.dll", "kernel32.dll"];

    // =======================================================================
    // ExceptionStream (6): the record
    // =======================================================================

    /// The record is the one the handler saw: this thread, this code, the
    /// flags and the address the host reported (continuable among the
    /// flags), and exactly the two arguments that were raised — not fifteen.
    #[test]
    fn the_exception_record_is_the_one_the_handler_saw() {
        let fixture = fixture();
        let loader = fixture.loader();
        let record = fixture.record(&loader);
        assert_eq!(
            record.thread_id, fixture.thread_id,
            "the exception stream names thread {:#x} but the raise was on {:#x}",
            record.thread_id, fixture.thread_id
        );
        assert_eq!(
            record.code, RAISED_CODE,
            "the exception stream carries code {:#x}, not the raised {RAISED_CODE:#x}",
            record.code
        );
        assert_eq!(
            record.flags, fixture.exception_flags,
            "the stream's ExceptionFlags {:#x} are not the {:#x} the handler was handed (EXCEPTION_SOFTWARE_ORIGINATE, 0x80, is the host's own addition to a RaiseException record)",
            record.flags, fixture.exception_flags
        );
        assert_eq!(
            record.flags & EXCEPTION_NONCONTINUABLE,
            RAISED_FLAGS,
            "the exception was raised continuable but the stream marks it EXCEPTION_NONCONTINUABLE"
        );
        assert_eq!(
            record.address, fixture.exception_address,
            "the stream's ExceptionAddress {:#x} is not the one the handler was handed, {:#x}",
            record.address, fixture.exception_address
        );
        let raised: Vec<u64> = RAISED_ARGUMENTS.iter().map(|&a| a as u64).collect();
        assert_eq!(
            record.parameters,
            raised,
            "ExceptionInformation must be exactly the {} arguments RaiseException was handed; a record that reports all fifteen slots is one that ignored NumberParameters",
            RAISED_ARGUMENTS.len()
        );
    }

    /// The address is where `RaiseException` lives: inside `kernelbase.dll`
    /// (or `kernel32.dll`, on a host that has not forwarded it), resolved
    /// through the dump's own module list.
    #[test]
    fn the_exception_address_is_inside_the_module_that_raises() {
        let fixture = fixture();
        let loader = fixture.loader();
        let record = fixture.record(&loader);
        let rdex::ModuleHit {
            name: module,
            base,
            offset,
        } = loader
            .find_module_for_address(record.address)
            .unwrap_or_else(|| {
                panic!(
                    "ExceptionAddress {:#x} is inside no module the dump lists; RaiseException is in kernelbase.dll",
                    record.address
                )
            });
        let lower = module.to_ascii_lowercase();
        assert!(
            RAISE_EXCEPTION_HOMES
                .iter()
                .any(|home| lower.ends_with(home)),
            "ExceptionAddress {:#x} resolves to {module} ({base:#x}+{offset:#x}), which is not where RaiseException lives ({RAISE_EXCEPTION_HOMES:?})",
            record.address
        );
    }

    // =======================================================================
    // ExceptionStream (6): the context at the fault
    // =======================================================================

    /// `get_thread_context(faulting tid)` is the context the stream carries —
    /// its `RIP` is the exception address, the `RaiseException` site — and
    /// not the thread list's copy, whose `RIP` is inside the writer.
    ///
    /// The second assertion is what makes the first mean something: if the
    /// two copies happened to agree there would be nothing to prefer. They
    /// do not, and the test says so by reading the thread-list copy through
    /// the one route that still reaches it — a thread this test did not
    /// raise on has no exception-stream copy, so its `RIP` is wherever it
    /// was parked, which is not the `RaiseException` site either.
    #[test]
    fn the_faulting_threads_context_is_the_one_at_the_fault() {
        let fixture = fixture();
        let loader = fixture.loader();
        let record = fixture.record(&loader);
        let context = loader
            .get_thread_context(record.thread_id)
            .unwrap_or_else(|error| {
                panic!(
                    "get_thread_context({:#x}) on the faulting thread: {error:#}",
                    record.thread_id
                )
            });
        assert_eq!(
            context.thread_id, record.thread_id,
            "the context names a different thread than was asked for"
        );
        assert_eq!(
            context.rip, record.address,
            "get_thread_context({:#x}).rip is {:#x} but the exception address is {:#x}: the context came from the thread list (the state inside MiniDumpWriteDump), not from the exception stream (the state at the fault). If the host puts RIP one instruction past the RaiseException site these two numbers differ by a few bytes and that is the finding to report, not a reason to loosen this",
            record.thread_id, context.rip, record.address
        );
        // The rest of the register file is the raising thread's, which
        // `from_minidump_context` refuses to fabricate: a stack pointer of
        // zero would be a context read at the wrong offsets.
        assert_ne!(
            context.rsp(),
            0,
            "the at-fault context has no stack pointer"
        );
        assert_ne!(context.teb, 0, "the at-fault context has no TEB");
    }

    /// The thread list's copy of the faulting thread is a different context:
    /// the writer's frame, not the fault. Read through the `minidump` crate
    /// directly, because `rdex` no longer offers that copy for this thread —
    /// which is the change this test exists to pin.
    #[test]
    fn the_thread_lists_copy_of_the_faulting_thread_is_inside_the_writer_not_at_the_fault() {
        let fixture = fixture();
        let loader = fixture.loader();
        let record = fixture.record(&loader);
        let dump = loader.get_dump();
        let threads = dump
            .get_stream::<minidump::MinidumpThreadList>()
            .expect("the thread list loaded");
        let system_info = dump
            .get_stream::<minidump::MinidumpSystemInfo>()
            .expect("the system info loaded");
        let misc = dump.get_stream::<minidump::MinidumpMiscInfo>().ok();
        let thread = threads
            .get_thread(record.thread_id)
            .expect("the faulting thread is in the thread list");
        let listed = thread
            .context(&system_info, misc.as_ref())
            .expect("the thread list carries a context for the faulting thread");
        let listed_rip = listed.get_instruction_pointer();
        assert_ne!(
            listed_rip, record.address,
            "the thread list's context for the faulting thread has RIP at the exception address; if the writer now captures the at-fault state there too, the preference in get_thread_context is no longer observable and this oracle needs another way to tell the copies apart"
        );
        let module = loader
            .find_module_for_address(listed_rip)
            .unwrap_or_else(|| panic!("the thread list's RIP {listed_rip:#x} is inside no module"))
            .name;
        assert!(
            module.to_ascii_lowercase().ends_with("dbghelp.dll")
                || module.to_ascii_lowercase().ends_with("ntdll.dll"),
            "the thread list's RIP {listed_rip:#x} for the faulting thread is in {module}, and the writer's own frame was expected (dbghelp.dll, or ntdll.dll under a system call it made)"
        );
    }

    /// The other direction: a dump written without an exception record has
    /// no exception, and `get_thread_context` on the same thread answers from
    /// the thread list — a context this test can name by its `RIP` not being
    /// the `RaiseException` site.
    #[test]
    fn a_dump_written_without_an_exception_has_none() {
        let fixture = fixture();
        let plain = fixture.dump.with_file_name("no-exception.dmp");
        dump_fixture::write_dump(&plain, MINIDUMP_NORMAL, Vec::new());
        let loader = MinidumpLoader::load(&plain).expect("the plain dump loads");
        assert_eq!(
            loader.exception(),
            None,
            "a dump written with a null ExceptionParam must have no exception record"
        );
        // SAFETY: a host call with no arguments.
        let this_thread = unsafe { win32::GetCurrentThreadId() };
        let context = loader
            .get_thread_context(this_thread)
            .expect("the writing thread has a context in the thread list");
        assert_ne!(
            context.rip, fixture.exception_address,
            "with no exception stream the context is the thread list's, whose RIP is inside the writer, not at the old RaiseException site"
        );
    }

    // =======================================================================
    // The tolerance: an auxiliary stream that cannot be read is not a
    // reason to refuse the dump
    // =======================================================================

    /// Same ruling as `minidump_streams_host_oracle.rs`'s `damaged` module,
    /// binding here (hardening wave 3 task 5, restated for task 6): a
    /// stream 6 that cannot be parsed costs the exception record, not the
    /// dump. The thread list still has a context for every thread, so
    /// `get_thread_context(faulting tid)` falls back to it — the state
    /// inside the writer, which is at least a real context.
    ///
    /// The damage is the one the `minidump` crate cannot read past: the
    /// stream's directory entry is shrunk to a size smaller than
    /// `MINIDUMP_EXCEPTION_STREAM` (168 bytes), so `pread_with` of the
    /// header fails with `StreamReadFailure`. Overwriting a count inside the
    /// stream, the way the streams oracle does, is not available here —
    /// `MINIDUMP_EXCEPTION_STREAM` has no count that bounds a parse;
    /// `NumberParameters` is clamped by `exception()` rather than trusted.
    /// The rule-3 probe that made `exception()` propagate the parse error
    /// went red on the first assertion (quoted in the wave-3 task-6 report).
    mod damaged {
        use super::{MinidumpLoader, fixture};
        use std::path::PathBuf;

        /// `MINIDUMP_STREAM_TYPE::ExceptionStream`.
        const EXCEPTION_STREAM: u32 = 6;

        /// A copy of the fixture dump whose exception stream's directory
        /// entry claims `size` bytes. Deleted on drop; the directory is this
        /// binary's own.
        struct Damaged {
            path: PathBuf,
        }

        impl Damaged {
            fn with_stream_size(tag: &str, size: u32) -> Self {
                let fixture = fixture();
                let mut bytes = std::fs::read(&fixture.dump).unwrap();
                let stream_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
                let directory_rva = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
                let mut patched = false;
                for index in 0..stream_count {
                    let entry = directory_rva + index * 12;
                    let ty = u32::from_le_bytes(bytes[entry..entry + 4].try_into().unwrap());
                    if ty != EXCEPTION_STREAM {
                        continue;
                    }
                    bytes[entry + 4..entry + 8].copy_from_slice(&size.to_le_bytes());
                    patched = true;
                    break;
                }
                assert!(patched, "the fixture dump carries an ExceptionStream");
                let path = fixture
                    .dump
                    .parent()
                    .unwrap()
                    .join(format!("damaged-{tag}.dmp"));
                std::fs::write(&path, &bytes).unwrap();
                Damaged { path }
            }
        }

        impl Drop for Damaged {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.path);
            }
        }

        #[test]
        fn an_exception_stream_that_cannot_be_parsed_loads_and_reads_as_no_exception() {
            let damaged = Damaged::with_stream_size("exception", 8);
            let loader = match MinidumpLoader::load(&damaged.path) {
                Ok(loader) => loader,
                Err(error) => panic!(
                    "a dump whose exception stream cannot be parsed was refused, which makes an analyst's crash dump unusable over the record of the crash: {error:#}"
                ),
            };
            assert_eq!(
                loader.exception(),
                None,
                "an unreadable exception stream must read as no exception"
            );
            // The faulting thread still has a context — the thread list's.
            let fixture = fixture();
            let context = loader
                .get_thread_context(fixture.thread_id)
                .unwrap_or_else(|error| {
                    panic!(
                        "with the exception stream unreadable, get_thread_context must fall back to the thread list: {error:#}"
                    )
                });
            assert_ne!(
                context.rip, fixture.exception_address,
                "the fallback context is the thread list's, whose RIP is inside the writer"
            );
            assert_ne!(context.rsp(), 0, "the fallback context is a real one");
            // Only that stream is affected.
            assert!(
                !loader.thread_ids().is_empty(),
                "the thread list is untouched and must still be read"
            );
            assert!(
                !loader.list_modules().is_empty(),
                "the module list is untouched and must still be read"
            );
        }
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
