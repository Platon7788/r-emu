//! The limits a guest can run into, measured on this host and reproduced by
//! the emulator: the vectored-handler list under a dispatch (O-V), the
//! process handle table (O-H) and the ETW registration pool (O-E). Task H2
//! (guest resource budgets), design `task-h2-design.md` §3 and §4.
//!
//! # Every host probe runs in a child
//!
//! A probe that fills this process's handle table or its ETW pool would
//! break every other test in the binary, and one that goes wrong inside a
//! vectored handler can take the process down. So each probe re-executes
//! this test binary with [`PROBE_ENV`] set and `--exact <test>`, under
//! `child_run`'s deadline and kill-on-close job, and reads what the child
//! printed. At most one child runs at a time ([`ONE_CHILD_AT_A_TIME`]): the
//! handle probe holds about 16.7 million kernel objects while it runs.
//!
//! Under the API census (`api_census.rs` re-runs every sibling binary) the
//! host probes do not run again: they make no emulated API call, which is
//! all the census counts, and running the 16.7-million-handle child a second
//! time per gate would buy nothing. The emulator legs run there as anywhere.
//!
//! # The gate
//!
//! `RDEX_REQUIRE_GUEST_LIMITS_ORACLE=1` turns "this host is not Windows on
//! x86-64" from a quiet skip into a failure. `cargo xtask gate` sets it.
//!
//! # What was measured
//!
//! The answers are in each section's doc and in the task report
//! (`task-h2cd-report.md`); the constants they became live beside their
//! handlers in `rdex/src/winapi/`.

use std::sync::atomic::{AtomicUsize, Ordering};

/// The strict variable of this file.
const REQUIRE_GUEST_LIMITS_ORACLE: &str = "RDEX_REQUIRE_GUEST_LIMITS_ORACLE";

/// Set in a child: which probe it is. Unset in the parent.
const PROBE_ENV: &str = "RDEX_GUEST_LIMITS_PROBE";

/// Set by `api_census.rs` on every binary it re-runs.
const CENSUS_CHILD_ENV: &str = "RDEX_API_CENSUS_CHILD";

/// Running a child with a deadline — shared with `dump_writer_test.rs` and
/// `api_census.rs`.
mod child_run;

/// How many host legs skipped for want of a Windows x86-64 host.
static SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether a host leg must skip: not Windows on x86-64 (a failure under
/// [`REQUIRE_GUEST_LIMITS_ORACLE`]), or this binary is being re-run by the
/// API census.
#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_leg_skips() -> bool {
    skip_decision(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var(REQUIRE_GUEST_LIMITS_ORACLE).as_deref() == Ok("1"),
        std::env::var_os(CENSUS_CHILD_ENV).is_some(),
    )
}

fn skip_decision(host_is_windows_x86_64: bool, strict: bool, under_census: bool) -> bool {
    if under_census {
        eprintln!(
            "skipping the host probe: this binary is being re-run by the API census, which counts emulated API calls and nothing a host child does"
        );
        return true;
    }
    if host_is_windows_x86_64 {
        return false;
    }
    SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{REQUIRE_GUEST_LIMITS_ORACLE}=1 but this host is not Windows on x86-64: the guest-limit probes did not run, so nothing here was compared with Windows"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so there is no handle table, ETW pool or vectored-handler list here to measure"
    );
    true
}

/// The strict path, which a Windows host cannot otherwise reach.
#[test]
#[should_panic(expected = "RDEX_REQUIRE_GUEST_LIMITS_ORACLE=1 but this host is not Windows")]
fn the_gate_fails_on_a_host_that_cannot_run_the_probes_when_strict() {
    skip_decision(false, true, false);
}

/// And the census path skips whatever the host is.
#[test]
fn the_host_probes_do_not_run_again_under_the_api_census() {
    assert!(skip_decision(true, true, true));
    assert!(!skip_decision(true, true, false));
}

// ===========================================================================
// The child harness
// ===========================================================================

#[cfg(all(windows, target_arch = "x86_64"))]
mod probe {
    use super::{PROBE_ENV, child_run};
    use std::process::Command;
    use std::sync::Mutex;
    use std::time::Duration;

    /// One host child at a time, whatever the test runner's thread count:
    /// the handle probe fills a table of 16.7 million entries and the ETW
    /// probe a process-wide pool, and two at once on one machine is load
    /// nobody asked for.
    pub static ONE_CHILD_AT_A_TIME: Mutex<()> = Mutex::new(());

    /// Which probe this process is, if it is a child.
    pub fn role() -> Option<String> {
        std::env::var(PROBE_ENV).ok()
    }

    /// Run `test` (its full path in this binary) again in a child as
    /// `role`, killed after `timeout`; the child's stdout. A child that
    /// fails, times out or cannot start is a failure naming it.
    pub fn run(test: &str, role: &str, timeout: Duration) -> String {
        let _one = ONE_CHILD_AT_A_TIME
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut command = Command::new(std::env::current_exe().expect("this test binary"));
        command
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(PROBE_ENV, role);
        let what = format!("the {role} probe child");
        match child_run::run(command, &what, timeout, Duration::from_secs(30)) {
            child_run::Outcome::Finished(done) => {
                if let Some(text) = &done.pipes_left_open {
                    panic!("{what}: {text}");
                }
                assert!(
                    done.status.success(),
                    "{what} failed ({}):\n{}\n{}",
                    done.status,
                    done.stdout,
                    done.stderr
                );
                done.stdout
            }
            child_run::Outcome::TimedOut { report, .. }
            | child_run::Outcome::WaitFailed { report, .. } => panic!("{what}: {report}"),
            child_run::Outcome::NotStarted(why) => panic!("{what}: {why}"),
        }
    }

    /// The value of `key=` on the child's line starting `tag`, as text.
    pub fn field(stdout: &str, tag: &str, key: &str) -> String {
        let line = stdout
            .lines()
            .find_map(|line| line.find(tag).map(|at| &line[at..]))
            .unwrap_or_else(|| panic!("the child printed no `{tag}` line:\n{stdout}"));
        line.split_whitespace()
            .find_map(|word| word.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("`{tag}` has no `{key}=`: {line}"))
            .to_string()
    }

    /// [`field`] as a number (decimal, or hex with `0x`).
    pub fn number(stdout: &str, tag: &str, key: &str) -> u64 {
        let text = field(stdout, tag, key);
        match text.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16),
            None => text.parse(),
        }
        .unwrap_or_else(|e| panic!("`{tag}` `{key}={text}` is not a number: {e}"))
    }
}

// ===========================================================================
// The emulator side: an executor, and guests that call the same APIs
// ===========================================================================

mod emulator {
    use anyhow::Result;
    use iced_x86::code_asm::*;
    use rdex::process_trait::VmMemory;
    use rdex::{FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait};
    use remu64::Permission;
    use remu64::memory::{MemoryTrait as _, OwnedMemory};

    /// Where each guest body is mapped; the handlers sit above it on the
    /// same page.
    pub const CODE: u64 = 0x1_4000_0000;
    /// A read/write page for the guest's own records.
    pub const DATA: u64 = 0x1_4001_0000;
    /// The TEB the fake process reports.
    const TEB: u64 = 0x7fff_0000_0000;
    const TEB_SIZE: usize = 0x2000;

    /// A handler that advances the context's `Rip` by one and continues.
    pub const INT3_HANDLER: u64 = CODE + 0x800;
    /// A handler that declines (`EXCEPTION_CONTINUE_SEARCH`).
    pub const DECLINING_HANDLER: u64 = CODE + 0x840;
    /// Addresses registered as handlers and never mapped: calling one ends
    /// the run naming it.
    pub const NEVER_CALLED: u64 = 0x5_0000_0000;

    const MODULES: &[(&str, u64, u64)] = &[
        ("target.exe", 0x1_4000_0000, 0x10_0000),
        (
            "C:\\Windows\\System32\\kernel32.dll",
            0x7ff8_1000_0000,
            0x10_0000,
        ),
        ("ntdll.dll", 0x7ff8_2000_0000, 0x20_0000),
    ];

    /// A process with a module list and no memory of its own.
    struct BareProcess;

    impl ProcessTrait for BareProcess {
        fn get_module_by_name(&self, name: &str) -> Option<ModuleInfo> {
            self.list_modules()
                .into_iter()
                .find(|module| module.name.to_lowercase().contains(&name.to_lowercase()))
        }

        fn get_module_base_address(&self, name: &str) -> Option<u64> {
            self.get_module_by_name(name)
                .map(|module| module.base_address)
        }

        fn list_modules(&self) -> Vec<ModuleInfo> {
            MODULES
                .iter()
                .map(|&(name, base_address, size)| ModuleInfo {
                    name: name.to_string(),
                    base_address,
                    size,
                    path: None,
                })
                .collect()
        }

        fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
            None
        }

        fn create_memory(&self) -> Result<VmMemory> {
            Ok(std::sync::Arc::new(OwnedMemory::new()))
        }

        fn get_teb_address(&self) -> Result<u64> {
            Ok(TEB)
        }

        fn get_architecture(&self) -> ProcessArchitecture {
            ProcessArchitecture::X64
        }
    }

    static PROCESS: BareProcess = BareProcess;

    /// An executor with an installed Windows environment, a code page, a
    /// data page and the TEB.
    pub fn executor() -> FunctionExecutor<'static> {
        let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
        executor.install_windows_environment().unwrap();
        let memory = &mut executor.vm_context.engine.memory;
        memory.map(CODE, 0x1000, Permission::ALL).unwrap();
        memory
            .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory
            .map(TEB, TEB_SIZE, Permission::READ | Permission::WRITE)
            .unwrap();
        executor
    }

    pub fn trampoline(executor: &mut FunctionExecutor<'_>, name: &str) -> u64 {
        executor
            .windows_environment()
            .unwrap()
            .trampoline(name)
            .unwrap_or_else(|| panic!("`{name}` is registered"))
    }

    /// Assemble `build` at `at` and write it there.
    pub fn place(
        executor: &mut FunctionExecutor<'_>,
        at: u64,
        build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) {
        let mut assembler = CodeAssembler::new(64).unwrap();
        build(&mut assembler).unwrap();
        let bytes = assembler.assemble(at).unwrap();
        executor.vm_context.engine.memory.write(at, &bytes).unwrap();
    }

    /// Run the body at [`CODE`], returning RAX.
    pub fn run(executor: &mut FunctionExecutor<'_>) -> Result<u64> {
        executor.execute_function(CODE, vec![])?;
        Ok(executor.get_return_value())
    }

    /// [`INT3_HANDLER`] and [`DECLINING_HANDLER`].
    pub fn write_int3_handlers(executor: &mut FunctionExecutor<'_>) {
        place(executor, INT3_HANDLER, |a| {
            a.mov(r8, qword_ptr(rcx + 8))?;
            a.add(qword_ptr(r8 + 0xf8), 1)?;
            a.mov(eax, 0xffff_ffffu32)?;
            a.ret()
        });
        place(executor, DECLINING_HANDLER, |a| {
            a.xor(eax, eax)?;
            a.ret()
        });
    }

    /// A body of `count` `int3`s and `mov eax, 0x1234; ret`, run.
    pub fn run_int3s(executor: &mut FunctionExecutor<'_>, count: usize) -> u64 {
        place(executor, CODE, |a| {
            for _ in 0..count {
                a.int3()?;
            }
            a.mov(eax, 0x1234u32)?;
            a.ret()
        });
        run(executor).unwrap()
    }

    // --- O-V ---------------------------------------------------------------

    const A: u64 = CODE + 0x400;
    const B: u64 = CODE + 0x480;
    const C: u64 = CODE + 0x500;
    const D: u64 = CODE + 0x580;
    const F: u64 = CODE + 0x600;
    /// B's handle, which A removes.
    const HANDLE_B: u64 = DATA;
    /// How many letters are in the log.
    const LOG_LEN: u64 = DATA + 8;
    /// `First` for A's registration of D.
    const D_FIRST: u64 = DATA + 0x10;
    /// The log, one letter per call.
    const LOG: u64 = DATA + 0x20;

    /// Append `letter` to the log if `[rcx]`'s record carries the probe's
    /// code; `done` is where a foreign exception goes. Leaves `rcx` alone.
    fn log_if_ours(a: &mut CodeAssembler, letter: u8, done: CodeLabel) -> Result<(), IcedError> {
        a.mov(rax, qword_ptr(rcx))?;
        a.cmp(dword_ptr(rax), super::o_v::PROBE_CODE as i32)?;
        a.jne(done)?;
        a.mov(rax, LOG_LEN)?;
        a.mov(r9, qword_ptr(rax))?;
        a.mov(r10, LOG)?;
        a.mov(byte_ptr(r10 + r9), letter as u32)?;
        a.inc(qword_ptr(rax))
    }

    /// The emulator's answer to O-V: the log of one dispatch, with D
    /// registered by A at the head (`first`) or the tail.
    pub fn o_v_log(first: bool) -> String {
        let mut executor = executor();
        let add = trampoline(&mut executor, "AddVectoredExceptionHandler");
        let remove = trampoline(&mut executor, "RemoveVectoredExceptionHandler");
        let set_filter = trampoline(&mut executor, "SetUnhandledExceptionFilter");
        let raise = trampoline(&mut executor, "RaiseException");

        // A: log, remove B, register D, continue the search.
        place(&mut executor, A, |a| {
            let mut done = a.create_label();
            a.sub(rsp, 0x28)?;
            log_if_ours(a, b'A', done)?;
            a.mov(rax, HANDLE_B)?;
            a.mov(rcx, qword_ptr(rax))?;
            a.mov(rax, remove)?;
            a.call(rax)?;
            a.mov(rax, D_FIRST)?;
            a.mov(ecx, dword_ptr(rax))?;
            a.mov(rdx, D)?;
            a.mov(rax, add)?;
            a.call(rax)?;
            a.set_label(&mut done)?;
            a.add(rsp, 0x28)?;
            a.xor(eax, eax)?;
            a.ret()
        });
        for (at, letter) in [(B, b'B'), (C, b'C'), (D, b'D')] {
            place(&mut executor, at, |a| {
                let mut done = a.create_label();
                log_if_ours(a, letter, done)?;
                a.set_label(&mut done)?;
                a.xor(eax, eax)?;
                a.ret()
            });
        }
        // F: log, continue execution.
        place(&mut executor, F, |a| {
            let mut done = a.create_label();
            log_if_ours(a, b'F', done)?;
            a.mov(eax, 0xffff_ffffu32)?;
            a.ret()?;
            a.set_label(&mut done)?;
            a.xor(eax, eax)?;
            a.ret()
        });
        executor
            .vm_context
            .engine
            .memory
            .write(D_FIRST, &u32::from(first).to_le_bytes())
            .unwrap();

        place(&mut executor, CODE, |a| {
            a.sub(rsp, 0x28)?;
            a.mov(rcx, F)?;
            a.mov(rax, set_filter)?;
            a.call(rax)?;
            for (handler, keep) in [(A, false), (B, true), (C, false)] {
                a.xor(ecx, ecx)?;
                a.mov(rdx, handler)?;
                a.mov(rax, add)?;
                a.call(rax)?;
                if keep {
                    a.mov(rcx, HANDLE_B)?;
                    a.mov(qword_ptr(rcx), rax)?;
                }
            }
            a.mov(ecx, super::o_v::PROBE_CODE)?;
            a.xor(edx, edx)?;
            a.xor(r8d, r8d)?;
            a.xor(r9d, r9d)?;
            a.mov(rax, raise)?;
            a.call(rax)?;
            a.mov(eax, 0x600du32)?;
            a.add(rsp, 0x28)?;
            a.ret()
        });
        assert_eq!(
            run(&mut executor).expect("the O-V guest runs to its end"),
            0x600d,
            "the dispatch returned to the guest after RaiseException"
        );
        let memory = &executor.vm_context.engine.memory;
        let len = memory.read_u64(LOG_LEN).unwrap() as usize;
        let mut letters = vec![0u8; len.min(16)];
        memory.read(LOG, &mut letters).unwrap();
        String::from_utf8(letters).unwrap()
    }
}

// ===========================================================================
// O-V: the vectored-handler list under a dispatch (H2-C)
// ===========================================================================

/// O-V: A, B and C are registered at the tail. A, called first, removes B
/// and registers D (at the tail in one run, at the head in the other) and
/// returns `EXCEPTION_CONTINUE_SEARCH`; B, C and D record themselves and
/// continue the search; the unhandled-exception filter records itself and
/// continues execution, so a dispatch that reaches none of them still
/// returns. Which of B, C and D run in that one dispatch is the answer.
mod o_v {
    /// The exception the probe raises: a customer code (bit 29), continuable.
    pub const PROBE_CODE: u32 = 0xE0A1_B2C3;

    /// What the host's log reads for one run, in call order: `A`, `B`, `C`,
    /// `D` for the handlers, `F` for the unhandled filter.
    pub fn parse(stdout: &str, mode: &str) -> String {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            super::probe::field(stdout, &format!("O-V {mode}"), "log")
        }
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        {
            let _ = (stdout, mode);
            String::new()
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub mod host {
        use super::PROBE_CODE;
        use std::ffi::c_void;
        use std::sync::atomic::{AtomicU8, AtomicU32, AtomicUsize, Ordering};

        type Handler = unsafe extern "system" fn(*mut ExceptionPointers) -> i32;

        #[repr(C)]
        pub struct ExceptionPointers {
            record: *const ExceptionRecord,
            context: *mut c_void,
        }

        #[repr(C)]
        struct ExceptionRecord {
            code: u32,
            flags: u32,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn AddVectoredExceptionHandler(first: u32, handler: Handler) -> *mut c_void;
            fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32;
            fn SetUnhandledExceptionFilter(filter: Option<Handler>) -> Option<Handler>;
            fn RaiseException(code: u32, flags: u32, count: u32, arguments: *const usize);
        }

        const CONTINUE_SEARCH: i32 = 0;
        const CONTINUE_EXECUTION: i32 = -1;

        static LOG: [AtomicU8; 16] = [const { AtomicU8::new(0) }; 16];
        static LEN: AtomicUsize = AtomicUsize::new(0);
        static D_FIRST: AtomicU32 = AtomicU32::new(0);
        static HANDLE_B: AtomicUsize = AtomicUsize::new(0);
        static HANDLE_D: AtomicUsize = AtomicUsize::new(0);
        static REMOVE_B: AtomicU32 = AtomicU32::new(u32::MAX);

        fn log(byte: u8) {
            let at = LEN.fetch_add(1, Ordering::SeqCst);
            if at < LOG.len() {
                LOG[at].store(byte, Ordering::SeqCst);
            }
        }

        /// # Safety
        /// Called by the host's dispatcher with a live `EXCEPTION_POINTERS`.
        unsafe fn ours(pointers: *mut ExceptionPointers) -> bool {
            // SAFETY: the dispatcher's pointers are live for the call.
            unsafe { (*(*pointers).record).code == PROBE_CODE }
        }

        unsafe extern "system" fn a(pointers: *mut ExceptionPointers) -> i32 {
            // SAFETY: see `ours`.
            if unsafe { ours(pointers) } {
                log(b'A');
                // SAFETY: host calls with a handle this process registered
                // and a handler that lives for the process.
                unsafe {
                    REMOVE_B.store(
                        RemoveVectoredExceptionHandler(
                            HANDLE_B.load(Ordering::SeqCst) as *mut c_void
                        ),
                        Ordering::SeqCst,
                    );
                    HANDLE_D.store(
                        AddVectoredExceptionHandler(D_FIRST.load(Ordering::SeqCst), d) as usize,
                        Ordering::SeqCst,
                    );
                }
            }
            CONTINUE_SEARCH
        }

        unsafe extern "system" fn b(pointers: *mut ExceptionPointers) -> i32 {
            // SAFETY: see `ours`.
            if unsafe { ours(pointers) } {
                log(b'B');
            }
            CONTINUE_SEARCH
        }

        unsafe extern "system" fn c(pointers: *mut ExceptionPointers) -> i32 {
            // SAFETY: see `ours`.
            if unsafe { ours(pointers) } {
                log(b'C');
            }
            CONTINUE_SEARCH
        }

        unsafe extern "system" fn d(pointers: *mut ExceptionPointers) -> i32 {
            // SAFETY: see `ours`.
            if unsafe { ours(pointers) } {
                log(b'D');
            }
            CONTINUE_SEARCH
        }

        unsafe extern "system" fn filter(pointers: *mut ExceptionPointers) -> i32 {
            // SAFETY: see `ours`.
            if unsafe { ours(pointers) } {
                log(b'F');
                return CONTINUE_EXECUTION;
            }
            CONTINUE_SEARCH
        }

        /// One dispatch with D registered at the head (`first`) or the
        /// tail; prints `O-V <mode> log=<letters> remove_b=<ret>
        /// d_registered=<0|1>`.
        pub fn probe(mode: &str, first: bool) {
            LEN.store(0, Ordering::SeqCst);
            D_FIRST.store(u32::from(first), Ordering::SeqCst);
            // SAFETY: host calls registering functions that live for the
            // process; every handle registered here is removed below.
            unsafe {
                let previous = SetUnhandledExceptionFilter(Some(filter));
                let ha = AddVectoredExceptionHandler(0, a);
                let hb = AddVectoredExceptionHandler(0, b);
                let hc = AddVectoredExceptionHandler(0, c);
                assert!(!ha.is_null() && !hb.is_null() && !hc.is_null());
                HANDLE_B.store(hb as usize, Ordering::SeqCst);
                RaiseException(PROBE_CODE, 0, 0, std::ptr::null());
                RemoveVectoredExceptionHandler(ha);
                RemoveVectoredExceptionHandler(hc);
                let hd = HANDLE_D.load(Ordering::SeqCst) as *mut c_void;
                if !hd.is_null() {
                    RemoveVectoredExceptionHandler(hd);
                }
                SetUnhandledExceptionFilter(previous);
            }
            let len = LEN.load(Ordering::SeqCst).min(LOG.len());
            let letters: String = LOG[..len]
                .iter()
                .map(|b| b.load(Ordering::SeqCst) as char)
                .collect();
            println!(
                "O-V {mode} log={letters} remove_b={} d_registered={}",
                REMOVE_B.load(Ordering::SeqCst),
                u8::from(HANDLE_D.load(Ordering::SeqCst) != 0)
            );
        }
    }
}

/// What this host answered, 2026-09-24 (Windows 10.0.26200, x64): with D
/// registered at the tail, `ACDF` — B, removed by A before its turn, is not
/// called, and D, registered by A, is called in the same dispatch; with D at
/// the head, `ACF`. In both, `RemoveVectoredExceptionHandler(B)` returned
/// nonzero and D's registration succeeded. So the host walks the live list
/// from where it is, and the emulator's cursor is that rule. Kept here so a
/// host that cannot run the probe still holds the emulator to it.
const O_V_RECORDED_TAIL: &str = "ACDF";
const O_V_RECORDED_HEAD: &str = "ACF";

#[test]
fn o_v_the_vectored_list_under_a_dispatch_is_the_hosts() {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        if probe::role().as_deref() == Some("o-v") {
            o_v::host::probe("tail", false);
            o_v::host::probe("head", true);
            return;
        }
    }
    // C4: the emulator, on the same registrations.
    let tail = emulator::o_v_log(false);
    let head = emulator::o_v_log(true);
    assert_eq!(
        (tail.as_str(), head.as_str()),
        (O_V_RECORDED_TAIL, O_V_RECORDED_HEAD),
        "the emulator's dispatch does not read the vectored list the way the host was measured to (D at the tail, D at the head)"
    );
    if host_leg_skips() {
        return;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let out = probe::run(
            "o_v_the_vectored_list_under_a_dispatch_is_the_hosts",
            "o-v",
            std::time::Duration::from_secs(60),
        );
        let host_tail = o_v::parse(&out, "tail");
        let host_head = o_v::parse(&out, "head");
        eprintln!("O-V: host tail={host_tail} head={host_head}; emulator tail={tail} head={head}");
        assert_eq!(
            (host_tail.as_str(), host_head.as_str()),
            (tail.as_str(), head.as_str()),
            "this host's dispatch (left) and the emulator's (right) call different handlers: D at the tail, D at the head"
        );
        for mode in ["tail", "head"] {
            assert_eq!(
                probe::number(&out, &format!("O-V {mode}"), "remove_b"),
                1,
                "the host refused to remove B inside A"
            );
            assert_eq!(
                probe::number(&out, &format!("O-V {mode}"), "d_registered"),
                1,
                "the host refused to register D inside A"
            );
        }
    }
}

/// C3 (task H2-C): a dispatch whose first handler continues reads one entry
/// of a list of a million, and one whose second handler continues reads
/// two — counted where an entry leaves the list, so a dispatch that copied
/// the list (as the `Vec` did on every fault) reads a million.
#[test]
fn a_fault_under_a_million_handlers_reads_only_the_handlers_it_calls() {
    use rdex::winapi::ExceptionState;
    const HANDLERS: usize = 1_000_000;
    let mut executor = emulator::executor();
    emulator::write_int3_handlers(&mut executor);
    let state = &mut executor
        .windows_environment()
        .unwrap()
        .state_mut()
        .exceptions;
    for i in 0..HANDLERS - 1 {
        // Never called: the run fails naming the address if one is.
        state.add_vectored(false, emulator::NEVER_CALLED + i as u64);
    }
    state.add_vectored(true, emulator::INT3_HANDLER);
    assert_eq!(state.vectored_len(), HANDLERS);

    let (_, read_before) = ExceptionState::__vectored_work_for_tests();
    assert_eq!(
        emulator::run_int3s(&mut executor, 2),
        0x1234,
        "the two int3s were continued past"
    );
    let (_, read_after) = ExceptionState::__vectored_work_for_tests();
    assert_eq!(
        read_after - read_before,
        2,
        "two faults whose first handler continues read {} entries of a {HANDLERS}-handler list; each should read one",
        read_after - read_before
    );

    // A declining handler ahead of it: two entries per fault, and the step
    // from the first to the second is a counted, logarithmic search.
    executor
        .windows_environment()
        .unwrap()
        .state_mut()
        .exceptions
        .add_vectored(true, emulator::DECLINING_HANDLER);
    let (compared_before, read_before) = ExceptionState::__vectored_work_for_tests();
    assert_eq!(emulator::run_int3s(&mut executor, 1), 0x1234);
    let (compared_after, read_after) = ExceptionState::__vectored_work_for_tests();
    assert_eq!(
        read_after - read_before,
        2,
        "a fault whose second handler continues read {} entries",
        read_after - read_before
    );
    assert!(
        compared_after - compared_before <= 16 * 21 + 16,
        "stepping from the first handler to the second cost {} comparisons in a list of a million",
        compared_after - compared_before
    );
}

// ===========================================================================
// O-H: the process handle table (H2-D)
// ===========================================================================

// ===========================================================================
// O-E: the ETW registration pool (H2-D)
// ===========================================================================

// ===========================================================================
// O-C: the commit limit (H2-B adds this section)
// ===========================================================================
