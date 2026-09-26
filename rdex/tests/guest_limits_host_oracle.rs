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
//! `child_run`'s stall window (no CPU in the child's job and no output for
//! that long) and kill-on-close job, and reads what the child printed. A
//! probe that hangs in a loop that keeps spinning (an exception that
//! re-raises for ever) is bounded only by `child_run::DEFAULT_BACKSTOP`,
//! four hours, because its CPU keeps moving; sizing a shorter backstop for
//! these probes is left to task GATEFLAKE-B, which owns this file. At most one child runs at a time ([`ONE_CHILD_AT_A_TIME`]): the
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
    /// `role`, killed once it has made no progress for `timeout` (a stall
    /// window, not a deadline; see the module doc); the child's stdout. A child that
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

    /// [`run`], for a child the host is expected to end: its stdout and its
    /// exit code, whatever the code is. A timeout or a child that cannot
    /// start is still a failure.
    pub fn run_to_its_end(test: &str, role: &str, timeout: Duration) -> (String, Option<i32>) {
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
                (done.stdout, done.status.code())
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

    // --- O-V (e) and (f): a handler that removes itself ------------------

    const SA: u64 = CODE + 0x900;
    const SB: u64 = CODE + 0xa00;
    const SC: u64 = CODE + 0xb00;
    const SF: u64 = CODE + 0xc00;
    /// A's and B's own handles.
    const HANDLE_SA: u64 = DATA + 0x40;
    const HANDLE_SB: u64 = DATA + 0x48;

    /// Append `letter` to the log. Clobbers `rax`, `r9`, `r10`.
    fn log_letter(a: &mut CodeAssembler, letter: u8) -> Result<(), IcedError> {
        a.mov(rax, LOG_LEN)?;
        a.mov(r9, qword_ptr(rax))?;
        a.mov(r10, LOG)?;
        a.mov(byte_ptr(r10 + r9), letter as u32)?;
        a.inc(qword_ptr(rax))
    }

    /// Jump to `probe` for the probe's code, to `nested` for the nested one,
    /// to `other` for anything else. Reads `[rcx]`.
    fn by_code(
        a: &mut CodeAssembler,
        probe: CodeLabel,
        nested: CodeLabel,
        other: CodeLabel,
    ) -> Result<(), IcedError> {
        a.mov(rax, qword_ptr(rcx))?;
        a.mov(eax, dword_ptr(rax))?;
        a.cmp(eax, super::o_v::PROBE_CODE as i32)?;
        a.je(probe)?;
        a.cmp(eax, super::o_v::NESTED_CODE as i32)?;
        a.je(nested)?;
        a.jmp(other)
    }

    /// The emulator's answer to O-V (e) `self` — A removes itself — and (f)
    /// `nested` — B removes itself and raises the nested code from inside
    /// its own call, which C continues (lower-case letters). The same
    /// handlers as the host probe's `probe_self`.
    pub fn o_v_self_log(mode: &str) -> String {
        let (log, ended) = o_v_self_run(mode);
        assert_eq!(
            ended.expect("the O-V guest runs to its end"),
            0x600d,
            "the dispatch returned to the guest after RaiseException"
        );
        log
    }

    /// [`o_v_self_log`], and `double` (fix round 2): B removes itself
    /// twice, then raises. The log, and how the run ended (RAX, or the
    /// error's text).
    pub fn o_v_self_run(mode: &str) -> (String, Result<u64, String>) {
        let nested_mode = mode == "nested" || mode == "double";
        let double = mode == "double";
        let mut executor = executor();
        let add = trampoline(&mut executor, "AddVectoredExceptionHandler");
        let remove = trampoline(&mut executor, "RemoveVectoredExceptionHandler");
        let set_filter = trampoline(&mut executor, "SetUnhandledExceptionFilter");
        let raise = trampoline(&mut executor, "RaiseException");

        place(&mut executor, SA, |a| {
            let mut probe = a.create_label();
            let mut nested = a.create_label();
            let mut done = a.create_label();
            a.sub(rsp, 0x28)?;
            by_code(a, probe, nested, done)?;
            a.set_label(&mut probe)?;
            log_letter(a, b'A')?;
            if !nested_mode {
                a.mov(rax, HANDLE_SA)?;
                a.mov(rcx, qword_ptr(rax))?;
                a.mov(rax, remove)?;
                a.call(rax)?;
            }
            a.jmp(done)?;
            a.set_label(&mut nested)?;
            log_letter(a, b'a')?;
            a.set_label(&mut done)?;
            a.add(rsp, 0x28)?;
            a.xor(eax, eax)?;
            a.ret()
        });
        place(&mut executor, SB, |a| {
            let mut probe = a.create_label();
            let mut nested = a.create_label();
            let mut done = a.create_label();
            a.sub(rsp, 0x28)?;
            by_code(a, probe, nested, done)?;
            a.set_label(&mut probe)?;
            log_letter(a, b'B')?;
            if nested_mode {
                a.mov(rax, HANDLE_SB)?;
                a.mov(rcx, qword_ptr(rax))?;
                a.mov(rax, remove)?;
                a.call(rax)?;
                if double {
                    a.mov(rax, HANDLE_SB)?;
                    a.mov(rcx, qword_ptr(rax))?;
                    a.mov(rax, remove)?;
                    a.call(rax)?;
                }
                a.mov(ecx, super::o_v::NESTED_CODE)?;
                a.xor(edx, edx)?;
                a.xor(r8d, r8d)?;
                a.xor(r9d, r9d)?;
                a.mov(rax, raise)?;
                a.call(rax)?;
            }
            a.jmp(done)?;
            a.set_label(&mut nested)?;
            log_letter(a, b'b')?;
            a.set_label(&mut done)?;
            a.add(rsp, 0x28)?;
            a.xor(eax, eax)?;
            a.ret()
        });
        // C: continue the search for the probe's code, continue execution
        // for the nested one. F: continue execution for either.
        for (at, upper, lower, upper_continues) in [(SC, b'C', b'c', false), (SF, b'F', b'f', true)]
        {
            place(&mut executor, at, |a| {
                let mut probe = a.create_label();
                let mut nested = a.create_label();
                let mut other = a.create_label();
                by_code(a, probe, nested, other)?;
                a.set_label(&mut probe)?;
                log_letter(a, upper)?;
                if upper_continues {
                    a.mov(eax, 0xffff_ffffu32)?;
                } else {
                    a.xor(eax, eax)?;
                }
                a.ret()?;
                a.set_label(&mut nested)?;
                log_letter(a, lower)?;
                a.mov(eax, 0xffff_ffffu32)?;
                a.ret()?;
                a.set_label(&mut other)?;
                a.xor(eax, eax)?;
                a.ret()
            });
        }

        place(&mut executor, CODE, |a| {
            a.sub(rsp, 0x28)?;
            a.mov(rcx, SF)?;
            a.mov(rax, set_filter)?;
            a.call(rax)?;
            for (handler, slot) in [(SA, Some(HANDLE_SA)), (SB, Some(HANDLE_SB)), (SC, None)] {
                a.xor(ecx, ecx)?;
                a.mov(rdx, handler)?;
                a.mov(rax, add)?;
                a.call(rax)?;
                if let Some(slot) = slot {
                    a.mov(rcx, slot)?;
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
        let ended = run(&mut executor).map_err(|e| e.to_string());
        let memory = &executor.vm_context.engine.memory;
        let len = memory.read_u64(LOG_LEN).unwrap() as usize;
        let mut letters = vec![0u8; len.min(16)];
        memory.read(LOG, &mut letters).unwrap();
        (String::from_utf8(letters).unwrap(), ended)
    }

    // --- calling one API ---------------------------------------------------

    /// Call the emulated `name` with `args`, through its trampoline, as
    /// compiled guest code would; its RAX.
    pub fn call(executor: &mut FunctionExecutor<'_>, name: &str, args: &[u64]) -> u64 {
        let target = trampoline(executor, name);
        place(executor, CODE, |a| {
            a.mov(rax, target)?;
            a.jmp(rax)
        });
        executor
            .execute_function(
                CODE,
                args.iter()
                    .map(|&value| rdex::ArgumentType::Integer(value))
                    .collect(),
            )
            .unwrap_or_else(|e| panic!("{name}{args:x?} ended the run: {e}"));
        executor.get_return_value()
    }

    /// Call `name` with the last error cleared first; `(RAX, GetLastError)`.
    pub fn call_with_error(
        executor: &mut FunctionExecutor<'_>,
        name: &str,
        args: &[u64],
    ) -> (u64, u64) {
        call(executor, "SetLastError", &[0]);
        let value = call(executor, name, args);
        (value, call(executor, "GetLastError", &[]) & 0xffff_ffff)
    }

    pub fn write_wide(executor: &mut FunctionExecutor<'_>, at: u64, text: &str) {
        let bytes: Vec<u8> = text
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        executor.vm_context.engine.memory.write(at, &bytes).unwrap();
    }

    pub fn read_u64(executor: &FunctionExecutor<'_>, at: u64) -> u64 {
        executor.vm_context.engine.memory.read_u64(at).unwrap()
    }

    pub fn write_u64(executor: &mut FunctionExecutor<'_>, at: u64, value: u64) {
        executor
            .vm_context
            .engine
            .memory
            .write(at, &value.to_le_bytes())
            .unwrap();
    }

    // --- O-H ---------------------------------------------------------------

    /// The current-process pseudo-handle.
    const ME: u64 = u64::MAX;
    const SAME_ACCESS: u64 = 2;
    const CLOSE_SOURCE: u64 = 1;
    const SYNCHRONIZE: u64 = 0x0010_0000;

    /// The emulator's answer to O-H, the host probe's calls in the host
    /// probe's order, on a table whose limit is `limit`; the same `O-H` line
    /// the host child prints, plus `dupclose_target_live`.
    pub fn o_h_line(limit: usize) -> String {
        let mut executor = executor();
        executor.windows_environment().unwrap().state_mut().objects =
            rdex::winapi::object::HandleTable::with_table_limit(limit);
        let name = DATA + 0x100;
        let out = DATA + 0x200;
        let flags = DATA + 0x208;
        write_wide(&mut executor, name, "rdex-guest-limits-o-h");
        let before = executor
            .windows_environment()
            .unwrap()
            .state()
            .objects
            .live_handles();

        let named = call(&mut executor, "CreateEventW", &[0, 1, 0, name]);
        assert_ne!(named, 0, "the named event");
        let mut successes = 1u64;
        let mut last = 0;
        let error = loop {
            let (handle, error) = call_with_error(&mut executor, "CreateEventW", &[0, 0, 0, 0]);
            if handle == 0 {
                break error;
            }
            last = handle;
            successes += 1;
            assert!(successes <= limit as u64 + 1, "no limit at {limit}");
        };
        let full = executor
            .windows_environment()
            .unwrap()
            .state()
            .objects
            .live_handles();

        let (opened, open_error) =
            call_with_error(&mut executor, "OpenEventW", &[SYNCHRONIZE, 0, name]);
        write_u64(&mut executor, out, 0);
        let (duplicated, duplicate_error) = call_with_error(
            &mut executor,
            "DuplicateHandle",
            &[ME, named, ME, out, 0, 0, SAME_ACCESS],
        );
        let duplicate = read_u64(&executor, out);
        let (unnamed_fail, unnamed_error) =
            call_with_error(&mut executor, "CreateEventW", &[0, 0, 0, 0]);
        let (named_fail, named_error) =
            call_with_error(&mut executor, "CreateEventW", &[0, 1, 0, name]);

        let closed = call(&mut executor, "CloseHandle", &[last]);
        let refill = call(&mut executor, "CreateEventW", &[0, 0, 0, 0]);
        let (over, over_error) = call_with_error(&mut executor, "CreateEventW", &[0, 0, 0, 0]);

        write_u64(&mut executor, out, 0);
        let (closing, closing_error) = call_with_error(
            &mut executor,
            "DuplicateHandle",
            &[ME, refill, ME, out, 0, 0, SAME_ACCESS | CLOSE_SOURCE],
        );
        let target = read_u64(&executor, out);
        let source_alive = call(&mut executor, "GetHandleInformation", &[refill, flags]);
        // A failed duplicate wrote nothing: there is no target to ask about.
        let target_live = if target == 0 {
            0
        } else {
            call(&mut executor, "GetHandleInformation", &[target, flags])
        };

        format!(
            "O-H before={before} successes={successes} error={error} full_count={full} open_null={} open_error={open_error} dup_ret={duplicated} dup_error={duplicate_error} dup_out_null={} create_null={} create_error={unnamed_error} named_null={} named_error={named_error} close={closed} refill_null={} over_null={} over_error={over_error} dupclose_ret={closing} dupclose_error={closing_error} dupclose_source_alive={source_alive} dupclose_same_value={} dupclose_target_live={target_live}",
            u8::from(opened == 0),
            u8::from(duplicate == 0),
            u8::from(unnamed_fail == 0),
            u8::from(named_fail == 0),
            u8::from(refill == 0),
            u8::from(over == 0),
            u8::from(target == refill),
        )
    }

    // --- O-E ---------------------------------------------------------------

    const SENTINEL: u64 = 0x5EE1_5EE1_5EE1_5EE1;

    /// A provider GUID for call `n`, written at `DATA + 0x300`.
    fn guid_at(executor: &mut FunctionExecutor<'_>, n: u32) -> u64 {
        let at = DATA + 0x300;
        let mut bytes = [0u8; 16];
        bytes[..4].copy_from_slice(&(0x6d6f_c0de ^ n).to_le_bytes());
        bytes[4..8].copy_from_slice(&[0x32, 0x48, 0xd2, 0x0c]);
        bytes[8..].copy_from_slice(&[0x9a, 0x51, 0x07, 0xe3, 0x11, 0x2b, 0x44, n as u8]);
        executor.vm_context.engine.memory.write(at, &bytes).unwrap();
        at
    }

    /// `EventRegister` for GUID `n`, the out-parameter holding
    /// [`SENTINEL`] first: `(status, GetLastError, out)`.
    fn register(executor: &mut FunctionExecutor<'_>, n: u32) -> (u64, u64, u64) {
        let out = DATA + 0x400;
        write_u64(executor, out, SENTINEL);
        let guid = guid_at(executor, n);
        let (status, error) = call_with_error(executor, "EventRegister", &[guid, 0, 0, out]);
        (status & 0xffff_ffff, error, read_u64(executor, out))
    }

    /// The emulator's answer to one O-E leg: the line the host child prints,
    /// with `held_before`/`held_full` as the environment counts them.
    /// The pool starts with `held_at_start` registrations taken (the
    /// constant, or a host child's own count).
    pub fn o_e_line(leg: &str, held_at_start: usize) -> String {
        let mut executor = executor();
        executor.windows_environment().unwrap().state_mut().etw =
            rdex::winapi::etw::EtwProviders::__with_held_at_start_for_tests(held_at_start);
        let held = |executor: &mut FunctionExecutor<'_>| {
            executor.windows_environment().unwrap().state().etw.held()
        };
        let mut pre = 0;
        if leg == "c" {
            for _ in 0..100 {
                assert_eq!(register(&mut executor, 7).0, 0);
                pre += 1;
            }
        }
        let held_before = held(&mut executor);
        let mut handles = Vec::new();
        let (status, last_error, out) = loop {
            let n = match leg {
                "b" => 1000 + handles.len() as u32,
                _ => 1,
            };
            let (status, error, out) = register(&mut executor, n);
            if status != 0 {
                break (status, error, out);
            }
            handles.push(out);
            assert!(handles.len() < 100_000, "no limit");
        };
        let held_full = held(&mut executor);
        let freed = *handles.last().expect("at least one registration");
        let unregistered = call(&mut executor, "EventUnregister", &[freed]) & 0xffff_ffff;
        let (again_status, _, _) = register(&mut executor, 1);
        let (over_status, _, over) = register(&mut executor, 2);
        format!(
            "O-E {leg} held_before={held_before} held_full={held_full} pre={pre} successes={} status={status} last_error={last_error} out_after_failure={out:#x} out_untouched={} unregister={unregistered} again_status={again_status} over_status={over_status} over_out_untouched={}",
            handles.len(),
            u8::from(out == SENTINEL),
            u8::from(over == SENTINEL),
        )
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

        /// The log so far, as letters.
        fn letters() -> String {
            let len = LEN.load(Ordering::SeqCst).min(LOG.len());
            LOG[..len]
                .iter()
                .map(|b| b.load(Ordering::SeqCst) as char)
                .collect()
        }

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

        // --- (e) and (f): a handler that removes itself ------------------

        static SELF_MODE: AtomicU32 = AtomicU32::new(0);
        static HANDLE_SA: AtomicUsize = AtomicUsize::new(0);
        static HANDLE_SB: AtomicUsize = AtomicUsize::new(0);
        static SELF_REMOVE: AtomicU32 = AtomicU32::new(u32::MAX);
        static SELF_REMOVE_AGAIN: AtomicU32 = AtomicU32::new(u32::MAX);

        /// The code of the record, or 0 for none.
        unsafe fn code(pointers: *mut ExceptionPointers) -> u32 {
            // SAFETY: the dispatcher's pointers are live for the call.
            unsafe { (*(*pointers).record).code }
        }

        unsafe extern "system" fn sa(pointers: *mut ExceptionPointers) -> i32 {
            // SAFETY: see `code`.
            match unsafe { code(pointers) } {
                PROBE_CODE => {
                    log(b'A');
                    if SELF_MODE.load(Ordering::SeqCst) == 0 {
                        // SAFETY: A's own handle, registered by `probe_self`.
                        let removed = unsafe {
                            RemoveVectoredExceptionHandler(
                                HANDLE_SA.load(Ordering::SeqCst) as *mut c_void
                            )
                        };
                        SELF_REMOVE.store(removed, Ordering::SeqCst);
                    }
                }
                super::NESTED_CODE => log(b'a'),
                _ => {}
            }
            CONTINUE_SEARCH
        }

        unsafe extern "system" fn sb(pointers: *mut ExceptionPointers) -> i32 {
            // SAFETY: see `code`.
            match unsafe { code(pointers) } {
                PROBE_CODE => {
                    log(b'B');
                    let mode = SELF_MODE.load(Ordering::SeqCst);
                    if mode >= 1 {
                        // SAFETY: B's own handle (twice in `double`), then a
                        // continuable raise that C continues.
                        unsafe {
                            SELF_REMOVE.store(
                                RemoveVectoredExceptionHandler(
                                    HANDLE_SB.load(Ordering::SeqCst) as *mut c_void
                                ),
                                Ordering::SeqCst,
                            );
                            if mode == 2 {
                                // The host may end the process in here or
                                // later (the walker's reference on a freed
                                // entry), so each step is printed as it
                                // happens.
                                println!(
                                    "O-V double stage=first remove={}",
                                    SELF_REMOVE.load(Ordering::SeqCst)
                                );
                                SELF_REMOVE_AGAIN.store(
                                    RemoveVectoredExceptionHandler(
                                        HANDLE_SB.load(Ordering::SeqCst) as *mut c_void,
                                    ),
                                    Ordering::SeqCst,
                                );
                                println!(
                                    "O-V double stage=second remove={}",
                                    SELF_REMOVE_AGAIN.load(Ordering::SeqCst)
                                );
                            }
                            RaiseException(super::NESTED_CODE, 0, 0, std::ptr::null());
                            if mode == 2 {
                                println!("O-V double stage=raised");
                            }
                        }
                    }
                }
                super::NESTED_CODE => {
                    log(b'b');
                    if SELF_MODE.load(Ordering::SeqCst) == 2 {
                        println!("O-V double stage=nested-b");
                    }
                }
                _ => {}
            }
            if SELF_MODE.load(Ordering::SeqCst) == 2 {
                println!("O-V double stage=b-returns log={}", letters());
            }
            CONTINUE_SEARCH
        }

        unsafe extern "system" fn sc(pointers: *mut ExceptionPointers) -> i32 {
            // SAFETY: see `code`.
            match unsafe { code(pointers) } {
                PROBE_CODE => {
                    log(b'C');
                    CONTINUE_SEARCH
                }
                super::NESTED_CODE => {
                    log(b'c');
                    CONTINUE_EXECUTION
                }
                _ => CONTINUE_SEARCH,
            }
        }

        unsafe extern "system" fn sf(pointers: *mut ExceptionPointers) -> i32 {
            // SAFETY: see `code`.
            match unsafe { code(pointers) } {
                PROBE_CODE => {
                    log(b'F');
                    CONTINUE_EXECUTION
                }
                super::NESTED_CODE => {
                    log(b'f');
                    CONTINUE_EXECUTION
                }
                _ => CONTINUE_SEARCH,
            }
        }

        /// (e) `mode = "self"`: A removes itself. (f) `mode = "nested"`: B
        /// removes itself and raises [`super::NESTED_CODE`] from inside its
        /// own call; lower-case letters are the nested dispatch, which C
        /// continues. Prints `O-V <mode> log=<letters> remove_self=<ret>`.
        pub fn probe_self(mode: &str) {
            LEN.store(0, Ordering::SeqCst);
            SELF_MODE.store(
                match mode {
                    "nested" => 1,
                    "double" => 2,
                    _ => 0,
                },
                Ordering::SeqCst,
            );
            // SAFETY: as in `probe`.
            unsafe {
                let previous = SetUnhandledExceptionFilter(Some(sf));
                let ha = AddVectoredExceptionHandler(0, sa);
                let hb = AddVectoredExceptionHandler(0, sb);
                let hc = AddVectoredExceptionHandler(0, sc);
                assert!(!ha.is_null() && !hb.is_null() && !hc.is_null());
                HANDLE_SA.store(ha as usize, Ordering::SeqCst);
                HANDLE_SB.store(hb as usize, Ordering::SeqCst);
                RaiseException(PROBE_CODE, 0, 0, std::ptr::null());
                for handle in [ha, hb, hc] {
                    RemoveVectoredExceptionHandler(handle);
                }
                SetUnhandledExceptionFilter(previous);
            }
            let len = LEN.load(Ordering::SeqCst).min(LOG.len());
            let letters: String = LOG[..len]
                .iter()
                .map(|b| b.load(Ordering::SeqCst) as char)
                .collect();
            println!(
                "O-V {mode} log={letters} remove_self={} remove_again={}",
                SELF_REMOVE.load(Ordering::SeqCst),
                SELF_REMOVE_AGAIN.load(Ordering::SeqCst)
            );
        }
    }

    /// The code of the exception (f) raises inside B's own call.
    pub const NESTED_CODE: u32 = 0xE0A1_B2C4;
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

/// (e), measured the same day (fix round 1): A removes **itself** and
/// continues the search — `ABCF`, the dispatch goes on to B.
const O_V_RECORDED_SELF: &str = "ABCF";

/// (f), measured the same day: B removes itself, then raises a second code
/// from inside its own call (lower case; C continues it) — `ABabcCF`. The
/// nested dispatch **still calls B**: a handler removed while it runs stays
/// in the list until its call returns (ntdll's per-entry reference count),
/// and only then is it unlinked, so the outer dispatch goes on to C.
const O_V_RECORDED_NESTED: &str = "ABabcCF";

#[test]
fn o_v_the_vectored_list_under_a_dispatch_is_the_hosts() {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        if probe::role().as_deref() == Some("o-v") {
            o_v::host::probe("tail", false);
            o_v::host::probe("head", true);
            o_v::host::probe_self("self");
            o_v::host::probe_self("nested");
            return;
        }
    }
    // C4: the emulator, on the same registrations.
    let tail = emulator::o_v_log(false);
    let head = emulator::o_v_log(true);
    let own = emulator::o_v_self_log("self");
    let nested = emulator::o_v_self_log("nested");
    assert_eq!(
        (tail.as_str(), head.as_str(), own.as_str(), nested.as_str()),
        (
            O_V_RECORDED_TAIL,
            O_V_RECORDED_HEAD,
            O_V_RECORDED_SELF,
            O_V_RECORDED_NESTED
        ),
        "the emulator's dispatch does not read the vectored list the way the host was measured to (D at the tail, D at the head, A removing itself, B removing itself and raising inside its own call)"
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
        let host: Vec<String> = ["tail", "head", "self", "nested"]
            .into_iter()
            .map(|mode| o_v::parse(&out, mode))
            .collect();
        eprintln!(
            "O-V: host tail={} head={} self={} nested={}; emulator tail={tail} head={head} self={own} nested={nested}",
            host[0], host[1], host[2], host[3]
        );
        assert_eq!(
            host,
            vec![tail, head, own, nested],
            "this host's dispatch (left) and the emulator's (right) call different handlers: D at the tail, D at the head, A removing itself, B removing itself and raising inside its own call"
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
        for mode in ["self", "nested"] {
            assert_eq!(
                probe::number(&out, &format!("O-V {mode}"), "remove_self"),
                1,
                "the host refused a handler's removal of itself inside its own call"
            );
        }
    }
}

/// O-V `double` (fix round 2, N1), measured 2026-09-24: B removes itself
/// **twice** inside its own call, then raises a second code. On the host:
/// - both `RemoveVectoredExceptionHandler` calls return 1;
/// - the nested dispatch calls A and C, not B, so the second removal
///   unlinked it at once. The log when B's call returns is `ABac`;
/// - when B's call returns, the process ends with
///   `STATUS_STACK_BUFFER_OVERRUN` (`0xC0000409`), a fail-fast. The walker
///   drops its reference on the entry the second removal already freed.
///
/// Stable over three runs. The emulator answers the same removals and
/// ends the run there, naming the status.
const O_V_RECORDED_DOUBLE: &str = "ABac";

/// `STATUS_STACK_BUFFER_OVERRUN`, the exit code of a fail-fast.
const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xC000_0409;

#[test]
fn o_v_a_handler_removed_twice_during_its_own_call_ends_the_process_as_on_the_host() {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        if probe::role().as_deref() == Some("o-v-double") {
            o_v::host::probe_self("double");
            return;
        }
    }
    let (log, ended) = emulator::o_v_self_run("double");
    assert_eq!(
        log, O_V_RECORDED_DOUBLE,
        "the emulator's nested dispatch after a double removal is not the host's"
    );
    let error = ended.expect_err("the run must end where the host's process ends");
    assert!(
        error.contains("removed twice during its own call") && error.contains("0xC0000409"),
        "the run ended, but not naming the host's fail-fast: {error}"
    );

    if host_leg_skips() {
        return;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let (out, code) = probe::run_to_its_end(
            "o_v_a_handler_removed_twice_during_its_own_call_ends_the_process_as_on_the_host",
            "o-v-double",
            std::time::Duration::from_secs(60),
        );
        eprintln!("O-V double: host exit {code:x?}; emulator log={log}, run ended: {error}");
        assert_eq!(
            code.map(|c| c as u32),
            Some(STATUS_STACK_BUFFER_OVERRUN),
            "the host's process no longer fail-fasts after a double removal:\n{out}"
        );
        assert_eq!(probe::number(&out, "O-V double stage=first", "remove"), 1);
        assert_eq!(probe::number(&out, "O-V double stage=second", "remove"), 1);
        assert!(
            !out.contains("stage=nested-b"),
            "the host's nested dispatch called B after its second removal:\n{out}"
        );
        assert_eq!(
            probe::field(&out, "O-V double stage=b-returns", "log"),
            log,
            "the host's log when B returned (left) is not the emulator's (right)"
        );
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

/// O-H: the host's handle table, filled in a child.
#[cfg(all(windows, target_arch = "x86_64"))]
mod o_h_host {
    use std::ffi::c_void;

    type Handle = *mut c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn GetProcessHandleCount(process: Handle, count: *mut u32) -> i32;
        fn CreateEventW(
            attributes: *const c_void,
            manual: i32,
            initial: i32,
            name: *const u16,
        ) -> Handle;
        fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> Handle;
        fn DuplicateHandle(
            source_process: Handle,
            source: Handle,
            target_process: Handle,
            target: *mut Handle,
            access: u32,
            inherit: i32,
            options: u32,
        ) -> i32;
        fn GetHandleInformation(handle: Handle, flags: *mut u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
        fn SetLastError(code: u32);
    }

    const SYNCHRONIZE: u32 = 0x0010_0000;
    const DUPLICATE_CLOSE_SOURCE: u32 = 1;
    const DUPLICATE_SAME_ACCESS: u32 = 2;
    /// Far past any limit the host was measured to have; a loop that
    /// reaches it says there was none.
    const CEILING: u64 = 0x0120_0000;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Fill the table with unnamed events, then ask what the full table
    /// answers; prints one `O-H` line.
    pub fn probe() {
        let name = wide(&format!("rdex-guest-limits-o-h-{}", std::process::id()));
        // SAFETY: host calls on this process's own handles; every pointer
        // is to a local that outlives the call.
        unsafe {
            let me = GetCurrentProcess();
            let mut before = 0u32;
            assert_ne!(GetProcessHandleCount(me, &mut before), 0);
            let named = CreateEventW(std::ptr::null(), 1, 0, name.as_ptr());
            assert!(!named.is_null(), "the named event");
            let mut successes: u64 = 1;
            let mut last: Handle = std::ptr::null_mut();
            let error = loop {
                SetLastError(0);
                let handle = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
                if handle.is_null() {
                    break GetLastError();
                }
                last = handle;
                successes += 1;
                if successes >= CEILING {
                    break 0;
                }
            };
            let mut full = 0u32;
            GetProcessHandleCount(me, &mut full);

            // What the full table answers to the other handle-creating calls.
            SetLastError(0);
            let opened = OpenEventW(SYNCHRONIZE, 0, name.as_ptr());
            let open_error = GetLastError();
            SetLastError(0);
            let mut duplicate: Handle = std::ptr::null_mut();
            let duplicated =
                DuplicateHandle(me, named, me, &mut duplicate, 0, 0, DUPLICATE_SAME_ACCESS);
            let duplicate_error = GetLastError();
            SetLastError(0);
            let unnamed_fail = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
            let unnamed_error = GetLastError();
            SetLastError(0);
            let named_fail = CreateEventW(std::ptr::null(), 1, 0, name.as_ptr());
            let named_error = GetLastError();

            // One close frees exactly one slot.
            let closed = CloseHandle(last);
            let refill = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
            SetLastError(0);
            let over = CreateEventW(std::ptr::null(), 0, 0, std::ptr::null());
            let over_error = GetLastError();

            // DUPLICATE_CLOSE_SOURCE on a full table: is the source closed
            // although the duplicate failed?
            SetLastError(0);
            let mut target: Handle = std::ptr::null_mut();
            let closing = DuplicateHandle(
                me,
                refill,
                me,
                &mut target,
                0,
                0,
                DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE,
            );
            let closing_error = GetLastError();
            let mut flags = 0u32;
            let source_alive = GetHandleInformation(refill, &mut flags);

            println!(
                "O-H before={before} successes={successes} error={error} full_count={full} open_null={} open_error={open_error} dup_ret={duplicated} dup_error={duplicate_error} dup_out_null={} create_null={} create_error={unnamed_error} named_null={} named_error={named_error} close={closed} refill_null={} over_null={} over_error={over_error} dupclose_ret={closing} dupclose_error={closing_error} dupclose_source_alive={source_alive} dupclose_same_value={}",
                u8::from(opened.is_null()),
                u8::from(duplicate.is_null()),
                u8::from(unnamed_fail.is_null()),
                u8::from(named_fail.is_null()),
                u8::from(refill.is_null()),
                u8::from(over.is_null()),
                u8::from(target == refill),
            );
        }
    }
}
/// The keys the emulator's O-H line must share with the host's: every
/// answer a guest sees, and not the counts, which differ by design (the
/// emulator's table starts empty and is held to a small limit here).
const O_H_SHARED_KEYS: &[&str] = &[
    "error",
    "open_null",
    "open_error",
    "dup_ret",
    "dup_error",
    "dup_out_null",
    "create_null",
    "create_error",
    "named_null",
    "named_error",
    "close",
    "refill_null",
    "over_null",
    "over_error",
    "dupclose_ret",
    "dupclose_error",
];

/// D1: the limit the emulator leg is held to. Small, so the shape is
/// reached in a few dozen calls; the default is checked at full size by
/// `the_default_table_holds_the_hosts_limit`.
const O_H_EMULATOR_LIMIT: usize = 24;

/// A field of an `O-H`/`O-E` line, as text.
fn field_of(line: &str, key: &str) -> String {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("no `{key}=` in {line}"))
        .to_string()
}

/// A field of an `O-H`/`O-E` line, as a number (decimal, or hex with `0x`).
fn number_of(line: &str, key: &str) -> u64 {
    let text = field_of(line, key);
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    }
    .unwrap_or_else(|e| panic!("`{key}={text}` is not a number: {e}"))
}

/// The line starting `tag` in a child's output.
#[cfg(all(windows, target_arch = "x86_64"))]
fn line_of(out: &str, tag: &str) -> String {
    out.lines()
        .find_map(|line| line.find(tag).map(|at| &line[at..]))
        .unwrap_or_else(|| panic!("the child printed no `{tag}` line:\n{out}"))
        .to_string()
}

/// O-H and D1: the emulator's full table answers what the host's does, call
/// for call; the host's own table holds `PROCESS_HANDLE_TABLE_ENTRIES`
/// live handles, counting the ones open before the probe.
#[test]
fn o_h_the_handle_table_limit_is_the_hosts() {
    use rdex::winapi::object::ERROR_NO_SYSTEM_RESOURCES;
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        if probe::role().as_deref() == Some("o-h") {
            o_h_host::probe();
            return;
        }
    }
    let emulated = emulator::o_h_line(O_H_EMULATOR_LIMIT);
    eprintln!("emulator: {emulated}");
    assert_eq!(number_of(&emulated, "before"), 0);
    assert_eq!(
        number_of(&emulated, "successes"),
        O_H_EMULATOR_LIMIT as u64,
        "the emulator's table did not fill at its limit"
    );
    assert_eq!(
        number_of(&emulated, "full_count"),
        O_H_EMULATOR_LIMIT as u64
    );
    assert_eq!(
        number_of(&emulated, "error"),
        u64::from(ERROR_NO_SYSTEM_RESOURCES)
    );
    // The declared divergence: the host hands the closed source's value to
    // the duplicate; this table never reuses a value, so the source reads
    // closed and the duplicate is a new, live value.
    assert_eq!(
        number_of(&emulated, "dupclose_source_alive"),
        0,
        "DuplicateHandle(DUPLICATE_CLOSE_SOURCE) left its source open: {emulated}"
    );
    assert_eq!(
        number_of(&emulated, "dupclose_same_value"),
        0,
        "the duplicate reused the closed source's value, which this table never does: {emulated}"
    );
    assert_eq!(
        number_of(&emulated, "dupclose_target_live"),
        1,
        "DuplicateHandle(DUPLICATE_CLOSE_SOURCE) on a full table made no live duplicate, where the host's succeeds by closing the source first: {emulated}"
    );

    if host_leg_skips() {
        return;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        use rdex::winapi::object::PROCESS_HANDLE_TABLE_ENTRIES;
        let out = probe::run(
            "o_h_the_handle_table_limit_is_the_hosts",
            "o-h",
            std::time::Duration::from_secs(300),
        );
        let line = line_of(&out, "O-H ");
        eprintln!("host: {line}");
        let before = number_of(&line, "before");
        let successes = number_of(&line, "successes");
        assert_eq!(
            before + successes,
            PROCESS_HANDLE_TABLE_ENTRIES as u64,
            "this host's table held {before} + {successes} handles at the limit, not PROCESS_HANDLE_TABLE_ENTRIES"
        );
        assert_eq!(
            number_of(&line, "full_count"),
            PROCESS_HANDLE_TABLE_ENTRIES as u64,
            "GetProcessHandleCount at the full table"
        );
        for key in O_H_SHARED_KEYS {
            assert_eq!(
                field_of(&emulated, key),
                field_of(&line, key),
                "`{key}`: the emulator's full table answers differently from this host's\n  emulator: {emulated}\n  host: {line}"
            );
        }
        assert_eq!(
            number_of(&line, "dupclose_same_value"),
            1,
            "the host no longer hands the closed source's value to the duplicate; the divergence this table declares may be gone"
        );
    }
}

/// D1 and D3: the default table is the host's, at full size — exactly
/// `PROCESS_HANDLE_TABLE_ENTRIES` unnamed events, then `TableFull`; one
/// close, one more, full again — and its bytes per live handle at that size.
#[test]
fn the_default_table_holds_the_hosts_limit() {
    use rdex::winapi::object::{CreateOutcome, HandleTable, PROCESS_HANDLE_TABLE_ENTRIES};
    // About 600 MB for about a second: never while the O-H child holds its
    // 16.7 million kernel objects.
    let _heavy = one_heavy_thing_at_a_time();
    let before = counting::live();
    let mut table = HandleTable::new();
    let mut last = 0;
    let mut created = 0usize;
    loop {
        match table.create_event(false, false, None) {
            CreateOutcome::Created(handle) => {
                last = handle;
                created += 1;
                assert!(created <= PROCESS_HANDLE_TABLE_ENTRIES, "no limit");
            }
            CreateOutcome::TableFull => break,
            other => panic!("{other:?} before the table was full"),
        }
    }
    let per = (counting::live() - before) as f64 / created as f64;
    eprintln!(
        "D3: {per:.1} host bytes per live handle at the full default table ({created} unnamed events)"
    );
    assert_eq!(created, PROCESS_HANDLE_TABLE_ENTRIES);
    assert!(
        per <= D3_CEILING,
        "{per:.1} host bytes per live handle at the full table, above the {D3_CEILING} the slab decision was made against"
    );
    table.close(last);
    assert!(matches!(
        table.create_event(false, false, None),
        CreateOutcome::Created(_)
    ));
    assert_eq!(
        table.create_event(false, false, None),
        CreateOutcome::TableFull
    );
}

// ===========================================================================
// O-E: the ETW registration pool (H2-D)
// ===========================================================================

/// O-E: the host's ETW registrations, in children.
#[cfg(all(windows, target_arch = "x86_64"))]
mod o_e_host {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn EventRegister(
            provider: *const Guid,
            callback: *const c_void,
            context: *const c_void,
            handle: *mut u64,
        ) -> u32;
        fn EventUnregister(handle: u64) -> u32;
        fn EnumerateTraceGuidsEx(
            class: u32,
            input: *const c_void,
            input_size: u32,
            output: *mut c_void,
            output_size: u32,
            returned: *mut u32,
        ) -> u32;
    }

    const TRACE_GUID_QUERY_LIST: u32 = 0;
    const TRACE_GUID_QUERY_INFO: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    /// One `EnumerateTraceGuidsEx` query into a buffer grown until it fits;
    /// `None` when the host refuses it otherwise.
    fn query(class: u32, input: Option<&Guid>) -> Option<Vec<u8>> {
        let mut buffer = vec![0u8; 4096];
        loop {
            let mut returned = 0u32;
            let (input_at, input_size) = match input {
                Some(guid) => ((guid as *const Guid).cast::<c_void>(), 16),
                None => (std::ptr::null(), 0),
            };
            // SAFETY: the buffer is live and its length is what is passed.
            let status = unsafe {
                EnumerateTraceGuidsEx(
                    class,
                    input_at,
                    input_size,
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                    &mut returned,
                )
            };
            match status {
                0 => {
                    buffer.truncate(returned as usize);
                    return Some(buffer);
                }
                ERROR_INSUFFICIENT_BUFFER => {
                    buffer = vec![0u8; (returned as usize).max(buffer.len() * 2)];
                }
                _ => return None,
            }
        }
    }

    /// How many ETW provider registrations this process holds, counted by
    /// the host: every registered provider GUID on the machine
    /// (`TraceGuidQueryList`), and for each its instances
    /// (`TraceGuidQueryInfo`, one `TRACE_PROVIDER_INSTANCE_INFO` per
    /// registration) whose `Pid` is this process.
    fn registrations_of_this_process() -> u64 {
        let me = std::process::id();
        let list = query(TRACE_GUID_QUERY_LIST, None).expect("the provider list");
        let mut count = 0u64;
        for raw in list.as_chunks::<16>().0 {
            let guid = Guid {
                data1: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
                data2: u16::from_le_bytes(raw[4..6].try_into().unwrap()),
                data3: u16::from_le_bytes(raw[6..8].try_into().unwrap()),
                data4: raw[8..16].try_into().unwrap(),
            };
            let Some(info) = query(TRACE_GUID_QUERY_INFO, Some(&guid)) else {
                continue;
            };
            let instances = u32::from_le_bytes(info[0..4].try_into().unwrap());
            let mut at = 8usize;
            for _ in 0..instances {
                let next = u32::from_le_bytes(info[at..at + 4].try_into().unwrap()) as usize;
                let pid = u32::from_le_bytes(info[at + 8..at + 12].try_into().unwrap());
                if pid == me {
                    count += 1;
                }
                if next == 0 {
                    break;
                }
                at += next;
            }
        }
        count
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> u32;
        fn SetLastError(code: u32);
    }

    /// Far past the limit measured outside (2,026); a loop that reaches it
    /// says there was none.
    const CEILING: u64 = 100_000;
    /// What the out-parameter holds before a call, so a failure that writes
    /// it is seen.
    const SENTINEL: u64 = 0x5EE1_5EE1_5EE1_5EE1;

    fn guid(n: u32) -> Guid {
        Guid {
            data1: 0x6d6f_c0de ^ n,
            data2: 0x4832,
            data3: 0x0cd2,
            data4: [0x9a, 0x51, 0x07, 0xe3, 0x11, 0x2b, 0x44, (n & 0xff) as u8],
        }
    }

    struct Filled {
        successes: u64,
        status: u32,
        last_error: u32,
        out: u64,
        handles: Vec<u64>,
    }

    /// Register until one fails; `next` gives each call's GUID.
    fn fill(mut next: impl FnMut(u64) -> Guid) -> Filled {
        let mut handles = Vec::new();
        loop {
            let provider = next(handles.len() as u64);
            let mut out = SENTINEL;
            // SAFETY: a local GUID and out-parameter that outlive the call.
            let status = unsafe {
                SetLastError(0);
                EventRegister(&provider, std::ptr::null(), std::ptr::null(), &mut out)
            };
            if status != 0 {
                // SAFETY: a host call with no arguments.
                let last_error = unsafe { GetLastError() };
                return Filled {
                    successes: handles.len() as u64,
                    status,
                    last_error,
                    out,
                    handles,
                };
            }
            handles.push(out);
            if handles.len() as u64 >= CEILING {
                return Filled {
                    successes: handles.len() as u64,
                    status: 0,
                    last_error: 0,
                    out,
                    handles,
                };
            }
        }
    }

    /// One leg, printing `O-E <leg> ...`. `pre` registrations of one GUID
    /// are made first; then `next` fills.
    pub fn probe(leg: &str) {
        let mut pre = Vec::new();
        if leg == "c" {
            for _ in 0..100 {
                let mut out = 0u64;
                // SAFETY: as in `fill`.
                let status = unsafe {
                    EventRegister(&guid(7), std::ptr::null(), std::ptr::null(), &mut out)
                };
                assert_eq!(status, 0);
                pre.push(out);
            }
        }
        let held_before = registrations_of_this_process();
        let filled = match leg {
            "a" | "c" => fill(|_| guid(1)),
            "b" => fill(|n| guid(1000 + n as u32)),
            other => panic!("no leg {other}"),
        };
        let held_full = registrations_of_this_process();
        // Unregister one, then register again: does one free slot come back?
        let freed = filled.handles.last().copied().unwrap_or(0);
        // SAFETY: a handle this process registered.
        let unregistered = unsafe { EventUnregister(freed) };
        let mut again = SENTINEL;
        // SAFETY: as in `fill`.
        let again_status =
            unsafe { EventRegister(&guid(1), std::ptr::null(), std::ptr::null(), &mut again) };
        let mut over = SENTINEL;
        // SAFETY: as in `fill`.
        let over_status =
            unsafe { EventRegister(&guid(2), std::ptr::null(), std::ptr::null(), &mut over) };
        println!(
            "O-E {leg} held_before={held_before} held_full={held_full} pre={} successes={} status={} last_error={} out_after_failure={:#x} out_untouched={} unregister={unregistered} again_status={again_status} over_status={over_status} over_out_untouched={}",
            pre.len(),
            filled.successes,
            filled.status,
            filled.last_error,
            filled.out,
            u8::from(filled.out == SENTINEL),
            u8::from(over == SENTINEL),
        );
    }
}

/// O-E and D2: the emulator's pool answers what the host's does, leg for
/// leg; the host's limit is per process and is
/// `ETW_REGISTRATIONS_PER_PROCESS` registrations as it counts them.
#[test]
fn o_e_the_etw_registration_limit_is_the_hosts() {
    use rdex::winapi::etw::{
        ERROR_OUTOFMEMORY, ETW_REGISTRATIONS_HELD_AT_START, ETW_REGISTRATIONS_PER_PROCESS,
    };
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        if let Some(role) = probe::role()
            && let Some(leg) = role.strip_prefix("o-e-")
        {
            o_e_host::probe(leg);
            return;
        }
    }
    for (leg, pre) in [("a", 0), ("b", 0), ("c", 100)] {
        let line = emulator::o_e_line(leg, ETW_REGISTRATIONS_HELD_AT_START);
        eprintln!("emulator: {line}");
        assert_eq!(
            number_of(&line, "held_before"),
            (ETW_REGISTRATIONS_HELD_AT_START + pre) as u64
        );
        assert_eq!(
            number_of(&line, "held_full"),
            ETW_REGISTRATIONS_PER_PROCESS as u64
        );
        assert_eq!(number_of(&line, "status"), u64::from(ERROR_OUTOFMEMORY));
        assert_eq!(number_of(&line, "last_error"), u64::from(ERROR_OUTOFMEMORY));
        assert_eq!(number_of(&line, "out_after_failure"), 0);
    }

    if host_leg_skips() {
        return;
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        for (leg, pre) in [("a", 0u64), ("b", 0), ("c", 100)] {
            let out = probe::run(
                "o_e_the_etw_registration_limit_is_the_hosts",
                &format!("o-e-{leg}"),
                std::time::Duration::from_secs(120),
            );
            let line = line_of(&out, "O-E ");
            eprintln!("host: {line}");
            // The shape, with the emulator started from the host child's own
            // start-up count, so a host whose DLLs register a different
            // number is still compared.
            let host_start = number_of(&line, "held_before") - pre;
            let emulated = &emulator::o_e_line(leg, host_start as usize);
            eprintln!("emulator at the host's start count: {emulated}");
            assert_eq!(
                number_of(&line, "held_full"),
                ETW_REGISTRATIONS_PER_PROCESS as u64,
                "leg {leg}: this host's process held a different count when EventRegister failed"
            );
            for key in [
                "held_before",
                "held_full",
                "pre",
                "successes",
                "status",
                "last_error",
                "out_after_failure",
                "out_untouched",
                "unregister",
                "again_status",
                "over_status",
                "over_out_untouched",
            ] {
                assert_eq!(
                    field_of(emulated, key),
                    field_of(&line, key),
                    "leg {leg}, `{key}`: the emulator's pool answers differently from this host's, both starting from the host child's own count\n  emulator: {emulated}\n  host: {line}"
                );
            }
            // Apart from the shape: the constant every guest starts from is
            // this count. Only a host change can move it.
            assert_eq!(
                host_start, ETW_REGISTRATIONS_HELD_AT_START as u64,
                "leg {leg}: this binary's fresh process held {host_start} ETW registrations at start, not ETW_REGISTRATIONS_HELD_AT_START; re-record ETW_REGISTRATIONS_HELD_AT_START (it is this test binary's start-up count on this Windows build). This is not an emulator defect: the shape above matched at the host's own count"
            );
        }
    }
}

// ===========================================================================
// D3: host bytes per live handle (H2-D)
// ===========================================================================

/// Counts the bytes this **thread** holds, so a measurement is not moved by
/// the tests running beside it.
mod counting {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    pub struct Counting;

    thread_local! {
        static LIVE: Cell<isize> = const { Cell::new(0) };
    }

    fn add(delta: isize) {
        let _ = LIVE.try_with(|live| live.set(live.get() + delta));
    }

    /// Bytes allocated and not freed by this thread so far.
    pub fn live() -> isize {
        LIVE.with(Cell::get)
    }

    // SAFETY: every call is forwarded to `System` unchanged; the counter
    // only observes the sizes, in a const-initialised thread local that
    // allocates nothing itself.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: forwarded as received.
            let p = unsafe { System.alloc(layout) };
            if !p.is_null() {
                add(layout.size() as isize);
            }
            p
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: forwarded as received.
            let p = unsafe { System.alloc_zeroed(layout) };
            if !p.is_null() {
                add(layout.size() as isize);
            }
            p
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: forwarded as received.
            unsafe { System.dealloc(ptr, layout) };
            add(-(layout.size() as isize));
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: forwarded as received.
            let p = unsafe { System.realloc(ptr, layout, new_size) };
            if !p.is_null() {
                add(new_size as isize - layout.size() as isize);
            }
            p
        }
    }
}

#[global_allocator]
static ALLOCATOR: counting::Counting = counting::Counting;

/// D3: the most host bytes one live handle may cost — the design's
/// threshold (task-h2-design.md §4). The two trees of the first version
/// measured 148.6; the live map plus object slab measure 53.2 at a million
/// and 51.7 at the full table.
const D3_CEILING: f64 = 64.0;

/// Hold the lock the host children take, so an in-process test of the same
/// size class never runs while one of them does. (No children run on a host
/// that is not Windows on x86-64, so there is nothing to wait for there.)
fn one_heavy_thing_at_a_time() -> Option<std::sync::MutexGuard<'static, ()>> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        Some(
            probe::ONE_CHILD_AT_A_TIME
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        None
    }
}

/// I1 (fix round 1 of H2-D): a create/close loop holds the table's host
/// memory flat. With nothing live, a million cycles must leave the table
/// holding what it held after the first: the numbering never reuses a
/// value, and a closed handle must cost nothing. The slab this replaced grew
/// by 4 bytes a cycle (4 MB here, 4 GiB at the numbering's end).
#[test]
fn a_create_close_loop_holds_the_tables_host_memory_flat() {
    use rdex::winapi::object::{CreateOutcome, HandleTable};
    const CYCLES: usize = 1_000_000;
    let mut table = HandleTable::new();
    let cycle = |table: &mut HandleTable| {
        let CreateOutcome::Created(handle) = table.create_event(false, false, None) else {
            panic!("an empty table has room");
        };
        table.close(handle);
    };
    cycle(&mut table);
    let after_one = counting::live();
    for _ in 1..CYCLES {
        cycle(&mut table);
    }
    let grown = counting::live() - after_one;
    eprintln!("I1: {CYCLES} create/close cycles grew the table by {grown} host bytes");
    assert_eq!(table.live_handles(), 0);
    assert!(
        grown <= 1024,
        "{CYCLES} create/close cycles with nothing live grew the table by {grown} host bytes: a closed handle still costs memory"
    );
}

/// D3: what one live handle costs the host, for a million unnamed events,
/// counted by this thread's allocator.
#[test]
fn d3_bytes_per_live_handle() {
    use rdex::winapi::object::{CreateOutcome, HandleTable};
    let n = 1_000_000;
    let before = counting::live();
    let mut table = HandleTable::new();
    for _ in 0..n {
        assert!(matches!(
            table.create_event(false, false, None),
            CreateOutcome::Created(_)
        ));
    }
    let per = (counting::live() - before) as f64 / n as f64;
    eprintln!("D3: {per:.1} host bytes per live handle, {n} unnamed events");
    assert!(
        per <= D3_CEILING,
        "{per:.1} host bytes per live handle, above {D3_CEILING}"
    );
}

// ===========================================================================
// O-C: the commit limit (H2-B adds this section)
// ===========================================================================
