//! The host lock's holder and everything it starts die together (task
//! GATELOCK, fix round 1, I3).
//!
//! # Why
//!
//! The host lock is an OS file lock, released when its holder dies. That is
//! the right half: a crash leaves no stale lock. The wrong half is that a
//! holder killed by its own pid alone — the way this project's rules stop a
//! process, `taskkill /PID <pid>` without `/T` — used to leave its `cargo
//! test` and the test binaries running, unlocked, so the next waiting gate
//! took the lock and ran its tests beside them: the overlap the lock exists
//! to prevent.
//!
//! # How
//!
//! The process that takes the lock puts **itself** in a job object with
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before it starts the locked work, and
//! keeps the job's one handle open for the rest of its life. Every process
//! it starts afterwards is born in the job (job membership is inherited), so
//! there is no window between a child's start and its assignment for a
//! grandchild to escape through. When the holder dies, however it dies, the
//! kernel closes the handle, and closing the last handle of a kill-on-close
//! job terminates every process still in it.
//!
//! The holder's own job, not one per child: assigning a child after it has
//! started races its first children (the race `rdex/tests/child_run`
//! closes with `CREATE_SUSPENDED`, which std's `Command` cannot express),
//! while a process that joins a job before it spawns has nothing to race.
//! Nested jobs (Windows 8 and later) let the holder's job sit inside cargo's
//! own job and let a test binary (`child_run`) make jobs inside it; no test
//! in the workspace breaks away from a job (`CREATE_BREAKAWAY_FROM_JOB`
//! appears nowhere), so none is broken by it.
//!
//! # The trade-off: it also kills on a clean exit (fix round 2, m1)
//!
//! Cargo's own job disarms `KILL_ON_JOB_CLOSE` on a normal exit so that
//! children it leaves running survive. This one does not, on purpose:
//! leftovers of a locked run must not outlive their holder, green or red,
//! or they run beside the next holder's tests. The cost, stated: a
//! long-lived per-user server that something inside the gate starts on
//! demand dies when the gate exits — an `sccache` server under
//! `RUSTC_WRAPPER=sccache`, a `git fsmonitor--daemon` under
//! `core.fsmonitor=true` — and another session using it at that moment
//! fails. Neither is configured on this host (the fix-round-1 review
//! checked; rustc's MSVC link leaves no `mspdbsrv`). Start such a server
//! outside the gate if one is wanted. A smaller case: the gate is in the job
//! during the facts marker's `git update-ref`, so a pid-kill in that instant
//! can leave a `.lock` under `refs/` that a later advance names and a human
//! removes.
//!
//! # The pre-flight
//!
//! `cargo xtask gate` asks at `[1/N]` whether this host can contain a
//! process at all, through a child `xtask __job-probe` ([`probe_in_child`]),
//! so a host whose job hierarchy forbids nesting is refused by name before
//! any step, and the gate itself joins no job until it takes the lock.
//!
//! # `unsafe`
//!
//! Required FFI (the 2026-09-23 rule): std has no job objects. One
//! declaration and three calls, each with its own `#[expect]` and `SAFETY`
//! argument, behind the one safe function [`contain_this_process`].

use std::path::Path;
use std::process::{Command, ExitCode};
use std::sync::OnceLock;

/// Puts this process in a kill-on-close job, once; later calls return the
/// first call's result. `Err` names the call the host refused.
pub(crate) fn contain_this_process() -> Result<(), String> {
    static CONTAINED: OnceLock<Result<(), String>> = OnceLock::new();
    CONTAINED.get_or_init(imp::contain).clone()
}

/// The hidden argument that makes xtask a job probe ([`run_probe`]).
pub(crate) const PROBE_ARG: &str = "__job-probe";
/// What a probe that got its job prints, on stdout.
pub(crate) const PROBE_MARKER: &str = "job-probe: this process is in a kill-on-close job";

/// `xtask __job-probe`: contains itself and says whether it could. Run by
/// the gate's pre-flight as a *child*, so the gate itself does not join a
/// job before it takes the lock (fix round 2, m2).
pub(crate) fn run_probe() -> ExitCode {
    match contain_this_process() {
        Ok(()) => {
            println!("{PROBE_MARKER}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("job-probe: {why}");
            ExitCode::from(1)
        }
    }
}

/// Whether `exe __job-probe` could put itself in a kill-on-close job: the
/// pre-flight's answer to "can a holder on this host take its work with
/// it". `Ok` only when the child printed [`PROBE_MARKER`] and exited 0, so
/// a binary that is not xtask (a test harness taking the argument as a
/// filter) does not answer yes.
pub(crate) fn probe_in_child(exe: &Path) -> Result<(), String> {
    let output = Command::new(exe)
        .arg(PROBE_ARG)
        .output()
        .map_err(|e| format!("could not start the job probe {}: {e}", exe.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if output.status.success() && stdout.lines().any(|l| l == PROBE_MARKER) {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(format!(
        "`{} {PROBE_ARG}` could not put itself in a kill-on-close job (exit {:?}): {}",
        exe.display(),
        output.status.code(),
        stderr.trim()
    ))
}

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;

    /// `JOBOBJECT_BASIC_LIMIT_INFORMATION`, field for field.
    #[repr(C)]
    #[derive(Default)]
    pub(super) struct BasicLimits {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        pub(super) limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    /// `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`, field for field (the
    /// `IO_COUNTERS` member as its six `ULONGLONG`s).
    #[repr(C)]
    #[derive(Default)]
    pub(super) struct ExtendedLimits {
        pub(super) basic: BasicLimits,
        io_counters: [u64; 6],
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    pub(super) const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    /// `GetCurrentProcess()`'s documented constant pseudo-handle, so no call
    /// is needed to name this process.
    const CURRENT_PROCESS: *mut c_void = -1isize as *mut c_void;

    // The declarations are `unsafe` to write because nothing checks them
    // against the exports: they are the documented signatures, used only
    // below.
    #[expect(
        unsafe_code,
        reason = "required FFI: the declarations of kernel32's job-object calls, used only by `contain` below (task GATELOCK fix round 1, I3)"
    )]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        // HANDLE CreateJobObjectW(LPSECURITY_ATTRIBUTES, LPCWSTR);
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> *mut c_void;
        // BOOL SetInformationJobObject(HANDLE, JOBOBJECTINFOCLASS, LPVOID, DWORD);
        fn SetInformationJobObject(
            job: *mut c_void,
            class: i32,
            information: *const c_void,
            length: u32,
        ) -> i32;
        // BOOL AssignProcessToJobObject(HANDLE hJob, HANDLE hProcess);
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    }

    pub(super) fn contain() -> Result<(), String> {
        // SAFETY: both arguments may be null (default security, no name),
        // as documented; the call retains neither. The handle it returns is
        // owned by this function and, on success, by this process for the
        // rest of its life: it is never closed, on purpose (closing it is
        // what kills the job). The declaration above is the documented
        // `system` signature of kernel32's export.
        #[expect(
            unsafe_code,
            reason = "required FFI: std has no job objects (task GATELOCK fix round 1, I3)"
        )]
        let job = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
        if job.is_null() {
            return Err(format!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut limits = ExtendedLimits::default();
        limits.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `job` is the live handle created above; `limits` is a
        // `repr(C)` value laid out as JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        // alive across the call, and its exact size is passed; the call reads
        // it and keeps no pointer. The size test pins the size and the flags'
        // offset, and that suffices: every other field is zero (no other
        // limit), and for this class the kernel rejects a length that does
        // not match its own structure (ERROR_BAD_LENGTH), so a wrong layout
        // fails the call rather than being read out of bounds. The
        // declaration above is the documented `system` signature.
        #[expect(
            unsafe_code,
            reason = "required FFI: std has no job objects (task GATELOCK fix round 1, I3)"
        )]
        let set = unsafe {
            SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&limits as *const ExtendedLimits).cast(),
                std::mem::size_of::<ExtendedLimits>() as u32,
            )
        };
        if set == 0 {
            return Err(format!(
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `job` is the live handle above; `CURRENT_PROCESS` is the
        // documented pseudo-handle of the calling process, valid for its
        // life. Neither is retained by the call. The declaration above is
        // the documented `system` signature.
        #[expect(
            unsafe_code,
            reason = "required FFI: std has no job objects (task GATELOCK fix round 1, I3)"
        )]
        let assigned = unsafe { AssignProcessToJobObject(job, CURRENT_PROCESS) };
        if assigned == 0 {
            return Err(format!(
                "AssignProcessToJobObject(this process) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    /// Off Windows there are no job objects; the gate refuses such a host
    /// at its pre-flight, and `host-lock` there keeps the old behaviour.
    pub(super) fn contain() -> Result<(), String> {
        Ok(())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::imp::*;

    /// The structure handed to `SetInformationJobObject` is the documented
    /// size: 144 bytes on 64-bit Windows, 112 on 32-bit, with the flags at
    /// byte 16 — the layout `rdex/tests/child_run` writes by offset.
    #[test]
    fn the_limit_structure_has_the_documented_layout() {
        let expected = if cfg!(target_pointer_width = "64") {
            144
        } else {
            112
        };
        assert_eq!(std::mem::size_of::<ExtendedLimits>(), expected);
        let limits = ExtendedLimits::default();
        let base = &limits as *const ExtendedLimits as usize;
        let flags = &limits.basic.limit_flags as *const u32 as usize;
        assert_eq!(flags - base, 16);
        assert_eq!(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0x2000);
    }

    /// The call succeeds on this host, twice (the second returns the first's
    /// result). The gate's pre-flight asks the same question of a child
    /// (`probe_in_child`, fix round 2, m2), so a refusing host is named at
    /// `[1/N]`. Note: this puts the test binary in a kill-on-close job of
    /// its own, which only makes its children die with it.
    #[test]
    fn this_host_contains_a_process() {
        assert_eq!(super::contain_this_process(), Ok(()));
        assert_eq!(super::contain_this_process(), Ok(()));
    }
}
