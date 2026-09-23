//! The machine-wide dump-writer mutex: one `MiniDumpWriteDump` at a time on
//! this machine, across every process, worktree and lane, with a wait that
//! is bounded and fails by name.
//!
//! # Why a named mutex, and why `Global\`
//!
//! `dump_fixture`'s in-process lock serialises the writers of *one* test
//! binary. `api_census` re-runs the dump oracles as separate processes, and
//! other worktrees run theirs at the same time, so nothing serialised them
//! against each other; a merge gate sat for an hour behind a dump oracle that
//! never returned (wave 6 stop point, 2026-09-23). This is the cross-process
//! half: a Win32 named mutex, taken around every write.
//!
//! **`Global\`, not `Local\`.** `Local\` is the logon session's namespace,
//! and a lane is not guaranteed to share one with another: a gate started
//! over SSH or by a service-hosted runner is in session 0 while the desktop's
//! worktrees are in session 1 or later, and both write to the same disks. The
//! requirement is *every writer on the machine*, and `Global\` is the only
//! namespace that is the machine. A mutex needs no privilege there (only file
//! mappings and symbolic links need `SeCreateGlobalPrivilege`). The cost is
//! the one `Global\` always has: a process under another account, or an
//! elevated one, may create it with a DACL this process cannot open. So
//! whoever creates it creates it with an explicit security descriptor
//! ([`MUTEX_SDDL`]): `SYNCHRONIZE | MUTEX_MODIFY_STATE` for Everyone, and a
//! *medium* mandatory label, so an elevated creator does not lock out the
//! non-elevated writers that come after it (fix round 1, M7). A refusal that
//! still happens — a mutex some other program created under this name — is
//! reported by name ([`take`] returns the `CreateMutexExW` error), never
//! waited on or skipped.
//!
//! # Who holds it
//!
//! A named mutex does not say who owns it, and "held by another process" is
//! only half an answer. So the holder writes a one-line record — pid,
//! executable, when — to [`holder_record_path`] once it has the mutex (to a
//! temporary file first, then renamed over the record, so a reader never sees
//! half a line), and removes it before releasing. A waiter that times out
//! quotes the record and says whether the pid in it is still running — a
//! record whose process is gone is a stale one, and a missing record may be
//! one the holder could not write, which is said too. An abandoned mutex (the
//! holder died holding it) is recognised by `WAIT_ABANDONED` and the stale
//! record names the process that died. The
//! record lives under `%ProgramData%`, because `%TEMP%` is per lane here (each
//! worktree sets its own) and the record must be readable by every lane.
//!
//! # Where this file is compiled
//!
//! Into every test binary that says `mod dump_fixture;`, and by `#[path]`
//! into the two i686 child programs (`win32_fixture/join32.rs`,
//! `wow64_probe/probe32.rs`), which `rustc` builds alone at test time — so it
//! uses `std` and its own `kernel32` declarations and nothing else, and it
//! compiles at both pointer widths.

#![allow(dead_code)]

use std::ffi::c_void;
use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

type Handle = *mut c_void;

#[allow(non_snake_case)]
mod ffi {
    use super::Handle;
    use std::ffi::c_void;

    unsafe extern "system" {
        /// `CreateMutexExW` rather than `CreateMutexW`: it opens an existing
        /// mutex with only the access asked for, which is what lets a
        /// process open one another account created, and it does not clash
        /// with the `CreateMutexW` `minidump_streams_host_oracle.rs`
        /// declares with its own attribute type.
        pub fn CreateMutexExW(
            security: *mut c_void,
            name: *const u16,
            flags: u32,
            access: u32,
        ) -> Handle;
        pub fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        pub fn ReleaseMutex(handle: Handle) -> i32;
        pub fn CloseHandle(handle: Handle) -> i32;
        pub fn GetLastError() -> u32;
        pub fn LocalFree(memory: *mut c_void) -> *mut c_void;
        pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        pub fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        pub fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
    }

    /// `SECURITY_ATTRIBUTES`; the same layout at both pointer widths.
    #[repr(C)]
    pub struct SecurityAttributes {
        pub length: u32,
        pub descriptor: *mut c_void,
        pub inherit: i32,
    }
}

/// The security descriptor the mutex is created with (fix round 1, M7):
/// `SYNCHRONIZE | MUTEX_MODIFY_STATE` (`0x00100001`, all a writer asks for)
/// allowed to Everyone (`WD`), and a medium mandatory label (`ME`) with
/// no-write-up. Without it, an elevated process that happened to create the
/// mutex first gave it a DACL for Administrators and a high label, and every
/// non-elevated writer on the machine was refused until the last handle
/// closed.
pub const MUTEX_SDDL: &str = "D:(A;;0x00100001;;;WD)S:(ML;;NW;;;ME)";

const WAIT_OBJECT_0: u32 = 0;
const WAIT_ABANDONED: u32 = 0x80;
const WAIT_TIMEOUT: u32 = 0x102;

/// The mutex every dump writer on the machine takes.
pub const NAME: &str = r"Global\remu64-dump-writer";

/// How long a writer waits for it before failing by name.
///
/// One hold is one dump: a helper process started, one `MiniDumpWriteDump`,
/// the file closed. The longest measured on this host is a few seconds (a
/// full-memory dump of a test process), so 300 s is a queue of dozens of
/// writers from other lanes — contention the gate can survive — and anything
/// longer is a holder that is not coming back, which is what this has to
/// name rather than wait out.
pub const TIMEOUT: Duration = Duration::from_secs(300);

/// How long a self-dump's helper process may take, from its start to its
/// exit, before the process that asked for the dump kills it and fails by
/// name. One dump, full memory at most, of a test process: seconds.
///
/// It sits here, beside [`TIMEOUT`], because the two add up to one writer's
/// worst case and `api_census.rs` asserts at compile time that its per-child
/// deadline is above that sum (fix round 1, #3).
pub const HELPER_TIMEOUT: Duration = Duration::from_secs(300);

/// The helper's own watchdog fires this long before [`HELPER_TIMEOUT`].
///
/// **Why the helper needs its own** (fix round 1, #1): while
/// `MiniDumpWriteDump` runs, every thread of the process being dumped is
/// suspended — including the thread that is waiting for the helper with
/// [`HELPER_TIMEOUT`]. So the parent's deadline cannot fire during the write,
/// which is exactly the window a stalled writer is stuck in. The helper is
/// not suspended; its watchdog thread can, and killing the helper ends the
/// suspension (the thread-state-change objects die with it), after which
/// the parent sees a non-zero exit and quotes the helper's log.
pub const HELPER_WATCHDOG_MARGIN: Duration = Duration::from_secs(30);

/// The helper's watchdog: [`HELPER_TIMEOUT`] less [`HELPER_WATCHDOG_MARGIN`].
pub const HELPER_WATCHDOG: Duration =
    Duration::from_secs(HELPER_TIMEOUT.as_secs() - HELPER_WATCHDOG_MARGIN.as_secs());

/// One writer's worst case from the moment it asks: every lock within
/// [`TIMEOUT`] of that moment, then the helper within [`HELPER_TIMEOUT`].
pub const WRITER_WORST_CASE: Duration =
    Duration::from_secs(TIMEOUT.as_secs() + HELPER_TIMEOUT.as_secs());

/// When a waiter first says it is waiting, and how often after that. A
/// contended wait prints; a hang would not — that is the difference the
/// gate's log has to show.
pub const FIRST_PROGRESS: Duration = Duration::from_secs(10);
pub const PROGRESS_EVERY: Duration = Duration::from_secs(30);

/// How the mutex was obtained.
#[derive(Debug, PartialEq, Eq)]
pub enum Taken {
    /// Released by its previous holder, or never held.
    Clean,
    /// Its previous holder exited while holding it. Whatever that holder was
    /// writing is a truncated file of *its* own; nothing in this process
    /// depends on it, so the new holder goes on — but says so, with the dead
    /// holder's record if it left one.
    Abandoned { previous_holder: Option<String> },
}

/// The mutex, held. `Drop` removes the holder record and releases it — on a
/// panic too.
///
/// A Win32 mutex is owned by a *thread*, so this is released on the thread
/// that took it; the raw handle keeps the guard `!Send`, which is what
/// enforces that.
pub struct Guard {
    handle: Handle,
    name: String,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(holder_record_path(&self.name));
        // SAFETY: `handle` is the mutex this thread owns (taken in `take`),
        // released and closed exactly once.
        unsafe {
            ffi::ReleaseMutex(self.handle);
            ffi::CloseHandle(self.handle);
        }
    }
}

/// An open handle on mutex `name` that neither waits nor owns: it only keeps
/// the object alive. A named mutex is destroyed with its last handle, so a
/// holder that dies while nobody else has it open leaves nothing to be
/// abandoned — the next [`take`] creates a fresh one. The abandonment test
/// holds one of these across its child's death.
pub struct Opened(Handle);

impl Opened {
    pub fn new(name: &str) -> Result<Opened, String> {
        open(name).map(Opened)
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        // SAFETY: the handle `open` returned, closed once.
        unsafe {
            ffi::CloseHandle(self.0);
        }
    }
}

/// Open (creating if need be) mutex `name` without taking it.
fn open(name: &str) -> Result<Handle, String> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // `SYNCHRONIZE | MUTEX_MODIFY_STATE`: enough to wait on it and release it.
    const ACCESS: u32 = 0x0010_0000 | 0x0001;
    const SDDL_REVISION_1: u32 = 1;
    let sddl: Vec<u16> = MUTEX_SDDL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut descriptor: *mut c_void = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SDDL string and an out-pointer the function
    // fills with a `LocalAlloc`ed descriptor, freed below on every path.
    let converted = unsafe {
        ffi::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if converted == 0 {
        // SAFETY: reads this thread's last-error value.
        let error = unsafe { ffi::GetLastError() };
        return Err(format!(
            "could not build the dump-writer mutex's security descriptor from {MUTEX_SDDL:?}: error {error}"
        ));
    }
    let mut attributes = ffi::SecurityAttributes {
        length: std::mem::size_of::<ffi::SecurityAttributes>() as u32,
        descriptor,
        inherit: 0,
    };
    // SAFETY: a NUL-terminated name, the attributes built above (used only
    // if this call creates the mutex; an existing one keeps its own), not
    // initially owned (flags 0); the handle is checked here and owned by the
    // caller. The descriptor is freed once, after the call.
    let (handle, error) = unsafe {
        let handle = ffi::CreateMutexExW(
            (&mut attributes as *mut ffi::SecurityAttributes).cast(),
            wide.as_ptr(),
            0,
            ACCESS,
        );
        let error = ffi::GetLastError();
        ffi::LocalFree(descriptor);
        (handle, error)
    };
    if handle.is_null() {
        return Err(format!(
            "could not open the dump-writer mutex {name}: CreateMutexExW failed with error {error} (5 is ERROR_ACCESS_DENIED: something created an object of this name without the descriptor {MUTEX_SDDL:?}, and this process may not open it)"
        ));
    }
    Ok(handle)
}

/// Whether process `pid` is still running.
pub fn is_running(pid: u32) -> bool {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    // SAFETY: host calls; the handle is checked and closed.
    unsafe {
        let process = ffi::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return false;
        }
        let mut code = 0u32;
        let ok = ffi::GetExitCodeProcess(process, &mut code);
        ffi::CloseHandle(process);
        ok != 0 && code == STILL_ACTIVE
    }
}

/// The holder's record as a waiter should quote it: the line, and whether
/// the process it names is still running — or, with no record, that the
/// holder may have been unable to write one (fix round 1, M6).
pub fn describe_holder(name: &str) -> String {
    let Some(record) = holder_record(name) else {
        return format!(
            "no holder record at {} (the holder has not written one yet, or could not)",
            holder_record_path(name).display()
        );
    };
    let pid = record
        .strip_prefix("pid ")
        .and_then(|rest| rest.split(' ').next())
        .and_then(|pid| pid.parse::<u32>().ok());
    match pid {
        Some(pid) if is_running(pid) => format!("{record} [running]"),
        Some(pid) => format!(
            "{record} [pid {pid} is no longer running: a stale record, left by a holder that died or by one that could not remove it]"
        ),
        None => format!("{record} [a record this code did not write]"),
    }
}

/// Where the holder of mutex `name` records who it is: one file per name
/// under `%ProgramData%\remu64\`, shared by every lane on the machine.
pub fn holder_record_path(name: &str) -> PathBuf {
    let root = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let file: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    root.join("remu64").join(format!("{file}.holder"))
}

/// The holder's record, as it is on disk now, if there is one.
pub fn holder_record(name: &str) -> Option<String> {
    std::fs::read_to_string(holder_record_path(name))
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

/// Take mutex `name`, waiting at most `timeout`.
///
/// While it waits it writes a progress line to the process's real stderr
/// (not libtest's captured one) after [`FIRST_PROGRESS`] and every
/// [`PROGRESS_EVERY`] after that, naming the holder. On timeout the error
/// starts with the sentence the brief fixed —
/// `could not take the dump-writer mutex within N s; held by another process`
/// — and goes on to name the mutex and the holder's record. An abandoned
/// mutex is taken and reported as [`Taken::Abandoned`], with a line on stderr.
pub fn take(name: &str, timeout: Duration) -> Result<(Guard, Taken), String> {
    take_with(name, timeout, FIRST_PROGRESS, PROGRESS_EVERY)
}

/// [`take`] with the progress timings given: the cross-process test waits
/// seconds, not minutes, and still has to see the progress lines.
pub fn take_with(
    name: &str,
    timeout: Duration,
    first_progress: Duration,
    progress_every: Duration,
) -> Result<(Guard, Taken), String> {
    take_by(
        name,
        Instant::now(),
        timeout,
        first_progress,
        progress_every,
    )
}

/// [`take_with`], with the deadline measured from `started` rather than from
/// the call: a writer that already spent part of its [`TIMEOUT`] waiting for
/// the in-process lock has only the rest of it for this one (fix round 1,
/// #3 — one deadline per writer, from its start).
pub fn take_by(
    name: &str,
    started: Instant,
    timeout: Duration,
    first_progress: Duration,
    progress_every: Duration,
) -> Result<(Guard, Taken), String> {
    // Owned by the guard on success, closed below on every other path.
    let handle = open(name)?;

    let mut next_progress = first_progress.max(started.elapsed());
    loop {
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            // SAFETY: the handle opened above, not owned; closed once.
            unsafe { ffi::CloseHandle(handle) };
            let holder = describe_holder(name);
            return Err(format!(
                "could not take the dump-writer mutex within {} s; held by another process — {name}, holder: {holder} (record {})",
                timeout.as_secs(),
                holder_record_path(name).display()
            ));
        }
        let slice = timeout
            .saturating_sub(elapsed)
            .min(next_progress.saturating_sub(elapsed))
            .max(Duration::from_millis(1));
        // SAFETY: a live mutex handle and a finite wait.
        let status = unsafe { ffi::WaitForSingleObject(handle, slice.as_millis() as u32) };
        match status {
            WAIT_OBJECT_0 | WAIT_ABANDONED => {
                let taken = if status == WAIT_ABANDONED {
                    let previous_holder = holder_record(name);
                    stderr_line(&format!(
                        "dump-writer mutex {name} was ABANDONED: its previous holder exited without releasing it ({}); pid {} takes it over\n",
                        previous_holder
                            .as_deref()
                            .unwrap_or("it left no holder record"),
                        std::process::id()
                    ));
                    Taken::Abandoned { previous_holder }
                } else {
                    Taken::Clean
                };
                write_holder_record(name);
                if started.elapsed() >= first_progress {
                    stderr_line(&format!(
                        "dump-writer mutex {name}: pid {} took it after waiting {:.1} s\n",
                        std::process::id(),
                        started.elapsed().as_secs_f64()
                    ));
                }
                return Ok((
                    Guard {
                        handle,
                        name: name.to_string(),
                    },
                    taken,
                ));
            }
            WAIT_TIMEOUT => {
                let elapsed = started.elapsed();
                if elapsed >= next_progress && elapsed < timeout {
                    stderr_line(&format!(
                        "dump-writer mutex {name}: pid {} has waited {} s of {} s — contention, not a hang; holder: {}\n",
                        std::process::id(),
                        elapsed.as_secs(),
                        timeout.as_secs(),
                        describe_holder(name)
                    ));
                    next_progress = elapsed + progress_every;
                }
            }
            other => {
                // SAFETY: reads this thread's last-error value, then closes
                // the handle opened above.
                let error = unsafe { ffi::GetLastError() };
                unsafe { ffi::CloseHandle(handle) };
                return Err(format!(
                    "waiting for the dump-writer mutex {name} failed: WaitForSingleObject returned {other:#x}, error {error}"
                ));
            }
        }
    }
}

/// Record who holds the mutex. Best effort: a record that cannot be written
/// costs a waiter the holder's name, not the dump — and [`describe_holder`]
/// says that a missing record may be one that could not be written.
///
/// Written to a per-pid temporary file and renamed over the record, so a
/// waiter reading it concurrently sees the old line or the new one, never a
/// torn one (fix round 1, M6).
fn write_holder_record(name: &str) {
    let path = holder_record_path(name);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut temporary = path.clone().into_os_string();
    temporary.push(format!(".{}.tmp", std::process::id()));
    let temporary = PathBuf::from(temporary);
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "<unknown executable>".to_string());
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!(
        "pid {} ({exe}), holding since unix time {since}\n",
        std::process::id()
    );
    if std::fs::write(&temporary, line).is_ok() && std::fs::rename(&temporary, &path).is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
}

/// A line on the process's real stderr, past libtest's capture: a wait or an
/// abandoned mutex must be visible in the gate's log while it happens, not
/// only if the test later fails.
fn stderr_line(text: &str) {
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}
