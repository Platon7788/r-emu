//! Running a child process with a deadline: the child is killed when the
//! deadline passes, the failure names it with the time it had and the last
//! lines it printed, and no process it started outlives the run.
//!
//! # Why
//!
//! `api_census.rs` re-runs every sibling test binary, and until wave 6 task
//! G1 it did so with `Command::output()`, which waits for ever. One sibling —
//! `minidump_streams_host_oracle`, stuck in a dump — held a merge gate for an
//! hour (2026-09-22), and nothing said which binary it was until somebody
//! looked at the process list. A gate step that can hang is an instrument
//! that cannot fail; this makes it fail, by name.
//!
//! # What it guarantees
//!
//! - **A deadline per child.** Past it the child is killed, and the outcome
//!   is [`Outcome::TimedOut`] with the binary's name, the elapsed time and the
//!   last [`LAST_LINES`] lines of its output (stdout and stderr interleaved as
//!   they arrived), so a child that was waiting on a contended dump-writer
//!   mutex says so in the failure, and one that hung does not.
//! - **A heartbeat.** While a child runs longer than the heartbeat interval,
//!   a line goes to this process's real stderr every interval, with the
//!   child's last line — so a slow child and a stuck one look different in
//!   the gate's log while it is still running.
//! - **No survivors (Windows).** The child is put in a job object with
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`; whatever it starts inherits the job.
//!   A timeout terminates the job, and the job's handle is closed when the
//!   child is done, which kills anything it left behind — and, because the
//!   handle dies with this process, if *this* process is killed too.
//! - **In the job before it runs (task GATEFLAKE-A).** The child is created
//!   suspended (`CREATE_SUSPENDED`), assigned to the job, and only then
//!   resumed, so nothing it starts can be started outside the job. Until then
//!   the child ran from its creation and was assigned afterwards, and this doc
//!   said "a test binary starts none in its first microseconds". That holds
//!   only while this thread is scheduled: on a loaded host it can be held off
//!   between the spawn and the assignment long enough for the child to start
//!   a child of its own outside the job. Made red on purpose by putting 1.5 s
//!   between the two: `api_census`'s deadline test failed with "the timed-out
//!   child's own child … outlived it: the job did not take it". A child that
//!   cannot be resumed is killed, and the outcome is [`Outcome::NotStarted`]
//!   with the reason.
//! - **No unbounded wait anywhere** (fix round 1, #4). A child the host
//!   would not put in a job says so — `job_refused`, with the API and the
//!   error — and its survivors may hold its pipes after it exits, so the
//!   wait for the pipe readers is bounded ([`PIPE_DRAIN`]) and a pipe still
//!   held is `pipes_left_open`, a named failure. A `try_wait` error is its
//!   own outcome ([`Outcome::WaitFailed`]), not a zero-second "timeout".
//!
//! # `unsafe`
//!
//! The job object is four `kernel32` calls. `tests/` is a separate crate and
//! exempt from `rdex`'s `deny(unsafe_code)`.

#![allow(dead_code)]

use std::io::{BufRead as _, BufReader, Read, Write as _};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How many of the child's last output lines a timeout quotes.
pub const LAST_LINES: usize = 20;

/// How long, after a child has ended, its output pipes may stay open before
/// that is a failure of its own: something it started is still holding them
/// (only possible when the child could not be put in a job).
pub const PIPE_DRAIN: Duration = Duration::from_secs(10);

/// A child that ran to its end.
#[derive(Debug)]
pub struct Finished {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
    pub elapsed: Duration,
    pub pid: u32,
    /// Why the child could not be put in a kill-on-close job, if it could
    /// not (fix round 1, #4). Then nothing it started is guaranteed to die
    /// with it; the census fails on this under `RDEX_REQUIRE_API_CENSUS`.
    pub job_refused: Option<String>,
    /// Set when the child exited but its output pipes were still held open
    /// [`PIPE_DRAIN`] later — by something it started that outlived it. The
    /// output above is then what arrived before that; the text names the
    /// child. A named failure, not a wait.
    pub pipes_left_open: Option<String>,
}

/// What running a child came to.
#[derive(Debug)]
pub enum Outcome {
    Finished(Finished),
    /// Killed at the deadline. `report` is the whole failure text: the name,
    /// the time, and the last lines.
    TimedOut {
        name: String,
        elapsed: Duration,
        last_lines: Vec<String>,
        pid: u32,
        report: String,
        job_refused: Option<String>,
    },
    /// Waiting for the child failed (`try_wait` returned an error); it was
    /// killed. Distinct from a timeout (fix round 1, M1): nothing ran out of
    /// time, the host refused to say whether it had ended.
    WaitFailed {
        name: String,
        report: String,
    },
    /// It could not be started at all; the text says why.
    NotStarted(String),
}

/// The output as it arrives: the whole of each stream, and the interleaved
/// lines a timeout quotes.
#[derive(Default)]
struct Collected {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    lines: Vec<String>,
}

/// Run `command` as `name`, killing it (and everything it started) if it has
/// not finished within `timeout`. While it runs past `heartbeat`, a line naming
/// it goes to this process's stderr every `heartbeat`.
///
/// `command`'s stdout and stderr are taken over (piped), whatever it had.
/// Nothing here waits without a bound: not the child, and not the threads
/// reading its pipes.
pub fn run(mut command: Command, name: &str, timeout: Duration, heartbeat: Duration) -> Outcome {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    job::create_suspended(&mut command);
    let started = Instant::now();
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return Outcome::NotStarted(format!("{name} could not be started: {error}")),
    };
    let pid = child.id();
    let (job, job_refused) = match job::Job::holding(&child) {
        Ok(job) => (Some(job), None),
        Err(why) => {
            heartbeat_line(&format!(
                "child_run: {name} (pid {pid}) is not in a kill-on-close job ({why}); if it times out, what it started may survive it\n"
            ));
            (None, Some(why))
        }
    };
    // Only now, in its job (or known not to be in one), may the child run.
    if let Err(why) = job::resume(&child) {
        kill(&mut child, job.as_ref());
        return Outcome::NotStarted(format!(
            "{name} (pid {pid}) was created suspended and could not be resumed ({why}), so it was killed"
        ));
    }

    let collected = Arc::new(Mutex::new(Collected::default()));
    let readers = [
        reader(
            child
                .stdout
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>),
            &collected,
            true,
        ),
        reader(
            child
                .stderr
                .take()
                .map(|s| Box::new(s) as Box<dyn Read + Send>),
            &collected,
            false,
        ),
    ];

    enum Ended {
        Exited(ExitStatus),
        OutOfTime,
        WaitFailed(std::io::Error),
    }
    let mut next_heartbeat = heartbeat;
    let ended = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ended::Exited(status),
            Ok(None) => {}
            Err(error) => break Ended::WaitFailed(error),
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            break Ended::OutOfTime;
        }
        if elapsed >= next_heartbeat {
            let last = last_lines(&collected, 1).pop().unwrap_or_default();
            heartbeat_line(&format!(
                "{name} is still running after {} s (it is killed at {} s); its last line: {}\n",
                elapsed.as_secs(),
                timeout.as_secs(),
                if last.is_empty() {
                    "<nothing yet>"
                } else {
                    last.trim_end()
                }
            ));
            next_heartbeat = elapsed + heartbeat;
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    let status = match ended {
        Ended::Exited(status) => status,
        Ended::WaitFailed(error) => {
            kill(&mut child, job.as_ref());
            drop(job);
            let _ = drain(&readers, Duration::from_secs(2));
            let last = last_lines(&collected, LAST_LINES);
            return Outcome::WaitFailed {
                name: name.to_string(),
                report: format!(
                    "{name} (pid {pid}) could not be waited for after {:.1} s ({error}), so it was killed. Its last {} line(s) of output:\n{}",
                    started.elapsed().as_secs_f64(),
                    last.len(),
                    quote(&last)
                ),
            };
        }
        Ended::OutOfTime => {
            // Kill the child and everything in its job, then collect what it
            // had printed.
            kill(&mut child, job.as_ref());
            let elapsed = started.elapsed();
            drop(job);
            // Give the readers the rest of what was in the pipes, but do not
            // wait on them for ever: without a job, a grandchild may still
            // hold a pipe.
            let _ = drain(&readers, Duration::from_secs(2));
            let last = last_lines(&collected, LAST_LINES);
            let report = format!(
                "{name} (pid {pid}) did not finish within {} s: killed after {:.1} s, {}. Its last {} line(s) of output:\n{}",
                timeout.as_secs(),
                elapsed.as_secs_f64(),
                if job_refused.is_none() {
                    "with everything it had started"
                } else {
                    "but it was in no job, so what it started may still be running"
                },
                last.len(),
                quote(&last)
            );
            return Outcome::TimedOut {
                name: name.to_string(),
                elapsed,
                last_lines: last,
                pid,
                report,
                job_refused,
            };
        }
    };

    // Closing the job kills whatever the child left running, which is also
    // what lets the readers see the end of the pipes those survivors held.
    // Without a job nothing does, so the wait for the readers is bounded too
    // (fix round 1, #4) and a pipe still held is a named failure.
    drop(job);
    let pipes_left_open = if drain(&readers, PIPE_DRAIN) {
        for handle in readers.into_iter().flatten() {
            let _ = handle.join();
        }
        None
    } else {
        // The reader threads are left to finish on their own; they hold
        // only their pipe and the shared buffer.
        Some(format!(
            "{name} (pid {pid}) exited {status}, but its output pipes were still held open {} s later by something it started that outlived it{}",
            PIPE_DRAIN.as_secs(),
            match &job_refused {
                Some(why) => format!(" (it was in no job: {why})"),
                None => String::new(),
            }
        ))
    };
    let collected = collected.lock().unwrap_or_else(|p| p.into_inner());
    Outcome::Finished(Finished {
        status,
        stdout: String::from_utf8_lossy(&collected.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&collected.stderr).into_owned(),
        elapsed: started.elapsed(),
        pid,
        job_refused,
        pipes_left_open,
    })
}

/// Wait at most `limit` for every reader thread to finish; whether they did.
fn drain(readers: &[Option<std::thread::JoinHandle<()>>], limit: Duration) -> bool {
    let from = Instant::now();
    loop {
        if readers.iter().flatten().all(|h| h.is_finished()) {
            return true;
        }
        if from.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Lines as a failure message quotes them.
fn quote(lines: &[String]) -> String {
    lines
        .iter()
        .map(|line| format!("  | {}", line.trim_end()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn reader(
    stream: Option<Box<dyn Read + Send>>,
    collected: &Arc<Mutex<Collected>>,
    is_stdout: bool,
) -> Option<std::thread::JoinHandle<()>> {
    let stream = stream?;
    let collected = Arc::clone(collected);
    Some(std::thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let mut c = collected.lock().unwrap_or_else(|p| p.into_inner());
                    if is_stdout {
                        c.stdout.extend_from_slice(&line);
                    } else {
                        c.stderr.extend_from_slice(&line);
                    }
                    c.lines.push(String::from_utf8_lossy(&line).into_owned());
                    let excess = c.lines.len().saturating_sub(4 * LAST_LINES);
                    if excess > LAST_LINES {
                        c.lines.drain(..excess);
                    }
                }
            }
        }
    }))
}

fn last_lines(collected: &Arc<Mutex<Collected>>, n: usize) -> Vec<String> {
    let c = collected.lock().unwrap_or_else(|p| p.into_inner());
    let from = c.lines.len().saturating_sub(n);
    c.lines[from..].to_vec()
}

fn kill(child: &mut Child, job: Option<&job::Job>) {
    if let Some(job) = job {
        job.terminate();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// A line on this process's real stderr, past libtest's capture, so the
/// gate's log shows it while the child is still running.
fn heartbeat_line(text: &str) {
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

#[cfg(windows)]
mod job {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle as _;

    type Handle = *mut c_void;

    #[allow(non_snake_case)]
    mod ffi {
        use super::Handle;
        use std::ffi::c_void;

        unsafe extern "system" {
            pub fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
            pub fn SetInformationJobObject(
                job: Handle,
                class: i32,
                information: *const c_void,
                length: u32,
            ) -> i32;
            pub fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
            pub fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
            pub fn CloseHandle(handle: Handle) -> i32;
            pub fn GetLastError() -> u32;
            pub fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
            pub fn Thread32First(snapshot: Handle, entry: *mut super::ThreadEntry32) -> i32;
            pub fn Thread32Next(snapshot: Handle, entry: *mut super::ThreadEntry32) -> i32;
            pub fn OpenThread(access: u32, inherit: i32, tid: u32) -> Handle;
            pub fn ResumeThread(thread: Handle) -> u32;
        }
    }

    /// `THREADENTRY32` (tlhelp32.h): seven 32-bit fields, 28 bytes.
    #[repr(C)]
    pub struct ThreadEntry32 {
        size: u32,
        usage: u32,
        thread_id: u32,
        owner_process_id: u32,
        base_priority: i32,
        delta_priority: i32,
        flags: u32,
    }

    const _: () = assert!(std::mem::size_of::<ThreadEntry32>() == 28);

    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    const THREAD_SUSPEND_RESUME: u32 = 0x0002;
    const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;

    /// Have `command` create its process with the initial thread suspended,
    /// so it can be put in a job before it runs any code. No caller of
    /// [`super::run`] sets creation flags of its own; this sets the only one.
    pub fn create_suspended(command: &mut std::process::Command) {
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(CREATE_SUSPENDED);
    }

    /// Resume the thread of a child created by [`create_suspended`].
    ///
    /// std does not expose the child's main-thread handle on stable Rust, so
    /// the thread is found the documented way: a Toolhelp thread snapshot,
    /// filtered by the child's process id. A process created suspended has
    /// exactly one thread, which cannot have exited, and this process holds
    /// the child's handle, so the id cannot name another process. Every
    /// thread of the child found is resumed; none found, or one that would
    /// not resume, is an error.
    pub fn resume(child: &std::process::Child) -> Result<(), String> {
        let pid = child.id();
        // SAFETY: host calls. The snapshot and every thread handle opened
        // here are checked for failure and closed on every path; `entry` is
        // a `THREADENTRY32` with `dwSize` set, as `Thread32First` requires.
        unsafe {
            let snapshot = ffi::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
                return Err(format!(
                    "CreateToolhelp32Snapshot failed: error {}",
                    ffi::GetLastError()
                ));
            }
            let mut entry = ThreadEntry32 {
                size: std::mem::size_of::<ThreadEntry32>() as u32,
                usage: 0,
                thread_id: 0,
                owner_process_id: 0,
                base_priority: 0,
                delta_priority: 0,
                flags: 0,
            };
            let mut resumed = 0usize;
            let mut failure = None;
            let mut more = ffi::Thread32First(snapshot, &mut entry) != 0;
            while more {
                if entry.owner_process_id == pid {
                    let thread = ffi::OpenThread(THREAD_SUSPEND_RESUME, 0, entry.thread_id);
                    if thread.is_null() {
                        failure = Some(format!(
                            "OpenThread({}) failed: error {}",
                            entry.thread_id,
                            ffi::GetLastError()
                        ));
                    } else {
                        if ffi::ResumeThread(thread) == u32::MAX {
                            failure = Some(format!(
                                "ResumeThread({}) failed: error {}",
                                entry.thread_id,
                                ffi::GetLastError()
                            ));
                        } else {
                            resumed += 1;
                        }
                        ffi::CloseHandle(thread);
                    }
                }
                entry.size = std::mem::size_of::<ThreadEntry32>() as u32;
                more = ffi::Thread32Next(snapshot, &mut entry) != 0;
            }
            ffi::CloseHandle(snapshot);
            match (failure, resumed) {
                (Some(why), _) => Err(why),
                (None, 0) => Err(format!("no thread of process {pid} in the snapshot")),
                (None, _) => Ok(()),
            }
        }
    }

    /// `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` on x86-64: 144 bytes, with
    /// `LimitFlags` at offset 16 of the embedded basic information. Only that
    /// field is set.
    #[repr(C, align(8))]
    struct ExtendedLimits {
        bytes: [u8; 144],
    }

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;

    /// A job the child is in; dropping it kills whatever is still in it.
    pub struct Job(Handle);

    impl Job {
        /// A kill-on-close job holding `child`, or `None` (with a line on
        /// stderr) if the host refused one — the child is then still killed
        /// on timeout, but its own children are not.
        pub fn holding(child: &std::process::Child) -> Result<Job, String> {
            // SAFETY: host calls on a job handle this function owns and on
            // the child's live process handle; the limit structure is the
            // documented size with only `LimitFlags` set.
            unsafe {
                let job = ffi::CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
                if job.is_null() {
                    return Err(format!(
                        "CreateJobObjectW failed: error {}",
                        ffi::GetLastError()
                    ));
                }
                let mut limits = ExtendedLimits { bytes: [0; 144] };
                limits.bytes[16..20]
                    .copy_from_slice(&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.to_le_bytes());
                let set = ffi::SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&limits as *const ExtendedLimits).cast(),
                    std::mem::size_of::<ExtendedLimits>() as u32,
                );
                if set == 0 {
                    let error = ffi::GetLastError();
                    ffi::CloseHandle(job);
                    return Err(format!(
                        "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: error {error}"
                    ));
                }
                if ffi::AssignProcessToJobObject(job, child.as_raw_handle()) == 0 {
                    let error = ffi::GetLastError();
                    ffi::CloseHandle(job);
                    return Err(format!("AssignProcessToJobObject failed: error {error}"));
                }
                Ok(Job(job))
            }
        }

        pub fn terminate(&self) {
            // SAFETY: a live job handle.
            unsafe {
                ffi::TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the job handle, closed once; kill-on-close ends
            // whatever is still in it.
            unsafe {
                ffi::CloseHandle(self.0);
            }
        }
    }

    const _: () = assert!(std::mem::size_of::<ExtendedLimits>() == 144);
}

#[cfg(not(windows))]
mod job {
    pub struct Job;
    impl Job {
        pub fn holding(_: &std::process::Child) -> Result<Job, String> {
            Err("this host has no job objects".to_string())
        }
        pub fn terminate(&self) {}
    }
    /// No job objects here, so nothing to create suspended for.
    pub fn create_suspended(_: &mut std::process::Command) {}
    pub fn resume(_: &std::process::Child) -> Result<(), String> {
        Ok(())
    }
}
