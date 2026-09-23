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
//!   handle dies with this process, if *this* process is killed too. The one
//!   window it does not cover is a grandchild started between the child's
//!   creation and its assignment to the job (std has no suspended spawn); a
//!   test binary starts none in its first microseconds.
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

/// A child that ran to its end.
#[derive(Debug)]
pub struct Finished {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
    pub elapsed: Duration,
    pub pid: u32,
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
    },
    /// It could not be started at all.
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
pub fn run(mut command: Command, name: &str, timeout: Duration, heartbeat: Duration) -> Outcome {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let started = Instant::now();
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return Outcome::NotStarted(format!("{name} could not be started: {error}")),
    };
    let pid = child.id();
    let job = job::Job::holding(&child);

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

    let mut next_heartbeat = heartbeat;
    let outcome_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(_) => break None,
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            break None;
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

    let Some(status) = outcome_status else {
        // The deadline passed (or the wait itself failed): kill the child and
        // everything in its job, then collect what it had printed.
        kill(&mut child, job.as_ref());
        let elapsed = started.elapsed();
        drop(job);
        // Give the readers the rest of what was in the pipes, but do not wait
        // on them for ever: without a job, a grandchild may still hold a pipe.
        let drain = Instant::now();
        while readers.iter().flatten().any(|h| !h.is_finished())
            && drain.elapsed() < Duration::from_secs(2)
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        let last = last_lines(&collected, LAST_LINES);
        let report = format!(
            "{name} (pid {pid}) did not finish within {} s: killed after {:.1} s, with everything it had started. Its last {} line(s) of output:\n{}",
            timeout.as_secs(),
            elapsed.as_secs_f64(),
            last.len(),
            last.iter()
                .map(|line| format!("  | {}", line.trim_end()))
                .collect::<Vec<_>>()
                .join("\n")
        );
        return Outcome::TimedOut {
            name: name.to_string(),
            elapsed,
            last_lines: last,
            pid,
            report,
        };
    };

    // Closing the job kills whatever the child left running, which is also
    // what lets the readers see the end of the pipes those survivors held.
    drop(job);
    for handle in readers.into_iter().flatten() {
        let _ = handle.join();
    }
    let collected = collected.lock().unwrap_or_else(|p| p.into_inner());
    Outcome::Finished(Finished {
        status,
        stdout: String::from_utf8_lossy(&collected.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&collected.stderr).into_owned(),
        elapsed: started.elapsed(),
        pid,
    })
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

/// Whether process `pid` is still running. For the tests that prove a killed
/// child and its children are gone.
#[cfg(windows)]
pub fn is_running(pid: u32) -> bool {
    job::is_running(pid)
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
            pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
            pub fn GetExitCodeProcess(process: Handle, code: *mut u32) -> i32;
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
        pub fn holding(child: &std::process::Child) -> Option<Job> {
            // SAFETY: host calls on a job handle this function owns and on
            // the child's live process handle; the limit structure is the
            // documented size with only `LimitFlags` set.
            unsafe {
                let job = ffi::CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
                if job.is_null() {
                    super::heartbeat_line(
                        "child_run: CreateJobObjectW failed; a timed-out child's own children will not be killed\n",
                    );
                    return None;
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
                let assigned =
                    set != 0 && ffi::AssignProcessToJobObject(job, child.as_raw_handle()) != 0;
                if !assigned {
                    ffi::CloseHandle(job);
                    super::heartbeat_line(
                        "child_run: the child could not be put in a kill-on-close job; a timed-out child's own children will not be killed\n",
                    );
                    return None;
                }
                Some(Job(job))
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
}

#[cfg(not(windows))]
mod job {
    pub struct Job;
    impl Job {
        pub fn holding(_: &std::process::Child) -> Option<Job> {
            None
        }
        pub fn terminate(&self) {}
    }
}
