//! Running a child process until it stops making progress: the child is
//! killed when neither its job's CPU time nor its output has moved for a
//! stall window (or at a wall-clock backstop far above any run), the failure
//! names it with what it had done and the last lines it printed, and no
//! process it started outlives the run.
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
//! - **A limit per child, on progress and not on time** (every caller since
//!   the GATEFLAKE-A gate follow-up; [`run_until_stalled`] since fix round 1,
//!   I2). Past it the child is killed, and the outcome is
//!   [`Outcome::TimedOut`] with the binary's name, the elapsed time, its CPU
//!   time and the last [`LAST_LINES`] lines of its output (stdout and stderr
//!   interleaved as they arrived), so a child that was waiting on a contended
//!   dump-writer mutex says so in the failure, and one that hung does not.
//!   Until the follow-up, [`run`] was a wall-clock deadline, and it killed
//!   `dump_writer_test`'s loader-stress child at 180 s under load while the
//!   child's job had 59.9 s of CPU to show for it and was still writing
//!   dumps; the merge gate for this task went red on that class.
//!   A child is hung when neither the
//!   CPU time of everything in its job nor its output has moved for a
//!   stall window; a wall-clock backstop far above any run stays behind it.
//!   A wall-clock deadline asks two questions at once, whether the child is
//!   stuck and whether the host is busy, and on a loaded host the second
//!   one answered for the first: `api_census`'s 900 s deadline saw a live
//!   sibling at 568 s of it on a loaded run. A child the host holds off
//!   still gets some CPU, and a child blocked on a wait gets none and says
//!   nothing. A child hung in a **spin** burns CPU, which counts as
//!   progress: only the backstop ends it, and the caller chooses the
//!   backstop knowing that (GATEFLAKE-A fix round 2, N1) — or, for a child
//!   whose work is known to be small, sets a **CPU ceiling**
//!   ([`run_with_cpu_ceiling`], task GATEFLAKE-B): a job past that much CPU
//!   is spinning, and a loaded host cannot bring a slow child to it, since
//!   starvation lowers CPU time and never raises it.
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
        /// How many lines it printed, on either stream, before the kill.
        /// Zero is its own state, and the report says so: a child that
        /// printed nothing at all may never have begun its work (a test
        /// binary prints libtest's `running N tests` before any test runs),
        /// so it was killed for what the host did to its start, not for
        /// anything it did (task SEH-FLAKE fix 2: a talker child killed at
        /// 41 s with no line and 0.0 s of CPU was reported as a slow child
        /// "not left to finish").
        lines_seen: u64,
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
    /// How many lines have arrived, on either stream: the output half of
    /// the progress [`run_until_stalled`] watches.
    seen: u64,
}

/// What ends a child that has not ended by itself: no progress (job CPU
/// time or output) for `stall`, the wall clock past `backstop`, or, where
/// the caller set one, the CPU time of its job past `cpu`.
#[derive(Clone, Copy)]
struct Limit {
    stall: Duration,
    backstop: Duration,
    cpu: Option<Duration>,
}

/// The wall-clock backstop [`run`] keeps behind its stall window: four
/// hours, the same choice and the same argument as `api_census.rs`'s
/// `CHILD_BACKSTOP` (fix round 2, N1). It ends only a child whose progress
/// never stops but never ends, a loop that prints or a hang that spins; the
/// whole loaded strict suite took 94 minutes.
pub const DEFAULT_BACKSTOP: Duration = Duration::from_secs(4 * 3600);

/// How often the job's CPU time is read while the child runs.
const CPU_SAMPLE: Duration = Duration::from_millis(500);

/// Run `command` as `name`, killing it (and everything it started) once it
/// has made no progress for `stall`, or at [`DEFAULT_BACKSTOP`]: this is
/// [`run_until_stalled`] with the default backstop, and every caller's
/// third argument is a stall window, not a deadline. While it runs past
/// `heartbeat`, a line naming it goes to this process's stderr every
/// `heartbeat`.
///
/// `command`'s stdout and stderr are taken over (piped), whatever it had.
/// Nothing here waits without a bound: not the child, and not the threads
/// reading its pipes.
pub fn run(command: Command, name: &str, stall: Duration, heartbeat: Duration) -> Outcome {
    run_until_stalled(command, name, stall, DEFAULT_BACKSTOP, heartbeat)
}

/// Run `command` as `name`, killing it (and everything it started) when it
/// has made **no progress for `stall`**: neither the CPU time of the
/// processes in its job (user plus kernel, every process that is or was in
/// it) nor its output (a whole line on either stream) moved. `backstop` is a
/// wall-clock ceiling behind that, for a child whose progress never stops
/// but never ends either, which includes a child hung in a spin: its CPU
/// time moves, so the stall window never fires and only the backstop does.
/// It is meant to be far above any run.
///
/// Where the child could not be put in a job, its own process's CPU time
/// stands in for the job's; off Windows only its output counts. The outcome
/// of a kill is [`Outcome::TimedOut`], whose report says which limit ended
/// it and quotes the child's CPU time and last lines.
pub fn run_until_stalled(
    command: Command,
    name: &str,
    stall: Duration,
    backstop: Duration,
    heartbeat: Duration,
) -> Outcome {
    run_with(
        command,
        name,
        Limit {
            stall,
            backstop,
            cpu: None,
        },
        heartbeat,
    )
}

/// [`run`], with a ceiling on the **CPU time** of the child's job as well
/// (task GATEFLAKE-B). For a child whose work is known and small — the
/// vectored-handler probes of `guest_limits_host_oracle.rs` make a few
/// handler calls and are done in milliseconds — a job that has burnt
/// `cpu_ceiling` of CPU is spinning (a walk of a torn list, a re-raise for
/// ever), and neither the stall window nor the four-hour backstop would
/// name it for hours: its CPU keeps moving, which is progress. A loaded
/// host lowers a child's CPU time and never raises it, so this ceiling is
/// the one limit here that starvation cannot reach: it separates a spin
/// from a slow host, where a shorter wall-clock backstop would ask both
/// questions at once. The outcome is [`Outcome::TimedOut`], whose report
/// says the child spent its CPU ceiling. The ceiling is read at the CPU
/// sample, every [`CPU_SAMPLE`], so a spin is named within that of
/// crossing it.
pub fn run_with_cpu_ceiling(
    command: Command,
    name: &str,
    stall: Duration,
    cpu_ceiling: Duration,
    heartbeat: Duration,
) -> Outcome {
    run_with(
        command,
        name,
        Limit {
            stall,
            backstop: DEFAULT_BACKSTOP,
            cpu: Some(cpu_ceiling),
        },
        heartbeat,
    )
}

fn run_with(mut command: Command, name: &str, limit: Limit, heartbeat: Duration) -> Outcome {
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
        Stalled,
        /// Its job's CPU time reached the caller's ceiling: a spin.
        Spent(Duration),
        WaitFailed(std::io::Error),
    }
    let cpu_of = |child: &Child| match &job {
        Some(job) => job.cpu_time(),
        None => job::process_cpu_time(child),
    };
    let mut next_heartbeat = heartbeat;
    let mut last_cpu = cpu_of(&child);
    let mut last_seen = 0u64;
    let mut progress_at = Instant::now();
    let mut next_sample = CPU_SAMPLE;
    let ended = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ended::Exited(status),
            Ok(None) => {}
            Err(error) => break Ended::WaitFailed(error),
        }
        let elapsed = started.elapsed();
        if elapsed >= limit.backstop {
            break Ended::OutOfTime;
        }
        let seen = collected.lock().unwrap_or_else(|p| p.into_inner()).seen;
        if seen != last_seen {
            last_seen = seen;
            progress_at = Instant::now();
        }
        if elapsed >= next_sample {
            let cpu = cpu_of(&child);
            if cpu > last_cpu {
                last_cpu = cpu;
                progress_at = Instant::now();
            }
            if let (Some(ceiling), Some(spent)) = (limit.cpu, cpu)
                && spent >= ceiling
            {
                break Ended::Spent(spent);
            }
            next_sample = elapsed + CPU_SAMPLE;
        }
        if progress_at.elapsed() >= limit.stall {
            break Ended::Stalled;
        }
        if elapsed >= next_heartbeat {
            let last = last_lines(&collected, 1).pop().unwrap_or_default();
            let limit_text = format!(
                "{:.1} s of CPU in its job, last progress {} s ago; it is killed after {} s without any",
                last_cpu.unwrap_or_default().as_secs_f64(),
                progress_at.elapsed().as_secs(),
                limit.stall.as_secs()
            );
            heartbeat_line(&format!(
                "{name} is still running after {} s ({limit_text}); its last line: {}\n",
                elapsed.as_secs(),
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
    let cpu_at_end = cpu_of(&child);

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
        ended @ (Ended::OutOfTime | Ended::Stalled | Ended::Spent(_)) => {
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
            let lines_seen = collected.lock().unwrap_or_else(|p| p.into_inner()).seen;
            let cpu = match cpu_at_end {
                Some(cpu) => format!("{:.1} s", cpu.as_secs_f64()),
                None => "unknown".to_string(),
            };
            let why = match ended {
                Ended::Stalled => format!(
                    "made no progress for {} s (no CPU time in its job and no line of output; {cpu} of CPU in all)",
                    limit.stall.as_secs()
                ),
                Ended::Spent(spent) => format!(
                    "spent {:.1} s of CPU in its job, past the {} s ceiling its caller set for work that takes milliseconds: a spin, not a slow host (a loaded host lowers a child's CPU time and never raises it)",
                    spent.as_secs_f64(),
                    limit.cpu.unwrap_or_default().as_secs()
                ),
                _ => format!(
                    "was still making progress at the {} s backstop ({cpu} of CPU)",
                    limit.backstop.as_secs()
                ),
            };
            let output = if lines_seen == 0 {
                "It printed no line of output at all, so nothing shows that it ever began its work.\n".to_string()
            } else {
                format!(
                    "Its last {} line(s) of output:\n{}",
                    last.len(),
                    quote(&last)
                )
            };
            let report = format!(
                "{name} (pid {pid}) {why}: killed after {:.1} s, {}. {output}",
                elapsed.as_secs_f64(),
                if job_refused.is_none() {
                    "with everything it had started"
                } else {
                    "but it was in no job, so what it started may still be running"
                },
            );
            return Outcome::TimedOut {
                name: name.to_string(),
                elapsed,
                last_lines: last,
                pid,
                report,
                job_refused,
                lines_seen,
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
                    c.seen += 1;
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
            pub fn QueryInformationJobObject(
                job: Handle,
                class: i32,
                information: *mut c_void,
                length: u32,
                returned: *mut u32,
            ) -> i32;
            pub fn GetProcessTimes(
                process: Handle,
                creation: *mut i64,
                exit: *mut i64,
                kernel: *mut i64,
                user: *mut i64,
            ) -> i32;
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

        /// The CPU time, user plus kernel, of every process that is or was
        /// in this job (`JOBOBJECT_BASIC_ACCOUNTING_INFORMATION`);
        /// `None` if the host would not say.
        pub fn cpu_time(&self) -> Option<std::time::Duration> {
            let mut info = BasicAccounting::default();
            // SAFETY: a live job handle and an out-parameter of the class's
            // documented size, which this frame owns.
            let ok = unsafe {
                ffi::QueryInformationJobObject(
                    self.0,
                    JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS,
                    (&mut info as *mut BasicAccounting).cast(),
                    std::mem::size_of::<BasicAccounting>() as u32,
                    std::ptr::null_mut(),
                )
            };
            (ok != 0).then(|| hundreds_of_ns(info.total_user_time + info.total_kernel_time))
        }
    }

    /// `JOBOBJECT_BASIC_ACCOUNTING_INFORMATION` (winnt.h): four
    /// `LARGE_INTEGER` times in 100 ns units, then four `DWORD` counts.
    #[repr(C)]
    #[derive(Default)]
    struct BasicAccounting {
        total_user_time: i64,
        total_kernel_time: i64,
        this_period_total_user_time: i64,
        this_period_total_kernel_time: i64,
        total_page_fault_count: u32,
        total_processes: u32,
        active_processes: u32,
        total_terminated_processes: u32,
    }

    const _: () = assert!(std::mem::size_of::<BasicAccounting>() == 48);

    const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION_CLASS: i32 = 1;

    fn hundreds_of_ns(units: i64) -> std::time::Duration {
        std::time::Duration::from_nanos(u64::try_from(units).unwrap_or(0).saturating_mul(100))
    }

    /// The CPU time, user plus kernel, of the child's own process, for a
    /// child the host would not put in a job.
    pub fn process_cpu_time(child: &std::process::Child) -> Option<std::time::Duration> {
        let mut times = [0i64; 4];
        let [creation, exit, kernel, user] = &mut times;
        // SAFETY: the child's live process handle, which `Child` owns and
        // keeps open, and four `FILETIME`-sized out-parameters this frame
        // owns (`FILETIME` is two `DWORD`s, the layout of an `i64`).
        let ok =
            unsafe { ffi::GetProcessTimes(child.as_raw_handle(), creation, exit, kernel, user) };
        (ok != 0).then(|| hundreds_of_ns(times[2] + times[3]))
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
        pub fn cpu_time(&self) -> Option<std::time::Duration> {
            None
        }
    }
    /// No process clock here: only output counts as progress.
    pub fn process_cpu_time(_: &std::process::Child) -> Option<std::time::Duration> {
        None
    }
    /// No job objects here, so nothing to create suspended for.
    pub fn create_suspended(_: &mut std::process::Command) {}
    pub fn resume(_: &std::process::Child) -> Result<(), String> {
        Ok(())
    }
}
