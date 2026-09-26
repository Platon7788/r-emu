//! The dump writer cannot hang a test binary, and cannot hang the gate
//! (wave 6 task G1). Four claims, each across real processes:
//!
//! 1. **A self-dump finishes while other threads load and unload DLLs.**
//!    Until G1 a test binary dumped itself, and the writer loads DLLs while
//!    every other thread of the process is suspended; one suspended inside
//!    the loader deadlocked it (`dump_fixture::write_self` has the stacks and
//!    the measurement). The child here runs four threads loading and freeing
//!    DLLs as fast as they can while its test thread writes forty dumps
//!    through `dump_fixture::write_dump`. It is killed once it stops making
//!    progress, so the old writer shows up here as a named failure, not as a
//!    hang.
//! 2. **A writer that cannot take the machine-wide mutex fails by name.**
//!    This process holds `Global\remu64-dump-writer`; a child asks for it
//!    with a four-second limit and must be refused with the sentence
//!    `could not take the dump-writer mutex within 4 s; held by another
//!    process`, naming this process as the holder — after saying, while it
//!    waited, that it was contention and not a hang.
//! 3. **An abandoned mutex is recognised and reported.** A child takes a
//!    private mutex of the same kind and exits holding it; this process then
//!    takes it and must be told it was abandoned, with the dead child's pid.
//! 4. **A helper stalled inside `MiniDumpWriteDump` is ended by its own
//!    watchdog** while this process — the one being dumped, deadline and all
//!    — is suspended, and the failure says so (G1 fix round 1).
//!
//! # Host requirements
//!
//! Windows on x86-64. `RDEX_REQUIRE_MINIDUMP_ORACLE=1` — the dump fixture's
//! own variable, which `cargo xtask gate` sets — turns a skip into a failure.
//!
//! # `unsafe`
//!
//! `rdex/src` stays `#![deny(unsafe_code)]`; `tests/` is a separate crate.

mod child_run;
mod dump_fixture;

/// The strict-mode variable. `cargo xtask gate` sets it.
const REQUIRE_MINIDUMP_ORACLE: &str = "RDEX_REQUIRE_MINIDUMP_ORACLE";

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_dump_writer_tests_need_a_windows_x86_64_host() {
    assert!(
        dump_fixture::skip_unless_windows_x64(REQUIRE_MINIDUMP_ORACLE),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use super::{REQUIRE_MINIDUMP_ORACLE, child_run, dump_fixture};
    use dump_fixture::writer_mutex;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    /// Which part a start of this binary plays; unset in the parent.
    const ROLE_ENV: &str = "RDEX_DUMP_WRITER_TEST_ROLE";
    /// The parent's pid, for the child that must name it as the holder.
    const PARENT_PID_ENV: &str = "RDEX_DUMP_WRITER_TEST_PARENT";
    /// The private mutex the abandonment test uses.
    const MUTEX_NAME_ENV: &str = "RDEX_DUMP_WRITER_TEST_MUTEX";

    fn role() -> Option<String> {
        std::env::var(ROLE_ENV).ok()
    }

    /// This binary again, running only `test` (by its full path), as `role`.
    fn this_binary_as(test: &str, role: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().expect("this test binary"));
        command
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(ROLE_ENV, role);
        command
    }

    fn finished(outcome: child_run::Outcome, what: &str) -> child_run::Finished {
        match outcome {
            child_run::Outcome::Finished(done) => {
                if let Some(text) = &done.pipes_left_open {
                    panic!("{what}: {text}");
                }
                done
            }
            child_run::Outcome::TimedOut { report, .. }
            | child_run::Outcome::WaitFailed { report, .. } => panic!("{what}: {report}"),
            child_run::Outcome::NotStarted(why) => panic!("{what}: {why}"),
        }
    }

    // =======================================================================
    // 1. A self-dump against a busy loader
    // =======================================================================

    /// How many dumps the child writes. The in-process writer this replaced
    /// hung within the first 25 in every one of three runs of the same load
    /// (the probe in `write_self`'s measurement).
    const STRESS_DUMPS: usize = 40;

    /// DLLs no test binary here has loaded, so every `LoadLibraryW` is a real
    /// load and every `FreeLibrary` a real unload — the loader's work queue is
    /// owned by one of these threads most of the time.
    const STRESS_DLLS: [&str; 4] = ["winhttp.dll", "wininet.dll", "dnsapi.dll", "netapi32.dll"];

    /// The loader-stress child's stall window: how long it may go with no
    /// CPU in its job and no output before it is killed as hung.
    ///
    /// **Above the helper's own timeout** (follow-up review F4). A helper
    /// that stalls inside the write leaves the child suspended and itself
    /// blocked, so neither shows progress; the helper's watchdog names that
    /// stall at [`writer_mutex::HELPER_WATCHDOG`] (270 s) and the child's
    /// [`writer_mutex::HELPER_TIMEOUT`] (300 s) backs it. The window sits a
    /// margin above both, so that named failure arrives first and this test
    /// quotes it rather than a bare "no progress". The `const` assertion
    /// below holds the relation, as `api_census.rs` holds its own.
    const LOADER_STRESS_STALL: Duration =
        Duration::from_secs(writer_mutex::HELPER_TIMEOUT.as_secs() + 120);

    const _: () = assert!(
        LOADER_STRESS_STALL.as_secs() >= writer_mutex::HELPER_TIMEOUT.as_secs() + 60
            && LOADER_STRESS_STALL.as_secs() >= writer_mutex::HELPER_WATCHDOG.as_secs() + 60,
        "the loader-stress child's stall window must sit a margin above the dump helper's watchdog and timeout, or a stalled helper is reported as a silent child instead of by its own name"
    );

    /// The wall-clock backstop behind [`LOADER_STRESS_STALL`] (follow-up
    /// review F2). This child's four loader threads spin by design, so its
    /// job's CPU always moves and a hang of its test thread that no inner
    /// bound covers is progress by the stall rule: only the backstop ends
    /// it. Thirty minutes rather than `child_run`'s default four hours: the
    /// slowest loaded run measured was 202 s (with 5 s of injected work per
    /// dump) and 183 s under the heaviest churn, so this is about ten times
    /// that, and a spinning hang here costs half an hour, not four.
    const LOADER_STRESS_BACKSTOP: Duration = Duration::from_secs(30 * 60);

    #[test]
    fn a_self_dump_while_other_threads_load_libraries_finishes() {
        if dump_fixture::skip_unless_windows_x64(REQUIRE_MINIDUMP_ORACLE) {
            return;
        }
        if role().as_deref() == Some("loader-stress") {
            return loader_stress();
        }
        // A stall window, not a deadline (task GATEFLAKE-A gate follow-up).
        // What this test must name is the deadlock the in-process writer had:
        // every loader thread suspended inside the loader, the writer waiting
        // on them, and no CPU anywhere in the child's job. A live child is
        // never silent and idle for long: its four loader threads spin, a
        // dump's helper runs in the same job, and a wait for the machine-wide
        // writer mutex prints a progress line every 30 s. It was a 180 s
        // wall-clock deadline, and under load that killed a child that had
        // 59.9 s of CPU in its job and was still writing its dumps (the merge
        // gate went red on it). The 30 s is the heartbeat: how often the
        // parent says, on its stderr, that the child is still running and
        // what it last printed.
        let done = finished(
            child_run::run_until_stalled(
                this_binary_as(
                    "host::a_self_dump_while_other_threads_load_libraries_finishes",
                    "loader-stress",
                ),
                "the loader-stress child",
                LOADER_STRESS_STALL,
                LOADER_STRESS_BACKSTOP,
                Duration::from_secs(30),
            ),
            "a self-dump deadlocked against the loader (or made no progress)",
        );
        assert!(
            done.status.success(),
            "the loader-stress child failed ({}):\n{}\n{}",
            done.status,
            done.stdout,
            done.stderr
        );
        let line = done
            .stdout
            .lines()
            // libtest prints `test <name> ... ` without a newline first.
            .find_map(|line| line.find("LOADER-STRESS:").map(|at| &line[at..]))
            .unwrap_or_else(|| {
                panic!(
                    "the loader-stress child passed without saying what it did:\n{}",
                    done.stdout
                )
            });
        eprintln!(
            "dump writer test: {line} (in {:.1} s)",
            done.elapsed.as_secs_f64()
        );
    }

    #[allow(non_snake_case)]
    mod loader {
        unsafe extern "system" {
            pub fn FreeLibrary(module: super::dump_fixture::Handle) -> i32;
        }
    }

    fn loader_stress() {
        // The one binary that churns the loader on purpose while it dumps:
        // its retried writes are counted and printed, not a failure.
        dump_fixture::tolerate_writer_retries();
        let stop = Arc::new(AtomicBool::new(false));
        let loads = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = STRESS_DLLS
            .iter()
            .map(|dll| {
                let stop = Arc::clone(&stop);
                let loads = Arc::clone(&loads);
                let name = dump_fixture::wide(dll);
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        // SAFETY: a NUL-terminated name; the module is freed
                        // exactly once when the load succeeded.
                        unsafe {
                            let module = dump_fixture::win32::LoadLibraryW(name.as_ptr());
                            if !module.is_null() {
                                loader::FreeLibrary(module);
                            }
                        }
                        loads.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        // Let the loaders get going before the first dump.
        while loads.load(Ordering::Relaxed) < 20 {
            std::thread::yield_now();
        }
        let directory = dump_fixture::dump_directory("rdex-dump-writer-test-");
        let path = directory.join("stress.dmp");
        for _ in 0..STRESS_DUMPS {
            dump_fixture::write_dump(&path, dump_fixture::MINIDUMP_NORMAL, Vec::new());
        }
        stop.store(true, Ordering::Relaxed);
        for thread in threads {
            thread.join().expect("a loader thread");
        }
        let _ = std::fs::remove_file(&path);
        println!(
            "LOADER-STRESS: {STRESS_DUMPS} dumps while {} threads made {} loads and unloads; {} write(s) retried",
            STRESS_DLLS.len(),
            loads.load(Ordering::Relaxed),
            dump_fixture::writer_retries()
        );
    }

    // =======================================================================
    // 4. A writer stalled inside MiniDumpWriteDump is ended by name
    // =======================================================================

    /// The stalled helper's watchdog, and how long it would otherwise stall.
    const STALL_WATCHDOG: Duration = Duration::from_secs(5);
    const STALL: Duration = Duration::from_secs(60);

    /// **A helper stuck inside the write is ended by its own watchdog, by
    /// name** (G1 fix round 1, #1). Run in this process directly, not in a
    /// child, because the claim is about the process being dumped: while the
    /// helper is inside `MiniDumpWriteDump` every thread here is suspended,
    /// the one waiting for the helper included, so no deadline kept here can
    /// fire. The helper sleeps 60 s in its first memory callback; its
    /// watchdog, told 5 s, must end it, which resumes this process, and the
    /// failure must name the watchdog — well before the 60 s the stall would
    /// otherwise take. The parent's own deadline is 120 s and plays no part.
    #[test]
    fn a_helper_stalled_inside_the_write_is_ended_by_its_watchdog() {
        if dump_fixture::skip_unless_windows_x64(REQUIRE_MINIDUMP_ORACLE) {
            return;
        }
        let directory = dump_fixture::dump_directory("rdex-dump-writer-test-");
        let path = directory.join(format!("stalled-{}.dmp", std::process::id()));
        let (outcome, helper) = dump_fixture::write_dump_stalled(
            &path,
            STALL_WATCHDOG,
            STALL,
            Duration::from_secs(120),
        );
        let _ = std::fs::remove_file(&path);
        let message = match outcome {
            Ok(()) => panic!(
                "a helper told to stall {STALL:?} inside MiniDumpWriteDump with a {STALL_WATCHDOG:?} watchdog finished the dump after {helper:?}: the watchdog did not fire"
            ),
            Err(message) => message,
        };
        assert!(
            message.contains("its own watchdog ended it inside MiniDumpWriteDump")
                && message.contains("MiniDumpWriteDump did not return within 5 s"),
            "the failure must name the helper's watchdog: {message}"
        );
        // The helper's own time, from its spawn, not the time around the
        // call (task GATEFLAKE-A fix round 1, I1): that also held the wait
        // for the writer locks, which another test of this binary or another
        // lane's dump oracle can hold for as long as its write takes, and a
        // busy machine turned a watchdog that fired on time red. The bound
        // is structural rather than a fraction: a helper that sat out its
        // stall ran at least `STALL`, so one that ended before `STALL` was
        // ended by something else, and the message above says it was the
        // watchdog.
        let helper = helper.expect("the helper was started, since it reported its watchdog");
        assert!(
            helper < STALL,
            "the helper ran {helper:?}, the whole {STALL:?} stall: the watchdog did not end it early"
        );
        eprintln!("dump writer test: stalled helper ended after {helper:.1?}: {message}");
    }

    // =======================================================================
    // 2. A contended mutex fails by name
    // =======================================================================

    /// The child's limit, and the sentence it must be refused with.
    const CONTENDER_LIMIT: Duration = Duration::from_secs(4);
    const REFUSAL: &str =
        "could not take the dump-writer mutex within 4 s; held by another process";

    #[test]
    fn a_writer_that_cannot_take_the_mutex_fails_by_name() {
        if dump_fixture::skip_unless_windows_x64(REQUIRE_MINIDUMP_ORACLE) {
            return;
        }
        if role().as_deref() == Some("contender") {
            return contender();
        }
        // The real mutex, taken the way every writer takes it — this may wait
        // behind another lane's dump, which is the mutex working.
        let (_held, _) = writer_mutex::take(writer_mutex::NAME, writer_mutex::TIMEOUT)
            .unwrap_or_else(|message| panic!("{message}"));
        let mut command = this_binary_as(
            "host::a_writer_that_cannot_take_the_mutex_fails_by_name",
            "contender",
        );
        command.env(PARENT_PID_ENV, std::process::id().to_string());
        let done = finished(
            child_run::run(
                command,
                "the contender child",
                Duration::from_secs(120),
                Duration::from_secs(30),
            ),
            "the contender child did not finish",
        );
        assert!(
            done.status.success(),
            "the contender child failed ({}):\n{}\n{}",
            done.status,
            done.stdout,
            done.stderr
        );
        let refusal = done
            .stdout
            .lines()
            // libtest prints `test <name> ... ` without a newline first.
            .find_map(|line| line.split_once("CONTENDER: ").map(|(_, rest)| rest))
            .unwrap_or_else(|| panic!("the contender reported no refusal:\n{}", done.stdout));
        assert!(refusal.starts_with(REFUSAL), "{refusal}");
        let progress = done.stderr.matches("contention, not a hang").count();
        assert!(
            progress >= 2,
            "a four-second wait with one-second progress must say it is waiting at least twice before it gives up; it said so {progress} time(s):\n{}",
            done.stderr
        );
        assert!(
            done.elapsed >= CONTENDER_LIMIT,
            "the child gave up after {:?}, before its limit of {CONTENDER_LIMIT:?}",
            done.elapsed
        );
        eprintln!(
            "dump writer test: refused by name after {:.1} s: {refusal}",
            done.elapsed.as_secs_f64()
        );
    }

    fn contender() {
        let parent: u32 = std::env::var(PARENT_PID_ENV)
            .expect("the parent passes its pid")
            .parse()
            .expect("a pid");
        let outcome = writer_mutex::take_with(
            writer_mutex::NAME,
            CONTENDER_LIMIT,
            Duration::from_secs(1),
            Duration::from_secs(1),
        );
        let message = match outcome {
            Ok(_) => panic!("the parent holds the dump-writer mutex, yet a child took it"),
            Err(message) => message,
        };
        assert!(
            message.starts_with(REFUSAL),
            "the refusal must start with the fixed sentence; it was: {message}"
        );
        assert!(
            message.contains(&format!("pid {parent} ")),
            "the refusal must name the holder, pid {parent}: {message}"
        );
        println!("CONTENDER: {message}");
    }

    // =======================================================================
    // 3. An abandoned mutex is recognised
    // =======================================================================

    #[test]
    fn an_abandoned_mutex_is_taken_and_reported() {
        if dump_fixture::skip_unless_windows_x64(REQUIRE_MINIDUMP_ORACLE) {
            return;
        }
        if role().as_deref() == Some("abandoner") {
            return abandoner();
        }
        // A private name: another lane cannot take this one first and
        // receive the abandonment meant for this test.
        let name = format!(
            r"Global\remu64-dump-writer-abandon-test-{}",
            std::process::id()
        );
        // Keep the mutex object alive across the child's death. A named
        // object dies with its last handle, so if the child's were the only
        // one, its exit would destroy the mutex and the next `take` would
        // create a fresh one — Clean, not abandoned. Measured: that is what
        // the first draft of this test saw. On a real machine the other
        // lanes' waiters are what keep it open.
        let _keepalive =
            writer_mutex::Opened::new(&name).unwrap_or_else(|message| panic!("{message}"));
        let mut command = this_binary_as(
            "host::an_abandoned_mutex_is_taken_and_reported",
            "abandoner",
        );
        command.env(MUTEX_NAME_ENV, &name);
        let done = finished(
            child_run::run(
                command,
                "the abandoner child",
                Duration::from_secs(120),
                Duration::from_secs(30),
            ),
            "the abandoner child did not finish",
        );
        assert!(
            done.status.success() && done.stdout.contains("ABANDONER: exiting while holding"),
            "the abandoner child did not take the mutex and exit ({}):\n{}\n{}",
            done.status,
            done.stdout,
            done.stderr
        );
        let (guard, taken) = writer_mutex::take(&name, Duration::from_secs(30))
            .unwrap_or_else(|message| panic!("{message}"));
        let previous = match taken {
            writer_mutex::Taken::Abandoned { previous_holder } => previous_holder,
            writer_mutex::Taken::Clean => panic!(
                "pid {} exited holding {name}, yet it was taken as if released",
                done.pid
            ),
        };
        let previous = previous.unwrap_or_else(|| {
            panic!(
                "the abandoned mutex's holder record is gone, so the dead holder cannot be named"
            )
        });
        assert!(
            previous.contains(&format!("pid {} ", done.pid)),
            "the abandonment must name the process that died holding it, pid {}: {previous}",
            done.pid
        );
        drop(guard);
        eprintln!("dump writer test: abandoned by {previous}");
    }

    fn abandoner() {
        let name = std::env::var(MUTEX_NAME_ENV).expect("the parent names the mutex");
        let (guard, taken) = writer_mutex::take(&name, Duration::from_secs(30))
            .unwrap_or_else(|message| panic!("{message}"));
        assert_eq!(taken, writer_mutex::Taken::Clean, "a fresh private mutex");
        // Neither released nor dropped: the process ends owning it, which is
        // what makes the next wait on it return WAIT_ABANDONED.
        std::mem::forget(guard);
        println!("ABANDONER: exiting while holding {name}");
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
        std::process::exit(0);
    }
}
