//! One test run per machine: the host-wide lock (task GATELOCK).
//!
//! # Why
//!
//! Several worktrees run `cargo xtask gate` on one machine. While their test
//! runs overlap, a test that measures the host can go red for load alone:
//! on 2026-10-16 `pointer_tables_budget_test` read 16.1x against a 16x limit
//! beside a second gate (solo, 4.8-5.3x), and `cross_capture_host_oracle`
//! excused 2,472 differing bytes against a cap of 2,048. A controller rule,
//! "one gate at a time", is forgotten, so the lock is mechanical: an
//! exclusive OS file lock on one machine-wide path, taken by the gate around
//! each test *run* (never around compiling), by `cargo xtask bench` around
//! its measurement, and by `cargo xtask host-lock -- <cmd>` around anything.
//!
//! # The lock
//!
//! [`std::fs::File::lock`] (`LockFileEx` on Windows), so no `unsafe`. The OS
//! drops the lock with the last handle when the process dies, however it
//! dies, so a crash leaves no stale lock: there is nothing to clean up and
//! no timeout to guess. A waiter waits until it gets the lock or is
//! interrupted; nothing proceeds silently after a while.
//!
//! # The sidecar
//!
//! A Windows file lock is mandatory: a waiter cannot read the bytes of the
//! file another process holds locked. So the holder writes who it is beside
//! the lock, in `<lock>.holder` ([`Holder`]), and deletes it *before* it
//! releases the lock — the other order would let it delete the next holder's
//! sidecar. A crashed holder leaves its sidecar behind; the next holder
//! overwrites it. A waiter that finds no readable sidecar says so rather
//! than naming nobody.
//!
//! # Nesting
//!
//! `cargo xtask host-lock -- cargo xtask bench` would wait on itself
//! forever. The holder therefore marks every child it starts with
//! [`HELD_ENV`] naming the path it holds, and a process that finds its own
//! lock path there takes nothing and says so. Only a path equal to its own
//! counts, so a test pointing [`LOCK_ENV`] at a scratch path still contends
//! for real inside a gate that holds the machine's lock.

use crate::util::workspace_root;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Overrides the lock's path, for tests.
pub(crate) const LOCK_ENV: &str = "REMU64_HOST_LOCK";
/// Set by a holder on every child it starts: the path it holds.
pub(crate) const HELD_ENV: &str = "REMU64_HOST_LOCK_HELD";
/// How often a waiter says it is still waiting, after the first line.
pub(crate) const REPORT_EVERY: Duration = Duration::from_secs(60);
/// How often a waiter tries the lock again.
const POLL: Duration = Duration::from_millis(200);

/// The machine-wide lock's path, and why it is that one.
///
/// `%ProgramData%\remu64\host.lock` first: ProgramData is one directory for
/// the whole machine, every account's processes see the same file, and that
/// is the scope of the problem — the load another *session* puts on the CPU
/// does not care which account started it. `%LOCALAPPDATA%` is per account,
/// so it is only the fallback for a host where ProgramData cannot be written,
/// and the line [`acquire`] prints names the path in use, so two sessions
/// that fell to different paths are visible rather than silently unlocked.
/// `TEMP` is not a candidate at all: it is set per session (`D:\w8t` here,
/// something else elsewhere), and a lock nobody else looks at excludes
/// nothing.
pub(crate) fn lock_path() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os(LOCK_ENV).filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    let mut tried = Vec::new();
    for var in ["ProgramData", "LOCALAPPDATA"] {
        let Some(root) = std::env::var_os(var).filter(|p| !p.is_empty()) else {
            tried.push(format!("%{var}% is not set"));
            continue;
        };
        let path = Path::new(&root).join("remu64").join("host.lock");
        match open_lock_file(&path) {
            Ok(_) => return Ok(path),
            Err(why) => tried.push(format!("{}: {why}", path.display())),
        }
    }
    Err(format!(
        "no machine-wide place for the host lock: {}. Set {LOCK_ENV} to a path every session on this host uses.",
        tried.join("; ")
    ))
}

/// Opens (creating) the lock file. Read and write where it may; read only
/// where another account created it — `LockFileEx` needs either right, not
/// both.
fn open_lock_file(path: &Path) -> std::io::Result<File> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
    {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            OpenOptions::new().read(true).open(path)
        }
        other => other,
    }
}

/// The sidecar's path: `<lock>.holder`.
pub(crate) fn sidecar_path(lock: &Path) -> PathBuf {
    let mut name = lock.as_os_str().to_owned();
    name.push(".holder");
    PathBuf::from(name)
}

/// Who holds the lock, as the holder's sidecar says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Holder {
    pub(crate) pid: u32,
    pub(crate) worktree: String,
    /// Seconds since the Unix epoch.
    pub(crate) since: u64,
    pub(crate) step: String,
}

impl Holder {
    /// The sidecar's text: one `key=value` per line.
    pub(crate) fn render(&self) -> String {
        format!(
            "pid={}\nworktree={}\nsince={}\nstep={}\n",
            self.pid,
            self.worktree,
            self.since,
            self.step.replace('\n', " ")
        )
    }

    /// The sidecar read back; `None` for anything that is not a whole one.
    pub(crate) fn parse(text: &str) -> Option<Holder> {
        let field = |key: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
                .map(str::to_string)
        };
        Some(Holder {
            pid: field("pid")?.parse().ok()?,
            worktree: field("worktree")?,
            since: field("since")?.parse().ok()?,
            step: field("step")?,
        })
    }

    /// The holder as a waiter names it.
    pub(crate) fn describe(&self) -> String {
        format!(
            "pid {} (worktree {}, step `{}`, since {})",
            self.pid,
            self.worktree,
            self.step,
            utc(self.since)
        )
    }
}

/// `secs` since the epoch as `YYYY-MM-DD HH:MM:SS UTC` (Howard Hinnant's
/// days-to-civil; std has no calendar and xtask takes no dependency).
pub(crate) fn utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rem / 3_600,
        rem / 60 % 60,
        rem % 60
    )
}

/// The line a waiter prints: the lock, who holds it, and the wait so far.
pub(crate) fn waiting_line(lock: &Path, holder: Option<&Holder>, waited: Duration) -> String {
    let who = match holder {
        Some(holder) => holder.describe(),
        None => format!(
            "a holder that has not named itself (no readable sidecar at {})",
            sidecar_path(lock).display()
        ),
    };
    format!(
        "host-lock: waiting for {}, held by {who}; waited {}s so far",
        lock.display(),
        waited.as_secs()
    )
}

/// A held host lock. Dropping it deletes the sidecar, then releases the lock.
pub(crate) struct HostLock {
    /// `None` when a parent holds this path ([`HELD_ENV`]).
    file: Option<File>,
    path: PathBuf,
    /// How long [`acquire`] waited for it.
    pub(crate) waited: Duration,
}

impl HostLock {
    /// Marks `command` as started under this lock, so a nested taker of the
    /// same path does not wait on its own parent.
    pub(crate) fn mark(&self, command: &mut Command) {
        command.env(HELD_ENV, &self.path);
    }
}

impl Drop for HostLock {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            // Before the release: after it, the sidecar may be the next
            // holder's.
            let _ = std::fs::remove_file(sidecar_path(&self.path));
            let _ = file.unlock();
        }
    }
}

/// Takes the host lock for `step`, waiting as long as it takes, and printing
/// who holds it at once and every [`REPORT_EVERY`] after. `Err` only when
/// the lock cannot be placed or the OS refuses it — never because the wait
/// was long.
pub(crate) fn acquire(step: &str) -> Result<HostLock, String> {
    let path = lock_path()?;
    acquire_at(&path, step, REPORT_EVERY)
}

pub(crate) fn acquire_at(path: &Path, step: &str, every: Duration) -> Result<HostLock, String> {
    if std::env::var_os(HELD_ENV).is_some_and(|held| Path::new(&held) == path) {
        eprintln!(
            "host-lock: {} is held by a parent of this process ({HELD_ENV}); not taken again",
            path.display()
        );
        return Ok(HostLock {
            file: None,
            path: path.to_path_buf(),
            waited: Duration::ZERO,
        });
    }
    let file = open_lock_file(path)
        .map_err(|e| format!("cannot open the host lock {}: {e}", path.display()))?;
    let started = Instant::now();
    let mut reported: Option<Instant> = None;
    loop {
        match file.try_lock() {
            Ok(()) => break,
            Err(TryLockError::WouldBlock) => {
                if reported.is_none_or(|at| at.elapsed() >= every) {
                    let holder = std::fs::read_to_string(sidecar_path(path))
                        .ok()
                        .and_then(|text| Holder::parse(&text));
                    eprintln!("{}", waiting_line(path, holder.as_ref(), started.elapsed()));
                    reported = Some(Instant::now());
                }
                std::thread::sleep(POLL);
            }
            Err(TryLockError::Error(e)) => {
                return Err(format!(
                    "the OS refused the host lock {}: {e}",
                    path.display()
                ));
            }
        }
    }
    let waited = started.elapsed();
    let holder = Holder {
        pid: std::process::id(),
        worktree: workspace_root().display().to_string(),
        since: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        step: step.to_string(),
    };
    if let Err(e) = std::fs::write(sidecar_path(path), holder.render()) {
        eprintln!(
            "host-lock: note: could not write the sidecar {} ({e}); a waiter will not know who holds the lock",
            sidecar_path(path).display()
        );
    }
    eprintln!(
        "host-lock: holding {} for `{step}` after waiting {:.1}s",
        path.display(),
        waited.as_secs_f64()
    );
    Ok(HostLock {
        file: Some(file),
        path: path.to_path_buf(),
        waited,
    })
}

/// `cargo xtask host-lock -- <cmd> [args]`: runs `cmd` under the lock with
/// inherited stdio, and exits with its code.
pub(crate) fn run_host_lock(args: &[String]) -> std::process::ExitCode {
    let args = match args.first().map(String::as_str) {
        Some("--") => &args[1..],
        _ => args,
    };
    let Some((program, rest)) = args.split_first() else {
        eprintln!("usage: cargo xtask host-lock -- <command> [args...]");
        return std::process::ExitCode::from(2);
    };
    let step = format!("host-lock: {}", args.join(" "));
    let lock = match acquire(&step) {
        Ok(lock) => lock,
        Err(why) => {
            eprintln!("xtask: {why}");
            return std::process::ExitCode::from(1);
        }
    };
    let mut command = Command::new(program);
    command.args(rest);
    lock.mark(&mut command);
    let held = Instant::now();
    let status = command.status();
    eprintln!(
        "host-lock: `{}` held the lock {:.1}s after waiting {:.1}s for it",
        args.join(" "),
        held.elapsed().as_secs_f64(),
        lock.waited.as_secs_f64()
    );
    drop(lock);
    match status {
        Ok(status) if status.success() => std::process::ExitCode::SUCCESS,
        Ok(status) => {
            std::process::ExitCode::from(crate::util::exit_code_byte(status.code().unwrap_or(1)))
        }
        Err(e) => {
            eprintln!("xtask: could not launch `{program}`: {e}");
            std::process::ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sidecar_reads_back_what_it_wrote() {
        let holder = Holder {
            pid: 4242,
            worktree: r"D:\wgl".into(),
            since: 1_792_238_400,
            step: "gate: test".into(),
        };
        assert_eq!(Holder::parse(&holder.render()), Some(holder.clone()));
        assert_eq!(Holder::parse("pid=1\nworktree=x\n"), None, "partial");
        assert_eq!(Holder::parse(""), None);
        let line = waiting_line(
            Path::new(r"C:\l\host.lock"),
            Some(&holder),
            Duration::from_secs(61),
        );
        assert_eq!(
            line,
            r"host-lock: waiting for C:\l\host.lock, held by pid 4242 (worktree D:\wgl, step `gate: test`, since 2026-10-17 12:00:00 UTC); waited 61s so far"
        );
        let nobody = waiting_line(Path::new("h.lock"), None, Duration::ZERO);
        assert!(
            nobody.contains("has not named itself") && nobody.contains("h.lock.holder"),
            "{nobody}"
        );
    }

    #[test]
    fn the_calendar_is_the_civil_one() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(utc(1_792_238_400 + 3_661), "2026-10-17 13:01:01 UTC");
    }
}
