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
//! [`std::fs::File::try_lock`] (`LockFileEx` on Windows), so the lock itself
//! needs no `unsafe`. The OS drops the lock with the last handle when the
//! process dies, however it dies, so a crash leaves no stale *lock* (the
//! sidecar below can be left stale). A waiter waits until it gets the lock
//! or is interrupted; nothing proceeds silently after a while.
//!
//! **The holder's work dies with it** (fix round 1, I3). Before it holds,
//! the holder joins a kill-on-close job ([`crate::job`]), so a holder killed
//! by its pid alone takes its `cargo test` and test binaries with it rather
//! than ending the exclusion while they run on.
//!
//! # The sidecar
//!
//! A Windows file lock is mandatory: a waiter cannot read the bytes of the
//! file another process holds locked. So the holder writes who it is beside
//! the lock, in `<lock>.holder` ([`Holder`]), and deletes it *before* it
//! releases the lock — the other order would let it delete the next holder's
//! sidecar. A crashed holder leaves its sidecar behind; the next holder
//! overwrites it. A waiter that finds no readable sidecar says so rather
//! than naming nobody. Across accounts (M3): the lock opens read-only for an
//! account that did not create it, but the sidecar does not, so another
//! account's crashed holder leaves a sidecar this account cannot replace,
//! and its waiters name the dead holder until that account's next holder
//! overwrites it. On this one-account host that does not arise.
//!
//! # Nesting
//!
//! `cargo xtask host-lock -- cargo xtask bench` would wait on itself
//! forever. The holder therefore marks every child it starts with
//! [`HELD_ENV`] naming the path it holds. The claim is **checked, not
//! trusted** (fix round 1, I2): a taker always tries the lock first. If it
//! gets it, nobody held it — the claim was stale (a value leaked into a
//! shell, an orphan of a dead holder) — and it keeps the lock as any holder
//! does and says so. Only if the lock is busy *and* the claim names this
//! very path (compared without regard to case or slash direction, M1) does
//! it proceed as its parent's child. A claim on another path claims nothing,
//! so a test pointing [`LOCK_ENV`] at a scratch path still contends for real
//! inside a gate that holds the machine's lock. The claim is
//! `<path>|<holder pid>` (fix round 2, m5), and a busy lock is taken as the
//! parent's only when the holder's own sidecar names that pid: a value
//! copied by hand while an *unrelated* holder holds the path is foreign,
//! and the taker waits. What remains is pid reuse together with a value
//! copied during that very holder's life. The pass line says "held by a
//! parent" for a nested run, never "waited 0.0s".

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
/// so it is the fallback **only when ProgramData refuses permission** (fix
/// round 1, I4); any other failure there is a refusal by name, because a
/// lock taken somewhere no other session looks excludes nothing. Which lock
/// was held, and why if it is not the default, is in the gate's pass line
/// ([`Origin`]). `TEMP` is not a candidate at all: it is set per session
/// (`D:\w8t` here, something else elsewhere).
pub(crate) fn lock_path() -> Result<(PathBuf, Origin), String> {
    if let Some(path) = std::env::var_os(LOCK_ENV).filter(|p| !p.is_empty()) {
        return Ok((PathBuf::from(path), Origin::Override));
    }
    let root = |var: &str| {
        std::env::var_os(var)
            .filter(|p| !p.is_empty())
            .map(|root| Path::new(&root).join("remu64").join("host.lock"))
            .ok_or_else(|| {
                format!(
                    "%{var}% is not set, so there is no machine-wide place for the host lock. Set {LOCK_ENV} to a path every session on this host uses."
                )
            })
    };
    let machine = root("ProgramData")?;
    let denied = match open_lock_file(&machine) {
        Ok(_) => return Ok((machine, Origin::Default)),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            format!("{} refused permission ({e})", machine.display())
        }
        Err(e) => {
            return Err(format!(
                "cannot place the host lock at {}: {e}. Only a refusal of permission falls back to %LOCALAPPDATA%; fix the path, or set {LOCK_ENV} to a path every session on this host uses.",
                machine.display()
            ));
        }
    };
    let account = root("LOCALAPPDATA")?;
    open_lock_file(&account).map_err(|e| {
        format!(
            "no place for the host lock: {denied}, and the fallback {} failed: {e}",
            account.display()
        )
    })?;
    Ok((account, Origin::Fallback(denied)))
}

/// Why the lock is at the path it is at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Origin {
    /// `%ProgramData%\remu64\host.lock`: the machine's lock.
    Default,
    /// [`LOCK_ENV`] chose it: private to whoever else sets the same value.
    Override,
    /// `%LOCALAPPDATA%`, because ProgramData refused permission (the reason).
    Fallback(String),
}

impl Origin {
    /// The suffix the pass line carries after the path: nothing for the
    /// machine's lock.
    pub(crate) fn suffix(&self) -> String {
        match self {
            Origin::Default => String::new(),
            Origin::Override => format!(" ({LOCK_ENV} override)"),
            Origin::Fallback(why) => format!(" (fallback: {why})"),
        }
    }
}

/// Whether two spellings name the same lock file, as Windows compares
/// paths: without regard to case or slash direction (M1). A nested taker
/// whose path is spelled differently from its parent's would otherwise
/// wait on its parent forever.
pub(crate) fn same_lock_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().replace('/', "\\").to_lowercase();
    norm(a) == norm(b)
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
    origin: Origin,
    /// The pid of the process that holds the OS lock: this one, or for a
    /// nested taker its holder's, passed on in its children's claim (m5).
    holder_pid: u32,
    /// How long [`acquire`] waited for it.
    pub(crate) waited: Duration,
}

/// What a test run's lock was, for the gate's pass line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockInfo {
    pub(crate) path: PathBuf,
    pub(crate) origin: Origin,
    /// A parent held it ([`HELD_ENV`] checked against a busy lock).
    pub(crate) by_parent: bool,
}

impl HostLock {
    /// Marks `command` as started under this lock, so a nested taker of the
    /// same path does not wait on its own parent.
    pub(crate) fn mark(&self, command: &mut Command) {
        let mut claim = self.path.clone().into_os_string();
        claim.push(format!("|{}", self.holder_pid));
        command.env(HELD_ENV, claim);
    }

    /// Which lock this is, and whether a parent holds it.
    pub(crate) fn info(&self) -> LockInfo {
        LockInfo {
            path: self.path.clone(),
            origin: self.origin.clone(),
            by_parent: self.file.is_none(),
        }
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
    let (path, origin) = lock_path()?;
    acquire_at(&path, origin, step, REPORT_EVERY)
}

pub(crate) fn acquire_at(
    path: &Path,
    origin: Origin,
    step: &str,
    every: Duration,
) -> Result<HostLock, String> {
    // The claim on this path, if there is one, and the holder pid it names.
    let claim: Option<Option<u32>> = std::env::var_os(HELD_ENV)
        .map(|held| parse_claim(&held.to_string_lossy()))
        .filter(|(held, _)| same_lock_path(held, path))
        .map(|(_, pid)| pid);
    let file = open_lock_file(path)
        .map_err(|e| format!("cannot open the host lock {}: {e}", path.display()))?;
    let started = Instant::now();
    let mut reported: Option<Instant> = None;
    let mut said_foreign = false;
    loop {
        match file.try_lock() {
            Ok(()) => {
                if claim.is_some() {
                    eprintln!(
                        "host-lock: {HELD_ENV} names {} but nobody held it: the claim was stale (an orphan of a dead holder, or a value left in a shell); taking the lock",
                        path.display()
                    );
                }
                break;
            }
            Err(TryLockError::WouldBlock) if claim.is_some() => {
                // m5: the claim is the parent's only if it names the pid
                // the holder's own sidecar names.
                let holder = std::fs::read_to_string(sidecar_path(path))
                    .ok()
                    .and_then(|text| Holder::parse(&text));
                match claim_is_the_holders(claim.flatten(), holder.as_ref()) {
                    Ok(holder_pid) => {
                        eprintln!(
                            "host-lock: {} is held by a parent of this process (pid {holder_pid}, named by {HELD_ENV} and by the sidecar); not taken again",
                            path.display()
                        );
                        return Ok(HostLock {
                            file: None,
                            path: path.to_path_buf(),
                            origin,
                            holder_pid,
                            waited: Duration::ZERO,
                        });
                    }
                    Err(why) => {
                        if !said_foreign {
                            eprintln!(
                                "host-lock: {HELD_ENV} names {} but is not its holder's claim ({why}): treated as foreign, waiting",
                                path.display()
                            );
                            said_foreign = true;
                        }
                        if reported.is_none_or(|at| at.elapsed() >= every) {
                            eprintln!("{}", waiting_line(path, holder.as_ref(), started.elapsed()));
                            reported = Some(Instant::now());
                        }
                        std::thread::sleep(POLL);
                    }
                }
            }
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
    // Before any locked work starts: from here on, everything this process
    // starts dies with it (I3). A host that refuses is refused by name, as
    // a lock that cannot hold its work would end the exclusion early.
    if let Err(why) = crate::job::contain_this_process() {
        let _ = file.unlock();
        return Err(format!(
            "took the host lock {} but could not put this process in a kill-on-close job ({why}); without it a holder killed by its pid would leave its tests running unlocked",
            path.display()
        ));
    }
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
        "host-lock: holding {}{} for `{step}` after waiting {:.1}s",
        path.display(),
        origin.suffix(),
        waited.as_secs_f64()
    );
    Ok(HostLock {
        file: Some(file),
        path: path.to_path_buf(),
        origin,
        holder_pid: std::process::id(),
        waited,
    })
}

/// A [`HELD_ENV`] value: `<path>|<holder pid>` (fix round 2, m5), or a bare
/// path — round 1's whole claim, and what a value copied from a log gives.
pub(crate) fn parse_claim(value: &str) -> (PathBuf, Option<u32>) {
    match value.rsplit_once('|') {
        Some((path, pid)) if pid.parse::<u32>().is_ok() => (PathBuf::from(path), pid.parse().ok()),
        _ => (PathBuf::from(value), None),
    }
}

/// Whether a claim on this path is its holder's: `Ok(pid)` when the claim
/// names a pid and the sidecar names the same one; `Err(why)` otherwise.
/// A bare claim names nobody, so it is never the holder's. A claim with a
/// pid when the sidecar cannot be read is trusted with that pid: the holder
/// writes its sidecar before it starts any child, so an unreadable one
/// means the write failed (the holder printed a note), and waiting on it
/// would hang a nested taker on its own parent forever.
pub(crate) fn claim_is_the_holders(
    claim_pid: Option<u32>,
    sidecar: Option<&Holder>,
) -> Result<u32, String> {
    match (claim_pid, sidecar) {
        (None, _) => Err("it names no holder pid".into()),
        (Some(pid), Some(holder)) if holder.pid == pid => Ok(pid),
        (Some(pid), Some(holder)) => Err(format!(
            "it names pid {pid}, the sidecar names pid {}",
            holder.pid
        )),
        (Some(pid), None) => {
            eprintln!(
                "host-lock: note: no readable sidecar to check the claim's pid {pid} against; trusting it"
            );
            Ok(pid)
        }
    }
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

    /// M1: a nested taker compares its parent's claim as Windows compares
    /// paths, so a claim spelled in other case or with forward slashes is
    /// still its parent's, and a different file is not.
    #[test]
    fn a_held_claim_is_compared_without_case_or_slash_direction() {
        let lock = Path::new(r"C:\ProgramData\remu64\host.lock");
        assert!(same_lock_path(
            lock,
            Path::new("c:/programdata/REMU64/Host.lock")
        ));
        assert!(same_lock_path(lock, lock));
        assert!(!same_lock_path(
            lock,
            Path::new(r"C:\ProgramData\remu64\other.lock")
        ));
        assert!(!same_lock_path(
            lock,
            Path::new(r"D:\ProgramData\remu64\host.lock")
        ));
    }

    /// m5: the claim carries its holder's pid, and only a claim whose pid
    /// the sidecar names is the parent's.
    #[test]
    fn a_claim_is_its_holders_only_when_the_sidecar_names_its_pid() {
        let lock = r"C:\ProgramData\remu64\host.lock";
        assert_eq!(
            parse_claim(&format!("{lock}|4242")),
            (PathBuf::from(lock), Some(4242))
        );
        assert_eq!(parse_claim(lock), (PathBuf::from(lock), None));
        assert_eq!(
            parse_claim(r"D:\a|b\host.lock"),
            (PathBuf::from(r"D:\a|b\host.lock"), None)
        );
        let holder = Holder {
            pid: 4242,
            worktree: r"D:\wgl".into(),
            since: 0,
            step: "gate: test".into(),
        };
        assert_eq!(claim_is_the_holders(Some(4242), Some(&holder)), Ok(4242));
        assert!(claim_is_the_holders(Some(1), Some(&holder)).is_err());
        assert!(claim_is_the_holders(None, Some(&holder)).is_err());
        assert!(claim_is_the_holders(None, None).is_err());
        assert_eq!(claim_is_the_holders(Some(7), None), Ok(7));
    }

    /// I4: the pass line marks a lock that is not the machine's.
    #[test]
    fn a_lock_that_is_not_the_machines_says_why() {
        assert_eq!(Origin::Default.suffix(), "");
        assert_eq!(Origin::Override.suffix(), " (REMU64_HOST_LOCK override)");
        assert_eq!(
            Origin::Fallback("C:\\ProgramData\\remu64\\host.lock refused permission".into())
                .suffix(),
            " (fallback: C:\\ProgramData\\remu64\\host.lock refused permission)"
        );
    }

    #[test]
    fn the_calendar_is_the_civil_one() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(utc(1_792_238_400 + 3_661), "2026-10-17 13:01:01 UTC");
    }
}
