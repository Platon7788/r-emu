//! The host lock between real processes (task GATELOCK): two `cargo xtask
//! host-lock` processes contend for one scratch lock path. The second waits,
//! names the first in its waiting line, and proceeds when the first exits —
//! and when the first is killed, the crash case, because the OS releases a
//! dead process's lock, and the first's command dies with it (fix round 1,
//! I3: the holder's children are in a kill-on-close job). A nested taker of
//! the path its parent holds does not wait on itself; a stale or foreign
//! `REMU64_HOST_LOCK_HELD` takes nothing for granted (fix round 1, I2, M2).
//! The fallback from ProgramData happens on a refusal of permission only
//! (fix round 1, I4).
//!
//! The command each holds is this test binary itself, re-run on the ignored
//! [`helper_holds_until_released`]: it says it started by writing its pid to
//! a file, and exits when another file appears (or after two minutes, so an
//! orphan never outlives the run).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const XTASK: &str = env!("CARGO_BIN_EXE_xtask");
const READY: &str = "GATELOCK_HELPER_READY";
const RELEASE: &str = "GATELOCK_HELPER_RELEASE";
const HELD: &str = "REMU64_HOST_LOCK_HELD";

/// A scratch directory under TEMP, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("xtask-gl-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `cargo xtask host-lock -- <this binary> helper`, on `lock`, its stderr
/// to `<tag>.err`, with `env` set on top (an empty value removes the
/// variable).
fn host_lock(scratch: &Scratch, lock: &Path, tag: &str, env: &[(&str, OsString)]) -> Child {
    let mut command = Command::new(XTASK);
    command
        .args(["host-lock", "--"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "helper_holds_until_released",
            "--ignored",
            "--quiet",
        ])
        .env("REMU64_HOST_LOCK", lock)
        .env_remove(HELD)
        .env(READY, scratch.path(&format!("{tag}.ready")))
        .env(RELEASE, scratch.path(&format!("{tag}.release")))
        .stdout(Stdio::null())
        .stderr(fs::File::create(scratch.path(&format!("{tag}.err"))).unwrap());
    for (key, value) in env {
        if value.is_empty() {
            command.env_remove(key);
        } else {
            command.env(key, value);
        }
    }
    command.spawn().unwrap()
}

fn wait_for(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < within, "{what}: not within {within:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

/// Whether a process with this pid is alive, by `tasklist` (a query; it
/// stops nothing).
fn alive(pid: u32) -> bool {
    let output = Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).contains(&format!("\"{pid}\""))
}

/// Starts A and waits until it holds the lock; starts B and waits until it
/// says it is waiting. Returns both, B's waiting line checked.
fn contend(
    scratch: &Scratch,
    a_env: &[(&str, OsString)],
    b_env: &[(&str, OsString)],
) -> (Child, Child) {
    let lock = scratch.path("host.lock");
    let mut a = host_lock(scratch, &lock, "a", a_env);
    wait_for(
        "A holds the lock and starts its command",
        Duration::from_secs(60),
        || {
            if let Some(status) = a.try_wait().unwrap() {
                panic!(
                    "A exited with {status} before its command started:\n{}",
                    read(&scratch.path("a.err"))
                );
            }
            !read(&scratch.path("a.ready")).is_empty()
        },
    );
    fs::write(scratch.path("b.release"), "").unwrap();
    let mut b = host_lock(scratch, &lock, "b", b_env);
    wait_for("B prints its waiting line", Duration::from_secs(30), || {
        if let Some(status) = b.try_wait().unwrap() {
            panic!(
                "B exited with {status} while A held the lock, without waiting:\nA:\n{}\nB:\n{}",
                read(&scratch.path("a.err")),
                read(&scratch.path("b.err"))
            );
        }
        read(&scratch.path("b.err")).contains("host-lock: waiting for")
    });
    // Waiting, not finished, and its command not started.
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        b.try_wait().unwrap().is_none(),
        "B finished while A held the lock"
    );
    assert!(
        !scratch.path("b.ready").exists(),
        "B's command ran while A held the lock"
    );
    let err = read(&scratch.path("b.err"));
    let line = err
        .lines()
        .find(|l| l.starts_with("host-lock: waiting for"))
        .unwrap();
    let worktree = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    assert!(
        line.contains(&format!(
            "held by pid {} (worktree {}",
            a.id(),
            worktree.display()
        )),
        "B's waiting line names A: {line}"
    );
    assert!(line.contains("step `host-lock: "), "{line}");
    (a, b)
}

fn finishes(b: &mut Child, scratch: &Scratch) {
    let started = Instant::now();
    let status = loop {
        if let Some(status) = b.try_wait().unwrap() {
            break status;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "B never got the lock"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let err = read(&scratch.path("b.err"));
    assert!(status.success(), "{err}");
    assert!(scratch.path("b.ready").exists(), "B ran its command: {err}");
    assert!(err.contains("host-lock: holding "), "{err}");
}

#[test]
fn a_second_taker_waits_names_the_holder_and_proceeds_when_it_exits() {
    let scratch = Scratch::new("exit");
    let (mut a, mut b) = contend(&scratch, &[], &[]);
    fs::write(scratch.path("a.release"), "").unwrap();
    assert!(
        a.wait().unwrap().success(),
        "{}",
        read(&scratch.path("a.err"))
    );
    finishes(&mut b, &scratch);
}

/// The crash case: A is killed by its own pid alone, without `/T`, the way
/// this project's rules stop a process. A dies without unlocking or
/// deleting its sidecar; B proceeds; and A's command does not live on
/// beside B's — the lock's exclusion is not ended early by a holder that
/// died before its work did (fix round 1, I3).
#[test]
fn a_second_taker_proceeds_when_the_holder_is_killed_and_no_child_of_the_holder_survives() {
    let scratch = Scratch::new("kill");
    let (mut a, mut b) = contend(&scratch, &[], &[]);
    let helper: u32 = read(&scratch.path("a.ready"))
        .trim()
        .parse()
        .expect("the helper wrote its pid");
    assert!(alive(helper), "A's command {helper} runs while A holds");
    // Its heartbeat moves while it lives (m8: judged by the heartbeat, not
    // by the pid, which Windows may hand to an unrelated process).
    let beat = scratch.path("a.ready.beat");
    let beating = || {
        let before = read(&beat);
        std::thread::sleep(Duration::from_millis(500));
        read(&beat) != before
    };
    assert!(beating(), "A's command beats while A holds");
    a.kill().unwrap();
    let _ = a.wait();
    finishes(&mut b, &scratch);
    let gone = Instant::now();
    let mut survived = beating();
    while survived && gone.elapsed() < Duration::from_secs(10) {
        survived = beating();
    }
    // Let an orphan, if there is one, exit before the scratch goes.
    fs::write(scratch.path("a.release"), "").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !survived,
        "A's command (pid {helper}) outlived A by 10 s: the lock was released while its work ran on"
    );
}

/// I2: a `REMU64_HOST_LOCK_HELD` naming this path, with nobody holding it
/// (a value leaked into a shell, an orphan of a dead holder), is a stale
/// claim. A takes the lock for real, so B waits for it.
#[test]
fn a_stale_held_claim_with_no_holder_still_takes_the_lock() {
    let scratch = Scratch::new("stale");
    let lock = scratch.path("host.lock");
    let (mut a, mut b) = contend(&scratch, &[(HELD, lock.clone().into_os_string())], &[]);
    let a_err = read(&scratch.path("a.err"));
    assert!(
        a_err.contains("stale"),
        "A says the claim was stale: {a_err}"
    );
    fs::write(scratch.path("a.release"), "").unwrap();
    assert!(
        a.wait().unwrap().success(),
        "{}",
        read(&scratch.path("a.err"))
    );
    finishes(&mut b, &scratch);
}

/// Fix round 2, m5: a claim on this very path that is not *this holder's*
/// — a value copied by hand into a profile or an agent's environment, while
/// an unrelated process holds the lock — is foreign, and B waits. Two
/// spellings: the bare path (round 1's whole claim, and what a copied log
/// line gives), and the path with a pid that is not the holder's.
#[test]
fn a_claim_on_this_path_that_is_not_the_holders_waits() {
    for (tag, claim) in [("bare", None), ("pid", Some(1u32))] {
        let scratch = Scratch::new(&format!("foreign-{tag}"));
        let lock = scratch.path("host.lock");
        let mut value = lock.clone().into_os_string();
        if let Some(pid) = claim {
            value.push(format!("|{pid}"));
        }
        let (mut a, mut b) = contend(&scratch, &[], &[(HELD, value)]);
        fs::write(scratch.path("a.release"), "").unwrap();
        assert!(
            a.wait().unwrap().success(),
            "{}",
            read(&scratch.path("a.err"))
        );
        finishes(&mut b, &scratch);
    }
}

/// M2: a `REMU64_HOST_LOCK_HELD` naming *another* path claims nothing about
/// this one: B still contends — the case of a scratch-path test run inside
/// a gate that holds the machine's lock.
#[test]
fn a_held_claim_on_another_path_still_contends() {
    let scratch = Scratch::new("other");
    let other = scratch.path("other.lock");
    let (mut a, mut b) = contend(&scratch, &[], &[(HELD, other.into_os_string())]);
    fs::write(scratch.path("a.release"), "").unwrap();
    assert!(
        a.wait().unwrap().success(),
        "{}",
        read(&scratch.path("a.err"))
    );
    finishes(&mut b, &scratch);
}

#[test]
fn a_nested_taker_of_its_parents_path_does_not_wait_on_it() {
    let scratch = Scratch::new("nest");
    let lock = scratch.path("host.lock");
    fs::write(scratch.path("n.release"), "").unwrap();
    let output = Command::new(XTASK)
        .args(["host-lock", "--", XTASK, "host-lock", "--"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "helper_holds_until_released",
            "--ignored",
            "--quiet",
        ])
        .env("REMU64_HOST_LOCK", &lock)
        .env_remove(HELD)
        .env(READY, scratch.path("n.ready"))
        .env(RELEASE, scratch.path("n.release"))
        .stdout(Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{err}");
    assert!(err.contains("is held by a parent of this process"), "{err}");
    assert!(scratch.path("n.ready").exists(), "{err}");
}

/// I4: the lock falls back from `%ProgramData%` to `%LOCALAPPDATA%` only
/// when ProgramData refuses permission. Any other failure — here the
/// directory cannot be created, because a file is in its way — refuses by
/// name rather than taking a lock in a place no other session looks.
#[test]
fn a_programdata_that_fails_for_another_reason_than_permission_is_refused_not_fallen_from() {
    let scratch = Scratch::new("fallback");
    fs::write(scratch.path("blocker"), "a file, not a directory").unwrap();
    let local = scratch.path("local");
    fs::create_dir_all(&local).unwrap();
    fs::write(scratch.path("f.release"), "").unwrap();
    let output = Command::new(XTASK)
        .args(["host-lock", "--"])
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "helper_holds_until_released",
            "--ignored",
            "--quiet",
        ])
        .env_remove("REMU64_HOST_LOCK")
        .env_remove(HELD)
        .env("ProgramData", scratch.path("blocker"))
        .env("LOCALAPPDATA", &local)
        .env(READY, scratch.path("f.ready"))
        .env(RELEASE, scratch.path("f.release"))
        .stdout(Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && !scratch.path("f.ready").exists(),
        "a ProgramData that cannot hold the lock for a reason other than permission must refuse, not fall back: {err}"
    );
    assert!(
        err.contains("blocker") && !local.join("remu64").join("host.lock").exists(),
        "the refusal names ProgramData's path and no lock was placed in LOCALAPPDATA: {err}"
    );
}

/// Fix round 2, m2: the pre-flight's job probe, as the gate runs it — a
/// child `xtask __job-probe` — answers yes on this host.
#[test]
fn the_job_probe_answers_on_this_host() {
    let output = Command::new(XTASK).arg("__job-probe").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("job-probe: this process is in a kill-on-close job"),
        "{output:?}"
    );
}

/// Not a test: the command the takers above hold the lock around.
#[test]
#[ignore = "run by the host-lock tests as their held command"]
fn helper_holds_until_released() {
    let (Some(ready), Some(release)) = (std::env::var_os(READY), std::env::var_os(RELEASE)) else {
        return;
    };
    fs::write(&ready, std::process::id().to_string()).unwrap();
    // A heartbeat beside the ready file, rewritten every poll, so a test can
    // tell this process is alive without asking the OS about a pid that
    // may have been reused (fix round 2, m8).
    let mut beat = ready.clone();
    beat.push(".beat");
    let started = Instant::now();
    let mut n = 0u64;
    while !Path::new(&release).exists() && started.elapsed() < Duration::from_secs(120) {
        n += 1;
        let _ = fs::write(&beat, n.to_string());
        std::thread::sleep(Duration::from_millis(50));
    }
}
