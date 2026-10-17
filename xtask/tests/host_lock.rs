//! The host lock between real processes (task GATELOCK): two `cargo xtask
//! host-lock` processes contend for one scratch lock path. The second waits,
//! names the first in its waiting line, and proceeds when the first exits —
//! and when the first is killed, the crash case, because the OS releases a
//! dead process's lock. A nested taker of the path its parent holds does not
//! wait on itself.
//!
//! The command each holds is this test binary itself, re-run on the ignored
//! [`helper_holds_until_released`]: it says it started by creating a file,
//! and exits when another file appears (or after two minutes, so an orphan
//! never outlives the run).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const XTASK: &str = env!("CARGO_BIN_EXE_xtask");
const READY: &str = "GATELOCK_HELPER_READY";
const RELEASE: &str = "GATELOCK_HELPER_RELEASE";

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
/// to `<tag>.err`.
fn host_lock(scratch: &Scratch, lock: &Path, tag: &str) -> Child {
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
        .env_remove("REMU64_HOST_LOCK_HELD")
        .env(READY, scratch.path(&format!("{tag}.ready")))
        .env(RELEASE, scratch.path(&format!("{tag}.release")))
        .stdout(Stdio::null())
        .stderr(fs::File::create(scratch.path(&format!("{tag}.err"))).unwrap());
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

/// Starts A and waits until it holds the lock; starts B and waits until it
/// says it is waiting. Returns both, B's waiting line checked.
fn contend(scratch: &Scratch) -> (Child, Child) {
    let lock = scratch.path("host.lock");
    let mut a = host_lock(scratch, &lock, "a");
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
            scratch.path("a.ready").exists()
        },
    );
    fs::write(scratch.path("b.release"), "").unwrap();
    let mut b = host_lock(scratch, &lock, "b");
    wait_for("B prints its waiting line", Duration::from_secs(30), || {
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
    let (mut a, mut b) = contend(&scratch);
    fs::write(scratch.path("a.release"), "").unwrap();
    assert!(
        a.wait().unwrap().success(),
        "{}",
        read(&scratch.path("a.err"))
    );
    finishes(&mut b, &scratch);
}

#[test]
fn a_second_taker_proceeds_when_the_holder_is_killed() {
    let scratch = Scratch::new("kill");
    let (mut a, mut b) = contend(&scratch);
    // The crash case: A dies without unlocking or deleting its sidecar.
    // Its command lives on as an orphan and must not hold the lock.
    a.kill().unwrap();
    let _ = a.wait();
    finishes(&mut b, &scratch);
    fs::write(scratch.path("a.release"), "").unwrap();
    // Give the orphan its 50 ms poll to see the release and exit.
    std::thread::sleep(Duration::from_millis(300));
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
        .env_remove("REMU64_HOST_LOCK_HELD")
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

/// Not a test: the command the takers above hold the lock around.
#[test]
#[ignore = "run by the host-lock tests as their held command"]
fn helper_holds_until_released() {
    let (Some(ready), Some(release)) = (std::env::var_os(READY), std::env::var_os(RELEASE)) else {
        return;
    };
    fs::write(&ready, "").unwrap();
    let started = Instant::now();
    while !Path::new(&release).exists() && started.elapsed() < Duration::from_secs(120) {
        std::thread::sleep(Duration::from_millis(50));
    }
}
