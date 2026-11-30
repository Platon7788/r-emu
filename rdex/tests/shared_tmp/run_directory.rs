//! Lifetime and cleanup policy shared by capture, dump, and ordinary storage tests.

use std::path::{Path, PathBuf};

/// A PID can be reused and timestamps do not prove that a process has exited.
/// Never adopt an existing directory. Keep the lease handle until process exit,
/// including while files inside the directory are closed between test phases.
#[allow(dead_code)] // Writer-only test binaries include but do not call this fixture tool.
pub fn process_directory(prefix: &str) -> PathBuf {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    static RUNS: LazyLock<Mutex<HashMap<String, RunLease>>> = LazyLock::new(Mutex::default);
    let mut runs = RUNS.lock().unwrap();
    if let Some(run) = runs.get(prefix) {
        return run.path.clone();
    }
    let run = match allocate_run(Path::new(env!("CARGO_TARGET_TMPDIR")), prefix) {
        Ok(run) => run,
        Err(e) => {
            drop(runs);
            panic!("creating run directory for {prefix}: {e}")
        }
    };
    let path = run.path.clone();
    runs.insert(prefix.to_owned(), run);
    path
}

struct RunLease {
    path: PathBuf,
    _owner: std::fs::File,
}

const OWNER: &str = ".rdex-owner-v1";

fn plain(path: &Path, directory: bool) -> bool {
    let Ok(m) = path.symlink_metadata() else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    if directory { m.is_dir() } else { m.is_file() }
}

fn plain_contents(path: &Path) -> std::io::Result<bool> {
    let mut dirs = vec![path.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir)? {
            let p = entry?.path();
            if plain(&p, true) {
                dirs.push(p);
            } else if !plain(&p, false) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn allocate_run(root: &Path, prefix: &str) -> std::io::Result<RunLease> {
    use std::io::{Error, ErrorKind, Write};
    if prefix.is_empty()
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(Error::new(ErrorKind::InvalidInput, "not a run prefix"));
    }
    // Kept outside legacy <prefix><pid> trees: old binaries must not collect these runs.
    let parent = root.join(".rdex-r1");
    // Cargo may not have created TMPDIR yet. Reject existing linked ancestors
    // before creating anything; in particular do not sweep through a junction.
    for dir in root.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match dir.symlink_metadata() {
            Ok(_) if !plain(dir, true) => return Err(Error::other("not a plain Cargo temp root")),
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    std::fs::create_dir_all(&parent)?;
    if !plain(&parent, true) {
        return Err(Error::other("not a plain run root"));
    }
    if let Some(cutoff) =
        std::time::SystemTime::now().checked_sub(std::time::Duration::from_secs(3600))
    {
        collect_runs(&parent, prefix, cutoff);
    }
    for serial in 0..=u32::MAX {
        let name = format!("{prefix}{}-{serial}", std::process::id());
        let path = parent.join(&name);
        match std::fs::create_dir(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
        let mut owner = std::fs::File::create_new(path.join(OWNER))?;
        owner.try_lock().map_err(Error::from)?;
        owner.write_all(owner_tag(&name).as_bytes())?;
        // Keep ownership metadata outside the directory fixture code uses.
        let output = path.join("out");
        std::fs::create_dir(&output)?;
        return Ok(RunLease {
            path: output,
            _owner: owner,
        });
    }
    Err(Error::other("exhausted run names"))
}

fn owner_tag(name: &str) -> String {
    format!("rdex-test-run-v1\n{name}\n")
}

fn run_name(name: &str, prefix: &str) -> bool {
    let Some((pid, seq)) = name.strip_prefix(prefix).and_then(|s| s.split_once('-')) else {
        return false;
    };
    let integer = |s: &str| s.parse::<u32>().is_ok_and(|n| n.to_string() == s);
    integer(pid) && pid != "0" && integer(seq)
}

fn collect_runs(parent: &Path, prefix: &str, cutoff: std::time::SystemTime) {
    use std::fs::OpenOptions;
    use std::io::Read;
    // Serialize collectors so a second stale scan cannot act on a reused name
    // between dropping its owner handle (required on Windows) and removal.
    let guard = parent.join(".collector-v1");
    let guard = match std::fs::File::create_new(&guard) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && plain(&guard, false) => {
            let Ok(f) = OpenOptions::new().read(true).write(true).open(guard) else {
                return;
            };
            f
        }
        Err(_) => return,
    };
    if guard.try_lock().is_err() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !run_name(name, prefix) || !plain(&path, true) {
            continue;
        }
        if !path
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| t < cutoff)
        {
            continue;
        }
        let output = path.join("out");
        if !plain(&output, true)
            || !output
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t < cutoff)
        {
            continue;
        }
        let marker = path.join(OWNER);
        if !plain(&marker, false) {
            continue;
        }
        let Ok(owner) = OpenOptions::new().read(true).write(true).open(marker) else {
            continue;
        };
        if owner.try_lock().is_err() {
            continue;
        }
        let expected = owner_tag(name);
        let mut tag = Vec::new();
        if (&owner)
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut tag)
            .is_err()
            || tag != expected.as_bytes()
            || !plain_contents(&path).unwrap_or(false)
        {
            continue;
        }
        drop(owner);
        let _ = std::fs::remove_dir_all(path);
    }
}

/// No native oracle or real captures are needed to exercise filesystem ownership.
#[test]
fn collectors_require_an_expired_owned_run_and_an_exited_owner() {
    use std::fs;
    use std::time::{Duration, SystemTime};
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(root).unwrap();
    // Each including test binary (even two copies of this module) gets a fresh directory.
    let scratch = (0u32..)
        .find_map(|i| {
            let p = root.join(format!(
                "rdex-run-ownership-check-{}-{i}",
                std::process::id()
            ));
            match fs::create_dir(&p) {
                Ok(()) => Some(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => None,
                Err(e) => panic!("create scratch directory: {e}"),
            }
        })
        .unwrap();
    let live = allocate_run(&scratch, "test-").unwrap();
    let closed = allocate_run(&scratch, "test-").unwrap();
    let closed_path = closed.path.clone();
    let parent = live.path.parent().unwrap().parent().unwrap();
    assert_eq!(fs::read_dir(&live.path).unwrap().count(), 0);
    let active_data = live.path.join("data");
    fs::write(&active_data, b"keep").unwrap();
    drop(closed);
    // Legacy name, unknown suffix, unsigned run and copied marker of another run.
    let foreign = [
        scratch.join("test-123"),
        parent.join("test-notes"),
        parent.join("test-4294967294-0"),
        parent.join("test-4294967294-1"),
    ];
    for dir in &foreign {
        fs::create_dir_all(dir.join("out")).unwrap();
        fs::write(dir.join("out/data"), b"keep").unwrap();
    }
    fs::write(foreign[3].join(OWNER), owner_tag("test-1-0")).unwrap();
    collect_runs(parent, "test-", SystemTime::UNIX_EPOCH);
    assert!(
        closed_path.exists(),
        "fresh expired-owner directory must be retained"
    );
    let cutoff = SystemTime::now() + Duration::from_secs(120);
    let collector = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(parent.join(".collector-v1"))
        .unwrap();
    collector.try_lock().unwrap();
    collect_runs(parent, "test-", cutoff);
    assert!(
        closed_path.exists(),
        "a concurrent collector owns this scan"
    );
    drop(collector);
    collect_runs(parent, "test-", cutoff);
    assert!(!closed_path.exists());
    assert_eq!(fs::read(&active_data).unwrap(), b"keep");
    assert!(foreign.iter().all(|p| p.is_dir()));
    let active_path = live.path.clone();
    let parent = parent.to_owned();
    drop(live);
    collect_runs(&parent, "test-", cutoff);
    assert!(!active_path.exists());
    fs::remove_dir_all(scratch).unwrap();
}
