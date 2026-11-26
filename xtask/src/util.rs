//! Helpers more than one task shares: the workspace root, the `cargo` to run,
//! how a child's exit becomes this process's, and running a command with its
//! output both shown and kept.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;

/// The workspace root, derived from this crate's manifest directory.
/// The variables `git rev-parse --local-env-vars` lists (git 2.x): they tie
/// a git command to one repository whatever `-C` says. Git sets some of them
/// for a hook (`GIT_DIR` among them, absolute in a linked worktree), so a
/// child that inherits them and runs `git -C <scratch>` acts on the hook's
/// repository, not the scratch one (2026-10-19: the pre-push gate from
/// `D:\wxc2` set `core.bare` and moved `main` in the real repository). The
/// test `the_local_env_list_is_what_git_lists` holds this list to git's.
pub(crate) const GIT_LOCAL_ENV_VARS: [&str; 15] = [
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_GRAFT_FILE",
    "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_COMMON_DIR",
];

/// `git -C <dir>` with every repository-local variable removed, so that the
/// command acts on the repository at `dir` and on no other: the one way
/// xtask starts git, production and tests alike.
pub(crate) fn git_in(dir: &Path) -> Command {
    let mut command = Command::new("git");
    for var in GIT_LOCAL_ENV_VARS {
        command.env_remove(var);
    }
    command.arg("-C").arg(dir);
    command
}

pub(crate) fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask/ always has a parent, which is the workspace root")
        .to_path_buf()
}

/// Explain an abnormal child exit without claiming to know when it happened.
/// A child may print results and then exit with any of these values. A spawn
/// error is separate evidence; an exit code alone is not a startup verdict.
pub(crate) fn abnormal_exit_detail(code: Option<i32>) -> Option<String> {
    let Some(code) = code else {
        return Some("terminated without a numeric exit code".into());
    };
    let status = code as u32;
    let hint = match status {
        0xC000_0142 => " (STATUS_DLL_INIT_FAILED; check DLL initialization and TMP/TEMP space)",
        0xC000_0135 => " (STATUS_DLL_NOT_FOUND; check DLL dependencies)",
        0xC000_0017 => " (STATUS_NO_MEMORY; check available memory)",
        0xC000_0000.. => "",
        _ => return None,
    };
    Some(format!("exited with status {status:#010x}{hint}"))
}

/// Squeeze a child's exit status into the byte this process can return.
///
/// A Windows child can exit with a value that does not fit in a byte at all
/// (`0xC0000409` for a stack-check failure, say), and a signal-derived code is
/// negative. Anything that does not fit — and anything that would truncate to
/// `0` and be read as success — becomes `1`. The gate's contract is "non-zero
/// on failure", and that must survive the narrowing.
pub(crate) fn exit_code_byte(code: i32) -> u8 {
    match u8::try_from(code) {
        Ok(0) => 1,
        Ok(byte) => byte,
        Err(_) => 1,
    }
}

pub(crate) fn fail_with(banner: &str, detail: &str, code: u8) -> ExitCode {
    eprintln!("\n=============================================================");
    eprintln!("{banner}");
    eprintln!("{detail}");
    eprintln!("=============================================================");
    ExitCode::from(code)
}

/// The `cargo` to shell out to.
///
/// `CARGO` is set by cargo itself when it launches this binary through the
/// alias, and points at the exact toolchain's cargo. Using it keeps the inner
/// commands on the same toolchain as the outer one even if `cargo` on PATH
/// resolves elsewhere.
pub(crate) fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string())
}

/// Run `command` with stdout/stderr teed to this process's stderr, collecting
/// a UTF-8-lossy copy for parsers. Stderr is the gate's log; cargo's own
/// stdout (test harness) is copied there so a human still sees live output.
pub(crate) fn run_command_tee(
    command: &mut Command,
) -> std::io::Result<(std::process::ExitStatus, String)> {
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let out_h = thread::spawn(move || tee_stream(&mut stdout));
    let err_h = thread::spawn(move || tee_stream(&mut stderr));
    let status = child.wait()?;
    let out = out_h.join().unwrap_or_default();
    let err = err_h.join().unwrap_or_default();
    let mut captured = out;
    captured.push_str(&err);
    Ok((status, captured))
}

fn tee_stream(reader: &mut dyn Read) -> String {
    let mut collected = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                let _ = std::io::stderr().write_all(chunk);
                collected.extend_from_slice(chunk);
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&collected).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failing_child_never_narrows_to_success() {
        assert_eq!(exit_code_byte(1), 1);
        assert_eq!(exit_code_byte(101), 101);
        // 0x100 truncates to 0 in a naive `as u8`, which would report success.
        assert_eq!(exit_code_byte(256), 1);
        // Windows likes wide status codes; they must not become 9 either.
        assert_eq!(exit_code_byte(0xC000_0409u32 as i32), 1);
        assert_eq!(exit_code_byte(-1), 1);
        // A child that says 0 is never routed here, but if it were, the gate's
        // contract still holds.
        assert_eq!(exit_code_byte(0), 1);
    }

    #[test]
    fn abnormal_exit_reports_the_status_not_a_startup_verdict() {
        for (code, expected) in [
            (
                0xC000_0142_u32,
                "exited with status 0xc0000142 (STATUS_DLL_INIT_FAILED; check DLL initialization and TMP/TEMP space)",
            ),
            (
                0xC000_0135,
                "exited with status 0xc0000135 (STATUS_DLL_NOT_FOUND; check DLL dependencies)",
            ),
            (
                0xC000_0017,
                "exited with status 0xc0000017 (STATUS_NO_MEMORY; check available memory)",
            ),
            (0xC000_0005, "exited with status 0xc0000005"),
            (0xC000_0409, "exited with status 0xc0000409"),
        ] {
            assert_eq!(
                abnormal_exit_detail(Some(code as i32)).as_deref(),
                Some(expected)
            );
        }
        for code in [0, 1, 101, 0x3fff_ffff] {
            assert!(abnormal_exit_detail(Some(code)).is_none());
        }
        assert_eq!(
            abnormal_exit_detail(None).as_deref(),
            Some("terminated without a numeric exit code")
        );
    }
}
