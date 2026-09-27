//! The input a target is about to run, kept on disk (task FUZZ).
//!
//! A panic reaches libFuzzer through `crash_hook`, which writes the input
//! as an artifact. A process that dies another way does not: an allocation
//! the system refuses, or a stack overflow, ends a Rust process through
//! `__fastfail` on Windows, which no handler sees, and in `-fork` mode the
//! child's log is deleted with it (measured: the `pointer_tables` target's
//! first hour counted two crashes and kept no input). With
//! `RDEX_FUZZ_LAST_INPUT_DIR` set, each process writes every input to
//! `<dir>/last-<process id>.bin` before running it, so the input a process
//! died on is the file it left; `cargo xtask fuzz` sets it.

use std::path::PathBuf;
use std::sync::OnceLock;

fn path() -> Option<&'static PathBuf> {
    static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
    PATH.get_or_init(|| {
        let dir = std::env::var_os("RDEX_FUZZ_LAST_INPUT_DIR")?;
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).ok()?;
        Some(dir.join(format!("last-{}.bin", std::process::id())))
    })
    .as_ref()
}

/// Keep `bytes` as this process's last input, when asked to.
pub fn keep(bytes: &[u8]) {
    if let Some(path) = path() {
        let _ = std::fs::write(path, bytes);
    }
}
