//! Reading a host file, and keeping the evidence when it cannot be read
//! (task HOSTREAD).
//!
//! A host oracle that walks System32, a corpus or an SDK leaves out every
//! file it cannot read, and a file left out narrows what the oracle
//! compared. The shape this replaces, `let Ok(bytes) = fs::read(..) else {
//! unreadable += 1; continue; }`, threw the path and the OS error away at
//! the one moment they existed: the gate on `main` 3e169d11 went red on
//! "2 files could not be read" and nothing could say which files or why.
//!
//! Here a failed read is a [`HostReadFailure`] — the path, the
//! `io::ErrorKind`, the raw OS code and its text — and a caller that leaves
//! files out keeps them in a [`HostFiles`], whose [`HostFiles::report`] goes
//! into every message that judges what was left out.
//!
//! **The rule** (the reasoning is in the HOSTREAD report). A sharing or lock
//! violation (ERROR_SHARING_VIOLATION 32, ERROR_LOCK_VIOLATION 33) says
//! another process holds the file *now*; it says nothing about the file or
//! about rdex. Such a read is tried once more after [`HELD_WAIT`], and only
//! once. A file the re-read gets is read, and the cure is kept and shown in
//! the report, so a host that holds files often is visible even when green.
//! A file still held after it is left out like any other, and counts
//! against the site's cap at its measured value. Every other error —
//! ACCESS_DENIED, a file that vanished — is recorded at once, with no
//! re-read. Nothing here decides a cap: each site's caps and compared
//! floors stay as measured. A file our *reader* refuses is not a read
//! failure and never reaches this module, so it cannot hide in this count.
//!
//! A directory module rather than one more function in `pe_fixture`,
//! which builds synthetic PEs: reading the host is a different job, and
//! its oracles are not all `pe_fixture` users.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::Duration;

/// An external application is never a checkout-discovered test dependency:
/// check only a path that the operator explicitly supplied.
pub fn configured_vectre_reference(
    requested: Option<std::ffi::OsString>,
    is_file: impl FnOnce(&Path) -> bool,
) -> Option<PathBuf> {
    let path = PathBuf::from(requested?);
    assert!(
        is_file(&path),
        "RDEX_VECTRE_EXE names {}, which is not a file",
        path.display()
    );
    Some(path)
}

pub fn vectre_reference() -> Option<PathBuf> {
    configured_vectre_reference(std::env::var_os("RDEX_VECTRE_EXE"), Path::is_file)
}

/// ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION: another process holds
/// the file.
pub const HELD_CODES: [i32; 2] = [32, 33];

/// How long a held file is given before its one re-read.
pub const HELD_WAIT: Duration = Duration::from_millis(250);

/// How many left-out files a report names before it says "and N more".
pub const SHOWN: usize = 20;

/// A host file that could not be read, with what the OS said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostReadFailure {
    pub path: PathBuf,
    pub kind: std::io::ErrorKind,
    /// The raw OS error code (a Win32 error on Windows), when there was one.
    pub os_code: Option<i32>,
    /// The error's own text, `(os error N)` included.
    pub text: String,
    /// Whether the rule's one re-read was tried (and failed too).
    pub reread: bool,
}

impl HostReadFailure {
    fn of(path: &Path, error: &std::io::Error) -> Self {
        Self {
            path: path.to_path_buf(),
            kind: error.kind(),
            os_code: error.raw_os_error(),
            text: error.to_string(),
            reread: false,
        }
    }

    /// Another process held the file (error 32 or 33).
    pub fn is_held(&self) -> bool {
        self.os_code.is_some_and(|code| HELD_CODES.contains(&code))
    }

    /// The file is not there: the one failure an optional input excuses.
    pub fn is_absent(&self) -> bool {
        self.kind == std::io::ErrorKind::NotFound
    }
}

impl std::fmt::Display for HostReadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {:?}", self.path.display(), self.kind)?;
        if let Some(code) = self.os_code {
            write!(f, ", code {code}")?;
        }
        write!(f, ", {}", self.text)?;
        if self.reread {
            write!(f, " (still so on the one re-read after {HELD_WAIT:?})")?;
        }
        Ok(())
    }
}

/// The bytes of `path`, under the rule; and, when the re-read cured a held
/// file, the first attempt's failure.
fn read_under_the_rule(path: &Path) -> (Result<Vec<u8>, HostReadFailure>, Option<HostReadFailure>) {
    let first = match std::fs::read(path) {
        Ok(bytes) => return (Ok(bytes), None),
        Err(error) => HostReadFailure::of(path, &error),
    };
    if !first.is_held() {
        return (Err(first), None);
    }
    std::thread::sleep(HELD_WAIT);
    match std::fs::read(path) {
        Ok(bytes) => {
            eprintln!("host_files: {first}; read on the re-read after {HELD_WAIT:?}");
            (Ok(bytes), Some(first))
        }
        Err(error) => {
            let mut again = HostReadFailure::of(path, &error);
            again.reread = true;
            (Err(again), None)
        }
    }
}

/// The bytes of a host file, or the record of why not, under the rule.
pub fn read(path: impl AsRef<Path>) -> Result<Vec<u8>, HostReadFailure> {
    read_under_the_rule(path.as_ref()).0
}

/// [`read`] as text.
pub fn read_to_string(path: impl AsRef<Path>) -> Result<String, HostReadFailure> {
    let path = path.as_ref();
    let bytes = read(path)?;
    String::from_utf8(bytes).map_err(|error| HostReadFailure {
        path: path.to_path_buf(),
        kind: std::io::ErrorKind::InvalidData,
        os_code: None,
        text: error.to_string(),
        reread: false,
    })
}

/// The bytes of a host file the caller cannot go on without; a failure
/// panics naming the path and the OS error.
pub fn read_or_panic(path: impl AsRef<Path>) -> Vec<u8> {
    read(path).unwrap_or_else(|failure| panic!("this host cannot read {failure}"))
}

/// Every file a caller left out because it could not be read, and every
/// held file the re-read cured.
#[derive(Default)]
pub struct HostFiles {
    left_out: Vec<HostReadFailure>,
    cured: Vec<HostReadFailure>,
}

impl HostFiles {
    pub fn new() -> Self {
        Self::default()
    }

    /// The bytes of `path` under the rule, or `None` with the file kept as
    /// left out.
    pub fn read(&mut self, path: impl AsRef<Path>) -> Option<Vec<u8>> {
        let (result, cured) = read_under_the_rule(path.as_ref());
        self.cured.extend(cured);
        match result {
            Ok(bytes) => Some(bytes),
            Err(failure) => {
                self.left_out.push(failure);
                None
            }
        }
    }

    /// Keeps a failure a caller got from [`read`] itself.
    pub fn leave_out(&mut self, failure: HostReadFailure) {
        self.left_out.push(failure);
    }

    pub fn left_out(&self) -> &[HostReadFailure] {
        &self.left_out
    }

    pub fn count(&self) -> usize {
        self.left_out.len()
    }

    pub fn cured(&self) -> &[HostReadFailure] {
        &self.cured
    }

    /// Every left-out file with its OS error, sorted, the first [`SHOWN`]
    /// by name and the total; then every cure.
    pub fn report(&self) -> String {
        let mut out = format!("{} left out unread", self.left_out.len());
        let mut left: Vec<String> = self.left_out.iter().map(ToString::to_string).collect();
        left.sort();
        for line in left.iter().take(SHOWN) {
            out.push_str("\n  ");
            out.push_str(line);
        }
        if left.len() > SHOWN {
            out.push_str(&format!("\n  ... and {} more", left.len() - SHOWN));
        }
        if !self.cured.is_empty() {
            let mut cured: Vec<String> = self.cured.iter().map(ToString::to_string).collect();
            cured.sort();
            out.push_str(&format!(
                "\n{} held, then read on the re-read after {HELD_WAIT:?}",
                cured.len()
            ));
            for line in cured.iter().take(SHOWN) {
                out.push_str("\n  ");
                out.push_str(line);
            }
            if cured.len() > SHOWN {
                out.push_str(&format!("\n  ... and {} more", cured.len() - SHOWN));
            }
        }
        out
    }

    /// The one-line form for a summary: the count, and the cures if any.
    pub fn summary(&self) -> String {
        if self.cured.is_empty() {
            format!("{} unread", self.left_out.len())
        } else {
            format!(
                "{} unread, {} read on the re-read",
                self.left_out.len(),
                self.cured.len()
            )
        }
    }

    /// Panics, with the report, when more than `cap` files were left out.
    pub fn assert_at_most(&self, cap: usize, context: &str) {
        assert!(
            self.left_out.len() <= cap,
            "{context}: {} files could not be read, above the {cap} measured; each is a file left out of the comparison: {}",
            self.left_out.len(),
            self.report()
        );
    }
}
