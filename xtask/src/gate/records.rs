//! The local records' digest, for the gate's pass line (task ARCH-AUDIT-2a2,
//! fix round 2, review N5).
//!
//! The dump-folder parity and corpus tests are held to records made from
//! real captures (`taxonomy.tsv`, VectRE's recordings). The owner's ruling
//! of 2026-10-19 keeps those out of git, under `RDEX_DUMP_FOLDER_RECORDS`,
//! so the tree digest no longer covers what those tests pass on, and no diff
//! shows an edit to them. The gate digests that directory's files before
//! the first step and after the last, refuses a run during which they
//! changed, naming the files, and prints the digest in its pass line, so two
//! green runs held to different records do not read the same.

use crate::gate::sha256::sha256_hex;
use std::path::{Path, PathBuf};

/// The variable that names the records directory.
pub(crate) const RECORDS_ENV: &str = "RDEX_DUMP_FOLDER_RECORDS";

/// One digest of the records directory: every file under it, by its path
/// relative to it (`/`-separated), with its SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Records {
    pub(crate) dir: PathBuf,
    pub(crate) files: Vec<(String, String)>,
}

impl Records {
    /// The digest of the whole directory: the SHA-256 of one line per file,
    /// `<path>\t<sha256>\n`, in path order; the first 16 hex digits.
    pub(crate) fn digest(&self) -> String {
        self.full_digest()[..16].to_owned()
    }

    fn full_digest(&self) -> String {
        let mut text = String::new();
        for (path, sha) in &self.files {
            text.push_str(path);
            text.push('\t');
            text.push_str(sha);
            text.push('\n');
        }
        sha256_hex(text.as_bytes())
    }

    /// The pass line's part: `records <digest> (<n> files under <dir>,
    /// unchanged across the run)`.
    pub(crate) fn brief(&self) -> String {
        format!(
            "records {} ({} files under {RECORDS_ENV} {}, unchanged across the run)",
            self.digest(),
            self.files.len(),
            self.dir.display()
        )
    }

    /// The files whose bytes differ between `self` and `now`, and those in
    /// only one of them.
    pub(crate) fn what_moved(&self, now: &Records) -> String {
        let mut moved = Vec::new();
        for (path, sha) in &self.files {
            match now.files.iter().find(|(p, _)| p == path) {
                None => moved.push(format!("{path} (removed)")),
                Some((_, now_sha)) if now_sha != sha => moved.push(format!("{path} (changed)")),
                Some(_) => {}
            }
        }
        for (path, _) in &now.files {
            if !self.files.iter().any(|(p, _)| p == path) {
                moved.push(format!("{path} (added)"));
            }
        }
        if self.dir != now.dir {
            moved.push(format!(
                "the directory itself: {} then {}",
                self.dir.display(),
                now.dir.display()
            ));
        }
        moved.join(", ")
    }
}

/// The records directory's digest, or why there is none.
pub(crate) fn records_digest(dir: &Path) -> Result<Records, String> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(at) = pending.pop() {
        let entries = std::fs::read_dir(&at)
            .map_err(|e| format!("{} cannot be listed: {e}", at.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{} cannot be listed: {e}", at.display()))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if kind.is_dir() {
                pending.push(path);
                continue;
            }
            let bytes = std::fs::read(&path)
                .map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
            let relative = path
                .strip_prefix(dir)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            files.push((relative, sha256_hex(&bytes)));
        }
    }
    files.sort();
    Ok(Records {
        dir: dir.to_path_buf(),
        files,
    })
}

/// The records directory this gate's tests read, from its environment.
pub(crate) fn records_dir() -> Option<PathBuf> {
    std::env::var_os(RECORDS_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Optional per-checkout pin. Do not use the short display digest as a pin,
/// discover the expected value from the current inputs, or execute local config.
fn check_pin(pin: &Path, records: &Records) -> Result<(), String> {
    match std::fs::symlink_metadata(pin) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(format!("{} must be a regular file", pin.display())),
        Err(e) => return Err(format!("{}: {e}", pin.display())),
    }
    let text = std::fs::read_to_string(pin).map_err(|e| format!("{}: {e}", pin.display()))?;
    let expected = text.trim_end_matches(['\r', '\n']);
    if expected.len() != 64 || !expected.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{}: expected a 64-digit SHA-256", pin.display()));
    }
    let actual = records.full_digest();
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "{RECORDS_ENV} content mismatch: expected {expected}, got {actual}. Select the qualified records before running the gate; do not regenerate the pin from these files."
        ));
    }
    Ok(())
}

/// Return the exact preflight snapshot that the end-of-run check must reuse.
pub(crate) fn qualified_records(workspace: &Path) -> Result<Records, String> {
    let dir = records_dir().ok_or_else(|| format!("{RECORDS_ENV} is not set"))?;
    let records = records_digest(&dir)?;
    check_pin(
        &workspace.join("local-records/gate-records.sha256"),
        &records,
    )?;
    Ok(records)
}

/// Verify the same records still exist after the last step.
pub(crate) fn records_after_the_run(was: &Records) -> Result<String, String> {
    let now = records_digest(&was.dir).map_err(|why| {
        format!("the records under {RECORDS_ENV} could not be digested after the last step: {why}")
    })?;
    if now == *was {
        Ok(was.brief())
    } else {
        Err(format!(
            "the records under {RECORDS_ENV} changed while the gate ran: {} before the first step, {} after the last. What moved: {}. The parity and corpus tests were held to records that moved under them, so this result is about no records in particular; re-run the gate.",
            was.digest(),
            now.digest(),
            was.what_moved(&now)
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtask-records-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("taxonomy.tsv"), b"opens\ta\n").unwrap();
        std::fs::write(dir.join("sub").join("x.recorded"), b"one").unwrap();
        dir
    }

    #[test]
    fn checkout_pin_checks_contents_not_just_file_names() {
        let dir = scratch("pin");
        let pin = dir.with_extension("sha256");
        let _ = std::fs::remove_file(&pin);
        let good = records_digest(&dir).unwrap();
        check_pin(&pin, &good).unwrap();
        std::fs::write(
            &pin,
            "85431007d24d83e7640637570fc03d93e83b47a53ce47f2abe9d8ceead5c1ea1\r\n",
        )
        .unwrap();
        check_pin(&pin, &good).unwrap();
        std::fs::write(dir.join("sub/x.recorded"), b"two").unwrap();
        let stale = records_digest(&dir).unwrap();
        assert_eq!(good.files.len(), stale.files.len());
        assert!(check_pin(&pin, &stale).unwrap_err().contains("mismatch"));
        for malformed in [
            "",
            "85431007d24d83e7",
            "85431007d24d83e7640637570fc03d93e83b47a53ce47f2abe9d8ceead5c1ea1 junk",
        ] {
            std::fs::write(&pin, malformed).unwrap();
            assert!(check_pin(&pin, &good).unwrap_err().contains("64"));
        }
        std::fs::remove_file(&pin).unwrap();
        std::fs::create_dir(&pin).unwrap();
        assert!(check_pin(&pin, &good).is_err());
        std::fs::remove_dir(&pin).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Review N5: one byte of one record, a record added and a record
    /// removed each change the digest, and each is named; an untouched
    /// directory digests the same twice and passes.
    #[test]
    fn a_change_to_any_record_changes_the_digest_and_is_named() {
        let dir = scratch("digest");
        let was = records_digest(&dir).unwrap();
        assert_eq!(
            was.files
                .iter()
                .map(|(p, _)| p.as_str())
                .collect::<Vec<_>>(),
            ["sub/x.recorded", "taxonomy.tsv"]
        );
        assert_eq!(records_digest(&dir).unwrap().digest(), was.digest());
        let passed = records_after_the_run(&was).unwrap();
        assert!(
            passed.starts_with(&format!(
                "records {} (2 files under {RECORDS_ENV} ",
                was.digest()
            )),
            "{passed}"
        );
        assert!(passed.ends_with(", unchanged across the run)"), "{passed}");

        std::fs::write(dir.join("sub").join("x.recorded"), b"onf").unwrap();
        let changed = records_digest(&dir).unwrap();
        assert_ne!(changed.digest(), was.digest());
        let refused = records_after_the_run(&was).unwrap_err();
        assert!(refused.contains("sub/x.recorded (changed)"), "{refused}");

        std::fs::write(dir.join("new.tsv"), b"").unwrap();
        std::fs::remove_file(dir.join("taxonomy.tsv")).unwrap();
        let moved = was.what_moved(&records_digest(&dir).unwrap());
        assert!(moved.contains("taxonomy.tsv (removed)"), "{moved}");
        assert!(moved.contains("new.tsv (added)"), "{moved}");

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(records_after_the_run(&was).is_err());
    }
}
