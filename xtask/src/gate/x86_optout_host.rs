//! The pre-flight's SysWOW64 rows of the x86 opt-out record (task
//! X86-RECALL C1d2): `rdex/tests/x86_optout_sets.rs` compares the opt-out
//! on five of this host's 32-bit system DLLs, each only while it is the file
//! the FACTS 29 record names by SHA-256, and under
//! `RDEX_REQUIRE_X86_OPTOUT_HOST=1` a row it could not compare fails step 5.
//! A Windows update that moves one is said here, at `[1/N]`, by name.

use crate::gate::preflight::HostFacts;
use crate::gate::sha256::sha256_hex;
use std::path::{Path, PathBuf};

/// The record the test compares against, compiled in so the pre-flight and
/// the test read one file, and that file is in the tree the gate digests.
pub(crate) const X86_OPTOUT_RECORD: &str = include_str!("../../../rdex/tests/x86_optout.recorded");

/// The Windows directory whose `SysWOW64` the probe reads:
/// `XTASK_X86_OPTOUT_SYSTEM_ROOT` when set (the seam a test or an injection
/// uses to name a directory that does not hold the recorded files), else
/// `SystemRoot`, the one the test reads, else `C:\Windows`.
pub(crate) fn x86_optout_system_root() -> PathBuf {
    std::env::var_os("XTASK_X86_OPTOUT_SYSTEM_ROOT")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("SystemRoot"))
        .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
}

/// The record's `syswow64:` rows as (file, SHA-256): its lines that are
/// neither comments nor blank, `<input>\t<sha256>\t...`.
fn host_rows(record: &str) -> Vec<(&str, &str)> {
    record
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let mut fields = l.split('\t');
            let file = fields.next()?.strip_prefix("syswow64:")?;
            Some((file, fields.next()?))
        })
        .collect()
}

/// Whether every `syswow64:` row of `record` is the file under
/// `system_root\SysWOW64` it names, by SHA-256: `Ok(rows)` with their
/// count, `Err` naming each row that is absent, unreadable or another
/// file. A record with no such row reads as reshaped and is refused, never
/// a check of nothing.
pub(crate) fn x86_optout_host_of(record: &str, system_root: &Path) -> Result<usize, String> {
    let rows = host_rows(record);
    if rows.is_empty() {
        return Err("rdex/tests/x86_optout.recorded has no syswow64: row (reshaped?), so there is nothing to check".to_string());
    }
    let mut problems = Vec::new();
    for &(file, recorded) in &rows {
        let path = system_root.join("SysWOW64").join(file);
        match std::fs::read(&path) {
            Ok(bytes) => {
                let digest = sha256_hex(&bytes);
                if digest != recorded {
                    problems.push(format!(
                        "{} is SHA-256 {digest}, not the {recorded} recorded",
                        path.display()
                    ));
                }
            }
            Err(error) => problems.push(format!("{} cannot be read: {error}", path.display())),
        }
    }
    if problems.is_empty() {
        Ok(rows.len())
    } else {
        Err(problems.join("; "))
    }
}

/// The pre-flight's line about the opt-out's host rows when it passed, so a
/// log says what the strict leg compared against.
pub(crate) fn x86_optout_host_pass_line(facts: &HostFacts) -> String {
    match &facts.x86_optout_host {
        Ok(rows) => format!(
            "x86 opt-out host: {rows} SysWOW64 file(s) are the ones rdex/tests/x86_optout.recorded names by SHA-256"
        ),
        Err(why) => format!("x86 opt-out host: not the recorded files ({why})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::preflight::preflight;
    use crate::test_support::CAPABLE;

    /// The record's host half is the five DLLs the test compares.
    #[test]
    fn the_record_names_five_syswow64_rows() {
        let rows = host_rows(X86_OPTOUT_RECORD);
        let files: Vec<&str> = rows.iter().map(|&(file, _)| file).collect();
        assert_eq!(
            files,
            [
                "kernel32.dll",
                "user32.dll",
                "msvcrt.dll",
                "ws2_32.dll",
                "shlwapi.dll"
            ]
        );
        assert!(rows.iter().all(|&(_, digest)| digest.len() == 64));
    }

    /// C1d2 (opus P3-3): a host whose SysWOW64 rows no longer match the
    /// record is refused at the pre-flight by name, with the variable that
    /// would otherwise fail step 5; a directory that holds none of the files
    /// names every row; a file that is there but another is named as such.
    #[test]
    fn a_host_whose_syswow64_rows_moved_is_refused_by_name() {
        let probed = x86_optout_host_of(X86_OPTOUT_RECORD, Path::new(r"Q:\no-such-windows-c1d2"));
        let why = probed.clone().unwrap_err();
        for file in [
            "kernel32.dll",
            "user32.dll",
            "msvcrt.dll",
            "ws2_32.dll",
            "shlwapi.dll",
        ] {
            assert!(why.contains(file), "{why}");
        }
        let err = preflight(HostFacts {
            x86_optout_host: probed,
            ..CAPABLE
        })
        .unwrap_err();
        assert!(err.contains("RDEX_REQUIRE_X86_OPTOUT_HOST"), "{err}");
        assert!(err.contains("x86_optout_record.rs"), "{err}");
        assert!(
            err.contains(r"Q:\no-such-windows-c1d2\SysWOW64\user32.dll"),
            "{err}"
        );

        let scratch = std::env::temp_dir().join(format!("xtask-c1d2-{}", std::process::id()));
        let wow = scratch.join("SysWOW64");
        std::fs::create_dir_all(&wow).expect("scratch SysWOW64");
        let record = "# a record\nrepo:tests/a.bin\t00\nsyswow64:one.dll\tba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\nsyswow64:two.dll\tba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";
        std::fs::write(wow.join("one.dll"), b"abc").expect("one.dll");
        std::fs::write(wow.join("two.dll"), b"abd").expect("two.dll");
        let moved = x86_optout_host_of(record, &scratch);
        std::fs::write(wow.join("two.dll"), b"abc").expect("two.dll");
        let matched = x86_optout_host_of(record, &scratch);
        let _ = std::fs::remove_dir_all(&scratch);
        let moved = moved.unwrap_err();
        assert!(
            moved.contains("two.dll is SHA-256 ") && !moved.contains("one.dll"),
            "{moved}"
        );
        assert_eq!(matched, Ok(2));
        assert!(
            x86_optout_host_of("# reshaped\n", &scratch)
                .unwrap_err()
                .contains("reshaped")
        );
    }
}
