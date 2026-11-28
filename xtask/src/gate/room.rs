//! Room on the drives the gate writes to (task HOSTGUARD): free bytes under
//! the build directory and under the temp directory `cargo-semver-checks`
//! builds in, and the temp path's length.
//!
//! Why the pre-flight asks: drive D: filled to zero twice during parallel
//! work and once rustc died with an access violation that named no disk; the
//! api step's scratch test failed with "not enough space on disk (os error
//! 112)" because the temp directory was on a C: with 1.7 GB free; and a temp
//! directory nested deep under `.claude\` made the linker fail with LNK1104.
//! Each is a host that cannot run the gate honestly, and each was found
//! minutes into a run by an error about something else. Here they are
//! refused at `[1/6]`, by drive and by number.

use std::path::{Component, Path, PathBuf};

/// Bytes in one decimal gigabyte, the unit every message here uses.
pub(crate) const GB: u64 = 1_000_000_000;

// Measured 2026-10-05 on the reference host (16 threads, D: NTFS, `stable`,
// tree fe749b3d plus this task's xtask), in a fresh worktree whose `target/`
// did not exist, with other builds running on the machine (so the seconds
// are an upper figure and the bytes are not affected). Bytes are `du -sb`.
//
//   cold `cargo build --workspace --all-targets`     1149 s  26.70 GB
//   then the gate's build commands (clippy, clippy-no-pdb and its two
//   follow-ups, `cargo test --workspace --no-run`)    ~240 s  30.70 GB
//   the api step for remu64 (`target/semver-checks`)    22 s  +0.07 GB
//   touch remu64/src/lib.rs, the gate's builds again    565 s  +8.61 GB
//     (30.67 -> 39.28 GB: every test binary relinked, the old ones kept)
//   the test step's api-scratch test, peak under TEMP   269 s   1.195 GB
//     (sampled every 5 s and every 10 s in two runs: 1.195 GB both)
//
// Not measured: what the suite writes while it *runs* (the build commands
// were run with `--no-run`); the margins below are what covers it.

/// What the gate's build commands leave in a build directory that started
/// empty: 30.70 GB measured (see above).
pub(crate) const BUILD_COLD_MEASURED: u64 = 30_700_170_694;

/// The cold figure plus 20%, rounded up to a whole GB: 36.8 -> 37 GB.
pub(crate) const BUILD_COLD_NEEDED: u64 = 37 * GB;

/// What the gate's build commands add to a warm build directory after a
/// change to `remu64/src`, the crate every other one depends on, so the
/// largest rebuild one edit causes: 8.61 GB measured.
pub(crate) const BUILD_WARM_MEASURED: u64 = 8_605_992_253;

/// The warm figure plus 20%, rounded up to a whole GB: 10.3 -> 11 GB.
pub(crate) const BUILD_WARM_NEEDED: u64 = 11 * GB;

/// The peak under TEMP while the api-scratch test runs: 1.195 GB measured.
pub(crate) const SEMVER_SCRATCH_MEASURED: u64 = 1_195_074_608;

/// The scratch peak with 150% margin, 3 GB: the peak is sampled, so a
/// transient between samples is not in it, and every other test writes its
/// own (small) scratch under TEMP during the same step.
pub(crate) const TEMP_ROOM_NEEDED: u64 = 3 * GB;

/// How many characters below TEMP the api-scratch test links its deepest
/// output: 211 measured, for
/// `rdex-api-injection-25096\target\semver-checks\git-275429d901f6\local-rdex-0_1_0-x86_64_pc_windows_msvc-6c660d28e9a1872c\target\debug\build\crossbeam-deque-<16>\build_script_build-<16>.exe`,
/// plus 2 for a seven-digit process id and 4 for the longest build script
/// the workspace has (`windows_x86_64_msvc`, 82 characters under
/// `target\debug` against crossbeam-deque's 78): 217.
pub(crate) const SEMVER_SCRATCH_DEPTH: usize = 217;

/// The longest temp directory the pre-flight accepts, in UTF-16 units.
///
/// link.exe fails with LNK1104 on an output path of 260 characters or more
/// on this host (long paths are not enabled): measured 2026-10-05 with a
/// build script linked under target directories of growing length, 259
/// characters linked and 260 failed. 259 less the separator and
/// [`SEMVER_SCRATCH_DEPTH`] is 41; one more character of margin for a
/// version with a two-digit component in `local-rdex-0_1_0`: 40. The
/// api-scratch test with a 49-character TEMP (211 + 1 + 49 = 261) failed
/// with LNK1104, reproduced the same day.
pub(crate) const TEMP_PATH_MAX: usize = 40;

/// Free bytes on one drive, as the caller (with its quotas) may use them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiskSpace {
    /// Bytes this user may still write.
    pub(crate) free: u64,
    /// The volume's size.
    pub(crate) total: u64,
}

/// A directory the gate writes to and the room on its drive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Room {
    /// The directory, as the message names it.
    pub(crate) path: String,
    /// Free bytes on its drive, or why they could not be read.
    pub(crate) free: Result<u64, String>,
    /// Estimated reusable host debug bytes (the build directory only; 0 for the temp
    /// directory). A warm build directory needs less room than a cold one.
    pub(crate) used: u64,
}

impl Room {
    /// A room with every byte free, for the capable host of the tests.
    #[cfg(test)]
    pub(crate) const PLENTY: Room = Room {
        path: String::new(),
        free: Ok(u64::MAX),
        used: 0,
    };

    /// Measure the room at `path` (which need not exist yet: the drive of
    /// its nearest existing ancestor is the one it will be written to).
    pub(crate) fn measure(path: &Path, used: u64) -> Room {
        Room {
            path: path.display().to_string(),
            free: nearest_existing(path)
                .ok_or_else(|| format!("no part of {} exists", path.display()))
                .and_then(|existing| disk_space(&existing))
                .map(|space| space.free),
            used,
        }
    }
}

/// Let Cargo resolve config files, environment overrides, and path templates
/// exactly as it does for the subsequent commands. Never guess a warm cache.
pub(crate) fn cargo_dirs(workspace: &Path) -> Result<(PathBuf, PathBuf), String> {
    let output = std::process::Command::new(crate::util::cargo_bin())
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--locked",
            "--format-version=1",
            "--manifest-path",
        ])
        .arg(workspace.join("Cargo.toml"))
        .output()
        .map_err(|e| format!("cannot run cargo metadata to locate its build outputs: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|e| e.to_string())?;
    parse_cargo_dirs(text)
}

fn parse_cargo_dirs(text: &str) -> Result<(PathBuf, PathBuf), String> {
    let json = crate::corpus::json::parse(text)?;
    let dir = |key: &str| {
        json.get(key)
            .and_then(|v| v.as_str())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| format!("cargo metadata did not report an absolute {key}"))
    };
    Ok((dir("build_directory")?, dir("target_directory")?))
}

#[cfg(test)]
#[test]
fn metadata_with_missing_or_relative_paths_never_implies_a_workspace_cache() {
    for input in [
        "{}",
        r#"{"target_directory":"target"}"#,
        r#"{"target_directory":"dist","build_directory":"intermediate"}"#,
        "not json",
    ] {
        assert!(parse_cargo_dirs(input).is_err(), "{input}");
    }
}

/// The temp directory a child process will use: `std::env::temp_dir`,
/// which on Windows is `GetTempPath2W` — `TMP`, then `TEMP`, then
/// `USERPROFILE`, then the Windows directory, exactly the order
/// `cargo-semver-checks` (through `tempfile`) resolves it in.
pub(crate) fn temp_dir() -> PathBuf {
    std::env::temp_dir()
}

/// The drive `path` is on, as a message names it: `D:` for a drive letter,
/// `\\server\share` for a UNC path, and the path itself otherwise.
pub(crate) fn drive_of(path: &str) -> String {
    match Path::new(path).components().next() {
        Some(Component::Prefix(prefix)) => {
            let text = prefix.as_os_str().to_string_lossy().to_string();
            text.strip_prefix(r"\\?\").unwrap_or(&text).to_uppercase()
        }
        _ => path.to_string(),
    }
}

/// `bytes` in decimal gigabytes, one decimal place.
pub(crate) fn gb(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / GB as f64)
}

/// `bytes` in decimal gigabytes rounded up to one decimal place, for an
/// amount to free: rounding a shortfall down could print "free 0.0 GB".
pub(crate) fn gb_up(bytes: u64) -> String {
    let tenths = bytes.div_ceil(GB / 10);
    format!("{}.{} GB", tenths / 10, tenths % 10)
}

/// The path's length as Windows counts it against `MAX_PATH`.
pub(crate) fn path_units(path: &str) -> usize {
    path.encode_utf16().count()
}

/// `path` or its nearest ancestor that exists.
fn nearest_existing(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|candidate| !candidate.as_os_str().is_empty() && candidate.exists())
        .map(Path::to_path_buf)
}

/// Bytes under `dir`, without following a symbolic link or a junction out
/// of it, and skipping what cannot be read. Returns the total and how many
/// entries were skipped.
pub(crate) fn dir_size(dir: &Path) -> (u64, usize) {
    let mut total = 0u64;
    let mut skipped = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            skipped += 1;
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                skipped += 1;
                continue;
            };
            // `symlink_metadata`: a symbolic link or a junction is counted as
            // itself and never entered (std's `is_symlink` is true for both).
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                skipped += 1;
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    (total, skipped)
}

/// Free and total bytes on the drive holding the existing directory `dir`.
#[cfg(windows)]
pub(crate) fn disk_space(dir: &Path) -> Result<DiskSpace, String> {
    use std::os::windows::ffi::OsStrExt;

    // The declaration is `unsafe` to write because nothing checks it against
    // the export: it is the documented signature, and the call below is its
    // only use.
    #[expect(
        unsafe_code,
        reason = "required FFI: the declaration of kernel32's GetDiskFreeSpaceExW, called once below (task HOSTGUARD)"
    )]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        // BOOL GetDiskFreeSpaceExW(LPCWSTR lpDirectoryName,
        //   PULARGE_INTEGER lpFreeBytesAvailableToCaller,
        //   PULARGE_INTEGER lpTotalNumberOfBytes,
        //   PULARGE_INTEGER lpTotalNumberOfFreeBytes);
        // ULARGE_INTEGER is a union whose one 64-bit member is QuadPart, so
        // a pointer to a u64 is a pointer to one.
        fn GetDiskFreeSpaceExW(
            directory: *const u16,
            free_to_caller: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }

    let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(format!("{} contains a NUL", dir.display()));
    }
    wide.push(0);
    let mut free = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    // SAFETY: `wide` is a live, NUL-terminated UTF-16 string (the NUL pushed
    // above, and no interior NUL by the check before it) that outlives the
    // call; the three out-pointers are distinct, aligned, writable `u64`
    // locals that outlive the call, and `u64` has the size and alignment of
    // ULARGE_INTEGER. The function reads the string and writes the three
    // integers and retains none of the pointers. The declaration above is
    // the documented `stdcall`/`system` signature of kernel32's export.
    #[expect(
        unsafe_code,
        reason = "required FFI: free disk space has no std API, and parsing fsutil or PowerShell output is locale-dependent (task HOSTGUARD)"
    )]
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, &mut total_free) };
    if ok == 0 {
        return Err(format!(
            "GetDiskFreeSpaceExW({}) failed: {}",
            dir.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(DiskSpace { free, total })
}

/// Off Windows the gate is refused for being off Windows; this says so too.
#[cfg(not(windows))]
pub(crate) fn disk_space(dir: &Path) -> Result<DiskSpace, String> {
    Err(format!(
        "free space under {} is read on Windows only",
        dir.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The invariants the `unsafe` block relies on, broken from the safe
    /// side: a real directory gives a plausible answer, a drive that does
    /// not exist and a path with an interior NUL give an error, never a
    /// zero that reads as "full" or garbage that reads as "room".
    #[cfg(windows)]
    #[test]
    fn disk_space_reads_the_workspace_drive_and_refuses_what_is_not_there() {
        let workspace = crate::util::workspace_root();
        let space = disk_space(&workspace).expect("the workspace drive has a size");
        assert!(space.total > GB, "{space:?}");
        assert!(space.free <= space.total, "{space:?}");
        // Agrees with the same question asked of the drive's root.
        let root: PathBuf = workspace.components().take(2).collect();
        let at_root = disk_space(&root).expect("the drive root has a size");
        assert_eq!(at_root.total, space.total);

        // No volume answers to a letter that is not mounted; find one.
        let unmounted = ('E'..='Z')
            .rev()
            .map(|letter| PathBuf::from(format!("{letter}:\\")))
            .find(|root| !root.exists())
            .expect("some drive letter is free");
        let err = disk_space(&unmounted).expect_err("an unmounted drive has no space");
        assert!(err.contains("GetDiskFreeSpaceExW"), "{err}");

        let nul = PathBuf::from("C:\\a\u{0}b");
        let err = disk_space(&nul).expect_err("an interior NUL is refused before the call");
        assert!(err.contains("NUL"), "{err}");
    }

    #[test]
    fn a_room_under_a_path_not_yet_created_is_its_drives() {
        let workspace = crate::util::workspace_root();
        let room = Room::measure(&workspace.join("no-such-dir").join("target"), 0);
        if cfg!(windows) {
            assert!(room.free.is_ok(), "{room:?}");
        }
    }

    #[test]
    fn drives_are_named_by_letter_or_share() {
        if cfg!(windows) {
            assert_eq!(drive_of(r"d:\w8t"), "D:");
            assert_eq!(drive_of(r"C:\Users\x\AppData\Local\Temp"), "C:");
            assert_eq!(drive_of(r"\\?\D:\w8t"), "D:");
            assert_eq!(drive_of(r"\\server\share\t"), r"\\SERVER\SHARE");
        }
        assert_eq!(drive_of("relative"), "relative");
    }

    #[test]
    fn sizes_do_not_follow_links_out_of_the_tree() {
        let root = std::env::temp_dir().join(format!("xtask-hg-size-{}", std::process::id()));
        let _scratch = crate::test_support::ScratchStore(root.clone());
        let inside = root.join("tree");
        let outside = root.join("outside");
        std::fs::create_dir_all(inside.join("a")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(inside.join("a").join("f"), [0u8; 1000]).unwrap();
        std::fs::write(outside.join("big"), [0u8; 50_000]).unwrap();
        assert_eq!(dir_size(&inside), (1000, 0));
        if cfg!(windows) {
            crate::worktrees::make_junction(&inside.join("link"), &outside).unwrap();
            assert_eq!(dir_size(&inside).0, 1000, "a junction was followed");
        }
    }
}
