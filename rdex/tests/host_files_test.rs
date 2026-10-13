//! The host-file reader every host oracle leaves files out through
//! (`host_files/mod.rs`, task HOSTREAD), held to its record and its rule
//! with a file this test itself holds open without `FILE_SHARE_READ`.

mod host_files;

#[cfg(windows)]
mod held {
    use super::host_files;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    /// A scratch file of its own per test, under the temp directory.
    fn scratch(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("rdex-host-files-{}-{name}.bin", std::process::id()));
        std::fs::write(&path, b"held bytes").expect("the scratch file is written");
        path
    }

    /// The file opened with no sharing at all: every other open of it,
    /// `fs::read`'s included, fails with ERROR_SHARING_VIOLATION until
    /// the handle is dropped.
    fn hold(path: &PathBuf) -> std::fs::File {
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(path)
            .expect("the scratch file opens without sharing")
    }

    #[test]
    fn a_file_held_without_share_read_is_recorded_with_error_32() {
        let path = scratch("held");
        let handle = hold(&path);
        let started = Instant::now();
        let failure = host_files::read(&path).expect_err("a held file cannot be read");
        let took = started.elapsed();
        drop(handle);
        let _ = std::fs::remove_file(&path);
        assert_eq!(failure.path, path, "{failure:?}");
        assert_eq!(failure.os_code, Some(32), "{failure:?}");
        assert!(
            failure.text.contains("os error 32"),
            "the record carries the OS text: {failure:?}"
        );
        // The rule: one re-read after the wait, recorded as tried.
        assert!(
            failure.reread,
            "a sharing violation is re-read once: {failure:?}"
        );
        assert!(
            took >= host_files::HELD_WAIT,
            "the re-read came after the wait ({took:?} < {:?})",
            host_files::HELD_WAIT
        );
        assert!(
            took < host_files::HELD_WAIT * 8,
            "one bounded re-read, not a loop ({took:?})"
        );
    }

    #[test]
    fn a_hold_released_during_the_wait_is_read_and_the_cure_is_recorded() {
        let path = scratch("released");
        let handle = hold(&path);
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(host_files::HELD_WAIT / 5);
            drop(handle);
        });
        let mut files = host_files::HostFiles::default();
        let bytes = files.read(&path);
        releaser.join().unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            bytes.as_deref(),
            Some(&b"held bytes"[..]),
            "{}",
            files.report()
        );
        assert_eq!(files.left_out().len(), 0, "{}", files.report());
        assert_eq!(files.cured().len(), 1, "{}", files.report());
        assert_eq!(files.cured()[0].os_code, Some(32), "{}", files.report());
        assert!(
            files.report().contains("read on the re-read"),
            "the cure is in the message: {}",
            files.report()
        );
        files.assert_at_most(0, "scratch");
    }

    #[test]
    fn a_file_still_held_after_the_re_read_counts_against_the_cap_by_name() {
        let path = scratch("capped");
        let handle = hold(&path);
        let mut files = host_files::HostFiles::default();
        assert!(files.read(&path).is_none());
        drop(handle);
        let _ = std::fs::remove_file(&path);
        assert_eq!(files.left_out().len(), 1);
        files.assert_at_most(1, "scratch");
        let message = std::panic::catch_unwind(|| files.assert_at_most(0, "scratch"))
            .expect_err("one left out is above a cap of 0");
        let message = message
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default();
        assert!(message.contains(&path.display().to_string()), "{message}");
        assert!(message.contains("os error 32"), "{message}");
        assert!(message.contains("above the 0"), "{message}");
    }

    #[test]
    fn a_missing_file_is_recorded_at_once_without_a_re_read() {
        let path = std::env::temp_dir().join(format!(
            "rdex-host-files-{}-never-written.bin",
            std::process::id()
        ));
        let started = Instant::now();
        let failure = host_files::read(&path).expect_err("the file does not exist");
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_eq!(failure.kind, std::io::ErrorKind::NotFound, "{failure:?}");
        assert_eq!(failure.os_code, Some(2), "{failure:?}");
        assert!(failure.is_absent() && !failure.is_held() && !failure.reread);
    }

    #[test]
    fn the_report_is_sorted_and_capped_with_the_total() {
        let mut files = host_files::HostFiles::default();
        for index in (0..host_files::SHOWN + 5).rev() {
            let path = std::env::temp_dir().join(format!("rdex-host-files-absent-{index:03}"));
            assert!(files.read(&path).is_none());
        }
        let report = files.report();
        let first = report.find("absent-000").expect(&report);
        let second = report.find("absent-001").expect(&report);
        assert!(first < second, "sorted: {report}");
        assert!(
            !report.contains(&format!("absent-{:03}", host_files::SHOWN)),
            "{report}"
        );
        assert!(
            report.contains(&format!("{} left out", host_files::SHOWN + 5))
                && report.contains("and 5 more"),
            "{report}"
        );
    }
}
