//! The Windows behaviour `PieceMemory`'s one `unsafe` block relies on, measured
//! (task ARCH-AUDIT-2a1, door-shape §4, step 0 of the brief).
//!
//! `memmap2::Mmap::map` is unsafe because the mapped slice must not change
//! while it is borrowed. `PieceMemory` opens each piece's file for reading
//! with `share_mode(FILE_SHARE_READ)` — no `FILE_SHARE_WRITE`, no
//! `FILE_SHARE_DELETE` — and argues that, while that handle lives, nothing
//! can write the file. Three claims carry that argument, and each is a test
//! here, against the OS rather than against `PieceMemory`:
//!
//! - (a) the deny-write open is refused while another handle holds write
//!   access (so a file being written is refused, not mapped);
//! - (b) a write open is refused while the deny-write handle lives;
//! - (c) a writable **section object** (`CreateFileMapping` with
//!   `PAGE_READWRITE`) whose file handle was closed still blocks the
//!   deny-write open, and so does a writable **view** whose section and file
//!   handles were both closed. A handle being closed releases its share
//!   access; what still blocks the open is the file system asking the memory
//!   manager whether user-writable references to the file remain.
//!
//! A control shows the open can succeed: a read-only section with its file
//! handle closed does not block it. Without that control, (c) passing could
//! mean only that the open always fails here.
//!
//! The FFI below is test code (`tests/` is exempt from the crate lints): it
//! creates the writers the argument must exclude.

#![cfg(windows)]

#[path = "shared_tmp/run_directory.rs"]
mod run_directory;
#[path = "shared_tmp/mod.rs"]
mod shared_tmp;

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

const FILE_SHARE_READ: u32 = 0x1;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const FILE_MAP_READ: u32 = 0x4;
const FILE_MAP_WRITE: u32 = 0x2;
const ERROR_SHARING_VIOLATION: i32 = 32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileMappingW(
        file: *mut c_void,
        attributes: *const c_void,
        protect: u32,
        size_high: u32,
        size_low: u32,
        name: *const u16,
    ) -> *mut c_void;
    fn MapViewOfFile(
        mapping: *mut c_void,
        access: u32,
        offset_high: u32,
        offset_low: u32,
        bytes: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(base: *const c_void) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

/// A file of one page under this process's run directory.
fn page_file(name: &str) -> PathBuf {
    let dir = crate::run_directory::process_directory("piece-share-mode-");
    let path = dir.join(name);
    let mut file = File::create(&path).expect("creating the probe file");
    file.write_all(&[0x5a; 0x1000])
        .expect("writing the probe file");
    path
}

/// The open `PieceMemory` makes: read access, sharing read only.
fn deny_write_open(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

fn is_sharing_violation(result: &std::io::Result<File>) -> bool {
    matches!(result, Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION))
}

fn describe(result: &std::io::Result<File>) -> String {
    match result {
        Ok(_) => "the open SUCCEEDED".to_string(),
        Err(error) => format!(
            "the open failed: {error} (os error {:?})",
            error.raw_os_error()
        ),
    }
}

/// A section of `protect` over `file`'s whole length; panics naming the OS
/// error when it cannot be made.
fn section(file: &File, protect: u32) -> *mut c_void {
    // SAFETY: test code; the handle is a live file handle owned by `file`.
    let mapping = unsafe {
        CreateFileMappingW(
            file.as_raw_handle(),
            std::ptr::null(),
            protect,
            0,
            0,
            std::ptr::null(),
        )
    };
    assert!(
        !mapping.is_null(),
        "CreateFileMappingW: {}",
        std::io::Error::last_os_error()
    );
    mapping
}

fn close(handle: *mut c_void) {
    // SAFETY: test code; `handle` is a handle this test opened and still owns.
    assert_ne!(unsafe { CloseHandle(handle) }, 0, "CloseHandle");
}

#[test]
fn a_deny_write_open_is_refused_while_another_handle_holds_write_access() {
    let path = page_file("a.bin");
    let writer = OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("the writer's open");
    let ours = deny_write_open(&path);
    assert!(
        is_sharing_violation(&ours),
        "(a): with a write handle open, {}",
        describe(&ours)
    );
    drop(writer);
    let ours = deny_write_open(&path);
    assert!(
        ours.is_ok(),
        "(a) control: with the writer gone, {}",
        describe(&ours)
    );
}

#[test]
fn a_write_open_is_refused_while_the_deny_write_handle_lives() {
    let path = page_file("b.bin");
    let ours = deny_write_open(&path).expect("our open");
    for (what, result) in [
        ("write", OpenOptions::new().write(true).open(&path)),
        (
            "write sharing everything",
            OpenOptions::new().write(true).share_mode(0x7).open(&path),
        ),
        ("truncate (create)", File::create(&path)),
    ] {
        assert!(
            is_sharing_violation(&result),
            "(b): a {what} open while ours lives: {}",
            describe(&result)
        );
    }
    drop(ours);
}

#[test]
fn a_writable_section_whose_file_handle_is_closed_still_blocks_a_deny_write_open() {
    let path = page_file("c.bin");
    let writer = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("the writer's open");
    let mapping = section(&writer, PAGE_READWRITE);
    drop(writer);
    let ours = deny_write_open(&path);
    let blocked = is_sharing_violation(&ours);
    let seen = describe(&ours);
    drop(ours);
    close(mapping);
    assert!(
        blocked,
        "(c): a PAGE_READWRITE section object alive, its file handle closed: {seen}. The SAFETY argument of PieceMemory's map is FALSE on this host: stop and report (brief step 4)"
    );
}

#[test]
fn a_writable_view_whose_handles_are_all_closed_still_blocks_a_deny_write_open() {
    let path = page_file("c2.bin");
    let writer = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("the writer's open");
    let mapping = section(&writer, PAGE_READWRITE);
    // SAFETY: test code; `mapping` is a live section handle of one page.
    let view = unsafe { MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0) };
    assert!(
        !view.is_null(),
        "MapViewOfFile: {}",
        std::io::Error::last_os_error()
    );
    close(mapping);
    drop(writer);
    let ours = deny_write_open(&path);
    let blocked = is_sharing_violation(&ours);
    let seen = describe(&ours);
    drop(ours);
    // SAFETY: test code; `view` is the view mapped above, not yet unmapped.
    assert_ne!(unsafe { UnmapViewOfFile(view) }, 0, "UnmapViewOfFile");
    assert!(
        blocked,
        "(c'): a writable view alive, its section and file handles closed: {seen}. The SAFETY argument of PieceMemory's map is FALSE on this host: stop and report (brief step 4)"
    );
}

/// The control: a section that cannot write does not block the open, so the
/// two tests above measure the writable reference, not an open that always
/// fails.
#[test]
fn a_read_only_section_whose_file_handle_is_closed_does_not_block_the_open() {
    let path = page_file("control.bin");
    let reader = OpenOptions::new()
        .read(true)
        .open(&path)
        .expect("the reader's open");
    let mapping = section(&reader, PAGE_READONLY);
    // SAFETY: test code; `mapping` is a live section handle of one page.
    let view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0) };
    assert!(
        !view.is_null(),
        "MapViewOfFile: {}",
        std::io::Error::last_os_error()
    );
    drop(reader);
    let ours = deny_write_open(&path);
    let seen = describe(&ours);
    let opened = ours.is_ok();
    drop(ours);
    // SAFETY: test code; `view` is the view mapped above, not yet unmapped.
    assert_ne!(unsafe { UnmapViewOfFile(view) }, 0, "UnmapViewOfFile");
    close(mapping);
    assert!(
        opened,
        "control: a PAGE_READONLY section and view alive, the file handle closed: {seen}"
    );
}
