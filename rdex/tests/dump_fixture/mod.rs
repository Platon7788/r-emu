//! Writing a minidump of the test process itself, for every `rdex` test that
//! needs one: the `MiniDumpWriteDump` FFI, the memory callback that decides
//! which ranges the writer captures, and the host gate that turns "not Windows
//! on x86-64" into a counted skip or, under a strict variable, a failure.
//!
//! # Why this is a directory module
//!
//! `minidump_host_oracle.rs` and `structure_census.rs` each carried a copy of
//! this — the same seven `kernel32` declarations, the same `dbghelp` lookup,
//! the same `CreateFileW`/`MiniDumpWriteDump`/`CloseHandle` sequence, the same
//! short-file check — and the copies had already drifted (one offered ranges
//! through a callback, the other passed a null one). Two more oracles are about
//! to write dumps, one of them with an exception record. Four copies of an FFI
//! block whose one real hazard is a **packing** mistake (see
//! [`CALLBACK_TYPE_OFFSET`] and [`MINIDUMP_EXCEPTION_INFORMATION`]) is four
//! places to make it; this is one. The last private copy —
//! `peb_cross_format_oracle.rs`, which wrote its dump with a null callback —
//! joined in hardening wave 4, once a dump written through [`write_dump`] with
//! no ranges was measured to carry the same stream set as one written with no
//! callback at all. Every dump an `rdex` test binary writes is written here:
//! the last private writer — `wow64_host_oracle.rs`'s, which dumps a *child*
//! process and used the same code once on itself — became [`write_dump_of`]
//! in hardening wave 5, and its self-dump goes through [`write_dump`]. The
//! one exception left is the i686 child programs (`win32_fixture/`,
//! `wow64_probe/`): separate 32-bit binaries built by `rustc` at test time,
//! which call `MiniDumpWriteDump` from their own `SysWOW64` `dbghelp` because
//! that is the 32-bit view the oracle compares against. `api_census.rs` has
//! the test that pins the name to this directory and those two.
//!
//! Like `pe_fixture/`, it is a `mod dump_fixture;` in each test that uses it —
//! a separate copy compiled into each binary, not a shared crate.
//!
//! # What is here and what is not
//!
//! - [`write_dump`] / [`write_dump_with_exception`]: the writer, with the
//!   caller's own ranges offered through the memory callback and, for the
//!   second, a `MINIDUMP_EXCEPTION_INFORMATION` passed through. One write at
//!   a time per process, under a lock — see `ONE_WRITER_AT_A_TIME` for the
//!   measurement that put it there.
//! - [`write_dump_with_user_streams`]: the same, with `MINIDUMP_USER_STREAM`s
//!   handed in through `UserStreamParam` (wave 6 task 8: the comment
//!   streams, which no writer produces on its own; the packing of both
//!   structures is pinned by `const` assertions beside them).
//! - [`write_dump_of`]: the same call over *another* process, by handle and
//!   id — the WOW64 oracle's 64-bit view of its 32-bit child. Same lock:
//!   `dbghelp` documents every one of its functions as single-threaded,
//!   whichever process the dump is of.
//! - [`dump_directory`]: where to write them — a per-run directory under
//!   `CARGO_TARGET_TMPDIR`, named by the caller's prefix, with the directories
//!   earlier runs of the same caller left behind swept away.
//! - [`system_export`]: an export out of a system DLL, by name, the way a guest
//!   would resolve it — `dbghelp.lib` is not on every toolchain, so
//!   `MiniDumpWriteDump` is looked up rather than linked.
//! - The `MINIDUMP_TYPE` flags the callers compose their dump types from.
//! - [`skip_unless_windows_x64`]: the host gate, parameterised on the strict
//!   variable because each oracle keeps its own (`xtask`'s gate sets every one
//!   and has a test that derives the list from these files).
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` with one `#[allow]`ed block and this
//! file changes nothing about that: `tests/` is a separate crate and calling
//! `MiniDumpWriteDump` on this process is the point of it.

use std::sync::atomic::{AtomicUsize, Ordering};

// ===========================================================================
// The host gate
// ===========================================================================

/// How many times a test in this binary has skipped for want of a Windows
/// x86-64 host. Nothing reads it at run time; it exists so a skip is
/// *countable* rather than only an `eprintln!` that `cargo test` swallows.
static SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether the calling test should skip: `true` on a host that is not Windows
/// on x86-64 (the skip is counted and printed), `false` on one that is. With
/// `strict_var` set to `1` in the environment a skip is a panic naming that
/// variable instead, so that coverage cannot vanish quietly.
///
/// `strict_var` is the caller's own `RDEX_REQUIRE_*` name — the oracle and the
/// census each keep one, and `xtask` sets them all.
///
/// Unused in the one binary that keeps a gate of its own, the WOW64 oracle,
/// which is what the allowance is for; the other five read it.
#[allow(dead_code)]
pub fn skip_unless_windows_x64(strict_var: &str) -> bool {
    skip_decision(
        strict_var,
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var(strict_var).as_deref() == Ok("1"),
    )
}

/// The decision behind [`skip_unless_windows_x64`], taking both inputs as
/// arguments so the strict-mode panic can be exercised by a unit test on a host
/// that genuinely *is* Windows — there is otherwise no way to prove that path
/// works without a machine that is not.
///
/// The default is a quiet skip: a contributor on Linux should see clean `ok`s.
/// But a skip and a real pass produce the identical `ok`, which stops being
/// harmless the moment something depends on these comparisons having actually
/// run. `strict_var=1` is the opt-in for whoever needs that proof. Same shape,
/// and the same reasoning, as `REMU64_REQUIRE_AVX`.
fn skip_decision(strict_var: &str, host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return false;
    }
    SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{strict_var}=1 but this host is not Windows on x86-64: the comparisons against a dump of this process did not run, so the test verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so it can neither read System32 nor call MiniDumpWriteDump, and there is no reference here for what rdex reads out of an image or a dump"
    );
    true
}

/// The path a non-Windows host would take with the opt-in set — the one thing
/// this file cannot otherwise prove on a Windows machine.
///
/// `SKIPPED` is process-global and `cargo test` runs this binary's tests in
/// parallel, so an exact `before + 1` would race whichever sibling lands
/// between the two reads. `>` is the invariant this call actually owns.
#[test]
fn strict_mode_panics_on_skip() {
    let before = SKIPPED.load(Ordering::Relaxed);
    let result =
        std::panic::catch_unwind(|| skip_decision("RDEX_REQUIRE_MINIDUMP_ORACLE", false, true));
    let message = match result {
        Err(payload) => payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default(),
        Ok(_) => panic!("strict mode must panic on a skip"),
    };
    assert!(
        message.starts_with("RDEX_REQUIRE_MINIDUMP_ORACLE=1 but"),
        "the panic must name the caller's own strict variable, not a fixed one: {message:?}"
    );
    assert!(
        SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

/// The unchanged default: not Windows, no opt-in, a quiet skip.
#[test]
fn lenient_mode_skips_quietly() {
    assert!(skip_decision("RDEX_REQUIRE_MINIDUMP_ORACLE", false, false));
}

/// The opt-in must never fire on a host that can run the cases.
#[test]
fn a_windows_host_short_circuits_before_the_strict_check() {
    assert!(!skip_decision("RDEX_REQUIRE_MINIDUMP_ORACLE", true, true));
}

// ===========================================================================
// The writer: Windows on x86-64 only
// ===========================================================================

#[cfg(all(windows, target_arch = "x86_64"))]
pub use dumps::*;

#[cfg(all(windows, target_arch = "x86_64"))]
mod dumps {
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};

    pub type Handle = *mut c_void;

    /// The genuine Windows API, declared here rather than pulled in as a
    /// dependency for the same reason `winapi_host_oracle.rs` declares its own:
    /// the whole list is seven functions.
    #[allow(non_snake_case)]
    pub mod win32 {
        use super::Handle;
        use std::ffi::c_void;

        unsafe extern "system" {
            pub fn GetCurrentProcess() -> Handle;
            pub fn GetCurrentProcessId() -> u32;
            pub fn GetLastError() -> u32;
            pub fn CloseHandle(handle: Handle) -> i32;
            pub fn CreateFileW(
                name: *const u16,
                access: u32,
                share: u32,
                security: *mut c_void,
                disposition: u32,
                flags: u32,
                template: Handle,
            ) -> Handle;
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
        }
    }

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const CREATE_ALWAYS: u32 = 2;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const INVALID_HANDLE_VALUE: isize = -1;

    /// `MINIDUMP_TYPE`, the flags a caller composes `dump_type` from.
    pub const MINIDUMP_NORMAL: u32 = 0;
    pub const MINIDUMP_WITH_FULL_MEMORY: u32 = 0x2;
    pub const MINIDUMP_WITH_HANDLE_DATA: u32 = 0x4;
    pub const MINIDUMP_WITH_UNLOADED_MODULES: u32 = 0x20;
    /// What puts the PEB and every thread's TEB into the file — the flag the
    /// cross-format PEB comparison exists on.
    pub const MINIDUMP_WITH_PROCESS_THREAD_DATA: u32 = 0x100;
    pub const MINIDUMP_WITH_FULL_MEMORY_INFO: u32 = 0x800;
    pub const MINIDUMP_WITH_THREAD_INFO: u32 = 0x1000;
    pub const MINIDUMP_WITH_TOKEN_INFORMATION: u32 = 0x4_0000;

    /// Every flag above, by name, for the check below.
    const DUMP_TYPE_FLAGS: [(&str, u32); 7] = [
        ("MiniDumpWithFullMemory", MINIDUMP_WITH_FULL_MEMORY),
        ("MiniDumpWithHandleData", MINIDUMP_WITH_HANDLE_DATA),
        (
            "MiniDumpWithUnloadedModules",
            MINIDUMP_WITH_UNLOADED_MODULES,
        ),
        (
            "MiniDumpWithProcessThreadData",
            MINIDUMP_WITH_PROCESS_THREAD_DATA,
        ),
        ("MiniDumpWithFullMemoryInfo", MINIDUMP_WITH_FULL_MEMORY_INFO),
        ("MiniDumpWithThreadInfo", MINIDUMP_WITH_THREAD_INFO),
        (
            "MiniDumpWithTokenInformation",
            MINIDUMP_WITH_TOKEN_INFORMATION,
        ),
    ];

    /// The callers `|` these together and label the result by name, and the
    /// census attributes each stream it finds to the label. Two flags with the
    /// same bit, or one that is two bits, would make a label lie about which
    /// flag brought a stream, and the arithmetic cannot notice.
    #[test]
    fn the_dump_type_flags_are_distinct_single_bits() {
        assert_eq!(MINIDUMP_NORMAL, 0, "MiniDumpNormal is the absence of flags");
        for (index, (name, flag)) in DUMP_TYPE_FLAGS.iter().enumerate() {
            assert!(
                flag.is_power_of_two(),
                "{name} = {flag:#x} is not a single bit"
            );
            for (other_name, other) in &DUMP_TYPE_FLAGS[..index] {
                assert_ne!(flag, other, "{name} and {other_name} are the same bit");
            }
        }
    }

    /// `MINIDUMP_EXCEPTION_INFORMATION`, the `ExceptionParam` of
    /// `MiniDumpWriteDump`: the thread that faulted, its `EXCEPTION_POINTERS`,
    /// and whether those pointers are valid in the calling process
    /// (`ClientPointers = FALSE`) or in the target's.
    ///
    /// **Packed to four, not naturally aligned.** `minidumpapiset.h` wraps its
    /// whole body in `#include <pshpack4.h>` … `#include <poppack.h>` (lines 24
    /// and 1542 of the 10.0.28000.0 copy) and this structure is defined at line
    /// 417, inside it — the same packing that puts `CallbackType` at
    /// [`CALLBACK_TYPE_OFFSET`]. So `ExceptionPointers` is at offset **4** and
    /// the whole thing is 16 bytes. At natural alignment it would sit at 8 and
    /// `dbghelp` would read the pointer out of four bytes of padding glued to
    /// half of the real one, and the dump would carry no exception stream or
    /// the writer would fault. The `const` assertions below pin both numbers.
    #[repr(C, packed(4))]
    #[allow(non_camel_case_types, non_snake_case)]
    pub struct MINIDUMP_EXCEPTION_INFORMATION {
        pub ThreadId: u32,
        pub ExceptionPointers: *mut c_void,
        pub ClientPointers: i32,
    }

    const _: () = assert!(std::mem::size_of::<MINIDUMP_EXCEPTION_INFORMATION>() == 16);
    const _: () =
        assert!(std::mem::offset_of!(MINIDUMP_EXCEPTION_INFORMATION, ExceptionPointers) == 4);
    const _: () =
        assert!(std::mem::offset_of!(MINIDUMP_EXCEPTION_INFORMATION, ClientPointers) == 12);

    /// `MINIDUMP_USER_STREAM`, packed to four like everything in
    /// `minidumpapiset.h`: the `PVOID Buffer` sits at 8 either way, and the
    /// structure is 16 bytes.
    #[repr(C, packed(4))]
    #[allow(non_camel_case_types, non_snake_case)]
    pub struct MINIDUMP_USER_STREAM {
        pub Type: u32,
        pub BufferSize: u32,
        pub Buffer: *mut c_void,
    }
    const _: () = assert!(std::mem::size_of::<MINIDUMP_USER_STREAM>() == 16);

    /// `MINIDUMP_USER_STREAM_INFORMATION`: under `pshpack4.h` the array
    /// pointer is at **4**, not 8, and the structure is 12 bytes — the same
    /// packing trap as [`MINIDUMP_EXCEPTION_INFORMATION`].
    #[repr(C, packed(4))]
    #[allow(non_camel_case_types, non_snake_case)]
    pub struct MINIDUMP_USER_STREAM_INFORMATION {
        pub UserStreamCount: u32,
        pub UserStreamArray: *mut MINIDUMP_USER_STREAM,
    }
    const _: () = assert!(std::mem::size_of::<MINIDUMP_USER_STREAM_INFORMATION>() == 12);
    const _: () =
        assert!(std::mem::offset_of!(MINIDUMP_USER_STREAM_INFORMATION, UserStreamArray) == 4);

    /// `MiniDumpCallback`'s `MemoryCallback`, the one type this file answers.
    const MEMORY_CALLBACK: u32 = 5;

    /// Byte offset of `CallbackType` inside `MINIDUMP_CALLBACK_INPUT`.
    ///
    /// **Twelve, not sixteen.** `dbghelp.h` wraps every minidump structure in
    /// `#pragma pack(push, 4)`, so the `HANDLE ProcessHandle` that precedes it
    /// sits at offset 4 rather than 8. Reading the field at its
    /// natural-alignment offset produces garbage type codes, the memory
    /// callback is never recognised, and the dump comes back containing none of
    /// the ranges this file offered — silently, because every other callback
    /// type is answered "carry on". That is exactly how the first draft of
    /// `minidump_host_oracle.rs` behaved, and every absence test in it passed.
    const CALLBACK_TYPE_OFFSET: usize = 12;

    pub type MiniDumpWriteDumpFn = extern "system" fn(
        Handle,
        u32,
        Handle,
        u32,
        *mut MINIDUMP_EXCEPTION_INFORMATION,
        *mut c_void,
        *mut CallbackInformation,
    ) -> i32;

    type CallbackRoutine =
        extern "system" fn(*mut c_void, *const CallbackInput, *mut CallbackOutput) -> i32;

    /// `MINIDUMP_CALLBACK_INFORMATION`.
    #[repr(C, packed(4))]
    pub struct CallbackInformation {
        routine: CallbackRoutine,
        param: *mut c_void,
    }

    /// The head of `MINIDUMP_CALLBACK_INPUT`. The tail is a union containing a
    /// whole `CONTEXT` and is never read here, so it is not declared; only the
    /// `CallbackType` at [`CALLBACK_TYPE_OFFSET`] is ever touched.
    #[repr(C, packed(4))]
    pub struct CallbackInput {
        _process_id: u32,
        _process_handle: Handle,
        _callback_type: u32,
    }

    /// `MINIDUMP_CALLBACK_OUTPUT`, a union whose largest member is a
    /// `MINIDUMP_MEMORY_INFO` (48 bytes) plus a `BOOL`. 64 bytes is a margin
    /// over that; `dbghelp` writes at most its own idea of the size.
    ///
    /// Only the `MemoryCallback` arm is ever written — `MemoryBase` at 0 and
    /// `MemorySize` at 8. Every other callback type is answered by returning
    /// `TRUE` and leaving the structure exactly as `dbghelp` initialised it,
    /// which is what the documented defaults (`ModuleWriteFlags`, `Cancel`, …)
    /// require: zeroing it would tell the writer to omit every module.
    #[repr(C, align(8))]
    pub struct CallbackOutput {
        bytes: [u8; 64],
    }

    /// The ranges [`memory_callback`] hands the writer, and how far through them
    /// it has got.
    struct OfferedRanges {
        ranges: Vec<(u64, u32)>,
        next: usize,
    }

    /// Offers `dbghelp` exactly the ranges the caller chose, and nothing else.
    extern "system" fn memory_callback(
        param: *mut c_void,
        input: *const CallbackInput,
        output: *mut CallbackOutput,
    ) -> i32 {
        // SAFETY: `dbghelp` calls this synchronously, on the thread that called
        // `MiniDumpWriteDump`, with a valid `MINIDUMP_CALLBACK_INPUT` and
        // `MINIDUMP_CALLBACK_OUTPUT`, and with `param` as passed in
        // `MINIDUMP_CALLBACK_INFORMATION::CallbackParam` — which is the
        // `OfferedRanges` `write_dump_with_exception` holds on its stack across
        // the call, so it outlives every call that can reach it. Only
        // `CallbackType` is read from the input, and only the first twelve
        // bytes of the 64-byte output are written.
        unsafe {
            let callback_type = (input as *const u8)
                .add(CALLBACK_TYPE_OFFSET)
                .cast::<u32>()
                .read_unaligned();
            if callback_type != MEMORY_CALLBACK {
                return 1;
            }
            let state = &mut *(param as *mut OfferedRanges);
            let out = (*output).bytes.as_mut_ptr();
            // A zero size ends the enumeration; there is no other way to say
            // "that is all of them" that does not also cancel the dump.
            let (base, size) = state.ranges.get(state.next).copied().unwrap_or((0, 0));
            state.next += 1;
            out.cast::<u64>().write_unaligned(base);
            out.add(8).cast::<u32>().write_unaligned(size);
            1
        }
    }

    /// One `MiniDumpWriteDump` of this process at a time, across every test
    /// thread of the binary.
    ///
    /// **Measured, 2026-09-18 (hardening wave 4, task 8).** Once
    /// `minidump_streams_host_oracle.rs` held two fixtures — two `OnceLock`s,
    /// built by whichever test threads reached them first — the two writers
    /// overlapped, and the dumps they produced were wrong in a way no
    /// assertion about *this* fixture could see: in three of five default
    /// runs one dump's `ThreadNamesStream` named only `main` (the thread that
    /// had just called `SetThreadDescription` on itself was missing), and in
    /// one the stream was absent from the directory altogether. Under
    /// `--test-threads=1`, and under this lock, zero of eight. The mechanism
    /// is not claimed here beyond what the API documents: each writer
    /// suspends every other thread of the process for the duration of its
    /// call, and two writers therefore suspend each other. A dump is a
    /// statement about the whole process, so the whole process writes one at
    /// a time.
    ///
    /// Held across the file open, the write and the close, and never across
    /// anything that waits on another test thread, so it cannot deadlock: a
    /// writer never waits for the threads it suspends.
    static ONE_WRITER_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A NUL-terminated UTF-16 string, as every `*W` API wants one.
    pub fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A function out of a system DLL, by name, resolved the way a guest would.
    pub fn system_export(dll: &str, name: &std::ffi::CStr) -> *const c_void {
        let wide_name = wide(dll);
        // SAFETY: the DLL name and the export name are NUL-terminated by
        // construction, and both handles are checked before use.
        unsafe {
            let module = win32::LoadLibraryW(wide_name.as_ptr());
            assert!(!module.is_null(), "this host has no {dll}");
            let address = win32::GetProcAddress(module, name.as_ptr() as *const u8);
            assert!(
                !address.is_null(),
                "this host's {dll} does not export {name:?}, so it cannot be the reference"
            );
            address
        }
    }

    /// A directory for this run's dumps, named `<prefix><pid>`, with the
    /// directories earlier runs left behind under the same prefix swept away.
    ///
    /// `prefix` is the caller's own (`rdex-minidump-oracle-`,
    /// `rdex-structure-census-`, …): each binary sweeps only what *it* left
    /// behind, so two test binaries running at once cannot delete each other's
    /// dumps out from under a live mapping.
    ///
    /// **`CARGO_TARGET_TMPDIR`, not `std::env::temp_dir()`.** Cargo hands
    /// integration tests a scratch directory inside the build's `target/`, which
    /// is where a build's other large intermediates already are and which
    /// `cargo clean` reclaims. `%TEMP%` on Windows is on the system volume, and
    /// a minidump is not small; a host whose system volume is nearly full is a
    /// host where the interesting failure mode is a *short dump the loader
    /// accepts*, which is precisely what the oracle's damaged-dump section is
    /// about. Writing where the build already writes keeps the two apart.
    ///
    /// The dumps cannot be deleted while a test still has one mapped — on
    /// Windows a live mapping keeps the file open — and `libtest` offers no
    /// teardown to do it after the last one drops. So cleanup happens on the way
    /// *in*, to anything an hour old, which bounds how long a run's dumps
    /// outlive the run that made them.
    ///
    /// Unused in the WOW64 oracle, which keeps a scratch directory of its
    /// own for the probe executables it builds; the other five use this.
    #[allow(dead_code)]
    pub fn dump_directory(prefix: &str) -> PathBuf {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        if let Ok(entries) = std::fs::read_dir(&root) {
            let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                if !name.starts_with(prefix) {
                    continue;
                }
                let stale = entry
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .is_ok_and(|modified| modified < hour_ago);
                if stale {
                    // A directory another run still has mapped simply refuses to
                    // go; that is fine, and is why the result is discarded.
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        let dir = root.join(format!("{prefix}{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a temporary directory for this run's dumps");
        dir
    }

    /// Write a minidump of this process to `path`, offering the writer exactly
    /// `ranges` on top of whatever `dump_type` makes it capture on its own.
    ///
    /// No exception record: the dump reads as a process that did not crash.
    /// [`write_dump_with_exception`] is the same call with one.
    #[allow(dead_code)]
    pub fn write_dump(path: &Path, dump_type: u32, ranges: Vec<(u64, u32)>) {
        write_dump_with_exception(path, dump_type, ranges, std::ptr::null_mut());
    }

    /// [`write_dump`] with `exception` passed through as `MiniDumpWriteDump`'s
    /// `ExceptionParam`. Null means none; otherwise it must point at a
    /// [`MINIDUMP_EXCEPTION_INFORMATION`] whose `ExceptionPointers` are valid in
    /// this process for the duration of the call.
    ///
    /// A failure is a panic naming `GetLastError`, never a skip: a fixture the
    /// OS quietly declined would count nothing while looking counted.
    pub fn write_dump_with_exception(
        path: &Path,
        dump_type: u32,
        ranges: Vec<(u64, u32)>,
        exception: *mut MINIDUMP_EXCEPTION_INFORMATION,
    ) {
        // SAFETY: a pseudo-handle for this process and its own id; no
        // pointer is derived from either.
        let (process, pid) = unsafe { (win32::GetCurrentProcess(), win32::GetCurrentProcessId()) };
        write_dump_inner(process, pid, path, dump_type, ranges, exception, &[]);
    }

    /// [`write_dump`] with `streams` passed as `MiniDumpWriteDump`'s
    /// `UserStreamParam` — each `(type, bytes)` a `MINIDUMP_USER_STREAM` the
    /// writer copies into the file as it is (wave 6 task 8: the comment
    /// streams, which no writer produces on its own).
    #[allow(dead_code)]
    pub fn write_dump_with_user_streams(
        path: &Path,
        dump_type: u32,
        ranges: Vec<(u64, u32)>,
        streams: &[(u32, Vec<u8>)],
    ) {
        // SAFETY: as in `write_dump_with_exception`.
        let (process, pid) = unsafe { (win32::GetCurrentProcess(), win32::GetCurrentProcessId()) };
        write_dump_inner(
            process,
            pid,
            path,
            dump_type,
            ranges,
            std::ptr::null_mut(),
            streams,
        );
    }

    /// Write a minidump of **another** process — `process`, a handle with
    /// the access `MiniDumpWriteDump` needs (`PROCESS_QUERY_INFORMATION |
    /// PROCESS_VM_READ`, which `PROCESS_ALL_ACCESS` covers), and `pid`, its
    /// id — to `path`, at `dump_type`, offering the writer no ranges of its
    /// own beyond what the type captures.
    ///
    /// This is the WOW64 oracle's 64-bit view of its 32-bit child: the same
    /// call, the same lock, the same short-file check as a self-dump, so a
    /// dump the OS quietly declined is a panic here too rather than a skip.
    /// The handle stays the caller's to close.
    ///
    /// The WOW64 oracle is its one caller; in the other five binaries that
    /// compile this module it is unused by construction.
    #[allow(dead_code)]
    pub fn write_dump_of(process: Handle, pid: u32, path: &Path, dump_type: u32) {
        write_dump_inner(
            process,
            pid,
            path,
            dump_type,
            Vec::new(),
            std::ptr::null_mut(),
            &[],
        );
    }

    /// The one `MiniDumpWriteDump` call every public writer above goes
    /// through.
    fn write_dump_inner(
        process: Handle,
        pid: u32,
        path: &Path,
        dump_type: u32,
        ranges: Vec<(u64, u32)>,
        exception: *mut MINIDUMP_EXCEPTION_INFORMATION,
        streams: &[(u32, Vec<u8>)],
    ) {
        // SAFETY: `MiniDumpWriteDump`'s signature is the one `MiniDumpWriteDumpFn`
        // declares, taken from `minidumpapiset.h`.
        let write: MiniDumpWriteDumpFn =
            unsafe { std::mem::transmute(system_export("dbghelp.dll", c"MiniDumpWriteDump")) };

        let wide_path = wide(&path.to_string_lossy());
        // A writer that panicked (a failed assertion below) poisons the lock;
        // the next writer proceeds, since nothing shared was left half-done.
        let _one_at_a_time = ONE_WRITER_AT_A_TIME
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // SAFETY: host calls. The file handle is checked and closed on both
        // paths; `state` lives on this frame across the whole call, which is the
        // only window in which the callback can reach it; `exception` is the
        // caller's to keep valid, as documented above; `process` is a handle
        // the caller opened with the access the writer needs, or this
        // process's own pseudo-handle.
        unsafe {
            let file = win32::CreateFileW(
                wide_path.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::null_mut(),
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            );
            assert_ne!(
                file as isize,
                INVALID_HANDLE_VALUE,
                "CreateFileW({path:?}) failed: {}",
                win32::GetLastError()
            );

            let mut state = OfferedRanges { ranges, next: 0 };
            let mut callbacks = CallbackInformation {
                routine: memory_callback,
                param: &mut state as *mut OfferedRanges as *mut c_void,
            };
            // `streams` and the array built over it live on this frame across
            // the call; the writer only reads them.
            let mut user_streams: Vec<MINIDUMP_USER_STREAM> = streams
                .iter()
                .map(|(kind, bytes)| MINIDUMP_USER_STREAM {
                    Type: *kind,
                    BufferSize: bytes.len() as u32,
                    Buffer: bytes.as_ptr() as *mut c_void,
                })
                .collect();
            let mut user_information = MINIDUMP_USER_STREAM_INFORMATION {
                UserStreamCount: user_streams.len() as u32,
                UserStreamArray: user_streams.as_mut_ptr(),
            };
            let user_param: *mut c_void = if streams.is_empty() {
                std::ptr::null_mut()
            } else {
                (&mut user_information as *mut MINIDUMP_USER_STREAM_INFORMATION).cast()
            };
            let ok = write(
                process,
                pid,
                file,
                dump_type,
                exception,
                user_param,
                &mut callbacks,
            );
            let error = win32::GetLastError();
            win32::CloseHandle(file);
            assert_ne!(
                ok, 0,
                "MiniDumpWriteDump({path:?}, pid {pid}, {dump_type:#x}) failed: {error:#x}"
            );

            // A dump that was written short — because the volume filled up, say
            // — would be a finding about the disk that reads exactly like a
            // finding about the loader, since the oracle's whole `malformed`
            // section is about short files. Check the writer's own output
            // before any of it is trusted.
            let written = std::fs::metadata(path)
                .unwrap_or_else(|error| panic!("{path:?} was not written at all: {error}"))
                .len();
            assert!(
                written >= 0x4000,
                "MiniDumpWriteDump reported success but {path:?} is only {written} bytes; the volume holding it is the first thing to check"
            );
        }
    }
}
