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
//!   measurement that put it there — and one at a time **on the machine**,
//!   under the named mutex in [`writer_mutex`], whose wait is bounded and
//!   fails by name. A dump of this process is written by a **helper
//!   process** (this same binary, started before `main` by a hook), never by
//!   the process itself: the writer loads DLLs while every other thread is
//!   suspended, and a thread suspended inside the loader deadlocks it. The
//!   measurement is on `write_self`.
//! - [`write_dump_with_user_streams`]: the same, with `MINIDUMP_USER_STREAM`s
//!   handed in through `UserStreamParam` (wave 6 task 8: the comment
//!   streams, which no writer produces on its own; the packing of both
//!   structures is pinned by `const` assertions beside them).
//! - [`write_dump_of`]: the same call over *another* process, by handle and
//!   id — the WOW64 oracle's 64-bit view of its 32-bit child. Same lock:
//!   `dbghelp` documents every one of its functions as single-threaded,
//!   whichever process the dump is of.
//! - [`write_helper_self_dump`]: the helper's dump of *itself*, the one dump
//!   whose writing thread is in it, with that thread's id — for the oracle
//!   of `MINIDUMP_THREAD_INFO_WRITING_THREAD` (G1 fix round 1).
//! - [`write_dump_stalled`]: a self-dump whose helper stalls inside the
//!   write, for the test that its watchdog ends it by name.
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

/// The machine-wide dump-writer mutex. Its own file because the two i686
/// child programs, which `rustc` builds alone, include it by `#[path]`.
#[cfg(all(windows, target_arch = "x86_64"))]
pub mod writer_mutex;

#[cfg(all(windows, target_arch = "x86_64"))]
mod dumps {
    use super::writer_mutex;
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};

    pub type Handle = *mut c_void;

    /// The genuine Windows API, declared here rather than pulled in as a
    /// dependency for the same reason `winapi_host_oracle.rs` declares its own:
    /// the whole list is ten functions.
    #[allow(non_snake_case, dead_code)]
    pub mod win32 {
        use super::Handle;
        use std::ffi::c_void;

        unsafe extern "system" {
            pub fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
            pub fn GetCurrentProcess() -> Handle;
            pub fn GetCurrentProcessId() -> u32;
            pub fn GetCurrentThreadId() -> u32;
            pub fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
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
        /// A sleep taken in the first memory callback — inside
        /// `MiniDumpWriteDump`, with the target's threads suspended. Zero
        /// except in the helper of [`write_dump_stalled`], which exists to
        /// prove the helper's watchdog fires in exactly that window.
        stall: std::time::Duration,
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
            if !state.stall.is_zero() {
                std::thread::sleep(std::mem::take(&mut state.stall));
            }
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
    /// Held across the whole write — for a self-dump, the helper process's
    /// whole life — and never across anything that waits on another test
    /// thread. Since wave 6 task G1 the writer of a self-dump is a helper
    /// process (see [`write_self`]), so the threads it suspends are not the
    /// ones it depends on; this lock still keeps two helpers from dumping
    /// this process at once, and it is what keeps a second test thread of
    /// this binary away from the machine-wide mutex, which a Win32 thread
    /// would otherwise take recursively.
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
        write_self(path, dump_type, ranges, std::ptr::null_mut(), &[]);
    }

    /// [`write_dump`] with `exception` passed through as `MiniDumpWriteDump`'s
    /// `ExceptionParam`. Null means none; otherwise it must point at a
    /// [`MINIDUMP_EXCEPTION_INFORMATION`] whose `ExceptionPointers` are valid in
    /// this process for the duration of the call. The helper that writes the
    /// dump reads them out of this process with `ClientPointers = TRUE`; the
    /// caller's own `ClientPointers` is not consulted.
    ///
    /// A failure is a panic naming `GetLastError`, never a skip: a fixture the
    /// OS quietly declined would count nothing while looking counted.
    #[allow(dead_code)]
    pub fn write_dump_with_exception(
        path: &Path,
        dump_type: u32,
        ranges: Vec<(u64, u32)>,
        exception: *mut MINIDUMP_EXCEPTION_INFORMATION,
    ) {
        write_self(path, dump_type, ranges, exception, &[]);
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
        write_self(path, dump_type, ranges, std::ptr::null_mut(), streams);
    }

    /// Write a minidump of **another** process — `process`, a handle with
    /// the access `MiniDumpWriteDump` needs (`PROCESS_QUERY_INFORMATION |
    /// PROCESS_VM_READ`, which `PROCESS_ALL_ACCESS` covers), and `pid`, its
    /// id — to `path`, at `dump_type`, offering the writer no ranges of its
    /// own beyond what the type captures.
    ///
    /// This is the WOW64 oracle's 64-bit view of its 32-bit child: the same
    /// locks and the same short-file check as a self-dump, so a dump the OS
    /// quietly declined is a panic here too rather than a skip. The handle
    /// stays the caller's to close.
    ///
    /// Written from this process, not from a helper: the threads the writer
    /// suspends are the *child's*, so the loader deadlock [`write_self`]
    /// exists to prevent cannot form here — a thread of this process that is
    /// in the loader when the writer needs it is not suspended, and finishes.
    ///
    /// The WOW64 oracle is its one caller; in the other binaries that
    /// compile this module it is unused by construction.
    #[allow(dead_code)]
    pub fn write_dump_of(process: Handle, pid: u32, path: &Path, dump_type: u32) {
        write_dump_of_with_ranges(process, pid, path, dump_type, Vec::new());
    }

    /// [`write_dump_of`] offering the writer `ranges` (`(base, size)`) on top
    /// of what `dump_type` captures: the WOW64 oracle's dump that holds a
    /// thread's two TEBs and not its CPU area (task WOW64-CTX).
    #[allow(dead_code)]
    pub fn write_dump_of_with_ranges(
        process: Handle,
        pid: u32,
        path: &Path,
        dump_type: u32,
        ranges: Vec<(u64, u32)>,
    ) {
        let _locks = take_writer_locks(path);
        let result = call_writer(
            process,
            pid,
            path,
            dump_type,
            ranges,
            std::ptr::null_mut(),
            &[],
            std::time::Duration::ZERO,
        );
        if let Err(message) = result {
            panic!("{message}");
        }
        check_written(path);
    }

    // =======================================================================
    // Serialisation: one writer per process, one per machine
    // =======================================================================

    /// The strict variable whose `1` makes a retried write a failure (fix
    /// round 1, M5). The dump fixture's own — every binary that writes a dump
    /// is gated on some `RDEX_REQUIRE_*`, and `cargo xtask gate` sets them all,
    /// this one included.
    const STRICT_RETRIES_VAR: &str = "RDEX_REQUIRE_MINIDUMP_ORACLE";

    /// How many `MiniDumpWriteDump` attempts in this binary's helpers failed
    /// with one of the retried codes and were tried again. A figure, not only
    /// a line: [`write_self`] fails a strict run on any non-zero count unless
    /// the binary said, through [`tolerate_writer_retries`], that it provokes
    /// them on purpose.
    static RETRIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// Set by the one test that churns the loader on purpose while it dumps
    /// (`dump_writer_test.rs`'s loader-stress child).
    static RETRIES_TOLERATED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// This binary provokes retried writes on purpose; count them, but do not
    /// fail on them. The zero cap stays on for every other binary.
    #[allow(dead_code)]
    pub fn tolerate_writer_retries() {
        RETRIES_TOLERATED.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// How many retried attempts this binary's writers have needed so far.
    #[allow(dead_code)]
    pub fn writer_retries() -> usize {
        RETRIES.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Both locks a writer holds for the whole write, in this order: the
    /// in-process one ([`ONE_WRITER_AT_A_TIME`]), then the machine-wide one
    /// ([`writer_mutex::NAME`]).
    ///
    /// The in-process lock is there for the measurement on
    /// [`ONE_WRITER_AT_A_TIME`]: two writers dumping one process at once
    /// produced wrong dumps. The machine-wide mutex is the cross-process
    /// half. (The order also happens to keep a second test thread of this
    /// binary from reaching the machine-wide mutex while a first holds it,
    /// but that is not why the in-process lock exists.)
    ///
    /// **One deadline for both, from the moment the writer asks** (fix round
    /// 1, #3): the in-process lock is taken with `try_lock` against the same
    /// [`writer_mutex::TIMEOUT`] that the machine-wide wait then uses the rest
    /// of, so a writer queued behind k siblings of its own binary cannot wait
    /// k times the timeout. Either wait printing progress while it waits,
    /// either failing by name when the time is up — never a hang, never a
    /// skip. The machine-wide failure contains `could not take the
    /// dump-writer mutex within 300 s; held by another process` and names the
    /// holder.
    fn take_writer_locks(path: &Path) -> (std::sync::MutexGuard<'static, ()>, writer_mutex::Guard) {
        use std::io::Write as _;
        let started = std::time::Instant::now();
        let mut next_progress = writer_mutex::FIRST_PROGRESS;
        let in_process = loop {
            match ONE_WRITER_AT_A_TIME.try_lock() {
                Ok(guard) => break guard,
                // A writer that panicked (a failed assertion) poisons the
                // lock; the next writer proceeds, since nothing shared was
                // left half-done.
                Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
            let elapsed = started.elapsed();
            if elapsed >= writer_mutex::TIMEOUT {
                panic!(
                    "writing {path:?}: could not take the in-process dump-writer lock within {} s; another test thread of this binary (pid {}) has been writing a dump for all of that time",
                    writer_mutex::TIMEOUT.as_secs(),
                    std::process::id()
                );
            }
            if elapsed >= next_progress {
                let _ = std::io::stderr().lock().write_all(
                    format!(
                        "in-process dump-writer lock: pid {} has waited {} s of {} s for another test thread's dump — contention, not a hang\n",
                        std::process::id(),
                        elapsed.as_secs(),
                        writer_mutex::TIMEOUT.as_secs()
                    )
                    .as_bytes(),
                );
                next_progress = elapsed + writer_mutex::PROGRESS_EVERY;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let (machine, _taken) = writer_mutex::take_by(
            writer_mutex::NAME,
            started,
            writer_mutex::TIMEOUT,
            writer_mutex::FIRST_PROGRESS,
            writer_mutex::PROGRESS_EVERY,
        )
        .unwrap_or_else(|message| panic!("writing {path:?}: {message}"));
        // An abandoned mutex has already been reported on stderr, with the
        // dead holder's record, by `take_by`; there is nothing to add here.
        (in_process, machine)
    }

    // =======================================================================
    // A self-dump is written by a helper process
    // =======================================================================

    /// The variable that turns a start of this test binary into the dump
    /// helper: its value is the path of the request file [`write_self`]
    /// wrote. Read by [`helper_hook`] before `main`, so libtest never starts
    /// in the helper.
    pub const HELPER_ENV: &str = "RDEX_DUMP_FIXTURE_HELPER";

    /// The exit code of a helper whose own watchdog ended it.
    pub const HELPER_WATCHDOG_EXIT: i32 = 5;

    /// Write a dump of **this** process from a helper process, and wait for it.
    ///
    /// # Why not from this process — measured, 2026-09-23 (wave 6 task G1)
    ///
    /// `MiniDumpWriteDump` of the calling process suspends every other thread
    /// (`dbgcore!Win32LiveSystemProvider::SuspendThread`, through
    /// `NtCreateThreadStateChange`/`NtChangeThreadState`, from
    /// `GenGetProcessInfo`) and then, **with them suspended**, loads
    /// libraries itself: `LoadLibraryExA("psapi.dll")` from
    /// `Win32LiveSystemProvider::LoadPsApi` (module enumeration),
    /// `"version.dll"` from `LoadVersion` (module version information) and
    /// `api-ms-win-core-version-l1-1-0.dll` from `WriteMiscInfo` — on every
    /// call, not only the first. The threads are resumed only in
    /// `GenFreeProcessObject`, at the end. A thread suspended in the middle
    /// of its own `LoadLibrary` or `FreeLibrary` owns the loader's work
    /// queue, so the writer's load waits in `ntdll!LdrpDrainWorkQueue` for a
    /// thread it has itself suspended, forever — the stack the wave-6
    /// addendum and the H1b gate recorded. A 40-line program with four
    /// threads loading and freeing DLLs while its main thread self-dumped
    /// hung in 3 runs of 3 within 60 s (cdb: the main thread in `LoadPsApi`
    /// → `LdrpDrainWorkQueue`, a loading thread suspended in
    /// `LdrpPrepareImportAddressTableForSnap`).
    ///
    /// **Loading those DLLs first does not fix it**, which is why this is a
    /// helper and not a warm-up. With all three pinned, the writer's load
    /// takes the already-loaded fast path, and that path takes
    /// `LdrpModuleDatatableLock` exclusively (`LdrpIncrementModuleLoadCount`)
    /// — held by a thread suspended in `LdrpFindLoadedDllByName`. Measured:
    /// one run in five hung that way, and dumps also failed outright. The
    /// test binaries cannot promise that no other thread is in the loader:
    /// libtest starts and ends threads, std resolves functions lazily, and
    /// half the oracles load DLLs on purpose (`imports_rebuild_test.rs` and
    /// `apiset_host_oracle.rs` each carry a private lock against exactly
    /// this, which covers only the loads they can see).
    ///
    /// A writer in another process needs nothing from this process's loader:
    /// its own loads happen in its own process, where nothing is suspended.
    /// That is also what the `MiniDumpWriteDump` documentation recommends —
    /// call it "from a separate process if at all possible".
    ///
    /// # How, and the two deadlines
    ///
    /// The helper is this same test binary, started with [`HELPER_ENV`]
    /// naming a request file. [`helper_hook`] runs before `main`, writes the
    /// dump of this process (by pid) with the ranges, exception pointers and
    /// user streams the request carries, and exits. Its stdout and stderr go
    /// to a file beside the dump so a failure can quote them.
    ///
    /// While `MiniDumpWriteDump` runs, **this** process is suspended — the
    /// thread waiting for the helper included — so no deadline kept here can
    /// fire during the write (fix round 1, #1). The deadline for the write is
    /// the helper's own watchdog ([`writer_mutex::HELPER_WATCHDOG`]): it ends
    /// the helper with [`HELPER_WATCHDOG_EXIT`] and a line in its log, which
    /// resumes this process (the thread-state-change objects die with the
    /// helper), and the failure below quotes that line. The deadline kept
    /// here, [`writer_mutex::HELPER_TIMEOUT`], covers what the watchdog
    /// cannot: the helper's start, before its watchdog exists, and its exit.
    fn write_self(
        path: &Path,
        dump_type: u32,
        ranges: Vec<(u64, u32)>,
        exception: *mut MINIDUMP_EXCEPTION_INFORMATION,
        streams: &[(u32, Vec<u8>)],
    ) {
        let mut text = String::new();
        text.push_str(&format!("pid={}\n", std::process::id()));
        text.push_str(&format!("path={}\n", path.display()));
        text.push_str(&format!("type={dump_type:x}\n"));
        if !exception.is_null() {
            // SAFETY: the caller's documented contract: a valid
            // `MINIDUMP_EXCEPTION_INFORMATION` for the duration of the call.
            // Read unaligned, because it is `packed(4)`.
            let (thread, pointers) = unsafe {
                (
                    std::ptr::addr_of!((*exception).ThreadId).read_unaligned(),
                    std::ptr::addr_of!((*exception).ExceptionPointers).read_unaligned(),
                )
            };
            text.push_str(&format!("thread={thread:x}\n"));
            text.push_str(&format!("pointers={:x}\n", pointers as u64));
        }
        for (base, size) in &ranges {
            text.push_str(&format!("range={base:x} {size:x}\n"));
        }
        let mut stream_files = Vec::new();
        for (index, (kind, bytes)) in streams.iter().enumerate() {
            let file = sidecar(path, &format!("stream{index}"));
            std::fs::write(&file, bytes)
                .unwrap_or_else(|error| panic!("writing the user stream {file:?}: {error}"));
            text.push_str(&format!("stream={kind:x} {}\n", file.display()));
            stream_files.push(file);
        }
        let result = run_helper_process(path, &text, writer_mutex::HELPER_TIMEOUT);
        for file in &stream_files {
            let _ = std::fs::remove_file(file);
        }
        if let Err(message) = result {
            panic!("{message}");
        }
        check_written(path);
    }

    /// [`write_dump`], but with the helper told to sleep for `stall` inside
    /// `MiniDumpWriteDump` (in its first memory callback, with this process
    /// suspended) and to end itself after `watchdog` rather than after
    /// [`writer_mutex::HELPER_WATCHDOG`]; this process waits at most
    /// `parent_deadline`. Returns the failure instead of panicking, and how
    /// long **the helper** ran, from its spawn to its end (`None` if it never
    /// started).
    ///
    /// Exists for one test: that a writer stalled inside the write is ended
    /// by the helper's watchdog, by name, even though every deadline this
    /// process keeps is suspended with it (fix round 1, #1).
    ///
    /// The helper's own time is returned rather than left for the caller to
    /// take around this call (task GATEFLAKE-A fix round 1, I1): around the
    /// call, the time includes the wait for the writer locks, which another
    /// test of this binary or another lane's dump oracle can hold for as long
    /// as its own write takes. That wait says how busy the machine's dump
    /// writers are, not whether the watchdog fired.
    #[allow(dead_code)]
    pub fn write_dump_stalled(
        path: &Path,
        watchdog: std::time::Duration,
        stall: std::time::Duration,
        parent_deadline: std::time::Duration,
    ) -> (Result<(), String>, Option<std::time::Duration>) {
        let text = format!(
            "pid={}\npath={}\ntype=0\nwatchdog_ms={}\nstall_ms={}\n",
            std::process::id(),
            path.display(),
            watchdog.as_millis(),
            stall.as_millis()
        );
        let (result, helper) = run_helper_process_timed(path, &text, parent_deadline);
        (result.map(|()| check_written(path)), helper)
    }

    /// A dump of **the helper itself**, written by the helper, to `path`, at
    /// `dump_type`; returns the id of the helper thread that called
    /// `MiniDumpWriteDump` (fix round 1, #2).
    ///
    /// A self-dump of this process is written by a helper, so its dump has no
    /// writing thread in it and cannot show the loader decoding
    /// `MINIDUMP_THREAD_INFO_WRITING_THREAD`. The helper's dump of itself
    /// can: the writer is in it, and its id comes back from here, so an
    /// oracle can assert the flag on that thread from real host data.
    ///
    /// Safe to do in-process *there*: the helper is a fresh process that is
    /// still before `main`, with no thread of its own in the loader. It
    /// starts no watchdog for this write — the watchdog would be suspended
    /// with everything else — so the deadline is this process's
    /// [`writer_mutex::HELPER_TIMEOUT`], which is not suspended: it is a
    /// different process that is being dumped.
    #[allow(dead_code)]
    pub fn write_helper_self_dump(path: &Path, dump_type: u32) -> u32 {
        let text = format!("target=self\npath={}\ntype={dump_type:x}\n", path.display());
        if let Err(message) = run_helper_process(path, &text, writer_mutex::HELPER_TIMEOUT) {
            panic!("{message}");
        }
        check_written(path);
        let tid_file = sidecar(path, "tid");
        let tid = std::fs::read_to_string(&tid_file)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
            .unwrap_or_else(|| {
                panic!(
                    "the dump helper wrote {path:?} but not its writing thread's id to {tid_file:?}"
                )
            });
        let _ = std::fs::remove_file(&tid_file);
        tid
    }

    /// Take the writer locks, hand `request` to a helper process started
    /// from this binary, wait for it at most `deadline`, and turn every way it
    /// can end other than success into a message that names it and quotes its
    /// log. Counts the helper's retried attempts, and fails a strict run on
    /// any (fix round 1, M5).
    fn run_helper_process(
        path: &Path,
        request_text: &str,
        deadline: std::time::Duration,
    ) -> Result<(), String> {
        run_helper_process_timed(path, request_text, deadline).0
    }

    /// [`run_helper_process`], also returning how long the helper ran, from
    /// its spawn (after the writer locks are taken) to its end; `None` if it
    /// was never started.
    fn run_helper_process_timed(
        path: &Path,
        request_text: &str,
        deadline: std::time::Duration,
    ) -> (Result<(), String>, Option<std::time::Duration>) {
        let mut helper = None;
        let result = run_helper_process_inner(path, request_text, deadline, &mut helper);
        (result, helper)
    }

    fn run_helper_process_inner(
        path: &Path,
        request_text: &str,
        deadline: std::time::Duration,
        helper_time: &mut Option<std::time::Duration>,
    ) -> Result<(), String> {
        let _locks = take_writer_locks(path);

        let request = sidecar(path, "request");
        let log = sidecar(path, "helper.log");
        std::fs::write(&request, request_text)
            .map_err(|error| format!("writing the dump request {request:?}: {error}"))?;

        let exe = std::env::current_exe().expect("this test binary's own path");
        let log_file = std::fs::File::create(&log)
            .map_err(|error| format!("creating the helper log {log:?}: {error}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|error| format!("a second handle on the helper log {log:?}: {error}"))?;
        let started = std::time::Instant::now();
        let mut child = std::process::Command::new(&exe)
            .env(HELPER_ENV, &request)
            .stdin(std::process::Stdio::null())
            .stdout(log_file)
            .stderr(log_err)
            .spawn()
            .map_err(|error| format!("starting the dump helper {exe:?}: {error}"))?;
        let helper_pid = child.id();
        let waited = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if started.elapsed() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!(
                        "did not finish within {} s and was killed",
                        deadline.as_secs()
                    ));
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!("could not be waited for ({error}) and was killed"));
                }
            }
        };
        let elapsed = started.elapsed();
        *helper_time = Some(elapsed);
        let output = std::fs::read_to_string(&log).unwrap_or_default();
        let _ = std::fs::remove_file(&request);
        let _ = std::fs::remove_file(&log);
        let output = output.trim();
        let status = match waited {
            Ok(status) => status,
            Err(what) => {
                return Err(format!(
                    "the dump helper for {path:?} ({exe:?}, pid {helper_pid}) {what}, after {:.1} s; its output: {output}",
                    elapsed.as_secs_f64()
                ));
            }
        };
        if !status.success() {
            let watchdog = if status.code() == Some(HELPER_WATCHDOG_EXIT) {
                " — its own watchdog ended it inside MiniDumpWriteDump"
            } else {
                ""
            };
            return Err(format!(
                "the dump helper for {path:?} (pid {helper_pid}) exited {status}{watchdog} after {:.1} s: {output}",
                elapsed.as_secs_f64()
            ));
        }
        let retried = output.matches("dump helper: attempt ").count()
            + output
                .lines()
                .filter_map(|line| line.split_once(UNLISTED_RETRIES))
                .filter_map(|(_, rest)| rest.split_whitespace().next()?.parse::<usize>().ok())
                .sum::<usize>();
        if retried > 0 {
            RETRIES.fetch_add(retried, std::sync::atomic::Ordering::Relaxed);
        }
        if !output.is_empty() {
            // A helper that succeeded but had something to say (a retried
            // attempt): past libtest's capture, into the log.
            use std::io::Write as _;
            let _ = std::io::stderr()
                .lock()
                .write_all(format!("dump helper for {path:?}: {output}\n").as_bytes());
        }
        let strict = std::env::var(STRICT_RETRIES_VAR).as_deref() == Ok("1");
        if retried > 0 && strict && !RETRIES_TOLERATED.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(format!(
                "the dump helper for {path:?} needed {retried} retried attempt(s), and {STRICT_RETRIES_VAR}=1 caps retries at zero outside the loader-stress test: a retry is MiniDumpWriteDump failing on a snapshot of this process's loader, and an oracle that meets one is running beside loader churn it did not ask for. The helper said: {output}"
            ));
        }
        Ok(())
    }

    /// A file beside the dump: `<dump>.<suffix>`.
    fn sidecar(path: &Path, suffix: &str) -> PathBuf {
        let mut name = path.as_os_str().to_owned();
        name.push(".");
        name.push(suffix);
        PathBuf::from(name)
    }

    /// The hook: in a start of this binary with [`HELPER_ENV`] set, write the
    /// requested dump and exit before `main` — before libtest reads a flag.
    /// In every other start it returns at once.
    ///
    /// `.CRT$XCU` is the MSVC C runtime's table of initialisers, run by
    /// `mainCRTStartup` before `main` and outside any loader lock (this is an
    /// executable, not a DLL).
    #[used]
    #[unsafe(link_section = ".CRT$XCU")]
    static HELPER_HOOK: extern "C" fn() = helper_hook;

    extern "C" fn helper_hook() {
        let Some(request) = std::env::var_os(HELPER_ENV) else {
            return;
        };
        let outcome = std::panic::catch_unwind(|| run_helper(Path::new(&request)));
        let code = match outcome {
            Ok(Ok(())) => 0,
            Ok(Err(message)) => {
                eprintln!("dump helper: {message}");
                3
            }
            Err(_) => {
                eprintln!("dump helper: panicked");
                4
            }
        };
        std::process::exit(code);
    }

    /// The helper's watchdog: a thread that, unless the helper has exited
    /// first, says so in the helper's log after `after` and ends the helper
    /// with [`HELPER_WATCHDOG_EXIT`].
    ///
    /// `TerminateProcess`, not `std::process::exit`: `exit` runs the DLL
    /// detach notifications under the loader lock, and the thread it would
    /// be racing is inside `MiniDumpWriteDump`, which loads DLLs. Ending the
    /// helper is also what resumes the process it was dumping.
    fn start_watchdog(after: std::time::Duration) {
        std::thread::spawn(move || {
            std::thread::sleep(after);
            eprintln!(
                "dump helper: MiniDumpWriteDump did not return within {} s; the helper's watchdog ends the helper (exit {HELPER_WATCHDOG_EXIT}), which resumes the process it was dumping",
                after.as_secs()
            );
            // SAFETY: this process's own pseudo-handle; nothing runs after.
            unsafe {
                win32::TerminateProcess(win32::GetCurrentProcess(), HELPER_WATCHDOG_EXIT as u32);
            }
        });
    }

    /// The helper's whole job: read the request, open the target, write.
    fn run_helper(request: &Path) -> Result<(), String> {
        let text = std::fs::read_to_string(request)
            .map_err(|error| format!("reading the request {request:?}: {error}"))?;
        let mut pid = None;
        let mut target_self = false;
        let mut path = None;
        let mut dump_type = None;
        let mut thread = None;
        let mut pointers = None;
        let mut watchdog = writer_mutex::HELPER_WATCHDOG;
        let mut stall = std::time::Duration::ZERO;
        let mut ranges = Vec::new();
        let mut streams = Vec::new();
        let hex32 = |v: &str| u32::from_str_radix(v, 16).map_err(|e| format!("{v:?}: {e}"));
        let hex64 = |v: &str| u64::from_str_radix(v, 16).map_err(|e| format!("{v:?}: {e}"));
        let millis = |v: &str| {
            v.parse::<u64>()
                .map(std::time::Duration::from_millis)
                .map_err(|e| format!("{v:?}: {e}"))
        };
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "pid" => pid = Some(value.parse::<u32>().map_err(|e| format!("pid: {e}"))?),
                "target" if value == "self" => target_self = true,
                "path" => path = Some(PathBuf::from(value)),
                "type" => dump_type = Some(hex32(value)?),
                "thread" => thread = Some(hex32(value)?),
                "pointers" => pointers = Some(hex64(value)?),
                "watchdog_ms" => watchdog = millis(value)?,
                "stall_ms" => stall = millis(value)?,
                "range" => {
                    let (base, size) = value.split_once(' ').ok_or("a range without a size")?;
                    ranges.push((hex64(base)?, hex32(size)?));
                }
                "stream" => {
                    let (kind, file) = value.split_once(' ').ok_or("a stream without a file")?;
                    let bytes = std::fs::read(file)
                        .map_err(|error| format!("reading the user stream {file:?}: {error}"))?;
                    streams.push((hex32(kind)?, bytes));
                }
                other => return Err(format!("unknown request key {other:?}")),
            }
        }
        let path = path.ok_or("the request names no path")?;
        let dump_type = dump_type.ok_or("the request names no dump type")?;

        if target_self {
            // The helper's dump of itself: its own pseudo-handle, and the id
            // of the thread that calls the writer, for the oracle to find.
            // SAFETY: this process's pseudo-handle and ids; no pointer is
            // derived from them.
            let (process, pid, tid) = unsafe {
                (
                    win32::GetCurrentProcess(),
                    win32::GetCurrentProcessId(),
                    win32::GetCurrentThreadId(),
                )
            };
            call_writer(
                process,
                pid,
                &path,
                dump_type,
                Vec::new(),
                std::ptr::null_mut(),
                &[],
                std::time::Duration::ZERO,
            )?;
            let tid_file = sidecar(&path, "tid");
            return std::fs::write(&tid_file, tid.to_string())
                .map_err(|error| format!("writing {tid_file:?}: {error}"));
        }

        let pid = pid.ok_or("the request names no pid")?;
        const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
        // SAFETY: host call; the handle is checked and closed below.
        let process = unsafe { win32::OpenProcess(PROCESS_ALL_ACCESS, 0, pid) };
        if process.is_null() {
            // SAFETY: reads this thread's last-error value.
            let error = unsafe { win32::GetLastError() };
            return Err(format!("OpenProcess({pid}) failed: {error}"));
        }
        let mut information = MINIDUMP_EXCEPTION_INFORMATION {
            ThreadId: 0,
            ExceptionPointers: std::ptr::null_mut(),
            ClientPointers: 0,
        };
        let exception: *mut MINIDUMP_EXCEPTION_INFORMATION = match (thread, pointers) {
            (Some(thread), Some(pointers)) => {
                // `ClientPointers = TRUE`: the pointers are the target's.
                information.ThreadId = thread;
                information.ExceptionPointers = pointers as *mut c_void;
                information.ClientPointers = 1;
                &mut information
            }
            _ => std::ptr::null_mut(),
        };
        // From here on the target is suspended whenever the writer is inside
        // `MiniDumpWriteDump`, and so is its deadline; this one is not.
        start_watchdog(watchdog);
        // A writer in another process reads the target's module list while
        // the target's threads are suspended — but a thread suspended half
        // way through a load or unload can leave that list in a state the
        // snapshot trips on, and the write fails with
        // HRESULT_FROM_WIN32(ERROR_BAD_LENGTH) (measured: the loader-stress
        // child in `dump_writer_test.rs`; the in-process writer failed the
        // same way in the same probe when it did not deadlock first). The
        // next attempt snapshots a list that has moved on. Only those two
        // codes are retried, and every retry is said on the helper's stderr,
        // which the parent counts (`run_helper_process`) and, in a strict
        // run, fails on.
        //
        // **Bounded by time, not by a count** (task GATEFLAKE-A gate
        // follow-up). The bound was five attempts. A snapshot fails while a
        // loader thread of the target is stopped half way through changing
        // the module list, and on a busy host that thread waits longer for
        // the CPU, so consecutive attempts fail together more often: ten
        // loaded runs of the loader-stress child reached "attempt 4 of 5" on
        // one dump, and five in a row is the child's test failing in seconds,
        // which is the shape of the merge gate's red (the census recorded the
        // sibling as finished in under 32 s). A fixed count passes on a quiet
        // host and fails on a busy one. Now the attempts go on, with a pause
        // that lets the target's loader thread finish, for up to half this
        // helper's watchdog, so a list that never settles is still a named
        // failure.
        const RETRIED: [&str; 2] = ["failed: 0x80070018", "failed: 0x8007012b"];
        let retrying_since = std::time::Instant::now();
        // Half the watchdog: the retries end, by name, well before the
        // watchdog would end the helper for them.
        let retry_window = watchdog / 2;
        const RETRY_PAUSE: std::time::Duration = std::time::Duration::from_millis(10);
        // What a window that runs out says is bounded (follow-up review F1):
        // at a 10 ms pause a snapshot that fails fast can fail thousands of
        // times in the window, and the message, the helper's log and every
        // panic quoting them would grow with it. So the helper prints the
        // first `LISTED` retries one per line, then one line counting the
        // rest, which `run_helper_process` adds to its count; and the
        // failure keeps the count, the distinct codes, and the first and
        // last few messages.
        const LISTED: usize = 10;
        const KEPT: usize = 3;
        let mut retried = 0usize;
        let mut first: Vec<String> = Vec::new();
        let mut last: std::collections::VecDeque<String> = std::collections::VecDeque::new();
        let mut codes: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        let mut result = Err(String::new());
        for attempt in 1.. {
            result = call_writer(
                process,
                pid,
                &path,
                dump_type,
                ranges.clone(),
                exception,
                &streams,
                std::mem::take(&mut stall),
            );
            match &result {
                Err(message) if RETRIED.iter().any(|code| message.ends_with(code)) => {
                    retried += 1;
                    if retried <= LISTED {
                        eprintln!(
                            "dump helper: attempt {attempt} failed and is retried: {message}"
                        );
                    }
                    if let Some(code) = RETRIED.iter().find(|code| message.ends_with(**code)) {
                        codes.insert(code.trim_start_matches("failed: "));
                    }
                    if first.len() < KEPT {
                        first.push(message.clone());
                    } else {
                        last.push_back(message.clone());
                        if last.len() > KEPT {
                            last.pop_front();
                        }
                    }
                    if retrying_since.elapsed() >= retry_window {
                        result = Err(format!(
                            "every one of {retried} attempts in {} s failed, with {}: the first {}{}",
                            retry_window.as_secs(),
                            codes.iter().copied().collect::<Vec<_>>().join(" and "),
                            first.join("; "),
                            if last.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    "; the last {}",
                                    last.iter().cloned().collect::<Vec<_>>().join("; ")
                                )
                            }
                        ));
                        break;
                    }
                    std::thread::sleep(RETRY_PAUSE);
                }
                _ => break,
            }
        }
        if retried > LISTED {
            eprintln!(
                "{UNLISTED_RETRIES} {} (of {retried} in all)",
                retried - LISTED
            );
        }
        // SAFETY: the handle opened above, closed once.
        unsafe { win32::CloseHandle(process) };
        result
    }

    /// The helper's line for the retries it did not list one per line:
    /// followed by their count, which `run_helper_process` adds to the
    /// listed ones, so the count it keeps stays exact.
    const UNLISTED_RETRIES: &str = "dump helper: retried attempts not listed:";

    /// The one `MiniDumpWriteDump` call every writer goes through — in this
    /// process for [`write_dump_of`], in the helper for a self-dump. The
    /// caller holds the locks; for a self-dump that is the process that
    /// asked, never the helper, which must not wait on a mutex its parent
    /// owns.
    #[allow(clippy::too_many_arguments)]
    fn call_writer(
        process: Handle,
        pid: u32,
        path: &Path,
        dump_type: u32,
        ranges: Vec<(u64, u32)>,
        exception: *mut MINIDUMP_EXCEPTION_INFORMATION,
        streams: &[(u32, Vec<u8>)],
        stall: std::time::Duration,
    ) -> Result<(), String> {
        // SAFETY: `MiniDumpWriteDump`'s signature is the one `MiniDumpWriteDumpFn`
        // declares, taken from `minidumpapiset.h`.
        let write: MiniDumpWriteDumpFn =
            unsafe { std::mem::transmute(system_export("dbghelp.dll", c"MiniDumpWriteDump")) };

        let wide_path = wide(&path.to_string_lossy());
        // SAFETY: host calls. The file handle is checked and closed on both
        // paths; `state` lives on this frame across the whole call, which is
        // the only window in which the callback can reach it; `exception` is
        // valid for the call, as documented on the callers; `process` is a
        // handle opened with the access the writer needs.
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
            if file as isize == INVALID_HANDLE_VALUE {
                let error = win32::GetLastError();
                return Err(format!("CreateFileW({path:?}) failed: {error}"));
            }

            let mut state = OfferedRanges {
                ranges,
                next: 0,
                stall,
            };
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
            if ok == 0 {
                return Err(format!(
                    "MiniDumpWriteDump({path:?}, pid {pid}, {dump_type:#x}) failed: {error:#x}"
                ));
            }
        }
        Ok(())
    }

    /// A dump that was written short — because the volume filled up, say —
    /// would be a finding about the disk that reads exactly like a finding
    /// about the loader, since the oracle's whole `malformed` section is
    /// about short files. Check the writer's own output before any of it is
    /// trusted.
    fn check_written(path: &Path) {
        let written = std::fs::metadata(path)
            .unwrap_or_else(|error| panic!("{path:?} was not written at all: {error}"))
            .len();
        assert!(
            written >= 0x4000,
            "MiniDumpWriteDump reported success but {path:?} is only {written} bytes; the volume holding it is the first thing to check"
        );
    }
}
