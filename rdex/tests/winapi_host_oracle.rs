//! A differential oracle for the emulated Windows API layer.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference on the other side of this comparison is the host machine
//! layer — Windows' loader, its dumps, its ABI, its API — and what is being
//! compared is `rdex`'s reading of it. A red case in this file is a
//! **loader / ABI / shim** defect until a *single instruction or short
//! sequence* has been shown to diverge on a bare `remu64::Engine` with no PE
//! and no dump behind it; the instruction oracle for that is
//! `remu64/tests/differential/`, and `docs/CLAIMS.md` draws the line. Fix the
//! machine layer first, and go into `remu64/src/engine` only with that bare
//! reproduction in hand.
//!
//! # Why this exists
//!
//! `rdex/tests/win64_abi_oracle.rs` records why this crate cannot trust a
//! hand-written test: the Win64 marshalling shipped four independent bugs, and
//! the suite written to prove the fix contained a case that wrote its argument
//! to the *call-site* stack slot rather than the *callee-entry* slot and passed
//! anyway. "A test that expects `0x28` because the implementation computes
//! `0x28` is not a check, it is a copy."
//!
//! `rdex/src/winapi/` has exactly the same exposure one level further out. Its
//! whole purpose is to behave the way Windows behaves when dumped code calls
//! `HeapAlloc`, `VirtualProtect`, `GetModuleHandleW` or `TlsGetValue`; and
//! every existing test of it — `rdex/tests/winapi_test.rs`, and the `#[cfg(test)]`
//! modules inside the shims — states the expected behaviour in the same voice
//! that wrote the behaviour. Where that voice misread Windows, both agree.
//!
//! # The reference
//!
//! **The real Windows API on this host.** Every expectation below is produced
//! at run time, inside the test, by calling the genuine function and looking at
//! what it did. Nothing here asserts a number because MSDN says so:
//!
//! - the heap's alignment is *measured* over a batch of native `HeapAlloc`s and
//!   the shim is then required to meet the alignment that measurement found;
//! - `HeapSize`'s rule is whatever the host's `HeapSize` returns for the same
//!   request;
//! - `VirtualProtect`'s page rounding is read back out of `VirtualQuery`;
//! - the TEB offsets of `LastErrorValue` and `TlsSlots`, and the number of
//!   inline TLS slots, are *found by searching the host's own TEB* for values
//!   the test just wrote through `SetLastError` and `TlsSetValue`;
//! - the module-name normalisation is asked of the host's `GetModuleHandleW`,
//!   name by name, and the shim's answer to the identical string must agree.
//!
//! Where the host disagreed with the documentation the host won, and it did
//! disagree: see [`heap_size_reports_the_requested_size_exactly_as_the_host_does`]
//! and [`page_protection_values_the_host_refuses_outright`].
//!
//! # What is *not* compared, and why
//!
//! **Addresses.** The shim allocates in emulated memory, so a pointer can never
//! match. What can, and what this file compares, is the contract a guest can
//! observe: alignment, granularity, usable size, zeroing, page-rounding,
//! accessibility, and — most importantly — *which calls fail*.
//!
//! **Host policy.** Several answers Windows gives are properties of this
//! machine's configuration or of memory the emulator does not model, not of the
//! API's contract. They are named and deliberately left unpinned:
//!
//! - which free block a reuse comes out of, and which TLS index `TlsAlloc`
//!   picks. Both are allocator policy; the host's answers even differ from run
//!   to run.
//! - `PAGE_WRITECOPY` and `PAGE_EXECUTE_WRITECOPY`, which this host's
//!   `VirtualProtect` **rejects** on private memory (`ERROR_INVALID_PARAMETER`)
//!   and accepts on a file-backed section. The emulator has one kind of page
//!   and cannot tell them apart, so pinning either answer would pin a fact
//!   about the probe's allocation rather than about the protection.
//! - `PAGE_TARGETS_INVALID`, which depends on whether the *process* has
//!   Control Flow Guard enabled.
//! - `HeapFree` of a pointer the heap never handed out. On Windows that is
//!   undefined behaviour — it corrupts the heap or raises — so there is no host
//!   answer to compare against. The shim's loud refusal is checked as a
//!   deliberate divergence instead, in
//!   [`the_shim_refuses_where_windows_would_be_undefined`].
//!
//! # The direction that matters
//!
//! A shim that **fails where Windows succeeds** costs an analysis run and says
//! so. A shim that **succeeds where Windows fails** is the dangerous one: the
//! guest proceeds on a lie and produces a confidently wrong answer.
//! [`the_shim_never_resolves_a_module_the_host_refuses`] is the test written
//! for that direction specifically — it asserts one-way, over every probe
//! string, that a NULL from the host is a NULL from the shim. It found a real
//! defect; see the report.
//!
//! # Host requirements
//!
//! **Windows on x86-64** — unlike `win64_abi_oracle.rs`, which deliberately
//! does *not* gate on Windows because `extern "win64"` is an ABI `rustc` honours
//! everywhere. This file is the opposite case: its entire reference is
//! `kernel32`, so a non-Windows host has nothing to compare against.
//! `RDEX_REQUIRE_WINAPI_ORACLE=1` turns the skip into a failure, and
//! `xtask`'s gate sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and nothing here changes that. The
//! `tests/` directory is a separate crate and is deliberately exempt: calling
//! the host's kernel32 is the point of this file, exactly as JITting a stub is
//! the point of the instruction oracle.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests in this binary have skipped for want of a Windows x86-64
/// host. Nothing reads it at runtime; it exists so a skip is *countable*
/// rather than only an `eprintln!` that `cargo test` swallows.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether this machine can run the comparisons below at all.
///
/// Only the `cfg(not(...))` test below calls this, which is why it carries an
/// `allow` for the host builds where nothing does. On a Windows x86-64 host the
/// module-level `#[cfg]` has already decided, and a runtime call there would be
/// the always-false condition `win64_abi_oracle.rs` spent nine dead guards
/// learning to avoid.
#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_WINAPI_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised by a unit test on a host
/// that genuinely *is* Windows — there is otherwise no way to prove that path
/// works without a machine that is not.
///
/// The default is a quiet skip: a contributor on Linux should see clean `ok`s.
/// But a skip and a real pass produce the identical `ok`, which stops being
/// harmless the moment something depends on these comparisons having actually
/// run. `RDEX_REQUIRE_WINAPI_ORACLE=1` is the opt-in for whoever needs that
/// proof. Same shape, and the same reasoning, as `REMU64_REQUIRE_AVX`.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_WINAPI_ORACLE=1 but this host is not Windows on x86-64: the \
             winapi-shim comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so the real HeapAlloc/VirtualProtect/\
         GetModuleHandleW/Tls* cannot be called as the reference"
    );
    false
}

/// The path a non-Windows host would take with the opt-in set — the one thing
/// this file cannot otherwise prove on a Windows machine.
///
/// `ORACLE_SKIPPED` is process-global and `cargo test` runs this binary's tests
/// in parallel, so an exact `before + 1` would race whichever sibling lands
/// between the two reads. `>` is the invariant this call actually owns.
#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

/// The unchanged default: not Windows, no opt-in, a quiet `false`.
#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

/// The opt-in must never fire on a host that can run the cases.
#[test]
fn a_windows_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true));
}

/// On a host that cannot run the oracle, the only thing left to check is that
/// the gate says so, rather than the cases silently not existing.
#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_winapi_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. It is what ties this module's `#[cfg]` to the
    /// gate that claims these comparisons are running: the `const _` at the
    /// end of the file names this path under the gate's own condition, so
    /// a host the gate says can run the oracle whose comparisons are
    /// nonetheless not compiled is a named build error rather than a binary
    /// that reports `ok` having compared nothing.
    ///
    /// Measured, not feared: adding one false term to this module's
    /// `#[cfg]` took this file from its full comparison count down to the
    /// three `oracle_check` unit tests, and it still reported `ok` with all
    /// twenty-seven strict-mode variables set.
    pub(super) const COMPILED: () = ();
    use anyhow::Result;
    use iced_x86::IcedError;
    use iced_x86::code_asm::*;
    use rdex::process_trait::VmMemory;
    use rdex::winapi::memory::{
        PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_READONLY,
        PAGE_READWRITE,
    };
    use rdex::winapi::ntstatus;
    use rdex::winapi::tls::slot_address;
    use rdex::winapi::{
        CRITICAL_SECTION_SIZE, CURRENT_PROCESS_HANDLE, CURRENT_THREAD_HANDLE,
        DEBUG_INFO_NOT_PRESENT, EMULATED_EPOCH_FILETIME, FEATURES, HANDLE_FLAG_PROTECT_FROM_CLOSE,
        HEAP_ZERO_MEMORY, LOCK_COUNT_HELD, LOCK_COUNT_UNHELD, SYSTEM_INFO_SIZE, TICKS_PER_SECOND,
        TebLayout,
    };

    /// The x64 TEB shape this file's fixture and this host both have.
    ///
    /// Every offset below is **derived from the crate's own layout at compile
    /// time**, not written down again. Stage 6.3 turned these from `const`s
    /// into a function of the architecture; a copy here would be free to go on
    /// agreeing with itself while the shim moved, which is the shape of test
    /// this file exists to not be. What is still measured, and still the point,
    /// is that the host puts the field at the offset these resolve to.
    const HOST_TEB: TebLayout = TebLayout::X64;
    const TEB_LAST_ERROR_OFFSET: u64 = HOST_TEB.last_error(0);
    const TEB_TLS_SLOTS_OFFSET: u64 = HOST_TEB.tls_slots(0);
    const TEB_PEB_OFFSET: u64 = HOST_TEB.peb(0);
    const TEB_UNIQUE_PROCESS_OFFSET: u64 = HOST_TEB.client_id_process(0);
    const TEB_UNIQUE_THREAD_OFFSET: u64 = HOST_TEB.client_id_thread(0);
    use rdex::{ArgumentType, FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait};
    use remu64::Permission;
    use remu64::memory::{MemoryTrait as _, OwnedMemory};
    use std::sync::atomic::Ordering;

    // -----------------------------------------------------------------------
    // The reference: this host's kernel32.
    // -----------------------------------------------------------------------

    /// The genuine Windows API. Declared here rather than pulled in as a
    /// dependency because the whole list is fourteen functions and adding a
    /// crate to `rdex`'s dev-dependencies to get them would be a larger change
    /// than the declarations.
    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;

        /// `SYSTEM_INFO`, 48 bytes on x64.
        #[repr(C)]
        #[derive(Default, Debug)]
        pub struct SystemInfo {
            pub processor_architecture: u16,
            pub reserved: u16,
            pub page_size: u32,
            pub min_app_addr: u64,
            pub max_app_addr: u64,
            pub active_processor_mask: u64,
            pub number_of_processors: u32,
            pub processor_type: u32,
            pub allocation_granularity: u32,
            pub processor_level: u16,
            pub processor_revision: u16,
        }

        /// `SYSTEMTIME`, which is how a `FILETIME` is turned back into a date
        /// the test can read.
        #[repr(C)]
        #[derive(Default, Debug)]
        pub struct SystemTime {
            pub year: u16,
            pub month: u16,
            pub day_of_week: u16,
            pub day: u16,
            pub hour: u16,
            pub minute: u16,
            pub second: u16,
            pub milliseconds: u16,
        }

        /// `RTL_CRITICAL_SECTION`, declared here so the host's `ntdll` writes
        /// into a structure the test can read field by field.
        #[repr(C)]
        #[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
        pub struct CriticalSection {
            pub debug_info: u64,
            pub lock_count: i32,
            pub recursion_count: i32,
            pub owning_thread: u64,
            pub lock_semaphore: u64,
            pub spin_count: u64,
        }

        impl CriticalSection {
            /// The fields a single-threaded emulator can and must reproduce.
            ///
            /// `OwningThread` is compared separately, because the two sides
            /// are different threads and only the *pattern* — zero or this
            /// thread — can agree. `SpinCount` is host policy: `kernel32`
            /// substitutes a default that is a function of the processor
            /// count, so it gets its own cases rather than a blanket
            /// comparison.
            pub fn comparable(&self) -> (u64, i32, i32, u64) {
                (
                    self.debug_info,
                    self.lock_count,
                    self.recursion_count,
                    self.lock_semaphore,
                )
            }
        }

        #[repr(C)]
        #[derive(Default)]
        pub struct MemoryBasicInformation {
            pub base_address: u64,
            pub allocation_base: u64,
            pub allocation_protect: u32,
            pub partition_id: u16,
            pub _pad: u16,
            pub region_size: usize,
            pub state: u32,
            pub protect: u32,
            pub kind: u32,
            pub _pad2: u32,
        }

        unsafe extern "system" {
            pub fn GetProcessHeap() -> Handle;
            pub fn HeapAlloc(heap: Handle, flags: u32, bytes: usize) -> *mut u8;
            pub fn HeapFree(heap: Handle, flags: u32, block: *mut u8) -> i32;
            pub fn HeapSize(heap: Handle, flags: u32, block: *const u8) -> usize;
            pub fn HeapReAlloc(heap: Handle, flags: u32, block: *mut u8, bytes: usize) -> *mut u8;
            pub fn GetLastError() -> u32;
            pub fn SetLastError(code: u32);
            pub fn lstrlenA(text: *const u8) -> i32;
            pub fn lstrlenW(text: *const u16) -> i32;
            pub fn GetCPInfo(page: u32, info: *mut u8) -> i32;
            pub fn IsValidCodePage(page: u32) -> i32;
            pub fn AreFileApisANSI() -> i32;
            pub fn FlsGetValue2(index: u32) -> *mut u8;
            pub fn GetStringTypeW(kind: u32, text: *const u8, size: i32, out: *mut u8) -> i32;
            pub fn LCMapStringW(
                language: u32,
                flags: u32,
                text: *const u8,
                size: i32,
                out: *mut u8,
                room: i32,
            ) -> i32;
            pub fn LCMapStringEx(
                language: *const u16,
                flags: u32,
                text: *const u8,
                size: i32,
                out: *mut u8,
                room: i32,
                version: *const u8,
                reserved: *const u8,
                sort: isize,
            ) -> i32;
            pub fn MultiByteToWideChar(
                page: u32,
                flags: u32,
                source: *const u8,
                size: i32,
                target: *mut u8,
                room: i32,
            ) -> i32;
            pub fn WideCharToMultiByte(
                page: u32,
                flags: u32,
                source: *const u8,
                size: i32,
                target: *mut u8,
                room: i32,
                default: *const u8,
                used: *mut i32,
            ) -> i32;
            pub fn VirtualAlloc(address: *mut u8, bytes: usize, kind: u32, protect: u32)
            -> *mut u8;
            pub fn VirtualFree(address: *mut u8, bytes: usize, kind: u32) -> i32;
            pub fn VirtualProtect(
                address: *mut u8,
                bytes: usize,
                protect: u32,
                old: *mut u32,
            ) -> i32;
            pub fn VirtualQuery(
                address: *const u8,
                info: *mut MemoryBasicInformation,
                len: usize,
            ) -> usize;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn GetModuleFileNameW(module: Handle, buffer: *mut u16, len: u32) -> u32;
            pub fn GetModuleFileNameA(module: Handle, buffer: *mut u8, len: u32) -> u32;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *mut u8;
            pub fn TlsAlloc() -> u32;
            pub fn TlsFree(index: u32) -> i32;
            pub fn TlsGetValue(index: u32) -> *mut u8;
            pub fn TlsSetValue(index: u32, value: *mut u8) -> i32;

            // The surface X10's shims added, all of it resolved through the
            // ordinary import table because these are kernel32 exports. The
            // `Rtl*` forms are not — see `ntdll_export`.
            pub fn GetModuleHandleExW(flags: u32, name: *const u16, out: *mut Handle) -> i32;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;

            pub fn InitializeCriticalSection(section: *mut CriticalSection);
            pub fn InitializeCriticalSectionEx(
                section: *mut CriticalSection,
                spin: u32,
                flags: u32,
            ) -> i32;
            pub fn InitializeCriticalSectionAndSpinCount(
                section: *mut CriticalSection,
                spin: u32,
            ) -> i32;
            pub fn SetCriticalSectionSpinCount(section: *mut CriticalSection, spin: u32) -> u32;
            pub fn EnterCriticalSection(section: *mut CriticalSection);
            pub fn LeaveCriticalSection(section: *mut CriticalSection);
            pub fn TryEnterCriticalSection(section: *mut CriticalSection) -> i32;
            pub fn DeleteCriticalSection(section: *mut CriticalSection);

            pub fn InitializeSRWLock(lock: *mut u64);
            pub fn AcquireSRWLockExclusive(lock: *mut u64);
            pub fn ReleaseSRWLockExclusive(lock: *mut u64);
            pub fn TryAcquireSRWLockExclusive(lock: *mut u64) -> u8;
            pub fn AcquireSRWLockShared(lock: *mut u64);
            pub fn ReleaseSRWLockShared(lock: *mut u64);
            pub fn TryAcquireSRWLockShared(lock: *mut u64) -> u8;
            pub fn InitializeSListHead(head: *mut u8);
            pub fn InterlockedPushEntrySList(head: *mut u8, entry: *mut u8) -> u64;
            pub fn InterlockedPopEntrySList(head: *mut u8) -> u64;
            pub fn InterlockedFlushSList(head: *mut u8) -> u64;
            pub fn QueryDepthSList(head: *mut u8) -> u16;

            pub fn FlsAlloc(callback: *mut core::ffi::c_void) -> u32;
            pub fn FlsFree(index: u32) -> i32;
            pub fn FlsGetValue(index: u32) -> *mut u8;
            pub fn FlsSetValue(index: u32, value: *mut u8) -> i32;

            pub fn GetCurrentProcess() -> Handle;
            pub fn GetCurrentThread() -> Handle;
            pub fn GetCurrentProcessId() -> u32;
            pub fn GetCurrentThreadId() -> u32;
            pub fn IsThreadAFiber() -> i32;
            pub fn IsDebuggerPresent() -> i32;
            pub fn IsProcessorFeaturePresent(feature: u32) -> i32;
            pub fn GetSystemInfo(info: *mut SystemInfo);

            pub fn QueryPerformanceCounter(value: *mut i64) -> i32;
            pub fn GetSystemTimeAsFileTime(value: *mut u64);
            pub fn FileTimeToSystemTime(file_time: *const u64, system: *mut SystemTime) -> i32;
            pub fn SleepEx(milliseconds: u32, alertable: i32) -> u32;

            // The local/global heap, which on this host is the process heap
            // wearing a 16-bit API.
            pub fn LocalAlloc(flags: u32, bytes: usize) -> *mut u8;
            pub fn LocalFree(handle: *mut u8) -> *mut u8;
            pub fn LocalSize(handle: *mut u8) -> usize;
            pub fn LocalReAlloc(handle: *mut u8, bytes: usize, flags: u32) -> *mut u8;
            pub fn GlobalAlloc(flags: u32, bytes: usize) -> *mut u8;
            pub fn GlobalFree(handle: *mut u8) -> *mut u8;
            pub fn GlobalSize(handle: *mut u8) -> usize;
            pub fn GlobalReAlloc(handle: *mut u8, bytes: usize, flags: u32) -> *mut u8;

            pub fn OutputDebugStringA(text: *const u8);
            pub fn HeapValidate(heap: Handle, flags: u32, block: *const u8) -> i32;

            // The kernel object table. Every one of these is a plain kernel32
            // export, resolved through the ordinary import table.
            pub fn CreateEventW(
                attributes: Handle,
                manual_reset: i32,
                initial_state: i32,
                name: *const u16,
            ) -> Handle;
            pub fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> Handle;
            pub fn SetEvent(event: Handle) -> i32;
            pub fn ResetEvent(event: Handle) -> i32;
            pub fn CreateMutexW(attributes: Handle, initial_owner: i32, name: *const u16)
            -> Handle;
            pub fn ReleaseMutex(mutex: Handle) -> i32;
            pub fn CreateSemaphoreW(
                attributes: Handle,
                initial: i32,
                maximum: i32,
                name: *const u16,
            ) -> Handle;
            pub fn ReleaseSemaphore(semaphore: Handle, release: i32, previous: *mut i32) -> i32;
            pub fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
            pub fn WaitForMultipleObjects(
                count: u32,
                handles: *const Handle,
                wait_all: i32,
                milliseconds: u32,
            ) -> u32;
            pub fn CloseHandle(handle: Handle) -> i32;
            pub fn GetHandleInformation(handle: Handle, flags: *mut u32) -> i32;
            pub fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> i32;
        }
    }

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_DECOMMIT: u32 = 0x4000;
    const MEM_RELEASE: u32 = 0x8000;
    const MEM_FREE: u32 = 0x1_0000;
    const MEM_PRIVATE: u32 = 0x2_0000;

    /// A last-error value neither side has any reason to produce, written
    /// before every call below.
    ///
    /// Without it "the call left the last error alone" and "the call set it to
    /// zero" are the same observation, and they are not the same behaviour: a
    /// guest that calls `SetLastError(0)` itself and then reads the value after
    /// a call it expects to succeed branches on the difference.
    const LAST_ERROR_SENTINEL: u32 = 0x0000_D00D;

    /// `EVENT_ALL_ACCESS`, which is what a guest that wants to signal and wait
    /// asks `OpenEventW` for. Nothing in the shim reads the access mask — there
    /// is one process and no security descriptor to apply — so it is here to
    /// make both sides ask the same question rather than to be modelled.
    const EVENT_ALL_ACCESS: u32 = 0x001F_0003;

    /// A previous-count value neither `ReleaseSemaphore` could produce, written
    /// into the out-parameter before every call. It is [`LAST_ERROR_SENTINEL`]'s
    /// argument for a different out-parameter: without it "the call left it
    /// alone" and "the call wrote zero" look the same, and a failed release
    /// must leave it alone.
    const SENTINEL_COUNT: i32 = -12_345;

    /// This process's own TEB, which is where the host keeps the values the
    /// TLS and last-error shims model. `gs:[0x30]` is the TEB's `Self`
    /// pointer — the one field of the TEB whose location is not in question,
    /// because the segment base *is* the TEB.
    fn host_teb() -> u64 {
        let teb: u64;
        // SAFETY: reading the TEB self-pointer through GS. On x86-64 Windows
        // GS is the TEB and `[gs:0x30]` is `NtTib.Self`, mapped for the life of
        // the thread.
        unsafe {
            core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, readonly, preserves_flags))
        };
        teb
    }

    /// A `u64` read out of this thread's TEB at `offset`.
    fn host_teb_u64(offset: usize) -> u64 {
        // SAFETY: the TEB is at least 0x2000 bytes and every caller stays
        // inside that; the read is unaligned-safe.
        unsafe { core::ptr::read_unaligned((host_teb() as usize + offset) as *const u64) }
    }

    /// A `u32` read out of this thread's TEB at `offset`.
    fn host_teb_u32(offset: usize) -> u32 {
        // SAFETY: as [`host_teb_u64`].
        unsafe { core::ptr::read_unaligned((host_teb() as usize + offset) as *const u32) }
    }

    /// How much of the TEB the searches below will look through. Comfortably
    /// past `TlsSlots`, and the same amount the fixture backs in the guest.
    const TEB_SEARCH_BYTES: usize = 0x2000;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    // -----------------------------------------------------------------------
    // The emulated side.
    // -----------------------------------------------------------------------

    /// Where each body is assembled and mapped.
    const CODE: u64 = 0x1_4000_0000;
    /// A read/write scratch page for strings and out-parameters.
    const DATA: u64 = 0x1_4001_0000;
    /// Two pages the `VirtualProtect` cases re-protect, well clear of
    /// everything else the fixture maps.
    const PROTECT: u64 = 0x1_4002_0000;
    /// The TEB the fake process reports.
    const TEB: u64 = 0x7fff_0000_0000;
    /// How much of the guest TEB is backed by real pages — enough to cover
    /// `LastErrorValue` and the whole inline `TlsSlots` array, matching
    /// [`TEB_SEARCH_BYTES`] so the two searches see the same window.
    const TEB_SIZE: usize = TEB_SEARCH_BYTES;

    /// A process with no modules of its own and no memory: everything the
    /// guest touches is mapped by [`executor`].
    ///
    /// The module list is empty here and seeded per test, because the module
    /// cases want it to hold *this host's real modules*, at their real paths
    /// and their real base addresses.
    struct BareProcess;

    impl ProcessTrait for BareProcess {
        fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
            None
        }

        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }

        fn list_modules(&self) -> Vec<ModuleInfo> {
            Vec::new()
        }

        fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
            None
        }

        fn create_memory(&self) -> Result<VmMemory> {
            Ok(std::sync::Arc::new(OwnedMemory::new()))
        }

        fn get_teb_address(&self) -> Result<u64> {
            Ok(TEB)
        }

        fn get_architecture(&self) -> ProcessArchitecture {
            ProcessArchitecture::X64
        }
    }

    static PROCESS: BareProcess = BareProcess;

    /// An executor with an installed Windows environment and the pages these
    /// cases use.
    fn executor() -> FunctionExecutor<'static> {
        let mut executor = FunctionExecutor::new(&PROCESS).unwrap();
        executor.install_windows_environment().unwrap();

        let memory = &mut executor.vm_context.engine.memory;
        memory.map(CODE, 0x1000, Permission::ALL).unwrap();
        memory
            .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory
            .map(PROTECT, 0x2000, Permission::READ | Permission::WRITE)
            .unwrap();
        memory
            .map(TEB, TEB_SIZE, Permission::READ | Permission::WRITE)
            .unwrap();
        executor
    }

    /// The trampoline address of a registered API, which is what the guest
    /// `call`s.
    fn api(executor: &mut FunctionExecutor<'_>, name: &str) -> u64 {
        executor
            .windows_environment()
            .unwrap()
            .trampoline(name)
            .unwrap_or_else(|| panic!("`{name}` should be registered by default"))
    }

    fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
        let mut assembler = CodeAssembler::new(64).unwrap();
        build(&mut assembler).unwrap();
        assembler.assemble(CODE).unwrap()
    }

    /// A body that forwards its own arguments straight to `target` and returns
    /// what it returned.
    ///
    /// The executor marshals up to four arguments into RCX/RDX/R8/R9 with the
    /// real `setup_fastcall`, and nothing between the entry and the `call`
    /// touches them, so the API sees exactly the argument list the caller
    /// named. That is what lets one assembled body serve every fixed-arity
    /// case below.
    fn forwarding_thunk(target: u64) -> Vec<u8> {
        assemble(|a| {
            a.sub(rsp, 0x28)?;
            a.mov(rax, target)?;
            a.call(rax)?;
            a.add(rsp, 0x28)?;
            a.ret()
        })
    }

    /// Map `body` at [`CODE`], run it with `args`, and hand back RAX.
    fn run(
        executor: &mut FunctionExecutor<'_>,
        body: &[u8],
        args: Vec<ArgumentType>,
    ) -> Result<u64> {
        executor.vm_context.engine.memory.write(CODE, body)?;
        executor.execute_function(CODE, args)?;
        Ok(executor.get_return_value())
    }

    /// Call one emulated API with `args`, through the trampoline, exactly as
    /// compiled guest code would.
    fn call_api(
        executor: &mut FunctionExecutor<'_>,
        name: &str,
        args: Vec<ArgumentType>,
    ) -> Result<u64> {
        let target = api(executor, name);
        let body = forwarding_thunk(target);
        run(executor, &body, args)
    }

    fn guest_u64(executor: &FunctionExecutor<'_>, address: u64) -> u64 {
        executor.vm_context.engine.memory.read_u64(address).unwrap()
    }

    fn guest_u32(executor: &FunctionExecutor<'_>, address: u64) -> u32 {
        executor.vm_context.engine.memory.read_u32(address).unwrap()
    }

    fn write_wide(executor: &mut FunctionExecutor<'_>, address: u64, text: &str) {
        let mut bytes = Vec::new();
        for unit in wide(text) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        executor
            .vm_context
            .engine
            .memory
            .write(address, &bytes)
            .unwrap();
    }

    // =======================================================================
    // The heap
    // =======================================================================

    /// How many allocations each side makes when measuring alignment. Enough
    /// that a granularity coarser than the truth would have to survive 64
    /// independent chances to expose itself, and every size class from 1 to
    /// 442 in steps of 7 — coprime with 16, so every residue is covered.
    const ALIGNMENT_SAMPLES: u32 = 64;

    /// The alignment the host's heap actually guarantees, measured rather than
    /// looked up: the OR of many returned pointers has a zero in every bit
    /// position no allocation ever used, so its trailing-zero count *is* the
    /// guaranteed alignment.
    fn host_measured_heap_alignment() -> u32 {
        // SAFETY: every pointer is freed, and nothing is dereferenced.
        unsafe {
            let heap = win32::GetProcessHeap();
            let mut blocks = Vec::new();
            let mut merged = 0u64;
            for i in 0..ALIGNMENT_SAMPLES {
                let size = 1 + 7 * i as usize;
                let block = win32::HeapAlloc(heap, 0, size);
                assert!(!block.is_null(), "the host heap refused {size} bytes");
                merged |= block as u64;
                blocks.push(block);
            }
            for block in blocks {
                win32::HeapFree(heap, 0, block);
            }
            merged.trailing_zeros()
        }
    }

    #[test]
    fn every_block_the_shim_hands_out_meets_the_alignment_the_host_guarantees() {
        let host_alignment = host_measured_heap_alignment();
        assert!(
            host_alignment >= 4,
            "the host heap measured {}-bit alignment over {} allocations, which is less than \
             the 16 bytes x64 SSE code assumes; this oracle's premise is that the host is the \
             reference, so report this rather than relaxing it",
            host_alignment,
            ALIGNMENT_SAMPLES
        );

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_alloc = api(&mut executor, "HeapAlloc");

        // The same measurement, made by the guest with the same sizes: OR every
        // returned pointer together and count how many low bits stayed clear.
        // Counting non-null results too, because an OR over a batch that
        // secretly failed would look beautifully aligned.
        let body = assemble(|a| {
            let mut top = a.create_label();
            a.push(rbx)?;
            a.push(rsi)?;
            a.push(rdi)?;
            a.push(r12)?;
            a.push(r13)?;
            a.sub(rsp, 0x30)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.xor(esi, esi)?; // OR of every returned pointer
            a.xor(edi, edi)?; // iteration counter
            a.xor(r12d, r12d)?; // how many were non-null
            a.mov(r13d, 1u32)?; // requested size, stepping by 7

            a.set_label(&mut top)?;
            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8d, r13d)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;
            a.or(rsi, rax)?;
            a.test(rax, rax)?;
            a.setne(r8b)?;
            a.movzx(r8d, r8b)?;
            a.add(r12d, r8d)?;
            a.add(r13d, 7u32)?;
            a.inc(edi)?;
            a.cmp(edi, ALIGNMENT_SAMPLES as i32)?;
            a.jb(top)?;

            a.mov(rcx, DATA)?;
            a.mov(qword_ptr(rcx), r12)?;
            a.mov(rax, rsi)?;

            a.add(rsp, 0x30)?;
            a.pop(r13)?;
            a.pop(r12)?;
            a.pop(rdi)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        let merged = run(&mut executor, &body, vec![]).unwrap();
        assert_eq!(
            guest_u64(&executor, DATA),
            u64::from(ALIGNMENT_SAMPLES),
            "the guest's alignment measurement is only meaningful if every allocation in it \
             succeeded; a NULL contributes no bits and would make any granularity look right"
        );
        assert!(
            merged.trailing_zeros() >= host_alignment,
            "the host's heap guarantees {}-byte alignment (measured over {} allocations), but \
             the shim handed out a block aligned to only {} bytes. Hand-written x64 SSE code \
             out of a dump takes that alignment for granted",
            1u64 << host_alignment,
            ALIGNMENT_SAMPLES,
            1u64 << merged.trailing_zeros()
        );
    }

    /// `HeapSize` on the host, for a block of exactly `bytes`.
    fn host_heap_size(bytes: usize) -> usize {
        // SAFETY: the block is allocated, measured and freed here.
        unsafe {
            let heap = win32::GetProcessHeap();
            let block = win32::HeapAlloc(heap, 0, bytes);
            assert!(!block.is_null(), "the host heap refused {bytes} bytes");
            let size = win32::HeapSize(heap, 0, block);
            win32::HeapFree(heap, 0, block);
            size
        }
    }

    /// The measurement that corrected this crate's documentation.
    ///
    /// `heap_api::size` carried a "Divergence from Windows" note claiming the
    /// shim reports the *committed* size where `RtlSizeHeap` reports the
    /// requested one, and `winapi_test.rs` pinned that: 20 bytes in, 32 out.
    /// The note was right about the direction and wrong about it being
    /// acceptable, and the *brief* for this task predicted the opposite
    /// again — that the host would report a usable size larger than the
    /// request. It does not. This host returns the request back, to the byte,
    /// for every size including zero, and that is the rule the guest sees.
    #[test]
    fn heap_size_reports_the_requested_size_exactly_as_the_host_does() {
        // Sizes chosen to straddle the 16-byte granularity in every direction:
        // exact multiples, one under, one over, and zero.
        const REQUESTS: &[u64] = &[0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 48, 64, 100, 1000];

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_alloc = api(&mut executor, "HeapAlloc");
        let heap_size = api(&mut executor, "HeapSize");

        // The requested size arrives in RCX and is carried in RSI across the
        // three calls; the block address comes back in RDI.
        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.push(rdi)?;
            a.sub(rsp, 0x20)?;

            a.mov(rsi, rcx)?;
            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, rsi)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;
            a.mov(rdi, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, rdi)?;
            a.mov(rax, heap_size)?;
            a.call(rax)?;

            a.add(rsp, 0x20)?;
            a.pop(rdi)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        for &request in REQUESTS {
            let host = host_heap_size(request as usize) as u64;
            assert_eq!(
                host, request,
                "the host's own HeapSize did not return the request for {request} bytes; the \
                 rule this case compares against is whatever this line measured, so a host \
                 that rounds needs this test rewritten around what it does, not around what \
                 MSDN says"
            );

            let guest = run(&mut executor, &body, vec![ArgumentType::Integer(request)]).unwrap();
            assert_eq!(
                guest, host,
                "HeapSize({request}) is {host} on this host and {guest} under the shim. A guest \
                 that sizes a copy or a loop from HeapSize walks a different number of bytes \
                 than it would on Windows"
            );
        }
    }

    #[test]
    fn a_zero_byte_request_gets_a_distinct_non_null_block_on_both_sides() {
        // SAFETY: both blocks are freed below and neither is dereferenced.
        let (host_first, host_second, host_size) = unsafe {
            let heap = win32::GetProcessHeap();
            let first = win32::HeapAlloc(heap, 0, 0);
            let second = win32::HeapAlloc(heap, 0, 0);
            let size = win32::HeapSize(heap, 0, first);
            let answer = (first as u64, second as u64, size as u64);
            win32::HeapFree(heap, 0, first);
            win32::HeapFree(heap, 0, second);
            answer
        };
        assert_ne!(host_first, 0, "the host answers a zero-byte request");
        assert_ne!(
            host_first, host_second,
            "the host hands out distinct zero-byte blocks"
        );
        assert_eq!(host_size, 0, "and reports their size as the request");

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_alloc = api(&mut executor, "HeapAlloc");

        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.sub(rsp, 0x28)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.xor(r8d, r8d)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;
            a.mov(rsi, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.xor(r8d, r8d)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;

            a.mov(rcx, DATA)?;
            a.mov(qword_ptr(rcx), rsi)?;
            a.mov(qword_ptr(rcx + 8), rax)?;
            a.mov(rax, rsi)?;

            a.add(rsp, 0x28)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        run(&mut executor, &body, vec![]).unwrap();
        let (first, second) = (guest_u64(&executor, DATA), guest_u64(&executor, DATA + 8));
        assert_ne!(
            first, 0,
            "the host answers HeapAlloc(0) with a real pointer, so a NULL here would send the \
             guest down an out-of-memory path Windows never takes"
        );
        assert_ne!(
            first, second,
            "two zero-byte blocks alias under the shim but not on the host, so a guest holding \
             both would see one write through the other"
        );
    }

    #[test]
    fn an_impossible_request_is_null_on_both_sides_rather_than_a_wrapped_pointer() {
        // SAFETY: nothing is dereferenced; the call is expected to fail.
        let host = unsafe { win32::HeapAlloc(win32::GetProcessHeap(), 0, usize::MAX) };
        assert!(
            host.is_null(),
            "the host refuses a SIZE_MAX request, which is the answer this case compares against"
        );

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_alloc = api(&mut executor, "HeapAlloc");

        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.sub(rsp, 0x28)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, u64::MAX)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;

            a.add(rsp, 0x28)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        assert_eq!(
            run(&mut executor, &body, vec![]).unwrap(),
            0,
            "a request that cannot be honoured is NULL on Windows; anything else here is a \
             pointer produced by a wrap, and both the free list and the bump path would \
             happily service it"
        );
    }

    #[test]
    fn freeing_null_succeeds_on_both_sides() {
        // SAFETY: freeing NULL is the documented no-op and is what is measured.
        let host = unsafe { win32::HeapFree(win32::GetProcessHeap(), 0, core::ptr::null_mut()) };
        assert_ne!(
            host, 0,
            "RtlFreeHeap(NULL) succeeds on this host, which is the answer compared against"
        );

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_free = api(&mut executor, "HeapFree");

        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.sub(rsp, 0x28)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.xor(r8d, r8d)?;
            a.mov(rax, heap_free)?;
            a.call(rax)?;

            a.add(rsp, 0x28)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        assert_ne!(
            run(&mut executor, &body, vec![]).unwrap(),
            0,
            "HeapFree(NULL) is a successful no-op on the host; failing it here would make a \
             guest's cleanup path report an error Windows never reports"
        );
    }

    /// Whether the host's `HEAP_ZERO_MEMORY` really clears a block that was
    /// dirtied and returned. Repeated, because a single round could be a fresh
    /// page that was zero anyway.
    fn host_zero_memory_always_clears() -> bool {
        // SAFETY: every block is written only within its own length and freed.
        unsafe {
            let heap = win32::GetProcessHeap();
            for round in 0..200usize {
                let bytes = 64 + (round % 8) * 16;
                let dirty = win32::HeapAlloc(heap, 0, bytes);
                core::ptr::write_bytes(dirty, 0xAA, bytes);
                win32::HeapFree(heap, 0, dirty);

                let cleared = win32::HeapAlloc(heap, HEAP_ZERO_MEMORY as u32, bytes);
                let seen = core::slice::from_raw_parts(cleared, bytes);
                let all_zero = seen.iter().all(|&byte| byte == 0);
                win32::HeapFree(heap, 0, cleared);
                if !all_zero {
                    return false;
                }
            }
            true
        }
    }

    #[test]
    fn heap_zero_memory_clears_a_reused_block_as_the_host_does() {
        assert!(
            host_zero_memory_always_clears(),
            "HEAP_ZERO_MEMORY did not clear a reused block on this host, over 200 rounds. That \
             would make the flag's meaning a host question rather than a contract, and this \
             case would have to be rewritten around what was measured"
        );

        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_alloc = api(&mut executor, "HeapAlloc");
        let heap_free = api(&mut executor, "HeapFree");

        // Allocate 64 bytes, fill them with 0xAA, free them, allocate 64 bytes
        // again with HEAP_ZERO_MEMORY, and OR the eight qwords together. Both
        // addresses go to DATA so the case can prove the block really was
        // reused — zeroing an untouched block proves nothing.
        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.push(rdi)?;
            a.push(r12)?;
            a.sub(rsp, 0x28)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8d, 64u32)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;
            a.mov(r12, rax)?;

            a.mov(rdi, 0xAAAA_AAAA_AAAA_AAAAu64)?;
            for slot in 0..8i32 {
                a.mov(qword_ptr(r12 + slot * 8), rdi)?;
            }

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, r12)?;
            a.mov(rax, heap_free)?;
            a.call(rax)?;

            a.mov(rcx, rbx)?;
            a.mov(edx, HEAP_ZERO_MEMORY as u32)?;
            a.mov(r8d, 64u32)?;
            a.mov(rax, heap_alloc)?;
            a.call(rax)?;
            a.mov(rsi, rax)?;

            a.xor(edi, edi)?;
            for slot in 0..8i32 {
                a.or(rdi, qword_ptr(rsi + slot * 8))?;
            }

            a.mov(rcx, DATA)?;
            a.mov(qword_ptr(rcx), r12)?;
            a.mov(qword_ptr(rcx + 8), rsi)?;
            a.mov(rax, rdi)?;

            a.add(rsp, 0x28)?;
            a.pop(r12)?;
            a.pop(rdi)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        let merged = run(&mut executor, &body, vec![]).unwrap();
        assert_eq!(
            guest_u64(&executor, DATA),
            guest_u64(&executor, DATA + 8),
            "this case only means anything if the dirtied block was the one handed back; if \
             the allocator stopped reusing, the zeroing below is being checked on a block \
             nothing ever wrote to"
        );
        assert_eq!(
            merged, 0,
            "HEAP_ZERO_MEMORY left {merged:#x} of the previous owner's 0xAA pattern in the \
             block. The host clears it every time"
        );
    }

    /// The one heap failure whose host answer is *undefined behaviour*, so it
    /// is checked as a deliberate divergence rather than compared.
    ///
    /// Freeing a pointer the heap never handed out corrupts the NT heap or
    /// raises, depending on the heap's debug settings — there is no value to
    /// read off the host. The shim refuses loudly, which is this project's
    /// "refuse rather than guess", and this is the case that would fail if it
    /// ever started quietly succeeding.
    #[test]
    fn the_shim_refuses_where_windows_would_be_undefined() {
        let mut executor = executor();
        let get_process_heap = api(&mut executor, "GetProcessHeap");
        let heap_free = api(&mut executor, "HeapFree");

        let body = assemble(|a| {
            a.push(rbx)?;
            a.push(rsi)?;
            a.sub(rsp, 0x28)?;

            a.mov(rax, get_process_heap)?;
            a.call(rax)?;
            a.mov(rbx, rax)?;

            a.mov(rcx, rbx)?;
            a.xor(edx, edx)?;
            a.mov(r8, DATA)?; // mapped, readable, and not a heap block
            a.mov(rax, heap_free)?;
            a.call(rax)?;

            a.add(rsp, 0x28)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.ret()
        });

        let error = run(&mut executor, &body, vec![])
            .expect_err("freeing a foreign pointer must end the run")
            .to_string();
        assert!(
            error.contains("not a live block"),
            "the refusal must name what went wrong, but said: {error}"
        );
    }

    // =======================================================================
    // Page protection
    // =======================================================================

    /// Commit `pages` pages of read/write memory on the host, run `body` over
    /// the base address, and release it again.
    fn with_host_pages<T>(pages: usize, body: impl FnOnce(*mut u8) -> T) -> T {
        // SAFETY: the region is committed here, used only through `body`, and
        // released before returning.
        unsafe {
            let base = win32::VirtualAlloc(
                core::ptr::null_mut(),
                pages * 0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
            assert!(!base.is_null(), "the host refused to commit {pages} pages");
            let answer = body(base);
            win32::VirtualFree(base, 0, MEM_RELEASE);
            answer
        }
    }

    /// The protection and region size the host reports for the page at
    /// `address`.
    fn host_query(address: *const u8) -> (u64, usize, u32) {
        let mut info = win32::MemoryBasicInformation::default();
        // SAFETY: `info` is the right size and `address` is a committed page.
        unsafe {
            win32::VirtualQuery(
                address,
                &mut info,
                size_of::<win32::MemoryBasicInformation>(),
            )
        };
        (info.base_address, info.region_size, info.protect)
    }

    /// The page size the host rounds a protection change out to, measured:
    /// re-protect one byte and see how far the change reached.
    fn host_measured_protection_granularity() -> u64 {
        with_host_pages(4, |base| {
            let mut old = 0u32;
            // SAFETY: `base` is four committed pages; one byte inside the first
            // is re-protected and the result is read back through VirtualQuery.
            let ok = unsafe {
                win32::VirtualProtect(base.wrapping_add(0x10), 1, PAGE_READONLY, &mut old)
            };
            assert_ne!(ok, 0, "the host refused a one-byte protection change");
            let (changed_base, changed_size, changed_protect) = host_query(base);
            assert_eq!(changed_base, base as u64);
            assert_eq!(
                changed_protect, PAGE_READONLY,
                "the byte's own page must carry the new protection"
            );
            let (_, _, neighbour) = host_query(base.wrapping_add(changed_size));
            assert_eq!(
                neighbour, PAGE_READWRITE,
                "the change must stop at the page boundary, or this measurement is measuring \
                 the whole reservation rather than the rounding"
            );
            changed_size as u64
        })
    }

    #[test]
    fn a_sub_page_protection_change_covers_exactly_one_page_on_both_sides() {
        let granularity = host_measured_protection_granularity();
        assert!(
            granularity.is_power_of_two(),
            "a protection granularity of {granularity} is not a page size; the comparison below \
             assumes the host rounds to a power of two"
        );

        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);

        // One byte, sixteen bytes into the first of two mapped pages.
        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT + 0x10),
                ArgumentType::Integer(1),
                ArgumentType::Integer(u64::from(PAGE_READONLY)),
                ArgumentType::Pointer(DATA),
            ],
        )
        .unwrap();
        assert_ne!(ok, 0, "the shim refused a one-byte protection change");

        let memory = &executor.vm_context.engine.memory;
        assert_eq!(
            memory.permissions(PROTECT).unwrap().bits(),
            Permission::READ.bits(),
            "the byte's own page must take the new protection"
        );
        assert_eq!(
            memory.permissions(PROTECT + granularity).unwrap().bits(),
            (Permission::READ | Permission::WRITE).bits(),
            "the host stops a one-byte change at the {granularity:#x} boundary; a shim that \
             re-protects further has silently taken write access away from memory the guest \
             still owns"
        );
        assert_eq!(
            guest_u32(&executor, DATA),
            PAGE_READWRITE,
            "the old protection reported must be the page's previous one"
        );
    }

    /// One `VirtualProtect` round trip on the host: set `first`, then set
    /// `PAGE_READONLY` and report what the second call named as the old value.
    fn host_protect_roundtrip(first: u32) -> (bool, u32) {
        with_host_pages(1, |base| {
            let mut ignored = 0u32;
            let mut old = 0u32;
            // SAFETY: `base` is a committed page; both calls stay inside it.
            unsafe {
                let ok = win32::VirtualProtect(base, 0x1000, first, &mut ignored) != 0;
                if !ok {
                    return (false, 0);
                }
                win32::VirtualProtect(base, 0x1000, PAGE_READONLY, &mut old);
            }
            (true, old)
        })
    }

    /// The same round trip under the shim.
    fn guest_protect_roundtrip(first: u32) -> (bool, u32) {
        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);

        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT),
                ArgumentType::Integer(0x1000),
                ArgumentType::Integer(u64::from(first)),
                ArgumentType::Pointer(DATA),
            ],
        )
        .unwrap();
        if ok == 0 {
            return (false, 0);
        }
        run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT),
                ArgumentType::Integer(0x1000),
                ArgumentType::Integer(u64::from(PAGE_READONLY)),
                ArgumentType::Pointer(DATA + 0x40),
            ],
        )
        .unwrap();
        (true, guest_u32(&executor, DATA + 0x40))
    }

    /// The `PAGE_*` values whose meaning the emulator's three permission bits
    /// can carry without loss, so a round trip through the shim must name the
    /// same constant the host names.
    ///
    /// `PAGE_WRITECOPY` and `PAGE_EXECUTE_WRITECOPY` are absent on purpose:
    /// this host rejects both on private memory, which is a fact about *which
    /// kind of page the probe allocated*, not about the constant.
    ///
    /// `PAGE_EXECUTE` is absent too, and for a reason this oracle found rather
    /// than assumed — see
    /// [`page_execute_is_reported_back_as_page_execute_read`].
    const ROUND_TRIPPABLE: &[u32] = &[
        PAGE_NOACCESS,
        PAGE_READONLY,
        PAGE_READWRITE,
        PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE,
    ];

    #[test]
    fn the_old_protection_a_change_reports_is_the_one_the_host_reports() {
        for &protection in ROUND_TRIPPABLE {
            let (host_ok, host_old) = host_protect_roundtrip(protection);
            assert!(
                host_ok,
                "the host refused to set {protection:#x} on a committed private page, so it \
                 cannot be the reference for it; move it out of ROUND_TRIPPABLE and say why"
            );

            let (guest_ok, guest_old) = guest_protect_roundtrip(protection);
            assert!(
                guest_ok,
                "the host accepts {protection:#x} and the shim refused it; a guest unpacking \
                 itself would stop where Windows carried on"
            );
            assert_eq!(
                guest_old, host_old,
                "after setting {protection:#x}, the host's next VirtualProtect reports \
                 {host_old:#x} as the old protection and the shim reports {guest_old:#x}. A \
                 guest that saves and restores protection around a write would restore the \
                 wrong one"
            );
        }
    }

    /// A divergence this oracle found on its first run, and the reason
    /// `PAGE_EXECUTE` is not in [`ROUND_TRIPPABLE`].
    ///
    /// Windows remembers the *name* a page was protected with: set
    /// `PAGE_EXECUTE`, and the next `VirtualProtect` reports `0x10` back. The
    /// shim cannot, and the inability is structural rather than an oversight.
    /// `Permission` has three bits; `protection_to_permission` maps
    /// `PAGE_EXECUTE` to `READ | EXEC` **deliberately** — x86-64 paging has no
    /// execute-only bit without EPT/MBEC, so a `PAGE_EXECUTE` page really is
    /// readable on the machine the dump came from, and translating it to `EXEC`
    /// alone once made such a region unfetchable. `PAGE_EXECUTE_READ` maps to
    /// the same two bits, and `permission_to_protection` has to pick one name
    /// for them.
    ///
    /// So the *rights* agree exactly and only the reported constant differs.
    /// A guest that saves `old` and restores it gets the same page it had; a
    /// guest that compares `old == PAGE_EXECUTE` does not. Closing it needs a
    /// per-page record of the last `PAGE_*` value set — in the protect path and
    /// in `MinidumpMemory`, which would have to keep the dump's raw protection
    /// alongside the translated permission — and that is a larger change than
    /// this slice. Pinned here so it stays a decision.
    #[test]
    fn page_execute_is_reported_back_as_page_execute_read() {
        let (host_ok, host_old) = host_protect_roundtrip(PAGE_EXECUTE);
        assert!(host_ok, "this host accepts PAGE_EXECUTE on a private page");
        assert_eq!(
            host_old, PAGE_EXECUTE,
            "this host reports PAGE_EXECUTE back by name; if it stopped, this divergence would \
             have closed itself and PAGE_EXECUTE belongs in ROUND_TRIPPABLE"
        );

        let (guest_ok, guest_old) = guest_protect_roundtrip(PAGE_EXECUTE);
        assert!(
            guest_ok,
            "the shim accepts it too — the rights are the same"
        );
        assert_eq!(
            guest_old, PAGE_EXECUTE_READ,
            "the shim reconstructs the old protection from three permission bits, and \
             PAGE_EXECUTE and PAGE_EXECUTE_READ share both of theirs. If this ever reports \
             PAGE_EXECUTE, the per-page record described above has been added and this case \
             should move into ROUND_TRIPPABLE rather than being relaxed"
        );
    }

    /// `VirtualProtect` on the host, reported as `(succeeded, GetLastError)`.
    ///
    /// The error code is captured because the failure *codes* are part of what
    /// this file records, and a code read here is measured rather than quoted.
    /// The shim does not model `GetLastError` for these paths at all — it
    /// returns `FALSE` and leaves `TEB.LastErrorValue` as it found it — which
    /// is a divergence the report names. It is deliberately not pinned, so that
    /// closing it later does not have to fight a test.
    fn host_protect_failure(protection: u32, size: usize, old: Option<&mut u32>) -> (bool, u32) {
        with_host_pages(1, |base| {
            let old_pointer = match old {
                Some(slot) => slot as *mut u32,
                None => core::ptr::null_mut(),
            };
            // SAFETY: `base` is a committed page and the out-parameter is
            // either a live `u32` or the null this case is about.
            unsafe {
                win32::SetLastError(0);
                let ok = win32::VirtualProtect(base, size, protection, old_pointer) != 0;
                (ok, win32::GetLastError())
            }
        })
    }

    #[test]
    fn a_null_old_protect_pointer_fails_on_both_sides() {
        let (host_ok, host_error) = host_protect_failure(PAGE_READONLY, 0x1000, None);
        assert!(
            !host_ok,
            "this host refuses VirtualProtect with a null lpflOldProtect, which is the answer \
             this case compares against"
        );
        assert_ne!(
            host_error, 0,
            "and it says why; the code itself is recorded in the report rather than pinned"
        );

        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);

        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT),
                ArgumentType::Integer(0x1000),
                ArgumentType::Integer(u64::from(PAGE_READONLY)),
                ArgumentType::Pointer(0),
            ],
        )
        .unwrap();
        assert_eq!(
            ok, 0,
            "the host fails this call, so a shim that succeeds tells the guest a protection \
             changed that it never wrote anywhere"
        );
        assert_eq!(
            executor
                .vm_context
                .engine
                .memory
                .permissions(PROTECT)
                .unwrap()
                .bits(),
            (Permission::READ | Permission::WRITE).bits(),
            "a call the host rejects must also leave the page alone"
        );
    }

    #[test]
    fn a_zero_length_protection_change_fails_on_both_sides() {
        let mut old = 0u32;
        let (host_ok, host_error) = host_protect_failure(PAGE_READONLY, 0, Some(&mut old));
        assert!(
            !host_ok,
            "this host refuses a zero-length VirtualProtect, which is the reference here"
        );
        assert_ne!(host_error, 0, "and it says why");

        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);
        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT),
                ArgumentType::Integer(0),
                ArgumentType::Integer(u64::from(PAGE_READONLY)),
                ArgumentType::Pointer(DATA),
            ],
        )
        .unwrap();
        assert_eq!(ok, 0, "a zero-length range changes nothing on the host");
    }

    #[test]
    fn protecting_memory_the_guest_does_not_own_fails_on_both_sides() {
        // A reservation with nothing committed in it is the host's closest
        // analogue of an address remu64 has no mapping for: the address is
        // legal, and there is no page there to re-protect.
        // SAFETY: reserved and released here; never dereferenced.
        let (host_ok, host_error) = unsafe {
            let reserved =
                win32::VirtualAlloc(core::ptr::null_mut(), 0x10000, MEM_RESERVE, PAGE_NOACCESS);
            assert!(!reserved.is_null(), "the host refused a reservation");
            let mut old = 0u32;
            win32::SetLastError(0);
            let ok = win32::VirtualProtect(reserved, 0x1000, PAGE_READWRITE, &mut old);
            let error = win32::GetLastError();
            win32::VirtualFree(reserved, 0, MEM_RELEASE);
            (ok, error)
        };
        assert_ne!(
            host_error, 0,
            "the host says why the range cannot be protected"
        );
        assert_eq!(
            host_ok, 0,
            "the host refuses to protect reserved-but-uncommitted memory, which is the \
             reference for a range the guest has not mapped"
        );

        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);
        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(0x3_0000_0000),
                ArgumentType::Integer(0x1000),
                ArgumentType::Integer(u64::from(PAGE_READWRITE)),
                ArgumentType::Pointer(DATA),
            ],
        )
        .unwrap();
        assert_eq!(
            ok, 0,
            "a shim that reports success for a range it never protected leaves the guest \
             writing to a page it believes it has just made writable"
        );
    }

    /// The protection *values* this host rejects outright, and the shim must
    /// too — the "succeeds where Windows fails" direction, for the argument
    /// most likely to be mis-decoded.
    ///
    /// `PAGE_WRITECOPY` (`0x08`) and `PAGE_EXECUTE_WRITECOPY` (`0x80`) are
    /// **not** in this list even though this host rejects them, because it
    /// rejects them only for *private* memory: on a file-backed section both
    /// are legal. The emulator models one kind of page, so either answer would
    /// be pinning a property of the probe's allocation. That is the
    /// `SLDT`/`SMSW` line — a host policy, not a contract — and it is left
    /// unpinned deliberately.
    const REFUSED_BY_THE_HOST: &[(u32, &str)] = &[
        (0x0000_0000, "no access bits at all"),
        (
            0x0000_0003,
            "READONLY|READWRITE, which is not a PAGE_ value",
        ),
        (0x0000_0005, "READWRITE|NOACCESS"),
        (0x0000_0006, "READWRITE|WRITECOPY"),
        (0x0000_0099, "a value with no PAGE_ meaning"),
        (0x0000_0100, "PAGE_GUARD with no access bits"),
        (0x0000_0200, "PAGE_NOCACHE with no access bits"),
        (0x0000_1000, "a modifier bit outside the access byte"),
    ];

    #[test]
    fn page_protection_values_the_host_refuses_outright() {
        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);

        for &(protection, what) in REFUSED_BY_THE_HOST {
            let host_ok = with_host_pages(1, |base| {
                let mut old = 0u32;
                // SAFETY: `base` is a committed page and the call is expected
                // to fail; if it does not, the assertion below reports it.
                unsafe { win32::VirtualProtect(base, 0x1000, protection, &mut old) }
            });
            assert_eq!(
                host_ok, 0,
                "this host *accepts* {protection:#x} ({what}); the list this case walks is \
                 supposed to be the values it refuses, so move this one out and say what it \
                 does instead"
            );

            let ok = run(
                &mut executor,
                &body,
                vec![
                    ArgumentType::Pointer(PROTECT),
                    ArgumentType::Integer(0x1000),
                    ArgumentType::Integer(u64::from(protection)),
                    ArgumentType::Pointer(DATA),
                ],
            )
            .unwrap();
            assert_eq!(
                ok, 0,
                "VirtualProtect({protection:#x}, {what}) fails on the host and succeeded under \
                 the shim. Every unrecognised constant that is quietly accepted becomes some \
                 permission the guest did not ask for"
            );
        }
    }

    /// The modifier bits the host *does* accept alongside real access bits,
    /// and which the shim is documented to accept and drop.
    ///
    /// `PAGE_GUARD` is deliberately absent: the host accepts `PAGE_GUARD |
    /// PAGE_READWRITE` and the shim refuses it. See
    /// [`page_guard_is_refused_although_the_host_accepts_it`], which pins that
    /// divergence rather than hiding it here.
    #[test]
    fn cache_modifiers_are_accepted_and_dropped_on_both_sides() {
        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);

        for (modifier, what) in [(0x200u32, "PAGE_NOCACHE"), (0x400, "PAGE_WRITECOMBINE")] {
            let requested = modifier | PAGE_READWRITE;
            let host_ok = with_host_pages(1, |base| {
                let mut old = 0u32;
                // SAFETY: `base` is a committed page.
                unsafe { win32::VirtualProtect(base, 0x1000, requested, &mut old) }
            });
            assert_ne!(
                host_ok, 0,
                "this host refuses {what}|PAGE_READWRITE, so it is not an 'accepted and \
                 dropped' modifier here and this case needs rewriting around what it does"
            );

            let ok = run(
                &mut executor,
                &body,
                vec![
                    ArgumentType::Pointer(PROTECT),
                    ArgumentType::Integer(0x1000),
                    ArgumentType::Integer(u64::from(requested)),
                    ArgumentType::Pointer(DATA),
                ],
            )
            .unwrap();
            assert_ne!(
                ok, 0,
                "the host accepts {what}|PAGE_READWRITE and the shim refused it"
            );
            assert_eq!(
                executor
                    .vm_context
                    .engine
                    .memory
                    .permissions(PROTECT)
                    .unwrap()
                    .bits(),
                (Permission::READ | Permission::WRITE).bits(),
                "{what} carries no access rights of its own, so the page must end up with \
                 exactly PAGE_READWRITE's"
            );
        }
    }

    /// A divergence, pinned rather than papered over.
    ///
    /// This host **accepts** `PAGE_GUARD | PAGE_READWRITE` and keeps the guard
    /// bit (`VirtualQuery` reads `0x104` back). The shim refuses the call:
    /// `protection_to_permission` collapses any guard protection to
    /// `Permission::NONE`, and `memory::protect` turns an empty permission that
    /// is not `PAGE_NOACCESS` into `STATUS_INVALID_PAGE_PROTECTION`.
    ///
    /// That is the *safe* direction — the shim fails loudly where Windows
    /// succeeds — and it is the right answer for remu64, whose `Permission` has
    /// no one-shot guard semantics: "accepting and dropping" the bit would hand
    /// the guest a fully accessible page and silently never fire the guard,
    /// while honouring it as `Permission::NONE` would trap every access instead
    /// of the first. But `winapi/memory.rs`'s module docs claimed the bit was
    /// "accepted and dropped", which is what the code does for `PAGE_NOCACHE`
    /// and `PAGE_WRITECOMBINE` and is not what it does for this one. The
    /// documentation has been corrected; this case is what keeps it true.
    #[test]
    fn page_guard_is_refused_although_the_host_accepts_it() {
        const PAGE_GUARD: u32 = 0x100;
        let requested = PAGE_GUARD | PAGE_READWRITE;

        let host_ok = with_host_pages(1, |base| {
            let mut old = 0u32;
            // SAFETY: `base` is a committed page. It is released without ever
            // being touched afterwards, so the armed guard never fires.
            unsafe { win32::VirtualProtect(base, 0x1000, requested, &mut old) }
        });
        assert_ne!(
            host_ok, 0,
            "this host refuses PAGE_GUARD|PAGE_READWRITE, so the divergence this case records \
             no longer exists and it should be folded into the agreeing cases above"
        );

        let mut executor = executor();
        let virtual_protect = api(&mut executor, "VirtualProtect");
        let body = forwarding_thunk(virtual_protect);
        let ok = run(
            &mut executor,
            &body,
            vec![
                ArgumentType::Pointer(PROTECT),
                ArgumentType::Integer(0x1000),
                ArgumentType::Integer(u64::from(requested)),
                ArgumentType::Pointer(DATA),
            ],
        )
        .unwrap();
        assert_eq!(
            ok, 0,
            "the shim has no guard-page semantics to offer, so it must refuse rather than \
             quietly hand back a page whose guard will never fire"
        );
        assert_eq!(
            executor
                .vm_context
                .engine
                .memory
                .permissions(PROTECT)
                .unwrap()
                .bits(),
            (Permission::READ | Permission::WRITE).bits(),
            "a refused change must leave the page as it was"
        );
    }

    // =======================================================================
    // Module lookup
    // =======================================================================

    /// A module of this process, as a minidump would record it: the full path
    /// the loader knows it by, and the base address `GetModuleHandleW` returns.
    fn host_module(name: &str) -> ModuleInfo {
        // SAFETY: the handle is a pseudo-handle that needs no release, and the
        // buffer is sized for the call.
        let (handle, path) = unsafe {
            let handle = win32::GetModuleHandleW(wide(name).as_ptr());
            assert!(
                !handle.is_null(),
                "this host has no `{name}` loaded, so it cannot be the reference"
            );
            let mut buffer = [0u16; 512];
            let len = win32::GetModuleFileNameW(handle, buffer.as_mut_ptr(), 512);
            assert!(len > 0 && (len as usize) < buffer.len());
            (
                handle as u64,
                String::from_utf16_lossy(&buffer[..len as usize]),
            )
        };
        ModuleInfo {
            name: path,
            base_address: handle,
            size: 0x10_0000,
            path: None,
        }
    }

    /// What the host's `GetModuleHandleW` answers for `name`.
    fn host_module_handle(name: &str) -> u64 {
        // SAFETY: `name` is NUL-terminated by `wide`.
        unsafe { win32::GetModuleHandleW(wide(name).as_ptr()) as u64 }
    }

    /// An executor whose emulated module list is this host's real modules, at
    /// their real paths and their real base addresses.
    ///
    /// That is what makes the comparison below a comparison of *values* rather
    /// than of verdicts: the shim answering `kernel32`'s host base address is
    /// the same `u64` the host's `GetModuleHandleW` returned.
    fn executor_with_host_modules() -> FunctionExecutor<'static> {
        let mut executor = executor();
        executor
            .windows_environment()
            .expect("install_windows_environment has run")
            .state_mut()
            .modules = vec![host_module("kernel32.dll"), host_module("ntdll.dll")];
        executor
    }

    /// The lengths, the truncation and the last error are the host's. The path
    /// is not: it is `C:\` and the module's file name, whatever the module list
    /// says, so nothing of this machine reaches the guest.
    #[test]
    fn a_modules_file_name_is_cut_like_the_hosts_and_names_no_directory() {
        const PATH: &str = r"C:\KERNEL32.DLL";
        let mut executor = executor_with_host_modules();
        let kernel32 = host_module_handle("kernel32.dll");
        let full = host_module("kernel32.dll").name.len() as i64;
        for wide in [false, true] {
            let (name, unit) = if wide {
                ("GetModuleFileNameW", 2)
            } else {
                ("GetModuleFileNameA", 1)
            };
            for (module, spare) in [
                (kernel32, Some(40)),
                (kernel32, Some(1)),
                (kernel32, Some(0)),
                (kernel32, Some(-3)),
                (kernel32, None),
                (0x1234_0000, Some(40)),
            ] {
                let mut host = [0xAAu8; 1200];
                let size = spare.map_or(0, |spare| full + spare) as u32;
                // SAFETY: the buffer holds `size` units of either width.
                let (length, error) = unsafe {
                    win32::SetLastError(LAST_ERROR_SENTINEL);
                    let module = module as win32::Handle;
                    let length = if wide {
                        win32::GetModuleFileNameW(module, host.as_mut_ptr().cast(), size)
                    } else {
                        win32::GetModuleFileNameA(module, host.as_mut_ptr(), size)
                    };
                    (length, win32::GetLastError())
                };
                let what = format!("{name}, {spare:?} units to spare, module {module:#x}");
                write_bytes(&mut executor, LEFT, &[0xAA; 0x100]);
                guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
                let delta = PATH.len() as i64 - full;
                let size = spare.map_or(0, |spare| PATH.len() as i64 + spare) as u64;
                let args = vec![
                    ArgumentType::Integer(module),
                    ArgumentType::Pointer(LEFT),
                    ArgumentType::Integer(size),
                ];
                let answer = call_api(&mut executor, name, args).unwrap();
                let expected = match length {
                    0 => 0,
                    length => i64::from(length) + delta,
                };
                assert_eq!(answer as i64, expected, "{what}");
                assert_eq!(guest_last_error(&mut executor), error, "{what}");
                // Where the host's terminator lies from the end, and nothing past it.
                let mut guest = [0u8; 0x100];
                let memory = &executor.vm_context.engine.memory;
                memory.read(LEFT, &mut guest).unwrap();
                let written = |bytes: &[u8]| {
                    let units = bytes.chunks(unit);
                    units.take_while(|unit| unit[0] != 0xAA).count() as i64
                };
                let host_units = written(&host);
                assert_eq!(
                    written(&guest),
                    if length == 0 {
                        host_units
                    } else {
                        host_units + delta
                    },
                    "{what}"
                );
                for (at, expected) in PATH
                    .bytes()
                    .take((expected - 1).max(0) as usize)
                    .enumerate()
                {
                    assert_eq!(guest[at * unit], expected, "{what}");
                }
            }
        }
    }

    /// Names whose answer depends on the *loader's search path* rather than on
    /// the name itself, so the emulated list — which has no search path — is
    /// not expected to reproduce the host's verdict.
    ///
    /// Windows resolves `..\System32\kernel32.dll` and `System32\kernel32.dll`
    /// to the loaded module by walking the DLL search order. The shim can only
    /// compare against paths a dump recorded, so it answers NULL. That is the
    /// safe direction, and it is excluded from the agreement check and covered
    /// by the one-way check instead.
    const NEEDS_A_SEARCH_PATH: &[&str] = &[
        "..\\System32\\kernel32.dll",
        "System32\\kernel32.dll",
        ".\\kernel32.dll",
    ];

    /// Every shape of module name worth asking both sides about. Filled in
    /// with this host's real `kernel32` path at run time where `{k32}` appears.
    const MODULE_PROBES: &[&str] = &[
        "kernel32.dll",
        "KERNEL32.DLL",
        "kernel32",
        "KeRnEl32",
        "Kernel32.Dll",
        "kernel32.",
        "kernel32.dll.dll",
        "kernel32.dll ",
        " kernel32.dll",
        "ntdll",
        "ntdll.dll",
        "NTDLL",
        "ntdll.exe",
        "C:\\Nonexistent\\kernel32.dll",
        "C:\\Windows\\SysWOW64\\kernel32.dll",
        "C:\\Program Files\\kernel32.dll",
        "D:\\kernel32.dll",
        "nonexistentdir\\kernel32.dll",
        "definitely-not-loaded.dll",
        "..\\System32\\kernel32.dll",
        "System32\\kernel32.dll",
        ".\\kernel32.dll",
    ];

    /// Ask the emulated `GetModuleHandleW` about `name`, through the
    /// trampoline, exactly as guest code would.
    fn guest_module_handle(executor: &mut FunctionExecutor<'_>, name: &str) -> u64 {
        write_wide(executor, DATA, name);
        let target = api(executor, "GetModuleHandleW");
        let body = forwarding_thunk(target);
        run(executor, &body, vec![ArgumentType::Pointer(DATA)]).unwrap()
    }

    /// The one-way check, and the reason this file exists in the shape it does.
    ///
    /// For **every** probe string, without exception and without a
    /// search-path carve-out: if the host says the module is not there, the
    /// shim must say so too. A shim that resolves a module Windows does not
    /// hands emulated code a base address the real process never had, and
    /// every offset computed from it is confidently wrong.
    ///
    /// This is the case that caught `normalise_module_name` reducing
    /// `C:\Nonexistent\kernel32.dll` to `kernel32` and answering with the real
    /// kernel32's base.
    #[test]
    fn the_shim_never_resolves_a_module_the_host_refuses() {
        let mut executor = executor_with_host_modules();
        let mut probes: Vec<String> = MODULE_PROBES.iter().map(|&s| s.to_string()).collect();
        // The host's own full path, and two spellings of it, so the strict
        // half of the rule is exercised as well as the loose half.
        let k32 = host_module("kernel32.dll").name;
        probes.push(k32.clone());
        probes.push(k32.to_uppercase());
        probes.push(k32.replace('\\', "/"));
        probes.push(format!("{}\\..\\..\\Nowhere\\kernel32.dll", k32));

        for name in &probes {
            let host = host_module_handle(name);
            if host != 0 {
                continue;
            }
            let guest = guest_module_handle(&mut executor, name);
            assert_eq!(
                guest, 0,
                "GetModuleHandleW({name:?}) is NULL on this host and {guest:#x} under the shim. \
                 A guest told a module is loaded when it is not proceeds to compute every \
                 offset from a base address the process never had"
            );
        }
    }

    /// The agreeing half: for names whose answer does not depend on the DLL
    /// search path, the shim must return the *same base address* the host
    /// returned, not merely the same verdict.
    #[test]
    fn module_names_the_host_resolves_resolve_to_the_same_base_under_the_shim() {
        let mut executor = executor_with_host_modules();
        let mut probes: Vec<String> = MODULE_PROBES
            .iter()
            .filter(|&&name| !NEEDS_A_SEARCH_PATH.contains(&name))
            .map(|&s| s.to_string())
            .collect();
        let k32 = host_module("kernel32.dll").name;
        probes.push(k32.clone());
        probes.push(k32.to_uppercase());
        probes.push(k32.replace('\\', "/"));

        let mut resolved = 0usize;
        for name in &probes {
            let host = host_module_handle(name);
            if host == 0 {
                continue;
            }
            resolved += 1;
            let guest = guest_module_handle(&mut executor, name);
            assert_eq!(
                guest, host,
                "GetModuleHandleW({name:?}) is {host:#x} on this host and {guest:#x} under the \
                 shim. Case-insensitivity, the optional `.dll`, and a full path that really is \
                 the module's are all the host's rules, not this crate's"
            );
        }
        assert!(
            resolved >= 8,
            "only {resolved} of the {} probes resolved on the host, which is too few for this \
             case to be checking the normalisation at all",
            probes.len()
        );
    }

    /// `GetModuleHandleW(NULL)` asks for the process image, which a minidump
    /// writes as the first entry in its module list.
    #[test]
    fn a_null_module_name_asks_for_the_image_on_both_sides() {
        let host = host_module_handle_null();
        assert_ne!(host, 0, "the host always has an image");

        let mut executor = executor_with_host_modules();
        let target = api(&mut executor, "GetModuleHandleW");
        let body = forwarding_thunk(target);
        let guest = run(&mut executor, &body, vec![ArgumentType::Pointer(0)]).unwrap();

        let first = executor
            .windows_environment()
            .unwrap()
            .state()
            .modules
            .first()
            .unwrap()
            .base_address;
        assert_eq!(
            guest, first,
            "a null name is the image, which for a dump is the module list's first entry"
        );
    }

    fn host_module_handle_null() -> u64 {
        // SAFETY: a null name is the documented way to ask for the image.
        unsafe { win32::GetModuleHandleW(core::ptr::null()) as u64 }
    }

    /// Two `GetProcAddress` behaviours the shim deliberately does **not**
    /// reproduce, pinned so the divergence stays a decision rather than a
    /// discovery.
    ///
    /// On this host, `GetProcAddress(kernel32, "NoSuchExport")` is NULL with
    /// `ERROR_PROC_NOT_FOUND`, and resolution by ordinal works. The shim fails
    /// the run for both: there is no export directory behind an emulated
    /// import table, so an ordinal cannot be resolved without guessing, and a
    /// name with no handler is an import nobody registered rather than an
    /// export that does not exist. `loader.rs` documents both. This case is
    /// what would notice if either started answering NULL instead — which is
    /// the "quiet zero" the whole layer is built to avoid.
    #[test]
    fn get_proc_address_refuses_where_the_host_would_answer() {
        // SAFETY: `kernel32` is loaded and the names are NUL-terminated.
        let (host_missing, host_ordinal) = unsafe {
            let k32 = win32::GetModuleHandleW(wide("kernel32.dll").as_ptr());
            (
                win32::GetProcAddress(k32, c"NoSuchExportHere".as_ptr().cast()) as u64,
                // `MAKEINTRESOURCE(1)`: the Win32 convention is that a "pointer"
                // whose high bits are all zero is an ordinal, not a string, so this
                // is the integer 1 rather than an address anything may be read from.
                win32::GetProcAddress(k32, core::ptr::without_provenance(1)) as u64,
            )
        };
        assert_eq!(
            host_missing, 0,
            "the host answers a missing export with NULL"
        );
        assert_ne!(
            host_ordinal, 0,
            "the host resolves ordinal #1 of kernel32, which is what the shim declines to guess"
        );

        let mut executor = executor_with_host_modules();
        let target = api(&mut executor, "GetProcAddress");
        let body = forwarding_thunk(target);

        // An ANSI name the shim has no handler for.
        executor
            .vm_context
            .engine
            .memory
            .write(DATA, b"NoSuchExportHere\0")
            .unwrap();
        let error = run(
            &mut executor,
            &body,
            vec![ArgumentType::Integer(0), ArgumentType::Pointer(DATA)],
        )
        .expect_err("an unregistered import must end the run rather than answer NULL")
        .to_string();
        assert!(
            error.contains("no emulated import named"),
            "the refusal must name the import, but said: {error}"
        );

        let error = run(
            &mut executor,
            &body,
            vec![ArgumentType::Integer(0), ArgumentType::Pointer(1)],
        )
        .expect_err("an ordinal must end the run rather than be guessed at")
        .to_string();
        assert!(
            error.contains("ordinal"),
            "the refusal must say it was an ordinal, but said: {error}"
        );
    }

    // =======================================================================
    // The TEB: last error and TLS
    // =======================================================================

    /// Held by each test that allocates host TLS indices: one frees an index
    /// twice, and the second free would take an index a sibling just got.
    fn host_tls() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Find the byte offset inside this thread's TEB at which `value` appears
    /// as a `u32`, requiring exactly one match so the answer is not a
    /// coincidence.
    fn find_u32_in_host_teb(value: u32) -> usize {
        let mut hits = Vec::new();
        for offset in (0..TEB_SEARCH_BYTES).step_by(4) {
            if host_teb_u32(offset) == value {
                hits.push(offset);
            }
        }
        assert_eq!(
            hits.len(),
            1,
            "the sentinel {value:#x} appears at {hits:x?} in the TEB; a search that finds none \
             or several has not located the field"
        );
        hits[0]
    }

    /// As [`find_u32_in_host_teb`], for a `u64`.
    fn find_u64_in_host_teb(value: u64) -> usize {
        let mut hits = Vec::new();
        for offset in (0..TEB_SEARCH_BYTES).step_by(8) {
            if host_teb_u64(offset) == value {
                hits.push(offset);
            }
        }
        assert_eq!(
            hits.len(),
            1,
            "the sentinel {value:#x} appears at {hits:x?} in the TEB; a search that finds none \
             or several has not located the slot"
        );
        hits[0]
    }

    /// Where `TEB.LastErrorValue` really is, found rather than declared: write
    /// a sentinel through `SetLastError` and see which word of the TEB changed.
    #[test]
    fn the_last_error_field_is_where_the_host_puts_it() {
        const SENTINEL: u32 = 0xDEAD_1234;
        // SAFETY: SetLastError only writes this thread's own TEB field.
        unsafe { win32::SetLastError(SENTINEL) };
        assert_eq!(
            // SAFETY: as above.
            unsafe { win32::GetLastError() },
            SENTINEL,
            "the host's own pair must round-trip, or the word found below is not the field \
             GetLastError reads"
        );
        let offset = find_u32_in_host_teb(SENTINEL);
        assert_eq!(
            u64::try_from(offset).unwrap(),
            TEB_LAST_ERROR_OFFSET,
            "SetLastError wrote TEB+{offset:#x} on this host and rdex looks at \
             TEB+{TEB_LAST_ERROR_OFFSET:#x}. Optimised code reads gs:[{TEB_LAST_ERROR_OFFSET:#x}] \
             inline instead of calling GetLastError, so the two must be the same byte"
        );

        // And the same field, through the emulated pair, landing in the guest
        // TEB at the offset just measured.
        let mut executor = executor();
        call_api(
            &mut executor,
            "SetLastError",
            vec![ArgumentType::Integer(u64::from(SENTINEL))],
        )
        .unwrap();
        assert_eq!(
            guest_u32(&executor, TEB + offset as u64),
            SENTINEL,
            "SetLastError must write the byte the host writes, so that a guest reading \
             gs:[{offset:#x}] directly sees the same value the API reports"
        );
        assert_eq!(
            call_api(&mut executor, "GetLastError", vec![]).unwrap(),
            u64::from(SENTINEL),
            "and GetLastError must read it back"
        );
    }

    /// Where `TEB.TlsSlots` really is and how far apart its entries are, found
    /// rather than declared.
    ///
    /// Two indices are used, not one: a single hit fixes the array's base only
    /// if the stride is already known, and the stride is exactly the sort of
    /// thing a shim gets wrong.
    #[test]
    fn the_tls_slots_are_where_and_how_far_apart_the_host_puts_them() {
        let _tls = host_tls();
        // SAFETY: every index is allocated to this thread here and freed below.
        unsafe {
            let first = win32::TlsAlloc();
            let second = win32::TlsAlloc();
            assert_ne!(first, u32::MAX);
            assert_ne!(second, u32::MAX);

            let first_value = 0x5A5A_0000_0000_0001u64;
            let second_value = 0x5A5A_0000_0000_0002u64;
            win32::TlsSetValue(first, first_value as *mut u8);
            win32::TlsSetValue(second, second_value as *mut u8);

            let first_offset = find_u64_in_host_teb(first_value);
            let second_offset = find_u64_in_host_teb(second_value);

            win32::TlsFree(first);
            win32::TlsFree(second);

            let stride = (second_offset - first_offset) / (second - first) as usize;
            assert_eq!(
                stride, 8,
                "the host's TLS slots are {stride} bytes apart; rdex indexes them by 8"
            );

            let base = first_offset - stride * first as usize;
            assert_eq!(
                u64::try_from(base).unwrap(),
                TEB_TLS_SLOTS_OFFSET,
                "the host's TlsSlots array starts at TEB+{base:#x} and rdex uses \
                 TEB+{TEB_TLS_SLOTS_OFFSET:#x}. Optimised code reads \
                 gs:[{TEB_TLS_SLOTS_OFFSET:#x} + 8*index] inline, so a wrong base makes the \
                 inline and the called paths disagree"
            );
            assert_eq!(
                slot_address(&HOST_TEB, TEB, first).unwrap(),
                TEB + first_offset as u64,
                "and rdex's own slot_address must land on the byte the host used for that index"
            );
        }
    }

    /// `TLS_MINIMUM_AVAILABLE`, measured: the first index whose value the host
    /// does *not* keep in the inline `TlsSlots` array is where the expansion
    /// array begins, and that boundary is the number of inline slots.
    #[test]
    fn the_number_of_inline_tls_slots_is_the_one_the_host_has() {
        let _tls = host_tls();
        // Enough indices to be sure of crossing the boundary even if this
        // process already holds some.
        const CLAIMED: usize = 96;

        // SAFETY: every index is this thread's, and all are freed below.
        let boundary = unsafe {
            let mut indices = Vec::new();
            for _ in 0..CLAIMED {
                let index = win32::TlsAlloc();
                if index == u32::MAX {
                    break;
                }
                indices.push(index);
            }
            assert!(
                indices
                    .iter()
                    .any(|&i| i as u64 >= TLS_MINIMUM_AVAILABLE_U64),
                "this host handed out only {:?}.. — none past the inline array — so the \
                 boundary cannot be measured",
                indices.first()
            );

            for (nth, &index) in indices.iter().enumerate() {
                win32::TlsSetValue(
                    index,
                    (0x5A5A_0000_0000_0000u64 | (nth as u64 + 1)) as *mut u8,
                );
            }

            // The *lowest* index whose value is not in the inline array, not
            // the first one in allocation order: TlsAlloc hands out increasing
            // indices from a fresh process but nothing promises it, and the
            // boundary is a property of the array rather than of the order.
            let mut boundary: Option<u32> = None;
            for (nth, &index) in indices.iter().enumerate() {
                let expected = 0x5A5A_0000_0000_0000u64 | (nth as u64 + 1);
                let offset = TEB_TLS_SLOTS_OFFSET as usize + 8 * index as usize;
                let inline = offset + 8 <= TEB_SEARCH_BYTES && host_teb_u64(offset) == expected;
                if !inline {
                    boundary = Some(boundary.map_or(index, |lowest| lowest.min(index)));
                }
            }
            for index in indices {
                win32::TlsFree(index);
            }
            boundary
        };

        let boundary = boundary.expect(
            "every index this host handed out was in the inline array, so there is no boundary \
             to compare against",
        );
        assert_eq!(
            u64::from(boundary),
            TLS_MINIMUM_AVAILABLE_U64,
            "the host's inline TlsSlots array holds {boundary} entries and rdex backs \
             {TLS_MINIMUM_AVAILABLE_U64}. Backing more would write past the array into whatever \
             the TEB keeps after it; backing fewer would refuse indices the host serves inline"
        );
    }

    /// `TLS_MINIMUM_AVAILABLE` as a `u64`, since the comparisons above are all
    /// against index values.
    const TLS_MINIMUM_AVAILABLE_U64: u64 = rdex::winapi::TLS_MINIMUM_AVAILABLE as u64;

    /// The `TlsAlloc`/`TlsSetValue`/`TlsGetValue`/`TlsFree` contract, verdict
    /// for verdict against the host.
    ///
    /// Which *index* `TlsAlloc` returns is policy — it depends on what the rest
    /// of the process has claimed — so only the properties a guest can rely on
    /// are compared: a fresh slot reads zero, a written slot reads back, a
    /// first free succeeds, a second fails, and an out-of-range free fails.
    #[test]
    fn the_tls_lifecycle_matches_the_hosts_verdict_for_verdict() {
        let _tls = host_tls();
        // SAFETY: the index is this thread's for the whole sequence.
        let host = unsafe {
            let index = win32::TlsAlloc();
            assert_ne!(index, u32::MAX, "the host had no free TLS index");
            let fresh = win32::TlsGetValue(index) as u64;
            win32::TlsSetValue(index, 0x1234_5678_9abc_def0u64 as *mut u8);
            let written = win32::TlsGetValue(index) as u64;
            let first_free = win32::TlsFree(index) != 0;
            let second_free = win32::TlsFree(index) != 0;
            let huge_free = win32::TlsFree(u32::MAX) != 0;
            (fresh, written, first_free, second_free, huge_free)
        };
        assert_eq!(host.0, 0, "a fresh host slot reads zero");
        assert_eq!(
            host.1, 0x1234_5678_9abc_def0,
            "and a written slot reads back"
        );
        assert!(host.2, "the first TlsFree succeeds on the host");
        assert!(!host.3, "the second does not");
        assert!(!host.4, "nor does freeing an index nobody allocated");

        let mut executor = executor();
        let index = call_api(&mut executor, "TlsAlloc", vec![]).unwrap();
        assert_ne!(
            index, 0xFFFF_FFFF,
            "the shim had no free TLS index, so nothing below is being checked"
        );

        assert_eq!(
            call_api(
                &mut executor,
                "TlsGetValue",
                vec![ArgumentType::Integer(index)]
            )
            .unwrap(),
            host.0,
            "a slot nobody has written reads zero on the host, and Windows guarantees that to \
             every guest that never initialises one"
        );

        call_api(
            &mut executor,
            "TlsSetValue",
            vec![
                ArgumentType::Integer(index),
                ArgumentType::Integer(0x1234_5678_9abc_def0),
            ],
        )
        .unwrap();
        assert_eq!(
            call_api(
                &mut executor,
                "TlsGetValue",
                vec![ArgumentType::Integer(index)]
            )
            .unwrap(),
            host.1,
            "a written slot must read back the value that was written"
        );
        assert_eq!(
            guest_u64(
                &executor,
                slot_address(&HOST_TEB, TEB, index as u32).unwrap()
            ),
            host.1,
            "and it must live in the TEB where inlined `mov rax, gs:[0x1480+8*i]` finds it, \
             not in a host-side table only TlsGetValue can see"
        );

        assert_ne!(
            call_api(&mut executor, "TlsFree", vec![ArgumentType::Integer(index)]).unwrap(),
            0,
            "the first TlsFree succeeds on the host"
        );
        assert_eq!(
            call_api(&mut executor, "TlsFree", vec![ArgumentType::Integer(index)]).unwrap(),
            0,
            "and the second fails there, so a shim that succeeds twice hides a double free"
        );
        assert_eq!(
            call_api(
                &mut executor,
                "TlsFree",
                vec![ArgumentType::Integer(0xFFFF_FFFF)]
            )
            .unwrap(),
            0,
            "freeing an index nobody allocated fails on the host"
        );
    }

    /// A TLS index the host serves out of its *expansion* array, which this
    /// environment does not model.
    ///
    /// The host answers `TlsGetValue(64)` from `TEB.TlsExpansionSlots`, an
    /// array the kernel allocates lazily and which a dump may or may not have
    /// captured. `tls::slot_address` refuses rather than inventing a pointer.
    /// That is a deliberate divergence — the failing direction, which costs a
    /// run and says why — and this case is what keeps it from silently
    /// becoming a read of whatever sits after the inline array.
    #[test]
    fn an_expansion_array_index_is_refused_rather_than_read_past_the_inline_array() {
        let index = TLS_MINIMUM_AVAILABLE_U64;
        assert!(
            slot_address(&HOST_TEB, TEB, index as u32).is_err(),
            "index {index} is the first of the expansion array; computing an address for it \
             would read {} bytes past the end of TlsSlots",
            8
        );

        let mut executor = executor();
        let error = call_api(
            &mut executor,
            "TlsGetValue",
            vec![ArgumentType::Integer(index)],
        )
        .expect_err("an expansion-array index must end the run rather than read past the array")
        .to_string();
        assert!(
            error.contains("expansion"),
            "the refusal must name the expansion array, but said: {error}"
        );
    }

    // =======================================================================
    // Reserving, committing and querying address space
    // =======================================================================

    /// `MEMORY_BASIC_INFORMATION` as the comparison actually uses it: every
    /// address expressed as an **offset from the allocation's own base**, so
    /// the host's pointer and the guest's emulated address can be the same
    /// value.
    ///
    /// `AllocationBase` is `None` rather than an offset when it is null, which
    /// is what a free region reports and is not the same thing as an offset of
    /// zero.
    #[derive(Debug, PartialEq, Eq)]
    struct Region {
        base_offset: i64,
        allocation_base_offset: Option<i64>,
        allocation_protect: u32,
        size: u64,
        state: u32,
        protect: u32,
        kind: u32,
    }

    /// The host's `VirtualQuery`, as a [`Region`] relative to `origin`, plus
    /// the return value and the last error.
    fn host_region(origin: *const u8, address: *const u8) -> (usize, u32, Region) {
        let mut info = win32::MemoryBasicInformation::default();
        // SAFETY: `info` is the full structure and `VirtualQuery` only reads
        // the page tables; `address` is never dereferenced.
        let (written, error) = unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let written = win32::VirtualQuery(
                address,
                &mut info,
                size_of::<win32::MemoryBasicInformation>(),
            );
            (written, win32::GetLastError())
        };
        let origin = origin as i64;
        (
            written,
            error,
            Region {
                base_offset: info.base_address as i64 - origin,
                allocation_base_offset: (info.allocation_base != 0)
                    .then(|| info.allocation_base as i64 - origin),
                allocation_protect: info.allocation_protect,
                size: info.region_size as u64,
                state: info.state,
                protect: info.protect,
                kind: info.kind,
            },
        )
    }

    /// The shim's `VirtualQuery`, through the trampoline, as the same
    /// [`Region`].
    ///
    /// The out-parameter is written into the fixture's [`DATA`] page and read
    /// back from guest memory, exactly as compiled code would read it.
    fn guest_region(
        executor: &mut FunctionExecutor<'_>,
        origin: u64,
        address: u64,
    ) -> (u64, u32, Region) {
        guest_set_last_error(executor, LAST_ERROR_SENTINEL);
        executor
            .vm_context
            .engine
            .memory
            .write(DATA, &[0xCC; 48])
            .unwrap();
        let written = call_api(
            executor,
            "VirtualQuery",
            vec![
                ArgumentType::Pointer(address),
                ArgumentType::Pointer(DATA),
                ArgumentType::Integer(48),
            ],
        )
        .unwrap();
        let error = guest_last_error(executor);
        let allocation_base = guest_u64(executor, DATA + 0x08);
        let origin = origin as i64;
        (
            written,
            error,
            Region {
                base_offset: guest_u64(executor, DATA) as i64 - origin,
                allocation_base_offset: (allocation_base != 0)
                    .then(|| allocation_base as i64 - origin),
                allocation_protect: guest_u32(executor, DATA + 0x10),
                size: guest_u64(executor, DATA + 0x18),
                state: guest_u32(executor, DATA + 0x20),
                protect: guest_u32(executor, DATA + 0x24),
                kind: guest_u32(executor, DATA + 0x28),
            },
        )
    }

    fn guest_set_last_error(executor: &mut FunctionExecutor<'_>, value: u32) {
        call_api(
            executor,
            "SetLastError",
            vec![ArgumentType::Integer(u64::from(value))],
        )
        .unwrap();
    }

    fn guest_last_error(executor: &mut FunctionExecutor<'_>) -> u32 {
        call_api(executor, "GetLastError", vec![]).unwrap() as u32
    }

    /// `VirtualAlloc` on the host: the address it returned and the last error
    /// afterwards.
    fn host_alloc(address: *mut u8, size: usize, kind: u32, protect: u32) -> (u64, u32) {
        // SAFETY: `VirtualAlloc` writes nothing through `address`; every
        // reservation this file makes is released by its own case.
        unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let result = win32::VirtualAlloc(address, size, kind, protect);
            (result as u64, win32::GetLastError())
        }
    }

    fn host_free(address: *mut u8, size: usize, kind: u32) -> (i32, u32) {
        // SAFETY: as [`host_alloc`].
        unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let result = win32::VirtualFree(address, size, kind);
            (result, win32::GetLastError())
        }
    }

    fn guest_alloc(
        executor: &mut FunctionExecutor<'_>,
        address: u64,
        size: u64,
        kind: u32,
        protect: u32,
    ) -> (u64, u32) {
        guest_set_last_error(executor, LAST_ERROR_SENTINEL);
        let result = call_api(
            executor,
            "VirtualAlloc",
            vec![
                ArgumentType::Pointer(address),
                ArgumentType::Integer(size),
                ArgumentType::Integer(u64::from(kind)),
                ArgumentType::Integer(u64::from(protect)),
            ],
        )
        .unwrap();
        (result, guest_last_error(executor))
    }

    fn guest_free(
        executor: &mut FunctionExecutor<'_>,
        address: u64,
        size: u64,
        kind: u32,
    ) -> (u64, u32) {
        guest_set_last_error(executor, LAST_ERROR_SENTINEL);
        let result = call_api(
            executor,
            "VirtualFree",
            vec![
                ArgumentType::Pointer(address),
                ArgumentType::Integer(size),
                ArgumentType::Integer(u64::from(kind)),
            ],
        )
        .unwrap();
        (result, guest_last_error(executor))
    }

    /// A host reservation released when the guard drops, so a failing assertion
    /// in the middle of a case does not leak address space for the rest of the
    /// binary.
    struct HostReservation(*mut u8);

    impl Drop for HostReservation {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: this is the base this guard was constructed with, and
                // nothing else releases it.
                unsafe { win32::VirtualFree(self.0, 0, MEM_RELEASE) };
            }
        }
    }

    fn host_reserve(size: usize) -> HostReservation {
        let (base, error) = host_alloc(core::ptr::null_mut(), size, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(
            base, 0,
            "the host refused to reserve {size:#x} bytes: {error}"
        );
        HostReservation(base as *mut u8)
    }

    /// The reservation granularity this host really uses, measured rather than
    /// looked up: hold several reservations at once and OR their bases
    /// together, exactly as the heap-alignment case does. A bit that no base
    /// ever set is a bit every base has clear.
    ///
    /// Held simultaneously on purpose — reserving and releasing in a loop hands
    /// the same address back every time, which measures nothing.
    ///
    /// Memoised, because [`a_free_granule`] asks for it and every reservation
    /// this makes is address space contended for by the sixteen other cases
    /// running beside it.
    fn host_measured_allocation_granularity() -> u64 {
        static GRANULARITY: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        *GRANULARITY.get_or_init(|| {
            let held: Vec<HostReservation> = (0..16).map(|_| host_reserve(1)).collect();
            let merged = held
                .iter()
                .fold(0u64, |merged, held| merged | held.0 as u64);
            // The OR has a zero in every bit position no base ever used, so the
            // lowest bit it *does* set is the alignment every base met.
            1u64 << merged.trailing_zeros()
        })
    }

    /// The commit granularity, measured the same way: reserve one byte and ask
    /// the host how big the region it made is. Memoised for the same reason.
    fn host_measured_page_size() -> u64 {
        static PAGE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        *PAGE.get_or_init(|| {
            let held = host_reserve(1);
            let (written, _, region) = host_region(held.0, held.0);
            assert_eq!(written, 48);
            region.size
        })
    }

    // -----------------------------------------------------------------------
    // Raw addresses, and the address-space race that made them necessary
    // -----------------------------------------------------------------------

    /// The band of address space this file probes *raw* addresses in — ones
    /// that have to be free, or have to be outside every reservation, rather
    /// than being inside a reservation the case itself holds.
    ///
    /// # Why a band rather than "reserve something and give it back"
    ///
    /// Every test in this binary shares one process address space and `libtest`
    /// runs them on parallel threads. The first version of these cases
    /// established a free address by reserving at NULL and releasing again,
    /// then probing the address it had just handed back — and that is a race,
    /// because the released address goes straight back into the pool that every
    /// other case's `VirtualAlloc(NULL, …)` is drawing from. One case held such
    /// an address across eleven rows of *emulation* before probing it, and the
    /// probe then found another case's reservation sitting there. It failed
    /// about one run in three. See the report.
    ///
    /// # Why this band is quiet, measured rather than assumed
    ///
    /// The NULL-hint allocator works bottom-up. Hammered with 3200 reservations
    /// across eight threads, it never placed one above `0x290_b044_0000` — about
    /// 2.6 TB — so the whole contended region is four orders of magnitude below
    /// here. This process's images sit at the other end, just under
    /// `lpMaximumApplicationAddress` (~140 TB). `VirtualQuery` at 64 TiB reports
    /// a single `MEM_FREE` run of about 64 TB. Nothing this binary does and
    /// nothing the loader has done is in here, and an explicit hint in it
    /// behaves exactly as one anywhere else: a reserve lands on the hint, a
    /// commit of an unreserved address is `ERROR_INVALID_ADDRESS`, and a hint of
    /// `granule + page` still rounds down to the granule.
    const PROBE_BAND: u64 = 0x0000_4000_0000_0000;

    /// Hands out a distinct granule of [`PROBE_BAND`] per call, so two cases on
    /// two `libtest` threads cannot pick the same one even by accident.
    static NEXT_PROBE_GRANULE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// The size of the `MEM_FREE` run starting at `address`, or `None` when the
    /// address is not free.
    fn host_free_run(address: u64) -> Option<u64> {
        let mut info = win32::MemoryBasicInformation::default();
        // SAFETY: `VirtualQuery` only reads the page tables; `address` is never
        // dereferenced.
        let written = unsafe {
            win32::VirtualQuery(
                address as *const u8,
                &mut info,
                size_of::<win32::MemoryBasicInformation>(),
            )
        };
        assert_eq!(
            written, 48,
            "VirtualQuery refused {address:#x}, which is supposed to be a legal user address"
        );
        (info.state == MEM_FREE).then_some(info.region_size as u64)
    }

    /// A granule-aligned address in [`PROBE_BAND`] that `VirtualQuery` says is
    /// free, **now**, with at least a whole granule of room after it.
    ///
    /// Every case that needs a raw address rather than one inside its own
    /// reservation gets it from here, and calls this as late as it can — the
    /// query that establishes the address should be the call immediately before
    /// the one that depends on it.
    fn a_free_granule() -> u64 {
        let granularity = host_measured_allocation_granularity();
        for _ in 0..64 {
            let index = NEXT_PROBE_GRANULE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let candidate = PROBE_BAND + index * granularity;
            if host_free_run(candidate).is_some_and(|run| run >= granularity) {
                return candidate;
            }
        }
        panic!(
            "64 consecutive granules from {PROBE_BAND:#x} are not free, which contradicts the \
             measurement this band was chosen on; report it rather than moving the band"
        );
    }

    #[test]
    fn a_reservation_is_granule_aligned_and_page_sized_on_both_sides() {
        let granularity = host_measured_allocation_granularity();
        let page = host_measured_page_size();
        assert!(
            granularity > page && granularity.is_power_of_two() && page.is_power_of_two(),
            "this host measured a {granularity:#x} reservation granularity and a {page:#x} \
             page; the two-granularity rule everything below rests on needs them to be \
             different powers of two, so report this rather than relaxing it"
        );

        let mut executor = executor();
        let (base, error) = guest_alloc(&mut executor, 0, 1, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(
            base, 0,
            "the shim refused a one-byte reservation the host services (last error {error:#x})"
        );
        assert_eq!(
            base % granularity,
            0,
            "the host aligns every reservation base to {granularity:#x} and the shim answered \
             {base:#x}. A guest that masks its own pointer down to the granule to find the \
             allocation base — which is how a great deal of real code finds a module or an \
             arena header — lands somewhere else entirely"
        );

        let (written, _, region) = guest_region(&mut executor, base, base);
        assert_eq!(written, 48);
        assert_eq!(
            region.size, page,
            "the host rounds a reservation's *size* up to a page and its *base* down to a \
             granule; a one-byte reservation is {page:#x} bytes, not {granularity:#x}. The \
             shim reported {:#x}, so the rest of the granule is not free space a guest can \
             reserve",
            region.size
        );
    }

    /// A reservation *hint* is rounded **down to the granule**, while the end
    /// of the range is rounded **up to the page** — so reserving one page one
    /// page above a granule boundary reserves two.
    ///
    /// Added because the mutation gate found it missing: rounding the hint down
    /// to a page instead of to a granule passed every other case in this file.
    /// It is the difference between a reservation Windows would have made and
    /// one it would not, and a guest that hints at an address it computed from
    /// its own layout gets a base 0xF000 away from the one it would get on
    /// Windows.
    #[test]
    fn a_reservation_hint_is_rounded_down_to_the_granule_on_both_sides() {
        let granularity = host_measured_allocation_granularity();
        let page = host_measured_page_size();

        // A free granule, taken from the quiet band and never reserved first.
        // The obvious spelling — reserve two granules at NULL, release them,
        // then hint one page into the address you were just given — is a race
        // against every sibling case's `VirtualAlloc(NULL, …)`; here the hinted
        // reservation below *is* the first claim on the granule, so there is no
        // window between establishing it and using it.
        let free_granule = a_free_granule();
        let (host_base, error) = host_alloc(
            (free_granule + page) as *mut u8,
            page as usize,
            MEM_RESERVE,
            PAGE_READWRITE,
        );
        assert_ne!(
            host_base, 0,
            "the host refused the hinted reservation: {error}"
        );
        let held = HostReservation(host_base as *mut u8);
        assert_eq!(
            host_base, free_granule,
            "the host must round the hint down to the granule, or this case is measuring something else"
        );
        let (_, _, host) = host_region(held.0, held.0);

        let mut executor = executor();
        // The same shape in the guest: take a two-granule reservation, give it
        // back, and hint one page into it.
        let (scratch, _) = guest_alloc(
            &mut executor,
            0,
            2 * granularity,
            MEM_RESERVE,
            PAGE_READWRITE,
        );
        assert_ne!(scratch, 0);
        assert_eq!(guest_free(&mut executor, scratch, 0, MEM_RELEASE).0, 1);

        let (guest_base, guest_error) = guest_alloc(
            &mut executor,
            scratch + page,
            page,
            MEM_RESERVE,
            PAGE_READWRITE,
        );
        assert_eq!(
            guest_base,
            scratch,
            "the host answers a hint of {:#x} with the granule below it, {scratch:#x}; the shim answered \
  {guest_base:#x} (last error {guest_error:#x}). A shim that rounds the hint to a page reserves a \
  range Windows would never have chosen, and the guest's own idea of where its arena starts is \
  wrong from the first byte",
            scratch + page
        );

        let (_, _, guest) = guest_region(&mut executor, guest_base, guest_base);
        assert_eq!(
            guest.size, host.size,
            "the host reserves {:#x} bytes for a one-page request one page above the granule — from the \
  granule to the end of the hinted range, not one page",
            host.size
        );
        assert_eq!(guest.size, 2 * page, "which is two pages here");
    }

    /// A reserved page is described as reserved, carries protection 0 rather
    /// than the protection it was reserved with, and is not accessible.
    #[test]
    fn a_reserved_page_is_inaccessible_and_reports_protection_zero_on_both_sides() {
        let held = host_reserve(0x2000);
        let (written, error, host) = host_region(held.0, held.0);
        assert_eq!((written, error), (48, LAST_ERROR_SENTINEL));
        assert_eq!(
            (host.state, host.protect),
            (MEM_RESERVE, 0),
            "the host's own reserved page is the reference for what the shim must report"
        );

        let mut executor = executor();
        let (base, _) = guest_alloc(&mut executor, 0, 0x2000, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(base, 0);
        let (written, error, guest) = guest_region(&mut executor, base, base);
        assert_eq!((written, error), (48, LAST_ERROR_SENTINEL));
        assert_eq!(
            guest,
            Region {
                base_offset: 0,
                allocation_base_offset: Some(0),
                allocation_protect: PAGE_READWRITE,
                size: host.size,
                state: MEM_RESERVE,
                protect: 0,
                kind: MEM_PRIVATE,
            },
            "the host describes its reserved page as {host:?}. A reserved page whose Protect \
             comes back as PAGE_READWRITE instead of 0 is indistinguishable from a committed \
             one, and a guest that walks its address space committing what is reserved and \
             skipping what is committed does the opposite of what it meant"
        );

        // And it really is inaccessible: the *reason* Protect is 0 is that
        // nothing is mapped there yet.
        let body = assemble(|a| {
            a.mov(rax, base)?;
            a.mov(rax, qword_ptr(rax))?;
            a.ret()
        });
        run(&mut executor, &body, vec![]).expect_err(
            "a read of a reserved-but-uncommitted page must fault. A shim that reserved by \
             mapping readable zero pages would let a guest read memory Windows raises on, and \
             the guest would take the branch it takes when its own allocation succeeded",
        );
    }

    /// Committing rounds the *base* down to a page — not to a granule — and the
    /// end up to a page, and leaves the rest of the reservation reserved.
    #[test]
    fn a_commit_covers_the_pages_its_range_touches_on_both_sides() {
        let page = host_measured_page_size();
        let held = host_reserve(0x11000);
        let base = held.0;

        // One byte, one page in plus one: two pages of the range, but the
        // commit starts at the page boundary below the address.
        // SAFETY: the range is inside the reservation this case made.
        let (committed, _) = host_alloc(unsafe { base.add(0x5001) }, 1, MEM_COMMIT, PAGE_READWRITE);
        assert_eq!(
            committed,
            base as u64 + 0x5000,
            "the host rounds a commit base down to a page"
        );
        let (_, _, host_committed) = host_region(base, committed as *const u8);
        // SAFETY: still inside the reservation.
        let (_, _, host_after) = host_region(base, unsafe { base.add(0x6000) });

        let mut executor = executor();
        let (guest_base, _) = guest_alloc(&mut executor, 0, 0x11000, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(guest_base, 0);
        let (guest_committed, error) = guest_alloc(
            &mut executor,
            guest_base + 0x5001,
            1,
            MEM_COMMIT,
            PAGE_READWRITE,
        );
        assert_eq!(
            guest_committed,
            guest_base + 0x5000,
            "the host answers a commit of one byte at +0x5001 with +0x5000; the shim answered \
             {guest_committed:#x} (last error {error:#x}). A guest that stores the returned \
             pointer and writes from it starts writing at the wrong place"
        );

        let (_, _, guest_committed_region) =
            guest_region(&mut executor, guest_base, guest_committed);
        assert_eq!(
            guest_committed_region,
            Region {
                base_offset: 0x5000,
                allocation_base_offset: Some(0),
                allocation_protect: PAGE_READWRITE,
                size: page,
                state: MEM_COMMIT,
                protect: PAGE_READWRITE,
                kind: MEM_PRIVATE,
            },
            "the host reports {host_committed:?} for the same page"
        );

        let (_, _, guest_after) = guest_region(&mut executor, guest_base, guest_base + 0x6000);
        assert_eq!(
            (guest_after.state, guest_after.protect),
            (host_after.state, host_after.protect),
            "the page after the commit is still reserved on the host ({host_after:?}); a shim \
             that committed the whole reservation instead would hand a guest memory Windows \
             would have faulted on"
        );
        assert_eq!(
            guest_after.size, host_after.size,
            "and the reserved run after it runs to the end of the reservation on both sides"
        );
    }

    /// Adjacent pages coalesce into one region when their state and protection
    /// agree, and split when they do not — and `BaseAddress` is the **queried**
    /// page, not the start of the run.
    ///
    /// This is the trap the brief named. A shim that reported per-page regions
    /// gives a guest walking its own address space a different walk; a shim
    /// that reported the *run's* start gives it a different one again, and that
    /// one is easier to write and looks more correct.
    #[test]
    fn regions_coalesce_by_state_and_protection_and_are_measured_from_the_queried_page() {
        let page = host_measured_page_size();
        let held = host_reserve(0x11000);
        let base = held.0;

        // Four pages read/write, then one read-only, so both the coalescing and
        // the split are in one picture.
        // SAFETY: every range below is inside the reservation this case made.
        unsafe {
            assert_ne!(
                host_alloc(base.add(0x4000), 0x4000, MEM_COMMIT, PAGE_READWRITE).0,
                0
            );
            assert_ne!(
                host_alloc(base.add(0x8000), 0x1000, MEM_COMMIT, PAGE_READONLY).0,
                0
            );
        }
        // SAFETY: as above.
        let (_, _, host_run) = host_region(base, unsafe { base.add(0x4000) });
        // SAFETY: as above.
        let (_, _, host_middle) = host_region(base, unsafe { base.add(0x5000) });

        assert_eq!(
            host_run.size,
            4 * page,
            "the four read/write pages must be one region on the host, or this case is not \
             measuring coalescing"
        );
        assert_eq!(
            (host_middle.base_offset, host_middle.size),
            (0x5000, 3 * page),
            "the host answers a query in the middle of a run with the *queried* page and the \
             distance from it to the end of the run"
        );

        let mut executor = executor();
        let (guest_base, _) = guest_alloc(&mut executor, 0, 0x11000, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(guest_base, 0);
        assert_ne!(
            guest_alloc(
                &mut executor,
                guest_base + 0x4000,
                0x4000,
                MEM_COMMIT,
                PAGE_READWRITE
            )
            .0,
            0
        );
        assert_ne!(
            guest_alloc(
                &mut executor,
                guest_base + 0x8000,
                0x1000,
                MEM_COMMIT,
                PAGE_READONLY
            )
            .0,
            0
        );

        let (_, _, guest_run) = guest_region(&mut executor, guest_base, guest_base + 0x4000);
        assert_eq!(
            guest_run, host_run,
            "the host makes the four identically-protected pages one region of {:#x} bytes. A \
             shim that reports each page separately makes a guest's walk of its own address \
             space four steps where Windows takes one, and a guest that sizes a copy from \
             RegionSize copies a quarter of what it meant to",
            host_run.size
        );

        let (_, _, guest_middle) = guest_region(&mut executor, guest_base, guest_base + 0x5000);
        assert_eq!(
            guest_middle, host_middle,
            "queried one page into the run, the host answers BaseAddress = the queried page \
             and RegionSize = {:#x}, not the run's start and its whole length. A shim that \
             reports the run's start hands back an address *below* the one the guest asked \
             about, and a walk that advances by BaseAddress + RegionSize never terminates",
            host_middle.size
        );

        // The read-only page must not have been swallowed into the run.
        // SAFETY: inside the reservation.
        let (_, _, host_split) = host_region(base, unsafe { base.add(0x8000) });
        let (_, _, guest_split) = guest_region(&mut executor, guest_base, guest_base + 0x8000);
        assert_eq!(
            guest_split, host_split,
            "a page with a different protection starts a new region on the host"
        );
    }

    /// Re-committing a page that is already committed succeeds and **changes**
    /// its protection, which is not the obvious reading of the documentation.
    #[test]
    fn recommitting_a_page_changes_its_protection_on_both_sides() {
        let held = host_reserve(0x2000);
        let base = held.0;
        assert_ne!(host_alloc(base, 0x1000, MEM_COMMIT, PAGE_READWRITE).0, 0);
        let (again, host_error) = host_alloc(base, 0x1000, MEM_COMMIT, PAGE_READONLY);
        assert_eq!(
            (again, host_error),
            (base as u64, LAST_ERROR_SENTINEL),
            "the host services a second MEM_COMMIT of the same page"
        );
        let (_, _, host_after) = host_region(base, base);

        let mut executor = executor();
        let (guest_base, _) = guest_alloc(&mut executor, 0, 0x2000, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(guest_base, 0);
        assert_ne!(
            guest_alloc(
                &mut executor,
                guest_base,
                0x1000,
                MEM_COMMIT,
                PAGE_READWRITE
            )
            .0,
            0
        );
        let (guest_again, guest_error) =
            guest_alloc(&mut executor, guest_base, 0x1000, MEM_COMMIT, PAGE_READONLY);
        assert_eq!(
            (guest_again, guest_error),
            (guest_base, LAST_ERROR_SENTINEL),
            "the host answers a re-commit with the same base and no error; a shim that failed \
             it would break every guest that commits a page it may already have committed, \
             which is how most arena allocators are written"
        );

        let (_, _, guest_after) = guest_region(&mut executor, guest_base, guest_base);
        assert_eq!(
            guest_after.protect, host_after.protect,
            "the host's re-commit *changed* the protection to {:#x}. A shim that treats a \
             re-commit as a no-op leaves the page writable where Windows made it read-only, \
             and a guest testing its own write-protection sees the write succeed",
            host_after.protect
        );
    }

    /// `MEM_DECOMMIT` returns a page to reserved, leaves the reservation, and
    /// makes the page inaccessible again.
    #[test]
    fn decommitting_returns_the_page_to_reserved_on_both_sides() {
        let held = host_reserve(0x3000);
        let base = held.0;
        // SAFETY: inside the reservation this case made.
        unsafe {
            assert_ne!(host_alloc(base, 0x3000, MEM_COMMIT, PAGE_READWRITE).0, 0);
            assert_eq!(host_free(base.add(0x1000), 0x1000, MEM_DECOMMIT).0, 1);
        }
        // SAFETY: as above.
        let (_, _, host_gap) = host_region(base, unsafe { base.add(0x1000) });
        assert_eq!(
            (host_gap.state, host_gap.protect),
            (MEM_RESERVE, 0),
            "a decommitted page is reserved again on the host, not free"
        );

        let mut executor = executor();
        let (guest_base, _) = guest_alloc(&mut executor, 0, 0x3000, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(guest_base, 0);
        assert_ne!(
            guest_alloc(
                &mut executor,
                guest_base,
                0x3000,
                MEM_COMMIT,
                PAGE_READWRITE
            )
            .0,
            0
        );
        let (freed, error) = guest_free(&mut executor, guest_base + 0x1000, 0x1000, MEM_DECOMMIT);
        assert_eq!(
            (freed, error),
            (1, LAST_ERROR_SENTINEL),
            "the host services this decommit and leaves the last error alone"
        );

        let (_, _, guest_gap) = guest_region(&mut executor, guest_base, guest_base + 0x1000);
        assert_eq!(
            guest_gap, host_gap,
            "the host reports {host_gap:?}. A decommitted page that still reads as MEM_COMMIT \
             tells a guest its memory is live when Windows would already have faulted on it; a \
             decommitted page that reads as MEM_FREE tells it the *reservation* is gone, and \
             it hands the address space to something else"
        );

        // The reservation survived: the page can be committed again.
        assert_ne!(
            guest_alloc(
                &mut executor,
                guest_base + 0x1000,
                0x1000,
                MEM_COMMIT,
                PAGE_READWRITE
            )
            .0,
            0,
            "MEM_DECOMMIT must leave the reservation, so a re-commit inside it succeeds"
        );
    }

    /// `MEM_RELEASE`'s two rules, which are the classic thing to get wrong:
    /// the size must be zero and the address must be the exact base.
    #[test]
    fn release_requires_size_zero_and_the_exact_base_on_both_sides() {
        let mut executor = executor();
        let (guest_base, _) = guest_alloc(&mut executor, 0, 0x3000, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(guest_base, 0);

        // Each row is (what the call gets wrong, host offset, size).
        let refusals: &[(&str, u64, u64)] = &[
            ("a non-zero size", 0, 0x1000),
            ("an address inside the reservation", 0x1000, 0),
        ];

        for &(what, offset, size) in refusals {
            let held = host_reserve(0x3000);
            // SAFETY: the offset stays inside the reservation just made.
            let (host_result, host_error) = host_free(
                unsafe { held.0.add(offset as usize) },
                size as usize,
                MEM_RELEASE,
            );
            assert_eq!(
                host_result, 0,
                "the host is supposed to refuse a release with {what}; it did not, so this row \
                 is measuring the wrong thing"
            );

            let (guest_result, guest_error) =
                guest_free(&mut executor, guest_base + offset, size, MEM_RELEASE);
            assert_eq!(
                (guest_result, guest_error),
                (0, host_error),
                "the host refuses a release with {what} and sets last error {host_error}; the \
                 shim answered {guest_result} with {guest_error}. A release that succeeds where \
                 Windows refuses hands the guest's own live allocation back to the allocator, \
                 and the next reservation quietly aliases it"
            );
        }

        // Addresses no reservation covers at all, including null. The first two
        // are the same number on both sides; the third has to be chosen per side
        // — a legal address that is free *there* — because the two address
        // spaces are laid out differently and the host's is shared with every
        // other case in this binary.
        let probes: [(u64, u64); 3] = [
            (0, 0),
            (0x1000, 0x1000),
            (a_free_granule(), guest_base + 0x3000),
        ];
        for (host_address, guest_address) in probes {
            let (host_result, host_error) = host_free(host_address as *mut u8, 0, MEM_RELEASE);
            assert_eq!(
                host_result, 0,
                "the host must refuse releasing {host_address:#x}"
            );
            let (guest_result, guest_error) =
                guest_free(&mut executor, guest_address, 0, MEM_RELEASE);
            assert_eq!(
                (guest_result, guest_error),
                (0, host_error),
                "releasing {guest_address:#x}, which no reservation covers, is {host_error} on \
                 the host"
            );
        }

        // And the correct call succeeds and frees the space.
        let (released, error) = guest_free(&mut executor, guest_base, 0, MEM_RELEASE);
        assert_eq!(
            (released, error),
            (1, LAST_ERROR_SENTINEL),
            "a release of the exact base with size 0 succeeds and leaves the last error alone"
        );
        let (_, _, after) = guest_region(&mut executor, guest_base, guest_base);
        assert_eq!(
            (after.state, after.allocation_base_offset),
            (MEM_FREE, None),
            "released address space reads as MEM_FREE with a null AllocationBase, which is what \
             the host reports for space it has never handed out"
        );
    }

    /// `MEM_DECOMMIT` with size 0 means "the whole reservation" — but only from
    /// the reservation's base. From anywhere else it fails.
    #[test]
    fn a_zero_size_decommit_works_only_from_the_reservation_base_on_both_sides() {
        let held = host_reserve(0x3000);
        let base = held.0;
        assert_ne!(host_alloc(base, 0x3000, MEM_COMMIT, PAGE_READWRITE).0, 0);
        // SAFETY: forming an address inside the reservation this case made; it
        // is never dereferenced.
        let (interior, interior_error) = host_free(unsafe { base.add(0x1000) }, 0, MEM_DECOMMIT);
        assert_eq!(
            interior, 0,
            "the host refuses a zero-size decommit off the base"
        );
        let (whole, whole_error) = host_free(base, 0, MEM_DECOMMIT);
        assert_eq!(whole, 1, "and services one at the base");
        // SAFETY: as above.
        let (_, _, host_tail) = host_region(base, unsafe { base.add(0x2000) });
        assert_eq!(
            host_tail.state, MEM_RESERVE,
            "a zero-size decommit from the base decommits the whole reservation"
        );

        let mut executor = executor();
        let (guest_base, _) = guest_alloc(&mut executor, 0, 0x3000, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(guest_base, 0);
        assert_ne!(
            guest_alloc(
                &mut executor,
                guest_base,
                0x3000,
                MEM_COMMIT,
                PAGE_READWRITE
            )
            .0,
            0
        );

        assert_eq!(
            guest_free(&mut executor, guest_base + 0x1000, 0, MEM_DECOMMIT),
            (0, interior_error),
            "a zero-size decommit from an interior address is {interior_error} on the host. A \
             shim that read size 0 as \"the rest of the reservation\" from anywhere would \
             decommit pages Windows leaves committed, and the guest faults on memory it still \
             owns"
        );
        assert_eq!(
            guest_free(&mut executor, guest_base, 0, MEM_DECOMMIT),
            (1, whole_error),
            "and one from the base succeeds"
        );
        let (_, _, guest_tail) = guest_region(&mut executor, guest_base, guest_base + 0x2000);
        assert_eq!(
            guest_tail.state, host_tail.state,
            "the whole reservation is decommitted on the host, not only its first page"
        );
    }

    /// The calls Windows refuses, refused here too, with the same code — the
    /// direction that matters.
    #[test]
    fn the_allocations_the_host_refuses_are_refused_here_with_the_same_code() {
        let mut executor = executor();
        let guest_held = {
            let (base, _) = guest_alloc(&mut executor, 0, 0x2000, MEM_RESERVE, PAGE_READWRITE);
            assert_ne!(base, 0);
            base
        };
        let host_held = host_reserve(0x2000);

        // Where a row's `lpAddress` points. The three cases carry *different*
        // error codes on the host, which is the whole reason they are separate
        // rows: an address below `lpMinimumApplicationAddress` is a malformed
        // request, while a perfectly legal address that is merely not reserved
        // is a different failure with a different code.
        enum At {
            /// The same numeric address in both address spaces.
            Both(u64),
            /// An offset into the live reservation each side holds.
            Reservation(u64),
            /// A legal address that is free on both sides.
            FreeButLegal,
        }
        struct Refusal {
            what: &'static str,
            at: At,
            size: u64,
            kind: u32,
            protect: u32,
        }
        let refusals = [
            Refusal {
                what: "a zero size",
                at: At::Both(0),
                size: 0,
                kind: MEM_RESERVE,
                protect: PAGE_READWRITE,
            },
            Refusal {
                what: "a zero size with MEM_COMMIT",
                at: At::Both(0),
                size: 0,
                kind: MEM_COMMIT,
                protect: PAGE_READWRITE,
            },
            Refusal {
                what: "no allocation type at all",
                at: At::Both(0),
                size: 0x1000,
                kind: 0,
                protect: PAGE_READWRITE,
            },
            Refusal {
                what: "a zero protection",
                at: At::Both(0),
                size: 0x1000,
                kind: MEM_COMMIT | MEM_RESERVE,
                protect: 0,
            },
            Refusal {
                what: "a protection value that is not a PAGE_* constant",
                at: At::Both(0),
                size: 0x1000,
                kind: MEM_COMMIT | MEM_RESERVE,
                protect: 0x99,
            },
            Refusal {
                what: "a size that cannot fit in the address space",
                at: At::Both(0),
                size: u64::MAX,
                kind: MEM_COMMIT | MEM_RESERVE,
                protect: PAGE_READWRITE,
            },
            Refusal {
                what: "a hint below the lowest address a process may allocate at",
                at: At::Both(0x1000),
                size: 0x1000,
                kind: MEM_RESERVE,
                protect: PAGE_READWRITE,
            },
            Refusal {
                what: "a commit at a hint below the lowest allocatable address",
                at: At::Both(0x1000),
                size: 0x1000,
                kind: MEM_COMMIT,
                protect: PAGE_READWRITE,
            },
            Refusal {
                what: "a hint in kernel space",
                at: At::Both(0x0000_8000_0000_0000),
                size: 0x1000,
                kind: MEM_RESERVE,
                protect: PAGE_READWRITE,
            },
            Refusal {
                what: "a commit of a legal address that is in no reservation",
                at: At::FreeButLegal,
                size: 0x1000,
                kind: MEM_COMMIT,
                protect: PAGE_READWRITE,
            },
            Refusal {
                what: "a commit that runs off the end of its reservation",
                at: At::Reservation(0x1000),
                size: 0x2000,
                kind: MEM_COMMIT,
                protect: PAGE_READWRITE,
            },
            Refusal {
                what: "a reservation over a live reservation",
                at: At::Reservation(0),
                size: 0x1000,
                kind: MEM_RESERVE,
                protect: PAGE_READWRITE,
            },
        ];

        // The guest's own address space is per-executor and single-threaded, so
        // a corner the fixture never maps stays free for as long as the case
        // wants it. The *host's* does not, which is why its side of this row is
        // chosen inside the loop rather than here — see below.
        let guest_free_but_legal = 0x0000_0004_0000_0000u64;

        for refusal in refusals {
            let host_address = match refusal.at {
                At::Both(address) => address as *mut u8,
                // SAFETY: forming an address inside the live reservation; it is
                // not dereferenced.
                At::Reservation(offset) => unsafe { host_held.0.add(offset as usize) },
                // Chosen *here*, one call before the probe, and from the quiet
                // band rather than from the pool every other case is drawing
                // on. Hoisting this out of the loop is what made the case flaky:
                // eleven rows of emulation ran between establishing the address
                // and probing it, and a sibling case reserved it in the gap.
                At::FreeButLegal => a_free_granule() as *mut u8,
            };
            let (host_result, host_error) = host_alloc(
                host_address,
                refusal.size as usize,
                refusal.kind,
                refusal.protect,
            );
            if host_result != 0 {
                // The row is about to fail, but not before putting the address
                // space back: a refusal that unexpectedly succeeded has taken or
                // committed memory inside whatever is really there, and leaving
                // it would turn one honest failure into a second, stranger one
                // in whichever sibling case owns that range.
                let undo = if refusal.kind & MEM_RESERVE != 0 {
                    (0, MEM_RELEASE)
                } else {
                    (refusal.size as usize, MEM_DECOMMIT)
                };
                host_free(host_result as *mut u8, undo.0, undo.1);
            }
            assert_eq!(
                host_result, 0,
                "the host is supposed to refuse {}; it returned {host_result:#x}, so this row \
                 measures nothing",
                refusal.what
            );
            assert_ne!(
                host_error, LAST_ERROR_SENTINEL,
                "the host left the last error untouched while refusing {}, so comparing the codes would compare \
  the sentinel against itself",
                refusal.what
            );

            let guest_address = match refusal.at {
                At::Both(address) => address,
                At::Reservation(offset) => guest_held + offset,
                At::FreeButLegal => guest_free_but_legal,
            };
            let (guest_result, guest_error) = guest_alloc(
                &mut executor,
                guest_address,
                refusal.size,
                refusal.kind,
                refusal.protect,
            );
            assert_eq!(
                (guest_result, guest_error),
                (0, host_error),
                "the host refuses {} with last error {host_error}, and the shim answered \
                 {guest_result:#x} with {guest_error}. An allocation that succeeds where \
                 Windows fails is the dangerous direction: the guest writes to memory it does \
                 not own on Windows, and every conclusion after that is about a program that \
                 could not have run",
                refusal.what
            );
        }
    }

    /// The allocation types this layer does not model are refused, and this
    /// records that as the **deliberate divergence** it is rather than as
    /// agreement.
    ///
    /// `MEM_PHYSICAL`, `MEM_TOP_DOWN`, `MEM_WRITE_WATCH` and `MEM_RESET` are
    /// not all refused by the host — measured, and `MEM_PHYSICAL |
    /// MEM_RESERVE` in particular *succeeds* on this machine and hands back an
    /// AWE region. The emulator has one kind of page and cannot model any of
    /// them, so the two things it could do are both wrong and one of them is
    /// dangerous: dropping the flag hands a guest ordinary memory it then
    /// treats as an AWE window or as write-watched, and it gets no notification
    /// it is waiting on. Failing costs the run and names itself, which is the
    /// direction this layer takes everywhere.
    ///
    /// Written as a loop over what the host actually does, so if a future
    /// Windows starts refusing one of these the case reports the change instead
    /// of quietly agreeing for a new reason.
    #[test]
    fn allocation_types_this_layer_cannot_model_are_refused_whatever_the_host_does() {
        const MEM_RESET: u32 = 0x0008_0000;
        const MEM_TOP_DOWN: u32 = 0x0010_0000;
        const MEM_WRITE_WATCH: u32 = 0x0020_0000;
        const MEM_PHYSICAL: u32 = 0x0040_0000;

        let mut executor = executor();
        let mut accepted_by_the_host = 0usize;

        for (name, kind) in [
            ("MEM_PHYSICAL", MEM_RESERVE | MEM_PHYSICAL),
            ("MEM_TOP_DOWN", MEM_RESERVE | MEM_TOP_DOWN),
            ("MEM_WRITE_WATCH", MEM_RESERVE | MEM_WRITE_WATCH),
            ("MEM_RESET", MEM_COMMIT | MEM_RESERVE | MEM_RESET),
        ] {
            let (host_result, host_error) =
                host_alloc(core::ptr::null_mut(), 0x10000, kind, PAGE_READWRITE);
            if host_result != 0 {
                accepted_by_the_host += 1;
                assert_eq!(
                    host_free(host_result as *mut u8, 0, MEM_RELEASE).0,
                    1,
                    "the probe must not leak the {name} region it just made"
                );
            }

            let (guest_result, guest_error) =
                guest_alloc(&mut executor, 0, 0x10000, kind, PAGE_READWRITE);
            assert_eq!(
                guest_result, 0,
                "the shim answered {guest_result:#x} for {name}. It cannot model the flag, so the only honest \
  answer is a refusal: ordinary memory handed back as an AWE window or a write-watched region is \
  memory whose whole point is behaviour this emulator does not have"
            );
            assert_ne!(
                guest_error, LAST_ERROR_SENTINEL,
                "a refusal must set a last error, or a guest that checks GetLastError after a NULL sees whatever \
  it wrote there itself"
            );
            eprintln!(
                "{name}: host {} (error {host_error}), shim refuses with {guest_error}",
                if host_result == 0 {
                    "refuses"
                } else {
                    "accepts"
                }
            );
        }

        assert!(
            accepted_by_the_host > 0,
            "this host refused every unmodelled allocation type, so the divergence this case documents did \
  not actually happen here — say so rather than claiming a divergence that is really agreement"
        );
    }

    /// `VirtualFree` takes exactly one of `MEM_RELEASE` and `MEM_DECOMMIT`.
    /// Neither and both are both errors, and a guest that computed its flags
    /// wrongly gets one of them.
    #[test]
    fn a_free_type_that_is_not_exactly_one_of_the_two_fails_on_both_sides() {
        let mut executor = executor();
        let (guest_base, _) = guest_alloc(&mut executor, 0, 0x1000, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(guest_base, 0);

        for &kind in &[0u32, MEM_RELEASE | MEM_DECOMMIT, MEM_COMMIT] {
            let held = host_reserve(0x1000);
            let (host_result, host_error) = host_free(held.0, 0, kind);
            assert_eq!(
                host_result, 0,
                "the host must refuse dwFreeType {kind:#x} or this row measures nothing"
            );
            assert_ne!(
                host_error, LAST_ERROR_SENTINEL,
                "the host left the last error untouched while refusing dwFreeType {kind:#x}, so comparing the \
  codes would compare the sentinel against itself"
            );
            let (guest_result, guest_error) = guest_free(&mut executor, guest_base, 0, kind);
            assert_eq!(
                (guest_result, guest_error),
                (0, host_error),
                "dwFreeType {kind:#x} is {host_error} on the host. A shim that guessed which \
                 half of MEM_RELEASE|MEM_DECOMMIT was meant would free address space the guest \
                 still believes it holds"
            );
        }
    }

    /// `VirtualQuery` refuses any buffer shorter than the whole structure, and
    /// answers with the structure's size rather than the caller's length.
    #[test]
    fn virtual_query_refuses_a_short_buffer_on_both_sides() {
        let held = host_reserve(0x1000);
        let mut executor = executor();
        let (guest_base, _) = guest_alloc(&mut executor, 0, 0x1000, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(guest_base, 0);

        for length in [0u64, 8, 24, 47, 48, 64] {
            let mut info = win32::MemoryBasicInformation::default();
            // SAFETY: `info` is the full 48 bytes whatever `length` claims;
            // a length larger than the structure is the case being measured and
            // the host writes at most the structure.
            let (host_written, host_error) = unsafe {
                win32::SetLastError(LAST_ERROR_SENTINEL);
                let written = win32::VirtualQuery(held.0, &mut info, length as usize);
                (written as u64, win32::GetLastError())
            };

            guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
            let guest_written = call_api(
                &mut executor,
                "VirtualQuery",
                vec![
                    ArgumentType::Pointer(guest_base),
                    ArgumentType::Pointer(DATA),
                    ArgumentType::Integer(length),
                ],
            )
            .unwrap();
            let guest_error = guest_last_error(&mut executor);

            assert_eq!(
                (guest_written, guest_error),
                (host_written, host_error),
                "VirtualQuery with dwLength {length} returns {host_written} on the host with \
                 last error {host_error}. A shim that filled in a short buffer would write \
                 past the end of a guest's structure; one that returned the caller's length \
                 instead of the structure's would make a guest that steps by the return value \
                 read the wrong field next"
            );
        }
    }

    /// Address space that has been released is handed out again, so a guest
    /// that reserves, releases and reserves the same size gets the same base.
    ///
    /// Not a policy detail this file could leave unpinned: a shim that never
    /// reused address space would drift away from the host's addresses on any
    /// guest with an allocation loop, and would eventually answer NULL where
    /// Windows still has room.
    #[test]
    fn released_address_space_is_reused_on_both_sides() {
        // This one *has* to use the NULL hint, because the NULL allocator's
        // reuse policy is the thing being observed — the quiet band cannot help
        // here. So it retries instead: a sibling case's `VirtualAlloc(NULL, …)`
        // landing between the release and the second reserve makes the host
        // choose a different base, and that is contention rather than an answer.
        // Eight attempts, and if none of them sees a reuse the case says so
        // rather than passing quietly.
        let mut observed = None;
        for _ in 0..8 {
            let (first, _) =
                host_alloc(core::ptr::null_mut(), 0x10000, MEM_RESERVE, PAGE_READWRITE);
            assert_ne!(first, 0);
            assert_eq!(host_free(first as *mut u8, 0, MEM_RELEASE).0, 1);
            let (second, _) =
                host_alloc(core::ptr::null_mut(), 0x10000, MEM_RESERVE, PAGE_READWRITE);
            assert_eq!(host_free(second as *mut u8, 0, MEM_RELEASE).0, 1);
            if first == second {
                observed = Some(first);
                break;
            }
        }
        let Some(reused) = observed else {
            eprintln!(
                "this host did not hand the same base back after a release in eight attempts, \
                 so address-space reuse could not be compared on this machine"
            );
            return;
        };
        let _ = reused;

        let mut executor = executor();
        let (guest_first, _) = guest_alloc(&mut executor, 0, 0x10000, MEM_RESERVE, PAGE_READWRITE);
        assert_ne!(guest_first, 0);
        assert_eq!(guest_free(&mut executor, guest_first, 0, MEM_RELEASE).0, 1);
        let (guest_second, _) = guest_alloc(&mut executor, 0, 0x10000, MEM_RESERVE, PAGE_READWRITE);
        assert_eq!(
            guest_second, guest_first,
            "the host hands the same base back after a release; the shim moved on to \
             {guest_second:#x}. A shim whose address space only ever grows runs a guest with an \
             allocation loop out of room where Windows would not"
        );
    }

    /// `AllocationProtect` is the protection the *reservation* was made with,
    /// and it does not follow a committed page's own protection.
    ///
    /// A guest that reads `AllocationProtect` to decide whether a whole region
    /// was ever executable — which is exactly what a self-checking or
    /// anti-analysis routine does — gets a different answer from a shim that
    /// reports the page's current protection there.
    #[test]
    fn the_allocation_protect_is_the_reservations_not_the_pages_on_both_sides() {
        let (base, error) = host_alloc(
            core::ptr::null_mut(),
            0x2000,
            MEM_RESERVE,
            PAGE_EXECUTE_READ,
        );
        assert_ne!(
            base, 0,
            "the host refused an executable reservation: {error}"
        );
        let held = HostReservation(base as *mut u8);
        assert_ne!(host_alloc(held.0, 0x1000, MEM_COMMIT, PAGE_READWRITE).0, 0);
        let (_, _, host_committed) = host_region(held.0, held.0);
        // SAFETY: as above.
        let (_, _, host_reserved) = host_region(held.0, unsafe { held.0.add(0x1000) });
        assert_eq!(
            (host_committed.allocation_protect, host_committed.protect),
            (PAGE_EXECUTE_READ, PAGE_READWRITE),
            "the host keeps the reservation's protection in AllocationProtect while the page's \
             own protection changes, or this case is measuring the wrong field"
        );

        let mut executor = executor();
        let (guest_base, _) = guest_alloc(&mut executor, 0, 0x2000, MEM_RESERVE, PAGE_EXECUTE_READ);
        assert_ne!(guest_base, 0);
        assert_ne!(
            guest_alloc(
                &mut executor,
                guest_base,
                0x1000,
                MEM_COMMIT,
                PAGE_READWRITE
            )
            .0,
            0
        );

        let (_, _, guest_committed) = guest_region(&mut executor, guest_base, guest_base);
        assert_eq!(
            guest_committed, host_committed,
            "the host reports {host_committed:?} for the committed page"
        );
        let (_, _, guest_reserved) = guest_region(&mut executor, guest_base, guest_base + 0x1000);
        assert_eq!(
            guest_reserved, host_reserved,
            "and {host_reserved:?} for the page that is still only reserved — where Protect is \
             0 but AllocationProtect is still the reservation's"
        );
    }

    // =======================================================================
    // HeapReAlloc
    // =======================================================================

    /// `HEAP_REALLOC_IN_PLACE_ONLY`.
    const HEAP_IN_PLACE_ONLY: u32 = 0x10;

    fn guest_heap(executor: &mut FunctionExecutor<'_>) -> u64 {
        call_api(executor, "GetProcessHeap", vec![]).unwrap()
    }

    fn guest_heap_alloc(
        executor: &mut FunctionExecutor<'_>,
        heap: u64,
        flags: u32,
        size: u64,
    ) -> u64 {
        call_api(
            executor,
            "HeapAlloc",
            vec![
                ArgumentType::Pointer(heap),
                ArgumentType::Integer(u64::from(flags)),
                ArgumentType::Integer(size),
            ],
        )
        .unwrap()
    }

    fn guest_heap_size(executor: &mut FunctionExecutor<'_>, heap: u64, block: u64) -> u64 {
        call_api(
            executor,
            "HeapSize",
            vec![
                ArgumentType::Pointer(heap),
                ArgumentType::Integer(0),
                ArgumentType::Pointer(block),
            ],
        )
        .unwrap()
    }

    fn guest_heap_realloc(
        executor: &mut FunctionExecutor<'_>,
        heap: u64,
        flags: u32,
        block: u64,
        size: u64,
    ) -> u64 {
        call_api(
            executor,
            "HeapReAlloc",
            vec![
                ArgumentType::Pointer(heap),
                ArgumentType::Integer(u64::from(flags)),
                ArgumentType::Pointer(block),
                ArgumentType::Integer(size),
            ],
        )
        .unwrap()
    }

    /// Every byte of guest memory in `[address, address + length)` equals
    /// `expected`, reported by the *first* byte that does not.
    ///
    /// An `assert_eq!` over the two vectors would be the obvious spelling and
    /// prints four kilobytes of `[0, 0, 0, ...]` on a failure, which buries the
    /// message that says what the failure means.
    fn assert_guest_bytes(
        executor: &FunctionExecutor<'_>,
        address: u64,
        length: usize,
        expected: u8,
        what: &str,
    ) {
        let bytes = guest_bytes(executor, address, length);
        if let Some(offset) = bytes.iter().position(|&byte| byte != expected) {
            panic!(
                "{what}\n(byte {offset} of the {length} at {address:#x} is {:#04x}, expected \
                 {expected:#04x})",
                bytes[offset]
            );
        }
    }

    fn guest_bytes(executor: &FunctionExecutor<'_>, address: u64, length: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; length];
        executor
            .vm_context
            .engine
            .memory
            .read(address, &mut bytes)
            .unwrap();
        bytes
    }

    /// A live host block filled with `fill`, released when the guard drops.
    struct HostBlock(*mut u8);

    impl Drop for HostBlock {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the block came from this process's heap and nothing
                // else frees it.
                unsafe { win32::HeapFree(win32::GetProcessHeap(), 0, self.0) };
            }
        }
    }

    fn host_block(size: usize, fill: u8) -> HostBlock {
        // SAFETY: the block is the size just asked for, and the fill stays
        // inside it.
        unsafe {
            let block = win32::HeapAlloc(win32::GetProcessHeap(), 0, size);
            assert!(!block.is_null(), "the host heap refused {size} bytes");
            core::ptr::write_bytes(block, fill, size);
            HostBlock(block)
        }
    }

    /// `HeapReAlloc` on the host, as `(result, HeapSize of whichever block is
    /// live afterwards)`.
    fn host_realloc(block: *mut u8, flags: u32, size: usize) -> *mut u8 {
        // SAFETY: `block` is a live block of the process heap.
        unsafe { win32::HeapReAlloc(win32::GetProcessHeap(), flags, block, size) }
    }

    fn host_size(block: *const u8) -> usize {
        // SAFETY: `block` is a live block of the process heap.
        unsafe { win32::HeapSize(win32::GetProcessHeap(), 0, block) }
    }

    /// A grown block reports the new size and still holds what was in it.
    ///
    /// The size is the interesting half: the last wave measured that `HeapSize`
    /// answers the *request* to the byte rather than a usable size, and a
    /// reallocation has to keep that true or the two functions disagree about
    /// the same block.
    #[test]
    fn a_grown_block_reports_the_new_size_and_keeps_its_contents_on_both_sides() {
        for &(from, to) in &[(16usize, 64usize), (1, 4096), (100, 101), (4096, 4097)] {
            let block = host_block(from, 0xAB);
            let grown = host_realloc(block.0, 0, to);
            assert!(!grown.is_null(), "the host refused to grow {from} to {to}");
            let held = HostBlock(grown);
            core::mem::forget(block); // `grown` owns the allocation now.
            let host_reported = host_size(held.0);
            // SAFETY: `held` is `to` bytes and the read stays inside it.
            let host_kept = unsafe { core::slice::from_raw_parts(held.0, from) };
            assert!(
                host_kept.iter().all(|&byte| byte == 0xAB),
                "the host must preserve the old contents, or this case is measuring the wrong \
                 thing"
            );

            let mut executor = executor();
            let heap = guest_heap(&mut executor);
            let block = guest_heap_alloc(&mut executor, heap, 0, from as u64);
            assert_ne!(block, 0);
            executor
                .vm_context
                .engine
                .memory
                .write(block, &vec![0xABu8; from])
                .unwrap();

            let grown = guest_heap_realloc(&mut executor, heap, 0, block, to as u64);
            assert_ne!(
                grown, 0,
                "the host grows {from} bytes to {to}; the shim answered NULL, so a guest that \
                 grows a buffer takes its out-of-memory path where Windows does not"
            );
            assert_eq!(
                guest_heap_size(&mut executor, heap, grown),
                host_reported as u64,
                "after growing {from} to {to} the host's HeapSize answers {host_reported}. A \
                 guest that sizes a copy or a loop from HeapSize after a realloc walks a \
                 different number of bytes here than it would on Windows"
            );
            assert_guest_bytes(
                &executor,
                grown,
                from,
                0xAB,
                "the bytes that were in the block must survive the move. A realloc that loses \
                 them corrupts the guest's own data silently — the pointer is valid and the \
                 contents are not",
            );
        }
    }

    /// `HEAP_ZERO_MEMORY` clears from the **old request** to the new one.
    ///
    /// From the old request, not from the old block's rounded-up extent: the
    /// bytes between the two are the previous owner's, and leaving them would
    /// make a zero-initialised buffer's contents depend on the allocator's
    /// rounding.
    #[test]
    fn heap_zero_memory_clears_the_grown_tail_on_both_sides() {
        const FROM: usize = 20;
        const TO: usize = 4096;

        let block = host_block(FROM, 0xAB);
        let grown = host_realloc(block.0, HEAP_ZERO_MEMORY as u32, TO);
        assert!(!grown.is_null());
        let held = HostBlock(grown);
        core::mem::forget(block);
        // SAFETY: `held` is `TO` bytes and the read stays inside it.
        let host_tail = unsafe { core::slice::from_raw_parts(held.0.add(FROM), TO - FROM) };
        assert!(
            host_tail.iter().all(|&byte| byte == 0),
            "the host must zero everything past the old request, or this case is measuring \
             nothing"
        );

        let mut executor = executor();
        let heap = guest_heap(&mut executor);
        // Dirty the heap first, so a zeroed tail is a fact about the flag
        // rather than about a fresh region that happened to be zero.
        let scratch = guest_heap_alloc(&mut executor, heap, 0, 0x8000);
        assert_ne!(scratch, 0);
        executor
            .vm_context
            .engine
            .memory
            .write(scratch, &vec![0x5Au8; 0x8000])
            .unwrap();
        call_api(
            &mut executor,
            "HeapFree",
            vec![
                ArgumentType::Pointer(heap),
                ArgumentType::Integer(0),
                ArgumentType::Pointer(scratch),
            ],
        )
        .unwrap();

        let block = guest_heap_alloc(&mut executor, heap, 0, FROM as u64);
        assert_ne!(block, 0);
        executor
            .vm_context
            .engine
            .memory
            .write(block, &[0xABu8; FROM])
            .unwrap();

        let grown = guest_heap_realloc(
            &mut executor,
            heap,
            HEAP_ZERO_MEMORY as u32,
            block,
            TO as u64,
        );
        assert_ne!(grown, 0);
        assert_guest_bytes(
            &executor,
            grown,
            FROM,
            0xAB,
            "HEAP_ZERO_MEMORY must not clear the part that was already there",
        );
        assert_guest_bytes(
            &executor,
            grown + FROM as u64,
            TO - FROM,
            0,
            "the host zeroes every byte past the old request. A guest that reads the tail of a \
             HEAP_ZERO_MEMORY realloc gets whatever the previous owner left instead of the \
             zeroes Windows guarantees, and a length or a pointer read out of it is garbage",
        );
    }

    /// A shrink keeps the contents that fit and reports the smaller size.
    ///
    /// Whether the block *moves* is allocator policy — the host was measured
    /// keeping it in place, and this reports rather than pins that, for the
    /// same reason the file does not pin which free block a reuse comes from.
    ///
    /// `TO` is deliberately **not** a multiple of the heap's 16-byte
    /// granularity. It was 16 first, and the mutation gate walked straight
    /// through a shim that reported the rounded-up extent instead of the
    /// request, because for 16 the two are the same number. `HeapSize` answers
    /// the request to the byte — measured by
    /// [`heap_size_reports_the_requested_size_exactly_as_the_host_does`] — and
    /// only a request that rounds up can tell the two apart.
    #[test]
    fn a_shrunk_block_reports_the_smaller_size_on_both_sides() {
        const FROM: usize = 1024;
        const TO: usize = 20;

        let block = host_block(FROM, 0xAB);
        let shrunk = host_realloc(block.0, 0, TO);
        assert!(!shrunk.is_null(), "the host refused to shrink");
        let held = HostBlock(shrunk);
        let moved_on_the_host = shrunk != block.0;
        core::mem::forget(block);
        let host_reported = host_size(held.0);

        let mut executor = executor();
        let heap = guest_heap(&mut executor);
        let block = guest_heap_alloc(&mut executor, heap, 0, FROM as u64);
        assert_ne!(block, 0);
        executor
            .vm_context
            .engine
            .memory
            .write(block, &[0xABu8; FROM])
            .unwrap();

        let shrunk = guest_heap_realloc(&mut executor, heap, 0, block, TO as u64);
        assert_ne!(shrunk, 0, "the host services this shrink");
        assert_eq!(
            guest_heap_size(&mut executor, heap, shrunk),
            host_reported as u64,
            "after shrinking {FROM} to {TO} the host's HeapSize answers {host_reported}"
        );
        assert_guest_bytes(
            &executor,
            shrunk,
            TO,
            0xAB,
            "the bytes that still fit must still be there",
        );
        eprintln!(
            "shrink {FROM} -> {TO}: the host {} the block, the shim {} it (policy, not pinned)",
            if moved_on_the_host { "moved" } else { "kept" },
            if shrunk != block { "moved" } else { "kept" }
        );
    }

    /// `HEAP_REALLOC_IN_PLACE_ONLY` must **fail** rather than move, and the
    /// original block must survive the failure.
    ///
    /// This is the flag's entire point: the caller is holding interior pointers
    /// it cannot fix up. A shim that moved the block anyway would leave every
    /// one of them pointing into freed memory, and the guest would keep using
    /// them — the most expensive kind of wrong, because nothing reports it.
    #[test]
    fn an_in_place_only_grow_that_cannot_fit_fails_and_leaves_the_block_alone_on_both_sides() {
        const FROM: usize = 256;
        const TO: usize = 1 << 20;

        let held = host_block(FROM, 0xAB);
        let refused = host_realloc(held.0, HEAP_IN_PLACE_ONLY, TO);
        assert!(
            refused.is_null(),
            "the host serviced a {TO}-byte in-place grow of a {FROM}-byte block, so this case \
             is measuring the wrong thing"
        );
        assert_eq!(
            host_size(held.0),
            FROM,
            "the host must leave the original block live and its size unchanged after refusing"
        );

        let mut executor = executor();
        let heap = guest_heap(&mut executor);
        let block = guest_heap_alloc(&mut executor, heap, 0, FROM as u64);
        assert_ne!(block, 0);
        executor
            .vm_context
            .engine
            .memory
            .write(block, &[0xABu8; FROM])
            .unwrap();

        let refused = guest_heap_realloc(&mut executor, heap, HEAP_IN_PLACE_ONLY, block, TO as u64);
        assert_eq!(
            refused, 0,
            "HEAP_REALLOC_IN_PLACE_ONLY means the caller cannot survive a move, and the shim \
             answered {refused:#x}. Every interior pointer the guest is holding now points into \
             a block that has been freed"
        );
        assert_eq!(
            guest_heap_size(&mut executor, heap, block),
            FROM as u64,
            "the original block must still be live and still be its old size after a refused \
             in-place grow, or the guest is left holding a pointer to nothing"
        );
        assert_guest_bytes(
            &executor,
            block,
            FROM,
            0xAB,
            "and its contents must be untouched",
        );
    }

    /// What `HEAP_REALLOC_IN_PLACE_ONLY` guarantees, separated from what is
    /// merely this host's allocator policy.
    ///
    /// # The measurement, which was not what the brief predicted
    ///
    /// *Which* in-place reallocations Windows services is **not** a property of
    /// the request. It is a property of which allocator is serving the block.
    /// Measured on this host:
    ///
    /// | block | in place | |
    /// |---|---|---|
    /// | 32 -> 32 (same size) | **fails**, `ERROR_NOT_ENOUGH_MEMORY` | |
    /// | 32 -> 16 (a shrink) | **fails** | |
    /// | 20 -> 21 | fails | |
    /// | 1000 -> 5096 | succeeds | |
    /// | 1 MiB -> 1 MiB + 16 | succeeds | |
    ///
    /// Small blocks come from the Low-Fragmentation Heap, whose buckets are
    /// fixed, so it refuses *every* in-place resize — including one that does
    /// not change the size at all. Larger blocks come from the backend and
    /// resize freely. Whether the LFH is even active for a bucket depends on
    /// the process's own allocation history, so the same call is not guaranteed
    /// to give the same answer twice.
    ///
    /// # What is pinned, therefore
    ///
    /// Not "succeeds where the host succeeds" — that would pin a fact about
    /// this machine's LFH state, exactly as pinning which free block a reuse
    /// comes out of would. What a guest actually depends on, and what is
    /// checked:
    ///
    /// - if the shim answers non-NULL, the pointer is **unchanged**. That is
    ///   the flag's entire contract, and a shim that moved the block would
    ///   leave every interior pointer the caller is holding dangling.
    /// - if the shim answers NULL, the original block is still live at its old
    ///   size with its old contents.
    ///
    /// This allocator has no coalescing free list, so it can only grow a block
    /// inside the bytes it already occupies. It therefore refuses some
    /// reallocations the backend heap would service — the failing direction,
    /// where the guest takes its own out-of-memory path.
    #[test]
    fn an_in_place_only_realloc_never_moves_the_block_on_either_side() {
        let mut host_serviced = 0usize;
        let mut shim_serviced = 0usize;

        for &(from, to) in &[
            (20usize, 30usize),
            (32, 32),
            (32, 16),
            (256, 512),
            (1000, 1024),
            (1000, 2000),
            (4000, 4016),
        ] {
            let held = host_block(from, 0xAB);
            let host_result = host_realloc(held.0, HEAP_IN_PLACE_ONLY, to);
            if host_result.is_null() {
                assert_eq!(
                    host_size(held.0),
                    from,
                    "the host must leave a block alone when it refuses an in-place resize"
                );
            } else {
                host_serviced += 1;
                assert_eq!(
                    host_result, held.0,
                    "HEAP_REALLOC_IN_PLACE_ONLY moved the block on the host, which would mean the flag does not do \
  what this whole case rests on"
                );
                assert_eq!(
                    host_size(held.0),
                    to,
                    "and an in-place resize the host services reports the new request"
                );
            }

            let mut executor = executor();
            let heap = guest_heap(&mut executor);
            let block = guest_heap_alloc(&mut executor, heap, 0, from as u64);
            assert_ne!(block, 0);
            executor
                .vm_context
                .engine
                .memory
                .write(block, &vec![0xABu8; from])
                .unwrap();
            let guest_result =
                guest_heap_realloc(&mut executor, heap, HEAP_IN_PLACE_ONLY, block, to as u64);

            if guest_result == 0 {
                assert_eq!(
                    guest_heap_size(&mut executor, heap, block),
                    from as u64,
                    "a refused in-place resize of {from} to {to} must leave the block live at its old size; a guest \
  whose realloc fails goes on using the pointer it already had"
                );
                assert_guest_bytes(&executor, block, from, 0xAB, "and its contents untouched");
            } else {
                shim_serviced += 1;
                assert_eq!(
                    guest_result, block,
                    "the caller passed HEAP_REALLOC_IN_PLACE_ONLY because it cannot survive a move, and the shim \
  moved the block at {block:#x} to {guest_result:#x}. Every interior pointer the guest is holding \
  now points into memory that has been freed, and nothing will report it"
                );
                assert_eq!(
                    guest_heap_size(&mut executor, heap, guest_result),
                    to as u64,
                    "an in-place resize that succeeds still reports the new request, exactly as one that moved would"
                );
                assert_guest_bytes(
                    &executor,
                    guest_result,
                    from.min(to),
                    0xAB,
                    "and keeps what fits",
                );
            }
        }

        eprintln!(
            "HEAP_REALLOC_IN_PLACE_ONLY: the host serviced {host_serviced} of the rows above and the shim \
  {shim_serviced}. Which rows those are is the host's LFH policy and is deliberately not pinned; \
  see this case's doc comment"
        );
    }

    /// `HeapReAlloc` of a NULL pointer is NULL, not an allocation.
    ///
    /// C's `realloc(NULL, n)` allocates; `HeapReAlloc` does not, and the
    /// difference matters because a guest compiled from C calls the C one
    /// through a CRT that checks for NULL first. A shim that allocated here
    /// would hand back a block the guest's own bookkeeping never learns about.
    #[test]
    fn reallocating_a_null_pointer_is_null_on_both_sides() {
        // SAFETY: `HeapReAlloc` is documented for a null `lpMem` and returns
        // without touching it.
        let host_result =
            unsafe { win32::HeapReAlloc(win32::GetProcessHeap(), 0, core::ptr::null_mut(), 16) };
        assert!(
            host_result.is_null(),
            "the host allocated for a null lpMem, so this case is measuring the wrong thing"
        );

        let mut executor = executor();
        let heap = guest_heap(&mut executor);
        assert_eq!(
            guest_heap_realloc(&mut executor, heap, 0, 0, 16),
            0,
            "HeapReAlloc(NULL) is NULL on the host. A shim that treated it as C's realloc would \
             hand the guest a block nothing in it is tracking, and the leak would be invisible"
        );
    }

    /// A request that cannot be honoured answers NULL and leaves the block
    /// alone — the same guarantee as the in-place case, by a different route.
    #[test]
    fn an_impossible_realloc_is_null_and_leaves_the_block_alone_on_both_sides() {
        let held = host_block(64, 0xAB);
        let refused = host_realloc(held.0, 0, usize::MAX);
        assert!(refused.is_null(), "the host must refuse a SIZE_MAX realloc");
        assert_eq!(host_size(held.0), 64, "and leave the original alone");

        let mut executor = executor();
        let heap = guest_heap(&mut executor);
        let block = guest_heap_alloc(&mut executor, heap, 0, 64);
        assert_ne!(block, 0);

        for size in [u64::MAX, u64::MAX - 14, 0x10_0000_0000] {
            assert_eq!(
                guest_heap_realloc(&mut executor, heap, 0, block, size),
                0,
                "a {size:#x}-byte realloc cannot be honoured and must answer NULL rather than \
                 wrap the rounding into a valid-looking pointer"
            );
            assert_eq!(
                guest_heap_size(&mut executor, heap, block),
                64,
                "and the original block must still be live at its old size after each refusal"
            );
        }
    }

    /// A reallocation to zero bytes still hands back a live block, which
    /// `HeapSize` then reports as zero.
    #[test]
    fn a_realloc_to_zero_gets_a_live_block_of_size_zero_on_both_sides() {
        let block = host_block(64, 0xAB);
        let shrunk = host_realloc(block.0, 0, 0);
        assert!(
            !shrunk.is_null(),
            "the host must not answer NULL for a zero-byte realloc — NULL is its failure value \
             and this is not a failure"
        );
        let held = HostBlock(shrunk);
        core::mem::forget(block);
        let host_reported = host_size(held.0);

        let mut executor = executor();
        let heap = guest_heap(&mut executor);
        let block = guest_heap_alloc(&mut executor, heap, 0, 64);
        assert_ne!(block, 0);
        let shrunk = guest_heap_realloc(&mut executor, heap, 0, block, 0);
        assert_ne!(
            shrunk, 0,
            "a zero-byte realloc is not a failure on the host, and a guest that checks the \
             result for NULL would take its error path over a request that succeeded"
        );
        assert_eq!(
            guest_heap_size(&mut executor, heap, shrunk),
            host_reported as u64,
            "the host reports {host_reported} for the zero-byte block"
        );
    }

    /// The deliberate divergence, in the same voice as
    /// [`the_shim_refuses_where_windows_would_be_undefined`].
    ///
    /// `HeapReAlloc` of a pointer the heap never handed out is undefined
    /// behaviour on Windows, not a documented failure: the probe written to
    /// measure this family **crashed the process** the moment it tried an
    /// interior pointer. There is therefore no host answer to compare against,
    /// and the shim's loud refusal is checked as a divergence instead.
    #[test]
    fn the_shim_refuses_a_realloc_of_a_pointer_the_heap_never_handed_out() {
        let mut executor = executor();
        let heap = guest_heap(&mut executor);
        let block = guest_heap_alloc(&mut executor, heap, 0, 64);
        assert_ne!(block, 0);

        for (what, address) in [
            ("an interior pointer", block + 8),
            ("an address from nowhere", 0xdead_beef),
            ("the heap handle itself", heap),
        ] {
            let error = call_api(
                &mut executor,
                "HeapReAlloc",
                vec![
                    ArgumentType::Pointer(heap),
                    ArgumentType::Integer(0),
                    ArgumentType::Pointer(address),
                    ArgumentType::Integer(128),
                ],
            )
            .expect_err(
                "reallocating a pointer this heap never handed out must end the run: on \
                 Windows it corrupts the heap or raises, so there is no answer to return",
            )
            .to_string();
            assert!(
                error.contains("not a live block"),
                "the refusal for {what} must say what was wrong, but said: {error}"
            );
        }

        assert_eq!(
            guest_heap_size(&mut executor, heap, block),
            64,
            "and the real block must be untouched by every refused call"
        );
    }

    // =======================================================================
    // The reference, part two: the functions the shims added by X10 need.
    // =======================================================================

    /// The host's CRT, for the `memset`/`memcpy`/`memcmp` block.
    ///
    /// The signatures are spelled with `c_void` exactly as the standard
    /// library expects them, because `rustc` warns on a "suspicious
    /// definition" of a runtime symbol it links itself and the gate runs
    /// clippy with `-D warnings`.
    #[allow(non_snake_case)]
    mod crt {
        use core::ffi::c_void;

        /// The invalid-parameter callback `memcpy_s` reaches on a constraint
        /// violation: `(expression, function, file, line, reserved)`.
        pub type InvalidParameterHandler =
            extern "C" fn(*const u16, *const u16, *const u16, u32, usize);

        unsafe extern "C" {
            pub fn memset(destination: *mut c_void, value: i32, count: usize) -> *mut c_void;
            pub fn memcpy(
                destination: *mut c_void,
                source: *const c_void,
                count: usize,
            ) -> *mut c_void;
            pub fn memmove(
                destination: *mut c_void,
                source: *const c_void,
                count: usize,
            ) -> *mut c_void;
            pub fn memcmp(left: *const c_void, right: *const c_void, count: usize) -> i32;
            pub fn wcscmp(left: *const u16, right: *const u16) -> i32;
            pub fn memcpy_s(
                destination: *mut u8,
                destination_size: usize,
                source: *const u8,
                count: usize,
            ) -> i32;
            /// Installs a handler for *this thread only*, which matters: the
            /// default one ends the process, and `libtest` runs these cases on
            /// parallel threads that must not be affected.
            pub fn _set_thread_local_invalid_parameter_handler(
                handler: Option<InvalidParameterHandler>,
            ) -> usize;

            // The allocator. Declared here rather than reached through
            // `GetProcAddress` because these are the very symbols this test
            // crate already links against, so a mismatch would be a link
            // error rather than a silently different function.
            pub fn malloc(bytes: usize) -> *mut u8;
            pub fn calloc(count: usize, size: usize) -> *mut u8;
            pub fn realloc(block: *mut u8, bytes: usize) -> *mut u8;
            pub fn free(block: *mut u8);
            pub fn _msize(block: *mut u8) -> usize;

            // The string block. `strlen` takes `*const i8` because that is the
            // signature the standard library declares for the same symbol and
            // `rustc` warns about a second, differing one.
            pub fn strlen(text: *const i8) -> usize;
            pub fn wcslen(text: *const u16) -> usize;
            pub fn strcmp(left: *const u8, right: *const u8) -> i32;
            pub fn strncmp(left: *const u8, right: *const u8, count: usize) -> i32;
            pub fn _stricmp(left: *const u8, right: *const u8) -> i32;
            pub fn _strnicmp(left: *const u8, right: *const u8, count: usize) -> i32;
            pub fn wcsncmp(left: *const u16, right: *const u16, count: usize) -> i32;
            pub fn _wcsicmp(left: *const u16, right: *const u16) -> i32;
            pub fn _wcsnicmp(left: *const u16, right: *const u16, count: usize) -> i32;
            pub fn strchr(text: *const u8, unit: i32) -> *const u8;
            pub fn strrchr(text: *const u8, unit: i32) -> *const u8;
            pub fn wcschr(text: *const u16, unit: u16) -> *const u16;
            pub fn wcsrchr(text: *const u16, unit: u16) -> *const u16;
            pub fn strstr(haystack: *const u8, needle: *const u8) -> *const u8;
            pub fn wcsstr(haystack: *const u16, needle: *const u16) -> *const u16;
            pub fn memchr(block: *const u8, unit: i32, count: usize) -> *const u8;
        }
    }

    /// A constraint-violation handler that returns, so `memcpy_s`'s failure
    /// path can be *observed* rather than only fatal.
    extern "C" fn swallow_invalid_parameter(
        _expression: *const u16,
        _function: *const u16,
        _file: *const u16,
        _line: u32,
        _reserved: usize,
    ) {
    }

    /// A function out of `ntdll`, by name.
    ///
    /// The `Rtl*` forms are not in any import library this test links, and
    /// they are the half of the surface whose *return convention* is being
    /// measured, so they are resolved the way a guest resolves them.
    fn ntdll_export(name: &std::ffi::CStr) -> *mut u8 {
        // SAFETY: `ntdll` is mapped in every Windows process and the name is
        // NUL-terminated by construction.
        unsafe {
            let ntdll = win32::GetModuleHandleW(wide("ntdll.dll").as_ptr());
            assert!(!ntdll.is_null(), "every Windows process has ntdll mapped");
            let address = win32::GetProcAddress(ntdll, name.as_ptr() as *const u8);
            assert!(
                !address.is_null(),
                "this host's ntdll does not export {name:?}, so it cannot be the reference"
            );
            address
        }
    }

    // =======================================================================
    // Critical sections
    //
    // Why these cases exist: a lock shim must not be a no-op. Three things a
    // guest can see break if it is, and all three are compared here against
    // what the real ntdll does to a real structure.
    // =======================================================================

    /// The `LPCRITICAL_SECTION` the guest cases operate on.
    const CRITICAL_SECTION: u64 = DATA + 0x200;

    /// A thread id written into the fixture TEB, so `OwningThread` is a value
    /// that can be told apart from "unowned" — which a zeroed TEB's implicit
    /// zero could not be.
    const GUEST_THREAD_ID: u64 = 0x51D3;

    /// The process id the fixture TEB carries.
    const GUEST_PROCESS_ID: u64 = 0x7A11;

    /// A thread id that is emphatically not this run's, for the "the dump
    /// captured it held" cases.
    const FOREIGN_THREAD_ID: u64 = 0xBEEF;

    fn read_critical_section(
        executor: &FunctionExecutor<'_>,
        address: u64,
    ) -> win32::CriticalSection {
        win32::CriticalSection {
            debug_info: guest_u64(executor, address),
            lock_count: guest_u32(executor, address + 0x08) as i32,
            recursion_count: guest_u32(executor, address + 0x0c) as i32,
            owning_thread: guest_u64(executor, address + 0x10),
            lock_semaphore: guest_u64(executor, address + 0x18),
            spin_count: guest_u64(executor, address + 0x20),
        }
    }

    fn write_critical_section(
        executor: &mut FunctionExecutor<'_>,
        address: u64,
        fields: win32::CriticalSection,
    ) {
        let memory = &mut executor.vm_context.engine.memory;
        memory.write_u64(address, fields.debug_info).unwrap();
        memory
            .write_u32(address + 0x08, fields.lock_count as u32)
            .unwrap();
        memory
            .write_u32(address + 0x0c, fields.recursion_count as u32)
            .unwrap();
        memory
            .write_u64(address + 0x10, fields.owning_thread)
            .unwrap();
        memory
            .write_u64(address + 0x18, fields.lock_semaphore)
            .unwrap();
        memory.write_u64(address + 0x20, fields.spin_count).unwrap();
    }

    /// A section the dump captured while another thread held it — the one
    /// state a single-threaded emulator can meet and cannot create.
    fn held_by_another_thread() -> win32::CriticalSection {
        win32::CriticalSection {
            debug_info: DEBUG_INFO_NOT_PRESENT,
            lock_count: LOCK_COUNT_HELD,
            recursion_count: 1,
            owning_thread: FOREIGN_THREAD_ID,
            lock_semaphore: 0,
            spin_count: 0,
        }
    }

    /// An executor whose TEB carries [`GUEST_THREAD_ID`], which is what the
    /// lock shims write into `OwningThread`.
    fn executor_with_thread_id() -> FunctionExecutor<'static> {
        let mut executor = executor();
        let memory = &mut executor.vm_context.engine.memory;
        memory
            .write_u64(TEB + TEB_UNIQUE_THREAD_OFFSET, GUEST_THREAD_ID)
            .unwrap();
        memory
            .write_u64(TEB + TEB_UNIQUE_PROCESS_OFFSET, GUEST_PROCESS_ID)
            .unwrap();
        executor
    }

    /// Call a one-argument lock API and read the structure back.
    fn lock_call(
        executor: &mut FunctionExecutor<'_>,
        name: &str,
        address: u64,
    ) -> (u64, win32::CriticalSection) {
        let returned = call_api(executor, name, vec![ArgumentType::Pointer(address)])
            .unwrap_or_else(|error| panic!("`{name}` failed on the emulated side: {error}"));
        (returned, read_critical_section(executor, address))
    }

    #[test]
    fn the_critical_section_fields_move_the_way_the_hosts_do() {
        let mut host = win32::CriticalSection::default();
        // SAFETY: the structure is this frame's, every acquire below is
        // released, and it is deleted before the frame ends.
        let host_steps: Vec<(&str, win32::CriticalSection)> = unsafe {
            win32::InitializeCriticalSection(&mut host);
            let initialise = host;
            win32::EnterCriticalSection(&mut host);
            let enter = host;
            win32::EnterCriticalSection(&mut host);
            let enter_again = host;
            win32::LeaveCriticalSection(&mut host);
            let leave = host;
            win32::LeaveCriticalSection(&mut host);
            let leave_again = host;
            win32::DeleteCriticalSection(&mut host);
            let delete = host;
            vec![
                ("initialise", initialise),
                ("enter", enter),
                ("enter again", enter_again),
                ("leave", leave),
                ("leave again", leave_again),
                ("delete", delete),
            ]
        };

        let mut executor = executor_with_thread_id();
        let names = [
            "InitializeCriticalSection",
            "EnterCriticalSection",
            "EnterCriticalSection",
            "LeaveCriticalSection",
            "LeaveCriticalSection",
            "DeleteCriticalSection",
        ];
        for (name, (label, host_fields)) in names.iter().zip(host_steps.iter()) {
            let (_, guest) = lock_call(&mut executor, name, CRITICAL_SECTION);
            assert_eq!(
                host_fields.comparable(),
                guest.comparable(),
                "after `{label}` the host has {host_fields:?} and the shim has {guest:?}; \
                 DebugInfo/LockCount/RecursionCount/LockSemaphore are fields a guest reads and \
                 none of them is host policy"
            );
            assert_eq!(
                host_fields.owning_thread == 0,
                guest.owning_thread == 0,
                "after `{label}` the two disagree about whether the section has an owner"
            );
            if guest.owning_thread != 0 {
                assert_eq!(
                    guest.owning_thread, GUEST_THREAD_ID,
                    "after `{label}` the shim must name the thread its TEB does"
                );
            }
        }
    }

    #[test]
    fn the_unheld_and_held_lock_counts_are_the_hosts_own_two_values() {
        // Stated on their own because these are the numbers a guest that
        // inspects a lock actually reads — and because the plan that asked for
        // this module said `DebugInfo` would be NULL. It is -1. The host wins.
        let mut host = win32::CriticalSection::default();
        // SAFETY: this frame's structure, acquired and released in place.
        unsafe {
            win32::InitializeCriticalSection(&mut host);
        }
        assert_eq!(host.lock_count, LOCK_COUNT_UNHELD);
        assert_eq!(
            host.debug_info, DEBUG_INFO_NOT_PRESENT,
            "modern ntdll writes RTL_CRITICAL_SECTION_DEBUG_NOT_PRESENT rather than allocating \
             a debug structure"
        );
        // SAFETY: as above.
        unsafe {
            win32::EnterCriticalSection(&mut host);
        }
        assert_eq!(
            host.lock_count, LOCK_COUNT_HELD,
            "held with no waiter, which with one thread is the only way it is ever held"
        );
        // SAFETY: as above.
        unsafe {
            win32::LeaveCriticalSection(&mut host);
            win32::DeleteCriticalSection(&mut host);
        }
        assert_eq!(
            size_of::<win32::CriticalSection>() as u64,
            CRITICAL_SECTION_SIZE
        );
    }

    #[test]
    fn try_enter_answers_what_the_host_answers_including_for_a_lock_another_thread_holds() {
        // The host half needs a second thread, because the answer that matters
        // — FALSE for a section somebody else holds — is unreachable from one.
        let section: &'static mut win32::CriticalSection = Box::leak(Box::default());
        // SAFETY: initialised here and deleted after the helper thread joins.
        unsafe { win32::InitializeCriticalSection(section) };
        let address = section as *mut win32::CriticalSection as usize;

        // SAFETY: three calls on a section this thread owns for the duration,
        // balanced by the two releases below.
        let (unowned, recursive) = unsafe {
            let unowned = win32::TryEnterCriticalSection(address as *mut _);
            let recursive = win32::TryEnterCriticalSection(address as *mut _);
            win32::LeaveCriticalSection(address as *mut _);
            win32::LeaveCriticalSection(address as *mut _);
            (unowned, recursive)
        };

        let held = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let release = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let owner = {
            let held = held.clone();
            let release = release.clone();
            std::thread::spawn(move || {
                // SAFETY: the section is leaked, so it outlives this thread,
                // and the main thread joins before deleting it.
                unsafe { win32::EnterCriticalSection(address as *mut _) };
                held.store(true, Ordering::Release);
                while !release.load(Ordering::Acquire) {
                    std::thread::yield_now();
                }
                // SAFETY: releasing exactly what this thread acquired.
                unsafe { win32::LeaveCriticalSection(address as *mut _) };
            })
        };
        while !held.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // SAFETY: a non-blocking probe of a section another thread holds.
        let contended = unsafe { win32::TryEnterCriticalSection(address as *mut _) };
        release.store(true, Ordering::Release);
        owner.join().unwrap();
        // SAFETY: nobody holds it and no other thread refers to it now.
        unsafe { win32::DeleteCriticalSection(address as *mut _) };

        assert_eq!(unowned, 1, "the host takes a section nobody holds");
        assert_eq!(recursive, 1, "and re-takes one it already holds");
        assert_eq!(
            contended, 0,
            "and refuses one another thread holds — the answer a no-op shim has to invent, and \
             the reason TryEnterCriticalSection cannot be one"
        );

        let mut executor = executor_with_thread_id();
        lock_call(&mut executor, "InitializeCriticalSection", CRITICAL_SECTION);

        let (answer, fields) =
            lock_call(&mut executor, "TryEnterCriticalSection", CRITICAL_SECTION);
        assert_eq!(answer, unowned as u64, "nobody holds it");
        assert_eq!(fields.recursion_count, 1);
        let (answer, fields) =
            lock_call(&mut executor, "TryEnterCriticalSection", CRITICAL_SECTION);
        assert_eq!(answer, recursive as u64, "this thread already holds it");
        assert_eq!(fields.recursion_count, 2);
        lock_call(&mut executor, "LeaveCriticalSection", CRITICAL_SECTION);
        lock_call(&mut executor, "LeaveCriticalSection", CRITICAL_SECTION);

        write_critical_section(&mut executor, CRITICAL_SECTION, held_by_another_thread());
        let (answer, fields) =
            lock_call(&mut executor, "TryEnterCriticalSection", CRITICAL_SECTION);
        assert_eq!(
            answer, contended as u64,
            "a section the dump captured held by another thread must answer FALSE as the host \
             does; TRUE here walks the guest into a region it does not own"
        );
        assert_eq!(
            fields,
            held_by_another_thread(),
            "and a refused TryEnter must leave the structure exactly as it found it"
        );
    }

    #[test]
    fn entering_a_lock_another_thread_holds_ends_the_run_rather_than_taking_it() {
        // No host comparison is possible: on Windows this call blocks forever,
        // and "blocks forever" is not a value a test can read back. The
        // divergence is deliberate and its direction is the point — an error
        // naming the owner, never a silent acquisition.
        let mut executor = executor_with_thread_id();
        write_critical_section(&mut executor, CRITICAL_SECTION, held_by_another_thread());
        let error = call_api(
            &mut executor,
            "EnterCriticalSection",
            vec![ArgumentType::Pointer(CRITICAL_SECTION)],
        )
        .expect_err("a section another thread holds cannot be entered by the only thread there is")
        .to_string();
        assert!(
            error.contains(&format!("{FOREIGN_THREAD_ID:#x}")),
            "the refusal must name the owner, but said: {error}"
        );
        assert_eq!(
            read_critical_section(&executor, CRITICAL_SECTION),
            held_by_another_thread(),
            "and must not have taken it on the way out"
        );
    }

    #[test]
    fn leaving_a_lock_this_thread_does_not_hold_is_refused_where_windows_is_undefined() {
        let mut executor = executor_with_thread_id();
        lock_call(&mut executor, "InitializeCriticalSection", CRITICAL_SECTION);
        let error = call_api(
            &mut executor,
            "LeaveCriticalSection",
            vec![ArgumentType::Pointer(CRITICAL_SECTION)],
        )
        .expect_err("leaving an unheld section has no correct answer to copy")
        .to_string();
        assert!(
            error.contains("does not hold"),
            "the refusal must say what was wrong, but said: {error}"
        );
    }

    #[test]
    fn the_initialisers_return_and_store_what_the_host_returns_and_stores() {
        // SAFETY: each structure is this frame's and is deleted before the
        // block ends.
        let (spin_return, after_spin_init, previous_spin, after_set_spin, ex_return, after_ex) = unsafe {
            let mut with_spin = win32::CriticalSection::default();
            let spin_return = win32::InitializeCriticalSectionAndSpinCount(&mut with_spin, 2000);
            let after_spin_init = with_spin;
            let previous = win32::SetCriticalSectionSpinCount(&mut with_spin, 4000);
            let after_set = with_spin;
            win32::DeleteCriticalSection(&mut with_spin);

            let mut with_flags = win32::CriticalSection::default();
            let ex_return = win32::InitializeCriticalSectionEx(&mut with_flags, 1234, 0x0100_0000);
            let after_ex = with_flags;
            win32::DeleteCriticalSection(&mut with_flags);
            (
                spin_return,
                after_spin_init,
                previous,
                after_set,
                ex_return,
                after_ex,
            )
        };

        assert_eq!(spin_return, 1, "the host reports success");
        assert_eq!(ex_return, 1, "and so does its ...Ex form");
        assert_eq!(
            after_spin_init.spin_count, 2000,
            "a non-zero spin count is stored unaltered"
        );
        assert_eq!(
            after_ex.spin_count,
            0x0100_0000 | 1234,
            "and the caller's flags occupy the top eight bits"
        );
        assert_eq!(
            previous_spin, 2000,
            "SetCriticalSectionSpinCount reports the previous count without the flag bits"
        );
        assert_eq!(
            after_set_spin.spin_count, 4000,
            "and stores the new one, keeping them"
        );

        let mut executor = executor_with_thread_id();
        let returned = call_api(
            &mut executor,
            "InitializeCriticalSectionAndSpinCount",
            vec![
                ArgumentType::Pointer(CRITICAL_SECTION),
                ArgumentType::Integer(2000),
            ],
        )
        .unwrap();
        assert_eq!(
            returned, spin_return as u64,
            "43 binaries branch on this BOOL; a handler that left RAX alone would send them down \
             an initialisation-failed path on whatever the caller had there"
        );
        assert_eq!(
            read_critical_section(&executor, CRITICAL_SECTION).spin_count,
            after_spin_init.spin_count
        );

        let previous = call_api(
            &mut executor,
            "SetCriticalSectionSpinCount",
            vec![
                ArgumentType::Pointer(CRITICAL_SECTION),
                ArgumentType::Integer(4000),
            ],
        )
        .unwrap();
        assert_eq!(previous, u64::from(previous_spin));
        assert_eq!(
            read_critical_section(&executor, CRITICAL_SECTION).spin_count,
            after_set_spin.spin_count
        );

        let returned = call_api(
            &mut executor,
            "InitializeCriticalSectionEx",
            vec![
                ArgumentType::Pointer(CRITICAL_SECTION),
                ArgumentType::Integer(1234),
                ArgumentType::Integer(0x0100_0000),
            ],
        )
        .unwrap();
        assert_eq!(returned, ex_return as u64);
        assert_eq!(
            read_critical_section(&executor, CRITICAL_SECTION).spin_count,
            after_ex.spin_count,
            "the flags/count split is measured, not assumed"
        );
    }

    #[test]
    fn a_deleted_section_is_zeroed_and_can_be_initialised_again() {
        // 82 binaries call DeleteCriticalSection and pair it with a
        // re-Initialize, which is why a no-op is wrong: the structure would
        // keep whatever the dump left in it.
        // SAFETY: this frame's structure throughout.
        let (deleted, reinitialised) = unsafe {
            let mut section = win32::CriticalSection::default();
            win32::InitializeCriticalSection(&mut section);
            win32::EnterCriticalSection(&mut section);
            win32::LeaveCriticalSection(&mut section);
            win32::DeleteCriticalSection(&mut section);
            let deleted = section;
            win32::InitializeCriticalSection(&mut section);
            let reinitialised = section;
            win32::DeleteCriticalSection(&mut section);
            (deleted, reinitialised)
        };
        assert_eq!(
            deleted,
            win32::CriticalSection::default(),
            "the host zeroes every field"
        );

        let mut executor = executor_with_thread_id();
        write_critical_section(
            &mut executor,
            CRITICAL_SECTION,
            win32::CriticalSection {
                debug_info: 0xDEAD,
                lock_count: 7,
                recursion_count: 9,
                owning_thread: FOREIGN_THREAD_ID,
                lock_semaphore: 0xBEEF,
                spin_count: 0xFEED,
            },
        );
        lock_call(&mut executor, "DeleteCriticalSection", CRITICAL_SECTION);
        assert_eq!(
            read_critical_section(&executor, CRITICAL_SECTION),
            win32::CriticalSection::default(),
            "and so must the shim, over whatever the dump had there"
        );
        let (_, after) = lock_call(&mut executor, "InitializeCriticalSection", CRITICAL_SECTION);
        assert_eq!(
            after.comparable(),
            reinitialised.comparable(),
            "and a re-initialise must work on the zeroed structure"
        );
    }

    #[test]
    fn the_rtl_lock_forms_return_status_success_where_the_kernel32_forms_return_true() {
        // The collision this pins: STATUS_SUCCESS is 0 and TRUE is 1, and both
        // conventions appear on the same structure. A guest writing
        // `if (RtlEnterCriticalSection(cs))` reads the opposite of a guest
        // writing `if (InitializeCriticalSectionEx(...))`.
        type Unary = extern "system" fn(*mut win32::CriticalSection) -> u32;
        type Binary = extern "system" fn(*mut win32::CriticalSection, u32) -> u32;

        // SAFETY: the documented signatures, resolved by name from ntdll.
        let (init, enter, leave, delete, try_enter, init_spin) = unsafe {
            (
                std::mem::transmute::<*mut u8, Unary>(ntdll_export(
                    c"RtlInitializeCriticalSection",
                )),
                std::mem::transmute::<*mut u8, Unary>(ntdll_export(c"RtlEnterCriticalSection")),
                std::mem::transmute::<*mut u8, Unary>(ntdll_export(c"RtlLeaveCriticalSection")),
                std::mem::transmute::<*mut u8, Unary>(ntdll_export(c"RtlDeleteCriticalSection")),
                std::mem::transmute::<*mut u8, Unary>(ntdll_export(c"RtlTryEnterCriticalSection")),
                std::mem::transmute::<*mut u8, Binary>(ntdll_export(
                    c"RtlInitializeCriticalSectionAndSpinCount",
                )),
            )
        };

        let mut section = win32::CriticalSection::default();
        let host_init = init(&mut section);
        let host_enter = enter(&mut section);
        let host_try = try_enter(&mut section);
        let host_leave = leave(&mut section);
        leave(&mut section);
        leave(&mut section);
        let host_delete = delete(&mut section);
        let mut second = win32::CriticalSection::default();
        let host_init_spin = init_spin(&mut second, 2000);
        delete(&mut second);

        assert_eq!(host_init, 0, "RtlInitializeCriticalSection is an NTSTATUS");
        assert_eq!(host_enter, 0);
        assert_eq!(host_leave, 0);
        assert_eq!(host_delete, 0);
        assert_eq!(host_init_spin, 0);
        assert_eq!(
            host_try, 1,
            "RtlTryEnterCriticalSection is the one form that really is a BOOLEAN"
        );

        let mut executor = executor_with_thread_id();
        for (name, expected) in [
            ("RtlInitializeCriticalSection", host_init),
            ("RtlEnterCriticalSection", host_enter),
            ("RtlTryEnterCriticalSection", host_try),
            ("RtlLeaveCriticalSection", host_leave),
            ("RtlLeaveCriticalSection", host_leave),
            ("RtlDeleteCriticalSection", host_delete),
        ] {
            let (answer, _) = lock_call(&mut executor, name, CRITICAL_SECTION);
            assert_eq!(
                answer,
                u64::from(expected),
                "`{name}` must return what ntdll's own returns"
            );
        }
        let answer = call_api(
            &mut executor,
            "RtlInitializeCriticalSectionAndSpinCount",
            vec![
                ArgumentType::Pointer(CRITICAL_SECTION),
                ArgumentType::Integer(2000),
            ],
        )
        .unwrap();
        assert_eq!(answer, u64::from(host_init_spin));
    }

    // =======================================================================
    // SRW locks
    // =======================================================================

    /// The `SRWLOCK` word the guest cases operate on.
    const SRW_LOCK: u64 = DATA + 0x280;

    #[test]
    fn the_srw_word_takes_the_values_the_host_writes_into_it() {
        let mut host = 0xdead_beefu64;
        // SAFETY: the word is this frame's and every acquire is released.
        let host_words = unsafe {
            let mut words = Vec::new();
            win32::InitializeSRWLock(&mut host);
            words.push(("initialise", host));
            win32::AcquireSRWLockExclusive(&mut host);
            words.push(("acquire exclusive", host));
            win32::ReleaseSRWLockExclusive(&mut host);
            words.push(("release exclusive", host));
            win32::AcquireSRWLockShared(&mut host);
            words.push(("acquire shared", host));
            win32::AcquireSRWLockShared(&mut host);
            words.push(("acquire shared again", host));
            win32::AcquireSRWLockShared(&mut host);
            words.push(("acquire shared a third time", host));
            win32::ReleaseSRWLockShared(&mut host);
            words.push(("release shared", host));
            win32::ReleaseSRWLockShared(&mut host);
            words.push(("release shared again", host));
            win32::ReleaseSRWLockShared(&mut host);
            words.push(("release the last shared", host));
            words
        };

        let mut executor = executor();
        executor
            .vm_context
            .engine
            .memory
            .write_u64(SRW_LOCK, 0xdead_beef)
            .unwrap();
        let names = [
            "InitializeSRWLock",
            "AcquireSRWLockExclusive",
            "ReleaseSRWLockExclusive",
            "AcquireSRWLockShared",
            "AcquireSRWLockShared",
            "AcquireSRWLockShared",
            "ReleaseSRWLockShared",
            "ReleaseSRWLockShared",
            "ReleaseSRWLockShared",
        ];
        for (name, (label, expected)) in names.iter().zip(host_words.iter()) {
            call_api(&mut executor, name, vec![ArgumentType::Pointer(SRW_LOCK)])
                .unwrap_or_else(|error| panic!("`{name}` failed on the emulated side: {error}"));
            let word = guest_u64(&executor, SRW_LOCK);
            assert_eq!(
                word, *expected,
                "after `{label}` the host's SRWLOCK word is {expected:#x} and the shim's is \
                 {word:#x}. It is one pointer-sized field a guest can read directly, so the \
                 encoding is not an implementation detail"
            );
        }
    }

    #[test]
    fn the_try_acquire_forms_answer_what_the_host_answers_in_every_state_it_can_reach() {
        let mut host = 0u64;
        // SAFETY: each acquisition is released before the block ends.
        let host_answers = unsafe {
            win32::InitializeSRWLock(&mut host);
            let exclusive_when_free = win32::TryAcquireSRWLockExclusive(&mut host);
            let exclusive_when_held = win32::TryAcquireSRWLockExclusive(&mut host);
            let shared_when_exclusive = win32::TryAcquireSRWLockShared(&mut host);
            win32::ReleaseSRWLockExclusive(&mut host);
            let shared_when_free = win32::TryAcquireSRWLockShared(&mut host);
            let shared_when_shared = win32::TryAcquireSRWLockShared(&mut host);
            let exclusive_when_shared = win32::TryAcquireSRWLockExclusive(&mut host);
            win32::ReleaseSRWLockShared(&mut host);
            win32::ReleaseSRWLockShared(&mut host);
            [
                ("TryAcquireSRWLockExclusive", exclusive_when_free, "free"),
                (
                    "TryAcquireSRWLockExclusive",
                    exclusive_when_held,
                    "held exclusively",
                ),
                (
                    "TryAcquireSRWLockShared",
                    shared_when_exclusive,
                    "held exclusively",
                ),
                ("ReleaseSRWLockExclusive", 0, "held exclusively"),
                ("TryAcquireSRWLockShared", shared_when_free, "free"),
                ("TryAcquireSRWLockShared", shared_when_shared, "held shared"),
                (
                    "TryAcquireSRWLockExclusive",
                    exclusive_when_shared,
                    "held shared",
                ),
            ]
        };

        let mut executor = executor();
        call_api(
            &mut executor,
            "InitializeSRWLock",
            vec![ArgumentType::Pointer(SRW_LOCK)],
        )
        .unwrap();
        for (name, expected, state) in host_answers {
            let answer = call_api(&mut executor, name, vec![ArgumentType::Pointer(SRW_LOCK)])
                .unwrap_or_else(|error| panic!("`{name}` failed on the emulated side: {error}"));
            if name.starts_with("Try") {
                assert_eq!(
                    answer,
                    u64::from(expected),
                    "`{name}` on a lock that is {state}: the host answers {expected}"
                );
            }
        }
    }

    #[test]
    fn an_srw_word_this_environment_cannot_have_produced_is_refused_rather_than_decoded() {
        // ntdll parks a wait-block pointer in the word while threads queue. A
        // dump can contain one; nothing here can, and guessing which reader
        // count it encodes would be a fabrication.
        let mut executor = executor();
        executor
            .vm_context
            .engine
            .memory
            .write_u64(SRW_LOCK, 0x1234_5678_9abc_def0)
            .unwrap();
        let error = call_api(
            &mut executor,
            "TryAcquireSRWLockShared",
            vec![ArgumentType::Pointer(SRW_LOCK)],
        )
        .expect_err("a wait-block word has no reader count to report")
        .to_string();
        assert!(
            error.contains("wait-block"),
            "the refusal must say what the word is, but said: {error}"
        );
    }

    #[test]
    fn initialize_slist_head_leaves_the_sixteen_bytes_the_host_leaves() {
        let mut host = [0xAAu8; 16];
        // SAFETY: a 16-byte buffer this frame owns, which the call only writes.
        unsafe { win32::InitializeSListHead(host.as_mut_ptr()) };

        let mut executor = executor();
        executor
            .vm_context
            .engine
            .memory
            .write(SRW_LOCK, &[0xAAu8; 16])
            .unwrap();
        call_api(
            &mut executor,
            "InitializeSListHead",
            vec![ArgumentType::Pointer(SRW_LOCK)],
        )
        .unwrap();
        let mut guest = [0u8; 16];
        executor
            .vm_context
            .engine
            .memory
            .read(SRW_LOCK, &mut guest)
            .unwrap();
        assert_eq!(
            guest, host,
            "the empty SLIST_HEADER encoding is what the host writes, byte for byte"
        );
    }

    /// The header and the entries are at one address on both sides in turn, so
    /// the host's pointers are compared as offsets from the header.
    #[test]
    fn an_interlocked_list_changes_as_the_hosts_does() {
        #[repr(align(16))]
        struct List([u8; 64]);
        let mut host = List([0; 64]);
        let base = host.0.as_mut_ptr();
        let mut executor = executor();
        let memory = &mut executor.vm_context.engine.memory;
        memory.write(SRW_LOCK, &[0; 64]).unwrap();
        let relative = |value: u64, base: u64| if value == 0 { 0 } else { value - base };
        for (step, entry) in [(0, 16), (0, 32), (3, 0), (1, 0), (0, 48), (2, 0), (1, 0)] {
            let entry_at = base.wrapping_add(entry);
            // SAFETY: the header and its entries are this frame's, aligned to 16.
            let (name, returned) = unsafe {
                match step {
                    0 => (
                        "InterlockedPushEntrySList",
                        win32::InterlockedPushEntrySList(base, entry_at),
                    ),
                    1 => (
                        "InterlockedPopEntrySList",
                        win32::InterlockedPopEntrySList(base),
                    ),
                    2 => ("InterlockedFlushSList", win32::InterlockedFlushSList(base)),
                    _ => ("QueryDepthSList", u64::from(win32::QueryDepthSList(base))),
                }
            };
            let mut args = vec![ArgumentType::Pointer(SRW_LOCK)];
            if step == 0 {
                args.push(ArgumentType::Pointer(SRW_LOCK + entry as u64));
            }
            let guest = call_api(&mut executor, name, args).unwrap();
            if step == 3 {
                assert_eq!(guest, returned);
            } else {
                assert_eq!(relative(guest, SRW_LOCK), relative(returned, base as u64));
            }
            // SAFETY: the 16 bytes are this frame's.
            let words = unsafe { base.cast::<[u64; 2]>().read() };
            assert_eq!(guest_u64(&executor, SRW_LOCK), words[0], "{name}");
            let first = guest_u64(&executor, SRW_LOCK + 8);
            assert_eq!(relative(first, SRW_LOCK), relative(words[1], base as u64));
        }
    }

    // =======================================================================
    // Fibre-local storage
    // =======================================================================

    /// An FLS index far above anything a CRT has claimed and still inside the
    /// range the host accepts, so writing it cannot disturb this test
    /// process's own state.
    ///
    /// The first version of this constant was 60,000, chosen because a probe
    /// that stopped at index 305 had concluded the host performed no range
    /// check at all. The case below failed on its first run. That is the
    /// method working, and the reason it is worth the trouble.
    const SPARE_FLS_INDEX: u32 = 4_000;

    /// Call an FLS shim and report `(returned, last error)` — the pair the
    /// host's answer is, since half of what these functions communicate is in
    /// the error code.
    fn guest_fls(
        executor: &mut FunctionExecutor<'_>,
        name: &str,
        args: Vec<ArgumentType>,
    ) -> (u64, u32) {
        executor
            .vm_context
            .engine
            .memory
            .write_u32(TEB + TEB_LAST_ERROR_OFFSET, LAST_ERROR_SENTINEL)
            .unwrap();
        let returned = call_api(executor, name, args)
            .unwrap_or_else(|error| panic!("`{name}` failed on the emulated side: {error}"));
        (returned, guest_u32(executor, TEB + TEB_LAST_ERROR_OFFSET))
    }

    /// The same, for the host: set the sentinel, call, read both back.
    fn host_with_last_error(call: impl FnOnce() -> u64) -> (u64, u32) {
        // SAFETY: the sentinel write and the error read go through the
        // documented API and touch only this thread's TEB field.
        unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let returned = call();
            (returned, win32::GetLastError())
        }
    }

    #[test]
    fn fls_refuses_index_zero_with_the_error_the_host_sets_and_accepts_every_other() {
        // Index 0 being invalid is not in the documentation; it was measured.
        // So was the absence of any upper bound.
        // SAFETY: every call below is a documented FLS entry point; the
        // indices touched are 0 (rejected) and one far above any the CRT of
        // this process has claimed.
        let host_get_zero = host_with_last_error(|| unsafe { win32::FlsGetValue(0) } as u64);
        let host_set_zero =
            host_with_last_error(|| unsafe { win32::FlsSetValue(0, 7 as *mut u8) } as u64);
        let host_free_zero = host_with_last_error(|| unsafe { win32::FlsFree(0) } as u64);
        let host_set_spare = host_with_last_error(|| unsafe {
            win32::FlsSetValue(SPARE_FLS_INDEX, 0x1234_5678 as *mut u8)
        } as u64);
        let host_get_spare =
            host_with_last_error(|| unsafe { win32::FlsGetValue(SPARE_FLS_INDEX) } as u64);
        let host_free_spare =
            host_with_last_error(|| unsafe { win32::FlsFree(SPARE_FLS_INDEX) } as u64);

        assert_eq!(
            host_get_zero,
            (0, 87),
            "the host rejects FLS index 0 with ERROR_INVALID_PARAMETER"
        );
        assert_eq!(host_set_zero, (0, 87));
        assert_eq!(host_free_zero, (0, 87));
        assert_eq!(
            host_set_spare.0, 1,
            "and accepts an index far above the SDK's FLS_MAXIMUM_AVAILABLE of 128, which is not \
             the bound it enforces"
        );
        assert_eq!(
            host_set_spare.1, LAST_ERROR_SENTINEL,
            "FlsSetValue leaves the last error alone on success"
        );
        assert_eq!(
            host_get_spare,
            (0x1234_5678, 0),
            "while FlsGetValue writes ERROR_SUCCESS on the path that succeeded — the two are \
             different, and both were measured"
        );
        assert_eq!(
            host_free_spare,
            (0, 87),
            "and FlsFree is the one call that consults the allocation bitmap"
        );

        let mut executor = executor();
        assert_eq!(
            guest_fls(&mut executor, "FlsGetValue", vec![ArgumentType::Integer(0)]),
            host_get_zero
        );
        assert_eq!(
            guest_fls(
                &mut executor,
                "FlsSetValue",
                vec![ArgumentType::Integer(0), ArgumentType::Integer(7)]
            ),
            host_set_zero
        );
        assert_eq!(
            guest_fls(&mut executor, "FlsFree", vec![ArgumentType::Integer(0)]),
            host_free_zero
        );
        assert_eq!(
            guest_fls(
                &mut executor,
                "FlsSetValue",
                vec![
                    ArgumentType::Integer(u64::from(SPARE_FLS_INDEX)),
                    ArgumentType::Integer(0x1234_5678)
                ]
            ),
            host_set_spare
        );
        assert_eq!(
            guest_fls(
                &mut executor,
                "FlsGetValue",
                vec![ArgumentType::Integer(u64::from(SPARE_FLS_INDEX))]
            ),
            host_get_spare
        );
        assert_eq!(
            guest_fls(
                &mut executor,
                "FlsFree",
                vec![ArgumentType::Integer(u64::from(SPARE_FLS_INDEX))]
            ),
            host_free_spare
        );
    }

    #[test]
    fn the_fls_index_ceiling_is_bisected_on_the_host_rather_than_read_out_of_a_header() {
        // The SDK declares FLS_MAXIMUM_AVAILABLE as 128 and ntdll enforces
        // something else entirely. Rather than pick either, the boundary is
        // found on this host, this run, by the same bisection that found it in
        // the first place — so a Windows build that moves it says so.
        let accepted = |index: u32| {
            // SAFETY: a read of an FLS slot; out of range it merely reports
            // ERROR_INVALID_PARAMETER.
            unsafe {
                win32::SetLastError(LAST_ERROR_SENTINEL);
                let _ = win32::FlsGetValue(index);
                win32::GetLastError() != 87
            }
        };
        let mut low = 1u32;
        let mut high = 1u32 << 20;
        assert!(accepted(low), "index 1 must be usable");
        assert!(!accepted(high), "a million indices cannot all be usable");
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            if accepted(middle) {
                low = middle;
            } else {
                high = middle;
            }
        }
        assert_eq!(
            high,
            rdex::winapi::fls::FLS_MAXIMUM_AVAILABLE,
            "this host accepts FLS indices up to {low} and rejects {high}; the shim's ceiling is \
             {}",
            rdex::winapi::fls::FLS_MAXIMUM_AVAILABLE
        );

        // And the shim agrees on both sides of it, through the trampoline.
        let mut executor = executor();
        for (index, expected) in [(low, false), (high, true), (high + 1, true)] {
            let (_, error) = guest_fls(
                &mut executor,
                "FlsGetValue",
                vec![ArgumentType::Integer(u64::from(index))],
            );
            assert_eq!(
                error == 87,
                expected,
                "FlsGetValue({index}) — the host {} it",
                if expected { "rejects" } else { "accepts" }
            );
        }
    }

    #[test]
    fn an_allocated_fls_slot_frees_once_and_refuses_the_second_time_as_the_host_does() {
        // SAFETY: the index came from this process's own FlsAlloc and is
        // freed here; nothing else refers to it.
        let allocated =
            host_with_last_error(|| unsafe { u64::from(win32::FlsAlloc(core::ptr::null_mut())) });
        assert_ne!(
            allocated.0, 0xFFFF_FFFF,
            "this process cannot allocate an FLS index, so it cannot be the reference"
        );
        let index = allocated.0 as u32;
        let host_first = host_with_last_error(|| unsafe { win32::FlsFree(index) } as u64);
        let host_second = host_with_last_error(|| unsafe { win32::FlsFree(index) } as u64);
        let host_after = host_with_last_error(|| unsafe { win32::FlsGetValue(index) } as u64);
        assert_eq!(host_first, (1, LAST_ERROR_SENTINEL));
        assert_eq!(host_second, (0, 87));
        assert_eq!(
            host_after.1, 0,
            "a freed index still reads — only FlsFree consults the bitmap"
        );

        let mut executor = executor();
        let (guest_index, _) = guest_fls(&mut executor, "FlsAlloc", vec![ArgumentType::Integer(0)]);
        assert_ne!(guest_index, 0xFFFF_FFFF);
        assert_ne!(
            guest_index, 0,
            "FlsAlloc must never hand out the index the accessors reject"
        );
        // *Which* index an allocator picks is policy — the host's first is 5
        // in a CRT process because the CRT took 1-4 — and is not compared, the
        // same call this file already makes about TlsAlloc.
        assert_eq!(
            guest_fls(
                &mut executor,
                "FlsFree",
                vec![ArgumentType::Integer(guest_index)]
            ),
            host_first
        );
        assert_eq!(
            guest_fls(
                &mut executor,
                "FlsFree",
                vec![ArgumentType::Integer(guest_index)]
            ),
            host_second
        );
        assert_eq!(
            guest_fls(
                &mut executor,
                "FlsGetValue",
                vec![ArgumentType::Integer(guest_index)]
            )
            .1,
            host_after.1
        );
    }

    #[test]
    fn freeing_a_slot_whose_destructor_cannot_be_run_ends_the_run() {
        // There is no code at the destructor's address.
        let mut executor = executor();
        let (index, _) = guest_fls(
            &mut executor,
            "FlsAlloc",
            vec![ArgumentType::Integer(0x1_4000_1000)],
        );
        guest_fls(
            &mut executor,
            "FlsSetValue",
            vec![
                ArgumentType::Integer(index),
                ArgumentType::Integer(0xDEAD_BEEF),
            ],
        );
        let error = call_api(&mut executor, "FlsFree", vec![ArgumentType::Integer(index)])
            .expect_err("a destructor that cannot be run must not be silently skipped")
            .to_string();
        assert!(
            error.contains("0x140001000"),
            "the refusal must name the callback, but said: {error}"
        );
    }

    // =======================================================================
    // NTSTATUS translation and the two last-error names
    // =======================================================================

    /// This host's `RtlNtStatusToDosError`.
    fn host_nt_status_to_dos_error(status: u32) -> u32 {
        // SAFETY: a pure function of its argument, with the documented
        // signature.
        let translate: extern "system" fn(u32) -> u32 = unsafe {
            std::mem::transmute::<*mut u8, extern "system" fn(u32) -> u32>(ntdll_export(
                c"RtlNtStatusToDosError",
            ))
        };
        translate(status)
    }

    #[test]
    fn every_row_of_the_shipped_status_table_is_what_this_hosts_ntdll_answers() {
        // The table was produced by sweeping a live ntdll. This walks it back
        // row by row, so a Windows build that disagrees names the status and
        // both answers rather than leaving the file quietly wrong.
        let mut disagreements = Vec::new();
        for &(status, expected) in ntstatus::TABLE.iter() {
            let actual = host_nt_status_to_dos_error(status);
            if actual != expected {
                disagreements.push((status, expected, actual));
            }
        }
        assert!(
            disagreements.is_empty(),
            "{} of {} shipped rows disagree with this host's ntdll; the first five are \
             (status, shipped, host) {:x?}",
            disagreements.len(),
            ntstatus::TABLE.len(),
            &disagreements[..disagreements.len().min(5)]
        );
    }

    #[test]
    fn the_status_shim_is_never_confidently_wrong_and_reports_how_much_it_does_not_know() {
        // One-way, over far more of the status space than the table was swept
        // over: either the shim agrees with ntdll exactly, or it answers
        // ERROR_MR_MID_NOT_FOUND — ntdll's own "I have no row for this". It
        // may never answer some third thing.
        let mut agreed = 0usize;
        let mut unknown_to_the_shim = 0usize;
        for high in [0x0000u32, 0x4000, 0x8000, 0xC000, 0xC001, 0xC002, 0xC004] {
            for low in 0..0x400u32 {
                let status = (high << 16) | low;
                let host = host_nt_status_to_dos_error(status);
                let shim = ntstatus::to_dos_error(status);
                if shim == host {
                    agreed += 1;
                } else {
                    assert_eq!(
                        shim,
                        ntstatus::ERROR_MR_MID_NOT_FOUND,
                        "{status:#010x}: ntdll says {host} and the shim says {shim}, which is \
                         neither agreement nor the documented 'no mapping' answer"
                    );
                    unknown_to_the_shim += 1;
                }
            }
        }
        assert!(
            agreed >= ntstatus::TABLE.len(),
            "the sweep agreed on {agreed} statuses, fewer than the {} rows the table ships, so \
             the table is not being consulted",
            ntstatus::TABLE.len()
        );
        eprintln!(
            "RtlNtStatusToDosError: agreed with ntdll on {agreed} statuses; {unknown_to_the_shim} \
             more are mapped by ntdll and answered ERROR_MR_MID_NOT_FOUND here — the gap the \
             swept ranges leave, closed by widening COVERED_RANGES"
        );
    }

    #[test]
    fn the_status_shim_answers_through_the_trampoline_what_the_table_says() {
        let mut executor = executor();
        for status in [
            0x0000_0000u32,
            0x0000_0103,
            0xC000_0005,
            0xC000_0135,
            0xDEAD_BEEF,
        ] {
            let answer = call_api(
                &mut executor,
                "RtlNtStatusToDosError",
                vec![ArgumentType::Integer(u64::from(status))],
            )
            .unwrap();
            assert_eq!(
                answer,
                u64::from(host_nt_status_to_dos_error(status))
                    .min(u64::from(ntstatus::to_dos_error(status))),
                "the guest-visible answer for {status:#010x}"
            );
            assert_eq!(answer, u64::from(ntstatus::to_dos_error(status)));
        }
    }

    #[test]
    fn the_two_last_error_names_are_the_same_teb_field() {
        // `RtlSetLastWin32Error` is ntdll's own SetLastError, and 1,114 entry
        // points reach it at depth 0 — second only to SetLastError itself.
        type Setter = extern "system" fn(u32);
        type Getter = extern "system" fn() -> u32;
        // SAFETY: the documented signatures, resolved by name from ntdll.
        let (rtl_set, rtl_get): (Setter, Getter) = unsafe {
            (
                std::mem::transmute::<*mut u8, Setter>(ntdll_export(c"RtlSetLastWin32Error")),
                std::mem::transmute::<*mut u8, Getter>(ntdll_export(c"RtlGetLastWin32Error")),
            )
        };
        // SAFETY: this thread's own last-error field, through documented APIs.
        unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            assert_eq!(rtl_get(), LAST_ERROR_SENTINEL, "one field, two readers");
            rtl_set(0x1234);
            assert_eq!(win32::GetLastError(), 0x1234, "one field, two writers");
        }

        let mut executor = executor();
        call_api(
            &mut executor,
            "RtlSetLastWin32Error",
            vec![ArgumentType::Integer(0x1234)],
        )
        .unwrap();
        assert_eq!(
            guest_u32(&executor, TEB + TEB_LAST_ERROR_OFFSET),
            0x1234,
            "the shim must write the TEB field rather than a private one, because a great deal \
             of code reads gs:[0x68] inline"
        );
        assert_eq!(
            call_api(&mut executor, "GetLastError", vec![]).unwrap(),
            0x1234
        );
        call_api(
            &mut executor,
            "SetLastError",
            vec![ArgumentType::Integer(u64::from(LAST_ERROR_SENTINEL))],
        )
        .unwrap();
        assert_eq!(
            call_api(&mut executor, "RtlGetLastWin32Error", vec![]).unwrap(),
            u64::from(LAST_ERROR_SENTINEL)
        );
    }

    // =======================================================================
    // The CRT memory and string block
    // =======================================================================

    /// Where the CRT cases put their buffers, clear of everything else the
    /// fixture maps.
    const BUFFER_A: u64 = PROTECT + 0x1000;
    const BUFFER_B: u64 = PROTECT + 0x1100;

    #[test]
    fn memset_memcpy_and_memmove_move_the_bytes_the_host_moves_and_return_the_destination() {
        let seed: Vec<u8> = (0..64u8).collect();
        let mut executor = executor();

        // memset
        let mut host = seed.clone();
        // SAFETY: 40 bytes inside a 64-byte buffer this frame owns.
        let host_return = unsafe { crt::memset(host.as_mut_ptr().cast(), 0xAB, 40) };
        assert_eq!(
            host_return,
            host.as_mut_ptr().cast(),
            "the host's memset returns its destination"
        );
        executor
            .vm_context
            .engine
            .memory
            .write(BUFFER_A, &seed)
            .unwrap();
        let returned = call_api(
            &mut executor,
            "memset",
            vec![
                ArgumentType::Pointer(BUFFER_A),
                ArgumentType::Integer(0xAB),
                ArgumentType::Integer(40),
            ],
        )
        .unwrap();
        assert_eq!(returned, BUFFER_A);
        assert_eq!(guest_bytes(&executor, BUFFER_A, 64), host);

        // memcpy, two disjoint windows of the same buffer
        let mut host = seed.clone();
        // SAFETY: source and destination are disjoint 16-byte windows.
        let host_return =
            unsafe { crt::memcpy(host.as_mut_ptr().cast(), host.as_ptr().add(32).cast(), 16) };
        assert_eq!(host_return, host.as_mut_ptr().cast());
        executor
            .vm_context
            .engine
            .memory
            .write(BUFFER_A, &seed)
            .unwrap();
        let returned = call_api(
            &mut executor,
            "memcpy",
            vec![
                ArgumentType::Pointer(BUFFER_A),
                ArgumentType::Pointer(BUFFER_A + 32),
                ArgumentType::Integer(16),
            ],
        )
        .unwrap();
        assert_eq!(returned, BUFFER_A);
        assert_eq!(guest_bytes(&executor, BUFFER_A, 64), host);

        // memmove, overlapping upwards — the direction a forward copy gets
        // wrong, and the reason memmove is not memcpy.
        let mut host = seed.clone();
        // SAFETY: both windows are inside the buffer and memmove is defined
        // for overlap.
        let host_return =
            unsafe { crt::memmove(host.as_mut_ptr().add(8).cast(), host.as_ptr().cast(), 32) };
        assert_eq!(host_return, unsafe { host.as_mut_ptr().add(8).cast() });
        executor
            .vm_context
            .engine
            .memory
            .write(BUFFER_A, &seed)
            .unwrap();
        let returned = call_api(
            &mut executor,
            "memmove",
            vec![
                ArgumentType::Pointer(BUFFER_A + 8),
                ArgumentType::Pointer(BUFFER_A),
                ArgumentType::Integer(32),
            ],
        )
        .unwrap();
        assert_eq!(returned, BUFFER_A + 8);
        assert_eq!(
            guest_bytes(&executor, BUFFER_A, 64),
            host,
            "an overlapping move upwards has to copy high addresses first"
        );

        // memmove, overlapping downwards
        let mut host = seed.clone();
        // SAFETY: as above.
        unsafe { crt::memmove(host.as_mut_ptr().cast(), host.as_ptr().add(8).cast(), 32) };
        executor
            .vm_context
            .engine
            .memory
            .write(BUFFER_A, &seed)
            .unwrap();
        call_api(
            &mut executor,
            "memmove",
            vec![
                ArgumentType::Pointer(BUFFER_A),
                ArgumentType::Pointer(BUFFER_A + 8),
                ArgumentType::Integer(32),
            ],
        )
        .unwrap();
        assert_eq!(guest_bytes(&executor, BUFFER_A, 64), host);
    }

    /// The whole `PROTECT` window, named when one byte of it is not what the
    /// host left in its own copy.
    ///
    /// `assert_eq!` on two 8,192-byte vectors prints both of them and says
    /// nothing about *where* they parted; the address and the count are the
    /// two facts that distinguish "the splitter dropped a chunk" from "the
    /// copy went the wrong way round".
    fn agree_with_host(executor: &FunctionExecutor<'_>, host: &[u8], what: &str) {
        let guest = guest_bytes(executor, PROTECT, host.len());
        let Some(index) = (0..host.len()).find(|index| guest[*index] != host[*index]) else {
            return;
        };
        let wrong = (index..host.len())
            .filter(|index| guest[*index] != host[*index])
            .count();
        panic!(
            "{what}: the guest's {:#x} holds {:#04x} where the host's CRT left {:#04x}, and {} of the {} bytes in the window disagree",
            PROTECT + index as u64,
            guest[index],
            host[index],
            wrong,
            host.len()
        );
    }

    /// The `PROTECT` window is two pages, and every buffer below is placed so
    /// that it crosses the boundary between them.
    ///
    /// The host has no page boundary to cross — it is one heap buffer — which
    /// is exactly what makes it the reference: whatever `rdex` does about the
    /// seam, the bytes either side of it must be the ones a flat `memset` left.
    #[test]
    fn the_crt_block_moves_every_byte_of_a_buffer_that_crosses_a_guest_page_boundary() {
        const WINDOW: usize = 0x2000;
        // Offsets inside the window. The boundary is at 0x1000, and the
        // source and destination of each copy are given different distances
        // from it so that a split taken on the wrong pointer's phase shows up.
        const CROSSING: usize = 0x0F00;
        const LOW: usize = 0x0080;

        let seed: Vec<u8> = (0..WINDOW).map(|index| (index % 251) as u8).collect();
        let mut executor = executor();

        let reseed = |executor: &mut FunctionExecutor<'_>| {
            executor
                .vm_context
                .engine
                .memory
                .write(PROTECT, &seed)
                .unwrap();
        };

        // memset, 0x1000 bytes starting 0x100 below the boundary.
        let mut host = seed.clone();
        // SAFETY: the window is 0x2000 bytes and this writes [0xF00, 0x1F00).
        unsafe { crt::memset(host.as_mut_ptr().add(CROSSING).cast(), 0xAB, 0x1000) };
        reseed(&mut executor);
        let returned = call_api(
            &mut executor,
            "memset",
            vec![
                ArgumentType::Pointer(PROTECT + CROSSING as u64),
                ArgumentType::Integer(0xAB),
                ArgumentType::Integer(0x1000),
            ],
        )
        .unwrap();
        assert_eq!(returned, PROTECT + CROSSING as u64);
        agree_with_host(&executor, &host, "memset across a page boundary");

        // memcpy from a source in the low page to a destination that straddles
        // the boundary; the two windows are disjoint.
        let mut host = seed.clone();
        // SAFETY: [0x80, 0xE80) and [0xF00, 0x1D00) are disjoint and inside
        // the window.
        unsafe {
            crt::memcpy(
                host.as_mut_ptr().add(CROSSING).cast(),
                host.as_ptr().add(LOW).cast(),
                0x0E00,
            )
        };
        reseed(&mut executor);
        call_api(
            &mut executor,
            "memcpy",
            vec![
                ArgumentType::Pointer(PROTECT + CROSSING as u64),
                ArgumentType::Pointer(PROTECT + LOW as u64),
                ArgumentType::Integer(0x0E00),
            ],
        )
        .unwrap();
        agree_with_host(&executor, &host, "memcpy across a page boundary");

        // memmove upwards across the boundary — the direction that copies
        // high addresses first, so the boundary is met from above.
        let mut host = seed.clone();
        // SAFETY: both windows are inside the buffer and memmove is defined
        // for overlap.
        unsafe {
            crt::memmove(
                host.as_mut_ptr().add(CROSSING + 0x80).cast(),
                host.as_ptr().add(CROSSING).cast(),
                0x1000,
            )
        };
        reseed(&mut executor);
        call_api(
            &mut executor,
            "memmove",
            vec![
                ArgumentType::Pointer(PROTECT + (CROSSING + 0x80) as u64),
                ArgumentType::Pointer(PROTECT + CROSSING as u64),
                ArgumentType::Integer(0x1000),
            ],
        )
        .unwrap();
        agree_with_host(&executor, &host, "memmove upwards across a page boundary");

        // memmove downwards, which copies low addresses first.
        let mut host = seed.clone();
        // SAFETY: as above.
        unsafe {
            crt::memmove(
                host.as_mut_ptr().add(CROSSING - 0x80).cast(),
                host.as_ptr().add(CROSSING).cast(),
                0x1000,
            )
        };
        reseed(&mut executor);
        call_api(
            &mut executor,
            "memmove",
            vec![
                ArgumentType::Pointer(PROTECT + (CROSSING - 0x80) as u64),
                ArgumentType::Pointer(PROTECT + CROSSING as u64),
                ArgumentType::Integer(0x1000),
            ],
        )
        .unwrap();
        agree_with_host(&executor, &host, "memmove downwards across a page boundary");
    }

    #[test]
    fn memcmp_and_wcscmp_normalise_the_way_this_hosts_ucrt_does() {
        // The C standard permits any sign-correct value; this UCRT returns
        // -1/0/1 and compares unsigned. Both were measured rather than
        // assumed, and both are visible to a guest that stores the result.
        let byte_cases: [(&[u8], &[u8]); 6] = [
            (b"abc", b"abd"),
            (b"abd", b"abc"),
            (b"abc", b"abc"),
            (&[0x80], &[0x01]),
            (&[0x01], &[0x80]),
            (&[], &[]),
        ];
        let mut executor = executor();
        for (left, right) in byte_cases {
            let count = left.len();
            // SAFETY: both slices are at least `count` bytes long.
            let host = unsafe { crt::memcmp(left.as_ptr().cast(), right.as_ptr().cast(), count) };
            executor
                .vm_context
                .engine
                .memory
                .write(BUFFER_A, left)
                .unwrap();
            executor
                .vm_context
                .engine
                .memory
                .write(BUFFER_B, right)
                .unwrap();
            let guest = call_api(
                &mut executor,
                "memcmp",
                vec![
                    ArgumentType::Pointer(BUFFER_A),
                    ArgumentType::Pointer(BUFFER_B),
                    ArgumentType::Integer(count as u64),
                ],
            )
            .unwrap() as i64;
            assert_eq!(
                guest,
                i64::from(host),
                "memcmp({left:02x?}, {right:02x?}, {count})"
            );
        }

        for (left, right) in [
            ("abc", "abd"),
            ("abd", "abc"),
            ("abc", "abc"),
            ("ab", "abc"),
            ("abc", "ab"),
            ("Abc", "abc"),
            ("", ""),
        ] {
            // SAFETY: both are NUL-terminated by `wide`.
            let host = unsafe { crt::wcscmp(wide(left).as_ptr(), wide(right).as_ptr()) };
            write_wide(&mut executor, BUFFER_A, left);
            write_wide(&mut executor, BUFFER_B, right);
            let guest = call_api(
                &mut executor,
                "wcscmp",
                vec![
                    ArgumentType::Pointer(BUFFER_A),
                    ArgumentType::Pointer(BUFFER_B),
                ],
            )
            .unwrap() as i64;
            assert_eq!(guest, i64::from(host), "wcscmp({left:?}, {right:?})");
        }

        // The unsigned half, which a signed comparison of `wchar_t` gets
        // backwards: 0xFFFF sorts *above* 0x0001.
        // SAFETY: both arrays are NUL-terminated.
        let host = unsafe { crt::wcscmp([0xFFFFu16, 0].as_ptr(), [0x0001u16, 0].as_ptr()) };
        executor
            .vm_context
            .engine
            .memory
            .write(BUFFER_A, &[0xFF, 0xFF, 0x00, 0x00])
            .unwrap();
        executor
            .vm_context
            .engine
            .memory
            .write(BUFFER_B, &[0x01, 0x00, 0x00, 0x00])
            .unwrap();
        let guest = call_api(
            &mut executor,
            "wcscmp",
            vec![
                ArgumentType::Pointer(BUFFER_A),
                ArgumentType::Pointer(BUFFER_B),
            ],
        )
        .unwrap() as i64;
        assert_eq!(
            guest,
            i64::from(host),
            "wcscmp compares code units unsigned"
        );
    }

    #[test]
    fn memcpy_s_answers_and_zeroes_the_way_the_host_does() {
        // The host's constraint-violation path had to be *unlocked* to be
        // measured at all: with the default invalid-parameter handler the
        // probe process died on the first bad call, so a thread-local handler
        // that returns is installed for the duration. That is what makes this
        // comparison possible, and it is why the shipped shim returns a code
        // rather than trying to emulate an abort.
        let source: [u8; 4] = [1, 2, 3, 4];
        let cases: [(&str, u64, u64); 4] = [
            ("destination big enough", 8, 4),
            ("destination too small", 2, 4),
            ("count zero", 8, 0),
            ("destination much too small", 1, 4),
        ];

        // SAFETY: the handler is installed on this thread only and does
        // nothing but return; it is removed below.
        unsafe {
            crt::_set_thread_local_invalid_parameter_handler(Some(swallow_invalid_parameter))
        };
        let mut host_results = Vec::new();
        for (label, destination_size, count) in cases {
            let mut destination = [0xEEu8; 8];
            // SAFETY: `destination` is 8 bytes and `destination_size` never
            // exceeds that; the handler above keeps a violation from ending
            // the process.
            let code = unsafe {
                crt::memcpy_s(
                    destination.as_mut_ptr(),
                    destination_size as usize,
                    source.as_ptr(),
                    count as usize,
                )
            };
            host_results.push((label, code, destination));
        }
        // SAFETY: as above; a null source is a constraint violation, not a
        // dereference.
        let host_null_source = unsafe {
            let mut destination = [0xEEu8; 8];
            let code = crt::memcpy_s(destination.as_mut_ptr(), 8, core::ptr::null(), 4);
            (code, destination)
        };
        // SAFETY: as above; a null destination writes nothing.
        let host_null_destination =
            unsafe { crt::memcpy_s(core::ptr::null_mut(), 8, source.as_ptr(), 4) };
        // SAFETY: removing the handler this thread installed.
        unsafe { crt::_set_thread_local_invalid_parameter_handler(None) };

        assert_eq!(host_results[0].1, 0, "the host's success path returns 0");
        assert_ne!(
            host_results[1].1, 0,
            "and its too-small path returns an errno_t, which is the answer being copied"
        );

        let mut executor = executor();
        for ((label, host_code, host_destination), (_, destination_size, count)) in
            host_results.iter().zip(cases.iter())
        {
            executor
                .vm_context
                .engine
                .memory
                .write(BUFFER_A, &[0xEEu8; 8])
                .unwrap();
            executor
                .vm_context
                .engine
                .memory
                .write(BUFFER_B, &source)
                .unwrap();
            let code = call_api(
                &mut executor,
                "memcpy_s",
                vec![
                    ArgumentType::Pointer(BUFFER_A),
                    ArgumentType::Integer(*destination_size),
                    ArgumentType::Pointer(BUFFER_B),
                    ArgumentType::Integer(*count),
                ],
            )
            .unwrap();
            assert_eq!(code as i32, *host_code, "memcpy_s: {label}");
            assert_eq!(
                guest_bytes(&executor, BUFFER_A, 8),
                host_destination.to_vec(),
                "memcpy_s: {label} — the destination bytes, including the zeroing a violation \
                 does before it returns"
            );
        }

        executor
            .vm_context
            .engine
            .memory
            .write(BUFFER_A, &[0xEEu8; 8])
            .unwrap();
        let code = call_api(
            &mut executor,
            "memcpy_s",
            vec![
                ArgumentType::Pointer(BUFFER_A),
                ArgumentType::Integer(8),
                ArgumentType::Pointer(0),
                ArgumentType::Integer(4),
            ],
        )
        .unwrap();
        assert_eq!(code as i32, host_null_source.0, "memcpy_s: null source");
        assert_eq!(
            guest_bytes(&executor, BUFFER_A, 8),
            host_null_source.1.to_vec(),
            "a null source still zeroes the whole destination buffer"
        );

        let code = call_api(
            &mut executor,
            "memcpy_s",
            vec![
                ArgumentType::Pointer(0),
                ArgumentType::Integer(8),
                ArgumentType::Pointer(BUFFER_B),
                ArgumentType::Integer(4),
            ],
        )
        .unwrap();
        assert_eq!(
            code as i32, host_null_destination,
            "memcpy_s: a null destination, which has nothing to zero"
        );
    }

    // =======================================================================
    // Identity and feature probes
    // =======================================================================

    /// Every offset in the host's TEB holding `value`, rather than insisting
    /// on exactly one.
    ///
    /// [`find_u64_in_host_teb`] asserts uniqueness, which is right for a
    /// sentinel the test just wrote and wrong for a thread id: that is a real
    /// value the kernel may keep in more than one place. What is pinned here
    /// is that the offset the shim reads is *among* them.
    fn offsets_of_u64_in_host_teb(value: u64) -> Vec<usize> {
        (0..TEB_SEARCH_BYTES)
            .step_by(8)
            .filter(|&offset| host_teb_u64(offset) == value)
            .collect()
    }

    #[test]
    fn the_identity_shims_read_the_teb_fields_the_host_keeps_those_values_in() {
        // The same technique as the LastErrorValue and TlsSlots searches: ask
        // the host what its answer is, then find that answer in its own TEB.
        // SAFETY: two pure reads of this thread's identity.
        let (thread, process) = unsafe {
            (
                u64::from(win32::GetCurrentThreadId()),
                u64::from(win32::GetCurrentProcessId()),
            )
        };
        let thread_offsets = offsets_of_u64_in_host_teb(thread);
        let process_offsets = offsets_of_u64_in_host_teb(process);
        assert!(
            thread_offsets.contains(&(TEB_UNIQUE_THREAD_OFFSET as usize)),
            "GetCurrentThreadId returned {thread:#x} and the TEB holds it at {thread_offsets:x?}, \
             which does not include the offset the shim reads ({TEB_UNIQUE_THREAD_OFFSET:#x})"
        );
        assert!(
            process_offsets.contains(&(TEB_UNIQUE_PROCESS_OFFSET as usize)),
            "GetCurrentProcessId returned {process:#x} and the TEB holds it at \
             {process_offsets:x?}, which does not include {TEB_UNIQUE_PROCESS_OFFSET:#x}"
        );

        // And the shim reads that field rather than a counter of its own, so a
        // dump-backed run reports the *dumped* thread — the one that wrote
        // every structure in the dump.
        let mut executor = executor_with_thread_id();
        assert_eq!(
            call_api(&mut executor, "GetCurrentThreadId", vec![]).unwrap(),
            GUEST_THREAD_ID
        );
        assert_eq!(
            call_api(&mut executor, "GetCurrentProcessId", vec![]).unwrap(),
            GUEST_PROCESS_ID
        );
    }

    #[test]
    fn the_process_and_thread_pseudo_handles_are_the_hosts_two_sentinels() {
        // SAFETY: both return a constant and touch nothing.
        let (process, thread) = unsafe {
            (
                win32::GetCurrentProcess() as u64,
                win32::GetCurrentThread() as u64,
            )
        };
        let mut executor = executor();
        assert_eq!(
            call_api(&mut executor, "GetCurrentProcess", vec![]).unwrap(),
            process,
            "the pseudo-handle is a sentinel every handle-taking API special-cases, so the same \
             value is the only right answer rather than a stand-in"
        );
        assert_eq!(
            call_api(&mut executor, "GetCurrentThread", vec![]).unwrap(),
            thread
        );
    }

    #[test]
    fn is_debugger_present_reads_the_peb_byte_the_host_reads() {
        // The offset of `ProcessEnvironmentBlock` is pinned against the
        // kernel's own answer rather than a header: NtQueryInformationProcess
        // reports the PEB base, and it has to be the pointer at TEB+0x60.
        #[repr(C)]
        #[derive(Default)]
        struct ProcessBasicInformation {
            exit_status: u32,
            _pad: u32,
            peb_base_address: u64,
            affinity_mask: u64,
            base_priority: u32,
            _pad2: u32,
            unique_process_id: u64,
            inherited_from: u64,
        }
        type Query = extern "system" fn(*mut core::ffi::c_void, u32, *mut u8, u32, *mut u32) -> u32;
        // SAFETY: the documented signature; the buffer below is sized for the
        // information class being asked for.
        let query: Query = unsafe {
            std::mem::transmute::<*mut u8, Query>(ntdll_export(c"NtQueryInformationProcess"))
        };
        let mut information = ProcessBasicInformation::default();
        let mut written = 0u32;
        let status = query(
            usize::MAX as *mut core::ffi::c_void,
            0,
            &mut information as *mut _ as *mut u8,
            size_of::<ProcessBasicInformation>() as u32,
            &mut written,
        );
        assert_eq!(
            status, 0,
            "NtQueryInformationProcess(ProcessBasicInformation) failed, so the PEB offset cannot \
             be pinned"
        );
        assert_ne!(information.unique_process_id, 0);
        assert_eq!(
            host_teb_u64(TEB_PEB_OFFSET as usize),
            information.peb_base_address,
            "the kernel's PEB base and the pointer at TEB+{TEB_PEB_OFFSET:#x} must be the same \
             address; that is what pins the offset the shim reads"
        );

        // SAFETY: the PEB is mapped for the life of the process; this reads
        // one byte of it.
        let host_byte = unsafe {
            core::ptr::read_unaligned((information.peb_base_address as usize + 2) as *const u8)
        };
        // SAFETY: a pure read.
        let host_answer = unsafe { win32::IsDebuggerPresent() };
        assert_eq!(
            host_answer != 0,
            host_byte != 0,
            "the host's own IsDebuggerPresent and the byte at PEB+2 must agree"
        );

        // The emulated side, both ways round — a fixture with no debugger
        // attached can only ever demonstrate one of them.
        let mut executor = executor();
        assert_eq!(
            call_api(&mut executor, "IsDebuggerPresent", vec![]).unwrap(),
            0,
            "a TEB with no PEB pointer means there is nothing debugging this"
        );
        const GUEST_PEB: u64 = TEB + 0x1800;
        executor
            .vm_context
            .engine
            .memory
            .write_u64(TEB + TEB_PEB_OFFSET, GUEST_PEB)
            .unwrap();
        executor
            .vm_context
            .engine
            .memory
            .write_u8(GUEST_PEB + 2, 0)
            .unwrap();
        assert_eq!(
            call_api(&mut executor, "IsDebuggerPresent", vec![]).unwrap(),
            0
        );
        executor
            .vm_context
            .engine
            .memory
            .write_u8(GUEST_PEB + 2, 1)
            .unwrap();
        assert_eq!(
            call_api(&mut executor, "IsDebuggerPresent", vec![]).unwrap(),
            1,
            "a dump taken under a debugger must report one, because the guest's own inline read \
             of the same byte would"
        );
    }

    #[test]
    fn is_thread_a_fiber_agrees_with_the_host_for_a_thread_that_is_not_one() {
        // The claim being checked is narrow, and stated as such: there is no
        // fibre support here, so no thread can be one, and FALSE is a fact
        // rather than a stub. The host's ordinary thread agrees.
        // SAFETY: a pure read of a TEB flag.
        let host = unsafe { win32::IsThreadAFiber() };
        assert_eq!(host, 0, "this test thread was never converted to a fibre");
        let mut executor = executor();
        assert_eq!(
            call_api(&mut executor, "IsThreadAFiber", vec![]).unwrap(),
            host as u64
        );
    }

    /// Run `CPUID` **inside the emulator** for one leaf and sub-leaf.
    ///
    /// This is the reference for `IsProcessorFeaturePresent`, and it has to be
    /// the emulated processor rather than this host's: the shim's whole claim
    /// is that it reports what remu64 dispatches.
    fn emulated_cpuid(executor: &mut FunctionExecutor<'_>, leaf: u32, sub_leaf: u32) -> [u32; 4] {
        let body = assemble(|a| {
            a.push(rbx)?;
            a.mov(r11, DATA + 0x300)?;
            a.mov(eax, leaf)?;
            a.mov(ecx, sub_leaf)?;
            a.cpuid()?;
            a.mov(dword_ptr(r11), eax)?;
            a.mov(dword_ptr(r11 + 4), ebx)?;
            a.mov(dword_ptr(r11 + 8), ecx)?;
            a.mov(dword_ptr(r11 + 12), edx)?;
            a.pop(rbx)?;
            a.ret()
        });
        run(executor, &body, vec![]).unwrap();
        [
            guest_u32(executor, DATA + 0x300),
            guest_u32(executor, DATA + 0x304),
            guest_u32(executor, DATA + 0x308),
            guest_u32(executor, DATA + 0x30c),
        ]
    }

    #[test]
    fn every_feature_the_shim_claims_is_a_bit_the_emulated_cpuid_actually_sets() {
        // The rule `engine/instructions/system.rs` states for CPUID — "a bit
        // that promises an *instruction* stays clear until the Mnemonic match
        // dispatches it" — is the same promise wearing a different name here,
        // so the two have to say the same thing. The reference is CPUID
        // executed by the emulator, not by this host.
        let mut executor = executor();
        let mut checked = 0usize;
        for feature in FEATURES {
            let Some((leaf, sub_leaf, register, bit)) = feature.cpuid else {
                continue;
            };
            let words = emulated_cpuid(&mut executor, leaf, sub_leaf);
            let set = words[register] & (1u32 << bit) != 0;
            assert_eq!(
                feature.present,
                set,
                "{} (PF_{}) is reported as {} but CPUID.{leaf:#x}:{}[{bit}] is {set} in the \
                 emulator",
                feature.name,
                feature.id,
                feature.present,
                ["EAX", "EBX", "ECX", "EDX"][register],
            );
            checked += 1;
        }
        assert!(
            checked >= 20,
            "only {checked} of the roster's rows name a CPUID bit, which is too few for this to \
             be checking anything"
        );
    }

    #[test]
    fn the_shim_never_claims_a_processor_feature_this_host_does_not_have() {
        // One-way, and the direction is the safe one: claiming *less* than the
        // silicon sends a guest down a slower path it also has, while claiming
        // more sends it into an instruction that faults. The rows where the
        // host has something the emulator does not — MMX above all, which
        // remu64 does not dispatch — are printed rather than failed.
        let mut executor = executor();
        let mut fewer = Vec::new();
        for feature in FEATURES {
            // SAFETY: a pure query.
            let host = unsafe { win32::IsProcessorFeaturePresent(feature.id) } != 0;
            let shim = call_api(
                &mut executor,
                "IsProcessorFeaturePresent",
                vec![ArgumentType::Integer(u64::from(feature.id))],
            )
            .unwrap()
                != 0;
            assert_eq!(
                shim, feature.present,
                "the shim must answer what its own roster says for {}",
                feature.name
            );
            assert!(
                !(shim && !host),
                "{} (PF_{}) is claimed by the emulator and absent on this host — the dangerous \
                 direction, where a guest that believes it executes an instruction nothing can \
                 run",
                feature.name,
                feature.id
            );
            if host && !shim {
                fewer.push(feature.name);
            }
        }
        eprintln!(
            "IsProcessorFeaturePresent: {} features this host has that the emulator does not \
             claim: {fewer:?}",
            fewer.len()
        );

        // And a number nobody has heard of is FALSE on both sides.
        // SAFETY: a pure query.
        let host_unknown = unsafe { win32::IsProcessorFeaturePresent(0xFFFF) };
        assert_eq!(host_unknown, 0);
        assert_eq!(
            call_api(
                &mut executor,
                "IsProcessorFeaturePresent",
                vec![ArgumentType::Integer(0xFFFF)]
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn the_system_info_fields_that_describe_the_architecture_match_the_hosts() {
        let mut host = win32::SystemInfo::default();
        // SAFETY: the structure is this frame's and correctly sized.
        unsafe { win32::GetSystemInfo(&mut host) };

        let mut executor = executor();
        let at = DATA + 0x400;
        call_api(
            &mut executor,
            "GetSystemInfo",
            vec![ArgumentType::Pointer(at)],
        )
        .unwrap();
        let architecture = executor.vm_context.engine.memory.read_u16(at).unwrap();
        assert_eq!(architecture, host.processor_architecture);
        assert_eq!(guest_u32(&executor, at + 0x04), host.page_size);
        assert_eq!(guest_u64(&executor, at + 0x08), host.min_app_addr);
        assert_eq!(guest_u64(&executor, at + 0x10), host.max_app_addr);
        assert_eq!(guest_u32(&executor, at + 0x24), host.processor_type);
        assert_eq!(guest_u32(&executor, at + 0x28), host.allocation_granularity);

        // The two fields that deliberately disagree, and why.
        assert_eq!(
            guest_u32(&executor, at + 0x20),
            1,
            "this environment executes one instruction stream, and telling a guest there are {} \
             processors sends it into a thread pool it cannot have",
            host.number_of_processors
        );
        assert_eq!(guest_u64(&executor, at + 0x18), 1);
        assert_eq!(SYSTEM_INFO_SIZE as usize, size_of::<win32::SystemInfo>());
    }

    // =======================================================================
    // The clocks
    // =======================================================================

    /// Read the emulated `QueryPerformanceCounter` once.
    fn guest_performance_counter(executor: &mut FunctionExecutor<'_>) -> u64 {
        let ok = call_api(
            executor,
            "QueryPerformanceCounter",
            vec![ArgumentType::Pointer(DATA + 0x500)],
        )
        .unwrap();
        assert_eq!(ok, 1, "QueryPerformanceCounter reports success");
        guest_u64(executor, DATA + 0x500)
    }

    /// This host's performance counter, for the comparison that shows the
    /// emulated one is *not* it.
    fn host_performance_counter() -> i64 {
        let mut value = 0i64;
        // SAFETY: an 8-byte out-parameter this frame owns.
        unsafe { win32::QueryPerformanceCounter(&mut value) };
        value
    }

    #[test]
    fn the_clocks_answer_from_the_emulated_counter_and_not_from_this_hosts_clock() {
        // The claim, and the only way to check it: make the *host's* clock
        // move a lot between two emulated reads and show the emulated one did
        // not follow. The step it does take is the one RDTSC takes, which is
        // what keeps a spin-until-the-clock-changes loop terminating.
        let mut executor = executor();
        let first = guest_performance_counter(&mut executor);
        let host_before = host_performance_counter();
        std::thread::sleep(std::time::Duration::from_millis(40));
        let host_after = host_performance_counter();
        let second = guest_performance_counter(&mut executor);

        assert!(
            host_after > host_before,
            "the host's counter did not move across a 40 ms sleep, so this comparison would \
             prove nothing"
        );
        assert_eq!(
            second - first,
            remu64::cpu::TSC_TICKS_PER_READ,
            "two emulated reads with a 40 ms host sleep between them must differ by exactly one \
             read's worth of ticks — the host's counter moved by {}, and a shim reading the host \
             clock would have moved with it",
            host_after - host_before
        );
        assert!(
            second > first,
            "and they must still differ, or a guest spinning until the clock changes never \
             terminates"
        );
    }

    #[test]
    fn the_four_emulated_clocks_agree_with_each_other() {
        // A real machine's QPC, GetTickCount64 and FILETIME all measure the
        // same seconds. Four independently invented clocks would not, and a
        // guest that cross-checks two of them would find the emulator out.
        let mut executor = executor();
        let ok = call_api(
            &mut executor,
            "QueryPerformanceFrequency",
            vec![ArgumentType::Pointer(DATA + 0x500)],
        )
        .unwrap();
        assert_eq!(ok, 1);
        let frequency = guest_u64(&executor, DATA + 0x500);
        assert_eq!(frequency, TICKS_PER_SECOND);

        let counter_before = guest_performance_counter(&mut executor);
        let tick_before = call_api(&mut executor, "GetTickCount64", vec![]).unwrap();
        call_api(
            &mut executor,
            "GetSystemTimeAsFileTime",
            vec![ArgumentType::Pointer(DATA + 0x508)],
        )
        .unwrap();
        let file_time_before = guest_u64(&executor, DATA + 0x508);

        // Advance the emulated counter by a whole second's worth of ticks and
        // watch all three read one second later.
        executor.vm_context.engine.cpu.tsc += frequency;

        let counter_after = guest_performance_counter(&mut executor);
        let tick_after = call_api(&mut executor, "GetTickCount64", vec![]).unwrap();
        call_api(
            &mut executor,
            "GetSystemTimeAsFileTime",
            vec![ArgumentType::Pointer(DATA + 0x508)],
        )
        .unwrap();
        let file_time_after = guest_u64(&executor, DATA + 0x508);

        assert_eq!(
            (counter_after - counter_before) / frequency,
            1,
            "QPC over QPF measured the second"
        );
        assert_eq!(
            (tick_after - tick_before) / 1_000,
            1,
            "and so did GetTickCount64, in milliseconds"
        );
        assert_eq!(
            (file_time_after - file_time_before) / 10_000_000,
            1,
            "and so did the FILETIME, in 100-nanosecond units"
        );

        // GetTickCount is that same clock truncated, which is what makes its
        // 49.7-day wrap the real one's wrap.
        let wide_ticks = call_api(&mut executor, "GetTickCount64", vec![]).unwrap();
        let narrow_ticks = call_api(&mut executor, "GetTickCount", vec![]).unwrap();
        assert!(narrow_ticks <= 0xFFFF_FFFF);
        assert_eq!(narrow_ticks, wide_ticks & 0xFFFF_FFFF);
    }

    #[test]
    fn the_emulated_epoch_is_a_real_instant_in_the_past_by_the_hosts_own_conversion() {
        // FILETIME arithmetic is easy to get wrong by a factor of ten or by
        // 369 years, so the constant is handed to the host's own converter
        // rather than checked against a comment.
        let mut executor = executor();
        call_api(
            &mut executor,
            "GetSystemTimeAsFileTime",
            vec![ArgumentType::Pointer(DATA + 0x508)],
        )
        .unwrap();
        let emulated = guest_u64(&executor, DATA + 0x508);
        assert_eq!(
            emulated, EMULATED_EPOCH_FILETIME,
            "a fresh engine's counter is zero, so the first read is the epoch itself"
        );

        let mut host_now = 0u64;
        // SAFETY: an 8-byte out-parameter this frame owns.
        unsafe { win32::GetSystemTimeAsFileTime(&mut host_now) };
        assert!(
            emulated < host_now,
            "the emulated clock reads {emulated:#x} and this host reads {host_now:#x}; an \
             emulated 'now' in the future makes a guest's 'now minus my build date' negative"
        );

        let mut emulated_time = win32::SystemTime::default();
        let mut host_time = win32::SystemTime::default();
        // SAFETY: both structures are this frame's and correctly sized.
        unsafe {
            assert_ne!(
                win32::FileTimeToSystemTime(&emulated, &mut emulated_time),
                0,
                "the emulated FILETIME is not a value the host can convert, so it is not an \
                 instant at all"
            );
            assert_ne!(win32::FileTimeToSystemTime(&host_now, &mut host_time), 0);
        }
        assert!(
            (2000..=host_time.year).contains(&emulated_time.year),
            "the emulated epoch converts to year {}, which is not a plausible past instant \
             (this host says {})",
            emulated_time.year,
            host_time.year
        );
        eprintln!(
            "the emulated epoch is {:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z; this host reads {:04}",
            emulated_time.year,
            emulated_time.month,
            emulated_time.day,
            emulated_time.hour,
            emulated_time.minute,
            emulated_time.second,
            host_time.year
        );
    }

    // =======================================================================
    // The loader: LoadLibraryEx, FreeLibrary, GetModuleHandleEx
    // =======================================================================

    /// Where a `GetModuleHandleEx` out-parameter goes, pre-filled with a
    /// sentinel so "wrote NULL" and "wrote nothing" are different observations.
    const MODULE_OUT: u64 = DATA + 0x600;
    const MODULE_OUT_SENTINEL: u64 = 0xAAAA_AAAA_AAAA_AAAA;

    /// Ask the host's `GetModuleHandleExW` about `name`, and report
    /// `(returned, out-parameter, last error)`.
    fn host_module_handle_ex(flags: u32, name: &str) -> (i32, u64, u32) {
        let mut out: win32::Handle = MODULE_OUT_SENTINEL as win32::Handle;
        // SAFETY: `name` is NUL-terminated by `wide` and `out` is this frame's.
        unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let returned = win32::GetModuleHandleExW(flags, wide(name).as_ptr(), &mut out);
            let error = win32::GetLastError();
            // A successful call without UNCHANGED_REFCOUNT took a reference.
            if returned != 0 && flags & 0x2 == 0 {
                win32::FreeLibrary(out);
            }
            (returned, out as u64, error)
        }
    }

    /// The same question of the shim, through the trampoline.
    fn guest_module_handle_ex(
        executor: &mut FunctionExecutor<'_>,
        flags: u32,
        name: &str,
    ) -> (u64, u64, u32) {
        write_wide(executor, DATA, name);
        guest_module_handle_ex_raw(executor, flags, DATA)
    }

    /// As above, but with the second argument passed through unchanged — which
    /// is what `FROM_ADDRESS` needs, since there it is an address rather than
    /// a string.
    fn guest_module_handle_ex_raw(
        executor: &mut FunctionExecutor<'_>,
        flags: u32,
        name_or_address: u64,
    ) -> (u64, u64, u32) {
        let memory = &mut executor.vm_context.engine.memory;
        memory.write_u64(MODULE_OUT, MODULE_OUT_SENTINEL).unwrap();
        memory
            .write_u32(TEB + TEB_LAST_ERROR_OFFSET, LAST_ERROR_SENTINEL)
            .unwrap();
        let returned = call_api(
            executor,
            "GetModuleHandleExW",
            vec![
                ArgumentType::Integer(u64::from(flags)),
                ArgumentType::Integer(name_or_address),
                ArgumentType::Pointer(MODULE_OUT),
            ],
        )
        .unwrap();
        (
            returned,
            guest_u64(executor, MODULE_OUT),
            guest_u32(executor, TEB + TEB_LAST_ERROR_OFFSET),
        )
    }

    /// `GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT`, which every case below
    /// passes so the host does not take a reference it has to give back.
    const UNCHANGED_REFCOUNT: u32 = 0x2;
    const FROM_ADDRESS: u32 = 0x4;

    #[test]
    fn get_module_handle_ex_matches_the_host_verdict_and_error_for_every_probe_name() {
        let mut executor = executor_with_host_modules();
        for name in MODULE_PROBES {
            let (host_return, host_out, host_error) =
                host_module_handle_ex(UNCHANGED_REFCOUNT, name);
            let (guest_return, guest_out, guest_error) =
                guest_module_handle_ex(&mut executor, UNCHANGED_REFCOUNT, name);

            if NEEDS_A_SEARCH_PATH.contains(name) {
                // The emulated list has no DLL search order, so it answers
                // NULL where the host resolves. One-way only, and in the safe
                // direction.
                assert_eq!(
                    guest_return, 0,
                    "`{name}` needs a search path the shim does not have, so it must fail rather \
                     than resolve"
                );
                continue;
            }

            assert_eq!(
                guest_return != 0,
                host_return != 0,
                "`{name}`: the host {} and the shim {}",
                if host_return != 0 {
                    "resolves it"
                } else {
                    "does not"
                },
                if guest_return != 0 {
                    "does"
                } else {
                    "does not"
                }
            );
            if host_return != 0 {
                assert_eq!(
                    guest_out, host_out,
                    "`{name}` resolves to different base addresses"
                );
                assert_eq!(
                    guest_error, LAST_ERROR_SENTINEL,
                    "`{name}` succeeded, so the last error must be untouched, as the host leaves \
                     it"
                );
            } else {
                assert_eq!(
                    guest_out, 0,
                    "`{name}` failed, so the out-parameter must be NULL — a caller that checks \
                     it rather than the return value reads a stale stack slot otherwise"
                );
                assert_eq!(host_out, 0, "and the host nulls it too");
                assert_eq!(
                    guest_error, host_error,
                    "`{name}` failed on both sides, but with different GetLastError codes"
                );
            }
        }
    }

    #[test]
    fn rtl_pc_to_file_header_names_the_module_the_host_names() {
        type Function = unsafe extern "system" fn(u64, *mut u64) -> u64;
        // SAFETY: this is `PVOID RtlPcToFileHeader(PVOID, PVOID *)`.
        let host: Function = unsafe { std::mem::transmute(ntdll_export(c"RtlPcToFileHeader")) };
        let inside = ntdll_export(c"RtlPcToFileHeader") as u64;
        let mut executor = executor_with_host_modules();
        for pc in [inside, 0, 0x1000] {
            let mut out = MODULE_OUT_SENTINEL;
            // SAFETY: `out` is this frame's, and the address is only compared.
            let returned = unsafe { host(pc, &mut out) };
            let args = vec![ArgumentType::Integer(pc), ArgumentType::Pointer(MODULE_OUT)];
            let guest = call_api(&mut executor, "RtlPcToFileHeader", args).unwrap();
            let guest_out = guest_u64(&executor, MODULE_OUT);
            assert_eq!((guest, guest_out), (returned, out), "{pc:#x}");
        }
    }

    #[test]
    fn get_module_handle_ex_refuses_the_argument_shapes_the_host_refuses() {
        let mut executor = executor_with_host_modules();

        // A null out-parameter: FALSE, ERROR_INVALID_PARAMETER, nothing
        // written — checked first because the host checks it first.
        // SAFETY: `wide` NUL-terminates and a null out-parameter is the case
        // under test.
        let (host_return, host_error) = unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let returned = win32::GetModuleHandleExW(
                UNCHANGED_REFCOUNT,
                wide("kernel32.dll").as_ptr(),
                core::ptr::null_mut(),
            );
            (returned, win32::GetLastError())
        };
        assert_eq!((host_return, host_error), (0, 87));
        write_wide(&mut executor, DATA, "kernel32.dll");
        executor
            .vm_context
            .engine
            .memory
            .write_u32(TEB + TEB_LAST_ERROR_OFFSET, LAST_ERROR_SENTINEL)
            .unwrap();
        let returned = call_api(
            &mut executor,
            "GetModuleHandleExW",
            vec![
                ArgumentType::Integer(u64::from(UNCHANGED_REFCOUNT)),
                ArgumentType::Pointer(DATA),
                ArgumentType::Pointer(0),
            ],
        )
        .unwrap();
        assert_eq!(returned, host_return as u64);
        assert_eq!(
            guest_u32(&executor, TEB + TEB_LAST_ERROR_OFFSET),
            host_error
        );

        // A flag bit outside the documented three.
        let host = host_module_handle_ex(0x8000_0000 | UNCHANGED_REFCOUNT, "kernel32.dll");
        assert_eq!(
            (host.0, host.1, host.2),
            (0, 0, 87),
            "the host validates dwFlags rather than ignoring what it does not know"
        );
        let guest = guest_module_handle_ex(
            &mut executor,
            0x8000_0000 | UNCHANGED_REFCOUNT,
            "kernel32.dll",
        );
        assert_eq!(guest, (host.0 as u64, host.1, host.2));

        // FROM_ADDRESS with a null address is ERROR_INVALID_PARAMETER, not
        // ERROR_MOD_NOT_FOUND — the two are different branches for a caller.
        let host = host_module_handle_ex(UNCHANGED_REFCOUNT | FROM_ADDRESS, "");
        // An empty wide string is a pointer to a lone NUL, not NULL, so the
        // host case is built by hand instead.
        let _ = host;
        // SAFETY: a null address with FROM_ADDRESS is the case under test.
        let (host_return, host_out, host_error) = unsafe {
            let mut out: win32::Handle = MODULE_OUT_SENTINEL as win32::Handle;
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let returned = win32::GetModuleHandleExW(
                UNCHANGED_REFCOUNT | FROM_ADDRESS,
                core::ptr::null(),
                &mut out,
            );
            (returned, out as u64, win32::GetLastError())
        };
        assert_eq!((host_return, host_out, host_error), (0, 0, 87));
        assert_eq!(
            guest_module_handle_ex_raw(&mut executor, UNCHANGED_REFCOUNT | FROM_ADDRESS, 0),
            (0, 0, 87)
        );
    }

    #[test]
    fn from_address_finds_the_module_that_owns_an_address_and_refuses_one_that_is_free() {
        // The reverse lookup is the reason GetModuleHandleEx is not a wrapper
        // around GetModuleHandle, and the CRT's own startup uses it.
        let kernel32 = host_module_handle("kernel32.dll");
        assert_ne!(kernel32, 0);
        let inside = kernel32 + 0x1000;

        // SAFETY: the address is inside a mapped image and is never
        // dereferenced.
        let (host_return, host_out, _) = unsafe {
            let mut out: win32::Handle = MODULE_OUT_SENTINEL as win32::Handle;
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let returned = win32::GetModuleHandleExW(
                UNCHANGED_REFCOUNT | FROM_ADDRESS,
                inside as *const u16,
                &mut out,
            );
            (returned, out as u64, win32::GetLastError())
        };
        assert_eq!(host_return, 1, "an address inside kernel32 resolves to it");
        assert_eq!(host_out, kernel32);

        let mut executor = executor_with_host_modules();
        assert_eq!(
            guest_module_handle_ex_raw(&mut executor, UNCHANGED_REFCOUNT | FROM_ADDRESS, inside),
            (1, kernel32, LAST_ERROR_SENTINEL)
        );

        // An address in nothing at all. Taken from the probe band rather than
        // computed from a module's extent, for the reason `a_free_granule`
        // documents: this binary's cases share one address space.
        let free = a_free_granule();
        // SAFETY: the address is queried, never dereferenced.
        let (host_return, host_out, host_error) = unsafe {
            let mut out: win32::Handle = MODULE_OUT_SENTINEL as win32::Handle;
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let returned = win32::GetModuleHandleExW(
                UNCHANGED_REFCOUNT | FROM_ADDRESS,
                free as *const u16,
                &mut out,
            );
            (returned, out as u64, win32::GetLastError())
        };
        assert_eq!(
            (host_return, host_out, host_error),
            (0, 0, 126),
            "an address in no module is ERROR_MOD_NOT_FOUND with the out-parameter nulled"
        );
        assert_eq!(
            guest_module_handle_ex_raw(&mut executor, UNCHANGED_REFCOUNT | FROM_ADDRESS, free),
            (0, 0, 126)
        );
    }

    #[test]
    fn free_library_refuses_the_handles_the_host_refuses() {
        // SAFETY: neither handle is one this process holds, so neither call
        // can unload anything.
        let (null_return, null_error) = unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let returned = win32::FreeLibrary(core::ptr::null_mut());
            (returned, win32::GetLastError())
        };
        // SAFETY: as above; 0x1234 is not a module base.
        let (bogus_return, bogus_error) = unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let returned = win32::FreeLibrary(0x1234 as win32::Handle);
            (returned, win32::GetLastError())
        };
        assert_eq!((null_return, null_error), (0, 126));
        assert_eq!((bogus_return, bogus_error), (0, 126));

        let mut executor = executor_with_host_modules();
        for (label, handle, expected) in [
            ("NULL", 0u64, (null_return as u64, null_error)),
            (
                "a made-up pointer",
                0x1234,
                (bogus_return as u64, bogus_error),
            ),
        ] {
            executor
                .vm_context
                .engine
                .memory
                .write_u32(TEB + TEB_LAST_ERROR_OFFSET, LAST_ERROR_SENTINEL)
                .unwrap();
            let returned = call_api(
                &mut executor,
                "FreeLibrary",
                vec![ArgumentType::Pointer(handle)],
            )
            .unwrap();
            assert_eq!(
                (returned, guest_u32(&executor, TEB + TEB_LAST_ERROR_OFFSET)),
                expected,
                "FreeLibrary({label}) must fail the way the host's does — a TRUE for any pointer \
                 tells the guest it released something that was never there"
            );
        }

        // And a handle the environment does know: TRUE, which is also what the
        // host returns while a reference remains.
        // SAFETY: this takes a reference and immediately gives it back.
        let host_held = unsafe {
            let module = win32::GetModuleHandleW(wide("kernel32.dll").as_ptr());
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let mut out: win32::Handle = core::ptr::null_mut();
            // Take a reference of our own so the FreeLibrary below cannot be
            // the last one.
            assert_ne!(
                win32::GetModuleHandleExW(0, wide("kernel32.dll").as_ptr(), &mut out),
                0
            );
            let returned = win32::FreeLibrary(module);
            (returned, win32::GetLastError())
        };
        assert_eq!(host_held, (1i32, LAST_ERROR_SENTINEL));
        executor
            .vm_context
            .engine
            .memory
            .write_u32(TEB + TEB_LAST_ERROR_OFFSET, LAST_ERROR_SENTINEL)
            .unwrap();
        let returned = call_api(
            &mut executor,
            "FreeLibrary",
            vec![ArgumentType::Pointer(host_module_handle("kernel32.dll"))],
        )
        .unwrap();
        assert_eq!(
            (returned, guest_u32(&executor, TEB + TEB_LAST_ERROR_OFFSET)),
            (host_held.0 as u64, host_held.1)
        );
    }

    #[test]
    fn load_library_ex_is_the_wrapper_the_measurement_said_it_was() {
        // 84 of the 101 binaries in the coverage sample import LoadLibraryExW
        // and 29 import LoadLibraryW; the tree implemented the rarer one. The
        // one flag that looked like it might not be ignorable is checked
        // against the host rather than reasoned about.
        let kernel32 = host_module_handle("kernel32.dll");
        for (label, flags) in [
            ("no flags", 0u32),
            ("DONT_RESOLVE_DLL_REFERENCES", 0x1),
            ("LOAD_LIBRARY_AS_DATAFILE", 0x2),
            ("LOAD_WITH_ALTERED_SEARCH_PATH", 0x8),
            ("LOAD_LIBRARY_AS_IMAGE_RESOURCE", 0x20),
            ("LOAD_LIBRARY_SEARCH_SYSTEM32", 0x800),
        ] {
            // SAFETY: `wide` NUL-terminates; any reference taken is released.
            let handle = unsafe {
                let handle = win32::LoadLibraryExW(
                    wide("kernel32.dll").as_ptr(),
                    core::ptr::null_mut(),
                    flags,
                );
                if !handle.is_null() {
                    win32::FreeLibrary(((handle as u64) & !0xfu64) as win32::Handle);
                }
                handle as u64
            };
            assert_eq!(
                handle, kernel32,
                "with {label}, the host hands back the ordinary mapped base for a module that is \
                 already loaded — which every module this layer can resolve is, by construction"
            );
        }

        let mut executor = executor_with_host_modules();
        write_wide(&mut executor, DATA, "kernel32.dll");
        for flags in [0u64, 0x1, 0x2, 0x8, 0x20, 0x800] {
            let handle = call_api(
                &mut executor,
                "LoadLibraryExW",
                vec![
                    ArgumentType::Pointer(DATA),
                    ArgumentType::Pointer(0),
                    ArgumentType::Integer(flags),
                ],
            )
            .unwrap();
            assert_eq!(handle, kernel32, "with dwFlags = {flags:#x}");
        }

        // `hFile` is the one argument that is not ignorable.
        // SAFETY: a non-null reserved handle is the case under test; the call
        // fails without touching it.
        let (host_handle, host_error) = unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let handle =
                win32::LoadLibraryExW(wide("kernel32.dll").as_ptr(), 0x1234 as win32::Handle, 0);
            (handle as u64, win32::GetLastError())
        };
        assert_eq!((host_handle, host_error), (0, 87));
        executor
            .vm_context
            .engine
            .memory
            .write_u32(TEB + TEB_LAST_ERROR_OFFSET, LAST_ERROR_SENTINEL)
            .unwrap();
        let handle = call_api(
            &mut executor,
            "LoadLibraryExW",
            vec![
                ArgumentType::Pointer(DATA),
                ArgumentType::Pointer(0x1234),
                ArgumentType::Integer(0),
            ],
        )
        .unwrap();
        assert_eq!(
            (handle, guest_u32(&executor, TEB + TEB_LAST_ERROR_OFFSET)),
            (host_handle, host_error)
        );
    }

    #[test]
    fn get_module_handle_sets_the_error_the_host_sets_when_it_finds_nothing() {
        // The half that was missing: `GetModuleHandleW` is documented as
        // returning NULL and nothing else, so the shim returned nothing else.
        // The host sets ERROR_MOD_NOT_FOUND, and code that probes for an
        // optional module reads it to tell "not loaded" from "you handed me
        // something malformed".
        // SAFETY: `wide` NUL-terminates.
        let (host_handle, host_error) = unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let handle = win32::GetModuleHandleW(wide("definitely-not-loaded.dll").as_ptr());
            (handle as u64, win32::GetLastError())
        };
        assert_eq!((host_handle, host_error), (0, 126));
        // SAFETY: as above; a successful lookup must leave the error alone.
        let (found, unchanged) = unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let handle = win32::GetModuleHandleW(wide("kernel32.dll").as_ptr());
            (handle as u64, win32::GetLastError())
        };
        assert_ne!(found, 0);
        assert_eq!(unchanged, LAST_ERROR_SENTINEL);

        let mut executor = executor_with_host_modules();
        for (name, expected) in [
            ("definitely-not-loaded.dll", (host_handle, host_error)),
            ("kernel32.dll", (found, unchanged)),
        ] {
            write_wide(&mut executor, DATA, name);
            executor
                .vm_context
                .engine
                .memory
                .write_u32(TEB + TEB_LAST_ERROR_OFFSET, LAST_ERROR_SENTINEL)
                .unwrap();
            let handle = call_api(
                &mut executor,
                "GetModuleHandleW",
                vec![ArgumentType::Pointer(DATA)],
            )
            .unwrap();
            assert_eq!(
                (handle, guest_u32(&executor, TEB + TEB_LAST_ERROR_OFFSET)),
                expected,
                "GetModuleHandleW({name:?})"
            );
        }
    }

    // =======================================================================
    // The CRT string block
    //
    // Why these cases exist: these functions have no state, no handle table
    // and no policy, so the *only* thing a shim can get wrong is the answer —
    // and the answer is a number, not a direction. Two rules here look like
    // house style and are not:
    //
    //   * `strcmp`/`wcscmp` normalise to -1/0/1 and every other comparison
    //     returns the raw difference. A shim that normalised all of them would
    //     pass any test written by someone who assumed it, and would hand a
    //     guest computing an index off the result a different number.
    //   * `_stricmp`/`_wcsicmp` fold `A`-`Z` and nothing else, downward.
    //
    // Both are read off the host below rather than asserted from this file.
    // =======================================================================

    /// Where the comparison cases put their left operand.
    const LEFT: u64 = DATA + 0x400;
    /// And their right one, far enough that a runaway scan crosses the other.
    const RIGHT: u64 = DATA + 0x600;

    fn write_bytes(executor: &mut FunctionExecutor<'_>, address: u64, bytes: &[u8]) {
        executor
            .vm_context
            .engine
            .memory
            .write(address, bytes)
            .unwrap();
    }

    /// A NUL-terminated copy, for both sides: the host is handed the same
    /// bytes the guest gets.
    fn terminated(bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out.push(0);
        out
    }

    fn terminated_wide(units: &[u16]) -> Vec<u16> {
        let mut out = units.to_vec();
        out.push(0);
        out
    }

    fn write_units(executor: &mut FunctionExecutor<'_>, address: u64, units: &[u16]) {
        let mut bytes = Vec::with_capacity(units.len() * 2);
        for unit in units {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        write_bytes(executor, address, &bytes);
    }

    /// What a shim returned, read as the `int` the C signature declares.
    ///
    /// The handler puts a sign-extended value in RAX, so the comparison has to
    /// go through `u32` first or `-1` and `0xFFFFFFFF` stop being the same
    /// answer.
    fn as_c_int(returned: u64) -> i32 {
        returned as u32 as i32
    }

    /// The narrow operand pairs every comparison is run over.
    ///
    /// Raw bytes rather than `&str` so a byte above 0x7F is *one* byte: the
    /// first version of this table used string literals, and `"\u{80}"` is two
    /// UTF-8 bytes, which quietly turned a "does it compare unsigned" case into
    /// a comparison of `0xC2` against `'a'`.
    fn narrow_pairs() -> Vec<(Vec<u8>, Vec<u8>)> {
        [
            (&b"abc"[..], &b"abd"[..]),
            (&b"abd"[..], &b"abc"[..]),
            (&b"abc"[..], &b"abc"[..]),
            (&b"a"[..], &b"z"[..]),
            (&b"z"[..], &b"a"[..]),
            (&b""[..], &b""[..]),
            (&b""[..], &b"a"[..]),
            (&b"abc"[..], &b"ab"[..]),
            (&b"AbC"[..], &b"abc"[..]),
            (&b"["[..], &b"_"[..]),
            (&b"["[..], &b"{"[..]),
            (&b"@"[..], &b"`"[..]),
            (&b"_"[..], &b"a"[..]),
            (&b"a"[..], &b"_"[..]),
            (&b"\x80bc"[..], &b"abc"[..]),
            (&b"\xff"[..], &b"\x01"[..]),
            (&b"\xc0"[..], &b"\xe0"[..]),
        ]
        .into_iter()
        .map(|(l, r)| (l.to_vec(), r.to_vec()))
        .collect()
    }

    /// The wide operand pairs, as raw code units so the non-BMP-adjacent and
    /// above-`0x7F` cases are exactly one unit each.
    fn wide_pairs() -> Vec<(Vec<u16>, Vec<u16>)> {
        vec![
            (vec![0x61, 0x62, 0x63], vec![0x61, 0x62, 0x64]),
            (vec![0x61], vec![0x7A]),
            (vec![0x7A], vec![0x61]),
            (vec![], vec![]),
            (vec![], vec![0x61]),
            (vec![0x41, 0x62, 0x43], vec![0x61, 0x62, 0x63]),
            (vec![0x5B], vec![0x5F]),
            (vec![0x5B], vec![0x7B]),
            (vec![0x40], vec![0x60]),
            (vec![0x5F], vec![0x61]),
            (vec![0xFFFF], vec![0x0001]),
            (vec![0x00C0], vec![0x00E0]),
            (vec![0x0100], vec![0x0101]),
            (vec![0x0410], vec![0x0430]),
            (vec![0x0130], vec![0x0069]),
        ]
    }

    #[test]
    fn every_narrow_comparison_returns_the_int_the_host_returns() {
        let mut executor = executor();
        for (left, right) in narrow_pairs() {
            let host_left = terminated(&left);
            let host_right = terminated(&right);
            write_bytes(&mut executor, LEFT, &host_left);
            write_bytes(&mut executor, RIGHT, &host_right);

            // SAFETY: both buffers are this frame's and NUL-terminated.
            let (host_cmp, host_icmp) = unsafe {
                (
                    crt::strcmp(host_left.as_ptr(), host_right.as_ptr()),
                    crt::_stricmp(host_left.as_ptr(), host_right.as_ptr()),
                )
            };
            for (name, expected) in [("strcmp", host_cmp), ("_stricmp", host_icmp)] {
                let guest = call_api(
                    &mut executor,
                    name,
                    vec![ArgumentType::Pointer(LEFT), ArgumentType::Pointer(RIGHT)],
                )
                .unwrap_or_else(|error| panic!("`{name}` failed on the emulated side: {error}"));
                assert_eq!(
                    as_c_int(guest),
                    expected,
                    "{name}({left:?}, {right:?}) — the host's exact int, not merely its sign"
                );
            }

            for count in 0..=left.len().max(right.len()) + 1 {
                // SAFETY: as above; `count` never exceeds either buffer.
                let (host_n, host_in) = unsafe {
                    (
                        crt::strncmp(host_left.as_ptr(), host_right.as_ptr(), count),
                        crt::_strnicmp(host_left.as_ptr(), host_right.as_ptr(), count),
                    )
                };
                for (name, expected) in [("strncmp", host_n), ("_strnicmp", host_in)] {
                    let guest = call_api(
                        &mut executor,
                        name,
                        vec![
                            ArgumentType::Pointer(LEFT),
                            ArgumentType::Pointer(RIGHT),
                            ArgumentType::Integer(count as u64),
                        ],
                    )
                    .unwrap_or_else(|error| {
                        panic!("`{name}` failed on the emulated side: {error}")
                    });
                    assert_eq!(
                        as_c_int(guest),
                        expected,
                        "{name}({left:?}, {right:?}, {count})"
                    );
                }
            }
        }
    }

    #[test]
    fn every_wide_comparison_returns_the_int_the_host_returns() {
        let mut executor = executor();
        for (left, right) in wide_pairs() {
            let host_left = terminated_wide(&left);
            let host_right = terminated_wide(&right);
            write_units(&mut executor, LEFT, &host_left);
            write_units(&mut executor, RIGHT, &host_right);

            // SAFETY: both buffers are this frame's and NUL-terminated.
            let (host_cmp, host_icmp) = unsafe {
                (
                    crt::wcscmp(host_left.as_ptr(), host_right.as_ptr()),
                    crt::_wcsicmp(host_left.as_ptr(), host_right.as_ptr()),
                )
            };
            for (name, expected) in [("wcscmp", host_cmp), ("_wcsicmp", host_icmp)] {
                let guest = call_api(
                    &mut executor,
                    name,
                    vec![ArgumentType::Pointer(LEFT), ArgumentType::Pointer(RIGHT)],
                )
                .unwrap_or_else(|error| panic!("`{name}` failed on the emulated side: {error}"));
                assert_eq!(
                    as_c_int(guest),
                    expected,
                    "{name}({left:04x?}, {right:04x?})"
                );
            }

            for count in 0..=left.len().max(right.len()) + 1 {
                // SAFETY: as above.
                let (host_n, host_in) = unsafe {
                    (
                        crt::wcsncmp(host_left.as_ptr(), host_right.as_ptr(), count),
                        crt::_wcsnicmp(host_left.as_ptr(), host_right.as_ptr(), count),
                    )
                };
                for (name, expected) in [("wcsncmp", host_n), ("_wcsnicmp", host_in)] {
                    let guest = call_api(
                        &mut executor,
                        name,
                        vec![
                            ArgumentType::Pointer(LEFT),
                            ArgumentType::Pointer(RIGHT),
                            ArgumentType::Integer(count as u64),
                        ],
                    )
                    .unwrap_or_else(|error| {
                        panic!("`{name}` failed on the emulated side: {error}")
                    });
                    assert_eq!(
                        as_c_int(guest),
                        expected,
                        "{name}({left:04x?}, {right:04x?}, {count})"
                    );
                }
            }
        }
    }

    #[test]
    fn the_normalising_and_raw_families_really_do_disagree_on_this_host() {
        // A guard on the two cases above rather than a claim of its own: if a
        // future UCRT normalised everything, those cases would still pass while
        // silently testing nothing about the distinction the shims encode.
        //
        // The count is a `black_box` rather than a literal, and that is not
        // decoration. With a literal, LLVM rewrites `strncmp(a, b, 1)` into a
        // byte subtraction and never calls the CRT — which is exactly how the
        // first version of `crt.rs` came to believe `strncmp` returns the raw
        // difference. The measurement was wrong, not the subject.
        let left = terminated(b"a");
        let right = terminated(b"z");
        let (a, b) = (
            std::hint::black_box(left.as_ptr()),
            std::hint::black_box(right.as_ptr()),
        );
        let one = std::hint::black_box(1usize);
        let wide_left = terminated_wide(&[0x61]);
        let wide_right = terminated_wide(&[0x7A]);
        let (wa, wb) = (
            std::hint::black_box(wide_left.as_ptr()),
            std::hint::black_box(wide_right.as_ptr()),
        );
        // SAFETY: all four buffers are this frame's and NUL-terminated, and
        // the count never exceeds them.
        let measured = unsafe {
            (
                crt::strcmp(a, b),
                crt::strncmp(a, b, one),
                crt::_stricmp(a, b),
                crt::wcscmp(wa, wb),
                crt::wcsncmp(wa, wb, one),
                crt::_wcsicmp(wa, wb),
            )
        };
        assert_eq!(
            measured,
            (-1, -1, -25, -1, -25, -25),
            "on this host `strncmp` normalises to a sign and `wcsncmp` — the same algorithm one \
             width up — does not, and the case-insensitive four never do. `crt.rs` encodes that \
             split function by function; if this row ever changes, the shims change with it \
             rather than this expectation being relaxed"
        );
    }

    #[test]
    fn every_search_lands_on_the_offset_the_host_lands_on() {
        let mut executor = executor();
        let haystacks: [&[u8]; 5] = [b"hello world", b"", b"aaa", b"hello", b"ab"];
        let needles: [&[u8]; 6] = [b"", b"lo w", b"zz", b"hello", b"abc", b"a"];
        let units = [b'o' as i32, b'h' as i32, b'z' as i32, 0, 0x16F, b'a' as i32];

        for text in haystacks {
            let host_text = terminated(text);
            write_bytes(&mut executor, LEFT, &host_text);
            let base = host_text.as_ptr() as u64;

            for unit in units {
                // SAFETY: `host_text` is this frame's and NUL-terminated.
                let (first, last) = unsafe {
                    (
                        crt::strchr(host_text.as_ptr(), unit),
                        crt::strrchr(host_text.as_ptr(), unit),
                    )
                };
                for (name, host_result) in [("strchr", first), ("strrchr", last)] {
                    let expected = if host_result.is_null() {
                        0
                    } else {
                        LEFT + (host_result as u64 - base)
                    };
                    let guest = call_api(
                        &mut executor,
                        name,
                        vec![
                            ArgumentType::Pointer(LEFT),
                            ArgumentType::Integer(unit as u64),
                        ],
                    )
                    .unwrap_or_else(|error| {
                        panic!("`{name}` failed on the emulated side: {error}")
                    });
                    assert_eq!(guest, expected, "{name}({text:?}, {unit:#x})");
                }

                // memchr is counted rather than terminated, so it gets its own
                // sweep over every length up to and past the string.
                for count in 0..=host_text.len() {
                    // SAFETY: `count` never exceeds the buffer.
                    let host_result = unsafe { crt::memchr(host_text.as_ptr(), unit, count) };
                    let expected = if host_result.is_null() {
                        0
                    } else {
                        LEFT + (host_result as u64 - base)
                    };
                    let guest = call_api(
                        &mut executor,
                        "memchr",
                        vec![
                            ArgumentType::Pointer(LEFT),
                            ArgumentType::Integer(unit as u64),
                            ArgumentType::Integer(count as u64),
                        ],
                    )
                    .unwrap();
                    assert_eq!(guest, expected, "memchr({text:?}, {unit:#x}, {count})");
                }
            }

            for needle in needles {
                let host_needle = terminated(needle);
                write_bytes(&mut executor, RIGHT, &host_needle);
                // SAFETY: both buffers are this frame's and NUL-terminated.
                let host_result = unsafe { crt::strstr(host_text.as_ptr(), host_needle.as_ptr()) };
                let expected = if host_result.is_null() {
                    0
                } else {
                    LEFT + (host_result as u64 - base)
                };
                let guest = call_api(
                    &mut executor,
                    "strstr",
                    vec![ArgumentType::Pointer(LEFT), ArgumentType::Pointer(RIGHT)],
                )
                .unwrap();
                assert_eq!(guest, expected, "strstr({text:?}, {needle:?})");
            }
        }
    }

    #[test]
    fn every_wide_search_lands_on_the_offset_the_host_lands_on() {
        let mut executor = executor();
        let haystacks: [&[u16]; 4] = [
            &[0x68, 0x65, 0x6C, 0x6C, 0x6F],
            &[],
            &[0xFFFF, 0x61, 0xFFFF],
            &[0x61, 0x62],
        ];
        let needles: [&[u16]; 5] = [&[], &[0x6C, 0x6C], &[0x7A], &[0x61, 0x62], &[0xFFFF]];
        let units: [u16; 5] = [0x6C, 0x7A, 0x0000, 0xFFFF, 0x61];

        for text in haystacks {
            let host_text = terminated_wide(text);
            write_units(&mut executor, LEFT, &host_text);
            let base = host_text.as_ptr() as u64;

            for unit in units {
                // SAFETY: `host_text` is this frame's and NUL-terminated.
                let (first, last) = unsafe {
                    (
                        crt::wcschr(host_text.as_ptr(), unit),
                        crt::wcsrchr(host_text.as_ptr(), unit),
                    )
                };
                for (name, host_result) in [("wcschr", first), ("wcsrchr", last)] {
                    let expected = if host_result.is_null() {
                        0
                    } else {
                        LEFT + (host_result as u64 - base)
                    };
                    let guest = call_api(
                        &mut executor,
                        name,
                        vec![
                            ArgumentType::Pointer(LEFT),
                            ArgumentType::Integer(u64::from(unit)),
                        ],
                    )
                    .unwrap();
                    assert_eq!(guest, expected, "{name}({text:04x?}, {unit:#06x})");
                }
            }

            for needle in needles {
                let host_needle = terminated_wide(needle);
                write_units(&mut executor, RIGHT, &host_needle);
                // SAFETY: both buffers are this frame's and NUL-terminated.
                let host_result = unsafe { crt::wcsstr(host_text.as_ptr(), host_needle.as_ptr()) };
                let expected = if host_result.is_null() {
                    0
                } else {
                    LEFT + (host_result as u64 - base)
                };
                let guest = call_api(
                    &mut executor,
                    "wcsstr",
                    vec![ArgumentType::Pointer(LEFT), ArgumentType::Pointer(RIGHT)],
                )
                .unwrap();
                assert_eq!(guest, expected, "wcsstr({text:04x?}, {needle:04x?})");
            }
        }
    }

    #[test]
    fn the_two_lengths_are_the_lengths_the_host_measures() {
        let mut executor = executor();
        for text in [&b""[..], &b"a"[..], &b"hello world"[..], &b"\x80\xff"[..]] {
            let host_text = terminated(text);
            write_bytes(&mut executor, LEFT, &host_text);
            // SAFETY: `host_text` is this frame's and NUL-terminated.
            let host_length = unsafe { crt::strlen(host_text.as_ptr() as *const i8) };
            let guest =
                call_api(&mut executor, "strlen", vec![ArgumentType::Pointer(LEFT)]).unwrap();
            assert_eq!(guest, host_length as u64, "strlen({text:?})");
        }
        for text in [&[][..], &[0x61][..], &[0x68, 0x69][..], &[0xFFFF, 0x41][..]] {
            let host_text = terminated_wide(text);
            write_units(&mut executor, LEFT, &host_text);
            // SAFETY: as above.
            let host_length = unsafe { crt::wcslen(host_text.as_ptr()) };
            let guest =
                call_api(&mut executor, "wcslen", vec![ArgumentType::Pointer(LEFT)]).unwrap();
            assert_eq!(guest, host_length as u64, "wcslen({text:04x?})");
        }
    }

    /// `lstrlen` catches its own access violation: a null pointer, and a string
    /// that runs off readable memory, are 0.
    #[test]
    fn lstrlen_measures_like_the_host_and_answers_0_for_what_cannot_be_read() {
        let mut executor = executor();
        // Two pages, the second unreadable; the guest's page is followed by none.
        // SAFETY: a fresh region of this test.
        let host = unsafe {
            let host = win32::VirtualAlloc(std::ptr::null_mut(), 0x2000, 0x3000, 4);
            assert!(!host.is_null());
            let mut old = 0;
            assert_ne!(
                win32::VirtualProtect(host.add(0x1000), 0x1000, 1, &mut old),
                0
            );
            host
        };
        let guest = 0x7_0000_0000u64;
        let memory = &mut executor.vm_context.engine.memory;
        memory
            .map(guest, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        let mut compared = 0;
        for wide in [false, true] {
            let name = if wide { "lstrlenW" } else { "lstrlenA" };
            for (at, text) in [
                (Some(0x100), &b""[..]),
                (Some(0x100), b"a"),
                (Some(0x100), b"hello world!"),
                (Some(0x100), b"\x80\xff\x00\x01"),
                (Some(0xff0), b"sixteen bytes ok"),
                (Some(0xff0), b"fourteen and\0\0\0\0"),
                (Some(0x1000), b""),
                (None, b""),
            ] {
                let mut page = vec![0u8; 0x1000];
                let start = at.unwrap_or(0);
                if start < page.len() {
                    page[start..start + text.len()].copy_from_slice(text);
                }
                write_bytes(&mut executor, guest, &page);
                // SAFETY: the committed page is this test's; the calls read only.
                let (expected, error) = unsafe {
                    std::ptr::copy_nonoverlapping(page.as_ptr(), host, page.len());
                    let pointer = at.map_or(std::ptr::null(), |at| host.add(at).cast_const());
                    win32::SetLastError(0);
                    let length = if wide {
                        win32::lstrlenW(pointer.cast())
                    } else {
                        win32::lstrlenA(pointer)
                    };
                    (length, win32::GetLastError())
                };
                assert_eq!(error, 0, "{name} leaves the last error alone");
                let pointer = at.map_or(0, |at| guest + at as u64);
                let length =
                    call_api(&mut executor, name, vec![ArgumentType::Pointer(pointer)]).unwrap();
                assert_eq!(length as i32, expected, "{name}({at:x?}, {text:?})");
                compared += 1;
            }
        }
        assert_eq!(compared, 16);
        // SAFETY: the region above, released once.
        unsafe { win32::VirtualFree(host, 0, 0x8000) };
    }

    const TEXT: u64 = 0x7_1000_0000;
    const TEXT_OUT: u64 = 0x7_1010_0000;
    const TEXT_DEFAULT: u64 = 0x7_1020_0000;
    const TEXT_USED: u64 = 0x7_1020_0010;

    fn text_executor() -> FunctionExecutor<'static> {
        let mut executor = executor();
        let memory = &mut executor.vm_context.engine.memory;
        memory
            .map(TEXT, 0x21_0000, Permission::READ | Permission::WRITE)
            .unwrap();
        executor
    }

    /// One conversion on both sides: the answer, the last error when it failed,
    /// the whole output buffer and what `used` is.
    #[track_caller]
    fn same_conversion(
        executor: &mut FunctionExecutor<'_>,
        to_wide: bool,
        (page, flags): (u32, u32),
        text: &[u8],
        size: i32,
        room: i32,
        default: Option<u8>,
    ) {
        let bytes = room.max(0) as usize * if to_wide { 2 } else { 1 } + 8;
        let mut host_out = vec![0xAAu8; bytes];
        write_bytes(executor, TEXT, text);
        write_bytes(executor, TEXT_OUT, &host_out);
        write_bytes(executor, TEXT_DEFAULT, &[default.unwrap_or(0), 0]);
        write_bytes(executor, TEXT_USED, &7i32.to_le_bytes());
        let mut host_used = 7;
        let default_byte = [default.unwrap_or(0), 0];
        // SAFETY: the buffers are this frame's and as long as they are said to be.
        let (answer, error) = unsafe {
            win32::SetLastError(0);
            let out = host_out.as_mut_ptr();
            let answer = if to_wide {
                win32::MultiByteToWideChar(page, flags, text.as_ptr(), size, out, room)
            } else {
                let default = default.map_or(std::ptr::null(), |_| default_byte.as_ptr());
                let used = &mut host_used;
                win32::WideCharToMultiByte(
                    page,
                    flags,
                    text.as_ptr(),
                    size,
                    out,
                    room,
                    default,
                    used,
                )
            };
            (answer, win32::GetLastError())
        };
        let mut args = vec![
            ArgumentType::Integer(page.into()),
            ArgumentType::Integer(flags.into()),
            ArgumentType::Pointer(TEXT),
            ArgumentType::Integer(size as u32 as u64),
            ArgumentType::Pointer(TEXT_OUT),
            ArgumentType::Integer(room as u32 as u64),
        ];
        let name = if to_wide {
            "MultiByteToWideChar"
        } else {
            args.push(ArgumentType::Pointer(default.map_or(0, |_| TEXT_DEFAULT)));
            args.push(ArgumentType::Pointer(TEXT_USED));
            "WideCharToMultiByte"
        };
        let guest = call_api_wide(executor, name, args).unwrap() as i32;
        let start = &text[..text.len().min(16)];
        let what = format!("{name}({page}, {flags:#x}, {start:02x?}, {size}, {room}, {default:?})");
        assert_eq!(guest, answer, "{what}: the answer");
        if answer == 0 {
            assert_eq!(guest_last_error(executor), error, "{what}: the last error");
        }
        let mut out = vec![0; bytes];
        let memory = &executor.vm_context.engine.memory;
        memory.read(TEXT_OUT, &mut out).unwrap();
        let differ = out.iter().zip(&host_out).position(|(a, b)| a != b);
        assert_eq!(differ, None, "{what}: the text differs at this byte");
        let mut used = [0; 4];
        memory.read(TEXT_USED, &mut used).unwrap();
        assert_eq!(i32::from_le_bytes(used), host_used, "{what}: used");
    }

    fn units(text: &[u16]) -> Vec<u8> {
        text.iter().flat_map(|unit| unit.to_le_bytes()).collect()
    }

    #[test]
    fn code_pages_are_the_hosts() {
        let mut executor = text_executor();
        let all_bytes: Vec<u8> = (0..=255).collect();
        let all_units: Vec<u16> = (0..=u16::MAX).collect();
        for page in [437, 866, 1251, 1252] {
            for flags in [0, 1, 8] {
                let to = (page, flags);
                same_conversion(&mut executor, true, to, &all_bytes, 256, 300, None);
            }
            for flags in [0, 0x400] {
                let text = units(&all_units);
                let to = (page, flags);
                same_conversion(&mut executor, false, to, &text, 0x10000, 0x10000, None);
                same_conversion(
                    &mut executor,
                    false,
                    to,
                    &text,
                    0x10000,
                    0x10000,
                    Some(b'#'),
                );
            }
        }
        for page in [437, 866, 1251, 1252, 65001] {
            let mut host = [0xAAu8; 24];
            write_bytes(&mut executor, TEXT_OUT, &host);
            // SAFETY: a CPINFO is 20 bytes.
            assert_eq!(unsafe { win32::GetCPInfo(page, host.as_mut_ptr()) }, 1);
            let args = vec![
                ArgumentType::Integer(page.into()),
                ArgumentType::Pointer(TEXT_OUT),
            ];
            assert_eq!(call_api(&mut executor, "GetCPInfo", args).unwrap(), 1);
            let mut guest = [0; 24];
            let memory = &executor.vm_context.engine.memory;
            memory.read(TEXT_OUT, &mut guest).unwrap();
            assert_eq!(guest, host, "GetCPInfo({page})");
        }
    }

    /// One question about `text`'s characters on both sides: the answer, the last
    /// error when it failed and the whole output buffer.
    #[track_caller]
    fn same_letters(
        executor: &mut FunctionExecutor<'_>,
        name: &str,
        flags: u32,
        text: &[u8],
        size: i32,
        room: i32,
    ) {
        let mut host = vec![0xAAu8; text.len() + 8];
        write_bytes(executor, TEXT, text);
        write_bytes(executor, TEXT_OUT, &host);
        let out = host.as_mut_ptr();
        // SAFETY: the buffers are this frame's and as long as they are said to be.
        let (answer, error) = unsafe {
            win32::SetLastError(0);
            let none = std::ptr::null();
            let text = text.as_ptr();
            let answer = match name {
                "GetStringTypeW" => win32::GetStringTypeW(flags, text, size, out),
                "LCMapStringW" => win32::LCMapStringW(0x409, flags, text, size, out, room),
                _ => win32::LCMapStringEx(
                    std::ptr::null(),
                    flags,
                    text,
                    size,
                    out,
                    room,
                    none,
                    none,
                    0,
                ),
            };
            (answer, win32::GetLastError())
        };
        let mut args = vec![
            ArgumentType::Integer(flags.into()),
            ArgumentType::Pointer(TEXT),
            ArgumentType::Integer(size as u32 as u64),
            ArgumentType::Pointer(TEXT_OUT),
        ];
        if name != "GetStringTypeW" {
            let language = if name == "LCMapStringW" { 0x409 } else { 0 };
            args.insert(0, ArgumentType::Integer(language));
            args.push(ArgumentType::Integer(room as u32 as u64));
        }
        if name == "LCMapStringEx" {
            args.extend([0; 3].map(ArgumentType::Integer));
        }
        let guest = call_api_wide(executor, name, args).unwrap() as i32;
        let what = format!("{name}({flags:#x}, {size}, {room})");
        assert_eq!(guest, answer, "{what}: the answer");
        if answer == 0 {
            assert_eq!(guest_last_error(executor), error, "{what}: the last error");
        }
        let mut out = vec![0; host.len()];
        let memory = &executor.vm_context.engine.memory;
        memory.read(TEXT_OUT, &mut out).unwrap();
        let differ = out.iter().zip(&host).position(|(a, b)| a != b);
        assert_eq!(differ, None, "{what}: the output differs at this byte");
    }

    #[test]
    fn letters_are_the_hosts() {
        let mut executor = text_executor();
        let mut all: Vec<u16> = (0..=u16::MAX).collect();
        // Beyond the first plane: Deseret, whose letters have two cases.
        all.extend((0xdc00..0xe000).flat_map(|low| [0xd801, low]));
        let size = all.len() as i32;
        let all = units(&all);
        let short = units(&[0x61, 0x42, 0xe9, 0]);
        same_letters(&mut executor, "GetStringTypeW", 1, &all, size, 0);
        for (flags, size) in [(1, -1), (1, 0), (0, 3), (3, 3)] {
            same_letters(&mut executor, "GetStringTypeW", flags, &short, size, 0);
        }
        for name in ["LCMapStringW", "LCMapStringEx"] {
            for flags in [0x100, 0x200] {
                same_letters(&mut executor, name, flags, &all, size, size);
                for (size, room) in [(-1, 4), (3, 3), (3, 2), (3, 0), (-1, 0), (0, 3), (3, -1)] {
                    same_letters(&mut executor, name, flags, &short, size, room);
                }
            }
            same_letters(&mut executor, name, 0, &short, 3, 3);
        }
    }

    #[test]
    fn a_code_page_is_valid_where_the_host_says_so() {
        let mut executor = text_executor();
        for page in [0, 1, 2, 3, 42, 437, 866, 1251, 1252, 65001] {
            let args = vec![ArgumentType::Integer(page.into())];
            let guest = call_api(&mut executor, "IsValidCodePage", args).unwrap();
            // SAFETY: takes a number.
            let host = unsafe { win32::IsValidCodePage(page) };
            assert_eq!(guest as i32, host, "{page}");
        }
        let guest = call_api(&mut executor, "AreFileApisANSI", vec![]).unwrap();
        // SAFETY: takes nothing.
        assert_eq!(guest as i32, unsafe { win32::AreFileApisANSI() });
    }

    #[test]
    fn fls_get_value_2_leaves_the_last_error_alone() {
        let mut executor = text_executor();
        let error = vec![ArgumentType::Integer(77)];
        call_api(&mut executor, "SetLastError", error).unwrap();
        // SAFETY: a slot of this test's own, freed below.
        let slot = unsafe { win32::FlsAlloc(std::ptr::null_mut()) };
        unsafe { win32::FlsSetValue(slot, 0x1234 as *mut u8) };
        let args = vec![ArgumentType::Pointer(0)];
        let own = call_api(&mut executor, "FlsAlloc", args).unwrap();
        let args = vec![ArgumentType::Integer(own), ArgumentType::Integer(0x1234)];
        call_api(&mut executor, "FlsSetValue", args).unwrap();
        for (index, host_index) in [(own, slot), (5000, 5000)] {
            let args = vec![ArgumentType::Integer(index)];
            let guest = call_api(&mut executor, "FlsGetValue2", args).unwrap();
            // SAFETY: the slot above, and an index no slot has.
            let (host, error) = unsafe {
                win32::SetLastError(77);
                let value = win32::FlsGetValue2(host_index) as u64;
                (value, win32::GetLastError())
            };
            assert_eq!((guest, guest_last_error(&mut executor)), (host, error));
        }
        // SAFETY: allocated above.
        unsafe { win32::FlsFree(slot) };
    }

    /// Every lead, and continuation bytes on both sides of each limit, broken
    /// and whole, alone and across the pieces a long text is converted in.
    #[test]
    fn utf8_is_converted_as_the_host_does() {
        const BYTES: [u8; 22] = [
            0x41, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf, 0xe0, 0xe1,
            0xed, 0xef, 0xf0, 0xf1, 0xf4, 0xf5, 0xf8, 0xff,
        ];
        let mut executor = text_executor();
        let utf8 = 65001;
        let mut joined = Vec::new();
        for a in BYTES {
            for b in BYTES {
                for c in BYTES {
                    joined.extend([a, b, c, 0x41]);
                    joined.extend([a, b, c, 0x80, 0x41]);
                }
            }
        }
        let size = joined.len() as i32;
        for flags in [0, 8] {
            same_conversion(
                &mut executor,
                true,
                (utf8, flags),
                &joined,
                size,
                size,
                None,
            );
        }
        for a in BYTES {
            for b in BYTES {
                for size in [1, 2] {
                    same_conversion(&mut executor, true, (utf8, 8), &[a, b], size, 8, None);
                }
            }
        }
        // A real U+FFFD is no error.
        for text in ["\u{fffd}", "a\u{fffd}\u{20ac}\u{1f600}"] {
            let (text, size) = (text.as_bytes(), text.len() as i32);
            same_conversion(&mut executor, true, (utf8, 8), text, size, 8, None);
        }
        const UNITS: [u16; 10] = [
            0x41, 0x7f, 0x80, 0x7ff, 0x800, 0xd7ff, 0xd83d, 0xde00, 0xe000, 0xfffd,
        ];
        let mut joined = Vec::new();
        for a in UNITS {
            for b in UNITS {
                for c in UNITS {
                    joined.extend([a, b, c]);
                }
                for flags in [0, 0x80] {
                    let text = units(&[a, b]);
                    same_conversion(&mut executor, false, (utf8, flags), &text, 2, 8, None);
                }
            }
        }
        for shift in 0..2 {
            let text = units(&[&vec![0x41; 4095 + shift], &joined[..]].concat());
            let size = text.len() as i32 / 2;
            for flags in [0, 0x80] {
                let to = (utf8, flags);
                same_conversion(&mut executor, false, to, &text, size, size * 3, None);
            }
        }
    }

    #[test]
    fn a_conversion_that_cannot_be_done_fails_as_the_hosts_does() {
        let mut executor = text_executor();
        let narrow = "ab\u{20ac}\u{1f600}c\0".as_bytes();
        let wide = units(&[0x61, 0x62, 0x20ac, 0xd83d, 0xde00, 0x63, 0]);
        for page in [1252, 65001] {
            for room in -1..14 {
                for size in [-2, -1, 0, 1, 5, 6, 9] {
                    same_conversion(&mut executor, true, (page, 0), narrow, size, room, None);
                    let size = size.min(6);
                    same_conversion(&mut executor, false, (page, 0), &wide, size, room, None);
                }
            }
            for flags in [0x10, 0x100, 0x8000_0000] {
                same_conversion(&mut executor, true, (page, flags), narrow, 3, 8, None);
            }
            for flags in [0x80, 0x1000, 0x8000_0000] {
                same_conversion(&mut executor, false, (page, flags), &wide, 3, 8, None);
            }
        }
        same_conversion(&mut executor, true, (1252, 3), narrow, 3, 8, None);
    }

    /// A function this process can call, by the name a guest imports it by.
    fn host_function(name: &str) -> extern "system" fn(usize, usize, usize, usize) -> usize {
        let name_z = std::ffi::CString::new(name).unwrap();
        // SAFETY: both modules are loaded in this process; the caller passes as
        // many arguments as the function takes, and the x64 convention ignores more.
        unsafe {
            let found = ["kernel32.dll", "ucrtbase.dll"].iter().find_map(|module| {
                let module = win32::GetModuleHandleW(wide(module).as_ptr());
                let address = win32::GetProcAddress(module, name_z.as_ptr().cast());
                (!address.is_null()).then_some(address)
            });
            std::mem::transmute(found.unwrap_or_else(|| panic!("no {name} on this host")))
        }
    }

    /// `name(target, args...)` on both sides. A text argument is copied into a
    /// buffer of the side's own; what comes back and the target are compared.
    #[track_caller]
    fn same_string_call(
        executor: &mut FunctionExecutor<'_>,
        name: &str,
        wide: bool,
        target: Option<&str>,
        args: &[Result<usize, Option<&str>>],
    ) {
        let encode = |text: &str| -> Vec<u8> {
            let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
            let bytes = if wide { 2 } else { 1 };
            units
                .iter()
                .flat_map(|unit| unit.to_le_bytes().into_iter().take(bytes))
                .collect()
        };
        let mut held = vec![0xAAu8; 64];
        if let Some(text) = target {
            let text = encode(text);
            held[..text.len()].copy_from_slice(&text);
        }
        write_bytes(executor, TEXT, &held);
        let host_target = held.as_mut_ptr() as usize;
        let mut host = [host_target, 0, 0, 0];
        let mut guest = vec![ArgumentType::Pointer(TEXT)];
        let mut texts = Vec::new();
        for (index, arg) in args.iter().enumerate() {
            let value = match arg {
                Ok(value) => {
                    guest.push(ArgumentType::Integer(*value as u64));
                    *value
                }
                Err(None) => {
                    guest.push(ArgumentType::Pointer(0));
                    0
                }
                Err(Some(text)) => {
                    texts.push(encode(text));
                    write_bytes(executor, TEXT_OUT, texts.last().unwrap());
                    guest.push(ArgumentType::Pointer(TEXT_OUT));
                    texts.last().unwrap().as_ptr() as usize
                }
            };
            host[index + 1] = value;
        }
        let function = host_function(name);
        let expected = function(host[0], host[1], host[2], host[3]);
        let answer = call_api_wide(executor, name, guest).unwrap();
        let what = format!("{name}({target:?}, {args:?})");
        if expected == host_target {
            assert_eq!(answer, TEXT, "{what}: the target comes back");
        } else {
            assert_eq!(answer as u32, expected as u32, "{what}: the answer");
        }
        let mut after = vec![0; held.len()];
        let memory = &executor.vm_context.engine.memory;
        memory.read(TEXT, &mut after).unwrap();
        // The host's checked copies write characters the caller is not meant to
        // see again behind the terminator of a refused copy; so does the guest's.
        assert_eq!(after, held, "{what}: the target");
    }

    /// The encoded value is the process's own; what a program can rely on is
    /// that it is another one, null included, and that decoding brings it back.
    #[test]
    fn an_encoded_pointer_decodes_to_itself() {
        let mut executor = executor();
        for pointer in [0usize, 1, 0x1_4000_1000, 0x7fff_1234_5678, usize::MAX] {
            let host = host_function("EncodePointer")(pointer, 0, 0, 0);
            assert_ne!(host, pointer);
            assert_eq!(host_function("DecodePointer")(host, 0, 0, 0), pointer);
            let mut call = |name, value: u64| {
                call_api(&mut executor, name, vec![ArgumentType::Integer(value)]).unwrap()
            };
            let guest = call("EncodePointer", pointer as u64);
            assert_ne!(guest, pointer as u64);
            assert_eq!(call("DecodePointer", guest), pointer as u64);
        }
    }

    const SOURCES: [Result<usize, Option<&str>>; 3] =
        [Err(Some("")), Err(Some("a")), Err(Some("hello"))];

    #[test]
    fn strings_are_copied_and_joined_as_the_host_does() {
        let mut executor = text_executor();
        for (wide, copy, join, copy_some, join_some) in [
            (false, "strcpy", "strcat", "strncpy", "strncat"),
            (true, "wcscpy", "wcscat", "wcsncpy", "wcsncat"),
        ] {
            for source in SOURCES {
                same_string_call(&mut executor, copy, wide, None, &[source]);
                same_string_call(&mut executor, join, wide, Some("ab"), &[source]);
                for count in [0, 1, 2, 5, 6, 12] {
                    let args = [source, Ok(count)];
                    same_string_call(&mut executor, copy_some, wide, None, &args);
                    same_string_call(&mut executor, join_some, wide, Some("ab"), &args);
                }
            }
        }
    }

    #[test]
    fn the_checked_string_copies_refuse_what_the_hosts_refuse() {
        let mut executor = text_executor();
        // SAFETY: this thread's handler only returns; removed below.
        unsafe {
            crt::_set_thread_local_invalid_parameter_handler(Some(swallow_invalid_parameter))
        };
        for (wide, copy, join, copy_some, join_some) in [
            (false, "strcpy_s", "strcat_s", "strncpy_s", "strncat_s"),
            (true, "wcscpy_s", "wcscat_s", "wcsncpy_s", "wcsncat_s"),
        ] {
            for source in SOURCES.into_iter().chain([Err(None)]) {
                for room in 0..10 {
                    let args = [Ok(room), source];
                    same_string_call(&mut executor, copy, wide, None, &args);
                    same_string_call(&mut executor, join, wide, Some("ab"), &args);
                    for count in [0, 1, 2, 3, 5, 6, 9, usize::MAX] {
                        let args = [Ok(room), source, Ok(count)];
                        same_string_call(&mut executor, copy_some, wide, None, &args);
                        same_string_call(&mut executor, join_some, wide, Some("ab"), &args);
                    }
                }
            }
        }
        // SAFETY: as above.
        unsafe { crt::_set_thread_local_invalid_parameter_handler(None) };
    }

    #[test]
    fn kernel32_copies_strings_as_the_host_does() {
        let mut executor = text_executor();
        for (wide, copy, join, copy_some) in [
            (false, "lstrcpyA", "lstrcatA", "lstrcpynA"),
            (true, "lstrcpyW", "lstrcatW", "lstrcpynW"),
        ] {
            for source in SOURCES.into_iter().chain([Err(None)]) {
                same_string_call(&mut executor, copy, wide, Some("ab"), &[source]);
                same_string_call(&mut executor, join, wide, Some("ab"), &[source]);
                for room in [0, 1, 2, 5, 6, 12] {
                    let args = [source, Ok(room)];
                    same_string_call(&mut executor, copy_some, wide, None, &args);
                }
            }
        }
    }

    #[test]
    fn bounded_lengths_and_the_case_of_a_letter_are_the_hosts() {
        let mut executor = text_executor();
        for (wide, name) in [(false, "strnlen"), (true, "wcsnlen")] {
            for count in [0, 1, 4, 5, 9] {
                same_string_call(&mut executor, name, wide, Some("hello"), &[Ok(count)]);
            }
        }
        for name in ["toupper", "tolower"] {
            let function = host_function(name);
            for value in (0..=255).chain([u32::MAX]) {
                let args = vec![ArgumentType::Integer(value.into())];
                let answer = call_api(&mut executor, name, args).unwrap() as u32;
                let expected = function(value as usize, 0, 0, 0) as u32;
                assert_eq!(answer, expected, "{name}({value:#x})");
            }
        }
    }

    /// Whatever this machine is set to, and `CP_ACP` follows.
    #[test]
    fn the_guest_is_on_an_english_machine() {
        let mut executor = text_executor();
        assert_eq!(call_api(&mut executor, "GetACP", vec![]).unwrap(), 1252);
        assert_eq!(call_api(&mut executor, "GetOEMCP", vec![]).unwrap(), 437);
        write_bytes(&mut executor, TEXT, &[0x80]);
        for (page, unit) in [(0, 0x20ac), (1, 0xc7)] {
            let args = vec![
                ArgumentType::Integer(page),
                ArgumentType::Integer(0),
                ArgumentType::Pointer(TEXT),
                ArgumentType::Integer(1),
                ArgumentType::Pointer(TEXT_OUT),
                ArgumentType::Integer(1),
            ];
            assert_eq!(
                call_api_wide(&mut executor, "MultiByteToWideChar", args).unwrap(),
                1
            );
            let memory = &executor.vm_context.engine.memory;
            assert_eq!(memory.read_u16(TEXT_OUT).unwrap(), unit);
        }
    }

    // =======================================================================
    // The CRT allocator
    //
    // Why these cases exist: `malloc` is not `HeapAlloc` with a shorter name.
    // Three of its rules are the *opposite* of the heap family's, and each was
    // taken off the host below rather than out of the C standard.
    // =======================================================================

    /// The size the host reports for a block the host's `malloc` handed out,
    /// asked two ways so a disagreement between them is visible.
    ///
    /// `HeapSize(GetProcessHeap(), …)` answering at all is the measurement that
    /// says the UCRT allocates out of the process heap on this machine, which
    /// is the premise the shim is built on.
    fn host_malloc_size(bytes: usize) -> (usize, usize) {
        // SAFETY: the block is freed before returning and never dereferenced.
        unsafe {
            let block = crt::malloc(bytes);
            assert!(!block.is_null(), "the host's malloc refused {bytes} bytes");
            assert_ne!(
                win32::HeapValidate(win32::GetProcessHeap(), 0, block),
                0,
                "this host's malloc does not allocate out of the process heap, which is the \
                 premise `crt.rs` is built on; report this rather than relaxing it"
            );
            let sizes = (
                crt::_msize(block),
                win32::HeapSize(win32::GetProcessHeap(), 0, block),
            );
            crt::free(block);
            sizes
        }
    }

    #[test]
    fn malloc_of_nothing_is_one_byte_on_both_sides() {
        // The rule that is *not* the heap's: `HeapAlloc(h, 0, 0)` gives a
        // zero-byte block and `malloc(0)` gives a one-byte one.
        let (host_msize, host_heap_size) = host_malloc_size(0);
        assert_eq!(
            (host_msize, host_heap_size),
            (1, 1),
            "this host's malloc(0) is not a one-byte block; the shim rounds because this said 1"
        );

        let mut executor = executor();
        let block = call_api(&mut executor, "malloc", vec![ArgumentType::Integer(0)]).unwrap();
        assert_ne!(block, 0, "malloc(0) must not answer NULL");
        let heap = call_api(&mut executor, "GetProcessHeap", vec![]).unwrap();
        let reported = call_api(
            &mut executor,
            "HeapSize",
            vec![
                ArgumentType::Pointer(heap),
                ArgumentType::Integer(0),
                ArgumentType::Pointer(block),
            ],
        )
        .unwrap();
        assert_eq!(
            reported, host_heap_size as u64,
            "a guest that sizes its own malloc(0) block must get the host's number"
        );
    }

    #[test]
    fn malloc_reports_the_request_back_the_way_the_host_does() {
        let mut executor = executor();
        let heap = call_api(&mut executor, "GetProcessHeap", vec![]).unwrap();
        let mut merged = 0u64;
        for i in 0..64u64 {
            let request = 1 + 7 * i;
            let (host_msize, host_heap_size) = host_malloc_size(request as usize);
            assert_eq!(host_msize, host_heap_size);

            let block = call_api(
                &mut executor,
                "malloc",
                vec![ArgumentType::Integer(request)],
            )
            .unwrap();
            assert_ne!(block, 0, "malloc({request}) answered NULL");
            merged |= block;
            let reported = call_api(
                &mut executor,
                "HeapSize",
                vec![
                    ArgumentType::Pointer(heap),
                    ArgumentType::Integer(0),
                    ArgumentType::Pointer(block),
                ],
            )
            .unwrap();
            assert_eq!(
                reported, host_heap_size as u64,
                "the size of a malloc({request}) block"
            );
        }
        assert!(
            merged.trailing_zeros() >= host_measured_heap_alignment(),
            "the CRT's blocks come out of the same heap, so they meet the same alignment"
        );
    }

    #[test]
    fn calloc_zeroes_what_it_hands_out_and_refuses_a_product_that_overflows() {
        let mut executor = executor();
        // SAFETY: freed before the assertion, never dereferenced beyond the
        // 63 bytes it was asked for.
        let (host_size, host_zeroed) = unsafe {
            let block = crt::calloc(7, 9);
            assert!(!block.is_null());
            let size = crt::_msize(block);
            let zeroed = (0..63).all(|i| *block.add(i) == 0);
            crt::free(block);
            (size, zeroed)
        };
        assert_eq!((host_size, host_zeroed), (63, true));

        // The block has to be *dirtied* first, and this is not belt and
        // braces: a freshly mapped emulated arena reads as zeroes, so a
        // `calloc` that never zeroed anything passed this case until a mutation
        // proved it could. The allocator reuses a freed block of the same size,
        // so filling one with 0xFF and releasing it puts the next `calloc` on
        // top of bytes that are not zero.
        let dirty = call_api(&mut executor, "malloc", vec![ArgumentType::Integer(63)]).unwrap();
        executor
            .vm_context
            .engine
            .memory
            .write(dirty, &[0xFFu8; 64])
            .unwrap();
        call_api(&mut executor, "free", vec![ArgumentType::Pointer(dirty)]).unwrap();

        let block = call_api(
            &mut executor,
            "calloc",
            vec![ArgumentType::Integer(7), ArgumentType::Integer(9)],
        )
        .unwrap();
        assert_eq!(
            block, dirty,
            "this case is only a test of zeroing if the block it gets back is the one it just \
             filled with 0xFF; the allocator reuses a free block of the same size, and if that \
             ever stops being true this needs a different way to dirty it"
        );
        let mut seen = vec![0u8; 63];
        executor
            .vm_context
            .engine
            .memory
            .read(block, &mut seen)
            .unwrap();
        assert!(seen.iter().all(|byte| *byte == 0), "calloc must zero");

        // A product that wraps must answer NULL rather than a small block the
        // guest then writes 2^64 bytes into. The host is not asked here: its
        // own answer for a request this size is an out-of-memory NULL, and the
        // wrap is arithmetic rather than allocator behaviour.
        let overflowed = call_api(
            &mut executor,
            "calloc",
            vec![
                ArgumentType::Integer(u64::MAX / 2 + 1),
                ArgumentType::Integer(4),
            ],
        )
        .unwrap();
        assert_eq!(overflowed, 0, "calloc(2^63, 4) wraps and must answer NULL");
    }

    #[test]
    fn realloc_follows_the_three_rules_that_are_not_heap_realloc_s() {
        // Measured on the host, all three in one place because the shim's
        // whole risk here is copying `HeapReAlloc`'s answers instead.
        // SAFETY: every block below is freed on exactly one path.
        let (host_from_null, host_to_zero, host_grow_preserved) = unsafe {
            let fresh = crt::realloc(std::ptr::null_mut(), 32);
            let from_null = (!fresh.is_null(), crt::_msize(fresh));
            let to_zero = crt::realloc(fresh, 0).is_null();

            let block = crt::malloc(16);
            *block = 0xAB;
            let grown = crt::realloc(block, 4096);
            let preserved = (!grown.is_null(), *grown, crt::_msize(grown));
            crt::free(grown);
            (from_null, to_zero, preserved)
        };
        assert_eq!(host_from_null, (true, 32));
        assert!(
            host_to_zero,
            "this host's realloc(p, 0) frees and answers NULL; the shim does because this did"
        );
        assert_eq!(host_grow_preserved, (true, 0xAB, 4096));

        let mut executor = executor();
        let heap = call_api(&mut executor, "GetProcessHeap", vec![]).unwrap();

        let fresh = call_api(
            &mut executor,
            "realloc",
            vec![ArgumentType::Pointer(0), ArgumentType::Integer(32)],
        )
        .unwrap();
        assert_ne!(fresh, 0, "realloc(NULL, 32) allocates");
        assert_eq!(
            call_api(
                &mut executor,
                "HeapSize",
                vec![
                    ArgumentType::Pointer(heap),
                    ArgumentType::Integer(0),
                    ArgumentType::Pointer(fresh),
                ],
            )
            .unwrap(),
            32
        );

        let released = call_api(
            &mut executor,
            "realloc",
            vec![ArgumentType::Pointer(fresh), ArgumentType::Integer(0)],
        )
        .unwrap();
        assert_eq!(released, 0, "realloc(p, 0) answers NULL");
        // And it really released it: the block is gone, so sizing it is the
        // loud refusal the heap gives for a pointer it never handed out. A
        // shim that answered NULL without freeing would leak on every guest
        // that uses the idiom, and nothing else here would notice.
        assert!(
            call_api(
                &mut executor,
                "HeapSize",
                vec![
                    ArgumentType::Pointer(heap),
                    ArgumentType::Integer(0),
                    ArgumentType::Pointer(fresh),
                ],
            )
            .is_err(),
            "realloc(p, 0) must free p, not merely answer NULL"
        );

        let block = call_api(&mut executor, "malloc", vec![ArgumentType::Integer(16)]).unwrap();
        executor
            .vm_context
            .engine
            .memory
            .write_u8(block, 0xAB)
            .unwrap();
        let grown = call_api(
            &mut executor,
            "realloc",
            vec![ArgumentType::Pointer(block), ArgumentType::Integer(4096)],
        )
        .unwrap();
        assert_ne!(grown, 0);
        assert_eq!(
            executor.vm_context.engine.memory.read_u8(grown).unwrap(),
            0xAB,
            "a grown block keeps its contents"
        );
        assert_eq!(
            call_api(
                &mut executor,
                "HeapSize",
                vec![
                    ArgumentType::Pointer(heap),
                    ArgumentType::Integer(0),
                    ArgumentType::Pointer(grown),
                ],
            )
            .unwrap(),
            4096
        );

        // free(NULL) returns, on both sides.
        // SAFETY: freeing a null pointer is defined and does nothing.
        unsafe { crt::free(std::ptr::null_mut()) };
        assert_eq!(
            call_api(&mut executor, "free", vec![ArgumentType::Pointer(0)]).unwrap(),
            0
        );
    }

    #[test]
    fn callnewh_answers_zero_for_every_size_as_the_host_does() {
        // Resolved by name rather than declared, because `_callnewh` is not in
        // any import library this test links.
        let address = ucrt_export(c"_callnewh");
        // SAFETY: `_callnewh` takes one `size_t` and returns `int`; with no
        // new-handler installed it does not call anything.
        let host: [i32; 3] = unsafe {
            let f: extern "C" fn(usize) -> i32 = std::mem::transmute(address);
            [f(0), f(32), f(usize::MAX)]
        };
        assert_eq!(host, [0, 0, 0]);

        let mut executor = executor();
        for (index, size) in [0u64, 32, u64::MAX].into_iter().enumerate() {
            let guest = call_api(
                &mut executor,
                "_callnewh",
                vec![ArgumentType::Integer(size)],
            )
            .unwrap();
            assert_eq!(as_c_int(guest), host[index], "_callnewh({size})");
        }
    }

    /// A function out of `ucrtbase`, by name — the CRT's counterpart to
    /// [`ntdll_export`].
    fn ucrt_export(name: &std::ffi::CStr) -> *mut u8 {
        // SAFETY: `ucrtbase` is loaded in this process because this crate
        // links against it, and the name is NUL-terminated by construction.
        unsafe {
            let ucrt = win32::GetModuleHandleW(wide("ucrtbase.dll").as_ptr());
            assert!(
                !ucrt.is_null(),
                "this process has no ucrtbase, so it cannot be the CRT reference"
            );
            let address = win32::GetProcAddress(ucrt, name.as_ptr() as *const u8);
            assert!(
                !address.is_null(),
                "this host's ucrtbase does not export {name:?}"
            );
            address
        }
    }

    #[test]
    fn the_locale_locks_are_the_no_ops_a_single_thread_makes_them() {
        // The host's are real locks; what is compared is that a nested
        // lock/unlock pair returns on both sides, which is the whole of what a
        // single-threaded guest can observe — they take no arguments and
        // return nothing.
        let lock = ucrt_export(c"_lock_locales");
        let unlock = ucrt_export(c"_unlock_locales");
        // SAFETY: both take no arguments and return nothing; every acquire
        // below is released on this thread before the frame ends.
        unsafe {
            let l: extern "C" fn() = std::mem::transmute(lock);
            let u: extern "C" fn() = std::mem::transmute(unlock);
            l();
            l();
            u();
            u();
        }

        let mut executor = executor();
        for name in [
            "_lock_locales",
            "_lock_locales",
            "_unlock_locales",
            "_unlock_locales",
        ] {
            call_api(&mut executor, name, vec![])
                .unwrap_or_else(|error| panic!("`{name}` failed on the emulated side: {error}"));
        }
    }

    // =======================================================================
    // The local and global heaps
    //
    // Why these cases exist: `LocalAlloc` and `GlobalAlloc` look like the same
    // function and are not — they validate *different flag masks*, which was
    // found by walking every bit against both. And `LMEM_MOVEABLE` returns
    // something that is not a pointer, which is the one place in this file
    // where the shim deliberately fails where the host succeeds.
    // =======================================================================

    /// Every flag bit worth asking about, including the three the two families
    /// disagree on and the two both reject.
    const LOCAL_FLAG_PROBES: [u32; 16] = [
        0x0000, 0x0002, 0x0010, 0x0020, 0x0040, 0x0042, 0x0080, 0x0100, 0x0200, 0x0400, 0x0800,
        0x0F00, 0x1000, 0x2000, 0x4000, 0x8000,
    ];

    /// `LMEM_MOVEABLE`, the bit the shim refuses.
    const LMEM_MOVEABLE: u32 = 0x0002;

    #[test]
    fn the_two_families_reject_the_flags_the_host_rejects_and_differ_where_it_differs() {
        let mut executor = executor();
        let mut disagreements = 0;

        for flag in LOCAL_FLAG_PROBES {
            for family in ["Local", "Global"] {
                // SAFETY: a successful block is freed immediately and never
                // dereferenced; a movable handle is freed through the same
                // `*Free` that made it, which is what it is for.
                let (host_refused, host_error) = unsafe {
                    win32::SetLastError(LAST_ERROR_SENTINEL);
                    let block = if family == "Local" {
                        win32::LocalAlloc(flag, 16)
                    } else {
                        win32::GlobalAlloc(flag, 16)
                    };
                    let error = win32::GetLastError();
                    if !block.is_null() {
                        if family == "Local" {
                            win32::LocalFree(block);
                        } else {
                            win32::GlobalFree(block);
                        }
                    }
                    (block.is_null(), error)
                };

                guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
                let guest = call_api(
                    &mut executor,
                    &format!("{family}Alloc"),
                    vec![
                        ArgumentType::Integer(u64::from(flag)),
                        ArgumentType::Integer(16),
                    ],
                );

                if flag & LMEM_MOVEABLE != 0 {
                    // The deliberate divergence, asserted rather than glossed:
                    // the host hands back a handle, and this shim stops instead
                    // of pretending it is memory.
                    assert!(
                        !host_refused,
                        "the host services LMEM_MOVEABLE, which is why the shim has to refuse it \
                         rather than merely not implement it"
                    );
                    assert!(
                        guest.is_err(),
                        "{family}Alloc({flag:#06x}) must refuse LMEM_MOVEABLE loudly; a plain \
                         pointer there is a handle the guest would dereference"
                    );
                    continue;
                }

                let block = guest.unwrap_or_else(|error| {
                    panic!("`{family}Alloc({flag:#06x})` failed on the emulated side: {error}")
                });
                assert_eq!(
                    block == 0,
                    host_refused,
                    "{family}Alloc({flag:#06x}): the host {} and the shim {}",
                    if host_refused { "refused" } else { "allocated" },
                    if block == 0 { "refused" } else { "allocated" }
                );
                if host_refused {
                    assert_eq!(
                        guest_last_error(&mut executor),
                        host_error,
                        "{family}Alloc({flag:#06x}) failure code"
                    );
                } else {
                    call_api(
                        &mut executor,
                        &format!("{family}Free"),
                        vec![ArgumentType::Pointer(block)],
                    )
                    .unwrap();
                }
            }

            // SAFETY: as above; both blocks are released.
            let (local_ok, global_ok) = unsafe {
                let l = win32::LocalAlloc(flag, 16);
                let g = win32::GlobalAlloc(flag, 16);
                let pair = (!l.is_null(), !g.is_null());
                if !l.is_null() {
                    win32::LocalFree(l);
                }
                if !g.is_null() {
                    win32::GlobalFree(g);
                }
                pair
            };
            if local_ok != global_ok {
                disagreements += 1;
            }
        }

        assert_eq!(
            disagreements, 3,
            "the two masks differ on exactly three bits on this host (0x1000, 0x2000, 0x4000); \
             if that changes, `local_heap.rs`'s two constants have to change with it rather \
             than this number being relaxed"
        );
    }

    #[test]
    fn the_local_heap_reports_the_request_the_host_reports() {
        let mut executor = executor();
        let mut merged = 0u64;
        for request in [0u64, 1, 8, 15, 48, 100, 4096] {
            // SAFETY: the block is freed before the frame ends and only the
            // bytes it was given are read.
            let (host_size, host_zeroed) = unsafe {
                let block = win32::LocalAlloc(0x0040, request as usize); // LPTR
                assert!(!block.is_null(), "the host refused LPTR {request}");
                let size = win32::LocalSize(block);
                let zeroed = (0..request as usize).all(|i| *block.add(i) == 0);
                win32::LocalFree(block);
                (size, zeroed)
            };
            assert_eq!(
                host_size, request as usize,
                "this host's LocalSize reports the request; the shim does because this did"
            );
            assert!(host_zeroed);

            let block = call_api(
                &mut executor,
                "LocalAlloc",
                vec![
                    ArgumentType::Integer(0x0040),
                    ArgumentType::Integer(request),
                ],
            )
            .unwrap();
            assert_ne!(block, 0, "LocalAlloc(LPTR, {request})");
            merged |= block;
            assert_eq!(
                call_api(
                    &mut executor,
                    "LocalSize",
                    vec![ArgumentType::Pointer(block)]
                )
                .unwrap(),
                host_size as u64,
                "LocalSize of an LPTR {request}"
            );
            call_api(
                &mut executor,
                "LocalFree",
                vec![ArgumentType::Pointer(block)],
            )
            .unwrap();
        }
        assert!(merged.trailing_zeros() >= host_measured_heap_alignment());
    }

    #[test]
    fn an_lptr_allocation_zeroes_a_block_that_was_not_already_zero() {
        // Its own case, on its own executor, for a reason worth stating: a
        // freshly mapped emulated arena reads as zeroes, so "the block came
        // back zeroed" proves nothing until the block has been *dirtied*. The
        // mutation that removed the zeroing survived the version of this that
        // checked the pointer LocalAlloc returned without doing that.
        //
        // One executor and one size, because the allocator's free list hands
        // out the first block large enough rather than the most recently
        // released one — with several free blocks in flight, which one comes
        // back is policy, and this case needs it to be the dirty one.
        const SIZE: u64 = 64;

        // SAFETY: the block is freed before the frame ends and only the bytes
        // it was given are read.
        let host_zeroed = unsafe {
            let block = win32::LocalAlloc(0x0040, SIZE as usize); // LPTR
            assert!(!block.is_null());
            let zeroed = (0..SIZE as usize).all(|i| *block.add(i) == 0);
            win32::LocalFree(block);
            zeroed
        };
        assert!(
            host_zeroed,
            "LPTR is LMEM_FIXED|LMEM_ZEROINIT on the host too"
        );

        let mut executor = executor();
        let dirty = call_api(&mut executor, "malloc", vec![ArgumentType::Integer(SIZE)]).unwrap();
        executor
            .vm_context
            .engine
            .memory
            .write(dirty, &[0xFFu8; SIZE as usize])
            .unwrap();
        call_api(&mut executor, "free", vec![ArgumentType::Pointer(dirty)]).unwrap();

        let block = call_api(
            &mut executor,
            "LocalAlloc",
            vec![ArgumentType::Integer(0x0040), ArgumentType::Integer(SIZE)],
        )
        .unwrap();
        assert_eq!(
            block, dirty,
            "this case only tests zeroing if it gets back the block it filled with 0xFF"
        );
        let mut seen = vec![0u8; SIZE as usize];
        executor
            .vm_context
            .engine
            .memory
            .read(block, &mut seen)
            .unwrap();
        assert!(seen.iter().all(|byte| *byte == 0), "LPTR must zero");
    }

    #[test]
    fn the_local_heap_touches_the_last_error_exactly_where_the_host_touches_it() {
        // Three calls, and the host leaves the error alone in two of them. A
        // shim that "helpfully" cleared it on success would break a guest that
        // reads GetLastError after a failing call and a LocalFree.
        // SAFETY: the block is freed by the very call being measured.
        let host_free_null =
            host_with_last_error(|| unsafe { win32::LocalFree(std::ptr::null_mut()) as u64 });
        // SAFETY: as above.
        let host_free_live = host_with_last_error(|| unsafe {
            let block = win32::LocalAlloc(0, 16);
            assert!(!block.is_null());
            win32::LocalFree(block) as u64
        });
        // SAFETY: `LocalSize` only reads the heap's bookkeeping, and NULL is
        // the documented invalid handle rather than a dereference.
        let host_size_null =
            host_with_last_error(|| unsafe { win32::LocalSize(std::ptr::null_mut()) as u64 });

        assert_eq!(host_free_null, (0, LAST_ERROR_SENTINEL));
        assert_eq!(host_free_live, (0, LAST_ERROR_SENTINEL));
        assert_eq!(
            host_size_null,
            (0, 6),
            "LocalSize(NULL) is ERROR_INVALID_HANDLE and LocalAlloc's bad flag is \
             ERROR_INVALID_PARAMETER; the two codes are why they are measured separately"
        );

        let mut executor = executor();
        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let returned =
            call_api(&mut executor, "LocalFree", vec![ArgumentType::Pointer(0)]).unwrap();
        assert_eq!(
            (returned, guest_last_error(&mut executor)),
            host_free_null,
            "LocalFree(NULL)"
        );

        let block = call_api(
            &mut executor,
            "LocalAlloc",
            vec![ArgumentType::Integer(0), ArgumentType::Integer(16)],
        )
        .unwrap();
        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let returned = call_api(
            &mut executor,
            "LocalFree",
            vec![ArgumentType::Pointer(block)],
        )
        .unwrap();
        assert_eq!(
            (returned, guest_last_error(&mut executor)),
            host_free_live,
            "LocalFree(a live block)"
        );

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let returned =
            call_api(&mut executor, "LocalSize", vec![ArgumentType::Pointer(0)]).unwrap();
        assert_eq!(
            (returned, guest_last_error(&mut executor)),
            host_size_null,
            "LocalSize(NULL)"
        );

        // And GlobalSize is the same function under the other name.
        // SAFETY: as above.
        let host_global_size_null =
            host_with_last_error(|| unsafe { win32::GlobalSize(std::ptr::null_mut()) as u64 });
        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let returned =
            call_api(&mut executor, "GlobalSize", vec![ArgumentType::Pointer(0)]).unwrap();
        assert_eq!(
            (returned, guest_last_error(&mut executor)),
            host_global_size_null,
            "GlobalSize(NULL)"
        );
    }

    #[test]
    fn a_local_realloc_that_may_move_keeps_what_the_block_held() {
        // SAFETY: the block is freed on the one path out.
        let (host_size, host_first) = unsafe {
            let block = win32::LocalAlloc(0, 16);
            assert!(!block.is_null());
            *block = 0x5A;
            let grown = win32::LocalReAlloc(block, 4096, LMEM_MOVEABLE);
            assert!(
                !grown.is_null(),
                "the host's LocalReAlloc with LMEM_MOVEABLE grew a fixed block; the shim's rule \
                 that the flag means 'you may move it' comes from this"
            );
            let measured = (win32::LocalSize(grown), *grown);
            win32::LocalFree(grown);
            measured
        };
        assert_eq!((host_size, host_first), (4096, 0x5A));

        let mut executor = executor();
        let block = call_api(
            &mut executor,
            "LocalAlloc",
            vec![ArgumentType::Integer(0), ArgumentType::Integer(16)],
        )
        .unwrap();
        executor
            .vm_context
            .engine
            .memory
            .write_u8(block, 0x5A)
            .unwrap();
        let grown = call_api(
            &mut executor,
            "LocalReAlloc",
            vec![
                ArgumentType::Pointer(block),
                ArgumentType::Integer(4096),
                ArgumentType::Integer(u64::from(LMEM_MOVEABLE)),
            ],
        )
        .unwrap();
        assert_ne!(grown, 0);
        assert_eq!(
            (
                call_api(
                    &mut executor,
                    "LocalSize",
                    vec![ArgumentType::Pointer(grown)]
                )
                .unwrap(),
                executor.vm_context.engine.memory.read_u8(grown).unwrap()
            ),
            (host_size as u64, host_first),
        );

        // Without LMEM_MOVEABLE the block may not move. The host's own heap
        // can often absorb its neighbour and succeed anyway, so this is a
        // one-way check: where the *host* refuses, the shim must refuse too.
        // The other direction — this allocator refusing an in-place grow the
        // NT heap services — is the failing direction and is documented in
        // `HeapAllocator::reallocate`.
        let shrunk = call_api(
            &mut executor,
            "LocalReAlloc",
            vec![
                ArgumentType::Pointer(grown),
                ArgumentType::Integer(8),
                ArgumentType::Integer(0),
            ],
        )
        .unwrap();
        assert_ne!(shrunk, 0, "a shrink never has to move");
        assert_eq!(
            call_api(
                &mut executor,
                "LocalSize",
                vec![ArgumentType::Pointer(shrunk)]
            )
            .unwrap(),
            8
        );
        call_api(
            &mut executor,
            "LocalFree",
            vec![ArgumentType::Pointer(shrunk)],
        )
        .unwrap();

        // The `Global*` four are the same eight bytes of code under other
        // names, and the host agrees: the same sequence through
        // `GlobalAlloc`/`GlobalReAlloc`/`GlobalSize` gives the same answers.
        // SAFETY: the block is freed on the one path out.
        let host_global = unsafe {
            let block = win32::GlobalAlloc(0, 16);
            assert!(!block.is_null());
            *block = 0x5A;
            let grown = win32::GlobalReAlloc(block, 4096, LMEM_MOVEABLE);
            assert!(!grown.is_null());
            let measured = (win32::GlobalSize(grown) as u64, *grown);
            win32::GlobalFree(grown);
            measured
        };
        assert_eq!(host_global, (4096, 0x5A));

        let block = call_api(
            &mut executor,
            "GlobalAlloc",
            vec![ArgumentType::Integer(0), ArgumentType::Integer(16)],
        )
        .unwrap();
        executor
            .vm_context
            .engine
            .memory
            .write_u8(block, 0x5A)
            .unwrap();
        let grown = call_api(
            &mut executor,
            "GlobalReAlloc",
            vec![
                ArgumentType::Pointer(block),
                ArgumentType::Integer(4096),
                ArgumentType::Integer(u64::from(LMEM_MOVEABLE)),
            ],
        )
        .unwrap();
        assert_ne!(grown, 0);
        assert_eq!(
            (
                call_api(
                    &mut executor,
                    "GlobalSize",
                    vec![ArgumentType::Pointer(grown)]
                )
                .unwrap(),
                executor.vm_context.engine.memory.read_u8(grown).unwrap()
            ),
            host_global,
        );
        call_api(
            &mut executor,
            "GlobalFree",
            vec![ArgumentType::Pointer(grown)],
        )
        .unwrap();
    }

    // =======================================================================
    // Sleep, and the clock it is taken on
    // =======================================================================

    #[test]
    fn a_sleep_moves_the_guests_own_clock_and_not_the_wall_clock() {
        // The host's answer for the return value, which is the only part of
        // `SleepEx` a caller reads: 0 means the interval elapsed rather than an
        // APC interrupting it.
        // SAFETY: a zero-millisecond sleep on this thread.
        let host_ex = unsafe { (win32::SleepEx(0, 0), win32::SleepEx(0, 1)) };
        assert_eq!(
            host_ex,
            (0, 0),
            "SleepEx returns WAIT_IO_COMPLETION only when an APC ran, and a single-fibre \
             emulator has no APC queue"
        );

        let mut executor = executor();
        for (alertable, expected) in [(0u64, host_ex.0), (1, host_ex.1)] {
            assert_eq!(
                call_api(
                    &mut executor,
                    "SleepEx",
                    vec![ArgumentType::Integer(0), ArgumentType::Integer(alertable)]
                )
                .unwrap(),
                u64::from(expected),
                "SleepEx(0, {alertable})"
            );
        }

        // The guest's own clock has to move by what the guest asked for, read
        // through the same `GetTickCount64` a real program would use.
        //
        // Ten minutes asked, five seconds allowed (task GATEFLAKE-A fix
        // round 1, M3). The bound was 1 s against a 5 s sleep, which a busy
        // host could fail on a call that never slept; raising it to 5 s gave
        // up a shim that sleeps *part* of what was asked (a cap, `ms / 10`).
        // Asking for 600 s instead keeps both: a host sleep of any fraction
        // down to 1/120 of the request reaches the 5 s bound whatever the
        // load, and a call that did not sleep reaches it only by being held
        // off for 5 s, which is a hang at this size, not a busy host (the
        // call is microseconds). What it still cannot see is a shim whose
        // host sleep is capped under 5 s.
        const ASKED_MS: u64 = 600_000;
        let before = call_api(&mut executor, "GetTickCount64", vec![]).unwrap();
        let started = std::time::Instant::now();
        call_api(
            &mut executor,
            "Sleep",
            vec![ArgumentType::Integer(ASKED_MS)],
        )
        .unwrap();
        let elapsed = started.elapsed();
        let after = call_api(&mut executor, "GetTickCount64", vec![]).unwrap();
        assert_eq!(
            after - before,
            ASKED_MS,
            "a guest that sleeps ten minutes and then reads the tick count must see ten minutes of them"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "and the analysis run must not actually have waited any part of the ten minutes — it waited {:?}. Sleeping the host thread is the version of this that looks right and burns an afternoon on a target that polls",
            elapsed
        );
    }

    #[test]
    fn output_debug_string_leaves_the_last_error_where_it_found_it() {
        // Measured on the host: with no debugger attached the call is observable
        // only by not being observable, and the error code is part of that.
        let text = terminated(b"rdex oracle probe");
        // SAFETY: `text` is this frame's and NUL-terminated.
        let host = host_with_last_error(|| unsafe {
            win32::OutputDebugStringA(text.as_ptr());
            0
        });
        assert_eq!(host, (0, LAST_ERROR_SENTINEL));

        let mut executor = executor();
        write_bytes(&mut executor, LEFT, &text);
        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let returned = call_api(
            &mut executor,
            "OutputDebugStringA",
            vec![ArgumentType::Pointer(LEFT)],
        )
        .unwrap();
        assert_eq!((returned, guest_last_error(&mut executor)), host);

        // Including for a pointer that is not a string: the host does not fault
        // the caller, so neither may this. A shim that read the argument would
        // stop the run here.
        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        call_api(
            &mut executor,
            "OutputDebugStringW",
            vec![ArgumentType::Pointer(0xDEAD_BEEF)],
        )
        .unwrap();
        assert_eq!(guest_last_error(&mut executor), LAST_ERROR_SENTINEL);
    }

    // =======================================================================
    // Event Tracing for Windows, provider side
    //
    // Why these cases exist: the ETW shims claim that "no session is
    // listening" is a *state the host can be in*, and that everything they
    // return is what a real provider is told in that state. That is a claim
    // about this machine, so it is checked against this machine — with a
    // provider GUID generated for the purpose, which no session on any host
    // has ever enabled.
    //
    // The variables here are the ones a shim gets wrong: the status code, the
    // handle's shape, and **whether `GetLastError` was touched**. All three
    // are read from the host first and required of the shim afterwards.
    // =======================================================================

    /// `EVENT_DESCRIPTOR`, 16 bytes, so the host has something real to point
    /// at where the shims take a `PCEVENT_DESCRIPTOR`.
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct EventDescriptor {
        id: u16,
        version: u8,
        channel: u8,
        level: u8,
        opcode: u8,
        task: u16,
        keyword: u64,
    }

    /// A provider GUID no ETW session anywhere has been configured for.
    ///
    /// Generated for this file. If some session on some host ever *did* enable
    /// it, the host's answers below would change and the comparison would fail
    /// loudly rather than quietly agreeing on the wrong state — which is the
    /// direction that matters.
    const UNTRACED_PROVIDER: [u8; 16] = [
        0x93, 0x1c, 0x7e, 0x5f, 0x20, 0x4a, 0x19, 0x4f, 0x9c, 0x11, 0x77, 0x21, 0x3e, 0x0b, 0x42,
        0x55,
    ];

    type EtwRegister = extern "system" fn(*const u8, *const u8, *const u8, *mut u64) -> u32;
    type EtwUnregister = extern "system" fn(u64) -> u32;
    type EtwEnabled = extern "system" fn(u64, *const EventDescriptor) -> u8;
    type EtwWrite = extern "system" fn(u64, *const EventDescriptor, u32, *const u8) -> u32;
    type EtwWriteTransfer = extern "system" fn(
        u64,
        *const EventDescriptor,
        *const u8,
        *const u8,
        u32,
        *const u8,
    ) -> u32;
    type EtwTrace = extern "C" fn(u64, u32, *const u8, u16, usize, usize) -> u32;

    /// The host's ETW provider entry points, resolved from `ntdll` by name.
    ///
    /// The same route the critical-section cases take, and for the same
    /// reason: the return convention is part of what is being measured, so
    /// resolving them the way a guest does keeps the reference honest about
    /// which function is being called.
    struct HostEtw {
        register: EtwRegister,
        unregister: EtwUnregister,
        enabled: EtwEnabled,
        write: EtwWrite,
        write_transfer: EtwWriteTransfer,
        trace_message: EtwTrace,
    }

    fn host_etw() -> HostEtw {
        // SAFETY: the documented signatures, resolved by name from ntdll.
        // `EtwTraceMessage` is variadic and therefore `__cdecl`; the two fixed
        // `usize` tail arguments below are the terminating pair WPP's own
        // macros pass.
        unsafe {
            HostEtw {
                register: std::mem::transmute::<*mut u8, EtwRegister>(ntdll_export(
                    c"EtwEventRegister",
                )),
                unregister: std::mem::transmute::<*mut u8, EtwUnregister>(ntdll_export(
                    c"EtwEventUnregister",
                )),
                enabled: std::mem::transmute::<*mut u8, EtwEnabled>(ntdll_export(
                    c"EtwEventEnabled",
                )),
                write: std::mem::transmute::<*mut u8, EtwWrite>(ntdll_export(c"EtwEventWrite")),
                write_transfer: std::mem::transmute::<*mut u8, EtwWriteTransfer>(ntdll_export(
                    c"EtwEventWriteTransfer",
                )),
                trace_message: std::mem::transmute::<*mut u8, EtwTrace>(ntdll_export(
                    c"EtwTraceMessage",
                )),
            }
        }
    }

    /// Put the provider GUID and a descriptor where the guest can point at
    /// them, and hand back their guest addresses.
    fn write_etw_fixtures(executor: &mut FunctionExecutor<'_>) -> (u64, u64, u64) {
        let guid = DATA + 0x100;
        let descriptor = DATA + 0x120;
        let out = DATA + 0x140;
        let memory = &mut executor.vm_context.engine.memory;
        memory.write(guid, &UNTRACED_PROVIDER).unwrap();
        memory.write(descriptor, &[0u8; 16]).unwrap();
        memory.write_u64(out, 0).unwrap();
        (guid, descriptor, out)
    }

    /// The whole provider lifecycle, host and shim, with the last error
    /// watched at every step.
    ///
    /// Four claims, none of them written down here: registration succeeds and
    /// yields a nonzero handle; the provider reports itself **not** enabled; a
    /// write through the live handle succeeds anyway; and unregistration
    /// succeeds — and **none of the four touches `GetLastError`**. The last of
    /// those is the one a plausible shim gets wrong, because setting the error
    /// to zero on success looks harmless and destroys the code a guest is
    /// about to read.
    #[test]
    fn the_etw_provider_lifecycle_answers_what_the_host_answers_with_no_session() {
        let etw = host_etw();
        let descriptor = EventDescriptor {
            id: 1,
            level: 4,
            ..Default::default()
        };

        // SAFETY: documented signatures; every registration below is released
        // by this case.
        let (host_register, host_handle, host_enabled, host_write, host_unregister, host_errors) = unsafe {
            let mut handle = 0u64;
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let registered = (etw.register)(
                UNTRACED_PROVIDER.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                &mut handle,
            );
            let after_register = win32::GetLastError();

            win32::SetLastError(LAST_ERROR_SENTINEL);
            let enabled = (etw.enabled)(handle, &descriptor);
            let after_enabled = win32::GetLastError();

            win32::SetLastError(LAST_ERROR_SENTINEL);
            let written = (etw.write_transfer)(
                handle,
                &descriptor,
                core::ptr::null(),
                core::ptr::null(),
                0,
                core::ptr::null(),
            );
            let after_write = win32::GetLastError();

            win32::SetLastError(LAST_ERROR_SENTINEL);
            let unregistered = (etw.unregister)(handle);
            let after_unregister = win32::GetLastError();

            (
                registered,
                handle,
                enabled,
                written,
                unregistered,
                [after_register, after_enabled, after_write, after_unregister],
            )
        };

        assert_ne!(
            host_handle, 0,
            "this host's EtwEventRegister must produce a handle for the comparison to mean \
             anything"
        );

        let mut executor = executor();
        let (guid, descriptor_address, out) = write_etw_fixtures(&mut executor);

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let guest_register = call_api(
            &mut executor,
            "EtwEventRegister",
            vec![
                ArgumentType::Pointer(guid),
                ArgumentType::Pointer(0),
                ArgumentType::Pointer(0),
                ArgumentType::Pointer(out),
            ],
        )
        .unwrap() as u32;
        let after_register = guest_last_error(&mut executor);
        let guest_handle = guest_u64(&executor, out);

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let guest_enabled = call_api(
            &mut executor,
            "EtwEventEnabled",
            vec![
                ArgumentType::Integer(guest_handle),
                ArgumentType::Pointer(descriptor_address),
            ],
        )
        .unwrap() as u8;
        let after_enabled = guest_last_error(&mut executor);

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let guest_write = call_api(
            &mut executor,
            "EtwEventWriteTransfer",
            vec![
                ArgumentType::Integer(guest_handle),
                ArgumentType::Pointer(descriptor_address),
                ArgumentType::Pointer(0),
                ArgumentType::Pointer(0),
                ArgumentType::Integer(0),
                ArgumentType::Pointer(0),
            ],
        )
        .unwrap() as u32;
        let after_write = guest_last_error(&mut executor);

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let guest_unregister = call_api(
            &mut executor,
            "EtwEventUnregister",
            vec![ArgumentType::Integer(guest_handle)],
        )
        .unwrap() as u32;
        let after_unregister = guest_last_error(&mut executor);

        assert_eq!(
            (guest_register, guest_enabled, guest_write, guest_unregister),
            (host_register, host_enabled, host_write, host_unregister),
            "register / enabled / write-transfer / unregister must answer what this host's own \
             ntdll answers for a provider no session has enabled"
        );
        assert_eq!(
            [after_register, after_enabled, after_write, after_unregister],
            host_errors,
            "and none of the four may touch GetLastError — the host leaves the sentinel in place, \
             so a guest reading the error after an event write still reads its own code"
        );
        assert_ne!(
            guest_handle, 0,
            "the shim must hand back a nonzero REGHANDLE, as the host does"
        );
        assert_ne!(
            guest_handle >> 32,
            0,
            "and one with a nonzero high half, as the host's do — a handle that fits in 32 bits \
             would round-trip a one-slot read in a 32-bit guest and hide the bug that read is for"
        );
    }

    /// The failing handle shapes: a write through a handle nothing registered,
    /// and a second unregistration of one already given back.
    ///
    /// The second is the interesting one. The host answers `ERROR_INVALID_HANDLE`
    /// *and sets the last error to it*, and this case takes both from the host
    /// rather than naming 6.
    #[test]
    fn an_etw_handle_the_host_rejects_the_shim_rejects_the_same_way() {
        let etw = host_etw();
        let descriptor = EventDescriptor {
            id: 1,
            level: 4,
            ..Default::default()
        };

        // SAFETY: documented signatures; the registration made here is
        // released by the first unregister below.
        let (host_write_dead, host_first, host_second, host_error_after_second) = unsafe {
            let write_dead = (etw.write)(0, &descriptor, 0, core::ptr::null());
            let mut handle = 0u64;
            (etw.register)(
                UNTRACED_PROVIDER.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                &mut handle,
            );
            let first = (etw.unregister)(handle);
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let second = (etw.unregister)(handle);
            (write_dead, first, second, win32::GetLastError())
        };

        let mut executor = executor();
        let (guid, descriptor_address, out) = write_etw_fixtures(&mut executor);

        let guest_write_dead = call_api(
            &mut executor,
            "EtwEventWrite",
            vec![
                ArgumentType::Integer(0),
                ArgumentType::Pointer(descriptor_address),
                ArgumentType::Integer(0),
                ArgumentType::Pointer(0),
            ],
        )
        .unwrap() as u32;

        call_api(
            &mut executor,
            "EtwEventRegister",
            vec![
                ArgumentType::Pointer(guid),
                ArgumentType::Pointer(0),
                ArgumentType::Pointer(0),
                ArgumentType::Pointer(out),
            ],
        )
        .unwrap();
        let handle = guest_u64(&executor, out);

        let guest_first = call_api(
            &mut executor,
            "EtwEventUnregister",
            vec![ArgumentType::Integer(handle)],
        )
        .unwrap() as u32;
        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let guest_second = call_api(
            &mut executor,
            "EtwEventUnregister",
            vec![ArgumentType::Integer(handle)],
        )
        .unwrap() as u32;
        let guest_error_after_second = guest_last_error(&mut executor);

        assert_eq!(
            (guest_write_dead, guest_first, guest_second),
            (host_write_dead, host_first, host_second),
            "a write through an unregistered handle, and a repeated unregistration, must answer \
             what the host answers"
        );
        assert_eq!(
            guest_error_after_second, host_error_after_second,
            "the failing unregistration sets the last error on the host, and must here too — a \
             guest that reads GetLastError after it gets a stale code otherwise"
        );
    }

    /// `EtwEventRegister`'s two null-argument refusals, and the fact the
    /// out-parameter is **not** written on either.
    ///
    /// A shim that zeroed the handle on the failure path would be plausible,
    /// would pass every "does it return 87" test, and would destroy a live
    /// registration a guest was holding in that variable.
    #[test]
    fn etw_registration_refuses_the_same_null_arguments_the_host_refuses() {
        const SENTINEL_HANDLE: u64 = 0x0123_4567_89ab_cdef;
        let etw = host_etw();

        // No `unsafe` here, unlike its siblings: the unsafety was in the
        // transmute inside `host_etw`, and the resulting `extern "system" fn`
        // is a safe item to call. Nothing in this case touches `SetLastError`
        // or a raw pointer, and no registration succeeds, so there is nothing
        // to release either.
        let (host_null_guid, host_untouched, host_null_out) = {
            let mut handle = SENTINEL_HANDLE;
            let null_guid = (etw.register)(
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
                &mut handle,
            );
            let untouched = handle;
            let null_out = (etw.register)(
                UNTRACED_PROVIDER.as_ptr(),
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null_mut(),
            );
            (null_guid, untouched, null_out)
        };

        let mut executor = executor();
        let (guid, _, out) = write_etw_fixtures(&mut executor);
        executor
            .vm_context
            .engine
            .memory
            .write_u64(out, SENTINEL_HANDLE)
            .unwrap();

        let guest_null_guid = call_api(
            &mut executor,
            "EtwEventRegister",
            vec![
                ArgumentType::Pointer(0),
                ArgumentType::Pointer(0),
                ArgumentType::Pointer(0),
                ArgumentType::Pointer(out),
            ],
        )
        .unwrap() as u32;
        let guest_untouched = guest_u64(&executor, out);

        let guest_null_out = call_api(
            &mut executor,
            "EtwEventRegister",
            vec![
                ArgumentType::Pointer(guid),
                ArgumentType::Pointer(0),
                ArgumentType::Pointer(0),
                ArgumentType::Pointer(0),
            ],
        )
        .unwrap() as u32;

        assert_eq!(
            (guest_null_guid, guest_null_out),
            (host_null_guid, host_null_out),
            "both null arguments must be refused with the host's own code"
        );
        assert_eq!(
            (guest_untouched, host_untouched),
            (SENTINEL_HANDLE, SENTINEL_HANDLE),
            "and the refused registration must leave the out-parameter exactly as it found it, \
             which is what the host does"
        );
    }

    /// `EtwTraceMessage` with the handle a guest in this environment actually
    /// holds: **zero**.
    ///
    /// That is the only half of this call the host can be held to, and saying
    /// so is the point of the case. A first version compared a nonzero handle
    /// too, on the strength of one probe answering `ERROR_WMI_INSTANCE_NOT_FOUND`
    /// where zero answered `ERROR_INVALID_HANDLE` — and this file caught it,
    /// because with a *different* nonzero handle the host answered
    /// `ERROR_INVALID_HANDLE` as well and the "two shapes are different
    /// answers" premise collapsed.
    ///
    /// The sweep below is the explanation, and it is asserted rather than
    /// recounted: a `TRACEHANDLE` is a **logger id**, and small ones index this
    /// machine's own running trace sessions. The case requires the host to
    /// disagree with itself across handle values, because that disagreement is
    /// exactly what makes a nonzero handle host policy — the same bucket
    /// `PAGE_WRITECOPY` and `TlsAlloc`'s choice of index are already in — and
    /// what stops a future wave from re-deriving the tidy story.
    #[test]
    fn etw_trace_message_answers_the_hosts_own_code_for_the_handle_a_guest_holds() {
        let etw = host_etw();

        // SAFETY: `EtwTraceMessage` is `__cdecl` variadic; the two `usize` tail
        // arguments are the terminating pair WPP's own macros pass, and a
        // logger that is not tracing reads neither.
        let (host_zero, host_error, host_spread) = unsafe {
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let zero = (etw.trace_message)(0, 0, UNTRACED_PROVIDER.as_ptr(), 1, 0, 0);
            let error = win32::GetLastError();
            let mut spread = Vec::new();
            for handle in [
                0x0000_0000_0000_0002u64,
                0x0000_0000_0000_0010,
                0x0000_0000_1234_5678,
                0xffff_ffff_ffff_ffff,
            ] {
                spread.push((etw.trace_message)(
                    handle,
                    0,
                    UNTRACED_PROVIDER.as_ptr(),
                    1,
                    0,
                    0,
                ));
            }
            (zero, error, spread)
        };

        let distinct: std::collections::BTreeSet<u32> = host_spread.iter().copied().collect();
        assert!(
            distinct.len() > 1,
            "a nonzero TRACEHANDLE is a logger id into this host's live session table, and the \
             four probed here answered {host_spread:?}. If they ever all agree, re-derive whether \
             the emulator should be reproducing that answer — the reason it does not is that this \
             set is a property of what is tracing on the host"
        );

        let mut executor = executor();
        let (guid, _, _) = write_etw_fixtures(&mut executor);

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let guest_zero = call_api(
            &mut executor,
            "EtwTraceMessage",
            vec![
                ArgumentType::Integer(0),
                ArgumentType::Integer(0),
                ArgumentType::Pointer(guid),
                ArgumentType::Integer(1),
            ],
        )
        .unwrap() as u32;
        let guest_error = guest_last_error(&mut executor);

        assert_eq!(
            guest_zero, host_zero,
            "a zero TRACEHANDLE — what a WPP control block holds until a session enables the \
             provider — must answer the host's own code"
        );
        assert_eq!(
            guest_error, host_error,
            "and it must not touch the last error, which the host does not"
        );
    }

    // =======================================================================
    // The COM task allocator
    // =======================================================================

    /// The load-bearing measurement behind [`task_memory`]: on this host the
    /// COM task allocator **is** the process heap.
    ///
    /// `CoTaskMemAlloc` is resolved out of `ole32` by name rather than linked,
    /// so this file adds no import to reach it. If some future host answered
    /// differently — a distinct heap, a `HeapSize` that refuses — this case
    /// fails and the shim needs an allocator of its own, because sharing one
    /// would let a guest `HeapFree` a task block where Windows corrupts the
    /// heap.
    #[test]
    fn the_hosts_task_allocator_is_its_process_heap_which_is_what_the_shim_assumes() {
        type CoAlloc = extern "system" fn(usize) -> *mut u8;
        type CoFree = extern "system" fn(*mut u8);
        // SAFETY: `ole32` is loaded by name and the two signatures are the
        // documented ones. The module handle is deliberately not released:
        // `ole32` stays for the life of the test process either way.
        let (alloc, free) = unsafe {
            let ole32 = win32::GetModuleHandleW(wide("ole32.dll").as_ptr());
            let ole32 = if ole32.is_null() {
                win32::LoadLibraryExW(wide("ole32.dll").as_ptr(), core::ptr::null_mut(), 0)
            } else {
                ole32
            };
            assert!(!ole32.is_null(), "this host must be able to load ole32");
            let alloc = win32::GetProcAddress(ole32, c"CoTaskMemAlloc".as_ptr() as *const u8);
            let free = win32::GetProcAddress(ole32, c"CoTaskMemFree".as_ptr() as *const u8);
            assert!(
                !alloc.is_null() && !free.is_null(),
                "ole32 must export CoTaskMemAlloc and CoTaskMemFree"
            );
            (
                std::mem::transmute::<*mut u8, CoAlloc>(alloc),
                std::mem::transmute::<*mut u8, CoFree>(free),
            )
        };

        let sizes = [0usize, 1, 8, 15, 100, 4096];
        let mut host_sizes = Vec::new();
        for size in sizes {
            // SAFETY: every block is freed before the next iteration.
            unsafe {
                let block = alloc(size);
                assert!(!block.is_null(), "CoTaskMemAlloc({size}) must succeed");
                let heap = win32::GetProcessHeap();
                let reported = win32::HeapSize(heap, 0, block);
                let valid = win32::HeapValidate(heap, 0, block);
                assert_ne!(
                    valid, 0,
                    "the task block must be a block of the process heap on this host; if it is \
                     not, `task_memory.rs`'s central assumption is false and the shim needs its \
                     own allocator"
                );
                host_sizes.push(reported);
                free(block);
            }
        }

        let mut executor = executor();
        let mut guest_sizes = Vec::new();
        let heap = call_api(&mut executor, "GetProcessHeap", vec![]).unwrap();
        for size in sizes {
            let block = call_api(
                &mut executor,
                "CoTaskMemAlloc",
                vec![ArgumentType::Integer(size as u64)],
            )
            .unwrap();
            assert_ne!(block, 0, "CoTaskMemAlloc({size}) must succeed in the guest");
            assert_eq!(
                block % 16,
                0,
                "and the block must be 16-byte aligned, as every host block was"
            );
            let reported = call_api(
                &mut executor,
                "HeapSize",
                vec![
                    ArgumentType::Pointer(heap),
                    ArgumentType::Integer(0),
                    ArgumentType::Pointer(block),
                ],
            )
            .unwrap() as usize;
            guest_sizes.push(reported);
            call_api(
                &mut executor,
                "CoTaskMemFree",
                vec![ArgumentType::Pointer(block)],
            )
            .unwrap();
        }

        assert_eq!(
            guest_sizes, host_sizes,
            "HeapSize(GetProcessHeap(), 0, CoTaskMemAlloc(n)) must answer here what it answers on \
             the host, for every size"
        );
    }

    /// `CoTaskMemRealloc`'s two edge rules and `CoTaskMemFree(NULL)`, against
    /// the host.
    ///
    /// The rules are C `realloc`'s, not `LocalReAlloc`'s, and that difference
    /// is measured here rather than reasoned about: `LocalReAlloc(NULL, n)`
    /// was measured answering `NULL`/`ERROR_INVALID_PARAMETER` on this same
    /// host, and `CoTaskMemRealloc(NULL, n)` allocates.
    #[test]
    fn co_task_mem_realloc_follows_the_hosts_realloc_rules_and_not_local_reallocs() {
        type CoRealloc = extern "system" fn(*mut u8, usize) -> *mut u8;
        type CoFree = extern "system" fn(*mut u8);
        // SAFETY: documented signatures, resolved by name from ole32.
        let (realloc, free) = unsafe {
            let ole32 = win32::GetModuleHandleW(wide("ole32.dll").as_ptr());
            let ole32 = if ole32.is_null() {
                win32::LoadLibraryExW(wide("ole32.dll").as_ptr(), core::ptr::null_mut(), 0)
            } else {
                ole32
            };
            assert!(!ole32.is_null(), "this host must be able to load ole32");
            (
                std::mem::transmute::<*mut u8, CoRealloc>(win32::GetProcAddress(
                    ole32,
                    c"CoTaskMemRealloc".as_ptr() as *const u8,
                )),
                std::mem::transmute::<*mut u8, CoFree>(win32::GetProcAddress(
                    ole32,
                    c"CoTaskMemFree".as_ptr() as *const u8,
                )),
            )
        };

        // SAFETY: the block realloc'd from NULL is released by the zero-size
        // realloc that follows it, which is the rule under test.
        let (host_from_null_is_block, host_at_zero_is_null, host_error_after_null_free) = unsafe {
            let block = realloc(core::ptr::null_mut(), 32);
            let from_null = !block.is_null();
            let shrunk = realloc(block, 0);
            win32::SetLastError(LAST_ERROR_SENTINEL);
            free(core::ptr::null_mut());
            (from_null, shrunk.is_null(), win32::GetLastError())
        };
        assert!(
            host_from_null_is_block && host_at_zero_is_null,
            "the host must follow the C realloc rules for this comparison to be about anything"
        );

        let mut executor = executor();
        let from_null = call_api(
            &mut executor,
            "CoTaskMemRealloc",
            vec![ArgumentType::Pointer(0), ArgumentType::Integer(32)],
        )
        .unwrap();
        assert_eq!(
            from_null != 0,
            host_from_null_is_block,
            "CoTaskMemRealloc(NULL, 32) allocates on the host, so it must allocate here — \
             LocalReAlloc's ERROR_INVALID_PARAMETER rule does not carry across"
        );

        let at_zero = call_api(
            &mut executor,
            "CoTaskMemRealloc",
            vec![ArgumentType::Pointer(from_null), ArgumentType::Integer(0)],
        )
        .unwrap();
        assert_eq!(
            at_zero == 0,
            host_at_zero_is_null,
            "CoTaskMemRealloc(p, 0) frees and answers NULL on the host, and NULL there is success"
        );

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        call_api(
            &mut executor,
            "CoTaskMemFree",
            vec![ArgumentType::Pointer(0)],
        )
        .unwrap();
        assert_eq!(
            guest_last_error(&mut executor),
            host_error_after_null_free,
            "CoTaskMemFree(NULL) is a no-op that leaves the last error alone on the host"
        );
    }

    // =======================================================================
    // The kernel object table
    //
    // `rdex/src/winapi/object.rs` decides what a `HANDLE` is, what a wait can
    // answer on a machine with one thread, and what a close does the second
    // time. Every one of those is a *value a guest branches on*, and the file
    // that decided them cannot also be the authority on whether they are
    // right. So the reference below is this host's own kernel32: each case
    // makes the same sequence of calls twice — once against the real API, once
    // through the emulated trampoline — and requires the two answers to match.
    //
    // ## What is compared, and what cannot be
    //
    // **Handle values are not compared**, for the reason addresses are not:
    // the host's are indices into its own table (`0xcc`, `0xd0`, four apart on
    // the machine this was written on) and the shim's start above the range a
    // real table can reach, deliberately. What *is* compared is the shape a
    // guest can test — non-null, not `INVALID_HANDLE_VALUE`, a multiple of
    // four — and every observable behaviour behind the value.
    //
    // **One divergence is deliberate and is named here rather than papered
    // over**: a handle the table never issued. The host answers `FALSE` with
    // `ERROR_INVALID_HANDLE`; the shim **stops the run**. That is not a shim
    // getting it wrong, it is the one case where the host's answer is not
    // available to an emulator — the object exists on the host and does not
    // exist here, so "invalid handle" would send a dump-backed guest holding a
    // real handle from its own process down an error path the real thread
    // never took. `winapi_test.rs` checks the refusal; nothing here compares
    // it.
    // =======================================================================

    /// Object names are per-machine, so two copies of this suite running at
    /// once would otherwise share an event. The process id makes each run's
    /// namespace its own.
    fn unique_name(stem: &str) -> String {
        format!("rdex-oracle-{}-{}", stem, std::process::id())
    }

    /// A body that jumps to `target` instead of calling it, so the caller's
    /// stack arguments stay where the callee looks for them.
    ///
    /// [`forwarding_thunk`] pushes a return address of its own, which moves
    /// every argument past the fourth by eight bytes. That is invisible for
    /// the four-argument APIs above it and wrong for `WaitForMultipleObjects`,
    /// so the object cases use this instead. The trampoline's hand-rolled
    /// `ret` then returns straight to the executor.
    fn tail_thunk(target: u64) -> Vec<u8> {
        assemble(|a| {
            a.mov(rax, target)?;
            a.jmp(rax)
        })
    }

    /// [`call_api`], for an API with more than four arguments.
    fn call_api_wide(
        executor: &mut FunctionExecutor<'_>,
        name: &str,
        args: Vec<ArgumentType>,
    ) -> Result<u64> {
        let target = api(executor, name);
        let body = tail_thunk(target);
        run(executor, &body, args)
    }

    /// The shape checks a guest can make on a `HANDLE`, applied to both sides.
    fn assert_handle_shape(what: &str, handle: u64) {
        assert_ne!(
            handle, 0,
            "{what} answered NULL, which is its failure value"
        );
        assert_ne!(handle, u64::MAX, "{what} answered INVALID_HANDLE_VALUE");
        assert!(
            handle.is_multiple_of(4),
            "{what} answered {handle:#x}, which is not a multiple of four — real code masks the \
             low two bits off a HANDLE because the kernel reserves them"
        );
    }

    /// An integer argument, which is what every parameter in this section is.
    fn arg(value: u64) -> ArgumentType {
        ArgumentType::Integer(value)
    }

    #[test]
    fn an_events_signalled_state_answers_the_same_sequence_as_the_hosts() {
        // Six answers in order, from one manual-reset and one auto-reset
        // event: poll unsignalled, set, poll, poll again, reset, poll. The
        // sequence is the check rather than any single value — a shim that
        // reset a manual event, or failed to consume an auto one, agrees with
        // the host on some of these and not all.
        let host: Vec<u32> = unsafe {
            let manual = win32::CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null());
            let automatic = win32::CreateEventW(std::ptr::null_mut(), 0, 1, std::ptr::null());
            assert_handle_shape("the host's CreateEventW", manual as u64);
            let mut answers = vec![win32::WaitForSingleObject(manual, 0)];
            win32::SetEvent(manual);
            answers.push(win32::WaitForSingleObject(manual, 0));
            answers.push(win32::WaitForSingleObject(manual, 0));
            win32::ResetEvent(manual);
            answers.push(win32::WaitForSingleObject(manual, 0));
            answers.push(win32::WaitForSingleObject(automatic, 0));
            answers.push(win32::WaitForSingleObject(automatic, 0));
            win32::CloseHandle(manual);
            win32::CloseHandle(automatic);
            answers
        };

        let mut executor = executor();
        let manual = call_api(
            &mut executor,
            "CreateEventW",
            vec![arg(0), arg(1), arg(0), arg(0)],
        )
        .unwrap();
        let automatic = call_api(
            &mut executor,
            "CreateEventW",
            vec![arg(0), arg(0), arg(1), arg(0)],
        )
        .unwrap();
        assert_handle_shape("the shim's CreateEventW", manual);

        let poll = |executor: &mut FunctionExecutor<'_>, handle: u64| {
            call_api(executor, "WaitForSingleObject", vec![arg(handle), arg(0)]).unwrap() as u32
        };
        let mut shim = vec![poll(&mut executor, manual)];
        call_api(&mut executor, "SetEvent", vec![arg(manual)]).unwrap();
        shim.push(poll(&mut executor, manual));
        shim.push(poll(&mut executor, manual));
        call_api(&mut executor, "ResetEvent", vec![arg(manual)]).unwrap();
        shim.push(poll(&mut executor, manual));
        shim.push(poll(&mut executor, automatic));
        shim.push(poll(&mut executor, automatic));
        call_api(&mut executor, "CloseHandle", vec![arg(manual)]).unwrap();

        assert_eq!(
            shim, host,
            "the six poll answers must match the host's, in order"
        );
    }

    #[test]
    fn a_named_object_is_reopened_and_reported_exactly_as_the_host_reports_it() {
        let name = unique_name("named");
        let name_units: Vec<u16> = wide(&name);
        let missing_name = unique_name("nothing-holds-this");
        let missing_units: Vec<u16> = wide(&missing_name);

        // (create-again error, open-existing succeeded, open-missing error,
        //  open-null-name error, wrong-kind-create error)
        let host = unsafe {
            let first = win32::CreateEventW(std::ptr::null_mut(), 1, 0, name_units.as_ptr());
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let second = win32::CreateEventW(std::ptr::null_mut(), 1, 0, name_units.as_ptr());
            let already = win32::GetLastError();
            assert_ne!(first, second, "the host hands out a second handle");
            let opened = win32::OpenEventW(EVENT_ALL_ACCESS, 0, name_units.as_ptr());
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let absent = win32::OpenEventW(EVENT_ALL_ACCESS, 0, missing_units.as_ptr());
            let absent_error = win32::GetLastError();
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let unnamed = win32::OpenEventW(EVENT_ALL_ACCESS, 0, std::ptr::null());
            let unnamed_error = win32::GetLastError();
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let clash = win32::CreateMutexW(std::ptr::null_mut(), 0, name_units.as_ptr());
            let clash_error = win32::GetLastError();
            win32::CloseHandle(first);
            win32::CloseHandle(second);
            win32::CloseHandle(opened);
            (
                already,
                !opened.is_null(),
                (absent.is_null(), absent_error),
                (unnamed.is_null(), unnamed_error),
                (clash.is_null(), clash_error),
            )
        };

        let mut executor = executor();
        write_wide(&mut executor, DATA, &name);
        write_wide(&mut executor, DATA + 0x200, &missing_name);

        let first = call_api(
            &mut executor,
            "CreateEventW",
            vec![arg(0), arg(1), arg(0), arg(DATA)],
        )
        .unwrap();
        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let second = call_api(
            &mut executor,
            "CreateEventW",
            vec![arg(0), arg(1), arg(0), arg(DATA)],
        )
        .unwrap();
        assert_ne!(first, second);
        assert_eq!(
            guest_last_error(&mut executor),
            host.0,
            "a create that found an existing object must report the host's code — it is the only \
             way a caller learns it did not create anything"
        );

        let opened = call_api(
            &mut executor,
            "OpenEventW",
            vec![arg(EVENT_ALL_ACCESS.into()), arg(0), arg(DATA)],
        )
        .unwrap();
        assert_eq!(opened != 0, host.1);

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let absent = call_api(
            &mut executor,
            "OpenEventW",
            vec![arg(EVENT_ALL_ACCESS.into()), arg(0), arg(DATA + 0x200)],
        )
        .unwrap();
        assert_eq!((absent == 0, guest_last_error(&mut executor)), host.2);

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let unnamed = call_api(
            &mut executor,
            "OpenEventW",
            vec![arg(EVENT_ALL_ACCESS.into()), arg(0), arg(0)],
        )
        .unwrap();
        assert_eq!((unnamed == 0, guest_last_error(&mut executor)), host.3);

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let clash = call_api(
            &mut executor,
            "CreateMutexW",
            vec![arg(0), arg(0), arg(DATA)],
        )
        .unwrap();
        assert_eq!(
            (clash == 0, guest_last_error(&mut executor)),
            host.4,
            "a name an event holds resolves and then fails the type check, which is a different \
             answer from `no such name`"
        );
    }

    #[test]
    fn closing_twice_answers_what_a_machine_with_no_debugger_attached_answers() {
        // Windows raises STATUS_INVALID_HANDLE on a double close only under a
        // debugger. Nothing is attached to this guest, and `PEB.BeingDebugged`
        // describes whoever debugged the process the *dump* came from rather
        // than this run — so FALSE with the host's own error code is the
        // answer, and it is measured rather than assumed.
        let host = unsafe {
            let event = win32::CreateEventW(std::ptr::null_mut(), 1, 1, std::ptr::null());
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let first = win32::CloseHandle(event);
            let after_first = win32::GetLastError();
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let second = win32::CloseHandle(event);
            let after_second = win32::GetLastError();
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let wait = win32::WaitForSingleObject(event, 0);
            let after_wait = win32::GetLastError();
            (first, after_first, second, after_second, wait, after_wait)
        };

        let mut executor = executor();
        let event = call_api(
            &mut executor,
            "CreateEventW",
            vec![arg(0), arg(1), arg(1), arg(0)],
        )
        .unwrap();
        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let first = call_api(&mut executor, "CloseHandle", vec![arg(event)]).unwrap() as i32;
        let after_first = guest_last_error(&mut executor);
        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let second = call_api(&mut executor, "CloseHandle", vec![arg(event)]).unwrap() as i32;
        let after_second = guest_last_error(&mut executor);
        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let wait = call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![arg(event), arg(0)],
        )
        .unwrap() as u32;
        let after_wait = guest_last_error(&mut executor);

        assert_eq!(first != 0, host.0 != 0, "the first close succeeds on both");
        assert_eq!(
            after_first, host.1,
            "and it leaves the last error alone, so a guest reading it after an unrelated failure \
             still sees that failure's code"
        );
        assert_eq!(second != 0, host.2 != 0, "the second close fails on both");
        assert_eq!(after_second, host.3, "with the same code");
        assert_eq!(
            (wait, after_wait),
            (host.4, host.5),
            "and a wait on the closed handle is WAIT_FAILED rather than a timeout"
        );
    }

    #[test]
    fn a_mutex_recurses_and_refuses_a_release_it_does_not_own_as_the_host_does() {
        let host = unsafe {
            let mutex = win32::CreateMutexW(std::ptr::null_mut(), 0, std::ptr::null());
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let unowned = win32::ReleaseMutex(mutex);
            let unowned_error = win32::GetLastError();
            let take = [
                win32::WaitForSingleObject(mutex, 0),
                win32::WaitForSingleObject(mutex, 0),
            ];
            let releases = [
                win32::ReleaseMutex(mutex),
                win32::ReleaseMutex(mutex),
                win32::ReleaseMutex(mutex),
            ];
            let third_error = win32::GetLastError();
            win32::CloseHandle(mutex);
            (unowned, unowned_error, take, releases, third_error)
        };

        let mut executor = executor();
        let mutex = call_api(&mut executor, "CreateMutexW", vec![arg(0), arg(0), arg(0)]).unwrap();
        assert_handle_shape("the shim's CreateMutexW", mutex);

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let unowned = call_api(&mut executor, "ReleaseMutex", vec![arg(mutex)]).unwrap() as i32;
        let unowned_error = guest_last_error(&mut executor);
        assert_eq!((unowned != 0, unowned_error), (host.0 != 0, host.1));

        let take = [
            call_api(
                &mut executor,
                "WaitForSingleObject",
                vec![arg(mutex), arg(0)],
            )
            .unwrap() as u32,
            call_api(
                &mut executor,
                "WaitForSingleObject",
                vec![arg(mutex), arg(0)],
            )
            .unwrap() as u32,
        ];
        assert_eq!(
            take, host.2,
            "with one thread the second wait is the recursive acquisition Windows also grants"
        );

        let releases = [
            call_api(&mut executor, "ReleaseMutex", vec![arg(mutex)]).unwrap() as i32,
            call_api(&mut executor, "ReleaseMutex", vec![arg(mutex)]).unwrap() as i32,
            call_api(&mut executor, "ReleaseMutex", vec![arg(mutex)]).unwrap() as i32,
        ];
        assert_eq!(
            releases.map(|r| r != 0),
            host.3.map(|r| r != 0),
            "one release per acquisition, and the third has nothing to release"
        );
        assert_eq!(guest_last_error(&mut executor), host.4);
    }

    #[test]
    fn a_semaphores_arithmetic_and_its_out_parameter_match_the_hosts() {
        let mut host_previous = [-1i32; 3];
        let host = unsafe {
            let semaphore = win32::CreateSemaphoreW(std::ptr::null_mut(), 1, 2, std::ptr::null());
            let takes = [
                win32::WaitForSingleObject(semaphore, 0),
                win32::WaitForSingleObject(semaphore, 0),
            ];
            host_previous[0] = SENTINEL_COUNT;
            let good = win32::ReleaseSemaphore(semaphore, 2, &mut host_previous[0]);
            host_previous[1] = SENTINEL_COUNT;
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let over = win32::ReleaseSemaphore(semaphore, 1, &mut host_previous[1]);
            let over_error = win32::GetLastError();
            host_previous[2] = SENTINEL_COUNT;
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let zero = win32::ReleaseSemaphore(semaphore, 0, &mut host_previous[2]);
            let zero_error = win32::GetLastError();
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let bad = win32::CreateSemaphoreW(std::ptr::null_mut(), 3, 2, std::ptr::null());
            let bad_error = win32::GetLastError();
            win32::CloseHandle(semaphore);
            (
                takes,
                good,
                over,
                over_error,
                zero,
                zero_error,
                bad.is_null(),
                bad_error,
            )
        };

        let mut executor = executor();
        let semaphore = call_api(
            &mut executor,
            "CreateSemaphoreW",
            vec![arg(0), arg(1), arg(2), arg(0)],
        )
        .unwrap();
        assert_handle_shape("the shim's CreateSemaphoreW", semaphore);

        let takes = [
            call_api(
                &mut executor,
                "WaitForSingleObject",
                vec![arg(semaphore), arg(0)],
            )
            .unwrap() as u32,
            call_api(
                &mut executor,
                "WaitForSingleObject",
                vec![arg(semaphore), arg(0)],
            )
            .unwrap() as u32,
        ];
        assert_eq!(takes, host.0, "a wait takes one from the count");

        let release = |executor: &mut FunctionExecutor<'_>, count: u64| {
            executor
                .vm_context
                .engine
                .memory
                .write_u32(DATA, SENTINEL_COUNT as u32)
                .unwrap();
            guest_set_last_error(executor, LAST_ERROR_SENTINEL);
            let result = call_api(
                executor,
                "ReleaseSemaphore",
                vec![arg(semaphore), arg(count), arg(DATA)],
            )
            .unwrap() as i32;
            (
                result,
                guest_u32(executor, DATA) as i32,
                guest_last_error(executor),
            )
        };

        let good = release(&mut executor, 2);
        assert_eq!(good.0 != 0, host.1 != 0);
        assert_eq!(
            good.1, host_previous[0],
            "the previous count the host reported"
        );

        let over = release(&mut executor, 1);
        assert_eq!((over.0 != 0, over.2), (host.2 != 0, host.3));
        assert_eq!(
            over.1, host_previous[1],
            "a failed release must leave the out-parameter exactly as the guest had it, which is \
             what the host does — the sentinel comes back"
        );

        let zero = release(&mut executor, 0);
        assert_eq!((zero.0 != 0, zero.2), (host.4 != 0, host.5));
        assert_eq!(zero.1, host_previous[2]);

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let bad = call_api(
            &mut executor,
            "CreateSemaphoreW",
            vec![arg(0), arg(3), arg(2), arg(0)],
        )
        .unwrap();
        assert_eq!(
            (bad == 0, guest_last_error(&mut executor)),
            (host.6, host.7),
            "an initial count above the maximum is refused, not clamped"
        );
    }

    #[test]
    fn the_handle_flags_and_what_protect_from_close_does_match_the_host() {
        let mut host_flags = [0u32; 2];
        let mut host_pseudo_flags = 0u32;
        let host = unsafe {
            let event = win32::CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null());
            let fresh = win32::GetHandleInformation(event, &mut host_flags[0]);
            let set = win32::SetHandleInformation(
                event,
                HANDLE_FLAG_PROTECT_FROM_CLOSE,
                HANDLE_FLAG_PROTECT_FROM_CLOSE,
            );
            let after = win32::GetHandleInformation(event, &mut host_flags[1]);
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let closed = win32::CloseHandle(event);
            let close_error = win32::GetLastError();
            // A pseudo-handle *reads* and does not *write*, and the two answers
            // are different error codes. That asymmetry is why both halves are
            // measured rather than one being inferred from the other.
            let pseudo_read =
                win32::GetHandleInformation(win32::GetCurrentThread(), &mut host_pseudo_flags);
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let pseudo_write = win32::SetHandleInformation(
                win32::GetCurrentThread(),
                HANDLE_FLAG_PROTECT_FROM_CLOSE,
                HANDLE_FLAG_PROTECT_FROM_CLOSE,
            );
            let pseudo_error = win32::GetLastError();
            win32::SetHandleInformation(event, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
            win32::CloseHandle(event);
            (
                fresh,
                set,
                after,
                closed,
                close_error,
                pseudo_read,
                pseudo_write,
                pseudo_error,
            )
        };

        let mut executor = executor();
        let event = call_api(
            &mut executor,
            "CreateEventW",
            vec![arg(0), arg(1), arg(0), arg(0)],
        )
        .unwrap();

        let fresh = call_api(
            &mut executor,
            "GetHandleInformation",
            vec![arg(event), arg(DATA)],
        )
        .unwrap() as i32;
        assert_eq!(
            (fresh != 0, guest_u32(&executor, DATA)),
            (host.0 != 0, host_flags[0])
        );

        let set = call_api(
            &mut executor,
            "SetHandleInformation",
            vec![
                arg(event),
                arg(u64::from(HANDLE_FLAG_PROTECT_FROM_CLOSE)),
                arg(u64::from(HANDLE_FLAG_PROTECT_FROM_CLOSE)),
            ],
        )
        .unwrap() as i32;
        assert_eq!(set != 0, host.1 != 0);

        let after = call_api(
            &mut executor,
            "GetHandleInformation",
            vec![arg(event), arg(DATA)],
        )
        .unwrap() as i32;
        assert_eq!(
            (after != 0, guest_u32(&executor, DATA)),
            (host.2 != 0, host_flags[1])
        );

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let closed = call_api(&mut executor, "CloseHandle", vec![arg(event)]).unwrap() as i32;
        assert_eq!(
            (closed != 0, guest_last_error(&mut executor)),
            (host.3 != 0, host.4),
            "the flag is not a stored bit nothing reads: it is what stops the close"
        );

        let pseudo_read = call_api(
            &mut executor,
            "GetHandleInformation",
            vec![arg(CURRENT_THREAD_HANDLE), arg(DATA)],
        )
        .unwrap() as i32;
        assert_eq!(
            (pseudo_read != 0, guest_u32(&executor, DATA)),
            (host.5 != 0, host_pseudo_flags),
            "a pseudo-handle reads as zero flags rather than as a failure"
        );

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let pseudo_write = call_api(
            &mut executor,
            "SetHandleInformation",
            vec![
                arg(CURRENT_THREAD_HANDLE),
                arg(u64::from(HANDLE_FLAG_PROTECT_FROM_CLOSE)),
                arg(u64::from(HANDLE_FLAG_PROTECT_FROM_CLOSE)),
            ],
        )
        .unwrap() as i32;
        assert_eq!(
            (pseudo_write != 0, guest_last_error(&mut executor)),
            (host.6 != 0, host.7),
            "and refuses the write with a different code from the one a bad handle gets"
        );
    }

    #[test]
    fn waiting_on_an_array_answers_the_index_and_the_counts_the_host_answers() {
        let host_pseudo;
        let host = unsafe {
            let unsignalled = win32::CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null());
            let signalled = win32::CreateEventW(std::ptr::null_mut(), 0, 1, std::ptr::null());
            let array = [unsignalled, signalled];
            let any = win32::WaitForMultipleObjects(2, array.as_ptr(), 0, 0);
            // Only the one that satisfied the wait may be consumed.
            let leftover = [
                win32::WaitForSingleObject(unsignalled, 0),
                win32::WaitForSingleObject(signalled, 0),
            ];
            win32::SetEvent(unsignalled);
            let all_partial = win32::WaitForMultipleObjects(2, array.as_ptr(), 1, 0);
            win32::SetEvent(signalled);
            let all_both = win32::WaitForMultipleObjects(2, array.as_ptr(), 1, 0);
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let none = win32::WaitForMultipleObjects(0, array.as_ptr(), 0, 0);
            let none_error = win32::GetLastError();
            win32::SetLastError(LAST_ERROR_SENTINEL);
            let too_many = win32::WaitForMultipleObjects(65, array.as_ptr(), 0, 0);
            let too_many_error = win32::GetLastError();
            host_pseudo = win32::WaitForSingleObject(win32::GetCurrentProcess(), 0);
            win32::CloseHandle(unsignalled);
            win32::CloseHandle(signalled);
            (
                any,
                leftover,
                all_partial,
                all_both,
                none,
                none_error,
                too_many,
                too_many_error,
            )
        };

        let mut executor = executor();
        let unsignalled = call_api(
            &mut executor,
            "CreateEventW",
            vec![arg(0), arg(0), arg(0), arg(0)],
        )
        .unwrap();
        let signalled = call_api(
            &mut executor,
            "CreateEventW",
            vec![arg(0), arg(0), arg(1), arg(0)],
        )
        .unwrap();
        executor
            .vm_context
            .engine
            .memory
            .write_u64(DATA, unsignalled)
            .unwrap();
        executor
            .vm_context
            .engine
            .memory
            .write_u64(DATA + 8, signalled)
            .unwrap();

        let any = call_api_wide(
            &mut executor,
            "WaitForMultipleObjects",
            vec![arg(2), arg(DATA), arg(0), arg(0)],
        )
        .unwrap() as u32;
        assert_eq!(
            any, host.0,
            "the answer is WAIT_OBJECT_0 plus the index taken"
        );

        let leftover = [
            call_api(
                &mut executor,
                "WaitForSingleObject",
                vec![arg(unsignalled), arg(0)],
            )
            .unwrap() as u32,
            call_api(
                &mut executor,
                "WaitForSingleObject",
                vec![arg(signalled), arg(0)],
            )
            .unwrap() as u32,
        ];
        assert_eq!(
            leftover, host.1,
            "an array wait consumes the object it took and no other"
        );

        call_api(&mut executor, "SetEvent", vec![arg(unsignalled)]).unwrap();
        let all_partial = call_api_wide(
            &mut executor,
            "WaitForMultipleObjects",
            vec![arg(2), arg(DATA), arg(1), arg(0)],
        )
        .unwrap() as u32;
        assert_eq!(all_partial, host.2, "bWaitAll is all or nothing");

        call_api(&mut executor, "SetEvent", vec![arg(signalled)]).unwrap();
        let all_both = call_api_wide(
            &mut executor,
            "WaitForMultipleObjects",
            vec![arg(2), arg(DATA), arg(1), arg(0)],
        )
        .unwrap() as u32;
        assert_eq!(
            all_both, host.3,
            "and the failed wait-all above must not have consumed either signal"
        );

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let none = call_api_wide(
            &mut executor,
            "WaitForMultipleObjects",
            vec![arg(0), arg(DATA), arg(0), arg(0)],
        )
        .unwrap() as u32;
        assert_eq!((none, guest_last_error(&mut executor)), (host.4, host.5));

        guest_set_last_error(&mut executor, LAST_ERROR_SENTINEL);
        let too_many = call_api_wide(
            &mut executor,
            "WaitForMultipleObjects",
            vec![arg(65), arg(DATA), arg(0), arg(0)],
        )
        .unwrap() as u32;
        assert_eq!(
            (too_many, guest_last_error(&mut executor)),
            (host.6, host.7)
        );

        let pseudo = call_api(
            &mut executor,
            "WaitForSingleObject",
            vec![arg(CURRENT_PROCESS_HANDLE), arg(0)],
        )
        .unwrap() as u32;
        assert_eq!(
            pseudo, host_pseudo,
            "the current process has not exited on either machine, so neither wait is satisfied"
        );
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
