//! The 32-bit half of `rdex/tests/wow64_host_oracle.rs`.
//!
//! # Why this is a separate program
//!
//! `winapi_host_oracle.rs` finds the x64 TEB offsets by writing a sentinel
//! through the host's own `SetLastError` and `TlsSetValue` and searching *this
//! thread's* TEB for the word that changed. That is the right technique and it
//! is not transferable in place: the test binary is 64-bit, so it has no 32-bit
//! TEB and no 32-bit `kernel32` to call. The measurement has to happen inside a
//! process that has both.
//!
//! So this file is compiled for `i686-pc-windows-msvc` **at test time**, by a
//! single `rustc` invocation with no dependencies, and run as a child. It does
//! exactly what the x64 oracle does — writes sentinels through the real API,
//! searches its own TEB, reports where they landed — and prints the answers on
//! stdout for the parent to compare against `rdex`'s `TebLayout`.
//!
//! It is **not** a cross-process ABI or a state-transfer protocol: it reports
//! six numbers and then goes to sleep so the parent can take a minidump of it.
//! Stage 6.7's argument against a child process is about *executing* code under
//! test in one; this is a measurement of the host, which is what a child
//! process is genuinely the only way to get.
//!
//! # Output
//!
//! `key value` lines, one per measurement, then `ready`. A hit list is printed
//! whole (`last_error_hits 34`) so that a search finding several places, or
//! none, is visible to the parent rather than reduced to a verdict here.
//!
//! # Modes
//!
//! - no argument, or `--wait`: measure, print, and sleep so the parent can dump
//!   this process.
//! - `--dump <pid> <path>`: write a minidump of `pid` to `path` using **this**
//!   process's `dbghelp`, which is the 32-bit one under `SysWOW64`. That is the
//!   whole of what makes the X7 comparison possible: the same process, dumped
//!   by a 32-bit writer and by a 64-bit one, is two different files.
//! - `--spin`: print `tid <id>` and `ready`, then run 32-bit code forever
//!   without a system call, so a thread the parent suspends is stopped **in
//!   compatibility mode**: the case where the WOW64 CPU area is stale and
//!   the 32-bit registers are in the thread's trap frame (task WOW64-CTX).
#![allow(non_snake_case)]

use std::ffi::c_void;

/// The machine-wide dump-writer mutex, shared by path with `dump_fixture`.
#[path = "../dump_fixture/writer_mutex.rs"]
mod writer_mutex;

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetLastError(code: u32);
    fn GetLastError() -> u32;
    fn TlsAlloc() -> u32;
    fn TlsSetValue(index: u32, value: *mut u8) -> i32;
    fn TlsFree(index: u32) -> i32;
    fn Sleep(ms: u32);
    fn GetCurrentProcessId() -> u32;
    fn GetCurrentThreadId() -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn VirtualQuery(
        address: *const u8,
        information: *mut crate::MemoryBasicInformation32,
        length: usize,
    ) -> usize;
    fn CloseHandle(handle: Handle) -> i32;
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut u8;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
}

#[repr(C)]
#[derive(Default)]
struct ProcessBasicInformation {
    exit_status: u32,
    peb_base_address: u32,
    affinity_mask: u32,
    base_priority: u32,
    unique_process_id: u32,
    inherited_from_unique_process_id: u32,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: Handle,
        class: u32,
        information: *mut ProcessBasicInformation,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

type MiniDumpWriteDumpFn = extern "system" fn(
    Handle,
    u32,
    Handle,
    u32,
    *mut c_void,
    *mut c_void,
    *mut c_void,
) -> i32;

/// How much of the TEB the searches look through. The 32-bit `TlsSlots` array
/// ends well inside this; the same "a page and a half is plenty" choice the x64
/// oracle makes with `0x2000`.
const SEARCH_BYTES: usize = 0x1000;

/// This thread's TEB. `fs:[0x18]` is `NtTib.Self` — the one field whose
/// location is not in question, because the segment base *is* the TEB, which is
/// the same argument the x64 oracle makes for `gs:[0x30]`.
fn teb() -> usize {
    let base: usize;
    // SAFETY: reading the TEB self-pointer through FS. On 32-bit Windows FS is
    // the TEB and `[fs:0x18]` is `NtTib.Self`, mapped for the life of the
    // thread.
    unsafe {
        core::arch::asm!("mov {}, fs:[0x18]", out(reg) base, options(nostack, readonly, preserves_flags));
    }
    base
}

/// A `u32` read out of this thread's TEB at `offset`.
fn teb_u32(offset: usize) -> u32 {
    // SAFETY: the TEB is at least `SEARCH_BYTES` long and every caller stays
    // inside that; the read is unaligned-safe.
    unsafe { core::ptr::read_unaligned((teb() + offset) as *const u32) }
}

/// Every offset in this thread's TEB holding `value` as a `u32`.
///
/// The whole list, not the first hit: `ClientId` really does appear twice in a
/// 32-bit TEB (`RealClientId` keeps a copy), and a search that reported one
/// answer would be hiding that rather than reporting it.
fn find_u32(value: u32) -> Vec<usize> {
    (0..SEARCH_BYTES)
        .step_by(4)
        .filter(|offset| teb_u32(*offset) == value)
        .collect()
}

/// `MEMORY_BASIC_INFORMATION` as a 32-bit process sees it: 28 bytes.
#[repr(C)]
#[derive(Default)]
struct MemoryBasicInformation32 {
    base_address: u32,
    allocation_base: u32,
    allocation_protect: u32,
    region_size: u32,
    state: u32,
    protect: u32,
    kind: u32,
}

/// `MEMORY_BASIC_INFORMATION::State` for `address` — `MEM_COMMIT` (0x1000),
/// `MEM_RESERVE` (0x2000) or `MEM_FREE` (0x10000).
///
/// Asked rather than dereferenced: the point is to find out whether a read at
/// the *x64* offsets would succeed, and finding out by trying would end this
/// process rather than report anything.
fn region_state(address: usize) -> u32 {
    let mut info = MemoryBasicInformation32::default();
    // SAFETY: `VirtualQuery` only reads the page tables; `address` is never
    // dereferenced, and the length is passed as the structure's own size.
    let written = unsafe {
        VirtualQuery(
            address as *const u8,
            &mut info,
            core::mem::size_of::<MemoryBasicInformation32>(),
        )
    };
    assert_ne!(written, 0, "VirtualQuery({address:#x}) refused");
    info.state
}

fn hits(name: &str, value: u32) {
    let found: Vec<String> = find_u32(value).iter().map(|o| format!("{o:#x}")).collect();
    println!("{name} {}", found.join(","));
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn measure() {
    println!("pid {}", unsafe { GetCurrentProcessId() });
    println!("tid {}", unsafe { GetCurrentThreadId() });
    println!("teb {:#x}", teb());
    println!("pointer_bytes {}", size_of::<usize>());

    hits("self_hits", teb() as u32);
    hits("client_id_process_hits", unsafe { GetCurrentProcessId() });
    hits("client_id_thread_hits", unsafe { GetCurrentThreadId() });

    // The PEB pointer is pinned the way the x64 oracle pins it: ask the kernel
    // where the PEB is, then find the word in the TEB that holds that address.
    let mut information = ProcessBasicInformation::default();
    let mut returned = 0u32;
    // SAFETY: `ProcessBasicInformation` (class 0) fills exactly this structure
    // for a 32-bit process, and the length is passed as its own size.
    let status = unsafe {
        NtQueryInformationProcess(
            usize::MAX as Handle,
            0,
            &mut information,
            size_of::<ProcessBasicInformation>() as u32,
            &mut returned,
        )
    };
    println!("peb_status {status:#x}");
    println!("peb {:#x}", information.peb_base_address);
    hits("peb_hits", information.peb_base_address);

    // What the *x64* TLS base names in a 32-bit TEB: committed memory, so an
    // 8-strided read at `+0x1480` succeeds rather than faulting. Measured
    // through `VirtualQuery` rather than by dereferencing, because finding out
    // by trying would end this process instead of reporting anything.
    println!("x64_tls_slots_state {:#x}", region_state(teb() + 0x1480));

    // `LastErrorValue`, found rather than declared.
    const LAST_ERROR_SENTINEL: u32 = 0xDEAD_1234;
    // SAFETY: `SetLastError` writes only this thread's own TEB field.
    unsafe { SetLastError(LAST_ERROR_SENTINEL) };
    // SAFETY: as above.
    assert_eq!(unsafe { GetLastError() }, LAST_ERROR_SENTINEL);
    hits("last_error_hits", LAST_ERROR_SENTINEL);
    // And what the *x64* offset holds at the same moment. This is the whole of
    // why Stage 6.3 is a defect and not a tidy-up: the read succeeds, and the
    // number it returns is not the error that was just set.
    println!("x64_last_error_word {:#x}", teb_u32(0x68));

    // `TlsSlots`: two indices, because one hit fixes the base only if the
    // stride is already known and the stride is exactly what a shim gets wrong.
    // SAFETY: every index is allocated to this thread here and freed below.
    unsafe {
        let first = TlsAlloc();
        let second = TlsAlloc();
        assert_ne!(first, u32::MAX);
        assert_ne!(second, u32::MAX);
        TlsSetValue(first, 0x5A5A_0001u32 as *mut u8);
        TlsSetValue(second, 0x5A5A_0002u32 as *mut u8);
        println!("tls_first_index {first}");
        println!("tls_second_index {second}");
        hits("tls_first_hits", 0x5A5A_0001);
        hits("tls_second_hits", 0x5A5A_0002);
        TlsFree(first);
        TlsFree(second);
    }

    // How many slots are inline, measured as the lowest index whose value is
    // *not* in the array — which is where `TlsExpansionSlots` begins.
    // SAFETY: every index is this thread's and all are freed below.
    unsafe {
        let mut indices = Vec::new();
        for _ in 0..96 {
            let index = TlsAlloc();
            if index == u32::MAX {
                break;
            }
            indices.push(index);
        }
        for (nth, &index) in indices.iter().enumerate() {
            TlsSetValue(index, (0x5A5A_0000u32 | (nth as u32 + 1)) as *mut u8);
        }
        let mut boundary: Option<u32> = None;
        for (nth, &index) in indices.iter().enumerate() {
            if find_u32(0x5A5A_0000 | (nth as u32 + 1)).is_empty() {
                boundary = Some(boundary.map_or(index, |lowest: u32| lowest.min(index)));
            }
        }
        println!("tls_allocated {}", indices.len());
        match boundary {
            Some(index) => println!("tls_inline_slots {index}"),
            None => println!("tls_inline_slots none"),
        }
        for index in indices {
            TlsFree(index);
        }
    }
}

/// Write a minidump of `pid` to `path` with this process's own `dbghelp` —
/// which, because this program is 32-bit, is the one under `SysWOW64`.
fn dump(pid: u32, path: &str, dump_type: u32) {
    // One writer on the machine at a time, and a bounded wait that fails by
    // name: the same mutex every `dump_fixture` writer takes (wave 6 task G1).
    let _one_writer = match writer_mutex::take(writer_mutex::NAME, writer_mutex::TIMEOUT) {
        Ok((guard, _)) => guard,
        Err(message) => panic!("{message}"),
    };
    // SAFETY: host calls. Every handle is checked and closed; the dump file is
    // closed on both paths.
    unsafe {
        let process = OpenProcess(0x001F_0FFF, 0, pid);
        assert!(!process.is_null(), "OpenProcess({pid}) {}", GetLastError());

        let dbghelp = LoadLibraryW(wide("dbghelp.dll").as_ptr());
        assert!(!dbghelp.is_null(), "no dbghelp");
        let entry = GetProcAddress(dbghelp, c"MiniDumpWriteDump".as_ptr().cast());
        assert!(!entry.is_null(), "dbghelp has no MiniDumpWriteDump");
        let write: MiniDumpWriteDumpFn = std::mem::transmute(entry);

        let file = CreateFileW(
            wide(path).as_ptr(),
            0x4000_0000,
            0,
            std::ptr::null_mut(),
            2,
            0x80,
            std::ptr::null_mut(),
        );
        assert_ne!(file as isize, -1, "CreateFileW({path}) {}", GetLastError());

        let ok = write(
            process,
            pid,
            file,
            dump_type,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        let error = GetLastError();
        CloseHandle(file);
        CloseHandle(process);
        assert_ne!(ok, 0, "MiniDumpWriteDump({path}) failed {error:#x}");
    }

    let written = std::fs::metadata(path)
        .unwrap_or_else(|error| panic!("{path} was not written at all: {error}"))
        .len();
    println!("dump_bytes {written}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] == "--dump" {
        let pid: u32 = args[2].parse().expect("pid");
        let dump_type: u32 = args.get(4).map_or(0, |t| t.parse().expect("dump type"));
        dump(pid, &args[3], dump_type);
        return;
    }
    if args.len() > 1 && args[1] == "--spin" {
        // SAFETY: a plain thread-id query.
        println!("tid {}", unsafe { GetCurrentThreadId() });
        println!("ready");
        // Pure 32-bit code, no system call: the parent suspends this thread
        // and kills the process.
        let mut x: u32 = 1;
        loop {
            x = std::hint::black_box(x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223));
        }
    }

    measure();
    println!("ready");
    // Flushed by `println!`'s line buffering on a pipe? Not guaranteed, so the
    // parent reads lines and this waits long enough for it to get them and to
    // take its dumps. The parent kills this process when it is done.
    // SAFETY: a plain sleep.
    unsafe { Sleep(120_000) };
}
