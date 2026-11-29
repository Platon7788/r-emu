//! The 32-bit half of `rdex/tests/loader_parity_oracle.rs`: a real WoW64
//! process that asks the host's own x86 loader about one PE file, because a
//! 64-bit process cannot — `LoadLibraryExW` in one refuses a PE32 image with
//! `ERROR_BAD_EXE_FORMAT` (measured in `pe_process_host_oracle.rs`), and
//! `GetProcAddress` needs a loaded module.
//!
//! Built like `seh32.rs`: one `rustc --target i686-pc-windows-msvc` call by
//! the parent test. It does no parsing of its own — every answer here is the
//! host loader's, which is the point.
//!
//! # Protocol
//!
//! ```text
//! exports32.exe <path> [reserve <hex base> <hex size>]
//! ```
//!
//! With `reserve`, `VirtualAlloc(base, size, MEM_RESERVE)` runs **before** the
//! load, so the loader cannot map the file at its preferred base and has to
//! relocate it — which is the only way to make it walk the relocation table
//! at all. The first line out is `reserved <hex>` or `reserve-failed <error>`.
//!
//! Then the load, `LoadLibraryExW(path, NULL, DONT_RESOLVE_DLL_REFERENCES)`,
//! printed as `base <hex>` or `error <GetLastError>`; on an error the process
//! exits 0 having answered nothing else.
//!
//! Then one answer line per query line on stdin, in order:
//!
//! | query | answer |
//! |---|---|
//! | `o <ordinal>` | `o <hex address>` or `o NULL <GetLastError>` |
//! | `n <name>` | `n <hex address>` or `n NULL <GetLastError>` |
//! | `b <hex rva> <len>` | `b <hex bytes>` read out of the mapping |
//! | `v <hex rva>` | `v <hex State> <hex Protect> <hex RegionSize from the rva>` from `VirtualQuery` (task FUZZ-F1 fix round 1) |
//! | `q` | frees the module, exits 0 |
//!
//! Addresses are absolute; the parent subtracts `base`. A fault inside
//! `GetProcAddress` — the loader reading a name pointer that leaves the image,
//! say — ends this process with the exception code as its exit status, and the
//! parent records that as the host's verdict.

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::io::{BufRead, Write};

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetErrorMode() -> u32;
    fn SetErrorMode(mode: u32) -> u32;
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn FreeLibrary(module: Handle) -> i32;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut u8;
    fn GetLastError() -> u32;
    fn SetLastError(code: u32);
    fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualQuery(address: *const c_void, info: *mut MemoryBasicInformation, size: usize) -> usize;
}

/// `MEMORY_BASIC_INFORMATION` at this process's width: the 64-bit one has a
/// `PartitionId` after `AllocationProtect`, which `repr(C)` pads to `usize`.
#[repr(C)]
#[derive(Default)]
struct MemoryBasicInformation {
    base_address: usize,
    allocation_base: usize,
    allocation_protect: u32,
    #[cfg(target_pointer_width = "64")]
    partition_id: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x0000_0001;
const MEM_RESERVE: u32 = 0x2000;
const PAGE_NOACCESS: u32 = 0x01;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn main() {
    // This disposable child answers over pipes, not through a Windows
    // critical-error dialog. Preserve its inherited settings and let the
    // loader return its own error; do not change crash handling or the parent.
    const SEM_FAILCRITICALERRORS: u32 = 1;
    // SAFETY: these functions use only the current process and a flag word.
    unsafe { SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS) };

    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("usage: exports32 <path> [reserve <base> <size>]");
    let stdout = std::io::stdout();
    let mut out = stdout.lock();

    if args.get(2).map(String::as_str) == Some("reserve") {
        let base = usize::from_str_radix(args[3].trim_start_matches("0x"), 16).expect("hex base");
        let size = usize::from_str_radix(args[4].trim_start_matches("0x"), 16).expect("hex size");
        // SAFETY: a reservation of address space this process owns nothing in.
        let got = unsafe { VirtualAlloc(base as *mut c_void, size, MEM_RESERVE, PAGE_NOACCESS) };
        if got.is_null() {
            // SAFETY: reading this thread's last error.
            writeln!(out, "reserve-failed {}", unsafe { GetLastError() }).unwrap();
        } else {
            writeln!(out, "reserved {:#x}", got as usize).unwrap();
        }
        out.flush().unwrap();
    }

    // SAFETY: `wide` NUL-terminates and the flag is documented; the handle
    // is freed on `q`.
    let module = unsafe {
        LoadLibraryExW(
            wide(path).as_ptr(),
            core::ptr::null_mut(),
            DONT_RESOLVE_DLL_REFERENCES,
        )
    };
    if module.is_null() {
        // SAFETY: reading this thread's last error.
        writeln!(out, "error {}", unsafe { GetLastError() }).unwrap();
        out.flush().unwrap();
        return;
    }
    let base = module as usize;
    writeln!(out, "base {base:#x}").unwrap();
    out.flush().unwrap();

    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.expect("stdin");
        let line = line.trim_end();
        let (kind, rest) = line.split_once(' ').unwrap_or((line, ""));
        match kind {
            "o" => {
                let ordinal: u16 = rest.trim().parse().expect("an ordinal");
                // SAFETY: `MAKEINTRESOURCE`-style ordinal in the low word.
                let address = unsafe {
                    SetLastError(0);
                    GetProcAddress(module, ordinal as usize as *const u8)
                };
                answer(&mut out, "o", address);
            }
            "n" => {
                let name = std::ffi::CString::new(rest).expect("a name without NUL");
                // SAFETY: a NUL-terminated name.
                let address = unsafe {
                    SetLastError(0);
                    GetProcAddress(module, name.as_ptr().cast())
                };
                answer(&mut out, "n", address);
            }
            "b" => {
                let mut words = rest.split_whitespace();
                let rva = usize::from_str_radix(
                    words.next().expect("rva").trim_start_matches("0x"),
                    16,
                )
                .expect("hex rva");
                let len: usize = words.next().expect("len").parse().expect("a length");
                // SAFETY: the parent asks only for ranges inside sections the
                // loader mapped readable.
                let bytes = unsafe { core::slice::from_raw_parts((base + rva) as *const u8, len) };
                let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                writeln!(out, "b {hex}").unwrap();
                out.flush().unwrap();
            }
            "v" => {
                let rva = usize::from_str_radix(rest.trim().trim_start_matches("0x"), 16)
                    .expect("hex rva");
                let mut info = MemoryBasicInformation::default();
                // SAFETY: `info` is a live, writable MEMORY_BASIC_INFORMATION
                // of the size passed; querying an address reads nothing there.
                let got = unsafe {
                    VirtualQuery(
                        (base + rva) as *const c_void,
                        &mut info,
                        core::mem::size_of::<MemoryBasicInformation>(),
                    )
                };
                if got == 0 {
                    // SAFETY: reading this thread's last error.
                    writeln!(out, "v NULL {}", unsafe { GetLastError() }).unwrap();
                } else {
                    let left = info.base_address + info.region_size - (base + rva);
                    writeln!(out, "v {:#x} {:#x} {:#x}", info.state, info.protect, left).unwrap();
                }
                out.flush().unwrap();
            }
            "q" => break,
            other => panic!("unknown query `{other}`"),
        }
    }
    // SAFETY: the handle came from `LoadLibraryExW` and is released once.
    unsafe {
        FreeLibrary(module);
    }
}

fn answer(out: &mut impl Write, kind: &str, address: *mut u8) {
    if address.is_null() {
        // SAFETY: reading this thread's last error.
        writeln!(out, "{kind} NULL {}", unsafe { GetLastError() }).unwrap();
    } else {
        writeln!(out, "{kind} {:#x}", address as usize).unwrap();
    }
    out.flush().unwrap();
}
