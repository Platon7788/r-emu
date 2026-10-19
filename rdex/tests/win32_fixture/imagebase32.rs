//! The child of `rdex/tests/pe_image_host_oracle.rs`'s `image_base` module
//! (task IMAGEBASE-FIXED-COLLISION fix round 1, I2): loads PE32 fixture DLLs
//! with the host's own loader in a WoW64 process and writes what the loader
//! left in each mapped header.
//!
//! Built by the parent with one `rustc --target i686-pc-windows-msvc` call,
//! as `imports32.rs` is: a 64-bit process cannot load a PE32 image. It does no
//! parsing; every answer is the host's.
//!
//! # Protocol
//!
//! ```text
//! imagebase32.exe <out file> kernel32
//! imagebase32.exe <out file> load <dll>...
//! ```
//!
//! `kernel32` writes `IB kernel32=<hex base>`. `load` writes the process's
//! ASLR policy (`IB policy=<hex flags>`), then for each DLL, loaded with
//! `DONT_RESOLVE_DLL_REFERENCES` (mapped and relocated, nothing run):
//! `IB dll=<index> actual=<hex> header=<hex ImageBase> slot=<hex u32 at
//! 0x3000> bytes=<hex of the first 0x400 bytes>`, or `IB dll=<index>
//! error=<GetLastError>`. Then `IB done`. Everything goes to `<out file>`,
//! because a child created with a mitigation attribute has no pipe.

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::fmt::Write as _;

type Handle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn FreeLibrary(module: Handle) -> i32;
    fn GetLastError() -> u32;
    fn GetCurrentProcess() -> Handle;
    fn GetProcessMitigationPolicy(process: Handle, policy: i32, buffer: *mut c_void, len: usize) -> i32;
}

const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x1;
const PROCESS_ASLR_POLICY: i32 = 1;
const SIZE_OF_HEADERS: usize = 0x400;
const DATA_RVA: usize = 0x3000;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out = &args[1];
    let mut text = String::new();
    match args[2].as_str() {
        "kernel32" => {
            // SAFETY: a NUL-terminated name; the handle needs no release.
            let base = unsafe { GetModuleHandleW(wide("kernel32.dll").as_ptr()) } as usize;
            writeln!(text, "IB kernel32={base:#x}").unwrap();
        }
        "load" => {
            let mut flags: u32 = 0;
            // SAFETY: a 4-byte PROCESS_MITIGATION_ASLR_POLICY out-buffer.
            let got = unsafe {
                GetProcessMitigationPolicy(
                    GetCurrentProcess(),
                    PROCESS_ASLR_POLICY,
                    (&mut flags as *mut u32).cast(),
                    4,
                )
            };
            writeln!(text, "IB policy={flags:#x} got={got}").unwrap();
            for (index, path) in args[3..].iter().enumerate() {
                // SAFETY: a NUL-terminated path; the flag maps and relocates only.
                let module = unsafe {
                    LoadLibraryExW(wide(path).as_ptr(), core::ptr::null_mut(), DONT_RESOLVE_DLL_REFERENCES)
                };
                if module.is_null() {
                    // SAFETY: the calling thread's last error.
                    let error = unsafe { GetLastError() };
                    writeln!(text, "IB dll={index} error={error}").unwrap();
                    continue;
                }
                let actual = module as usize;
                // SAFETY: the header page and `.data` of the module the loader
                // just mapped, both committed and readable.
                let (header, slot, bytes) = unsafe {
                    let e_lfanew = core::ptr::read_unaligned((actual + 0x3c) as *const u32) as usize;
                    let header = core::ptr::read_unaligned((actual + e_lfanew + 0x18 + 28) as *const u32);
                    let slot = core::ptr::read_unaligned((actual + DATA_RVA) as *const u32);
                    let bytes = core::slice::from_raw_parts(actual as *const u8, SIZE_OF_HEADERS).to_vec();
                    (header, slot, bytes)
                };
                let mut hex = String::with_capacity(2 * SIZE_OF_HEADERS);
                for byte in bytes {
                    write!(hex, "{byte:02x}").unwrap();
                }
                writeln!(text, "IB dll={index} actual={actual:#x} header={header:#x} slot={slot:#x} bytes={hex}").unwrap();
                // SAFETY: the handle came from LoadLibraryExW; released once.
                unsafe { FreeLibrary(module) };
            }
        }
        other => panic!("unknown mode {other}"),
    }
    text.push_str("IB done\n");
    std::fs::write(out, text).unwrap();
}
