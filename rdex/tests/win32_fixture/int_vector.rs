//! The fixture for `rdex/tests/int_vector_host_oracle.rs`. It records what
//! Windows does with `INT n` in user mode, one trap per process. It is built
//! for both `x86_64-pc-windows-msvc` and `i686-pc-windows-msvc`; the second
//! runs as a WoW64 process.
//!
//! `int_vector <n>` writes `mov eax, <EAX>; int n; ret` at the start of an
//! executable page, installs a vectored handler, and calls the page. EAX is
//! `0xFFFF` unless `INT_VECTOR_EAX=<hex>` says otherwise. `INT_VECTOR_RAW=<hex
//! bytes>` replaces `CD n` with other bytes, such as the one-byte `CC`; they
//! still start at offset 5 and are still followed by `ret`.
//!
//! The process prints one line and exits with code 0:
//! - `exception code=<hex> flags=<hex> address=<off> params=<n> p0=<hex> p1=<hex> pc=<off>`,
//!   with the offsets relative to the page; or
//! - `returned eax=<hex>`, when the instruction came back.
//!
//! A trap that ends the process (`__fastfail`) prints nothing. The parent
//! reads the exit code instead.

use std::ffi::c_void;

#[repr(C)]
struct ExceptionRecord {
    code: u32,
    flags: u32,
    record: *mut ExceptionRecord,
    address: *mut c_void,
    params: u32,
    information: [usize; 15],
}

#[repr(C)]
struct ExceptionPointers {
    record: *mut ExceptionRecord,
    context: *mut u8,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn AddVectoredExceptionHandler(
        first: u32,
        handler: unsafe extern "system" fn(*mut ExceptionPointers) -> i32,
    ) -> *mut c_void;
    fn ExitProcess(code: u32) -> !;
}

static mut PAGE: usize = 0;

/// The context's instruction pointer. It is `Rip` at 0xF8 in the x64
/// `CONTEXT` and `Eip` at 0xB8 in the x86 one; the SEH host oracles measured
/// both.
#[cfg(target_arch = "x86_64")]
const PC_OFFSET: usize = 0xF8;
#[cfg(target_arch = "x86")]
const PC_OFFSET: usize = 0xB8;

unsafe extern "system" fn handler(pointers: *mut ExceptionPointers) -> i32 {
    unsafe {
        let record = &*(*pointers).record;
        let pc = ((*pointers).context.add(PC_OFFSET) as *const usize).read_unaligned();
        let page = PAGE;
        println!(
            "exception code={:#x} flags={:#x} address={} params={} p0={:#x} p1={:#x} pc={}",
            record.code,
            record.flags,
            (record.address as usize).wrapping_sub(page) as isize,
            record.params,
            record.information[0],
            record.information[1],
            pc.wrapping_sub(page) as isize,
        );
        ExitProcess(0);
    }
}

fn main() {
    let vector: u8 = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .expect("usage: int_vector <0..255>");
    let eax: u32 = std::env::var("INT_VECTOR_EAX")
        .ok()
        .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0xFFFF);
    let e = eax.to_le_bytes();
    let mut code = vec![0xB8, e[0], e[1], e[2], e[3], 0xCD, vector, 0xC3];
    if let Ok(raw) = std::env::var("INT_VECTOR_RAW") {
        code.truncate(5);
        for i in (0..raw.len()).step_by(2) {
            code.push(u8::from_str_radix(&raw[i..i + 2], 16).expect("INT_VECTOR_RAW is hex"));
        }
        code.push(0xC3);
    }
    unsafe {
        // MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE.
        let page = VirtualAlloc(std::ptr::null_mut(), 4096, 0x3000, 0x40) as *mut u8;
        assert!(!page.is_null());
        std::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
        PAGE = page as usize;
        AddVectoredExceptionHandler(1, handler);
        let call: extern "C" fn() -> u32 = std::mem::transmute(page);
        let eax = call();
        println!("returned eax={eax:#x}");
    }
}
