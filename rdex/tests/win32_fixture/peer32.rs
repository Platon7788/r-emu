//! Native half of the ABI test. Built only for i686-pc-windows-msvc.
//! No inputs, no function addresses from the parent: the imports and calls are fixed.
#[cfg(not(all(target_os = "windows", target_arch = "x86")))]
compile_error!("the placement witness must be a 32-bit Windows executable");

use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> usize;
    fn GetModuleFileNameW(module: usize, path: *mut u16, size: u32) -> u32;
}
#[link(
    name = "callee32",
    kind = "raw-dylib",
    import_name_type = "undecorated"
)]
unsafe extern "C" {
    fn drive_stdcall_four_integers() -> u32;
    fn drive_stdcall_integer_double_integer() -> u32;
    fn drive_cdecl_float_integer() -> u32;
    fn drive_fastcall_double_then_integers() -> u32;
    fn drive_fastcall_four_integers() -> u32;
    fn drive_stdcall_takes_wide() -> u32;
    fn drive_stdcall_returns_int64() -> u64;
    fn drive_stdcall_returns_double() -> f64;
    fn drive_stdcall_returns_wide() -> u32;
    fn drive_fastcall_returns_wide() -> u32;
}

fn main() {
    assert_eq!(std::env::args_os().len(), 1);
    let name: Vec<_> = "callee32.dll\0".encode_utf16().collect();
    // SAFETY: the name is terminated; static imports keep the module loaded.
    let base = unsafe { GetModuleHandleW(name.as_ptr()) };
    assert_ne!(base, 0);
    let mut path = vec![0u16; 32_768];
    // SAFETY: a live module handle and space for exactly the supplied length.
    let len = unsafe { GetModuleFileNameW(base, path.as_mut_ptr(), path.len() as u32) } as usize;
    assert!((1..path.len()).contains(&len));
    assert_eq!(
        PathBuf::from(OsString::from_wide(&path[..len]))
            .canonicalize()
            .unwrap(),
        std::env::current_exe()
            .unwrap()
            .with_file_name("callee32.dll")
            .canonicalize()
            .unwrap()
    );
    println!("abi32-v1 {base:08x}");
    macro_rules! word {
        ($driver:ident) => {{
            // SAFETY: fixed zero-argument export of the sibling fixture DLL; the
            // declared C type is the return type of its compiler-built driver.
            println!("{} {:016x}", stringify!($driver), unsafe { $driver() });
        }};
    }
    word!(drive_stdcall_four_integers);
    word!(drive_stdcall_integer_double_integer);
    word!(drive_cdecl_float_integer);
    word!(drive_fastcall_double_then_integers);
    word!(drive_fastcall_four_integers);
    word!(drive_stdcall_takes_wide);
    word!(drive_stdcall_returns_int64);
    // SAFETY: this fixed export returns a double; compare its bits, not a formatted float.
    println!(
        "drive_stdcall_returns_double {:016x}",
        unsafe { drive_stdcall_returns_double() }.to_bits()
    );
    word!(drive_stdcall_returns_wide);
    word!(drive_fastcall_returns_wide);
}
