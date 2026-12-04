//! How many bytes of arguments a function of Windows takes off the stack, for those no
//! import library has. Built only for i686-pc-windows-msvc.
#[cfg(not(all(target_os = "windows", target_arch = "x86")))]
compile_error!("only a 32-bit program calls the functions asked about");

use std::arch::asm;

#[link(
    name = "bcryptprimitives",
    kind = "raw-dylib",
    import_name_type = "undecorated"
)]
unsafe extern "system" {
    /// Given no bytes to fill, it fills none.
    fn ProcessPrng(to: *mut u8, size: usize) -> i32;
}

/// Call `function` with four zeroes.
fn popped(function: usize) -> u32 {
    let (before, after): (u32, u32);
    unsafe {
        asm!(
            "mov edi, esp",
            "push 0",
            "push 0",
            "push 0",
            "push 0",
            "call eax",
            "mov ecx, esp",
            "mov esp, edi",
            inout("eax") function => _,
            out("edi") before,
            out("ecx") after,
            clobber_abi("system"),
        );
    }
    after - (before - 16)
}

fn main() {
    println!("ProcessPrng {}", popped(ProcessPrng as *const () as usize));
}
