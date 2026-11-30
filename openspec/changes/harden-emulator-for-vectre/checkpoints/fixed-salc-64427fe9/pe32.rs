#[cfg(not(target_arch = "x86"))]
compile_error!("the control must be built as a 32-bit process");
use std::arch::asm;
fn main() {
    let args: Vec<_> = std::env::args().skip(1).map(|s|u32::from_str_radix(s.trim_start_matches("0x"),16).unwrap()).collect();
    let [initial, requested] = args[..] else { panic!("eax flags") };
    const STATUS:u32=0x8d5; // CF, PF, AF, ZF, SF, OF
    for _ in 0..16384 {
        let mut eax=initial;
        let before:u32; let after:u32;
        unsafe { asm!(
            "pushfd","pushfd","pop edx","and edx, {keep}","or edx, ecx","push edx","popfd",
            "pushfd","pop ecx",".byte 0xd6","pushfd","pop edx","popfd",
            keep=const !(STATUS as i32),inout("ecx") requested & STATUS=>before,
            lateout("edx") after,inout("eax") eax
        ) };
        assert_eq!(before & STATUS,requested & STATUS);
        assert_eq!(after & STATUS,before & STATUS);
        assert_eq!(eax,(initial & !255) | if before & 1 == 0 {0} else {255});
    }
    println!("matched 16384; eax={initial:#010x} status={:#x}", requested & STATUS);
}
