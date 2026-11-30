#[cfg(not(target_arch="x86"))]
compile_error!("i686 required");
use std::{arch::asm,io::{self,BufRead}};
fn main() {
    const MASK:u32=0xcd5; // six arithmetic status flags and DF
    for (index,line) in io::stdin().lock().lines().enumerate() {
        let v:Vec<u32>=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect();
        let [i,mut eax,flags]=v[..] else {panic!("index eax flags")};
        assert!(index==i as usize && flags & !MASK==0);
        let before:u32;let after:u32;
        unsafe {asm!("pushfd","pushfd","pop edx","and edx,{keep}","or edx,ecx","push edx","popfd",
          "pushfd","pop ecx",".byte 0xd6","pushfd","pop edx","popfd",
          keep=const !(MASK as i32),inout("ecx") flags=>before,lateout("edx") after,inout("eax") eax)};
        assert_eq!(before & MASK,flags);
        println!("{index} {eax} {}",after & MASK);
    }
}
