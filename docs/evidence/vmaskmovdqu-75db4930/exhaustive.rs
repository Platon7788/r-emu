use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait};
#[target_feature(enable="avx")]
unsafe fn hardware(src:&[u8;16],mask:&[u8;16],dst:&mut[u8;18]) {
    // Fixed instruction and register assignment; all operands are local valid arrays.
    unsafe { core::arch::asm!("movdqu xmm0, [{s}]", "movdqu xmm1, [{m}]", "vmaskmovdqu xmm0, xmm1", "sfence", s=in(reg)src.as_ptr(),m=in(reg)mask.as_ptr(), in("rdi") dst.as_mut_ptr().add(1),out("xmm0") _,out("xmm1") _,options(nostack,preserves_flags)); }
}
fn main(){
    assert!(std::is_x86_feature_detected!("avx"),"AVX required, not a skipped test");
    for mode in [EngineMode::Mode32,EngineMode::Mode64] {
        let mut e:Engine<OwnedMemory>=Engine::new(mode);
        e.memory.map(0x1000,4096,Permission::ALL).unwrap();
        e.memory.map(0x3000,4096,Permission::ALL).unwrap();
        e.memory.write_code(0x1000,&[0xc5,0xf9,0xf7,0xc1]).unwrap();
        e.reg_write(Register::RDI,0x3001);
        let mut rejected=0;
        for bits in 0u32..65536 {
            let src:[u8;16]=std::array::from_fn(|i|((i as u8).wrapping_mul(3) ^ bits as u8) | 1);
            let mask:[u8;16]=std::array::from_fn(|i| ((bits.rotate_left(i as u32) as u8)&0x7f) | ((((bits>>i)&1) as u8)<<7));
            let mut want=[0x5a;18]; for i in 0..16 {if bits & (1<<i)!=0 {want[1+i]=src[i]}}
            let mut native=[0x5a;18]; unsafe{hardware(&src,&mask,&mut native)};
            e.cpu.try_write_xmm(Register::XMM0,u128::from_le_bytes(src)).unwrap();
            e.cpu.try_write_xmm(Register::XMM1,u128::from_le_bytes(mask)).unwrap();
            e.memory.write(0x3000,&[0x5a;18]).unwrap();
            e.emu_start(0x1000,0x1004,0,1).unwrap();
            let mut guest=[0;18];e.memory.read(0x3000,&mut guest).unwrap();
            assert_eq!(native,want,"hardware/reference mask={bits:#x}");
            assert_eq!(guest,native,"guest/hardware mask={bits:#x}");
            if bits==0xa55a {let mut bad=guest;bad[8]^=1;assert_ne!(bad,native);rejected+=1;}
        }
        println!("{mode:?}: 65536/65536 hardware=reference=guest, 18-byte comparison; single-bit control rejected {rejected}/1");
    }
}
