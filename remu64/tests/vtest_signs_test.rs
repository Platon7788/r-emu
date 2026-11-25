//! VTEST depends only on the sign bits in each floating lane. No floating-point
//! arithmetic is performed and neither operand, nor MXCSR, may change.
use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};
const IP: u64 = 0x1000;
const DATA: u64 = 0x2043;
fn check(pd: bool, wide: bool) {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(IP, 0x1000, Permission::ALL).unwrap();
    e.memory
        .map(0x2000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    let lanes = if wide { 256 } else { 128 } / if pd { 64 } else { 32 };
    let bits = if pd { 64 } else { 32 };
    let affected = Flags::OF | Flags::AF | Flags::PF | Flags::SF | Flags::ZF | Flags::CF;
    // Use each lane on its own, in each role. Non-sign bits in both vectors
    // are deliberately set; VPTEST would produce different flags.
    for memory in [false, true] {
        let code = [
            0xc4,
            0xe2,
            if wide { 0x7d } else { 0x79 },
            if pd { 0x0f } else { 0x0e },
            if memory { 0x03 } else { 0xc1 },
        ];
        e.memory.write(IP, &code).unwrap();
        for lane in 0..lanes {
            for (a, b) in [(false, false), (false, true), (true, false), (true, true)] {
                let mut left = [0x22222222_22222222_22222222_22222222u128; 2];
                let mut right = [0x33333333_33333333_33333333_33333333u128; 2];
                let bit = lane * bits + bits - 1;
                if a {
                    left[bit / 128] |= 1u128 << (bit % 128);
                }
                if b {
                    right[bit / 128] |= 1u128 << (bit % 128);
                }
                if !wide {
                    left[1] = u128::MAX;
                    right[1] = u128::MAX;
                }
                e.ymm_write(Register::YMM0, left);
                e.ymm_write(Register::YMM1, right);
                e.reg_write(Register::RBX, DATA);
                e.memory.write(DATA, &right[0].to_le_bytes()).unwrap();
                e.memory.write(DATA + 16, &right[1].to_le_bytes()).unwrap();
                e.cpu.rflags = Flags::DF | affected;
                let csr = e.cpu.mxcsr;
                e.emu_start(IP, IP + 5, 0, 1).unwrap();
                let mut expected = Flags::DF;
                expected.set(Flags::CF, a || !b);
                expected.set(Flags::ZF, !(a && b));
                assert_eq!(e.cpu.rflags.bits(), expected.bits());
                assert_eq!(e.ymm_read(Register::YMM0), left);
                assert_eq!(e.ymm_read(Register::YMM1), right);
                assert_eq!(e.cpu.mxcsr, csr);
            }
        }
    }
}
#[test]
fn singles_128() {
    check(false, false);
}
#[test]
fn singles_256() {
    check(false, true);
}
#[test]
fn doubles_128() {
    check(true, false);
}
#[test]
fn doubles_256() {
    check(true, true);
}

#[test]
fn double_signs_are_not_dword_signs_and_both_flags_can_clear() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for wide in [false, true] {
            let mut e = Engine::new(mode);
            e.memory.map(IP, 0x1000, Permission::ALL).unwrap();
            e.memory
                .write(
                    IP,
                    &[0xc4, 0xe2, if wide { 0x7d } else { 0x79 }, 0x0f, 0xc1],
                )
                .unwrap();
            for mixed in [false, true] {
                let mut left = [1u128 << 31, 0];
                let mut right = left;
                if mixed {
                    left[0] |= 1 << 63;
                    right[0] |= 1 << 63;
                    right[usize::from(wide)] |= 1 << 127;
                }
                e.ymm_write(Register::YMM0, left);
                e.ymm_write(Register::YMM1, right);
                e.cpu.rflags = Flags::DF;
                e.emu_start(IP, IP + 5, 0, 1).unwrap();
                let expected = if mixed {
                    Flags::DF
                } else {
                    Flags::DF | Flags::CF | Flags::ZF
                };
                assert_eq!(e.cpu.rflags.bits(), expected.bits());
            }
        }
    }
}
