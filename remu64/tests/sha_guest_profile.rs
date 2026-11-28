//! Known-answer tests for the default guest SHA profile. The arithmetic values
//! were independently measured with native register intrinsics on a Ryzen 9
//! 9950X3D. The 16-byte memory requirement below describes the guest, *not*
//! that host. Keep the independent hardware comparison in `alignment_rule`.
//! This target needs neither native SHA support nor a native exception handler.

use iced_x86::code_asm::*;
use remu64::{
    EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _,
};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x4000;
const X: u128 = 0x0123456789abcdef_fedcba9876543210;
const Y: u128 = 0x1d2c3b4a59687786_0f1e2d3c4b5a6978;
const Z: u128 = 0xaf023dc5261bd90a_ef01ca9821312817; // implicit XMM0 for SHA256RNDS2
const HIGH: u128 = 0x1122334455667788_99aabbccddeeff00;

fn check(expected: u128, emit: impl Fn(&mut CodeAssembler, bool) -> Result<(), IcedError>) {
    for offset in [None, Some(0), Some(4), Some(8), Some(16), Some(32)] {
        let mut e = Engine::<OwnedMemory>::new(EngineMode::Mode64);
        e.memory.map(CODE, 4096, Permission::ALL).unwrap();
        e.memory
            .map(DATA, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
        let addr = DATA + offset.unwrap_or(0);
        e.reg_write(Register::RSI, addr);
        // Poison the source not named by this operand form.
        let (reg, mem) = if offset.is_some() { (!Y, Y) } else { (Y, !Y) };
        e.memory.write(addr, &mem.to_le_bytes()).unwrap();
        e.ymm_write(Register::YMM0, [Z, !HIGH]);
        e.ymm_write(Register::YMM1, [X, HIGH]);
        e.ymm_write(Register::YMM2, [reg, HIGH]);
        let mut a = CodeAssembler::new(64).unwrap();
        emit(&mut a, offset.is_some()).unwrap();
        let code = a.assemble(CODE).unwrap();
        e.memory.write(CODE, &code).unwrap();
        let outcome = e.emu_start(CODE, CODE + code.len() as u64, 0, 1);
        if matches!(offset, Some(4 | 8)) {
            assert!(
                matches!(&outcome, Err(EmulatorError::FaultsInUserMode(s)) if s.contains("16-byte aligned")),
                "offset {offset:?}: {outcome:?}"
            );
            assert_eq!(
                e.ymm_read(Register::YMM1),
                [X, HIGH],
                "refused operand at {offset:?} changed destination"
            );
        } else {
            outcome.unwrap();
            assert_eq!(
                e.ymm_read(Register::YMM1),
                [expected, HIGH],
                "operand {offset:?}"
            );
        }
        assert_eq!(e.ymm_read(Register::YMM0), [Z, !HIGH]);
        assert_eq!(e.ymm_read(Register::YMM2), [reg, HIGH]);
        let mut bytes = [0; 16];
        e.memory.read(addr, &mut bytes).unwrap();
        assert_eq!(bytes, mem.to_le_bytes());
    }
}

// Each row is a separate libtest case so a failure names its instruction.
macro_rules! sha_case {
    ($op:ident, $expected:expr $(, $imm:literal)?) => {
        #[test]
        fn $op() {
            check($expected, |a, memory| {
                if memory {
                    a.$op(xmm1, xmmword_ptr(rsi) $(, $imm)?)
                } else {
                    a.$op(xmm1, xmm2 $(, $imm)?)
                }
            });
        }
    };
}
sha_case!(sha1msg1, 0xffffffff_ffffffff_e3f081d2_2f3c4596);
sha_case!(sha1msg2, 0xb09665c2_0d6bc1a7_6b0da7c1_8d84afa5);
sha_case!(sha1nexte, 0xdd750ca3_59687786_0f1e2d3c_4b5a6978);
sha_case!(sha1rnds4, 0x6e863ca8_40fda896_61f06aa7_e6bd0716, 0);
sha_case!(sha256msg1, 0x64c73092_a92bbc5d_3c3a86e4_76d443a1);
sha_case!(sha256msg2, 0x19795b7e_53bdec97_99a7c0d5_ab79ef94);
sha_case!(sha256rnds2, 0x5cf278b7_732a6262_de9cc2d5_f5b6e944);
