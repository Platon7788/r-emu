//! Public consumer regressions for F16C, independent of host ISA or FP environment.
use remu64::{
    Engine, EngineMode, MaskedSimdRunError, OwnedMemory, Permission, Register, RunStop,
    hooks::NoHooks, memory::MemoryTrait as _,
};
const IP: u64 = 0x1000;
const DATA: u64 = 0x2093; // Deliberately unaligned.
const MASKED: u32 = 0x1f80;
const MODES: [EngineMode; 2] = [EngineMode::Mode32, EngineMode::Mode64];

fn fixture(mode: EngineMode, code: &[u8]) -> Engine<OwnedMemory> {
    let mut e = Engine::new(mode);
    e.memory
        .map(IP, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(0x2000, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    e.memory.write_code(IP, code).unwrap();
    e.reg_write(Register::RBX, DATA);
    e
}

fn checked(e: &mut Engine<OwnedMemory>, len: usize) {
    let end = IP + len as u64;
    assert_eq!(
        e.emu_start_checked_mxcsr(IP, end, 0, 1, &mut NoHooks)
            .unwrap(),
        RunStop::Until
    );
    assert_eq!(e.reg_read(Register::RIP), end);
}

#[test]
fn capability_discovery_reports_f16c_alongside_avx() {
    for mode in MODES {
        let mut e = fixture(mode, &[0x0f, 0xa2]); // CPUID leaf 1
        e.reg_write(Register::RAX, 1);
        checked(&mut e, 2);
        assert_eq!((e.reg_read(Register::RCX) >> 28) & 3, 3, "{mode:?}");
    }
}

#[test]
fn widening_from_memory_preserves_sign_payload_and_lane_order() {
    let values: [u16; 8] = [
        0x0001, 0x8000, 0x3c00, 0xfc00, 0x03ff, 0x0400, 0x7c01, 0xfe01,
    ];
    let expected: [u32; 8] = [
        0x3380_0000,
        0x8000_0000,
        0x3f80_0000,
        0xff80_0000,
        0x387f_c000,
        0x3880_0000,
        0x7fc0_2000,
        0xffc0_2000,
    ];
    for mode in MODES {
        for wide in [false, true] {
            let code = [0xc4, 0xe2, if wide { 0x7d } else { 0x79 }, 0x13, 0x03]; // xmm/ymm0, [bx]
            let mut e = fixture(mode, &code);
            e.memory
                .write(DATA, &values.map(u16::to_le_bytes).concat())
                .unwrap();
            e.ymm_write(Register::YMM0, [u128::MAX; 2]);
            e.cpu.mxcsr = MASKED | 0x8044;
            checked(&mut e, code.len());
            let n = if wide { 8 } else { 4 };
            let mut want = [0u8; 32];
            want[..4 * n].copy_from_slice(
                &expected[..n]
                    .iter()
                    .flat_map(|x| x.to_le_bytes())
                    .collect::<Vec<_>>(),
            );
            assert_eq!(
                e.ymm_read(Register::YMM0).map(u128::to_le_bytes).concat(),
                want
            );
            assert_eq!(e.cpu.mxcsr, (MASKED | 0x8044) | u32::from(wide)); // Only the wide input includes sNaN.
        }
    }
}

#[test]
fn narrowing_uses_the_selected_rounding_mode_and_reports_tininess() {
    // input f32 bits, imm8, MXCSR.RC, DAZ, expected f16 bits, new status flags.
    let cases: &[(u32, u8, u32, bool, u16, u32)] = &[
        (0x387f_e000, 0, 3, false, 0x0400, 0x30),
        (0x387f_f000, 0, 3, false, 0x0400, 0x20),
        (0x387f_e001, 2, 3, false, 0x0400, 0x20),
        (0x477f_e001, 0xff, 2, false, 0x7c00, 0x28),
        (0xc77f_e001, 4, 1, false, 0xfc00, 0x28),
        (0x4780_0000, 3, 0, false, 0x7bff, 0x28),
        (0x8000_0001, 1, 2, false, 0x8001, 0x32),
        (0x8000_0001, 1, 2, true, 0x8000, 0),
        (0x3380_0000, 0, 0, false, 1, 0),
        (0x7f80_0001, 0, 0, false, 0x7e00, 1),
        (0xffc0_2000, 0, 0, false, 0xfe01, 0),
    ];
    for mode in MODES {
        for &(v, imm, rc, daz, result, raised) in cases {
            let code = [0xc4, 0xe3, 0x79, 0x1d, 0xc0, imm]; // xmm0, xmm0, imm8
            let mut e = fixture(mode, &code);
            let src = u128::from_le_bytes(v.to_le_bytes().repeat(4).try_into().unwrap());
            e.ymm_write(Register::YMM0, [src, u128::MAX]);
            let csr = MASKED | 0x8004 | (rc << 13) | (u32::from(daz) << 6);
            e.cpu.mxcsr = csr;
            checked(&mut e, code.len());
            let lo = u64::from_le_bytes(result.to_le_bytes().repeat(4).try_into().unwrap());
            assert_eq!(
                e.ymm_read(Register::YMM0),
                [u128::from(lo), 0],
                "input {v:#x}"
            );
            assert_eq!(e.cpu.mxcsr, csr | raised, "input {v:#x}");
        }
    }
}

#[test]
fn checked_refusal_leaves_store_unmodified_then_masked_retry_writes_exact_width() {
    for mode in MODES {
        for wide in [false, true] {
            let code = [0xc4, 0xe3, if wide { 0x7d } else { 0x79 }, 0x1d, 0x0b, 0]; // [bx], xmm/ymm1, 0
            let mut e = fixture(mode, &code);
            let mut expected = [0xa5; 18];
            e.memory.write(DATA - 1, &expected).unwrap();
            let src =
                u128::from_le_bytes(0x3f80_0000_u32.to_le_bytes().repeat(4).try_into().unwrap());
            e.ymm_write(Register::YMM1, [src; 2]);
            for mask in 0..6 {
                let csr = MASKED & !(1 << (7 + mask));
                e.cpu.mxcsr = csr;
                let stop = e.emu_start_checked_mxcsr(IP, IP + 6, 0, 1, &mut NoHooks);
                assert!(
                    matches!(stop, Err(MaskedSimdRunError::Unmasked {rip: IP,mxcsr}) if mxcsr==csr)
                );
                let mut got = [0; 18];
                e.memory.read(DATA - 1, &mut got).unwrap();
                assert_eq!(got, expected);
                assert_eq!(e.reg_read(Register::RIP), IP);
                assert_eq!(e.ymm_read(Register::YMM1), [src; 2]);
                assert_eq!(e.cpu.mxcsr, csr);
            }
            e.cpu.mxcsr = MASKED;
            checked(&mut e, code.len());
            for pair in expected[1..if wide { 17 } else { 9 }]
                .as_chunks_mut::<2>()
                .0
            {
                pair.copy_from_slice(&0x3c00u16.to_le_bytes())
            }
            let mut got = [0; 18];
            e.memory.read(DATA - 1, &mut got).unwrap();
            assert_eq!(got, expected);
            assert_eq!(e.ymm_read(Register::YMM1), [src; 2]);
            assert_eq!(e.cpu.mxcsr, MASKED);
        }
    }
}
