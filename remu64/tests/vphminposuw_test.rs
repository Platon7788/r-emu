//! PHMINPOSUW reports the lowest index sharing the unsigned minimum. Its
//! two encodings differ in what they do to bits 255:128 of the destination.
use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};
const IP: u64 = 0x1000;
const DATA: u64 = 0x2031;
const HIGH: u128 = 0x5678_0123_9abc_def0_3210_fedc_5678_abcd;
fn matrix(vex: bool, memory: bool, alias: bool) {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e = Engine::new(mode);
        e.memory.map(IP, 0x2000, Permission::ALL).unwrap();
        let rm = if memory {
            0x03
        } else if alias {
            0xc0
        } else {
            0xc1
        };
        let code = if vex {
            [0xc4, 0xe2, 0x79, 0x41, rm]
        } else {
            [0x66, 0x0f, 0x38, 0x41, rm]
        };
        e.memory.write_code(IP, &code).unwrap();
        e.reg_write(Register::RBX, DATA);
        // Every nonempty subset of the eight positions takes the minimum.
        // The expected position comes directly from the subset, not a scan
        // that might accidentally repeat the engine's tie-breaking rule.
        for set in 1u16..=255 {
            for min in [0u16, 0x7fff, 0x8000, 0xfffe] {
                let mut bytes = [0u8; 16];
                for (i, lane) in bytes.as_chunks_mut::<2>().0.iter_mut().enumerate() {
                    let word = if (set >> i) & 1 == 1 { min } else { u16::MAX };
                    lane.copy_from_slice(&word.to_le_bytes());
                }
                let input = u128::from_le_bytes(bytes);
                let src = if memory || alias { 0 } else { input };
                let old = if alias { input } else { u128::MAX };
                e.ymm_write(Register::YMM0, [old, HIGH]);
                e.ymm_write(Register::YMM1, [src, !HIGH]);
                if memory {
                    e.memory.write(DATA, &bytes).unwrap();
                }
                e.cpu.rflags = Flags::CF
                    | Flags::DF
                    | Flags::PF
                    | Flags::OF
                    | Flags::SF
                    | Flags::AF
                    | Flags::ZF;
                let flags = e.cpu.rflags.bits();
                let csr = e.cpu.mxcsr;
                e.emu_start(IP, IP + 5, 0, 1).unwrap();
                let expected = u128::from(min) | (u128::from(set.trailing_zeros()) << 16);
                assert_eq!(
                    e.ymm_read(Register::YMM0),
                    [expected, if vex { 0 } else { HIGH }],
                    "subset={set:#x} min={min:#x}"
                );
                assert_eq!(e.ymm_read(Register::YMM1), [src, !HIGH]);
                assert_eq!(e.cpu.rflags.bits(), flags);
                assert_eq!(e.cpu.mxcsr, csr);
            }
        }
    }
}
#[test]
fn legacy_preserves_upper() {
    matrix(false, false, false);
}
#[test]
fn vex_distinct_registers() {
    matrix(true, false, false);
}
#[test]
fn vex_in_place() {
    matrix(true, false, true);
}
#[test]
fn vex_unaligned_memory() {
    matrix(true, true, false);
}
#[test]
fn vex_reads_exactly_sixteen_bytes_before_writing() {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(IP, 0x1000, Permission::ALL).unwrap();
    e.memory
        .write_code(IP, &[0xc4, 0xe2, 0x79, 0x41, 0x03])
        .unwrap();
    let addr = IP + 0xff0;
    e.memory.write(addr, &[0xff; 16]).unwrap();
    e.reg_write(Register::RBX, addr);
    e.emu_start(IP, IP + 5, 0, 1).unwrap();
    assert_eq!(e.ymm_read(Register::YMM0), [0xffff, 0]);
    e.ymm_write(Register::YMM0, [64, HIGH]);
    e.reg_write(Register::RBX, addr + 1);
    assert!(matches!(
        e.emu_start(IP, IP + 5, 0, 1),
        Err(remu64::EmulatorError::UnmappedMemory { .. })
    ));
    assert_eq!(e.ymm_read(Register::YMM0), [64, HIGH]);
}
