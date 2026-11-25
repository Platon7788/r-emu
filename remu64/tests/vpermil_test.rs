//! Immediate and indexed permutations must stay inside each 128-bit half.
use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};
const IP: u64 = 0x1000;
const MEM: u64 = 0x2043;
fn halves(v: [u8; 32]) -> [u128; 2] {
    [
        u128::from_le_bytes(v[..16].try_into().unwrap()),
        u128::from_le_bytes(v[16..].try_into().unwrap()),
    ]
}
fn check(pd: bool, wide: bool, immediate: bool) {
    let width = if pd { 8 } else { 4 };
    let count = if wide { 32 } else { 16 };
    let data = std::array::from_fn(|i| (0x81 + i * 3) as u8);
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e = Engine::new(mode);
        e.memory.map(IP, 0x2000, Permission::ALL).unwrap();
        e.reg_write(Register::RBX, MEM);
        for memory in [false, true] {
            for selector in 0..=255u8 {
                // Write into the data register: a left-to-right in-place shuffle
                // would destroy elements still needed by later lanes.
                let mut code = vec![
                    0xc4,
                    if immediate { 0xe3 } else { 0xe2 },
                    (if immediate { 0x79 } else { 0x71 }) | if wide { 4 } else { 0 },
                    (if immediate { 4 } else { 12 }) + u8::from(pd),
                    if memory {
                        0x0b
                    } else if immediate {
                        0xc9
                    } else {
                        0xca
                    },
                ];
                if immediate {
                    code.push(selector);
                }
                e.memory.write_code(IP, &code).unwrap();
                let mut idx = [0xfbu8; 32];
                for (i, v) in idx.chunks_exact_mut(width).enumerate() {
                    v[0] = selector.wrapping_add((i * 7) as u8);
                }
                let reg_data = if memory && immediate { [0; 32] } else { data };
                let reg_index = if memory { [0; 32] } else { idx };
                e.ymm_write(Register::YMM1, halves(reg_data));
                e.ymm_write(Register::YMM2, halves(reg_index));
                e.memory
                    .write(
                        MEM,
                        if !memory {
                            &[0u8; 32]
                        } else if immediate {
                            &data
                        } else {
                            &idx
                        },
                    )
                    .unwrap();
                let mut expected = [0u8; 32];
                for (i, v) in expected[..count].chunks_exact_mut(width).enumerate() {
                    let j = match (immediate, pd) {
                        (true, true) => (selector >> i) & 1,
                        (true, false) => (selector >> (2 * (i % 4))) & 3,
                        (false, true) => (idx[i * width] >> 1) & 1,
                        (false, false) => idx[i * width] & 3,
                    } as usize;
                    let start = (i * width / 16) * 16 + j * width;
                    v.copy_from_slice(&data[start..start + width]);
                }
                let flags = Flags::DF | Flags::CF | Flags::OF;
                e.cpu.rflags = flags;
                let csr = e.cpu.mxcsr;
                e.emu_start(IP, IP + code.len() as u64, 0, 1).unwrap();
                assert_eq!(
                    e.ymm_read(Register::YMM1),
                    halves(expected),
                    "selector={selector} memory={memory}"
                );
                assert_eq!(e.ymm_read(Register::YMM2), halves(reg_index));
                assert_eq!(e.cpu.rflags.bits(), flags.bits());
                assert_eq!(e.cpu.mxcsr, csr);
            }
        }
    }
}
#[test]
fn ps_128_imm() {
    check(false, false, true);
}
#[test]
fn ps_128_var() {
    check(false, false, false);
}
#[test]
fn ps_256_imm() {
    check(false, true, true);
}
#[test]
fn ps_256_var() {
    check(false, true, false);
}
#[test]
fn pd_128_imm() {
    check(true, false, true);
}
#[test]
fn pd_128_var() {
    check(true, false, false);
}
#[test]
fn pd_256_imm() {
    check(true, true, true);
}
#[test]
fn pd_256_var() {
    check(true, true, false);
}

/// With exactly 16 readable bytes left, an XMM operand succeeds but a YMM
/// operand faults before publishing any part of its destination.
#[test]
fn memory_source_reads_only_the_encoded_width() {
    for immediate in [false, true] {
        for pd in [false, true] {
            for wide in [false, true] {
                let mut e = Engine::new(EngineMode::Mode64);
                e.memory.map(IP, 0x1000, Permission::ALL).unwrap();
                e.reg_write(Register::RBX, IP + 0xff0);
                let mut code = vec![
                    0xc4,
                    if immediate { 0xe3 } else { 0xe2 },
                    (if immediate { 0x79 } else { 0x71 }) | if wide { 4 } else { 0 },
                    (if immediate { 4 } else { 12 }) + u8::from(pd),
                    0x03,
                ];
                if immediate {
                    code.push(0);
                }
                e.memory.write_code(IP, &code).unwrap();
                let before = [u128::MAX; 2];
                e.ymm_write(Register::YMM0, before);
                let result = e.emu_start(IP, IP + code.len() as u64, 0, 1);
                if wide {
                    assert!(
                        matches!(result, Err(remu64::EmulatorError::UnmappedMemory { .. })),
                        "{result:?}"
                    );
                    assert_eq!(e.ymm_read(Register::YMM0), before);
                } else {
                    result.unwrap();
                    assert_eq!(e.ymm_read(Register::YMM0), [0; 2]);
                }
            }
        }
    }
}
