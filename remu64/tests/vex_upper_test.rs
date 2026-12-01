//! Public Mode32 YMM state at the instruction boundary, compared with WHP.
use remu64::memory::MemoryTrait as _;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};
const REGS: [Register; 8] = [
    Register::YMM0,
    Register::YMM1,
    Register::YMM2,
    Register::YMM3,
    Register::YMM4,
    Register::YMM5,
    Register::YMM6,
    Register::YMM7,
];
fn value(s: &str) -> u128 {
    assert_eq!(s.len(), 32);
    u128::from_le_bytes(std::array::from_fn(|i| {
        u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()
    }))
}
fn exercise(seed: usize) {
    let rows: Vec<_> = include_str!("fixtures/vex_upper32/witness.txt")
        .lines()
        .collect();
    assert_eq!(rows.len(), 48);
    const PC: u64 = 0x1000;
    let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    e.memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    let ops: [&[u8]; 3] = [&[0x90], &[0xc5, 0xf8, 0x77], &[0xc5, 0xfc, 0x77]];
    for (op, bytes) in ops.iter().enumerate() {
        let mut expected = [[0; 2]; 8];
        for (reg, r) in REGS.iter().enumerate() {
            let f: Vec<_> = rows[(seed * 3 + op) * 8 + reg]
                .split_ascii_whitespace()
                .collect();
            assert_eq!(f.len(), 7);
            assert_eq!(
                [seed, op, reg],
                std::array::from_fn(|n| f[n].parse::<usize>().unwrap())
            );
            let (low, high) = (value(f[3]), value(f[4]));
            assert!(low != 0 && high != 0 && low != high);
            expected[reg] = [value(f[5]), value(f[6])];
            assert_eq!(
                expected[reg],
                [
                    if op == 2 { 0 } else { low },
                    if op == 0 { high } else { 0 }
                ]
            );
            e.try_ymm_write(*r, [low, high]).unwrap();
        }
        e.memory.write_code(PC, bytes).unwrap();
        e.reg_write(Register::RFLAGS, 0xad7);
        let flags = e.reg_read(Register::RFLAGS);
        e.emu_start(PC, PC + bytes.len() as u64, 0, 1).unwrap();
        assert_eq!(e.reg_read(Register::RIP), PC + bytes.len() as u64);
        assert_eq!(e.reg_read(Register::RFLAGS), flags);
        for (reg, r) in REGS.iter().enumerate() {
            assert_eq!(
                e.try_ymm_read(*r).unwrap(),
                expected[reg],
                "op {op} YMM{reg}"
            );
        }
    }
}
#[test]
fn first_nonzero_upper_profile() {
    exercise(0);
}
#[test]
fn second_nonzero_upper_profile() {
    exercise(1);
}
