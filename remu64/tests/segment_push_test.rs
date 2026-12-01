//! Client-visible Mode32 segment pushes, using two independently observed profiles.
use remu64::memory::MemoryTrait as _;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};
const SEG: [Register; 6] = [
    Register::CS,
    Register::SS,
    Register::DS,
    Register::ES,
    Register::FS,
    Register::GS,
];
const OPS: [&[u8]; 6] = [
    &[0x0e],
    &[0x16],
    &[0x1e],
    &[0x06],
    &[0x0f, 0xa0],
    &[0x0f, 0xa8],
];

fn run(selectors: [u16; 6], start: usize, upper: [u8; 2]) {
    const PC: u64 = 0x4000;
    const BASE: u64 = 0x9000;
    let mut em: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    em.memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    em.memory
        .map(BASE, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    em.memory
        .map(BASE + 4096, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    for (reg, sel) in SEG.into_iter().zip(selectors) {
        em.reg_write(reg, u64::from(sel));
    }
    for width in [4usize, 2] {
        for (reg, op) in OPS.iter().enumerate() {
            let mut insn = Vec::new();
            if width == 2 {
                insn.push(0x66);
            }
            insn.extend_from_slice(op);
            em.memory.write_code(PC, &insn).unwrap();
            let slot = start - width;
            let mut expected = vec![0xa5; 8192];
            // Upper half of a dword segment push may be preserved or zeroed.
            if width == 4 {
                expected[slot + 2..start].copy_from_slice(&upper);
            }
            em.memory.write(BASE, &expected).unwrap();
            expected[slot..slot + 2].copy_from_slice(&selectors[reg].to_le_bytes());
            em.reg_write(Register::RSP, BASE + start as u64);
            em.reg_write(Register::RFLAGS, 0xad7);
            let flags = em.reg_read(Register::RFLAGS);
            em.emu_start(PC, PC + insn.len() as u64, 0, 1).unwrap();
            assert_eq!(em.reg_read(Register::RSP), BASE + slot as u64);
            assert_eq!(em.reg_read(Register::RIP), PC + insn.len() as u64);
            assert_eq!(em.reg_read(Register::RFLAGS), flags);
            let mut actual = vec![0; 8192];
            em.memory.read(BASE, &mut actual).unwrap();
            let preserved = actual == expected;
            if width == 4 {
                expected[slot + 2..start].fill(0);
            }
            assert!(
                preserved || actual == expected,
                "selector {:?}, width {width}, stack offset {start}",
                SEG[reg]
            );
        }
    }
}

#[test]
fn normal_stack_matches_win32_capture() {
    let mut sels = [0u16; 6];
    let mut lines = include_str!("fixtures/segment32/win32.txt").lines();
    for width in [4, 2] {
        for (i, key) in ["CS", "SS", "DS", "ES", "FS", "GS"].into_iter().enumerate() {
            let f: Vec<_> = lines.next().unwrap().split_ascii_whitespace().collect();
            assert_eq!(f.len(), 6);
            assert_eq!(f[0], key);
            assert_eq!(f[1].parse::<usize>().unwrap(), width);
            let input = u16::from_str_radix(f[2], 16).unwrap();
            assert_eq!(u16::from_str_radix(f[3], 16).unwrap(), input);
            assert_eq!(f[4].parse::<usize>().unwrap(), width);
            assert_eq!(u32::from_str_radix(f[5], 16).unwrap(), 0);
            if width == 4 {
                sels[i] = input;
            } else {
                assert_eq!(sels[i], input);
            }
        }
    }
    assert!(lines.next().is_none());
    run(sels, 4096, [0; 2]);
}

#[test]
fn distinct_selectors_across_adjacent_pages() {
    // All six high and low bytes are distinguishable. Both operand widths
    // straddle the mapping boundary at this stack position.
    run(
        [0x11b, 0x223, 0x32b, 0x433, 0x53b, 0x643],
        4097,
        [0xa5, 0x5a],
    );
}
