//! Public Mode32 effective address, fault type and state at a failed access.
use remu64::memory::MemoryTrait as _;
use remu64::{AccessKind, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};
const DATA: u64 = 0x3300_0000;
const PC: u64 = 0x11_0000;
const OPS: [&[u8]; 5] = [
    &[0x67, 0xd7],
    &[0x67, 0x8b, 7],
    &[0x67, 0x89, 0x46, 0x10],
    &[0x67, 0xff, 0x30],
    &[0x66, 0x0f, 0x74, 0xc9, 0x67, 0x66, 0x0f, 0xf7, 0xc1],
];
fn replay(xlat: bool) {
    let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    e.memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(DATA, 65536, Permission::READ | Permission::WRITE)
        .unwrap();
    let seed = vec![0x61; 65536];
    e.memory.write(DATA, &seed).unwrap();
    let mut actual = vec![0; 65536];
    let mut rows = include_str!("fixtures/addr16_memory/win32.txt").lines();
    let mut checked = 0;
    for (op, code) in OPS.iter().enumerate() {
        e.memory.write_code(PC, code).unwrap();
        for off in [0x800u64, 0x910, 0xff80] {
            for low in 0u64..256 {
                let row = rows.next().unwrap();
                let mut fields = row
                    .split_ascii_whitespace()
                    .map(|s| s.parse::<u64>().unwrap());
                assert_eq!(
                    [op as u64, off, low],
                    std::array::from_fn(|_| fields.next().unwrap())
                );
                let kind = match fields.next() {
                    Some(0) => AccessKind::Read,
                    Some(1) => AccessKind::Write,
                    _ => panic!("invalid native data access: {row}"),
                };
                let address = fields.next().unwrap();
                assert!(fields.next().is_none());
                if (op == 0) != xlat {
                    continue;
                }
                let p = DATA + off;
                let regs = [
                    (Register::RAX, 0x9a8b7c00 | low),
                    (Register::RBX, p),
                    (Register::RBP, p),
                    (Register::RDI, p),
                    (Register::RSI, 0),
                    (Register::RSP, DATA + 0x8000),
                ];
                for (r, value) in regs {
                    e.reg_write(r, value);
                }
                let data = 0xfedcba9876543210_u128 + u128::from(low);
                e.xmm_write(Register::XMM0, data);
                e.xmm_write(Register::XMM1, 0);
                let result = e.emu_start(PC, PC + code.len() as u64, 0, 2);
                // MASKMOVDQU proves its rights to all sixteen bytes before it
                // writes one, so its fault reaches to the end of the operand,
                // or to the 16-bit wrap, whichever comes first. The preceding
                // PCMPEQB must have completed before that store faults.
                let width = match op {
                    1..=3 => 4,
                    4 => (0x1_0000 - address).min(16) as usize,
                    _ => 1,
                };
                assert!(
                    matches!(result,Err(EmulatorError::UnmappedMemory{address:a,kind:k,size:s}) if (a,k,s)==(address,kind,width)),
                    "{row}: {result:?}"
                );
                for (r, value) in regs {
                    assert_eq!(e.reg_read(r), value, "{row}: {r:?}");
                }
                assert_eq!(e.xmm_read(Register::XMM0), data);
                assert_eq!(
                    e.xmm_read(Register::XMM1),
                    if op == 4 { u128::MAX } else { 0 }
                );
                e.memory.read(DATA, &mut actual).unwrap();
                assert!(seed == actual, "{row}: changed data");
                checked += 1;
            }
        }
    }
    assert!(rows.next().is_none());
    assert_eq!(checked, if xlat { 768 } else { 3072 });
}

#[test]
fn xlat_uses_al_and_wraps_at_sixteen_bits() {
    replay(true);
}
#[test]
fn mov_push_and_masked_store_fault_on_the_native_byte() {
    replay(false);
}
