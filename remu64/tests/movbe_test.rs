//! MOVBE operates only on the selected integer width. All addresses here are
//! deliberately unaligned ordinary buffers, with a witness byte on either side.
use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

fn transfer(mode: EngineMode, n: usize, store: bool, alias: bool) {
    const IP: u64 = 0x1000;
    const ADDR: u64 = 0x2031;
    let mut cpu = Engine::new(mode);
    cpu.memory.map(IP, 0x2000, Permission::ALL).unwrap();
    let mut code = Vec::new();
    let mode16 = mode == EngineMode::Mode16;
    if (mode16 && n == 4) || (!mode16 && n == 2) {
        code.push(0x66);
    } else if n == 8 {
        code.push(0x48);
    }
    // [BX] has r/m=7 in a 16-bit address; [EBX]/[RBX] both have r/m=3.
    code.extend([
        0x0f,
        0x38,
        if store { 0xf1 } else { 0xf0 },
        (if alias { 3 << 3 } else { 0 }) | if mode16 { 7 } else { 3 },
    ]);
    cpu.memory.write_code(IP, &code).unwrap();
    let mut want = [0xd1, 0x81, 0x72, 0x63, 0x54, 0x45, 0x36, 0x27, 0x18, 0xb2];
    cpu.memory.write(ADDR - 1, &want).unwrap();
    let seed = if mode == EngineMode::Mode64 {
        0x1122_3344_5566_7788
    } else {
        0x5566_7788
    };
    cpu.reg_write(Register::RAX, seed);
    cpu.reg_write(Register::RBX, ADDR);
    let reg = if alias { Register::RBX } else { Register::RAX };
    let mut expected = cpu.reg_read(reg);
    if store {
        want[1..=n].copy_from_slice(&expected.to_be_bytes()[8 - n..]);
    } else {
        let loaded = want[1..=n]
            .iter()
            .fold(0u64, |acc, b| acc << 8 | u64::from(*b));
        expected = if n == 2 {
            expected & !0xffff | loaded
        } else {
            loaded
        };
    }

    let flags = Flags::CF | Flags::DF | Flags::OF;
    cpu.cpu.rflags = flags;
    let end = IP + code.len() as u64;
    cpu.emu_start(IP, end, 0, 1).unwrap();
    let mut seen = [0; 10];
    cpu.memory.read(ADDR - 1, &mut seen).unwrap();
    let case = (mode, n, store, alias);
    assert_eq!(seen, want, "memory {case:?}");
    assert_eq!(cpu.reg_read(reg), expected, "operand register {case:?}");
    if alias {
        assert_eq!(cpu.reg_read(Register::RAX), seed, "other register {case:?}");
    } else {
        assert_eq!(cpu.reg_read(Register::RBX), ADDR, "base register {case:?}");
    }
    assert_eq!(cpu.reg_read(Register::RIP), end, "next IP {case:?}");
    assert_eq!(cpu.cpu.rflags.bits(), flags.bits(), "flags {case:?}");
}

#[test]
fn big_endian_loads_and_stores_include_the_base_register_as_operand() {
    for mode in [EngineMode::Mode16, EngineMode::Mode32, EngineMode::Mode64] {
        for n in [2, 4, 8] {
            if n == 8 && mode != EngineMode::Mode64 {
                continue;
            }
            for store in [false, true] {
                for alias in [false, true] {
                    transfer(mode, n, store, alias);
                }
            }
        }
    }
}
