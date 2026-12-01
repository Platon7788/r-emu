//! Client-visible 16-bit string addressing in Mode32, against ordinary Win32.
use remu64::memory::MemoryTrait as _;
use remu64::{AccessKind, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};
const CAPTURE: &str = include_str!("fixtures/addr16_strings/win32.txt");
const PC: u64 = 0x10000;
const DATA: u64 = 0x33000000;

fn replay(reversed: bool) {
    let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    e.memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(DATA, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    let page = [0x51; 4096];
    let mut actual = [0; 4096];
    let mut lines = CAPTURE.lines();
    let mut outcomes = [0; 2];
    for (index, (name, op)) in [
        ("movsb", 0xa4u8),
        ("movsd", 0xa5),
        ("stosb", 0xaa),
        ("stosd", 0xab),
        ("lodsb", 0xac),
        ("lodsd", 0xad),
        ("scasb", 0xae),
        ("cmpsb", 0xa6),
        ("scasb", 0xae),
        ("cmpsb", 0xa6),
    ]
    .into_iter()
    .enumerate()
    {
        let prefixes: &[(&str, Option<u8>)] = if index < 8 {
            &[("", None), ("rep_", Some(0xf3))]
        } else {
            &[("repne_", Some(0xf2))]
        };
        for &(prefix, prefix_byte) in prefixes {
            let mut code = vec![0x67];
            code.extend(prefix_byte);
            code.push(op);
            for swap in [false, true] {
                for lo in [0u64, 1] {
                    let row = lines.next().unwrap();
                    let f: Vec<_> = row.split_ascii_whitespace().collect();
                    assert_eq!(f.len(), 6);
                    assert_eq!(f[0], format!("{prefix}{name}"));
                    assert_eq!(f[1].parse::<u64>().unwrap(), u64::from(swap));
                    assert_eq!(f[2].parse::<u64>().unwrap(), lo);
                    if swap != reversed {
                        continue;
                    }
                    let fault = prefix_byte.is_none() || lo == 1;
                    assert_eq!(f[3].parse::<u64>().unwrap(), u64::from(fault));
                    outcomes[usize::from(fault)] += 1;
                    let kind = u32::from_str_radix(f[4], 16).unwrap();
                    let address = u64::from_str_radix(f[5], 16).unwrap();
                    let regs = [
                        (Register::RAX, 0x19576155),
                        (Register::RCX, 0xabcd0000 + lo),
                        (Register::RSI, DATA + if swap { 0x900 } else { 0x800 }),
                        (Register::RDI, DATA + if swap { 0x800 } else { 0x900 }),
                    ];
                    for (reg, value) in regs {
                        e.reg_write(reg, value);
                    }
                    e.reg_write(Register::RFLAGS, 0x202);
                    e.memory.write(DATA, &page).unwrap();
                    e.memory.write_code(PC, &code).unwrap();
                    let result = e.emu_start(PC, PC + code.len() as u64, 0, 1);
                    if fault {
                        let k = match kind {
                            0 => AccessKind::Read,
                            1 => AccessKind::Write,
                            _ => panic!("invalid native data access: {row}"),
                        };
                        let width = if matches!(op, 0xa5 | 0xab | 0xad) {
                            4
                        } else {
                            1
                        };
                        assert!(
                            matches!(result,Err(EmulatorError::UnmappedMemory{address:a,size,kind:k0}) if (a,size,k0)==(address,width,k)),
                            "{row}: {result:?}"
                        );
                    } else {
                        assert_eq!((kind, address), (u32::MAX, u64::from(u32::MAX)));
                        result.unwrap();
                        assert_eq!(e.reg_read(Register::RIP), PC + code.len() as u64);
                    }
                    for (reg, value) in regs {
                        assert_eq!(e.reg_read(reg), value, "{row}: {reg:?}");
                    }
                    e.memory.read(DATA, &mut actual).unwrap();
                    assert!(actual == page, "{row}: native data page changed");
                }
            }
        }
    }
    assert!(lines.next().is_none());
    assert_eq!(outcomes, [10, 26]);
}

#[test]
fn separate_source_and_destination() {
    replay(false);
}
#[test]
fn reversed_source_and_destination() {
    replay(true);
}
