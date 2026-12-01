use remu64::memory::MemoryTrait as _;
use remu64::{EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};

const J: u64 = 1 << 63;
const VALUES: [(u64, u16); 21] = [
    (0, 0),
    (0, 0x8000),
    (J, 0x3fff),
    (J, 0xbfff),
    (J, 0x7fff),
    (J, 0xffff),
    (J | 1 << 62 | 0x33, 0x7fff),
    (J + 2, 0x7fff),
    (1, 0),
    (J | 0x6000000000000000, 0x4001),
    (J | 0x1000000000000000, 0xc001),
    (J + 1, 0),
    (1, 0x3fff),
    (1, 0x7fff),
    (0, 0x7fff),
    (J, 0),
    (J, 1),
    (J + 1, 1),
    (J - 1, 0),
    (2, 0),
    (0, 0),
];
const EMPTY: usize = 20;
const PC: u64 = 0x1000;
const DATA: u64 = 0x6000;

// Fixed ordinary PE32 numerical cases. FXSAVE is non-waiting: it captures
// the instruction's effects even if the following FWAIT must report #MF.
#[test]
fn mode32_remainder_exceptions() {
    check(EngineMode::Mode32);
}
#[test]
fn mode64_remainder_exceptions() {
    check(EngineMode::Mode64);
}
fn check(mode: EngineMode) {
    let capture = include_str!("fixtures/x87_rem32/amd-pe32.txt");
    let mut eng: Engine<OwnedMemory> = Engine::new(mode);
    eng.memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    eng.memory
        .map(DATA, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    eng.reg_write(Register::RSI, DATA);
    let mut rows = capture.lines();
    let mut bad = 0;
    let mut first = None;
    for op in 0..2 {
        for (i, a) in VALUES.iter().enumerate() {
            for (j, b) in VALUES.iter().enumerate() {
                let mut code = vec![0xdb, 0xe3, 0xdb, 0x6e, 16, 0xdb, 0x2e];
                if i == EMPTY {
                    code.extend([0xdd, 0xc0]);
                }
                if j == EMPTY {
                    code.extend([0xdd, 0xc1]);
                }
                code.extend([
                    0xdb,
                    0xe2,
                    0xd9,
                    0x6e,
                    32,
                    0xd9,
                    if op == 0 { 0xf8 } else { 0xf5 },
                    0x0f,
                    0xae,
                    0x86,
                    0,
                    1,
                    0,
                    0,
                ]);
                let wait = PC + code.len() as u64;
                code.push(0x9b);
                eng.memory.write_code(PC, &code).unwrap();
                for (off, (sig, se)) in [(0, a), (16, b)] {
                    eng.memory.write(DATA + off, &sig.to_le_bytes()).unwrap();
                    eng.memory.write(DATA + off + 8, &se.to_le_bytes()).unwrap();
                }
                for (p, cw) in [0x037fu16, 0x037e, 0x037d, 0x037c, 0x036f, 0x036d, 0x035f]
                    .into_iter()
                    .enumerate()
                {
                    let row = rows.next().unwrap();
                    let f: Vec<_> = row.split_ascii_whitespace().collect();
                    assert_eq!(f.len(), 8);
                    assert_eq!(
                        f[..4]
                            .iter()
                            .map(|s| s.parse::<usize>().unwrap())
                            .collect::<Vec<_>>(),
                        [op, i, j, p]
                    );
                    let sw = u16::from_str_radix(f[4], 16).unwrap();
                    let sig = u64::from_str_radix(f[5], 16).unwrap();
                    let se = u16::from_str_radix(f[6], 16).unwrap();
                    let ftw = u8::from_str_radix(f[7], 16).unwrap();
                    eng.memory.write(DATA + 32, &cw.to_le_bytes()).unwrap();
                    eng.emu_start(PC, wait, 0, 0).unwrap();
                    let actual_sw = eng.memory.read_u16(DATA + 258).unwrap();
                    let tags = eng.memory.read_u8(DATA + 260).unwrap();
                    let bits = (
                        eng.memory.read_u64(DATA + 288).unwrap(),
                        eng.memory.read_u16(DATA + 296).unwrap(),
                    );
                    let pending = sw & 0x80 != 0;
                    let res = eng.emu_start(wait, wait + 1, 0, 0);
                    let wait_ok = if pending {
                        matches!(res,Err(EmulatorError::FaultsInUserMode(ref cause)) if cause.contains("#MF"))
                            && eng.reg_read(Register::RIP) == wait
                    } else {
                        res.is_ok() && eng.reg_read(Register::RIP) == wait + 1
                    };
                    // Payload of an empty register and exact partial-reduction
                    // intermediates are not portable. Defined sticky flags are.
                    let value_defined =
                        ftw & 0x40 != 0 && (sw & 0x0400 == 0 || (pending && sw & 0x10 == 0));
                    let finite = |k| matches!(k, 0..=3 | 8..=11 | 15..=19);
                    let computed = finite(i)
                        && (finite(j) || matches!(j, 4 | 5))
                        && !matches!(j, 0 | 1)
                        && !(pending && sw & 0x10 == 0);
                    let mut mask = 0xb8ff; // TOP, B/ES and sticky exceptions
                    if computed {
                        mask |= if sw & 0x0400 == 0 { 0x4700 } else { 0x0400 };
                    } else if (sw & 0x41 == 0x41) || (sw & 1 != 0 && !pending) {
                        // C1 specifies stack-underflow direction. For a masked
                        // invalid remainder C2 cannot ask the caller to loop.
                        if sw & 0x40 != 0 {
                            mask |= 0x0200;
                        }
                        if !pending {
                            mask |= 0x0400;
                        }
                    }
                    let st1 = (
                        eng.memory.read_u64(DATA + 304).unwrap(),
                        eng.memory.read_u16(DATA + 312).unwrap(),
                    );
                    if (sw ^ actual_sw) & mask != 0
                        || (j != EMPTY && st1 != *b)
                        || tags != ftw
                        || (value_defined && bits != (sig, se))
                        || !wait_ok
                    {
                        bad += 1;
                        first.get_or_insert_with(||format!("{row}: sw={actual_sw:04x} tags={tags:02x} ST0={bits:x?} wait={res:?}"));
                    }
                }
            }
        }
    }
    assert!(rows.next().is_none());
    assert_eq!(bad, 0, "{mode:?} first={first:?}");
}
