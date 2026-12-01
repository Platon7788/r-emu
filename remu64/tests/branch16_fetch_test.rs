//! Public Mode32 contract: a completed branch changes state before the next
//! instruction fetch faults. The expected rows come from the PE32 CPU witness.
use remu64::memory::MemoryTrait as _;
use remu64::{AccessKind, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};
const DATA: u64 = 0x3000_0000;
const SP: usize = 0xc00;
fn replay(stack_ops: bool) {
    let mut count = 0;
    for (i, line) in include_str!("fixtures/branch16/win32.txt")
        .lines()
        .enumerate()
    {
        let mut cols = line.split_ascii_whitespace();
        let op: usize = cols.next().unwrap().parse().unwrap();
        let variant: usize = cols.next().unwrap().parse().unwrap();
        assert_eq!((op, variant), (i / 3, i % 3));
        let encoded = cols.next().unwrap().as_bytes();
        let (pairs, tail) = encoded.as_chunks::<2>();
        assert!(tail.is_empty() && (2..=5).contains(&pairs.len()));
        let insn: Vec<_> = pairs
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        let values: Vec<i64> = cols.map(|v| v.parse().unwrap()).collect();
        let &[
            ip,
            ax,
            cx,
            flags,
            kind,
            addr,
            fault_ip,
            post_ax,
            post_cx,
            post_flags,
            delta,
            word,
        ] = values.as_slice()
        else {
            panic!("bad capture: {line}")
        };
        if matches!(op, 34 | 36..=38) != stack_ops {
            continue;
        }
        let ip = u64::try_from(ip).unwrap();
        let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
        e.memory
            .map(ip & !4095, 8192, Permission::READ | Permission::EXEC)
            .unwrap();
        e.memory.write_code(ip, &insn).unwrap();
        let mut page = [0xa5; 4096];
        if op == 37 || op == 38 {
            page[SP..SP + 2].fill(0);
        }
        e.memory
            .map(DATA, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
        e.memory.write(DATA, &page).unwrap();
        for (reg, value) in [
            (Register::RAX, ax),
            (Register::RCX, cx),
            (Register::RFLAGS, flags),
            (Register::RSP, (DATA + SP as u64) as i64),
        ] {
            e.reg_write(reg, value as u64);
        }
        let r = e.emu_start(ip, ip + insn.len() as u64, 0, 2);
        assert!(
            matches!(r,Err(EmulatorError::UnmappedMemory{kind:AccessKind::Fetch,address,..}) if kind==8 && address==addr as u64),
            "{line}: {r:?}"
        );
        assert_eq!(e.reg_read(Register::RIP), fault_ip as u64);
        assert_eq!(e.reg_read(Register::RAX), post_ax as u64);
        assert_eq!(e.reg_read(Register::RCX), post_cx as u64);
        assert_eq!(
            e.reg_read(Register::RFLAGS) & 0x3ed7,
            (post_flags as u64) & 0x3ed7
        );
        assert_eq!(
            e.reg_read(Register::RSP),
            (DATA + SP as u64).checked_add_signed(delta).unwrap()
        );
        page[SP - 2..SP].copy_from_slice(&u16::try_from(word).unwrap().to_le_bytes());
        let mut actual = [0; 4096];
        e.memory.read(DATA, &mut actual).unwrap();
        assert!(actual == page, "stack: {line}");
        count += 1;
    }
    assert_eq!(count, if stack_ops { 12 } else { 129 });
}

#[test]
fn calls_and_returns_commit_the_native_stack_effect_before_fetch() {
    replay(true);
}
#[test]
fn taken_branches_match_native_fetch_and_counter() {
    replay(false);
}
