//! The exception record names the INTO byte; EIP names its continuation.
use remu64::memory::MemoryTrait as _;
use remu64::{EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};
fn replay(trap_cases: bool) {
    let mut count = 0;
    let mut trapped = 0;
    for (i, line) in include_str!("fixtures/scalar32/win32.txt")
        .lines()
        .enumerate()
    {
        let mut cols = line.split_ascii_whitespace();
        let op = cols.next().unwrap().parse::<usize>().unwrap();
        assert_eq!(op, i / 40);
        let bytes: &[u8] = match (op, cols.next()) {
            (0, Some("ce")) => &[0xce],
            (1, Some("648d4608")) => &[0x64, 0x8d, 0x46, 8],
            (2, Some("64678d4408")) => &[0x64, 0x67, 0x8d, 0x44, 8],
            _ => panic!("invalid fixture: {line}"),
        };
        if (op == 0) != trap_cases {
            continue;
        }
        let nums: Vec<u64> = cols.map(|v| v.parse().unwrap()).collect();
        let &[
            ax,
            cx,
            si,
            di,
            flags,
            site,
            record,
            next,
            exception,
            post_ax,
            post_cx,
            post_si,
            post_di,
            post_fl,
        ] = nums.as_slice()
        else {
            panic!("bad capture")
        };
        for &fs in if trap_cases {
            &[0][..]
        } else {
            &[0x23450000, 0xd2000000][..]
        } {
            let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
            e.memory
                .map(site & !4095, 8192, Permission::READ | Permission::EXEC)
                .unwrap();
            e.memory.write_code(site, bytes).unwrap();
            e.set_fs_base(fs);
            let regs = [
                Register::RAX,
                Register::RCX,
                Register::RSI,
                Register::RDI,
                Register::RSP,
            ];
            for (r, val) in regs.into_iter().zip([ax, cx, si, di, 0x23456780]) {
                e.reg_write(r, val);
            }
            e.reg_write(Register::RFLAGS, flags);
            let r = e.emu_start(site, site + bytes.len() as u64, 0, 1);
            if exception == 0 {
                assert_eq!(record, 0);
                r.unwrap();
            } else {
                assert_eq!((exception, record, op), (0xc0000095, site, 0));
                assert!(
                    matches!(r, Err(EmulatorError::FaultsInUserMode(_))),
                    "{line}: {r:?}"
                );
                trapped += 1;
            }
            assert_eq!(
                e.reg_read(Register::RIP),
                next,
                "native continuation: {line}"
            );
            assert_eq!(
                regs.map(|r| e.reg_read(r)),
                [post_ax, post_cx, post_si, post_di, 0x23456780],
                "{line}"
            );
            assert_eq!(e.reg_read(Register::RFLAGS) & 0x3ed7, post_fl & 0x3ed7);
            count += 1;
        }
    }
    assert_eq!(
        (count, trapped),
        if trap_cases { (40, 20) } else { (160, 0) }
    );
}
#[test]
fn overflow_trap_and_fallthrough_have_the_native_continuation() {
    replay(true);
}
#[test]
fn fs_lea_wraps_at_the_selected_address_width_without_accessing_fs() {
    replay(false);
}
