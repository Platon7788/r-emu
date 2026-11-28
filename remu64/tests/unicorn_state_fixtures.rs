use remu64::memory::MemoryTrait as _;
use remu64::{Engine, EngineMode, Permission, Register};

const CODE: u64 = 0x10000;
const DATA: u64 = 0x20000;
const PAGE: usize = 4096;
const PEER_FUSE: usize = 100_000;
const API_TIMEOUT: u64 = 0;
const REGS: [Register; 16] = {
    use Register::*;
    [
        RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15,
    ]
};

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s, 16).expect("hexadecimal fixture integer")
}

fn bytes(s: &str) -> Vec<u8> {
    let (pairs, tail) = s.as_bytes().as_chunks::<2>();
    assert!(tail.is_empty(), "whole hex bytes");
    pairs
        .iter()
        .map(|byte| u8::from_str_radix(std::str::from_utf8(byte).unwrap(), 16).unwrap())
        .collect()
}

fn regs(s: &str) -> [u64; 16] {
    s.split(',')
        .map(hex)
        .collect::<Vec<_>>()
        .try_into()
        .expect("all 16 GPRs")
}

fn page(s: &str) -> [u8; PAGE] {
    let mut buf = [0; PAGE];
    if s != "-" {
        for patch in s.split(',') {
            let (offset, data) = patch.split_once(':').unwrap();
            let offset = usize::try_from(hex(offset)).unwrap();
            let data = bytes(data);
            buf[offset..offset + data.len()].copy_from_slice(&data);
        }
    }
    buf
}

fn check_page(e: &Engine<remu64::OwnedMemory>, id: &str, base: u64, expected: &[u8; PAGE]) {
    let mut actual = [0; PAGE];
    e.memory.read(base, &mut actual).unwrap();
    if let Some(i) = actual.iter().zip(expected).position(|(a, b)| a != b) {
        panic!(
            "{id} at {:#x}: got {:#04x}, expected {:#04x}",
            base + i as u64,
            actual[i],
            expected[i]
        );
    }
}

// Run only remu64. The independent reference was captured once; this suite
// needs neither a Unicorn installation nor a particular host CPU.
#[test]
fn current_engine_matches_frozen_unicorn_states() {
    check_frozen_states(PEER_FUSE, |e, id, end, count| {
        e.emu_start(CODE, end, API_TIMEOUT, count)
            .unwrap_or_else(|err| panic!("{id}: {err}"));
    });
}

// These are next-instruction offsets derived from the fixed programs, not
// an engine trace or intermediate Unicorn measurements. REP counts as one
// instruction for the per-call limit, independent of bytes copied.
fn next_offsets(id: &str) -> Vec<u64> {
    match id {
        "scalar_imul" => vec![5, 8, 12],
        "memory_roundtrip" => vec![10, 20, 23, 26],
        "backwards_rep_movsb" => vec![1, 3, 4],
        "bounded_scalar_loop" => {
            let mut offsets = vec![5, 7]; // mov ecx,1000; xor eax,eax
            for remaining in (0..1000).rev() {
                offsets.extend([10, 12, if remaining == 0 { 14 } else { 7 }]);
            }
            offsets
        }
        _ => panic!("no instruction schedule for {id}"),
    }
}

#[test]
fn frozen_states_at_each_instruction_slice() {
    for count in [1, 2, 3, 7] {
        check_frozen_states(count, |e, id, end, count| {
            let mut ip = CODE;
            for slice in next_offsets(id).chunks(count) {
                let expected = CODE + slice.last().unwrap();
                let reason = e
                    .emu_start_with_reason(ip, end, API_TIMEOUT, count, &mut remu64::hooks::NoHooks)
                    .unwrap_or_else(|err| panic!("{id} from {ip:#x}, count={count}: {err}"));
                ip = e.reg_read(Register::RIP);
                let stop = if expected == end {
                    remu64::RunStop::Until
                } else {
                    remu64::RunStop::InstructionLimit
                };
                assert_eq!((ip, reason), (expected, stop), "{id}, count={count}");
            }
        });
    }
}

fn check_frozen_states(
    count: usize,
    run: impl Fn(&mut Engine<remu64::OwnedMemory>, &str, u64, usize),
) {
    // Unlike the narrower masks on the original frozen rows, the archived
    // raw RFLAGS also expose IF on all four rows and DF on the scalar ones.
    let mut raw_flags = include_str!("fixtures/unicorn-2.1.4-preserved-flags.tsv")
        .lines()
        .filter(|s| !s.starts_with('#') && !s.is_empty());
    let mut ids = Vec::new();
    let mode = EngineMode::Mode64;
    let code_perm = Permission::READ | Permission::EXEC;
    let data_perm = Permission::READ | Permission::WRITE;
    if count == PEER_FUSE {
        println!(
            "peer_profile mode={mode:?} code_base={CODE} data_base={DATA} page_size={PAGE} code_permissions={} data_permissions={} api_timeout={API_TIMEOUT} count_fuse={count}",
            code_perm.bits(),
            data_perm.bits()
        );
    }
    for row in include_str!("fixtures/unicorn-2.1.4-state.tsv")
        .lines()
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let [
            id,
            code,
            flags,
            initial,
            data,
            end,
            mask,
            want_flags,
            want_regs,
            want_data,
        ]: [&str; 10] = row
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .expect("ten fixture columns");
        ids.push(id);
        let code = bytes(code);
        let end = hex(end);
        assert_eq!(end, CODE + code.len() as u64, "{id}: terminal address");
        let mut e = Engine::new(mode);
        e.memory.map(CODE, PAGE, code_perm).unwrap();
        e.memory.map(DATA, PAGE, data_perm).unwrap();
        e.memory.write_code(CODE, &code).unwrap();
        e.memory.write(DATA, &page(data)).unwrap();
        for (reg, val) in REGS.into_iter().zip(regs(initial)) {
            e.reg_write(reg, val);
        }
        e.reg_write(Register::RFLAGS, hex(flags));

        run(&mut e, id, end, count);
        assert_eq!(e.reg_read(Register::RIP), end, "{id}: stopped early");
        for (reg, expected) in REGS.into_iter().zip(regs(want_regs)) {
            assert_eq!(e.reg_read(reg), expected, "{id}: {reg:?}");
        }
        assert_eq!(
            e.reg_read(Register::RFLAGS) & hex(mask),
            hex(want_flags),
            "{id}: defined flags"
        );
        let (peer_id, raw) = raw_flags
            .next()
            .expect("one measured status per row")
            .split_once('\t')
            .expect("id and raw flags");
        assert_eq!(peer_id, id);
        let mask = hex(mask) | 0x600; // IF and DF; IMUL's undefined flags stay excluded
        assert_eq!(
            e.reg_read(Register::RFLAGS) & mask,
            hex(raw) & mask,
            "{id}: measured status and control flags"
        );
        let mut code_page = [0; PAGE];
        code_page[..code.len()].copy_from_slice(&code);
        check_page(&e, id, CODE, &code_page);
        check_page(&e, id, DATA, &page(want_data));
    }
    assert!(raw_flags.next().is_none());
    assert_eq!(
        ids,
        [
            "scalar_imul",
            "bounded_scalar_loop",
            "memory_roundtrip",
            "backwards_rep_movsb"
        ]
    );
}

#[path = "common/fp_state_rows.rs"]
mod fp_state_rows;
