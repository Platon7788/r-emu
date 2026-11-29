use Register::{
    R8, R9, R10, R11, R12, R13, R14, R15, RAX, RBP, RBX, RCX, RDI, RDX, RFLAGS, RSI, RSP,
};
use remu64::{
    Engine, EngineMode, OwnedMemory, Permission, Register, RunStop, hooks::NoHooks,
    memory::MemoryTrait,
};
const REGS: [Register; 16] = [
    RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15,
];
const PC: u64 = 0x1000;
const SP: u64 = 0x3f08;
const END: u64 = 0x1f80;
fn read_page(e: &Engine<OwnedMemory>, base: u64) -> Vec<u8> {
    let mut b = vec![0; 4096];
    e.memory.read(base, &mut b).unwrap();
    b
}
fn state(e: &Engine<OwnedMemory>) -> [u64; 16] {
    REGS.map(|r| e.reg_read(r))
}
// The eight-byte body of probe_mix recorded from our MSVC Win64 fixture
// (docs/evidence/unicorn-2.1.4-win64/mix-reference.json). No DLL, native
// execution, or peer installation is needed by a consumer of the source kit.
const LEAF: [u8; 8] = [0xc1, 0xc9, 0x19, 0x33, 0xca, 0x8b, 0xc1, 0xc3];

fn xor_flags(initial: u64, result: u32) -> u64 {
    // XOR defines CF, PF, ZF, SF and OF, but not AF.
    (initial & !0x8d5)
        | (u64::from((result as u8).count_ones().is_multiple_of(2)) << 2)
        | (u64::from(result == 0) << 6)
        | (u64::from(result >> 31) << 7)
}

fn fresh_engine() -> Engine<OwnedMemory> {
    let mut base: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
    base.memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    base.memory
        .map(0x3000, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    base.memory.write_code(PC, &LEAF).unwrap();
    base.memory.write_u64(SP, END).unwrap();
    base
}
#[test]
fn compiler_mix_retains_state_at_each_instruction_boundary() {
    let base = fresh_engine();
    let pages = [read_page(&base, PC), read_page(&base, 0x3000)];
    let mut rng = 0xa0761d6478bd642fu64;
    let mut cases = vec![
        (0u32, 0u32),
        (1, 0),
        (0x8000_0000, 7),
        (u32::MAX, 0x1234_5678),
        (0xdead_beef, 0x55aa_55aa),
    ];
    // Also force each output bit (and zero): otherwise an ordinary random
    // corpus almost never exercises ZF or one-hot parity cases.
    for b in 0..32 {
        let x = 1u32 << b;
        cases.push((x, x.rotate_left(7)));
        cases.push((0, x));
    }
    for _ in 0..512 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        cases.push((rng as u32, (rng >> 32) as u32));
    }
    for (i, &(x, y)) in cases.iter().enumerate() {
        for cut in 0..4 {
            let mut e = fresh_engine();
            for (j, r) in REGS.iter().enumerate() {
                e.reg_write(
                    *r,
                    0xa100_0000_0000_0001u64.wrapping_mul(1 + (i * 16 + j) as u64),
                );
            }
            e.reg_write(RCX, 0xaaaa_bbbb_0000_0000 | u64::from(x));
            e.reg_write(RDX, 0xcccc_dddd_0000_0000 | u64::from(y));
            e.reg_write(RSP, SP);
            let flags = if i % 2 == 0 { 0x202 } else { 0xad7 };
            e.reg_write(RFLAGS, flags);
            let mut expected = state(&e);
            let rolled = x.rotate_left(7);
            let out = rolled ^ y;
            e.set_instruction_budget(Some(4)).unwrap();
            if cut > 0 {
                assert_eq!(
                    e.emu_start_with_reason(PC, END, 0, cut, &mut NoHooks)
                        .unwrap(),
                    RunStop::InstructionLimit
                );
                assert_eq!(e.cpu.rip, PC + [0, 3, 5, 7][cut]);
                assert_eq!(e.instruction_budget(), Some((4, cut as u64)));
                let mut intermediate = expected;
                intermediate[2] = u64::from(if cut == 1 { rolled } else { out });
                if cut == 3 {
                    intermediate[0] = u64::from(out);
                }
                assert_eq!(state(&e), intermediate, "case {i}, cut {cut}");
                let (defined, wanted) = if cut == 1 {
                    // ROR r32,25: CF is the result's high bit. OF is undefined.
                    (!0x800, (flags & !1) | u64::from(rolled >> 31))
                } else {
                    // MOV after XOR does not change its flags.
                    (!0x10, xor_flags(flags, out))
                };
                assert_eq!(
                    e.reg_read(RFLAGS) & defined,
                    wanted & defined,
                    "flags at case {i}, cut {cut}"
                );
            }
            let start = if cut == 0 { PC } else { e.cpu.rip };
            assert_eq!(
                e.emu_start_with_reason(start, END, 0, 0, &mut NoHooks)
                    .unwrap(),
                RunStop::Until
            );
            expected[0] = u64::from(out);
            expected[2] = u64::from(out);
            expected[7] = SP + 8;
            assert_eq!(state(&e), expected, "case {i}, cut {cut}");
            assert_eq!((e.cpu.rip, e.instruction_budget()), (END, Some((4, 4))));
            assert_eq!(e.reg_read(RFLAGS) & !0x10, xor_flags(flags, out));
            assert_eq!([read_page(&e, PC), read_page(&e, 0x3000)], pages);
        }
    }
    assert_eq!(cases.len(), 581);
}

#[path = "common/rust_fold/mod.rs"]
mod rust_fold;
