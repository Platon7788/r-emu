//! A public consumer calls the same bounded Rust function under two guest C
//! ABIs. At the partial-output cut, CPU and dirty RAM go to a fresh engine.
mod bodies;
use Register::*;
use remu64::{
    Engine, EngineMode, OwnedMemory, Permission, Register, RunStop, hooks::NoHooks,
    memory::MemoryTrait as _,
};
const PC: u64 = 0x1000;
const END: u64 = 0x1fd0;
const SRC: u64 = 0x4ff4;
const DST: u64 = 0x6fec;
const GPRS: [Register; 8] = [RBX, RBP, RSI, RDI, R12, R13, R14, R15];
const XMMS: [Register; 10] = [
    XMM6, XMM7, XMM8, XMM9, XMM10, XMM11, XMM12, XMM13, XMM14, XMM15,
];

fn answer(seed: u32, src: [u32; 8]) -> (u32, [u32; 8]) {
    let mut acc = seed;
    let out = src.map(|x| {
        let v = if x & 1 == 0 {
            x.rotate_left(11)
        } else {
            x.rotate_right(7)
        };
        acc = acc.wrapping_add(v).rotate_left(5) ^ 0xa511_e9b3;
        acc.wrapping_mul(37) ^ x
    });
    (acc, out)
}

fn bytes(words: [u32; 8]) -> [u8; 32] {
    let mut b = [0; 32];
    for (out, x) in b.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *out = x.to_le_bytes();
    }
    b
}

fn make(mode: EngineMode, code: &[u8]) -> Engine<OwnedMemory> {
    let mut e = Engine::<OwnedMemory>::new(mode);
    e.memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    // Separate mappings on both sides of both array crossings.
    for page in [0x4000, 0x5000, 0x6000, 0x7000, 0x9000] {
        e.memory
            .map(page, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
    }
    e.memory.write_code(PC, code).unwrap();
    e
}

fn gpr_mark(i: usize, win64: bool) -> u64 {
    (if win64 {
        0x7865_4321_a1b2_c300
    } else {
        0xa1b2_c300
    }) + i as u64
}
fn xmm_mark(i: usize) -> u128 {
    0xfedc_ba98_7654_3210_0f1e_2d3c_4b5a_6978 ^ (i as u128)
}

fn setup(
    e: &mut Engine<OwnedMemory>,
    win64: bool,
    src: [u32; 8],
    seed: u32,
    initial: &[u8; 32],
) -> u64 {
    e.memory.write(SRC, &bytes(src)).unwrap();
    e.memory.write(DST - 8, &[0xa6; 48]).unwrap();
    e.memory.write(DST, initial).unwrap();
    let sp = if win64 { 0x9ef8 } else { 0x9efc };
    e.reg_write(RSP, sp);
    for (i, &reg) in GPRS.iter().take(if win64 { 8 } else { 4 }).enumerate() {
        e.reg_write(reg, gpr_mark(i, win64));
    }
    if win64 {
        for (i, &reg) in XMMS.iter().enumerate() {
            e.xmm_write(reg, xmm_mark(i));
        }
        e.memory.write_u64(sp, END).unwrap();
        e.reg_write(RCX, SRC);
        e.reg_write(RDX, DST);
        e.reg_write(R8, u64::from(seed));
    } else {
        for (i, x) in [END as u32, SRC as u32, DST as u32, seed]
            .into_iter()
            .enumerate()
        {
            e.memory.write_u32(sp + 4 * i as u64, x).unwrap();
        }
    }
    sp
}

#[derive(Clone, Copy, Debug)]
enum Cut {
    None,
    First,
    PartialStore,
}

fn resume(
    e: &mut Engine<OwnedMemory>,
    mode: EngineMode,
    cut: Cut,
    initial: &[u8; 32],
    final_out: &[u8; 32],
    len: usize,
) {
    let mut ip = PC;
    if !matches!(cut, Cut::None) {
        let mut found = false;
        for _ in 0..1024 {
            assert_eq!(
                e.emu_start_with_reason(ip, END, 0, 1, &mut NoHooks)
                    .unwrap(),
                RunStop::InstructionLimit
            );
            ip = e.cpu.rip;
            assert!((PC..PC + len as u64).contains(&ip));
            if matches!(cut, Cut::First) {
                found = true;
                break;
            }
            let mut now = [0; 32];
            e.memory.read(DST, &mut now).unwrap();
            if now != *initial {
                assert_ne!(&now, final_out, "cut must precede the last store");
                // A CPU context alone is not a memory snapshot. Carry the
                // partially written array and the compiler's stack frame too.
                let state = e.context_save();
                let ram = std::mem::take(&mut e.memory);
                let mut other = Engine::new_memory(mode, ram);
                other.context_restore(&state);
                assert_eq!(other.cpu.rip, ip, "saved RIP after transfer");
                *e = other;
                found = true;
                break;
            }
        }
        assert!(found, "expected cut not reached");
    }
    assert_eq!(
        e.emu_start_with_reason(ip, END, 0, 1024, &mut NoHooks)
            .unwrap(),
        RunStop::Until
    );
}

#[test]
fn compiled_rust_leaf_matches_both_guest_abis_after_slices() {
    let mut rnd = 0xb54c_da93u32;
    let mut next = || {
        rnd ^= rnd << 13;
        rnd ^= rnd >> 17;
        rnd ^= rnd << 5;
        rnd
    };
    let mut inputs = vec![
        (0, [0; 8]),
        (u32::MAX, [u32::MAX; 8]),
        (0x8000_0000, [0, 1, u32::MAX, 1 << 31, 3, 4, 5, 6]),
    ];
    for _ in 0..29 {
        inputs.push((next(), std::array::from_fn(|_| next())));
    }
    // Anchors from both native executables linked to the checked-in bodies'
    // original COFF objects, independent of the reference loop above.
    assert_eq!(
        answer(0, [0; 8]),
        (
            0x89e886e7,
            [
                0xdb96c6df, 0x097c57c3, 0x53f480ff, 0x101b4ea7, 0xda423679, 0x6d28982e, 0x540068a2,
                0xee9b7f63
            ]
        )
    );
    for (mode, code) in [
        (EngineMode::Mode32, bodies::WIN32),
        (EngineMode::Mode64, bodies::WIN64),
    ] {
        let win64 = mode == EngineMode::Mode64;
        for &(seed, src) in &inputs {
            let (ret, words) = answer(seed, src);
            let out = bytes(words);
            let initial = out.map(|v| !v);
            for cut in [Cut::None, Cut::First, Cut::PartialStore] {
                let mut e = make(mode, code);
                let sp = setup(&mut e, win64, src, seed, &initial);
                resume(&mut e, mode, cut, &initial, &out, code.len());
                assert_eq!(e.cpu.rip, END);
                assert_eq!(e.reg_read(EAX), u64::from(ret), "return: {mode:?} {cut:?}");
                assert_eq!(
                    e.reg_read(RSP),
                    sp + if win64 { 8 } else { 4 },
                    "caller stack"
                );
                for (i, &reg) in GPRS.iter().take(if win64 { 8 } else { 4 }).enumerate() {
                    assert_eq!(e.reg_read(reg), gpr_mark(i, win64), "preserved GPR");
                }
                if win64 {
                    for (i, &reg) in XMMS.iter().enumerate() {
                        assert_eq!(e.xmm_read(reg), xmm_mark(i), "preserved XMM");
                    }
                }
                let mut b = [0; 32];
                e.memory.read(SRC, &mut b).unwrap();
                assert_eq!(b, bytes(src), "input array");
                let mut actual = [0; 48];
                e.memory.read(DST - 8, &mut actual).unwrap();
                let mut expected = [0xa6; 48];
                expected[8..40].copy_from_slice(&out);
                assert_eq!(actual, expected, "output and guard bytes: {mode:?} {cut:?}");
            }
        }
    }
}
