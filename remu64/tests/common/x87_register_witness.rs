//! A fixed i686 arithmetic witness. This is not the mixed-mode full-context
//! differential. Observe both x87 stack slots (one for popping forms), the
//! stack depth and the divide-by-zero status immediately after the opcode.

use super::{CODE, EngineMode, Register, engine};
use remu64::memory::MemoryTrait as _;
use std::{arch::asm, mem::offset_of};

const CW: u16 = 0x027f; // round-to-nearest, 53-bit precision, exceptions masked
const EMPTY: u64 = 0xa55a_c33c_9669_5aa5;
const TOP: u16 = 7 << 11;
const ZE: u16 = 1 << 2;

#[repr(C)]
struct Row {
    a: u64,
    b: u64,
    cw: u16,
    sw: u16,
    drained: u16,
    slots: [u64; 2],
}

impl Row {
    fn new(a: u64, b: u64) -> Self {
        Self {
            a,
            b,
            cw: CW,
            sw: 0,
            drained: 0,
            slots: [EMPTY; 2],
        }
    }
}

#[derive(Clone, Copy)]
struct Form {
    name: &'static str,
    bytes: [u8; 2],
    pops: bool,
    division: bool,
    result_slot: usize,
    // Independently known answer for A=12 and B=3 (ST0=A, ST1=B).
    known: f64,
}

macro_rules! roster {
    ($(($name:literal, $a:literal, $b:literal, $pops:literal, $div:literal, $slot:literal, $known:expr)),+ $(,)?) => {
        const FORMS: &[Form] = &[$(Form {
            name:$name, bytes:[$a,$b], pops:$pops, division:$div, result_slot:$slot, known:$known
        }),+];

        fn hardware(form: Form, row: &mut Row) {
            // 32-bit FNSAVE writes 108 bytes and resets the FPU. FRSTOR
            // restores the original registers as well as the caller's CW/SW.
            let mut saved=[0u8;108];
            match form.bytes {
                $([$a,$b] => {
                    // SAFETY: all memory operands refer to the live local buffers
                    // named below. The two opcode bytes and stack drain are
                    // constants in .text, never supplied by the test input.
                    unsafe {
                        asm!(
                            "fnsave [{saved}]",
                            "fldcw word ptr [{row} + {cw}]",
                            "fld qword ptr [{row} + {bsrc}]",
                            "fld qword ptr [{row} + {asrc}]",
                            ".byte {op1}, {op2}",
                            "fnstsw word ptr [{row} + {sw}]",
                            "fstp qword ptr [{row} + {out}]",
                            ".if {second}",
                            "fstp qword ptr [{row} + {out} + 8]",
                            ".endif",
                            "fnstsw word ptr [{row} + {end}]",
                            "frstor [{saved}]",
                            row=in(reg) row as *mut Row, saved=in(reg) saved.as_mut_ptr(),
                            op1=const $a, op2=const $b, second=const (!$pops) as u8,
                            cw=const offset_of!(Row,cw), bsrc=const offset_of!(Row,b),
                            asrc=const offset_of!(Row,a), sw=const offset_of!(Row,sw),
                            end=const offset_of!(Row,drained), out=const offset_of!(Row,slots),
                            options(nostack,preserves_flags)
                        );
                    }
                }),+,
                _=>unreachable!("only statically compiled x87 operations"),
            }
        }
    }
}

roster! {
    ("mode32 fadd st(0), st(1)", 0xd8,0xc1,false,false,0,15.0),
    ("mode32 fsub st(0), st(1)", 0xd8,0xe1,false,false,0,9.0),
    ("mode32 fsubr st(0), st(1)",0xd8,0xe9,false,false,0,-9.0),
    ("mode32 fmul st(0), st(1)", 0xd8,0xc9,false,false,0,36.0),
    ("mode32 fdiv st(0), st(1)", 0xd8,0xf1,false,true,0,4.0),
    ("mode32 fdivr st(0), st(1)",0xd8,0xf9,false,true,0,0.25),
    ("mode32 fadd st(1), st(0)", 0xdc,0xc1,false,false,1,15.0),
    ("mode32 fsub st(1), st(0)", 0xdc,0xe9,false,false,1,-9.0),
    ("mode32 fsubr st(1), st(0)",0xdc,0xe1,false,false,1,9.0),
    ("mode32 fmul st(1), st(0)", 0xdc,0xc9,false,false,1,36.0),
    ("mode32 fdiv st(1), st(0)", 0xdc,0xf9,false,true,1,0.25),
    ("mode32 fdivr st(1), st(0)",0xdc,0xf1,false,true,1,4.0),
    ("mode32 faddp st(1), st(0)", 0xde,0xc1,true,false,0,15.0),
    ("mode32 fsubp st(1), st(0)", 0xde,0xe9,true,false,0,-9.0),
    ("mode32 fsubrp st(1), st(0)",0xde,0xe1,true,false,0,9.0),
    ("mode32 fmulp st(1), st(0)", 0xde,0xc9,true,false,0,36.0),
    ("mode32 fdivp st(1), st(0)", 0xde,0xf9,true,true,0,0.25),
    ("mode32 fdivrp st(1), st(0)",0xde,0xf1,true,true,0,4.0),
    ("mode32 fscale",0xd9,0xfd,false,false,0,96.0),
}

const DATA: u32 = 0x7000;
fn guest_code(form: Form) -> Vec<u8> {
    fn mem(code: &mut Vec<u8>, insn: [u8; 2], offset: u32) {
        code.extend(insn);
        code.extend((DATA + offset).to_le_bytes());
    }
    let mut code = vec![0xdb, 0xe3]; // FNINIT
    mem(&mut code, [0xd9, 0x2d], 16); // FLDCW
    mem(&mut code, [0xdd, 0x05], 8); // FLD B
    mem(&mut code, [0xdd, 0x05], 0); // FLD A
    code.extend(form.bytes);
    mem(&mut code, [0xdd, 0x3d], 18); // FNSTSW before any store/pop
    mem(&mut code, [0xdd, 0x1d], 24); // FSTP slot 0
    if !form.pops {
        mem(&mut code, [0xdd, 0x1d], 32);
    }
    mem(&mut code, [0xdd, 0x3d], 20); // FNSTSW after draining stack
    code
}

#[test]
fn win32_register_arithmetic_matches_x87_result_stack_and_divide_status() {
    let b = f64::to_bits;
    let nan = 0x7ff8_1234_5678_9abc;
    let cases = [
        (b(12.0), b(3.0)),
        (b(3.0), b(12.0)),
        (b(-2.0), b(3.0)),
        (b(2.0), b(-3.0)),
        (b(7.0), b(0.0)),
        (b(0.0), b(7.0)),
        (b(3.0), b(-0.0)),
        (b(-0.0), b(3.0)),
        (b(0.0), b(-0.0)),
        (b(f64::INFINITY), b(-2.0)),
        (b(-2.0), b(f64::NEG_INFINITY)),
        (nan, b(2.0)),
        (b(2.0), nan),
    ];
    check_cases(&cases);
}

#[test]
fn win32_register_arithmetic_matches_crossed_binary64_boundaries() {
    // Raw encodings go unchanged into both FLDs. In particular, an sNaN
    // never passes through a Rust floating-point argument, cast or return.
    const BITS: [u64; 20] = [
        0x0000_0000_0000_0000,
        0x8000_0000_0000_0000, // +0, -0
        0x3ff8_0000_0000_0000,
        0xc004_0000_0000_0000, // +1.5, -2.5
        0x0010_0000_0000_0000,
        0x8010_0000_0000_0000, // least normal magnitude
        0x7fef_ffff_ffff_ffff,
        0xffef_ffff_ffff_ffff, // greatest finite magnitude
        0x0000_0000_0000_0001,
        0x8000_0000_0000_0001, // least subnormal magnitude
        0x000f_ffff_ffff_ffff,
        0x800f_ffff_ffff_ffff, // greatest subnormal magnitude
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000, // infinities
        0x7ff8_0000_0000_0017,
        0xfff8_0000_0000_0017, // qNaN, tied payload
        0xfff8_a321_9876_5432, // qNaN, different payload
        0x7ff0_0000_0000_0023,
        0xfff0_0000_0000_0023, // sNaN, tied payload
        0xfff0_0123_4567_89ab, // sNaN, different payload
    ];
    let cases: Vec<_> = BITS
        .into_iter()
        .flat_map(|a| BITS.map(|b| (a, b)))
        .collect();
    assert_eq!(cases.len(), 400);
    check_cases(&cases);
}

fn check_cases(cases: &[(u64, u64)]) {
    let mut e = engine(EngineMode::Mode32);
    let count: usize = FORMS
        .iter()
        .map(|&form| check_form(&mut e, form, cases.iter().copied()))
        .sum();
    assert_eq!(count, 19 * cases.len());
    println!("Win32 x87 register arithmetic: {count} hardware comparisons");
}

fn check_form(
    e: &mut remu64::Engine<remu64::OwnedMemory>,
    form: Form,
    cases: impl Iterator<Item = (u64, u64)>,
) -> usize {
    let mut count = 0;
    let code = guest_code(form);
    e.memory.write_code(CODE, &code).unwrap();
    let mut ze_seen = [false; 2];
    for (a, b) in cases {
        let mut native = Row::new(a, b);
        hardware(form, &mut native);
        let mut data = [0xa5u8; 40];
        data[0..8].copy_from_slice(&a.to_le_bytes());
        data[8..16].copy_from_slice(&b.to_le_bytes());
        data[16..18].copy_from_slice(&CW.to_le_bytes());
        data[24..32].copy_from_slice(&EMPTY.to_le_bytes());
        data[32..40].copy_from_slice(&EMPTY.to_le_bytes());
        e.memory.write(u64::from(DATA), &data).unwrap();
        let end = CODE + code.len() as u64;
        e.emu_start(CODE, end, 0, 16).unwrap();
        assert_eq!(e.reg_read(Register::RIP), end);
        e.memory.read(u64::from(DATA), &mut data).unwrap();
        let word = |i: usize| u16::from_le_bytes(data[i..i + 2].try_into().unwrap());
        let value = |i: usize| u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        let mask = TOP | if form.division { ZE } else { 0 };
        assert_eq!(
            native.sw & TOP,
            (if form.pops { 7 } else { 6 }) << 11,
            "{}",
            form.name
        );
        assert_eq!(native.drained & TOP, 0, "{}", form.name);
        assert_eq!(
            ([value(24), value(32)], word(18) & mask, word(20) & TOP),
            (native.slots, native.sw & mask, native.drained & TOP),
            "{} A={a:#018x} B={b:#018x}: slots / status before store / drained TOP",
            form.name
        );
        if (a, b) == (12.0f64.to_bits(), 3.0f64.to_bits()) {
            assert_eq!(
                native.slots[form.result_slot],
                form.known.to_bits(),
                "{} operand order",
                form.name
            );
        }
        ze_seen[usize::from(native.sw & ZE != 0)] = true;
        count += 1;
    }
    if form.division {
        assert_eq!(
            ze_seen,
            [true, true],
            "{}: missing divide-status class",
            form.name
        );
    }
    count
}

// Independently replay just the operands of the original Mode32 group.
// This does not stand in for its native GPR/XMM/flags/memory comparisons.
#[test]
fn win32_register_arithmetic_replays_original_operands() {
    use super::draw_config::{env_num, seed_for};
    use super::draw_state::{LaneKind, Rng, gen_state};
    let seed = env_num("REMU64_DIFF_SEED", 0x5eed_0000_c0ff_ee01);
    let draws = usize::try_from(env_num("REMU64_DIFF_ITERS", 320)).expect("draw count fits usize");
    assert_ne!(draws, 0, "a zero-draw run supplies no evidence");
    let mut e = engine(EngineMode::Mode32);
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut count = 0usize;
    for &form in FORMS {
        let mut rng = Rng::new(seed_for(seed, form.name));
        let pairs = (0..draws).map(|_| {
            // Narrowing to Mode32 preserves XMM0 and XMM1. Their low
            // qwords are the two FLD operands. The pinned SP is not read.
            let input = gen_state(&mut rng, super::STACK_TOP, 64, LaneKind::Float, false);
            let ab = (input.xmm[0] as u64, input.xmm[1] as u64);
            // The original fills [STACK_LO,STACK_HI) with fresh quadwords
            // on every draw, *before* overwriting the two operand slots.
            for _ in 0..((0x1000 - 0x400) / 8) {
                rng.next_u64();
            }
            for byte in ab.0.to_le_bytes().into_iter().chain(ab.1.to_le_bytes()) {
                digest = (digest ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
            }
            ab
        });
        count = count
            .checked_add(check_form(&mut e, form, pairs))
            .expect("count fits usize");
    }
    assert_eq!(
        count,
        FORMS.len().checked_mul(draws).expect("count fits usize")
    );
    // Independent x64 measurement from the original roster, hashing the two
    // qwords after they were planted in its stack buffer (OpenSpec receipt).
    if (seed, draws) == (0x5eed_0000_c0ff_ee01, 320) {
        assert_eq!(
            digest, 0x28b2_5695_d38a_6263,
            "original x87 operand stream drifted"
        );
    }
    println!(
        "Win32 x87 original operands: {count} hardware comparisons; seed={seed:#018x} draws={draws} fnv64={digest:016x}"
    );
}

#[path = "x87_window.rs"]
mod window;
