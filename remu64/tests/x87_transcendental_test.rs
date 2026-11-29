//! Hand tests for the x87 transcendental instructions: `F2XM1`, `FYL2X`,
//! `FYL2XP1`, `FSIN`, `FCOS`, `FSINCOS`, `FPTAN` and `FPATAN`.
//!
//! # What these add over the differential oracle, which also covers them now
//!
//! For trigonometric operations the reference depends on the operand: using
//! true pi for large arguments can disagree in leading digits with a real x87.
//! The reduced-angle cases below use the 66-bit x87 pi; ordinary finite tests
//! use mathematical values in their stated domains. Neither is a promise of
//! universal bit identity with every processor. These tests also check the
//! stack pointer and the condition codes directly rather than through a store.
//! The oracle covers the input population; these cover the arithmetic. This is
//! the same division of labour the `DPPS`/`DPPD` NaN case documents, and it is
//! spelled out in the handler doc comments in `engine/instructions/x87.rs`.
//!
//! Reference semantics (Intel SDM Vol. 2, per instruction):
//!
//! * `F2XM1`: ST(0) := 2^ST(0) − 1. No stack motion.
//! * `FYL2X`: ST(1) := ST(1) * log2(ST(0)), then pop — result in the new ST(0).
//! * `FYL2XP1`: ST(1) := ST(1) * log2(ST(0) + 1), then pop. **ST(0) is
//!   restricted** to about `-(1 - sqrt(2)/2) .. (sqrt(2) - 1)`; outside that
//!   the SDM says the result is undefined, so an argument outside it pins an
//!   implementation rather than testing one.
//! * `FPATAN`: ST(1) := atan2(ST(1), ST(0)), then pop.
//! * `FSIN`/`FCOS`: replace ST(0) with sin/cos when `|ST(0)| < 2^63` (C2
//!   cleared); otherwise leave ST(0) unchanged and set C2 ("source out of
//!   range").
//! * `FSINCOS`: ST(0) := sin(ST(0)) then push cos(original), so ST(0)=cos and
//!   ST(1)=sin, C2 cleared; out of range leaves the stack alone and sets C2.
//! * `FPTAN`: ST(0) := tan(ST(0)) then push 1.0, so ST(0)=1.0 and ST(1)=tan,
//!   C2 cleared; out of range leaves the stack alone and sets C2.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;

/// C2 in the x87 status word — the "source out of range" bit for the
/// trigonometric reductions.
const FPU_SW_C2: u16 = 1 << 10;

/// The relative tolerance every value assertion uses. These are `f64`
/// approximations, not the hardware's 80-bit-then-rounded results, so a small
/// relative slack rather than bit-exact equality is the right gate.
fn assert_close(got: f64, expect: f64, what: &str) {
    let tol = 1e-12 * expect.abs().max(1.0);
    assert!(
        (got - expect).abs() <= tol,
        "{what}: got {got}, expected {expect} (tol {tol})"
    );
}

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0x1_0000);
    engine.reg_write(Register::RAX, DATA);
    engine
}

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    f(&mut a).expect("assemble");
    a.assemble(CODE).expect("encode")
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8], count: usize) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, count).unwrap();
}

/// Plant one f64 operand at [DATA] and load it into ST(0) (RAX = DATA).
fn load_one(engine: &mut Engine<remu64::OwnedMemory>, x: f64) -> Vec<u8> {
    engine.memory.write(DATA, &x.to_le_bytes()).unwrap();
    assemble(|a| a.fld(qword_ptr(rax)))
}

/// Plant two f64 operands: `y` at [DATA] (loaded first, so it lands in ST(1))
/// and `x` at [DATA+8] (loaded second, into ST(0)).
fn load_two(engine: &mut Engine<remu64::OwnedMemory>, y: f64, x: f64) -> Vec<u8> {
    engine.memory.write(DATA, &y.to_le_bytes()).unwrap();
    engine.memory.write(DATA + 8, &x.to_le_bytes()).unwrap();
    assemble(|a| {
        a.fld(qword_ptr(rax))?; // ST(0) = y, TOP -> 7
        a.fld(qword_ptr(rax + 8i32)) // ST(0) = x, ST(1) = y, TOP -> 6
    })
}

// --------------------------------------------------------------------- f2xm1

#[test]
fn f2xm1_computes_two_to_the_x_minus_one() {
    for x in [0.5f64, -0.5, 0.0, 1.0, -1.0, 0.25] {
        let mut e = engine();
        let mut code = load_one(&mut e, x);
        code.extend_from_slice(&assemble(|a| a.f2xm1()));
        run(&mut e, &code, 2);

        assert_eq!(e.cpu.fpu.top, 7, "f2xm1 does not move the stack");
        assert_close(
            e.cpu.fpu.read_st_f64(0),
            x.exp2() - 1.0,
            &format!("f2xm1({x})"),
        );
    }
}

// ---------------------------------------------------------------------- fyl2x

#[test]
fn fyl2x_computes_y_log2_x_and_pops() {
    // y at [DATA] -> ST(1); x at [DATA+8] -> ST(0).
    for (y, x) in [(3.0f64, 8.0f64), (1.0, 2.0), (2.5, 10.0), (-4.0, 0.5)] {
        let mut e = engine();
        let mut code = load_two(&mut e, y, x);
        code.extend_from_slice(&assemble(|a| a.fyl2x()));
        run(&mut e, &code, 3);

        assert_eq!(e.cpu.fpu.top, 7, "fyl2x pops: two pushes then one pop -> 7");
        assert_close(
            e.cpu.fpu.read_st_f64(0),
            y * x.log2(),
            &format!("{y}*log2({x})"),
        );
    }
}

// -------------------------------------------------------------------- fyl2xp1

/// **Every argument here is inside `FYL2XP1`'s architectural domain**, which is
/// the correction P1.15 made to this test.
///
/// The SDM restricts ST(0) to roughly `-(1 - sqrt(2)/2) .. (sqrt(2) - 1)` —
/// about `-0.2929 .. 0.4142` — and says in as many words that outside it *the
/// result is undefined*. This roster ran `x = 7.0` and `x = -0.5`, both far
/// outside, and asserted the mathematically correct 9.0 and -5.0 for them. Those
/// are perfectly good numbers and the architecture does not promise them, so the
/// assertions pinned whatever this implementation happened to compute — the
/// undefined-result class this whole audit is about, arriving through an input
/// rather than through a flag.
///
/// The near-zero case is kept for the reason it was added, with one caveat
/// written down: `assert_close`'s tolerance is `1e-12 * max(|expect|, 1)`, so
/// at `x = 1e-9` it is an *absolute* 1e-12 and a naive `log2(1.0 + x)` — which
/// errs by about 3e-16 there — passes it too. The case documents the intent; it
/// does not discriminate.
#[test]
fn fyl2xp1_computes_y_log2_x_plus_one_and_pops() {
    for (y, x) in [(3.0f64, 0.4f64), (2.0, 1e-9), (5.0, -0.25), (1.0, 0.0)] {
        let mut e = engine();
        let mut code = load_two(&mut e, y, x);
        code.extend_from_slice(&assemble(|a| a.fyl2xp1()));
        run(&mut e, &code, 3);

        assert_eq!(e.cpu.fpu.top, 7, "fyl2xp1 pops");
        let expect = y * x.ln_1p() / std::f64::consts::LN_2;
        assert_close(
            e.cpu.fpu.read_st_f64(0),
            expect,
            &format!("{y}*log2({x}+1)"),
        );
    }
}

// --------------------------------------------------------------------- fpatan

#[test]
fn fpatan_computes_atan2_and_pops() {
    // y at [DATA] -> ST(1); x at [DATA+8] -> ST(0); result = atan2(y, x).
    for (y, x) in [(1.0f64, 1.0f64), (1.0, 0.0), (-1.0, 2.0), (3.0, -4.0)] {
        let mut e = engine();
        let mut code = load_two(&mut e, y, x);
        code.extend_from_slice(&assemble(|a| a.fpatan()));
        run(&mut e, &code, 3);

        assert_eq!(e.cpu.fpu.top, 7, "fpatan pops");
        assert_close(
            e.cpu.fpu.read_st_f64(0),
            y.atan2(x),
            &format!("atan2({y},{x})"),
        );
    }
}

#[test]
fn fpatan_preserves_extended_ratios_and_directed_tiny_angles() {
    use remu64::f80::F80;
    const J: u64 = 1 << 63;
    let mut e = engine();
    let code = assemble(|a| a.fpatan());
    let mut angle = |x, y, rc: u16| {
        e.cpu.fpu.control_word = 0x037f | (rc << 10);
        e.cpu.fpu.push(y);
        e.cpu.fpu.push(x);
        run(&mut e, &code, 1);
        assert_eq!(e.cpu.fpu.top, 7);
        let result = e.cpu.fpu.read_st(0);
        e.cpu.fpu.pop();
        result
    };
    // atan(1/2), atan(2) rounded to 64 significand bits, not to double.
    for exponent in [1, 0x3fff, 0x7ffd] {
        let x = F80::new(false, exponent, J);
        let two_x = F80::new(false, exponent + 1, J);
        assert_eq!(
            angle(two_x, x, 0),
            F80::new(false, 0x3ffd, 0xed63_382b_0dda_7b45)
        );
        assert_eq!(
            angle(x, -two_x, 0),
            F80::new(true, 0x3fff, 0x8db7_0c97_5df2_2363)
        );
    }
    // atan(t) is just below t: with the least positive subnormal, nearest
    // and upward give t while downward and toward zero give positive zero.
    let t = F80::new(false, 0, 1);
    for (rc, positive, negative) in [
        (0, t, -t),
        (1, F80::ZERO, -t),
        (2, t, -F80::ZERO),
        (3, F80::ZERO, -F80::ZERO),
    ] {
        assert_eq!(angle(F80::ONE, t, rc), positive);
        assert_eq!(angle(F80::ONE, -t, rc), negative);
    }
    assert_eq!(angle(-F80::ZERO, -F80::ZERO, 0), -F80::PI);
    assert_eq!(angle(F80::INFINITY, -t, 0), -F80::ZERO);
}

#[test]
fn tiny_trig_rounds_on_the_correct_side_of_the_extended_operand() {
    use remu64::f80::F80;
    const J: u64 = 1 << 63;
    let below_one = F80::new(false, 0x3ffe, u64::MAX);
    // Each row gives x, the next smaller magnitude and the next larger.
    // Include gradual underflow, a renormalization, a low bit lost to f64,
    // and the exact upper endpoint where cos(x) is still above the midpoint.
    let cases = [
        (F80::new(false, 0, 1), F80::ZERO, F80::new(false, 0, 2)),
        (
            F80::new(false, 1, J),
            F80::new(false, 0, J - 1),
            F80::new(false, 1, J + 1),
        ),
        (
            F80::new(false, 0x3000, J + 1),
            F80::new(false, 0x3000, J),
            F80::new(false, 0x3000, J + 2),
        ),
        (
            F80::new(false, 0x3fdf, J),
            F80::new(false, 0x3fde, u64::MAX),
            F80::new(false, 0x3fdf, J + 1),
        ),
    ];
    let mut e = engine();
    for (op, pushes) in [(0xfe, false), (0xff, false), (0xfb, true), (0xf2, true)] {
        for (x, smaller, larger) in cases {
            for neg in [false, true] {
                let signed = |z: F80| if neg { -z } else { z };
                for rc in 0..4u16 {
                    e.cpu.fpu.control_word = 0x037f | (rc << 10);
                    e.cpu.fpu.push(signed(x));
                    e.cpu.fpu.status_word |= FPU_SW_C2;
                    run(&mut e, &[0xd9, op], 1);
                    let toward = rc == 3 || (rc == 1 && !neg) || (rc == 2 && neg);
                    let sin = signed(if toward { smaller } else { x });
                    let cos = if rc == 1 || rc == 3 {
                        below_one
                    } else {
                        F80::ONE
                    };
                    let tan = signed(if rc != 0 && !toward { larger } else { x });
                    let first = match op {
                        0xfe => sin,
                        0xf2 => F80::ONE,
                        _ => cos,
                    };
                    assert_eq!(
                        e.cpu.fpu.read_st(0).to_bytes(),
                        first.to_bytes(),
                        "op={op:x} rc={rc} x={x:?} neg={neg}"
                    );
                    assert_eq!(e.cpu.fpu.top, if pushes { 6 } else { 7 });
                    assert_eq!(e.cpu.fpu.status_word & FPU_SW_C2, 0);
                    if pushes {
                        assert_eq!(
                            e.cpu.fpu.read_st(1).to_bytes(),
                            (if op == 0xfb { sin } else { tan }).to_bytes()
                        );
                        e.cpu.fpu.pop();
                    }
                    e.cpu.fpu.pop();
                }
            }
        }
    }
}

// Independent references: bound alternating sine/cosine Taylor sums with
// rational endpoints and divide the intervals before rounding the tangent.
// Includes the first value above 2^-32, the endpoint 1 and directed modes.
#[test]
fn primary_trig_preserves_extended_results_through_one_radian() {
    use remu64::f80::F80;
    let cases = [
        (
            F80 {
                sign_exponent: 0x3fdf,
                significand: 0x8000000000000001,
            },
            0,
            F80 {
                sign_exponent: 0x3fdf,
                significand: 0x8000000000000001,
            },
            F80 {
                sign_exponent: 0x3ffe,
                significand: 0xffffffffffffffff,
            },
            F80 {
                sign_exponent: 0x3fdf,
                significand: 0x8000000000000001,
            },
        ),
        (
            F80 {
                sign_exponent: 0xbfe0,
                significand: 0x8000000000000000,
            },
            1,
            F80 {
                sign_exponent: 0xbfe0,
                significand: 0x8000000000000000,
            },
            F80 {
                sign_exponent: 0x3ffe,
                significand: 0xfffffffffffffffe,
            },
            F80 {
                sign_exponent: 0xbfe0,
                significand: 0x8000000000000001,
            },
        ),
        (
            F80 {
                sign_exponent: 0x3ff3,
                significand: 0xb0b9e7a30f70eaca,
            },
            2,
            F80 {
                sign_exponent: 0x3ff3,
                significand: 0xb0b9e76ae9a4c079,
            },
            F80 {
                sign_exponent: 0x3ffe,
                significand: 0xffffff0bffb52522,
            },
            F80 {
                sign_exponent: 0x3ff3,
                significand: 0xb0b9e8135b099fc1,
            },
        ),
        (
            F80 {
                sign_exponent: 0xbffc,
                significand: 0x8000000000000000,
            },
            3,
            F80 {
                sign_exponent: 0xbffb,
                significand: 0xff5577743771ae50,
            },
            F80 {
                sign_exponent: 0x3ffe,
                significand: 0xfe00aa93eade9b6d,
            },
            F80 {
                sign_exponent: 0xbffc,
                significand: 0x80abbd78a88d2702,
            },
        ),
        (
            F80 {
                sign_exponent: 0x3ffe,
                significand: 0xffffffffffffffff,
            },
            0,
            F80 {
                sign_exponent: 0x3ffe,
                significand: 0xd76aa47848677020,
            },
            F80 {
                sign_exponent: 0x3ffe,
                significand: 0x8a51407da8345c93,
            },
            F80 {
                sign_exponent: 0x3fff,
                significand: 0xc75922e5f71d2dc4,
            },
        ),
        (
            F80 {
                sign_exponent: 0x3fff,
                significand: 0x8000000000000000,
            },
            0,
            F80 {
                sign_exponent: 0x3ffe,
                significand: 0xd76aa47848677021,
            },
            F80 {
                sign_exponent: 0x3ffe,
                significand: 0x8a51407da8345c92,
            },
            F80 {
                sign_exponent: 0x3fff,
                significand: 0xc75922e5f71d2dc5,
            },
        ),
    ];
    let mut e = engine();
    for (x, rc, sin, cos, tan) in cases {
        for pc in [0, 2, 3] {
            e.cpu.fpu.control_word = 0x007f | (pc << 8) | (rc << 10);
            for (op, first, second) in [
                (0xfe, sin, None),
                (0xff, cos, None),
                (0xfb, cos, Some(sin)),
                (0xf2, F80::ONE, Some(tan)),
            ] {
                let top = e.cpu.fpu.top;
                e.cpu.fpu.push(x);
                e.cpu.fpu.status_word |= FPU_SW_C2;
                run(&mut e, &[0xd9, op], 1);
                assert_eq!(
                    e.cpu.fpu.read_st(0),
                    first,
                    "op={op:x} {x:?} rc={rc} pc={pc}"
                );
                assert_eq!(e.cpu.fpu.status_word & FPU_SW_C2, 0);
                e.cpu.fpu.pop();
                if let Some(y) = second {
                    assert_eq!(e.cpu.fpu.read_st(0), y);
                    e.cpu.fpu.pop();
                }
                assert_eq!(e.cpu.fpu.top, top);
            }
        }
    }
}

/// Reduced against x87's finite pi, not a host binary64 or true-pi libm.
#[test]
fn reduced_trig_keeps_quadrant_and_pole_neighbours() {
    use remu64::f80::F80;
    let bits = |w: u128| F80::new(w >> 79 != 0, ((w >> 64) as u16) & 0x7fff, w as u64);
    let mut e = engine();
    for (x, rc, s, c, t) in [
        (
            0x3fffc90fdaa22168c234u128,
            0,
            0x3fff8000000000000000u128,
            0x3fbfc000000000000000u128,
            0x403eaaaaaaaaaaaaaaabu128,
        ),
        (
            0x3fffc90fdaa22168c235u128,
            1,
            0x3ffeffffffffffffffffu128,
            0xbfbe8000000000000000u128,
            0xc0408000000000000000u128,
        ),
        (
            0x3fffc90fdaa22168c236u128,
            2,
            0x3fff8000000000000000u128,
            0xbfc09fffffffffffffffu128,
            0xc03dccccccccccccccccu128,
        ),
        (
            0xc000c90fdaa22168c236u128,
            2,
            0x3fc1a000000000000000u128,
            0xbffeffffffffffffffffu128,
            0xbfc1a000000000000000u128,
        ),
        (
            0x4007c9d8ea7cc38a2af6u128,
            3,
            0x3ffeffffffffffffffffu128,
            0x3fc7f4bfffffffffffffu128,
            0x403685e230a32bab46ddu128,
        ),
        (
            0xc02ec90fdaa2216a5455u128,
            1,
            0xbffeffffffffda68872eu128,
            0xbfee8abbbd2e74cc17d1u128,
            0x400fec31b0865ead32f7u128,
        ),
        (
            0xc03cc90fdaa22168c23cu128,
            2,
            0xbffef88ef923316d66f6u128,
            0xbffcf51a089fd39474a8u128,
            0x400181ce24d7a35d50beu128,
        ),
    ] {
        for pc in [0, 2, 3] {
            e.cpu.fpu.control_word = 0x007f | (pc << 8) | (rc << 10);
            for (op, first, second) in [
                (0xfe, bits(s), None),
                (0xff, bits(c), None),
                (0xfb, bits(c), Some(bits(s))),
                (0xf2, F80::ONE, Some(bits(t))),
            ] {
                let top = e.cpu.fpu.top;
                e.cpu.fpu.push(bits(x));
                e.cpu.fpu.status_word |= FPU_SW_C2;
                run(&mut e, &[0xd9, op], 1);
                assert_eq!(e.cpu.fpu.read_st(0), first, "op={op:x} x={x:x} rc={rc}");
                assert_eq!(e.cpu.fpu.status_word & FPU_SW_C2, 0);
                e.cpu.fpu.pop();
                if let Some(b) = second {
                    assert_eq!(e.cpu.fpu.read_st(0), b);
                    e.cpu.fpu.pop();
                }
                assert_eq!(e.cpu.fpu.top, top);
            }
        }
    }
}

// ----------------------------------------------------------------------- fsin

#[test]
fn fsin_computes_sine_and_clears_c2() {
    for x in [0.0f64, 0.5, 1.0, -1.0, std::f64::consts::FRAC_PI_2, 3.0] {
        let mut e = engine();
        let mut code = load_one(&mut e, x);
        code.extend_from_slice(&assemble(|a| a.fsin()));
        // C2 is dirtied first, or 'clears C2' cannot fail: a fresh engine's
        // status word is already zero, so a handler that never touches C2
        // passes an unseeded assertion.
        e.cpu.fpu.status_word |= FPU_SW_C2;
        run(&mut e, &code, 2);

        assert_eq!(e.cpu.fpu.top, 7, "fsin does not move the stack");
        assert_eq!(
            e.cpu.fpu.status_word & FPU_SW_C2,
            0,
            "in-range fsin clears C2"
        );
        assert_close(e.cpu.fpu.read_st_f64(0), x.sin(), &format!("sin({x})"));
    }
}

#[test]
fn fsin_out_of_range_sets_c2_and_leaves_the_operand() {
    // 2^70 is outside the |ST(0)| < 2^63 window the argument reduction accepts.
    let x = 2f64.powi(70);
    let mut e = engine();
    let mut code = load_one(&mut e, x);
    code.extend_from_slice(&assemble(|a| a.fsin()));
    run(&mut e, &code, 2);

    assert_eq!(
        e.cpu.fpu.status_word & FPU_SW_C2,
        FPU_SW_C2,
        "out-of-range fsin sets C2"
    );
    assert_eq!(
        e.cpu.fpu.read_st_f64(0),
        x,
        "out-of-range fsin leaves ST(0) unchanged"
    );
    assert_eq!(
        e.cpu.fpu.top, 7,
        "out-of-range fsin does not touch the stack"
    );
}

// ----------------------------------------------------------------------- fcos

#[test]
fn fcos_computes_cosine_and_clears_c2() {
    for x in [0.0f64, 0.5, 1.0, -1.0, std::f64::consts::PI, 2.0] {
        let mut e = engine();
        let mut code = load_one(&mut e, x);
        code.extend_from_slice(&assemble(|a| a.fcos()));
        // C2 is dirtied first, or 'clears C2' cannot fail: a fresh engine's
        // status word is already zero, so a handler that never touches C2
        // passes an unseeded assertion.
        e.cpu.fpu.status_word |= FPU_SW_C2;
        run(&mut e, &code, 2);

        assert_eq!(e.cpu.fpu.top, 7);
        assert_eq!(
            e.cpu.fpu.status_word & FPU_SW_C2,
            0,
            "in-range fcos clears C2"
        );
        assert_close(e.cpu.fpu.read_st_f64(0), x.cos(), &format!("cos({x})"));
    }
}

// -------------------------------------------------------------------- fsincos

#[test]
fn fsincos_pushes_cos_over_sin_and_clears_c2() {
    for x in [0.3f64, 1.0, -0.7, std::f64::consts::FRAC_PI_4] {
        let mut e = engine();
        let mut code = load_one(&mut e, x);
        code.extend_from_slice(&assemble(|a| a.fsincos()));
        // C2 is dirtied first, or 'clears C2' cannot fail: a fresh engine's
        // status word is already zero, so a handler that never touches C2
        // passes an unseeded assertion.
        e.cpu.fpu.status_word |= FPU_SW_C2;
        run(&mut e, &code, 2);

        // fld -> TOP 7; fsincos pushes -> TOP 6. ST(0)=cos, ST(1)=sin.
        assert_eq!(e.cpu.fpu.top, 6, "fsincos pushes the second result");
        assert_eq!(
            e.cpu.fpu.status_word & FPU_SW_C2,
            0,
            "in-range fsincos clears C2"
        );
        assert_close(
            e.cpu.fpu.read_st_f64(0),
            x.cos(),
            &format!("fsincos cos({x})"),
        );
        assert_close(
            e.cpu.fpu.read_st_f64(1),
            x.sin(),
            &format!("fsincos sin({x})"),
        );
    }
}

#[test]
fn fsincos_out_of_range_sets_c2_and_leaves_the_stack() {
    let x = 2f64.powi(70);
    let mut e = engine();
    let mut code = load_one(&mut e, x);
    code.extend_from_slice(&assemble(|a| a.fsincos()));
    run(&mut e, &code, 2);

    assert_eq!(e.cpu.fpu.status_word & FPU_SW_C2, FPU_SW_C2);
    assert_eq!(e.cpu.fpu.top, 7, "out-of-range fsincos does not push");
    assert_eq!(
        e.cpu.fpu.read_st_f64(0),
        x,
        "out-of-range fsincos leaves ST(0)"
    );
}

// ----------------------------------------------------------------------- fptan

#[test]
fn fptan_pushes_one_over_tan_and_clears_c2() {
    for x in [0.3f64, 1.0, -0.7, 0.9] {
        let mut e = engine();
        let mut code = load_one(&mut e, x);
        code.extend_from_slice(&assemble(|a| a.fptan()));
        // C2 is dirtied first, or 'clears C2' cannot fail: a fresh engine's
        // status word is already zero, so a handler that never touches C2
        // passes an unseeded assertion.
        e.cpu.fpu.status_word |= FPU_SW_C2;
        run(&mut e, &code, 2);

        // fld -> TOP 7; fptan pushes 1.0 -> TOP 6. ST(0)=1.0, ST(1)=tan.
        assert_eq!(e.cpu.fpu.top, 6, "fptan pushes the constant 1.0");
        assert_eq!(
            e.cpu.fpu.status_word & FPU_SW_C2,
            0,
            "in-range fptan clears C2"
        );
        assert_eq!(
            e.cpu.fpu.read_st_f64(0),
            1.0,
            "fptan's pushed second result is 1.0"
        );
        assert_close(e.cpu.fpu.read_st_f64(1), x.tan(), &format!("tan({x})"));
    }
}

#[test]
fn fptan_out_of_range_sets_c2_and_leaves_the_stack() {
    let x = 2f64.powi(70);
    let mut e = engine();
    let mut code = load_one(&mut e, x);
    code.extend_from_slice(&assemble(|a| a.fptan()));
    run(&mut e, &code, 2);

    assert_eq!(e.cpu.fpu.status_word & FPU_SW_C2, FPU_SW_C2);
    assert_eq!(e.cpu.fpu.top, 7, "out-of-range fptan does not push");
    assert_eq!(
        e.cpu.fpu.read_st_f64(0),
        x,
        "out-of-range fptan leaves ST(0)"
    );
}
