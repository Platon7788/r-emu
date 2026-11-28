//! MXCSR rounding-control honored by the SSE float-narrowing and int-to-float
//! conversions, validated bit-for-bit against the host CPU.
//!
//! Stage 1A.2 taught the float->INT conversions (CVTPS2DQ / CVT*2SI) to obey
//! MXCSR.RC. The float->FLOAT narrowing (CVTSD2SS / CVTPD2PS) and the
//! int->FLOAT conversions (CVTDQ2PS / CVTSI2SS / CVTSI2SD) still rounded to
//! nearest unconditionally; this exercises the RC-aware replacements.
//!
//! The oracle is the silicon: for each conversion and each of the four rounding
//! modes, the reference instruction and the temporary change of MXCSR run in
//! one inline assembly block. The original register is restored before the
//! compiler can schedule Rust code. The engine runs separately, under the
//! ordinary host environment, with the corresponding guest control word.
//!
//! The whole file is x86-64 only and each test is additionally guarded by a
//! runtime SSE2 check.

#![cfg(target_arch = "x86_64")]

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};
use std::arch::x86_64::{__m128d, __m128i};

const CODE: u64 = 0x1000;

const NEAREST: u32 = 0;
const DOWN: u32 = 1;
const UP: u32 = 2;
const ZERO: u32 = 3;
const MODES: [u32; 4] = [NEAREST, DOWN, UP, ZERO];

fn mode_name(rc: u32) -> &'static str {
    match rc {
        NEAREST => "nearest",
        DOWN => "down",
        UP => "up",
        _ => "zero",
    }
}

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
}

/// MXCSR with all exceptions masked and rounding control set to `rc` (bits
/// 13-14). The same encoding drives the guest and the native reference instruction.
fn mxcsr(rc: u32) -> u32 {
    0x1F80 | (rc << 13)
}

/// Run `code` once with `cpu.mxcsr` set for `rc`, after `setup` has staged the
/// inputs, and return the full 128-bit XMM0 result.
fn run_xmm(rc: u32, code: &[u8], setup: impl FnOnce(&mut Engine<remu64::OwnedMemory>)) -> u128 {
    let mut e = engine();
    e.cpu.mxcsr = mxcsr(rc);
    setup(&mut e);
    e.memory.write(CODE, code).unwrap();
    e.emu_start(CODE, 0, 0, 1).unwrap();
    e.xmm_read(Register::XMM0)
}

// ---- host oracle -----------------------------------------------------------

// The source and requested controls are ready before the block starts. Do not
// split this into a Rust callback between a pair of register writes: even if
// it only calls an intrinsic, the optimizer assumes the ordinary FP controls.
macro_rules! native_conversion {
    ($rc:expr, $insn:literal, $class:ident, $src:expr) => {{
        let requested = mxcsr($rc);
        let mut saved = 0u32;
        // SAFETY: SSE2 is baseline on x86-64. Zero the destination because the
        // scalar instructions preserve its high lanes.
        let mut dst = unsafe { std::arch::x86_64::_mm_setzero_si128() };
        // SAFETY: Both MXCSR operands are live u32s. All exceptions stay masked;
        // the original status and controls are restored in the very same block.
        unsafe {
            std::arch::asm!(
                "stmxcsr [{saved}]",
                "ldmxcsr [{requested}]",
                $insn,
                "ldmxcsr [{saved}]",
                saved = in(reg) &mut saved,
                requested = in(reg) &requested,
                dst = inout(xmm_reg) dst,
                src = in($class) $src,
                options(nostack, preserves_flags),
            );
        }
        dst
    }};
}

fn host_cvtsd2ss(x: f64, rc: u32) -> u32 {
    let dst = native_conversion!(rc, "cvtsd2ss {dst}, {src}", xmm_reg, x);
    // SAFETY: the four lanes are initialized bit patterns.
    unsafe { std::mem::transmute::<__m128i, [u32; 4]>(dst)[0] }
}

fn host_cvtpd2ps(d0: f64, d1: f64, rc: u32) -> [u32; 2] {
    // SAFETY: these are the two binary64 lanes in instruction order.
    let src = unsafe { std::mem::transmute::<[f64; 2], __m128d>([d0, d1]) };
    let dst = native_conversion!(rc, "cvtpd2ps {dst}, {src}", xmm_reg, src);
    let [a, b, _, _] = unsafe { std::mem::transmute::<__m128i, [u32; 4]>(dst) };
    [a, b]
}

fn host_cvtdq2ps(ints: [i32; 4], rc: u32) -> [u32; 4] {
    let src = unsafe { std::mem::transmute::<[i32; 4], __m128i>(ints) };
    let dst = native_conversion!(rc, "cvtdq2ps {dst}, {src}", xmm_reg, src);
    unsafe { std::mem::transmute::<__m128i, [u32; 4]>(dst) }
}

fn host_cvtsi2ss(i: i64, rc: u32) -> u32 {
    let dst = native_conversion!(rc, "cvtsi2ss {dst}, {src:r}", reg, i);
    unsafe { std::mem::transmute::<__m128i, [u32; 4]>(dst)[0] }
}

fn host_cvtsi2sd(i: i64, rc: u32) -> u64 {
    let dst = native_conversion!(rc, "cvtsi2sd {dst}, {src:r}", reg, i);
    unsafe { std::mem::transmute::<__m128i, [u64; 2]>(dst)[0] }
}

#[test]
fn native_reference_rounds_both_signs_and_restores_caller_mxcsr() {
    #[allow(deprecated)]
    fn csr() -> u32 {
        // SAFETY: reading the current SSE state does not change it.
        unsafe { std::arch::x86_64::_mm_getcsr() }
    }
    let before = csr();
    // Halfway above 1.0 and below -1.0: only a directed mode that rounds
    // away from zero changes the final magnitude bit.
    let x = f64::from_bits(0x3ff0_0000_1000_0000);
    for rc in MODES {
        let actual = host_cvtpd2ps(x, -x, rc);
        let after = csr();
        assert_eq!(
            actual,
            [
                0x3f80_0000 + u32::from(rc == UP),
                0xbf80_0000 + u32::from(rc == DOWN)
            ]
        );
        assert_eq!(after, before);
    }
}

// ---- instruction encodings -------------------------------------------------

// cvtsd2ss xmm0, xmm1 = F2 0F 5A C1
const CVTSD2SS: [u8; 4] = [0xF2, 0x0F, 0x5A, 0xC1];
// cvtpd2ps xmm0, xmm1 = 66 0F 5A C1
const CVTPD2PS: [u8; 4] = [0x66, 0x0F, 0x5A, 0xC1];
// cvtdq2ps xmm0, xmm1 = 0F 5B C1
const CVTDQ2PS: [u8; 3] = [0x0F, 0x5B, 0xC1];
// cvtsi2ss xmm0, rax = F3 REX.W 0F 2A C0
const CVTSI2SS_R64: [u8; 5] = [0xF3, 0x48, 0x0F, 0x2A, 0xC0];
// cvtsi2sd xmm0, rax = F2 REX.W 0F 2A C0
const CVTSI2SD_R64: [u8; 5] = [0xF2, 0x48, 0x0F, 0x2A, 0xC0];

// ---- the tests -------------------------------------------------------------

/// f64 inputs chosen to round differently across the modes: values needing
/// more mantissa than f32 holds (so they land strictly between two f32s),
/// exact-tie values (nearest-even vs directed), the overflow edge around
/// f32::MAX in both signs, and tiny/underflow values.
fn narrowing_inputs() -> Vec<f64> {
    let f32_max = f32::MAX as f64;
    vec![
        // Between two f32 neighbours (odd would-be mantissa).
        1.0 + 2.0f64.powi(-30),
        1.0 - 2.0f64.powi(-30),
        -(1.0 + 2.0f64.powi(-30)),
        3.0000000001,
        -3.0000000001,
        // Exact tie between adjacent f32 values: midpoint of 1.0 and its next_up.
        1.0 + 2.0f64.powi(-24),
        // Around the f32::MAX overflow boundary.
        f32_max,                    // exact
        f32_max + 2.0f64.powi(103), // just past MAX, still below the inf midpoint
        f32_max * 1.0000001,
        3.5e38,
        1e39,
        1e40,
        -3.5e38,
        -1e40,
        // Underflow toward zero.
        2.0f64.powi(-140),
        -2.0f64.powi(-140),
        // Ordinary exact-in-f32 values (every mode must agree).
        0.0,
        -0.0,
        2.5,
        -2.5,
    ]
}

#[test]
fn cvtsd2ss_matches_host_all_modes() {
    if !is_x86_feature_detected!("sse2") {
        return;
    }
    for x in narrowing_inputs() {
        for rc in MODES {
            let got = run_xmm(rc, &CVTSD2SS, |e| {
                e.xmm_write(Register::XMM1, x.to_bits() as u128);
            }) as u32;
            let want = host_cvtsd2ss(x, rc);
            assert_eq!(
                got,
                want,
                "cvtsd2ss({x:?}) rc={}: got {got:#010x} want {want:#010x}",
                mode_name(rc)
            );
        }
    }
}

#[test]
fn cvtpd2ps_matches_host_all_modes() {
    if !is_x86_feature_detected!("sse2") {
        return;
    }
    let inputs = narrowing_inputs();
    // Pair each value with a differing partner so both lanes carry signal.
    for i in 0..inputs.len() {
        let d0 = inputs[i];
        let d1 = inputs[inputs.len() - 1 - i];
        for rc in MODES {
            let src = (d0.to_bits() as u128) | ((d1.to_bits() as u128) << 64);
            let out = run_xmm(rc, &CVTPD2PS, |e| {
                e.xmm_write(Register::XMM1, src);
            });
            let got = [out as u32, (out >> 32) as u32];
            let want = host_cvtpd2ps(d0, d1, rc);
            assert_eq!(
                got,
                want,
                "cvtpd2ps([{d0:?},{d1:?}]) rc={}: got {got:08x?} want {want:08x?}",
                mode_name(rc)
            );
        }
    }
}

#[test]
fn cvtdq2ps_matches_host_all_modes() {
    if !is_x86_feature_detected!("sse2") {
        return;
    }
    let vecs: [[i32; 4]; 5] = [
        [(1 << 24) + 1, (1 << 24) + 3, -(1 << 24) - 1, -(1 << 24) - 3],
        [i32::MAX, i32::MIN, i32::MAX - 1, i32::MIN + 1],
        [16_777_217, 16_777_219, 33_554_433, 33_554_435],
        [-16_777_217, -16_777_219, -33_554_433, -33_554_435],
        [0, 1, -1, 12_345_678],
    ];
    for v in vecs {
        for rc in MODES {
            let src = (v[0] as u32 as u128)
                | ((v[1] as u32 as u128) << 32)
                | ((v[2] as u32 as u128) << 64)
                | ((v[3] as u32 as u128) << 96);
            let out = run_xmm(rc, &CVTDQ2PS, |e| {
                e.xmm_write(Register::XMM1, src);
            });
            let got = [
                out as u32,
                (out >> 32) as u32,
                (out >> 64) as u32,
                (out >> 96) as u32,
            ];
            let want = host_cvtdq2ps(v, rc);
            assert_eq!(
                got,
                want,
                "cvtdq2ps({v:?}) rc={}: got {got:08x?} want {want:08x?}",
                mode_name(rc)
            );
        }
    }
}

fn int_inputs() -> Vec<i64> {
    vec![
        0,
        1,
        -1,
        (1 << 24) + 1,
        -((1 << 24) + 1),
        (1 << 24) + 3,
        16_777_219,
        (1 << 53) + 1,
        -((1 << 53) + 1),
        (1 << 53) + 3,
        (1 << 62) + 12345,
        i64::MAX,
        i64::MAX - 1,
        i64::MIN,
        i64::MIN + 1,
        -9_223_372_036_854_775_000,
        1_234_567_890_123_456_789,
        -1_234_567_890_123_456_789,
    ]
}

#[test]
fn cvtsi2ss_r64_matches_host_all_modes() {
    if !is_x86_feature_detected!("sse2") {
        return;
    }
    for i in int_inputs() {
        for rc in MODES {
            let got = run_xmm(rc, &CVTSI2SS_R64, |e| {
                e.reg_write(Register::RAX, i as u64);
            }) as u32;
            let want = host_cvtsi2ss(i, rc);
            assert_eq!(
                got,
                want,
                "cvtsi2ss(rax={i}) rc={}: got {got:#010x} want {want:#010x}",
                mode_name(rc)
            );
        }
    }
}

#[test]
fn cvtsi2sd_r64_matches_host_all_modes() {
    if !is_x86_feature_detected!("sse2") {
        return;
    }
    for i in int_inputs() {
        for rc in MODES {
            let got = run_xmm(rc, &CVTSI2SD_R64, |e| {
                e.reg_write(Register::RAX, i as u64);
            }) as u64;
            let want = host_cvtsi2sd(i, rc);
            assert_eq!(
                got,
                want,
                "cvtsi2sd(rax={i}) rc={}: got {got:#018x} want {want:#018x}",
                mode_name(rc)
            );
        }
    }
}
