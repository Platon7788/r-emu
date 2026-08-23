//! MXCSR rounding-control (bits 13-14) honored by the float-to-int conversions.
//!
//! CVTPS2DQ / CVTSS2SI / CVTSD2SI round according to MXCSR.RC; the truncating
//! CVTT* forms always round toward zero regardless of RC. remu64 previously
//! rounded every one of them to nearest-ties-to-even. The expected values here
//! are the Intel SDM definitions of the four modes:
//!
//!   RC=00 nearest-even  RC=01 toward -inf  RC=10 toward +inf  RC=11 toward 0
//!
//! chosen so the modes disagree: 2.5 -> {2,2,3,2}, 3.5 -> {4,3,4,3} (ties to
//! even splits 2.5 and 3.5), -2.5 -> {-2,-3,-2,-2}, 2.7 -> {3,2,3,2}.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;

const NEAREST: u32 = 0;
const DOWN: u32 = 1;
const UP: u32 = 2;
const ZERO: u32 = 3;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x6000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();
}

/// MXCSR with all exceptions masked and rounding control set to `rc`.
fn mxcsr(rc: u32) -> u32 {
    0x1F80 | (rc << 13)
}

// `cvtsd2si eax, xmm0` = F2 0F 2D C0
const CVTSD2SI: [u8; 4] = [0xF2, 0x0F, 0x2D, 0xC0];
// `cvttsd2si eax, xmm0` = F2 0F 2C C0
const CVTTSD2SI: [u8; 4] = [0xF2, 0x0F, 0x2C, 0xC0];
// `cvtss2si eax, xmm0` = F3 0F 2D C0
const CVTSS2SI: [u8; 4] = [0xF3, 0x0F, 0x2D, 0xC0];
// `cvtps2dq xmm0, xmm1` = 66 0F 5B C1
const CVTPS2DQ: [u8; 4] = [0x66, 0x0F, 0x5B, 0xC1];

fn cvtsd2si(value: f64, rc: u32) -> i32 {
    let mut e = engine();
    e.cpu.mxcsr = mxcsr(rc);
    e.xmm_write(Register::XMM0, value.to_bits() as u128);
    run(&mut e, &CVTSD2SI);
    e.reg_read(Register::RAX) as u32 as i32
}

fn cvtss2si(value: f32, rc: u32) -> i32 {
    let mut e = engine();
    e.cpu.mxcsr = mxcsr(rc);
    e.xmm_write(Register::XMM0, value.to_bits() as u128);
    run(&mut e, &CVTSS2SI);
    e.reg_read(Register::RAX) as u32 as i32
}

#[test]
fn cvtsd2si_honors_all_four_rounding_modes() {
    // 2.5 is a tie: nearest-even picks 2, not 3.
    assert_eq!(cvtsd2si(2.5, NEAREST), 2);
    assert_eq!(cvtsd2si(2.5, DOWN), 2);
    assert_eq!(cvtsd2si(2.5, UP), 3);
    assert_eq!(cvtsd2si(2.5, ZERO), 2);

    // 3.5 is a tie: nearest-even picks 4.
    assert_eq!(cvtsd2si(3.5, NEAREST), 4);
    assert_eq!(cvtsd2si(3.5, DOWN), 3);
    assert_eq!(cvtsd2si(3.5, UP), 4);
    assert_eq!(cvtsd2si(3.5, ZERO), 3);

    // Negative: toward -inf and toward zero diverge.
    assert_eq!(cvtsd2si(-2.5, NEAREST), -2);
    assert_eq!(cvtsd2si(-2.5, DOWN), -3);
    assert_eq!(cvtsd2si(-2.5, UP), -2);
    assert_eq!(cvtsd2si(-2.5, ZERO), -2);

    // Non-tie: every mode but nearest and up rounds down.
    assert_eq!(cvtsd2si(2.7, NEAREST), 3);
    assert_eq!(cvtsd2si(2.7, DOWN), 2);
    assert_eq!(cvtsd2si(2.7, UP), 3);
    assert_eq!(cvtsd2si(2.7, ZERO), 2);
}

#[test]
fn cvtss2si_honors_rounding_modes() {
    assert_eq!(cvtss2si(2.5, NEAREST), 2);
    assert_eq!(cvtss2si(2.5, UP), 3);
    assert_eq!(cvtss2si(2.5, DOWN), 2);
    assert_eq!(cvtss2si(-2.7, UP), -2);
    assert_eq!(cvtss2si(-2.7, DOWN), -3);
    assert_eq!(cvtss2si(-2.7, ZERO), -2);
}

#[test]
fn cvttsd2si_always_truncates_ignoring_rc() {
    // Even with round-toward-+inf selected, the truncating form rounds to zero.
    let mut e = engine();
    e.cpu.mxcsr = mxcsr(UP);
    e.xmm_write(Register::XMM0, 2.7f64.to_bits() as u128);
    run(&mut e, &CVTTSD2SI);
    assert_eq!(e.reg_read(Register::RAX) as u32 as i32, 2);

    let mut e = engine();
    e.cpu.mxcsr = mxcsr(DOWN);
    e.xmm_write(Register::XMM0, (-2.7f64).to_bits() as u128);
    run(&mut e, &CVTTSD2SI);
    assert_eq!(e.reg_read(Register::RAX) as u32 as i32, -2);
}

#[test]
fn cvtps2dq_honors_rc_across_all_four_lanes() {
    // Lanes [2.5, 3.5, -2.5, 2.7] under round-toward-+inf -> [3, 4, -2, 3].
    let lanes = [2.5f32, 3.5, -2.5, 2.7];
    let mut src = 0u128;
    for (i, &f) in lanes.iter().enumerate() {
        src |= (f.to_bits() as u128) << (i * 32);
    }

    let mut e = engine();
    e.cpu.mxcsr = mxcsr(UP);
    e.xmm_write(Register::XMM1, src);
    run(&mut e, &CVTPS2DQ);
    let out = e.xmm_read(Register::XMM0);

    let got: [i32; 4] = std::array::from_fn(|i| (out >> (i * 32)) as u32 as i32);
    assert_eq!(got, [3, 4, -2, 3]);
}
