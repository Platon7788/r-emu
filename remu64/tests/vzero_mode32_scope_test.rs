//! `VZEROUPPER` and `VZEROALL` outside 64-bit mode reach `YMM0`–`YMM7` only —
//! at `Mode32` and at `Mode16`, since the SDM's condition is the mode the
//! instruction is *not* in.
//!
//! SDM Vol. 2C, `VZEROUPPER`: "In 64-bit mode, the instruction zeroes the
//! upper 128 bits of YMM0–YMM15. In 32-bit mode, the instruction zeroes the
//! upper 128 bits of YMM0–YMM7; YMM8–YMM15 are not modified." `VZEROALL`
//! carries the same two sentences over all 256 bits.
//!
//! # Why this is a hand-written test and not an oracle case
//!
//! It is exactly the shape `tests/differential/mode32_residue.rs` found
//! `FXSAVE` in: the `Code` is the same at both bitnesses, the `CODE64` twin
//! is hardware-verified, and the twin rule's probe compares remu64 with
//! remu64 — so a handler that zeroed sixteen registers in every mode was
//! twin-covered and wrong. But unlike `FXSAVE`, whose extra writes land in a
//! save area the oracle compares byte for byte, this one's extra writes land
//! in `YMM8`–`YMM15`, which no 32-bit program can name and the Mode32
//! excursion therefore does not carry. A hardware comparison cannot see it,
//! and an oracle case that cannot fail would be the defect CLAUDE.md's rule 4
//! names. This test is the pin instead, against the engine's own register
//! file, which *can* see all sixteen.
//!
//! remu64 holds sixteen `YMM` registers in every mode — a consumer seeds them
//! through the API whatever the mode — so "not modified" is observable here
//! even though no 32-bit encoding could have put anything there.

use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait};

const CODE: u64 = 0x1000;

const VZEROUPPER: [u8; 3] = [0xC5, 0xF8, 0x77];
const VZEROALL: [u8; 3] = [0xC5, 0xFC, 0x77];

const YMMS: [Register; 16] = [
    Register::YMM0,
    Register::YMM1,
    Register::YMM2,
    Register::YMM3,
    Register::YMM4,
    Register::YMM5,
    Register::YMM6,
    Register::YMM7,
    Register::YMM8,
    Register::YMM9,
    Register::YMM10,
    Register::YMM11,
    Register::YMM12,
    Register::YMM13,
    Register::YMM14,
    Register::YMM15,
];

/// A distinct, non-zero payload in both halves of every register, so "left
/// alone", "upper half zeroed" and "zeroed" are three different answers.
fn seeded(mode: EngineMode) -> Engine<OwnedMemory> {
    let mut e = Engine::new(mode);
    e.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    for (i, reg) in YMMS.iter().enumerate() {
        e.ymm_write(*reg, payload(i));
    }
    e
}

fn payload(i: usize) -> [u128; 2] {
    let n = i as u128 + 1;
    [
        0x1111_2222_3333_4444_5555_6666_7777_8888 ^ (n << 100),
        0x9999_AAAA_BBBB_CCCC_DDDD_EEEE_FFFF_0000 ^ (n << 100),
    ]
}

fn run(e: &mut Engine<OwnedMemory>, insn: &[u8]) {
    e.memory.write(CODE, insn).unwrap();
    e.emu_start(CODE, CODE + insn.len() as u64, 0, 1)
        .expect("the encoding dispatches in this mode");
}

/// `VZEROUPPER` at Mode32: `YMM0`–`YMM7` keep their low halves and lose
/// their upper ones; `YMM8`–`YMM15` are untouched in both halves.
#[test]
fn vzeroupper_in_mode32_leaves_ymm8_to_ymm15_alone() {
    let mut e = seeded(EngineMode::Mode32);
    run(&mut e, &VZEROUPPER);
    for (i, reg) in YMMS.iter().enumerate() {
        let [lo, hi] = e.ymm_read(*reg);
        let [seed_lo, seed_hi] = payload(i);
        assert_eq!(
            lo, seed_lo,
            "vzeroupper (Mode32) changed the low half of {reg:?}"
        );
        if i < 8 {
            assert_eq!(hi, 0, "vzeroupper (Mode32) left the upper half of {reg:?}");
        } else {
            assert_eq!(
                hi, seed_hi,
                "vzeroupper (Mode32) zeroed the upper half of {reg:?}; the SDM says YMM8-YMM15 are not modified outside 64-bit mode"
            );
        }
    }
}

/// `VZEROALL` at Mode32: `YMM0`–`YMM7` are zero; `YMM8`–`YMM15` are untouched.
#[test]
fn vzeroall_in_mode32_leaves_ymm8_to_ymm15_alone() {
    let mut e = seeded(EngineMode::Mode32);
    run(&mut e, &VZEROALL);
    for (i, reg) in YMMS.iter().enumerate() {
        let got = e.ymm_read(*reg);
        if i < 8 {
            assert_eq!(got, [0, 0], "vzeroall (Mode32) left {reg:?} non-zero");
        } else {
            assert_eq!(
                got,
                payload(i),
                "vzeroall (Mode32) modified {reg:?}; the SDM says YMM8-YMM15 are not modified outside 64-bit mode"
            );
        }
    }
}

/// The 16-bit arm: the SDM's sentence is "outside 64-bit mode", not "in
/// 32-bit mode", and the engine's `vzero_register_count` folds `Mode16` into
/// the `Mode32` arm of one `match`. That fold is what this pins — a
/// three-arm rewrite that gave `Mode16` sixteen would be twin-invisible for
/// the same reason the Mode32 defect was, and no Mode16 oracle exists to
/// catch it. Same seed, same assertions as the two Mode32 tests; the engine
/// needs nothing extra to run a VEX encoding at `Mode16`.
#[test]
fn vzeroupper_and_vzeroall_in_mode16_leave_ymm8_to_ymm15_alone() {
    let mut e = seeded(EngineMode::Mode16);
    run(&mut e, &VZEROUPPER);
    for (i, reg) in YMMS.iter().enumerate() {
        let [lo, hi] = e.ymm_read(*reg);
        let [seed_lo, seed_hi] = payload(i);
        assert_eq!(
            lo, seed_lo,
            "vzeroupper (Mode16) changed the low half of {reg:?}"
        );
        if i < 8 {
            assert_eq!(hi, 0, "vzeroupper (Mode16) left the upper half of {reg:?}");
        } else {
            assert_eq!(
                hi, seed_hi,
                "vzeroupper (Mode16) zeroed the upper half of {reg:?}; the SDM says YMM8-YMM15 are not modified outside 64-bit mode"
            );
        }
    }
    let mut e = seeded(EngineMode::Mode16);
    run(&mut e, &VZEROALL);
    for (i, reg) in YMMS.iter().enumerate() {
        let got = e.ymm_read(*reg);
        if i < 8 {
            assert_eq!(got, [0, 0], "vzeroall (Mode16) left {reg:?} non-zero");
        } else {
            assert_eq!(
                got,
                payload(i),
                "vzeroall (Mode16) modified {reg:?}; the SDM says YMM8-YMM15 are not modified outside 64-bit mode"
            );
        }
    }
}

/// The 64-bit arm, as the control: all sixteen, so a fix that narrowed the
/// loop in every mode would be caught here rather than by a twin-covered
/// row's probe.
#[test]
fn vzeroupper_and_vzeroall_in_mode64_reach_all_sixteen() {
    let mut e = seeded(EngineMode::Mode64);
    run(&mut e, &VZEROUPPER);
    for (i, reg) in YMMS.iter().enumerate() {
        let [lo, hi] = e.ymm_read(*reg);
        assert_eq!(
            lo,
            payload(i)[0],
            "vzeroupper (Mode64) changed the low half of {reg:?}"
        );
        assert_eq!(hi, 0, "vzeroupper (Mode64) left the upper half of {reg:?}");
    }
    let mut e = seeded(EngineMode::Mode64);
    run(&mut e, &VZEROALL);
    for reg in YMMS {
        assert_eq!(
            e.ymm_read(reg),
            [0, 0],
            "vzeroall (Mode64) left {reg:?} non-zero"
        );
    }
}
