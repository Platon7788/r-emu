//! AES-NI as fixed vectors, and the four questions the per-instruction oracle
//! cases cannot ask.
//!
//! `tests/differential/aes.rs` compares every encoding against this host, bit
//! for bit, over tens of thousands of random draws. That is the stronger check
//! and it is where correctness is decided. What it cannot do is *relate two
//! instructions to each other*: each case draws from its own name-derived
//! stream, so the `AESENC` case and the `AESENCLAST` case never see the same
//! inputs, and neither case can state the thing a reader most needs to know —
//! that those two are different functions and which step is the difference.
//! It also says nothing at all on a host without AES-NI, where it skips.
//!
//! So this file pins, deterministically and on any host:
//!
//! * **`AESENC` against `AESENCLAST` on byte-identical inputs**, and
//!   `AESDEC` against `AESDECLAST` likewise. A copy-paste between a pair is the
//!   likeliest mistake in this family — they differ in one boolean — and it is
//!   invisible to a roster that runs one of each and never compares them.
//! * **`imm8` beyond zero for `AESKEYGENASSIST`.** The immediate is the round
//!   constant; at zero it changes nothing, so a test that runs only zero passes
//!   against an implementation that discards the operand.
//! * **Differing lanes in a 256-bit operand.** `VAESENC ymm` must apply the
//!   round to each lane with *that lane's* key. The vector below holds unequal
//!   states and unequal keys, and pins both output lanes — and records what a
//!   lane-0 key broadcast would have produced instead, so the reader can see
//!   the draw separates them.
//! * **A non-zero upper lane before a write.** The legacy encodings must leave
//!   YMM bits 255:128 alone and the VEX ones must zero them; a destination
//!   entering at zero cannot tell those apart.
//!
//! Every expected value here was **measured on this project's build host**
//! before the implementation existed — assembled, executed, and printed — not
//! computed by a second reading of the manual. The inputs are
//! `s0 = 0f0e…0100`, `k0 = ffee…1100`, `s1 = s0 ^ 0x5a…5a` and
//! `k1 = k0 ^ 0xa5…a5`.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait};

const CODE: u64 = 0x1000;

/// The four inputs every vector below is built from. `s1`/`k1` exist so the
/// two halves of a 256-bit operand can disagree.
const S0: u128 = 0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100;
const K0: u128 = 0xffee_ddcc_bbaa_9988_7766_5544_3322_1100;
const S1: u128 = S0 ^ 0x5a5a_5a5a_5a5a_5a5a_5a5a_5a5a_5a5a_5a5a;
const K1: u128 = K0 ^ 0xa5a5_a5a5_a5a5_a5a5_a5a5_a5a5_a5a5_a5a5;

/// A recognisable non-zero value for the destination's upper 128 bits, so that
/// "preserved" and "zeroed" are different observations.
const UPPER_SEED: u128 = 0xdead_beef_cafe_f00d_0bad_c0de_5eed_1234;

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("64-bit assembler");
    f(&mut a).expect("assembles");
    a.assemble(CODE).expect("encodes")
}

/// Run `code` with the given YMM register values and return the engine.
///
/// The registers are written as full YMM pairs rather than as XMM values,
/// because half of what this file checks is what happened to the upper 128
/// bits, and an XMM write would leave that half at whatever it already was.
fn run(code: &[u8], regs: &[(Register, [u128; 2])]) -> Engine<impl MemoryTrait + use<>> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x2000, Permission::ALL).unwrap();
    engine.memory.write(CODE, code).unwrap();
    for (reg, value) in regs {
        engine.cpu.write_ymm(*reg, *value);
    }
    engine
        .emu_start(CODE, CODE + code.len() as u64, 0, 0)
        .unwrap();
    engine
}

/// The state in YMM0's low lane, the key in YMM1's, and nothing in the upper
/// halves that a 128-bit instruction has any business reading.
fn run_legacy_round(code: &[u8], state: u128, key: u128) -> u128 {
    let engine = run(
        code,
        &[
            (Register::YMM0, [state, UPPER_SEED]),
            (Register::YMM1, [key, 0]),
        ],
    );
    engine.cpu.read_xmm(Register::XMM0)
}

/// `AESENC` and `AESENCLAST` are not the same function, and the difference is
/// `MixColumns`.
///
/// Both are run on **byte-identical** inputs, which is the whole point: an
/// implementation that reached the same handler for both — the copy-paste this
/// family invites — produces two equal results here and passes any test that
/// checks them separately against nothing.
#[test]
fn aesenc_and_aesenclast_are_not_the_same_function() {
    let enc = run_legacy_round(&assemble(|a| a.aesenc(xmm0, xmm1)), S0, K0);
    let last = run_legacy_round(&assemble(|a| a.aesenclast(xmm0, xmm1)), S0, K0);

    assert_eq!(enc, 0xa3cf_41eb_daf7_4038_2655_3868_767e_7b6a);
    assert_eq!(last, 0xd481_a132_7edd_4eb8_0ccd_54b6_4545_7a63);
    assert_ne!(
        enc, last,
        "AESENCLAST omits MixColumns and AESENC does not, so on one state and \
         one key they must disagree"
    );
}

/// The same pairing for the decryption round.
///
/// `AESDEC`'s round key is XORed **after** `InvMixColumns`, which is where the
/// decrypt round stops being the mirror of the encrypt round — so these two
/// values also pin that the key is not folded in early.
#[test]
fn aesdec_and_aesdeclast_are_not_the_same_function() {
    let dec = run_legacy_round(&assemble(|a| a.aesdec(xmm0, xmm1)), S0, K0);
    let last = run_legacy_round(&assemble(|a| a.aesdeclast(xmm0, xmm1)), S0, K0);

    assert_eq!(dec, 0xae75_600a_0958_d69f_194f_4c6a_2fb4_b213);
    assert_eq!(last, 0x2a4b_9d4d_40c0_af37_e9b1_5c74_0b81_e252);
    assert_ne!(
        dec, last,
        "AESDECLAST omits InvMixColumns and AESDEC does not"
    );
}

/// `AESIMC` is `InvMixColumns` alone — no substitution, no row shift, no key.
///
/// Its source is the **second** operand and its destination is written without
/// being read, unlike the four rounds, so this is the one vector in the file
/// where a handler that took the source from the destination would show.
#[test]
fn aesimc_is_invmixcolumns_and_nothing_else() {
    let engine = run(
        &assemble(|a| a.aesimc(xmm0, xmm1)),
        &[(Register::YMM0, [0, UPPER_SEED]), (Register::YMM1, [S0, 0])],
    );
    assert_eq!(
        engine.cpu.read_xmm(Register::XMM0),
        0x0104_0306_0500_0702_090c_0b0e_0d08_0f0a
    );
}

/// `AESKEYGENASSIST`'s `imm8` is the round constant, and it reaches two of the
/// four result dwords.
///
/// The roster is six values and the assertion is in two parts, because either
/// alone is weak: the six results must equal what the hardware produced, **and**
/// the five non-zero constants must each differ from the `imm8 = 0` result. An
/// implementation that discarded the immediate would satisfy neither, but only
/// the second says out loud why `imm8 = 0` cannot be the whole roster — at zero
/// the XOR is the identity, so that one value tests the instruction with the
/// operand switched off.
#[test]
fn aeskeygenassist_uses_its_immediate_as_the_round_constant() {
    let expected: [(u32, u128); 6] = [
        (0x00, 0xfe76_abd7_76ab_d7fe_f2c5_6f6b_c56f_6bf2),
        (0x01, 0xfe76_abd6_76ab_d7fe_f2c5_6f6a_c56f_6bf2),
        (0x1b, 0xfe76_abcc_76ab_d7fe_f2c5_6f70_c56f_6bf2),
        (0x36, 0xfe76_abe1_76ab_d7fe_f2c5_6f5d_c56f_6bf2),
        (0x80, 0xfe76_ab57_76ab_d7fe_f2c5_6feb_c56f_6bf2),
        (0xff, 0xfe76_ab28_76ab_d7fe_f2c5_6f94_c56f_6bf2),
    ];

    let mut zero_result = None;
    for (imm, want) in expected {
        let engine = run(
            &assemble(|a| a.aeskeygenassist(xmm0, xmm1, imm)),
            &[(Register::YMM0, [0, UPPER_SEED]), (Register::YMM1, [S0, 0])],
        );
        let got = engine.cpu.read_xmm(Register::XMM0);
        assert_eq!(got, want, "aeskeygenassist imm8={imm:#04x}");
        match zero_result {
            None => zero_result = Some(got),
            Some(at_zero) => assert_ne!(
                got, at_zero,
                "imm8={imm:#04x} must not answer as imm8=0 does, or the round \
                 constant is being discarded"
            ),
        }
    }
}

/// `VAESENC ymm` is per-128-bit-lane, and each lane's round key comes from that
/// lane.
///
/// The two states differ and the two keys differ, which is what makes this a
/// test: on equal lanes an implementation that broadcast lane 0, or that used
/// lane 0's key for both, produces the identical answer. The third assertion
/// names the value such an implementation would have written, taken off the
/// same silicon.
#[test]
fn vaesenc_ymm_keeps_its_lanes_apart() {
    let engine = run(
        &assemble(|a| a.vaesenc(ymm0, ymm1, ymm2)),
        &[
            (Register::YMM0, [UPPER_SEED, UPPER_SEED]),
            (Register::YMM1, [S0, S1]),
            (Register::YMM2, [K0, K1]),
        ],
    );
    let result = engine.cpu.read_ymm(Register::YMM0);

    assert_eq!(result[0], 0xa3cf_41eb_daf7_4038_2655_3868_767e_7b6a);
    assert_eq!(result[1], 0x583f_b4c0_b754_78e6_7a70_c296_304f_8627);
    assert_ne!(
        result[1], result[0],
        "the two lanes were given different inputs, so equal outputs mean a broadcast"
    );
    assert_ne!(
        result[1], 0xfd9a_1165_12f1_dd43_dfd5_6733_95ea_2382,
        "that is what lane 1 would hold if its round key had come from lane 0"
    );
}

/// The legacy encodings preserve YMM bits 255:128; the VEX encodings zero them.
///
/// The destination's upper lane is seeded non-zero in both halves of this test,
/// which is the only reason either claim is observable — with a zero seed the
/// two rules produce the same sixteen bytes and the test would be comparing
/// zero against zero. This trap has appeared in five families on this branch's
/// predecessors.
#[test]
fn the_legacy_forms_preserve_the_upper_lane_and_the_vex_forms_zero_it() {
    let legacy = run(
        &assemble(|a| a.aesenc(xmm0, xmm1)),
        &[
            (Register::YMM0, [S0, UPPER_SEED]),
            (Register::YMM1, [K0, 0]),
        ],
    );
    let legacy = legacy.cpu.read_ymm(Register::YMM0);
    assert_eq!(legacy[0], 0xa3cf_41eb_daf7_4038_2655_3868_767e_7b6a);
    assert_eq!(
        legacy[1], UPPER_SEED,
        "a legacy SSE write leaves bits 255:128 exactly as they were"
    );

    let vex = run(
        &assemble(|a| a.vaesenc(xmm0, xmm1, xmm2)),
        &[
            (Register::YMM0, [0, UPPER_SEED]),
            (Register::YMM1, [S0, 0]),
            (Register::YMM2, [K0, 0]),
        ],
    );
    let vex = vex.cpu.read_ymm(Register::YMM0);
    assert_eq!(
        vex[0], legacy[0],
        "VEX.128 computes the same round the legacy form does"
    );
    assert_eq!(vex[1], 0, "a VEX.128 write zeroes bits 255:128");
}
