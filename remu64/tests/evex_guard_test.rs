//! EVEX encodings must not be executed as if they were VEX.
//!
//! # The bug, and why it was worth a guard
//!
//! remu64 dispatches on `Mnemonic`, and an EVEX encoding decodes to the same
//! mnemonic as its VEX sibling. `vaddps xmm0{k1}, xmm1, xmm2` therefore landed
//! on the 128-bit VEX handler and **ran to completion with `k1` ignored** —
//! writing all four lanes where merge-masking with `k1 = 0` requires the
//! destination to be left untouched. 561 of the 1,733 64-bit EVEX encodings
//! reached a handler that way (P1.5's measurement; P1.6 is this fix).
//!
//! A halt is honest, a wrong vector is not. The guard in
//! `src/engine/evex.rs` refuses per feature — see its module docs for the
//! design, the default-deny property, and the argument for letting a *plain*
//! EVEX encoding through.
//!
//! # Why this is hand-written and not an oracle case
//!
//! The project's rule is that an instruction is done when
//! `tests/differential/` covers it, and that hand-written tests are a last
//! resort because they share the implementation's blind spots. That rule does
//! not reach here: **the oracle cannot assemble EVEX at all today.** Every case
//! it runs is legacy- or VEX-encoded, its state generator has no notion of a
//! `k` register, an embedded broadcast or a rounding override, and its native
//! stub has nowhere to put them. `tests/vpxorq_test.rs` reached the same
//! conclusion and wrote its own AVX-512F stub for the same reason.
//!
//! There is also nothing here for a hardware oracle to compare *against*: this
//! file asserts that remu64 **refuses**, and no CPU has a "refuses" to check
//! against. The one case with a value to check — the unmasked EVEX form — is
//! checked against the arithmetic the VEX form is already oracle-verified to
//! produce, which is exactly the equivalence the guard's decision rests on.
//!
//! The encodings below are written as raw bytes rather than assembled, so that
//! what is pinned is the encoding P1.5 actually measured rather than whatever
//! an assembler picks today.

use remu64::error::EmulatorError;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE_BASE: u64 = 0x1000;

/// Four `1.0f32` lanes.
const ONES: u128 = 0x3F80_0000_3F80_0000_3F80_0000_3F80_0000;
/// Four `2.0f32` lanes.
const TWOS: u128 = 0x4000_0000_4000_0000_4000_0000_4000_0000;
/// Four `3.0f32` lanes — what `vaddps` of the two above must produce.
const THREES: u128 = 0x4040_0000_4040_0000_4040_0000_4040_0000;
/// A destination value that is not a plausible result of anything below, so
/// "the destination was left alone" is distinguishable from "the destination
/// happened to already hold the answer".
const POISON: u128 = 0xDEAD_BEEF_DEAD_BEEF_0BAD_F00D_0BAD_F00D;

/// Run one instruction with XMM0 = `dst`, XMM1/XMM2 = the sources and K1 = `k`.
fn run_xmm(code: &[u8], dst: u128, k: u64) -> (Result<(), EmulatorError>, u128) {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, code).unwrap();

    engine.cpu.try_write_xmm(Register::XMM0, dst).unwrap();
    engine.cpu.try_write_xmm(Register::XMM1, ONES).unwrap();
    engine.cpu.try_write_xmm(Register::XMM2, TWOS).unwrap();
    engine.reg_write(Register::K1, k);

    let r = engine.emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0);
    let out = engine.cpu.try_read_xmm(Register::XMM0).unwrap();
    (r, out)
}

/// Same, in 256 bits.
fn run_ymm(code: &[u8], dst: [u128; 2], k: u64) -> (Result<(), EmulatorError>, [u128; 2]) {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, code).unwrap();

    engine.cpu.try_write_ymm(Register::YMM0, dst).unwrap();
    engine
        .cpu
        .try_write_ymm(Register::YMM1, [ONES, ONES])
        .unwrap();
    engine
        .cpu
        .try_write_ymm(Register::YMM2, [TWOS, TWOS])
        .unwrap();
    engine.reg_write(Register::K1, k);

    let r = engine.emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0);
    let out = engine.cpu.try_read_ymm(Register::YMM0).unwrap();
    (r, out)
}

fn refusal_message(r: Result<(), EmulatorError>) -> String {
    match r {
        Ok(()) => panic!("instruction executed; it must have been refused"),
        Err(e) => e.to_string(),
    }
}

// ---------------------------------------------------------------------------
// The three measured encodings. Each executed before P1.6, with the mask
// ignored, and each must now be refused by a message that names the *opmask* —
// not the mnemonic, which is supported and would send a reader off to write a
// handler that already exists.
// ---------------------------------------------------------------------------

/// `vaddps xmm0{k1}, xmm1, xmm2` — EVEX.128, the encoding in P1.5's finding.
///
/// With `k1 = 0` and merge-masking, the SDM requires XMM0 to be left exactly as
/// it was. remu64 used to write `3.0f x4`; it must now refuse, and — because
/// the guard runs before any handler — leave the destination alone as a
/// side effect of never having started.
#[test]
fn masked_vaddps_xmm_is_refused_and_writes_nothing() {
    let code = [0x62, 0xF1, 0x74, 0x09, 0x58, 0xC2];
    let (r, out) = run_xmm(&code, POISON, 0);
    let msg = refusal_message(r);
    assert!(
        msg.contains("opmask"),
        "the refusal must name the opmask, not the mnemonic: {msg}"
    );
    assert_eq!(
        out, POISON,
        "a refused instruction must not have written the destination"
    );
}

/// The same with a *non-zero* mask, so the refusal is about the encoding
/// carrying a mask at all and not about the mask's value: a handler that
/// ignores `k1` is equally wrong when `k1 = 0b0011`, it just fails to show it
/// in two of the four lanes.
#[test]
fn masked_vaddps_xmm_is_refused_for_any_mask_value() {
    let code = [0x62, 0xF1, 0x74, 0x09, 0x58, 0xC2];
    let (r, out) = run_xmm(&code, POISON, 0b0011);
    assert!(refusal_message(r).contains("opmask"));
    assert_eq!(out, POISON);
}

/// `vaddps ymm0{k1}, ymm1, ymm2` — EVEX.256.
#[test]
fn masked_vaddps_ymm_is_refused_and_writes_nothing() {
    let code = [0x62, 0xF1, 0x74, 0x29, 0x58, 0xC2];
    let (r, out) = run_ymm(&code, [POISON, POISON], 0);
    let msg = refusal_message(r);
    assert!(
        msg.contains("opmask"),
        "the refusal must name the opmask: {msg}"
    );
    assert_eq!(out, [POISON, POISON]);
}

/// `vpaddd xmm0{k1}, xmm1, xmm2` — EVEX.128, the integer half of the finding.
#[test]
fn masked_vpaddd_xmm_is_refused_and_writes_nothing() {
    let code = [0x62, 0xF1, 0x75, 0x09, 0xFE, 0xC2];
    let (r, out) = run_xmm(&code, POISON, 0);
    let msg = refusal_message(r);
    assert!(
        msg.contains("opmask"),
        "the refusal must name the opmask: {msg}"
    );
    assert_eq!(out, POISON);
}

/// The refusal must not be `UnsupportedInstruction("Vaddps")`.
///
/// That message is a lie of exactly the kind this project cares about: VADDPS
/// is implemented, oracle-covered and fine. What remu64 cannot do is honour the
/// opmask on this encoding of it, and the error has to say so or the next
/// person reads the trace and writes a handler that is already there.
#[test]
fn the_refusal_names_the_feature_not_the_mnemonic() {
    let code = [0x62, 0xF1, 0x74, 0x09, 0x58, 0xC2];
    let msg = refusal_message(run_xmm(&code, POISON, 0).0);
    assert_ne!(msg, "Unsupported instruction: Vaddps");
    assert!(msg.contains("EVEX"), "{msg}");
    assert!(msg.contains("opmask"), "{msg}");
    // It may name the mnemonic for context, but the mnemonic must not be the
    // whole of what it blames.
    assert!(msg.len() > "Unsupported instruction: Vaddps".len());
}

// ---------------------------------------------------------------------------
// What must keep working.
// ---------------------------------------------------------------------------

/// `VPXORQ`'s opmask path is the one piece of AVX-512 remu64 genuinely models,
/// and `tests/vpxorq_test.rs` checks it against AVX-512F hardware. That file
/// skips on a host without AVX-512F, so it cannot be relied on to notice a
/// regression here; this asserts the emulator side deliberately, on any host.
///
/// `vpxorq xmm0{k1}, xmm1, xmm2` with `k1 = 0b01` and merge-masking: lane 0
/// gets the XOR, lane 1 keeps the old destination.
#[test]
fn vpxorq_opmask_still_works() {
    let code = [0x62, 0xF1, 0xF5, 0x09, 0xEF, 0xC2];

    let src1: u128 = 0x1111_1111_1111_1111_2222_2222_2222_2222;
    let src2: u128 = 0x0F0F_0F0F_0F0F_0F0F_00FF_00FF_00FF_00FF;

    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, &code).unwrap();
    engine.cpu.try_write_xmm(Register::XMM0, POISON).unwrap();
    engine.cpu.try_write_xmm(Register::XMM1, src1).unwrap();
    engine.cpu.try_write_xmm(Register::XMM2, src2).unwrap();
    engine.reg_write(Register::K1, 0b01);

    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .expect("VPXORQ models its opmask; the guard must let it through");

    let out = engine.cpu.try_read_xmm(Register::XMM0).unwrap();
    let xor = src1 ^ src2;
    let expected = (xor & u128::from(u64::MAX)) | (POISON & !u128::from(u64::MAX));
    assert_eq!(
        out, expected,
        "lane 0 must be the XOR and lane 1 must be merged from the old destination"
    );
}

/// The unmasked EVEX form runs, and produces the VEX answer.
///
/// This is the decision argued in `evex::allow_plain_evex`: with no opmask, no
/// broadcast, no embedded rounding and no ZMM operand, `EVEX.128 vaddps` is
/// bit-for-bit its VEX sibling over every value remu64 can hold. The two
/// encodings are run side by side here because the equivalence *is* the
/// argument — if they ever diverge, the decision is wrong, and this is where
/// that shows up.
#[test]
fn unmasked_evex_matches_its_vex_sibling() {
    // EVEX.128 vaddps xmm0, xmm1, xmm2
    let evex = [0x62, 0xF1, 0x74, 0x08, 0x58, 0xC2];
    // VEX.128  vaddps xmm0, xmm1, xmm2
    let vex = [0xC5, 0xF0, 0x58, 0xC2];

    let (r_evex, out_evex) = run_xmm(&evex, POISON, 0);
    r_evex.expect("a plain EVEX encoding carries nothing remu64 cannot model");
    let (r_vex, out_vex) = run_xmm(&vex, POISON, 0);
    r_vex.expect("the VEX sibling must still run");

    assert_eq!(out_evex, THREES, "EVEX.128 vaddps must compute 3.0f x4");
    assert_eq!(out_evex, out_vex, "the two encodings must not diverge");
}

/// The same for the 256-bit form, including the upper half.
#[test]
fn unmasked_evex_256_matches_its_vex_sibling() {
    // EVEX.256 vaddps ymm0, ymm1, ymm2
    let evex = [0x62, 0xF1, 0x74, 0x28, 0x58, 0xC2];
    // VEX.256  vaddps ymm0, ymm1, ymm2
    let vex = [0xC5, 0xF4, 0x58, 0xC2];

    let (r_evex, out_evex) = run_ymm(&evex, [POISON, POISON], 0);
    r_evex.expect("a plain EVEX.256 encoding must run");
    let (r_vex, out_vex) = run_ymm(&vex, [POISON, POISON], 0);
    r_vex.expect("the VEX sibling must still run");

    assert_eq!(out_evex, [THREES, THREES]);
    assert_eq!(out_evex, out_vex);
}

/// The same equivalence for a **three-source** family, which is a claim the
/// two-source cases above do not make.
///
/// `VFMADD213PS` reads its destination as well as writing it, so "the EVEX
/// encoding carries nothing the VEX handler cannot model" has one more operand
/// to be true of here than it does for `VADDPS`. It is worth a case of its own
/// because `isa_surface.expected` records 96 EVEX FMA encodings as `Executes`
/// and that classification counts a handler's *own error* as having run — so
/// an EVEX form that reached `execute_fma` and was turned away for having the
/// wrong operand count would look identical there to one that computed the
/// right answer.
///
/// `1.0 * POISON + 2.0` would be a value the destination could have held by
/// accident, so the destination carries the multiplicand: `2.0 * 1.0 + 2.0` in
/// the `213` order is `4.0`, which neither source holds.
#[test]
fn unmasked_evex_fma_matches_its_vex_sibling() {
    /// Four `4.0f32` lanes — `SRC2 * DEST + SRC3` with DEST = 2.0, SRC2 = 1.0
    /// and SRC3 = 2.0.
    const FOURS: u128 = 0x4080_0000_4080_0000_4080_0000_4080_0000;

    // EVEX.128 vfmadd213ps xmm0, xmm1, xmm2
    let evex = [0x62, 0xF2, 0x75, 0x08, 0xA8, 0xC2];
    // VEX.128  vfmadd213ps xmm0, xmm1, xmm2
    let vex = [0xC4, 0xE2, 0x71, 0xA8, 0xC2];

    let (r_evex, out_evex) = run_xmm(&evex, TWOS, 0);
    r_evex.expect("a plain EVEX.128 three-source encoding must run");
    let (r_vex, out_vex) = run_xmm(&vex, TWOS, 0);
    r_vex.expect("the VEX sibling must still run");

    assert_eq!(out_evex, FOURS, "EVEX.128 vfmadd213ps must compute 4.0f x4");
    assert_eq!(out_evex, out_vex, "the two encodings must not diverge");
}

// ---------------------------------------------------------------------------
// Default-deny, end to end.
// ---------------------------------------------------------------------------

/// A 512-bit operand is refused by a message that names the width.
///
/// P1.5 observed that ZMM was already refused, but by `convert_register`
/// happening to have no entry — an accident, and one a future edit to that
/// table could undo without anybody noticing. The guard now refuses it on
/// purpose and says why, so this test would fail if the refusal went back to
/// being incidental.
#[test]
fn zmm_operands_are_refused_deliberately() {
    // EVEX.512 vaddps zmm0, zmm1, zmm2 — no mask, so only the width refuses it.
    let code = [0x62, 0xF1, 0x74, 0x48, 0x58, 0xC2];
    let msg = refusal_message(run_xmm(&code, POISON, 0).0);
    assert!(
        msg.contains("ZMM"),
        "the refusal must name the width: {msg}"
    );
    assert!(!msg.contains("Unsupported register"), "{msg}");
}

/// `VPCMPEQB`'s EVEX mask-*destination* form is modelled — `execute_vpcmpeqb`
/// routes on the destination's register class precisely because iced gives the
/// VEX and EVEX forms one mnemonic — so the guard must let it through.
///
/// This is the case that proves the refusal is per *feature* and not per
/// handler: the same handler's **write-masked** form (`k1{k2}`) is refused in
/// the test below, because the handler writes the whole bitmap and never reads
/// `k2`.
#[test]
fn vpcmpeqb_mask_destination_still_works() {
    // vpcmpeqb k1, xmm1, xmm2
    let code = [0x62, 0xF1, 0x75, 0x08, 0x74, 0xCA];

    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, &code).unwrap();
    engine.cpu.try_write_xmm(Register::XMM1, ONES).unwrap();
    engine.cpu.try_write_xmm(Register::XMM2, TWOS).unwrap();
    engine.reg_write(Register::K1, 0xFFFF_FFFF);

    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .expect("the mask-destination form is modelled; the guard must allow it");

    // 1.0f is 3F 80 00 00 and 2.0f is 40 00 00 00, so within each dword the two
    // low bytes match and the two high ones do not: 0b0011 per dword.
    assert_eq!(engine.reg_read(Register::K1), 0x3333);
}

/// The other half of the same handler. `VPCMPEQB k1{k2}, xmm2, xmm3` must zero
/// every bit of `k1` that `k2` clears; `execute_vpcmpeqb` writes the bitmap
/// unconditionally, so this form is refused — by an error naming the write-mask
/// and *not* the mask destination, which is the part that works.
#[test]
fn vpcmpeqb_write_masked_form_is_refused() {
    // vpcmpeqb k1{k2}, xmm1, xmm2
    let code = [0x62, 0xF1, 0x75, 0x0A, 0x74, 0xCA];
    let msg = refusal_message(run_xmm(&code, POISON, 0).0);
    assert!(msg.contains("opmask"), "{msg}");
    assert!(
        !msg.contains("mask-register"),
        "the modelled half must not be blamed: {msg}"
    );
}

/// An EVEX compare writes a **mask register**, not the vector destination its
/// VEX sibling writes — same `Mnemonic::Vcmpps`, completely different
/// destination. This is the sharpest case for why mnemonic dispatch alone
/// cannot be trusted with EVEX, and it must be refused by name.
#[test]
fn evex_compare_to_a_mask_register_is_refused() {
    // vcmpps k1, xmm1, xmm2, 0
    let code = [0x62, 0xF1, 0x74, 0x08, 0xC2, 0xCA, 0x00];
    let msg = refusal_message(run_xmm(&code, POISON, 0).0);
    assert!(msg.contains("mask-register"), "{msg}");
}

/// The default-deny property, stated against a mnemonic that has **no dispatch
/// arm today** and is next in line to get one.
///
/// `Mnemonic::Vfmadd231ps` is P1.7's target. It is refused today because no arm
/// exists; the point of this test is that it will still be refused *in its
/// masked EVEX form* on the day an arm is added, because the guard runs before
/// the dispatch `match` and consults a separate opt-in table whose fall-through
/// is "models nothing". The unit tests in `src/engine/evex.rs` assert that
/// second half directly, on the guard rather than on the dispatch table, since
/// only they can see the table. Here we pin the end-to-end half: it is refused,
/// and once FMA lands this assertion must be *re-argued* rather than deleted.
#[test]
fn a_future_handlers_masked_evex_form_is_refused_today() {
    // vfmadd231ps xmm0{k1}, xmm1, xmm2 — EVEX.128
    let code = [0x62, 0xF2, 0x75, 0x09, 0xB8, 0xC2];
    let (r, out) = run_xmm(&code, POISON, 0);
    assert!(r.is_err(), "an unmodelled masked EVEX form must be refused");
    assert_eq!(out, POISON);
}
