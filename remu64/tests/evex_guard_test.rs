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
//! an assembler picks today. The `EVEX.b` section at the end of the file also
//! *decodes* each of its encodings and asserts the feature the guard reads,
//! because `iced-x86`'s assembler will hand you a VEX encoding with the
//! feature silently discarded if you let it — see that section's header.

use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions, EncodingKind, Instruction, RoundingControl};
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

/// The default-deny property, stated against a mnemonic that now *does* have a
/// working dispatch arm.
///
/// `Mnemonic::Vfmadd231ps` was P1.10's target; FMA landed in commit `1f45081`
/// and `execute_fma` handles it. This test used to prove the nearly-free
/// property "a mnemonic with no handler is refused" — that argument no longer
/// applies. What it proves now is the strictly stronger claim the guard exists
/// for: the guard refuses this mnemonic's masked EVEX form *even though the
/// VEX form works*, because the guard runs before the dispatch `match` and
/// consults a separate opt-in table whose fall-through is "models nothing",
/// independent of whether a handler exists. The unit tests in
/// `src/engine/evex.rs` assert that half directly, on the guard rather than on
/// the dispatch table, since only they can see the table. Here we pin the
/// end-to-end half.
#[test]
fn a_working_handlers_masked_evex_form_is_refused_today() {
    // vfmadd231ps xmm0{k1}, xmm1, xmm2 — EVEX.128
    let code = [0x62, 0xF2, 0x75, 0x09, 0xB8, 0xC2];
    let (r, out) = run_xmm(&code, POISON, 0);
    assert!(r.is_err(), "an unmodelled masked EVEX form must be refused");
    assert_eq!(out, POISON);
}

// ---------------------------------------------------------------------------
// EVEX.b — the one prefix bit that spells three different features.
//
// `EVEX.b` means "embedded broadcast" on a memory operand, "embedded rounding
// control" on a register-form operand that has a rounding form, and
// "suppress-all-exceptions" on one that does not. `carried_features` reads all
// three off the decoder, and until this section existed **no test in the tree
// decoded an encoding that set any of them**: the mutation run recorded in
// `tests/mutants.recorded` turned each of the three `|=` lines into `&=` and
// the whole suite stayed green.
//
// That is not a cosmetic gap. At the broadcast line the accumulator may
// already hold `OPMASK`, and `&=` clears it — so a *masked broadcast* form
// would have come out of `carried_features` as "carries nothing", been waved
// through the guard, and landed on the VEX handler that ignores both. The
// exact silent wrong answer this module exists to prevent, in the module that
// exists to prevent it.
//
// # Why every case here asserts on the encoding before it asserts on remu64
//
// `iced-x86`'s `CodeAssembler` drops these features and emits the VEX form
// unless `set_prefer_vex(false)` is set first. Measured, this version:
//
//   * `vaddps xmm0{k1}, xmm1, xmm2`     -> `c5 f0 58 c2`, VEX, no mask
//   * `vaddss xmm0, xmm1, xmm2{rn-sae}` -> `c5 f2 58 c2`, VEX, no rounding
//   * `vcomiss xmm0, xmm1{sae}`         -> `c5 f8 2f c1`, VEX, no SAE
//
// A test written against whatever the assembler produced would therefore be a
// VEX test wearing an EVEX name: it would run a VEX encoding, watch `guard`
// return `Ok` at its first line, execute the instruction, and prove nothing.
// So each encoding below is pinned as bytes and then *decoded*, and the
// feature accessor the guard reads is asserted directly. A silently-VEX
// encoding fails `evex_carrying` before the guard is ever called.
// ---------------------------------------------------------------------------

/// A page for the broadcast source operand, away from the code page.
const DATA_BASE: u64 = 0x2000;

/// `vaddps xmm0, xmm1, dword bcst [rax]` — EVEX.128 with `EVEX.b` on a memory
/// operand, so one dword is replicated into all four lanes.
const BCST_VADDPS: [u8; 6] = [0x62, 0xF1, 0x74, 0x18, 0x58, 0x00];
/// The same with `{k1}` — the form the surviving mutant would have admitted,
/// because `&=` at the broadcast line clears the `OPMASK` bit already in the
/// accumulator.
const BCST_VADDPS_K1: [u8; 6] = [0x62, 0xF1, 0x74, 0x19, 0x58, 0x00];
/// `vaddss xmm0, xmm1, xmm2, {rn-sae}` — EVEX.LIG with `EVEX.b` on a register
/// operand: embedded rounding control, which overrides MXCSR.RC for this one
/// instruction.
const ER_VADDSS: [u8; 6] = [0x62, 0xF1, 0x76, 0x18, 0x58, 0xC2];
/// `vcomiss xmm0, xmm1, {sae}` — `EVEX.b` on a register operand of an
/// instruction that has no rounding form, which is suppress-all-exceptions.
const SAE_VCOMISS: [u8; 6] = [0x62, 0xF1, 0x7C, 0x18, 0x2F, 0xC1];

/// Decode `bytes` and prove they are the EVEX encoding the constant claims.
///
/// This is the check that stops any of the cases below from silently becoming
/// a VEX test; see the section header for how easily that happens.
fn evex_carrying(bytes: &[u8]) -> Instruction {
    let mut d = Decoder::with_ip(64, bytes, CODE_BASE, DecoderOptions::NONE);
    let inst = d.decode();
    assert_eq!(
        d.last_error(),
        iced_x86::DecoderError::None,
        "pinned encoding {bytes:02x?} did not decode"
    );
    assert_eq!(
        inst.encoding(),
        EncodingKind::EVEX,
        "{bytes:02x?} is not an EVEX encoding, so it cannot exercise the guard"
    );
    assert_eq!(inst.len(), bytes.len(), "trailing bytes in {bytes:02x?}");
    inst
}

/// Run one instruction with a data page at [`DATA_BASE`] holding four distinct
/// `f32` lanes and RAX pointing at it, so a broadcast source is addressable.
///
/// The four lanes differ deliberately: a handler that ignored `EVEX.b` would
/// read all sixteen bytes as a vector and use three lanes the architecture
/// says are not operands at all. Nothing here asserts on that value — the
/// point is that such a handler must never be reached — but it makes the wrong
/// answer a *different* answer rather than an accidentally equal one.
fn run_xmm_bcst(code: &[u8], dst: u128, k: u64) -> (Result<(), EmulatorError>, u128) {
    /// 2.0f, 5.0f, 9.0f, 17.0f — only the first is the broadcast operand.
    const LANES: u128 = 0x4188_0000_4110_0000_40A0_0000_4000_0000;

    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine
        .memory
        .map(DATA_BASE, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.memory.write(CODE_BASE, code).unwrap();
    engine
        .memory
        .write(DATA_BASE, &LANES.to_le_bytes())
        .unwrap();

    engine.cpu.try_write_xmm(Register::XMM0, dst).unwrap();
    engine.cpu.try_write_xmm(Register::XMM1, ONES).unwrap();
    engine.reg_write(Register::RAX, DATA_BASE);
    engine.reg_write(Register::K1, k);

    let r = engine.emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0);
    let out = engine.cpu.try_read_xmm(Register::XMM0).unwrap();
    (r, out)
}

/// Run one register-form instruction with XMM0 = `dst` and XMM1/XMM2 sourced,
/// with no data page: the two `EVEX.b`-on-a-register cases below name no
/// memory.
fn run_xmm_regform(code: &[u8], dst: u128) -> (Result<(), EmulatorError>, u128) {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, code).unwrap();

    engine.cpu.try_write_xmm(Register::XMM0, dst).unwrap();
    engine.cpu.try_write_xmm(Register::XMM1, ONES).unwrap();
    engine.cpu.try_write_xmm(Register::XMM2, TWOS).unwrap();

    let r = engine.emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0);
    let out = engine.cpu.try_read_xmm(Register::XMM0).unwrap();
    (r, out)
}

/// Embedded broadcast on a mnemonic that does not model it.
///
/// `VADDPS` is in the dispatch table and absent from `modelled_features`, so
/// the broadcast is the only thing there is to refuse and the message must
/// name it. Without the guard this reaches `execute_vaddps`, which reads the
/// operand as a full 128-bit vector and computes three lanes out of bytes the
/// architecture says are not operands at all.
#[test]
fn embedded_broadcast_is_refused_naming_the_broadcast() {
    let inst = evex_carrying(&BCST_VADDPS);
    assert!(
        inst.is_broadcast(),
        "this case is worthless unless EVEX.b is actually set"
    );
    assert_eq!(inst.op_mask(), iced_x86::Register::None);

    let (r, out) = run_xmm_bcst(&BCST_VADDPS, POISON, 0);
    let msg = refusal_message(r);
    assert!(
        msg.contains("broadcast"),
        "the refusal must name the broadcast: {msg}"
    );
    assert_eq!(
        out, POISON,
        "a refused instruction must not have written the destination"
    );
}

/// The masked broadcast: the form the surviving mutant would have admitted.
///
/// `carried_features` accumulates, so by the time it reaches the broadcast
/// line `f` already holds `OPMASK`. Replacing `|=` with `&=` there does not
/// merely lose the broadcast bit — it clears the opmask bit too, leaving an
/// empty set, and `guard` then waves the encoding through to a handler that
/// honours neither. Both features must be named.
#[test]
fn masked_embedded_broadcast_is_refused_naming_both_features() {
    let inst = evex_carrying(&BCST_VADDPS_K1);
    assert!(inst.is_broadcast(), "EVEX.b must be set");
    assert_eq!(
        inst.op_mask(),
        iced_x86::Register::K1,
        "EVEX.aaa must select k1, or this is not the masked form"
    );

    let (r, out) = run_xmm_bcst(&BCST_VADDPS_K1, POISON, 0);
    let msg = refusal_message(r);
    assert!(
        msg.contains("broadcast"),
        "the refusal must name the broadcast: {msg}"
    );
    assert!(
        msg.contains("opmask"),
        "the refusal must name the opmask as well: {msg}"
    );
    assert_eq!(out, POISON);
}

/// Embedded rounding control.
///
/// `{rn-sae}` overrides MXCSR.RC for this instruction alone. `execute_vaddss`
/// rounds the way the engine's ordinary scalar path rounds and has no way of
/// being told otherwise, so the encoding has to be refused rather than rounded
/// under whatever MXCSR happens to hold.
#[test]
fn embedded_rounding_is_refused_naming_the_rounding() {
    let inst = evex_carrying(&ER_VADDSS);
    assert_eq!(
        inst.rounding_control(),
        RoundingControl::RoundToNearest,
        "this case is worthless unless embedded rounding is actually set"
    );

    let (r, out) = run_xmm_regform(&ER_VADDSS, POISON);
    let msg = refusal_message(r);
    assert!(
        msg.contains("rounding"),
        "the refusal must name the embedded rounding: {msg}"
    );
    assert_eq!(
        out, POISON,
        "a refused instruction must not have written the destination"
    );
}

/// Suppress-all-exceptions, without embedded rounding.
///
/// iced reports the two separately — `rounding_control()` is `None` here while
/// `suppress_all_exceptions()` is true — so this is a different line of
/// `carried_features` from the one above and needs a case of its own.
/// `VCOMISS` has no rounding form, so `EVEX.b` on its register operand can
/// only mean SAE; `execute_comiss` sets EFLAGS from a comparison whose
/// exception behaviour this encoding is asking to change.
#[test]
fn suppress_all_exceptions_is_refused_naming_it() {
    let inst = evex_carrying(&SAE_VCOMISS);
    assert!(
        inst.suppress_all_exceptions(),
        "this case is worthless unless SAE is actually set"
    );
    assert_eq!(
        inst.rounding_control(),
        RoundingControl::None,
        "SAE must be the only thing EVEX.b means here, or this duplicates the case above"
    );

    let msg = refusal_message(run_xmm_regform(&SAE_VCOMISS, POISON).0);
    assert!(
        msg.contains("suppress-all-exceptions"),
        "the refusal must name suppress-all-exceptions: {msg}"
    );
}

/// The four encodings above are what an assembler emits for those source
/// forms — and `set_prefer_vex(false)` is what it takes to get them.
///
/// This is the trap named in the section header, pinned. The bytes are written
/// out by hand above so that what the suite runs is a fixed encoding rather
/// than whatever `iced-x86` picks this version; this case checks that the two
/// agree, so a hand-written byte that is subtly not the instruction its comment
/// names cannot sit there unnoticed.
#[test]
fn the_pinned_bytes_are_the_evex_forms_they_claim_to_be() {
    fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
        let mut a = CodeAssembler::new(64).expect("assembler init");
        // Without this the two register-form cases below come out VEX, with
        // the embedded rounding and the SAE silently discarded.
        a.set_prefer_vex(false);
        f(&mut a).expect("assemble");
        a.assemble(CODE_BASE).expect("encode")
    }

    assert_eq!(
        assemble(|a| a.vaddps(xmm0, xmm1, dword_bcst(rax))),
        BCST_VADDPS
    );
    assert_eq!(
        assemble(|a| a.vaddps(xmm0.k1(), xmm1, dword_bcst(rax))),
        BCST_VADDPS_K1
    );
    assert_eq!(assemble(|a| a.vaddss(xmm0, xmm1, xmm2.rn_sae())), ER_VADDSS);
    assert_eq!(assemble(|a| a.vcomiss(xmm0, xmm1.sae())), SAE_VCOMISS);
}

// ---------------------------------------------------------------------------
// The second operand shape: an EVEX shift-by-immediate whose source is memory
// ---------------------------------------------------------------------------
//
// `tests/isa_surface.rs`'s SHAPE section built every claimed dual-shaped
// encoding a second time with its `r/m` slot as memory and found twenty EVEX
// shift-by-immediate encodings refusing it: `execute_vex_shift` and
// `execute_vex_byte_shift` read the source with
// `convert_register(inst.op_register(1))`, which is `Register::None` for a
// memory operand. EVEX is the only encoding that can reach it — the legacy and
// VEX shift-by-imm8 forms put their *destination* in `r/m` and the source in
// `vvvv`, so `VEX_Vpsrlw_xmm_xmm_imm8` has no memory shape to have a bug in.
//
// The handler now reads that slot through `read_vector_source`, and the memory
// form is compared against hardware by `differential/evex_forms.rs`'s
// `MEM_SOURCE_ROSTER`. Those rows need an AVX-512VL/BW host, and this file's
// whole reason for existing is that some EVEX claims have to be checkable on a
// host that has neither — so the check here is the same equivalence the guard
// itself rests on, one operand shape further along: for each of the twenty,
//
//     EVEX <dst>, [rax], imm  ==  EVEX <dst>, <src>, imm  ==  VEX <dst>, <src>, imm
//
// with the same bits in memory and in the register. The VEX register form on the
// right is compared against silicon by `differential/avx.rs`'s `vpsrlw`,
// `vpslldq` and siblings, so agreeing with it is not a claim about remu64 alone.

use iced_x86::{Code, Encoder, OpKind, Register as IcedReg};

// The memory-shape source is planted at [`DATA_BASE`], the same page the
// broadcast section above addresses and for the same reason: away from the code.

/// The twenty encodings, each with the VEX register form of the same operation
/// and whether it is 256-bit.
///
/// Written out rather than derived: this is a *record* of the twenty rows the
/// SHAPE section named, and pairing each with its VEX sibling is a claim about
/// which two encodings compute the same thing that no predicate over iced's
/// tables makes for you.
const SHIFT_SHAPES: &[(Code, Code, bool)] = &[
    (
        Code::EVEX_Vpsllw_xmm_k1z_xmmm128_imm8,
        Code::VEX_Vpsllw_xmm_xmm_imm8,
        false,
    ),
    (
        Code::EVEX_Vpsllw_ymm_k1z_ymmm256_imm8,
        Code::VEX_Vpsllw_ymm_ymm_imm8,
        true,
    ),
    (
        Code::EVEX_Vpsraw_xmm_k1z_xmmm128_imm8,
        Code::VEX_Vpsraw_xmm_xmm_imm8,
        false,
    ),
    (
        Code::EVEX_Vpsraw_ymm_k1z_ymmm256_imm8,
        Code::VEX_Vpsraw_ymm_ymm_imm8,
        true,
    ),
    (
        Code::EVEX_Vpsrlw_xmm_k1z_xmmm128_imm8,
        Code::VEX_Vpsrlw_xmm_xmm_imm8,
        false,
    ),
    (
        Code::EVEX_Vpsrlw_ymm_k1z_ymmm256_imm8,
        Code::VEX_Vpsrlw_ymm_ymm_imm8,
        true,
    ),
    (
        Code::EVEX_Vpslld_xmm_k1z_xmmm128b32_imm8,
        Code::VEX_Vpslld_xmm_xmm_imm8,
        false,
    ),
    (
        Code::EVEX_Vpslld_ymm_k1z_ymmm256b32_imm8,
        Code::VEX_Vpslld_ymm_ymm_imm8,
        true,
    ),
    (
        Code::EVEX_Vpsrad_xmm_k1z_xmmm128b32_imm8,
        Code::VEX_Vpsrad_xmm_xmm_imm8,
        false,
    ),
    (
        Code::EVEX_Vpsrad_ymm_k1z_ymmm256b32_imm8,
        Code::VEX_Vpsrad_ymm_ymm_imm8,
        true,
    ),
    (
        Code::EVEX_Vpsrld_xmm_k1z_xmmm128b32_imm8,
        Code::VEX_Vpsrld_xmm_xmm_imm8,
        false,
    ),
    (
        Code::EVEX_Vpsrld_ymm_k1z_ymmm256b32_imm8,
        Code::VEX_Vpsrld_ymm_ymm_imm8,
        true,
    ),
    (
        Code::EVEX_Vpsllq_xmm_k1z_xmmm128b64_imm8,
        Code::VEX_Vpsllq_xmm_xmm_imm8,
        false,
    ),
    (
        Code::EVEX_Vpsllq_ymm_k1z_ymmm256b64_imm8,
        Code::VEX_Vpsllq_ymm_ymm_imm8,
        true,
    ),
    (
        Code::EVEX_Vpsrlq_xmm_k1z_xmmm128b64_imm8,
        Code::VEX_Vpsrlq_xmm_xmm_imm8,
        false,
    ),
    (
        Code::EVEX_Vpsrlq_ymm_k1z_ymmm256b64_imm8,
        Code::VEX_Vpsrlq_ymm_ymm_imm8,
        true,
    ),
    (
        Code::EVEX_Vpslldq_xmm_xmmm128_imm8,
        Code::VEX_Vpslldq_xmm_xmm_imm8,
        false,
    ),
    (
        Code::EVEX_Vpslldq_ymm_ymmm256_imm8,
        Code::VEX_Vpslldq_ymm_ymm_imm8,
        true,
    ),
    (
        Code::EVEX_Vpsrldq_xmm_xmmm128_imm8,
        Code::VEX_Vpsrldq_xmm_xmm_imm8,
        false,
    ),
    (
        Code::EVEX_Vpsrldq_ymm_ymmm256_imm8,
        Code::VEX_Vpsrldq_ymm_ymm_imm8,
        true,
    ),
];

/// Which shape of the source operand to build.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SrcShape {
    /// `XMM1`/`YMM1`, the shape everything before this fix could reach.
    Reg,
    /// `[rax]`, pointing at [`DATA_BASE`].
    Mem,
}

/// Assemble one shift-by-imm8: destination `XMM0`/`YMM0` in `vvvv`, the source
/// in the `r/m` slot as `shape` says, the count as imm8.
///
/// Built from the `Code` through `Encoder` rather than through `CodeAssembler`
/// for the reason the section above
/// [`the_pinned_bytes_are_the_evex_forms_they_claim_to_be`] gives: an assembler
/// asked for a shift by immediate emits the VEX form, and an EVEX row that came
/// out VEX would test the register path twice.
fn shift_bytes(code: Code, wide: bool, shape: SrcShape, imm: u8) -> Vec<u8> {
    let mut inst = Instruction::default();
    inst.set_code(code);
    inst.set_op_kind(0, OpKind::Register);
    inst.set_op_register(0, if wide { IcedReg::YMM0 } else { IcedReg::XMM0 });
    match shape {
        SrcShape::Reg => {
            inst.set_op_kind(1, OpKind::Register);
            inst.set_op_register(1, if wide { IcedReg::YMM1 } else { IcedReg::XMM1 });
        }
        SrcShape::Mem => {
            inst.set_op_kind(1, OpKind::Memory);
            inst.set_memory_base(IcedReg::RAX);
            inst.set_memory_index(IcedReg::None);
            inst.set_memory_index_scale(1);
            inst.set_memory_displ_size(0);
            inst.set_memory_displacement64(0);
        }
    }
    inst.set_op_kind(2, OpKind::Immediate8);
    inst.set_immediate8(imm);

    let mut encoder = Encoder::new(64);
    encoder
        .encode(&inst, CODE_BASE)
        .unwrap_or_else(|e| panic!("encoding {code:?} {shape:?}: {e}"));
    encoder.take_buffer()
}

/// Run one of those with `src` in `YMM1`, in `[rax]`, and in both.
///
/// Both places every time, so the register shape and the memory shape are handed
/// state that differs in nothing at all — the instruction under test is the only
/// thing that decides which of the two it reads.
fn run_shift(code: &[u8], src: [u128; 2]) -> (Result<(), EmulatorError>, [u128; 2]) {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine
        .memory
        .map(DATA_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, code).unwrap();
    engine
        .memory
        .write(DATA_BASE, &src[0].to_le_bytes())
        .unwrap();
    engine
        .memory
        .write(DATA_BASE + 16, &src[1].to_le_bytes())
        .unwrap();

    engine
        .cpu
        .try_write_ymm(Register::YMM0, [POISON, POISON])
        .unwrap();
    engine.cpu.try_write_ymm(Register::YMM1, src).unwrap();
    engine.reg_write(Register::RAX, DATA_BASE);

    let r = engine.emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0);
    let out = engine.cpu.try_read_ymm(Register::YMM0).unwrap();
    (r, out)
}

/// The source vectors the sweep below uses.
///
/// Chosen so that every shift in the family moves something visible: a value
/// whose every lane has its top bit set (so `VPSRAW`/`VPSRAD` differ from
/// `VPSRLW`/`VPSRLD`), one with a single bit per lane, one whose bytes are all
/// distinct (so a byte shift that moved the wrong distance is not hidden by
/// repetition), all-ones, and one value in the low half only (so a 256-bit form
/// that leaked across the 128-bit lane boundary — which no shift in this family
/// may do — shows up as the high half gaining bits).
const SHIFT_SOURCES: &[[u128; 2]] = &[
    [
        0x8000_8001_8002_8003_8004_8005_8006_8007,
        0xF000_0F00_00F0_000F_1234_5678_9ABC_DEF0,
    ],
    [
        0x0001_0002_0004_0008_0010_0020_0040_0080,
        0x0100_0200_0400_0800_1000_2000_4000_8000,
    ],
    [
        0x000F_0E0D_0C0B_0A09_0807_0605_0403_0201,
        0x1F1E_1D1C_1B1A_1918_1716_1514_1312_1110,
    ],
    [u128::MAX, u128::MAX],
    [0xDEAD_BEEF_FEED_FACE_0BAD_C0DE_1337_D00D, 0],
];

/// The counts. `0` is the identity, the middle ones are inside every lane width
/// in the family, and `16`, `17`, `63`, `64` and `255` are at or past the
/// saturation point of at least one member — a byte shift zeroes its lane at
/// 16, a word shift at 16, a dword shift at 32, a quadword shift at 64.
const SHIFT_COUNTS: &[u8] = &[0, 1, 3, 7, 8, 15, 16, 17, 31, 32, 63, 64, 255];

/// A memory source computes what the register source computes, for all twenty.
///
/// This is the fix for the SHAPE section's forty `Runs -> Refuses` lines, stated
/// as the equivalence rather than as "it no longer errors": an arm that read the
/// wrong width from memory, or computed the address wrong, or dropped the upper
/// 128 bits would all still stop returning `UnsupportedInstruction` and would
/// all still be wrong.
#[test]
fn an_evex_shift_by_immediate_reads_its_memory_source() {
    let mut failures = Vec::new();
    for &(evex, vex, wide) in SHIFT_SHAPES {
        for &src in SHIFT_SOURCES {
            for &imm in SHIFT_COUNTS {
                let mem = shift_bytes(evex, wide, SrcShape::Mem, imm);
                let reg = shift_bytes(evex, wide, SrcShape::Reg, imm);
                let sibling = shift_bytes(vex, wide, SrcShape::Reg, imm);

                let (r_mem, out_mem) = run_shift(&mem, src);
                if let Err(e) = r_mem {
                    failures.push(format!("  {evex:?} imm={imm}: memory shape refused: {e}"));
                    continue;
                }
                let (r_reg, out_reg) = run_shift(&reg, src);
                r_reg.expect("the register shape has always worked");
                let (r_vex, out_vex) = run_shift(&sibling, src);
                r_vex.expect("the VEX sibling must still run");

                // A 128-bit form must leave the upper half zeroed, which is what
                // makes comparing all 256 bits meaningful rather than comparing
                // two copies of the same untouched poison.
                if !wide && out_mem[1] != 0 {
                    failures.push(format!(
                        "  {evex:?} imm={imm}: the 128-bit memory shape left \
                         {:#034x} in bits 255:128 instead of zeroing them",
                        out_mem[1]
                    ));
                }
                if out_mem != out_reg {
                    failures.push(format!(
                        "  {evex:?} imm={imm} src={src:#034x?}: memory shape gave \
                         {out_mem:#034x?}, register shape gave {out_reg:#034x?}"
                    ));
                }
                if out_mem != out_vex {
                    failures.push(format!(
                        "  {evex:?} imm={imm} src={src:#034x?}: memory shape gave \
                         {out_mem:#034x?}, {vex:?} gave {out_vex:#034x?}"
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "\n{} shift shape disagreement(s):\n{}\n",
        failures.len(),
        failures.join("\n")
    );
}

/// The sweep above really does run a memory operand, and really does run EVEX.
///
/// Without this, `shift_bytes` quietly building the register shape for both arms
/// would make every comparison above trivially true — the identical failure mode
/// `differential/evex_forms.rs` guards against with
/// `every_memory_shape_row_addresses_memory`, and the reason that file's own
/// assembly check exists.
#[test]
fn the_shift_shape_sweep_builds_the_encodings_it_names() {
    assert_eq!(
        SHIFT_SHAPES.len(),
        20,
        "the SHAPE section named twenty encodings"
    );
    for &(evex, vex, wide) in SHIFT_SHAPES {
        for (shape, want_mem) in [(SrcShape::Reg, false), (SrcShape::Mem, true)] {
            let bytes = shift_bytes(evex, wide, shape, 3);
            assert_eq!(
                bytes.first(),
                Some(&0x62),
                "{evex:?} {shape:?} does not begin with the EVEX prefix"
            );
            let inst = evex_carrying(&bytes);
            assert_eq!(inst.code(), evex, "{evex:?} {shape:?} decodes wrong");
            let has_mem = (0..inst.op_count()).any(|i| inst.op_kind(i) == OpKind::Memory);
            assert_eq!(
                has_mem, want_mem,
                "{evex:?} {shape:?} addresses memory: {has_mem}"
            );
            assert!(
                !inst.has_op_mask()
                    && !inst.zeroing_masking()
                    && !inst.is_broadcast()
                    && inst.rounding_control() == RoundingControl::None,
                "{evex:?} {shape:?} carries an EVEX feature the guard refuses, so \
                 this sweep would be measuring the refusal and not the shift"
            );
        }
        let sibling = shift_bytes(vex, wide, SrcShape::Reg, 3);
        let mut decoder = Decoder::with_ip(64, &sibling, CODE_BASE, DecoderOptions::NONE);
        let inst = decoder.decode();
        assert_eq!(inst.code(), vex, "the VEX sibling decodes wrong");
        assert_eq!(
            inst.encoding(),
            EncodingKind::VEX,
            "{vex:?} must be the VEX encoding, not a second EVEX one"
        );
    }
}
