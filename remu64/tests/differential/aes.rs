//! AES-NI against the hardware: the six primitives, legacy, VEX.128 and
//! VEX.256.
//!
//! A file of its own for the same reason `clmul.rs` has one: this family is
//! gated on two host feature bits nothing else in the suite needs — `AES` for
//! the legacy and VEX.128 encodings, and the separate `VAES` for the 256-bit
//! rounds — and a machine can genuinely have the first and not the second.
//!
//! # What this host said, before any of it was written
//!
//! `CPUID.(01H):ECX` bit 25 and `CPUID.(07H,0):ECX` bit 9 both read 1 here, and
//! the second was confirmed by *execution* rather than inferred from the first:
//! a real `vaesenc ymm0, ymm1, ymm2` was assembled and run with **unequal
//! 128-bit lanes**, and answered with unequal lanes whose low half equalled the
//! legacy `AESENC` of the same inputs. So the 256-bit half of the family is in
//! scope, `CPUID.(07H,0):ECX` bit 9 is set, and every encoding below is
//! oracle-covered; none of it is a handler behind a bit that cannot be proved.
//!
//! Then the whole model — S-box, both row shifts, both column mixes, both round
//! compositions, `AESIMC` and `AESKEYGENASSIST` at six `imm8` values — was
//! checked against this host's silicon **before** it was written into the
//! engine: 22,000 comparisons, zero disagreements.
//!
//! # What each part of the roster exists to separate
//!
//! The transformations are table-driven and a wrong S-box entry diverges on the
//! first draw that touches it. Everything below is aimed at the round structure
//! and the operand order instead, where a wrong answer looks like a cipher:
//!
//! * **`AESENC` against `AESENCLAST`, and `AESDEC` against `AESDECLAST`.** The
//!   `*LAST` forms omit the column mix and differ in nothing else, so a
//!   copy-paste between the two is the likeliest mistake in the family. Each
//!   pair is assembled in the *same batch* here, and
//!   `tests/aes_test.rs::aesenc_and_aesenclast_are_not_the_same_function` runs
//!   the pair on byte-identical inputs and asserts they disagree — which is the
//!   check no per-instruction comparison can make, because each case here draws
//!   from its own name-derived stream.
//! * **`imm8` beyond zero for `AESKEYGENASSIST`.** The immediate is the round
//!   constant and it is XORed into two of the four result dwords, so at
//!   `imm8 = 0` it changes nothing at all: a roster of zero alone passes
//!   against an implementation that discards the operand. [`RCONS`] runs six
//!   values, four of them with high bits set.
//! * **Differing lanes in a 256-bit operand.** `gen_state` draws each
//!   register's upper half from its own call, so the two 128-bit lanes of every
//!   YMM operand hold unrelated values on essentially every iteration. An
//!   implementation that broadcast lane 0's result, or took both lanes' round
//!   key from lane 0, diverges immediately.
//! * **A non-zero upper lane before a VEX write.** Every case here is
//!   `.wide()`, so the destination's YMM upper half is seeded from its own draw
//!   and compared afterwards. That is what makes "the legacy forms preserve
//!   bits 255:128 and the VEX forms zero them" a comparison instead of zero
//!   against zero — the trap that has now appeared in five families on this
//!   branch's predecessors.
//!
//! And one thing this roster deliberately does **not** claim to separate:
//! `SubBytes` and `ShiftRows` commute, in both directions, because one permutes
//! the sixteen byte positions and the other applies the same map to each byte.
//! Measured on this host — `ShiftRows`-then-`SubBytes` and the reverse answered
//! identically on every draw — so swapping those two is not a mistake, and no
//! input exists that would show it. The orders that *are* observable are the
//! column mix's position and the round key's, and `aes.rs` in the engine says
//! so where it composes them.
//!
//! # Coverage
//!
//! Legacy: `AESENC`, `AESENCLAST`, `AESDEC`, `AESDECLAST`, `AESIMC` and
//! `AESKEYGENASSIST`, each in its register and `m128` form. VEX.128: the same
//! six. VEX.256: `VAESENC`, `VAESENCLAST`, `VAESDEC` and `VAESDECLAST`, in
//! their register and `m256` forms — which is every 256-bit encoding there is,
//! since `VAESIMC` and `VAESKEYGENASSIST` have no `ymm` form at all.
//!
//! Not covered: the EVEX forms. Unmasked `EVEX.128/256` runs through the same
//! VEX handler by `src/engine/evex.rs`'s standing policy and the ZMM forms are
//! refused before dispatch; the oracle's stub transfers 256 bits, so it has no
//! way to compare a 512-bit result even on a host that could run one.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::{Case, X87_SRC_B, asm};

/// The `imm8` roster `AESKEYGENASSIST` runs, and why each value is in it.
///
/// * `0x00` — the round constant that changes nothing. On its own it tests the
///   instruction with the operand switched off, which is exactly why it cannot
///   be the whole roster.
/// * `0x01` — the first real RCON, and the smallest value that separates a
///   used immediate from a discarded one.
/// * `0x1B`, `0x36` — the two RCON values a real AES-128 key schedule reaches
///   after the polynomial wraps, so they are what shipped code actually passes.
/// * `0x80`, `0xFF` — the high bits set. The immediate is zero-extended to 32
///   bits and XORed in, so these land in bits 7:0 of two dwords like any other
///   value; running them is what shows the extension is zero-extension and that
///   no bit of the immediate is treated as a selector.
const RCONS: [u32; 6] = [0x00, 0x01, 0x1B, 0x36, 0x80, 0xFF];

/// How many of this binary's AES tests skipped for lack of the host feature.
/// See `AVX_SKIPPED` in `avx.rs`, whose reasoning this mirrors.
static AES_SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether this host can execute the 128-bit AES rounds at all.
fn host_has_aes() -> bool {
    aes_check(
        std::arch::is_x86_feature_detected!("aes"),
        std::env::var("REMU64_REQUIRE_AES").as_deref() == Ok("1"),
        "AES",
        "REMU64_REQUIRE_AES",
    )
}

/// Whether this host can execute the **256-bit** rounds. A separate CPUID bit
/// from the one above, and a separate question: parts exist with AES-NI and
/// without this.
fn host_has_vaes() -> bool {
    aes_check(
        std::arch::is_x86_feature_detected!("vaes"),
        std::env::var("REMU64_REQUIRE_VAES").as_deref() == Ok("1"),
        "VAES",
        "REMU64_REQUIRE_VAES",
    )
}

/// The decision behind both of the above, taking its inputs as arguments so
/// the strict-mode panic path can be exercised on a host that has the feature
/// — there is otherwise no way to prove that path works. See `avx_check` in
/// `avx.rs`, whose shape this follows exactly.
fn aes_check(present: bool, strict: bool, feature: &str, var: &str) -> bool {
    if present {
        return true;
    }
    AES_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if strict {
        panic!(
            "{var}=1 but this host reports no {feature} support: the AES comparisons \
             in this test did not run, so it verified nothing"
        );
    }
    eprintln!("skipping: this host has no {feature}, so those cases cannot run");
    false
}

#[cfg(test)]
mod aes_check_tests {
    use super::*;

    /// The path a host without the feature would take with the opt-in set.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = AES_SKIPPED.load(std::sync::atomic::Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| aes_check(false, true, "AES", "REMU64_X"));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            AES_SKIPPED.load(std::sync::atomic::Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no feature, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!aes_check(false, false, "AES", "REMU64_X"));
    }

    /// The opt-in must never fire when the feature is actually present.
    #[test]
    fn present_short_circuits_before_the_strict_check() {
        assert!(aes_check(true, true, "AES", "REMU64_X"));
    }
}

/// An AES case: byte lanes, because every transformation in the family is
/// defined over the sixteen state bytes and a divergence report should name the
/// byte that moved.
///
/// `.wide()` in every instance, and not because of the operand width — the
/// legacy and VEX.128 cases are 128-bit instructions and still take it. It is
/// what makes "the legacy forms preserve bits 255:128, the VEX forms zero them"
/// an observable difference instead of a comparison of zero against zero.
fn aes_case(name: impl Into<String>, insn: Vec<u8>) -> Case {
    Case::packed(name, 8, insn).wide()
}

/// Every case in this file needs AVX on top of its own feature bit, because
/// `.wide()`'s state transfer is itself a `VMOVUPS` on YMM — so the batch goes
/// through `avx.rs`'s `run`, which owns that gate, exactly as `clmul.rs` does.
fn run(cases: Vec<Case>) {
    crate::avx::run(cases);
}

// ---------------------------------------------------------------------------
// The legacy encodings. `.wide()` here is proving the *opposite* rule from the
// VEX cases below: a legacy SSE write must leave bits 255:128 of the
// destination's YMM register exactly as the stub loaded them.
//
// The four rounds are in one batch on purpose. `AESENCLAST` differs from
// `AESENC` in one boolean and `AESDECLAST` from `AESDEC` in the same one, so
// the pairs belong where a reader sees them together — and each is separately
// compared against the hardware running that exact opcode, which is what makes
// a copy-paste between them a divergence rather than a coincidence.
// ---------------------------------------------------------------------------

#[test]
fn legacy_rounds() {
    if !host_has_aes() {
        return;
    }
    run(vec![
        aes_case("aesenc xmm,xmm", asm(|a| a.aesenc(xmm0, xmm1))),
        aes_case("aesenclast xmm,xmm", asm(|a| a.aesenclast(xmm0, xmm1))),
        aes_case("aesdec xmm,xmm", asm(|a| a.aesdec(xmm0, xmm1))),
        aes_case("aesdeclast xmm,xmm", asm(|a| a.aesdeclast(xmm0, xmm1))),
    ]);
}

/// The `m128` forms, which are a different operand path: the round key is
/// loaded rather than read out of a register. `.from_memory()` plants the drawn
/// XMM1 there, so the state and the key are the *related* pair the generator
/// built rather than whatever noise the stack happened to hold.
#[test]
fn legacy_rounds_memory() {
    if !host_has_aes() {
        return;
    }
    run(vec![
        aes_case(
            "aesenc xmm,m128",
            asm(|a| a.aesenc(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        aes_case(
            "aesenclast xmm,m128",
            asm(|a| a.aesenclast(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        aes_case(
            "aesdec xmm,m128",
            asm(|a| a.aesdec(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        aes_case(
            "aesdeclast xmm,m128",
            asm(|a| a.aesdeclast(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ]);
}

/// `AESIMC` — the one member of the family that is not a round. It reads
/// nothing out of its destination, so unlike the four above, a handler that
/// took the source from the destination register would be caught here and
/// nowhere else in this file.
///
/// `AESKEYGENASSIST` runs at all six [`RCONS`]. Its result depends on only two
/// of the source's four dwords, which is itself worth a comparison: an
/// implementation reading `X0` and `X2` instead of `X1` and `X3` produces four
/// perfectly well-formed dwords.
#[test]
fn legacy_key_schedule() {
    if !host_has_aes() {
        return;
    }
    let mut cases = vec![
        aes_case("aesimc xmm,xmm", asm(|a| a.aesimc(xmm0, xmm1))),
        aes_case(
            "aesimc xmm,m128",
            asm(|a| a.aesimc(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ];
    for imm in RCONS {
        cases.push(aes_case(
            format!("aeskeygenassist xmm,xmm {imm:#04x}"),
            asm(|a| a.aeskeygenassist(xmm0, xmm1, imm)),
        ));
        cases.push(
            aes_case(
                format!("aeskeygenassist xmm,m128 {imm:#04x}"),
                asm(|a| a.aeskeygenassist(xmm0, xmmword_ptr(rsp + X87_SRC_B), imm)),
            )
            .from_memory(),
        );
    }
    run(cases);
}

// ---------------------------------------------------------------------------
// VEX.128. The destination is XMM0 and neither source is, in either the
// register or the memory case, so nothing here can pass by reading a source out
// of the destination — and YMM0's upper half is seeded from its own draw, so on
// any draw where that draw is non-zero (which is all but a vanishing fraction)
// the upper-half zeroing is decided by the comparison rather than assumed.
// ---------------------------------------------------------------------------

#[test]
fn vex128_rounds() {
    if !host_has_aes() {
        return;
    }
    run(vec![
        aes_case("vaesenc xmm,xmm,xmm", asm(|a| a.vaesenc(xmm0, xmm1, xmm2))),
        aes_case(
            "vaesenclast xmm,xmm,xmm",
            asm(|a| a.vaesenclast(xmm0, xmm1, xmm2)),
        ),
        aes_case("vaesdec xmm,xmm,xmm", asm(|a| a.vaesdec(xmm0, xmm1, xmm2))),
        aes_case(
            "vaesdeclast xmm,xmm,xmm",
            asm(|a| a.vaesdeclast(xmm0, xmm1, xmm2)),
        ),
    ]);
}

/// VEX.128 with the round key in memory.
///
/// The three operands hold three *different* values, which the register case
/// gets for free and this one has to be arranged for: the load takes XMM1's
/// drawn value out of the scratch page, so the state has to come from XMM2
/// rather than XMM1 to differ from it — and the destination, XMM0, then holds a
/// third draw that is neither. A memory case whose loaded bytes happened to
/// equal the destination's contents could not tell a load from a read of the
/// destination register.
#[test]
fn vex128_rounds_memory() {
    if !host_has_aes() {
        return;
    }
    run(vec![
        aes_case(
            "vaesenc xmm,xmm,m128",
            asm(|a| a.vaesenc(xmm0, xmm2, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        aes_case(
            "vaesenclast xmm,xmm,m128",
            asm(|a| a.vaesenclast(xmm0, xmm2, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        aes_case(
            "vaesdec xmm,xmm,m128",
            asm(|a| a.vaesdec(xmm0, xmm2, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        aes_case(
            "vaesdeclast xmm,xmm,m128",
            asm(|a| a.vaesdeclast(xmm0, xmm2, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ]);
}

/// `VAESIMC` and `VAESKEYGENASSIST`, which exist **only** at VEX.128 — there is
/// no `ymm` encoding of either, and no EVEX one, because a key schedule is not
/// lane-parallel work. Their whole observable difference from the legacy forms
/// is the upper-lane zeroing, which is what `.wide()` is here for.
#[test]
fn vex128_key_schedule() {
    if !host_has_aes() {
        return;
    }
    let mut cases = vec![
        aes_case("vaesimc xmm,xmm", asm(|a| a.vaesimc(xmm0, xmm1))),
        aes_case(
            "vaesimc xmm,m128",
            asm(|a| a.vaesimc(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ];
    for imm in RCONS {
        cases.push(aes_case(
            format!("vaeskeygenassist xmm,xmm {imm:#04x}"),
            asm(|a| a.vaeskeygenassist(xmm0, xmm1, imm)),
        ));
        cases.push(
            aes_case(
                format!("vaeskeygenassist xmm,m128 {imm:#04x}"),
                asm(|a| a.vaeskeygenassist(xmm0, xmmword_ptr(rsp + X87_SRC_B), imm)),
            )
            .from_memory(),
        );
    }
    run(cases);
}

// ---------------------------------------------------------------------------
// VEX.256 — the forms `CPUID.(07H,0):ECX` bit 9 promises, and the only ones in
// this file whose two 128-bit lanes can disagree. `gen_state` draws each
// register's upper half from its own call, so YMM1's and YMM2's lanes hold
// unrelated values on essentially every iteration: a broadcast of lane 0's
// result, a round applied to lane 1 with lane 0's key, or any transformation
// that reached across the lane boundary has nowhere to hide.
// ---------------------------------------------------------------------------

#[test]
fn vex256_rounds() {
    if !host_has_vaes() {
        return;
    }
    run(vec![
        aes_case("vaesenc ymm,ymm,ymm", asm(|a| a.vaesenc(ymm0, ymm1, ymm2))),
        aes_case(
            "vaesenclast ymm,ymm,ymm",
            asm(|a| a.vaesenclast(ymm0, ymm1, ymm2)),
        ),
        aes_case("vaesdec ymm,ymm,ymm", asm(|a| a.vaesdec(ymm0, ymm1, ymm2))),
        aes_case(
            "vaesdeclast ymm,ymm,ymm",
            asm(|a| a.vaesdeclast(ymm0, ymm1, ymm2)),
        ),
    ]);
}

/// VEX.256 with an `m256` round key.
///
/// The scratch page holds the drawn XMM1 in the sixteen bytes at `X87_SRC_B`
/// and the harness's fresh per-iteration noise in the sixteen after it, which
/// is exactly the property this case wants: the memory operand's two 128-bit
/// lanes are unrelated to each other, and both engines are handed the identical
/// bytes. The state is YMM2 rather than YMM1 for the reason the VEX.128 memory
/// case gives — so that the destination and the two sources are three different
/// values.
#[test]
fn vex256_rounds_memory() {
    if !host_has_vaes() {
        return;
    }
    run(vec![
        aes_case(
            "vaesenc ymm,ymm,m256",
            asm(|a| a.vaesenc(ymm0, ymm2, ymmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        aes_case(
            "vaesenclast ymm,ymm,m256",
            asm(|a| a.vaesenclast(ymm0, ymm2, ymmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        aes_case(
            "vaesdec ymm,ymm,m256",
            asm(|a| a.vaesdec(ymm0, ymm2, ymmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        aes_case(
            "vaesdeclast ymm,ymm,m256",
            asm(|a| a.vaesdeclast(ymm0, ymm2, ymmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ]);
}

/// The encodings are asserted, not intended.
///
/// `iced_x86`'s `CodeAssembler` chooses an encoding, and the choice is not
/// always the one the method name suggests — it silently prefers VEX over EVEX,
/// and a mistyped builder call can produce a perfectly valid instruction that
/// is not the one under test. Both of those would make every case above pass
/// while proving nothing about the encoding it claims to cover, so the bytes
/// are decoded back with the same decoder the engine uses and the `Code`
/// variant is checked by name.
#[test]
fn the_roster_covers_the_encodings_it_claims() {
    use iced_x86::{Code, Decoder, DecoderOptions};

    let expected: [(&str, Vec<u8>, Code); 16] = [
        (
            "aesenc xmm,xmm",
            asm(|a| a.aesenc(xmm0, xmm1)),
            Code::Aesenc_xmm_xmmm128,
        ),
        (
            "aesenclast xmm,m128",
            asm(|a| a.aesenclast(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
            Code::Aesenclast_xmm_xmmm128,
        ),
        (
            "aesdec xmm,xmm",
            asm(|a| a.aesdec(xmm0, xmm1)),
            Code::Aesdec_xmm_xmmm128,
        ),
        (
            "aesdeclast xmm,xmm",
            asm(|a| a.aesdeclast(xmm0, xmm1)),
            Code::Aesdeclast_xmm_xmmm128,
        ),
        (
            "aesimc xmm,xmm",
            asm(|a| a.aesimc(xmm0, xmm1)),
            Code::Aesimc_xmm_xmmm128,
        ),
        (
            "aeskeygenassist xmm,xmm",
            asm(|a| a.aeskeygenassist(xmm0, xmm1, 0x1Bu32)),
            Code::Aeskeygenassist_xmm_xmmm128_imm8,
        ),
        (
            "vaesenc xmm,xmm,xmm",
            asm(|a| a.vaesenc(xmm0, xmm1, xmm2)),
            Code::VEX_Vaesenc_xmm_xmm_xmmm128,
        ),
        (
            "vaesenclast xmm,xmm,m128",
            asm(|a| a.vaesenclast(xmm0, xmm2, xmmword_ptr(rsp + X87_SRC_B))),
            Code::VEX_Vaesenclast_xmm_xmm_xmmm128,
        ),
        (
            "vaesdec xmm,xmm,xmm",
            asm(|a| a.vaesdec(xmm0, xmm1, xmm2)),
            Code::VEX_Vaesdec_xmm_xmm_xmmm128,
        ),
        (
            "vaesdeclast xmm,xmm,xmm",
            asm(|a| a.vaesdeclast(xmm0, xmm1, xmm2)),
            Code::VEX_Vaesdeclast_xmm_xmm_xmmm128,
        ),
        (
            "vaesimc xmm,xmm",
            asm(|a| a.vaesimc(xmm0, xmm1)),
            Code::VEX_Vaesimc_xmm_xmmm128,
        ),
        (
            "vaeskeygenassist xmm,xmm",
            asm(|a| a.vaeskeygenassist(xmm0, xmm1, 0x1Bu32)),
            Code::VEX_Vaeskeygenassist_xmm_xmmm128_imm8,
        ),
        (
            "vaesenc ymm,ymm,ymm",
            asm(|a| a.vaesenc(ymm0, ymm1, ymm2)),
            Code::VEX_Vaesenc_ymm_ymm_ymmm256,
        ),
        (
            "vaesenclast ymm,ymm,m256",
            asm(|a| a.vaesenclast(ymm0, ymm2, ymmword_ptr(rsp + X87_SRC_B))),
            Code::VEX_Vaesenclast_ymm_ymm_ymmm256,
        ),
        (
            "vaesdec ymm,ymm,ymm",
            asm(|a| a.vaesdec(ymm0, ymm1, ymm2)),
            Code::VEX_Vaesdec_ymm_ymm_ymmm256,
        ),
        (
            "vaesdeclast ymm,ymm,ymm",
            asm(|a| a.vaesdeclast(ymm0, ymm1, ymm2)),
            Code::VEX_Vaesdeclast_ymm_ymm_ymmm256,
        ),
    ];

    for (label, bytes, want) in expected {
        let mut decoder = Decoder::with_ip(64, &bytes, 0x1000, DecoderOptions::NONE);
        let inst = decoder.decode();
        assert_eq!(
            inst.len(),
            bytes.len(),
            "`{label}` assembled to more than one instruction"
        );
        assert_eq!(
            inst.code(),
            want,
            "`{label}` assembled to the wrong encoding"
        );
    }
}
