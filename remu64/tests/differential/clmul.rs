//! Carry-less multiply against the hardware: `PCLMULQDQ` and `VPCLMULQDQ`.
//!
//! A file of its own, for the same kind of reason `fma.rs` has one: this family
//! is the only thing in the suite gated on two host feature bits that nothing
//! else here needs — `PCLMULQDQ` for the legacy and VEX.128 encodings, and the
//! separate `VPCLMULQDQ` for the 256-bit one — and a machine can genuinely have
//! the first and not the second.
//!
//! # What this host said, before any of it was written
//!
//! `CPUID.(01H):ECX` bit 1 and `CPUID.(07H,0):ECX` bit 10 both read 1 here, and
//! a `vpclmulqdq ymm` was assembled and executed to confirm the second rather
//! than inferred from the first. So every encoding below is oracle-covered;
//! none of it is a handler behind a bit that cannot be proved.
//!
//! Three facts were then measured off the silicon, each of which an
//! implementation can get wrong in a way a careless roster cannot see:
//!
//! * **`imm8[0]` selects the half of the first source and `imm8[4]` — not
//!   `imm8[1]` — the half of the second, and every other bit is ignored.**
//!   Measured with distinct halves in both operands: `0x1F` answered
//!   identically to `0x11`, and `0x02`, `0xEE` identically to `0x00`. The
//!   roster below therefore runs `0x00`, `0x01`, `0x10`, `0x11` — which
//!   separate the two selectors from each other — **and** `0x1F` and `0xEE`,
//!   which have the ignored bits set on both sides of each selector. A roster
//!   of `0x00` and `0x11` alone is blind to both mistakes: with only those two
//!   values, reading the second selector from bit 1 agrees on `0x00` and
//!   differs only where the bits disagree.
//! * **The VEX forms zero bits 255:128 of the destination; the legacy form
//!   preserves them.** Measured directly: a YMM destination seeded with a
//!   non-zero upper lane still held it after `pclmulqdq` and held zero after
//!   `vpclmulqdq xmm`. Every case here is `.wide()` for that reason — the
//!   harness then seeds and compares the upper halves, and without it every
//!   upper half enters at zero and the two rules are indistinguishable. See
//!   `legacy_sse_wide.rs`, which is where a legacy encoding first got a
//!   256-bit comparison, and `avx.rs`'s `vex128_int`.
//! * **The 256-bit form is per-128-bit-lane, with the same `imm8` in both
//!   lanes and no multiplication across the boundary.** `gen_state` draws each
//!   register's upper half independently of its lower one, so the two lanes of
//!   every 256-bit operand differ on essentially every iteration; an
//!   implementation that broadcast lane 0's result, or that multiplied a qword
//!   of one lane by a qword of the other, diverges immediately.
//!
//! And the operation itself: carry-less multiply is XOR-accumulation of shifted
//! copies, not multiplication. `(a as u128) * (b as u128)` agrees with it only
//! when no column of the product accumulates two ones, which random 64-bit
//! draws never do. That was confirmed by injection rather than assumed:
//! replacing the XOR with a `wrapping_add`, which makes `clmul64` compute
//! exactly `a * b`, put **all six** `imm8` values of every one of the six
//! encodings below in disagreement with the hardware — 36 of 36, and in the
//! legacy register case the divergences were at iterations 2, 0, 0, 0, 0, 0.
//!
//! # Coverage
//!
//! `PCLMULQDQ xmm, xmm` and `PCLMULQDQ xmm, m128`; `VPCLMULQDQ xmm, xmm, xmm`
//! and `VPCLMULQDQ xmm, xmm, m128`; `VPCLMULQDQ ymm, ymm, ymm` and
//! `VPCLMULQDQ ymm, ymm, m256` — every encoding `iced_x86` has for the
//! mnemonic outside EVEX, each at the six `imm8` values above.
//!
//! The VEX cases hold three different values in destination, source 1 and
//! source 2 — in the memory forms too, which needs arranging: the loaded bytes
//! are XMM1's draw, so source 1 comes from XMM2. A handler that read a source
//! out of the destination, or a "load" that returned the destination register,
//! therefore has somewhere to show. The one thing no draw here can separate
//! is the two *sources* from each other: carry-less multiply is commutative, so
//! swapping them is not an observable mistake. What is observable, and is what
//! `0x01` and `0x10` exist for, is taking the wrong *half* of the right source.
//!
//! Not covered: the EVEX forms. Unmasked `EVEX.128/256` runs through the same
//! VEX handler by `src/engine/evex.rs`'s standing policy and the ZMM form is
//! refused before dispatch; the oracle's stub transfers 256 bits, so it has no
//! way to compare a 512-bit result even on a host that could run one.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::{Case, X87_SRC_B, asm};

/// The `imm8` roster every case runs, and why each value is in it.
///
/// * `0x00`/`0x11` — the two "obvious" values, and between them they move both
///   selectors at once, which is exactly why they cannot separate the two.
/// * `0x01`/`0x10` — the selectors disagreeing. These are what catch a second
///   selector read from `imm8[1]`: `0x10` sets bit 4 and clears bit 1, so the
///   two readings choose different halves of the second source.
/// * `0x1F` — both selectors set, and the three ignored bits between them
///   (1, 2, 3) set as well. It must answer exactly as `0x11` does.
/// * `0xEE` — selectors both 0, and every ignored bit set (1, 2, 3, 5, 6, 7).
///   It must answer exactly as `0x00` does. This is the value an
///   implementation that tested `imm8 != 0` for either selector fails on.
const IMMS: [u32; 6] = [0x00, 0x01, 0x10, 0x11, 0x1F, 0xEE];

/// How many of this binary's carry-less-multiply tests skipped for lack of the
/// host feature. See `AVX_SKIPPED` in `avx.rs`, whose reasoning this mirrors.
static PCLMUL_SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether this host can execute the 128-bit carry-less multiplies at all.
fn host_has_pclmulqdq() -> bool {
    pclmul_check(
        std::arch::is_x86_feature_detected!("pclmulqdq"),
        std::env::var("REMU64_REQUIRE_PCLMULQDQ").as_deref() == Ok("1"),
        "PCLMULQDQ",
        "REMU64_REQUIRE_PCLMULQDQ",
    )
}

/// Whether this host can execute the **256-bit** form. A separate CPUID bit
/// from the one above, and a separate question: parts exist with the 128-bit
/// carry-less multiply and without this.
fn host_has_vpclmulqdq() -> bool {
    pclmul_check(
        std::arch::is_x86_feature_detected!("vpclmulqdq"),
        std::env::var("REMU64_REQUIRE_VPCLMULQDQ").as_deref() == Ok("1"),
        "VPCLMULQDQ",
        "REMU64_REQUIRE_VPCLMULQDQ",
    )
}

/// The decision behind both of the above, taking its inputs as arguments so
/// the strict-mode panic path can be exercised on a host that has the feature
/// — there is otherwise no way to prove that path works. See `avx_check` in
/// `avx.rs`, whose shape this follows exactly.
fn pclmul_check(present: bool, strict: bool, feature: &str, var: &str) -> bool {
    if present {
        return true;
    }
    PCLMUL_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if strict {
        panic!(
            "{var}=1 but this host reports no {feature} support: the carry-less \
             multiply comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!("skipping: this host has no {feature}, so those cases cannot run");
    false
}

#[cfg(test)]
mod pclmul_check_tests {
    use super::*;

    /// The path a host without the feature would take with the opt-in set.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = PCLMUL_SKIPPED.load(std::sync::atomic::Ordering::Relaxed);
        let result =
            std::panic::catch_unwind(|| pclmul_check(false, true, "PCLMULQDQ", "REMU64_X"));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            PCLMUL_SKIPPED.load(std::sync::atomic::Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no feature, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!pclmul_check(false, false, "PCLMULQDQ", "REMU64_X"));
    }

    /// The opt-in must never fire when the feature is actually present.
    #[test]
    fn present_short_circuits_before_the_strict_check() {
        assert!(pclmul_check(true, true, "PCLMULQDQ", "REMU64_X"));
    }
}

/// A carry-less-multiply case: 64-bit integer lanes, and `.wide()` in every
/// instance so the upper half of every YMM register is seeded and compared.
///
/// `.wide()` is not about the operand width — the legacy and VEX.128 cases are
/// 128-bit instructions and still take it. It is what makes "the legacy form
/// preserves bits 255:128, the VEX forms zero them" an observable difference
/// instead of a comparison of zero against zero.
fn clmul_case(name: impl Into<String>, insn: Vec<u8>) -> Case {
    Case::packed(name, 64, insn).wide()
}

/// Every case in this file needs AVX on top of its own feature bit, because
/// `.wide()`'s state transfer is itself a `VMOVUPS` on YMM — so the batch goes
/// through `avx.rs`'s `run`, which owns that gate, exactly as
/// `legacy_sse_wide.rs` does.
fn run(cases: Vec<Case>) {
    crate::avx::run(cases);
}

// ---------------------------------------------------------------------------
// The legacy encoding. `.wide()` here is proving the *opposite* rule from the
// VEX cases below: a legacy SSE write must leave bits 255:128 of the
// destination's YMM register exactly as the stub loaded them.
// ---------------------------------------------------------------------------

#[test]
fn legacy_pclmulqdq() {
    if !host_has_pclmulqdq() {
        return;
    }
    let mut cases = Vec::new();
    for imm in IMMS {
        cases.push(clmul_case(
            format!("pclmulqdq xmm,xmm {imm:#04x}"),
            asm(|a| a.pclmulqdq(xmm0, xmm1, imm)),
        ));
    }
    run(cases);
}

/// The `m128` form, which is a different opcode path: the source is loaded
/// rather than read out of a register, and the load is 16 bytes at a
/// 16-byte-aligned address. `.from_memory()` plants the drawn XMM1 there, so
/// the two operands are the *related* pair the generator built rather than
/// whatever noise the stack happened to hold.
#[test]
fn legacy_pclmulqdq_memory() {
    if !host_has_pclmulqdq() {
        return;
    }
    let mut cases = Vec::new();
    for imm in IMMS {
        cases.push(
            clmul_case(
                format!("pclmulqdq xmm,m128 {imm:#04x}"),
                asm(|a| a.pclmulqdq(xmm0, xmmword_ptr(rsp + X87_SRC_B), imm)),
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
fn vex128_vpclmulqdq() {
    if !host_has_pclmulqdq() {
        return;
    }
    let mut cases = Vec::new();
    for imm in IMMS {
        cases.push(clmul_case(
            format!("vpclmulqdq xmm,xmm,xmm {imm:#04x}"),
            asm(|a| a.vpclmulqdq(xmm0, xmm1, xmm2, imm)),
        ));
    }
    run(cases);
}

/// VEX.128 with the second source in memory.
///
/// The three operands hold three *different* values, which the register case
/// gets for free and this one has to be arranged for: the load takes XMM1's
/// drawn value out of the scratch page, so source 1 has to come from XMM2
/// rather than XMM1 to differ from it — and the destination, XMM0, then holds
/// a third draw that is neither. A memory case whose loaded bytes happened to
/// equal the destination's contents could not tell a load from a read of the
/// destination register.
#[test]
fn vex128_vpclmulqdq_memory() {
    if !host_has_pclmulqdq() {
        return;
    }
    let mut cases = Vec::new();
    for imm in IMMS {
        cases.push(
            clmul_case(
                format!("vpclmulqdq xmm,xmm,m128 {imm:#04x}"),
                asm(|a| a.vpclmulqdq(xmm0, xmm2, xmmword_ptr(rsp + X87_SRC_B), imm)),
            )
            .from_memory(),
        );
    }
    run(cases);
}

// ---------------------------------------------------------------------------
// VEX.256 — the form `CPUID.(07H,0):ECX` bit 10 promises, and the only one in
// this file whose two 128-bit lanes can disagree. `gen_state` draws each
// register's upper half from its own call, so YMM1's and YMM2's lanes hold
// unrelated values on essentially every iteration: a broadcast of lane 0's
// result, or a multiply that reached across the lane boundary, has nowhere to
// hide.
// ---------------------------------------------------------------------------

#[test]
fn vex256_vpclmulqdq() {
    if !host_has_vpclmulqdq() {
        return;
    }
    let mut cases = Vec::new();
    for imm in IMMS {
        cases.push(clmul_case(
            format!("vpclmulqdq ymm,ymm,ymm {imm:#04x}"),
            asm(|a| a.vpclmulqdq(ymm0, ymm1, ymm2, imm)),
        ));
    }
    run(cases);
}

/// VEX.256 with an `m256` source.
///
/// The scratch page holds the drawn XMM1 in the sixteen bytes at `X87_SRC_B`
/// and the harness's fresh per-iteration noise in the sixteen after it, which
/// is exactly the property this case wants: the memory operand's two 128-bit
/// lanes are unrelated to each other, and both engines are handed the identical
/// bytes. Source 1 is YMM2 rather than YMM1 for the reason the VEX.128 memory
/// case gives — so that the destination and the two sources are three
/// different values.
#[test]
fn vex256_vpclmulqdq_memory() {
    if !host_has_vpclmulqdq() {
        return;
    }
    let mut cases = Vec::new();
    for imm in IMMS {
        cases.push(
            clmul_case(
                format!("vpclmulqdq ymm,ymm,m256 {imm:#04x}"),
                asm(|a| a.vpclmulqdq(ymm0, ymm2, ymmword_ptr(rsp + X87_SRC_B), imm)),
            )
            .from_memory(),
        );
    }
    run(cases);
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

    let expected: [(&str, Vec<u8>, Code); 6] = [
        (
            "pclmulqdq xmm,xmm",
            asm(|a| a.pclmulqdq(xmm0, xmm1, 0x11u32)),
            Code::Pclmulqdq_xmm_xmmm128_imm8,
        ),
        (
            "pclmulqdq xmm,m128",
            asm(|a| a.pclmulqdq(xmm0, xmmword_ptr(rsp + X87_SRC_B), 0x11u32)),
            Code::Pclmulqdq_xmm_xmmm128_imm8,
        ),
        (
            "vpclmulqdq xmm,xmm,xmm",
            asm(|a| a.vpclmulqdq(xmm0, xmm1, xmm2, 0x11u32)),
            Code::VEX_Vpclmulqdq_xmm_xmm_xmmm128_imm8,
        ),
        (
            "vpclmulqdq xmm,xmm,m128",
            asm(|a| a.vpclmulqdq(xmm0, xmm2, xmmword_ptr(rsp + X87_SRC_B), 0x11u32)),
            Code::VEX_Vpclmulqdq_xmm_xmm_xmmm128_imm8,
        ),
        (
            "vpclmulqdq ymm,ymm,ymm",
            asm(|a| a.vpclmulqdq(ymm0, ymm1, ymm2, 0x11u32)),
            Code::VEX_Vpclmulqdq_ymm_ymm_ymmm256_imm8,
        ),
        (
            "vpclmulqdq ymm,ymm,m256",
            asm(|a| a.vpclmulqdq(ymm0, ymm2, ymmword_ptr(rsp + X87_SRC_B), 0x11u32)),
            Code::VEX_Vpclmulqdq_ymm_ymm_ymmm256_imm8,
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
