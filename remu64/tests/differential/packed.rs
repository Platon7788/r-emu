//! Packed-integer SSE2 cases: the same instruction, on the same 128-bit
//! operands, on remu64 and on the silicon.
//!
//! # Why these instructions
//!
//! Packed integer arithmetic is where an emulator's mistakes are least likely
//! to be caught by the code it runs. A wrong flag stops a program almost
//! immediately; a byte-lane add whose carry leaks into the next lane produces a
//! plausible number that flows onward and shows up, if at all, as a wrong
//! result somewhere far away. And it is not exotic code: compilers emit this
//! family for bulk copies, comparisons and string work, so it sits directly
//! under the kind of binary this emulator exists to run.
//!
//! # The shape of every case
//!
//! XMM0 is the destination and XMM1 the source, mirroring the RAX/RBX
//! convention of the integer cases, so `gen_state`'s relations — equality,
//! lane-wise negation, a one-lane difference — land on the operand pair. Each
//! case declares the lane width it works at, which does three things: it
//! structures the generated operands into lanes of that width, it makes a
//! divergence report name the lane that moved, and it is the width the
//! coverage checks in `main.rs` hold the case to.
//!
//! # The two legacy families that live elsewhere
//!
//! `PCLMULQDQ` is in `clmul.rs` and the six AES-NI primitives are in `aes.rs`,
//! not because they are a different kind of instruction but because each is
//! gated on host feature bits nothing else in the suite needs — and each has a
//! *second* bit for its 256-bit form, which a machine can lack while having the
//! first. Both files cover the legacy encodings alongside their VEX ones, so
//! this file's roster stops at the SSE2 integer core.
//!
//! # What is deliberately not here
//!
//! - **GPR-destination packed instructions** — PMOVMSKB, and PEXTRW's
//!   register form. They are comparable in principle, but the coverage checks
//!   read the packed result out of XMM0, so admitting them means a second
//!   notion of "the result" for two instructions. They are covered only by the
//!   hand-written tests.
//!
//!   Their **memory**-destination siblings *are* here, in
//!   [`legacy_extract_to_memory`] below, and for a reason that is not a change
//!   of mind: a store writes no XMM0 either, so `Case::float_to_memory` gives
//!   it the same shape with none of the packed checks — and what decides it is
//!   the byte-for-byte scratch-page comparison, against a page refilled with
//!   fresh noise every iteration. That is the only thing in this tree that can
//!   see a store of the wrong width, and `PEXTRW m16` was broken until it did.
//! - **The legacy SSE/SSE2 integer encodings with no dispatch arm.** Not a
//!   scoping decision — remu64 does not implement them, so there is nothing to
//!   compare against. Measured by the P1.5 probe, which builds every `Code`
//!   variant `iced_x86` has from its own operand kinds and executes it: over
//!   SSE/SSE2/SSE3/SSSE3/SSE4.1/SSE4.2 plus AES and PCLMULQDQ, **365 legacy
//!   encodings were probed, 347 dispatched and 18 did not.** **P1.8 has since
//!   closed seven of the 18** — `PCLMULQDQ`, the one legacy encoding of the
//!   carry-less multiply, and then the six legacy AES-NI encodings — so 354
//!   dispatch and 11 do not. SSE3, SSSE3 and SSE4.1 have no missing arm at all,
//!   and now neither does AES. As always, the authority for that is
//!   `tests/isa_surface.expected` and not this paragraph; the AES half of the
//!   subtraction is re-takeable in one line,
//!   `grep -cE '^CODE64 Aes.* Executes' remu64/tests/isa_surface.expected`,
//!   which answers 6. The 11 that remain are one family:
//!
//!   * **The MMX-register interop (11).** `CVTPI2PS`/`CVTPS2PI`/`CVTTPS2PI`,
//!     `CVTPI2PD`/`CVTPD2PI`/`CVTTPD2PI`, `MOVDQ2Q`/`MOVQ2DQ`, `MASKMOVQ`,
//!     `MOVNTQ`, `PSHUFW`. These are the SSE/SSE2 instructions that name an MM
//!     register, so they are MMX by another name and belong with it.
//! - **MMX.** Deliberately unimplemented, and the probe says so cleanly: of 60
//!   MMX-family encodings, 1 has no dispatch arm and the other 59 reach a
//!   handler that **refuses the MM operand** — not one of the 60 runs to
//!   completion. The 59 only "dispatch" because iced gives the MM and XMM forms
//!   the same `Mnemonic` (`PADDB mm, mm/m64` and `PADDB xmm, xmm/m128` are both
//!   `Mnemonic::Paddb`), so the arm is the XMM handler and it rejects what it
//!   is handed. CPUID clears the MMX bit to match. The one with no arm at all
//!   is `EMMS`: the eight MM forms of the saturating add/sub family joined the
//!   refusing majority in P1.7b, when their XMM siblings got a handler and the
//!   `Mnemonic` they share carried the MM encodings along to the same rejection.
//! - **VEX/AVX encodings and YMM widths.** The oracle transfers only the low
//!   128 bits of each vector register; see `oracle.rs`.
//! - **Packed floating point** — ADDPS/CMPPS and friends. The comparison would
//!   have to reckon with MXCSR rounding and denormal handling, neither of which
//!   this harness transfers, and NaN payloads that are not architecturally
//!   pinned. That is its own piece of work, not an extra line in this list.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::state::RDI_INDEX;
use crate::{Case, Harness, LaneCross, LaneShape, X87_DST, X87_SRC_B, asm};

// ---------------------------------------------------------------------------
// Add and subtract, at all four lane widths. The lane-crossing declarations are
// the point: each of these must be shown to have carried or borrowed out of a
// lane, because that is the only input on which a per-lane implementation and a
// whole-register one disagree.
// ---------------------------------------------------------------------------

#[test]
fn packed_add_sub() {
    let cases = vec![
        Case::packed("paddb", 8, asm(|a| a.paddb(xmm0, xmm1))).crossing(LaneCross::Add),
        Case::packed("paddw", 16, asm(|a| a.paddw(xmm0, xmm1))).crossing(LaneCross::Add),
        Case::packed("paddd", 32, asm(|a| a.paddd(xmm0, xmm1))).crossing(LaneCross::Add),
        Case::packed("paddq", 64, asm(|a| a.paddq(xmm0, xmm1))).crossing(LaneCross::Add),
        Case::packed("psubb", 8, asm(|a| a.psubb(xmm0, xmm1))).crossing(LaneCross::Sub),
        Case::packed("psubw", 16, asm(|a| a.psubw(xmm0, xmm1))).crossing(LaneCross::Sub),
        Case::packed("psubd", 32, asm(|a| a.psubd(xmm0, xmm1))).crossing(LaneCross::Sub),
        Case::packed("psubq", 64, asm(|a| a.psubq(xmm0, xmm1))).crossing(LaneCross::Sub),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The saturating half of the same family, added in P1.7b. Their VEX siblings
// `VPADDSB`… dispatched years before these did, which is the wrong way round:
// the SSE2 forms are what a compiler emits without `-march=`.
//
// **What makes these able to fail is that the draws reach a bound.** An input
// whose lanes never clamp is an input on which saturating and wrapping
// arithmetic agree exactly, so a roster of ordinary values would pass against
// a `PADDB` with a different name. Two things put the clamp in the stream:
//
// * `lane_edge` draws `0`, `1`, `max`, `max-1`, and the signed boundary
//   `sign`/`sign±1` — so `0x7F + 0x7F`, `0x80 + 0x80`, `0xFF + 0xFF` and
//   `0x00 - 0x01` are ordinary draws rather than lucky ones; and
// * the four unsigned forms declare `LaneCross::Add`/`Sub`, which is the
//   harness *checking* that some draw carried out of a lane (`PADDUS*`: the
//   upper clamp) or borrowed out of one (`PSUBUS*`: the clamp at zero). Those
//   two declarations are a machine-checked statement that saturation was
//   reached at both bounds, not a comment claiming it.
//
// The signed forms have no equivalent declaration — `LaneCross` is defined in
// unsigned terms — so what pins them is the injection discipline: replacing
// `saturating_add` with `checked_add(..).unwrap_or(i8::MIN)` turns
// `paddsb` red on the positive clamp, and `unwrap_or(i8::MAX)` on the negative
// one.
// ---------------------------------------------------------------------------

#[test]
fn packed_add_sub_saturating() {
    let cases = vec![
        Case::packed("paddsb", 8, asm(|a| a.paddsb(xmm0, xmm1))),
        Case::packed("paddsw", 16, asm(|a| a.paddsw(xmm0, xmm1))),
        Case::packed("paddusb", 8, asm(|a| a.paddusb(xmm0, xmm1))).crossing(LaneCross::Add),
        Case::packed("paddusw", 16, asm(|a| a.paddusw(xmm0, xmm1))).crossing(LaneCross::Add),
        Case::packed("psubsb", 8, asm(|a| a.psubsb(xmm0, xmm1))),
        Case::packed("psubsw", 16, asm(|a| a.psubsw(xmm0, xmm1))),
        Case::packed("psubusb", 8, asm(|a| a.psubusb(xmm0, xmm1))).crossing(LaneCross::Sub),
        Case::packed("psubusw", 16, asm(|a| a.psubusw(xmm0, xmm1))).crossing(LaneCross::Sub),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The logic family. No lanes to get wrong — these are 128-bit bitwise
// operations whatever the notional element size — so the interesting one is
// PANDN, whose operand it complements is the one people get backwards.
// ---------------------------------------------------------------------------

#[test]
fn packed_logic() {
    let cases = vec![
        Case::packed("pand", 32, asm(|a| a.pand(xmm0, xmm1))),
        Case::packed("pandn", 32, asm(|a| a.pandn(xmm0, xmm1))),
        Case::packed("por", 32, asm(|a| a.por(xmm0, xmm1))),
        Case::packed("pxor", 32, asm(|a| a.pxor(xmm0, xmm1))),
        // Self-XOR is the idiom every compiler emits to zero a register, and it
        // has to survive whatever the generator put in XMM0. Zero on every
        // input is the whole point, so the variety requirement is waived —
        // and inverted, so that a draw producing anything else fails the case.
        Case::packed("pxor self", 32, asm(|a| a.pxor(xmm0, xmm0))).shaped(LaneShape::Pinned),
        Case::packed("pand self", 32, asm(|a| a.pand(xmm0, xmm0))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Packed compares. Both write an all-ones or all-zero mask per lane, so the
// mixed-lane coverage check has real teeth here: it fails unless some draw
// produced a mask with both kinds of lane in it, which is exactly the input
// that separates a per-lane compare from a whole-register one.
//
// PCMPGT* is signed, which the generator's signed lane boundaries reach and
// uniform operands essentially never would.
// ---------------------------------------------------------------------------

#[test]
fn packed_compare() {
    let cases = vec![
        Case::packed("pcmpeqb", 8, asm(|a| a.pcmpeqb(xmm0, xmm1))),
        Case::packed("pcmpeqw", 16, asm(|a| a.pcmpeqw(xmm0, xmm1))),
        Case::packed("pcmpeqd", 32, asm(|a| a.pcmpeqd(xmm0, xmm1))),
        Case::packed("pcmpgtb", 8, asm(|a| a.pcmpgtb(xmm0, xmm1))),
        Case::packed("pcmpgtw", 16, asm(|a| a.pcmpgtw(xmm0, xmm1))),
        Case::packed("pcmpgtd", 32, asm(|a| a.pcmpgtd(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Multiplies. Every one of these is a place where the result is wider than the
// lane and the instruction has to say which half it keeps, or which lanes it
// even reads — PMULUDQ takes the even doublewords only, PMADDWD adds pairs into
// a wider lane. The lane width declared below is the *destination* lane, which
// is what a divergence report should be read at.
// ---------------------------------------------------------------------------

#[test]
fn packed_multiply() {
    let cases = vec![
        Case::packed("pmullw", 16, asm(|a| a.pmullw(xmm0, xmm1))),
        Case::packed("pmulhw", 16, asm(|a| a.pmulhw(xmm0, xmm1))),
        Case::packed("pmulhuw", 16, asm(|a| a.pmulhuw(xmm0, xmm1))),
        Case::packed("pmuludq", 64, asm(|a| a.pmuludq(xmm0, xmm1))),
        Case::packed("pmaddwd", 32, asm(|a| a.pmaddwd(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Min, max and average. PAVG*'s rounding — it adds one before halving, so the
// sum is computed at one bit wider than the lane — is precisely the sort of
// detail a reimplementation drops, and it only shows on operands whose sum is
// odd, which the edge-value generator produces constantly.
// ---------------------------------------------------------------------------

#[test]
fn packed_min_max_avg() {
    let cases = vec![
        Case::packed("pavgb", 8, asm(|a| a.pavgb(xmm0, xmm1))),
        Case::packed("pavgw", 16, asm(|a| a.pavgw(xmm0, xmm1))),
        Case::packed("pmaxub", 8, asm(|a| a.pmaxub(xmm0, xmm1))),
        Case::packed("pminub", 8, asm(|a| a.pminub(xmm0, xmm1))),
        Case::packed("pmaxsw", 16, asm(|a| a.pmaxsw(xmm0, xmm1))),
        Case::packed("pminsw", 16, asm(|a| a.pminsw(xmm0, xmm1))),
        Case::packed("pminud", 32, asm(|a| a.pminud(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Saturating packs. These are the only instructions in this batch that
// saturate, and they saturate differently — PACKUSWB clamps a signed word into
// an *unsigned* byte, so a negative input becomes zero rather than 0xFF. The
// generator's signed lane boundaries are the values that tell those apart.
// ---------------------------------------------------------------------------

#[test]
fn packed_pack_saturating() {
    let cases = vec![
        Case::packed("packsswb", 8, asm(|a| a.packsswb(xmm0, xmm1))),
        Case::packed("packuswb", 8, asm(|a| a.packuswb(xmm0, xmm1))),
        Case::packed("packssdw", 16, asm(|a| a.packssdw(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Lane movement: unpack, shuffle, and the byte shift. Nothing here computes
// anything — every one is a permutation — so the only thing to get wrong is
// which lane went where, and the generator's one-lane-difference and
// rotate-by-a-lane relations are what make a swapped index visible instead of
// hidden behind two identical lanes.
// ---------------------------------------------------------------------------

#[test]
fn packed_lane_movement() {
    let cases = vec![
        Case::packed("punpcklbw", 8, asm(|a| a.punpcklbw(xmm0, xmm1))),
        Case::packed("punpckhbw", 8, asm(|a| a.punpckhbw(xmm0, xmm1))),
        Case::packed("punpcklwd", 16, asm(|a| a.punpcklwd(xmm0, xmm1))),
        Case::packed("punpckhwd", 16, asm(|a| a.punpckhwd(xmm0, xmm1))),
        Case::packed("punpckldq", 32, asm(|a| a.punpckldq(xmm0, xmm1))),
        Case::packed("punpckhdq", 32, asm(|a| a.punpckhdq(xmm0, xmm1))),
        Case::packed("punpcklqdq", 64, asm(|a| a.punpcklqdq(xmm0, xmm1))),
        Case::packed("punpckhqdq", 64, asm(|a| a.punpckhqdq(xmm0, xmm1))),
        // Shuffle selectors chosen to move every lane somewhere else: an
        // identity selector would pass against a completely broken shuffle.
        Case::packed("pshufd 0x1b", 32, asm(|a| a.pshufd(xmm0, xmm1, 0x1B))),
        // A broadcast selector: every lane takes source lane 0, so identical
        // lanes are the correct answer rather than a weak input.
        Case::packed("pshufd 0x00", 32, asm(|a| a.pshufd(xmm0, xmm1, 0x00)))
            .shaped(LaneShape::Uniform),
        Case::packed("pshufd 0xc9", 32, asm(|a| a.pshufd(xmm0, xmm1, 0xC9))),
        Case::packed("pshuflw 0x1b", 16, asm(|a| a.pshuflw(xmm0, xmm1, 0x1B))),
        Case::packed("pshufhw 0x1b", 16, asm(|a| a.pshufhw(xmm0, xmm1, 0x1B))),
        Case::packed("psrldq 3", 8, asm(|a| a.psrldq(xmm0, 3))),
        // Shifting the register out entirely: zero is the architectural answer,
        // and the off-by-one neighbour of the `>= 16` boundary.
        Case::packed("psrldq 16", 8, asm(|a| a.psrldq(xmm0, 16))).shaped(LaneShape::Pinned),
        Case::packed("psrldq 15", 8, asm(|a| a.psrldq(xmm0, 15))),
        // PSLLDQ, PSRLDQ's mirror image, and the encoding 13 of 59 shipped
        // binaries emit — 785 times between them — while the line above
        // dispatched all along. Same three counts, for the same reasons: an
        // ordinary shift, the saturating `>= 16` case whose answer is
        // architecturally zero, and its off-by-one neighbour, which is what
        // separates "saturates at 16" from "masks the count".
        Case::packed("pslldq 3", 8, asm(|a| a.pslldq(xmm0, 3))),
        Case::packed("pslldq 16", 8, asm(|a| a.pslldq(xmm0, 16))).shaped(LaneShape::Pinned),
        Case::packed("pslldq 15", 8, asm(|a| a.pslldq(xmm0, 15))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// SSSE3. The byte-granular family whose destination lane is a byte selected —
// or zeroed — by a per-byte control in the source, so like the permutations
// above nothing is computed and the only thing to get wrong is which source
// byte each result byte came from. PSHUFB is the roster's first SSSE3 case;
// later ones (PSHUFB's siblings PALIGNR, the PHADD/PHSUB horizontals, PSIGN,
// PMADDUBSW, PMULHRSW, PABS) belong here too, declared exactly the same way.
//
// PSHUFB's control lives in the source (XMM1) and its data in the destination
// (XMM0), so the generator's one-lane-difference relation on the operand pair
// keeps a mis-swapped index visible. Its high-bit-zeroing path is reached on
// every draw the generator makes, since roughly half of a random control's
// bytes have their top bit set; the byte lanes stay mixed and the result stays
// varied, so the default Free shape is what the case is held to.
// ---------------------------------------------------------------------------

#[test]
fn packed_ssse3() {
    let cases = vec![
        Case::packed("pshufb", 8, asm(|a| a.pshufb(xmm0, xmm1))),
        Case::packed("pabsb", 8, asm(|a| a.pabsb(xmm0, xmm1))),
        Case::packed("pabsw", 16, asm(|a| a.pabsw(xmm0, xmm1))),
        Case::packed("pabsd", 32, asm(|a| a.pabsd(xmm0, xmm1))),
        Case::packed("psignb", 8, asm(|a| a.psignb(xmm0, xmm1))),
        Case::packed("psignw", 16, asm(|a| a.psignw(xmm0, xmm1))),
        Case::packed("psignd", 32, asm(|a| a.psignd(xmm0, xmm1))),
        Case::packed("phaddw", 16, asm(|a| a.phaddw(xmm0, xmm1))),
        Case::packed("phaddd", 32, asm(|a| a.phaddd(xmm0, xmm1))),
        Case::packed("phaddsw", 16, asm(|a| a.phaddsw(xmm0, xmm1))),
        Case::packed("phsubw", 16, asm(|a| a.phsubw(xmm0, xmm1))),
        Case::packed("phsubd", 32, asm(|a| a.phsubd(xmm0, xmm1))),
        Case::packed("phsubsw", 16, asm(|a| a.phsubsw(xmm0, xmm1))),
        // PMADDUBSW multiplies unsigned dst bytes by signed src bytes, sums
        // adjacent pairs into a signed-saturated word — the dst/src signedness
        // asymmetry is exactly what an edge-value draw exercises.
        Case::packed("pmaddubsw", 16, asm(|a| a.pmaddubsw(xmm0, xmm1))),
        // PMULHRSW keeps the rounded high bits of a signed word product.
        Case::packed("pmulhrsw", 16, asm(|a| a.pmulhrsw(xmm0, xmm1))),
        // PALIGNR concatenates dst:src and shifts right by imm8 bytes. Cover
        // the in-range shift (3, 8), the boundary where only dst survives (16),
        // the partial-dst range (20), and the past-the-end all-zero case (255).
        Case::packed("palignr3", 8, asm(|a| a.palignr(xmm0, xmm1, 3))),
        Case::packed("palignr8", 8, asm(|a| a.palignr(xmm0, xmm1, 8))),
        Case::packed("palignr16", 8, asm(|a| a.palignr(xmm0, xmm1, 16))),
        Case::packed("palignr20", 8, asm(|a| a.palignr(xmm0, xmm1, 20))),
        Case::packed("palignr255", 8, asm(|a| a.palignr(xmm0, xmm1, 255)))
            .shaped(LaneShape::Pinned),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// SSE4.1 packed-integer family: PMULLD/PMULDQ, PACKUSDW, and the signed/
// unsigned min/max instructions (PMINSB/PMAXSB, PMINSD/PMAXSD, PMINUW/PMAXUW,
// PMINUD/PMAXUD — PMINUD predates SSE4.1 and already had coverage elsewhere).
// Extend this case list as more of the SSE4.1 set lands.
// ---------------------------------------------------------------------------

#[test]
fn packed_sse41() {
    let cases = vec![
        Case::packed("pmulld", 32, asm(|a| a.pmulld(xmm0, xmm1))),
        Case::packed("pmuldq", 64, asm(|a| a.pmuldq(xmm0, xmm1))),
        Case::packed("packusdw", 16, asm(|a| a.packusdw(xmm0, xmm1))),
        Case::packed("pminsb", 8, asm(|a| a.pminsb(xmm0, xmm1))),
        Case::packed("pmaxsb", 8, asm(|a| a.pmaxsb(xmm0, xmm1))),
        Case::packed("pminsd", 32, asm(|a| a.pminsd(xmm0, xmm1))),
        Case::packed("pmaxsd", 32, asm(|a| a.pmaxsd(xmm0, xmm1))),
        Case::packed("pminuw", 16, asm(|a| a.pminuw(xmm0, xmm1))),
        Case::packed("pmaxuw", 16, asm(|a| a.pmaxuw(xmm0, xmm1))),
        // Named apart from `packed_min_max_avg`'s row deliberately: `seed_for`
        // derives a case's whole RNG stream from its name, so two cases sharing
        // one drew the *identical* input sequence and the second tested nothing
        // the first had not. Found by the shift/CMOV wave; the same collision
        // cost eleven cases their independence one wave earlier.
        Case::packed("pminud (sse41 roster)", 32, asm(|a| a.pminud(xmm0, xmm1))),
        Case::packed("pmaxud", 32, asm(|a| a.pmaxud(xmm0, xmm1))),
        // INSERTPS and the blends. The immediate blends carry a fixed mask, so
        // the coverage check sees mixed src/dst lanes on a random operand pair.
        // The variable blends use XMM0 as both destination and implicit mask —
        // the oracle randomises XMM0 each draw, so each lane's high bit still
        // selects between the two operands and the host is the ground truth.
        Case::packed("blendps_5", 32, asm(|a| a.blendps(xmm0, xmm1, 0b0101))),
        Case::packed("blendpd_2", 64, asm(|a| a.blendpd(xmm0, xmm1, 0b10))),
        Case::packed("pblendw_a5", 16, asm(|a| a.pblendw(xmm0, xmm1, 0xA5))),
        // imm8 0x62 = count_s 01, count_d 10, zmask 0010 (zero one dword lane).
        Case::packed("insertps", 32, asm(|a| a.insertps(xmm0, xmm1, 0b0110_0010))),
        Case::packed("blendvps", 32, asm(|a| a.blendvps(xmm0, xmm1))),
        Case::packed("blendvpd", 64, asm(|a| a.blendvpd(xmm0, xmm1))),
        Case::packed("pblendvb", 8, asm(|a| a.pblendvb(xmm0, xmm1))),
        // PCMPEQQ writes an all-ones/all-zero mask per qword lane; PHMINPOSUW
        // reduces the 8 source words to a (min, index) pair in the low dword.
        Case::packed("pcmpeqq", 64, asm(|a| a.pcmpeqq(xmm0, xmm1))),
        Case::packed("pcmpgtq", 64, asm(|a| a.pcmpgtq(xmm0, xmm1))),
        Case::packed("phminposuw", 16, asm(|a| a.phminposuw(xmm0, xmm1))),
        // MPSADBW: two fixed imm8s so both the src block and dst offset vary.
        Case::packed("mpsadbw_0", 16, asm(|a| a.mpsadbw(xmm0, xmm1, 0))),
        Case::packed("mpsadbw_5", 16, asm(|a| a.mpsadbw(xmm0, xmm1, 5))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The extract family with a **memory** destination — the operand shape
/// `isa_surface` structurally cannot measure.
///
/// `PEXTRB`, `PEXTRW`, `PEXTRD`, `PEXTRQ` and `EXTRACTPS` each have one `Code`
/// whose name says `r32m8`/`r32m16`/`rm32`/`rm64`: one encoding, two operand
/// shapes. `isa_surface`'s probe builds **one canonical shape per `Code`** and
/// picks the register, so every one of these was recorded `Executes` on the
/// strength of a shape that is not the one under test here. `PEXTRW m16, xmm,
/// imm8` was in fact returning `UnsupportedInstruction` the whole time
/// — `execute_pextrw`'s match had no memory arm — and nothing in the tree
/// could see it. This test is what covers that shape now.
///
/// Two things have to be separable, and both are:
///
/// * **The store happens at all.** A refusal is reported as "remu64 refused to
///   execute", not as a divergence, which is how the `PEXTRW` bug surfaces.
/// * **The store is exactly 1, 2, 4 or 8 bytes wide.** The scratch page is
///   refilled with fresh noise every iteration and compared byte for byte, so a
///   store that runs past its width lands on noise and is named down to the
///   offset.
///
/// Half the immediates are **above the lane count** — `imm8` is masked to
/// `[3:0]`/`[2:0]`/`[1:0]`/`[0]` and a roster that never exceeds it cannot tell
/// a correct mask from a missing one.
#[test]
fn legacy_extract_to_memory() {
    let cases = vec![
        Case::float_to_memory(
            "pextrb m8 idx 11",
            8,
            asm(|a| a.pextrb(byte_ptr(rsp + X87_DST), xmm1, 11u32)),
        )
        .integer_sources(),
        // 0x1D & 0x0F = 13.
        Case::float_to_memory(
            "pextrb m8 idx 0x1D",
            8,
            asm(|a| a.pextrb(byte_ptr(rsp + X87_DST), xmm1, 0x1Du32)),
        )
        .integer_sources(),
        // The one that was broken: `Pextrw_r32m16_xmm_imm8` in its memory shape.
        Case::float_to_memory(
            "pextrw m16 idx 6",
            16,
            asm(|a| a.pextrw(word_ptr(rsp + X87_DST), xmm1, 6u32)),
        )
        .integer_sources(),
        // 0xAF & 7 = 7.
        Case::float_to_memory(
            "pextrw m16 idx 0xAF",
            16,
            asm(|a| a.pextrw(word_ptr(rsp + X87_DST), xmm1, 0xAFu32)),
        )
        .integer_sources(),
        Case::float_to_memory(
            "pextrd m32 idx 3",
            32,
            asm(|a| a.pextrd(dword_ptr(rsp + X87_DST), xmm1, 3u32)),
        )
        .integer_sources(),
        // 0xF6 & 3 = 2.
        Case::float_to_memory(
            "pextrd m32 idx 0xF6",
            32,
            asm(|a| a.pextrd(dword_ptr(rsp + X87_DST), xmm1, 0xF6u32)),
        )
        .integer_sources(),
        Case::float_to_memory(
            "pextrq m64 idx 1",
            64,
            asm(|a| a.pextrq(qword_ptr(rsp + X87_DST), xmm1, 1u32)),
        )
        .integer_sources(),
        // 0xFE & 1 = 0.
        Case::float_to_memory(
            "pextrq m64 idx 0xFE",
            64,
            asm(|a| a.pextrq(qword_ptr(rsp + X87_DST), xmm1, 0xFEu32)),
        )
        .integer_sources(),
        // EXTRACTPS is PEXTRD's float-domain twin and the same dword store.
        Case::float_to_memory(
            "extractps m32 idx 2",
            32,
            asm(|a| a.extractps(dword_ptr(rsp + X87_DST), xmm1, 2u32)),
        )
        .integer_sources(),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Packed shifts. Two things to get wrong: the arithmetic ones replicate the
// sign bit while the logical ones bring in zeros, and an out-of-range count
// zeroes the lane (or, for PSRA*, fills it with the sign) rather than wrapping
// the way a scalar shift's masked count does. The register-count forms take the
// whole 64-bit count from XMM1's low quadword, which the generator regularly
// makes enormous — that is the out-of-range path, not an accident.
// ---------------------------------------------------------------------------

#[test]
fn packed_shift() {
    let cases = vec![
        Case::packed("psllw imm 3", 16, asm(|a| a.psllw(xmm0, 3))),
        Case::packed("pslld imm 3", 32, asm(|a| a.pslld(xmm0, 3))),
        Case::packed("psllq imm 3", 64, asm(|a| a.psllq(xmm0, 3))),
        Case::packed("psrlw imm 3", 16, asm(|a| a.psrlw(xmm0, 3))),
        Case::packed("psrld imm 3", 32, asm(|a| a.psrld(xmm0, 3))),
        Case::packed("psrlq imm 3", 64, asm(|a| a.psrlq(xmm0, 3))),
        Case::packed("psraw imm 3", 16, asm(|a| a.psraw(xmm0, 3))),
        Case::packed("psrad imm 3", 32, asm(|a| a.psrad(xmm0, 3))),
        // At and past the lane width, where the packed rule (result is zero, or
        // all sign for PSRA*) parts company with the scalar masked-count rule.
        // The logical forms zero the destination outright, whatever was in it,
        // which is the answer being checked rather than a weak input. The
        // arithmetic form does not: it fills each lane with that lane's sign,
        // so its result still varies and still has unequal lanes.
        Case::packed("psllw imm 16", 16, asm(|a| a.psllw(xmm0, 16))).shaped(LaneShape::Pinned),
        Case::packed("psrlw imm 16", 16, asm(|a| a.psrlw(xmm0, 16))).shaped(LaneShape::Pinned),
        Case::packed("psraw imm 16", 16, asm(|a| a.psraw(xmm0, 16))),
        Case::packed("psrad imm 32", 32, asm(|a| a.psrad(xmm0, 32))),
        // The same boundary at the other two lane widths, and the reason the
        // word forms above are not enough. Each of these six handlers carries
        // its own `if count < LANE_BITS` — six separate copies of the rule, not
        // one — so a count of exactly 16 says nothing about the dword and
        // quadword copies. The mutation sweep of 2026-09-08 proved it: with
        // only the `imm 16` pair present, flipping `< 32` to `<= 32` in PSLLD
        // and `< 64` to `<= 64` in PSLLQ/PSRLQ left the whole suite green,
        // while the identical flip in PSLLW/PSRLW was killed by the two cases
        // above. Past the boundary is covered too — one step over is the same
        // arm as a thousand — so `imm 33`/`imm 65` would add nothing that
        // `imm 32`/`imm 64` does not; it is the boundary itself that no case
        // reached.
        Case::packed("pslld imm 32", 32, asm(|a| a.pslld(xmm0, 32))).shaped(LaneShape::Pinned),
        Case::packed("psrld imm 32", 32, asm(|a| a.psrld(xmm0, 32))).shaped(LaneShape::Pinned),
        Case::packed("psllq imm 64", 64, asm(|a| a.psllq(xmm0, 64))).shaped(LaneShape::Pinned),
        Case::packed("psrlq imm 64", 64, asm(|a| a.psrlq(xmm0, 64))).shaped(LaneShape::Pinned),
        Case::packed("psllw imm 0", 16, asm(|a| a.psllw(xmm0, 0))),
        Case::packed("psllw xmm", 16, asm(|a| a.psllw(xmm0, xmm1))),
        Case::packed("psrlw xmm", 16, asm(|a| a.psrlw(xmm0, xmm1))),
        Case::packed("psraw xmm", 16, asm(|a| a.psraw(xmm0, xmm1))),
        Case::packed("pslld xmm", 32, asm(|a| a.pslld(xmm0, xmm1))),
        Case::packed("psrld xmm", 32, asm(|a| a.psrld(xmm0, xmm1))),
        Case::packed("psrad xmm", 32, asm(|a| a.psrad(xmm0, xmm1))),
        Case::packed("psllq xmm", 64, asm(|a| a.psllq(xmm0, xmm1))),
        Case::packed("psrlq xmm", 64, asm(|a| a.psrlq(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Widening moves. The destination lane is twice the source lane, and the
// question is whether the top bit of the source came along — which only
// separates PMOVSX from PMOVZX on a source lane whose high bit is set, a value
// the generator's signed boundaries produce on demand.
// ---------------------------------------------------------------------------

#[test]
fn packed_widen() {
    let cases = vec![
        Case::packed("pmovsxbw", 16, asm(|a| a.pmovsxbw(xmm0, xmm1))),
        Case::packed("pmovsxbd", 32, asm(|a| a.pmovsxbd(xmm0, xmm1))),
        Case::packed("pmovsxbq", 64, asm(|a| a.pmovsxbq(xmm0, xmm1))),
        Case::packed("pmovsxwd", 32, asm(|a| a.pmovsxwd(xmm0, xmm1))),
        Case::packed("pmovsxwq", 64, asm(|a| a.pmovsxwq(xmm0, xmm1))),
        Case::packed("pmovsxdq", 64, asm(|a| a.pmovsxdq(xmm0, xmm1))),
        Case::packed("pmovzxbw", 16, asm(|a| a.pmovzxbw(xmm0, xmm1))),
        Case::packed("pmovzxbd", 32, asm(|a| a.pmovzxbd(xmm0, xmm1))),
        Case::packed("pmovzxbq", 64, asm(|a| a.pmovzxbq(xmm0, xmm1))),
        Case::packed("pmovzxwd", 32, asm(|a| a.pmovzxwd(xmm0, xmm1))),
        Case::packed("pmovzxwq", 64, asm(|a| a.pmovzxwq(xmm0, xmm1))),
        Case::packed("pmovzxdq", 64, asm(|a| a.pmovzxdq(xmm0, xmm1))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// PSADBW stands alone: sixteen byte differences summed into two quadwords, so
// it crosses lanes by design and is the one case here where a result lane
// legitimately depends on eight input lanes at once.
// ---------------------------------------------------------------------------

#[test]
fn packed_sad() {
    let cases = vec![Case::packed("psadbw", 64, asm(|a| a.psadbw(xmm0, xmm1)))];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The integer-domain moves: the non-temporal stores, the streaming load, LDDQU
// and MASKMOVDQU.
//
// Four of the five are ordinary moves wearing a cache hint. That is exactly why
// they are here rather than trusted: "it is the same as MOVDQA" is a claim
// about an instruction nobody has run, and the way it goes wrong is a wrong
// direction or a wrong width, not a wrong cache policy. The scratch page is
// refilled with fresh noise every iteration, so a store that wrote the wrong
// number of bytes, or to the wrong address, differs from the hardware's page
// and the comparison names the first byte.
//
// MASKMOVDQU is the one that is genuinely its own instruction, and it gets its
// own section below.
// ---------------------------------------------------------------------------

#[test]
fn nontemporal_and_streaming_moves() {
    let cases = vec![
        // Loads: the destination is XMM0, so the packed checks apply and the
        // source is the drawn XMM1 planted in the scratch page.
        Case::packed(
            "movntdqa xmm, m128",
            8,
            asm(|a| a.movntdqa(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        Case::packed(
            "lddqu xmm, m128",
            8,
            asm(|a| a.lddqu(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        // Stores: the result is the page, not a register, so none of the packed
        // result checks would be saying anything about them — see
        // `Case::float_to_memory` in main.rs for the same argument on the float
        // side.
        Case::new(
            "movntdq m128, xmm",
            asm(|a| a.movntdq(xmmword_ptr(rsp + X87_DST), xmm0)),
        ),
        // MOVNTI is the general-purpose member of the family: the same
        // non-temporal store with a GPR source, at both widths, because the
        // width is the only thing about it that can be wrong.
        Case::new(
            "movnti m32, r32",
            asm(|a| a.movnti(dword_ptr(rsp + X87_DST), eax)),
        ),
        Case::new(
            "movnti m64, r64",
            asm(|a| a.movnti(qword_ptr(rsp + X87_DST), rax)),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `MASKMOVDQU xmm1, xmm2` — sixteen byte-wide stores to `DS:(E)DI`, each one
/// conditional on bit 7 of the corresponding mask byte.
///
/// Two things separate a right implementation from a wrong one, and neither is
/// the arithmetic, because there is none.
///
/// **The address is implicit.** It is in RDI and appears in no operand, so a
/// drawn RDI would name unmapped memory — which on the hardware side is not a
/// failed comparison but an access violation inside the stub. `Case::pointing`
/// puts it in the scratch window as part of the input both engines are handed.
///
/// **A masked-off byte must not be written.** The random case below reaches
/// both answers on every draw: `gen_xmm` at byte lanes draws the all-zero and
/// all-ones operands one time in eight each, and mixed masks the rest of the
/// time, so roughly half the sixteen bytes are masked off in a typical draw and
/// every byte position is masked off many times across a run. The two pinned
/// cases then make the extremes something the roster states rather than
/// something the generator happens to supply: with the mask cleared the sixteen
/// bytes at RDI must still hold the harness's noise, byte for byte, and with it
/// set they must all have been replaced. An implementation that wrote all
/// sixteen unconditionally fails the first; one that wrote none fails the
/// second.
///
/// The mask register is built inside the case rather than drawn, because
/// nothing in the harness can pin one register's value while leaving the other
/// free — and both engines run the same two instructions, so `PXOR`/`PCMPEQB`
/// are part of the comparison rather than a hole in it.
#[test]
fn maskmovdqu_stores_only_the_selected_bytes() {
    let cases = vec![
        Case::new("maskmovdqu", asm(|a| a.maskmovdqu(xmm0, xmm1))).pointing(RDI_INDEX, X87_DST),
        Case::new(
            "maskmovdqu (mask all clear)",
            asm(|a| {
                a.pxor(xmm1, xmm1)?;
                a.maskmovdqu(xmm0, xmm1)
            }),
        )
        .pointing(RDI_INDEX, X87_DST),
        Case::new(
            "maskmovdqu (mask all set)",
            asm(|a| {
                a.pcmpeqb(xmm1, xmm1)?;
                a.maskmovdqu(xmm0, xmm1)
            }),
        )
        .pointing(RDI_INDEX, X87_DST),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// SHA-NI — the seven SHA-1/SHA-256 round primitives, the family
// `CPUID.(07H,0):EBX` bit 29 promises.
//
// # Why these belong to the packed roster
//
// They are legacy-SSE encodings over 32-bit lanes of XMM registers, they write
// no flag, and every case below declares `lanes = 32` so a divergence names the
// dword that moved. What is unusual about them is that there is no arithmetic
// to get wrong — the operations are fixed permutations of dwords through
// rotates, XORs and wrapping adds — so **every** plausible mistake is about
// which operand supplied what, and each one produces a well-formed 128-bit
// answer that looks like a hash round. That is what the roster has to be built
// against.
//
// # This host executes all seven, and said so before any of it was written
//
// `CPUID.(07H,0):EBX` bit 29 reads 1 here, and — because a model name is not
// evidence — all seven were then assembled, executed and checked against a
// reference model of the SDM pseudocode, which agreed with silicon bit for bit
// on all ten forms (the four `SHA1RNDS4` selectors count separately). The
// ignored `imm8` bits were measured the same way: `0xFC`, `0xFD`, `0xFE` and
// `0xFF` answered exactly as `0`, `1`, `2` and `3`, and `0x04` exactly as `0`.
// ---------------------------------------------------------------------------

/// How many SHA cases skipped for lack of the host feature. See `AVX_SKIPPED`
/// in `avx.rs`, whose reasoning this mirrors.
static SHA_SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether this host can execute SHA-NI at all. The oracle runs the instruction
/// on the host, so without the feature the stub takes `#UD` and the test
/// process with it.
///
/// `pub(crate)` because `legacy_sse_wide.rs` gates the family's upper-half
/// representative on the same answer.
pub(crate) fn host_has_sha() -> bool {
    sha_check(
        std::arch::is_x86_feature_detected!("sha"),
        std::env::var("REMU64_REQUIRE_SHA").as_deref() == Ok("1"),
    )
}

/// The decision behind the above, taking its inputs as arguments so the
/// strict-mode panic path can be exercised on a host that *has* the feature.
/// Mirrors `avx_check` in `avx.rs`.
fn sha_check(present: bool, strict: bool) -> bool {
    if present {
        return true;
    }
    SHA_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if strict {
        panic!(
            "REMU64_REQUIRE_SHA=1 but this host reports no SHA-NI support: the \
             SHA comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!("skipping: this host has no SHA-NI, so those cases cannot run");
    false
}

#[cfg(test)]
mod sha_check_tests {
    use super::*;

    /// The path a host without SHA-NI would take with the opt-in set.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = SHA_SKIPPED.load(std::sync::atomic::Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| sha_check(false, true));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            SHA_SKIPPED.load(std::sync::atomic::Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no feature, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!sha_check(false, false));
    }

    /// The opt-in must never fire when the feature is actually present.
    #[test]
    fn present_short_circuits_before_the_strict_check() {
        assert!(sha_check(true, true));
    }
}

/// A SHA case whose destination is XMM0: 32-bit lanes, and subject to the
/// packed coverage checks, which read the result out of XMM0.
fn sha_case(name: impl Into<String>, insn: Vec<u8>) -> Case {
    Case::packed(name, 32, insn)
}

/// A SHA case whose destination is **not** XMM0 — `SHA256RNDS2`, whose third
/// source is the implicit XMM0 and which therefore must not also write it.
///
/// `Case::float_to_gpr`'s argument, in the integer key: the packed coverage
/// checks read XMM0, so declaring this case packed would assert that the
/// *input* varied and had mixed lanes, which is true of every draw and says
/// nothing about the instruction. What decides this case is the same thing that
/// decides every case — the full byte-for-byte comparison of all sixteen XMM
/// registers against the hardware, which sees XMM2 either way. The lane width
/// is still set, because it is what structures the drawn operands and what a
/// divergence report counts in.
fn sha_case_off_xmm0(name: impl Into<String>, insn: Vec<u8>) -> Case {
    let mut case = Case::new(name, insn);
    case.lanes = 32;
    case
}

/// The `SHA1RNDS4` `imm8` roster, and why each value is in it.
///
/// * `0`, `1`, `2`, `3` — all four round functions and all four constants. Two
///   of the four (`1` and `3`) share the same function and differ only in `K`,
///   so a roster missing either cannot tell the constants apart; and a roster of
///   `0` alone tests one quarter of the instruction.
/// * `0xFC` and `0xFF` — selectors `0` and `3` with every ignored bit (7:2) set.
///   Silicon answers them identically to `0x00` and `0x03`, so an
///   implementation that switched on the whole `imm8`, or that masked to three
///   bits instead of two, is separated here and nowhere else.
const SHA1_IMMS: [u32; 6] = [0x00, 0x01, 0x02, 0x03, 0xFC, 0xFF];

/// `SHA1MSG1`, `SHA1MSG2` and `SHA1NEXTE` — the SHA-1 message schedule and the
/// `E`-term fold, in their register and `m128` forms.
///
/// Operand *order* is the mistake these are built against, and it is invisible
/// on symmetric inputs. `gen_state` relates XMM1 to XMM0 on five draws in eight
/// — equal, complemented, negated, one lane perturbed, rotated by a lane — and
/// draws them independently otherwise, so the two operands are unequal on all
/// but one draw in eight and their dword lanes are in general position. All
/// three of these instructions read a *different subset* of each source
/// (`SHA1MSG1` takes SRC2's top two dwords, `SHA1MSG2` its bottom three,
/// `SHA1NEXTE` passes three of SRC2's four through untouched), so a swap of
/// SRC1 and SRC2 changes the answer in every case.
#[test]
fn sha1_message_schedule() {
    if !host_has_sha() {
        return;
    }
    let cases = vec![
        sha_case("sha1msg1 xmm,xmm", asm(|a| a.sha1msg1(xmm0, xmm1))),
        sha_case(
            "sha1msg1 xmm,m128",
            asm(|a| a.sha1msg1(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        sha_case("sha1msg2 xmm,xmm", asm(|a| a.sha1msg2(xmm0, xmm1))),
        sha_case(
            "sha1msg2 xmm,m128",
            asm(|a| a.sha1msg2(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        sha_case("sha1nexte xmm,xmm", asm(|a| a.sha1nexte(xmm0, xmm1))),
        sha_case(
            "sha1nexte xmm,m128",
            asm(|a| a.sha1nexte(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `SHA1RNDS4 xmm1, xmm2/m128, imm8` at every selector, plus two values with
/// the ignored bits set. See [`SHA1_IMMS`].
#[test]
fn sha1_rnds4_every_selector() {
    if !host_has_sha() {
        return;
    }
    let mut cases = Vec::new();
    for imm in SHA1_IMMS {
        cases.push(sha_case(
            format!("sha1rnds4 xmm,xmm {imm:#04x}"),
            asm(|a| a.sha1rnds4(xmm0, xmm1, imm)),
        ));
        cases.push(
            sha_case(
                format!("sha1rnds4 xmm,m128 {imm:#04x}"),
                asm(|a| a.sha1rnds4(xmm0, xmmword_ptr(rsp + X87_SRC_B), imm)),
            )
            .from_memory(),
        );
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `SHA256MSG1` and `SHA256MSG2` — the SHA-256 message schedule.
///
/// Each reads only part of SRC2 (`MSG1` its lowest dword, `MSG2` its top two),
/// and each computes its upper results from its own lower ones rather than from
/// inputs, so the four output lanes are not interchangeable and a shifted
/// window is wrong in every lane but at most one.
///
/// `σ0` and `σ1` both end in a **shift**, not a rotate — one character apart —
/// and the difference only appears in the bits the shift discards, which is why
/// the comparison is against silicon and not against a second reading.
#[test]
fn sha256_message_schedule() {
    if !host_has_sha() {
        return;
    }
    let cases = vec![
        sha_case("sha256msg1 xmm,xmm", asm(|a| a.sha256msg1(xmm0, xmm1))),
        sha_case(
            "sha256msg1 xmm,m128",
            asm(|a| a.sha256msg1(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
        sha_case("sha256msg2 xmm,xmm", asm(|a| a.sha256msg2(xmm0, xmm1))),
        sha_case(
            "sha256msg2 xmm,m128",
            asm(|a| a.sha256msg2(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `SHA256RNDS2 xmm1, xmm2/m128, <XMM0>` — two SHA-256 rounds, and the one
/// instruction in this family with an operand that is in no operand.
///
/// **XMM0 is the third source and is not encoded.** So the destination here is
/// XMM2 and the explicit source XMM3 — three registers `gen_state` draws
/// independently, which means XMM0 differs from *both* explicit operands on
/// essentially every draw. Written the obvious way, `sha256rnds2 xmm0, xmm1`,
/// the destination and the implicit source are the same register and an
/// implementation that read the destination in XMM0's place would agree on
/// every input; written `sha256rnds2 xmm1, xmm0` the explicit source and the
/// implicit one would coincide instead. Neither of those shapes can see the
/// mistake, and both look like a test of SHA256RNDS2.
///
/// The `m128` form loads XMM1's drawn value out of the scratch page, so its
/// three operands are XMM2 (destination), the loaded XMM1 draw and XMM0 — again
/// three separate draws.
///
/// XMM0 carries the two `W+K` terms in its **low** two dwords, low one first,
/// while the working variables are read from the high dwords down. Getting that
/// backwards swaps the two rounds' constants and produces a perfectly
/// well-formed wrong state.
#[test]
fn sha256_rnds2_reads_its_third_source_from_xmm0() {
    if !host_has_sha() {
        return;
    }
    let cases = vec![
        sha_case_off_xmm0("sha256rnds2 xmm,xmm", asm(|a| a.sha256rnds2(xmm2, xmm3))),
        sha_case_off_xmm0(
            "sha256rnds2 xmm,m128",
            asm(|a| a.sha256rnds2(xmm2, xmmword_ptr(rsp + X87_SRC_B))),
        )
        .from_memory(),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The encodings are asserted, not intended — see `clmul.rs` for the argument.
/// Seven mnemonics, each in its register and memory form, plus the fact that
/// `iced_x86` really does emit the two-operand `SHA256RNDS2` whose third source
/// is implicit.
#[test]
fn the_sha_roster_covers_the_encodings_it_claims() {
    use iced_x86::{Code, Decoder, DecoderOptions};

    let expected: [(&str, Vec<u8>, Code); 14] = [
        (
            "sha1msg1 xmm,xmm",
            asm(|a| a.sha1msg1(xmm0, xmm1)),
            Code::Sha1msg1_xmm_xmmm128,
        ),
        (
            "sha1msg1 xmm,m128",
            asm(|a| a.sha1msg1(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
            Code::Sha1msg1_xmm_xmmm128,
        ),
        (
            "sha1msg2 xmm,xmm",
            asm(|a| a.sha1msg2(xmm0, xmm1)),
            Code::Sha1msg2_xmm_xmmm128,
        ),
        (
            "sha1msg2 xmm,m128",
            asm(|a| a.sha1msg2(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
            Code::Sha1msg2_xmm_xmmm128,
        ),
        (
            "sha1nexte xmm,xmm",
            asm(|a| a.sha1nexte(xmm0, xmm1)),
            Code::Sha1nexte_xmm_xmmm128,
        ),
        (
            "sha1nexte xmm,m128",
            asm(|a| a.sha1nexte(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
            Code::Sha1nexte_xmm_xmmm128,
        ),
        (
            "sha1rnds4 xmm,xmm",
            asm(|a| a.sha1rnds4(xmm0, xmm1, 3u32)),
            Code::Sha1rnds4_xmm_xmmm128_imm8,
        ),
        (
            "sha1rnds4 xmm,m128",
            asm(|a| a.sha1rnds4(xmm0, xmmword_ptr(rsp + X87_SRC_B), 3u32)),
            Code::Sha1rnds4_xmm_xmmm128_imm8,
        ),
        (
            "sha256msg1 xmm,xmm",
            asm(|a| a.sha256msg1(xmm0, xmm1)),
            Code::Sha256msg1_xmm_xmmm128,
        ),
        (
            "sha256msg1 xmm,m128",
            asm(|a| a.sha256msg1(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
            Code::Sha256msg1_xmm_xmmm128,
        ),
        (
            "sha256msg2 xmm,xmm",
            asm(|a| a.sha256msg2(xmm0, xmm1)),
            Code::Sha256msg2_xmm_xmmm128,
        ),
        (
            "sha256msg2 xmm,m128",
            asm(|a| a.sha256msg2(xmm0, xmmword_ptr(rsp + X87_SRC_B))),
            Code::Sha256msg2_xmm_xmmm128,
        ),
        (
            "sha256rnds2 xmm,xmm",
            asm(|a| a.sha256rnds2(xmm2, xmm3)),
            Code::Sha256rnds2_xmm_xmmm128,
        ),
        (
            "sha256rnds2 xmm,m128",
            asm(|a| a.sha256rnds2(xmm2, xmmword_ptr(rsp + X87_SRC_B))),
            Code::Sha256rnds2_xmm_xmmm128,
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
        // The implicit third source really is implicit: two encoded operands,
        // and XMM0 named by neither. If a future `iced_x86` started reporting
        // it as a third operand, the handler's `Register::XMM0` would still be
        // right — but this assertion is what would say the shape changed.
        if label.starts_with("sha256rnds2") {
            assert_eq!(
                inst.op_count(),
                2,
                "`{label}`: SHA256RNDS2's XMM0 source is not an encoded operand"
            );
        }
    }
}

/// The exemption this roster owns: **MMX**.
///
/// Here rather than in `census.rs` because this is the file that measured it.
/// The dispatch table is not empty of MMX mnemonics — iced names
/// `PADDB mm, mm/m64` and `PADDB xmm, xmm/m128` alike, and dispatch is on
/// `Mnemonic` — so an MM-operand encoding reaches a handler and
/// `isa_surface.expected` records it as `Executes`. What it reaches then
/// refuses the MM operand, and remu64's CPUID clears the MMX bit to match. So
/// there is no MM register file to hold an input, nothing to load one from, and
/// nothing to compare afterwards: a case cannot be *written*, not merely has
/// not been.
///
/// The predicate is iced's own operand metadata rather than a name pattern.
/// `Movd_mm_rm32` and `Pextrw_r32_mm_imm8` have no shared spelling and no
/// shared CPUID feature — PEXTRW's MM form is SSE, not MMX — but both name an
/// MM register in `OpCodeInfo::op_kinds`, which is the actual reason neither
/// can be run.
pub(crate) const ORACLE_EXEMPTIONS: &[crate::census::Exemption] = &[crate::census::Exemption {
    label: "MMX: remu64 has no MM registers",
    reason: "the handler an MM-operand encoding dispatches to refuses the \
                 operand and CPUID clears the MMX bit to match, so there is no \
                 register file to put an input in and nothing to compare. P1.13 \
                 is the open decision about whether to implement or to \
                 document. See main.rs, 'MMX'.",
    covers: names_an_mm_register,
}];

/// Whether any of `code`'s operands is an MM register, by iced's metadata.
fn names_an_mm_register(code: iced_x86::Code) -> bool {
    use iced_x86::OpCodeOperandKind as K;
    code.op_code()
        .op_kinds()
        .iter()
        .any(|kind| matches!(kind, K::mm_reg | K::mm_rm | K::mm_or_mem))
}
