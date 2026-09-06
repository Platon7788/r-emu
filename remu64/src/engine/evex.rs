//! The EVEX guard: one funnel that refuses any AVX-512 encoding carrying a
//! feature the handler it would land on does not model.
//!
//! # The bug this exists to remove
//!
//! remu64 dispatches on [`Mnemonic`], and an EVEX encoding decodes to the
//! *same* mnemonic as its VEX sibling. `vaddps xmm0{k1}, xmm1, xmm2`
//! (`62 F1 74 09 58 C2`) decodes to `Mnemonic::Vaddps` and therefore landed on
//! the 128-bit VEX handler — which knows nothing about `k1`. With `k1 = 0` and
//! merge-masking the SDM requires the destination to be left *untouched*;
//! remu64 wrote all four lanes. 561 of the 1,733 64-bit EVEX encodings reached
//! a handler that way.
//!
//! That is the confidently-wrong-answer shape this project exists to remove.
//! A halt is honest; a wrong vector is not.
//!
//! # Why the refusal is per-feature and not per-encoding
//!
//! A blanket "reject every EVEX encoding" would be wrong twice over.
//!
//! First, remu64 genuinely models some of AVX-512. `CpuState` has a real
//! `k_regs` file; `execute_vpxorq` reads the opmask, honours merge-versus-zero
//! masking, and expands an embedded broadcast (see
//! `instructions/sse_logical.rs` and `tests/vpxorq_test.rs`, which check it
//! against AVX-512F hardware); and `execute_vpcmpeqb` implements the EVEX
//! mask-*destination* form, routing on the destination's register class exactly
//! because one mnemonic covers both encodings. Refusing those would delete
//! working behaviour — and `execute_vpcmpeqb` shows why the granularity has to
//! be per feature and not per handler, since it models the mask destination but
//! *not* a write-mask on it, and so must keep one and lose the other.
//!
//! Second — see "Plain EVEX runs" below — an EVEX encoding carrying *none* of
//! these features is bit-for-bit the same computation as its VEX sibling over
//! the state remu64 actually has.
//!
//! So the question this module answers is not "is this EVEX?" but "does the
//! handler this will reach model everything this particular encoding carries?"
//!
//! # Plain EVEX runs
//!
//! An EVEX encoding carrying none of [`EvexFeature`]'s bits is allowed through
//! to the VEX handler for its mnemonic, and the argument is that there is
//! nothing left to get wrong.
//!
//! Strip the opmask, the broadcast, the embedded rounding and the ZMM width,
//! and `EVEX.128 vaddps xmm0, xmm1, xmm2` computes exactly what
//! `VEX.128 vaddps xmm0, xmm1, xmm2` computes, into exactly the same
//! destination. The one architectural difference is the upper-bits rule: the
//! VEX form zeroes `VLMAX-1:128` (bits 255:128) while the EVEX form zeroes
//! `MAXVL-1:128` (bits 511:128). remu64 has **no ZMM register file** — see
//! `cpu.rs`, whose vector state stops at YMM, and `convert_register`, which has
//! no ZMM arm — so bits 511:256 are not state this engine has. The two
//! encodings are therefore indistinguishable in every value remu64 can hold or
//! report, and refusing one of them would halt a run remu64 can answer
//! correctly. This project prefers a halt to a wrong answer; it does not prefer
//! a halt to a *right* one.
//!
//! The case against, which is real: a CPU without AVX-512 raises `#UD` on any
//! EVEX prefix, and remu64's CPUID deliberately does not advertise AVX-512
//! (`tests/cpuid_honesty_test.rs`), so a guest reaching this instruction did so
//! without asking. Executing it is arguably a capability the CPUID tables say
//! remu64 does not have. Against that: rdex's job is to get a real function to
//! run and produce a right answer, not to referee whether the compiler that
//! emitted it was entitled to; `-mavx512vl` fills ordinary float and integer
//! loops with unmasked EVEX.128 and EVEX.256 forms that differ from their VEX
//! siblings in nothing observable here. Halting those would cost real
//! capability for zero correctness. And the alternative — blanket refusal —
//! would also delete `VPXORQ`'s hardware-verified opmask support and
//! `VPCMPEQB`'s mask destination, both of which are EVEX-only with no VEX form
//! to fall back to.
//!
//! **If a ZMM register file is ever added, this decision has to be re-argued**,
//! because bits 511:256 stop being unobservable the moment they exist. Until
//! then, [`EvexFeature::ZMM`] refuses every encoding that could notice.
//! `plain_evex_is_allowed_through` pins the decision so that reversing it is a
//! deliberate edit to this argument rather than a drift.
//!
//! # Where the check sits
//!
//! [`guard`] is called from the first line of
//! `ExecutionContext::execute_instruction`, *before* the `match` on the
//! mnemonic and before any guest-visible side effect (including the x87
//! last-instruction-pointer update). `execute_instruction` has exactly one
//! caller, `step_inner`, so there is no second path into the dispatch table:
//! every instruction remu64 executes passes through here first.
//!
//! That placement is what makes the property below hold *structurally* rather
//! than by everyone remembering.
//!
//! # Default-deny
//!
//! [`modelled_features`] is a **separate** match from the dispatch table, and
//! its fall-through arm returns [`EvexFeature::empty()`]. A mnemonic is
//! therefore assumed to model *nothing* about EVEX until somebody writes it
//! into that table on purpose.
//!
//! The consequence is the property that matters, and P1.10's FMA landing is
//! the worked example rather than a hypothetical now: adding
//! `Mnemonic::Vfmadd231ps => self.execute_fma(inst)` to the dispatch table
//! gained its author the VEX form and nothing else. The masked, broadcast, or
//! rounded EVEX forms keep being refused until that author also opts in here
//! — which is a line of code they have to write while looking at this
//! documentation. Widening the exposure cannot happen by omission.
//! `modelled_features`'s unit tests pin that.

use crate::error::{EmulatorError, Result};
use bitflags::bitflags;
use iced_x86::{EncodingKind, Instruction, Mnemonic, OpKind, RoundingControl};

bitflags! {
    /// The things an EVEX encoding can carry that a VEX-shaped handler has no
    /// way to honour.
    ///
    /// Used in two directions: [`carried_features`] reads them off a decoded
    /// instruction, and [`modelled_features`] states which of them a given
    /// mnemonic's handler actually implements. Anything in the first that is
    /// not in the second is a refusal.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct EvexFeature: u8 {
        /// `EVEX.aaa != 0` — a `k1`-`k7` opmask selecting which lanes are
        /// written. Ignoring it writes lanes the architecture requires to be
        /// left alone.
        const OPMASK = 1 << 0;
        /// `EVEX.z` — masked-out lanes are zeroed rather than merged. Only
        /// meaningful alongside `OPMASK`, and tracked separately because a
        /// handler can model merging without modelling zeroing.
        const ZEROING = 1 << 1;
        /// `EVEX.b` on a memory operand — one element is replicated across
        /// every lane instead of a full vector being loaded. Reading the
        /// operand as a plain vector reads past the element and produces
        /// garbage in every lane but the first.
        const BROADCAST = 1 << 2;
        /// `EVEX.b` on a register operand — embedded rounding control, which
        /// overrides MXCSR.RC for this one instruction.
        const ROUNDING = 1 << 3;
        /// Suppress-all-exceptions, without embedded rounding.
        const SAE = 1 << 4;
        /// A 512-bit operand: a ZMM register, a ZMM VSIB index, or 512 bits of
        /// *memory* — the width, not the name, because the third of those names
        /// no ZMM anywhere and was the hole `carried_features` documents.
        /// remu64 has no ZMM register file at all, so there is nothing to
        /// model; this is checked here rather than left to `convert_register`
        /// so that the refusal is deliberate and named instead of a side effect
        /// of a lookup table not having an entry.
        const ZMM = 1 << 5;
        /// An explicit `k0`-`k7` operand — an EVEX compare writing its result
        /// to a mask register (`vpcmpeqd k1, xmm2, xmm3`) rather than to the
        /// vector destination its VEX sibling writes. Same mnemonic,
        /// completely different destination.
        const MASK_OPERAND = 1 << 6;
    }
}

impl EvexFeature {
    /// How each feature is named in the refusal message.
    ///
    /// The wording is the point of this function existing. Reporting
    /// `UnsupportedInstruction("Vaddps")` would be a lie: `VADDPS` *is*
    /// supported, and saying otherwise sends whoever reads the trace to write
    /// a handler that already exists. What is unsupported is the opmask on
    /// this encoding of it, so that is what the error says.
    fn describe(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for (flag, text) in [
            (EvexFeature::OPMASK, "an EVEX opmask register (k1-k7)"),
            (EvexFeature::ZEROING, "EVEX zeroing-masking (EVEX.z)"),
            (
                EvexFeature::BROADCAST,
                "an EVEX embedded broadcast (EVEX.b)",
            ),
            (EvexFeature::ROUNDING, "EVEX embedded rounding control"),
            (EvexFeature::SAE, "EVEX suppress-all-exceptions"),
            (EvexFeature::ZMM, "a 512-bit ZMM operand"),
            (EvexFeature::MASK_OPERAND, "a mask-register (k0-k7) operand"),
        ] {
            if self.contains(flag) {
                out.push(text);
            }
        }
        out
    }
}

/// Which EVEX features this decoded instruction actually carries.
///
/// Reads the decoder's own view rather than re-parsing the prefix: `EVEX.aaa`,
/// `EVEX.z` and `EVEX.b` are all recovered by iced during decode, and `EVEX.b`
/// is already split by it into the broadcast, rounding and SAE meanings it
/// takes depending on the operand form.
fn carried_features(inst: &Instruction) -> EvexFeature {
    let mut f = EvexFeature::empty();

    if inst.has_op_mask() {
        f |= EvexFeature::OPMASK;
    }
    if inst.zeroing_masking() {
        f |= EvexFeature::ZEROING;
    }
    if inst.is_broadcast() {
        f |= EvexFeature::BROADCAST;
    }
    if inst.rounding_control() != RoundingControl::None {
        f |= EvexFeature::ROUNDING;
    }
    if inst.suppress_all_exceptions() {
        f |= EvexFeature::SAE;
    }

    for i in 0..inst.op_count() {
        match inst.op_kind(i) {
            OpKind::Register => {
                let r = inst.op_register(i);
                if r.is_zmm() {
                    f |= EvexFeature::ZMM;
                }
                if r.is_k() {
                    f |= EvexFeature::MASK_OPERAND;
                }
            }
            OpKind::Memory => {
                // A VSIB gather or scatter can carry a ZMM index even when
                // every explicit operand is 128- or 256-bit.
                if inst.memory_index().is_zmm() {
                    f |= EvexFeature::ZMM;
                }
                // A 512-bit *memory* operand names no ZMM register, and reading
                // this off the register operands alone let three encodings
                // through: `VCVTPD2PS ymm, m512`, `VCVTPD2DQ ymm, m512` and
                // `VCVTTPD2DQ ymm, m512` are `zmm/m512 -> ymm` down-converts,
                // so in their *memory* form every register named is a YMM. They
                // reached `convert_packed`, whose width comes from
                // `memory_size().size() == 32`, which is false here — so it
                // converted the low four doubles of a 512-bit source instead of
                // all eight and wrote half a result. The register form of the
                // same three encodings has always been refused; this is the
                // same refusal, arrived at from the operand's width rather than
                // from its name. Found by probing the second operand shape of
                // every dual-shaped encoding (`tests/isa_surface.rs`'s SHAPE
                // section); a broadcast form is unaffected, since iced reports
                // its memory size as the broadcast *element* and `BROADCAST`
                // refuses it anyway.
                if inst.memory_size().size() == 64 {
                    f |= EvexFeature::ZMM;
                }
            }
            _ => {}
        }
    }

    f
}

/// The EVEX features each mnemonic's handler is known to model.
///
/// **Default-deny.** The fall-through arm is `EvexFeature::empty()`, so a
/// mnemonic that is not named here models nothing and any EVEX form of it
/// carrying a feature is refused — whether or not it has a dispatch arm today,
/// and whether or not one is added tomorrow. Adding an entry is an assertion
/// that the handler reads the field and acts on it, which is only worth making
/// with a test behind it.
fn modelled_features(mnemonic: Mnemonic) -> EvexFeature {
    match mnemonic {
        // `execute_vpxorq` (instructions/sse_logical.rs) reads `op_mask()`,
        // branches on `zeroing_masking()`, and expands `is_broadcast()` into a
        // replicated 64-bit element. All three are checked against AVX-512F
        // hardware by `tests/vpxorq_test.rs`. It has no rounding or SAE form
        // to model, and refuses ZMM operands like everything else.
        Mnemonic::Vpxorq => EvexFeature::OPMASK | EvexFeature::ZEROING | EvexFeature::BROADCAST,
        // `execute_vpcmpeqb` (instructions/packed_integer.rs) routes on the
        // destination's register class precisely because iced gives the VEX
        // vector-destination form and the EVEX mask-destination form the same
        // mnemonic, and it implements the second one: it builds the per-byte
        // comparison bitmap and writes it to `k1`, with the bits above the
        // element count zeroed as the SDM requires.
        //
        // `MASK_OPERAND` and nothing else. That form can also carry a write-mask
        // (`VPCMPEQB k1{k2}, ...`, where every bit `k2` clears must be zeroed in
        // `k1`) and the handler writes the bitmap unconditionally, so the
        // `OPMASK` bit stays out of this set and the masked form is still
        // refused. This is the per-feature granularity earning its keep: one
        // mnemonic, one EVEX feature modelled and one not.
        Mnemonic::Vpcmpeqb => EvexFeature::MASK_OPERAND,
        _ => EvexFeature::empty(),
    }
}

/// Refuse `inst` if it is an EVEX encoding carrying a feature its handler does
/// not model.
///
/// Called from the top of `ExecutionContext::execute_instruction`; see the
/// module docs for why that is the only place it needs to be called from, and
/// for the argument behind the *plain* EVEX case falling through to `Ok`.
pub(crate) fn guard(inst: &Instruction) -> Result<()> {
    if inst.encoding() != EncodingKind::EVEX {
        return Ok(());
    }

    let missing = carried_features(inst) & !modelled_features(inst.mnemonic());
    if missing.is_empty() {
        // Either the handler models everything this encoding carries, or the
        // encoding carries nothing at all — the plain-EVEX case argued under
        // "Plain EVEX runs" in the module docs. Both run.
        return Ok(());
    }

    Err(EmulatorError::UnsupportedInstruction(format!(
        "{:?}: this EVEX encoding carries {}, which remu64's handler for {:?} does not model; \
         refusing rather than executing it as if the field were absent",
        inst.mnemonic(),
        missing.describe().join(", "),
        inst.mnemonic(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    fn decode(bytes: &[u8]) -> Instruction {
        let mut d = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE);
        let inst = d.decode();
        assert_eq!(
            d.last_error(),
            iced_x86::DecoderError::None,
            "test encoding {bytes:x?} did not decode"
        );
        inst
    }

    /// The measured bug, at the level of the guard itself: the exact bytes
    /// from the P1.5 finding carry an opmask and are refused for it.
    #[test]
    fn masked_vaddps_is_refused_naming_the_opmask() {
        // vaddps xmm0{k1}, xmm1, xmm2  (EVEX.128)
        let inst = decode(&[0x62, 0xF1, 0x74, 0x09, 0x58, 0xC2]);
        assert_eq!(inst.mnemonic(), Mnemonic::Vaddps);
        assert_eq!(inst.encoding(), EncodingKind::EVEX);
        let err = guard(&inst).unwrap_err().to_string();
        assert!(err.contains("opmask"), "error must name the feature: {err}");
    }

    /// Default-deny, proved on a mnemonic that now **does** have a dispatch
    /// arm (P1.10's FMA family; `Mnemonic::Vfmadd231ps` dispatches to
    /// `execute_fma`).
    ///
    /// The guard runs before the dispatch `match`, so this refusal does not
    /// depend on whether `Mnemonic::Vfmadd231ps` has a handler — it did not
    /// change when the handler was added, and this test now demonstrates
    /// that directly rather than by forecast: the masked EVEX form stays
    /// refused even though the VEX form works, because nobody has added an
    /// arm for it to `modelled_features`. That is the whole property — a new
    /// handler cannot silently widen the EVEX exposure.
    #[test]
    fn a_working_handlers_masked_evex_form_is_already_refused() {
        assert_eq!(
            modelled_features(Mnemonic::Vfmadd231ps),
            EvexFeature::empty(),
            "an unlisted mnemonic must model no EVEX feature"
        );

        // vfmadd231ps xmm0{k1}, xmm1, xmm2  (EVEX.128)
        let inst = decode(&[0x62, 0xF2, 0x75, 0x09, 0xB8, 0xC2]);
        assert_eq!(inst.mnemonic(), Mnemonic::Vfmadd231ps);
        assert_eq!(carried_features(&inst), EvexFeature::OPMASK);
        let err = guard(&inst).unwrap_err().to_string();
        assert!(err.contains("opmask"), "error must name the feature: {err}");
    }

    /// The opt-in table is short, and says exactly what each entry claims.
    ///
    /// If this fails because an entry was added, the entry needs a test proving
    /// the handler reads that field — not a bigger list here.
    #[test]
    fn the_opt_in_table_is_exactly_what_is_modelled() {
        assert_eq!(
            modelled_features(Mnemonic::Vpxorq),
            EvexFeature::OPMASK | EvexFeature::ZEROING | EvexFeature::BROADCAST
        );
        // VPCMPEQB writes a mask destination but ignores a write-mask, so it
        // opts into one bit and not the other.
        assert_eq!(
            modelled_features(Mnemonic::Vpcmpeqb),
            EvexFeature::MASK_OPERAND
        );
        for m in [
            Mnemonic::Vaddps,
            Mnemonic::Vaddpd,
            Mnemonic::Vpaddd,
            Mnemonic::Vpxord,
            Mnemonic::Vpxor,
            Mnemonic::Vmulps,
            Mnemonic::Vsubps,
            Mnemonic::Vcmpps,
            Mnemonic::Vmovups,
            Mnemonic::Vfmadd231ps,
        ] {
            assert_eq!(
                modelled_features(m),
                EvexFeature::empty(),
                "{m:?} must not be opted in without a handler that reads the field"
            );
        }
    }

    /// `VPXORQ` is EVEX-only and its opmask is modelled, so the guard must let
    /// it through — including the zeroing and broadcast forms. Breaking this
    /// would silently delete the one piece of AVX-512 remu64 has verified
    /// against hardware.
    #[test]
    fn vpxorq_masked_forms_pass_the_guard() {
        // vpxorq xmm0{k1}, xmm1, xmm2
        let merge = decode(&[0x62, 0xF1, 0xF5, 0x09, 0xEF, 0xC2]);
        assert_eq!(merge.mnemonic(), Mnemonic::Vpxorq);
        assert_eq!(carried_features(&merge), EvexFeature::OPMASK);
        assert!(guard(&merge).is_ok());

        // vpxorq xmm0{k1}{z}, xmm1, xmm2
        let zeroing = decode(&[0x62, 0xF1, 0xF5, 0x89, 0xEF, 0xC2]);
        assert_eq!(
            carried_features(&zeroing),
            EvexFeature::OPMASK | EvexFeature::ZEROING
        );
        assert!(guard(&zeroing).is_ok());
    }

    /// Legacy and VEX encodings are not the guard's business at all.
    #[test]
    fn non_evex_encodings_are_untouched() {
        // vaddps xmm0, xmm1, xmm2  (VEX.128)
        let vex = decode(&[0xC5, 0xF0, 0x58, 0xC2]);
        assert_eq!(vex.encoding(), EncodingKind::VEX);
        assert!(guard(&vex).is_ok());

        // add rax, rbx
        let legacy = decode(&[0x48, 0x01, 0xD8]);
        assert_eq!(legacy.encoding(), EncodingKind::Legacy);
        assert!(guard(&legacy).is_ok());
    }

    /// ZMM is refused by name here, rather than being left to fall out of
    /// `convert_register` having no entry for it. The distinction matters:
    /// the second is an accident that a future lookup-table edit could undo.
    #[test]
    fn zmm_operands_are_refused_by_name() {
        // vaddps zmm0, zmm1, zmm2  (EVEX.512, no mask)
        let inst = decode(&[0x62, 0xF1, 0x74, 0x48, 0x58, 0xC2]);
        assert_eq!(inst.mnemonic(), Mnemonic::Vaddps);
        assert!(carried_features(&inst).contains(EvexFeature::ZMM));
        let err = guard(&inst).unwrap_err().to_string();
        assert!(err.contains("ZMM"), "error must name the width: {err}");
    }

    /// The same refusal when the 512 bits are in **memory** and no operand is
    /// named `ZMM` at all.
    ///
    /// `VCVTPD2PS ymm, zmm/m512` converts eight doubles to eight floats. In its
    /// register form the source is a ZMM and the test above refuses it; in its
    /// memory form every register named is a YMM, so reading the width off the
    /// register operands let it through to `convert_packed`, which sizes the
    /// conversion from `memory_size().size() == 32` — false for a 512-bit
    /// operand — and converted four doubles instead of eight. A half-width
    /// answer, silently, from the one code path this module exists to keep
    /// closed.
    ///
    /// Found by `tests/isa_surface.rs`'s SHAPE section, which builds the second
    /// operand shape of every dual-shaped encoding; that file recorded this
    /// encoding as `RefusedByGuard -> Runs` before this arm existed.
    #[test]
    fn a_512_bit_memory_operand_is_refused_even_with_no_zmm_register() {
        // vcvtpd2ps ymm0, zmmword ptr [rax]  (EVEX.512, no mask, no broadcast)
        let inst = decode(&[0x62, 0xF1, 0xFD, 0x48, 0x5A, 0x00]);
        assert_eq!(inst.mnemonic(), Mnemonic::Vcvtpd2ps);
        assert_eq!(inst.op1_kind(), OpKind::Memory);
        assert_eq!(inst.memory_size().size(), 64);
        assert!(
            (0..inst.op_count())
                .all(|i| inst.op_kind(i) != OpKind::Register || !inst.op_register(i).is_zmm()),
            "the point of this test is that no *register* here is a ZMM"
        );
        assert!(carried_features(&inst).contains(EvexFeature::ZMM));
        let err = guard(&inst).unwrap_err().to_string();
        assert!(err.contains("ZMM"), "error must name the width: {err}");

        // The 128- and 256-bit memory forms of the same mnemonic keep running:
        // this arm must refuse a width, not memory.
        // vcvtpd2ps xmm0, xmmword ptr [rax]  (EVEX.128)
        let narrow = decode(&[0x62, 0xF1, 0xFD, 0x08, 0x5A, 0x00]);
        assert_eq!(narrow.memory_size().size(), 16);
        assert_eq!(carried_features(&narrow), EvexFeature::empty());
        assert!(guard(&narrow).is_ok());
    }

    /// An EVEX compare writes a **mask register**, not the vector destination
    /// its VEX sibling writes. Same mnemonic, different destination — exactly
    /// the shape that makes mnemonic dispatch dangerous.
    #[test]
    fn vpcmpeqb_keeps_its_mask_destination_and_loses_its_write_mask() {
        // One mnemonic, one EVEX feature modelled and one not. `VPCMPEQB k1,
        // xmm2, xmm3` — the mask destination, which `execute_vpcmpeqb`
        // implements — passes. `VPCMPEQB k1{k2}, xmm2, xmm3` — the same
        // instruction with a write-mask the handler ignores — does not. Neither
        // a per-handler allowlist nor a per-encoding-form one could express
        // this.
        //
        // vpcmpeqb k1, xmm1, xmm2
        let plain = decode(&[0x62, 0xF1, 0x75, 0x08, 0x74, 0xCA]);
        assert_eq!(plain.mnemonic(), Mnemonic::Vpcmpeqb);
        assert_eq!(carried_features(&plain), EvexFeature::MASK_OPERAND);
        assert!(guard(&plain).is_ok());

        // vpcmpeqb k1{k2}, xmm1, xmm2
        let masked = decode(&[0x62, 0xF1, 0x75, 0x0A, 0x74, 0xCA]);
        assert_eq!(
            carried_features(&masked),
            EvexFeature::MASK_OPERAND | EvexFeature::OPMASK
        );
        let err = guard(&masked).unwrap_err().to_string();
        assert!(err.contains("opmask"), "{err}");
        assert!(
            !err.contains("mask-register"),
            "the modelled half must not be blamed: {err}"
        );
    }

    #[test]
    fn mask_register_destinations_are_refused() {
        // vcmpps k1, xmm1, xmm2, 0
        let inst = decode(&[0x62, 0xF1, 0x74, 0x08, 0xC2, 0xCA, 0x00]);
        assert_eq!(inst.mnemonic(), Mnemonic::Vcmpps);
        assert!(carried_features(&inst).contains(EvexFeature::MASK_OPERAND));
        let err = guard(&inst).unwrap_err().to_string();
        assert!(err.contains("mask-register"), "error must name it: {err}");
    }

    /// The decision recorded in [`allow_plain_evex`], pinned so that changing
    /// it is a deliberate edit to a documented argument rather than a drift.
    #[test]
    fn plain_evex_is_allowed_through() {
        // vaddps xmm0, xmm1, xmm2  (EVEX.128, no mask, no broadcast, no rc)
        let inst = decode(&[0x62, 0xF1, 0x74, 0x08, 0x58, 0xC2]);
        assert_eq!(inst.encoding(), EncodingKind::EVEX);
        assert_eq!(carried_features(&inst), EvexFeature::empty());
        assert!(guard(&inst).is_ok());
    }
}
