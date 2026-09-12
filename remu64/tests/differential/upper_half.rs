//! Every case that writes a 128-bit vector register and does not compare what
//! happened to bits 255:128, and the sentence that says it may.
//!
//! # Why this file exists
//!
//! `exclusions.rs` asks one question of every case — *which flags does this row
//! decline to compare, and who said it could* — and found that the answer was
//! systematic rather than accidental. This file asks the same question of the
//! one **non-flag** output with the same shape: an architectural rule that is
//! invisible unless the harness is explicitly set up to see it, one identifier
//! apart in the engine, and already wrong once across ~135 call sites.
//!
//! The rule is R64-1. A 128-bit **VEX or EVEX** write zeroes bits 255:128 of
//! the destination's YMM; a **legacy SSE** write preserves them. In `cpu.rs`
//! that is `try_write_xmm` against `try_write_xmm_legacy`, two functions whose
//! bodies differ by one assignment.
//!
//! `compare` in `main.rs` only looks at `ymm_hi` when `case.wide` is set, and
//! `gen_state` only *seeds* `ymm_hi` for the same cases. For every other case
//! the upper half goes into both engines as zero, comes out of remu64 unread
//! (`remu::run` reads `ymm_read(..)[1]` only when `wide`), and is compared
//! against nothing. So a 128-bit case that is not `.wide()` cannot tell zeroing
//! from preserving, whichever of the two it should be doing — the comparison is
//! not weak there, it is absent.
//!
//! That is not a hypothetical. `avx.rs`'s `vex_int` helper carries the comment
//! "*so it still needs the AVX gate `run()` provides even though it never
//! touches the upper half*" — of a VEX.128 instruction, which touches the upper
//! half on every execution by definition, because zeroing it is what VEX.128
//! *is*. The sentence is exactly the shape of the `SHRD` narrowing: a comment
//! that makes an absent comparison read like a deliberate one.
//!
//! # What this file does about it
//!
//! [`note`] sits in `Harness::run_all` beside `census::record_codes` and
//! `exclusions::note`, for the same reason: every case in this binary passes
//! through that line and there is no roster registry to forget. It **decodes
//! the bytes the case is about to run** — it does not read the roster, and it
//! does not grep — and asks iced which registers the blob writes. A case that
//! writes an XMM register and is not `.wide()` is looked up in [`RULES`] and
//! **panics if there is no entry**.
//!
//! Taking it from the decode rather than from the roster is the part that
//! matters. Task 100's inventory found 524 `(case, excluded)` pairs where grep
//! found 280 `.defined(...)` sites, because one site expands to 128 rows; the
//! same is true here, and worse, because a case's encoding class is not written
//! anywhere in its roster line at all — `wide_float("addps xmm (legacy)", ..)`
//! and `wide_float("vaddps xmm", ..)` are the same call with different bytes.
//!
//! # How to add a row
//!
//! Run the suite with `REMU64_UPPER_HALF_DUMP=<file>` set. Every 128-bit vector
//! write the run reached is appended there as the case name, a tab, the rule
//! the architecture applies, and whether the case compares it — with the check
//! disabled, so a new roster can be inventoried in one pass. Then either add
//! `.wide()` to the case, which is the answer this file prefers, or add a
//! [`Rule`] saying why the upper half cannot be compared there.

#![cfg(test)]

use std::io::Write;
use std::sync::Mutex;

use iced_x86::{
    Code, Decoder, DecoderOptions, EncodingKind, InstructionInfoFactory, OpAccess, OpKind, Register,
};

use crate::Case;

/// Set to a path to inventory upper-half comparisons instead of checking them.
const DUMP_ENV: &str = "REMU64_UPPER_HALF_DUMP";

/// What the architecture says happens to bits 255:128 of a register whose low
/// 128 bits an instruction wrote.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UpperRule {
    /// A VEX.128 or EVEX.128 write. "*The upper bits (MAXVL-1:128) of the
    /// corresponding ZMM register destination are zeroed*" — SDM Vol. 2,
    /// every VEX.128 instruction's Operation section.
    Zeroed,
    /// A legacy SSE write. "*Legacy SSE instructions ... the upper bits
    /// (MAXVL-1:128) of the corresponding YMM register destination are
    /// unmodified*" — SDM Vol. 1 §14.1.
    Preserved,
    /// A **256-bit** write in a case that is not `.wide()`. Not an upper-half
    /// *rule* at all — the upper half here is half the answer — but the same
    /// defect and found by the same instrument: the stub transfers 128 bits,
    /// so four of a `VADDPS ymm` case's eight lanes are computed by both
    /// engines and compared by neither.
    Untransferred256,
}

impl UpperRule {
    fn tag(self) -> &'static str {
        match self {
            UpperRule::Zeroed => "zeroed(VEX/EVEX.128)",
            UpperRule::Preserved => "preserved(legacy-SSE)",
            UpperRule::Untransferred256 => "untransferred(256-bit dest)",
        }
    }
}

/// The dump file, opened once.
static DUMP: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// Why a **Mode32** case cannot compare its upper half.
///
/// Structural rather than a name marker, because the names do not say so:
/// `vpxor xmm0,xmm1,xmm2 at 32` and `vmovups xmm0,[esp] unaligned` are both
/// compatibility-mode rows whose text mentions neither the mode nor the word
/// 32, and a marker table would have quietly covered the wrong set.
const MODE32: &str = "A Mode32 case runs through the compatibility-mode excursion, whose transfer is eight GPRs, eight XMMs and EFLAGS - see oracle::Mode32Oracle and assert_mode32_expressible. It cannot carry a YMM upper half at all, so there is no hardware answer here to compare against; a wide Mode32 case would be comparing remu64 against its own zeroed input, which compare() already does for XMM8-15 and already labels, in capitals, as not an oracle comparison.";

/// Why a **faulting** case cannot compare its upper half.
///
/// Structural for the same reason: `faults.rs` names its rows after the
/// alignment or the operand — `vmovaps xmm,m128 misaligned` — and not after the
/// exception, so nine of them slipped past a marker table on the first run.
const FAULTING: &str = "A faulting case compares the pair of refusals rather than a pair of states - see Case::faulting and faults.rs. The instruction never retires, so there is no architectural upper-half result for it to have produced and nothing for a wide stub to capture.";

/// Why a **legacy-SSE** write is exempt as a class, and what carries the rule
/// instead.
///
/// This is the one class-level exemption in this file, and it is worth being
/// plain about what it does and does not buy. It does not say the preserve rule
/// is unimportant — `legacy_sse_wide.rs` exists because it was wrong across
/// ~135 call sites. It says the rule is a property of **one shared accessor**,
/// `CpuState::try_write_xmm_legacy`, and that the thing worth ratcheting is
/// therefore "every engine file that calls that accessor has a wide
/// representative", which `legacy_sse_wide.rs::every_legacy_write_family_has_a_representative`
/// now derives from the engine sources rather than from prose.
///
/// The cost of the alternative is the part that makes this a reason and not an
/// excuse. `.wide()`'s state transfer is a `VMOVUPS` on YMM, so a wide case
/// needs AVX on the host whatever the instruction under test is. `packed.rs`
/// and `floats.rs` — which between them own all 400 of the legacy rows this
/// exemption covers — are the suite's SSE2 surface, and flipping them would
/// turn every one of those comparisons into a skip on a pre-AVX host. The VEX
/// side has no such cost, which is why it has no such exemption: a VEX
/// encoding already needs AVX to execute at all.
const LEGACY_CLASS: &str = "A legacy-SSE write preserves bits 255:128 through one shared accessor, CpuState::try_write_xmm_legacy, which legacy_sse_wide.rs samples once per engine source file that calls it - and now checks it samples, by scanning those sources rather than by claiming to. Making these rows wide instead would gate packed.rs and floats.rs, the suite's whole SSE2 surface, on a host having AVX, because .wide()'s own state transfer is a VMOVUPS on YMM. The VEX side carries no such cost and therefore gets no such exemption.";

/// The recorded reason a case may leave its upper half uncompared, if there is
/// one.
///
/// Structural, not a marker table. Everything this function can say yes to is a
/// property of the case or of the encoding, which is what makes it hard to
/// widen by accident: there is no substring somebody can put in a name to buy
/// an exemption, and the one class-level yes — legacy SSE — is paid for by a
/// derived ratchet in `legacy_sse_wide.rs`.
fn exemption(case: &Case, rule: UpperRule) -> Option<&'static str> {
    if case.mode32 {
        return Some(MODE32);
    }
    if case.faults {
        return Some(FAULTING);
    }
    match rule {
        UpperRule::Preserved => Some(LEGACY_CLASS),
        // No exemption exists for either of these, and that is the point of the
        // file. A VEX.128 or EVEX.128 case is already AVX-gated by
        // construction, so `.wide()` costs it nothing that was not already
        // being paid, and every one of the 160 that were not wide when this
        // file was written is wide now. A 256-bit destination in a case that is
        // not `.wide()` is worse than an unchecked rule — it is half an answer
        // nobody looks at — and there is nothing to say for it at all.
        UpperRule::Zeroed | UpperRule::Untransferred256 => None,
    }
}

/// Record — or refuse — one case's uncompared upper half.
///
/// Called from `Harness::run_all` for every case in this binary.
pub fn note(case: &Case) {
    let writes = vector_writes(&case.insn, case.mode32);
    let dump = std::env::var_os(DUMP_ENV);
    for rule in writes {
        if let Some(path) = &dump {
            let mut slot = DUMP.lock().expect("upper-half dump lock");
            let file = slot.get_or_insert_with(|| {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .expect("open the upper-half dump")
            });
            // One `write_all` and not a `writeln!`: a `File` is unbuffered and
            // `write_fmt` issues a syscall per fragment, so the first version of
            // this interleaved three of its 930 rows with another thread's
            // despite holding the lock, which a reader would have taken for two
            // odd cases rather than for a broken instrument.
            let line = format!(
                "{}	{}	{}	{}
",
                case.name,
                rule.tag(),
                if case.mode32 { "mode32" } else { "mode64" },
                if case.wide { "compared" } else { "UNCOMPARED" }
            );
            file.write_all(line.as_bytes())
                .expect("write the upper-half dump");
            continue;
        }
        if case.wide {
            continue;
        }
        assert!(
            exemption(case, rule).is_some(),
            "{}: writes a 128-bit vector register whose bits 255:128 the architecture says are {}, and this case does not compare them. A case that is not .wide() runs with a zero upper half on both sides, never reads remu64's back, and so cannot tell try_write_xmm from try_write_xmm_legacy - the one-identifier difference that was wrong across ~135 call sites and that legacy_sse_wide.rs exists for. Add .wide() to the case; a VEX or EVEX encoding is already behind an AVX gate, so the wide stub costs it nothing it was not already paying.",
            case.name,
            rule.tag(),
        );
    }
}

/// Which upper-half rules a blob's 128-bit vector writes are subject to.
///
/// Taken from the decode, not from the roster: iced is asked which registers
/// each instruction writes and under which encoding, so a case cannot escape by
/// being built through a helper that forgot to declare itself. Duplicates
/// collapse — a blob with three legacy XMM writes raises the legacy question
/// once.
///
/// Only **XMM** destinations count. A YMM destination is a 256-bit write, which
/// no case can perform without `.wide()` in the first place (its operands would
/// not be seeded), and a memory destination has no upper half.
fn vector_writes(insn: &[u8], mode32: bool) -> Vec<UpperRule> {
    let bitness = if mode32 { 32 } else { 64 };
    let mut decoder = Decoder::with_ip(bitness, insn, 0, DecoderOptions::NONE);
    let mut factory = InstructionInfoFactory::new();
    let mut found = Vec::new();
    while decoder.can_decode() {
        let decoded = decoder.decode();
        if decoded.code() == Code::INVALID {
            continue;
        }
        let rule = match decoded.encoding() {
            EncodingKind::VEX | EncodingKind::EVEX | EncodingKind::XOP => UpperRule::Zeroed,
            _ => UpperRule::Preserved,
        };
        // Which register *numbers* this encoding names as 128-bit vector
        // operands. The width has to come from the operand and the identity
        // from the info, because the two disagree on purpose: iced reports a
        // VEX.128 write as touching `YMM0`, not `XMM0`, precisely because the
        // upper half is part of what the instruction does to it. That is the
        // rule this file is about, stated by the decoder - and the first draft
        // here filtered the written registers on `XMM0..=XMM31` alone and
        // therefore found *no* VEX case in the whole suite, which the unit
        // tests below caught before the inventory was believed.
        let named: Vec<u32> = (0..decoded.op_count())
            .filter(|&i| decoded.op_kind(i) == OpKind::Register)
            .filter_map(|i| xmm_number(decoded.op_register(i)))
            .collect();
        // And the register numbers it names as 256-bit operands, for the second
        // question this instrument answers: a `VADDPS ymm0, ymm0, m256` case
        // that is not `.wide()` runs through a stub that transfers 128 bits, so
        // four of its eight lanes are never compared. Four such rows were in
        // `faults.rs` when this was written.
        let named256: Vec<u32> = (0..decoded.op_count())
            .filter(|&i| decoded.op_kind(i) == OpKind::Register)
            .filter_map(|i| ymm_number(decoded.op_register(i)))
            .collect();
        let written = info_writes(&mut factory, &decoded);
        if written.iter().any(|n| named.contains(n)) && !found.contains(&rule) {
            found.push(rule);
        }
        if written.iter().any(|n| named256.contains(n))
            && !found.contains(&UpperRule::Untransferred256)
        {
            found.push(UpperRule::Untransferred256);
        }
    }
    found
}

/// The vector register numbers one instruction writes, whichever file iced
/// chose to name them in.
fn info_writes(factory: &mut InstructionInfoFactory, decoded: &iced_x86::Instruction) -> Vec<u32> {
    factory
        .info(decoded)
        .used_registers()
        .iter()
        .filter(|used| {
            matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
        })
        .filter_map(|used| vector_number(used.register()))
        .collect()
}

/// A register's number within its vector file, for XMM, YMM and ZMM alike -
/// `YMM3` and `XMM3` are both 3, because they are the same register.
fn vector_number(reg: Register) -> Option<u32> {
    // Not `use Register::*`: iced's `Register::None` shadows `Option::None`,
    // and the first draft of this function returned the wrong `None`.
    use iced_x86::Register::{XMM0, XMM31, YMM0, YMM31, ZMM0, ZMM31};
    if (XMM0..=XMM31).contains(&reg) {
        Some(reg as u32 - XMM0 as u32)
    } else if (YMM0..=YMM31).contains(&reg) {
        Some(reg as u32 - YMM0 as u32)
    } else if (ZMM0..=ZMM31).contains(&reg) {
        Some(reg as u32 - ZMM0 as u32)
    } else {
        Option::None
    }
}

/// A register's number if the encoding names it as an **XMM** - a 128-bit
/// operand, and so a write whose upper half is the question.
fn xmm_number(reg: Register) -> Option<u32> {
    use iced_x86::Register::{XMM0, XMM31};
    (XMM0..=XMM31)
        .contains(&reg)
        .then(|| reg as u32 - XMM0 as u32)
}

/// A register's number if the encoding names it as a **YMM** - a 256-bit
/// operand, and so a write whose upper half is half the answer.
fn ymm_number(reg: Register) -> Option<u32> {
    use iced_x86::Register::{YMM0, YMM31};
    (YMM0..=YMM31)
        .contains(&reg)
        .then(|| reg as u32 - YMM0 as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asm;
    use iced_x86::code_asm::*;

    /// The decode has to tell the two write paths apart, because that is the
    /// whole distinction this file polices. `addps xmm0, xmm1` preserves,
    /// `vaddps xmm0, xmm1, xmm2` zeroes, and they are the same operation.
    #[test]
    fn the_decode_separates_legacy_from_vex() {
        assert_eq!(
            vector_writes(&asm(|a| a.addps(xmm0, xmm1)), false),
            vec![UpperRule::Preserved]
        );
        assert_eq!(
            vector_writes(&asm(|a| a.vaddps(xmm0, xmm1, xmm2)), false),
            vec![UpperRule::Zeroed]
        );
    }

    /// A 256-bit write is not this file's business — `.wide()` is the only way
    /// to build one — and neither is an instruction that writes memory or a
    /// GPR. Both would be noise in the inventory, and the second would put
    /// hundreds of integer rows in front of a reader looking for vector ones.
    #[test]
    fn only_xmm_destinations_are_counted() {
        assert_eq!(
            vector_writes(&asm(|a| a.vaddps(ymm0, ymm1, ymm2)), false),
            vec![UpperRule::Untransferred256],
            "a 256-bit destination raises the other question, not the upper-half rule"
        );
        assert!(vector_writes(&asm(|a| a.add(rax, rcx)), false).is_empty());
        assert!(
            vector_writes(&asm(|a| a.movaps(dword_ptr(rsp) + 0x10, xmm0)), false).is_empty(),
            "a store writes memory, which has no upper half"
        );
    }

    /// `VMOVD xmm, r32` writes an XMM register through a VEX encoding, which is
    /// the zeroing rule even though nothing about the operands is packed. The
    /// inventory has to see it, because it is exactly the kind of row a
    /// roster-shaped instrument would classify as "a GPR move" and drop.
    #[test]
    fn a_vex_gpr_to_vector_move_is_a_vector_write() {
        assert_eq!(
            vector_writes(&asm(|a| a.vmovd(xmm0, ecx)), false),
            vec![UpperRule::Zeroed]
        );
    }

    /// A sequence raises each question once rather than once per instruction,
    /// so a scaffolded case does not produce a wall of identical rows.
    #[test]
    fn duplicate_rules_collapse() {
        let blob = asm(|a| {
            a.addps(xmm0, xmm1)?;
            a.mulps(xmm0, xmm2)
        });
        assert_eq!(vector_writes(&blob, false), vec![UpperRule::Preserved]);
    }

    /// Every recorded exemption is spelled out well enough to be held to.
    ///
    /// There are only three, and they are constants rather than a table, so
    /// what can rot here is not a marker that matches nothing — it is a reason
    /// somebody shortened to "n/a" on the way past.
    #[test]
    fn every_exemption_is_spelled_out() {
        for reason in [MODE32, FAULTING, LEGACY_CLASS] {
            assert!(
                reason.len() > 120,
                "'{reason}' is not a reason anybody can check"
            );
        }
    }

    /// The exemptions are structural, and **none of them covers a VEX.128
    /// case**. That is the property this whole file reduces to: a legacy write
    /// has a recorded class-level reason and a derived ratchet behind it, a
    /// VEX write has neither and must be `.wide()`.
    ///
    /// The first draft of this file tried to do the same job with a marker
    /// table keyed on case names, and it was wrong twice in one run: nine
    /// `faults.rs` rows are named after the alignment (`vmovaps xmm,m128
    /// misaligned`) and not after the exception, and every Mode32 row is named
    /// after the operand (`vmovups xmm0,[esp] unaligned`) and not after the
    /// mode. Both slipped past markers that read like they covered them.
    #[test]
    fn the_exemptions_are_structural_and_none_covers_a_vex_case() {
        let vex = Case::new("vaddps xmm", asm(|a| a.vaddps(xmm0, xmm1, xmm2)));
        assert!(
            exemption(&vex, UpperRule::Zeroed).is_none(),
            "a VEX.128 case has no way to decline the upper half"
        );
        assert_eq!(exemption(&vex, UpperRule::Preserved), Some(LEGACY_CLASS));

        let mut mode32 = Case::new(
            "vpxor xmm0,xmm1,xmm2 at 32",
            asm(|a| a.vpxor(xmm0, xmm1, xmm2)),
        );
        mode32.mode32 = true;
        assert_eq!(exemption(&mode32, UpperRule::Zeroed), Some(MODE32));

        let mut faulting = Case::new(
            "vmovaps xmm,m128 misaligned",
            asm(|a| a.vaddps(xmm0, xmm1, xmm2)),
        );
        faulting.faults = true;
        assert_eq!(exemption(&faulting, UpperRule::Zeroed), Some(FAULTING));
    }
}
