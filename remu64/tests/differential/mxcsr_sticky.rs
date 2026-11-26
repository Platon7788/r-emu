//! Every case that runs a floating-point instruction and does not compare what
//! it put in `MXCSR[5:0]`, and the sentence that says it may.
//!
//! # Why this file exists
//!
//! `exclusions.rs` asks which EFLAGS a case declines to compare and who said it
//! could; `upper_half.rs` asks the same question of bits 255:128 of a vector
//! register. This asks it of the third output with the same shape, and the one
//! that was worst off: `MXCSR`'s six sticky exception flags — `IE`, `DE`, `ZE`,
//! `OE`, `UE`, `PE` — were neither compared by the harness **nor produced by
//! the engine**. All four assignments to `CpuState::mxcsr` were restores, so no
//! arithmetic instruction ever set one, and the harness read `mxcsr` back only
//! to check the rounding-mode field had survived.
//!
//! That is not a narrowed comparison. It is an absent output, and the fix is
//! most of task 102: `engine::instructions::fp_exceptions` derives the flags
//! from the operands in exact integer arithmetic — never from the host's own
//! FPU state, which would make the engine agree with the oracle by
//! construction — and the handlers OR them in.
//!
//! # What this file does about it
//!
//! The default is **compare**. Every case in the suite has its `MXCSR[5:0]`
//! checked against the hardware's unless something here says otherwise, which
//! is the opposite of how the other two registries are arranged and is
//! deliberate: a floating-point instruction whose exceptions the engine does
//! not yet model goes **red** rather than quiet, and the only way to make it
//! green is to add it to [`RULES`] with a reason. A new roster that brings in a
//! new unmodelled instruction cannot slip past by being forgotten.
//!
//! The lookup is structural — [`compares`] decodes the bytes the case is about
//! to run and asks iced for each instruction's mnemonic — for the reason
//! `upper_half.rs` gives at length: a case's encoding class is not written
//! anywhere in its roster line, and a marker table keyed on names was wrong
//! twice in one run when that file tried it.
//!
//! # How to add a row
//!
//! Run the suite with `REMU64_MXCSR_STICKY_DUMP=<file>` set. Every case that
//! reaches the comparison is appended there with the flags each side produced
//! and the mnemonics its blob contains, and the comparison is **not** enforced,
//! so a whole roster can be inventoried in one pass. Then either implement the
//! family in `fp_exceptions.rs` — which is the answer this file prefers — or
//! add a [`Rule`] naming the mnemonics and saying what is missing.

#![cfg(test)]

use std::io::Write;
use std::sync::Mutex;

use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic};

use crate::Case;

/// Set to a path to inventory the comparison instead of enforcing it.
const DUMP_ENV: &str = "REMU64_MXCSR_STICKY_DUMP";

/// `IE | DE | ZE | OE | UE | PE` — the six bits an SSE or AVX floating-point
/// instruction ORs into `MXCSR`, and the only bits this comparison looks at.
/// Everything above them is mode rather than status and is already checked
/// through `MXCSR_MODE`.
pub const STICKY: u32 = 0x3F;

/// One recorded exclusion: which mnemonics it covers and what the engine does
/// not yet produce for them.
struct Rule {
    /// The instructions this reason answers for. Real [`Mnemonic`] values and
    /// not strings, so a case reaches this table through the decoder and a
    /// mnemonic that stops existing stops compiling.
    mnemonics: &'static [Mnemonic],
    /// Only decline a multi-instruction blob, not a standalone instruction.
    sequences_only: bool,
    /// What is missing, and which scope item of task 102 would supply it.
    reason: &'static str,
}

/// Every family whose `MXCSR[5:0]` this suite does not yet compare.
///
/// This list **is** the handover, and it has shrunk three times. Task 102
/// implemented the scalar and packed forms of add, subtract, multiply, divide
/// and square root, in both their SSE and their VEX encodings, and recorded
/// eight rules for what it did not reach. Task 103 closed three of those eight
/// — the conversions, the SSE3 horizontal and alternating forms, and
/// `MIN`/`MAX`. Task 104 closed three of the remaining five: the comparisons,
/// the fused multiply-adds and `ROUND*`. Each rule was deleted as it was
/// closed, which is the discipline this file needs: a rule left behind for a
/// family that now compares is the same defect as a missing rule for one that
/// does not.
///
/// Dot-product flag accumulation can depend on the implementation. Reciprocal
/// approximations are different: the value is approximate, but an isolated
/// instruction raises no SIMD floating-point exceptions. Only sequences
/// containing an approximation retain its exemption, since another instruction
/// can consume the approximate result and set different flags.
static RULES: &[Rule] = &[
    Rule {
        mnemonics: &[
            Mnemonic::Dpps,
            Mnemonic::Dppd,
            Mnemonic::Vdpps,
            Mnemonic::Vdppd,
        ],
        sequences_only: false,
        reason: "The dot products are a multiply and a chain of adds under a mask, and the SDM leaves the order of the intermediate additions - and therefore which of them round, and therefore PE - implementation-defined in part. Deriving the flags needs the order this silicon uses, which nothing in the suite has measured, so guessing it would be exactly the kind of agreement-by-assumption task 102 is written against.",
    },
    Rule {
        mnemonics: &[
            Mnemonic::Rcpps,
            Mnemonic::Rcpss,
            Mnemonic::Rsqrtps,
            Mnemonic::Rsqrtss,
            Mnemonic::Vrcpps,
            Mnemonic::Vrcpss,
            Mnemonic::Vrsqrtps,
            Mnemonic::Vrsqrtss,
        ],
        sequences_only: true,
        reason: "An isolated reciprocal approximation raises no SIMD floating-point exceptions, irrespective of the particular approximate result. In a sequence, a later operation can consume that implementation-dependent result and raise different flags; the harness compares only the final state, not each instruction.",
    },
];

/// The dump file, opened once.
static DUMP: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// Does this case compare `MXCSR[5:0]`?
///
/// Yes unless its blob contains an instruction some [`Rule`] answers for, or
/// unless it is a faulting case — one that compares a pair of refusals rather
/// than a pair of states, so there is no retired instruction to have raised
/// anything.
pub fn compares(case: &Case) -> bool {
    if case.faults {
        return false;
    }
    unmodelled(&case.insn, case.mode32).is_none()
}

/// The reason this case declines, if it does.
fn reason_for(case: &Case) -> Option<&'static str> {
    if case.faults {
        return Some(FAULTING);
    }
    unmodelled(&case.insn, case.mode32).map(|rule| rule.reason)
}

/// Why a **faulting** case cannot compare its exception flags.
const FAULTING: &str = "A faulting case compares the pair of refusals rather than a pair of states - see Case::faulting and faults.rs. The instruction never retires, so there is no architectural MXCSR result for it to have produced; what the hardware stub captured is whatever the instructions before the fault left there, and remu64 does not run the blob at all.";

/// The first rule that answers for something in this blob.
fn unmodelled(insn: &[u8], mode32: bool) -> Option<&'static Rule> {
    let bitness = if mode32 { 32 } else { 64 };
    let mut decoder = Decoder::with_ip(bitness, insn, 0, DecoderOptions::NONE);
    while decoder.can_decode() {
        let decoded = decoder.decode();
        if decoded.code() == Code::INVALID {
            continue;
        }
        let mnemonic = decoded.mnemonic();
        if let Some(rule) = RULES.iter().find(|r| {
            r.mnemonics.contains(&mnemonic) && (!r.sequences_only || decoded.len() != insn.len())
        }) {
            return Some(rule);
        }
    }
    None
}

/// Record one case's comparison, or check that declining it has a reason.
///
/// Called from `compare` rather than from `Harness::run_all`, because unlike
/// the other two registries this one has something to say about the *values*:
/// the inventory is only useful if it carries what each side produced.
pub fn note(case: &Case, native: u32, emulated: u32) {
    if let Some(path) = std::env::var_os(DUMP_ENV) {
        let mut slot = DUMP.lock().expect("mxcsr sticky dump lock");
        let file = slot.get_or_insert_with(|| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .expect("open the mxcsr sticky dump")
        });
        // One `write_all` rather than a `writeln!`, for the reason
        // `upper_half.rs` gives: a `File` is unbuffered and `write_fmt` issues a
        // syscall per fragment, which interleaves rows between threads.
        let line = format!(
            "{}\t{}\t{}\t{}\t{}\n",
            case.name,
            spell(native),
            spell(emulated),
            if compares(case) {
                "compared"
            } else {
                "declined"
            },
            mnemonics(&case.insn, case.mode32),
        );
        file.write_all(line.as_bytes())
            .expect("write the mxcsr sticky dump");
        return;
    }
    if !compares(case) {
        assert!(
            reason_for(case).is_some(),
            "{}: declines to compare MXCSR[5:0] and no rule in mxcsr_sticky.rs says why",
            case.name,
        );
    }
}

/// The six bits as names.
pub fn spell(flags: u32) -> String {
    let mut parts = Vec::new();
    for (bit, name) in [
        (0x01, "IE"),
        (0x02, "DE"),
        (0x04, "ZE"),
        (0x08, "OE"),
        (0x10, "UE"),
        (0x20, "PE"),
    ] {
        if flags & bit != 0 {
            parts.push(name);
        }
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join("|")
    }
}

/// Every mnemonic in a blob, for the inventory.
fn mnemonics(insn: &[u8], mode32: bool) -> String {
    let bitness = if mode32 { 32 } else { 64 };
    let mut decoder = Decoder::with_ip(bitness, insn, 0, DecoderOptions::NONE);
    let mut names = Vec::new();
    while decoder.can_decode() {
        let decoded = decoder.decode();
        if decoded.code() == Code::INVALID {
            continue;
        }
        let name = format!("{:?}", decoded.mnemonic());
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asm;
    use iced_x86::code_asm::*;

    /// Every recorded rule is spelled out well enough to be held to, and covers
    /// something.
    #[test]
    fn every_rule_is_spelled_out() {
        for rule in RULES {
            assert!(
                !rule.mnemonics.is_empty(),
                "a rule with no mnemonics answers for nothing: {}",
                rule.reason
            );
            assert!(
                rule.reason.len() > 200,
                "'{}' is not a reason anybody can check, and this file is the whole handover to whoever finishes the job",
                rule.reason
            );
        }
        assert!(
            FAULTING.len() > 200,
            "the one structural exemption needs a reason too"
        );
    }

    /// No mnemonic appears in two rules, which would make the reason a case got
    /// depend on the order of a static.
    #[test]
    fn no_mnemonic_is_claimed_twice() {
        let mut seen: Vec<Mnemonic> = Vec::new();
        for rule in RULES {
            for m in rule.mnemonics {
                assert!(!seen.contains(m), "{m:?} is claimed by two rules");
                seen.push(*m);
            }
        }
    }

    /// **The boundary, stated as code.** The five operations task 102
    /// implemented, the three families task 103 added and the three task 104
    /// added compare. Isolated reciprocals compare too; dot products do not.
    ///
    /// This is the assertion that would go red if somebody quietly added an
    /// implemented family to `RULES` to make a divergence go away — which is
    /// the failure mode `exclusions.rs` was written after three instances of.
    /// It moves when the boundary moves, in the same commit: task 103 promoted
    /// `maxsd`, `cvtsi2sd` and `haddps` out of the second list rather than
    /// deleting them from it, and task 104 promoted `roundps`, `ucomisd` and
    /// `vfmadd213sd` the same way, because a family that has *stopped* needing
    /// a reason is exactly what this test exists to notice.
    #[test]
    fn the_implemented_families_compare_and_the_rest_do_not() {
        for (name, blob) in [
            ("addsd", asm(|a| a.addsd(xmm0, xmm1))),
            ("subss", asm(|a| a.subss(xmm0, xmm1))),
            ("mulpd", asm(|a| a.mulpd(xmm0, xmm1))),
            ("divps", asm(|a| a.divps(xmm0, xmm1))),
            ("sqrtsd", asm(|a| a.sqrtsd(xmm0, xmm1))),
            ("vaddps", asm(|a| a.vaddps(xmm0, xmm1, xmm2))),
            ("vdivpd ymm", asm(|a| a.vdivpd(ymm0, ymm1, ymm2))),
            ("vsqrtss", asm(|a| a.vsqrtss(xmm0, xmm1, xmm2))),
            ("rcpps", asm(|a| a.rcpps(xmm0, xmm1))),
            ("vrsqrtss", asm(|a| a.vrsqrtss(xmm0, xmm1, xmm2))),
            ("integer add", asm(|a| a.add(rax, rcx))),
            ("pxor", asm(|a| a.pxor(xmm0, xmm1))),
            ("cvtsi2sd", asm(|a| a.cvtsi2sd(xmm0, rcx))),
            ("cvtsd2ss", asm(|a| a.cvtsd2ss(xmm0, xmm1))),
            ("cvttps2dq", asm(|a| a.cvttps2dq(xmm0, xmm1))),
            ("vcvtsd2si", asm(|a| a.vcvtsd2si(ecx, xmm1))),
            ("haddps", asm(|a| a.haddps(xmm0, xmm1))),
            ("vaddsubpd", asm(|a| a.vaddsubpd(xmm0, xmm1, xmm2))),
            ("maxsd", asm(|a| a.maxsd(xmm0, xmm1))),
            ("vminps ymm", asm(|a| a.vminps(ymm0, ymm1, ymm2))),
            // Task 104's three, promoted out of the second list below rather
            // than deleted from it.
            ("roundps", asm(|a| a.roundps(xmm0, xmm1, 0))),
            ("roundsd", asm(|a| a.roundsd(xmm0, xmm1, 9))),
            ("vroundps ymm", asm(|a| a.vroundps(ymm0, ymm1, 3))),
            ("ucomisd", asm(|a| a.ucomisd(xmm0, xmm1))),
            ("comiss", asm(|a| a.comiss(xmm0, xmm1))),
            ("cmpps", asm(|a| a.cmpps(xmm0, xmm1, 1))),
            ("vcmpsd", asm(|a| a.vcmpsd(xmm0, xmm1, xmm2, 19))),
            ("vfmadd213sd", asm(|a| a.vfmadd213sd(xmm0, xmm1, xmm2))),
            (
                "vfnmsub231ps ymm",
                asm(|a| a.vfnmsub231ps(ymm0, ymm1, ymm2)),
            ),
            (
                "vfmaddsub213pd",
                asm(|a| a.vfmaddsub213pd(xmm0, xmm1, xmm2)),
            ),
        ] {
            assert!(
                unmodelled(&blob, false).is_none(),
                "{name} is implemented and must be compared"
            );
        }
        for (name, blob) in [
            ("dpps", asm(|a| a.dpps(xmm0, xmm1, 0xFF))),
            ("dppd", asm(|a| a.dppd(xmm0, xmm1, 0x31))),
        ] {
            assert!(
                unmodelled(&blob, false).is_some(),
                "{name} is not implemented and must carry a recorded reason"
            );
        }
    }

    #[test]
    fn reciprocal_sequences_keep_their_exemption() {
        for blob in [
            asm(|a| {
                a.rcpps(xmm0, xmm1)?;
                a.mulps(xmm0, xmm1)
            }),
            asm(|a| {
                a.mulps(xmm0, xmm1)?;
                a.rcpps(xmm0, xmm1)
            }),
            asm(|a| {
                a.rcpps(xmm0, xmm1)?;
                a.rcpps(xmm0, xmm1)
            }),
        ] {
            for mode32 in [false, true] {
                assert!(unmodelled(&blob, mode32).is_some());
            }
        }
    }

    /// One unmodelled instruction anywhere in a blob is enough: a case is a
    /// sequence, and `MXCSR` is one register that all of it writes to.
    #[test]
    fn one_unmodelled_instruction_in_a_sequence_declines_the_whole_case() {
        // `MAXSD` stood here until task 103 implemented it, at which point this
        // assertion was inverted rather than deleted: the property it states is
        // about *sequences* and is unchanged, and the only thing that had to
        // move was which instruction is still unmodelled. `DPPS` is, and its
        // reason - the SDM leaves the intermediate addition order partly
        // unspecified - is one of the two that are left after task 104, and one
        // of the two that will still be here when nothing else is.
        let blob = asm(|a| {
            a.addsd(xmm0, xmm1)?;
            a.dpps(xmm0, xmm2, 0xFF)
        });
        assert!(
            unmodelled(&blob, false).is_some(),
            "the sticky flags accumulate across the whole sequence, so the weakest instruction in it decides"
        );
    }
}
