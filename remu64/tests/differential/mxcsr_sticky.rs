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
    /// What is missing, and which scope item of task 102 would supply it.
    reason: &'static str,
}

/// Every family whose `MXCSR[5:0]` this suite does not yet compare.
///
/// This list **is** the handover. Task 102 implemented scope items 1 and 2 —
/// the scalar and packed forms of add, subtract, multiply, divide and square
/// root, in both their SSE and their VEX encodings — and stopped there. What
/// follows is everything it did not reach, each with the reason it was not
/// reached, so that whoever finishes the job has a list rather than a search.
static RULES: &[Rule] = &[
    Rule {
        mnemonics: &[
            Mnemonic::Minps,
            Mnemonic::Minpd,
            Mnemonic::Minss,
            Mnemonic::Minsd,
            Mnemonic::Maxps,
            Mnemonic::Maxpd,
            Mnemonic::Maxss,
            Mnemonic::Maxsd,
            Mnemonic::Vminps,
            Mnemonic::Vminpd,
            Mnemonic::Vminss,
            Mnemonic::Vminsd,
            Mnemonic::Vmaxps,
            Mnemonic::Vmaxpd,
            Mnemonic::Vmaxss,
            Mnemonic::Vmaxsd,
        ],
        reason: "MIN and MAX raise IE for a *quiet* NaN operand as well as a signalling one - 'if only one value is a NaN (SNaN or QNaN) for this instruction, the second operand is written to the result' and the invalid-operation exception is signalled either way - which is the one place in the ISA where a QNaN is not merely propagated. Deriving that needs no new arithmetic, only a rule of its own, but it is not add/subtract/multiply/divide/square-root and so is outside task 102's scope items 1 and 2.",
    },
    Rule {
        mnemonics: &[
            Mnemonic::Cmpps,
            Mnemonic::Cmppd,
            Mnemonic::Cmpss,
            Mnemonic::Cmpsd,
            Mnemonic::Vcmpps,
            Mnemonic::Vcmppd,
            Mnemonic::Vcmpss,
            Mnemonic::Vcmpsd,
            Mnemonic::Comiss,
            Mnemonic::Comisd,
            Mnemonic::Ucomiss,
            Mnemonic::Ucomisd,
            Mnemonic::Vcomiss,
            Mnemonic::Vcomisd,
            Mnemonic::Vucomiss,
            Mnemonic::Vucomisd,
        ],
        reason: "The comparisons signal IE on a schedule that depends on the predicate: COMISS signals for any NaN, UCOMISS only for a signalling one, and CMPPS splits its 32 predicates into a quieting half and a signalling half. That is a table of the SDM's making rather than an arithmetic rule, and none of it is add/subtract/multiply/divide/square-root. Task 102 scope item 1 does not cover it.",
    },
    Rule {
        mnemonics: &[
            Mnemonic::Cvtsi2ss,
            Mnemonic::Cvtsi2sd,
            Mnemonic::Cvtss2sd,
            Mnemonic::Cvtsd2ss,
            Mnemonic::Cvtps2pd,
            Mnemonic::Cvtpd2ps,
            Mnemonic::Cvtdq2ps,
            Mnemonic::Cvtdq2pd,
            Mnemonic::Cvtps2dq,
            Mnemonic::Cvtpd2dq,
            Mnemonic::Cvttps2dq,
            Mnemonic::Cvttpd2dq,
            Mnemonic::Cvtss2si,
            Mnemonic::Cvtsd2si,
            Mnemonic::Cvttss2si,
            Mnemonic::Cvttsd2si,
            Mnemonic::Cvtpi2ps,
            Mnemonic::Cvtpi2pd,
            Mnemonic::Cvtps2pi,
            Mnemonic::Cvtpd2pi,
            Mnemonic::Cvttps2pi,
            Mnemonic::Cvttpd2pi,
            Mnemonic::Vcvtsi2ss,
            Mnemonic::Vcvtsi2sd,
            Mnemonic::Vcvtss2sd,
            Mnemonic::Vcvtsd2ss,
            Mnemonic::Vcvtps2pd,
            Mnemonic::Vcvtpd2ps,
            Mnemonic::Vcvtdq2ps,
            Mnemonic::Vcvtdq2pd,
            Mnemonic::Vcvtps2dq,
            Mnemonic::Vcvtpd2dq,
            Mnemonic::Vcvttps2dq,
            Mnemonic::Vcvttpd2dq,
            Mnemonic::Vcvtss2si,
            Mnemonic::Vcvtsd2si,
            Mnemonic::Vcvttss2si,
            Mnemonic::Vcvttsd2si,
            Mnemonic::Vcvtph2ps,
            Mnemonic::Vcvtps2ph,
        ],
        reason: "Task 102's scope item 3, and the one it ran out of pass before reaching. The float-to-integer half already knows when it is invalid - float_to_int_checked returns that flag and the handlers already act on it to produce the integer indefinite - so IE is a wire away; the float-to-float and integer-to-float halves need PE, which is the same representability question fp_exceptions already answers for arithmetic but asked of a value changing format rather than of a result. Neither is written, so neither is compared.",
    },
    Rule {
        mnemonics: &[
            Mnemonic::Roundps,
            Mnemonic::Roundpd,
            Mnemonic::Roundss,
            Mnemonic::Roundsd,
            Mnemonic::Vroundps,
            Mnemonic::Vroundpd,
            Mnemonic::Vroundss,
            Mnemonic::Vroundsd,
        ],
        reason: "ROUND* signals PE when the result differs from the source, unless imm8[3] - the suppress-precision bit - is set, so the flag depends on an immediate as well as on the values. Not one of the five arithmetic operations task 102 scoped, and its rounding already comes from two different sources depending on imm8[2], which is a second interaction nobody has measured the flags under.",
    },
    Rule {
        mnemonics: &[
            Mnemonic::Haddps,
            Mnemonic::Haddpd,
            Mnemonic::Hsubps,
            Mnemonic::Hsubpd,
            Mnemonic::Addsubps,
            Mnemonic::Addsubpd,
            Mnemonic::Vhaddps,
            Mnemonic::Vhaddpd,
            Mnemonic::Vhsubps,
            Mnemonic::Vhsubpd,
            Mnemonic::Vaddsubps,
            Mnemonic::Vaddsubpd,
        ],
        reason: "The SSE3 horizontal and alternating families are additions and subtractions, so the per-lane rule fp_exceptions already implements is the right one - what is missing is only the wiring, because these handlers pair their lanes through map_horizontal and map_addsub rather than through map_packed and so were not reached by the change that wired the four packed forms. The nearest thing to scope item 2 that task 102 did not do.",
    },
    Rule {
        mnemonics: &[
            Mnemonic::Dpps,
            Mnemonic::Dppd,
            Mnemonic::Vdpps,
            Mnemonic::Vdppd,
        ],
        reason: "The dot products are a multiply and a chain of adds under a mask, and the SDM leaves the order of the intermediate additions - and therefore which of them round, and therefore PE - implementation-defined in part. Deriving the flags needs the order this silicon uses, which nothing in the suite has measured, so guessing it would be exactly the kind of agreement-by-assumption task 102 is written against.",
    },
    Rule {
        mnemonics: &[
            Mnemonic::Vfmadd132ps,
            Mnemonic::Vfmadd213ps,
            Mnemonic::Vfmadd231ps,
            Mnemonic::Vfmadd132pd,
            Mnemonic::Vfmadd213pd,
            Mnemonic::Vfmadd231pd,
            Mnemonic::Vfmadd132ss,
            Mnemonic::Vfmadd213ss,
            Mnemonic::Vfmadd231ss,
            Mnemonic::Vfmadd132sd,
            Mnemonic::Vfmadd213sd,
            Mnemonic::Vfmadd231sd,
            Mnemonic::Vfmsub132ps,
            Mnemonic::Vfmsub213ps,
            Mnemonic::Vfmsub231ps,
            Mnemonic::Vfmsub132pd,
            Mnemonic::Vfmsub213pd,
            Mnemonic::Vfmsub231pd,
            Mnemonic::Vfmsub132ss,
            Mnemonic::Vfmsub213ss,
            Mnemonic::Vfmsub231ss,
            Mnemonic::Vfmsub132sd,
            Mnemonic::Vfmsub213sd,
            Mnemonic::Vfmsub231sd,
            Mnemonic::Vfnmadd132ps,
            Mnemonic::Vfnmadd213ps,
            Mnemonic::Vfnmadd231ps,
            Mnemonic::Vfnmadd132pd,
            Mnemonic::Vfnmadd213pd,
            Mnemonic::Vfnmadd231pd,
            Mnemonic::Vfnmadd132ss,
            Mnemonic::Vfnmadd213ss,
            Mnemonic::Vfnmadd231ss,
            Mnemonic::Vfnmadd132sd,
            Mnemonic::Vfnmadd213sd,
            Mnemonic::Vfnmadd231sd,
            Mnemonic::Vfnmsub132ps,
            Mnemonic::Vfnmsub213ps,
            Mnemonic::Vfnmsub231ps,
            Mnemonic::Vfnmsub132pd,
            Mnemonic::Vfnmsub213pd,
            Mnemonic::Vfnmsub231pd,
            Mnemonic::Vfnmsub132ss,
            Mnemonic::Vfnmsub213ss,
            Mnemonic::Vfnmsub231ss,
            Mnemonic::Vfnmsub132sd,
            Mnemonic::Vfnmsub213sd,
            Mnemonic::Vfnmsub231sd,
            Mnemonic::Vfmaddsub132ps,
            Mnemonic::Vfmaddsub213ps,
            Mnemonic::Vfmaddsub231ps,
            Mnemonic::Vfmaddsub132pd,
            Mnemonic::Vfmaddsub213pd,
            Mnemonic::Vfmaddsub231pd,
            Mnemonic::Vfmsubadd132ps,
            Mnemonic::Vfmsubadd213ps,
            Mnemonic::Vfmsubadd231ps,
            Mnemonic::Vfmsubadd132pd,
            Mnemonic::Vfmsubadd213pd,
            Mnemonic::Vfmsubadd231pd,
        ],
        reason: "Named out of scope by task 102's brief. A fused multiply-add rounds once, at the end, so its exceptions are not the union of a multiply's and an add's: the product is exact by construction and only the final sum can be inexact, which means the exact-arithmetic step needs a 2*PREC-bit addend rather than a PREC-bit one. fp_exceptions can be extended to it - the u128 has room - but the extension is its own task with its own measurements.",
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
        reason: "The reciprocal approximations have no architecturally specified value - the SDM promises only a relative error bound - and remu64 deliberately returns the correctly-rounded answer instead of this host's lookup table, which is set out at length on sse_reciprocal. Their flags are entangled with that choice: the SDM says these raise no SIMD floating-point exception at all, but a case that contains one also contains whatever the scaffolding around it did, and the value divergence would be reported first. Excluded together with the value.",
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
        if let Some(rule) = RULES.iter().find(|r| r.mnemonics.contains(&mnemonic)) {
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
    /// implemented compare; the families it did not, do not.
    ///
    /// This is the assertion that would go red if somebody quietly added an
    /// implemented family to `RULES` to make a divergence go away — which is
    /// the failure mode `exclusions.rs` was written after three instances of.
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
            ("integer add", asm(|a| a.add(rax, rcx))),
            ("pxor", asm(|a| a.pxor(xmm0, xmm1))),
        ] {
            assert!(
                unmodelled(&blob, false).is_none(),
                "{name} is implemented and must be compared"
            );
        }
        for (name, blob) in [
            ("maxsd", asm(|a| a.maxsd(xmm0, xmm1))),
            ("cvtsi2sd", asm(|a| a.cvtsi2sd(xmm0, rcx))),
            ("roundps", asm(|a| a.roundps(xmm0, xmm1, 0))),
            ("haddps", asm(|a| a.haddps(xmm0, xmm1))),
            ("dpps", asm(|a| a.dpps(xmm0, xmm1, 0xFF))),
            ("rcpps", asm(|a| a.rcpps(xmm0, xmm1))),
            ("ucomisd", asm(|a| a.ucomisd(xmm0, xmm1))),
            ("vfmadd213sd", asm(|a| a.vfmadd213sd(xmm0, xmm1, xmm2))),
        ] {
            assert!(
                unmodelled(&blob, false).is_some(),
                "{name} is not implemented and must carry a recorded reason"
            );
        }
    }

    /// One unmodelled instruction anywhere in a blob is enough: a case is a
    /// sequence, and `MXCSR` is one register that all of it writes to.
    #[test]
    fn one_unmodelled_instruction_in_a_sequence_declines_the_whole_case() {
        let blob = asm(|a| {
            a.addsd(xmm0, xmm1)?;
            a.maxsd(xmm0, xmm2)
        });
        assert!(
            unmodelled(&blob, false).is_some(),
            "the sticky flags accumulate across the whole sequence, so the weakest instruction in it decides"
        );
    }
}
