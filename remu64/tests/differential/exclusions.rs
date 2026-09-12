//! Every flag a case declines to compare, and the sentence that says it may.
//!
//! # Why this file exists
//!
//! `Case::defined` narrows the flag comparison to what the SDM pins for one
//! instruction. Narrowing is necessary — hardware produces *some* value for an
//! architecturally undefined flag, and holding remu64 to it would bake this
//! CPU's choices into the emulator — and it is also the one knob in this
//! harness that can be turned until a test passes. Two engine bugs have now
//! been found by somebody else's oracle in instructions this suite calls
//! covered, and one of them, `ae06a7e`, lived entirely inside a narrowing:
//! every `SHLD`/`SHRD` row said `.defined(CF | PF | ZF | SF)`, so `OF` — the
//! flag whose formula was wrong in all three arms — was never compared.
//!
//! A third instance is written into the engine itself. `execute_sar`'s comment
//! about CF says the bug "was hidden because `cases.rs`'s `sar r8,cl` and
//! `sar r16,cl` rows narrowed CF out of the comparison through
//! `Case::cl_shift`". Same shape, same file, a different flag.
//!
//! Three is a pattern, and the pattern is not "somebody was careless". It is
//! that an exclusion is invisible: it is one token inside a row, it never
//! fails, and nothing anywhere had to say why it was allowed.
//!
//! # What this file does about it
//!
//! [`note`] sits in `Harness::run_all`, the one public way into the harness, on
//! the same line as the `Code` census and for the same reason: every case in
//! this binary passes through it and there is no roster registry to forget. For
//! each case whose declared mask is not the full arithmetic set it looks the
//! exclusion up in [`RULES`] and **panics if there is no entry**. An exclusion
//! with no recorded reason is refused, which is the property the three bugs
//! above would each have had to argue past.
//!
//! It is a registry and not a heuristic. Nothing here derives what the SDM
//! says; every entry is a sentence somebody read and, where the sentence is
//! about preservation rather than about undefinedness, measured on the host.
//! What the ratchet enforces is that the sentence exists and that it matches
//! the mask the row actually carries — so tightening a mask, or widening one,
//! is a change somebody has to make here as well, in front of the citation.
//!
//! # How to add a row
//!
//! Run the suite with `REMU64_EXCLUSION_DUMP=<file>` set. Every exclusion the
//! run reached is appended there as `name`, a tab, and the mask, with the check
//! disabled, so a new roster can be inventoried in one pass. Then add a
//! [`Rule`] whose `markers` match the new names, whose `excluded` is exactly
//! the mask, and whose `reason` is the SDM sentence — quoted, not paraphrased,
//! wherever a quote fits.

#![cfg(test)]

use std::io::Write;
use std::sync::Mutex;

use crate::state::ARITH_FLAGS;
use crate::{AF, CF, Case, OF, PF, SF, ZF};

/// Set to a path to inventory exclusions instead of checking them.
const DUMP_ENV: &str = "REMU64_EXCLUSION_DUMP";

/// One recorded exclusion: which cases it covers, exactly which flags they
/// decline to compare, and why the architecture allows it.
struct Rule {
    /// Substrings of a case name. A case matches if **any** of them appears in
    /// its name. Substrings rather than whole names because several rosters
    /// build their names with `format!` — `"{name} (mode32)"`, `"{setter} +
    /// {jcc}"` — and a table of literal names would go stale on a rename that
    /// changed nothing about the flags.
    markers: &'static [&'static str],
    /// The flags the row declines to compare. Exact, not a subset: a row that
    /// excluded one flag more than the reason covers is precisely the event
    /// this file exists to catch.
    excluded: u64,
    /// Why. An SDM sentence where there is one, plus the host measurement where
    /// the claim is about preservation.
    reason: &'static str,
}

/// What a shift declines when its count is not 1.
const SHIFT_UNDEF: u64 = AF | OF;
/// What a logical declines.
const LOGIC_UNDEF: u64 = AF;

/// Every recorded exclusion in this suite.
///
/// Ordered by family rather than by file, because the reason is a property of
/// the instruction and not of where somebody happened to put the row.
static RULES: &[Rule] = &[
    // -- Shifts -------------------------------------------------------------
    Rule {
        markers: &["shl ", "shr ", "sar ", "sal ", "shlx", "shrx", "sarx"],
        excluded: SHIFT_UNDEF,
        reason: "SDM SHL/SHR/SAR: 'the OF flag is affected only on 1-bit shifts ... otherwise it is undefined', and 'the AF flag is undefined'. OF comes back per draw for the counts the architecture does pin - see Case::of_by_count.",
    },
    // -- The same families at a count written into the encoding as 1 --------
    Rule {
        markers: &[
            "shl ", "shr ", "sar ", "sal ", "shld ", "shrd ", "rol ", "ror ", "rcl ", "rcr ",
        ],
        excluded: LOGIC_UNDEF,
        reason: "The count-1 rows, where the same SDM sentences make OF defined and leave only AF undefined. A row in one of these families that declined OF as well would have to be a drawn-count row and carry Case::of_by_count with it; that is the whole difference between this rule and the one above, and it is why the two masks are recorded separately rather than as a superset.",
    },
    // -- Rotates ------------------------------------------------------------
    Rule {
        markers: &["rol ", "ror ", "rcl ", "rcr "],
        excluded: OF,
        reason: "SDM ROL/ROR/RCL/RCR: 'the OF flag is defined only for the 1-bit rotates; it is undefined in all other cases'. SF, ZF, AF and PF are unaffected and stay in the comparison as a preservation check. OF comes back per draw at counts 0 and 1 - see Case::of_by_count.",
    },
    // -- Double shifts ------------------------------------------------------
    Rule {
        markers: &["shld ", "shrd "],
        excluded: SHIFT_UNDEF,
        reason: "SDM SHLD/SHRD: 'for a 1-bit shift, the OF flag is set if a sign change occurred; otherwise it is cleared. For shifts greater than 1 bit, the OF flag is undefined'; AF is undefined throughout. This is the exclusion ae06a7e lived inside, which is why OF is restored per draw by Case::of_by_count rather than left out.",
    },
    // -- Logic, and the sequences whose last flag writer is a logical -------
    Rule {
        markers: &[
            "and ",
            "or ",
            "xor ",
            "test ",
            "sign-forced ",
            "loop",
            "jrcxz",
            "jecxz",
            "jmp r64",
            "call r64",
            "jmp qword",
        ],
        excluded: LOGIC_UNDEF,
        reason: "SDM AND/OR/XOR/TEST: 'the state of the AF flag is undefined'; CF and OF are cleared and stay in the comparison. The LOOP, JrCXZ and indirect-branch sequences write no flags at all and inherit this from the logical that was the last thing to write them - which is a preservation check on the subject, and is five flags more than the defined(0) those rows used to carry.",
    },
    // -- BMI1, whose flag lines are two different subsets -------------------
    Rule {
        markers: &["andn", "blsi", "blsmsk", "blsr", "bzhi"],
        excluded: PF | AF,
        reason: "SDM ANDN/BLSI/BLSMSK/BLSR/BZHI: 'the AF and PF flags are undefined'. SF and ZF come from the result, OF is cleared, and CF is the instruction's own rule - so four stay in.",
    },
    Rule {
        markers: &["bextr"],
        excluded: PF | AF | SF,
        reason: "SDM BEXTR: 'the AF, SF, and PF flags are undefined'. One more than its BMI1 siblings, and SF is the difference - leaving it in would compare a bit the architecture does not pin.",
    },
    // -- Multiply -----------------------------------------------------------
    Rule {
        markers: &["mul ", "imul "],
        excluded: PF | AF | ZF | SF,
        reason: "SDM MUL/IMUL: 'the SF, ZF, AF, and PF flags are undefined'. Measured on the host: mul r32 leaves PF set from a clear input with no rule to explain it.",
    },
    // -- Divide -------------------------------------------------------------
    Rule {
        markers: &["idiv ", "div "],
        excluded: ARITH_FLAGS,
        reason: "SDM DIV/IDIV: 'the CF, OF, SF, ZF, AF, and PF flags are undefined'. All six, with no preservation clause, so there is nothing to compare.",
    },
    // -- Bit test -----------------------------------------------------------
    Rule {
        markers: &["bt ", "bts ", "btr ", "btc "],
        excluded: PF | AF | SF | OF,
        reason: "SDM BT/BTS/BTR/BTC: 'the CF flag contains the value of the selected bit. The ZF flag is unaffected. The OF, SF, AF, and PF flags are undefined'. ZF is therefore compared, as a preservation check - measured on the host, entering bt and bts with all six set leaves PF, AF, ZF, SF and OF exactly as they were.",
    },
    // -- Bit scan and its LZCNT/TZCNT relatives -----------------------------
    Rule {
        markers: &["bsf ", "bsr "],
        excluded: CF | PF | AF | SF | OF,
        reason: "SDM BSF/BSR: 'the CF, OF, SF, AF, and PF flags are undefined'. Measured on the host: entering with all six set, bsf leaves PF set and clears CF, AF, SF and OF, which is a value and not a rule.",
    },
    Rule {
        markers: &["tzcnt", "lzcnt", "popcnt"],
        excluded: PF | AF | SF | OF,
        reason: "SDM TZCNT/LZCNT: 'the OF, SF, PF, and AF flags are undefined'; POPCNT clears CF, OF, SF, AF and PF and sets ZF from the result.",
    },
    // -- BCD ----------------------------------------------------------------
    Rule {
        markers: &["aaa", "aas"],
        excluded: PF | ZF | SF | OF,
        reason: "SDM AAA/AAS: 'the OF, SF, ZF, and PF flags are undefined'; AF and CF are the two the instruction is for.",
    },
    Rule {
        markers: &["aam", "aad"],
        excluded: CF | AF | OF,
        reason: "SDM AAM/AAD: 'the OF, AF, and CF flags are undefined'; SF, ZF and PF come from AL.",
    },
    Rule {
        markers: &["daa", "das"],
        excluded: OF,
        reason: "SDM DAA/DAS: 'the OF flag is undefined'. The other five are defined and stay in.",
    },
    // -- x87, whose EFLAGS are always the scaffolding's ---------------------
    Rule {
        markers: &["f2xm1", "fyl2x", "fcmov", "fprem"],
        excluded: LOGIC_UNDEF,
        reason: "x87 writes no EFLAGS arithmetic flag; this mask is the scaffolding's. These sequences end with a logical - an xor that zeroes a witness register - so AF is what the SDM leaves undefined and the other five are a preservation check on the x87 instruction between.",
    },
    Rule {
        markers: &[
            "fnstenv",
            "fild m64int",
            "fldenv",
            "fbstp",
            "mode32 fild",
            "mode32 fbstp",
            "updates FIP",
            "leaves FIP alone",
        ],
        excluded: ARITH_FLAGS,
        reason: "The flags at the end of these sequences are the scaffolding's, not x87's: a SUB that makes FIP comparable, or a SHL/SAR pair that shapes an integer before FILD reads it. None of those is the subject and their masks differ per sequence, so nothing here is compared.",
    },
    // -- Narrowing moves behind a sign-forcing logical -----------------------
    Rule {
        markers: &["movsx", "movzx"],
        excluded: LOGIC_UNDEF,
        reason: "MOVSX/MOVZX/MOVSXD write no flags, so the five the preceding 'or ecx, mask' pins must survive; AF is the one that logical leaves undefined.",
    },
];

/// The dump file, opened once.
static DUMP: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// Record — or refuse — one case's flag exclusion.
///
/// Called from `Harness::run_all` for every case in this binary.
pub fn note(case: &Case) {
    let excluded = ARITH_FLAGS & !case.flags;
    if excluded == 0 {
        return;
    }
    if let Some(path) = std::env::var_os(DUMP_ENV) {
        let mut slot = DUMP.lock().expect("exclusion dump lock");
        let file = slot.get_or_insert_with(|| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .expect("open the exclusion dump")
        });
        writeln!(file, "{}\t{excluded:#x}", case.name).expect("write the exclusion dump");
        return;
    }
    assert!(
        reason_for(&case.name, excluded).is_some(),
        "{}: declines to compare {} and no rule in exclusions.rs says why. An exclusion is the one knob in this harness that can be turned until a test passes, and ae06a7e is what that costs: SHLD/SHRD excluded OF, the OF formula was wrong in all three arms, and the suite stayed green. Add a Rule whose markers match this name, whose `excluded` is exactly {excluded:#x}, and whose `reason` is the SDM sentence that allows it - or widen the mask.",
        case.name,
        spell(excluded),
    );
}

/// The recorded reason for one exclusion, if there is one.
fn reason_for(name: &str, excluded: u64) -> Option<&'static str> {
    RULES
        .iter()
        .find(|rule| {
            rule.excluded == excluded && rule.markers.iter().any(|marker| name.contains(marker))
        })
        .map(|rule| rule.reason)
}

/// A flag mask as names, for the refusal message.
fn spell(mask: u64) -> String {
    let mut parts = Vec::new();
    for (bit, name) in [
        (CF, "CF"),
        (PF, "PF"),
        (AF, "AF"),
        (ZF, "ZF"),
        (SF, "SF"),
        (OF, "OF"),
    ] {
        if mask & bit != 0 {
            parts.push(name);
        }
    }
    parts.join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every recorded rule is spelled out well enough to be held to.
    ///
    /// Two ways a table like this rots: a marker that matches nothing, which is
    /// a reason nobody can be held to, and an `excluded` that names a bit the
    /// harness does not compare. The first is checked by the suite itself — an
    /// unmatched exclusion panics — so what is checked here is the part a
    /// passing run cannot see.
    #[test]
    fn every_rule_is_spelled_out() {
        for rule in RULES {
            assert!(
                !rule.markers.is_empty(),
                "a rule with no markers matches nothing: {}",
                rule.reason
            );
            assert!(
                rule.excluded != 0,
                "a rule that excludes nothing has nothing to justify: {}",
                rule.reason
            );
            assert_eq!(
                rule.excluded & !ARITH_FLAGS,
                0,
                "a rule may only exclude flags the harness compares: {}",
                rule.reason
            );
            assert!(
                rule.reason.len() > 40,
                "'{}' is not a reason anybody can check",
                rule.reason
            );
        }
    }

    /// The lookup is exact in the mask and loose in the name, which is the
    /// asymmetry the whole design rests on: a rename must not silently unhook a
    /// reason, and a **widened mask** must.
    ///
    /// Widened, not merely changed — the first draft of this test asserted that
    /// `("shl r64,cl", AF)` had no reason, on the theory that the CL rows
    /// decline `AF | OF` and only the count-1 rows decline `AF`. It failed, and
    /// it was the assertion that was wrong: the markers cannot tell `shl
    /// r64,cl` from `shl r64,1` by name, so the count-1 rule answers for both —
    /// and that is correct, because declining *less* is a stricter comparison
    /// and needs no permission. A row that compared a flag the architecture
    /// leaves undefined goes red and gets noticed; a row that stops comparing
    /// one goes quiet, which is the only direction this file exists to police.
    #[test]
    fn a_widened_mask_loses_its_reason() {
        assert!(reason_for("shl r64,cl", AF | OF).is_some());
        assert!(reason_for("shl r64,cl", AF).is_some());
        assert!(reason_for("shl r64,cl", AF | OF | CF).is_none());
        // And the SHRD shape this file exists for. The family may decline AF
        // and OF together, which is what the roster says today; declining OF
        // *alone* — the narrowing somebody would reach for if the per-draw rule
        // started failing — has no reason on file and is refused.
        assert!(reason_for("shrd r64,r64,cl", AF | OF).is_some());
        // And the widening a maintainer would actually reach for if the
        // per-draw OF rule started failing: declining CF as well.
        assert!(reason_for("shrd r64,r64,cl", AF | OF | CF).is_none());
        // The BT mask this task tightened. `CF | ZF` is what the rows compare,
        // so `PF | AF | SF | OF` is the recorded exclusion; going back to
        // `.defined(CF)` would decline ZF too and has no reason on file.
        assert!(reason_for("bt r64,r64", PF | AF | SF | OF).is_some());
        assert!(reason_for("bt r64,r64", PF | AF | SF | OF | ZF).is_none());
        // A name nothing recognises has no reason either.
        assert!(reason_for("vpshufb ymm0, ymm1, ymm2", OF).is_none());
    }
}
