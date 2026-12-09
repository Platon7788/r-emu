//! Legacy-SSE writes, wide: proving R64-1 against the hardware.
//!
//! `try_write_xmm` is the single write path shared by every legacy-SSE
//! instruction and every VEX.128 one, and it always zeroed `ymm_regs[i][1]` —
//! correct for VEX.128 (bits 255:128 are architecturally zeroed) but wrong for
//! legacy SSE, which the SDM says must *preserve* bits 255:128 of the
//! corresponding YMM register. `cpu.rs` now has two write paths,
//! `try_write_xmm` (zeroing, VEX.128) and `try_write_xmm_legacy` (preserving,
//! legacy SSE), and every legacy-SSE `execute_*` call site was switched to the
//! latter.
//!
//! # How a legacy encoding gets a 256-bit comparison
//!
//! `avx.rs` already decouples the oracle stub's transfer width from what
//! `insn` is: `NativeOracle::compile`'s `wide: bool` selects VMOVUPS-on-YMM
//! (full 256 bits) versus MOVAPS-on-XMM (128 bits only) for loading and
//! capturing state, independently of what instruction the stub then executes.
//! `Case::wide()` flips that flag for a case, and `remu64::run` mirrors it by
//! seeding remu64's YMM state (not just XMM) before execution and reading it
//! back after. None of that plumbing cares whether `insn` was assembled
//! through `iced_x86::code_asm`'s legacy builder methods (`a.addps(...)`) or
//! its VEX ones (`a.vaddps(...)`) — so a `.wide()` case wrapped around a
//! legacy encoding seeds both engines' YMM upper halves with a distinguishable
//! pattern, runs the legacy instruction, and then compares all 256 bits.
//!
//! On real hardware a legacy SSE instruction leaves the upper half exactly as
//! the wide stub's VMOVUPS loaded it. Before this fix remu64 zeroed it instead
//! (`try_write_xmm`'s unconditional `ymm_regs[i][1] = 0`), which shows up
//! immediately as a mismatch in `ymm_hi` once a case here seeds it nonzero —
//! exactly the check `wide_zeroupper` relies on in `avx.rs`, run in reverse: a
//! legacy write must leave that half alone rather than clear it.
//!
//! # Coverage, precisely
//!
//! One representative from each family of `execute_*` functions that was
//! switched to `try_write_xmm_legacy`, wrapped in `.wide()`: `ADDPS`/`MULPS`
//! (arithmetic), `PXOR`/`ANDPS` (logical), `MOVAPS`/`MOVDQA` (data transfer),
//! `PADDB`, `PSLLDQ` and `PADDSB` (packed integer), `SHA1MSG1` (SHA-NI),
//! `PCMPEQB` (comparison), and
//! `ADDSS` (scalar — the case that also proves the fix holds when only part
//! of the *low* 128 bits changes: the upper 96 bits of the low lane merge with
//! the untouched destination, and the upper 128 bits must be untouched
//! regardless).
//!
//! Task 101 added six more, and the reason is worth stating because it is the
//! reason this file now has a *derived* floor as well as a list. "One per
//! family" was prose, and the prose was wrong twice. The doc above credits
//! `PCMPEQB` to "comparison", but `execute_pcmpeqb` lives in
//! `packed_integer.rs`; `comparison.rs`'s own legacy write is `execute_cmp`,
//! reached by `CMPPS`/`CMPPD`, and nothing wide touched it. Counting the engine
//! files that actually call `try_write_xmm_legacy` found five more in the same
//! position: `packed_conversion.rs`, `packed_shuffle.rs`, `sse_shuffle.rs`,
//! `sse_conversion.rs`, and `avx_arithmetic.rs`'s `write_scalar_lane` — whose
//! whole body is `if vex { try_write_xmm } else { try_write_xmm_legacy }` and
//! which every legacy `ROUNDSD`, `CVTSI2SD` and `CVTSS2SD` goes through.
//!
//! So the list below is no longer the authority on what "one per family" means.
//! [`every_legacy_write_family_has_a_representative`] reads the engine sources,
//! finds every file that calls the legacy accessor, and fails if one has no
//! entry in [`FAMILIES`] — which is the difference between a claim and a check,
//! and the same shape as `xtask`'s test that derives `ORACLE_STRICT_ENV` from
//! the sources rather than from prose.
//!
//! Even so, this is not every one of the ~135 switched call sites — it is one
//! per family, chosen the same way `avx.rs` samples the VEX side: enough to
//! have caught the original bug in every family it existed in, not an
//! exhaustive re-proof of each instruction.
//!
//! Not covered, and why:
//!
//! - **Every other switched call site.** `packed_conversion.rs`,
//!   `packed_misc.rs`, `packed_shuffle.rs`, `sse_shuffle.rs`,
//!   `sse_conversion.rs` and the rest of `data_transfer.rs`'s legacy movs all
//!   go through the same `try_write_xmm_legacy` this file already exercises
//!   for their family; a bug here would be in the shared write path, not in
//!   any one instruction's handler, and that path is what these cases pin.
//! - **`system.rs`'s `FXRSTOR`/`XRSTOR64` sites.** Those preserve the upper
//!   half for a different, state-component reason (there is no encoding to be
//!   VEX.128 in the first place — see the comments at their call sites), not
//!   because they are "a legacy SSE instruction"; proving them needs a stub
//!   that restores from a save area, which this instruction-under-test harness
//!   does not build. Covered by inspection, not by a differential case.
//! - **A host without AVX.** Every case here needs AVX only for the wide
//!   stub's own VMOVUPS transfer, exactly like every `.wide()` case in
//!   `avx.rs` — the legacy instruction under test would run fine on an SSE2
//!   only host, but the harness that proves the upper half was preserved
//!   would not. Skipped via the same `host_has_avx` check `avx.rs` uses.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::avx::run;
use crate::{Case, asm};

/// A 256-bit floating-point case over lanes of `lanes` bits, wrapping a
/// **legacy**-encoded `insn` — see the module doc for why `.wide()` still
/// applies.
fn wide_float(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    Case::float(name, lanes, insn).wide()
}

/// A 256-bit packed-integer case over lanes of `lanes` bits, wrapping a
/// legacy-encoded `insn`.
fn wide_packed(name: impl Into<String>, lanes: u32, insn: Vec<u8>) -> Case {
    Case::packed(name, lanes, insn).wide()
}

#[test]
fn wide_legacy_arithmetic() {
    run(arithmetic_cases());
}

/// `sse_arithmetic.rs`'s representatives.
fn arithmetic_cases() -> Vec<Case> {
    vec![
        wide_float("addps xmm (legacy)", 32, asm(|a| a.addps(xmm0, xmm1))),
        // ADDPD (packed double) has no legacy-encoded handler in this engine
        // — only its VEX form, VADDPD, is dispatched — so MULPS stands in as
        // the family's second member instead of forcing a nonexistent case.
        wide_float("mulps xmm (legacy)", 32, asm(|a| a.mulps(xmm0, xmm1))),
    ]
}

#[test]
fn wide_legacy_logical() {
    run(logical_cases());
}

/// `sse_logical.rs`'s representatives - `sse_bitwise` is its only legacy write.
fn logical_cases() -> Vec<Case> {
    vec![
        wide_packed("pxor xmm (legacy)", 32, asm(|a| a.pxor(xmm0, xmm1))),
        wide_float("andps xmm (legacy)", 32, asm(|a| a.andps(xmm0, xmm1))),
    ]
}

#[test]
fn wide_legacy_data_transfer() {
    run(data_transfer_cases());
}

/// `data_transfer.rs`'s representatives.
fn data_transfer_cases() -> Vec<Case> {
    vec![
        wide_float("movaps xmm (legacy)", 32, asm(|a| a.movaps(xmm0, xmm1))),
        wide_packed("movdqa xmm (legacy)", 32, asm(|a| a.movdqa(xmm0, xmm1))),
    ]
}

#[test]
fn wide_legacy_packed_integer() {
    run(packed_integer_cases());
}

/// `packed_integer.rs`'s and `packed_misc.rs`'s representatives.
fn packed_integer_cases() -> Vec<Case> {
    vec![
        wide_packed("paddb xmm (legacy)", 8, asm(|a| a.paddb(xmm0, xmm1))),
        // PSLLDQ, added in P1.7a beside the PSRLDQ it mirrors. Its own family's
        // representative rather than a second copy of PADDB's: the two write
        // paths are one identifier apart at the bottom of a handler this task
        // wrote from scratch, and `packed.rs`'s three PSLLDQ cases compare only
        // the low 128 bits, so `try_write_xmm` in place of
        // `try_write_xmm_legacy` there would pass everything. Here it does not.
        wide_packed("pslldq 3 (legacy)", 8, asm(|a| a.pslldq(xmm0, 3))),
        // PADDSB, added in P1.7b, for the same reason and with the same risk:
        // its handler shares `sat_add_sub` with `VPADDSB`, whose write zeroes
        // the upper half, and the *only* thing separating the two is which
        // write accessor the last line of `sse_saturating` names.
        // `packed.rs`'s eight cases compare the low 128 bits alone and would
        // pass either way.
        wide_packed("paddsb xmm (legacy)", 8, asm(|a| a.paddsb(xmm0, xmm1))),
    ]
}

/// SHA-NI's representative, added in P1.8b with the family and
/// `CPUID.(07H,0):EBX` bit 29.
///
/// It is here for the same reason `PSLLDQ` and `PADDSB` are: `sha.rs` is a new
/// file whose seven handlers all end in a write accessor, `try_write_xmm` and
/// `try_write_xmm_legacy` are one identifier apart, and every SHA case in
/// `packed.rs` compares the low 128 bits alone and would pass either way. These
/// are legacy encodings with no VEX form at all, so preserving bits 255:128 is
/// the only correct answer and there is no sibling handler to borrow the wrong
/// one from — which is exactly the situation in which nothing else would notice.
///
/// Gated on SHA-NI on top of the AVX every case in this file needs: the wide
/// stub's own transfer is a `VMOVUPS` on YMM, and the instruction under test
/// still has to be executable.
#[test]
fn wide_legacy_sha() {
    if !crate::packed::host_has_sha() {
        return;
    }
    run(sha_cases());
}

/// `sha.rs`'s representative. Built unconditionally so the family floor can
/// count it on a host that cannot execute it.
fn sha_cases() -> Vec<Case> {
    vec![wide_packed(
        "sha1msg1 xmm (legacy)",
        32,
        asm(|a| a.sha1msg1(xmm0, xmm1)),
    )]
}

#[test]
fn wide_legacy_comparison() {
    run(comparison_cases());
}

/// The comparisons. `PCMPEQB` was here first and was credited to
/// `comparison.rs`; it is in `packed_integer.rs`, and `CMPPS` is the row that
/// actually reaches `comparison.rs::execute_cmp`. Both stay: the mis-credit was
/// in the label, not in the case.
fn comparison_cases() -> Vec<Case> {
    vec![
        wide_packed("pcmpeqb xmm (legacy)", 8, asm(|a| a.pcmpeqb(xmm0, xmm1))),
        wide_float(
            "cmpps eq xmm (legacy)",
            32,
            asm(|a| a.cmpps(xmm0, xmm1, 0u32)),
        ),
    ]
}

/// The scalar case: only the low 32 bits of the low 128 change, merged with
/// the destination's existing upper-96-of-128 bits — see `execute_addss`. The
/// bug was about the upper *128* bits regardless of how little of the low 128
/// actually changed, so this pins that the merge path also preserves them.
#[test]
fn wide_legacy_scalar() {
    run(scalar_cases());
}

/// The scalar merge path.
fn scalar_cases() -> Vec<Case> {
    vec![wide_float(
        "addss xmm (legacy)",
        32,
        asm(|a| a.addss(xmm0, xmm1)),
    )]
}

/// `packed_conversion.rs`'s representative.
///
/// `PACKUSWB` reaches `execute_packuswb`, one of the five legacy writes in that
/// file — the pack/unpack narrowing family, plus `PMADDWD` and the `PMOVSX`/
/// `PMOVZX` widenings through `execute_widen`. Nothing wide touched any of them
/// before task 101.
#[test]
fn wide_legacy_packed_conversion() {
    run(packed_conversion_cases());
}

fn packed_conversion_cases() -> Vec<Case> {
    vec![wide_packed(
        "packuswb xmm (legacy)",
        16,
        asm(|a| a.packuswb(xmm0, xmm1)),
    )]
}

/// `packed_shuffle.rs`'s representative.
///
/// Eighteen legacy writes live in that file — `PSHUFD`, `PSHUFB`, the
/// `PSHUFHW`/`PSHUFLW` pair, every `PUNPCK*`, and `PINSRW`. Only `PINSRW` was
/// reached by a wide case, and then only incidentally, from `transfers.rs`'s
/// insert roster rather than from anything that meant to pin the write path.
#[test]
fn wide_legacy_packed_shuffle() {
    run(packed_shuffle_cases());
}

fn packed_shuffle_cases() -> Vec<Case> {
    vec![wide_packed(
        "pshufd 0x1b xmm (legacy)",
        32,
        asm(|a| a.pshufd(xmm0, xmm1, 0x1Bu32)),
    )]
}

/// `sse_shuffle.rs`'s representative — `SHUFPS` and `SHUFPD` are the whole file.
#[test]
fn wide_legacy_sse_shuffle() {
    run(sse_shuffle_cases());
}

fn sse_shuffle_cases() -> Vec<Case> {
    vec![wide_float(
        "shufps 0x1b xmm (legacy)",
        32,
        asm(|a| a.shufps(xmm0, xmm1, 0x1Bu32)),
    )]
}

/// `sse_conversion.rs`'s two representatives, and with the second of them
/// `avx_arithmetic.rs`'s.
///
/// `CVTPS2DQ` takes the packed path (`convert_to_integer`, then
/// `write_packed_result`). `ROUNDSD` takes the scalar one, and the scalar one
/// is the interesting half: it ends in `avx_arithmetic.rs::write_scalar_lane`,
/// whose entire body is a single `if vex { try_write_xmm } else {
/// try_write_xmm_legacy }` — the two write paths in one branch, in a helper
/// shared by every legacy and VEX scalar convert and round in the engine. A
/// flipped boolean there is one character, and until this case existed nothing
/// in the suite compared the half of the register it decides.
#[test]
fn wide_legacy_sse_conversion() {
    run(sse_conversion_cases());
}

fn sse_conversion_cases() -> Vec<Case> {
    vec![
        wide_float("cvtps2dq xmm (legacy)", 32, asm(|a| a.cvtps2dq(xmm0, xmm1))),
        wide_float(
            "roundsd imm0 xmm (legacy)",
            64,
            asm(|a| a.roundsd(xmm0, xmm1, 0u32)),
        ),
    ]
}

/// `mmx.rs`'s three XMM writes: `MOVQ2DQ` and the two `MM`-to-float
/// conversions, each a legacy write that keeps bits 255:128.
#[test]
fn wide_legacy_mmx() {
    run(mmx_cases());
}

fn mmx_cases() -> Vec<Case> {
    vec![
        wide_packed(
            "movq2dq xmm (legacy, mmx)",
            64,
            asm(|a| {
                a.movdq2q(mm1, xmm1)?;
                a.movq2dq(xmm0, mm1)
            }),
        ),
        wide_float(
            "cvtpi2ps xmm (legacy, mmx)",
            32,
            asm(|a| {
                a.movdq2q(mm1, xmm1)?;
                a.cvtpi2ps(xmm0, mm1)
            }),
        )
        .integer_sources(),
        wide_float(
            "cvtpi2pd xmm (legacy, mmx)",
            64,
            asm(|a| {
                a.movdq2q(mm1, xmm1)?;
                a.cvtpi2pd(xmm0, mm1)
            }),
        )
        .integer_sources(),
    ]
}

/// Every case this file builds, whatever host gate its test carries.
///
/// Built rather than run, so [`every_legacy_write_family_has_a_representative`]
/// can hold the roster to its floor on a machine that would skip half of it —
/// the same reason `faults.rs`'s `the_alignment_roster_has_not_shrunk` counts
/// cases it does not execute.
fn all_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for group in [
        arithmetic_cases(),
        logical_cases(),
        data_transfer_cases(),
        packed_integer_cases(),
        sha_cases(),
        comparison_cases(),
        scalar_cases(),
        packed_conversion_cases(),
        packed_shuffle_cases(),
        sse_shuffle_cases(),
        sse_conversion_cases(),
        mmx_cases(),
    ] {
        cases.extend(group);
    }
    cases
}

/// One engine source file that writes an XMM register through the legacy
/// preserve path, and the case in this module that pins it.
struct Family {
    /// File name under `remu64/src/engine/instructions/`.
    file: &'static str,
    /// A substring of the name of a case in [`all_cases`] that reaches it, or
    /// the empty string if this family is exempt.
    marker: &'static str,
    /// Why this representative, or — when `marker` is empty — why there is none.
    why: &'static str,
}

/// Every engine file that calls `try_write_xmm_legacy`, and what covers it.
static FAMILIES: &[Family] = &[
    Family {
        file: "mmx.rs",
        marker: "(legacy, mmx)",
        why: "MOVQ2DQ and CVTPI2PS/CVTPI2PD write XMM as legacy SSE: bits 255:128 stay.",
    },
    Family {
        file: "sse_arithmetic.rs",
        marker: "addps xmm (legacy)",
        why: "The packed and scalar arithmetic. MULPS and ADDSS are here too; ADDPS is the one the floor names.",
    },
    Family {
        file: "sse_logical.rs",
        marker: "andps xmm (legacy)",
        why: "sse_bitwise is the file's only legacy write, and ANDPS reaches it.",
    },
    Family {
        file: "data_transfer.rs",
        marker: "movaps xmm (legacy)",
        why: "Fifteen legacy writes, all the register and memory moves; MOVAPS and MOVDQA between them reach the two shapes.",
    },
    Family {
        file: "packed_integer.rs",
        marker: "paddb xmm (legacy)",
        why: "Fifty-four legacy writes. PADDB, PADDSB and PCMPEQB are the three here; PCMPEQB is the one the module doc used to credit to comparison.rs.",
    },
    Family {
        file: "packed_misc.rs",
        marker: "pslldq 3 (legacy)",
        why: "execute_byte_shift_dq, reached by PSLLDQ - the handler whose two write accessors are one identifier apart at the bottom of a function written from scratch.",
    },
    Family {
        file: "sha.rs",
        marker: "sha1msg1 xmm (legacy)",
        why: "The SHA-NI family, whose seven handlers all end in a write accessor and which has no VEX form to borrow the wrong one from.",
    },
    Family {
        file: "comparison.rs",
        marker: "cmpps eq xmm (legacy)",
        why: "execute_cmp, reached by CMPPS and CMPPD. Added by task 101: the file was credited to PCMPEQB, which is in packed_integer.rs, so nothing wide had ever reached it.",
    },
    Family {
        file: "packed_conversion.rs",
        marker: "packuswb xmm (legacy)",
        why: "The pack/unpack narrowings, PMADDWD, and the PMOVSX/PMOVZX widenings. Added by task 101.",
    },
    Family {
        file: "packed_shuffle.rs",
        marker: "pshufd 0x1b xmm (legacy)",
        why: "Eighteen legacy writes: the shuffles, the unpacks and PINSRW. Added by task 101.",
    },
    Family {
        file: "sse_shuffle.rs",
        marker: "shufps 0x1b xmm (legacy)",
        why: "SHUFPS and SHUFPD are the whole file. Added by task 101.",
    },
    Family {
        file: "sse_conversion.rs",
        marker: "cvtps2dq xmm (legacy)",
        why: "The packed converts, through convert_to_integer and write_packed_result. Added by task 101.",
    },
    Family {
        file: "avx_arithmetic.rs",
        marker: "roundsd imm0 xmm (legacy)",
        why: "write_scalar_lane, whose body is a single if on a vex boolean choosing between the two write accessors, shared by every legacy and VEX scalar convert and round. Added by task 101.",
    },
    Family {
        file: "aes.rs",
        marker: "",
        why: "Covered outside this file, and deliberately: aes.rs's own roster is already .wide() for every AESENC/AESDEC/AESIMC/AESKEYGENASSIST row, because it needs the AES-NI host gate anyway and the wide stub adds only AVX to that. Duplicating one here would be a second gate for no second answer.",
    },
    Family {
        file: "string_ops.rs",
        marker: "",
        why: "pcmpstr_write_mask, reached by PCMPISTRM and PCMPESTRM, whose rows in strings.rs are already .wide(). Same argument as aes.rs.",
    },
    Family {
        file: "system.rs",
        marker: "",
        why: "XRSTOR's XMM restore preserves bits 255:128 for a state-component reason and not because it is legacy SSE - there is no encoding for it to be VEX.128 in the first place. Proving it needs a stub that restores from a save area, which this instruction-under-test harness does not build; xsave.rs covers the area itself, as memory bytes.",
    },
    Family {
        file: "avx2_integer.rs",
        marker: "",
        why: "Only the incomplete XMM-destination gather uses this write, not legacy SSE. gather_partial_state_test.rs observes the nonzero destination high half at a fault and zero after retry; vex_vector_forms.rs also compares whole vectors on ordinary completion.",
    },
    Family {
        file: "x87.rs",
        marker: "",
        why: "execute_fxrstor, for exactly the reason system.rs's entry gives.",
    },
];

// A VEX gather uses the same preserving write for a different reason. Do
// not let the externally tested gather path cover any other use in its file.
fn gather_preserving_write_is_scoped(source: &str) -> bool {
    const CALL: &str = "write_xmm_legacy(";
    let Some((_, rest)) = source.split_once("\n    fn write_gather_partial_destination(") else {
        return false;
    };
    let Some((body, _)) = rest.split_once("\n    }\n") else {
        return false;
    };
    source.matches(CALL).count() == 1 && body.matches(CALL).count() == 1
}

#[test]
fn the_partial_gather_evidence_covers_only_its_preserving_write() {
    let source = include_str!("../../src/engine/instructions/avx2_integer.rs");
    assert!(gather_preserving_write_is_scoped(source));
    let missing = source.replace("try_write_xmm_legacy(", "try_write_xmm(");
    assert!(!gather_preserving_write_is_scoped(&missing));
    let unrelated = "\n    fn unrelated(&mut self) { self.cpu.try_write_xmm_legacy(reg, v); }\n";
    assert!(!gather_preserving_write_is_scoped(&format!(
        "{missing}{unrelated}"
    )));
    assert!(!gather_preserving_write_is_scoped(&format!(
        "{source}{unrelated}"
    )));
}

/// Every engine file that writes an XMM register through the legacy preserve
/// path has a representative here, or a recorded reason it does not.
///
/// **Derived, not declared.** It reads `remu64/src/engine/instructions/*.rs`
/// and looks for calls to `try_write_xmm_legacy`; a file that acquires one and
/// is not added to [`FAMILIES`] fails this test. That is the property the
/// module doc above claimed in prose and got wrong twice — `PCMPEQB` credited
/// to `comparison.rs` when it is in `packed_integer.rs`, and five whole files
/// with no representative at all.
///
/// It also checks the other direction: a `FAMILIES` entry naming a case marker
/// that no case in [`all_cases`] carries is a reason nobody can be held to, and
/// an entry for a file that no longer calls the accessor is a floor that has
/// quietly stopped measuring anything.
#[test]
fn every_legacy_write_family_has_a_representative() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/engine/instructions");
    let mut callers: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("read the engine instruction directory") {
        let path = entry.expect("a directory entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read an engine source file");
        if path.file_name().and_then(|name| name.to_str()) == Some("avx2_integer.rs") {
            assert!(
                gather_preserving_write_is_scoped(&text),
                "the gather fault evidence covers exactly the one preserving write in write_gather_partial_destination; give a new or moved call its own proof"
            );
        }
        if text.contains("write_xmm_legacy(") {
            callers.push(
                path.file_name()
                    .expect("a file name")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    assert!(
        callers.len() >= 16,
        "only {} engine files were found to call the legacy write accessor, which is fewer than the sixteen this floor was built against - either the accessor was renamed, in which case this test now scans for a string nothing contains and measures nothing, or the directory moved",
        callers.len()
    );

    let names: Vec<String> = all_cases().into_iter().map(|case| case.name).collect();
    for file in &callers {
        let family = FAMILIES.iter().find(|f| f.file == *file).unwrap_or_else(|| {
            panic!(
                "{file} writes an XMM register through try_write_xmm_legacy and has no entry in FAMILIES. Bits 255:128 must be preserved by that write, no case in this suite compares them for this file, and nothing else will notice: try_write_xmm and try_write_xmm_legacy are one identifier apart and every non-.wide() case passes either way. Add a wide representative to legacy_sse_wide.rs and name it here, or record why there cannot be one."
            )
        });
        if family.marker.is_empty() {
            continue;
        }
        assert!(
            names.iter().any(|name| name.contains(family.marker)),
            "FAMILIES names '{}' as the representative for {file}, and no case this module builds carries that marker. {}",
            family.marker,
            family.why
        );
    }

    for family in FAMILIES {
        assert!(
            callers.contains(&family.file.to_string()),
            "FAMILIES has an entry for {} and that file no longer calls the legacy write accessor, so the representative it names is pinning nothing",
            family.file
        );
        assert!(
            family.why.len() > 40,
            "'{}' is not a reason anybody can check",
            family.why
        );
    }
}
