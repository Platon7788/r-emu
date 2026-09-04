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
//! This is not every one of the ~135 switched call sites — it is one per
//! family, chosen the same way `avx.rs` samples the VEX side: enough to have
//! caught the original bug in every family it existed in, not an exhaustive
//! re-proof of each instruction.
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
    run(vec![
        wide_float("addps xmm (legacy)", 32, asm(|a| a.addps(xmm0, xmm1))),
        // ADDPD (packed double) has no legacy-encoded handler in this engine
        // — only its VEX form, VADDPD, is dispatched — so MULPS stands in as
        // the family's second member instead of forcing a nonexistent case.
        wide_float("mulps xmm (legacy)", 32, asm(|a| a.mulps(xmm0, xmm1))),
    ]);
}

#[test]
fn wide_legacy_logical() {
    run(vec![
        wide_packed("pxor xmm (legacy)", 32, asm(|a| a.pxor(xmm0, xmm1))),
        wide_float("andps xmm (legacy)", 32, asm(|a| a.andps(xmm0, xmm1))),
    ]);
}

#[test]
fn wide_legacy_data_transfer() {
    run(vec![
        wide_float("movaps xmm (legacy)", 32, asm(|a| a.movaps(xmm0, xmm1))),
        wide_packed("movdqa xmm (legacy)", 32, asm(|a| a.movdqa(xmm0, xmm1))),
    ]);
}

#[test]
fn wide_legacy_packed_integer() {
    run(vec![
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
    ]);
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
    run(vec![wide_packed(
        "sha1msg1 xmm (legacy)",
        32,
        asm(|a| a.sha1msg1(xmm0, xmm1)),
    )]);
}

#[test]
fn wide_legacy_comparison() {
    run(vec![wide_packed(
        "pcmpeqb xmm (legacy)",
        8,
        asm(|a| a.pcmpeqb(xmm0, xmm1)),
    )]);
}

/// The scalar case: only the low 32 bits of the low 128 change, merged with
/// the destination's existing upper-96-of-128 bits — see `execute_addss`. The
/// bug was about the upper *128* bits regardless of how little of the low 128
/// actually changed, so this pins that the merge path also preserves them.
#[test]
fn wide_legacy_scalar() {
    run(vec![wide_float(
        "addss xmm (legacy)",
        32,
        asm(|a| a.addss(xmm0, xmm1)),
    )]);
}
