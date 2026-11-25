//! The FMA family against the hardware — all 96 encodings, and the arithmetic
//! in all four MXCSR rounding modes.
//!
//! # Why every encoding, when only about sixteen appear in shipped code
//!
//! `cargo xtask coverage` measures FMA in 8 of 59 real binaries, and what
//! dominates there is the scalar doubles — `VEX_Vfmadd213sd` in all eight,
//! `ucrtbase` and every Rust binary among them — plus one packed `ps` kernel
//! with 1,406 sites. The `132` orders and the `ss` forms trail behind at three
//! or four binaries each, and `VFMADDSUB`/`VFMSUBADD` occur **zero times in
//! 345M instructions**. All 96 encodings are covered here regardless, because
//! `CPUID.(01H):ECX` bit 12 promises the family and this project's rule is
//! that a bit which promises an instruction stays clear until that instruction
//! dispatches. Setting the bit is what puts the family inside
//! `tests/isa_surface.expected`'s claimed set, so the alternative to covering
//! all of it was measuring none of it.
//!
//! # The operand shape, and why it is what it is
//!
//! Every case here is `op xmm0, xmm1, xmm2` (or the `ymm` form). That is not
//! the shape the rest of `avx.rs` uses, and the difference is the point:
//!
//! * **The destination is a source.** All three operand orders read `op0` as
//!   well as writing it, so `xmm0` carries a drawn value in and the answer out
//!   — which is also what keeps the packed coverage checks, which read
//!   `DEST_XMM`, pointed at the result.
//! * **Three registers, three draws.** `xmm2` is a third independent draw:
//!   `gen_state` fills all sixteen vector registers and relates only `xmm0` to
//!   `xmm1`. That is what separates `132` from `213` from `231`, since the
//!   three orders compute the same number whenever two of the three operands
//!   coincide. [`Case::fma`] turns that from a hope into a checked fact — see
//!   `FmaTally`, which fails the run if no draw gave the three sources three
//!   different values.
//! * **`.wide()` everywhere.** A VEX.128 form zeroes bits 255:128, and a
//!   scalar form additionally keeps `DEST[127:64]` from the destination. Both
//!   are invisible unless the upper halves come in non-zero, which is what
//!   `.wide()`'s seeding provides and what `FmaTally`'s `dirty_upper` check
//!   requires actually happened.
//!
//! # The rounding modes
//!
//! [`fma_directed_rounding`] runs the family under `RC = 01`, `10` and `11` as
//! well as the default `00`. That is the part of this file that pays for
//! itself: remu64's ordinary floating-point arithmetic inherits the *host's*
//! rounding mode, so almost nothing in this suite may ask for a directed one
//! (see `Case::rounding`) — but FMA derives the directed result exactly, from
//! integers, and a version that did not would pass every default-mode run in
//! the suite perfectly.
//!
//! What is deliberately not here: the `ph` (FP16) forms, which are AVX512_FP16
//! and a different CPUID bit; and the EVEX encodings, whose unmasked
//! `128`/`256` forms run through these same handlers by P1.6's decision and
//! whose masked, broadcast and embedded-rounding forms `engine/evex.rs`
//! refuses before dispatch.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::{Case, FmaReach, X87_SRC_A, asm};

/// How many FMA cases skipped for lack of the host feature. Same reasoning as
/// `AVX_SKIPPED` in `avx.rs`: a skip that leaves no trace is a run that
/// verified nothing and said so nowhere.
static FMA_SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Every case in this file, gated on the feature every case in this file needs.
///
/// It goes through `avx::run`, which checks AVX — and AVX is not FMA. `CPUID`
/// leaf 1 gives them separate bits and the hardware gave them separate
/// generations: Sandy Bridge and Ivy Bridge have AVX and no FMA, and so does
/// any virtual machine that masks the bit. On such a host every `VFMADD` here
/// was assembled into the stub and executed, where it is `#UD` — so the whole
/// file failed by name for a reason that is not a defect, which is the
/// "manufactured divergence" `host_has_avx` is documented to prevent one
/// feature along.
///
/// That is the half of the hole. The other half was in `census.rs`, whose
/// `gated_features` named `"fma"` as a feature this directory gates on when
/// nothing here did: the entry could not make a case skip, only make the CODE64
/// coverage floors skip. Both halves are closed by this gate existing, and
/// `first_missing_feature_lists_exactly_the_features_this_directory_gates_on`
/// is what keeps them closed together.
fn run(cases: Vec<Case>) {
    if !host_has_fma() {
        return;
    }
    crate::avx::run(cases);
}

/// Whether this host can execute the FMA family at all. The oracle runs the
/// instruction on the host, so without the feature the stub takes `#UD` and the
/// case fails by name against a divergence that is the host's, not remu64's.
fn host_has_fma() -> bool {
    fma_check(
        std::arch::is_x86_feature_detected!("fma"),
        std::env::var("REMU64_REQUIRE_FMA").as_deref() == Ok("1"),
    )
}

/// The decision behind the above, taking its inputs as arguments so the
/// strict-mode panic path can be exercised on a host that *has* the feature —
/// there is otherwise no way to prove that path works. Mirrors `adx_check` in
/// `cases.rs`.
fn fma_check(present: bool, strict: bool) -> bool {
    if present {
        return true;
    }
    FMA_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if strict {
        panic!(
            "REMU64_REQUIRE_FMA=1 but this host reports no FMA support: the \
             96 fused-multiply-add comparisons in this file did not run, so it \
             verified nothing"
        );
    }
    eprintln!("skipping: this host has no FMA, so those cases cannot run");
    false
}

#[cfg(test)]
mod fma_check_tests {
    use super::*;

    /// The path a host without FMA would take with the opt-in set.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = FMA_SKIPPED.load(std::sync::atomic::Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| fma_check(false, true));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            FMA_SKIPPED.load(std::sync::atomic::Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no feature, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!fma_check(false, false));
    }

    /// The opt-in must never fire when the feature is actually present.
    #[test]
    fn strict_mode_is_silent_when_the_feature_is_there() {
        assert!(fma_check(true, true));
    }
}

/// Which register holds the addend, per operand order. `132` adds source 2,
/// `213` adds source 3, `231` adds the destination — measured on this host
/// with three distinct operands, which is the only draw that tells them apart.
const ADDEND_132: usize = 1;
const ADDEND_213: usize = 2;
const ADDEND_231: usize = 0;

/// A packed FMA case: IEEE-754 lanes of `lanes` bits, upper halves seeded and
/// compared, and the operand-relation checks of [`FmaReach`] armed.
fn packed(name: impl Into<String>, lanes: u32, addend: usize, insn: Vec<u8>) -> Case {
    Case::float(name, lanes, insn).wide().fma(FmaReach {
        addend,
        scalar: false,
        alternating: false,
    })
}

/// The same for a scalar form, which additionally has to carry the
/// destination's upper bits through and zero bits 255:128.
fn scalar(name: impl Into<String>, lanes: u32, addend: usize, insn: Vec<u8>) -> Case {
    Case::float(name, lanes, insn).wide().fma(FmaReach {
        addend,
        scalar: true,
        alternating: false,
    })
}

/// And for `VFMADDSUB`/`VFMSUBADD`, whose even and odd lanes do opposite
/// things and which therefore need the addend's two lanes to disagree.
fn alternating(name: impl Into<String>, lanes: u32, addend: usize, insn: Vec<u8>) -> Case {
    Case::float(name, lanes, insn).wide().fma(FmaReach {
        addend,
        scalar: false,
        alternating: true,
    })
}

// ---------------------------------------------------------------------------
// The four sign variants, packed, at 128 and 256 bits.
//
// `madd` is `+(a·b) + c`, `msub` is `+(a·b) − c`, `nmadd` is `−(a·b) + c` and
// `nmsub` is `−(a·b) − c`. The negation is of the **product**, not of the whole
// expression: `nmsub` is not `−((a·b) − c)`, and the two agree on every draw
// whose addend is zero. `FmaReach`'s negative-addend check is what stops a run
// from being made entirely of draws that cannot see the difference.
// ---------------------------------------------------------------------------

#[test]
fn fma_packed_single_128() {
    run_registers(vec![
        packed(
            "vfmadd132ps",
            32,
            ADDEND_132,
            asm(|a| a.vfmadd132ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfmadd213ps",
            32,
            ADDEND_213,
            asm(|a| a.vfmadd213ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfmadd231ps",
            32,
            ADDEND_231,
            asm(|a| a.vfmadd231ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfmsub132ps",
            32,
            ADDEND_132,
            asm(|a| a.vfmsub132ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfmsub213ps",
            32,
            ADDEND_213,
            asm(|a| a.vfmsub213ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfmsub231ps",
            32,
            ADDEND_231,
            asm(|a| a.vfmsub231ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmadd132ps",
            32,
            ADDEND_132,
            asm(|a| a.vfnmadd132ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmadd213ps",
            32,
            ADDEND_213,
            asm(|a| a.vfnmadd213ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmadd231ps",
            32,
            ADDEND_231,
            asm(|a| a.vfnmadd231ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmsub132ps",
            32,
            ADDEND_132,
            asm(|a| a.vfnmsub132ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmsub213ps",
            32,
            ADDEND_213,
            asm(|a| a.vfnmsub213ps(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmsub231ps",
            32,
            ADDEND_231,
            asm(|a| a.vfnmsub231ps(xmm0, xmm1, xmm2)),
        ),
    ]);
}

#[test]
fn fma_packed_double_128() {
    run_registers(vec![
        packed(
            "vfmadd132pd",
            64,
            ADDEND_132,
            asm(|a| a.vfmadd132pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfmadd213pd",
            64,
            ADDEND_213,
            asm(|a| a.vfmadd213pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfmadd231pd",
            64,
            ADDEND_231,
            asm(|a| a.vfmadd231pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfmsub132pd",
            64,
            ADDEND_132,
            asm(|a| a.vfmsub132pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfmsub213pd",
            64,
            ADDEND_213,
            asm(|a| a.vfmsub213pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfmsub231pd",
            64,
            ADDEND_231,
            asm(|a| a.vfmsub231pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmadd132pd",
            64,
            ADDEND_132,
            asm(|a| a.vfnmadd132pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmadd213pd",
            64,
            ADDEND_213,
            asm(|a| a.vfnmadd213pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmadd231pd",
            64,
            ADDEND_231,
            asm(|a| a.vfnmadd231pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmsub132pd",
            64,
            ADDEND_132,
            asm(|a| a.vfnmsub132pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmsub213pd",
            64,
            ADDEND_213,
            asm(|a| a.vfnmsub213pd(xmm0, xmm1, xmm2)),
        ),
        packed(
            "vfnmsub231pd",
            64,
            ADDEND_231,
            asm(|a| a.vfnmsub231pd(xmm0, xmm1, xmm2)),
        ),
    ]);
}

#[test]
fn fma_packed_single_256() {
    run_registers(vec![
        packed(
            "vfmadd132ps ymm",
            32,
            ADDEND_132,
            asm(|a| a.vfmadd132ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfmadd213ps ymm",
            32,
            ADDEND_213,
            asm(|a| a.vfmadd213ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfmadd231ps ymm",
            32,
            ADDEND_231,
            asm(|a| a.vfmadd231ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfmsub132ps ymm",
            32,
            ADDEND_132,
            asm(|a| a.vfmsub132ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfmsub213ps ymm",
            32,
            ADDEND_213,
            asm(|a| a.vfmsub213ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfmsub231ps ymm",
            32,
            ADDEND_231,
            asm(|a| a.vfmsub231ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmadd132ps ymm",
            32,
            ADDEND_132,
            asm(|a| a.vfnmadd132ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmadd213ps ymm",
            32,
            ADDEND_213,
            asm(|a| a.vfnmadd213ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmadd231ps ymm",
            32,
            ADDEND_231,
            asm(|a| a.vfnmadd231ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmsub132ps ymm",
            32,
            ADDEND_132,
            asm(|a| a.vfnmsub132ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmsub213ps ymm",
            32,
            ADDEND_213,
            asm(|a| a.vfnmsub213ps(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmsub231ps ymm",
            32,
            ADDEND_231,
            asm(|a| a.vfnmsub231ps(ymm0, ymm1, ymm2)),
        ),
    ]);
}

#[test]
fn fma_packed_double_256() {
    run_registers(vec![
        packed(
            "vfmadd132pd ymm",
            64,
            ADDEND_132,
            asm(|a| a.vfmadd132pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfmadd213pd ymm",
            64,
            ADDEND_213,
            asm(|a| a.vfmadd213pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfmadd231pd ymm",
            64,
            ADDEND_231,
            asm(|a| a.vfmadd231pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfmsub132pd ymm",
            64,
            ADDEND_132,
            asm(|a| a.vfmsub132pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfmsub213pd ymm",
            64,
            ADDEND_213,
            asm(|a| a.vfmsub213pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfmsub231pd ymm",
            64,
            ADDEND_231,
            asm(|a| a.vfmsub231pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmadd132pd ymm",
            64,
            ADDEND_132,
            asm(|a| a.vfnmadd132pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmadd213pd ymm",
            64,
            ADDEND_213,
            asm(|a| a.vfnmadd213pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmadd231pd ymm",
            64,
            ADDEND_231,
            asm(|a| a.vfnmadd231pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmsub132pd ymm",
            64,
            ADDEND_132,
            asm(|a| a.vfnmsub132pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmsub213pd ymm",
            64,
            ADDEND_213,
            asm(|a| a.vfnmsub213pd(ymm0, ymm1, ymm2)),
        ),
        packed(
            "vfnmsub231pd ymm",
            64,
            ADDEND_231,
            asm(|a| a.vfnmsub231pd(ymm0, ymm1, ymm2)),
        ),
    ]);
}

// ---------------------------------------------------------------------------
// The scalar forms. One lane is computed; `DEST[127:64]` (or `[127:32]`) comes
// from the **destination**, which is this family's source 1 — the opposite of
// `VADDSD`, whose upper bits come from its own source 1 and whose destination
// is not read at all. Measured on this host: with three different upper
// quadwords in the three registers, all three operand orders returned the
// destination's.
// ---------------------------------------------------------------------------

#[test]
fn fma_scalar_double() {
    run_registers(vec![
        scalar(
            "vfmadd132sd",
            64,
            ADDEND_132,
            asm(|a| a.vfmadd132sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfmadd213sd",
            64,
            ADDEND_213,
            asm(|a| a.vfmadd213sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfmadd231sd",
            64,
            ADDEND_231,
            asm(|a| a.vfmadd231sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfmsub132sd",
            64,
            ADDEND_132,
            asm(|a| a.vfmsub132sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfmsub213sd",
            64,
            ADDEND_213,
            asm(|a| a.vfmsub213sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfmsub231sd",
            64,
            ADDEND_231,
            asm(|a| a.vfmsub231sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmadd132sd",
            64,
            ADDEND_132,
            asm(|a| a.vfnmadd132sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmadd213sd",
            64,
            ADDEND_213,
            asm(|a| a.vfnmadd213sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmadd231sd",
            64,
            ADDEND_231,
            asm(|a| a.vfnmadd231sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmsub132sd",
            64,
            ADDEND_132,
            asm(|a| a.vfnmsub132sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmsub213sd",
            64,
            ADDEND_213,
            asm(|a| a.vfnmsub213sd(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmsub231sd",
            64,
            ADDEND_231,
            asm(|a| a.vfnmsub231sd(xmm0, xmm1, xmm2)),
        ),
    ]);
}

#[test]
fn fma_scalar_single() {
    run_registers(vec![
        scalar(
            "vfmadd132ss",
            32,
            ADDEND_132,
            asm(|a| a.vfmadd132ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfmadd213ss",
            32,
            ADDEND_213,
            asm(|a| a.vfmadd213ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfmadd231ss",
            32,
            ADDEND_231,
            asm(|a| a.vfmadd231ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfmsub132ss",
            32,
            ADDEND_132,
            asm(|a| a.vfmsub132ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfmsub213ss",
            32,
            ADDEND_213,
            asm(|a| a.vfmsub213ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfmsub231ss",
            32,
            ADDEND_231,
            asm(|a| a.vfmsub231ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmadd132ss",
            32,
            ADDEND_132,
            asm(|a| a.vfnmadd132ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmadd213ss",
            32,
            ADDEND_213,
            asm(|a| a.vfnmadd213ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmadd231ss",
            32,
            ADDEND_231,
            asm(|a| a.vfnmadd231ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmsub132ss",
            32,
            ADDEND_132,
            asm(|a| a.vfnmsub132ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmsub213ss",
            32,
            ADDEND_213,
            asm(|a| a.vfnmsub213ss(xmm0, xmm1, xmm2)),
        ),
        scalar(
            "vfnmsub231ss",
            32,
            ADDEND_231,
            asm(|a| a.vfnmsub231ss(xmm0, xmm1, xmm2)),
        ),
    ]);
}

// ---------------------------------------------------------------------------
// `VFMADDSUB` and `VFMSUBADD`. The measurement that ranked this task found
// **zero** of these in 345M instructions of shipped code; they are here
// because the CPUID bit promises them, and because they are the same core with
// one bit of the addend's sign taken from the lane index.
//
// Measured on this host with a product of `[15, 77]` and an addend of `[1, 2]`:
// `VFMADDSUB213PD` answers `[14, 79]` — subtract on the even lane, add on the
// odd — and `VFMSUBADD213PD` answers `[16, 75]`. That is `ADDSUBPD`'s parity,
// and inverting it produces a result that is elementwise plausible everywhere,
// which is why it is settled against the silicon rather than against a
// comment.
// ---------------------------------------------------------------------------

#[test]
fn fma_alternating_128() {
    run_registers(vec![
        alternating(
            "vfmaddsub132ps",
            32,
            ADDEND_132,
            asm(|a| a.vfmaddsub132ps(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmaddsub213ps",
            32,
            ADDEND_213,
            asm(|a| a.vfmaddsub213ps(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmaddsub231ps",
            32,
            ADDEND_231,
            asm(|a| a.vfmaddsub231ps(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmaddsub132pd",
            64,
            ADDEND_132,
            asm(|a| a.vfmaddsub132pd(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmaddsub213pd",
            64,
            ADDEND_213,
            asm(|a| a.vfmaddsub213pd(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmaddsub231pd",
            64,
            ADDEND_231,
            asm(|a| a.vfmaddsub231pd(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmsubadd132ps",
            32,
            ADDEND_132,
            asm(|a| a.vfmsubadd132ps(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmsubadd213ps",
            32,
            ADDEND_213,
            asm(|a| a.vfmsubadd213ps(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmsubadd231ps",
            32,
            ADDEND_231,
            asm(|a| a.vfmsubadd231ps(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmsubadd132pd",
            64,
            ADDEND_132,
            asm(|a| a.vfmsubadd132pd(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmsubadd213pd",
            64,
            ADDEND_213,
            asm(|a| a.vfmsubadd213pd(xmm0, xmm1, xmm2)),
        ),
        alternating(
            "vfmsubadd231pd",
            64,
            ADDEND_231,
            asm(|a| a.vfmsubadd231pd(xmm0, xmm1, xmm2)),
        ),
    ]);
}

#[test]
fn fma_alternating_256() {
    run_registers(vec![
        alternating(
            "vfmaddsub132ps ymm",
            32,
            ADDEND_132,
            asm(|a| a.vfmaddsub132ps(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmaddsub213ps ymm",
            32,
            ADDEND_213,
            asm(|a| a.vfmaddsub213ps(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmaddsub231ps ymm",
            32,
            ADDEND_231,
            asm(|a| a.vfmaddsub231ps(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmaddsub132pd ymm",
            64,
            ADDEND_132,
            asm(|a| a.vfmaddsub132pd(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmaddsub213pd ymm",
            64,
            ADDEND_213,
            asm(|a| a.vfmaddsub213pd(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmaddsub231pd ymm",
            64,
            ADDEND_231,
            asm(|a| a.vfmaddsub231pd(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmsubadd132ps ymm",
            32,
            ADDEND_132,
            asm(|a| a.vfmsubadd132ps(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmsubadd213ps ymm",
            32,
            ADDEND_213,
            asm(|a| a.vfmsubadd213ps(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmsubadd231ps ymm",
            32,
            ADDEND_231,
            asm(|a| a.vfmsubadd231ps(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmsubadd132pd ymm",
            64,
            ADDEND_132,
            asm(|a| a.vfmsubadd132pd(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmsubadd213pd ymm",
            64,
            ADDEND_213,
            asm(|a| a.vfmsubadd213pd(ymm0, ymm1, ymm2)),
        ),
        alternating(
            "vfmsubadd231pd ymm",
            64,
            ADDEND_231,
            asm(|a| a.vfmsubadd231pd(ymm0, ymm1, ymm2)),
        ),
    ]);
}

// ---------------------------------------------------------------------------
// The memory forms. A packed one reads 16 or 32 bytes; a **scalar** one reads
// four or eight and not sixteen, which an implementation that loaded a whole
// `m128` would answer identically to and fault on for an operand in the last
// eight bytes of a page.
//
// `from_memory` plants the drawn XMM0 at `X87_SRC_A`, so the third operand
// holds the destination's own value and only two distinct values reach the
// arithmetic. That is why these cases do not carry `FmaReach`: the
// three-distinct-sources claim is false for them by construction, and
// declaring it would be a claim the harness would then have to fail. What they
// pin is the operand *routing* — a load of the wrong width or from the wrong
// operand index changes the answer.
// ---------------------------------------------------------------------------

#[test]
fn fma_from_memory() {
    run(vec![
        Case::float(
            "vfmadd213sd m64",
            64,
            asm(|a| a.vfmadd213sd(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A))),
        )
        .wide()
        .from_memory(),
        Case::float(
            "vfmadd213ss m32",
            32,
            asm(|a| a.vfmadd213ss(xmm0, xmm1, dword_ptr(rsp + X87_SRC_A))),
        )
        .wide()
        .from_memory(),
        Case::float(
            "vfnmsub231sd m64",
            64,
            asm(|a| a.vfnmsub231sd(xmm0, xmm1, qword_ptr(rsp + X87_SRC_A))),
        )
        .wide()
        .from_memory(),
        Case::float(
            "vfmadd132pd m128",
            64,
            asm(|a| a.vfmadd132pd(xmm0, xmm1, xmmword_ptr(rsp + X87_SRC_A))),
        )
        .wide()
        .from_memory(),
        Case::float(
            "vfmaddsub213ps m128",
            32,
            asm(|a| a.vfmaddsub213ps(xmm0, xmm1, xmmword_ptr(rsp + X87_SRC_A))),
        )
        .wide()
        .from_memory(),
    ]);
}

// ---------------------------------------------------------------------------
// All four rounding modes.
//
// This is the block the task exists for. `mul_add` is fused on this host and
// bit-for-bit right — measured against `vfmadd213sd` over ~2M finite triples —
// but it rounds under the *host process's* MXCSR, so a handler that returns it
// is correct in round-to-nearest and in nothing else. Under `RC = 01`, `10`
// and `11` the answer has to be derived, and remu64 derives it from the exact
// residual: integer significands, an integer product, an exact comparison.
//
// A hardcoded `RoundingMode::Nearest` passes every other test in this suite,
// including all 96 encodings above. These cases are the only thing in the tree
// that fails it.
// ---------------------------------------------------------------------------

/// Every arithmetic shape — four sign variants, both precisions, scalar and
/// packed, the alternating pair, and all three operand orders — under each of
/// the three directed modes.
#[test]
fn fma_directed_rounding() {
    let mut cases = Vec::new();
    for (name, rc) in [("down", 1u32), ("up", 2), ("zero", 3)] {
        // The three operand orders, so a directed mode is reached with the
        // addend in each of the three registers.
        cases.push(
            scalar(
                format!("vfmadd132sd rc={name}"),
                64,
                ADDEND_132,
                asm(|a| a.vfmadd132sd(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        cases.push(
            scalar(
                format!("vfmadd213sd rc={name}"),
                64,
                ADDEND_213,
                asm(|a| a.vfmadd213sd(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        cases.push(
            scalar(
                format!("vfmadd231sd rc={name}"),
                64,
                ADDEND_231,
                asm(|a| a.vfmadd231sd(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        // The three sign variants that are not plain `madd`, at both
        // precisions: the negations change which side of the bracket the exact
        // result falls on, so each of them reaches the derivation differently.
        cases.push(
            scalar(
                format!("vfmsub213sd rc={name}"),
                64,
                ADDEND_213,
                asm(|a| a.vfmsub213sd(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        cases.push(
            scalar(
                format!("vfnmadd213sd rc={name}"),
                64,
                ADDEND_213,
                asm(|a| a.vfnmadd213sd(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        cases.push(
            scalar(
                format!("vfnmsub213sd rc={name}"),
                64,
                ADDEND_213,
                asm(|a| a.vfnmsub213sd(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        cases.push(
            scalar(
                format!("vfmadd213ss rc={name}"),
                32,
                ADDEND_213,
                asm(|a| a.vfmadd213ss(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        cases.push(
            scalar(
                format!("vfnmsub231ss rc={name}"),
                32,
                ADDEND_231,
                asm(|a| a.vfnmsub231ss(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        // Packed, at both widths and both precisions, so the derivation is
        // reached in every lane of a 256-bit register rather than only lane 0.
        cases.push(
            packed(
                format!("vfmadd213pd ymm rc={name}"),
                64,
                ADDEND_213,
                asm(|a| a.vfmadd213pd(ymm0, ymm1, ymm2)),
            )
            .rounding(rc),
        );
        cases.push(
            packed(
                format!("vfnmadd231ps ymm rc={name}"),
                32,
                ADDEND_231,
                asm(|a| a.vfnmadd231ps(ymm0, ymm1, ymm2)),
            )
            .rounding(rc),
        );
        cases.push(
            packed(
                format!("vfmsub132ps rc={name}"),
                32,
                ADDEND_132,
                asm(|a| a.vfmsub132ps(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        cases.push(
            packed(
                format!("vfnmsub213pd rc={name}"),
                64,
                ADDEND_213,
                asm(|a| a.vfnmsub213pd(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        // And the alternating pair, whose even and odd lanes take opposite
        // signs *and* are rounded in the same direction — the one place the
        // parity and the rounding interact.
        cases.push(
            alternating(
                format!("vfmaddsub213pd rc={name}"),
                64,
                ADDEND_213,
                asm(|a| a.vfmaddsub213pd(xmm0, xmm1, xmm2)),
            )
            .rounding(rc),
        );
        cases.push(
            alternating(
                format!("vfmsubadd231ps ymm rc={name}"),
                32,
                ADDEND_231,
                asm(|a| a.vfmsubadd231ps(ymm0, ymm1, ymm2)),
            )
            .rounding(rc),
        );
    }
    run(cases);
}

/// Reuse the register roster verbatim: the same 96 encodings that get random
/// operands also get identical, deliberately chosen input bits on both engines.
fn run_registers(cases: Vec<Case>) {
    if !host_has_fma() || !crate::avx::host_has_avx() {
        return;
    }
    if crate::mxcsr_mask::host_mxcsr_mask() & 0x8040 == 0x8040 {
        let count: usize = cases.iter().map(check_mxcsr_modes).sum();
        println!(
            "FMA DAZ/FTZ: {count} hardware comparisons across {} forms",
            cases.len()
        );
    } else {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_FMA").as_deref(),
            Ok("1"),
            "strict FMA oracle requires DAZ and FTZ"
        );
    }
    crate::avx::run(cases);
}

fn check_mxcsr_modes(case: &Case) -> usize {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO};
    use crate::state::{RSP_INDEX, X86State};
    let mut oracle = NativeOracle::new();
    oracle.compile(&case.insn, true).unwrap();
    let stack = vec![0; STACK_HI - STACK_LO];
    let mut input = X86State::zeroed();
    input.gpr[RSP_INDEX] = oracle.stack_pointer();
    let width = case.lanes;
    let sign = 1u64 << (width - 1);
    let normal = if width == 32 { 1u64 << 23 } else { 1 << 52 };
    let one = if width == 32 {
        0x3f80_0000
    } else {
        0x3ff0_0000_0000_0000
    };
    let inf = sign - normal;
    let snan = inf | 7;
    let qnan = snan | (normal >> 1);
    let pack = |lanes: [u64; 4]| {
        (0..128 / width).fold(0u128, |v, i| {
            v | (u128::from(lanes[i as usize]) << (i * width))
        })
    };
    // Rotate exceptional inputs through the encoded registers, rather than
    // deriving the expected answer from this emulator's operand-order table.
    let triples = [
        [1, one, 0],
        [one, sign | 1, 0],
        [0, one, sign | 1],
        [inf, 1, 0],
        [1, 0, inf],
        [0, inf, 1],
        [inf, 1, qnan],
        [snan, 1, qnan],
        [normal - 1, normal, sign | 1],
        [one + 1, one - 2, sign | one],
        [sign, one, 0],
        [normal, one - normal, 0],
        // Product tiny, final sum normal; or product normal, final sum tiny.
        [normal, one - normal, normal],
        [normal, one, sign | (normal + 1)],
        [sign | normal, one - normal, 0],
        // Same rounded minimum normal under nearest in gradual mode; only
        // one exact result signals underflow before it rounds to that bit pattern.
        [normal, one - 1, 0],
        [normal + 1, one - 2, 0],
        [normal, one, sign | normal],
    ];
    let mixed = [
        ([1, inf, qnan, sign], [sign, normal, inf, 1]),
        ([inf, 1, 0, one], [one, sign, 1, snan]),
        ([0, one, 1, snan], [sign | 1, 0, qnan, 1]),
    ];
    let mut count = 0;
    for row in triples
        .map(|t| t.map(|v| ([v; 4], [v; 4])))
        .into_iter()
        .chain([mixed])
    {
        for (i, (lo, hi)) in row.into_iter().enumerate() {
            input.xmm[i] = pack(lo);
            input.ymm_hi[i] = pack(hi);
        }
        for rc in 0..4 {
            for control in [0, 4, 0x40, 0x44, 0x8000, 0x8034, 0x8040, 0x8074] {
                input.mxcsr = 0x1f80 | (rc << 13) | control; // exceptions masked
                let (hw, _) = oracle.run(&input, &stack);
                assert!(oracle.last_fault().is_none());
                let (cpu, _, end) =
                    crate::remu::run(&case.insn, &input, oracle.data_base(), &stack, true).unwrap();
                assert_eq!(end, crate::remu::CODE_BASE + case.insn.len() as u64);
                assert_eq!(
                    (cpu.xmm[0], cpu.ymm_hi[0], cpu.mxcsr),
                    (hw.xmm[0], hw.ymm_hi[0], hw.mxcsr),
                    "FMA inputs {} row={row:x?} mxcsr={:#x}",
                    case.name,
                    input.mxcsr
                );
                count += 1;
            }
        }
    }
    assert_eq!(count, (triples.len() + 1) * 32);
    count
}
