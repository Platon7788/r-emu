//! The 500 plain EVEX.128/256 forms — the rows `engine/evex.rs` argues are
//! bit-for-bit the VEX computation, put in front of silicon for the first time.
//!
//! # What these 500 rows are, and what they are not
//!
//! `tests/isa_surface.expected` is the authority, and it partitions remu64's
//! EVEX surface three ways:
//!
//! ```text
//! $ grep -E '^CODE64 EVEX_' tests/isa_surface.expected \
//!     | awk '{print $3}' | sed 's/\[.*//' | sort | uniq -c
//!     500 Executes
//!     565 NoArm
//!     668 RefusedByGuard
//! $ grep -E '^CODE64 EVEX_.* Executes$' tests/isa_surface.expected | grep -c zmm
//! 0
//! ```
//!
//! P1.6's guard refuses every masked, zeroing, broadcast, embedded-rounding,
//! SAE and ZMM-width encoding — those are the 668, and they were never in the
//! census's gap list because the census partitions the `Executes` set only.
//! **Not one of the 500 names a ZMM operand.** What is left is the plain,
//! unmasked EVEX.128 and EVEX.256 forms that `engine/evex.rs`'s "Plain EVEX
//! runs" section argues at length compute exactly what their VEX siblings
//! compute over the state remu64 has, and which remu64 therefore executes on
//! purpose.
//!
//! **So every case in this file is expected to pass.** That is the point of it.
//! Until now that forty-line argument was checked by `tests/evex_guard_test.rs`
//! alone, which compares remu64-EVEX against remu64-VEX and never against a
//! CPU. This roster is the outside check: same bytes, hardware on one side,
//! remu64 on the other.
//!
//! # The obstacle was the host gate, and it is built here
//!
//! An EVEX.128/256 encoding raises `#UD` on a host without the AVX-512 features
//! it names. This paragraph used to add *and a `#UD` inside the oracle stub
//! takes the process down rather than failing a case*, which `veh.rs` has since
//! made false — the fault net catches it and the case fails by name. The gate
//! is still right and its real reason is the stronger one: a row the host
//! cannot execute has no hardware answer to compare against, so running it
//! would turn a missing feature into a manufactured divergence. So the gate
//! comes first — see [`host_has`] and
//! [`feature_check`], which are `avx.rs`'s `avx_check` and
//! `tests/vpxorq_test.rs`'s `avx512f_check` one step generalised: the same
//! present / strict / skip trio, with the feature named rather than baked in.
//!
//! ## The requirement is per row, derived, never blanket
//!
//! A gate that demanded more than a row needs would skip on hosts that could
//! run it; one that demanded less would fault. So the requirement is read off
//! **iced's own `Code::cpuid_features()`** rather than written down here, and
//! [`required_features`] refuses — loudly — any feature this file has no
//! `is_x86_feature_detected!` arm for. Measured over the roster:
//!
//! ```text
//!    83  AVX512F                 the scalar forms: LIG, so no AVX512VL
//!    10  AVX512BW                VPEXTRB/VPINSRB and friends, 128-bit only
//!     4  AVX512DQ
//!   261  AVX512VL + AVX512F
//!   116  AVX512VL + AVX512BW
//!    16  AVX512VL + AVX512DQ
//!     8  AVX512VL + VAES
//!     2  AVX512VL + VPCLMULQDQ
//! ```
//!
//! `AVX512VL` is what makes an EVEX form legal at a vector length other than
//! 512, which is why it is on 403 of the 500 and absent from the other 97 —
//! the encodings that have no vector length to vary. A scalar EVEX form is
//! `LIG`, and `VPEXTRB`/`VPINSRB` and the `MOVLPS`/`MOVHPS` half-moves are
//! fixed at 128 bits; all of them need only the feature that introduced them.
//! A single blanket `avx512vl && avx512bw && avx512dq` check
//! would have been wrong in both directions at once: it would refuse
//! `VAESENC` on a host with all of those and no `VAES`, and on a host with
//! `AVX512VL` and no `AVX512BW` it would let `VPEXTRB` through to fault.
//!
//! Each feature carries its own `REMU64_REQUIRE_*` strict-mode variable, the way
//! `REMU64_REQUIRE_SSE42`, `_AES`, `_VAES`, `_SHA`, `_PCLMULQDQ` and
//! `_VPCLMULQDQ` already do. Three are new — `REMU64_REQUIRE_AVX512VL`,
//! `REMU64_REQUIRE_AVX512BW`, `REMU64_REQUIRE_AVX512DQ` — and all three are
//! carried in `xtask`'s `ORACLE_STRICT_ENV` in the same change, because that
//! list's pinning test *derives* the expected set by scanning this tree and
//! fails on any name a test reads that the gate runner does not set.
//!
//! `census.rs`'s `first_missing_feature` gained the same four names, for the
//! reason its own doc comment gives: the coverage floors are a statement about
//! a machine that can run every case, and this commit raises them by 500 rows
//! that a host without AVX-512 legitimately cannot reach.
//!
//! # An assembler asked for `vaddps xmm0, xmm1, xmm2` emits **VEX**
//!
//! Which would make this whole file test nothing while looking complete. So no
//! case here goes through `iced_x86::code_asm`. Every row is built from its
//! `Code` — `Instruction::default()` plus `set_code` plus one operand per entry
//! of that `Code`'s own `OpCodeInfo::op_kinds()`, the way `tests/isa_surface.rs`
//! builds its canonical form — and encoded with `Encoder`.
//! [`the_evex_roster_assembles_the_encodings_it_claims`] then decodes the bytes
//! back and asserts four things per row: the `Code` is the one claimed,
//! `encoding()` is `EncodingKind::EVEX`, the first byte is `0x62` (the EVEX
//! prefix, which no VEX encoding can begin with), and the decode consumed
//! exactly the bytes handed over. That test is the difference between this
//! roster meaning something and not.
//!
//! # What a case here covers, precisely
//!
//! - **The upper-lane rule.** Every case is `.wide()`, so both engines are
//!   seeded with drawn bits in `ymm_hi` and all 256 bits are compared. An
//!   EVEX.128 write must zero bits 255:128 exactly as VEX.128 does; without
//!   `.wide()` that half is zero on the way in and the rule is compared against
//!   zero, which decides nothing. This trap has caught six families on this
//!   branch's predecessors, and it is why `.wide()` is not optional here.
//! - **EVEX.256 zeroing bits 511:256 is *not* covered, and cannot be.** remu64
//!   has no ZMM register file — `cpu.rs` stops at YMM — so there is no state to
//!   compare and the oracle stub transfers none. What a 256-bit case here
//!   covers is the 256 bits remu64 holds. This is the same limitation
//!   `engine/evex.rs` argues from, stated here so a reader does not assume
//!   otherwise.
//! - **EVEX compressed disp8.** The twenty memory-operand rows address
//!   `[rsp+disp]`, and for the `m128` and `m256` tuple types the displacement is
//!   a multiple of N that fits in a signed byte, so iced emits the compressed
//!   form and the *hardware* is what decodes it. A disp8*N disagreement between
//!   iced's tables and the silicon lands as a wrong address, which the
//!   byte-for-byte scratch-page comparison sees. The `m32` and `m64` rows fall
//!   outside disp8*N range at these offsets and get a disp32; no claim is made
//!   for them.
//! - **Operand decode, one shape per `Code`.** Every `*_or_mem` and `*_rm`
//!   operand resolves to a **register**, exactly as `isa_surface.rs` resolves
//!   its canonical form and for the same reason: the census is keyed on `Code`,
//!   one row each, and a row has to be reached by *some* shape. The twenty rows
//!   whose operand kind is `mem` and nothing else are the memory half of the
//!   surface; the other 480 rows' memory shapes are not covered here.
//!
//! ## One input kind for all 500, and what that does and does not give up
//!
//! Every case is a plain `Case::new(..).wide()`: `LaneKind::Int` draws at
//! `DEFAULT_LANES`, no packed tally, no IEEE tally.
//!
//! The float semantics of all 257 mnemonics in this roster are already compared
//! against hardware through their **VEX** siblings under `Case::float`'s IEEE
//! generator in `avx.rs`, `floats.rs` and `fma.rs` — that is the whole reason
//! those files exist, and this roster's subject is the *encoding*. The
//! alternative was a hand-written 257-row float/int/lane-width table sitting
//! beside a generated artefact, which is this tree's most-repeated defect.
//!
//! What that costs, measured against `state.rs` rather than assumed. The `Int`
//! generator is **not** uniform: `gen_xmm` draws an all-zero or an all-ones
//! register outright a quarter of the time, and on half of its draws fills every
//! byte from `lane_edge`'s table of `0, 1, 2, 0x7F, 0x80, 0x81, 0xFE, 0xFF,
//! 0x55, 0xAA` and random. Read as IEEE-754 those come out as `+0`, `-0`,
//! denormals and NaNs in quantity — an all-ones register is a NaN in every lane
//! — so the specials are fed, densely. The one class that is *rare* rather than
//! absent is an exact infinity, which needs a zero mantissa under a saturated
//! exponent and so arrives only from the uniform arm, a few dozen lane-draws in
//! a 100,000-iteration run. And what is not done at all is `relate_float_operands`'s
//! deliberate pairing of the two sources as floats. Both of those are exactly
//! what the VEX rosters do carry.
//!
//! # The two rows whose result this harness cannot see
//!
//! `EVEX_Vpcmpeqb_kr_k1_xmm_xmmm128` and its `ymm` twin write a **mask
//! register**, and neither engine's `k` file is transferred by the oracle —
//! `X86State` has GPRs, XMM, `ymm_hi`, RFLAGS and MXCSR and nothing else, and
//! `main.rs`'s comparison logic is not this task's to change. A one-instruction
//! case for them would compare only the absence of collateral damage, and a case
//! that cannot fail is the defect this project's fourth rule is about.
//!
//! So those two rows are **two-instruction blobs**: the compare, then
//! `VPXORQ xmm0{k1}, xmm3, xmm4` — merge-masked, which is the one AVX-512
//! feature `engine/evex.rs`'s `modelled_features` opts `VPXORQ` into, and
//! `EVEX_Vpxorq_xmm_k1z_xmm_xmmm128b64` is itself one of the 500. The mask the
//! compare wrote then decides which quadwords of `XMM0` are overwritten and
//! which keep their drawn value, so `k1` becomes visible in a register the
//! harness does compare. What that observes is `k1`'s low 2 bits (4 for the
//! `ymm` row) out of the 16 (32) the compare writes — the byte-compare bitmap is
//! finer than `VPXORQ`'s quadword lanes. Stated rather than glossed: the
//! remaining bits of those two rows' results are not compared by anything here.
//!
//! # The EVEX-only mnemonics, measured
//!
//! The task brief expected `VPXORD`, `VMOVDQU64`, `VMOVDQA64` and `VMOVDQU8`
//! among these rows as mnemonics with no VEX sibling to alias onto. They are not
//! here. Taking the mnemonic of each of the 500 and subtracting every mnemonic
//! that has any `CODE64 VEX_*` row at all leaves exactly one: **`VPXORQ`**.
//! Every `VMOVDQU8/16/32/64`, `VMOVDQA32/64`, `VPXORD`, `VPORD` and `VPANDD` row
//! is classified `NoArm` at xmm/ymm width in `isa_surface.expected` — no
//! dispatch arm, so not in the `Executes` set, so never in the gap list. So is
//! every other AVX-512 logical: `VPANDD`, `VPANDQ`, `VPANDND`, `VPORD` and
//! `VPORQ` are all `NoArm` too. `VPXORQ` is the family's only member with a
//! handler, which is a fact about how P1.6's opmask work was scoped rather than
//! about the instructions.
//!
//! `VPXORQ` does not reach a VEX handler by aliasing either: `engine.rs`
//! dispatches `Mnemonic::Vpxorq` to `execute_vpxorq` in
//! `instructions/sse_logical.rs`, a dedicated handler that reads the opmask and
//! expands a broadcast. Its two rows here are the *plain* form of it, which is
//! the half `tests/vpxorq_test.rs` spends the least time on.
//!
//! Operand *shapes* that exist only under EVEX do appear, and they are the
//! sharpest answer to "could this have been VEX": `VPBROADCASTB/W/D/Q` from a
//! **general-purpose register** (`EVEX_Vpbroadcastb_xmm_k1z_r32` and its seven
//! siblings) has no VEX encoding at all — VEX `VPBROADCASTB` takes `xmm/m8`.
//! Those eight rows could not have been assembled as VEX even by mistake.

#![cfg(test)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use iced_x86::{
    Code, CpuidFeature, Decoder, DecoderOptions, Encoder, EncodingKind, Instruction, Mnemonic,
    OpCodeOperandKind as K, OpKind, Register, RoundingControl,
};

use crate::{Case, Harness, X87_DST, X87_SRC_A};

// ---------------------------------------------------------------------------
// The host gate
// ---------------------------------------------------------------------------

/// How many of this binary's tests have skipped for lack of an AVX-512 feature.
///
/// Same role as `avx.rs`'s `AVX_SKIPPED`: nothing downstream reads it, it exists
/// so that a skip is *countable* by the unit tests below rather than only a line
/// of `eprintln!` that `cargo test` swallows for a passing test.
static AVX512_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// One host capability a row can need, and the variable that turns its absence
/// from a quiet skip into a loud failure.
///
/// A struct rather than two parallel lists because the pairing is the thing that
/// must not drift: `xtask`'s pinning test scans this tree for
/// `REMU64_REQUIRE_*` names, so a `strict` here with no entry in
/// `ORACLE_STRICT_ENV` fails the gate runner's own test — which is the system
/// working.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) struct HostFeature {
    /// The name `is_x86_feature_detected!` knows it by, and the name the skip
    /// message prints.
    name: &'static str,
    /// The `REMU64_REQUIRE_*` variable that makes a skip fatal.
    strict: &'static str,
}

const AVX512F: HostFeature = HostFeature {
    name: "avx512f",
    strict: "REMU64_REQUIRE_AVX512F",
};
pub(crate) const AVX512VL: HostFeature = HostFeature {
    name: "avx512vl",
    strict: "REMU64_REQUIRE_AVX512VL",
};
pub(crate) const AVX512BW: HostFeature = HostFeature {
    name: "avx512bw",
    strict: "REMU64_REQUIRE_AVX512BW",
};
const AVX512DQ: HostFeature = HostFeature {
    name: "avx512dq",
    strict: "REMU64_REQUIRE_AVX512DQ",
};
const VAES: HostFeature = HostFeature {
    name: "vaes",
    strict: "REMU64_REQUIRE_VAES",
};
const VPCLMULQDQ: HostFeature = HostFeature {
    name: "vpclmulqdq",
    strict: "REMU64_REQUIRE_VPCLMULQDQ",
};

/// Whether this machine has `f`.
///
/// `is_x86_feature_detected!` takes a string *literal*, so the match is
/// unavoidable; it is kept next to the constants above so that adding a feature
/// without a detection arm is visible in one screen rather than being a silent
/// `false` somewhere else.
fn present(f: HostFeature) -> bool {
    match f.name {
        "avx512f" => std::arch::is_x86_feature_detected!("avx512f"),
        "avx512vl" => std::arch::is_x86_feature_detected!("avx512vl"),
        "avx512bw" => std::arch::is_x86_feature_detected!("avx512bw"),
        "avx512dq" => std::arch::is_x86_feature_detected!("avx512dq"),
        "vaes" => std::arch::is_x86_feature_detected!("vaes"),
        "vpclmulqdq" => std::arch::is_x86_feature_detected!("vpclmulqdq"),
        other => panic!("no is_x86_feature_detected! arm for {other}"),
    }
}

/// The decision behind [`host_has`], taking its inputs as arguments so the
/// strict-mode panic path can be exercised by a unit test on a machine that
/// *has* the feature — there is otherwise no way to prove that path works
/// without a host that genuinely lacks it.
///
/// Same three paths, same defaults and the same argument as `avx.rs`'s
/// `avx_check`: a contributor on a machine without AVX-512 should see clean
/// `ok`s, not spurious red; but a skip and a real pass produce the identical
/// `ok`, which stops being harmless the moment anything depends on these
/// comparisons having run. `REMU64_REQUIRE_<FEATURE>=1` is the opt-in that turns
/// the skip into a panic naming the feature.
fn feature_check(name: &str, present: bool, strict: bool, strict_var: &str) -> bool {
    if present {
        return true;
    }
    AVX512_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{strict_var}=1 but this host reports no {name} support: the EVEX \
             comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!("skipping: this host has no {name}, so these EVEX cases cannot run");
    false
}

/// Whether this machine can execute a row that needs `f`, honouring `f`'s own
/// strict-mode variable.
pub(crate) fn host_has(f: HostFeature) -> bool {
    feature_check(
        f.name,
        present(f),
        std::env::var(f.strict).as_deref() == Ok("1"),
        f.strict,
    )
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    /// The path a host without the feature would take with the opt-in set — the
    /// one thing this file cannot otherwise prove on a machine that has it.
    ///
    /// `>=` rather than `before + 1` for `avx.rs`'s reason: `AVX512_SKIPPED` is
    /// process-global and `cargo test` runs this binary's tests in parallel, so
    /// an exact count is a race with whichever sibling lands in between the two
    /// reads. What this call owns is that its own skip was counted before the
    /// panic.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = AVX512_SKIPPED.load(Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| {
            feature_check("avx512vl", false, true, "REMU64_REQUIRE_AVX512VL")
        });
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            AVX512_SKIPPED.load(Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no feature, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!feature_check(
            "avx512vl",
            false,
            false,
            "REMU64_REQUIRE_AVX512VL"
        ));
    }

    /// The opt-in must never fire when the feature is actually present.
    #[test]
    fn a_present_feature_short_circuits_before_the_strict_check() {
        assert!(feature_check(
            "avx512vl",
            true,
            true,
            "REMU64_REQUIRE_AVX512VL"
        ));
    }

    /// Every feature a roster row needs has a detection arm, and every declared
    /// feature is reachable from a row.
    ///
    /// The first half is what stops `present`'s `panic!` from being discovered
    /// by a faulting stub instead of by a test. The second stops a feature being
    /// left in the gate after the row that needed it went away, which would be a
    /// check that can only over-refuse.
    #[test]
    fn every_feature_the_roster_needs_can_be_detected_and_is_reachable() {
        let mut needed = BTreeSet::new();
        for &code in ROSTER {
            for f in required_features(code) {
                let _ = present(f);
                needed.insert(f);
            }
        }
        let declared: BTreeSet<HostFeature> =
            [AVX512F, AVX512VL, AVX512BW, AVX512DQ, VAES, VPCLMULQDQ]
                .into_iter()
                .collect();
        assert_eq!(
            needed, declared,
            "the declared host features and the ones the roster actually needs \
             must be the same set"
        );
    }
}

/// The host features `code` needs, read off iced's own metadata.
///
/// **Derived, never written down.** A blanket check would be wrong in both
/// directions at once here — see the module docs — and a hand-written per-row
/// table would be one more list beside a generated artefact. The `panic!` on an
/// unmapped feature is deliberate: a row whose requirement this file cannot
/// express must stop the run, because the alternative is executing it on a host
/// that raises `#UD` and taking the process down.
fn required_features(code: Code) -> Vec<HostFeature> {
    let mut out: Vec<HostFeature> = code
        .cpuid_features()
        .iter()
        .map(|f| match f {
            CpuidFeature::AVX512F => AVX512F,
            CpuidFeature::AVX512VL => AVX512VL,
            CpuidFeature::AVX512BW => AVX512BW,
            CpuidFeature::AVX512DQ => AVX512DQ,
            CpuidFeature::VAES => VAES,
            CpuidFeature::VPCLMULQDQ => VPCLMULQDQ,
            other => panic!(
                "{code:?} needs CPUID feature {other:?}, which this file has no \
                 host check for. Add one — do not widen an existing check and do \
                 not run the row: an EVEX encoding whose feature the host lacks \
                 raises #UD inside the stub, and while veh.rs now turns that \
                 into a named failure rather than a dead process, a row the \
                 host cannot execute has no hardware answer to compare with."
            ),
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

// ---------------------------------------------------------------------------
// Building one row
// ---------------------------------------------------------------------------

/// One roster entry: a name, the `Code`s it claims — one per instruction in the
/// blob — and the bytes both engines are handed.
struct Form {
    name: String,
    codes: Vec<Code>,
    bytes: Vec<u8>,
}

/// The immediate for a row that takes one.
///
/// Never zero and never the identity: `VPSHUFD`'s `imm8` of `0` selects element
/// zero for every lane, which a handler that ignored the immediate entirely
/// would also produce. `0x1B` is `[3,2,1,0]` — the reversal — so every element
/// moves. Same reasoning for each entry: a shift count inside every lane width
/// in the family, an insert/extract index that is not lane zero, a `VPALIGNR`
/// offset that is neither zero nor a lane multiple, a `VPCLMULQDQ` selector that
/// picks the *high* quadword of both operands, and a `VINSERTPS` control with a
/// source lane, a different destination lane, and a non-zero zero-mask.
fn immediate_for(code: Code) -> u32 {
    match code.mnemonic() {
        // Shift counts: 3 is inside every lane width these families have (16,
        // 32, 64) and inside the 16-byte operand the *DQ byte shifts take.
        Mnemonic::Vpsllw | Mnemonic::Vpslld | Mnemonic::Vpsllq | Mnemonic::Vpslldq => 3,
        Mnemonic::Vpsrlw | Mnemonic::Vpsrld | Mnemonic::Vpsrlq | Mnemonic::Vpsrldq => 3,
        Mnemonic::Vpsraw | Mnemonic::Vpsrad => 3,
        // Full four-element permutations: every element moves.
        Mnemonic::Vpshufd
        | Mnemonic::Vpshufhw
        | Mnemonic::Vpshuflw
        | Mnemonic::Vshufps
        | Mnemonic::Vpermq
        | Mnemonic::Vpermpd => 0x1B,
        // VSHUFPD takes one selector bit per lane; 0b1011 is a mix in both the
        // 128-bit (2 lanes) and 256-bit (4 lanes) forms.
        Mnemonic::Vshufpd => 0x0B,
        // Neither zero nor a multiple of any lane width in the family.
        Mnemonic::Vpalignr => 5,
        // imm8[4] and imm8[0] select the source quadwords: the high one of both.
        Mnemonic::Vpclmulqdq => 0x11,
        // count_s = 1, count_d = 2, zmask = 0b1010: a source lane, a different
        // destination lane, and two result lanes forced to zero.
        Mnemonic::Vinsertps => 0x4A,
        // Extract and insert indices, none of them lane zero and all of them
        // inside the element count of their instruction's widest form.
        Mnemonic::Vextractps => 2,
        Mnemonic::Vpextrb | Mnemonic::Vpinsrb | Mnemonic::Vpextrw | Mnemonic::Vpinsrw => 5,
        Mnemonic::Vpextrd | Mnemonic::Vpinsrd => 2,
        Mnemonic::Vpextrq | Mnemonic::Vpinsrq => 1,
        other => panic!(
            "{code:?} ({other:?}) takes an imm8 and this file has no value for \
             it. Choose one and say what it selects — a default would silently \
             be zero, which is the identity for half of this roster's \
             immediates."
        ),
    }
}

/// Build `code`'s plain form from its own `OpCodeInfo::op_kinds()`.
///
/// The same construction `tests/isa_surface.rs` uses, and for the same reason —
/// derived from iced's tables rather than from 500 hand-written operand lists —
/// with three differences the oracle forces:
///
/// 1. **Memory is `[rsp+disp]`, not `[rax+0]`.** A drawn RAX names an address
///    neither engine has mapped, and on the hardware side that is an access
///    violation inside the stub rather than a failed comparison. A `mem` operand
///    at index 0 is a store and goes to [`X87_DST`]; anywhere else it is a load
///    and comes from [`X87_SRC_A`]. Both offsets are 32-byte aligned, which the
///    `MOVNTPS`/`MOVNTDQA` rows need and which `avx.rs`'s VEX cases already rely
///    on at the same two offsets.
/// 2. **Every operand slot gets a different register number** — `reg` 0,
///    `rm`/`or_mem` 1, `vvvv` 2 — which `isa_surface.rs` explains: some EVEX
///    encodings require a unique destination register number and iced's
///    *decoder* answers `InvalidInstruction` when two slots collide.
/// 3. **Immediates are chosen per family**, see [`immediate_for`].
///
/// No opmask, no broadcast, no embedded rounding, no SAE, no ZMM: this is the
/// plain form by construction, which is what makes every row one of the 500
/// rather than one of the 668 the guard refuses.
/// [`no_row_carries_an_evex_feature_the_guard_refuses`] asserts it on the
/// decoded bytes rather than trusting the construction.
fn build(code: Code) -> Instruction {
    let op = code.op_code();
    assert!(
        !op.require_op_mask_register(),
        "{code:?} cannot be encoded without an opmask, so its plain form does \
         not exist and it cannot be one of the 500"
    );

    let mut inst = Instruction::default();
    inst.set_code(code);

    let set_mem = |inst: &mut Instruction, i: u32, displ: i32| {
        inst.set_op_kind(i, OpKind::Memory);
        inst.set_memory_base(Register::RSP);
        inst.set_memory_index(Register::None);
        inst.set_memory_index_scale(1);
        // 1 means "the smallest displacement that fits", which for the m128 and
        // m256 tuple types at these offsets is EVEX's compressed disp8.
        inst.set_memory_displ_size(1);
        inst.set_memory_displacement64(displ as i64 as u64);
    };

    for (index, &kind) in op.op_kinds().iter().enumerate() {
        let i = index as u32;
        let mut reg = |r: Register| {
            inst.set_op_kind(i, OpKind::Register);
            inst.set_op_register(i, r);
        };
        match kind {
            K::None => {}

            K::xmm_reg => reg(Register::XMM0),
            K::xmm_rm | K::xmm_or_mem => reg(Register::XMM1),
            K::xmm_vvvv => reg(Register::XMM2),
            K::ymm_reg => reg(Register::YMM0),
            K::ymm_rm | K::ymm_or_mem => reg(Register::YMM1),
            K::ymm_vvvv => reg(Register::YMM2),

            K::r32_reg => reg(Register::EAX),
            K::r32_rm | K::r32_or_mem => reg(Register::ECX),
            K::r64_reg => reg(Register::RAX),
            K::r64_rm | K::r64_or_mem => reg(Register::RCX),

            // The mask *destination* of `VPCMPEQB k1, xmm, xmm/m128` — the one
            // EVEX feature `engine/evex.rs` opts this mnemonic into. `K1` rather
            // than any other register because the follow-up instruction in that
            // row's blob reads `{k1}`; see [`masked_vpxorq`].
            K::k_reg => reg(Register::K1),

            K::mem => set_mem(&mut inst, i, if i == 0 { X87_DST } else { X87_SRC_A }),

            K::imm8 => {
                inst.set_op_kind(i, OpKind::Immediate8);
                inst.set_immediate8(immediate_for(code) as u8);
            }

            other => panic!(
                "{code:?} has operand kind {other:?}, which this file cannot \
                 express. Every one of the 500 rows is covered by the arms \
                 above; a new one means the roster changed and needs a decision, \
                 not a default."
            ),
        }
    }

    inst
}

/// Encode one instruction, or a short blob of them, into the bytes both engines
/// are handed.
fn encode(insts: &[Instruction]) -> Vec<u8> {
    let mut encoder = Encoder::new(64);
    let mut out: Vec<u8> = Vec::new();
    for inst in insts {
        encoder
            .encode(inst, crate::remu::CODE_BASE + out.len() as u64)
            .unwrap_or_else(|e| panic!("encoding {:?}: {e}", inst.code()));
        out.extend_from_slice(&encoder.take_buffer());
    }
    out
}

/// The follow-up instruction that makes a mask-destination row's result
/// observable: `VPXORQ <dst>{k1}, <a>, <b>`, merge-masked.
///
/// See the module docs. `k1` decides which quadwords of the destination are
/// overwritten and which keep the value the harness drew for them, so the mask
/// the compare wrote shows up in a register the oracle compares. The destination
/// is `XMM0`/`YMM0`, which the compare itself does not write, and the two sources
/// are registers no operand of the compare names.
fn masked_vpxorq(wide: bool) -> Instruction {
    let mut inst = if wide {
        Instruction::with3(
            Code::EVEX_Vpxorq_ymm_k1z_ymm_ymmm256b64,
            Register::YMM0,
            Register::YMM3,
            Register::YMM4,
        )
    } else {
        Instruction::with3(
            Code::EVEX_Vpxorq_xmm_k1z_xmm_xmmm128b64,
            Register::XMM0,
            Register::XMM3,
            Register::XMM4,
        )
    }
    .expect("build the masked VPXORQ");
    inst.set_op_mask(Register::K1);
    inst
}

/// The whole roster: one [`Form`] per row of [`ROSTER`].
fn roster() -> Vec<Form> {
    ROSTER
        .iter()
        .map(|&code| {
            let name = format!(
                "evex {}",
                format!("{code:?}").strip_prefix("EVEX_").unwrap_or("?")
            );
            let mut insts = vec![build(code)];
            let mut codes = vec![code];
            // The two mask-destination rows, and only those, get the follow-up
            // that makes `k1` observable.
            if code == Code::EVEX_Vpcmpeqb_kr_k1_xmm_xmmm128 {
                insts.push(masked_vpxorq(false));
                codes.push(Code::EVEX_Vpxorq_xmm_k1z_xmm_xmmm128b64);
            } else if code == Code::EVEX_Vpcmpeqb_kr_k1_ymm_ymmm256 {
                insts.push(masked_vpxorq(true));
                codes.push(Code::EVEX_Vpxorq_ymm_k1z_ymm_ymmm256b64);
            }
            Form {
                bytes: encode(&insts),
                name,
                codes,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Running them, gated on exactly what each row needs
// ---------------------------------------------------------------------------

/// Whether `code` names a 256-bit operand.
///
/// Read off the operand kinds rather than off the `Code` name, so it cannot
/// drift from what the encoding actually is. Used only to split the roster into
/// tests small enough to attribute a failure to and to let libtest run them in
/// parallel; it is not part of the gate.
fn is_wide_form(code: Code) -> bool {
    code.op_code().op_kinds().iter().any(|k| {
        matches!(
            k,
            K::ymm_reg | K::ymm_rm | K::ymm_or_mem | K::ymm_vvvv | K::ymm_is4 | K::ymm_is5
        )
    })
}

/// The rows needing exactly `want`, of the given width.
///
/// The requirement is read off the blob's **first** `Code`, which is the row's
/// subject. The only rows with a second instruction are the two
/// mask-destination ones, whose follow-up is `VPXORQ` (`AVX512F` +
/// `AVX512VL`) and whose own requirement is `AVX512BW` + `AVX512VL` — and
/// `AVX512BW` is architecturally an extension of `AVX512F`, so a host that
/// passes the gate for the compare can execute the follow-up too. Anything
/// else with a blob would need this to take the union.
fn slice_of(want: &[HostFeature], ymm: bool) -> Vec<Form> {
    roster()
        .into_iter()
        .filter(|f| required_features(f.codes[0]) == want && is_wide_form(f.codes[0]) == ymm)
        .collect()
}

/// Gate on every feature the slice needs, then run it.
///
/// The AVX check on top is not redundant: every case here is `.wide()`, and a
/// `.wide()` case's requirement comes from the stub's own `VMOVUPS`-on-YMM
/// transfer rather than from the instruction under test — the same argument
/// `legacy_sse_wide.rs` makes for borrowing `avx.rs`'s gate.
///
/// The emptiness assertion runs *before* the gate, so a slice that stopped
/// matching any row is caught on every host rather than only on one that can run
/// AVX-512.
fn run_slice(want: &[HostFeature], ymm: bool) {
    let forms = slice_of(want, ymm);
    assert!(
        !forms.is_empty(),
        "no roster row needs exactly {:?} at ymm={ymm}, so this test runs \
         nothing. Either the roster changed or the split did; do not leave a \
         test whose body is empty.",
        want.iter().map(|f| f.name).collect::<Vec<_>>()
    );
    if !crate::avx::host_has_avx() {
        return;
    }
    for &f in want {
        if !host_has(f) {
            return;
        }
    }
    let cases = forms
        .into_iter()
        .map(|f| Case::new(f.name, f.bytes).wide())
        .collect();
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The 83 scalar rows that need only AVX-512F.
///
/// A scalar EVEX encoding is `LIG` — its vector-length field is ignored — so it
/// is legal on an AVX-512F host with no `AVX512VL` at all, which is exactly why
/// the gate is per row and not blanket.
#[test]
fn evex_scalar_forms_needing_avx512f() {
    run_slice(&[AVX512F], false);
}

#[test]
fn evex_128_forms_needing_avx512f_and_vl() {
    run_slice(&[AVX512F, AVX512VL], false);
}

#[test]
fn evex_256_forms_needing_avx512f_and_vl() {
    run_slice(&[AVX512F, AVX512VL], true);
}

/// `VPEXTRB`/`VPINSRB`/`VPEXTRW`/`VPINSRW`: byte and word element access, which
/// is `AVX512BW`'s half of the ISA, in 128-bit-only forms that need no
/// `AVX512VL` because no wider encoding of them exists.
#[test]
fn evex_forms_needing_avx512bw_alone() {
    run_slice(&[AVX512BW], false);
}

#[test]
fn evex_128_forms_needing_avx512bw_and_vl() {
    run_slice(&[AVX512BW, AVX512VL], false);
}

#[test]
fn evex_256_forms_needing_avx512bw_and_vl() {
    run_slice(&[AVX512BW, AVX512VL], true);
}

#[test]
fn evex_forms_needing_avx512dq_alone() {
    run_slice(&[AVX512DQ], false);
}

#[test]
fn evex_128_forms_needing_avx512dq_and_vl() {
    run_slice(&[AVX512DQ, AVX512VL], false);
}

#[test]
fn evex_256_forms_needing_avx512dq_and_vl() {
    run_slice(&[AVX512DQ, AVX512VL], true);
}

/// `VAESENC`/`VAESDEC` and their `LAST` forms, EVEX-encoded — two features at
/// once, and the reason a blanket AVX-512 check would be wrong in the *other*
/// direction: a host with all four AVX-512 bits and no `VAES` faults on these.
#[test]
fn evex_128_forms_needing_vaes_and_vl() {
    run_slice(&[AVX512VL, VAES], false);
}

#[test]
fn evex_256_forms_needing_vaes_and_vl() {
    run_slice(&[AVX512VL, VAES], true);
}

#[test]
fn evex_128_forms_needing_vpclmulqdq_and_vl() {
    run_slice(&[AVX512VL, VPCLMULQDQ], false);
}

#[test]
fn evex_256_forms_needing_vpclmulqdq_and_vl() {
    run_slice(&[AVX512VL, VPCLMULQDQ], true);
}

// ---------------------------------------------------------------------------
// The second operand shape of the twenty shift-by-immediate encodings
// ---------------------------------------------------------------------------

/// The twenty EVEX shift-by-imm8 encodings, whose **memory** source shape is a
/// second row apiece.
///
/// Every other row in this file resolves its `r/m` slot to a register, which is
/// the convention `isa_surface.rs`'s canonical build uses and which the module
/// docs above are explicit about. `tests/isa_surface.rs`'s SHAPE section then
/// measured the other shape of all 3,009 dual-shaped `CODE64` encodings and
/// found these twenty — and only these twenty, out of the whole EVEX surface —
/// refusing it: `execute_vex_shift` and `execute_vex_byte_shift` read the
/// source with `convert_register(inst.op_register(1))`, which is
/// `Register::None` when operand 1 is memory, so every one of them returned
/// `UnsupportedInstruction("Unsupported register: None")`.
///
/// **EVEX is the only encoding that can reach it.** The legacy and VEX
/// shift-by-immediate forms put their *destination* in `r/m` (`mod=11` only)
/// and the source in `vvvv`, so a memory source is unencodable there; the EVEX
/// forms move the destination to `vvvv` and spell the source `xmm2/m128`. That
/// is why this list is exactly the EVEX ones and why the register rows above
/// could not have caught it.
///
/// The handler is fixed (`instructions/avx2_integer.rs`'s `read_vector_source`)
/// and these rows are what makes the fix mean something: same twenty `Code`s,
/// built with the `r/m` slot as `[rsp+X87_SRC_A]` instead of `XMM1`, hardware on
/// one side and remu64 on the other. Without them the fix would be checked by
/// `isa_surface.expected` saying "a handler ran", which is precisely the claim
/// the module docs above spend a paragraph refusing to accept as coverage.
const MEM_SOURCE_ROSTER: &[Code] = &[
    Code::EVEX_Vpsllw_xmm_k1z_xmmm128_imm8,
    Code::EVEX_Vpsllw_ymm_k1z_ymmm256_imm8,
    Code::EVEX_Vpsraw_xmm_k1z_xmmm128_imm8,
    Code::EVEX_Vpsraw_ymm_k1z_ymmm256_imm8,
    Code::EVEX_Vpsrlw_xmm_k1z_xmmm128_imm8,
    Code::EVEX_Vpsrlw_ymm_k1z_ymmm256_imm8,
    Code::EVEX_Vpslldq_xmm_xmmm128_imm8,
    Code::EVEX_Vpslldq_ymm_ymmm256_imm8,
    Code::EVEX_Vpsrldq_xmm_xmmm128_imm8,
    Code::EVEX_Vpsrldq_ymm_ymmm256_imm8,
    Code::EVEX_Vpslld_xmm_k1z_xmmm128b32_imm8,
    Code::EVEX_Vpslld_ymm_k1z_ymmm256b32_imm8,
    Code::EVEX_Vpsrad_xmm_k1z_xmmm128b32_imm8,
    Code::EVEX_Vpsrad_ymm_k1z_ymmm256b32_imm8,
    Code::EVEX_Vpsrld_xmm_k1z_xmmm128b32_imm8,
    Code::EVEX_Vpsrld_ymm_k1z_ymmm256b32_imm8,
    Code::EVEX_Vpsllq_xmm_k1z_xmmm128b64_imm8,
    Code::EVEX_Vpsllq_ymm_k1z_ymmm256b64_imm8,
    Code::EVEX_Vpsrlq_xmm_k1z_xmmm128b64_imm8,
    Code::EVEX_Vpsrlq_ymm_k1z_ymmm256b64_imm8,
];

/// Build `code` with its `xmm/ymm_or_mem` slot resolved to memory rather than to
/// a register — [`build`]'s one deliberate difference.
///
/// The address is `[rsp+X87_SRC_A]`, the same load slot `build` gives a `mem`
/// operand, for the same reason: a drawn base register names an address neither
/// engine has mapped, which on the hardware side is an access violation inside
/// the stub rather than a comparison. `X87_SRC_A` is 32-byte aligned, so the
/// `m256` rows are aligned too even though none of these encodings requires it.
///
/// The panic on a `Code` with no dual-shaped slot is the check that keeps
/// [`MEM_SOURCE_ROSTER`] honest: an entry that has no second shape would
/// otherwise silently produce a duplicate of its register row.
fn build_mem_source(code: Code) -> Instruction {
    let mut inst = build(code);
    let mut moved = 0;
    for (index, &kind) in code.op_code().op_kinds().iter().enumerate() {
        if matches!(kind, K::xmm_or_mem | K::ymm_or_mem) {
            let i = index as u32;
            inst.set_op_kind(i, OpKind::Memory);
            inst.set_memory_base(Register::RSP);
            inst.set_memory_index(Register::None);
            inst.set_memory_index_scale(1);
            inst.set_memory_displ_size(1);
            inst.set_memory_displacement64(X87_SRC_A as i64 as u64);
            moved += 1;
        }
    }
    assert_eq!(
        moved, 1,
        "{code:?} has {moved} dual-shaped vector slots, not one — it does not \
         belong in MEM_SOURCE_ROSTER, whose whole claim is that each of its \
         rows has exactly one `r/m` slot to move into memory"
    );
    inst
}

/// The memory-shape roster: one [`Form`] per row of [`MEM_SOURCE_ROSTER`].
///
/// The name is `"evex mem "` plus the `Code`'s debug name, so it can never
/// collide with the `"evex "` names [`roster`] builds — which matters because
/// `seed_for` derives a case's entire RNG stream from its name, and two cases
/// sharing a name are one case run twice.
fn mem_source_roster() -> Vec<Form> {
    MEM_SOURCE_ROSTER
        .iter()
        .map(|&code| {
            let inst = build_mem_source(code);
            Form {
                bytes: encode(&[inst]),
                name: format!(
                    "evex mem {}",
                    format!("{code:?}").strip_prefix("EVEX_").unwrap_or("?")
                ),
                codes: vec![code],
            }
        })
        .collect()
}

/// The memory-shape rows needing exactly `want`, of the given width.
fn mem_slice_of(want: &[HostFeature], ymm: bool) -> Vec<Form> {
    mem_source_roster()
        .into_iter()
        .filter(|f| required_features(f.codes[0]) == want && is_wide_form(f.codes[0]) == ymm)
        .collect()
}

/// Gate on every feature the slice needs, then run it — [`run_slice`]'s twin for
/// the memory shape.
///
/// `.from_memory()` on top of `.wide()` is the one difference from `run_slice`
/// and it is not cosmetic. Without it the bytes at `X87_SRC_A` are the uniform
/// per-iteration stack noise, and a shift is exactly the operation that noise
/// tests least: `state.rs`'s `Int` generator draws an all-zero or all-ones
/// register a quarter of the time and fills from `lane_edge`'s table on half of
/// the rest, which is where a shift's sign bits, its saturating counts and its
/// lane boundaries actually live. `Case::from_memory` plants that drawn value at
/// `X87_SRC_A`, so the memory shape reads the same distribution the register
/// shape does. The `m256` rows read 32 bytes from there and only the low 16 are
/// the planted draw; the high 16 are the drawn stack noise, which is still input
/// both engines are handed identically.
fn run_mem_slice(want: &[HostFeature], ymm: bool) {
    let forms = mem_slice_of(want, ymm);
    assert!(
        !forms.is_empty(),
        "no memory-shape row needs exactly {:?} at ymm={ymm}, so this test runs \
         nothing. Either MEM_SOURCE_ROSTER changed or the split did; do not \
         leave a test whose body is empty.",
        want.iter().map(|f| f.name).collect::<Vec<_>>()
    );
    if !crate::avx::host_has_avx() {
        return;
    }
    for &f in want {
        if !host_has(f) {
            return;
        }
    }
    let cases = forms
        .into_iter()
        .map(|f| Case::new(f.name, f.bytes).wide().from_memory())
        .collect();
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `VPSLLD`/`VPSRLD`/`VPSRAD`/`VPSLLQ`/`VPSRLQ` by imm8, source in memory.
#[test]
fn evex_128_shift_by_imm8_from_memory_needing_avx512f_and_vl() {
    run_mem_slice(&[AVX512F, AVX512VL], false);
}

#[test]
fn evex_256_shift_by_imm8_from_memory_needing_avx512f_and_vl() {
    run_mem_slice(&[AVX512F, AVX512VL], true);
}

/// `VPSLLW`/`VPSRLW`/`VPSRAW` and the `VPSLLDQ`/`VPSRLDQ` byte shifts, whose
/// word-granular and byte-granular forms are `AVX512BW`'s half of the ISA.
#[test]
fn evex_128_shift_by_imm8_from_memory_needing_avx512bw_and_vl() {
    run_mem_slice(&[AVX512BW, AVX512VL], false);
}

#[test]
fn evex_256_shift_by_imm8_from_memory_needing_avx512bw_and_vl() {
    run_mem_slice(&[AVX512BW, AVX512VL], true);
}

/// The four memory-shape slices between them run all twenty rows, once.
///
/// Same argument as [`the_thirteen_capability_slices_partition_the_roster`]: a
/// row whose feature set or width classification shifted would otherwise stop
/// being run by anything at all, silently.
#[test]
fn the_four_memory_shape_slices_partition_the_memory_roster() {
    const SLICES: &[(&[HostFeature], bool)] = &[
        (&[AVX512F, AVX512VL], false),
        (&[AVX512F, AVX512VL], true),
        (&[AVX512BW, AVX512VL], false),
        (&[AVX512BW, AVX512VL], true),
    ];

    let mut seen: BTreeSet<String> = BTreeSet::new();
    for (want, ymm) in SLICES {
        for f in mem_slice_of(want, *ymm) {
            assert!(seen.insert(f.name.clone()), "{} ran in two slices", f.name);
        }
    }
    assert_eq!(
        seen.len(),
        MEM_SOURCE_ROSTER.len(),
        "the memory-shape slices run {} rows and the roster has {}",
        seen.len(),
        MEM_SOURCE_ROSTER.len()
    );
}

/// Every memory-shape row really does address memory, and names a `Code` the
/// register roster already covers.
///
/// The first half is the whole point: a row that quietly built the register
/// shape again would be a duplicate wearing a different name, green and
/// worthless — this file's own founding failure mode, one level down. The
/// second half keeps this list a *second shape* of the 500 rather than a way to
/// smuggle in encodings the census does not claim.
#[test]
fn every_memory_shape_row_addresses_memory() {
    let register_rows: BTreeSet<Code> = ROSTER.iter().copied().collect();
    for &code in MEM_SOURCE_ROSTER {
        assert!(
            register_rows.contains(&code),
            "{code:?} is a memory-shape row for an encoding the register roster \
             does not cover"
        );
    }
    for form in mem_source_roster() {
        let mut decoder = Decoder::with_ip(
            64,
            &form.bytes,
            crate::remu::CODE_BASE,
            DecoderOptions::NONE,
        );
        let inst = decoder.decode();
        assert_eq!(inst.code(), form.codes[0], "{} decodes wrong", form.name);
        assert_eq!(
            inst.encoding(),
            EncodingKind::EVEX,
            "{} is not EVEX",
            form.name
        );
        assert!(
            (0..inst.op_count()).any(|i| inst.op_kind(i) == OpKind::Memory),
            "{} names no memory operand, so it is the register shape under \
             another name",
            form.name
        );
        assert!(
            !inst.is_broadcast(),
            "{} carries EVEX.b, which the guard refuses — the b32/b64 rows must \
             be built as plain 128/256-bit loads",
            form.name
        );
        assert_eq!(
            inst.len(),
            form.bytes.len(),
            "{} assembled to more than one instruction",
            form.name
        );
    }
    assert_eq!(mem_source_roster().len(), 20);
}

// ---------------------------------------------------------------------------
// The self-checks that make the rest of this file mean anything
// ---------------------------------------------------------------------------

/// The thirteen slices above between them run every row, once.
///
/// Without this, a slice whose feature set or width classification shifted would
/// simply stop being run by anything, and the only thing that would notice is
/// the census floor — as a number nobody can attribute. Same lesson as
/// `alu_forms.rs`'s row-count check one level up: the split has to be a
/// partition, and a partition has to be asserted.
#[test]
fn the_thirteen_capability_slices_partition_the_roster() {
    const SLICES: &[(&[HostFeature], bool)] = &[
        (&[AVX512F], false),
        (&[AVX512F, AVX512VL], false),
        (&[AVX512F, AVX512VL], true),
        (&[AVX512BW], false),
        (&[AVX512BW, AVX512VL], false),
        (&[AVX512BW, AVX512VL], true),
        (&[AVX512DQ], false),
        (&[AVX512DQ, AVX512VL], false),
        (&[AVX512DQ, AVX512VL], true),
        (&[AVX512VL, VAES], false),
        (&[AVX512VL, VAES], true),
        (&[AVX512VL, VPCLMULQDQ], false),
        (&[AVX512VL, VPCLMULQDQ], true),
    ];

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut total = 0usize;
    for (want, ymm) in SLICES {
        let forms = slice_of(want, *ymm);
        assert!(
            !forms.is_empty(),
            "slice {:?} ymm={ymm} is empty",
            want.iter().map(|f| f.name).collect::<Vec<_>>()
        );
        total += forms.len();
        for f in forms {
            assert!(seen.insert(f.name.clone()), "{} ran in two slices", f.name);
        }
    }
    assert_eq!(
        total,
        ROSTER.len(),
        "the capability slices run {total} rows and the roster has {}; a row \
         belongs to exactly one slice or it belongs to none",
        ROSTER.len()
    );
    let all: BTreeSet<String> = roster().into_iter().map(|f| f.name).collect();
    assert_eq!(seen, all, "the slices and the roster name different rows");
}

/// Every row assembles to the encoding it names — as **EVEX**, not as VEX.
///
/// This is the assertion the whole file rests on. `a.vaddps(xmm0, xmm1, xmm2)`
/// emits `C5 F0 58 C2`, a VEX encoding, and a roster built that way would run
/// five hundred cases that test the VEX handler twice and the EVEX path not at
/// all — green, complete-looking, worthless. Four checks per row:
///
/// * the decoded `Code` is the one the row claims;
/// * `encoding()` is `EncodingKind::EVEX`;
/// * the first byte is `0x62`, which is the EVEX prefix and which no VEX
///   encoding can begin with — a blunt second opinion that does not go through
///   iced's `Code` tables at all;
/// * the decode consumed exactly the bytes handed to both engines, so a row
///   cannot claim one instruction and hand over two.
///
/// Every mismatch is collected rather than the first panicking, because when
/// this fails it fails for a whole family at once.
#[test]
fn the_evex_roster_assembles_the_encodings_it_claims() {
    let mut wrong = Vec::new();
    for form in roster() {
        if form.bytes.first() != Some(&0x62) {
            wrong.push(format!(
                "  {}: does not begin with the EVEX prefix 0x62 — it is not an \
                 EVEX encoding at all",
                form.name
            ));
            continue;
        }
        let mut decoder = Decoder::with_ip(
            64,
            &form.bytes,
            crate::remu::CODE_BASE,
            DecoderOptions::NONE,
        );
        let mut consumed = 0usize;
        for (n, &claimed) in form.codes.iter().enumerate() {
            let inst = decoder.decode();
            consumed += inst.len();
            if inst.code() != claimed {
                wrong.push(format!(
                    "  {} [{n}]: claims {claimed:?} but assembles to {:?}",
                    form.name,
                    inst.code()
                ));
            }
            if inst.encoding() != EncodingKind::EVEX {
                wrong.push(format!(
                    "  {} [{n}]: assembled as {:?}, not EVEX",
                    form.name,
                    inst.encoding()
                ));
            }
        }
        if consumed != form.bytes.len() {
            wrong.push(format!(
                "  {}: claims {} instruction(s) totalling {consumed} bytes but \
                 assembled to {}",
                form.name,
                form.codes.len(),
                form.bytes.len()
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "\n{} EVEX row(s) do not assemble to the encoding they name:\n{}\n",
        wrong.len(),
        wrong.join("\n")
    );
}

/// Nothing in this roster carries an EVEX feature `engine/evex.rs` refuses.
///
/// The brief's third trap: if a row this file adds starts *executing* where the
/// guard used to refuse it, behaviour has changed and that is a finding, not a
/// success. So this asserts the negative directly on the decoded bytes — no
/// opmask, no zeroing, no broadcast, no embedded rounding, no SAE, no ZMM
/// operand — for every instruction of every blob, with one deliberate exception:
/// the `VPXORQ{k1}` that makes a mask-destination row observable, which
/// `modelled_features` opts `VPXORQ` into by name and which
/// `isa_surface.expected` still classifies `Executes`.
#[test]
fn no_row_carries_an_evex_feature_the_guard_refuses() {
    let mut bad = Vec::new();
    for form in roster() {
        let mut decoder = Decoder::with_ip(
            64,
            &form.bytes,
            crate::remu::CODE_BASE,
            DecoderOptions::NONE,
        );
        for _ in 0..form.codes.len() {
            let inst = decoder.decode();
            let mask_is_modelled = inst.mnemonic() == Mnemonic::Vpxorq;
            if inst.has_op_mask() && !mask_is_modelled {
                bad.push(format!(
                    "  {}: {:?} carries an opmask",
                    form.name,
                    inst.code()
                ));
            }
            if inst.zeroing_masking() {
                bad.push(format!("  {}: {:?} carries EVEX.z", form.name, inst.code()));
            }
            if inst.is_broadcast() {
                bad.push(format!(
                    "  {}: {:?} carries an embedded broadcast",
                    form.name,
                    inst.code()
                ));
            }
            if inst.rounding_control() != RoundingControl::None {
                bad.push(format!(
                    "  {}: {:?} carries embedded rounding",
                    form.name,
                    inst.code()
                ));
            }
            if inst.suppress_all_exceptions() {
                bad.push(format!("  {}: {:?} carries SAE", form.name, inst.code()));
            }
            for i in 0..inst.op_count() {
                if inst.op_kind(i) == OpKind::Register && inst.op_register(i).is_zmm() {
                    bad.push(format!(
                        "  {}: {:?} names a ZMM operand",
                        form.name,
                        inst.code()
                    ));
                }
            }
        }
    }
    assert!(
        bad.is_empty(),
        "\n{} row(s) carry an EVEX feature the guard refuses, so they are not \
         among the 500 `Executes` rows this file claims to close:\n{}\n",
        bad.len(),
        bad.join("\n")
    );
}

/// The roster is exactly the 500 rows `isa_surface.expected` calls
/// `CODE64 EVEX_* Executes`, and the count is asserted as a number.
///
/// Both directions, on purpose. A row quietly dropped from [`ROSTER`] would
/// leave a census gap that the covered floor catches only as an unattributable
/// number; this catches it **by name**. A row appearing in the expected file
/// that this roster does not run means somebody added an EVEX dispatch arm —
/// real work, and work that needs a case, so it fails here saying which row.
#[test]
fn the_roster_is_exactly_the_five_hundred_evex_rows_the_census_names() {
    let text = std::fs::read_to_string(crate::census::expected_path())
        .expect("reading tests/isa_surface.expected");
    let expected: BTreeSet<String> = text
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            match (f.next(), f.next(), f.next()) {
                (Some("CODE64"), Some(name), Some("Executes")) if name.starts_with("EVEX_") => {
                    Some(name.to_string())
                }
                _ => None,
            }
        })
        .collect();
    let claimed: BTreeSet<String> = ROSTER.iter().map(|c| format!("{c:?}")).collect();

    assert_eq!(
        claimed.len(),
        ROSTER.len(),
        "ROSTER names the same Code twice"
    );
    assert_eq!(
        claimed.len(),
        500,
        "this file is the census's 500-row EVEX gap batch; it now claims {}",
        claimed.len()
    );
    let missing: Vec<&String> = expected.difference(&claimed).collect();
    let extra: Vec<&String> = claimed.difference(&expected).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "the roster and tests/isa_surface.expected disagree.\n  \
         in the expected file but not in this roster ({}): {missing:?}\n  \
         in this roster but not `Executes` in the expected file ({}): {extra:?}",
        missing.len(),
        extra.len(),
    );
}

/// Every case name in this file is unique.
///
/// `seed_for` derives a case's whole RNG stream from its name, so two cases
/// sharing one are not two cases — they see identical draws. Two waves on this
/// branch found collisions, one of them four-way. Every name here is `"evex "`
/// plus the `Code`'s own debug name, which is unique by construction and which
/// no other roster in this directory uses as a prefix; this asserts the first
/// half of that rather than trusting it.
#[test]
fn every_case_name_is_unique() {
    let mut seen = BTreeSet::new();
    for form in roster().into_iter().chain(mem_source_roster()) {
        assert!(
            seen.insert(form.name.clone()),
            "duplicate case name {:?} — two cases with one name share an RNG \
             stream and are one case",
            form.name
        );
    }
    assert_eq!(seen.len(), ROSTER.len() + MEM_SOURCE_ROSTER.len());
}

/// The 500, in the order `isa_surface.expected` lists them.
///
/// Written out rather than filtered out of `Code::values()` by a predicate,
/// because a predicate is a claim about which rows exist and this is a *record*
/// of which rows the census measured.
/// [`the_roster_is_exactly_the_five_hundred_evex_rows_the_census_names`] is what
/// keeps the two in step.
const ROSTER: &[Code] = &[
    Code::EVEX_Vaddpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vaddpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vaddps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vaddps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vaddsd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vaddss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vaesdec_xmm_xmm_xmmm128,
    Code::EVEX_Vaesdec_ymm_ymm_ymmm256,
    Code::EVEX_Vaesdeclast_xmm_xmm_xmmm128,
    Code::EVEX_Vaesdeclast_ymm_ymm_ymmm256,
    Code::EVEX_Vaesenc_xmm_xmm_xmmm128,
    Code::EVEX_Vaesenc_ymm_ymm_ymmm256,
    Code::EVEX_Vaesenclast_xmm_xmm_xmmm128,
    Code::EVEX_Vaesenclast_ymm_ymm_ymmm256,
    Code::EVEX_Vandnpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vandnpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vandnps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vandnps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vandpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vandpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vandps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vandps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vbroadcastsd_ymm_k1z_xmmm64,
    Code::EVEX_Vbroadcastss_xmm_k1z_xmmm32,
    Code::EVEX_Vbroadcastss_ymm_k1z_xmmm32,
    Code::EVEX_Vcomisd_xmm_xmmm64_sae,
    Code::EVEX_Vcomiss_xmm_xmmm32_sae,
    Code::EVEX_Vcvtdq2pd_xmm_k1z_xmmm64b32,
    Code::EVEX_Vcvtdq2pd_ymm_k1z_xmmm128b32,
    Code::EVEX_Vcvtdq2ps_xmm_k1z_xmmm128b32,
    Code::EVEX_Vcvtdq2ps_ymm_k1z_ymmm256b32,
    Code::EVEX_Vcvtpd2dq_xmm_k1z_xmmm128b64,
    Code::EVEX_Vcvtpd2dq_xmm_k1z_ymmm256b64,
    Code::EVEX_Vcvtpd2ps_xmm_k1z_xmmm128b64,
    Code::EVEX_Vcvtpd2ps_xmm_k1z_ymmm256b64,
    Code::EVEX_Vcvtps2dq_xmm_k1z_xmmm128b32,
    Code::EVEX_Vcvtps2dq_ymm_k1z_ymmm256b32,
    Code::EVEX_Vcvtps2pd_xmm_k1z_xmmm64b32,
    Code::EVEX_Vcvtps2pd_ymm_k1z_xmmm128b32,
    Code::EVEX_Vcvtsd2si_r32_xmmm64_er,
    Code::EVEX_Vcvtsd2si_r64_xmmm64_er,
    Code::EVEX_Vcvtsd2ss_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vcvtsi2sd_xmm_xmm_rm32_er,
    Code::EVEX_Vcvtsi2sd_xmm_xmm_rm64_er,
    Code::EVEX_Vcvtsi2ss_xmm_xmm_rm32_er,
    Code::EVEX_Vcvtsi2ss_xmm_xmm_rm64_er,
    Code::EVEX_Vcvtss2sd_xmm_k1z_xmm_xmmm32_sae,
    Code::EVEX_Vcvtss2si_r32_xmmm32_er,
    Code::EVEX_Vcvtss2si_r64_xmmm32_er,
    Code::EVEX_Vcvttpd2dq_xmm_k1z_xmmm128b64,
    Code::EVEX_Vcvttpd2dq_xmm_k1z_ymmm256b64,
    Code::EVEX_Vcvttps2dq_xmm_k1z_xmmm128b32,
    Code::EVEX_Vcvttps2dq_ymm_k1z_ymmm256b32,
    Code::EVEX_Vcvttsd2si_r32_xmmm64_sae,
    Code::EVEX_Vcvttsd2si_r64_xmmm64_sae,
    Code::EVEX_Vcvttss2si_r32_xmmm32_sae,
    Code::EVEX_Vcvttss2si_r64_xmmm32_sae,
    Code::EVEX_Vdivpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vdivpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vdivps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vdivps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vdivsd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vdivss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vextractps_r64m32_xmm_imm8,
    Code::EVEX_Vextractps_rm32_xmm_imm8,
    Code::EVEX_Vfmadd132pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmadd132pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmadd132ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmadd132ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmadd132sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfmadd132ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfmadd213pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmadd213pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmadd213ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmadd213ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmadd213sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfmadd213ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfmadd231pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmadd231pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmadd231ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmadd231ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmadd231sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfmadd231ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfmaddsub132pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmaddsub132pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmaddsub132ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmaddsub132ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmaddsub213pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmaddsub213pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmaddsub213ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmaddsub213ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmaddsub231pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmaddsub231pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmaddsub231ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmaddsub231ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmsub132pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmsub132pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmsub132ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmsub132ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmsub132sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfmsub132ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfmsub213pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmsub213pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmsub213ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmsub213ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmsub213sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfmsub213ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfmsub231pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmsub231pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmsub231ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmsub231ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmsub231sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfmsub231ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfmsubadd132pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmsubadd132pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmsubadd132ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmsubadd132ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmsubadd213pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmsubadd213pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmsubadd213ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmsubadd213ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfmsubadd231pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfmsubadd231pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfmsubadd231ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfmsubadd231ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfnmadd132pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfnmadd132pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfnmadd132ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfnmadd132ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfnmadd132sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfnmadd132ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfnmadd213pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfnmadd213pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfnmadd213ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfnmadd213ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfnmadd213sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfnmadd213ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfnmadd231pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfnmadd231pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfnmadd231ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfnmadd231ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfnmadd231sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfnmadd231ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfnmsub132pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfnmsub132pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfnmsub132ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfnmsub132ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfnmsub132sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfnmsub132ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfnmsub213pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfnmsub213pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfnmsub213ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfnmsub213ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfnmsub213sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfnmsub213ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vfnmsub231pd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vfnmsub231pd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vfnmsub231ps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vfnmsub231ps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vfnmsub231sd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vfnmsub231ss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vinsertps_xmm_xmm_xmmm32_imm8,
    Code::EVEX_Vmaxpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vmaxpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vmaxps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vmaxps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vmaxsd_xmm_k1z_xmm_xmmm64_sae,
    Code::EVEX_Vmaxss_xmm_k1z_xmm_xmmm32_sae,
    Code::EVEX_Vminpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vminpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vminps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vminps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vminsd_xmm_k1z_xmm_xmmm64_sae,
    Code::EVEX_Vminss_xmm_k1z_xmm_xmmm32_sae,
    Code::EVEX_Vmovapd_xmm_k1z_xmmm128,
    Code::EVEX_Vmovapd_xmmm128_k1z_xmm,
    Code::EVEX_Vmovapd_ymm_k1z_ymmm256,
    Code::EVEX_Vmovapd_ymmm256_k1z_ymm,
    Code::EVEX_Vmovaps_xmm_k1z_xmmm128,
    Code::EVEX_Vmovaps_xmmm128_k1z_xmm,
    Code::EVEX_Vmovaps_ymm_k1z_ymmm256,
    Code::EVEX_Vmovaps_ymmm256_k1z_ymm,
    Code::EVEX_Vmovd_rm32_xmm,
    Code::EVEX_Vmovd_xmm_rm32,
    Code::EVEX_Vmovddup_xmm_k1z_xmmm64,
    Code::EVEX_Vmovddup_ymm_k1z_ymmm256,
    Code::EVEX_Vmovhlps_xmm_xmm_xmm,
    Code::EVEX_Vmovhpd_m64_xmm,
    Code::EVEX_Vmovhpd_xmm_xmm_m64,
    Code::EVEX_Vmovhps_m64_xmm,
    Code::EVEX_Vmovhps_xmm_xmm_m64,
    Code::EVEX_Vmovlhps_xmm_xmm_xmm,
    Code::EVEX_Vmovlpd_m64_xmm,
    Code::EVEX_Vmovlpd_xmm_xmm_m64,
    Code::EVEX_Vmovlps_m64_xmm,
    Code::EVEX_Vmovlps_xmm_xmm_m64,
    Code::EVEX_Vmovntdq_m128_xmm,
    Code::EVEX_Vmovntdq_m256_ymm,
    Code::EVEX_Vmovntdqa_xmm_m128,
    Code::EVEX_Vmovntdqa_ymm_m256,
    Code::EVEX_Vmovntpd_m128_xmm,
    Code::EVEX_Vmovntpd_m256_ymm,
    Code::EVEX_Vmovntps_m128_xmm,
    Code::EVEX_Vmovntps_m256_ymm,
    Code::EVEX_Vmovq_rm64_xmm,
    Code::EVEX_Vmovq_xmm_rm64,
    Code::EVEX_Vmovq_xmm_xmmm64,
    Code::EVEX_Vmovq_xmmm64_xmm,
    Code::EVEX_Vmovsd_m64_k1_xmm,
    Code::EVEX_Vmovsd_xmm_k1z_m64,
    Code::EVEX_Vmovsd_xmm_k1z_xmm_xmm,
    Code::EVEX_Vmovsd_xmm_k1z_xmm_xmm_0F11,
    Code::EVEX_Vmovshdup_xmm_k1z_xmmm128,
    Code::EVEX_Vmovshdup_ymm_k1z_ymmm256,
    Code::EVEX_Vmovsldup_xmm_k1z_xmmm128,
    Code::EVEX_Vmovsldup_ymm_k1z_ymmm256,
    Code::EVEX_Vmovss_m32_k1_xmm,
    Code::EVEX_Vmovss_xmm_k1z_m32,
    Code::EVEX_Vmovss_xmm_k1z_xmm_xmm,
    Code::EVEX_Vmovss_xmm_k1z_xmm_xmm_0F11,
    Code::EVEX_Vmovupd_xmm_k1z_xmmm128,
    Code::EVEX_Vmovupd_xmmm128_k1z_xmm,
    Code::EVEX_Vmovupd_ymm_k1z_ymmm256,
    Code::EVEX_Vmovupd_ymmm256_k1z_ymm,
    Code::EVEX_Vmovups_xmm_k1z_xmmm128,
    Code::EVEX_Vmovups_xmmm128_k1z_xmm,
    Code::EVEX_Vmovups_ymm_k1z_ymmm256,
    Code::EVEX_Vmovups_ymmm256_k1z_ymm,
    Code::EVEX_Vmulpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vmulpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vmulps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vmulps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vmulsd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vmulss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vorpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vorpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vorps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vorps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpabsb_xmm_k1z_xmmm128,
    Code::EVEX_Vpabsb_ymm_k1z_ymmm256,
    Code::EVEX_Vpabsd_xmm_k1z_xmmm128b32,
    Code::EVEX_Vpabsd_ymm_k1z_ymmm256b32,
    Code::EVEX_Vpabsw_xmm_k1z_xmmm128,
    Code::EVEX_Vpabsw_ymm_k1z_ymmm256,
    Code::EVEX_Vpackssdw_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpackssdw_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpacksswb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpacksswb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpackusdw_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpackusdw_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpackuswb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpackuswb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpaddb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpaddb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpaddd_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpaddd_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpaddq_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vpaddq_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vpaddsb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpaddsb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpaddsw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpaddsw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpaddusb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpaddusb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpaddusw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpaddusw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpaddw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpaddw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpalignr_xmm_k1z_xmm_xmmm128_imm8,
    Code::EVEX_Vpalignr_ymm_k1z_ymm_ymmm256_imm8,
    Code::EVEX_Vpavgb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpavgb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpavgw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpavgw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpbroadcastb_xmm_k1z_r32,
    Code::EVEX_Vpbroadcastb_xmm_k1z_xmmm8,
    Code::EVEX_Vpbroadcastb_ymm_k1z_r32,
    Code::EVEX_Vpbroadcastb_ymm_k1z_xmmm8,
    Code::EVEX_Vpbroadcastd_xmm_k1z_r32,
    Code::EVEX_Vpbroadcastd_xmm_k1z_xmmm32,
    Code::EVEX_Vpbroadcastd_ymm_k1z_r32,
    Code::EVEX_Vpbroadcastd_ymm_k1z_xmmm32,
    Code::EVEX_Vpbroadcastq_xmm_k1z_r64,
    Code::EVEX_Vpbroadcastq_xmm_k1z_xmmm64,
    Code::EVEX_Vpbroadcastq_ymm_k1z_r64,
    Code::EVEX_Vpbroadcastq_ymm_k1z_xmmm64,
    Code::EVEX_Vpbroadcastw_xmm_k1z_r32,
    Code::EVEX_Vpbroadcastw_xmm_k1z_xmmm16,
    Code::EVEX_Vpbroadcastw_ymm_k1z_r32,
    Code::EVEX_Vpbroadcastw_ymm_k1z_xmmm16,
    Code::EVEX_Vpclmulqdq_xmm_xmm_xmmm128_imm8,
    Code::EVEX_Vpclmulqdq_ymm_ymm_ymmm256_imm8,
    Code::EVEX_Vpcmpeqb_kr_k1_xmm_xmmm128,
    Code::EVEX_Vpcmpeqb_kr_k1_ymm_ymmm256,
    Code::EVEX_Vpermd_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpermpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vpermpd_ymm_k1z_ymmm256b64_imm8,
    Code::EVEX_Vpermps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpermq_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vpermq_ymm_k1z_ymmm256b64_imm8,
    Code::EVEX_Vpextrb_r32m8_xmm_imm8,
    Code::EVEX_Vpextrb_r64m8_xmm_imm8,
    Code::EVEX_Vpextrd_rm32_xmm_imm8,
    Code::EVEX_Vpextrq_rm64_xmm_imm8,
    Code::EVEX_Vpextrw_r32_xmm_imm8,
    Code::EVEX_Vpextrw_r32m16_xmm_imm8,
    Code::EVEX_Vpextrw_r64_xmm_imm8,
    Code::EVEX_Vpextrw_r64m16_xmm_imm8,
    Code::EVEX_Vpinsrb_xmm_xmm_r32m8_imm8,
    Code::EVEX_Vpinsrb_xmm_xmm_r64m8_imm8,
    Code::EVEX_Vpinsrd_xmm_xmm_rm32_imm8,
    Code::EVEX_Vpinsrq_xmm_xmm_rm64_imm8,
    Code::EVEX_Vpinsrw_xmm_xmm_r32m16_imm8,
    Code::EVEX_Vpinsrw_xmm_xmm_r64m16_imm8,
    Code::EVEX_Vpmaddubsw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpmaddubsw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpmaddwd_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpmaddwd_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpmaxsb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpmaxsb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpmaxsd_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpmaxsd_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpmaxsw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpmaxsw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpmaxub_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpmaxub_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpmaxud_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpmaxud_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpmaxuw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpmaxuw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpminsb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpminsb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpminsd_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpminsd_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpminsw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpminsw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpminub_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpminub_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpminud_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpminud_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpminuw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpminuw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpmovsxbd_xmm_k1z_xmmm32,
    Code::EVEX_Vpmovsxbd_ymm_k1z_xmmm64,
    Code::EVEX_Vpmovsxbq_xmm_k1z_xmmm16,
    Code::EVEX_Vpmovsxbq_ymm_k1z_xmmm32,
    Code::EVEX_Vpmovsxbw_xmm_k1z_xmmm64,
    Code::EVEX_Vpmovsxbw_ymm_k1z_xmmm128,
    Code::EVEX_Vpmovsxdq_xmm_k1z_xmmm64,
    Code::EVEX_Vpmovsxdq_ymm_k1z_xmmm128,
    Code::EVEX_Vpmovsxwd_xmm_k1z_xmmm64,
    Code::EVEX_Vpmovsxwd_ymm_k1z_xmmm128,
    Code::EVEX_Vpmovsxwq_xmm_k1z_xmmm32,
    Code::EVEX_Vpmovsxwq_ymm_k1z_xmmm64,
    Code::EVEX_Vpmovzxbd_xmm_k1z_xmmm32,
    Code::EVEX_Vpmovzxbd_ymm_k1z_xmmm64,
    Code::EVEX_Vpmovzxbq_xmm_k1z_xmmm16,
    Code::EVEX_Vpmovzxbq_ymm_k1z_xmmm32,
    Code::EVEX_Vpmovzxbw_xmm_k1z_xmmm64,
    Code::EVEX_Vpmovzxbw_ymm_k1z_xmmm128,
    Code::EVEX_Vpmovzxdq_xmm_k1z_xmmm64,
    Code::EVEX_Vpmovzxdq_ymm_k1z_xmmm128,
    Code::EVEX_Vpmovzxwd_xmm_k1z_xmmm64,
    Code::EVEX_Vpmovzxwd_ymm_k1z_xmmm128,
    Code::EVEX_Vpmovzxwq_xmm_k1z_xmmm32,
    Code::EVEX_Vpmovzxwq_ymm_k1z_xmmm64,
    Code::EVEX_Vpmuldq_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vpmuldq_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vpmulhrsw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpmulhrsw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpmulhuw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpmulhuw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpmulhw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpmulhw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpmulld_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpmulld_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpmullw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpmullw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpmuludq_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vpmuludq_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vpsadbw_xmm_xmm_xmmm128,
    Code::EVEX_Vpsadbw_ymm_ymm_ymmm256,
    Code::EVEX_Vpshufb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpshufb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpshufd_xmm_k1z_xmmm128b32_imm8,
    Code::EVEX_Vpshufd_ymm_k1z_ymmm256b32_imm8,
    Code::EVEX_Vpshufhw_xmm_k1z_xmmm128_imm8,
    Code::EVEX_Vpshufhw_ymm_k1z_ymmm256_imm8,
    Code::EVEX_Vpshuflw_xmm_k1z_xmmm128_imm8,
    Code::EVEX_Vpshuflw_ymm_k1z_ymmm256_imm8,
    Code::EVEX_Vpslld_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpslld_xmm_k1z_xmmm128b32_imm8,
    Code::EVEX_Vpslld_ymm_k1z_ymm_xmmm128,
    Code::EVEX_Vpslld_ymm_k1z_ymmm256b32_imm8,
    Code::EVEX_Vpslldq_xmm_xmmm128_imm8,
    Code::EVEX_Vpslldq_ymm_ymmm256_imm8,
    Code::EVEX_Vpsllq_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsllq_xmm_k1z_xmmm128b64_imm8,
    Code::EVEX_Vpsllq_ymm_k1z_ymm_xmmm128,
    Code::EVEX_Vpsllq_ymm_k1z_ymmm256b64_imm8,
    Code::EVEX_Vpsllvd_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpsllvd_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpsllvq_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vpsllvq_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vpsllw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsllw_xmm_k1z_xmmm128_imm8,
    Code::EVEX_Vpsllw_ymm_k1z_ymm_xmmm128,
    Code::EVEX_Vpsllw_ymm_k1z_ymmm256_imm8,
    Code::EVEX_Vpsrad_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsrad_xmm_k1z_xmmm128b32_imm8,
    Code::EVEX_Vpsrad_ymm_k1z_ymm_xmmm128,
    Code::EVEX_Vpsrad_ymm_k1z_ymmm256b32_imm8,
    Code::EVEX_Vpsravd_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpsravd_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpsraw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsraw_xmm_k1z_xmmm128_imm8,
    Code::EVEX_Vpsraw_ymm_k1z_ymm_xmmm128,
    Code::EVEX_Vpsraw_ymm_k1z_ymmm256_imm8,
    Code::EVEX_Vpsrld_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsrld_xmm_k1z_xmmm128b32_imm8,
    Code::EVEX_Vpsrld_ymm_k1z_ymm_xmmm128,
    Code::EVEX_Vpsrld_ymm_k1z_ymmm256b32_imm8,
    Code::EVEX_Vpsrldq_xmm_xmmm128_imm8,
    Code::EVEX_Vpsrldq_ymm_ymmm256_imm8,
    Code::EVEX_Vpsrlq_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsrlq_xmm_k1z_xmmm128b64_imm8,
    Code::EVEX_Vpsrlq_ymm_k1z_ymm_xmmm128,
    Code::EVEX_Vpsrlq_ymm_k1z_ymmm256b64_imm8,
    Code::EVEX_Vpsrlvd_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpsrlvd_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpsrlvq_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vpsrlvq_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vpsrlw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsrlw_xmm_k1z_xmmm128_imm8,
    Code::EVEX_Vpsrlw_ymm_k1z_ymm_xmmm128,
    Code::EVEX_Vpsrlw_ymm_k1z_ymmm256_imm8,
    Code::EVEX_Vpsubb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsubb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpsubd_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpsubd_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpsubq_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vpsubq_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vpsubsb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsubsb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpsubsw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsubsw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpsubusb_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsubusb_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpsubusw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsubusw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpsubw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpsubw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpunpckhbw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpunpckhbw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpunpckhdq_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpunpckhdq_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpunpckhqdq_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vpunpckhqdq_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vpunpckhwd_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpunpckhwd_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpunpcklbw_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpunpcklbw_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpunpckldq_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vpunpckldq_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vpunpcklqdq_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vpunpcklqdq_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vpunpcklwd_xmm_k1z_xmm_xmmm128,
    Code::EVEX_Vpunpcklwd_ymm_k1z_ymm_ymmm256,
    Code::EVEX_Vpxorq_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vpxorq_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vshufpd_xmm_k1z_xmm_xmmm128b64_imm8,
    Code::EVEX_Vshufpd_ymm_k1z_ymm_ymmm256b64_imm8,
    Code::EVEX_Vshufps_xmm_k1z_xmm_xmmm128b32_imm8,
    Code::EVEX_Vshufps_ymm_k1z_ymm_ymmm256b32_imm8,
    Code::EVEX_Vsqrtpd_xmm_k1z_xmmm128b64,
    Code::EVEX_Vsqrtpd_ymm_k1z_ymmm256b64,
    Code::EVEX_Vsqrtps_xmm_k1z_xmmm128b32,
    Code::EVEX_Vsqrtps_ymm_k1z_ymmm256b32,
    Code::EVEX_Vsqrtsd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vsqrtss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vsubpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vsubpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vsubps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vsubps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vsubsd_xmm_k1z_xmm_xmmm64_er,
    Code::EVEX_Vsubss_xmm_k1z_xmm_xmmm32_er,
    Code::EVEX_Vucomisd_xmm_xmmm64_sae,
    Code::EVEX_Vucomiss_xmm_xmmm32_sae,
    Code::EVEX_Vunpckhpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vunpckhpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vunpckhps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vunpckhps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vunpcklpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vunpcklpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vunpcklps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vunpcklps_ymm_k1z_ymm_ymmm256b32,
    Code::EVEX_Vxorpd_xmm_k1z_xmm_xmmm128b64,
    Code::EVEX_Vxorpd_ymm_k1z_ymm_ymmm256b64,
    Code::EVEX_Vxorps_xmm_k1z_xmm_xmmm128b32,
    Code::EVEX_Vxorps_ymm_k1z_ymm_ymmm256b32,
];
