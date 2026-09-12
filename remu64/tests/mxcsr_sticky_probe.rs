//! What this processor actually puts in `MXCSR`'s six sticky exception flags,
//! measured one instruction at a time.
//!
//! # Why this file exists
//!
//! `MXCSR[5:0]` — `IE` invalid, `DE` denormal, `ZE` divide-by-zero, `OE`
//! overflow, `UE` underflow, `PE` inexact — are *outputs* of every SSE and AVX
//! floating-point instruction, and until task 102 remu64 produced none of them:
//! all four assignments to `CpuState::mxcsr` in the engine were restores
//! (`LDMXCSR`, `XRSTOR`, `FXRSTOR`). The differential oracle read `mxcsr` back
//! but compared only `MXCSR_MODE`, the rounding-control field, so the absence
//! was invisible.
//!
//! Before the engine can be made to produce them, somebody has to know what
//! they are. The SDM states the rules; this file states what **this silicon**
//! does with them, because the oracle's reference is the host and not a
//! document. Run it with `--nocapture` to print the table:
//!
//! ```text
//! cargo test -p remu64 --test mxcsr_sticky_probe -- --nocapture
//! ```
//!
//! # What it is careful not to be
//!
//! It is **not** a source of truth the engine may consult. Nothing in
//! `remu64/src/` reads the host's FPU state, and the whole value of this
//! project would go if it did: an engine that asked the host what flags to set
//! would agree with the oracle by construction. Everything the engine computes
//! it computes from the operands and the result, the way
//! `engine::instructions::fp_exceptions` spells out. This file exists so that
//! those derivations can be *checked* against a processor before they are
//! believed, and so the handful of host-specific answers — the exception
//! priority when two apply at once, whether a tiny-but-exact result raises
//! `UE` — are on the record rather than assumed.
//!
//! # The one thing that made it hard to write
//!
//! The flags are sticky, so a measurement is only about the instruction under
//! test if `MXCSR` is loaded immediately before it and stored immediately
//! after. Every probe here does exactly that, and restores the thread's own
//! `MXCSR` afterwards so a probe cannot leak a rounding mode or a flush-to-zero
//! bit into the rest of the test binary.

#![cfg(target_arch = "x86_64")]

use iced_x86::IcedError;
use iced_x86::code_asm::*;
use remu64::memory::MemoryTrait as _;
use remu64::{Engine, EngineMode, Permission, Register};

/// `MXCSR` with every exception masked, round-to-nearest, `FTZ` and `DAZ` off —
/// the same value `differential/state.rs`'s `MXCSR_DEFAULT` installs, and the
/// mode every measurement below is taken in.
const MXCSR_DEFAULT: u32 = 0x1F80;

pub const IE: u32 = 1 << 0;
pub const DE: u32 = 1 << 1;
pub const ZE: u32 = 1 << 2;
pub const OE: u32 = 1 << 3;
pub const UE: u32 = 1 << 4;
pub const PE: u32 = 1 << 5;

/// The six bits, named, for a printed table and a failure message.
fn spell(flags: u32) -> String {
    let mut parts = Vec::new();
    for (bit, name) in [
        (IE, "IE"),
        (DE, "DE"),
        (ZE, "ZE"),
        (OE, "OE"),
        (UE, "UE"),
        (PE, "PE"),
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

/// Build a two-operand probe: load `MXCSR_DEFAULT`, run one instruction, store
/// `MXCSR`, put the thread's own `MXCSR` back.
///
/// The store has to be the very next instruction after the subject, and the
/// load the one before it, or the answer is about the whole function rather
/// than about the instruction — which is why these are macro-generated stubs
/// and not one function taking a mnemonic.
macro_rules! probe2 {
    ($name:ident, $insn:literal, $t:ty) => {
        /// Returns `(sticky flags, result)` for one execution of the
        /// instruction with `MXCSR` freshly cleared.
        pub fn $name(a: $t, b: $t) -> (u32, $t) {
            let inp: u32 = MXCSR_DEFAULT;
            let mut outp: u32 = 0;
            let mut saved: u32 = 0;
            let mut x = a;
            let y = b;
            // SAFETY: the block reads and writes only the three `u32` locals
            // through the pointers it is handed and the two XMM registers the
            // constraints allocate. `stmxcsr`/`ldmxcsr` touch no GPR and no
            // flag, and the thread's own MXCSR is restored before the block
            // ends, so nothing outside it observes the installed mode.
            unsafe {
                std::arch::asm!(
                    "stmxcsr [{save}]",
                    "ldmxcsr [{inp}]",
                    concat!($insn, " {x}, {y}"),
                    "stmxcsr [{out}]",
                    "ldmxcsr [{save}]",
                    save = in(reg) &raw mut saved,
                    inp = in(reg) &raw const inp,
                    out = in(reg) &raw mut outp,
                    x = inout(xmm_reg) x,
                    y = in(xmm_reg) y,
                );
            }
            (outp & 0x3F, x)
        }
    };
}

probe2!(addsd, "addsd", f64);
probe2!(subsd, "subsd", f64);
probe2!(mulsd, "mulsd", f64);
probe2!(divsd, "divsd", f64);
probe2!(sqrtsd, "sqrtsd", f64);
probe2!(addss, "addss", f32);
probe2!(mulss, "mulss", f32);
probe2!(divss, "divss", f32);
probe2!(sqrtss, "sqrtss", f32);

/// A packed probe, for the one rule the scalar forms cannot show: four lanes
/// accumulate into one `MXCSR`.
pub fn addps(a: [f32; 4], b: [f32; 4]) -> (u32, [f32; 4]) {
    let inp: u32 = MXCSR_DEFAULT;
    let mut outp: u32 = 0;
    let mut saved: u32 = 0;
    let mut x = a;
    let y = b;
    // SAFETY: as `probe2`, with the two operands in memory rather than in
    // registers so that four lanes can be handed over; `movups` neither
    // requires alignment nor writes a flag.
    unsafe {
        std::arch::asm!(
            "stmxcsr [{save}]",
            "movups {xr}, [{xp}]",
            "movups {yr}, [{yp}]",
            "ldmxcsr [{inp}]",
            "addps {xr}, {yr}",
            "stmxcsr [{out}]",
            "ldmxcsr [{save}]",
            "movups [{xp}], {xr}",
            save = in(reg) &raw mut saved,
            inp = in(reg) &raw const inp,
            out = in(reg) &raw mut outp,
            xp = in(reg) &raw mut x,
            yp = in(reg) &raw const y,
            xr = out(xmm_reg) _,
            yr = out(xmm_reg) _,
        );
    }
    (outp & 0x3F, x)
}

/// Two instructions under one `MXCSR` load: the stickiness itself.
pub fn two_divsd(a1: f64, b1: f64, a2: f64, b2: f64) -> u32 {
    let inp: u32 = MXCSR_DEFAULT;
    let mut outp: u32 = 0;
    let mut saved: u32 = 0;
    let mut x = a1;
    let y = b1;
    let mut z = a2;
    let w = b2;
    // SAFETY: as `probe2`. Two subjects between the load and the store is the
    // point: what the store reports is the union of what they raised.
    unsafe {
        std::arch::asm!(
            "stmxcsr [{save}]",
            "ldmxcsr [{inp}]",
            "divsd {x}, {y}",
            "divsd {z}, {w}",
            "stmxcsr [{out}]",
            "ldmxcsr [{save}]",
            save = in(reg) &raw mut saved,
            inp = in(reg) &raw const inp,
            out = in(reg) &raw mut outp,
            x = inout(xmm_reg) x,
            y = in(xmm_reg) y,
            z = inout(xmm_reg) z,
            w = in(xmm_reg) w,
        );
    }
    let _ = (x, z);
    outp & 0x3F
}

// ---------------------------------------------------------------------------
// The values the table is built from.
// ---------------------------------------------------------------------------

/// A signalling NaN: exponent all ones, significand MSB **clear**, some other
/// significand bit set so it is not an infinity.
const SNAN64: f64 = f64::from_bits(0x7FF0_0000_0000_0001);
const SNAN32: f32 = f32::from_bits(0x7F80_0001);
/// The largest subnormal double, and the smallest.
const SUB64: f64 = f64::from_bits(0x000F_FFFF_FFFF_FFFF);
const TINY64: f64 = f64::from_bits(1);
const SUB32: f32 = f32::from_bits(0x007F_FFFF);

/// The printed table. Not an assertion — the assertions are below, and each of
/// them is one row of this — but the record the report quotes.
#[test]
fn print_the_host_table() {
    println!("{:36} {:11} result", "op", "flags");
    let rows: Vec<(String, u32, String)> = vec![
        row2("addsd 1.0, 1.0", addsd(1.0, 1.0)),
        row2(
            "addsd 1.0, 2^-60",
            addsd(1.0, f64::from_bits(0x3C30_0000_0000_0000)),
        ),
        row2("addsd inf, -inf", addsd(f64::INFINITY, f64::NEG_INFINITY)),
        row2("addsd snan, 1.0", addsd(SNAN64, 1.0)),
        row2("addsd qnan, 1.0", addsd(f64::NAN, 1.0)),
        row2("addsd sub, 1.0", addsd(SUB64, 1.0)),
        row2("addsd sub, sub", addsd(SUB64, SUB64)),
        row2("addsd snan, sub", addsd(SNAN64, SUB64)),
        row2("addsd qnan, sub", addsd(f64::NAN, SUB64)),
        row2("addsd max, max", addsd(f64::MAX, f64::MAX)),
        row2("subsd 1.0, 1.0", subsd(1.0, 1.0)),
        row2("subsd tiny, 0.0", subsd(TINY64, 0.0)),
        row2("mulsd 0.0, inf", mulsd(0.0, f64::INFINITY)),
        row2("mulsd max, 2.0", mulsd(f64::MAX, 2.0)),
        row2("mulsd min_pos, 0.5", mulsd(f64::MIN_POSITIVE, 0.5)),
        row2("mulsd min_pos, 0.75", mulsd(f64::MIN_POSITIVE, 0.75)),
        row2("mulsd tiny, 0.5", mulsd(TINY64, 0.5)),
        row2("mulsd tiny, 0.0", mulsd(TINY64, 0.0)),
        row2("mulsd sub, 2.0", mulsd(SUB64, 2.0)),
        row2("mulsd 3.0, 5.0", mulsd(3.0, 5.0)),
        row2(
            "mulsd 1+2^-52, 1+2^-52",
            mulsd(1.0 + f64::EPSILON, 1.0 + f64::EPSILON),
        ),
        row2("divsd 1.0, 0.0", divsd(1.0, 0.0)),
        row2("divsd -1.0, 0.0", divsd(-1.0, 0.0)),
        row2("divsd 0.0, 0.0", divsd(0.0, 0.0)),
        row2("divsd inf, inf", divsd(f64::INFINITY, f64::INFINITY)),
        row2("divsd 1.0, 3.0", divsd(1.0, 3.0)),
        row2("divsd 1.0, 4.0", divsd(1.0, 4.0)),
        row2("divsd sub, 2.0", divsd(SUB64, 2.0)),
        row2("divsd 1.0, max", divsd(1.0, f64::MAX)),
        row2("sqrtsd 4.0", sqrtsd(0.0, 4.0)),
        row2("sqrtsd 2.0", sqrtsd(0.0, 2.0)),
        row2("sqrtsd -1.0", sqrtsd(0.0, -1.0)),
        row2("sqrtsd -0.0", sqrtsd(0.0, -0.0)),
        row2("sqrtsd snan", sqrtsd(0.0, SNAN64)),
        row2("sqrtsd sub", sqrtsd(0.0, SUB64)),
        row2("sqrtsd tiny", sqrtsd(0.0, TINY64)),
        row2f32("addss 1.0, 2^-30", addss(1.0, f32::from_bits(0x3080_0000))),
        row2f32("addss snan, 1.0", addss(SNAN32, 1.0)),
        row2f32("mulss max, 2.0", mulss(f32::MAX, 2.0)),
        row2f32("mulss sub, 0.5", mulss(SUB32, 0.5)),
        row2f32("divss 1.0, 3.0", divss(1.0, 3.0)),
        row2f32("sqrtss 2.0", sqrtss(0.0, 2.0)),
    ];
    for (name, flags, result) in &rows {
        println!("{name:36} {:11} {result}", spell(*flags));
    }

    let (packed, _) = addps(
        [1.0, 1.0, 1.0, 1.0],
        [1.0, f32::from_bits(0x3080_0000), 0.0, 0.0],
    );
    println!(
        "{:36} {:11} (lane 1 inexact, lanes 0/2/3 exact)",
        "addps four lanes",
        spell(packed)
    );
    let (packed_ie, _) = addps(
        [f32::INFINITY, 1.0, 1.0, 1.0],
        [f32::NEG_INFINITY, 1.0, 1.0, SUB32],
    );
    println!(
        "{:36} {:11} (lane 0 invalid, lane 3 denormal)",
        "addps mixed lanes",
        spell(packed_ie)
    );

    let sticky = two_divsd(1.0, 0.0, 1.0, 3.0);
    println!(
        "{:36} {:11} (ZE from the first, PE from the second)",
        "divsd;divsd",
        spell(sticky)
    );
}

fn row2(name: &str, (flags, result): (u32, f64)) -> (String, u32, String) {
    (name.to_string(), flags, format!("{result:e}"))
}

fn row2f32(name: &str, (flags, result): (u32, f32)) -> (String, u32, String) {
    (name.to_string(), flags, format!("{result:e}"))
}

// ---------------------------------------------------------------------------
// The rules, each as one assertion, so a host that disagrees says so.
// ---------------------------------------------------------------------------

/// `IE`: a signalling NaN operand, and the invalid operations on operands that
/// are not NaNs.
#[test]
fn invalid_is_raised_where_the_sdm_says_it_is() {
    assert_eq!(
        addsd(SNAN64, 1.0).0,
        IE,
        "a signalling NaN operand is invalid"
    );
    assert_eq!(addsd(1.0, SNAN64).0, IE, "either side of it");
    assert_eq!(addsd(f64::NAN, 1.0).0, 0, "a quiet NaN operand is not");
    assert_eq!(
        addsd(f64::INFINITY, f64::NEG_INFINITY).0,
        IE,
        "inf + -inf is invalid"
    );
    assert_eq!(mulsd(0.0, f64::INFINITY).0, IE, "0 * inf is invalid");
    assert_eq!(divsd(0.0, 0.0).0, IE, "0 / 0 is invalid");
    assert_eq!(
        divsd(f64::INFINITY, f64::INFINITY).0,
        IE,
        "inf / inf is invalid"
    );
    assert_eq!(
        sqrtsd(0.0, -1.0).0,
        IE,
        "the square root of a negative is invalid"
    );
    assert_eq!(
        sqrtsd(0.0, -0.0).0,
        0,
        "but not of negative zero, whose root is itself"
    );
}

/// `DE`: a subnormal *operand*, whatever happens to the result.
#[test]
fn denormal_is_about_the_operand_and_not_the_result() {
    assert_eq!(
        addsd(SUB64, SUB64).0,
        DE,
        "two subnormals, an exact subnormal sum"
    );
    assert_eq!(
        addsd(SUB64, 1.0).0,
        DE | PE,
        "a subnormal operand and an inexact normal result"
    );
    assert_eq!(
        mulsd(f64::MIN_POSITIVE, 0.5).0,
        0,
        "a subnormal *result* from normal operands raises no DE"
    );
}

/// The priority question the SDM answers and a derivation cannot guess: when an
/// operand is a signalling NaN **and** another is subnormal, which flags come
/// back.
#[test]
fn invalid_suppresses_the_denormal_report() {
    let both = addsd(SNAN64, SUB64).0;
    assert_eq!(
        both, IE,
        "measured: a signalling NaN operand raises IE alone; the denormal operand alongside it is not reported, because the SDM's priority list resolves the invalid-operation exception before the denormal-operand one and the operation does not proceed past it"
    );
    let quiet = addsd(f64::NAN, SUB64).0;
    assert_eq!(
        quiet, 0,
        "measured: a *quiet* NaN operand suppresses the denormal report too - the NaN is propagated and no arithmetic is performed on the subnormal"
    );
}

/// `ZE`: a finite non-zero over a zero, and nothing else.
#[test]
fn divide_by_zero_is_the_finite_nonzero_case_only() {
    assert_eq!(divsd(1.0, 0.0).0, ZE);
    assert_eq!(divsd(-1.0, 0.0).0, ZE);
    assert_eq!(
        divsd(0.0, 0.0).0,
        IE,
        "zero over zero is invalid, not a divide by zero"
    );
    assert_eq!(
        divsd(f64::INFINITY, 0.0).0,
        0,
        "an infinity over zero is already an infinity and raises nothing"
    );
}

/// **The rule the derivation got wrong.** A subnormal numerator over a zero
/// divisor reports `ZE` and *not* `DE`.
///
/// This test exists because the engine's first draft said `DE | ZE` — the SDM's
/// exception-priority list puts the denormal-operand exception *above* the
/// divide-by-zero one, so a reading of the list alone says both apply — and the
/// differential oracle found it on the third draw of `DIVPS`, then on `DIVSS`,
/// `DIVSD`, `DIVPD`, `VDIVPS`, `VDIVPD` and the EVEX `VDIVSS` in the same run.
/// The host is the authority and the host says `ZE` alone: a division by zero
/// does not perform the division, so the denormal operand is never examined,
/// exactly as a NaN operand's presence suppresses it.
///
/// A *denormal divisor*, which is not zero, is a different question and is
/// measured beside it.
#[test]
fn a_divide_by_zero_does_not_also_report_a_denormal_numerator() {
    assert_eq!(
        divsd(SUB64, 0.0).0,
        ZE,
        "a subnormal over zero: the divide-by-zero is reported and the denormal operand is not"
    );
    assert_eq!(
        divsd(TINY64, 0.0).0,
        ZE,
        "and at the other end of the subnormal range"
    );
    assert_eq!(
        divsd(1.0, SUB64).0,
        DE | PE,
        "a subnormal *divisor* is examined, because the division does happen - the quotient is a shade under 2^1022 and so does not overflow, but it is inexact"
    );
    assert_eq!(
        divsd(SUB64, SUB64).0,
        DE,
        "both subnormal divides exactly to 1.0, and reports only the operands"
    );
    assert_eq!(
        divss(SUB32, 0.0).0,
        ZE,
        "the same at single precision, which is where the oracle found it first"
    );
}

/// `OE` and `UE`, masked, and the `PE` that rides along with each.
#[test]
fn overflow_and_underflow_carry_the_inexact_flag_with_them() {
    assert_eq!(
        mulsd(f64::MAX, 2.0).0,
        OE | PE,
        "a masked overflow is also inexact"
    );
    assert_eq!(addsd(f64::MAX, f64::MAX).0, OE | PE);
    assert_eq!(
        mulsd(TINY64, 0.5).0,
        DE | UE | PE,
        "a masked underflow that loses bits is also inexact - and DE besides, because the operand that made it tiny was itself subnormal. The first draft of this line asserted UE|PE and the host said otherwise, which is the whole reason the probe is written before the engine."
    );
    assert_eq!(
        mulsd(f64::MIN_POSITIVE, 0.5).0,
        0,
        "measured: a tiny result that is *exact* raises neither UE nor PE - the masked underflow response sets UE 'only when the result is both tiny and inexact'"
    );
    assert_eq!(
        mulsd(f64::MIN_POSITIVE, 0.75).0,
        0,
        "measured: three quarters of the smallest normal is 3 * 2^-1024, which the subnormal grid holds exactly - so it is tiny and still raises nothing. This line asserted UE|PE on the first draft; the arithmetic that said so was done in a head rather than on the host."
    );
    assert_eq!(
        divsd(1.0, f64::MAX).0,
        UE | PE,
        "a tiny inexact result from two *normal* operands, which is the underflow that is not also a denormal-operand report"
    );
    assert_eq!(
        mulsd(TINY64, 0.0).0,
        DE,
        "an exact zero product is not tiny, whatever the operands were - so DE for the subnormal operand and nothing else"
    );
}

/// `PE`: the common one, and the one easiest to get subtly wrong.
#[test]
fn inexact_is_exactly_the_unrepresentable_result() {
    assert_eq!(addsd(1.0, 1.0).0, 0);
    assert_eq!(mulsd(3.0, 5.0).0, 0);
    assert_eq!(
        divsd(1.0, 4.0).0,
        0,
        "a power-of-two divisor divides exactly"
    );
    assert_eq!(divsd(1.0, 3.0).0, PE);
    assert_eq!(sqrtsd(0.0, 4.0).0, 0, "a perfect square roots exactly");
    assert_eq!(sqrtsd(0.0, 2.0).0, PE);
    assert_eq!(
        addsd(1.0, f64::from_bits(0x3C30_0000_0000_0000)).0,
        PE,
        "2^-60 falls off the bottom of 1.0"
    );
    assert_eq!(
        mulsd(1.0 + f64::EPSILON, 1.0 + f64::EPSILON).0,
        PE,
        "the low bit of the 106-bit product does not fit in 53"
    );
    assert_eq!(
        divsd(SUB64, 2.0).0,
        DE | UE | PE,
        "a subnormal halved loses its low bit"
    );
    assert_eq!(
        subsd(TINY64, 0.0).0,
        DE,
        "a subnormal operand, an exact subnormal difference"
    );
}

/// The same rules at single precision, because the format's width is the only
/// thing that changes and a derivation that hard-coded 53 would pass every test
/// above.
#[test]
fn single_precision_answers_the_same_way_at_its_own_width() {
    assert_eq!(addss(SNAN32, 1.0).0, IE);
    assert_eq!(mulss(f32::MAX, 2.0).0, OE | PE);
    assert_eq!(mulss(SUB32, 0.5).0, DE | UE | PE);
    assert_eq!(divss(1.0, 3.0).0, PE);
    assert_eq!(sqrtss(0.0, 2.0).0, PE);
    assert_eq!(
        addss(1.0, f32::from_bits(0x3080_0000)).0,
        PE,
        "2^-30 falls off the bottom of a single-precision 1.0"
    );
    assert_eq!(
        addss(1.0, f32::from_bits(0x3400_0000)).0,
        0,
        "2^-23 is the last bit that fits, so it is exact"
    );
}

/// The lane-accumulation rule: one `MXCSR` for four lanes, OR-ed.
#[test]
fn a_packed_operation_accumulates_its_lanes() {
    let (exact, _) = addps([1.0, 1.0, 1.0, 1.0], [1.0, 1.0, 1.0, 1.0]);
    assert_eq!(exact, 0, "four exact lanes raise nothing");
    let (one_inexact, _) = addps(
        [1.0, 1.0, 1.0, 1.0],
        [1.0, f32::from_bits(0x3080_0000), 1.0, 1.0],
    );
    assert_eq!(one_inexact, PE, "one inexact lane out of four is enough");
    let (mixed, _) = addps(
        [f32::INFINITY, 1.0, 1.0, 1.0],
        [f32::NEG_INFINITY, 1.0, 1.0, SUB32],
    );
    assert_eq!(
        mixed,
        IE | DE | PE,
        "different lanes may raise different flags, and the register holds the union - IE from lane 0's inf + -inf, and DE *and* PE together from lane 3, whose subnormal addend is both a denormal operand and a bit that does not survive being added to 1.0. The first draft asserted IE|DE and forgot the second half of what lane 3 does."
    );
}

/// Sticky: what the store reports is everything raised since the load, not the
/// last instruction's answer.
#[test]
fn the_flags_are_sticky_across_instructions() {
    assert_eq!(
        two_divsd(1.0, 0.0, 1.0, 3.0),
        ZE | PE,
        "a divide by zero followed by an inexact divide reports both"
    );
    assert_eq!(
        two_divsd(1.0, 3.0, 1.0, 4.0),
        PE,
        "and an exact divide after an inexact one does not clear anything"
    );
}

// ---------------------------------------------------------------------------
// The engine against the measurement.
// ---------------------------------------------------------------------------
//
// The differential oracle already compares the two over hundreds of thousands
// of drawn operands, which is the real check. What this adds is the *named*
// edge cases: a drawn operand pair is a signalling NaN about one time in a few
// hundred and a tiny-but-exact product essentially never, so a rule can be
// wrong in a way the fuzzer is unlikely to reach and this table is where it is
// pinned by hand. Every row runs the same instruction twice — once on the
// silicon through the probes above, once through remu64 — and compares what
// each put in MXCSR.

/// Run one scalar double-precision instruction through remu64 and return the
/// sticky flags it raised.
fn engine_flags_sd(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    a: f64,
    b: f64,
) -> u32 {
    engine_flags(build, a.to_bits() as u128, b.to_bits() as u128)
}

/// The single-precision form of [`engine_flags_sd`].
fn engine_flags_ss(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    a: f32,
    b: f32,
) -> u32 {
    engine_flags(build, a.to_bits() as u128, b.to_bits() as u128)
}

fn engine_flags(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    xmm0_in: u128,
    xmm1_in: u128,
) -> u32 {
    const CODE: u64 = 0x1000;
    let mut engine: Engine<remu64::OwnedMemory> = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE, 0x1000, Permission::ALL)
        .expect("map the code page");
    let mut a = CodeAssembler::new(64).expect("assembler init");
    build(&mut a).expect("assemble");
    let code = a.assemble(CODE).expect("encode");
    engine.memory.write(CODE, &code).expect("write the code");
    engine.xmm_write(Register::XMM0, xmm0_in);
    engine.xmm_write(Register::XMM1, xmm1_in);
    // The same MXCSR the probes install, and clear of sticky bits, so what
    // comes back is this instruction's answer rather than the engine's history.
    engine.cpu.mxcsr = MXCSR_DEFAULT;
    engine
        .emu_start(CODE, CODE + code.len() as u64, 0, 16)
        .expect("run the blob");
    engine.cpu.mxcsr & 0x3F
}

/// Every named edge case, on the silicon and in the engine, side by side.
#[test]
fn the_engine_raises_what_this_processor_raises() {
    let sub = SUB64;
    let eps = 1.0 + f64::EPSILON;
    let p30 = f32::from_bits(0x3080_0000);
    let p23 = f32::from_bits(0x3400_0000);
    let rows: Vec<(&str, u32, u32)> = vec![
        (
            "addsd 1,1",
            addsd(1.0, 1.0).0,
            engine_flags_sd(|a| a.addsd(xmm0, xmm1), 1.0, 1.0),
        ),
        (
            "addsd snan,1",
            addsd(SNAN64, 1.0).0,
            engine_flags_sd(|a| a.addsd(xmm0, xmm1), SNAN64, 1.0),
        ),
        (
            "addsd qnan,sub",
            addsd(f64::NAN, sub).0,
            engine_flags_sd(|a| a.addsd(xmm0, xmm1), f64::NAN, sub),
        ),
        (
            "addsd snan,sub",
            addsd(SNAN64, sub).0,
            engine_flags_sd(|a| a.addsd(xmm0, xmm1), SNAN64, sub),
        ),
        (
            "addsd inf,-inf",
            addsd(f64::INFINITY, f64::NEG_INFINITY).0,
            engine_flags_sd(|a| a.addsd(xmm0, xmm1), f64::INFINITY, f64::NEG_INFINITY),
        ),
        (
            "addsd sub,sub",
            addsd(sub, sub).0,
            engine_flags_sd(|a| a.addsd(xmm0, xmm1), sub, sub),
        ),
        (
            "addsd max,max",
            addsd(f64::MAX, f64::MAX).0,
            engine_flags_sd(|a| a.addsd(xmm0, xmm1), f64::MAX, f64::MAX),
        ),
        (
            "subsd tiny,0",
            subsd(TINY64, 0.0).0,
            engine_flags_sd(|a| a.subsd(xmm0, xmm1), TINY64, 0.0),
        ),
        (
            "mulsd 0,inf",
            mulsd(0.0, f64::INFINITY).0,
            engine_flags_sd(|a| a.mulsd(xmm0, xmm1), 0.0, f64::INFINITY),
        ),
        (
            "mulsd max,2",
            mulsd(f64::MAX, 2.0).0,
            engine_flags_sd(|a| a.mulsd(xmm0, xmm1), f64::MAX, 2.0),
        ),
        (
            "mulsd minpos,0.5",
            mulsd(f64::MIN_POSITIVE, 0.5).0,
            engine_flags_sd(|a| a.mulsd(xmm0, xmm1), f64::MIN_POSITIVE, 0.5),
        ),
        (
            "mulsd minpos,0.75",
            mulsd(f64::MIN_POSITIVE, 0.75).0,
            engine_flags_sd(|a| a.mulsd(xmm0, xmm1), f64::MIN_POSITIVE, 0.75),
        ),
        (
            "mulsd tiny,0.5",
            mulsd(TINY64, 0.5).0,
            engine_flags_sd(|a| a.mulsd(xmm0, xmm1), TINY64, 0.5),
        ),
        (
            "mulsd tiny,0",
            mulsd(TINY64, 0.0).0,
            engine_flags_sd(|a| a.mulsd(xmm0, xmm1), TINY64, 0.0),
        ),
        (
            "mulsd eps,eps",
            mulsd(eps, eps).0,
            engine_flags_sd(|a| a.mulsd(xmm0, xmm1), eps, eps),
        ),
        (
            "divsd 1,0",
            divsd(1.0, 0.0).0,
            engine_flags_sd(|a| a.divsd(xmm0, xmm1), 1.0, 0.0),
        ),
        (
            "divsd sub,0",
            divsd(sub, 0.0).0,
            engine_flags_sd(|a| a.divsd(xmm0, xmm1), sub, 0.0),
        ),
        (
            "divsd 0,0",
            divsd(0.0, 0.0).0,
            engine_flags_sd(|a| a.divsd(xmm0, xmm1), 0.0, 0.0),
        ),
        (
            "divsd inf,0",
            divsd(f64::INFINITY, 0.0).0,
            engine_flags_sd(|a| a.divsd(xmm0, xmm1), f64::INFINITY, 0.0),
        ),
        (
            "divsd 1,3",
            divsd(1.0, 3.0).0,
            engine_flags_sd(|a| a.divsd(xmm0, xmm1), 1.0, 3.0),
        ),
        (
            "divsd 1,4",
            divsd(1.0, 4.0).0,
            engine_flags_sd(|a| a.divsd(xmm0, xmm1), 1.0, 4.0),
        ),
        (
            "divsd 1,sub",
            divsd(1.0, sub).0,
            engine_flags_sd(|a| a.divsd(xmm0, xmm1), 1.0, sub),
        ),
        (
            "divsd 1,max",
            divsd(1.0, f64::MAX).0,
            engine_flags_sd(|a| a.divsd(xmm0, xmm1), 1.0, f64::MAX),
        ),
        (
            "sqrtsd 4",
            sqrtsd(0.0, 4.0).0,
            engine_flags_sd(|a| a.sqrtsd(xmm0, xmm1), 0.0, 4.0),
        ),
        (
            "sqrtsd 2",
            sqrtsd(0.0, 2.0).0,
            engine_flags_sd(|a| a.sqrtsd(xmm0, xmm1), 0.0, 2.0),
        ),
        (
            "sqrtsd -1",
            sqrtsd(0.0, -1.0).0,
            engine_flags_sd(|a| a.sqrtsd(xmm0, xmm1), 0.0, -1.0),
        ),
        (
            "sqrtsd -0",
            sqrtsd(0.0, -0.0).0,
            engine_flags_sd(|a| a.sqrtsd(xmm0, xmm1), 0.0, -0.0),
        ),
        (
            "sqrtsd sub",
            sqrtsd(0.0, sub).0,
            engine_flags_sd(|a| a.sqrtsd(xmm0, xmm1), 0.0, sub),
        ),
        (
            "sqrtsd tiny",
            sqrtsd(0.0, TINY64).0,
            engine_flags_sd(|a| a.sqrtsd(xmm0, xmm1), 0.0, TINY64),
        ),
        (
            "addss 1,2^-30",
            addss(1.0, p30).0,
            engine_flags_ss(|a| a.addss(xmm0, xmm1), 1.0, p30),
        ),
        (
            "addss 1,2^-23",
            addss(1.0, p23).0,
            engine_flags_ss(|a| a.addss(xmm0, xmm1), 1.0, p23),
        ),
        (
            "mulss max,2",
            mulss(f32::MAX, 2.0).0,
            engine_flags_ss(|a| a.mulss(xmm0, xmm1), f32::MAX, 2.0),
        ),
        (
            "mulss sub,0.5",
            mulss(SUB32, 0.5).0,
            engine_flags_ss(|a| a.mulss(xmm0, xmm1), SUB32, 0.5),
        ),
        (
            "divss 1,3",
            divss(1.0, 3.0).0,
            engine_flags_ss(|a| a.divss(xmm0, xmm1), 1.0, 3.0),
        ),
        (
            "sqrtss 2",
            sqrtss(0.0, 2.0).0,
            engine_flags_ss(|a| a.sqrtss(xmm0, xmm1), 0.0, 2.0),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, host, emulated) in &rows {
        if host != emulated {
            wrong.push(format!(
                "{name}: this processor raised {}, remu64 raised {}",
                spell(*host),
                spell(*emulated)
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} named edge cases disagree with the silicon, and the silicon is not the one that can change: {}",
        wrong.len(),
        rows.len(),
        wrong.join("; ")
    );
}

/// The lane-accumulation rule, end to end: four lanes of `ADDPS`, one `MXCSR`.
#[test]
fn the_engine_accumulates_a_packed_operations_lanes() {
    let a = [f32::INFINITY, 1.0, 1.0, 1.0];
    let b = [f32::NEG_INFINITY, 1.0, 1.0, SUB32];
    let (host, _) = addps(a, b);
    let pack = |v: [f32; 4]| {
        v.iter().enumerate().fold(0u128, |acc, (i, x)| {
            acc | ((x.to_bits() as u128) << (32 * i))
        })
    };
    let emulated = engine_flags(|asm| asm.addps(xmm0, xmm1), pack(a), pack(b));
    assert_eq!(
        spell(emulated),
        spell(host),
        "one MXCSR holds the union of what four lanes raised"
    );
}
