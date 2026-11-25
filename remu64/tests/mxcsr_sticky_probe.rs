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
//! # What task 103 added
//!
//! Task 102 measured the five arithmetic operations and left three families
//! recorded in `differential/mxcsr_sticky.rs` as unfinished rather than hard.
//! The second half of this file is their table: the conversions in all three
//! directions, the SSE3 horizontal and alternating forms, and `MIN`/`MAX`. It
//! needed three more probe macros because those families span every operand
//! shape — xmm to xmm, xmm to a general-purpose register, and back — and
//! because a conversion changes width, so there is no one Rust type an
//! `inout(xmm_reg)` could carry for both ends of a `cvtsd2ss`.
//!
//! Four of its rows changed the code: float-to-integer raises no denormal
//! exception at all; its invalid **replaces** inexact rather than accompanying
//! it; a double that is exactly a subnormal single narrows with no flag; and
//! `MIN`/`MAX` do raise the denormal exception, which their registry entry did
//! not say.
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

// ---------------------------------------------------------------------------
// Task 103: the three families task 102 recorded as unfinished rather than
// hard - the conversions, the SSE3 horizontal/alternating forms, and MIN/MAX.
//
// Everything below is measured the same way as above: `MXCSR` loaded
// immediately before the subject and stored immediately after it, and the
// thread's own `MXCSR` put back. The three macros differ only in where the
// operands live, because these families span every combination - xmm to xmm,
// xmm to a general-purpose register, and a general-purpose register to xmm.
// ---------------------------------------------------------------------------

/// A 128-bit probe whose subject names `xmm0` and `xmm1` literally.
///
/// The operands come from memory rather than from register constraints because
/// the conversions change width: `cvtsd2ss` reads 64 bits and writes 32, so
/// there is no single Rust type an `inout(xmm_reg)` could carry, and the upper
/// bits of a narrowed result are part of what is being measured.
macro_rules! probe128 {
    ($name:ident, $insn:literal) => {
        /// `(sticky flags, xmm0 afterwards)` for one execution with `MXCSR`
        /// freshly cleared.
        pub fn $name(a: [u64; 2], b: [u64; 2]) -> (u32, [u64; 2]) {
            let inp: u32 = MXCSR_DEFAULT;
            let mut outp: u32 = 0;
            let mut saved: u32 = 0;
            let mut x = a;
            let y = b;
            // SAFETY: as `probe2`. The block reads and writes only the locals
            // through the pointers it is handed, clobbers xmm0 and xmm1 which
            // it declares, and restores the thread's own MXCSR before it ends.
            // `movups` needs no alignment.
            unsafe {
                std::arch::asm!(
                    "stmxcsr [{save}]",
                    "movups xmm0, [{xp}]",
                    "movups xmm1, [{yp}]",
                    "ldmxcsr [{inp}]",
                    $insn,
                    "stmxcsr [{out}]",
                    "ldmxcsr [{save}]",
                    "movups [{xp}], xmm0",
                    save = in(reg) &raw mut saved,
                    inp = in(reg) &raw const inp,
                    out = in(reg) &raw mut outp,
                    xp = in(reg) &raw mut x,
                    yp = in(reg) &raw const y,
                    out("xmm0") _,
                    out("xmm1") _,
                );
            }
            (outp & 0x3F, x)
        }
    };
}

/// A probe whose subject converts `xmm1` into `rax` (or `eax`).
macro_rules! probe_to_gpr {
    ($name:ident, $insn:literal) => {
        /// `(sticky flags, rax afterwards)`.
        pub fn $name(a: [u64; 2]) -> (u32, u64) {
            let inp: u32 = MXCSR_DEFAULT;
            let mut outp: u32 = 0;
            let mut saved: u32 = 0;
            let x = a;
            let res: u64;
            // SAFETY: as `probe128`, with rax declared as an output so the
            // compiler does not expect to find anything of its own there.
            unsafe {
                std::arch::asm!(
                    "stmxcsr [{save}]",
                    "movups xmm1, [{xp}]",
                    "ldmxcsr [{inp}]",
                    $insn,
                    "stmxcsr [{out}]",
                    "ldmxcsr [{save}]",
                    save = in(reg) &raw mut saved,
                    inp = in(reg) &raw const inp,
                    out = in(reg) &raw mut outp,
                    xp = in(reg) &raw const x,
                    out("xmm1") _,
                    // `out` rather than `lateout`: the subject writes rax in the
                    // middle of the block, so rax must not also be carrying one
                    // of the pointer operands. Written as `lateout` the compiler
                    // is free to put `{xp}` there, and the first version of this
                    // probe crashed with an access violation for exactly that.
                    out("rax") res,
                );
            }
            (outp & 0x3F, res)
        }
    };
}

/// A probe whose subject converts `rax` into `xmm0`.
macro_rules! probe_from_gpr {
    ($name:ident, $insn:literal) => {
        /// `(sticky flags, xmm0 afterwards)`.
        pub fn $name(int: u64) -> (u32, [u64; 2]) {
            let inp: u32 = MXCSR_DEFAULT;
            let mut outp: u32 = 0;
            let mut saved: u32 = 0;
            let mut x = [0u64; 2];
            // SAFETY: as `probe128`.
            unsafe {
                std::arch::asm!(
                    "stmxcsr [{save}]",
                    "pxor xmm0, xmm0",
                    "ldmxcsr [{inp}]",
                    $insn,
                    "stmxcsr [{out}]",
                    "ldmxcsr [{save}]",
                    "movups [{xp}], xmm0",
                    save = in(reg) &raw mut saved,
                    inp = in(reg) &raw const inp,
                    out = in(reg) &raw mut outp,
                    xp = in(reg) &raw mut x,
                    out("xmm0") _,
                    in("rax") int,
                );
            }
            (outp & 0x3F, x)
        }
    };
}

probe128!(minsd_p, "minsd xmm0, xmm1");
probe128!(maxsd_p, "maxsd xmm0, xmm1");
probe128!(minss_p, "minss xmm0, xmm1");
probe128!(maxss_p, "maxss xmm0, xmm1");
probe128!(minps_p, "minps xmm0, xmm1");
probe128!(haddps_p, "haddps xmm0, xmm1");
probe128!(haddpd_p, "haddpd xmm0, xmm1");
probe128!(hsubps_p, "hsubps xmm0, xmm1");
probe128!(hsubpd_p, "hsubpd xmm0, xmm1");
probe128!(addsubps_p, "addsubps xmm0, xmm1");
probe128!(addsubpd_p, "addsubpd xmm0, xmm1");
probe128!(cvtss2sd_p, "cvtss2sd xmm0, xmm1");
probe128!(cvtsd2ss_p, "cvtsd2ss xmm0, xmm1");
probe128!(cvtps2pd_p, "cvtps2pd xmm0, xmm1");
probe128!(cvtpd2ps_p, "cvtpd2ps xmm0, xmm1");
probe128!(cvtdq2ps_p, "cvtdq2ps xmm0, xmm1");
probe128!(cvtdq2pd_p, "cvtdq2pd xmm0, xmm1");
probe128!(cvtps2dq_p, "cvtps2dq xmm0, xmm1");
probe128!(cvttps2dq_p, "cvttps2dq xmm0, xmm1");
probe128!(cvtpd2dq_p, "cvtpd2dq xmm0, xmm1");
probe128!(cvttpd2dq_p, "cvttpd2dq xmm0, xmm1");
probe_to_gpr!(cvtsd2si64_p, "cvtsd2si rax, xmm1");
probe_to_gpr!(cvttsd2si64_p, "cvttsd2si rax, xmm1");
probe_to_gpr!(cvtsd2si32_p, "cvtsd2si eax, xmm1");
probe_to_gpr!(cvttsd2si32_p, "cvttsd2si eax, xmm1");
probe_to_gpr!(cvtss2si32_p, "cvtss2si eax, xmm1");
probe_to_gpr!(cvttss2si32_p, "cvttss2si eax, xmm1");
probe_from_gpr!(cvtsi2sd64_p, "cvtsi2sd xmm0, rax");
probe_from_gpr!(cvtsi2ss64_p, "cvtsi2ss xmm0, rax");
probe_from_gpr!(cvtsi2sd32_p, "cvtsi2sd xmm0, eax");
probe_from_gpr!(cvtsi2ss32_p, "cvtsi2ss xmm0, eax");

/// A 128-bit operand holding two doubles.
fn d2(lo: f64, hi: f64) -> [u64; 2] {
    [lo.to_bits(), hi.to_bits()]
}

/// A 128-bit operand holding four singles.
fn s4(v: [f32; 4]) -> [u64; 2] {
    [
        u64::from(v[0].to_bits()) | (u64::from(v[1].to_bits()) << 32),
        u64::from(v[2].to_bits()) | (u64::from(v[3].to_bits()) << 32),
    ]
}

/// A 128-bit operand holding four signed doublewords.
fn i4(v: [i32; 4]) -> [u64; 2] {
    [
        u64::from(v[0] as u32) | (u64::from(v[1] as u32) << 32),
        u64::from(v[2] as u32) | (u64::from(v[3] as u32) << 32),
    ]
}

/// `2^-140`: a double a **single** can hold exactly, as a subnormal. Narrowing
/// it is tiny and exact, which is the case that separates "the result came out
/// subnormal" from "the result underflowed".
const F32_SUBNORMAL_EXACT: f64 = f64::from_bits(0x3730_0000_0000_0000);
/// `2^-200`: far below anything a single can represent, so narrowing it is tiny
/// *and* inexact.
const FAR_BELOW_F32: f64 = f64::from_bits(0x3370_0000_0000_0000);
/// `+2^63` and `-2^63`, written as bit patterns because they are exactly the
/// two sides of a 64-bit conversion's range boundary and a decimal literal for
/// either is 19 digits of precision `f64` does not need. `-2^63` is the last
/// value in range; `+2^63` is the first one out of it.
const TWO_POW_63: f64 = f64::from_bits(0x43E0_0000_0000_0000);
const NEG_TWO_POW_63: f64 = f64::from_bits(0xC3E0_0000_0000_0000);

/// The task 103 table: what this processor raises for the conversions, the
/// SSE3 horizontal and alternating forms, and MIN/MAX.
#[test]
fn print_the_task_103_host_table() {
    println!("{:44} {:11} result", "op", "flags");
    let qnan = f64::NAN;
    let qnan32 = f32::NAN;
    let one = 1.0f64;
    let p60 = f64::from_bits(0x3C30_0000_0000_0000);
    let p30 = f32::from_bits(0x3080_0000);
    let mut rows: Vec<(String, u32, String)> = Vec::new();

    macro_rules! r128 {
        ($name:literal, $call:expr) => {{
            let (flags, out) = $call;
            rows.push((
                $name.to_string(),
                flags,
                format!("{:016x}_{:016x}", out[1], out[0]),
            ));
        }};
    }
    macro_rules! rgpr {
        ($name:literal, $call:expr) => {{
            let (flags, out) = $call;
            rows.push(($name.to_string(), flags, format!("{out:#018x}")));
        }};
    }

    // MIN / MAX.
    r128!("minsd 1.0, 2.0", minsd_p(d2(one, 0.0), d2(2.0, 0.0)));
    r128!("minsd qnan, 1.0", minsd_p(d2(qnan, 0.0), d2(one, 0.0)));
    r128!("minsd 1.0, qnan", minsd_p(d2(one, 0.0), d2(qnan, 0.0)));
    r128!("minsd snan, 1.0", minsd_p(d2(SNAN64, 0.0), d2(one, 0.0)));
    r128!("minsd 1.0, snan", minsd_p(d2(one, 0.0), d2(SNAN64, 0.0)));
    r128!("minsd sub, 1.0", minsd_p(d2(SUB64, 0.0), d2(one, 0.0)));
    r128!("minsd 1.0, sub", minsd_p(d2(one, 0.0), d2(SUB64, 0.0)));
    r128!("minsd sub, sub", minsd_p(d2(SUB64, 0.0), d2(SUB64, 0.0)));
    r128!("minsd qnan, sub", minsd_p(d2(qnan, 0.0), d2(SUB64, 0.0)));
    r128!("minsd +0.0, -0.0", minsd_p(d2(0.0, 0.0), d2(-0.0, 0.0)));
    r128!("maxsd qnan, 1.0", maxsd_p(d2(qnan, 0.0), d2(one, 0.0)));
    r128!("maxsd 1.0, qnan", maxsd_p(d2(one, 0.0), d2(qnan, 0.0)));
    r128!("maxsd snan, 1.0", maxsd_p(d2(SNAN64, 0.0), d2(one, 0.0)));
    r128!("maxsd sub, 1.0", maxsd_p(d2(SUB64, 0.0), d2(one, 0.0)));
    r128!(
        "maxsd inf, -inf",
        maxsd_p(d2(f64::INFINITY, 0.0), d2(f64::NEG_INFINITY, 0.0))
    );
    r128!(
        "minss qnan, 1.0",
        minss_p(s4([qnan32, 0.0, 0.0, 0.0]), s4([1.0, 0.0, 0.0, 0.0]))
    );
    r128!(
        "maxss sub, 1.0",
        maxss_p(s4([SUB32, 0.0, 0.0, 0.0]), s4([1.0, 0.0, 0.0, 0.0]))
    );
    r128!(
        "minps [qnan,sub,1,1] [1,1,1,1]",
        minps_p(s4([qnan32, SUB32, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0]))
    );

    // SSE3 horizontal and alternating.
    r128!(
        "haddps [inf,-inf,1,1] [1,1,1,1]",
        haddps_p(
            s4([f32::INFINITY, f32::NEG_INFINITY, 1.0, 1.0]),
            s4([1.0, 1.0, 1.0, 1.0])
        )
    );
    r128!(
        "haddps [1,2^-30,1,1] [1,1,1,1]",
        haddps_p(s4([1.0, p30, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0]))
    );
    r128!(
        "haddps [sub,1,1,1] [1,1,1,1]",
        haddps_p(s4([SUB32, 1.0, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0]))
    );
    r128!(
        "haddpd [1,2^-60] [1,1]",
        haddpd_p(d2(1.0, p60), d2(1.0, 1.0))
    );
    r128!(
        "haddpd [snan,1] [1,1]",
        haddpd_p(d2(SNAN64, 1.0), d2(1.0, 1.0))
    );
    r128!(
        "hsubpd [1,1] [max,-max]",
        hsubpd_p(d2(1.0, 1.0), d2(f64::MAX, -f64::MAX))
    );
    r128!(
        "hsubps [1,2^-30,1,1] [1,1,1,1]",
        hsubps_p(s4([1.0, p30, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0]))
    );
    r128!(
        "addsubpd [1,1] [1,2^-60]",
        addsubpd_p(d2(1.0, 1.0), d2(1.0, p60))
    );
    r128!(
        "addsubpd [inf,1] [inf,1]",
        addsubpd_p(d2(f64::INFINITY, 1.0), d2(f64::INFINITY, 1.0))
    );
    r128!(
        "addsubps [1,1,1,1] [sub,1,1,1]",
        addsubps_p(s4([1.0, 1.0, 1.0, 1.0]), s4([SUB32, 1.0, 1.0, 1.0]))
    );

    // Float to float.
    r128!(
        "cvtss2sd 1.0",
        cvtss2sd_p(d2(0.0, 0.0), s4([1.0, 0.0, 0.0, 0.0]))
    );
    r128!(
        "cvtss2sd snan32",
        cvtss2sd_p(d2(0.0, 0.0), s4([SNAN32, 0.0, 0.0, 0.0]))
    );
    r128!(
        "cvtss2sd qnan32",
        cvtss2sd_p(d2(0.0, 0.0), s4([qnan32, 0.0, 0.0, 0.0]))
    );
    r128!(
        "cvtss2sd sub32",
        cvtss2sd_p(d2(0.0, 0.0), s4([SUB32, 0.0, 0.0, 0.0]))
    );
    r128!(
        "cvtss2sd inf32",
        cvtss2sd_p(d2(0.0, 0.0), s4([f32::INFINITY, 0.0, 0.0, 0.0]))
    );
    r128!("cvtsd2ss 1.0", cvtsd2ss_p(d2(0.0, 0.0), d2(1.0, 0.0)));
    r128!("cvtsd2ss 1/3", cvtsd2ss_p(d2(0.0, 0.0), d2(1.0 / 3.0, 0.0)));
    r128!(
        "cvtsd2ss max64",
        cvtsd2ss_p(d2(0.0, 0.0), d2(f64::MAX, 0.0))
    );
    r128!(
        "cvtsd2ss 2^-140 (exact sub32)",
        cvtsd2ss_p(d2(0.0, 0.0), d2(F32_SUBNORMAL_EXACT, 0.0))
    );
    r128!(
        "cvtsd2ss 2^-200",
        cvtsd2ss_p(d2(0.0, 0.0), d2(FAR_BELOW_F32, 0.0))
    );
    r128!("cvtsd2ss sub64", cvtsd2ss_p(d2(0.0, 0.0), d2(SUB64, 0.0)));
    r128!("cvtsd2ss snan64", cvtsd2ss_p(d2(0.0, 0.0), d2(SNAN64, 0.0)));
    r128!("cvtsd2ss qnan64", cvtsd2ss_p(d2(0.0, 0.0), d2(qnan, 0.0)));
    r128!(
        "cvtsd2ss min_pos64",
        cvtsd2ss_p(d2(0.0, 0.0), d2(f64::MIN_POSITIVE, 0.0))
    );
    r128!(
        "cvtps2pd [sub32,1,-,-]",
        cvtps2pd_p(d2(0.0, 0.0), s4([SUB32, 1.0, 0.0, 0.0]))
    );
    r128!(
        "cvtpd2ps [1/3, max64]",
        cvtpd2ps_p(d2(0.0, 0.0), d2(1.0 / 3.0, f64::MAX))
    );

    // Integer to float.
    r128!("cvtsi2sd 1", cvtsi2sd64_p(1));
    r128!("cvtsi2sd 2^53+1", cvtsi2sd64_p((1u64 << 53) + 1));
    r128!("cvtsi2sd 2^53", cvtsi2sd64_p(1u64 << 53));
    r128!("cvtsi2ss 2^24+1", cvtsi2ss64_p((1u64 << 24) + 1));
    r128!("cvtsi2ss 2^24", cvtsi2ss64_p(1u64 << 24));
    r128!("cvtsi2sd32 -1", cvtsi2sd32_p(u64::from(u32::MAX)));
    r128!("cvtsi2ss32 2^24+1", cvtsi2ss32_p((1u64 << 24) + 1));
    r128!(
        "cvtdq2ps [2^24+1,1,1,1]",
        cvtdq2ps_p(d2(0.0, 0.0), i4([(1 << 24) + 1, 1, 1, 1]))
    );
    r128!(
        "cvtdq2pd [2^24+1,1,-,-]",
        cvtdq2pd_p(d2(0.0, 0.0), i4([(1 << 24) + 1, 1, 0, 0]))
    );

    // Float to integer.
    r128!(
        "cvtps2dq [1.5,2.5,1e30,qnan]",
        cvtps2dq_p(d2(0.0, 0.0), s4([1.5, 2.5, 1e30, qnan32]))
    );
    r128!(
        "cvttps2dq [1.5,2.5,1.0,1.0]",
        cvttps2dq_p(d2(0.0, 0.0), s4([1.5, 2.5, 1.0, 1.0]))
    );
    r128!(
        "cvtps2dq [sub32,1,1,1]",
        cvtps2dq_p(d2(0.0, 0.0), s4([SUB32, 1.0, 1.0, 1.0]))
    );
    r128!(
        "cvtpd2dq [1.5, 1.0]",
        cvtpd2dq_p(d2(0.0, 0.0), d2(1.5, 1.0))
    );
    r128!(
        "cvttpd2dq [1.5, 1e300]",
        cvttpd2dq_p(d2(0.0, 0.0), d2(1.5, 1e300))
    );

    rgpr!("cvtsd2si64 1.0", cvtsd2si64_p(d2(1.0, 0.0)));
    rgpr!("cvtsd2si64 1.5", cvtsd2si64_p(d2(1.5, 0.0)));
    rgpr!("cvtsd2si64 2.5", cvtsd2si64_p(d2(2.5, 0.0)));
    rgpr!("cvttsd2si64 1.5", cvttsd2si64_p(d2(1.5, 0.0)));
    rgpr!("cvttsd2si64 -0.5", cvttsd2si64_p(d2(-0.5, 0.0)));
    rgpr!("cvtsd2si64 qnan", cvtsd2si64_p(d2(qnan, 0.0)));
    rgpr!("cvtsd2si64 snan", cvtsd2si64_p(d2(SNAN64, 0.0)));
    rgpr!("cvtsd2si64 inf", cvtsd2si64_p(d2(f64::INFINITY, 0.0)));
    rgpr!("cvtsd2si64 1e300", cvtsd2si64_p(d2(1e300, 0.0)));
    rgpr!("cvtsd2si64 sub64", cvtsd2si64_p(d2(SUB64, 0.0)));
    rgpr!(
        "cvtsd2si64 -2^63 exactly",
        cvtsd2si64_p(d2(NEG_TWO_POW_63, 0.0))
    );
    rgpr!("cvtsd2si64 2^63 exactly", cvtsd2si64_p(d2(TWO_POW_63, 0.0)));
    rgpr!(
        "cvtsd2si32 2147483647.5",
        cvtsd2si32_p(d2(2147483647.5, 0.0))
    );
    rgpr!(
        "cvtsd2si32 -2147483648.5",
        cvtsd2si32_p(d2(-2147483648.5, 0.0))
    );
    rgpr!(
        "cvttsd2si32 2147483647.5",
        cvttsd2si32_p(d2(2147483647.5, 0.0))
    );
    rgpr!("cvtss2si32 1.5", cvtss2si32_p(s4([1.5, 0.0, 0.0, 0.0])));
    rgpr!("cvtss2si32 sub32", cvtss2si32_p(s4([SUB32, 0.0, 0.0, 0.0])));
    rgpr!("cvttss2si32 1e30", cvttss2si32_p(s4([1e30, 0.0, 0.0, 0.0])));

    for (name, flags, result) in &rows {
        println!("{name:44} {:11} {result}", spell(*flags));
    }
}

/// [`engine_flags`] with a general-purpose source as well, for the two halves
/// of the conversion family whose operand or result is not in a vector
/// register: `CVTSI2SD xmm0, rax` reads one and `CVTSD2SI rax, xmm1` writes
/// one.
fn engine_flags_rax(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    xmm0_in: u128,
    xmm1_in: u128,
    rax_in: u64,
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
    engine.reg_write(Register::RAX, rax_in);
    engine.cpu.mxcsr = MXCSR_DEFAULT;
    engine
        .emu_start(CODE, CODE + code.len() as u64, 0, 16)
        .expect("run the blob");
    engine.cpu.mxcsr & 0x3F
}

/// The two halves of a `[u64; 2]` as one 128-bit vector.
fn wide(v: [u64; 2]) -> u128 {
    u128::from(v[0]) | (u128::from(v[1]) << 64)
}

/// Task 103's families, on the silicon and in the engine, side by side.
///
/// The same shape as [`the_engine_raises_what_this_processor_raises`] and for
/// the same reason: the differential oracle draws hundreds of thousands of
/// operands and is the real check, but a drawn pair is a quiet NaN beside a
/// subnormal, or a double that is exactly a *subnormal single*, essentially
/// never. Those are the inputs the rules are most likely to be wrong about, so
/// they are named here.
#[test]
fn the_engine_raises_what_this_processor_raises_for_the_conversions_and_min_max() {
    let qnan = f64::NAN;
    let qnan32 = f32::NAN;
    let p60 = f64::from_bits(0x3C30_0000_0000_0000);
    // The first row seeds the vector rather than being pushed into an empty one,
    // which is `clippy::vec_init_then_push`'s rule; the rest are pushed because
    // several groups below are generated by a loop over their inputs.
    //
    // MIN and MAX: the family a *quiet* NaN makes invalid.
    let mut rows: Vec<(&str, u32, u32)> = vec![(
        "minsd qnan,1",
        minsd_p(d2(qnan, 0.0), d2(1.0, 0.0)).0,
        engine_flags(
            |a| a.minsd(xmm0, xmm1),
            wide(d2(qnan, 0.0)),
            wide(d2(1.0, 0.0)),
        ),
    )];
    rows.push((
        "maxsd 1,qnan",
        maxsd_p(d2(1.0, 0.0), d2(qnan, 0.0)).0,
        engine_flags(
            |a| a.maxsd(xmm0, xmm1),
            wide(d2(1.0, 0.0)),
            wide(d2(qnan, 0.0)),
        ),
    ));
    rows.push((
        "minsd snan,1",
        minsd_p(d2(SNAN64, 0.0), d2(1.0, 0.0)).0,
        engine_flags(
            |a| a.minsd(xmm0, xmm1),
            wide(d2(SNAN64, 0.0)),
            wide(d2(1.0, 0.0)),
        ),
    ));
    rows.push((
        "minsd sub,1",
        minsd_p(d2(SUB64, 0.0), d2(1.0, 0.0)).0,
        engine_flags(
            |a| a.minsd(xmm0, xmm1),
            wide(d2(SUB64, 0.0)),
            wide(d2(1.0, 0.0)),
        ),
    ));
    rows.push((
        "minsd qnan,sub",
        minsd_p(d2(qnan, 0.0), d2(SUB64, 0.0)).0,
        engine_flags(
            |a| a.minsd(xmm0, xmm1),
            wide(d2(qnan, 0.0)),
            wide(d2(SUB64, 0.0)),
        ),
    ));
    rows.push((
        "maxsd inf,-inf",
        maxsd_p(d2(f64::INFINITY, 0.0), d2(f64::NEG_INFINITY, 0.0)).0,
        engine_flags(
            |a| a.maxsd(xmm0, xmm1),
            wide(d2(f64::INFINITY, 0.0)),
            wide(d2(f64::NEG_INFINITY, 0.0)),
        ),
    ));
    rows.push((
        "minps [qnan,sub,1,1]",
        minps_p(s4([qnan32, SUB32, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0])).0,
        engine_flags(
            |a| a.minps(xmm0, xmm1),
            wide(s4([qnan32, SUB32, 1.0, 1.0])),
            wide(s4([1.0, 1.0, 1.0, 1.0])),
        ),
    ));

    // The SSE3 horizontal and alternating forms.
    rows.push((
        "haddps inf,-inf",
        haddps_p(
            s4([f32::INFINITY, f32::NEG_INFINITY, 1.0, 1.0]),
            s4([1.0, 1.0, 1.0, 1.0]),
        )
        .0,
        engine_flags(
            |a| a.haddps(xmm0, xmm1),
            wide(s4([f32::INFINITY, f32::NEG_INFINITY, 1.0, 1.0])),
            wide(s4([1.0, 1.0, 1.0, 1.0])),
        ),
    ));
    rows.push((
        "haddps sub",
        haddps_p(s4([SUB32, 1.0, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0])).0,
        engine_flags(
            |a| a.haddps(xmm0, xmm1),
            wide(s4([SUB32, 1.0, 1.0, 1.0])),
            wide(s4([1.0, 1.0, 1.0, 1.0])),
        ),
    ));
    rows.push((
        "hsubpd max,-max",
        hsubpd_p(d2(1.0, 1.0), d2(f64::MAX, -f64::MAX)).0,
        engine_flags(
            |a| a.hsubpd(xmm0, xmm1),
            wide(d2(1.0, 1.0)),
            wide(d2(f64::MAX, -f64::MAX)),
        ),
    ));
    rows.push((
        "addsubpd inf,inf",
        addsubpd_p(d2(f64::INFINITY, 1.0), d2(f64::INFINITY, 1.0)).0,
        engine_flags(
            |a| a.addsubpd(xmm0, xmm1),
            wide(d2(f64::INFINITY, 1.0)),
            wide(d2(f64::INFINITY, 1.0)),
        ),
    ));
    rows.push((
        "addsubpd 1,2^-60",
        addsubpd_p(d2(1.0, 1.0), d2(1.0, p60)).0,
        engine_flags(
            |a| a.addsubpd(xmm0, xmm1),
            wide(d2(1.0, 1.0)),
            wide(d2(1.0, p60)),
        ),
    ));

    // Float to float, both directions.
    rows.push((
        "cvtss2sd sub32",
        cvtss2sd_p(d2(0.0, 0.0), s4([SUB32, 0.0, 0.0, 0.0])).0,
        engine_flags(
            |a| a.cvtss2sd(xmm0, xmm1),
            0,
            wide(s4([SUB32, 0.0, 0.0, 0.0])),
        ),
    ));
    rows.push((
        "cvtss2sd snan32",
        cvtss2sd_p(d2(0.0, 0.0), s4([SNAN32, 0.0, 0.0, 0.0])).0,
        engine_flags(
            |a| a.cvtss2sd(xmm0, xmm1),
            0,
            wide(s4([SNAN32, 0.0, 0.0, 0.0])),
        ),
    ));
    rows.push((
        "cvtss2sd qnan32",
        cvtss2sd_p(d2(0.0, 0.0), s4([qnan32, 0.0, 0.0, 0.0])).0,
        engine_flags(
            |a| a.cvtss2sd(xmm0, xmm1),
            0,
            wide(s4([qnan32, 0.0, 0.0, 0.0])),
        ),
    ));
    for (name, source) in [
        ("cvtsd2ss 1/3", 1.0 / 3.0),
        ("cvtsd2ss max64", f64::MAX),
        ("cvtsd2ss 2^-140", F32_SUBNORMAL_EXACT),
        ("cvtsd2ss 2^-200", FAR_BELOW_F32),
        ("cvtsd2ss sub64", SUB64),
        ("cvtsd2ss min_pos64", f64::MIN_POSITIVE),
        ("cvtsd2ss snan64", SNAN64),
    ] {
        rows.push((
            name,
            cvtsd2ss_p(d2(0.0, 0.0), d2(source, 0.0)).0,
            engine_flags(|a| a.cvtsd2ss(xmm0, xmm1), 0, wide(d2(source, 0.0))),
        ));
    }
    rows.push((
        "cvtpd2ps [1/3,max]",
        cvtpd2ps_p(d2(0.0, 0.0), d2(1.0 / 3.0, f64::MAX)).0,
        engine_flags(|a| a.cvtpd2ps(xmm0, xmm1), 0, wide(d2(1.0 / 3.0, f64::MAX))),
    ));

    // Integer to float.
    for (name, int) in [
        ("cvtsi2sd 2^53+1", (1u64 << 53) + 1),
        ("cvtsi2sd 2^53", 1u64 << 53),
    ] {
        rows.push((
            name,
            cvtsi2sd64_p(int).0,
            engine_flags_rax(|a| a.cvtsi2sd(xmm0, rax), 0, 0, int),
        ));
    }
    for (name, int) in [
        ("cvtsi2ss 2^24+1", (1u64 << 24) + 1),
        ("cvtsi2ss 2^24", 1u64 << 24),
    ] {
        rows.push((
            name,
            cvtsi2ss64_p(int).0,
            engine_flags_rax(|a| a.cvtsi2ss(xmm0, rax), 0, 0, int),
        ));
    }
    rows.push((
        "cvtdq2ps [2^24+1,...]",
        cvtdq2ps_p(d2(0.0, 0.0), i4([(1 << 24) + 1, 1, 1, 1])).0,
        engine_flags(
            |a| a.cvtdq2ps(xmm0, xmm1),
            0,
            wide(i4([(1 << 24) + 1, 1, 1, 1])),
        ),
    ));

    // Float to integer: the direction with no DE and an IE that excludes PE.
    for (name, source) in [
        ("cvtsd2si64 1.5", 1.5f64),
        ("cvtsd2si64 2.5", 2.5),
        ("cvtsd2si64 qnan", f64::NAN),
        ("cvtsd2si64 snan", SNAN64),
        ("cvtsd2si64 inf", f64::INFINITY),
        ("cvtsd2si64 sub64", SUB64),
        ("cvtsd2si64 -2^63", NEG_TWO_POW_63),
        ("cvtsd2si64 2^63", TWO_POW_63),
    ] {
        rows.push((
            name,
            cvtsd2si64_p(d2(source, 0.0)).0,
            engine_flags_rax(|a| a.cvtsd2si(rax, xmm1), 0, wide(d2(source, 0.0)), 0),
        ));
    }
    rows.push((
        "cvtsd2si32 2147483647.5",
        cvtsd2si32_p(d2(2147483647.5, 0.0)).0,
        engine_flags_rax(|a| a.cvtsd2si(eax, xmm1), 0, wide(d2(2147483647.5, 0.0)), 0),
    ));
    rows.push((
        "cvttsd2si32 2147483647.5",
        cvttsd2si32_p(d2(2147483647.5, 0.0)).0,
        engine_flags_rax(
            |a| a.cvttsd2si(eax, xmm1),
            0,
            wide(d2(2147483647.5, 0.0)),
            0,
        ),
    ));
    rows.push((
        "cvtss2si32 sub32",
        cvtss2si32_p(s4([SUB32, 0.0, 0.0, 0.0])).0,
        engine_flags_rax(
            |a| a.cvtss2si(eax, xmm1),
            0,
            wide(s4([SUB32, 0.0, 0.0, 0.0])),
            0,
        ),
    ));
    rows.push((
        "cvtps2dq [1.5,2.5,1e30,qnan]",
        cvtps2dq_p(d2(0.0, 0.0), s4([1.5, 2.5, 1e30, qnan32])).0,
        engine_flags(
            |a| a.cvtps2dq(xmm0, xmm1),
            0,
            wide(s4([1.5, 2.5, 1e30, qnan32])),
        ),
    ));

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

// ---------------------------------------------------------------------------
// Task 104: the comparisons, the fused multiply-adds, and ROUND.
//
// Three families whose `MXCSR[5:0]` `differential/mxcsr_sticky.rs` still
// declined to compare, and whose recorded reasons each named something that had
// to be *measured* before it could be derived: a predicate table, a single
// rounding at the end of a fused operation, and an immediate that both
// suppresses a flag and chooses where the rounding mode comes from.
// ---------------------------------------------------------------------------

/// A three-operand 128-bit probe, for the FMA family: `xmm0` is the
/// destination and source 1, `xmm1` source 2, `xmm2` source 3.
macro_rules! probe128_3 {
    ($name:ident, $insn:literal) => {
        /// `(sticky flags, xmm0 afterwards)` for one execution with `MXCSR`
        /// freshly cleared.
        pub fn $name(a: [u64; 2], b: [u64; 2], c: [u64; 2]) -> (u32, [u64; 2]) {
            let inp: u32 = MXCSR_DEFAULT;
            let mut outp: u32 = 0;
            let mut saved: u32 = 0;
            let mut x = a;
            let y = b;
            let z = c;
            // SAFETY: as `probe128`, with a third operand register. The block
            // reads and writes only the locals through the pointers it is
            // handed and clobbers the three XMM registers it declares.
            unsafe {
                std::arch::asm!(
                    "stmxcsr [{save}]",
                    "movups xmm0, [{xp}]",
                    "movups xmm1, [{yp}]",
                    "movups xmm2, [{zp}]",
                    "ldmxcsr [{inp}]",
                    $insn,
                    "stmxcsr [{out}]",
                    "ldmxcsr [{save}]",
                    "movups [{xp}], xmm0",
                    save = in(reg) &raw mut saved,
                    inp = in(reg) &raw const inp,
                    out = in(reg) &raw mut outp,
                    xp = in(reg) &raw mut x,
                    yp = in(reg) &raw const y,
                    zp = in(reg) &raw const z,
                    out("xmm0") _,
                    out("xmm1") _,
                    out("xmm2") _,
                );
            }
            (outp & 0x3F, x)
        }
    };
}

/// [`probe128`] with the installed `MXCSR` chosen by the caller rather than
/// fixed at [`MXCSR_DEFAULT`].
///
/// `ROUND*` is the one family whose flags can depend on the rounding-control
/// field, because `imm8[2]` says to take the mode from there — so measuring it
/// under one `MXCSR` measures half the rule. The exception *masks* stay set in
/// every value passed here; what varies is bits 14:13.
macro_rules! probe_rc {
    ($name:ident, $insn:literal) => {
        /// `(sticky flags, xmm0 afterwards)` for one execution under `mxcsr`.
        pub fn $name(a: [u64; 2], b: [u64; 2], mxcsr: u32) -> (u32, [u64; 2]) {
            let inp: u32 = mxcsr;
            let mut outp: u32 = 0;
            let mut saved: u32 = 0;
            let mut x = a;
            let y = b;
            // SAFETY: as `probe128`.
            unsafe {
                std::arch::asm!(
                    "stmxcsr [{save}]",
                    "movups xmm0, [{xp}]",
                    "movups xmm1, [{yp}]",
                    "ldmxcsr [{inp}]",
                    $insn,
                    "stmxcsr [{out}]",
                    "ldmxcsr [{save}]",
                    "movups [{xp}], xmm0",
                    save = in(reg) &raw mut saved,
                    inp = in(reg) &raw const inp,
                    out = in(reg) &raw mut outp,
                    xp = in(reg) &raw mut x,
                    yp = in(reg) &raw const y,
                    out("xmm0") _,
                    out("xmm1") _,
                );
            }
            (outp & 0x3F, x)
        }
    };
}

probe128!(comiss_p, "comiss xmm0, xmm1");
probe128!(comisd_p, "comisd xmm0, xmm1");
probe128!(ucomiss_p, "ucomiss xmm0, xmm1");
probe128!(ucomisd_p, "ucomisd xmm0, xmm1");
probe128_3!(vfmadd213sd_p, "vfmadd213sd xmm0, xmm1, xmm2");
probe128_3!(vfmadd213ss_p, "vfmadd213ss xmm0, xmm1, xmm2");
probe128_3!(vfmsub213sd_p, "vfmsub213sd xmm0, xmm1, xmm2");
probe128_3!(vfnmadd213sd_p, "vfnmadd213sd xmm0, xmm1, xmm2");
probe128_3!(vfnmsub213sd_p, "vfnmsub213sd xmm0, xmm1, xmm2");
probe128_3!(vfmadd213pd_p, "vfmadd213pd xmm0, xmm1, xmm2");
probe128_3!(vfmaddsub213pd_p, "vfmaddsub213pd xmm0, xmm1, xmm2");
probe128!(cmpps_0, "cmpps xmm0, xmm1, 0");
probe128!(cmpps_1, "cmpps xmm0, xmm1, 1");
probe128!(cmpps_2, "cmpps xmm0, xmm1, 2");
probe128!(cmpps_3, "cmpps xmm0, xmm1, 3");
probe128!(cmpps_4, "cmpps xmm0, xmm1, 4");
probe128!(cmpps_5, "cmpps xmm0, xmm1, 5");
probe128!(cmpps_6, "cmpps xmm0, xmm1, 6");
probe128!(cmpps_7, "cmpps xmm0, xmm1, 7");
probe128!(cmppd_0, "cmppd xmm0, xmm1, 0");
probe128!(cmppd_1, "cmppd xmm0, xmm1, 1");
probe128!(cmppd_2, "cmppd xmm0, xmm1, 2");
probe128!(cmppd_3, "cmppd xmm0, xmm1, 3");
probe128!(cmppd_4, "cmppd xmm0, xmm1, 4");
probe128!(cmppd_5, "cmppd xmm0, xmm1, 5");
probe128!(cmppd_6, "cmppd xmm0, xmm1, 6");
probe128!(cmppd_7, "cmppd xmm0, xmm1, 7");
probe128!(vcmpps_00, "vcmpps xmm0, xmm0, xmm1, 0");
probe128!(vcmpps_01, "vcmpps xmm0, xmm0, xmm1, 1");
probe128!(vcmpps_02, "vcmpps xmm0, xmm0, xmm1, 2");
probe128!(vcmpps_03, "vcmpps xmm0, xmm0, xmm1, 3");
probe128!(vcmpps_04, "vcmpps xmm0, xmm0, xmm1, 4");
probe128!(vcmpps_05, "vcmpps xmm0, xmm0, xmm1, 5");
probe128!(vcmpps_06, "vcmpps xmm0, xmm0, xmm1, 6");
probe128!(vcmpps_07, "vcmpps xmm0, xmm0, xmm1, 7");
probe128!(vcmpps_08, "vcmpps xmm0, xmm0, xmm1, 8");
probe128!(vcmpps_09, "vcmpps xmm0, xmm0, xmm1, 9");
probe128!(vcmpps_10, "vcmpps xmm0, xmm0, xmm1, 10");
probe128!(vcmpps_11, "vcmpps xmm0, xmm0, xmm1, 11");
probe128!(vcmpps_12, "vcmpps xmm0, xmm0, xmm1, 12");
probe128!(vcmpps_13, "vcmpps xmm0, xmm0, xmm1, 13");
probe128!(vcmpps_14, "vcmpps xmm0, xmm0, xmm1, 14");
probe128!(vcmpps_15, "vcmpps xmm0, xmm0, xmm1, 15");
probe128!(vcmpps_16, "vcmpps xmm0, xmm0, xmm1, 16");
probe128!(vcmpps_17, "vcmpps xmm0, xmm0, xmm1, 17");
probe128!(vcmpps_18, "vcmpps xmm0, xmm0, xmm1, 18");
probe128!(vcmpps_19, "vcmpps xmm0, xmm0, xmm1, 19");
probe128!(vcmpps_20, "vcmpps xmm0, xmm0, xmm1, 20");
probe128!(vcmpps_21, "vcmpps xmm0, xmm0, xmm1, 21");
probe128!(vcmpps_22, "vcmpps xmm0, xmm0, xmm1, 22");
probe128!(vcmpps_23, "vcmpps xmm0, xmm0, xmm1, 23");
probe128!(vcmpps_24, "vcmpps xmm0, xmm0, xmm1, 24");
probe128!(vcmpps_25, "vcmpps xmm0, xmm0, xmm1, 25");
probe128!(vcmpps_26, "vcmpps xmm0, xmm0, xmm1, 26");
probe128!(vcmpps_27, "vcmpps xmm0, xmm0, xmm1, 27");
probe128!(vcmpps_28, "vcmpps xmm0, xmm0, xmm1, 28");
probe128!(vcmpps_29, "vcmpps xmm0, xmm0, xmm1, 29");
probe128!(vcmpps_30, "vcmpps xmm0, xmm0, xmm1, 30");
probe128!(vcmpps_31, "vcmpps xmm0, xmm0, xmm1, 31");
probe128!(vcmpsd_00, "vcmpsd xmm0, xmm0, xmm1, 0");
probe128!(vcmpsd_01, "vcmpsd xmm0, xmm0, xmm1, 1");
probe128!(vcmpsd_02, "vcmpsd xmm0, xmm0, xmm1, 2");
probe128!(vcmpsd_03, "vcmpsd xmm0, xmm0, xmm1, 3");
probe128!(vcmpsd_04, "vcmpsd xmm0, xmm0, xmm1, 4");
probe128!(vcmpsd_05, "vcmpsd xmm0, xmm0, xmm1, 5");
probe128!(vcmpsd_06, "vcmpsd xmm0, xmm0, xmm1, 6");
probe128!(vcmpsd_07, "vcmpsd xmm0, xmm0, xmm1, 7");
probe128!(vcmpsd_08, "vcmpsd xmm0, xmm0, xmm1, 8");
probe128!(vcmpsd_09, "vcmpsd xmm0, xmm0, xmm1, 9");
probe128!(vcmpsd_10, "vcmpsd xmm0, xmm0, xmm1, 10");
probe128!(vcmpsd_11, "vcmpsd xmm0, xmm0, xmm1, 11");
probe128!(vcmpsd_12, "vcmpsd xmm0, xmm0, xmm1, 12");
probe128!(vcmpsd_13, "vcmpsd xmm0, xmm0, xmm1, 13");
probe128!(vcmpsd_14, "vcmpsd xmm0, xmm0, xmm1, 14");
probe128!(vcmpsd_15, "vcmpsd xmm0, xmm0, xmm1, 15");
probe128!(vcmpsd_16, "vcmpsd xmm0, xmm0, xmm1, 16");
probe128!(vcmpsd_17, "vcmpsd xmm0, xmm0, xmm1, 17");
probe128!(vcmpsd_18, "vcmpsd xmm0, xmm0, xmm1, 18");
probe128!(vcmpsd_19, "vcmpsd xmm0, xmm0, xmm1, 19");
probe128!(vcmpsd_20, "vcmpsd xmm0, xmm0, xmm1, 20");
probe128!(vcmpsd_21, "vcmpsd xmm0, xmm0, xmm1, 21");
probe128!(vcmpsd_22, "vcmpsd xmm0, xmm0, xmm1, 22");
probe128!(vcmpsd_23, "vcmpsd xmm0, xmm0, xmm1, 23");
probe128!(vcmpsd_24, "vcmpsd xmm0, xmm0, xmm1, 24");
probe128!(vcmpsd_25, "vcmpsd xmm0, xmm0, xmm1, 25");
probe128!(vcmpsd_26, "vcmpsd xmm0, xmm0, xmm1, 26");
probe128!(vcmpsd_27, "vcmpsd xmm0, xmm0, xmm1, 27");
probe128!(vcmpsd_28, "vcmpsd xmm0, xmm0, xmm1, 28");
probe128!(vcmpsd_29, "vcmpsd xmm0, xmm0, xmm1, 29");
probe128!(vcmpsd_30, "vcmpsd xmm0, xmm0, xmm1, 30");
probe128!(vcmpsd_31, "vcmpsd xmm0, xmm0, xmm1, 31");
probe_rc!(roundsd_00, "roundsd xmm0, xmm1, 0");
probe_rc!(roundsd_01, "roundsd xmm0, xmm1, 1");
probe_rc!(roundsd_02, "roundsd xmm0, xmm1, 2");
probe_rc!(roundsd_03, "roundsd xmm0, xmm1, 3");
probe_rc!(roundsd_04, "roundsd xmm0, xmm1, 4");
probe_rc!(roundsd_05, "roundsd xmm0, xmm1, 5");
probe_rc!(roundsd_06, "roundsd xmm0, xmm1, 6");
probe_rc!(roundsd_07, "roundsd xmm0, xmm1, 7");
probe_rc!(roundsd_08, "roundsd xmm0, xmm1, 8");
probe_rc!(roundsd_09, "roundsd xmm0, xmm1, 9");
probe_rc!(roundsd_10, "roundsd xmm0, xmm1, 10");
probe_rc!(roundsd_11, "roundsd xmm0, xmm1, 11");
probe_rc!(roundsd_12, "roundsd xmm0, xmm1, 12");
probe_rc!(roundsd_13, "roundsd xmm0, xmm1, 13");
probe_rc!(roundsd_14, "roundsd xmm0, xmm1, 14");
probe_rc!(roundsd_15, "roundsd xmm0, xmm1, 15");
probe_rc!(roundps_00, "roundps xmm0, xmm1, 0");
probe_rc!(roundps_01, "roundps xmm0, xmm1, 1");
probe_rc!(roundps_02, "roundps xmm0, xmm1, 2");
probe_rc!(roundps_03, "roundps xmm0, xmm1, 3");
probe_rc!(roundps_04, "roundps xmm0, xmm1, 4");
probe_rc!(roundps_05, "roundps xmm0, xmm1, 5");
probe_rc!(roundps_06, "roundps xmm0, xmm1, 6");
probe_rc!(roundps_07, "roundps xmm0, xmm1, 7");
probe_rc!(roundps_08, "roundps xmm0, xmm1, 8");
probe_rc!(roundps_09, "roundps xmm0, xmm1, 9");
probe_rc!(roundps_10, "roundps xmm0, xmm1, 10");
probe_rc!(roundps_11, "roundps xmm0, xmm1, 11");
probe_rc!(roundps_12, "roundps xmm0, xmm1, 12");
probe_rc!(roundps_13, "roundps xmm0, xmm1, 13");
probe_rc!(roundps_14, "roundps xmm0, xmm1, 14");
probe_rc!(roundps_15, "roundps xmm0, xmm1, 15");

/// Every predicate of `VCMPPS`, indexed by its immediate. Thirty-two probes
/// rather than one taking the predicate as an argument, because the immediate
/// is part of the encoding and the whole question here is which of the
/// thirty-two signal on which class of NaN.
type Probe2 = fn([u64; 2], [u64; 2]) -> (u32, [u64; 2]);
/// A probe whose installed `MXCSR` the caller chooses.
type ProbeRc = fn([u64; 2], [u64; 2], u32) -> (u32, [u64; 2]);

static VCMPPS: [Probe2; 32] = [
    vcmpps_00, vcmpps_01, vcmpps_02, vcmpps_03, vcmpps_04, vcmpps_05, vcmpps_06, vcmpps_07,
    vcmpps_08, vcmpps_09, vcmpps_10, vcmpps_11, vcmpps_12, vcmpps_13, vcmpps_14, vcmpps_15,
    vcmpps_16, vcmpps_17, vcmpps_18, vcmpps_19, vcmpps_20, vcmpps_21, vcmpps_22, vcmpps_23,
    vcmpps_24, vcmpps_25, vcmpps_26, vcmpps_27, vcmpps_28, vcmpps_29, vcmpps_30, vcmpps_31,
];
static VCMPSD: [Probe2; 32] = [
    vcmpsd_00, vcmpsd_01, vcmpsd_02, vcmpsd_03, vcmpsd_04, vcmpsd_05, vcmpsd_06, vcmpsd_07,
    vcmpsd_08, vcmpsd_09, vcmpsd_10, vcmpsd_11, vcmpsd_12, vcmpsd_13, vcmpsd_14, vcmpsd_15,
    vcmpsd_16, vcmpsd_17, vcmpsd_18, vcmpsd_19, vcmpsd_20, vcmpsd_21, vcmpsd_22, vcmpsd_23,
    vcmpsd_24, vcmpsd_25, vcmpsd_26, vcmpsd_27, vcmpsd_28, vcmpsd_29, vcmpsd_30, vcmpsd_31,
];
static CMPPS: [Probe2; 8] = [
    cmpps_0, cmpps_1, cmpps_2, cmpps_3, cmpps_4, cmpps_5, cmpps_6, cmpps_7,
];
static CMPPD: [Probe2; 8] = [
    cmppd_0, cmppd_1, cmppd_2, cmppd_3, cmppd_4, cmppd_5, cmppd_6, cmppd_7,
];
static ROUNDSD: [ProbeRc; 16] = [
    roundsd_00, roundsd_01, roundsd_02, roundsd_03, roundsd_04, roundsd_05, roundsd_06, roundsd_07,
    roundsd_08, roundsd_09, roundsd_10, roundsd_11, roundsd_12, roundsd_13, roundsd_14, roundsd_15,
];
static ROUNDPS: [ProbeRc; 16] = [
    roundps_00, roundps_01, roundps_02, roundps_03, roundps_04, roundps_05, roundps_06, roundps_07,
    roundps_08, roundps_09, roundps_10, roundps_11, roundps_12, roundps_13, roundps_14, roundps_15,
];

/// `MXCSR` with the rounding-control field set to each of its four values and
/// everything else as [`MXCSR_DEFAULT`].
const RC_NEAREST: u32 = MXCSR_DEFAULT;
const RC_DOWN: u32 = MXCSR_DEFAULT | 0x2000;
const RC_UP: u32 = MXCSR_DEFAULT | 0x4000;
const RC_ZERO: u32 = MXCSR_DEFAULT | 0x6000;

/// The task 104 table: what this processor raises for the comparisons, the
/// fused multiply-adds, and `ROUND*`.
#[test]
fn print_the_task_104_host_table() {
    println!("{:52} {:11} result", "op", "flags");
    let qnan = f64::NAN;
    let qnan32 = f32::NAN;
    let mut rows: Vec<(String, u32, String)> = Vec::new();

    macro_rules! r {
        ($name:expr, $call:expr) => {{
            let (flags, out) = $call;
            rows.push((
                $name.to_string(),
                flags,
                format!("{:016x}_{:016x}", out[1], out[0]),
            ));
        }};
    }

    // ---- COMIS / UCOMIS: the same operand pairs, four mnemonics.
    for (what, f) in [
        ("comisd", comisd_p as Probe2),
        ("ucomisd", ucomisd_p as Probe2),
    ] {
        r!(format!("{what} 1.0, 2.0"), f(d2(1.0, 0.0), d2(2.0, 0.0)));
        r!(format!("{what} qnan, 1.0"), f(d2(qnan, 0.0), d2(1.0, 0.0)));
        r!(format!("{what} 1.0, qnan"), f(d2(1.0, 0.0), d2(qnan, 0.0)));
        r!(
            format!("{what} snan, 1.0"),
            f(d2(SNAN64, 0.0), d2(1.0, 0.0))
        );
        r!(format!("{what} sub, 1.0"), f(d2(SUB64, 0.0), d2(1.0, 0.0)));
        r!(
            format!("{what} sub, sub"),
            f(d2(SUB64, 0.0), d2(SUB64, 0.0))
        );
        r!(
            format!("{what} qnan, sub"),
            f(d2(qnan, 0.0), d2(SUB64, 0.0))
        );
    }
    for (what, f) in [
        ("comiss", comiss_p as Probe2),
        ("ucomiss", ucomiss_p as Probe2),
    ] {
        r!(
            format!("{what} qnan, 1.0"),
            f(s4([qnan32, 0.0, 0.0, 0.0]), s4([1.0, 0.0, 0.0, 0.0]))
        );
        r!(
            format!("{what} snan, 1.0"),
            f(s4([SNAN32, 0.0, 0.0, 0.0]), s4([1.0, 0.0, 0.0, 0.0]))
        );
        r!(
            format!("{what} sub, 1.0"),
            f(s4([SUB32, 0.0, 0.0, 0.0]), s4([1.0, 0.0, 0.0, 0.0]))
        );
    }

    // ---- The predicate table. Three operand pairs against every predicate: a
    // quiet NaN, a signalling NaN and a subnormal, each beside 1.0.
    for (imm, f) in CMPPD.iter().enumerate() {
        r!(
            format!("cmppd imm={imm} qnan,1.0"),
            f(d2(qnan, 1.0), d2(1.0, 1.0))
        );
        r!(
            format!("cmppd imm={imm} snan,1.0"),
            f(d2(SNAN64, 1.0), d2(1.0, 1.0))
        );
        r!(
            format!("cmppd imm={imm} sub,1.0"),
            f(d2(SUB64, 1.0), d2(1.0, 1.0))
        );
    }
    for (imm, f) in CMPPS.iter().enumerate() {
        r!(
            format!("cmpps imm={imm} qnan,1.0"),
            f(s4([qnan32, 1.0, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0]))
        );
    }
    for (imm, f) in VCMPPS.iter().enumerate() {
        r!(
            format!("vcmpps imm={imm} qnan,1.0"),
            f(s4([qnan32, 1.0, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0]))
        );
        r!(
            format!("vcmpps imm={imm} snan,1.0"),
            f(s4([SNAN32, 1.0, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0]))
        );
        r!(
            format!("vcmpps imm={imm} sub,1.0"),
            f(s4([SUB32, 1.0, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0]))
        );
    }
    for (imm, f) in VCMPSD.iter().enumerate() {
        r!(
            format!("vcmpsd imm={imm} qnan,1.0"),
            f(d2(qnan, 0.0), d2(1.0, 0.0))
        );
        r!(
            format!("vcmpsd imm={imm} sub,1.0"),
            f(d2(SUB64, 0.0), d2(1.0, 0.0))
        );
    }

    // ---- The fused multiply-adds. `vfmadd213sd xmm0, xmm1, xmm2` is
    // `xmm1 * xmm0 + xmm2`, so `fma(a, b, c)` places `a` in xmm1 and `b` in
    // xmm0 and reads as the arithmetic does.
    let eps = f64::from_bits(0x3CB0_0000_0000_0000); // 2^-52
    let p104 = f64::from_bits(0x3970_0000_0000_0000); // 2^-104
    let p60 = f64::from_bits(0x3C30_0000_0000_0000); // 2^-60
    let fma = |a: f64, b: f64, c: f64| vfmadd213sd_p(d2(b, 0.0), d2(a, 0.0), d2(c, 0.0));
    r!("vfmadd213sd 1*1+1", fma(1.0, 1.0, 1.0));
    r!("vfmadd213sd snan*1+1", fma(SNAN64, 1.0, 1.0));
    r!("vfmadd213sd 1*snan+1", fma(1.0, SNAN64, 1.0));
    r!("vfmadd213sd 1*1+snan", fma(1.0, 1.0, SNAN64));
    r!("vfmadd213sd qnan*1+1", fma(qnan, 1.0, 1.0));
    r!("vfmadd213sd 1*1+qnan", fma(1.0, 1.0, qnan));
    r!("vfmadd213sd inf*0+1", fma(f64::INFINITY, 0.0, 1.0));
    r!("vfmadd213sd inf*0+qnan", fma(f64::INFINITY, 0.0, qnan));
    r!("vfmadd213sd inf*0+snan", fma(f64::INFINITY, 0.0, SNAN64));
    r!(
        "vfmadd213sd inf*1+-inf",
        fma(f64::INFINITY, 1.0, f64::NEG_INFINITY)
    );
    r!("vfmadd213sd sub*1+1", fma(SUB64, 1.0, 1.0));
    r!("vfmadd213sd 1*1+sub", fma(1.0, 1.0, SUB64));
    r!("vfmadd213sd qnan*1+sub", fma(qnan, 1.0, SUB64));
    r!("vfmadd213sd sub*1+inf", fma(SUB64, 1.0, f64::INFINITY));
    r!("vfmadd213sd inf*0+sub", fma(f64::INFINITY, 0.0, SUB64));
    r!("vfmadd213sd 1*1+-1", fma(1.0, 1.0, -1.0));
    r!("vfmadd213sd 0*0+-0", fma(0.0, 0.0, -0.0));
    // The case that separates a fused multiply-add from a multiply and then an
    // add: the product is not representable, and the sum of it and the addend
    // is.
    r!(
        "vfmadd213sd (1+e)*(1+e)+-2^-104",
        fma(1.0 + eps, 1.0 + eps, -p104)
    );
    r!("vfmadd213sd (1+e)*(1+e)+0", fma(1.0 + eps, 1.0 + eps, 0.0));
    r!("vfmadd213sd max*2+0", fma(f64::MAX, 2.0, 0.0));
    r!("vfmadd213sd max*2+-max", fma(f64::MAX, 2.0, -f64::MAX));
    r!("vfmadd213sd tiny*tiny+0", fma(TINY64, TINY64, 0.0));
    r!("vfmadd213sd min*0.5+0", fma(f64::MIN_POSITIVE, 0.5, 0.0));
    r!("vfmadd213sd 1*1+2^-60", fma(1.0, 1.0, p60));
    r!(
        "vfmsub213sd 1*1+1",
        vfmsub213sd_p(d2(1.0, 0.0), d2(1.0, 0.0), d2(1.0, 0.0))
    );
    r!(
        "vfnmadd213sd 1*1+1",
        vfnmadd213sd_p(d2(1.0, 0.0), d2(1.0, 0.0), d2(1.0, 0.0))
    );
    r!(
        "vfnmsub213sd 1*1+1",
        vfnmsub213sd_p(d2(1.0, 0.0), d2(1.0, 0.0), d2(1.0, 0.0))
    );
    r!(
        "vfnmadd213sd snan*1+1",
        vfnmadd213sd_p(d2(1.0, 0.0), d2(SNAN64, 0.0), d2(1.0, 0.0))
    );
    r!(
        "vfmadd213ss (1+e)*(1+e)+-2^-46",
        vfmadd213ss_p(
            s4([1.0 + f32::EPSILON, 0.0, 0.0, 0.0]),
            s4([1.0 + f32::EPSILON, 0.0, 0.0, 0.0]),
            s4([-f32::from_bits(0x2880_0000), 0.0, 0.0, 0.0])
        )
    );
    r!(
        "vfmadd213pd [sub,1]*[1,1]+[1,1]",
        vfmadd213pd_p(d2(SUB64, 1.0), d2(1.0, 1.0), d2(1.0, 1.0))
    );
    r!(
        "vfmaddsub213pd 1*1+1",
        vfmaddsub213pd_p(d2(1.0, 1.0), d2(1.0, 1.0), d2(1.0, 1.0))
    );

    // ---- ROUND: every immediate, under every rounding-control field.
    for (rcname, rc) in [
        ("rn", RC_NEAREST),
        ("rd", RC_DOWN),
        ("ru", RC_UP),
        ("rz", RC_ZERO),
    ] {
        for (imm, f) in ROUNDSD.iter().enumerate() {
            r!(
                format!("roundsd imm={imm} {rcname} 1.5"),
                f(d2(0.0, 0.0), d2(1.5, 0.0), rc)
            );
            r!(
                format!("roundsd imm={imm} {rcname} 2.0"),
                f(d2(0.0, 0.0), d2(2.0, 0.0), rc)
            );
            r!(
                format!("roundsd imm={imm} {rcname} -1.5"),
                f(d2(0.0, 0.0), d2(-1.5, 0.0), rc)
            );
        }
    }
    for (imm, f) in ROUNDSD.iter().enumerate() {
        r!(
            format!("roundsd imm={imm} rn snan"),
            f(d2(0.0, 0.0), d2(SNAN64, 0.0), RC_NEAREST)
        );
        r!(
            format!("roundsd imm={imm} rn qnan"),
            f(d2(0.0, 0.0), d2(qnan, 0.0), RC_NEAREST)
        );
        r!(
            format!("roundsd imm={imm} rn sub"),
            f(d2(0.0, 0.0), d2(SUB64, 0.0), RC_NEAREST)
        );
        r!(
            format!("roundsd imm={imm} rn inf"),
            f(d2(0.0, 0.0), d2(f64::INFINITY, 0.0), RC_NEAREST)
        );
    }
    for (imm, f) in ROUNDPS.iter().enumerate() {
        r!(
            format!("roundps imm={imm} rn [1.5,2.0,sub,qnan]"),
            f(
                s4([0.0, 0.0, 0.0, 0.0]),
                s4([1.5, 2.0, SUB32, qnan32]),
                RC_NEAREST
            )
        );
    }

    for (name, flags, result) in &rows {
        println!("{name:52} {:11} {result}", spell(*flags));
    }
}

/// [`engine_flags`] with a third vector operand and a chosen `MXCSR`.
///
/// The FMA family is three-operand, and `ROUND*` is the one family whose
/// rounding mode can come from `MXCSR` rather than from its immediate — so the
/// two things task 104 needed of this helper that task 103's did not have are
/// exactly `xmm2_in` and `mxcsr`.
fn engine_flags_3(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    xmm0_in: u128,
    xmm1_in: u128,
    xmm2_in: u128,
    mxcsr: u32,
) -> u32 {
    engine_state_3(build, xmm0_in, xmm1_in, xmm2_in, mxcsr).0 & 0x3F
}

fn engine_state_3(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    xmm0_in: u128,
    xmm1_in: u128,
    xmm2_in: u128,
    mxcsr: u32,
) -> (u32, u128) {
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
    engine.xmm_write(Register::XMM2, xmm2_in);
    engine.cpu.mxcsr = mxcsr;
    engine
        .emu_start(CODE, CODE + code.len() as u64, 0, 16)
        .expect("run the blob");
    (engine.cpu.mxcsr, engine.xmm_read(Register::XMM0))
}

/// Task 104's families, on the silicon and in the engine, side by side.
///
/// The same shape and the same argument as the two tests above: the
/// differential oracle draws hundreds of thousands of operands and is the real
/// check, but a drawn triple is a signalling NaN beside a subnormal, or a
/// product that is inexact and a fused sum that is not, essentially never.
/// Those are the rows the rules are most likely to be wrong about, so they are
/// named here — and three of them are rows that *were* wrong, in the first
/// wiring of each of the three families.
#[test]
fn the_engine_raises_what_this_processor_raises_for_the_comparisons_fma_and_round() {
    let qnan = f64::NAN;
    let eps = f64::from_bits(0x3CB0_0000_0000_0000); // 2^-52
    let p104 = f64::from_bits(0x3970_0000_0000_0000); // 2^-104
    let mut rows: Vec<(String, u32, u32)> = Vec::new();

    // ---- COMIS and UCOMIS. The row that separates them is `qnan`, and the row
    // that separates *both* from a naive "a denormal operand always reports DE"
    // is `qnan, sub`.
    for (what, host, ordered) in [
        ("comisd", comisd_p as Probe2, true),
        ("ucomisd", ucomisd_p as Probe2, false),
    ] {
        for (label, a, b) in [
            ("qnan,1.0", d2(qnan, 0.0), d2(1.0, 0.0)),
            ("1.0,qnan", d2(1.0, 0.0), d2(qnan, 0.0)),
            ("snan,1.0", d2(SNAN64, 0.0), d2(1.0, 0.0)),
            ("sub,1.0", d2(SUB64, 0.0), d2(1.0, 0.0)),
            ("qnan,sub", d2(qnan, 0.0), d2(SUB64, 0.0)),
            ("1.0,2.0", d2(1.0, 0.0), d2(2.0, 0.0)),
        ] {
            let build = |asm: &mut CodeAssembler| {
                if ordered {
                    asm.comisd(xmm0, xmm1)
                } else {
                    asm.ucomisd(xmm0, xmm1)
                }
            };
            rows.push((
                format!("{what} {label}"),
                host(a, b).0,
                engine_flags_3(build, wide(a), wide(b), 0, MXCSR_DEFAULT),
            ));
        }
    }

    // ---- Every one of `VCMPPS`'s thirty-two predicates against a quiet NaN,
    // which is the whole of the table this family turned on, plus a subnormal
    // to pin the one flag the predicate does not select.
    for imm in 0u8..32 {
        rows.push((
            format!("vcmpps imm={imm} qnan,1.0"),
            VCMPPS[imm as usize](s4([f32::NAN, 1.0, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0])).0,
            engine_flags_3(
                |a| a.vcmpps(xmm0, xmm0, xmm1, u32::from(imm)),
                wide(s4([f32::NAN, 1.0, 1.0, 1.0])),
                wide(s4([1.0, 1.0, 1.0, 1.0])),
                0,
                MXCSR_DEFAULT,
            ),
        ));
        rows.push((
            format!("vcmpps imm={imm} sub,1.0"),
            VCMPPS[imm as usize](s4([SUB32, 1.0, 1.0, 1.0]), s4([1.0, 1.0, 1.0, 1.0])).0,
            engine_flags_3(
                |a| a.vcmpps(xmm0, xmm0, xmm1, u32::from(imm)),
                wide(s4([SUB32, 1.0, 1.0, 1.0])),
                wide(s4([1.0, 1.0, 1.0, 1.0])),
                0,
                MXCSR_DEFAULT,
            ),
        ));
    }
    // The legacy three-bit encoding reaches only the first eight, and reaches
    // them through a different handler.
    for imm in 0u8..8 {
        rows.push((
            format!("cmppd imm={imm} qnan,1.0"),
            CMPPD[imm as usize](d2(qnan, 1.0), d2(1.0, 1.0)).0,
            engine_flags_3(
                |a| a.cmppd(xmm0, xmm1, u32::from(imm)),
                wide(d2(qnan, 1.0)),
                wide(d2(1.0, 1.0)),
                0,
                MXCSR_DEFAULT,
            ),
        ));
    }

    // ---- The fused multiply-adds. `vfmadd213sd xmm0, xmm1, xmm2` is
    // `xmm1 * xmm0 + xmm2`.
    for (label, a, b, c) in [
        ("1*1+1", 1.0, 1.0, 1.0),
        ("snan*1+1", SNAN64, 1.0, 1.0),
        ("1*1+snan", 1.0, 1.0, SNAN64),
        ("qnan*1+1", qnan, 1.0, 1.0),
        ("inf*0+1", f64::INFINITY, 0.0, 1.0),
        ("inf*0+qnan", f64::INFINITY, 0.0, qnan),
        ("inf*0+sub", f64::INFINITY, 0.0, SUB64),
        ("inf*1+-inf", f64::INFINITY, 1.0, f64::NEG_INFINITY),
        ("sub*1+1", SUB64, 1.0, 1.0),
        ("1*1+sub", 1.0, 1.0, SUB64),
        ("qnan*1+sub", qnan, 1.0, SUB64),
        ("sub*1+inf", SUB64, 1.0, f64::INFINITY),
        ("1*1+-1", 1.0, 1.0, -1.0),
        // The two rows a multiply-then-add would get wrong in opposite
        // directions: an inexact product whose fused sum is exact, and an
        // overflowing product whose fused sum is the largest finite value.
        ("(1+e)*(1+e)+-2^-104", 1.0 + eps, 1.0 + eps, -p104),
        ("(1+e)*(1+e)+0", 1.0 + eps, 1.0 + eps, 0.0),
        ("max*2+-max", f64::MAX, 2.0, -f64::MAX),
        ("max*2+0", f64::MAX, 2.0, 0.0),
        ("tiny*tiny+0", TINY64, TINY64, 0.0),
        ("min*0.5+0", f64::MIN_POSITIVE, 0.5, 0.0),
    ] {
        rows.push((
            format!("vfmadd213sd {label}"),
            vfmadd213sd_p(d2(b, 0.0), d2(a, 0.0), d2(c, 0.0)).0,
            engine_flags_3(
                |asm| asm.vfmadd213sd(xmm0, xmm1, xmm2),
                wide(d2(b, 0.0)),
                wide(d2(a, 0.0)),
                wide(d2(c, 0.0)),
                MXCSR_DEFAULT,
            ),
        ));
    }
    rows.push((
        "vfnmsub213sd 1*1+1".to_string(),
        vfnmsub213sd_p(d2(1.0, 0.0), d2(1.0, 0.0), d2(1.0, 0.0)).0,
        engine_flags_3(
            |asm| asm.vfnmsub213sd(xmm0, xmm1, xmm2),
            wide(d2(1.0, 0.0)),
            wide(d2(1.0, 0.0)),
            wide(d2(1.0, 0.0)),
            MXCSR_DEFAULT,
        ),
    ));
    rows.push((
        "vfmadd213pd [sub,1]*[1,1]+[1,1]".to_string(),
        vfmadd213pd_p(d2(SUB64, 1.0), d2(1.0, 1.0), d2(1.0, 1.0)).0,
        engine_flags_3(
            |asm| asm.vfmadd213pd(xmm0, xmm1, xmm2),
            wide(d2(SUB64, 1.0)),
            wide(d2(1.0, 1.0)),
            wide(d2(1.0, 1.0)),
            MXCSR_DEFAULT,
        ),
    ));

    // ---- ROUND, every immediate crossed with every rounding-control field.
    // The `imm8[3]` half of that grid is the suppress-precision bit, and the
    // `MXCSR` half is there because `imm8[2]` says to read the mode from it —
    // which changes the *value* and, as this pins, never the flags.
    for (rcname, rc) in [
        ("rn", RC_NEAREST),
        ("rd", RC_DOWN),
        ("ru", RC_UP),
        ("rz", RC_ZERO),
    ] {
        for imm in 0u8..16 {
            for (label, v) in [
                ("1.5", 1.5f64),
                ("2.0", 2.0),
                ("-1.5", -1.5),
                ("sub", SUB64),
                ("snan", SNAN64),
                ("qnan", qnan),
                ("inf", f64::INFINITY),
            ] {
                rows.push((
                    format!("roundsd imm={imm} {rcname} {label}"),
                    ROUNDSD[imm as usize](d2(0.0, 0.0), d2(v, 0.0), rc).0,
                    engine_flags_3(
                        |a| a.roundsd(xmm0, xmm1, u32::from(imm)),
                        0,
                        wide(d2(v, 0.0)),
                        0,
                        rc,
                    ),
                ));
            }
        }
    }
    rows.push((
        "roundps imm=0 [1.5,2.0,sub,qnan]".to_string(),
        ROUNDPS[0](
            s4([0.0, 0.0, 0.0, 0.0]),
            s4([1.5, 2.0, SUB32, f32::NAN]),
            RC_NEAREST,
        )
        .0,
        engine_flags_3(
            |a| a.roundps(xmm0, xmm1, 0),
            0,
            wide(s4([1.5, 2.0, SUB32, f32::NAN])),
            0,
            MXCSR_DEFAULT,
        ),
    ));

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

#[path = "common/mxcsr_mask.rs"]
mod mxcsr_mask;

probe_rc!(roundss_daz, "roundss xmm0, xmm1, 4");
probe_rc!(roundpd_daz, "roundpd xmm0, xmm1, 4");

#[test]
fn round_daz_agrees_with_silicon_on_signed_results_and_exceptions() {
    const DAZ: u32 = 1 << 6;
    if !std::is_x86_feature_detected!("sse4.1") || mxcsr_mask::host_mxcsr_mask() & DAZ == 0 {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_AVX").as_deref(),
            Ok("1"),
            "strict oracle requires SSE4.1 and a writable DAZ bit"
        );
        return;
    }
    let merge = [0xa55a_5678_1357_2468, 0xfedc_ba98_7654_3210];
    // Both signs, minimum and maximum subnormal, plus lanes that must NOT
    // be flushed (minimum normal, 1.5 and a signalling NaN).
    let singles = [
        [0x807f_ffff_0000_0001, 0x007f_ffff_8000_0001],
        [0x0000_0001_807f_ffff, 0x8000_0000_0080_0000],
        [0x7f80_0001_3fc0_0000, 0x8000_0001_0000_0001],
    ];
    let doubles = [
        [0x0000_0000_0000_0001, 0x800f_ffff_ffff_ffff],
        [0x800f_ffff_ffff_ffff, 0x0010_0000_0000_0000],
        [0x3ff8_0000_0000_0000, 0x7ff0_0000_0000_0001],
    ];
    let mut comparisons = 0;
    for (form, host, inputs) in [
        ("roundsd", ROUNDSD[4], doubles),
        ("roundss", roundss_daz as ProbeRc, singles),
        ("roundpd", roundpd_daz as ProbeRc, doubles),
        ("roundps", ROUNDPS[4], singles),
    ] {
        for input in inputs {
            for rc in [2, 1, 0, 3] {
                for daz in [0, DAZ] {
                    for sticky in [0, 0x20] {
                        let mxcsr = MXCSR_DEFAULT | rc << 13 | daz | sticky;
                        let (flags, result) = host(merge, input, mxcsr);
                        // VEX.128 uses the same arithmetic, with xmm0 as the
                        // merge source for the scalar forms; no host AVX needed.
                        for vex in [false, true] {
                            let actual = engine_state_3(
                                |a| match (form, vex) {
                                    ("roundsd", false) => a.roundsd(xmm0, xmm1, 4),
                                    ("roundsd", true) => a.vroundsd(xmm0, xmm0, xmm1, 4),
                                    ("roundss", false) => a.roundss(xmm0, xmm1, 4),
                                    ("roundss", true) => a.vroundss(xmm0, xmm0, xmm1, 4),
                                    ("roundpd", false) => a.roundpd(xmm0, xmm1, 4),
                                    ("roundpd", true) => a.vroundpd(xmm0, xmm1, 4),
                                    ("roundps", false) => a.roundps(xmm0, xmm1, 4),
                                    ("roundps", true) => a.vroundps(xmm0, xmm1, 4),
                                    _ => unreachable!(),
                                },
                                wide(merge),
                                wide(input),
                                0,
                                mxcsr,
                            );
                            assert_eq!(
                                actual,
                                ((mxcsr & !0x3f) | flags, wide(result)),
                                "{form} vex={vex} input={input:x?} mxcsr={mxcsr:#x} host-flags={flags:#x} host-result={result:x?}"
                            );
                            comparisons += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(comparisons, 384);
    println!("ROUND DAZ: {comparisons} hardware comparisons");
}

probe_rc!(minsd_daz, "minsd xmm0, xmm1");
probe_rc!(maxsd_daz, "maxsd xmm0, xmm1");
probe_rc!(minss_daz, "minss xmm0, xmm1");
probe_rc!(maxss_daz, "maxss xmm0, xmm1");
probe_rc!(minpd_daz, "minpd xmm0, xmm1");
probe_rc!(maxpd_daz, "maxpd xmm0, xmm1");
probe_rc!(minps_daz, "minps xmm0, xmm1");
probe_rc!(maxps_daz, "maxps xmm0, xmm1");

#[test]
fn min_max_daz_matches_host_value_and_flags_in_either_operand_order() {
    const DAZ: u32 = 1 << 6;
    if mxcsr_mask::host_mxcsr_mask() & DAZ == 0 {
        assert_ne!(
            std::env::var("REMU64_REQUIRE_AVX").as_deref(),
            Ok("1"),
            "strict oracle requires writable DAZ"
        );
        return;
    }
    type Emit = fn(&mut CodeAssembler, bool) -> Result<(), IcedError>;
    macro_rules! form {
        ($legacy:ident, $vex:ident, $host:ident, $bits:literal) => {
            (
                stringify!($legacy),
                $bits,
                $host as ProbeRc,
                (|a: &mut CodeAssembler, vex| {
                    if vex {
                        a.$vex(xmm0, xmm0, xmm1)
                    } else {
                        a.$legacy(xmm0, xmm1)
                    }
                }) as Emit,
            )
        };
    }
    let mut comparisons = 0;
    for (label, bits, host, emit) in [
        form!(minsd, vminsd, minsd_daz, 64),
        form!(maxsd, vmaxsd, maxsd_daz, 64),
        form!(minss, vminss, minss_daz, 32),
        form!(maxss, vmaxss, maxss_daz, 32),
        form!(minpd, vminpd, minpd_daz, 64),
        form!(maxpd, vmaxpd, maxpd_daz, 64),
        form!(minps, vminps, minps_daz, 32),
        form!(maxps, vmaxps, maxps_daz, 32),
    ] {
        let fraction = if bits == 64 { 52 } else { 23 };
        let sign = 1u64 << (bits - 1);
        let normal = 1u64 << fraction; // smallest positive normal
        let snan = (sign - normal) | 0x37;
        let qnan = snan | (normal >> 1);
        let splat = |raw| [if bits == 64 { raw } else { raw | (raw << 32) }; 2];
        for (left, right) in [
            (sign | 1, 0),
            (1, sign),
            (1, sign | (normal - 1)),
            (normal - 1, normal),
            (sign | normal, sign | 1),
            (qnan, sign | 1),
            (snan, normal - 1),
            (sign | snan, qnan),
            (0, sign),
            (normal, sign | normal),
        ] {
            for (a, b) in [(left, right), (right, left)] {
                for daz in [0, DAZ] {
                    for sticky in [0, 0x21] {
                        let csr = MXCSR_DEFAULT | daz | sticky;
                        let (flags, value) = host(splat(a), splat(b), csr);
                        for vex in [false, true] {
                            let actual = engine_state_3(
                                |asm| emit(asm, vex),
                                wide(splat(a)),
                                wide(splat(b)),
                                0,
                                csr,
                            );
                            assert_eq!(
                                actual,
                                ((csr & !0x3f) | flags, wide(value)),
                                "{label} vex={vex} a={a:#x} b={b:#x} csr={csr:#x} host-value={value:x?} host-flags={flags:#x}"
                            );
                            comparisons += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(comparisons, 1280);
    println!("MIN/MAX DAZ: {comparisons} hardware comparisons");
}
