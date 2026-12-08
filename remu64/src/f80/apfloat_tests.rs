//! The x87 80-bit arithmetic held to `rustc_apfloat`, the Rust port of LLVM's
//! `APFloat`: an implementation of the same IEEE-754 rules written by others, on no
//! host (task x87 4.1). The differential oracle holds the engine to this CPU; this
//! holds it to the standard, under every rounding mode and precision control, where a
//! wrong rule that the CPU happens to share would not show.
//!
//! Compared for `add`, `sub`, `mul` and `div` of finite operands: the result bit for
//! bit, and the masked status the instruction leaves, `PE`, `OE`, `UE`, `ZE` and `C1`
//! (rounded up). At precision 53 and 24 the operands are ones that precision holds,
//! so APFloat's one rounding of the exact result is the x87's; the exponent range
//! stays the 80-bit one, as precision control leaves it.

use rustc_apfloat::ieee::{IeeeFloat, Semantics, X87DoubleExtended};
use rustc_apfloat::{Float, FloatConvert, Round, Status, StatusAnd};

use super::*;

/// The 80-bit exponent range with a 53-bit significand: precision control `10b`.
struct Pc53;
impl Semantics for Pc53 {
    const BITS: usize = 80;
    const EXP_BITS: usize = 15;
    const PRECISION: usize = 53;
}

/// The 80-bit exponent range with a 24-bit significand: precision control `00b`.
struct Pc24;
impl Semantics for Pc24 {
    const BITS: usize = 80;
    const EXP_BITS: usize = 15;
    const PRECISION: usize = 24;
}

/// A significand of `P` bits with an exponent range far wider than the 80-bit one:
/// what IEEE-754 calls rounding "as if the exponent range were unbounded", which is
/// how it defines overflow and tininess.
struct Unbounded<const P: usize>;
impl<const P: usize> Semantics for Unbounded<P> {
    const BITS: usize = 80;
    const EXP_BITS: usize = 22;
    const PRECISION: usize = P;
}

/// SplitMix64, as the differential oracle draws.
struct Draw(u64);
impl Draw {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A finite operand, its significand cut to `precision` bits: mostly exponents
    /// near `near` (so a sum cancels and a product rounds), some at the range's ends
    /// (so results overflow and underflow), some denormal, some zero.
    fn operand(&mut self, near: i32, precision: u32) -> F80 {
        let pick = self.next();
        let sign = pick & 1 == 1;
        let cut = !0u64 << (64 - precision);
        let significand = (self.next() | 1 << 63) & cut;
        let exponent = match (pick >> 1) % 16 {
            0 => return F80::zero_with_sign(sign),
            1 => {
                // A denormal: exponent field zero, integer bit clear.
                let low = self.next() >> ((pick >> 8) % 64);
                let low = (low & !(1 << 63)) & cut;
                return if low == 0 {
                    F80::zero_with_sign(sign)
                } else {
                    F80::new(sign, 0, low)
                };
            }
            2 => 1 + ((pick >> 8) % 70) as i32,
            3 => 0x7FFE - ((pick >> 8) % 70) as i32,
            _ => near + ((pick >> 8) % 140) as i32 - 70,
        };
        F80::new(sign, exponent.clamp(1, 0x7FFE) as u16, significand)
    }
}

impl Draw {
    /// A pair whose product lies within half a unit below the smallest normal number
    /// and needs more than `precision` bits: tiny before rounding, rounded (to nearest)
    /// up to 2^EMIN and so not tiny after it. `(1 + u) * (1 - u) = 1 - u^2`, with `u`
    /// the unit at `precision` bits above one, scaled to 2^EMIN.
    fn edge(&mut self, precision: u32) -> (F80, F80) {
        let pick = self.next();
        let k = 1 + (pick >> 2) % 16_381;
        let above = 1u64 << 63 | 1u64 << (64 - precision);
        let below = 0u64.wrapping_sub(1u64 << (65 - precision));
        let a = F80::new(pick & 1 == 1, (16_383 - k) as u16, above);
        let b = F80::new(pick >> 1 & 1 == 1, k as u16, below);
        (a, b)
    }
}

fn to_ap(x: F80) -> X87DoubleExtended {
    let mut bytes = [0u8; 16];
    bytes[..10].copy_from_slice(&x.to_bytes());
    X87DoubleExtended::from_bits(u128::from_le_bytes(bytes))
}

fn from_ap(x: X87DoubleExtended) -> F80 {
    let bytes = x.to_bits().to_le_bytes();
    F80::from_bytes(bytes[..10].try_into().unwrap())
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Add,
    Sub,
    Mul,
    Div,
}

fn engine(op: Op, a: F80, b: F80, precision: u32, mode: RoundingMode) -> (F80, u16) {
    let mut r = Rounding::new(precision, mode);
    let value = match op {
        Op::Add => add(a, b, &mut r),
        Op::Sub => sub(a, b, &mut r),
        Op::Mul => mul(a, b, &mut r),
        Op::Div => div(a, b, &mut r),
    };
    (value, r.status)
}

/// One operation of APFloat in semantics `S`.
fn apply<S: Semantics>(
    op: Op,
    a: IeeeFloat<S>,
    b: IeeeFloat<S>,
    round: Round,
) -> StatusAnd<IeeeFloat<S>> {
    match op {
        Op::Add => a.add_r(b, round),
        Op::Sub => a.sub_r(b, round),
        Op::Mul => a.mul_r(b, round),
        Op::Div => a.div_r(b, round),
    }
}

/// `x` in semantics `S`, which must hold it exactly.
fn narrow<S: Semantics>(x: F80) -> IeeeFloat<S>
where
    X87DoubleExtended: FloatConvert<IeeeFloat<S>>,
{
    let mut lost = false;
    let value = to_ap(x).convert(&mut lost).value;
    assert!(!lost, "{x:?} is not held at this precision");
    value
}

/// The unbiased exponent of the smallest normal 80-bit number.
const EMIN: i32 = -16382;
/// The unbiased exponent of the largest finite 80-bit number.
const EMAX: i32 = 16383;

/// APFloat's answer at a precision of `P` bits: the result in `S` (the 80-bit
/// exponent range), and the x87 status bits by IEEE-754's own definitions, the
/// roundings "with the exponent range unbounded" taken in [`Unbounded`]. APFloat's
/// own overflow flag is not used: it is not raised when a directed rounding gives the
/// largest finite number, where IEEE-754, and the x87, raise it.
fn reference<S, const P: usize>(op: Op, a: F80, b: F80, mode: RoundingMode) -> (F80, u16)
where
    S: Semantics,
    X87DoubleExtended: FloatConvert<IeeeFloat<S>> + FloatConvert<IeeeFloat<Unbounded<P>>>,
    IeeeFloat<S>: FloatConvert<X87DoubleExtended>,
{
    let round = match mode {
        RoundingMode::Nearest => Round::NearestTiesToEven,
        RoundingMode::Down => Round::TowardNegative,
        RoundingMode::Up => Round::TowardPositive,
        RoundingMode::Zero => Round::TowardZero,
    };
    let StatusAnd { status, value } = apply(op, narrow::<S>(a), narrow::<S>(b), round);
    let (wa, wb) = (narrow::<Unbounded<P>>(a), narrow::<Unbounded<P>>(b));
    let unbounded = apply(op, wa, wb, round).value;
    let exact_below = apply(op, wa, wb, Round::TowardZero).value;
    let mut x87 = 0;
    let inexact = status.contains(Status::INEXACT);
    if inexact {
        x87 |= Rounding::PRECISION;
        // C1: the result's magnitude is above the exact one's, which is the
        // truncated result's when they differ.
        if !value.bitwise_eq(apply(op, narrow::<S>(a), narrow::<S>(b), Round::TowardZero).value) {
            x87 |= Rounding::ROUNDED_UP;
        }
    }
    let finite_nonzero = |x: IeeeFloat<Unbounded<P>>| x.is_finite() && !x.is_zero();
    if finite_nonzero(unbounded) && unbounded.ilogb() > EMAX {
        x87 |= Rounding::OVERFLOW;
    }
    // Tininess: TINY_AFTER says whether it is judged after rounding.
    let tiny = if TINY_AFTER {
        finite_nonzero(unbounded) && unbounded.ilogb() < EMIN
    } else {
        finite_nonzero(exact_below) && exact_below.ilogb() < EMIN
            || exact_below.is_zero() && inexact
    };
    if tiny && inexact {
        x87 |= Rounding::UNDERFLOW;
    }
    if status.contains(Status::DIV_BY_ZERO) {
        x87 |= Rounding::ZERO_DIVIDE;
    }
    let mut lost = false;
    let wide: X87DoubleExtended = value.convert(&mut lost).value;
    assert!(!lost);
    (from_ap(wide), x87)
}

/// Whether tininess is judged after rounding (with the exponent range unbounded) or
/// before it.
const TINY_AFTER: bool = true;

/// Every operation, mode and precision over `draws` operand pairs from `seed`: the
/// disagreements, as `(op, mode, precision, a, b, engine, reference)`.
fn disagreements(seed: u64, draws: usize) -> (Vec<String>, Reach) {
    let mut draw = Draw(seed);
    let mut found = Vec::new();
    let mut reach = Reach::default();
    let modes = [
        RoundingMode::Nearest,
        RoundingMode::Down,
        RoundingMode::Up,
        RoundingMode::Zero,
    ];
    for _ in 0..draws {
        let near = 1 + (draw.next() % 0x7FFE) as i32;
        let edge = draw.next().is_multiple_of(4);
        for precision in [64u32, 53, 24] {
            let (a, b) = if edge {
                draw.edge(precision)
            } else {
                (draw.operand(near, precision), draw.operand(near, precision))
            };
            for op in [Op::Add, Op::Sub, Op::Mul, Op::Div] {
                if matches!(op, Op::Div) && b.is_zero() && a.is_zero() {
                    continue;
                }
                for mode in modes {
                    let mine = engine(op, a, b, precision, mode);
                    let theirs = match precision {
                        64 => {
                            reference::<rustc_apfloat::ieee::X87DoubleExtendedS, 64>(op, a, b, mode)
                        }
                        53 => reference::<Pc53, 53>(op, a, b, mode),
                        _ => reference::<Pc24, 24>(op, a, b, mode),
                    };
                    reach.compared += 1;
                    if edge {
                        reach.edge += 1;
                    }
                    for (bit, count) in [
                        (Rounding::PRECISION, &mut reach.inexact),
                        (Rounding::OVERFLOW, &mut reach.overflow),
                        (Rounding::UNDERFLOW, &mut reach.underflow),
                        (Rounding::ZERO_DIVIDE, &mut reach.zero_divide),
                        (Rounding::ROUNDED_UP, &mut reach.rounded_up),
                    ] {
                        if theirs.1 & bit != 0 {
                            *count += 1;
                        }
                    }
                    if theirs.0.class() == Class::Denormal {
                        reach.denormal += 1;
                    }
                    let same_value = mine.0.to_bytes() == theirs.0.to_bytes();
                    let mask = Rounding::PRECISION
                        | Rounding::OVERFLOW
                        | Rounding::UNDERFLOW
                        | Rounding::ZERO_DIVIDE
                        | Rounding::ROUNDED_UP;
                    if !same_value || mine.1 & mask != theirs.1 {
                        found.push(format!(
                            "{op:?} {mode:?} pc{precision} {a:?} {b:?}: engine {:?} {:#06x}, apfloat {:?} {:#06x}",
                            mine.0, mine.1 & mask, theirs.0, theirs.1
                        ));
                    }
                }
            }
        }
    }
    (found, reach)
}

/// How many comparisons, and how many of them had each status bit or a denormal
/// result by the reference: what the draws reached.
#[derive(Debug, Default)]
struct Reach {
    compared: usize,
    inexact: usize,
    overflow: usize,
    underflow: usize,
    zero_divide: usize,
    rounded_up: usize,
    denormal: usize,
    /// Comparisons of a pair from [`Draw::edge`].
    edge: usize,
}

#[test]
fn the_arithmetic_is_the_standards() {
    let (found, reach) = disagreements(0x5EED_F80A, 20_000);
    // Each bit is reached thousands of times, so a rule wrong for any of them shows.
    assert!(
        reach.compared >= 950_000
            && [
                reach.inexact,
                reach.overflow,
                reach.underflow,
                reach.zero_divide,
                reach.rounded_up,
                reach.denormal,
                reach.edge,
            ]
            .iter()
            .all(|&count| count >= 1_000),
        "{reach:?}"
    );
    assert!(
        found.is_empty(),
        "{} disagreements; the first:\n{}",
        found.len(),
        found
            .iter()
            .take(12)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
