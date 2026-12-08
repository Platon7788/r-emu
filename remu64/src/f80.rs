//! The 80-bit extended-precision format the x87 register file is actually made
//! of, and enough soft-float arithmetic to compute in it.
//!
//! # Why this exists rather than an `f64`
//!
//! An x87 data register is 80 bits: a sign, a 15-bit biased exponent and a
//! **64-bit significand with an explicit integer bit**. The engine used to hold
//! the stack as `f64`, which is smaller in both halves, and the consequence was
//! not a rounding curiosity — it was the largest measured divergence left in the
//! emulator.
//!
//! The mechanism is **double rounding**. Precision control (`FCW[9:8]`) narrows
//! the significand and leaves the exponent alone, so the hardware computes at 64
//! (or 53, or 24) significand bits into a register that still has a 15-bit
//! exponent, and the *store* to `m64fp` rounds a second time. An engine that
//! computes straight into an `f64` rounds once. The two answers differ by one
//! ulp on:
//!
//! * results below `2^-1022`, at any precision control — the register holds them
//!   as ordinary normals and the store puts them on the subnormal grid; and
//! * **2.18% of `FDIV` and 2.47% of `FSQRT` results at `0x037F`**, the control
//!   word the FPU powers up in and which real x87 code does not change.
//!
//! Both close by computing here instead. See `FpuState::st_regs`.
//!
//! # Shape
//!
//! [`F80`] *is* the memory format — [`F80::to_bytes`] and [`F80::from_bytes`]
//! are byte copies, not conversions — so `FLD m80fp`, `FSTP m80fp`, `FNSAVE`,
//! `FRSTOR`, `FXSAVE` and `FXRSTOR` round-trip a register exactly, which is what
//! retires the oracle exemption those two memory forms used to hold.
//!
//! The arithmetic is exact-then-round: every operation forms the infinitely
//! precise result in a 128-bit significand with a sticky bit underneath it and
//! hands that to `round_core`, which is the *only* place a rounding decision
//! is made. One encoding of the rule, for the same reason the rest of this crate
//! keeps one.

use crate::engine::instructions::RoundingMode;

/// The exponent bias of the 80-bit format.
const BIAS: i32 = 16383;
/// The unbiased exponent of the smallest normal — and of every denormal, whose
/// zero exponent *field* denotes this same exponent rather than one below it.
const EMIN: i32 = 1 - BIAS;
/// The largest unbiased exponent a finite value can have.
const EMAX: i32 = 16383;

/// One 80-bit extended-precision value, laid out exactly as memory holds it.
///
/// The `PartialEq` is bit-for-bit and therefore **not** IEEE equality: `+0.0`
/// and `-0.0` are different values here, and a NaN equals itself. That is what
/// register state wants — `FXSAVE` writes these bits — and comparisons that mean
/// the *numeric* relation go through `F80::partial_cmp_ieee`, which is what
/// `FCOM` and friends call.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct F80 {
    /// The 64-bit significand, integer bit **explicit** at bit 63.
    pub significand: u64,
    /// Sign in bit 15, biased 15-bit exponent in bits 14:0 — the last two bytes
    /// of the memory format.
    pub sign_exponent: u16,
}

impl Default for F80 {
    fn default() -> Self {
        F80::ZERO
    }
}

impl std::fmt::Debug for F80 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "F80({:04x}_{:016x} = {:e})",
            self.sign_exponent,
            self.significand,
            self.to_f64()
        )
    }
}

impl From<f64> for F80 {
    fn from(value: f64) -> Self {
        F80::from_f64(value)
    }
}

/// `FCHS`, and the operand flip inside `sub` — a sign-bit toggle, defined for
/// every encoding including the NaNs and the unsupported ones, since it looks at
/// nothing else.
impl std::ops::Neg for F80 {
    type Output = F80;

    #[inline]
    fn neg(self) -> F80 {
        F80 {
            sign_exponent: self.sign_exponent ^ 0x8000,
            ..self
        }
    }
}

/// How an x87 encoding classifies (Intel SDM Vol. 1, Table 8-3).
///
/// The `Unsupported` rows are the ones an `f64` stack could never reach and
/// therefore never had to name: pseudo-NaN, pseudo-infinity and unnormal, each
/// an explicit integer bit that disagrees with the exponent field. They arrive
/// through `FLD m80fp`, `FRSTOR` and `FXRSTOR`, and the hardware answers every
/// arithmetic use of one with the invalid-operation exception and the QNaN
/// indefinite.
///
/// The *pseudo-denormal* looks like a fourth and is not: see [`F80::class`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// Zero of either sign — the class does not carry it.
    Zero,
    /// Zero exponent field with a nonzero significand.
    ///
    /// **Including the pseudo-denormal**, whose explicit integer bit is set
    /// under that zero exponent. It looks like the three `Unsupported`
    /// encodings and is not one of them; [`F80::class`] carries the measurement
    /// that says so.
    Denormal,
    /// A finite nonzero value with its explicit integer bit set, as the FPU
    /// requires.
    Normal,
    /// Infinity of either sign. An all-ones exponent with *only* the integer
    /// bit set; with that bit clear it is a pseudo-infinity, which is
    /// [`Unsupported`](Self::Unsupported).
    Infinity,
    /// A NaN, quiet or signalling — [`F80::is_signalling`] separates them.
    Nan,
    /// Pseudo-NaN, pseudo-infinity or unnormal.
    Unsupported,
}

/// Result of rounding an extended value into the destination integer width.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum IntegerRounding {
    Exact,
    Inexact { increased_magnitude: bool },
    Invalid,
}

impl F80 {
    /// `+0.0`. The x87 zeroes are the one class with no integer bit set, which
    /// is why every other constant here has bit 63 of the significand on.
    pub const ZERO: F80 = F80 {
        significand: 0,
        sign_exponent: 0,
    };
    /// `-0.0`. A distinct encoding, not a spelling of [`ZERO`](Self::ZERO), and
    /// the sign survives arithmetic: dividing by it produces an infinity whose
    /// sign is the XOR of the operands'. Comparison is the exception — the two
    /// zeroes compare equal, as IEEE requires.
    pub const NEG_ZERO: F80 = F80 {
        significand: 0,
        sign_exponent: 0x8000,
    };
    /// `+1.0` — significand `1 << 63` (the integer bit alone) at the unbiased
    /// exponent, which is what `FLD1` pushes.
    pub const ONE: F80 = F80 {
        significand: 1 << 63,
        sign_exponent: BIAS as u16,
    };
    /// `+∞`. The significand is `1 << 63` and **must** be: an all-ones exponent
    /// with the integer bit clear is a pseudo-infinity, which is
    /// [`Class::Unsupported`] and which arithmetic answers with the
    /// [`INDEFINITE`](Self::INDEFINITE) rather than with a value.
    pub const INFINITY: F80 = F80 {
        significand: 1 << 63,
        sign_exponent: 0x7FFF,
    };
    /// `-∞`. See [`INFINITY`](Self::INFINITY) for why the integer bit is set.
    pub const NEG_INFINITY: F80 = F80 {
        significand: 1 << 63,
        sign_exponent: 0xFFFF,
    };
    /// The five irrational constants the `FLD` constant forms push, as the
    /// 80-bit patterns the FPU's own ROM holds (Intel SDM Vol. 1, Table 8-7).
    ///
    /// Given as bit patterns rather than as `f64`s widened, because the point of
    /// the instruction is the eleven significand bits an `f64` does not have:
    /// `FLDPI; FSTP m80fp` gives them back, and used not to.
    ///
    /// These named values are the nearest encodings. The guest constant-load
    /// instructions select the appropriate adjacent value under directed rounding.
    pub const PI: F80 = F80 {
        significand: 0xC90F_DAA2_2168_C235,
        sign_exponent: 0x4000,
    };
    /// See [`F80::PI`].
    pub const LOG2_E: F80 = F80 {
        significand: 0xB8AA_3B29_5C17_F0BC,
        sign_exponent: 0x3FFF,
    };
    /// See [`F80::PI`].
    pub const LOG2_10: F80 = F80 {
        significand: 0xD49A_784B_CD1B_8AFE,
        sign_exponent: 0x4000,
    };
    /// See [`F80::PI`].
    pub const LOG10_2: F80 = F80 {
        significand: 0x9A20_9A84_FBCF_F799,
        sign_exponent: 0x3FFD,
    };
    /// See [`F80::PI`].
    pub const LN_2: F80 = F80 {
        significand: 0xB172_17F7_D1CF_79AC,
        sign_exponent: 0x3FFE,
    };
    /// The QNaN indefinite — the masked response to every invalid operation.
    pub const INDEFINITE: F80 = F80 {
        significand: 0xC000_0000_0000_0000,
        sign_exponent: 0xFFFF,
    };

    /// Assemble the three fields of the 80-bit format, with **no
    /// normalisation and no validation**.
    ///
    /// `significand` is all 64 stored bits *including the explicit integer bit*
    /// — the 80-bit format writes that bit down rather than implying it, which
    /// is the whole reason encodings exist here that `f64` cannot express.
    /// `biased_exponent` is masked to 15 bits; the sign comes from `sign`, so a
    /// caller cannot smuggle one in through bit 15.
    ///
    /// Nothing checks that the combination is one the FPU would generate, and
    /// that is deliberate: `FLD m80fp` can load a pseudo-NaN or an unnormal
    /// straight out of guest memory, and this constructor has to be able to
    /// represent what the guest actually wrote. Ask [`F80::class`] what came
    /// out.
    #[inline]
    pub const fn new(sign: bool, biased_exponent: u16, significand: u64) -> F80 {
        F80 {
            significand,
            sign_exponent: (biased_exponent & 0x7FFF) | ((sign as u16) << 15),
        }
    }

    /// The ten bytes memory holds, little-endian significand first.
    #[inline]
    pub fn to_bytes(self) -> [u8; 10] {
        let mut bytes = [0u8; 10];
        bytes[..8].copy_from_slice(&self.significand.to_le_bytes());
        bytes[8..].copy_from_slice(&self.sign_exponent.to_le_bytes());
        bytes
    }

    /// The inverse of [`to_bytes`](Self::to_bytes) — a copy, not a conversion,
    /// which is what makes the 80-bit memory round trip exact.
    #[inline]
    pub fn from_bytes(bytes: [u8; 10]) -> F80 {
        F80 {
            significand: u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes")),
            sign_exponent: u16::from_le_bytes([bytes[8], bytes[9]]),
        }
    }

    /// The sign bit, read on its own.
    ///
    /// A bit test, not a comparison with zero: it answers `true` for
    /// [`NEG_ZERO`](Self::NEG_ZERO) and for a negative NaN, which is what the
    /// `FCHS`/`FABS`/`FXAM` family needs and what `< 0.0` would get wrong.
    #[inline]
    pub const fn is_sign_negative(self) -> bool {
        self.sign_exponent & 0x8000 != 0
    }

    /// The 15-bit exponent field as stored — biased by 16383, not the value's
    /// actual power of two, and *not* meaningful on its own: `0` means zero or
    /// denormal and `0x7FFF` means infinity or NaN, and only [`F80::class`]
    /// resolves those against the integer bit.
    #[inline]
    pub const fn biased_exponent(self) -> u16 {
        self.sign_exponent & 0x7FFF
    }

    /// Which of the SDM's classes this encoding falls into.
    ///
    /// The only honest way to interrogate an `F80`, because the 80-bit format's
    /// explicit integer bit can disagree with the exponent field and produce
    /// encodings — pseudo-NaN, pseudo-infinity, unnormal — that no arithmetic
    /// may treat as values. Branching on
    /// [`biased_exponent`](Self::biased_exponent) alone would run three of them
    /// as if they were ordinary numbers.
    pub fn class(self) -> Class {
        let exponent = self.biased_exponent();
        let integer_bit = self.significand >> 63;
        match exponent {
            0x7FFF => {
                if integer_bit == 0 {
                    // Pseudo-NaN and pseudo-infinity.
                    Class::Unsupported
                } else if self.significand << 1 == 0 {
                    Class::Infinity
                } else {
                    Class::Nan
                }
            }
            0 => {
                if self.significand == 0 {
                    Class::Zero
                } else {
                    // Including the **pseudo-denormal** — integer bit set under a
                    // zero exponent field. It looks like the other three
                    // integer-bit disagreements and it is not one of them: the
                    // SDM lists it as an encoding the FPU never *generates* but
                    // does accept as an operand, and this host agrees. Measured,
                    // at draw 2 of `eighty_bit_memory_operands`: `FLD m80fp` of
                    // `0x0000_BFF0_0000_0000_0000` added to `2^63` gives `2^63`
                    // on the hardware, not the indefinite an unsupported operand
                    // would have produced. Its value is read exactly as a
                    // denormal's is, which `decompose` already does.
                    Class::Denormal
                }
            }
            _ => {
                if integer_bit == 1 {
                    Class::Normal
                } else {
                    // Unnormal.
                    Class::Unsupported
                }
            }
        }
    }

    /// Either zero. The sign is ignored, so `-0.0` answers `true`.
    #[inline]
    pub fn is_zero(self) -> bool {
        self.biased_exponent() == 0 && self.significand == 0
    }

    /// A real NaN, quiet or signalling — **not** a pseudo-NaN, which classifies
    /// [`Class::Unsupported`] and which arithmetic meets with the
    /// invalid-operation exception rather than by propagating it.
    #[inline]
    pub fn is_nan(self) -> bool {
        self.class() == Class::Nan
    }

    /// A real infinity of either sign; a pseudo-infinity answers `false`, for
    /// the reason [`is_nan`](Self::is_nan) gives.
    #[inline]
    pub fn is_infinite(self) -> bool {
        self.class() == Class::Infinity
    }

    /// Finite **and** representable: an unsupported encoding answers `false`,
    /// because every arithmetic path meets one with the invalid-operation
    /// exception rather than with a value.
    #[inline]
    pub fn is_finite(self) -> bool {
        matches!(self.class(), Class::Zero | Class::Denormal | Class::Normal)
    }

    /// One of the three encodings the FPU never generates and will not compute
    /// with: pseudo-NaN, pseudo-infinity, unnormal.
    ///
    /// The reason to ask is that these are *not* NaNs and must not be
    /// propagated as one. Every arithmetic path that meets one raises the
    /// invalid-operation exception and produces the
    /// [`INDEFINITE`](Self::INDEFINITE); the pseudo-denormal is deliberately not
    /// in this set, and [`F80::class`] records the measurement that puts it
    /// with the denormals instead.
    #[inline]
    pub fn is_unsupported(self) -> bool {
        self.class() == Class::Unsupported
    }

    /// A signalling NaN: quiet bit (significand bit 62) clear.
    #[inline]
    pub fn is_signalling(self) -> bool {
        self.is_nan() && self.significand & (1 << 62) == 0
    }

    /// Set the quiet bit, which is what an instruction does to the NaN it has
    /// chosen to propagate.
    #[inline]
    pub fn quieted(self) -> F80 {
        F80 {
            significand: self.significand | (1 << 62),
            ..self
        }
    }

    /// Clear the sign bit — `FABS`, exactly.
    ///
    /// A bit operation on every encoding including the NaNs and the unsupported
    /// ones, because `FABS` does not classify its operand and neither may this.
    /// The same reasoning as the [`Neg`](std::ops::Neg) impl above.
    #[inline]
    pub fn abs(self) -> F80 {
        F80 {
            sign_exponent: self.sign_exponent & 0x7FFF,
            ..self
        }
    }

    #[inline]
    fn zero_with_sign(sign: bool) -> F80 {
        if sign { F80::NEG_ZERO } else { F80::ZERO }
    }

    #[inline]
    fn infinity_with_sign(sign: bool) -> F80 {
        if sign {
            F80::NEG_INFINITY
        } else {
            F80::INFINITY
        }
    }

    /// The largest finite value at `precision` significand bits — what a masked
    /// overflow rounds to under the directed modes that do not produce infinity.
    fn max_finite(sign: bool, precision: u32) -> F80 {
        let significand = (u64::MAX >> (64 - precision)) << (64 - precision);
        F80::new(sign, 0x7FFE, significand)
    }

    /// Split a finite nonzero value into `(sign, exponent, significand)` with
    /// the significand **normalized** — integer bit at 63 — and the value equal
    /// to `significand · 2^(exponent - 63)`.
    ///
    /// Denormals normalize into an exponent below [`EMIN`], which is exactly the
    /// hardware's own view of them: a denormal register is a normal number with
    /// nowhere left to put the exponent, and `FXTRACT` reports the normalized
    /// one. Unnormals normalize too, though every arithmetic path rejects them
    /// before reaching here.
    fn decompose(self) -> (bool, i32, u64) {
        let sign = self.is_sign_negative();
        let field = self.biased_exponent();
        let unbiased = if field == 0 {
            EMIN
        } else {
            field as i32 - BIAS
        };
        let shift = self.significand.leading_zeros() as i32;
        (sign, unbiased - shift, self.significand << shift)
    }

    /// Rebuild a value from a magnitude that is an exact integer below `2^64`.
    /// Used by `FILD`, `FBLD` and the round-to-integral path, all of which are
    /// exact by construction — a 64-bit significand holds every `u64`.
    pub(crate) fn from_u64_with_sign(magnitude: u64, sign: bool) -> F80 {
        if magnitude == 0 {
            return F80::zero_with_sign(sign);
        }
        let shift = magnitude.leading_zeros();
        F80::new(sign, (BIAS + 63 - shift as i32) as u16, magnitude << shift)
    }

    pub(crate) fn from_i64(value: i64) -> F80 {
        F80::from_u64_with_sign(value.unsigned_abs(), value < 0)
    }

    /// Widen an `f64`. Exact in both halves: every `f64` — subnormals included —
    /// is an ordinary normal here, which is the fact `FXAM` and the tag word
    /// both turn on.
    pub fn from_f64(value: f64) -> F80 {
        let bits = value.to_bits();
        let sign = bits >> 63 != 0;
        let exponent = ((bits >> 52) & 0x7FF) as i32;
        let fraction = bits & 0x000F_FFFF_FFFF_FFFF;

        if exponent == 0x7FF {
            let significand = if fraction == 0 {
                1u64 << 63
            } else {
                (1u64 << 63) | (fraction << 11)
            };
            return F80::new(sign, 0x7FFF, significand);
        }
        if exponent == 0 {
            if fraction == 0 {
                return F80::zero_with_sign(sign);
            }
            // An f64 denormal is an ordinary normal in this format.
            let shift = fraction.leading_zeros();
            return F80::new(
                sign,
                (BIAS - 1074 - shift as i32 + 63) as u16,
                fraction << shift,
            );
        }
        F80::new(
            sign,
            (exponent - 1023 + BIAS) as u16,
            (1u64 << 63) | (fraction << 11),
        )
    }

    /// Widen an `f32` bit pattern **without quieting a signalling NaN**, which
    /// `f32 as f64` (CVTSS2SD) would do. The distinction decides which NaN wins
    /// an arithmetic operand pair, so it cannot be left to the host.
    pub(crate) fn from_f32_bits(bits: u32) -> F80 {
        let sign = bits >> 31 != 0;
        let exponent = ((bits >> 23) & 0xFF) as i32;
        let fraction = (bits & 0x007F_FFFF) as u64;

        if exponent == 0xFF {
            let significand = if fraction == 0 {
                1u64 << 63
            } else {
                (1u64 << 63) | (fraction << 40)
            };
            return F80::new(sign, 0x7FFF, significand);
        }
        if exponent == 0 {
            if fraction == 0 {
                return F80::zero_with_sign(sign);
            }
            let shift = fraction.leading_zeros();
            return F80::new(
                sign,
                (BIAS - 149 - shift as i32 + 63) as u16,
                fraction << shift,
            );
        }
        F80::new(
            sign,
            (exponent - 127 + BIAS) as u16,
            (1u64 << 63) | (fraction << 40),
        )
    }

    /// Narrow to `f64` under round-to-nearest — the conversion the handlers that
    /// still compute in `f64` (some transcendentals) use on their way in
    /// and out, and what `Debug` prints.
    ///
    /// For a store, use `to_ieee_bits`, which honors the
    /// control word's rounding mode.
    pub fn to_f64(self) -> f64 {
        f64::from_bits(self.to_ieee_bits(11, 52, &mut Rounding::new(64, RoundingMode::Nearest)))
    }

    /// Narrow to an IEEE binary format of `exponent_bits` and `fraction_bits`,
    /// under `mode` — `FST m32fp` and `FST m64fp`, and the only place the second
    /// rounding of a double rounding happens.
    pub(crate) fn to_ieee_bits(
        self,
        exponent_bits: u32,
        fraction_bits: u32,
        r: &mut Rounding,
    ) -> u64 {
        let sign = (self.is_sign_negative() as u64) << (exponent_bits + fraction_bits);
        let max_exponent = ((1u64 << exponent_bits) - 1) << fraction_bits;

        match self.class() {
            Class::Unsupported => {
                // Nothing to narrow: the encoding denotes no value at all. The
                // store is an invalid operation, and its masked result is the
                // destination format's own QNaN indefinite — negative sign, top
                // fraction bit, nothing else. The caller raises IE beside it.
                return (1u64 << (exponent_bits + fraction_bits))
                    | max_exponent
                    | (1u64 << (fraction_bits - 1));
            }
            Class::Nan => {
                // The payload narrows from the top of the significand —
                // significand bit 62 lands on the destination's top fraction bit
                // — and the **quiet bit is forced on**, because a narrowing store
                // is one of the places the architecture quiets a signalling NaN
                // rather than passing it through. A payload living only in the
                // dropped bits would leave a zero fraction, which encodes an
                // infinity rather than a NaN; forcing the quiet bit gives it
                // somewhere to land as well.
                let quiet = 1u64 << (fraction_bits - 1);
                let fraction = ((self.significand >> (63 - fraction_bits))
                    & ((1u64 << fraction_bits) - 1))
                    | quiet;
                return sign | max_exponent | fraction;
            }
            Class::Infinity => return sign | max_exponent,
            Class::Zero => return sign,
            Class::Normal | Class::Denormal => {}
        }

        let (negative, exponent, significand) = self.decompose();
        let bias = (1i32 << (exponent_bits - 1)) - 1;
        let precision = fraction_bits + 1;
        let emin = 1 - bias;
        let core = |emin| {
            let wide = (significand as u128) << 64;
            round_core(negative, exponent, wide, false, precision, emin, r.mode)
        };
        let Rounded {
            quotient,
            exponent: out,
            inexact,
            up,
        } = core(emin);
        // An unmasked underflow is raised by an exact tiny value too.
        if exponent < emin
            && (inexact || r.unmasked & Rounding::UNDERFLOW != 0)
            && core(i32::MIN / 2).exponent < emin
        {
            r.status |= Rounding::UNDERFLOW;
        }
        r.note(inexact, up);

        if quotient == 0 {
            return sign;
        }
        let hidden = 1u128 << (precision - 1);
        if quotient < hidden {
            // Subnormal in the destination format: the exponent field is zero
            // and the fraction carries the whole significand.
            return sign | quotient as u64;
        }
        if out > bias {
            let infinity = overflow_goes_to_infinity(negative, r.mode);
            r.status |= Rounding::OVERFLOW;
            r.note(true, infinity);
            return sign | (max_exponent - u64::from(!infinity));
        }
        sign | (((out + bias) as u64) << fraction_bits) | ((quotient - hidden) as u64)
    }

    /// The numeric comparison `FCOM`, `FCOMI`, `FTST` and `FICOM` report —
    /// IEEE ordering, so `+0` and `-0` are equal and a NaN is unordered.
    ///
    /// An unsupported encoding has no numeric value; it answers unordered, which
    /// is the same row the caller pairs with the invalid-operation flag.
    pub(crate) fn partial_cmp_ieee(self, other: F80) -> Option<std::cmp::Ordering> {
        use std::cmp::Ordering;
        let (a, b) = (self.class(), other.class());
        if matches!(a, Class::Nan | Class::Unsupported)
            || matches!(b, Class::Nan | Class::Unsupported)
        {
            return None;
        }
        let key = |x: F80, c: Class| -> (i32, u64) {
            match c {
                Class::Zero => (i32::MIN, 0),
                Class::Infinity => (i32::MAX, u64::MAX),
                _ => {
                    let (_, exponent, significand) = x.decompose();
                    (exponent, significand)
                }
            }
        };
        let (za, zb) = (a == Class::Zero, b == Class::Zero);
        if za && zb {
            return Some(Ordering::Equal);
        }
        let (sa, sb) = (self.is_sign_negative(), other.is_sign_negative());
        if sa != sb {
            return Some(if sa {
                Ordering::Less
            } else {
                Ordering::Greater
            });
        }
        let ordering = key(self, a).cmp(&key(other, b));
        Some(if sa { ordering.reverse() } else { ordering })
    }

    /// Round to an integral value under `mode` — `FRNDINT`, and the first half
    /// of every integer store.
    ///
    /// Precision control does not apply: the result is an integer the format
    /// holds exactly whenever the operand's magnitude is under `2^64`, and above
    /// that the operand was already integral.
    pub(crate) fn round_to_integral(self, r: &mut Rounding) -> F80 {
        match self.class() {
            Class::Nan | Class::Infinity | Class::Zero | Class::Unsupported => return self,
            Class::Normal | Class::Denormal => {}
        }
        let (sign, exponent, significand) = self.decompose();
        if exponent >= 63 {
            // Already integral — every bit of the significand is at or above the
            // units place.
            return self;
        }
        let (magnitude, status) =
            Self::round_integer_magnitude(sign, exponent, significand, r.mode);
        if let IntegerRounding::Inexact {
            increased_magnitude,
        } = status
        {
            r.note(true, increased_magnitude);
        }
        F80::from_u64_with_sign(magnitude, sign)
    }

    /// The finite nonzero input has exponent < 63, so even rounding away at
    /// the upper edge fits u64. Use the same discarded bits for PE/C1 and
    /// the integer itself; do not convert the rounded value back through f64.
    fn round_integer_magnitude(
        sign: bool,
        exponent: i32,
        significand: u64,
        mode: RoundingMode,
    ) -> (u64, IntegerRounding) {
        debug_assert!(exponent < 63);
        // The value is `significand · 2^(exponent - 63)`, so the fractional part
        // is the low `63 - exponent` bits. Widening to u128 is what keeps the
        // shift in range for the whole denormal span.
        let shift = (63 - exponent) as u32;
        let wide = significand as u128;
        let (integral, round_bit, sticky) = if shift >= 128 {
            (0u128, false, true)
        } else {
            let low = wide & ((1u128 << shift) - 1);
            let half = 1u128 << (shift - 1);
            (wide >> shift, low & half != 0, low & (half - 1) != 0)
        };
        let increased_magnitude = round_up(sign, round_bit, sticky, integral & 1 != 0, mode);
        let status = if round_bit || sticky {
            IntegerRounding::Inexact {
                increased_magnitude,
            }
        } else {
            IntegerRounding::Exact
        };
        (integral as u64 + u64::from(increased_magnitude), status)
    }

    /// Convert to a `bits`-wide signed integer under `mode`, reporting whether
    /// the value was representable.
    ///
    /// The report is separate from the result because the integer indefinite a
    /// failed conversion stores is also a legal in-range answer — `0x8000` at
    /// `m16int` is both — so no inspection of the stored bits can tell them
    /// apart. Same rule, and the same reason, as `float_to_int_checked`.
    pub(crate) fn to_int_checked(self, bits: u32, mode: RoundingMode) -> (i64, bool) {
        let (value, status) = self.to_int_with_status(bits, mode);
        (value, status == IntegerRounding::Invalid)
    }

    pub(crate) fn to_int_with_status(
        self,
        bits: u32,
        mode: RoundingMode,
    ) -> (i64, IntegerRounding) {
        let invalid = (-1i64 << (bits - 1), IntegerRounding::Invalid);
        match self.class() {
            Class::Nan | Class::Infinity | Class::Unsupported => return invalid,
            Class::Zero => return (0, IntegerRounding::Exact),
            Class::Normal | Class::Denormal => {}
        }
        let (sign, exponent, significand) = self.decompose();
        let (magnitude, status) = match exponent.cmp(&63) {
            std::cmp::Ordering::Greater => return invalid,
            std::cmp::Ordering::Equal => (significand, IntegerRounding::Exact),
            std::cmp::Ordering::Less => {
                Self::round_integer_magnitude(sign, exponent, significand, mode)
            }
        };
        let limit = 1u64 << (bits - 1);
        if magnitude > limit || (!sign && magnitude == limit) {
            invalid
        } else {
            (
                if sign {
                    magnitude.wrapping_neg() as i64
                } else {
                    magnitude as i64
                },
                status,
            )
        }
    }

    /// `FXTRACT`: the normalized unbiased exponent and the significand in
    /// `[1, 2)` carrying the operand's sign. Finite and nonzero only — the
    /// special rows are the caller's.
    pub(crate) fn split_exponent(self) -> (F80, F80) {
        let (sign, exponent, significand) = self.decompose();
        (
            F80::from_i64(exponent as i64),
            F80::new(sign, BIAS as u16, significand),
        )
    }

    /// Multiply by `2^scale` — `FSCALE`, and the exponent half of nothing else.
    /// Finite and nonzero only.
    pub(crate) fn scale_by(self, scale: i64, r: &mut Rounding) -> F80 {
        let (sign, exponent, significand) = self.decompose();
        // Saturating, because the exponent arithmetic must not wrap: a scale far
        // outside the format's range is an ordinary masked overflow or
        // underflow, and clamping into i32 reaches the same answer as the
        // unbounded value would.
        let shifted = (exponent as i64)
            .saturating_add(scale)
            .clamp(i32::MIN as i64 / 4, i32::MAX as i64 / 4) as i32;
        round_pack(sign, shifted, (significand as u128) << 64, false, r)
    }

    /// Round to `precision` significand bits under `mode`, leaving the value
    /// otherwise alone. What an arithmetic operation with a zero operand still
    /// owes the destination.
    pub(crate) fn round_to_precision(self, r: &mut Rounding) -> F80 {
        match self.class() {
            Class::Nan | Class::Infinity | Class::Zero | Class::Unsupported => self,
            Class::Normal | Class::Denormal => {
                let (sign, exponent, significand) = self.decompose();
                round_pack(sign, exponent, (significand as u128) << 64, false, r)
            }
        }
    }
}

/// Should a masked overflow produce an infinity, or the largest finite value?
///
/// Round-to-nearest always overflows to infinity; the directed modes do so only
/// when they are rounding *toward* the infinity in question.
fn overflow_goes_to_infinity(sign: bool, mode: RoundingMode) -> bool {
    match mode {
        RoundingMode::Nearest => true,
        RoundingMode::Zero => false,
        RoundingMode::Down => sign,
        RoundingMode::Up => !sign,
    }
}

/// Does the discarded tail round the retained significand up?
#[inline]
fn round_up(sign: bool, round_bit: bool, sticky: bool, lsb_odd: bool, mode: RoundingMode) -> bool {
    match mode {
        RoundingMode::Nearest => round_bit && (sticky || lsb_odd),
        RoundingMode::Zero => false,
        RoundingMode::Down => sign && (round_bit || sticky),
        RoundingMode::Up => !sign && (round_bit || sticky),
    }
}

/// What [`round_core`] decided.
struct Rounded {
    quotient: u128,
    exponent: i32,
    inexact: bool,
    /// The magnitude grew.
    up: bool,
}

/// **The one rounding decision in this module.**
///
/// The infinitely precise result is `significand · 2^(exponent - 127)` plus, if
/// `sticky`, some strictly positive amount below the low bit — the caller's
/// exact remainder. `significand` must be normalized with bit 127 set.
///
/// Returns the quotient `q` and exponent `e` describing the rounded value as `q · 2^(e - (precision-1))`,
/// where `q < 2^(precision-1)` means the result landed in the destination's
/// subnormal range and `e` is `emin`. The caller packs that into whichever
/// format it is heading for, which is the only thing the 80-bit and the two IEEE
/// destinations do differently.
///
/// The subnormal case is not a special path: narrowing the retained significand
/// by `emin - exponent` bits *is* gradual underflow, and it is the same
/// arithmetic. Getting this wrong in the obvious way — rounding at `precision`
/// bits and then shifting — is precisely the double rounding this whole module
/// exists to stop doing.
fn round_core(
    sign: bool,
    exponent: i32,
    significand: u128,
    sticky: bool,
    precision: u32,
    emin: i32,
    mode: RoundingMode,
) -> Rounded {
    debug_assert!(
        significand >> 127 == 1,
        "round_core needs a normalized significand"
    );
    debug_assert!((1..=64).contains(&precision));

    let subnormal_by = emin - exponent;
    let drop = (128 - precision as i32) + subnormal_by.max(0);

    let (quotient, round_bit, tail) = if drop >= 129 {
        (0u128, false, true)
    } else if drop == 128 {
        (0u128, significand >> 127 == 1, significand << 1 != 0)
    } else {
        let d = drop as u32;
        let half = 1u128 << (d - 1);
        let low = significand & ((1u128 << d) - 1);
        (significand >> d, low & half != 0, low & (half - 1) != 0)
    };
    let tail = tail || sticky;

    let up = round_up(sign, round_bit, tail, quotient & 1 != 0, mode);
    let mut quotient = quotient + up as u128;
    let mut out = if subnormal_by > 0 { emin } else { exponent };
    if subnormal_by <= 0 && quotient >> precision != 0 {
        // The rounding carried out of the top of the significand.
        quotient >>= 1;
        out += 1;
    }
    Rounded {
        quotient,
        exponent: out,
        inexact: round_bit || tail,
        up,
    }
}

/// How one instruction rounds, and what its roundings reported.
pub(crate) struct Rounding {
    /// Significand bits of a register result.
    pub(crate) precision: u32,
    pub(crate) mode: RoundingMode,
    /// The OE and UE bits of the control word that are *clear*: such an
    /// overflow or underflow delivers the result with its exponent wrapped.
    pub(crate) unmasked: u16,
    /// PE, UE, OE and C1 as the status word holds them.
    pub(crate) status: u16,
}

impl Rounding {
    pub(crate) fn new(precision: u32, mode: RoundingMode) -> Rounding {
        Rounding {
            precision,
            mode,
            unmasked: 0,
            status: 0,
        }
    }

    pub(crate) fn from_control_word(control_word: u16) -> Rounding {
        Rounding {
            unmasked: !control_word & (Self::OVERFLOW | Self::UNDERFLOW),
            ..Rounding::new(
                precision_from_control_word(control_word),
                RoundingMode::from_x87_control_word(control_word),
            )
        }
    }

    pub(crate) const ZERO_DIVIDE: u16 = 0x0004;
    pub(crate) const OVERFLOW: u16 = 0x0008;
    pub(crate) const UNDERFLOW: u16 = 0x0010;
    pub(crate) const PRECISION: u16 = 0x0020;
    pub(crate) const ROUNDED_UP: u16 = 0x0200;
    /// What an unmasked overflow takes off the exponent and an unmasked
    /// underflow adds to it (SDM Vol. 1 8.5.4, 8.5.5).
    const WRAP: i32 = 24576;

    fn note(&mut self, inexact: bool, up: bool) {
        self.status &= !Self::ROUNDED_UP;
        if inexact {
            self.status |= Self::PRECISION;
            if up {
                self.status |= Self::ROUNDED_UP;
            }
        }
    }
}

/// [`round_core`] packed back into an [`F80`], overflow and underflow included.
fn round_pack(sign: bool, exponent: i32, significand: u128, sticky: bool, r: &mut Rounding) -> F80 {
    let core = |emin| {
        round_core(
            sign,
            exponent,
            significand,
            sticky,
            r.precision,
            emin,
            r.mode,
        )
    };
    let mut result = core(EMIN);
    // Tiny is judged after rounding, as if the exponent had no bound.
    if exponent < EMIN {
        let free = core(i32::MIN / 2);
        if free.exponent < EMIN {
            if r.unmasked & Rounding::UNDERFLOW != 0 {
                r.status |= Rounding::UNDERFLOW;
                result = free;
                result.exponent += Rounding::WRAP;
            } else if result.inexact {
                r.status |= Rounding::UNDERFLOW;
            }
        }
    }
    if result.exponent > EMAX {
        r.status |= Rounding::OVERFLOW;
        if r.unmasked & Rounding::OVERFLOW != 0 {
            result.exponent -= Rounding::WRAP;
        } else {
            let infinity = overflow_goes_to_infinity(sign, r.mode);
            r.note(true, infinity);
            return if infinity {
                F80::infinity_with_sign(sign)
            } else {
                F80::max_finite(sign, r.precision)
            };
        }
    }
    r.note(result.inexact, result.up);
    if result.quotient == 0 {
        return F80::zero_with_sign(sign);
    }
    // FSCALE can leave the range even after the exponent has been wrapped.
    if result.exponent > EMAX {
        r.note(true, true);
        return F80::infinity_with_sign(sign);
    }
    if result.exponent < EMIN {
        r.note(true, false);
        return F80::zero_with_sign(sign);
    }
    let significand = (result.quotient as u64) << (64 - r.precision);
    if result.quotient >> (r.precision - 1) == 0 {
        // Denormal: the exponent field is zero and the significand carries the
        // leading zeros that say so.
        return F80::new(sign, 0, significand);
    }
    F80::new(sign, (result.exponent + BIAS) as u16, significand)
}

/// The precision-control field of an x87 control word (bits 9:8) as a
/// significand width.
///
/// `11b` is the 64-bit double-extended the FPU powers up in, `10b` is 53 and
/// `00b` is 24. `01b` is reserved by the SDM; this host behaves as though it
/// were `11b` — the divergence rates measured at `0x017F` in
/// `tests/differential/x87.rs` match `0x037F`'s, not `0x027F`'s — and that is
/// what it is mapped to.
pub(crate) fn precision_from_control_word(control_word: u16) -> u32 {
    match (control_word >> 8) & 0b11 {
        0b00 => 24,
        0b10 => 53,
        _ => 64,
    }
}

/// `a + b`, rounded to `precision` bits under `mode`. Neither operand is a NaN
/// or unsupported — `x87_binary` has already answered for those.
pub(crate) fn add(a: F80, b: F80, r: &mut Rounding) -> F80 {
    let (ca, cb) = (a.class(), b.class());
    if ca == Class::Infinity || cb == Class::Infinity {
        return match (ca, cb) {
            (Class::Infinity, Class::Infinity) => {
                if a.is_sign_negative() == b.is_sign_negative() {
                    a
                } else {
                    F80::INDEFINITE
                }
            }
            (Class::Infinity, _) => a,
            _ => b,
        };
    }
    if ca == Class::Zero && cb == Class::Zero {
        // Two zeros keep a sign only when they agree; otherwise the sum is
        // positive, except under round-toward-negative where IEEE-754 gives -0.
        let sign = if a.is_sign_negative() == b.is_sign_negative() {
            a.is_sign_negative()
        } else {
            r.mode == RoundingMode::Down
        };
        return F80::zero_with_sign(sign);
    }
    if ca == Class::Zero {
        return b.round_to_precision(r);
    }
    if cb == Class::Zero {
        return a.round_to_precision(r);
    }

    let (sa, ea, ma) = a.decompose();
    let (sb, eb, mb) = b.decompose();
    // Work with the larger magnitude first, so the alignment shift is a right
    // shift and the subtraction cannot borrow past the top.
    let ((sa, ea, ma), (sb, eb, mb)) = if (ea, ma) >= (eb, mb) {
        ((sa, ea, ma), (sb, eb, mb))
    } else {
        ((sb, eb, mb), (sa, ea, ma))
    };

    let difference = (ea - eb) as u32;
    let large = (ma as u128) << 64;
    // The significands sit at bits 127..64, so a shift of up to 64 is exact and
    // `sticky` can only be set beyond that — where, as the subtraction below
    // relies on, the result cannot lose more than one leading bit.
    let (small, sticky) = if difference >= 128 {
        (0u128, true)
    } else {
        let full = (mb as u128) << 64;
        let shifted = full >> difference;
        (shifted, difference > 0 && (full << (128 - difference)) != 0)
    };

    if sa == sb {
        let (sum, carry) = large.overflowing_add(small);
        if carry {
            return round_pack(
                sa,
                ea + 1,
                (sum >> 1) | (1 << 127),
                sticky || sum & 1 != 0,
                r,
            );
        }
        return round_pack(sa, ea, sum, sticky, r);
    }

    // Opposite signs: subtract, borrowing one unit for the sticky tail. The
    // borrow is safe because a nonzero tail implies `difference > 64`, which
    // puts `small` below `2^64` and `large` at `2^127` or above.
    let difference_value = large - small - sticky as u128;
    if difference_value == 0 {
        return F80::zero_with_sign(r.mode == RoundingMode::Down);
    }
    let shift = difference_value.leading_zeros();
    round_pack(sa, ea - shift as i32, difference_value << shift, sticky, r)
}

/// `a - b`. The x87 NaN rule is decided on the operands as given, so the
/// negation happens here rather than at the call site.
pub(crate) fn sub(a: F80, b: F80, r: &mut Rounding) -> F80 {
    add(a, -b, r)
}

pub(crate) fn mul(a: F80, b: F80, r: &mut Rounding) -> F80 {
    let (ca, cb) = (a.class(), b.class());
    let sign = a.is_sign_negative() != b.is_sign_negative();
    if ca == Class::Infinity || cb == Class::Infinity {
        if ca == Class::Zero || cb == Class::Zero {
            return F80::INDEFINITE;
        }
        return F80::infinity_with_sign(sign);
    }
    if ca == Class::Zero || cb == Class::Zero {
        return F80::zero_with_sign(sign);
    }

    let (_, ea, ma) = a.decompose();
    let (_, eb, mb) = b.decompose();
    // Exact: the product of two 64-bit significands is 128 bits, with its
    // leading one at bit 127 or 126.
    let product = (ma as u128) * (mb as u128);
    let shift = product.leading_zeros();
    round_pack(sign, ea + eb + 1 - shift as i32, product << shift, false, r)
}

// Q96 operands below 3. Multiplication in two 48-bit limbs gives the
// upper product exactly, without a 256-bit dependency.
fn product_q96(a: u128, b: u128) -> u128 {
    const MASK: u128 = (1 << 48) - 1;
    let (ah, al) = (a >> 48, a & MASK);
    let (bh, bl) = (b >> 48, b & MASK);
    ah * bh + ((ah * bl + al * bh + ((al * bl) >> 48)) >> 48)
}

/// Finite in-range argument for FSIN, FCOS, FSINCOS and FPTAN.
#[derive(Clone, Copy)]
pub(crate) enum TrigArgument {
    Tiny(F80),
    Series(F80),
}

impl TrigArgument {
    pub(crate) fn new(x: F80) -> Self {
        // |x| <= 2^-32. At the endpoint 1-cos(x) < 2^-65, half the
        // spacing below one. The cubic corrections to sin and tan are
        // also smaller than half a binary80 ulp of x throughout this region.
        let exp = x.biased_exponent();
        if exp < (BIAS - 32) as u16 || (exp == (BIAS - 32) as u16 && x.significand == 1 << 63) {
            Self::Tiny(x)
        } else {
            Self::Series(x)
        }
    }

    pub(crate) fn sin(self, r: &mut Rounding) -> F80 {
        match self {
            Self::Tiny(x) => just_beside(x, false, r),
            Self::Series(x) => primary_trig::Phase::new(x).single(true, r),
        }
    }

    pub(crate) fn cos(self, r: &mut Rounding) -> F80 {
        match self {
            Self::Tiny(x) if x.is_zero() => F80::ONE,
            Self::Tiny(_) => just_beside(F80::ONE, false, r),
            Self::Series(x) => primary_trig::Phase::new(x).single(false, r),
        }
    }

    pub(crate) fn sin_cos(self, r: &mut Rounding) -> (F80, F80) {
        match self {
            Self::Series(x) => {
                let p = primary_trig::Phase::new(x);
                (p.single(true, r), p.single(false, r))
            }
            _ => (self.sin(r), self.cos(r)),
        }
    }

    pub(crate) fn tan(self, r: &mut Rounding) -> F80 {
        match self {
            Self::Tiny(x) => just_beside(x, true, r),
            Self::Series(x) => primary_trig::Phase::new(x).tangent(r),
        }
    }
}

/// Round a real value strictly between x and the midpoint to its neighbour
/// of greater (or lesser) magnitude. Zero itself is exact for sin and tan.
/// For the tiny trig functions only the side of the midpoint matters: never
/// form x^3 or narrow the significand. round_pack handles gradual underflow.
fn just_beside(x: F80, greater: bool, r: &mut Rounding) -> F80 {
    if x.is_zero() {
        return x;
    }
    let (sign, exp, sig) = x.decompose();
    let wide = u128::from(sig) << 64;
    let (exp, wide) = if greater {
        (exp, wide)
    } else if wide == (1 << 127) {
        (exp - 1, u128::MAX)
    } else {
        (exp, wide - 1)
    };
    round_pack(sign, exp, wide, true, r)
}

/// Fixed-point arithmetic local to the primary trigonometric series. Three
/// fraction limbs give at least 96 extra bits below the last binary80 bit
/// anywhere in (2^-32, 1]. The head limb is used for carries and division.
/// No host floating-point environment or heap allocation is involved.
mod primary_trig {
    use super::{F80, Rounding, round_pack};

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Fixed([u64; 4]);

    impl Fixed {
        const ZERO: Self = Self([0; 4]);
        const ONE: Self = Self([0, 0, 0, 1]);

        fn argument(x: F80) -> Self {
            let (_, e, m) = x.decompose();
            debug_assert!((-32..=0).contains(&e));
            let shift = (192 + e - 63) as usize;
            let mut words = [0; 4];
            let i = shift / 64;
            words[i] = m << (shift % 64);
            if !shift.is_multiple_of(64) {
                words[i + 1] = m >> (64 - shift % 64);
            }
            Self(words)
        }

        fn add(self, other: Self) -> Self {
            let mut a = self.0;
            let mut carry = false;
            for (x, y) in a.iter_mut().zip(other.0) {
                (*x, carry) = x.carrying_add(y, carry);
            }
            debug_assert!(!carry);
            Self(a)
        }

        fn sub(self, other: Self) -> Self {
            let mut a = self.0;
            let mut borrow = false;
            for (x, y) in a.iter_mut().zip(other.0) {
                (*x, borrow) = x.borrowing_sub(y, borrow);
            }
            debug_assert!(!borrow);
            Self(a)
        }

        fn at_least(self, other: Self) -> bool {
            self.0.iter().rev().cmp(other.0.iter().rev()).is_ge()
        }

        fn mul(self, other: Self) -> Self {
            let mut w = [0u64; 8];
            for (i, a) in self.0.into_iter().enumerate() {
                let mut carry = 0;
                for (j, b) in other.0.into_iter().enumerate() {
                    let v = u128::from(a) * u128::from(b) + u128::from(w[i + j]) + carry;
                    w[i + j] = v as u64;
                    carry = v >> 64;
                }
                w[i + 4] = carry as u64;
            }
            debug_assert_eq!(w[7], 0);
            Self([w[3], w[4], w[5], w[6]])
        }

        fn div_small(self, d: u32) -> Self {
            let mut w = self.0;
            let mut rem = 0;
            for a in w.iter_mut().rev() {
                let v = rem << 64 | u128::from(*a);
                *a = (v / u128::from(d)) as u64;
                rem = v % u128::from(d);
            }
            Self(w)
        }

        fn pack(self, sign: bool, scale: i32, r: &mut Rounding) -> F80 {
            let i = self
                .0
                .iter()
                .rposition(|&a| a != 0)
                .expect("nonzero primary angle");
            let word = self.0[i];
            let shift = word.leading_zeros();
            let next = if i > 0 { self.0[i - 1] } else { 0 };
            let window = (u128::from(word) << 64) | u128::from(next);
            // The window always includes the guard bit. Anything beneath it
            // can affect rounding only through sticky.
            let sticky = self.0[..i.saturating_sub(1)].iter().any(|&a| a != 0);
            round_pack(
                sign,
                i as i32 * 64 - 192 + 63 - shift as i32 + scale,
                window << shift,
                sticky,
                r,
            )
        }

        fn ratio(mut self, mut d: Self, sign: bool, mut e: i32, r: &mut Rounding) -> F80 {
            // Extract the guard bit and sticky remainder before rounding. The
            // two series have independent scales near odd multiples of pi/2.
            while self.at_least(d.add(d)) {
                d = d.add(d);
                e += 1;
            }
            while !self.at_least(d) {
                self = self.add(self);
                e -= 1;
            }
            self = self.sub(d);
            let mut m = 1u128;
            for _ in 0..64 {
                self = self.add(self);
                let bit = self.at_least(d);
                if bit {
                    self = self.sub(d);
                }
                m = (m << 1) | u128::from(bit);
            }
            round_pack(sign, e, m << 63, self != Self::ZERO, r)
        }
    }

    fn series(x: Fixed, square: Fixed, sine: bool) -> Fixed {
        // Successive terms decrease by at least the factorial denominator;
        // consecutive partial sums enclose the mathematical result. Truncating
        // each multiply/divide costs <2 fixed-point units per recurrence
        // (plus propagated error). Stop when the stored term vanishes.
        let mut term = if sine { x } else { Fixed::ONE };
        let mut sum = term;
        let mut n = u32::from(sine) + 1;
        let mut subtract = true;
        loop {
            term = term.mul(square).div_small(n * (n + 1));
            if term == Fixed::ZERO {
                return sum;
            }
            sum = if subtract {
                sum.sub(term)
            } else {
                sum.add(term)
            };
            subtract = !subtract;
            n += 2;
        }
    }

    /// Evaluate the short sine/cosine series in the correct quadrant. Keep
    /// the scale of the odd series separately: next to a pole its leading
    /// operand may be 2^-65, but its relative guard precision must not shrink.
    pub(super) struct Phase {
        square: Fixed,
        sine_lead: Fixed,
        sine_scale: i32,
        swap: bool,
        sin_negative: bool,
        cos_negative: bool,
    }

    impl Phase {
        pub(super) fn new(x: F80) -> Self {
            let (negative, e, m) = x.decompose();
            if e < 0 || (e == 0 && m == 1 << 63) {
                let a = Fixed::argument(x);
                return Self {
                    square: a.mul(a),
                    sine_lead: a,
                    sine_scale: 0,
                    swap: false,
                    sin_negative: negative,
                    cos_negative: false,
                };
            }

            // Intel SDM vol. 1 section 8.3.8: Pi = 0.C90FDAA22168C234C * 2^2.
            // In units of 2^-65 its half is an odd 66-bit integer. The caller
            // handled |x| >= 2^63, so the entire dividend fits in u128.
            const HALF_PI: u128 = 0x3_243f_6a88_85a3_08d3;
            debug_assert!((0..63).contains(&e));
            let dividend = u128::from(m) << (e + 2);
            let q = dividend / HALF_PI;
            let rem = dividend % HALF_PI;
            let upper = rem * 2 > HALF_PI;
            let quadrant = ((q + u128::from(upper)) & 3) as u8;
            let r = if upper { HALF_PI - rem } else { rem };
            // No nonzero F80 input is an exact pole or zero of this model:
            // the odd divisor cannot divide a 64-bit significand times 2^n.
            debug_assert_ne!(r, 0);

            // Exact residual r*2^-65, and its normalized mantissa in [1,2),
            // both on the 192-fraction-bit grid. r has at most 65 bits.
            let a = Fixed([0, (r as u64) << 63, (r >> 1) as u64, 0]);
            let shift = r.leading_zeros();
            let norm = r << shift;
            let lead = Fixed([0, (norm as u64) << 1, (norm >> 63) as u64, 1]);
            let swap = quadrant & 1 != 0;
            Self {
                square: a.mul(a),
                sine_lead: lead,
                sine_scale: 127 - shift as i32 - 65,
                swap,
                sin_negative: negative ^ (quadrant & 2 != 0) ^ (!swap && upper),
                cos_negative: ((quadrant + 1) & 2 != 0) ^ (swap && upper),
            }
        }

        fn component(&self, sine: bool) -> (Fixed, i32, bool) {
            let odd = sine ^ self.swap;
            (
                series(self.sine_lead, self.square, odd),
                if odd { self.sine_scale } else { 0 },
                if sine {
                    self.sin_negative
                } else {
                    self.cos_negative
                },
            )
        }
        pub(super) fn single(&self, sine: bool, r: &mut Rounding) -> F80 {
            let (m, e, sign) = self.component(sine);
            m.pack(sign, e, r)
        }
        pub(super) fn tangent(&self, r: &mut Rounding) -> F80 {
            let (s, se, ss) = self.component(true);
            let (c, ce, cs) = self.component(false);
            s.ratio(c, ss ^ cs, se - ce, r)
        }
    }
}

/// Alternating Taylor factor atan(z)/z, 0 <= z <= 1/2, in Q96. Each
/// successive power is at most a quarter of its predecessor.
fn atan_factor_q96(z: u128) -> u128 {
    let square = product_q96(z, z);
    let mut sum = 1 << 96;
    let mut power = square;
    let mut odd = 3;
    while power >= odd {
        let term = power / odd;
        if odd & 2 != 0 {
            sum -= term;
        } else {
            sum += term;
        }
        power = product_q96(power, square);
        odd += 2;
    }
    sum
}

/// atan2(y, x) with no narrowing of either operand. The caller handles NaNs
/// and unsupported encodings. PC does not shorten a transcendental result.
pub(crate) fn atan2(y: F80, x: F80, r: &mut Rounding) -> F80 {
    // floor(pi * 2^96). Carry 32 guard bits past the register precision.
    const PI: u128 = 0x3_243f_6a88_85a3_08d3_1319_8a2e;
    let neg = y.is_sign_negative();
    let left = x.is_sign_negative();
    let mut pack = |m: u128, scale: i32, sticky: bool| {
        if m == 0 {
            F80::zero_with_sign(neg)
        } else {
            let shift = m.leading_zeros();
            round_pack(neg, 127 - shift as i32 + scale, m << shift, sticky, r)
        }
    };
    let mut constant = |m| pack(m, -96, false);
    if y.is_zero() || (x.is_infinite() && !y.is_infinite()) {
        return constant(if left { PI } else { 0 });
    }
    if x.is_zero() || (y.is_infinite() && !x.is_infinite()) {
        return constant(PI / 2);
    }
    if x.is_infinite() {
        return constant(if left { 3 * PI / 4 } else { PI / 4 });
    }

    // Reduce to an acute angle with ratio in (0, 1]. decompose also
    // normalizes both true and pseudo-denormals before comparing magnitudes.
    let (_, xe, xm) = x.decompose();
    let (_, ye, ym) = y.decompose();
    let swap = (ye, ym) > (xe, xm);
    let ((se, sm), (le, lm)) = if swap {
        ((xe, xm), (ye, ym))
    } else {
        ((ye, ym), (xe, xm))
    };
    let (e, sig, residue) = finite_quotient(se, sm, le, lm);
    let (m, scale, sticky) = if e >= -1 && (e == 0 || sig > 1 << 127) {
        // r > 1/2: atan(r) = pi/4 - atan((1-r)/(1+r)). Form both
        // sums in integers before dividing so neighbours of one stay distinct.
        let hi = u128::from(lm) << (le - se);
        let lo = u128::from(sm);
        let den = hi + lo;
        let mut rem = hi - lo;
        let mut z = 0;
        for _ in 0..3 {
            rem <<= 32;
            z = (z << 32) | (rem / den);
            rem %= den;
        }
        (PI / 4 - product_q96(z, atan_factor_q96(z)), -96, false)
    } else if e <= -34 {
        // atan(r) = r - r^3/3 + O(r^5). At this exponent the omitted
        // tail is below one bit of the 128-bit normalized significand.
        // Keep the exponent outside the fraction even for binary80 subnormals.
        let f = sig >> 31;
        let cube = product_q96(product_q96(f, f), f);
        let corr = (cube / 3).checked_shr((-31 - 2 * e) as u32).unwrap_or(0);
        // Even when r is an exact power of two and its correction is too
        // small to store, atan(r) is strictly below it (directed rounding).
        (
            sig - corr - u128::from(corr == 0 && !residue),
            e - 127,
            true,
        )
    } else {
        let f = sig >> 31;
        (product_q96(f, atan_factor_q96(f >> -e)), e - 96, false)
    };
    if !swap && !left {
        return pack(m, scale, sticky);
    }
    let a = m.checked_shr((-96 - scale) as u32).unwrap_or(0);
    let rad = match (swap, left) {
        (true, true) => PI / 2 + a,
        (true, false) => PI / 2 - a,
        _ => PI - a,
    };
    constant(rad)
}

/// Given z = (zn / 2^96) / 2^shift, return 2*atanh(z)/ln(2)
/// in units of 2^(-96-shift). Retain relative precision even for tiny z.
fn atanh_log2(zn: u128, shift: u32) -> u128 {
    const Q: u128 = 1 << 96;
    // round((2/ln(2)) * 2^96)
    const TWO_LOG2_E: u128 = 0x2_e2a8_eca5_705f_c2ee_fa1f_fb42;

    let z = zn.checked_shr(shift).unwrap_or(0);
    let z2 = product_q96(z, z);
    // atanh(z)/z = 1 + z^2/3 + z^4/5 + ... . Positive terms decrease
    // by at least a factor of 9 (z <= 1/3); stop when the contribution is below Q96.
    let mut sum = Q;
    let mut power = z2;
    let mut odd = 3;
    while power >= odd {
        sum += power / odd;
        power = product_q96(power, z2);
        odd += 2;
    }
    product_q96(product_q96(zn, sum), TWO_LOG2_E)
}

/// Finite positive x, other than a power of two: approximate log2(x) as
/// sign * magnitude * 2^scale. Keep guard bits for the final multiply by y.
fn log2_parts(x: F80) -> (bool, u128, i32) {
    let (_, mut e, sig) = x.decompose();
    let sig = u128::from(sig);
    // x = 2^e * m, with 3/4 <= m <= 3/2. Around one the *integer*
    // subtraction is exact on both sides; neither neighbour collapses to one.
    let below = sig > (3 << 62);
    let unit = if below {
        e += 1;
        1u128 << 64
    } else {
        1u128 << 63
    };
    let delta = sig.abs_diff(unit) as u64;
    debug_assert_ne!(delta, 0);
    let shift = delta.leading_zeros();
    let denom = sig + unit;
    // z = |m-1|/(m+1) <= 1/5. Normalize the numerator *before*
    // division so tiny z has the same relative precision as ordinary z.
    let mut rem = u128::from(delta << shift);
    let mut zn = 0;
    for _ in 0..3 {
        rem <<= 32;
        zn = (zn << 32) | (rem / denom);
        rem %= denom;
    }
    let frac = atanh_log2(zn, shift);
    if e == 0 {
        return (below, frac, -96 - shift as i32);
    }
    let frac = (frac >> shift) as i128;
    let total = (i128::from(e) << 96) + if below { -frac } else { frac };
    (total < 0, total.unsigned_abs(), -96)
}

/// y * log2(x) for operands already screened for NaNs and unsupported
/// encodings. Only the final result is packed to guest precision.
pub(crate) fn mul_log2(x: F80, y: F80, r: &mut Rounding) -> F80 {
    if x.is_zero() {
        if !y.is_zero() && !y.is_infinite() {
            r.status |= Rounding::ZERO_DIVIDE;
        }
        return mul(y, F80::NEG_INFINITY, r);
    }
    if x.is_sign_negative() {
        return F80::INDEFINITE;
    }
    if x.is_infinite() {
        return mul(y, F80::INFINITY, r);
    }
    if x.significand.is_power_of_two() {
        return mul(y, x.split_exponent().0, r);
    }
    let negative = x.biased_exponent() < BIAS as u16;
    let sign = y.is_sign_negative() ^ negative;
    if y.is_zero() {
        return F80::zero_with_sign(sign);
    }
    if y.is_infinite() {
        return F80::infinity_with_sign(sign);
    }
    let (log_sign, mag, scale) = log2_parts(x);
    debug_assert_eq!(log_sign, negative);
    scaled_log_product(y, sign, mag, scale, r)
}

/// Multiply a finite nonzero y by the fixed-point magnitude mag * 2^scale.
fn scaled_log_product(y: F80, sign: bool, mag: u128, scale: i32, r: &mut Rounding) -> F80 {
    let (_, ye, ym) = y.decompose();
    let shift = mag.leading_zeros();
    let log = mag << shift;
    // 128 x 64 -> 192 bits. Keep the low limb for the normalization bit
    // and sticky tail: narrowing log2(x) before multiplying rounds twice.
    let lo = u128::from(log as u64) * u128::from(ym);
    let hi = (log >> 64) * u128::from(ym) + (lo >> 64);
    let lo = lo as u64;
    let norm = hi.leading_zeros();
    debug_assert!(norm <= 1);
    let exp = ye + scale + 128 - shift as i32 - norm as i32;
    let (sig, sticky) = if norm == 0 {
        (hi, lo != 0)
    } else {
        ((hi << 1) | u128::from(lo >> 63), (lo << 1) != 0)
    };
    round_pack(sign, exp, sig, sticky, r)
}

/// F2XM1 on nonzero finite inputs with |x| < 1. Factor out x before
/// evaluating the exponential so even an extended subnormal keeps its
/// own exponent up to the final rounding.
pub(crate) fn exp2_minus_one(x: F80, r: &mut Rounding) -> F80 {
    const Q: u128 = 1 << 96;
    const LN2: u128 = 0xb172_17f7_d1cf_79ab_c9e3_b398; // round(ln(2) * Q)
    let (negative, e, sig) = x.decompose();
    debug_assert!(e < 0);
    let abs_x = (u128::from(sig) << 33)
        .checked_shr((-e) as u32)
        .unwrap_or(0);
    let z = product_q96(abs_x, LN2);
    // exprel(t) = (exp(t)-1)/t = 1 + t/2! + t^2/3! + ...
    // |t| <= ln(2) and successive absolute terms decrease. The negative
    // series alternates; subtracting its first term cannot exhaust Q.
    let mut factor = Q;
    let mut term = Q;
    for n in 2.. {
        term = product_q96(term, z) / n;
        if term == 0 {
            break;
        }
        if negative && n % 2 == 0 {
            factor -= term;
        } else {
            factor += term;
        }
    }
    scaled_log_product(x, negative, product_q96(LN2, factor), -96, r)
}

/// FYL2XP1 with already-screened operands. Its specified finite interval
/// is contained in |x| < 1/2. Outside that half-unit window 1 + x is rounded
/// first; no numerical accuracy is promised there.
pub(crate) fn mul_log2p1(x: F80, y: F80, r: &mut Rounding) -> F80 {
    if x.biased_exponent() >= (BIAS - 1) as u16 {
        let sum = add(x, F80::ONE, &mut Rounding::new(64, r.mode));
        return mul_log2(sum, y, r);
    }
    if x.is_zero() || y.is_zero() || y.is_infinite() {
        // log2(1+x) has the sign of x, including either signed zero.
        return mul(x, y, r);
    }

    // log2(1+x) = 2*atanh(x/(2+x))/ln(2). Keep x's exponent separate
    // rather than form 1+x. Even the smallest subnormal x can be paired
    // with a large y to produce an ordinary, nonzero final answer.
    let (negative, e, sig) = x.decompose();
    let shift = (-1 - e) as u32;
    const Q: u128 = 1 << 96;
    let num = u128::from(sig) << 32; // Q96 times the normalized mantissa / 2
    let x_q96 = num.checked_shr(shift).unwrap_or(0);
    let denom = if negative {
        2 * Q - x_q96
    } else {
        2 * Q + x_q96
    };
    // zn/Q ~= (mantissa/2)/(2+x). Four base-2^24 quotient digits keep
    // the shifted remainder below 2^123, even at the largest denominator.
    let mut rem = num;
    let mut zn = 0;
    for _ in 0..4 {
        rem <<= 24;
        zn = (zn << 24) | (rem / denom);
        rem %= denom;
    }
    let mag = atanh_log2(zn, shift);
    scaled_log_product(
        y,
        negative ^ y.is_sign_negative(),
        mag,
        -96 - shift as i32,
        r,
    )
}

/// One FPREM/FPREM1 step for a finite dividend and a nonzero modulus. None means the
/// guest must reduce again; otherwise return the three low quotient bits.
pub(crate) fn remainder_step(a: F80, b: F80, nearest: bool, r: &mut Rounding) -> (F80, Option<u8>) {
    if a.is_zero() {
        return (a, Some(0));
    }
    if b.is_infinite() {
        // An unchanged arithmetic value still has a canonical encoding:
        // a pseudo-denormal uses exponent one on output.
        return (a.round_to_precision(r), Some(0));
    }
    let (negative, ea, ma) = a.decompose();
    let (_, eb, mb) = b.decompose();
    let d = ea - eb;
    // A remainder magnitude in units of 2^(e-63). It is an exact multiple
    // of the format's smallest subnormal, so neither guest RC nor PC applies.
    let mut pack = |m: u64, e: i32, sign: bool| {
        if m == 0 {
            return F80::zero_with_sign(sign);
        }
        let shift = m.leading_zeros();
        round_pack(
            sign,
            e - shift as i32,
            u128::from(m << shift) << 64,
            false,
            r,
        )
    };
    if d < 0 {
        // |a| < |b|. For the nearest quotient, the only alternatives are
        // zero and one; a half tie chooses the even quotient zero.
        if nearest && d == -1 && ma > mb {
            let difference = 2 * u128::from(mb) - u128::from(ma);
            return (pack(difference as u64, ea, !negative), Some(1));
        }
        return (pack(ma, ea, negative), Some(0));
    }
    let partial = d >= 64;
    // The SDM allows implementation-dependent N in [32,63]. Choose it so
    // the contribution removed from a partial dividend has 32 low zero
    // quotient bits. Each call consumes only one bounded integer division.
    let n = if partial { 32 + d % 32 } else { d };
    let num = u128::from(ma) << n;
    let den = u128::from(mb);
    let rem = num % den;
    if partial {
        return (pack(rem as u64, ea - n, negative), None);
    }
    let q = num / den;
    let up = nearest && (2 * rem > den || (2 * rem == den && q & 1 != 0));
    let mag = if up { den - rem } else { rem };
    (
        pack(mag as u64, eb, negative ^ up),
        Some(((q + u128::from(up)) & 7) as u8),
    )
}

pub(crate) fn div(a: F80, b: F80, r: &mut Rounding) -> F80 {
    let (ca, cb) = (a.class(), b.class());
    let sign = a.is_sign_negative() != b.is_sign_negative();
    if ca == Class::Infinity {
        return if cb == Class::Infinity {
            F80::INDEFINITE
        } else {
            F80::infinity_with_sign(sign)
        };
    }
    if cb == Class::Infinity {
        return F80::zero_with_sign(sign);
    }
    if cb == Class::Zero {
        return if ca == Class::Zero {
            F80::INDEFINITE
        } else {
            r.status |= Rounding::ZERO_DIVIDE;
            F80::infinity_with_sign(sign)
        };
    }
    if ca == Class::Zero {
        return F80::zero_with_sign(sign);
    }

    let (_, ea, ma) = a.decompose();
    let (_, eb, mb) = b.decompose();
    let (exponent, sig, sticky) = finite_quotient(ea, ma, eb, mb);
    round_pack(sign, exponent, sig, sticky, r)
}

/// Divide two normalized finite significands, preserving 128 result bits
/// and the nonzero remainder for a single final rounding.
fn finite_quotient(ea: i32, ma: u64, eb: i32, mb: u64) -> (i32, u128, bool) {
    // Scale the numerator so the 128-bit quotient lands with its leading one at
    // bit 127 exactly, which is what removes the post-division normalizing shift
    // — and with it the only place a sticky tail could have been scaled up past
    // the low bit it stands for.
    let (numerator, exponent) = if ma >= mb {
        ((ma as u128) << 63, ea - eb)
    } else {
        ((ma as u128) << 64, ea - eb - 1)
    };
    let divisor = mb as u128;
    let high = numerator / divisor;
    let remainder = numerator % divisor;
    let low = (remainder << 64) / divisor;
    let residue = (remainder << 64) % divisor;
    (exponent, (high << 64) | low, residue != 0)
}

/// `sqrt(a)`. A negative operand — other than `-0`, which is its own square root
/// under IEEE-754 — is the caller's invalid operation, not this function's.
pub(crate) fn sqrt(a: F80, r: &mut Rounding) -> F80 {
    match a.class() {
        Class::Zero => return a,
        Class::Infinity => return a,
        Class::Normal | Class::Denormal => {}
        Class::Nan | Class::Unsupported => return F80::INDEFINITE,
    }

    let (sign, exponent, significand) = a.decompose();
    // The value is `significand · 2^(exponent - 63)`; halve the exponent, which
    // needs it even, paying for an odd one by doubling the significand.
    let scale = exponent - 63;
    let (radicand, scale) = if scale & 1 != 0 {
        ((significand as u128) << 1, scale - 1)
    } else {
        (significand as u128, scale)
    };
    // Left-shift by an even amount into the top of a u128, so the integer square
    // root has its full 64 bits.
    let lift = if radicand >> 64 != 0 { 62u32 } else { 64 };
    let lifted = radicand << lift;

    let root = lifted.isqrt();
    let remainder = lifted - root * root;
    // One more binary digit, by the schoolbook step on `4·lifted`: the next bit
    // is set exactly when the remainder has grown past the current root. That
    // makes 65 significand bits, which is one more than any precision control
    // asks for, and `residue` is the sticky tail beneath them.
    let bit = (remainder > root) as u128;
    let residue = 4 * remainder - bit * (4 * root + 1);
    let root = 2 * root + bit;

    round_pack(
        sign,
        (scale - lift as i32) / 2 + 63,
        root << 63,
        residue != 0,
        r,
    )
}

#[cfg(test)]
#[path = "f80/apfloat_tests.rs"]
mod apfloat_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn rn(x: F80) -> f64 {
        x.to_f64()
    }

    #[test]
    fn the_memory_format_round_trips_bit_for_bit() {
        for value in [
            F80::ZERO,
            F80::NEG_ZERO,
            F80::ONE,
            F80::INFINITY,
            F80::NEG_INFINITY,
            F80::INDEFINITE,
            F80::new(false, 1, 0x0000_0000_0000_0001),
            F80::new(true, 0, 0x0000_0000_0000_0001),
            F80::new(false, 0x7FFE, u64::MAX),
        ] {
            assert_eq!(F80::from_bytes(value.to_bytes()), value);
        }
    }

    #[test]
    fn one_point_five_encodes_as_the_manual_documents() {
        assert_eq!(
            F80::from_f64(1.5).to_bytes(),
            [0, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0x3F]
        );
    }

    #[test]
    fn every_f64_widens_and_narrows_unchanged() {
        for value in [
            1.0f64,
            -1.5,
            0.0,
            -0.0,
            f64::MIN_POSITIVE,
            5e-324,
            f64::MAX,
            f64::INFINITY,
            f64::NEG_INFINITY,
            std::f64::consts::PI,
        ] {
            assert_eq!(rn(F80::from_f64(value)), value, "round trip {value}");
        }
        assert!(rn(F80::from_f64(f64::NAN)).is_nan());
        assert!(rn(F80::from_f64(-0.0)).is_sign_negative());
    }

    #[test]
    fn an_f64_denormal_is_a_normal_here() {
        assert_eq!(F80::from_f64(5e-324).class(), Class::Normal);
        assert_eq!(F80::from_f64(0.0).class(), Class::Zero);
    }

    #[test]
    fn the_unsupported_encodings_are_named() {
        // Unnormal: integer bit clear with a nonzero exponent field.
        assert_eq!(F80::new(false, 100, 1).class(), Class::Unsupported);
        // A pseudo-denormal is *not* one of them, measured — see `class`.
        assert_eq!(F80::new(false, 0, 1 << 63).class(), Class::Denormal);
        // Pseudo-infinity and pseudo-NaN.
        assert_eq!(F80::new(false, 0x7FFF, 0).class(), Class::Unsupported);
        assert_eq!(F80::new(false, 0x7FFF, 1).class(), Class::Unsupported);
        // And a real denormal is not one of them.
        assert_eq!(F80::new(false, 0, 1).class(), Class::Denormal);
    }

    /// The whole point of the module, in the smallest form that shows it:
    /// `2^31 / (2^31 - 2^-22)` at 64-bit precision rounds to exactly 1.0, and
    /// the `f64` engine's single rounding at 53 bits gave the next double up.
    #[test]
    fn the_default_precision_quotient_lands_on_one() {
        let a = F80::from_f64(f64::from_bits(0x41e0_0000_0000_0000));
        let b = F80::from_f64(f64::from_bits(0x41df_ffff_ffff_ffff));
        let quotient = div(a, b, &mut Rounding::new(64, RoundingMode::Nearest));
        assert_eq!(
            quotient.to_ieee_bits(11, 52, &mut Rounding::new(64, RoundingMode::Nearest)),
            0x3ff0_0000_0000_0000
        );
        // And at 53-bit precision control the same division rounds once, to the
        // next double above 1.0 — the answer the old engine gave everywhere.
        let narrow = div(a, b, &mut Rounding::new(53, RoundingMode::Nearest));
        assert_eq!(
            narrow.to_ieee_bits(11, 52, &mut Rounding::new(64, RoundingMode::Nearest)),
            0x3ff0_0000_0000_0001
        );
    }

    /// The subnormal half: a 53-bit-precision quotient that is a normal in an
    /// 80-bit register and lands on a halfway point of `f64`'s subnormal grid.
    #[test]
    fn the_subnormal_quotient_rounds_twice() {
        let a = F80::from_f64(f64::from_bits(0x800f_ffff_ffff_ffff));
        let b = F80::from_f64(f64::from_bits(0x4006_035d_ecbe_fd85));
        let quotient = div(a, b, &mut Rounding::new(53, RoundingMode::Nearest));
        assert_eq!(
            quotient.to_ieee_bits(11, 52, &mut Rounding::new(64, RoundingMode::Nearest)),
            0x8005_d090_8d82_8e8c
        );
    }

    #[test]
    fn arithmetic_agrees_with_f64_where_f64_is_exact() {
        // At 53-bit precision and inside f64's exponent range, every operation
        // here is the f64 one — which is what keeps the existing hardware-
        // verified roster green.
        let cases = [
            (1.0f64, 3.0f64),
            (-2.5, 7.25),
            (1e300, 1e-300),
            (std::f64::consts::PI, std::f64::consts::E),
            (0.1, 0.3),
            (-1.0, -1.0),
        ];
        for (x, y) in cases {
            let (a, b) = (F80::from_f64(x), F80::from_f64(y));
            let m = RoundingMode::Nearest;
            assert_eq!(rn(add(a, b, &mut Rounding::new(53, m))), x + y, "{x} + {y}");
            assert_eq!(rn(sub(a, b, &mut Rounding::new(53, m))), x - y, "{x} - {y}");
            assert_eq!(rn(mul(a, b, &mut Rounding::new(53, m))), x * y, "{x} * {y}");
            assert_eq!(rn(div(a, b, &mut Rounding::new(53, m))), x / y, "{x} / {y}");
            assert_eq!(
                rn(sqrt(a.abs(), &mut Rounding::new(53, m))),
                x.abs().sqrt(),
                "sqrt({x})"
            );
        }
    }

    #[test]
    fn square_root_is_exact_on_squares() {
        for n in 1u64..2000 {
            let value = F80::from_u64_with_sign(n * n, false);
            let root = sqrt(value, &mut Rounding::new(64, RoundingMode::Nearest));
            assert_eq!(root, F80::from_u64_with_sign(n, false), "sqrt({})", n * n);
        }
    }

    #[test]
    fn rounding_modes_move_the_answer_the_way_they_say() {
        let third = |mode| div(F80::ONE, F80::from_f64(3.0), &mut Rounding::new(64, mode));
        let down = third(RoundingMode::Down).significand;
        let up = third(RoundingMode::Up).significand;
        assert_eq!(up - down, 1, "the two directed modes bracket by one ulp");
        assert_eq!(third(RoundingMode::Zero).significand, down);
        // A third's tail past bit 0 is `1010…`, above half, so nearest goes up
        // — and the assertion is worth writing that way round: an implementation
        // that ignored the mode entirely would pass a test that expected
        // nearest to agree with truncation.
        assert_eq!(third(RoundingMode::Nearest).significand, up);
        assert_eq!(down, 0xAAAA_AAAA_AAAA_AAAA);
    }

    #[test]
    fn overflow_and_underflow_are_masked_the_way_the_modes_say() {
        let huge = F80::new(false, 0x7FFE, u64::MAX);
        let m = RoundingMode::Nearest;
        assert_eq!(
            mul(huge, F80::from_f64(2.0), &mut Rounding::new(64, m)),
            F80::INFINITY
        );
        assert_eq!(
            mul(
                huge,
                F80::from_f64(2.0),
                &mut Rounding::new(64, RoundingMode::Zero)
            ),
            F80::max_finite(false, 64)
        );
        let tiny = F80::new(false, 0, 1);
        assert_eq!(
            div(tiny, F80::from_f64(4.0), &mut Rounding::new(64, m)),
            F80::ZERO
        );
        assert_eq!(
            div(
                tiny,
                F80::from_f64(4.0),
                &mut Rounding::new(64, RoundingMode::Up)
            ),
            F80::new(false, 0, 1),
            "rounding up cannot flush a positive value to zero"
        );
    }

    #[test]
    fn gradual_underflow_is_one_rounding_and_not_two() {
        // A quotient just below the smallest normal: the significand has to be
        // narrowed to the denormal grid *before* it is rounded, not after.
        let smallest_normal = F80::new(false, 1, 1 << 63);
        let quotient = div(
            smallest_normal,
            F80::from_f64(2.0),
            &mut Rounding::new(64, RoundingMode::Nearest),
        );
        assert_eq!(quotient, F80::new(false, 0, 1 << 62));
        assert_eq!(quotient.class(), Class::Denormal);
    }

    #[test]
    fn integer_conversion_reports_range_rather_than_inspecting_the_result() {
        let m = RoundingMode::Zero;
        assert_eq!(
            F80::from_f64(-32768.5).to_int_checked(16, m),
            (-32768, false)
        );
        assert_eq!(F80::from_f64(32768.0).to_int_checked(16, m), (-32768, true));
        assert_eq!(
            F80::from_i64(i64::MIN).to_int_checked(64, m),
            (i64::MIN, false)
        );
        assert_eq!(F80::INFINITY.to_int_checked(32, m), (-2147483648, true));
    }

    /// `FILD m64int` used to round: an `f64` holds 53 bits and the architecture
    /// converts into 64. It does not any more.
    #[test]
    fn every_signed_64_bit_integer_is_exact() {
        for value in [i64::MAX, i64::MIN, (1i64 << 53) + 1, -((1i64 << 62) + 3)] {
            let widened = F80::from_i64(value);
            assert_eq!(
                widened.to_int_checked(64, RoundingMode::Zero),
                (value, false),
                "fild/fistp {value}"
            );
        }
    }

    #[test]
    fn comparison_is_ieee_and_not_bitwise() {
        use std::cmp::Ordering;
        assert_eq!(
            F80::ZERO.partial_cmp_ieee(F80::NEG_ZERO),
            Some(Ordering::Equal)
        );
        assert_eq!(
            F80::NEG_INFINITY.partial_cmp_ieee(F80::from_f64(-1e300)),
            Some(Ordering::Less)
        );
        assert_eq!(F80::INDEFINITE.partial_cmp_ieee(F80::ONE), None);
        assert_eq!(
            F80::new(false, 100, 1).partial_cmp_ieee(F80::ONE),
            None,
            "an unsupported encoding has no place in the ordering"
        );
        // A denormal against the smallest normal, which needs the normalizing
        // decomposition to order correctly.
        assert_eq!(
            F80::new(false, 0, u64::MAX >> 1).partial_cmp_ieee(F80::new(false, 1, 1 << 63)),
            Some(Ordering::Less)
        );
    }
}
