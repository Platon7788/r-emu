//! Bit-exact binary16 conversions. No dependence on host FP state.
use super::RoundingMode;
use super::fp_exceptions::{DE, IE, OE, PE, UE};

pub(super) fn widen(bits: u16) -> (u32, u32) {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = u32::from((bits >> 10) & 31);
    let frac = u32::from(bits & 1023);
    let (mag, flags) = match (exp, frac) {
        (0, 0) => (0, 0),
        (0, f) => {
            let p = f.ilog2();
            (((p + 103) << 23) | ((f ^ (1 << p)) << (23 - p)), 0)
        }
        (31, 0) => (0x7f80_0000, 0),
        (31, f) => (0x7fc0_0000 | (f << 13), if f & 512 == 0 { IE } else { 0 }),
        _ => (((exp + 112) << 23) | (frac << 13), 0),
    };
    (sign | mag, flags)
}

// All callers discard at least thirteen bits from a 24-bit significand.
fn rounded(sig: u32, shift: u32, nearest: bool, away: bool) -> (u32, bool) {
    if shift >= 32 {
        return (u32::from(away && sig != 0), sig != 0);
    }
    let q = sig >> shift;
    let rem = sig & ((1 << shift) - 1);
    let half = 1 << (shift - 1);
    let inc = (away && rem != 0) || (nearest && (rem > half || (rem == half && q & 1 != 0)));
    (q + u32::from(inc), rem != 0)
}

pub(super) fn narrow(bits: u32, mode: RoundingMode, daz: bool) -> (u16, u32) {
    let sign = ((bits >> 16) as u16) & 0x8000;
    let exp = (bits >> 23) & 255;
    let frac = bits & 0x007f_ffff;
    if exp == 255 {
        return if frac == 0 {
            (sign | 0x7c00, 0)
        } else {
            (
                sign | 0x7e00 | (frac >> 13) as u16,
                if frac & 0x0040_0000 == 0 { IE } else { 0 },
            )
        };
    }
    if exp == 0 && (frac == 0 || daz) {
        return (sign, 0);
    }
    let nearest = mode == RoundingMode::Nearest;
    let away = matches!(
        (sign == 0, mode),
        (true, RoundingMode::Up) | (false, RoundingMode::Down)
    );
    let sig = frac | if exp != 0 { 1 << 23 } else { 0 };
    let (normal, inexact) = rounded(sig, 13, nearest, away);
    if exp >= 113 {
        if exp > 142 || (exp == 142 && normal == 2048) {
            return (
                sign | if nearest || away { 0x7c00 } else { 0x7bff },
                OE | PE,
            );
        }
        return (
            sign | (((exp - 113) * 1024 + normal) as u16),
            if inexact { PE } else { 0 },
        );
    }
    let (value, inexact) = rounded(sig, 126 - exp.max(1), nearest, away);
    let mut flags = if exp == 0 { DE } else { 0 };
    if inexact {
        flags |= PE;
        // Test tininess after rounding to the target precision with unbounded
        // exponent, not from the exponent field of the delivered result.
        if exp < 112 || normal < 2048 {
            flags |= UE;
        }
    }
    (sign | value as u16, flags)
}
