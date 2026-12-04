//! Text at both widths, as units of UTF-16, and what `user32` does with it.

use remu64::Result;

use super::text::letters::{kind, lower, upper};
use super::text::{narrowed, widened};
use super::world::{Row, pairs};
use super::{ApiCall, ShimAbi, probe_work};

/// Whether a letter is upper case, lower case, a digit, or any letter (`GetStringTypeW`).
const UPPER: u16 = 1;
const LOWER: u16 = 2;
const DIGIT: u16 = 4;
const LETTER: u16 = 0x100;

pub(super) fn width(wide: bool) -> u64 {
    if wide { 2 } else { 1 }
}

/// The unit at `at`.
pub(super) fn unit(call: &ApiCall<'_>, at: u64, wide: bool) -> Result<u16> {
    if wide {
        return probe_work::read_u16(call.engine_ref(), at);
    }
    Ok(widened(probe_work::read_u8(call.engine_ref(), at)?))
}

/// The text at `at`, of `most` units at most, without its end.
pub(super) fn read_some(call: &ApiCall<'_>, at: u64, wide: bool, most: u64) -> Result<Vec<u16>> {
    let mut text = Vec::new();
    for n in 0..most {
        match unit(call, at.wrapping_add(n * width(wide)), wide)? {
            0 => break,
            unit => text.push(unit),
        }
    }
    Ok(text)
}

pub(super) fn read(call: &ApiCall<'_>, at: u64, wide: bool) -> Result<Vec<u16>> {
    if at == 0 {
        return Err(call.fail("there is no text at the address 0"));
    }
    read_some(call, at, wide, u64::MAX)
}

/// Where `own` is in `all`. Each place that may be it counts as work.
pub(super) fn find(all: &[u16], own: &[u16]) -> Result<Option<usize>> {
    let Some(first) = own.first() else {
        return Ok(Some(0));
    };
    for (at, part) in all.windows(own.len()).enumerate() {
        if part[0] == *first {
            probe_work::access(1 + own.len() as u64 / 8)?;
            if part == own {
                return Ok(Some(at));
            }
        }
    }
    Ok(None)
}

/// `text` as the guest has it.
pub(super) fn encoded(text: &[u16], wide: bool) -> Vec<u8> {
    if wide {
        return text.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    }
    text.iter().map(|unit| narrowed(*unit)).collect()
}

/// Write `text` and its end to `at`.
pub(super) fn write(call: &mut ApiCall<'_>, at: u64, text: &[u16], wide: bool) -> Result<()> {
    let mut bytes = encoded(text, wide);
    bytes.extend(encoded(&[0], wide));
    probe_work::write(call.engine(), at, &bytes)
}

/// `LPTSTR CharUpper(LPTSTR)`, and `CharLower`: a text, or one letter.
fn change(call: &mut ApiCall<'_>, wide: bool, to: fn(u16) -> u16) -> Result<u64> {
    let at = call.arg(0)?;
    if at > 0xFFFF {
        let text = read(call, at, wide)?;
        let text = Vec::from_iter(text.into_iter().map(to));
        write(call, at, &text, wide)?;
        return Ok(at);
    }
    Ok(match wide {
        true => to(at as u16).into(),
        false => narrowed(to(widened(at as u8))).into(),
    })
}

/// `DWORD CharUpperBuff(LPTSTR, DWORD)`, and `CharLowerBuff`.
fn change_some(call: &mut ApiCall<'_>, wide: bool, to: fn(u16) -> u16) -> Result<u64> {
    let (at, count) = (call.arg(0)?, call.arg_u32(1)?);
    for n in 0..u64::from(count) {
        let at = at.wrapping_add(n * width(wide));
        let own = to(unit(call, at, wide)?);
        probe_work::write(call.engine(), at, &encoded(&[own], wide))?;
    }
    Ok(count.into())
}

/// `LPTSTR CharNext(LPCTSTR)`.
fn next(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let at = call.arg(0)?;
    let ended = unit(call, at, wide)? == 0;
    Ok(if ended { at } else { at + width(wide) })
}

/// `LPTSTR CharPrev(LPCTSTR start, LPCTSTR)`.
fn previous(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (start, at) = (call.arg(0)?, call.arg(1)?);
    Ok(if at <= start { start } else { at - width(wide) })
}

/// `BOOL IsCharAlpha(TCHAR)`, and the others.
fn is(call: &mut ApiCall<'_>, wide: bool, kinds: u16) -> Result<u64> {
    let letter = call.arg_u32(0)?;
    let letter = if wide {
        letter as u16
    } else {
        widened(letter as u8)
    };
    Ok((kind(letter) & kinds != 0).into())
}

pub(super) const PAIRS: &[Row] = pairs! {
    "CharUpperA" "CharUpperW" 1 |call, wide| change(call, wide, upper);
    "CharLowerA" "CharLowerW" 1 |call, wide| change(call, wide, lower);
    "CharUpperBuffA" "CharUpperBuffW" 2 |call, wide| change_some(call, wide, upper);
    "CharLowerBuffA" "CharLowerBuffW" 2 |call, wide| change_some(call, wide, lower);
    "CharNextA" "CharNextW" 1 next;
    "CharPrevA" "CharPrevW" 2 previous;
    "IsCharAlphaA" "IsCharAlphaW" 1 |call, wide| is(call, wide, LETTER);
    "IsCharAlphaNumericA" "IsCharAlphaNumericW" 1 |call, wide| is(call, wide, LETTER | DIGIT);
    "IsCharUpperA" "IsCharUpperW" 1 |call, wide| is(call, wide, UPPER);
    "IsCharLowerA" "IsCharLowerW" 1 |call, wide| is(call, wide, LOWER);
};
