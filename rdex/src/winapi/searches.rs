//! Texts the way `shlwapi` looks through them.

use remu64::Result;

use super::formatted::{self, From};
use super::text::letters::lower;
use super::units::{encoded, find, read, read_some, width, write};
use super::world::languages::{IGNORE_CASE, in_order};
use super::world::{Row, pairs};
use super::{ApiCall, ShimAbi, probe_work};

const OUT_OF_MEMORY: u64 = 0x8007_000e;

fn lowered(text: Vec<u16>) -> Vec<u16> {
    text.into_iter().map(lower).collect()
}

/// Where in argument 0 the answer is, if it is anywhere.
fn place(call: &mut ApiCall<'_>, wide: bool, found: Option<usize>) -> Result<u64> {
    let at = call.arg(0)?;
    Ok(found.map_or(0, |index| at + index as u64 * width(wide)))
}

/// `LPTSTR StrStr(LPCTSTR, LPCTSTR)`, and without regard to case.
fn search(call: &mut ApiCall<'_>, wide: bool, any_case: bool) -> Result<u64> {
    let (at, own) = (call.arg(0)?, call.arg(1)?);
    if at == 0 || own == 0 {
        return Ok(0);
    }
    let (mut all, mut own) = (read(call, at, wide)?, read(call, own, wide)?);
    if any_case {
        (all, own) = (lowered(all), lowered(own));
    }
    let found = find(&all, &own)?;
    place(call, wide, found.filter(|_| !own.is_empty()))
}

/// `LPTSTR StrRStrI(LPCTSTR, LPCTSTR end, LPCTSTR)`: the last one.
fn search_last(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (at, end, own) = (call.arg(0)?, call.arg(1)?, call.arg(2)?);
    let most = match end {
        0 => u64::MAX,
        end => end.saturating_sub(at) / width(wide),
    };
    let all = lowered(read_some(call, at, wide, most)?);
    let own = lowered(read(call, own, wide)?);
    let (mut from, mut last) = (0, None);
    while !own.is_empty()
        && let Some(found) = find(&all[from..], &own)?
    {
        last = Some(from + found);
        from += found + 1;
    }
    place(call, wide, last)
}

/// `LPTSTR StrChr(LPCTSTR, WORD)`, and without regard to case.
fn letter(call: &mut ApiCall<'_>, wide: bool, any_case: bool) -> Result<u64> {
    let (at, wanted) = (call.arg(0)?, call.arg_u32(1)? as u16);
    let change = |unit| if any_case { lower(unit) } else { unit };
    let text = read(call, at, wide)?;
    let mut text = text.iter();
    let found = text.position(|unit| change(*unit) == change(wanted));
    place(call, wide, found)
}

/// `LPTSTR StrRChr(LPCTSTR, LPCTSTR end, WORD)`: the last one.
fn last_letter(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (at, end, wanted) = (call.arg(0)?, call.arg(1)?, call.arg_u32(2)? as u16);
    let most = match end {
        0 => u64::MAX,
        end => end.saturating_sub(at) / width(wide),
    };
    let text = read_some(call, at, wide, most)?;
    let found = text.iter().rposition(|unit| *unit == wanted);
    place(call, wide, found)
}

/// `int StrCmp(LPCTSTR, LPCTSTR)`, and `StrCmpN`, which has how many letters to look at.
fn compare(call: &mut ApiCall<'_>, wide: bool, flags: u32, some: bool) -> Result<u64> {
    let (one, other) = (call.arg(0)?, call.arg(1)?);
    let most = match some {
        true => call.arg_u32(2)?.into(),
        false => u64::MAX,
    };
    let one = read_some(call, one, wide, most)?;
    let other = read_some(call, other, wide, most)?;
    let order = in_order(call, &one, &other, flags)?;
    Ok(order as i32 as u32 as u64)
}

/// `int StrSpn(LPCTSTR, LPCTSTR)`, how many letters are some of those, and `StrCSpn`,
/// how many are none.
fn span(call: &mut ApiCall<'_>, wide: bool, none: bool, any_case: bool) -> Result<u64> {
    let (at, set) = (call.arg(0)?, call.arg(1)?);
    let (mut all, mut set) = (read(call, at, wide)?, read(call, set, wide)?);
    if any_case {
        (all, set) = (lowered(all), lowered(set));
    }
    probe_work::access(all.len() as u64 * set.len() as u64 / 64)?;
    let own = all.iter().take_while(|unit| set.contains(unit) != none);
    Ok(own.count() as u64)
}

/// `BOOL StrTrim(LPTSTR, LPCTSTR)`.
fn trim(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (at, set) = (call.arg(0)?, call.arg(1)?);
    let (text, set) = (read(call, at, wide)?, read(call, set, wide)?);
    probe_work::access(text.len() as u64 * set.len() as u64 / 64)?;
    let first = text.iter().position(|unit| !set.contains(unit));
    let last = text.iter().rposition(|unit| !set.contains(unit));
    let own = match (first, last) {
        (Some(first), Some(last)) => &text[first..=last],
        _ => &[],
    };
    if own.len() == text.len() {
        return Ok(0);
    }
    write(call, at, own, wide)?;
    Ok(1)
}

/// Copy a text to memory of its own.
fn keep(call: &mut ApiCall<'_>, text: &[u16], wide: bool) -> Result<u64> {
    let mut bytes = encoded(text, wide);
    bytes.extend(encoded(&[0], wide));
    let (engine, state) = call.split();
    let Some(at) = state.heap.allocate(engine, bytes.len() as u64, false)? else {
        return Ok(0);
    };
    probe_work::write(call.engine(), at, &bytes)?;
    Ok(at)
}

/// `LPTSTR StrDup(LPCTSTR)`.
fn copy(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let at = call.arg(0)?;
    let text = read(call, at, wide)?;
    keep(call, &text, wide)
}

/// `HRESULT SHStrDup(LPCTSTR, LPWSTR *)`: the copy is wide.
fn copy_wide(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (at, to) = (call.arg(0)?, call.arg(1)?);
    let text = read(call, at, wide)?;
    let made = keep(call, &text, true)?;
    call.write_pointer(to, made)?;
    Ok(if made == 0 { OUT_OF_MEMORY } else { 0 })
}

/// `LPWSTR StrCpyN(LPWSTR, LPCWSTR, int room)`, and `StrCpy`, which has no room to keep to.
fn fill(call: &mut ApiCall<'_>, some: bool) -> Result<u64> {
    let (to, from) = (call.arg(0)?, call.arg(1)?);
    let room = match some {
        true => u64::from(call.arg_u32(2)?),
        false => u64::MAX,
    };
    if room as i32 > 0 || !some {
        let text = read_some(call, from, true, room - 1)?;
        write(call, to, &text, true)?;
    }
    Ok(to)
}

/// `LPTSTR StrNCat(LPTSTR, LPCTSTR, int)`: one letter less than that, and `StrCatW`.
fn add(call: &mut ApiCall<'_>, wide: bool, some: bool) -> Result<u64> {
    let (to, from) = (call.arg(0)?, call.arg(1)?);
    let most = match some {
        true => u64::from(call.arg_u32(2)?).saturating_sub(1),
        false => u64::MAX,
    };
    let mut text = read(call, to, wide)?;
    text.extend(read_some(call, from, wide, most)?);
    write(call, to, &text, wide)?;
    Ok(to)
}

/// The number at the start of `text`, which may be one of 16 digits.
fn number(text: &[u16], hex: bool) -> Option<u32> {
    let digit = |unit: &u16, base| char::from_u32((*unit).into())?.to_digit(base);
    let is = |unit: Option<&u16>, letters: &str| {
        unit.is_some_and(|unit| letters.encode_utf16().any(|letter| letter == *unit))
    };
    let (text, base) = match text {
        [zero, x, rest @ ..] if hex && is(Some(zero), "0") && is(Some(x), "xX") => (rest, 16),
        text => (text, 10),
    };
    let digits = text.iter().map_while(|unit| digit(unit, base));
    digits.fold(None, |all: Option<u32>, digit| {
        let all = all.unwrap_or(0);
        Some(all.wrapping_mul(base).wrapping_add(digit))
    })
}

/// `int StrToInt(LPCTSTR)`.
fn to_number(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let at = call.arg(0)?;
    let text = read(call, at, wide)?;
    let (minus, rest) = match text.split_first() {
        Some((first, rest)) if *first == u16::from(b'-') => (true, rest),
        _ => (false, &text[..]),
    };
    let value = number(rest, false).unwrap_or(0);
    Ok(if minus { value.wrapping_neg() } else { value }.into())
}

/// `BOOL StrToIntEx(LPCTSTR, DWORD flags, int *)`.
fn to_number_ex(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (at, hex, to) = (call.arg(0)?, call.arg_u32(1)? != 0, call.arg(2)?);
    let text = read(call, at, wide)?;
    let spaces = text.iter().take_while(|unit| [9, 10, 32].contains(*unit));
    let mut rest = &text[spaces.count()..];
    let minus = rest.first() == Some(&u16::from(b'-'));
    if minus || rest.first() == Some(&u16::from(b'+')) {
        rest = &rest[1..];
    }
    let found = number(rest, hex);
    let value = found.unwrap_or(0);
    call.write_u32(to, if minus { value.wrapping_neg() } else { value })?;
    Ok(found.is_some().into())
}

/// `int wnsprintf(LPTSTR, int room, LPCTSTR format, …)`, and `wvnsprintf`.
fn print(call: &mut ApiCall<'_>, wide: bool, listed: bool) -> Result<u64> {
    let (to, room, format) = (call.arg(0)?, call.arg_u32(1)? as usize, call.arg(2)?);
    let format = read(call, format, wide)?;
    let from = match listed {
        true => From::List(call.arg(3)?),
        false => From::Own(3),
    };
    let text = formatted::written(call, &format, from, wide)?;
    if room == 0 {
        return Ok(u32::MAX.into());
    }
    let kept = text.len().min(room - 1);
    write(call, to, &text[..kept], wide)?;
    Ok(if kept < text.len() {
        u32::MAX.into()
    } else {
        kept as u64
    })
}

#[rustfmt::skip]
pub(super) const PAIRS: &[Row] = pairs! {
    "StrStrA" "StrStrW" 2 |call, wide| search(call, wide, false);
    "StrStrIA" "StrStrIW" 2 |call, wide| search(call, wide, true);
    "StrRStrIA" "StrRStrIW" 3 search_last;
    "StrChrA" "StrChrW" 2 |call, wide| letter(call, wide, false);
    "StrChrIA" "StrChrIW" 2 |call, wide| letter(call, wide, true);
    "StrRChrA" "StrRChrW" 3 last_letter;
    "StrCmpNA" "StrCmpNW" 3 |call, wide| compare(call, wide, 0, true);
    "StrCmpNIA" "StrCmpNIW" 3 |call, wide| compare(call, wide, IGNORE_CASE, true);
    "StrSpnA" "StrSpnW" 2 |call, wide| span(call, wide, false, false);
    "StrCSpnA" "StrCSpnW" 2 |call, wide| span(call, wide, true, false);
    "StrCSpnIA" "StrCSpnIW" 2 |call, wide| span(call, wide, true, true);
    "StrTrimA" "StrTrimW" 2 trim;
    "StrDupA" "StrDupW" 1 copy;
    "SHStrDupA" "SHStrDupW" 2 copy_wide;
    "StrNCatA" "StrNCatW" 3 |call, wide| add(call, wide, true);
    "StrToIntA" "StrToIntW" 1 to_number;
    "StrToIntExA" "StrToIntExW" 3 to_number_ex;
    "wvnsprintfA" "wvnsprintfW" 4 |call, wide| print(call, wide, true);
};

pub(super) const HANDLERS: &[Row] = &[
    ("wnsprintfA", ShimAbi::Cdecl, |call| {
        print(call, false, false)
    }),
    ("wnsprintfW", ShimAbi::Cdecl, |call| {
        print(call, true, false)
    }),
    ("StrCmpW", ShimAbi::stdcall(2), |call| {
        compare(call, true, 0, false)
    }),
    ("StrCmpIW", ShimAbi::stdcall(2), |call| {
        compare(call, true, IGNORE_CASE, false)
    }),
    ("StrCpyW", ShimAbi::stdcall(2), |call| fill(call, false)),
    ("StrCpyNW", ShimAbi::stdcall(3), |call| fill(call, true)),
    ("StrCatW", ShimAbi::stdcall(2), |call| {
        add(call, true, false)
    }),
];
