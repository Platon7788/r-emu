//! What a language does to texts: their order, and how dates and times are written.
//!
//! The machine is English (United States) everywhere, and there is the invariant
//! language. Other languages, and the order of letters beyond ASCII, end the run by
//! name.

use remu64::Result;

use super::disk::answer;
use super::tree::{Done, Failure};
use super::{Row, give, place, world_of};
use crate::winapi::dates::{self, Date};
use crate::winapi::exceptions::{CallOutcome, Reentrant, reentrant_placeholder};
use crate::winapi::plain::unit;
use crate::winapi::{
    ApiCall, GuestEngine, GuestHooks, Invoked, ShimAbi, WindowsEnvironment, probe_work,
};

const INVALID_PARAMETER: u32 = 87;
const INSUFFICIENT_BUFFER: u32 = 122;
const INVALID_FLAGS: u32 = 1004;

pub(in crate::winapi) const IGNORE_CASE: u32 = 0x11;
const IGNORE_SYMBOLS: u32 = 4;
const DIGITS_AS_NUMBERS: u32 = 8;
const SYMBOL_SORT: u32 = 0x1000;
/// The flags that mean something for other letters only.
const OTHER_LETTERS: u32 = 0x0803_0022;

/// Marks in their order. After them come the digits and the letters.
const MARKS: &str = " \t\n\u{b}\u{c}\r!\"#$%&()*,./:;?@[\\]^_`{|}~+<=>";

/// What the order of a text rests on: its letters, then which are capitals, then its
/// hyphens, apostrophes and control characters.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Order(Vec<usize>, Vec<u8>, Vec<(usize, u8)>);

/// `None` when there is a letter beyond ASCII.
fn order(text: &[u16], flags: u32) -> Option<Order> {
    let mut order = Order(Vec::new(), Vec::new(), Vec::new());
    for unit in text {
        let letter = u8::try_from(*unit).ok().filter(u8::is_ascii)?;
        if letter == 0 {
            continue;
        }
        let mark = MARKS.bytes().position(|mark| mark == letter);
        let special = mark.is_none() && !letter.is_ascii_alphanumeric();
        if flags & IGNORE_SYMBOLS != 0 && !letter.is_ascii_alphanumeric() {
            continue;
        }
        if special && flags & SYMBOL_SORT == 0 {
            // The earlier one comes last.
            order.2.push((usize::MAX - order.0.len(), rank(letter)));
            continue;
        }
        order.0.push(match mark {
            _ if special => rank(letter).into(),
            Some(mark) => 0x100 + mark,
            None => 0x200 + usize::from(letter.to_ascii_lowercase()),
        });
        let capital = letter.is_ascii_uppercase() && flags & IGNORE_CASE == 0;
        order.1.push(u8::from(capital));
    }
    while order.1.last() == Some(&0) {
        order.1.pop();
    }
    Some(order)
}

/// The control characters come first, then the apostrophe and the hyphen.
fn rank(special: u8) -> u8 {
    match special {
        b'\'' => 0x80,
        b'-' => 0x82,
        control => control,
    }
}

/// A text of `length`, or up to its end when that is negative.
fn read(call: &mut ApiCall<'_>, at: u64, length: u32, wide: bool) -> Result<Vec<u16>> {
    let mut text = Vec::new();
    let length = if (length as i32) < 0 {
        u32::MAX
    } else {
        length
    };
    for index in 0..length {
        let next = match wide {
            true => unit(call, at, length, index)?,
            false => {
                let at = at.wrapping_add(index.into());
                let byte = probe_work::read_u8(call.engine_ref(), at)?;
                Some(byte.into()).filter(|byte| length != u32::MAX || *byte != 0)
            }
        };
        match next {
            Some(next) => text.push(next),
            None => break,
        }
    }
    Ok(text)
}

fn compared(
    call: &mut ApiCall<'_>,
    flags: u32,
    texts: [(u64, u32); 2],
    wide: bool,
) -> Result<std::cmp::Ordering> {
    let one = read(call, texts[0].0, texts[0].1, wide)?;
    let other = read(call, texts[1].0, texts[1].1, wide)?;
    in_order(call, &one, &other, flags)
}

/// The order of two texts as a person reads them.
pub(in crate::winapi) fn in_order(
    call: &ApiCall<'_>,
    one: &[u16],
    other: &[u16],
    flags: u32,
) -> Result<std::cmp::Ordering> {
    if one == other {
        return Ok(std::cmp::Ordering::Equal);
    }
    match (order(one, flags), order(other, flags)) {
        (Some(one), Some(other)) => Ok(one.cmp(&other)),
        _ => Err(call.fail("the order of letters beyond ASCII is not modelled")),
    }
}

/// `int CompareString(LCID, DWORD flags, PCNZTCH, int, PCNZTCH, int)`.
fn compare(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let language = by_number(call, 0);
    compare_in(call, language, wide)
}

/// `int CompareStringEx(LPCWSTR language, DWORD, LPCWCH, int, LPCWCH, int, …)`.
fn compare_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let language = by_name(call, 0);
    compare_in(call, language, true)
}

fn compare_in(call: &mut ApiCall<'_>, language: Done<Language>, wide: bool) -> Result<u64> {
    let flags = call.arg_u32(1)? & 0x3FFF_FFFF;
    let texts = [
        (call.arg(2)?, call.arg_u32(3)?),
        (call.arg(4)?, call.arg_u32(5)?),
    ];
    let known = IGNORE_CASE | IGNORE_SYMBOLS | DIGITS_AS_NUMBERS | SYMBOL_SORT | OTHER_LETTERS;
    let error = match language {
        Err(Failure::Stop(error)) => return Err(error),
        Err(Failure::Code(error)) => error,
        Ok(_) if texts[0].0 == 0 || texts[1].0 == 0 => INVALID_PARAMETER,
        Ok(_) if flags & !known != 0 => INVALID_FLAGS,
        Ok(_) if flags & DIGITS_AS_NUMBERS != 0 => {
            return Err(call.fail("ordering digits as numbers is not modelled"));
        }
        Ok(_) => return Ok((compared(call, flags, texts, wide)? as i64 + 2) as u64),
    };
    call.set_last_error(error)?;
    Ok(0)
}

/// `int lstrcmp(LPCTSTR, LPCTSTR)`, and without regard to case.
fn plain_compare(call: &mut ApiCall<'_>, flags: u32, wide: bool) -> Result<u64> {
    let texts = [call.arg(0)?, call.arg(1)?];
    let order = match texts {
        [0, _] | [_, 0] => (texts[0] != 0).cmp(&(texts[1] != 0)),
        _ => compared(call, flags, texts.map(|text| (text, u32::MAX)), wide)?,
    };
    Ok(u64::from(order as i32 as u32))
}

/// What English (United States) and the invariant language say. A number is in
/// decimal, but for the language's own numbers.
#[rustfmt::skip]
const FACTS: &[(u32, bool, &str, &str)] = &[
    (0x1, true, "0409", "007f"),
    (0x2, false, "English (United States)", "Invariant Language (Invariant Country)"),
    (0x3, false, "ENU", "IVL"),
    (0x4, false, "English", "Invariant Language"),
    (0x5, true, "1", "1"),
    (0x6, false, "United States", "Invariant Country"),
    (0x7, false, "USA", ""),
    (0x8, false, "United States", "Invariant Country"),
    (0x9, true, "0409", "0409"),
    (0xa, true, "1", "1"),
    (0xb, true, "437", "437"),
    (0xc, false, ",", ","),
    (0xd, true, "1", "0"),
    (0xe, false, ".", "."),
    (0xf, false, ",", ","),
    (0x10, false, "3;0", "3;0"),
    (0x11, true, "2", "2"),
    (0x12, true, "1", "1"),
    (0x13, false, "0123456789", "0123456789"),
    (0x14, false, "$", "¤"),
    (0x15, false, "USD", "XDR"),
    (0x16, false, ".", "."),
    (0x17, false, ",", ","),
    (0x18, false, "3;0", "3;0"),
    (0x19, true, "2", "2"),
    (0x1a, true, "2", "2"),
    (0x1b, true, "0", "0"),
    (0x1c, true, "0", "0"),
    (0x1d, false, "/", "/"),
    (0x1e, false, ":", ":"),
    (0x1f, false, "M/d/yyyy", "MM/dd/yyyy"),
    (0x20, false, "dddd, MMMM d, yyyy", "dddd, dd MMMM yyyy"),
    (0x21, true, "0", "0"),
    (0x22, true, "0", "1"),
    (0x23, true, "0", "1"),
    (0x24, true, "1", "1"),
    (0x25, true, "0", "1"),
    (0x26, true, "0", "1"),
    (0x27, true, "0", "1"),
    (0x28, false, "AM", "AM"),
    (0x29, false, "PM", "PM"),
    (0x2a, false, "Monday", "Monday"),
    (0x2b, false, "Tuesday", "Tuesday"),
    (0x2c, false, "Wednesday", "Wednesday"),
    (0x2d, false, "Thursday", "Thursday"),
    (0x2e, false, "Friday", "Friday"),
    (0x2f, false, "Saturday", "Saturday"),
    (0x30, false, "Sunday", "Sunday"),
    (0x31, false, "Mon", "Mon"),
    (0x32, false, "Tue", "Tue"),
    (0x33, false, "Wed", "Wed"),
    (0x34, false, "Thu", "Thu"),
    (0x35, false, "Fri", "Fri"),
    (0x36, false, "Sat", "Sat"),
    (0x37, false, "Sun", "Sun"),
    (0x38, false, "January", "January"),
    (0x39, false, "February", "February"),
    (0x3a, false, "March", "March"),
    (0x3b, false, "April", "April"),
    (0x3c, false, "May", "May"),
    (0x3d, false, "June", "June"),
    (0x3e, false, "July", "July"),
    (0x3f, false, "August", "August"),
    (0x40, false, "September", "September"),
    (0x41, false, "October", "October"),
    (0x42, false, "November", "November"),
    (0x43, false, "December", "December"),
    (0x44, false, "Jan", "Jan"),
    (0x45, false, "Feb", "Feb"),
    (0x46, false, "Mar", "Mar"),
    (0x47, false, "Apr", "Apr"),
    (0x48, false, "May", "May"),
    (0x49, false, "Jun", "Jun"),
    (0x4a, false, "Jul", "Jul"),
    (0x4b, false, "Aug", "Aug"),
    (0x4c, false, "Sep", "Sep"),
    (0x4d, false, "Oct", "Oct"),
    (0x4e, false, "Nov", "Nov"),
    (0x4f, false, "Dec", "Dec"),
    (0x50, false, "", "+"),
    (0x51, false, "-", "-"),
    (0x52, true, "3", "3"),
    (0x53, true, "0", "0"),
    (0x54, true, "1", "1"),
    (0x55, true, "0", "0"),
    (0x56, true, "1", "1"),
    (0x57, true, "0", "0"),
    (0x59, false, "en", "iv"),
    (0x5a, false, "US", "IV"),
    (0x5b, true, "244", "244"),
    (0x5c, false, "en-US", ""),
    (0x5d, false, "h:mm:ss", "hh:mm:ss"),
    (0x5e, false, "0409:00000409", "0409:00000409"),
    (0x60, false, "Mo", "Mo"),
    (0x61, false, "Tu", "Tu"),
    (0x62, false, "We", "We"),
    (0x63, false, "Th", "Th"),
    (0x64, false, "Fr", "Fr"),
    (0x65, false, "Sa", "Sa"),
    (0x66, false, "Su", "Su"),
    (0x67, false, "eng", "ivl"),
    (0x68, false, "USA", ""),
    (0x69, false, "NaN", "NaN"),
    (0x6a, false, "∞", "Infinity"),
    (0x6b, false, "-∞", "-Infinity"),
    (0x6c, false, "Latn;", "Latn;"),
    (0x6d, false, "en", ""),
    (0x6e, false, "en-US", ""),
    (0x6f, false, "English", "Invariant Language"),
    (0x70, true, "0", "0"),
    (0x71, true, "0", "0"),
    (0x72, false, "English (United States)", "Invariant Language (Invariant Country)"),
    (0x73, false, "English (United States)", "Invariant Language (Invariant Region)"),
    (0x74, true, "1", "0"),
    (0x75, true, "1", "0"),
    (0x76, false, "%", "%"),
    (0x77, false, "‰", "‰"),
    (0x78, false, "MMMM d", "MMMM dd"),
    (0x79, false, "h:mm tt", "HH:mm"),
    (0x7b, false, "en-US", ""),
    (0x7c, false, "dddd, MMMM d", "dddd, MMMM dd"),
    (0x7d, true, "0", "0"),
    (0x7e, false, "a", "a"),
    (0x7f, false, "p", "p"),
    (0x80, true, "0", "0"),
    (0x666, true, "1252", "1252"),
    (0x999, true, "437", "437"),
    (0x1001, false, "English", "Invariant Language"),
    (0x1002, false, "United States", "Invariant Country"),
    (0x1003, false, "h:mm:ss tt", "HH:mm:ss"),
    (0x1004, true, "1252", "1252"),
    (0x1005, true, "0", "0"),
    (0x1006, false, "MMMM yyyy", "yyyy MMMM"),
    (0x1007, false, "US Dollar", "International Monetary Fund"),
    (0x1008, false, "US Dollar", "International Monetary Fund"),
    (0x1009, true, "1", "1"),
    (0x100a, true, "1", "9"),
    (0x100b, true, "2", "0"),
    (0x100c, true, "6", "6"),
    (0x100d, true, "0", "0"),
    (0x100e, false, "", ""),
    (0x100f, false, "", ""),
    (0x1010, true, "1", "1"),
    (0x1011, true, "10000", "10000"),
    (0x1012, true, "037", "037"),
    (0x1014, true, "1", "1"),
];

/// What is known only for a language's own country, or in no text.
const NOT_MODELLED: [u32; 4] = [0x58, 0x7A, 0x81, 0x1013];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Language {
    English,
    Invariant,
}
use Language::{English, Invariant};

impl Language {
    fn number(self) -> u32 {
        match self {
            English => 0x409,
            Invariant => 0x7F,
        }
    }

    fn name(self) -> &'static str {
        match self {
            English => "en-US",
            Invariant => "",
        }
    }

    fn fact(self, what: u32) -> Option<(bool, &'static str)> {
        let fact = FACTS.iter().find(|(number, ..)| *number == what)?;
        Some((fact.1, if self == English { fact.2 } else { fact.3 }))
    }
}

fn by_number(call: &mut ApiCall<'_>, index: usize) -> Done<Language> {
    match call.arg_u32(index)? {
        // The last are the user's, the system's, and the user's as it is set.
        0x409 | 0 | 0x400 | 0x800 | 0xC00 => Ok(English),
        0x7F => Ok(Invariant),
        number if number >> 20 != 0 => Err(Failure::Code(INVALID_PARAMETER)),
        number => Err(call
            .fail(format!("language {number:#x} is not modelled"))
            .into()),
    }
}

fn by_name(call: &mut ApiCall<'_>, index: usize) -> Done<Language> {
    let name = match call.arg(index)? {
        0 => return Ok(English),
        at => call.read_wide_string(at)?,
    };
    if name.is_empty() {
        return Ok(Invariant);
    }
    if name.eq_ignore_ascii_case("en-US") || name == "!x-sys-default-locale" {
        return Ok(English);
    }
    let main = name.split('-').next().unwrap_or_default();
    if !(2..=3).contains(&main.len()) {
        return Err(Failure::Code(INVALID_PARAMETER));
    }
    Err(call
        .fail(format!("language {name:?} is not modelled"))
        .into())
}

/// Give a program `text`: its length with the end, which is all it gets without a buffer.
fn hand(call: &mut ApiCall<'_>, text: &str, to: u64, size: u32, wide: bool) -> Done<u64> {
    if !wide && !text.is_ascii() {
        return Err(call
            .fail(format!("{text:?} in a code page is not modelled"))
            .into());
    }
    let length = text.encode_utf16().count() as u64 + 1;
    if size != 0 && u64::from(size) < length {
        return Err(Failure::Code(INSUFFICIENT_BUFFER));
    }
    if size != 0 {
        give(call, text, to, size, wide)?;
    }
    Ok(length)
}

/// `int GetLocaleInfo(LCID, LCTYPE, LPTSTR, int)`.
fn info(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let language = by_number(call, 0)?;
        info_of(call, language, wide)
    })
}

/// `int GetLocaleInfoEx(LPCWSTR, LCTYPE, LPWSTR, int)`.
fn info_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let language = by_name(call, 0)?;
        info_of(call, language, true)
    })
}

fn info_of(call: &mut ApiCall<'_>, language: Language, wide: bool) -> Done<u64> {
    let (asked, to, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)?);
    let (what, number) = (asked & 0xFFFF, asked & 0x2000_0000 != 0);
    if NOT_MODELLED.contains(&what) {
        let what = format!("fact {what:#x} of a language is not modelled");
        return Err(call.fail(what).into());
    }
    let fact = language.fact(what).filter(|(is, _)| *is || !number);
    let (_, fact) = fact.ok_or(Failure::Code(INVALID_FLAGS))?;
    if !number {
        return hand(call, fact, to, size, wide);
    }
    let units = if wide { 2 } else { 4 };
    if size != 0 && size < units {
        return Err(Failure::Code(INSUFFICIENT_BUFFER));
    }
    if size != 0 {
        // The language's own numbers are in hexadecimal.
        let base = if matches!(what, 1 | 9) { 16 } else { 10 };
        let value = u32::from_str_radix(fact, base).unwrap_or_default();
        probe_work::write(call.engine(), to, &value.to_le_bytes())?;
    }
    Ok(units.into())
}

/// `int GetUserDefaultLocaleName(LPWSTR, int)`, and the system's.
fn default_name(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (to, size) = (call.arg(0)?, call.arg_u32(1)?);
        hand(call, English.name(), to, size, true)
    })
}

/// `int LCIDToLocaleName(LCID, LPWSTR, int, DWORD)`.
fn name_of(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let language = by_number(call, 0)?;
        let (to, size) = (call.arg(1)?, call.arg_u32(2)?);
        hand(call, language.name(), to, size, true)
    })
}

/// `LCID LocaleNameToLCID(LPCWSTR, DWORD)`.
fn number_of(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| Ok(by_name(call, 0)?.number().into()))
}

/// `BOOL IsValidLocale(LCID, DWORD)`.
fn is_valid(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(u64::from(matches!(call.arg_u32(0)?, 0x409 | 0x7F)))
}

/// `BOOL IsValidLocaleName(LPCWSTR)`.
fn is_valid_name(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    match by_name(call, 0) {
        Err(Failure::Stop(error)) => Err(error),
        found => Ok(u64::from(found.is_ok() && call.arg(0)? != 0)),
    }
}

const NO_MINUTES: u32 = 1;
const NO_SECONDS: u32 = 2;
const NO_MARKER: u32 = 4;
const FULL_DAY: u32 = 8;

/// `date` as `picture` writes it, for a time or for a day.
fn write(language: Language, date: Date, picture: &str, time: Option<u32>) -> String {
    let [year, month, week_day, day, hour, minute, second, _] = date.map(u32::from);
    let fact = |what| language.fact(what).map_or("", |(_, text)| text);
    let padded = |number: u32, count| match count {
        1 => number.to_string(),
        _ => format!("{number:02}"),
    };
    let (mut text, mut kept) = (String::new(), 0);
    let mut rest = picture.chars().peekable();
    while let Some(letter) = rest.next() {
        if letter == '\'' {
            while let Some(quoted) = rest.next() {
                match quoted {
                    '\'' if rest.peek() != Some(&'\'') => break,
                    '\'' => _ = rest.next(),
                    _ => {}
                }
                text.push(quoted);
            }
            continue;
        }
        let known = if time.is_some() { "hHmst" } else { "dMyg" };
        if !known.contains(letter) {
            text.push(letter);
            continue;
        }
        let mut count = 1;
        while rest.next_if_eq(&letter).is_some() {
            count += 1;
        }
        let flags = time.unwrap_or_default();
        let dropped = match letter {
            'm' => flags & NO_MINUTES != 0,
            's' => flags & (NO_MINUTES | NO_SECONDS) != 0,
            't' => flags & NO_MARKER != 0,
            _ => false,
        };
        if dropped {
            // With what was written before it.
            text.truncate(kept);
            continue;
        }
        text += &match letter {
            'h' if flags & FULL_DAY == 0 => padded((hour + 11) % 12 + 1, count),
            'h' | 'H' => padded(hour, count),
            'm' => padded(minute, count),
            's' => padded(second, count),
            't' => {
                let afternoon = u32::from(hour >= 12);
                let marker = fact(if count > 2 { 0x7E } else { 0x28 } + afternoon);
                marker.chars().take(count).collect()
            }
            'd' if count <= 2 => padded(day, count),
            'd' => {
                let first = if count == 3 { 0x31 } else { 0x2A };
                fact(first + (week_day + 6) % 7).to_string()
            }
            'M' if count <= 2 => padded(month, count),
            'M' => fact(if count == 3 { 0x44 } else { 0x38 } + month - 1).to_string(),
            'y' if count <= 2 => padded(year % 100, count),
            'y' => format!("{year:04}"),
            _ => "A.D.".to_string(),
        };
        kept = text.len();
    }
    text
}

/// `int GetDateFormat(LCID, DWORD, const SYSTEMTIME *, LPCTSTR, LPTSTR, int)`, and
/// `GetTimeFormat`.
fn format(call: &mut ApiCall<'_>, time: bool, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let language = by_number(call, 0)?;
        format_in(call, language, time, wide)
    })
}

/// `int GetDateFormatEx(LPCWSTR, …)`, and `GetTimeFormatEx`.
fn format_ex(call: &mut ApiCall<'_>, time: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let language = by_name(call, 0)?;
        format_in(call, language, time, true)
    })
}

fn format_in(call: &mut ApiCall<'_>, language: Language, time: bool, wide: bool) -> Done<u64> {
    let flags = call.arg_u32(1)? & 0x3FFF_FFFF;
    let (at, picture) = (call.arg(2)?, call.arg(3)?);
    let (to, size) = (call.arg(4)?, call.arg_u32(5)?);
    let date = match at {
        0 => dates::now(call),
        at => dates::read_date(call, at)?,
    };
    let date = dates::corrected(date, time).ok_or(Failure::Code(INVALID_PARAMETER))?;
    if !time && flags & 0x74 != 0 {
        return Err(call.fail("a date's marks are not modelled").into());
    }
    let usual = match flags {
        0..=0xF if time => 0x1003,
        _ if !time && picture != 0 && flags != 0 => 0,
        0 | 1 if !time => 0x1F,
        2 if !time => 0x20,
        8 if !time => 0x1006,
        _ => 0,
    };
    if usual == 0 {
        return Err(Failure::Code(INVALID_FLAGS));
    }
    let picture = match picture {
        0 => language.fact(usual).map_or("", |(_, text)| text).into(),
        at if wide => call.read_wide_string(at)?,
        at => call.read_c_string(at)?,
    };
    let text = write(language, date, &picture, time.then_some(flags));
    hand(call, &text, to, size, wide)
}

impl WindowsEnvironment {
    /// `BOOL EnumSystemLocalesEx(LOCALE_ENUMPROCEX, DWORD, LPARAM, LPVOID)`, and
    /// `EnumSystemLocales(LOCALE_ENUMPROC, DWORD)`, which tells of numbers.
    pub(in crate::winapi) fn tell_languages(
        &mut self,
        engine: &mut GuestEngine,
        rest: &mut GuestHooks<'_>,
        call: &Reentrant,
        by_name: bool,
    ) -> Result<Invoked> {
        let function = call.arg(engine, 0)?;
        let name = if by_name { "en-US\0" } else { "00000409\0" };
        let name = place(engine, &mut self.state, name, true)?;
        let mut args = vec![name];
        if by_name {
            // A language of a country.
            args.extend([0x22, call.arg(engine, 2)?]);
        }
        let what = format!("the function {function:#x} to tell the languages to");
        match self.call_guest(engine, rest, function, &args, &what, None)? {
            CallOutcome::Returned(_) => Ok(Invoked::Returned(1)),
            CallOutcome::Landed(landing) => self.hand_up(engine, *landing),
        }
    }
}

/// The order of plain letters is the same without a world.
pub(in crate::winapi) const HANDLERS: &[Row] = &[
    (
        "EnumSystemLocalesEx",
        ShimAbi::stdcall(4),
        reentrant_placeholder,
    ),
    (
        "EnumSystemLocalesW",
        ShimAbi::stdcall(2),
        reentrant_placeholder,
    ),
    ("CompareStringEx", ShimAbi::stdcall(9), compare_ex),
    ("CompareStringA", ShimAbi::stdcall(6), |call| {
        compare(call, false)
    }),
    ("CompareStringW", ShimAbi::stdcall(6), |call| {
        compare(call, true)
    }),
    ("lstrcmpA", ShimAbi::stdcall(2), |call| {
        plain_compare(call, 0, false)
    }),
    ("lstrcmpW", ShimAbi::stdcall(2), |call| {
        plain_compare(call, 0, true)
    }),
    ("lstrcmpiA", ShimAbi::stdcall(2), |call| {
        plain_compare(call, IGNORE_CASE, false)
    }),
    ("lstrcmpiW", ShimAbi::stdcall(2), |call| {
        plain_compare(call, IGNORE_CASE, true)
    }),
];

pub(super) const PAIRS: &[Row] = pairs! {
    "GetLocaleInfoA" "GetLocaleInfoW" 4 info;
    "GetDateFormatA" "GetDateFormatW" 6 |call, wide| format(call, false, wide);
    "GetTimeFormatA" "GetTimeFormatW" 6 |call, wide| format(call, true, wide);
};

pub(super) const ROWS: &[Row] = &[
    ("GetLocaleInfoEx", ShimAbi::stdcall(4), info_ex),
    (
        "GetUserDefaultLocaleName",
        ShimAbi::stdcall(2),
        default_name,
    ),
    (
        "GetSystemDefaultLocaleName",
        ShimAbi::stdcall(2),
        default_name,
    ),
    ("LCIDToLocaleName", ShimAbi::stdcall(4), name_of),
    ("LocaleNameToLCID", ShimAbi::stdcall(2), number_of),
    ("IsValidLocale", ShimAbi::stdcall(2), is_valid),
    ("IsValidLocaleName", ShimAbi::stdcall(1), is_valid_name),
    ("GetDateFormatEx", ShimAbi::stdcall(7), |call| {
        format_ex(call, false)
    }),
    ("GetTimeFormatEx", ShimAbi::stdcall(6), |call| {
        format_ex(call, true)
    }),
];
