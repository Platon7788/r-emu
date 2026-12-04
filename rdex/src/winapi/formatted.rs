//! `wsprintf`: numbers and texts by a format, as `user32` has it, without fractions.

use remu64::Result;

use super::text::widened;
use super::world::Row;
use super::{ApiCall, ShimAbi, probe_work, units};

/// The most it writes.
const MOST: usize = 1024;

/// Where the next argument is.
pub(super) enum From {
    /// An argument of the function itself.
    Own(usize),
    /// In memory.
    List(u64),
}

impl From {
    /// The next argument, which is `long` if it has 64 bits.
    fn next(&mut self, call: &mut ApiCall<'_>, long: bool) -> Result<u64> {
        let width = call.teb_layout().pointer_bytes();
        let slots = if long { 8 / width } else { 1 };
        match self {
            Self::Own(index) => {
                let value = if long {
                    call.arg_u64(*index)?
                } else {
                    call.arg(*index)?
                };
                *index += slots as usize;
                Ok(value)
            }
            Self::List(at) => {
                let mut bytes = [0; 8];
                let size = (width * slots) as usize;
                probe_work::read(call.engine_ref(), *at, &mut bytes[..size])?;
                *at += width * slots;
                Ok(u64::from_le_bytes(bytes))
            }
        }
    }
}

/// How one argument is written.
#[derive(Default)]
struct Field {
    left: bool,
    prefixed: bool,
    zeros: bool,
    width: usize,
    precision: Option<usize>,
}

impl Field {
    /// `body` after `prefix`, which the field's width does not count.
    fn place(&self, text: &mut Vec<u16>, prefix: &str, body: &[u16], number: bool) {
        let gap = self.width.min(MOST).saturating_sub(body.len());
        let zeros = number && self.zeros && !self.left;
        // `gap` is at most `MOST`.
        let fill = |text: &mut Vec<u16>, with: u8| text.extend((0..gap).map(|_| u16::from(with)));
        if !self.left && !zeros {
            fill(text, b' ');
        }
        text.extend(prefix.encode_utf16());
        if zeros {
            fill(text, b'0');
        }
        text.extend(body);
        if self.left {
            fill(text, b' ');
        }
    }
}

/// How many digits are at the start of `format`, and the number they are.
fn digits(format: &mut &[u16]) -> Option<usize> {
    let mut number = None;
    while let Some(digit) = format
        .first()
        .and_then(|unit| char::from(*unit as u8).to_digit(10))
        && format[0] < 0x80
    {
        let before = number.unwrap_or(0usize);
        number = Some((before * 10 + digit as usize).min(MOST));
        *format = &format[1..];
    }
    number
}

fn take(format: &mut &[u16], unit: &str) -> bool {
    let wanted = Vec::from_iter(unit.encode_utf16());
    let rest = format.strip_prefix(wanted.as_slice());
    *format = rest.unwrap_or(format);
    rest.is_some()
}

pub(super) fn written(
    call: &mut ApiCall<'_>,
    mut format: &[u16],
    mut from: From,
    wide: bool,
) -> Result<Vec<u16>> {
    let mut text = Vec::new();
    while let Some((unit, rest)) = format.split_first()
        && text.len() < MOST
    {
        format = rest;
        if *unit != u16::from(b'%') {
            text.push(*unit);
            continue;
        }
        let mut field = Field::default();
        loop {
            if take(&mut format, "-") {
                field.left = true;
            } else if take(&mut format, "#") {
                field.prefixed = true;
            } else if take(&mut format, "0") {
                field.zeros = true;
            } else {
                break;
            }
        }
        field.width = digits(&mut format).unwrap_or(0);
        if take(&mut format, ".") {
            field.precision = Some(digits(&mut format).unwrap_or(0));
        }
        let pointer = call.teb_layout().pointer_bytes() == 8;
        let long = take(&mut format, "I64")
            || !take(&mut format, "I32") && take(&mut format, "I") && pointer;
        let short = take(&mut format, "h");
        let wide_text = take(&mut format, "l") || take(&mut format, "w");
        let Some((kind, rest)) = format.split_first() else {
            break;
        };
        format = rest;
        let kind = char::from_u32((*kind).into()).unwrap_or_default();
        match kind {
            'c' | 'C' | 's' | 'S' => {
                let opposite = kind.is_ascii_uppercase();
                let wide = wide_text || !short && wide != opposite;
                let value = from.next(call, false)?;
                let body = match kind {
                    'c' | 'C' if wide => vec![value as u16],
                    'c' | 'C' => vec![widened(value as u8)],
                    _ if value == 0 => Vec::new(),
                    _ => {
                        let most = field.precision.filter(|most| *most != 0);
                        let most = most.unwrap_or(MOST);
                        units::read_some(call, value, wide, most as u64)?
                    }
                };
                field.place(&mut text, "", &body, false);
            }
            'd' | 'i' | 'u' | 'x' | 'X' | 'p' => {
                let long = long || kind == 'p' && pointer;
                let mut value = from.next(call, long)?;
                if !long {
                    value = value as u32 as i32 as i64 as u64;
                }
                let signed = matches!(kind, 'd' | 'i') && (value as i64) < 0;
                if signed {
                    value = value.wrapping_neg();
                } else if !long {
                    value = value as u32 as u64;
                }
                let mut body = match kind {
                    'x' => format!("{value:x}"),
                    'X' => format!("{value:X}"),
                    'p' if pointer => format!("{value:016X}"),
                    'p' => format!("{value:08X}"),
                    _ => value.to_string(),
                };
                let most = field.precision.unwrap_or(0);
                body = format!("{body:0>most$}");
                if signed {
                    body.insert(0, '-');
                }
                let prefix = match kind {
                    'x' if field.prefixed => "0x",
                    'X' if field.prefixed => "0X",
                    _ => "",
                };
                let body = Vec::from_iter(body.encode_utf16());
                field.place(&mut text, prefix, &body, true);
            }
            other => text.extend(other.encode_utf16(&mut [0; 2]).iter()),
        }
    }
    text.truncate(MOST);
    Ok(text)
}

/// `int wsprintf(LPTSTR, LPCTSTR format, …)`, and `wvsprintf`, whose arguments are a list.
fn print(call: &mut ApiCall<'_>, wide: bool, listed: bool) -> Result<u64> {
    let (to, format) = (call.arg(0)?, call.arg(1)?);
    let format = units::read(call, format, wide)?;
    let from = match listed {
        true => From::List(call.arg(2)?),
        false => From::Own(2),
    };
    let text = written(call, &format, from, wide)?;
    units::write(call, to, &text, wide)?;
    Ok(text.len() as u64)
}

pub(super) const HANDLERS: &[Row] = &[
    ("wsprintfA", ShimAbi::Cdecl, |call| {
        print(call, false, false)
    }),
    ("wsprintfW", ShimAbi::Cdecl, |call| print(call, true, false)),
    ("wvsprintfA", ShimAbi::stdcall(3), |call| {
        print(call, false, true)
    }),
    ("wvsprintfW", ShimAbi::stdcall(3), |call| {
        print(call, true, true)
    }),
];
