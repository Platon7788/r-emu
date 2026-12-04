//! Text between code pages: `MultiByteToWideChar`, `WideCharToMultiByte` and
//! what a guest asks about the code pages themselves.
//!
//! The emulated machine is English Windows (its thread's language is `en-US`
//! everywhere else too), so `CP_ACP` is 1252 and `CP_OEMCP` is 437 whatever this
//! machine is set to. A code page without a table, and a flag that composes or
//! splits letters, ends the run by name: a wrong letter would go unseen.

mod letter_tables;
pub(super) mod letters;
mod tables;

use super::crt::MAX_SCAN_UNITS;
use super::{ApiCall, probe_work};
use remu64::Result;
use std::collections::HashMap;
use std::sync::OnceLock;
use tables::PAGES;

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_INVALID_FLAGS: u32 = 1004;
const ERROR_NO_UNICODE_TRANSLATION: u32 = 1113;

const UTF8: u32 = 65001;
const ANSI: u32 = 1252;
const OEM: u32 = 437;

/// Bytes or characters converted between two asks of the run's limits.
const CHUNK: u64 = 4096;

#[derive(Clone, Copy)]
enum Page {
    Utf8,
    /// An index of [`PAGES`].
    Table(usize),
}

/// The code page `number` stands for. `None` when there is no table for it.
fn page(number: u32) -> Option<Page> {
    let number = match number {
        0 | 3 => ANSI,
        1 => OEM,
        UTF8 => return Some(Page::Utf8),
        other => other,
    };
    PAGES
        .iter()
        .position(|page| page.number == number)
        .map(Page::Table)
}

fn no_table(call: &ApiCall<'_>, number: u32) -> remu64::EmulatorError {
    call.fail(format!("code page {number} has no table in rdex"))
}

/// What byte `0x80 + index` of a table is.
fn high(table: usize) -> &'static [u16; 128] {
    static HIGH: OnceLock<[[u16; 128]; PAGES.len()]> = OnceLock::new();
    let all = HIGH.get_or_init(|| {
        std::array::from_fn(|table| {
            let mut units = PAGES[table].high.encode_utf16();
            std::array::from_fn(|_| units.next().expect("128 characters"))
        })
    });
    &all[table]
}

/// The byte of each character beyond ASCII, and whether it is its own.
fn narrow(table: usize) -> &'static HashMap<u16, (u8, bool)> {
    static NARROW: [OnceLock<HashMap<u16, (u8, bool)>>; PAGES.len()] =
        [const { OnceLock::new() }; PAGES.len()];
    NARROW[table].get_or_init(|| {
        let page = &PAGES[table];
        let similar = page.similar.encode_utf16().zip(page.bytes);
        let own = high(table).iter().zip(0x80..=0xff);
        similar
            .map(|(unit, &byte)| (unit, (byte, false)))
            .chain(own.map(|(&unit, byte)| (unit, (byte, true))))
            .collect()
    })
}

/// The place of the machine's own code page.
fn own_page() -> usize {
    PAGES
        .iter()
        .position(|page| page.number == ANSI)
        .expect("a table")
}

/// What `byte` is in the machine's code page.
pub(super) fn widened(byte: u8) -> u16 {
    match byte.checked_sub(0x80) {
        Some(index) => high(own_page())[usize::from(index)],
        None => byte.into(),
    }
}

/// The byte for `unit` in the machine's code page, or a question mark.
pub(super) fn narrowed(unit: u16) -> u8 {
    match u8::try_from(unit) {
        Ok(byte) if byte < 0x80 => byte,
        _ => narrow(own_page()).get(&unit).map_or(b'?', |own| own.0),
    }
}

/// The character at the start of `bytes` and how many bytes it took; U+FFFD for
/// what is none. A lead byte with a second byte that can never follow it takes
/// both with it (measured: Windows counts `ED A0 80` as two errors).
fn decode(bytes: &[u8]) -> (char, usize) {
    let lead = bytes[0];
    let (more, first) = match lead {
        0..0x80 => return (char::from(lead), 1),
        0xc2..0xe0 => (1, 0x80..0xc0),
        0xe0 => (2, 0xa0..0xc0),
        0xed => (2, 0x80..0xa0),
        0xe1..0xf0 => (2, 0x80..0xc0),
        0xf0 => (3, 0x90..0xc0),
        0xf1..0xf4 => (3, 0x80..0xc0),
        0xf4 => (3, 0x80..0x90),
        _ => return (char::REPLACEMENT_CHARACTER, 1),
    };
    let mut value = u32::from(lead) & (0x3f >> more);
    for at in 1..=more {
        match bytes.get(at) {
            Some(&next) if next & 0xc0 == 0x80 => {
                if at == 1 && !first.contains(&next) {
                    return (char::REPLACEMENT_CHARACTER, 2);
                }
                value = value << 6 | u32::from(next & 0x3f);
            }
            _ => return (char::REPLACEMENT_CHARACTER, at),
        }
    }
    let value = char::from_u32(value).expect("the second byte was checked");
    (value, more + 1)
}

/// How long the text at `pointer` is: `size`, or up to its terminator with it.
fn length(call: &ApiCall<'_>, pointer: u64, size: i32, width: u64) -> Result<u64> {
    if let Ok(size) = u64::try_from(size) {
        return Ok(size);
    }
    for n in 0..MAX_SCAN_UNITS {
        let engine = call.engine_ref();
        let unit = if width == 1 {
            u16::from(probe_work::read_u8(engine, pointer + n)?)
        } else {
            probe_work::read_u16(engine, pointer + n * 2)?
        };
        if unit == 0 {
            return Ok(n + 1);
        }
    }
    Err(call.fail(format!(
        "no terminator within {MAX_SCAN_UNITS} units of {pointer:#x}"
    )))
}

/// Where converted text goes.
struct Output {
    at: u64,
    /// Units the buffer holds; 0 only counts.
    room: u64,
    width: u64,
    units: u64,
    full: bool,
    pending: Vec<u8>,
}

impl Output {
    fn new(at: u64, room: u64, width: u64) -> Self {
        Self {
            at,
            room,
            width,
            units: 0,
            full: false,
            pending: Vec::new(),
        }
    }

    /// Add the units of one character. The ones that do not fit are lost.
    fn push(&mut self, bytes: &[u8]) {
        let units = bytes.len() as u64 / self.width;
        if self.room != 0 && self.units + units > self.room {
            self.full = true;
        }
        if self.room != 0 && !self.full {
            self.pending.extend_from_slice(bytes);
        }
        self.units += units;
    }

    fn flush(&mut self, call: &mut ApiCall<'_>) -> Result<()> {
        probe_work::write(call.engine(), self.at, &self.pending)?;
        self.at += self.pending.len() as u64;
        self.pending.clear();
        Ok(())
    }

    /// The call's answer.
    fn finish(self, call: &mut ApiCall<'_>, invalid: bool) -> Result<u64> {
        let error = match (self.full, invalid) {
            (true, _) => ERROR_INSUFFICIENT_BUFFER,
            (_, true) => ERROR_NO_UNICODE_TRANSLATION,
            _ => return Ok(self.units),
        };
        refuse(call, error)
    }
}

fn refuse(call: &mut ApiCall<'_>, error: u32) -> Result<u64> {
    call.set_last_error(error)?;
    Ok(0)
}

/// `int MultiByteToWideChar(UINT, DWORD, LPCSTR, int, LPWSTR, int)`.
pub fn multi_byte_to_wide_char(call: &mut ApiCall<'_>) -> Result<u64> {
    const COMPOSITE: u32 = 2;
    const GLYPHS: u32 = 4;
    const REFUSE_INVALID: u32 = 8;
    let (number, flags) = (call.arg_u32(0)?, call.arg_u32(1)?);
    let (source, size) = (call.arg(2)?, call.arg_u32(3)? as i32);
    let (target, room) = (call.arg(4)?, call.arg_u32(5)? as i32);
    if source == 0 || size == 0 || room < 0 || (room != 0 && (target == 0 || target == source)) {
        return refuse(call, ERROR_INVALID_PARAMETER);
    }
    let page = page(number).ok_or_else(|| no_table(call, number))?;
    if flags & !0xf != 0 || (matches!(page, Page::Table(_)) && flags & 3 == 3) {
        return refuse(call, ERROR_INVALID_FLAGS);
    }
    if matches!(page, Page::Table(_)) && flags & (COMPOSITE | GLYPHS) != 0 {
        return Err(call.fail(format!("flags {flags:#x} are not modelled")));
    }
    let size = length(call, source, size, 1)?;
    let mut output = Output::new(target, room as u64, 2);
    let mut invalid = false;
    let (mut done, mut bytes) = (0, [0; CHUNK as usize]);
    while done < size && !output.full {
        let held = &mut bytes[..(size - done).min(CHUNK) as usize];
        probe_work::read(call.engine_ref(), source + done, held)?;
        let last = done + held.len() as u64 == size;
        let mut at = 0;
        // A character may go on in the next chunk.
        while at < held.len() && (last || at + 4 <= held.len()) {
            match page {
                Page::Table(table) => {
                    let byte = held[at];
                    let unit = match byte.checked_sub(0x80) {
                        Some(index) => high(table)[usize::from(index)],
                        None => byte.into(),
                    };
                    output.push(&unit.to_le_bytes());
                    at += 1;
                }
                Page::Utf8 => {
                    let (value, length) = decode(&held[at..]);
                    // A real U+FFFD takes three bytes too, but none is invalid.
                    invalid |= value == char::REPLACEMENT_CHARACTER
                        && held.get(at..at + 3) != Some(&[0xef, 0xbf, 0xbd]);
                    for unit in value.encode_utf16(&mut [0; 2]) {
                        output.push(&unit.to_le_bytes());
                    }
                    at += length;
                }
            }
        }
        done += at as u64;
        output.flush(call)?;
    }
    output.finish(call, invalid && flags & REFUSE_INVALID != 0)
}

/// `int WideCharToMultiByte(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCCH, LPBOOL)`.
pub fn wide_char_to_multi_byte(call: &mut ApiCall<'_>) -> Result<u64> {
    const REFUSE_INVALID: u32 = 0x80;
    const OWN_ONLY: u32 = 0x400;
    let (number, flags) = (call.arg_u32(0)?, call.arg_u32(1)?);
    let (source, size) = (call.arg(2)?, call.arg_u32(3)? as i32);
    let (target, room) = (call.arg(4)?, call.arg_u32(5)? as i32);
    let (default, used) = (call.arg(6)?, call.arg(7)?);
    if source == 0 || size == 0 || room < 0 || (room != 0 && (target == 0 || target == source)) {
        return refuse(call, ERROR_INVALID_PARAMETER);
    }
    let page = page(number).ok_or_else(|| no_table(call, number))?;
    let known = match page {
        Page::Utf8 => REFUSE_INVALID | OWN_ONLY,
        Page::Table(_) => OWN_ONLY,
    };
    if flags & !known != 0 {
        if flags & !0x6f0 != 0 || matches!(page, Page::Table(_)) && flags & REFUSE_INVALID != 0 {
            return refuse(call, ERROR_INVALID_FLAGS);
        }
        return Err(call.fail(format!("flags {flags:#x} are not modelled")));
    }
    let replacement = match default {
        0 => b'?',
        default => probe_work::read_u8(call.engine_ref(), default)?,
    };
    let size = length(call, source, size, 2)?;
    let mut output = Output::new(target, room as u64, 1);
    let (mut invalid, mut replaced) = (false, false);
    let (mut done, mut bytes) = (0, [0; 2 * CHUNK as usize]);
    while done < size && !output.full {
        let held = &mut bytes[..2 * (size - done).min(CHUNK) as usize];
        probe_work::read(call.engine_ref(), source + 2 * done, held)?;
        let held = held.as_chunks::<2>().0;
        let unit = |at: usize| held.get(at).map(|unit| u16::from_le_bytes(*unit));
        let last = done + held.len() as u64 == size;
        let mut at = 0;
        while let Some(first) = unit(at).filter(|_| last || at + 1 < held.len()) {
            at += 1;
            match page {
                Page::Table(table) => {
                    let byte = match u8::try_from(first) {
                        Ok(byte @ 0..0x80) => Some(byte),
                        _ => narrow(table)
                            .get(&first)
                            .filter(|(_, own)| *own || flags & OWN_ONLY == 0)
                            .map(|(byte, _)| *byte),
                    };
                    output.push(&[byte.unwrap_or(replacement)]);
                    replaced |= byte.is_none() && !output.full;
                }
                Page::Utf8 => {
                    let pair = [first, unit(at).unwrap_or_default()];
                    let value = char::decode_utf16(pair).next().expect("two units");
                    at += usize::from(value.as_ref().is_ok_and(|value| value.len_utf16() == 2));
                    let wrong = value.is_err();
                    let value = value.unwrap_or(char::REPLACEMENT_CHARACTER);
                    output.push(value.encode_utf8(&mut [0; 4]).as_bytes());
                    invalid |= wrong;
                    replaced |= wrong && !output.full;
                }
            }
        }
        done += at as u64;
        output.flush(call)?;
    }
    // UTF-8 leaves it alone when the buffer is too small (measured).
    if used != 0 && !(output.full && matches!(page, Page::Utf8)) {
        let replaced = u32::from(replaced).to_le_bytes();
        probe_work::write(call.engine(), used, &replaced)?;
    }
    output.finish(call, invalid && flags & REFUSE_INVALID != 0)
}

/// `UINT GetACP(void)`.
pub fn get_acp(_call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(ANSI.into())
}

/// `BOOL IsValidCodePage(UINT)`. A name for the machine's own code page is none.
pub fn is_valid_code_page(call: &mut ApiCall<'_>) -> Result<u64> {
    let number = call.arg_u32(0)?;
    if matches!(number, 0..=3 | 42) {
        return Ok(0);
    }
    page(number).ok_or_else(|| no_table(call, number))?;
    Ok(1)
}

/// `BOOL AreFileApisANSI(void)`: until `SetFileApisToOEM`.
pub fn are_file_apis_ansi(_call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(1)
}

/// `UINT GetOEMCP(void)`.
pub fn get_oemcp(_call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(OEM.into())
}

/// `BOOL GetCPInfo(UINT, LPCPINFO)`.
pub fn get_cp_info(call: &mut ApiCall<'_>) -> Result<u64> {
    let (number, info) = (call.arg_u32(0)?, call.arg(1)?);
    if info == 0 {
        return refuse(call, ERROR_INVALID_PARAMETER);
    }
    let longest = match page(number).ok_or_else(|| no_table(call, number))? {
        Page::Utf8 => 4,
        Page::Table(_) => 1,
    };
    // MaxCharSize, DefaultChar "?", no lead bytes, and the padding.
    let mut bytes = [0; 20];
    bytes[0] = longest;
    bytes[4] = b'?';
    probe_work::write(call.engine(), info, &bytes[..18])?;
    Ok(1)
}
