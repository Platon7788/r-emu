//! Bytes written as text (`crypt32.dll`), and `ntdll`'s LZNT1: what programs hide their
//! data in.

use remu64::Result;

use super::world::Row;
use super::{ApiCall, ShimAbi, probe_work};

const INVALID_DATA: u32 = 13;
const INVALID_PARAMETER: u32 = 87;
const MORE_DATA: u32 = 234;

/// What `dwFlags` of the functions says of the text.
const WITH_HEADER: u32 = 0;
const BASE64: u32 = 1;
const HEX: u32 = 4;
const BASE64_WITH_ANY_HEADER: u32 = 6;
const RAW_HEX: u32 = 12;
const NO_LINES: u32 = 0x4000_0000;
const SHORT_ENDS: u32 = 0x8000_0000;

const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn refused(call: &mut ApiCall<'_>, error: u32) -> Result<u64> {
    call.set_last_error(error)?;
    Ok(0)
}

/// The text at argument 0, `length` letters or up to its end.
fn given(call: &mut ApiCall<'_>, wide: bool) -> Result<Vec<u8>> {
    let (at, length) = (call.arg(0)?, call.arg_u32(1)?);
    let mut text = Vec::new();
    while length == 0 || text.len() < length as usize {
        let n = text.len() as u64;
        let letter = match wide {
            true => probe_work::read_u16(call.engine_ref(), at.wrapping_add(2 * n))?,
            false => probe_work::read_u8(call.engine_ref(), at.wrapping_add(n))?.into(),
        };
        match letter {
            0 if length == 0 => break,
            0..0x80 => text.push(letter as u8),
            _ => return Err(call.fail("letters beyond ASCII in encoded bytes")),
        }
    }
    Ok(text)
}

/// The place of the base64 text between a header and its end, and of the header.
fn within(text: &[u8]) -> Option<(&[u8], usize)> {
    let find = |text: &[u8], what: &[u8]| text.windows(what.len()).position(|own| own == what);
    let start = find(text, b"-----BEGIN ")?;
    let name = start + 11;
    let own = name + find(&text[name..], b"-----")? + 5;
    let end = find(&text[own..], b"-----END ")?;
    Some((&text[own..own + end], start))
}

/// The bytes `text` stands for; `Err(true)` if it is not plain what it should be, and
/// `Err(false)` if Windows says that it is none.
fn bytes_of(text: &[u8], kind: u32) -> std::result::Result<Vec<u8>, bool> {
    let hex = matches!(kind, HEX | RAW_HEX);
    let (per_letter, mut bytes) = (if hex { 4 } else { 6 }, Vec::new());
    let (mut held, mut bits, mut ended) = (0u32, 0, false);
    for letter in text {
        let value = match letter {
            b' ' | b'\t' | b'\r' | b'\n' if hex && bits != 0 => return Err(true),
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            b'=' if !hex => {
                ended = true;
                continue;
            }
            _ if ended => return Err(true),
            _ if hex => char::from(*letter).to_digit(16).ok_or(false)?,
            _ => LETTERS.iter().position(|own| own == letter).ok_or(true)? as u32,
        };
        held = held << per_letter | value;
        bits += per_letter;
        if bits >= 8 {
            bits -= 8;
            bytes.push((held >> bits) as u8);
            held &= (1 << bits) - 1;
        }
    }
    match bits {
        4 if hex => Err(false),
        6 => Err(true),
        _ => Ok(bytes),
    }
}

/// `BOOL CryptStringToBinary(LPCTSTR, DWORD, DWORD flags, BYTE *, DWORD *, DWORD *skipped,
/// DWORD *found)`.
fn decode(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (flags, to, size) = (call.arg_u32(2)?, call.arg(3)?, call.arg(4)?);
    let text = given(call, wide)?;
    if text.is_empty() && wide {
        return refused(call, INVALID_PARAMETER);
    }
    let (own, skipped, found) = match (flags, within(&text)) {
        (BASE64 | HEX | RAW_HEX, _) => (&text[..], 0, flags),
        (WITH_HEADER | BASE64_WITH_ANY_HEADER, Some((own, at))) => (own, at as u32, WITH_HEADER),
        (WITH_HEADER, None) => return refused(call, INVALID_DATA),
        (BASE64_WITH_ANY_HEADER, None) => (&text[..], 0, BASE64),
        _ => return Err(call.fail(format_args!("the text format {flags:#x} is not modelled"))),
    };
    let bytes = match bytes_of(own, found) {
        Ok(bytes) => bytes,
        Err(false) => return refused(call, INVALID_DATA),
        Err(true) => return Err(call.fail("the text is not plainly one of encoded bytes")),
    };
    if to != 0 {
        let room = call.read_u32(size)?;
        if (room as usize) < bytes.len() {
            if matches!(found, HEX | RAW_HEX) {
                return refused(call, MORE_DATA);
            }
            return Err(call.fail("less room than the decoded bytes need"));
        }
        probe_work::write(call.engine(), to, &bytes)?;
    }
    call.write_u32(size, bytes.len() as u32)?;
    for (at, value) in [(call.arg(5)?, skipped), (call.arg(6)?, found)] {
        if at != 0 {
            call.write_u32(at, value)?;
        }
    }
    Ok(1)
}

/// `bytes` as base64, in lines of 64 letters.
fn base64(bytes: &[u8], end: &str, text: &mut String) {
    for line in bytes.chunks(48) {
        for group in line.chunks(3) {
            let byte = |n| group.get(n).copied().map_or(0, u32::from);
            let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
            for n in 0..4 {
                let letter = LETTERS[(bits >> (18 - 6 * n) & 63) as usize];
                text.push(if n <= group.len() { letter.into() } else { '=' });
            }
        }
        text.push_str(end);
    }
}

/// `BOOL CryptBinaryToString(const BYTE *, DWORD, DWORD flags, LPTSTR, DWORD *)`.
fn encode(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (from, count, flags) = (call.arg(0)?, call.arg_u32(1)?, call.arg_u32(2)?);
    let (to, size) = (call.arg(3)?, call.arg(4)?);
    if count == 0 {
        return refused(call, INVALID_PARAMETER);
    }
    let end = match flags & (NO_LINES | SHORT_ENDS) {
        0 => "\r\n",
        NO_LINES => "",
        SHORT_ENDS => "\n",
        _ => return Err(call.fail(format_args!("the text format {flags:#x} is not modelled"))),
    };
    let mut bytes = Vec::new();
    for n in 0..u64::from(count) {
        bytes.push(probe_work::read_u8(
            call.engine_ref(),
            from.wrapping_add(n),
        )?);
    }
    let mut text = String::new();
    match flags & !(NO_LINES | SHORT_ENDS) {
        BASE64 => base64(&bytes, end, &mut text),
        WITH_HEADER if flags == 0 => {
            text.push_str("-----BEGIN CERTIFICATE-----\r\n");
            base64(&bytes, end, &mut text);
            text.push_str("-----END CERTIFICATE-----\r\n");
        }
        RAW_HEX => {
            for byte in &bytes {
                text.push_str(&format!("{byte:02x}"));
            }
            text.push_str(end);
        }
        HEX => {
            for (n, byte) in bytes.iter().enumerate() {
                text.push_str(match n % 16 {
                    0 if n == 0 => "",
                    0 if !end.is_empty() => end,
                    8 if !end.is_empty() => "  ",
                    _ => " ",
                });
                text.push_str(&format!("{byte:02x}"));
            }
            text.push_str(end);
        }
        _ => return Err(call.fail(format_args!("the text format {flags:#x} is not modelled"))),
    }
    let length = text.len() as u32;
    if to == 0 {
        call.write_u32(size, length + 1)?;
        return Ok(1);
    }
    if call.read_u32(size)? <= length {
        return refused(call, MORE_DATA);
    }
    let mut own = Vec::new();
    for letter in text.bytes().chain([0]) {
        own.push(letter);
        own.extend(wide.then_some(0));
    }
    probe_work::write(call.engine(), to, &own)?;
    call.write_u32(size, length)?;
    Ok(1)
}

const BAD_COMPRESSION: u64 = 0xc000_0242;
const BAD_FORMAT: u64 = 0xc000_000d;
const NO_SUCH_FORMAT: u64 = 0xc000_025f;
/// The bytes a chunk of LZNT1 stands for, unless it is the last.
const CHUNK: usize = 0x1000;

/// What the packed chunk `own` stands for, with room for `room` bytes.
fn unpack(own: &[u8], room: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut rest = own.iter().copied();
    while let Some(kinds) = rest.next() {
        for n in 0..8 {
            let Some(byte) = rest.next() else {
                return Some(out);
            };
            if kinds >> n & 1 == 0 {
                if out.len() == room {
                    return Some(out);
                }
                out.push(byte);
                continue;
            }
            let pair = usize::from(u16::from_le_bytes([byte, rest.next()?]));
            // The further on, the more bits say how far back.
            let mut length_bits = 12;
            while length_bits > 4 && out.len() > 1 << (16 - length_bits) {
                length_bits -= 1;
            }
            let length = (pair & ((1 << length_bits) - 1)) + 3;
            let start = out.len().checked_sub((pair >> length_bits) + 1)?;
            if length > room - out.len() {
                return None;
            }
            for at in start..start + length {
                out.push(out[at]);
            }
        }
    }
    Some(out)
}

/// `NTSTATUS RtlDecompressBuffer(USHORT format, PUCHAR, ULONG room, PUCHAR, ULONG size,
/// PULONG final)`.
fn decompress(call: &mut ApiCall<'_>) -> Result<u64> {
    let (format, to, room) = (call.arg_u32(0)? & 0xff, call.arg(1)?, call.arg_u32(2)?);
    let (from, size, last) = (call.arg(3)?, call.arg_u32(4)?, call.arg(5)?);
    match format {
        0 | 1 => return Ok(BAD_FORMAT),
        2 => {}
        3 | 4 => return Err(call.fail("XPRESS compression is not modelled")),
        _ => return Ok(NO_SUCH_FORMAT),
    }
    if size < 2 {
        return Ok(BAD_COMPRESSION);
    }
    let (mut at, mut start, mut done) = (0, 0, 0);
    while size - at >= 2 && start < room {
        let header = probe_work::read_u16(call.engine_ref(), from.wrapping_add(at.into()))?;
        if header == 0 {
            break;
        }
        // The chunk before this one was not the last.
        let zeros = [0; CHUNK];
        let gap = &zeros[..(start - done) as usize];
        probe_work::write(call.engine(), to.wrapping_add(done.into()), gap)?;
        let length = u32::from(header & 0xfff) + 1;
        at += 2;
        if length > size - at {
            return Ok(BAD_COMPRESSION);
        }
        let mut own = [0; CHUNK];
        let own = &mut own[..length as usize];
        probe_work::read(call.engine_ref(), from.wrapping_add(at.into()), own)?;
        at += length;
        let left = CHUNK.min((room - start) as usize);
        let bytes = match header & 0x8000 {
            0 => own[..left.min(own.len())].to_vec(),
            _ => match unpack(own, left) {
                Some(bytes) => bytes,
                None => return Ok(BAD_COMPRESSION),
            },
        };
        probe_work::write(call.engine(), to.wrapping_add(start.into()), &bytes)?;
        done = start + bytes.len() as u32;
        start = start.saturating_add(CHUNK as u32);
    }
    call.write_u32(last, done)?;
    Ok(0)
}

pub(super) const HANDLERS: &[Row] = &[
    ("CryptStringToBinaryA", ShimAbi::stdcall(7), |call| {
        decode(call, false)
    }),
    ("CryptStringToBinaryW", ShimAbi::stdcall(7), |call| {
        decode(call, true)
    }),
    ("CryptBinaryToStringA", ShimAbi::stdcall(5), |call| {
        encode(call, false)
    }),
    ("CryptBinaryToStringW", ShimAbi::stdcall(5), |call| {
        encode(call, true)
    }),
    ("RtlDecompressBuffer", ShimAbi::stdcall(6), decompress),
];
