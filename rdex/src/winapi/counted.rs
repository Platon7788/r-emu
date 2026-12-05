//! `ntdll`'s texts that carry their length: `UNICODE_STRING` and `ANSI_STRING`.

use remu64::Result;

use super::record::Record;
use super::world::Row;
use super::{ApiCall, ShimAbi, probe_work};

const BUFFER_OVERFLOW: u64 = 0x8000_0005;
const NO_MEMORY: u64 = 0xC000_0017;
/// `STATUS_INVALID_PARAMETER_2`.
const TOO_LONG: u64 = 0xC000_00F0;

/// Write a text's lengths in bytes, and where it is.
fn describe(call: &mut ApiCall<'_>, to: u64, bytes: u32, room: u32, at: u64) -> Result<()> {
    let mut record = Record::new(&call.teb_layout());
    record.numbers(&[bytes | room << 16]);
    record.pointers(&[at]);
    probe_work::write(call.engine(), to, &record.bytes)
}

/// The length in bytes, the room in bytes, and the place of the text at `from`.
fn described(call: &ApiCall<'_>, from: u64) -> Result<(u32, u32, u64)> {
    let lengths = call.read_u32(from)?;
    let at = call.read_pointer(from + call.teb_layout().pointer_bytes())?;
    Ok((lengths & 0xFFFF, lengths >> 16, at))
}

/// The text described at `from`, which is wide or narrow.
pub(super) fn text(call: &mut ApiCall<'_>, from: u64, wide: bool) -> Result<String> {
    let (length, _, at) = described(call, from)?;
    let width = if wide { 2 } else { 1 };
    let mut units = Vec::new();
    for n in 0..u64::from(length) / width {
        let mut letter = [0; 2];
        let place = at.wrapping_add(n * width);
        probe_work::read(call.engine_ref(), place, &mut letter[..width as usize])?;
        units.push(u16::from_le_bytes(letter));
    }
    if !wide && units.iter().any(|unit| *unit >= 0x80) {
        return Err(call.fail("letters beyond ASCII depend on the machine"));
    }
    String::from_utf16(&units).map_err(|_| call.fail("a lone surrogate is not modelled"))
}

/// The folder or key, and the name below it, that `OBJECT_ATTRIBUTES` at `at` say.
pub(super) fn object(call: &mut ApiCall<'_>, at: u64) -> Result<(u64, String)> {
    let width = call.teb_layout().pointer_bytes();
    let root = call.read_pointer(at + width)?;
    let name = match call.read_pointer(at + 2 * width)? {
        0 => String::new(),
        name => text(call, name, true)?,
    };
    Ok((root, name))
}

/// Describe a copy of `text` at `to`, which `RtlFreeUnicodeString` frees.
pub(super) fn allocate(call: &mut ApiCall<'_>, to: u64, text: &str) -> Result<u64> {
    let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let bytes: Vec<u8> = text.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let size = bytes.len() as u32;
    let (engine, state) = call.split();
    let Some(at) = state.heap.allocate(engine, size.into(), false)? else {
        return Ok(NO_MEMORY);
    };
    probe_work::write(call.engine(), at, &bytes)?;
    describe(call, to, size - 2, size, at)?;
    Ok(0)
}

/// Describe the text at argument 1, whose letters have `width` bytes. A longer text than
/// the lengths can say is cut.
fn init(call: &mut ApiCall<'_>, width: u32) -> Result<u64> {
    let (to, from) = (call.arg(0)?, call.arg(1)?);
    if from == 0 {
        describe(call, to, 0, 0, 0)?;
        return Ok(0);
    }
    let longest = 0xFFFE - 2 * (width - 1);
    let mut length = 0;
    while length < longest {
        let mut letter = [0; 2];
        let letter = &mut letter[..width as usize];
        probe_work::read(call.engine_ref(), from + u64::from(length), letter)?;
        if letter.iter().all(|byte| *byte == 0) {
            break;
        }
        length += width;
    }
    describe(call, to, length, length + width, from)?;
    Ok(0)
}

/// `void RtlInitUnicodeString(PUNICODE_STRING, PCWSTR)`.
fn init_wide(call: &mut ApiCall<'_>) -> Result<u64> {
    init(call, 2)
}

/// `void RtlInitAnsiString(PANSI_STRING, PCSZ)`.
fn init_narrow(call: &mut ApiCall<'_>) -> Result<u64> {
    init(call, 1)
}

/// Turn the text at argument 1, whose letters have `from` bytes, into one of `to` bytes a
/// letter at argument 0.
fn convert(call: &mut ApiCall<'_>, from: u32, to: u32) -> Result<u64> {
    let (target, source) = (call.arg(0)?, call.arg(1)?);
    let allocates = call.arg_u32(2)? & 0xFF != 0;
    let (length, _, at) = described(call, source)?;
    let mut text = Vec::new();
    for n in 0..length / from {
        let mut letter = [0; 2];
        let place = at + u64::from(n * from);
        probe_work::read(call.engine_ref(), place, &mut letter[..from as usize])?;
        let [byte @ 0..0x80, 0] = letter else {
            return Err(call.fail("letters beyond ASCII depend on the machine"));
        };
        text.extend_from_slice(&[byte, 0][..to as usize]);
    }
    let length = text.len() as u32;
    text.extend_from_slice(&[0; 2][..to as usize]);
    let size = text.len() as u32;
    if size > 0xFFFF {
        return Ok(TOO_LONG);
    }
    let (room, at) = if allocates {
        let (engine, state) = call.split();
        let Some(block) = state.heap.allocate(engine, size.into(), false)? else {
            return Ok(NO_MEMORY);
        };
        (size, block)
    } else {
        let (_, room, at) = described(call, target)?;
        if room < size {
            return Ok(BUFFER_OVERFLOW);
        }
        (room, at)
    };
    probe_work::write(call.engine(), at, &text)?;
    describe(call, target, length, room, at)?;
    Ok(0)
}

/// `NTSTATUS RtlAnsiStringToUnicodeString(PUNICODE_STRING, PCANSI_STRING, BOOLEAN)`.
fn to_wide(call: &mut ApiCall<'_>) -> Result<u64> {
    convert(call, 1, 2)
}

/// `NTSTATUS RtlUnicodeStringToAnsiString(PANSI_STRING, PCUNICODE_STRING, BOOLEAN)`.
fn to_narrow(call: &mut ApiCall<'_>) -> Result<u64> {
    convert(call, 2, 1)
}

/// `void RtlFreeUnicodeString(PUNICODE_STRING)`, and for an `ANSI_STRING`.
fn free(call: &mut ApiCall<'_>) -> Result<u64> {
    let text = call.arg(0)?;
    let (_, _, at) = described(call, text)?;
    if at == 0 {
        return Ok(0);
    }
    if !call.state_mut().heap.free(at) {
        return Err(call.fail("the text's memory is not a block of the heap"));
    }
    describe(call, text, 0, 0, 0)?;
    Ok(0)
}

pub(super) const HANDLERS: &[Row] = &[
    ("RtlInitUnicodeString", ShimAbi::stdcall(2), init_wide),
    ("RtlInitAnsiString", ShimAbi::stdcall(2), init_narrow),
    ("RtlAnsiStringToUnicodeString", ShimAbi::stdcall(3), to_wide),
    (
        "RtlUnicodeStringToAnsiString",
        ShimAbi::stdcall(3),
        to_narrow,
    ),
    ("RtlFreeUnicodeString", ShimAbi::stdcall(1), free),
    ("RtlFreeAnsiString", ShimAbi::stdcall(1), free),
];
