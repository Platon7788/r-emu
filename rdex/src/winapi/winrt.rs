//! The strings of WinRT. An `HSTRING` is the address of its header: flags, a length, two
//! words, and where the text is; in memory of its own a count of owners and the text follow.

use remu64::Result;

use super::world::Row;
use super::{ApiCall, ShimAbi, probe_work};

const POINTER: u64 = 0x8000_4003;
const OUT_OF_MEMORY: u64 = 0x8007_000e;
const OUT_OF_BOUNDS: u64 = 0x8000_000b;
const NO_END: u64 = 0x8000_0017;
/// The header and the text are its maker's.
const REFERENCE: u32 = 1;

/// The header's size, and where the count of owners is.
fn header(call: &ApiCall<'_>) -> u64 {
    16 + call.teb_layout().pointer_bytes()
}

/// The text of the string at `at`, and its address.
fn text(call: &ApiCall<'_>, at: u64) -> Result<(Vec<u8>, u64)> {
    if at == 0 {
        return Ok((Vec::new(), 0));
    }
    let (length, from) = (call.read_u32(at + 4)?, call.read_pointer(at + 16)?);
    Ok((units(call, from, length)?, from))
}

/// `length` letters at `from`.
fn units(call: &ApiCall<'_>, from: u64, length: u32) -> Result<Vec<u8>> {
    let mut text = Vec::new();
    for n in 0..u64::from(length) {
        let unit = probe_work::read_u16(call.engine_ref(), from.wrapping_add(2 * n))?;
        text.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(text)
}

/// Write the header of a text at `from`.
fn describe(call: &mut ApiCall<'_>, at: u64, flags: u32, length: u32, from: u64) -> Result<()> {
    let mut head = Vec::new();
    for word in [flags, length, 0, 0] {
        head.extend_from_slice(&word.to_le_bytes());
    }
    probe_work::write(call.engine(), at, &head)?;
    call.write_pointer(at + 16, from)
}

/// Make a string of `text`, which may be empty, and write it to `to`.
fn make(call: &mut ApiCall<'_>, text: &[u8], to: u64) -> Result<u64> {
    if text.is_empty() {
        call.write_pointer(to, 0)?;
        return Ok(0);
    }
    let head = header(call);
    let size = head + 4 + text.len() as u64 + 2;
    let (engine, state) = call.split();
    let Some(at) = state.heap.allocate(engine, size, false)? else {
        return Ok(OUT_OF_MEMORY);
    };
    describe(call, at, 0, text.len() as u32 / 2, at + head + 4)?;
    call.write_u32(at + head, 1)?;
    let mut own = text.to_vec();
    own.extend_from_slice(&[0; 2]);
    probe_work::write(call.engine(), at + head + 4, &own)?;
    call.write_pointer(to, at)?;
    Ok(0)
}

/// `HRESULT WindowsCreateString(PCWSTR, UINT32, HSTRING *)`.
fn create(call: &mut ApiCall<'_>) -> Result<u64> {
    let (from, length, to) = (call.arg(0)?, call.arg_u32(1)?, call.arg(2)?);
    if from == 0 && length != 0 {
        return Ok(POINTER);
    }
    let text = units(call, from, length)?;
    make(call, &text, to)
}

/// `HRESULT WindowsCreateStringReference(PCWSTR, UINT32, HSTRING_HEADER *, HSTRING *)`.
fn refer(call: &mut ApiCall<'_>) -> Result<u64> {
    let (from, length) = (call.arg(0)?, call.arg_u32(1)?);
    let (at, to) = (call.arg(2)?, call.arg(3)?);
    if length == 0 {
        call.write_pointer(to, 0)?;
        return Ok(0);
    }
    if from == 0 {
        return Ok(POINTER);
    }
    let end = from.wrapping_add(2 * u64::from(length));
    if probe_work::read_u16(call.engine_ref(), end)? != 0 {
        return Ok(NO_END);
    }
    describe(call, at, REFERENCE, length, from)?;
    call.write_pointer(to, at)?;
    Ok(0)
}

/// Add `more` owners to a string in memory of its own: how many it has now.
fn owners(call: &mut ApiCall<'_>, at: u64, more: i32) -> Result<u32> {
    let count = at + header(call);
    let now = call.read_u32(count)?.wrapping_add_signed(more);
    call.write_u32(count, now)?;
    Ok(now)
}

/// `HRESULT WindowsDuplicateString(HSTRING, HSTRING *)`.
fn duplicate(call: &mut ApiCall<'_>) -> Result<u64> {
    let (at, to) = (call.arg(0)?, call.arg(1)?);
    if at != 0 && call.read_u32(at)? & REFERENCE != 0 {
        let (text, _) = text(call, at)?;
        return make(call, &text, to);
    }
    if at != 0 {
        owners(call, at, 1)?;
    }
    call.write_pointer(to, at)?;
    Ok(0)
}

/// `HRESULT WindowsDeleteString(HSTRING)`.
fn delete(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    if at == 0 || call.read_u32(at)? & REFERENCE != 0 || owners(call, at, -1)? != 0 {
        return Ok(0);
    }
    if !call.state_mut().heap.free(at) {
        return Err(call.fail("the string is not a block of the heap"));
    }
    Ok(0)
}

/// `PCWSTR WindowsGetStringRawBuffer(HSTRING, UINT32 *)`.
fn buffer(call: &mut ApiCall<'_>) -> Result<u64> {
    let (at, to) = (call.arg(0)?, call.arg(1)?);
    let length = if at == 0 { 0 } else { call.read_u32(at + 4)? };
    if to != 0 {
        call.write_u32(to, length)?;
    }
    if at != 0 {
        return call.read_pointer(at + 16);
    }
    // An empty text: the thread's buffer for one, which nothing here fills.
    let offset = match call.teb_layout().pointer_bytes() {
        4 => 0xc00,
        _ => 0x1268,
    };
    Ok(call.teb() + offset)
}

/// `UINT32 WindowsGetStringLen(HSTRING)`, and `BOOL WindowsIsStringEmpty(HSTRING)`.
fn length(call: &mut ApiCall<'_>) -> Result<u64> {
    match call.arg(0)? {
        0 => Ok(0),
        at => Ok(call.read_u32(at + 4)?.into()),
    }
}

/// `HRESULT WindowsConcatString(HSTRING, HSTRING, HSTRING *)`.
fn join(call: &mut ApiCall<'_>) -> Result<u64> {
    let (one, two, to) = (call.arg(0)?, call.arg(1)?, call.arg(2)?);
    let (mut own, _) = text(call, one)?;
    own.extend(text(call, two)?.0);
    make(call, &own, to)
}

/// `HRESULT WindowsCompareStringOrdinal(HSTRING, HSTRING, INT32 *)`.
fn compare(call: &mut ApiCall<'_>) -> Result<u64> {
    let (one, two, to) = (call.arg(0)?, call.arg(1)?, call.arg(2)?);
    let units = |call: &ApiCall<'_>, at| {
        let (text, _) = text(call, at)?;
        let pairs = text.as_chunks().0.iter();
        let units = pairs.map(|pair| u16::from_le_bytes(*pair));
        Ok::<_, remu64::EmulatorError>(Vec::from_iter(units))
    };
    let order = units(call, one)?.cmp(&units(call, two)?);
    call.write_u32(to, order as i32 as u32)?;
    Ok(0)
}

/// `HRESULT WindowsStringHasEmbeddedNull(HSTRING, BOOL *)`.
fn has_null(call: &mut ApiCall<'_>) -> Result<u64> {
    let (at, to) = (call.arg(0)?, call.arg(1)?);
    let (text, _) = text(call, at)?;
    let has = text.as_chunks().0.contains(&[0, 0]);
    call.write_u32(to, has.into())?;
    Ok(0)
}

/// `HRESULT WindowsSubstring(HSTRING, UINT32, HSTRING *)`, and
/// `WindowsSubstringWithSpecifiedLength`, which has a length before the last argument.
fn part(call: &mut ApiCall<'_>, has_length: bool) -> Result<u64> {
    let (at, start) = (call.arg(0)?, call.arg_u32(1)? as usize);
    let to = call.arg(2 + usize::from(has_length))?;
    let (text, _) = text(call, at)?;
    let end = match has_length {
        true => start.saturating_add(call.arg_u32(2)? as usize),
        false => text.len() / 2,
    };
    match text.get(start.saturating_mul(2)..end.saturating_mul(2)) {
        Some(own) => make(call, own, to),
        None => Ok(OUT_OF_BOUNDS),
    }
}

pub(super) const HANDLERS: &[Row] = &[
    ("WindowsCreateString", ShimAbi::stdcall(3), create),
    ("WindowsCreateStringReference", ShimAbi::stdcall(4), refer),
    ("WindowsDuplicateString", ShimAbi::stdcall(2), duplicate),
    ("WindowsDeleteString", ShimAbi::stdcall(1), delete),
    ("WindowsGetStringRawBuffer", ShimAbi::stdcall(2), buffer),
    ("WindowsGetStringLen", ShimAbi::stdcall(1), length),
    ("WindowsIsStringEmpty", ShimAbi::stdcall(1), |call| {
        Ok((length(call)? == 0).into())
    }),
    ("WindowsConcatString", ShimAbi::stdcall(3), join),
    ("WindowsCompareStringOrdinal", ShimAbi::stdcall(3), compare),
    (
        "WindowsStringHasEmbeddedNull",
        ShimAbi::stdcall(2),
        has_null,
    ),
    ("WindowsSubstring", ShimAbi::stdcall(3), |call| {
        part(call, false)
    }),
    (
        "WindowsSubstringWithSpecifiedLength",
        ShimAbi::stdcall(4),
        |call| part(call, true),
    ),
];
