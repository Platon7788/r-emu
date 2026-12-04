//! Identifiers of 16 bytes, and their texts.

use remu64::Result;

use super::world::Row;
use super::{ApiCall, ShimAbi, probe_work};

const INVALID_ARGUMENT: u64 = 0x8007_0057;
const INVALID_CLASS: u64 = 0x8004_01f3;
const OUT_OF_MEMORY: u64 = 0x8007_000e;
const INVALID_STRING_UUID: u64 = 1705;

/// The order in which a text has the bytes.
const ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
/// Before which of them a text has a hyphen.
const HYPHENS: [usize; 4] = [4, 6, 8, 10];

fn written(id: &[u8; 16], upper: bool) -> String {
    let mut text = String::new();
    for (n, from) in ORDER.iter().enumerate() {
        if HYPHENS.contains(&n) {
            text.push('-');
        }
        text += &match upper {
            true => format!("{:02X}", id[*from]),
            false => format!("{:02x}", id[*from]),
        };
    }
    text
}

fn parsed(text: &str) -> Option<[u8; 16]> {
    let mut text = text.as_bytes();
    let mut id = [0; 16];
    for (n, to) in ORDER.iter().enumerate() {
        if HYPHENS.contains(&n) {
            text = text.strip_prefix(b"-")?;
        }
        let (pair, rest) = text.split_first_chunk::<2>()?;
        let [high, low] = pair.map(|digit| char::from(digit).to_digit(16));
        id[*to] = (high? * 16 + low?) as u8;
        text = rest;
    }
    text.is_empty().then_some(id)
}

fn in_braces(text: &str) -> Option<[u8; 16]> {
    parsed(text.strip_prefix('{')?.strip_suffix('}')?)
}

fn id_at(call: &mut ApiCall<'_>, index: usize) -> Result<[u8; 16]> {
    let (at, mut id) = (call.arg(index)?, [0; 16]);
    probe_work::read(call.engine_ref(), at, &mut id)?;
    Ok(id)
}

fn encoded(text: &str, wide: bool) -> Vec<u8> {
    let width = if wide { 2 } else { 1 };
    let units = text.bytes().chain([0]);
    units
        .flat_map(|unit| [unit, 0].into_iter().take(width))
        .collect()
}

/// Write `text` to memory of its own, whose address goes to `to`.
fn keep(call: &mut ApiCall<'_>, text: &str, wide: bool, to: u64) -> Result<u64> {
    let bytes = encoded(text, wide);
    let (engine, state) = call.split();
    let Some(at) = state.heap.allocate(engine, bytes.len() as u64, false)? else {
        return Ok(OUT_OF_MEMORY);
    };
    probe_work::write(call.engine(), at, &bytes)?;
    call.write_pointer(to, at)?;
    Ok(0)
}

/// `HRESULT IIDFromString(LPCOLESTR, LPIID)`, and `CLSIDFromString`, which also takes the
/// names of classes.
fn parse(call: &mut ApiCall<'_>, wrong: u64) -> Result<u64> {
    let (from, to) = (call.arg(0)?, call.arg(1)?);
    let id = match from {
        0 => Some([0; 16]),
        _ => in_braces(&call.read_wide_string(from)?),
    };
    let Some(id) = id else {
        return Ok(wrong);
    };
    probe_work::write(call.engine(), to, &id)?;
    Ok(0)
}

/// `HRESULT StringFromCLSID(REFCLSID, LPOLESTR *)`, and `StringFromIID`.
fn write(call: &mut ApiCall<'_>) -> Result<u64> {
    let (id, to) = (id_at(call, 0)?, call.arg(1)?);
    keep(call, &format!("{{{}}}", written(&id, true)), true, to)
}

/// `int StringFromGUID2(REFGUID, LPOLESTR, int)`.
fn write_to(call: &mut ApiCall<'_>) -> Result<u64> {
    let (id, to, room) = (id_at(call, 0)?, call.arg(1)?, call.arg_u32(2)? as i32);
    let bytes = encoded(&format!("{{{}}}", written(&id, true)), true);
    let length = bytes.len() as u64 / 2;
    if i64::from(room) < length as i64 {
        return Ok(0);
    }
    probe_work::write(call.engine(), to, &bytes)?;
    Ok(length)
}

/// `BOOL IsEqualGUID(REFGUID, REFGUID)`.
fn equal(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok((id_at(call, 0)? == id_at(call, 1)?).into())
}

/// `RPC_STATUS UuidToString(const UUID *, RPC_STR *)`.
fn write_plain(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let to = call.arg(1)?;
    let id = match call.arg(0)? {
        0 => [0; 16],
        _ => id_at(call, 0)?,
    };
    keep(call, &written(&id, false), wide, to)
}

/// `RPC_STATUS UuidFromString(RPC_STR, UUID *)`.
fn parse_plain(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (from, to) = (call.arg(0)?, call.arg(1)?);
    let id = match (from, wide) {
        (0, _) => Some([0; 16]),
        (_, true) => parsed(&call.read_wide_string(from)?),
        (_, false) => parsed(&call.read_c_string(from)?),
    };
    let Some(id) = id else {
        return Ok(INVALID_STRING_UUID);
    };
    probe_work::write(call.engine(), to, &id)?;
    Ok(0)
}

/// `RPC_STATUS RpcStringFree(RPC_STR *)`.
fn free(call: &mut ApiCall<'_>) -> Result<u64> {
    let place = call.arg(0)?;
    let at = call.read_pointer(place)?;
    if at != 0 && !call.state_mut().heap.free(at) {
        return Err(call.fail(format!("{at:#x} was not allocated")));
    }
    call.write_pointer(place, 0)?;
    Ok(0)
}

#[rustfmt::skip]
pub(super) const HANDLERS: &[Row] = &[
    ("CLSIDFromString", ShimAbi::stdcall(2), |call| parse(call, INVALID_CLASS)),
    ("IIDFromString", ShimAbi::stdcall(2), |call| parse(call, INVALID_ARGUMENT)),
    ("StringFromCLSID", ShimAbi::stdcall(2), write),
    ("StringFromIID", ShimAbi::stdcall(2), write),
    ("StringFromGUID2", ShimAbi::stdcall(3), write_to),
    ("IsEqualGUID", ShimAbi::stdcall(2), equal),
    ("UuidToStringA", ShimAbi::stdcall(2), |call| write_plain(call, false)),
    ("UuidToStringW", ShimAbi::stdcall(2), |call| write_plain(call, true)),
    ("UuidFromStringA", ShimAbi::stdcall(2), |call| parse_plain(call, false)),
    ("UuidFromStringW", ShimAbi::stdcall(2), |call| parse_plain(call, true)),
    ("RpcStringFreeA", ShimAbi::stdcall(1), free),
    ("RpcStringFreeW", ShimAbi::stdcall(1), free),
];
