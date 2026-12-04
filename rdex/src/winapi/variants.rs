//! The counted texts of COM (`BSTR`), and its values of any kind (`VARIANT`).

use remu64::Result;

use super::units::{encoded, read};
use super::world::Row;
use super::{ApiCall, ShimAbi, probe_work};

const BAD_KIND: u64 = 0x8002_0008;
const OUT_OF_MEMORY: u64 = 0x8007_000e;

/// Where a value has its content.
const CONTENT: u64 = 8;
const TEXT: u16 = 8;
const DISPATCH: u16 = 9;
const UNKNOWN: u16 = 13;
const ARRAY: u16 = 0x2000;
/// The content is someone else's.
const BY_REFERENCE: u16 = 0x4000;

/// Make a text of `bytes`. Its length is before it.
fn make(call: &mut ApiCall<'_>, bytes: &[u8]) -> Result<u64> {
    let before = call.teb_layout().pointer_bytes();
    let (engine, state) = call.split();
    let size = before + bytes.len() as u64 + 2;
    let Some(block) = state.heap.allocate(engine, size, false)? else {
        return Ok(0);
    };
    let at = block + before;
    call.write_u32(at - 4, bytes.len() as u32)?;
    let mut all = bytes.to_vec();
    all.extend_from_slice(&[0; 2]);
    probe_work::write(call.engine(), at, &all)?;
    Ok(at)
}

fn forget(call: &mut ApiCall<'_>, at: u64) -> Result<()> {
    let before = call.teb_layout().pointer_bytes();
    if at != 0 && !call.state_mut().heap.free(at - before) {
        return Err(call.fail(format!("{at:#x} is not a text that was made")));
    }
    Ok(())
}

/// `BSTR SysAllocString(const OLECHAR *)`.
fn allocate(call: &mut ApiCall<'_>) -> Result<u64> {
    match call.arg(0)? {
        0 => Ok(0),
        at => {
            let text = read(call, at, true)?;
            make(call, &encoded(&text, true))
        }
    }
}

/// The text of argument `index`, whose length in units of `width` is in the next one.
/// Without one, zeros.
fn sized(call: &mut ApiCall<'_>, index: usize, width: usize) -> Result<Vec<u8>> {
    let (mut at, size) = (call.arg(index)?, call.arg_u32(index + 1)? as usize * width);
    let (mut bytes, mut part) = (Vec::new(), [0; 4096]);
    while bytes.len() < size {
        let part = &mut part[..(size - bytes.len()).min(4096)];
        if at != 0 {
            probe_work::read(call.engine_ref(), at, part)?;
            at += part.len() as u64;
        } else {
            probe_work::access(part.len() as u64 / 8)?;
        }
        bytes.extend_from_slice(part);
    }
    Ok(bytes)
}

/// `INT SysReAllocString(BSTR *, const OLECHAR *)`, and with a length.
fn replace(call: &mut ApiCall<'_>, has_length: bool) -> Result<u64> {
    let place = call.arg(0)?;
    let before = call.read_pointer(place)?;
    let bytes = match has_length {
        true => sized(call, 1, 2)?,
        false => {
            let at = call.arg(1)?;
            let text = read(call, at, true)?;
            encoded(&text, true)
        }
    };
    let made = make(call, &bytes)?;
    if made == 0 {
        return Ok(0);
    }
    forget(call, before)?;
    call.write_pointer(place, made)?;
    Ok(1)
}

/// `UINT SysStringByteLen(BSTR)`.
fn length(call: &mut ApiCall<'_>) -> Result<u64> {
    match call.arg(0)? {
        0 => Ok(0),
        at => Ok(call.read_u32(at - 4)?.into()),
    }
}

/// `void VariantInit(VARIANTARG *)`.
fn begin(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    probe_work::write(call.engine(), at, &[0; 2])?;
    Ok(0)
}

/// What kind the value at `at` has, if there is such a kind.
fn kind(call: &ApiCall<'_>, at: u64) -> Result<Option<u16>> {
    let kind = probe_work::read_u16(call.engine_ref(), at)?;
    let known = matches!(kind & 0xFFF, 0..=14 | 16..=23 | 36) && kind & 0x9000 == 0;
    Ok(known.then_some(kind))
}

/// Whether the value at `at` has an object or an array, which are not modelled.
fn has_more(call: &ApiCall<'_>, at: u64, kind: u16) -> Result<bool> {
    let kinds = [DISPATCH, UNKNOWN, 36];
    let more = kind & BY_REFERENCE == 0 && (kind & ARRAY != 0 || kinds.contains(&kind));
    Ok(more && call.read_pointer(at + CONTENT)? != 0)
}

/// Empty the value at `at`.
fn empty(call: &mut ApiCall<'_>, at: u64) -> Result<u64> {
    let Some(kind) = kind(call, at)? else {
        return Ok(BAD_KIND);
    };
    if has_more(call, at, kind)? {
        return Err(call.fail("values that are objects or arrays are not modelled"));
    }
    if kind == TEXT {
        let text = call.read_pointer(at + CONTENT)?;
        forget(call, text)?;
    }
    probe_work::write(call.engine(), at, &[0; 2])?;
    Ok(0)
}

/// `HRESULT VariantCopy(VARIANTARG *, const VARIANTARG *)`.
fn copy(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, from) = (call.arg(0)?, call.arg(1)?);
    let Some(kind) = kind(call, from)? else {
        return Ok(BAD_KIND);
    };
    if has_more(call, from, kind)? {
        return Err(call.fail("values that are objects or arrays are not modelled"));
    }
    if to == from {
        return Ok(0);
    }
    let emptied = empty(call, to)?;
    if emptied != 0 {
        return Ok(emptied);
    }
    let mut bytes = [0; 24];
    let size = 8 + 2 * call.teb_layout().pointer_bytes() as usize;
    let mut made = None;
    if kind == TEXT {
        let text = call.read_pointer(from + CONTENT)?;
        if text != 0 {
            let mut own = Vec::new();
            let length = u64::from(call.read_u32(text - 4)?);
            for at in (0..length).map(|n| text + n) {
                own.push(probe_work::read_u8(call.engine_ref(), at)?);
            }
            let copy = make(call, &own)?;
            if copy == 0 {
                return Ok(OUT_OF_MEMORY);
            }
            made = Some(copy);
        }
    }
    probe_work::read(call.engine_ref(), from, &mut bytes[..size])?;
    probe_work::write(call.engine(), to, &bytes[..size])?;
    if let Some(made) = made {
        call.write_pointer(to + CONTENT, made)?;
    }
    Ok(0)
}

pub(super) const HANDLERS: &[Row] = &[
    ("SysAllocString", ShimAbi::stdcall(1), allocate),
    ("SysAllocStringLen", ShimAbi::stdcall(2), |call| {
        let bytes = sized(call, 0, 2)?;
        make(call, &bytes)
    }),
    ("SysAllocStringByteLen", ShimAbi::stdcall(2), |call| {
        let bytes = sized(call, 0, 1)?;
        make(call, &bytes)
    }),
    ("SysReAllocString", ShimAbi::stdcall(2), |call| {
        replace(call, false)
    }),
    ("SysReAllocStringLen", ShimAbi::stdcall(3), |call| {
        replace(call, true)
    }),
    ("SysFreeString", ShimAbi::stdcall(1), |call| {
        let at = call.arg(0)?;
        forget(call, at)?;
        Ok(0)
    }),
    ("SysStringByteLen", ShimAbi::stdcall(1), length),
    ("SysStringLen", ShimAbi::stdcall(1), |call| {
        Ok(length(call)? / 2)
    }),
    ("VariantInit", ShimAbi::stdcall(1), begin),
    ("VariantClear", ShimAbi::stdcall(1), |call| {
        let at = call.arg(0)?;
        empty(call, at)
    }),
    ("VariantCopy", ShimAbi::stdcall(2), copy),
];
