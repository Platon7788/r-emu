//! The version a program's file says it has.

use remu64::Result;

use super::{Row, disk, program, world_of};
use crate::pe_resources::ResourceId;
use crate::winapi::units::{encoded, read, write};
use crate::winapi::{ApiCall, ShimAbi, probe_work, resources};

const NO_FILE: u32 = 2;
const NO_RESOURCE: u32 = 1812;
const NO_RESOURCE_TYPE: u32 = 1813;
/// `RT_VERSION`.
const VERSION: u16 = 16;
const SLASH: u16 = b'\\' as u16;
/// What is after a block, which has as much room again for narrow texts.
const MARK: [u8; 4] = *b"FE2X";

/// Where the version of the file that argument 0 names is, and its size. `None` has set the
/// last error.
fn block(call: &mut ApiCall<'_>, wide: bool) -> Result<Option<(u64, u64)>> {
    let at = call.arg(0)?;
    let name = super::text_at(call, at, wide)?;
    world_of(call);
    if !name.eq_ignore_ascii_case(&program(call.state())) {
        let there = disk::is_there(call, &name)?;
        if there {
            return Err(call.fail(format!("the version of {name} is not known")));
        }
        call.set_last_error(NO_FILE)?;
        return Ok(None);
    }
    let base = resources::module_base(call, 0)?;
    let (kind, one) = (ResourceId::Id(VERSION), ResourceId::Id(1));
    let Some(at) = resources::data_of(call, base, &kind, &one)? else {
        let any = resources::resources_of(call, base)?.is_some();
        call.set_last_error(if any { NO_RESOURCE_TYPE } else { NO_RESOURCE })?;
        return Ok(None);
    };
    let size = probe_work::read_u16(call.engine_ref(), at)?;
    Ok(Some((at, size.into())))
}

/// `DWORD GetFileVersionInfoSize(LPCTSTR, LPDWORD zero)`.
fn size(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let zero = call.arg(1)?;
    if zero != 0 {
        call.write_u32(zero, 0)?;
    }
    let found = block(call, wide)?;
    Ok(found.map_or(0, |(_, size)| 2 * size + MARK.len() as u64))
}

/// `BOOL GetFileVersionInfo(LPCTSTR, DWORD, DWORD room, LPVOID)`.
fn copy(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (room, to) = (call.arg_u32(2)?, call.arg(3)?);
    let Some((at, size)) = block(call, wide)? else {
        return Ok(0);
    };
    if u64::from(room) < 2 * size + MARK.len() as u64 {
        return Err(call.fail("a part of a version is not modelled"));
    }
    // A size has 16 bits.
    let mut bytes = [0; 0x10000];
    let bytes = &mut bytes[..size as usize];
    probe_work::read(call.engine_ref(), at, bytes)?;
    probe_work::write(call.engine(), to, bytes)?;
    probe_work::write(call.engine(), to + size, &MARK)?;
    Ok(1)
}

/// One of the parts a version is made of.
struct Part {
    end: u64,
    name: Vec<u16>,
    value: u64,
    /// In units, if it is a text.
    size: u16,
    is_text: bool,
}

fn part(call: &ApiCall<'_>, at: u64) -> Result<Part> {
    let word = |n| probe_work::read_u16(call.engine_ref(), at + n);
    let name = read(call, at + 6, true)?;
    Ok(Part {
        end: at + u64::from(word(0)?),
        value: (at + 8 + 2 * name.len() as u64).next_multiple_of(4),
        size: word(2)?,
        is_text: word(4)? == 1,
        name,
    })
}

/// The part of `parent` with this name, in any letters.
fn inside(call: &ApiCall<'_>, parent: &Part, name: &[u16]) -> Result<Option<Part>> {
    let width = if parent.is_text { 2 } else { 1 };
    let mut at = parent.value + width * u64::from(parent.size);
    let small =
        |unit: &u16| u8::try_from(*unit).map_or(*unit, |unit| unit.to_ascii_lowercase().into());
    loop {
        at = at.next_multiple_of(4);
        if at + 6 > parent.end {
            return Ok(None);
        }
        let own = part(call, at)?;
        if own.name.iter().map(small).eq(name.iter().map(small)) {
            return Ok(Some(own));
        }
        if own.end <= at {
            return Err(call.fail("a part of the version has no size"));
        }
        at = own.end;
    }
}

/// `BOOL VerQueryValue(LPCVOID, LPCTSTR, LPVOID *, PUINT)`.
fn query(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (block, path) = (call.arg(0)?, call.arg(1)?);
    let (value_to, size_to) = (call.arg(2)?, call.arg(3)?);
    let path = read(call, path, wide)?;
    let mut own = part(call, block)?;
    let after = own.end + MARK.len() as u64;
    for name in path
        .split(|unit| *unit == SLASH)
        .filter(|name| !name.is_empty())
    {
        let Some(next) = inside(call, &own, name)? else {
            if size_to != 0 {
                call.write_u32(size_to, 0)?;
            }
            call.set_last_error(NO_RESOURCE_TYPE)?;
            return Ok(0);
        };
        own = next;
    }
    let (mut at, mut size) = (own.value, u32::from(own.size));
    if own.is_text && !wide && size != 0 {
        let text = read(call, at, true)?;
        at = after + (at - block) / 2;
        write(call, at, &text, false)?;
        size = encoded(&text, false).len() as u32 + 1;
    }
    call.set_last_error(0)?;
    call.write_pointer(value_to, at)?;
    if size_to != 0 {
        call.write_u32(size_to, size)?;
    }
    Ok(1)
}

/// What is in a version needs no world.
pub(in crate::winapi) const QUERY: &[Row] = pairs! {
    "VerQueryValueA" "VerQueryValueW" 4 query;
};

pub(super) const PAIRS: &[Row] = pairs! {
    "GetFileVersionInfoSizeA" "GetFileVersionInfoSizeW" 2 size;
    "GetFileVersionInfoA" "GetFileVersionInfoW" 4 copy;
};
