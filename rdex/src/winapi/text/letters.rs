//! What kind a character is, and its other case: `GetStringTypeW` and
//! `LCMapString`. The answers are the same for every language, so a language
//! that is only named changes nothing. Case by a language's own rules, sort keys
//! and the other mappings end the run by name.

use remu64::Result;

use super::letter_tables::{KIND, LOWER, UPPER};
use super::{
    ApiCall, CHUNK, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FLAGS, ERROR_INVALID_PARAMETER,
    length, probe_work, refuse,
};

const LOWERCASE: u32 = 0x100;
const UPPERCASE: u32 = 0x200;

fn look_up(table: &[(u16, u16, u16)], unit: u16) -> u16 {
    let row = table[table.partition_point(|row| row.0 <= unit) - 1];
    if (unit - row.0).is_multiple_of(2) {
        row.1
    } else {
        row.2
    }
}

/// The upper-case form of a unit, as file names compare.
pub(in crate::winapi) fn upper(unit: u16) -> u16 {
    unit.wrapping_add(look_up(&UPPER, unit))
}

pub(in crate::winapi) fn lower(unit: u16) -> u16 {
    unit.wrapping_add(look_up(&LOWER, unit))
}

/// What `GetStringTypeW` says of a unit.
pub(in crate::winapi) fn kind(unit: u16) -> u16 {
    look_up(&KIND, unit)
}

/// Read `size` units at `source`, change them and write them to `target`.
fn each(
    call: &mut ApiCall<'_>,
    (source, size, target): (u64, u64, u64),
    mut change: impl FnMut(u16) -> u16,
) -> Result<()> {
    let mut bytes = [0; 2 * CHUNK as usize];
    let mut done = 0;
    while done < size {
        let held = &mut bytes[..2 * (size - done).min(CHUNK) as usize];
        probe_work::read(call.engine_ref(), source + 2 * done, held)?;
        for unit in held.as_chunks_mut::<2>().0 {
            *unit = change(u16::from_le_bytes(*unit)).to_le_bytes();
        }
        probe_work::write(call.engine(), target + 2 * done, held)?;
        done += held.len() as u64 / 2;
    }
    Ok(())
}

/// `BOOL GetStringTypeW(DWORD, LPCWCH, int, LPWORD)`.
pub fn get_string_type_w(call: &mut ApiCall<'_>) -> Result<u64> {
    let (kind, source) = (call.arg_u32(0)?, call.arg(1)?);
    let (size, target) = (call.arg_u32(2)? as i32, call.arg(3)?);
    if source == 0 || size == 0 || target == 0 {
        return refuse(call, ERROR_INVALID_PARAMETER);
    }
    match kind {
        1 => {}
        2 | 4 => return Err(call.fail(format!("character types {kind} are not modelled"))),
        _ => return refuse(call, ERROR_INVALID_FLAGS),
    }
    let size = length(call, source, size, 2)?;
    each(call, (source, size, target), |unit| look_up(&KIND, unit))?;
    Ok(1)
}

/// `int LCMapStringEx(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, …)`.
pub fn lc_map_string_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let name = call.arg(0)?;
    if name != 0 {
        let name = call.read_wide_string(name)?;
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
        {
            return refuse(call, ERROR_INVALID_PARAMETER);
        }
    }
    map(call)
}

/// `int LCMapStringW(LCID, DWORD, LPCWSTR, int, LPWSTR, int)`.
pub fn lc_map_string_w(call: &mut ApiCall<'_>) -> Result<u64> {
    match call.arg_u32(0)? {
        // Neutral, invariant, the user's, the system's and en-US.
        0 | 0x7f | 0x400 | 0x800 | 0x409 => map(call),
        language => Err(call.fail(format!("language {language:#x} is not modelled"))),
    }
}

fn map(call: &mut ApiCall<'_>) -> Result<u64> {
    let (flags, source) = (call.arg_u32(1)?, call.arg(2)?);
    let (size, target) = (call.arg_u32(3)? as i32, call.arg(4)?);
    let room = call.arg_u32(5)? as i32;
    if source == 0 || size == 0 || room < 0 || (room != 0 && target == 0) {
        return refuse(call, ERROR_INVALID_PARAMETER);
    }
    // Beyond the first plane only Deseret has two cases, 40 characters apart.
    let (table, deseret, distance) = match flags {
        UPPERCASE => (&UPPER[..], 0xdc28..0xdc50, 40u16.wrapping_neg()),
        LOWERCASE => (&LOWER[..], 0xdc00..0xdc28, 40),
        0 => return refuse(call, ERROR_INVALID_FLAGS),
        _ => return Err(call.fail(format!("flags {flags:#x} are not modelled"))),
    };
    let size = length(call, source, size, 2)?;
    if room == 0 {
        return Ok(size);
    }
    if (room as u64) < size {
        return refuse(call, ERROR_INSUFFICIENT_BUFFER);
    }
    let mut before = 0;
    each(call, (source, size, target), |unit| {
        let pair = before == 0xd801 && deseret.contains(&unit);
        before = unit;
        unit.wrapping_add(if pair { distance } else { look_up(table, unit) })
    })?;
    Ok(size)
}
