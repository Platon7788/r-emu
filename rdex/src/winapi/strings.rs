//! Copying and joining strings: the C runtime's plain and checked forms,
//! kernel32's `lstr*`, and the case of one character.
//!
//! A string is measured before any of it is written, so a source that runs off
//! readable memory faults with the target untouched.

use super::crt::{EINVAL, ERANGE, MAX_SCAN_UNITS, Width, copy_forward, fill};
use super::{ApiCall, CallAbi, probe_work};
use remu64::EmulatorError::{PermissionDenied, UnmappedMemory};
use remu64::Result;

const STRUNCATE: u64 = 80;

/// The units before the terminator, at most `limit`.
fn length(call: &ApiCall<'_>, width: Width, pointer: u64, limit: u64) -> Result<u64> {
    for index in 0..limit {
        if index == MAX_SCAN_UNITS {
            return Err(super::crt::runaway(call, pointer));
        }
        if width.read(call.engine_ref(), pointer + index * width.stride())? == 0 {
            return Ok(index);
        }
    }
    Ok(limit)
}

fn terminate(call: &mut ApiCall<'_>, width: Width, at: u64) -> Result<()> {
    probe_work::write(call.engine(), at, &[0, 0][..width.stride() as usize])
}

fn copy(call: &mut ApiCall<'_>, width: Width, to: u64, from: u64, units: u64) -> Result<()> {
    copy_forward(call.engine(), to, from, units * width.stride())
}

/// `strcpy`, `strcat`, and `strncat` with a limit.
fn join(call: &mut ApiCall<'_>, width: Width, append: bool, limit: u64) -> Result<u64> {
    let (target, source) = (call.arg(0)?, call.arg(1)?);
    let mut to = target;
    if append {
        to += length(call, width, target, u64::MAX)? * width.stride();
    }
    let units = length(call, width, source, limit)?;
    copy(call, width, to, source, units)?;
    terminate(call, width, to + units * width.stride())?;
    Ok(target)
}

/// `strncpy`: no terminator when the source is too long, zeroes when it is short.
fn copy_padded(call: &mut ApiCall<'_>, width: Width) -> Result<u64> {
    let (target, source, count) = (call.arg(0)?, call.arg(1)?, call.arg(2)?);
    let units = length(call, width, source, count)?;
    copy(call, width, target, source, units)?;
    let stride = width.stride();
    let rest = (count - units).saturating_mul(stride);
    fill(call.engine(), target + units * stride, 0, rest)?;
    Ok(target)
}

/// The checked forms. A constraint the host's default handler ends the process
/// for is answered with its error, as `memcpy_s` does.
fn join_checked(call: &mut ApiCall<'_>, width: Width, append: bool, counted: bool) -> Result<u64> {
    let (target, room, source) = (call.arg(0)?, call.arg(1)?, call.arg(2)?);
    let count = if counted { call.arg(3)? } else { u64::MAX };
    let truncate = counted
        && match call.abi {
            CallAbi::Stdcall32 => count == u64::from(u32::MAX),
            _ => count == u64::MAX,
        };
    if target == 0 || room == 0 {
        let nothing = target == 0 && room == 0 && count == 0;
        return Ok(if nothing { 0 } else { EINVAL });
    }
    if source == 0 && count != 0 {
        terminate(call, width, target)?;
        return Ok(EINVAL);
    }
    let held = if append {
        length(call, width, target, room)?
    } else {
        0
    };
    if held == room {
        terminate(call, width, target)?;
        return Ok(EINVAL);
    }
    let stride = width.stride();
    let (to, room) = (target + held * stride, room - held);
    let units = length(call, width, source, count.min(room))?;
    copy(call, width, to, source, units)?;
    if units < room {
        terminate(call, width, to + units * stride)?;
        return Ok(0);
    }
    if truncate {
        terminate(call, width, to + (room - 1) * stride)?;
        return Ok(STRUNCATE);
    }
    terminate(call, width, target)?;
    Ok(ERANGE)
}

/// `lstrcpy`, `lstrcat` and `lstrcpyn` catch their own access violation and
/// answer null.
fn caught(result: Result<u64>) -> Result<u64> {
    match result {
        Err(UnmappedMemory { .. } | PermissionDenied { .. }) => Ok(0),
        other => other,
    }
}

fn join_caught(call: &mut ApiCall<'_>, width: Width, append: bool) -> Result<u64> {
    if call.arg(0)? == 0 || call.arg(1)? == 0 {
        return Ok(0);
    }
    caught(join(call, width, append, u64::MAX))
}

fn copy_caught(call: &mut ApiCall<'_>, width: Width) -> Result<u64> {
    let (target, source, room) = (call.arg(0)?, call.arg(1)?, call.arg_u32(2)?);
    if room == 0 {
        return Ok(target);
    }
    if target == 0 || source == 0 {
        return Ok(0);
    }
    caught(join(call, width, false, u64::from(room) - 1))
}

fn bounded_length(call: &mut ApiCall<'_>, width: Width) -> Result<u64> {
    let (text, limit) = (call.arg(0)?, call.arg(1)?);
    if text == 0 {
        return Ok(0);
    }
    length(call, width, text, limit)
}

macro_rules! handlers {
    ($($name:ident = |$call:ident| $body:expr;)*) => {
        $(pub(super) fn $name($call: &mut ApiCall<'_>) -> Result<u64> { $body })*
    };
}

handlers! {
    strcpy = |call| join(call, Width::Byte, false, u64::MAX);
    wcscpy = |call| join(call, Width::Wide, false, u64::MAX);
    strcat = |call| join(call, Width::Byte, true, u64::MAX);
    wcscat = |call| join(call, Width::Wide, true, u64::MAX);
    strncat = |call| { let count = call.arg(2)?; join(call, Width::Byte, true, count) };
    wcsncat = |call| { let count = call.arg(2)?; join(call, Width::Wide, true, count) };
    strncpy = |call| copy_padded(call, Width::Byte);
    wcsncpy = |call| copy_padded(call, Width::Wide);
    strcpy_s = |call| join_checked(call, Width::Byte, false, false);
    wcscpy_s = |call| join_checked(call, Width::Wide, false, false);
    strcat_s = |call| join_checked(call, Width::Byte, true, false);
    wcscat_s = |call| join_checked(call, Width::Wide, true, false);
    strncpy_s = |call| join_checked(call, Width::Byte, false, true);
    wcsncpy_s = |call| join_checked(call, Width::Wide, false, true);
    strncat_s = |call| join_checked(call, Width::Byte, true, true);
    wcsncat_s = |call| join_checked(call, Width::Wide, true, true);
    lstrcpy_a = |call| join_caught(call, Width::Byte, false);
    lstrcpy_w = |call| join_caught(call, Width::Wide, false);
    lstrcat_a = |call| join_caught(call, Width::Byte, true);
    lstrcat_w = |call| join_caught(call, Width::Wide, true);
    lstrcpyn_a = |call| copy_caught(call, Width::Byte);
    lstrcpyn_w = |call| copy_caught(call, Width::Wide);
    strnlen = |call| bounded_length(call, Width::Byte);
    wcsnlen = |call| bounded_length(call, Width::Wide);
    // The C locale: ASCII letters only.
    toupper = |call| {
        let value = call.arg_u32(0)?;
        Ok((value - if (0x61..=0x7a).contains(&value) { 0x20 } else { 0 }).into())
    };
    tolower = |call| Ok(super::crt::fold_case(call.arg_u32(0)?).into());
}
