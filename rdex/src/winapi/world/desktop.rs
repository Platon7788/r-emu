//! The screen of a machine nobody works at: no windows but the desktop, no keys pressed.

use remu64::Result;

use super::{Row, text_at, world_of};
use crate::pe_resources::ResourceId;
use crate::winapi::units::{encoded, write};
use crate::winapi::{ApiCall, ShimAbi, clock, probe_work, resources};

const INVALID_WINDOW: u32 = 1400;
const NO_RESOURCE_NAME: u32 = 1814;

const DESKTOP: u64 = 0x10010;
/// The process and the thread it is of: `csrss.exe`.
const DESKTOP_OWNER: (u32, u64) = (640, 648);
const SCREEN: [u32; 2] = [1920, 1080];
/// `RT_STRING`.
const STRINGS: u16 = 6;
const CURSORS: u64 = 0x10000;

/// What `GetSystemMetrics` tells, from 0 on, on a plain screen (Windows 11).
#[rustfmt::skip]
const METRICS: [u32; 94] = [
    SCREEN[0], SCREEN[1], 17, 17, 23, 1, 1, 3, 3, 17, 17, 32, 32, 32, 32, 20, 1920, 1025, 0, 1,
    17, 17, 0, 0, 0, 0, 0, 0, 136, 39, 36, 22, 4, 4, 136, 39, 4, 4, 75, 75,
    0, 0, 0, 5, 0, 2, 2, 160, 28, 16, 16, 23, 22, 22, 19, 19, 8, 160, 28, 1940,
    1100, 1936, 1064, 3, 0, 0, 0, 0, 4, 4, 0, 15, 15, 0, 0, 1, 0, 0, 1920, 1080,
    1, 1, 1, 1, 1, 4, 0, 0, 0, 0, 0, 0, 4, 2244,
];

/// What `GetSysColor` tells.
#[rustfmt::skip]
const COLORS: [u32; 31] = [
    0xC8C8C8, 0, 0xD1B499, 0xDBCDBF, 0xF0F0F0, 0xFFFFFF, 0x646464, 0, 0, 0, 0xB4B4B4,
    0xFCF7F4, 0xABABAB, 0xD47800, 0xFFFFFF, 0xF0F0F0, 0xA0A0A0, 0x6D6D6D, 0, 0, 0xFFFFFF,
    0x696969, 0xE3E3E3, 0, 0xE1FFFF, 0, 0xCC6600, 0xEAD1B9, 0xF2E4D7, 0xD47800, 0xF0F0F0,
];

/// The number of argument 0 in a table. 0 is for what is not there.
fn looked_up(call: &mut ApiCall<'_>, table: &[u32]) -> Result<u64> {
    let index = call.arg_u32(0)? as usize;
    world_of(call);
    Ok(table.get(index).copied().unwrap_or(0).into())
}

/// Answer `value`.
fn plain(call: &mut ApiCall<'_>, value: u64) -> Result<u64> {
    world_of(call);
    Ok(value)
}

/// Whether argument 0 is the desktop, the only window.
fn is_desktop(call: &mut ApiCall<'_>) -> Result<bool> {
    let window = call.arg(0)?;
    world_of(call);
    if window == DESKTOP {
        return Ok(true);
    }
    call.set_last_error(INVALID_WINDOW)?;
    Ok(false)
}

/// `BOOL GetWindowRect(HWND, LPRECT)`, and `GetClientRect`.
fn place(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(1)?;
    if !is_desktop(call)? {
        return Ok(0);
    }
    for (at, value) in [0, 0, SCREEN[0], SCREEN[1]].into_iter().enumerate() {
        call.write_u32(to + 4 * at as u64, value)?;
    }
    Ok(1)
}

/// `DWORD GetWindowThreadProcessId(HWND, LPDWORD)`.
fn owner(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(1)?;
    if !is_desktop(call)? {
        return Ok(0);
    }
    if to != 0 {
        call.write_u32(to, DESKTOP_OWNER.0)?;
    }
    Ok(DESKTOP_OWNER.1)
}

/// `BOOL GetCursorPos(LPPOINT)`: in the middle.
fn cursor(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(0)?;
    world_of(call);
    call.write_u32(to, SCREEN[0] / 2)?;
    call.write_u32(to + 4, SCREEN[1] / 2)?;
    Ok(1)
}

/// `BOOL GetLastInputInfo(PLASTINPUTINFO)`: just now.
fn last_input(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(0)?;
    world_of(call);
    let now = clock::tick_count(call.engine()) as u32;
    call.write_u32(to + 4, now)?;
    Ok(1)
}

/// `HCURSOR LoadCursor(HINSTANCE, LPCTSTR)`, and `LoadIcon`: Windows' own only.
fn picture(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let (module, name) = (call.arg(0)?, call.arg(1)?);
    world_of(call);
    if module != 0 || name > 0xFFFF {
        return Err(call.fail("the program's own pictures are not modelled"));
    }
    Ok(CURSORS + name)
}

/// `UINT RegisterClipboardFormat(LPCTSTR)`, and `RegisterWindowMessage`: a number for the
/// whole session.
fn named(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let at = call.arg(0)?;
    let text = text_at(call, at, wide)?;
    super::atoms::number_of(call, text, 2)
}

/// `int LoadString(HINSTANCE, UINT, LPTSTR, int)`.
fn string(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (module, id) = (call.arg(0)?, call.arg_u32(1)? as u16);
    let (to, room) = (call.arg(2)?, call.arg_u32(3)? as usize);
    let base = resources::module_base(call, module)?;
    // Sixteen are together.
    let name = ResourceId::Id(id / 16 + 1);
    let found = resources::data_of(call, base, &ResourceId::Id(STRINGS), &name)?;
    let Some(mut at) = found else {
        call.set_last_error(NO_RESOURCE_NAME)?;
        return Ok(0);
    };
    let read = |at| probe_work::read_u16(call.engine_ref(), at);
    for _ in 0..id % 16 {
        at += 2 + 2 * u64::from(read(at)?);
    }
    let length = read(at)?;
    if room == 0 {
        if !wide {
            return Err(call.fail("a narrow text without a buffer is not modelled"));
        }
        call.write_pointer(to, at + 2)?;
        return Ok(length.into());
    }
    let units = (0..u64::from(length)).map(|n| read(at + 2 + 2 * n));
    let mut text = units.collect::<Result<Vec<u16>>>()?;
    text.truncate(room - 1);
    write(call, to, &text, wide)?;
    Ok(encoded(&text, wide).len() as u64 / if wide { 2 } else { 1 })
}

/// A string needs no world.
pub(in crate::winapi) const STRING: &[Row] = pairs! {
    "LoadStringA" "LoadStringW" 4 string;
};

#[rustfmt::skip]
pub(super) const PAIRS: &[Row] = pairs! {
    "FindWindowA" "FindWindowW" 2 |call, _| plain(call, 0);
    "FindWindowExA" "FindWindowExW" 4 |call, _| plain(call, 0);
    "LoadCursorA" "LoadCursorW" 2 picture;
    "LoadIconA" "LoadIconW" 2 picture;
    "RegisterClipboardFormatA" "RegisterClipboardFormatW" 1 named;
    "RegisterWindowMessageA" "RegisterWindowMessageW" 1 named;
};

#[rustfmt::skip]
pub(super) const ROWS: &[Row] = &[
    ("GetSystemMetrics", ShimAbi::stdcall(1), |call| looked_up(call, &METRICS)),
    ("GetSysColor", ShimAbi::stdcall(1), |call| looked_up(call, &COLORS)),
    ("GetDesktopWindow", ShimAbi::stdcall(0), |call| plain(call, DESKTOP)),
    ("GetForegroundWindow", ShimAbi::stdcall(0), |call| plain(call, DESKTOP)),
    ("GetActiveWindow", ShimAbi::stdcall(0), |call| plain(call, 0)),
    ("GetFocus", ShimAbi::stdcall(0), |call| plain(call, 0)),
    ("GetAsyncKeyState", ShimAbi::stdcall(1), |call| plain(call, 0)),
    ("GetKeyState", ShimAbi::stdcall(1), |call| plain(call, 0)),
    ("IsWindow", ShimAbi::stdcall(1), |call| Ok(is_desktop(call)?.into())),
    ("ShowWindow", ShimAbi::stdcall(2), |call| Ok(is_desktop(call)?.into())),
    ("GetWindowRect", ShimAbi::stdcall(2), place),
    ("GetClientRect", ShimAbi::stdcall(2), place),
    ("GetWindowThreadProcessId", ShimAbi::stdcall(2), owner),
    ("GetCursorPos", ShimAbi::stdcall(1), cursor),
    ("GetLastInputInfo", ShimAbi::stdcall(1), last_input),
];
