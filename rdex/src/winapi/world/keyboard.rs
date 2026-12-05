//! The keyboard of a simulated world: an American one, on which nobody types.

use remu64::Result;

use super::{Row, give, world_of};
use crate::winapi::{ApiCall, ShimAbi, probe_work};

const INVALID_PARAMETER: u32 = 87;
const LAYOUT: u64 = 0x0409_0409;

const SHIFT: usize = 0x10;
const CONTROL: usize = 0x11;
const ALT: usize = 0x12;
const CAPITALS: usize = 0x14;

/// The key at each place of the keyboard.
#[rustfmt::skip]
const KEYS: [u8; 127] = [
    0, 0x1B, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30, 0xBD, 0xBB, 0x08, 0x09,
    0x51, 0x57, 0x45, 0x52, 0x54, 0x59, 0x55, 0x49, 0x4F, 0x50, 0xDB, 0xDD, 0x0D, 0x11, 0x41, 0x53,
    0x44, 0x46, 0x47, 0x48, 0x4A, 0x4B, 0x4C, 0xBA, 0xDE, 0xC0, 0x10, 0xDC, 0x5A, 0x58, 0x43, 0x56,
    0x42, 0x4E, 0x4D, 0xBC, 0xBE, 0xBF, 0x10, 0x6A, 0x12, 0x20, 0x14, 0x70, 0x71, 0x72, 0x73, 0x74,
    0x75, 0x76, 0x77, 0x78, 0x79, 0x90, 0x91, 0x24, 0x26, 0x21, 0x6D, 0x25, 0x0C, 0x27, 0x6B, 0x23,
    0x28, 0x22, 0x2D, 0x2E, 0x2C, 0, 0xE2, 0x7A, 0x7B, 0x0C, 0xEE, 0xF1, 0xEA, 0xF9, 0xF5, 0xF3,
    0, 0, 0xFB, 0x2F, 0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0xED,
    0, 0xE9, 0, 0xC1, 0, 0, 0x87, 0, 0, 0, 0, 0xEB, 0x09, 0, 0xC2,
];

/// What is written on them.
#[rustfmt::skip]
const NAMES: [&str; 0x59] = [
    "", "Esc", "1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "-", "=", "Backspace", "Tab",
    "Q", "W", "E", "R", "T", "Y", "U", "I", "O", "P", "[", "]", "Enter", "Ctrl", "A", "S", "D",
    "F", "G", "H", "J", "K", "L", ";", "'", "`", "Shift", "\\", "Z", "X", "C", "V", "B", "N", "M",
    ",", ".", "/", "Right Shift", "Num *", "Alt", "Space", "Caps Lock", "F1", "F2", "F3", "F4",
    "F5", "F6", "F7", "F8", "F9", "F10", "Pause", "Scroll Lock", "Num 7", "Num 8", "Num 9",
    "Num -", "Num 4", "Num 5", "Num 6", "Num +", "Num 1", "Num 2", "Num 3", "Num 0", "Num Del",
    "Sys Req", "", "\\", "F11", "F12",
];

/// The same for the second key of that place.
#[rustfmt::skip]
const SECOND_NAMES: [(u32, &str); 26] = [
    (0x01, "\x1b"), (0x0E, "\x08"), (0x0F, "\t"), (0x1C, "Num Enter"), (0x1D, "Right Ctrl"),
    (0x35, "Num /"), (0x37, "Prnt Scrn"), (0x38, "Right Alt"), (0x39, " "), (0x45, "Num Lock"),
    (0x46, "Break"), (0x47, "Home"), (0x48, "Up"), (0x49, "Page Up"), (0x4A, "-"),
    (0x4B, "Left"), (0x4D, "Right"), (0x4E, "+"), (0x4F, "End"), (0x50, "Down"),
    (0x51, "Page Down"), (0x52, "Insert"), (0x53, "Delete"), (0x5B, "Left Windows"),
    (0x5C, "Right Windows"), (0x5D, "Application"),
];

/// Keys that are the second of their place.
#[rustfmt::skip]
const SECOND: [(u8, u8); 25] = [
    (0x03, 0x46), (0x5B, 0x5B), (0x5C, 0x5C), (0x5D, 0x5D), (0x5F, 0x5F), (0x6F, 0x35),
    (0xA3, 0x1D), (0xA5, 0x38), (0xA6, 0x6A), (0xA7, 0x69), (0xA8, 0x67), (0xA9, 0x68),
    (0xAA, 0x65), (0xAB, 0x66), (0xAC, 0x32), (0xAD, 0x20), (0xAE, 0x2E), (0xAF, 0x30),
    (0xB0, 0x19), (0xB1, 0x10), (0xB2, 0x24), (0xB3, 0x22), (0xB4, 0x6C), (0xB5, 0x6D),
    (0xB6, 0x6B),
];
const MORE_SECOND: (u8, u8) = (0xB7, 0x21);

/// The keys of the digits beside, from 0 on.
const DIGITS: [u8; 10] = [0x52, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, 0x49];

/// Keys with two signs on them, and the two.
#[rustfmt::skip]
const SIGNS: [(u8, u8, u8); 28] = [
    (0x30, b'0', b')'), (0x31, b'1', b'!'), (0x32, b'2', b'@'), (0x33, b'3', b'#'),
    (0x34, b'4', b'$'), (0x35, b'5', b'%'), (0x36, b'6', b'^'), (0x37, b'7', b'&'),
    (0x38, b'8', b'*'), (0x39, b'9', b'('), (0xBA, b';', b':'), (0xBB, b'=', b'+'),
    (0xBC, b',', b'<'), (0xBD, b'-', b'_'), (0xBE, b'.', b'>'), (0xBF, b'/', b'?'),
    (0xC0, b'`', b'~'), (0xDB, b'[', b'{'), (0xDC, b'\\', b'|'), (0xDD, b']', b'}'),
    (0xDE, b'\'', b'"'), (0xE2, b'\\', b'|'), (0x6A, b'*', b'*'), (0x6B, b'+', b'+'),
    (0x6D, b'-', b'-'), (0x6E, b'.', b'.'), (0x6F, b'/', b'/'), (0x20, b' ', b' '),
];

/// Where a key is, and whether it is the second there.
fn place_of(key: u32) -> (u32, bool) {
    let second = SECOND.iter().chain([&MORE_SECOND]);
    if let Some((_, place)) = second.into_iter().find(|own| u32::from(own.0) == key) {
        return ((*place).into(), true);
    }
    let place = match key {
        0 => 0,
        0x60..=0x69 => DIGITS[key as usize - 0x60].into(),
        0x6E => 0x53,
        0xA0 => 0x2A,
        0xA1 => 0x36,
        0xA2 => 0x1D,
        0xA4 => 0x38,
        _ => {
            let place = KEYS.iter().position(|own| u32::from(*own) == key);
            place.unwrap_or(0) as u32
        }
    };
    (place, false)
}

/// The key at a place. `exact` tells the left one from the right.
fn key_at(place: u32, exact: bool) -> u32 {
    let low = place & 0xFF;
    if matches!(place >> 8, 0xE0 | 0xE1) {
        let mut second = SECOND.iter().chain([&MORE_SECOND]);
        let own = second.find(|own| u32::from(own.1) == low);
        let key = own.map_or(0, |own| u32::from(own.0));
        return match key {
            0xA3 if !exact => 0x11,
            0xA5 if !exact => 0x12,
            // The keys between the letters and the digits beside.
            0 if matches!(low, 0x47..=0x49 | 0x4B | 0x4D | 0x4F..=0x53) => {
                KEYS[low as usize].into()
            }
            0 if low == 0x1C => 0x0D,
            0 if low == 0x37 => 0x2C,
            key => key,
        };
    }
    match (place, exact) {
        (0x1D, true) => 0xA2,
        (0x2A, true) => 0xA0,
        (0x36, true) => 0xA1,
        (0x38, true) => 0xA4,
        _ => KEYS.get(place as usize).copied().unwrap_or(0).into(),
    }
}

/// What a key types.
fn letter(key: u32, shift: bool, capitals: bool, control: bool, alt: bool) -> Option<u8> {
    let key = u8::try_from(key).ok()?;
    if control && alt {
        return None;
    }
    match key {
        b'A'..=b'Z' if control => Some(key & 0x1F),
        b'A'..=b'Z' if shift != capitals => Some(key),
        b'A'..=b'Z' => Some(key | 0x20),
        0xE7 => Some(0),
        0x03 | 0x08 | 0x0D | 0x1B | b' ' if control && shift => None,
        0x03 | 0x1B => Some(key),
        0x08 => Some(if control { 0x7F } else { key }),
        0x09 => (!control).then_some(key),
        0x0D => Some(if control { 0x0A } else { key }),
        0x60..=0x69 => (!shift && !control && !alt).then_some(key - 0x30),
        b' ' => Some(key),
        _ if control => match (key, shift) {
            (b'2', true) => Some(0),
            (b'6', true) => Some(0x1E),
            (0xBD, true) => Some(0x1F),
            (0xDB, false) => Some(0x1B),
            (0xDC | 0xE2, false) => Some(0x1C),
            (0xDD, false) => Some(0x1D),
            _ => None,
        },
        _ => {
            let own = SIGNS.iter().find(|own| own.0 == key)?;
            Some(if shift { own.2 } else { own.1 })
        }
    }
}

/// The layout in argument `index`.
fn layout(call: &mut ApiCall<'_>, index: usize) -> Result<()> {
    world_of(call);
    match call.arg(index)? & 0xFFFF_FFFF {
        LAYOUT => Ok(()),
        other => Err(call.fail(format!("the keyboard {other:#x} is not modelled"))),
    }
}

/// `UINT MapVirtualKey(UINT, UINT)`, and `MapVirtualKeyEx` with a layout.
fn mapped(call: &mut ApiCall<'_>, _: bool) -> Result<u64> {
    let (code, kind) = (call.arg_u32(0)?, call.arg_u32(1)?);
    world_of(call);
    let found = match kind {
        0 => place_of(code).0,
        1 => key_at(code, false),
        2 => match letter(code, false, true, false, false) {
            Some(letter) => letter.into(),
            None => 0,
        },
        3 => key_at(code, true),
        // Pause is two keys.
        4 if code == 0x13 => 0xE11D,
        4 => {
            let (place, second) = place_of(code);
            place | if second { 0xE000 } else { 0 }
        }
        _ => {
            call.set_last_error(INVALID_PARAMETER)?;
            0
        }
    };
    Ok(found.into())
}

/// `SHORT VkKeyScan(TCHAR)`, and `VkKeyScanEx` with a layout: the key and what is held.
fn key_of(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let asked = call.arg_u32(0)? & if wide { 0xFFFF } else { 0xFF };
    world_of(call);
    for held in [0, 1, 2, 3] {
        let types = |key: &u32| {
            let own = letter(*key, held & 1 != 0, false, held & 2 != 0, false);
            own.is_some_and(|own| u32::from(own) == asked)
        };
        // The digits beside are not meant.
        let keys = (3..0x60).chain(0x70..0xE0);
        if let Some(key) = keys.into_iter().find(types) {
            return Ok((held << 8 | key).into());
        }
    }
    Ok(u64::from(u16::MAX))
}

/// `int ToUnicode(UINT key, UINT place, const BYTE *state, LPWSTR, int, UINT)`, with a
/// layout `ToUnicodeEx`; and `int ToAscii(UINT, UINT, const BYTE *, LPWORD, UINT)`.
fn typed(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (key, place, state) = (call.arg_u32(0)?, call.arg_u32(1)?, call.arg(2)?);
    let (to, room) = (call.arg(3)?, call.arg_u32(4)? as i32);
    world_of(call);
    let mut held = [0; 256];
    if state != 0 {
        probe_work::read(call.engine_ref(), state, &mut held)?;
    }
    let down = |key: usize| held[key] & 0x80 != 0;
    let capitals = held[CAPITALS] & 1 != 0;
    let own = letter(key, down(SHIFT), capitals, down(CONTROL), down(ALT));
    let Some(own) = own.filter(|_| place & 0x8000 == 0) else {
        return Ok(0);
    };
    if !wide || room > 0 {
        probe_work::write(call.engine(), to, &u16::from(own).to_le_bytes())?;
    }
    // What is after the letter is not changed.
    Ok(1)
}

/// `int GetKeyNameText(LONG, LPTSTR, int)`.
fn name(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (about, to, room) = (call.arg_u32(0)?, call.arg(1)?, call.arg_u32(2)?);
    world_of(call);
    let place = about >> 16 & 0xFF;
    let plain = NAMES.get(place as usize).copied().unwrap_or("");
    let mut name = plain;
    if about & 1 << 24 != 0 {
        let second = SECOND_NAMES.iter().find(|own| own.0 == place);
        let same = if plain.len() == 1 && place < 0x36 {
            plain
        } else {
            ""
        };
        name = second.map_or(same, |own| own.1);
    }
    if about & 1 << 25 != 0 {
        name = match name {
            "Right Shift" => "Shift",
            "Right Ctrl" => "Ctrl",
            "Right Alt" => "Alt",
            _ => name,
        };
    }
    if room == 0 || name.is_empty() {
        return Ok(0);
    }
    let name = &name[..name.len().min(room as usize - 1)];
    give(call, name, to, room, wide)
}

/// `BOOL GetKeyboardState(PBYTE)`: no key is down.
fn state(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(0)?;
    world_of(call);
    probe_work::write(call.engine(), to, &[0; 256])?;
    Ok(1)
}

/// `int GetKeyboardLayoutList(int, HKL *)`.
fn layouts(call: &mut ApiCall<'_>) -> Result<u64> {
    let (room, to) = (call.arg_u32(0)?, call.arg(1)?);
    world_of(call);
    if room != 0 {
        call.write_pointer(to, LAYOUT)?;
    }
    Ok(1)
}

fn with_layout(
    call: &mut ApiCall<'_>,
    wide: bool,
    at: usize,
    then: fn(&mut ApiCall<'_>, bool) -> Result<u64>,
) -> Result<u64> {
    layout(call, at)?;
    then(call, wide)
}

pub(super) const PAIRS: &[Row] = pairs! {
    "MapVirtualKeyA" "MapVirtualKeyW" 2 mapped;
    "MapVirtualKeyExA" "MapVirtualKeyExW" 3 |call, wide| with_layout(call, wide, 2, mapped);
    "VkKeyScanA" "VkKeyScanW" 1 key_of;
    "VkKeyScanExA" "VkKeyScanExW" 2 |call, wide| with_layout(call, wide, 1, key_of);
    "GetKeyNameTextA" "GetKeyNameTextW" 3 name;
    "GetKeyboardLayoutNameA" "GetKeyboardLayoutNameW" 1 |call: &mut ApiCall<'_>, wide| {
        let to = call.arg(0)?;
        world_of(call);
        give(call, "00000409", to, 9, wide)?;
        Ok(1)
    };
};

pub(super) const ROWS: &[Row] = &[
    ("GetKeyboardState", ShimAbi::stdcall(1), state),
    ("GetKeyboardLayout", ShimAbi::stdcall(1), |call| {
        world_of(call);
        Ok(LAYOUT)
    }),
    ("GetKeyboardLayoutList", ShimAbi::stdcall(2), layouts),
    ("ToUnicode", ShimAbi::stdcall(6), |call| typed(call, true)),
    ("ToUnicodeEx", ShimAbi::stdcall(7), |call| {
        with_layout(call, true, 6, typed)
    }),
    ("ToAscii", ShimAbi::stdcall(5), |call| typed(call, false)),
    ("ToAsciiEx", ShimAbi::stdcall(6), |call| {
        with_layout(call, false, 5, typed)
    }),
];
