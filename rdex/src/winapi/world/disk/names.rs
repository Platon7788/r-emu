//! Looking files up, and other ways to name them. No file has a short name, as on a
//! drive that does not make them.

use super::super::processes::PLACES;
use super::super::tree::{Done, Failure, last_part};
use super::super::{ApiCall, Row, ShimAbi, encode, give, text};
use super::{Found, NOT_FOUND, PATH_NOT_FOUND, answer, disk_of, file_at, look};
use remu64::Result;

const INVALID_PARAMETER: u32 = 87;
const INVALID_NAME: u32 = 123;
const TOO_LONG: u32 = 206;

/// `DWORD SearchPath(LPCTSTR folders, LPCTSTR name, LPCTSTR ending, DWORD, LPTSTR, LPTSTR *)`.
fn search(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let mut name = text(call, 1, wide)?;
        if name.is_empty() {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        if call.arg(2)? != 0 && !last_part(&name).contains('.') {
            name.push_str(&text(call, 2, wide)?);
        }
        let given = match call.arg(0)? {
            0 => String::new(),
            _ => text(call, 0, wide)?,
        };
        let places = match given.is_empty() {
            true => PLACES.join(";"),
            false => given,
        };
        // One that starts with a dot is in the current folder.
        let first = name.split(['\\', '/']).next().unwrap_or_default();
        let complete = name.contains(':') || matches!(first, "" | "." | "..");
        let places = if complete { "" } else { &places };
        for place in places.split(';') {
            let between = match place.is_empty() || place.ends_with('\\') {
                true => "",
                false => "\\",
            };
            let found = match file_at(call, &format!("{place}{between}{name}")) {
                Ok(Found::Folder(full) | Found::Data(full, _)) => full,
                Ok(Found::Missing) | Err(Failure::Code(_)) => continue,
                Err(stop) => return Err(stop),
            };
            let (size, to, last) = (call.arg_u32(3)?, call.arg(4)?, call.arg(5)?);
            let length = give(call, &found, to, size, wide)?;
            if last != 0 && length < u64::from(size) {
                let start = found.len() - last_part(&found).len();
                let before = encode(&found[..start], wide).len() as u64;
                call.write_pointer(last, to + before)?;
            }
            return Ok(length);
        }
        Err(Failure::Code(NOT_FOUND))
    })
}

/// Whether it can be a short name. Windows does not look the others up.
fn short(name: &str) -> bool {
    let (start, ending) = name.split_once('.').unwrap_or((name, ""));
    let odd = |letter: char| " .+,;=[]:?".contains(letter);
    (1..=8).contains(&start.len())
        && ending.len() <= 3
        && !start.contains(odd)
        && !ending.contains(odd)
}

/// The path at argument 0 as the program wrote it, with the names as they are on the
/// disk when `real`.
fn spelled(call: &mut ApiCall<'_>, wide: bool, real: bool) -> Done<String> {
    let asked = text(call, 0, wide)?;
    if asked.is_empty() {
        return Err(Failure::Code(PATH_NOT_FOUND));
    }
    if look(call, &asked)?.node.is_none() {
        return Err(Failure::Code(NOT_FOUND));
    }
    if !real {
        return Ok(asked);
    }
    let mut own = String::new();
    let mut end = 0;
    for part in asked.split_inclusive(['\\', '/']) {
        end += part.len();
        let name = part.trim_end_matches(['\\', '/']);
        let separator = &part[name.len()..];
        if !short(name) {
            own.push_str(part);
            continue;
        }
        let node = look(call, &asked[..end - separator.len()])?.node;
        match node {
            Some(node) => own.push_str(&disk_of(call).nodes[node].name),
            None => own.push_str(name),
        }
        own.push_str(separator);
    }
    Ok(own)
}

/// `DWORD GetLongPathName(LPCTSTR, LPTSTR, DWORD)`, and `GetShortPathName`.
fn other(call: &mut ApiCall<'_>, wide: bool, real: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let path = spelled(call, wide, real)?;
        let (to, size) = (call.arg(1)?, call.arg_u32(2)?);
        Ok(give(call, &path, to, size, wide)?)
    })
}

/// `BOOL GetVolumePathName(LPCTSTR, LPTSTR, DWORD)`: there is one drive.
fn volume(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let path = text(call, 0, wide)?;
        if path.is_empty() {
            return Err(Failure::Code(INVALID_NAME));
        }
        if disk_of(call).full(&path).is_err() {
            return Err(call
                .fail(format!("the volume of {path:?} is not modelled"))
                .into());
        }
        let (to, size) = (call.arg(1)?, call.arg_u32(2)?);
        match give(call, r"C:\", to, size, wide)? {
            3 => Ok(1),
            _ => Err(Failure::Code(TOO_LONG)),
        }
    })
}

pub(in crate::winapi::world) const PAIRS: &[Row] = pairs! {
    "SearchPathA" "SearchPathW" 6 search;
    "GetLongPathNameA" "GetLongPathNameW" 3 (|call: &mut ApiCall<'_>, wide| other(call, wide, true));
    "GetShortPathNameA" "GetShortPathNameW" 3 (|call: &mut ApiCall<'_>, wide| other(call, wide, false));
    "GetVolumePathNameA" "GetVolumePathNameW" 3 volume;
};
