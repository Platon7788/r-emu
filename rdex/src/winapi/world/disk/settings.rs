//! Settings in `.ini` files: `GetPrivateProfileString` and its family.

use remu64::Result;

use super::super::tree::{Done, Failure};
use super::super::{ApiCall, Row, ShimAbi, encode, text};
use super::{NOT_FOUND, answer, disk_of, look, probe_work, store, unknown};

const MORE_DATA: u32 = 234;

/// The lines of a file with their ends. A byte is a letter: those beyond ASCII depend on
/// the machine, and end the run when the program would get them.
fn lines(call: &mut ApiCall<'_>, path: &str) -> Done<Vec<String>> {
    let found = look(call, path)?;
    let Some(node) = found.node else {
        return Err(Failure::Code(NOT_FOUND));
    };
    let node = &disk_of(call).nodes[node];
    let known = node.data.as_ref().filter(|_| !node.closed).cloned();
    let Some(data) = known else {
        return Err(unknown(call, path));
    };
    if data.starts_with(&[0xFF, 0xFE]) {
        let what = format!("the UTF-16 letters of {path} are not modelled");
        return Err(call.fail(what).into());
    }
    let text = String::from_iter(data.iter().map(|byte| char::from(*byte)));
    Ok(text.split_inclusive('\n').map(str::to_string).collect())
}

/// The file at argument `index`. One without a folder is in Windows' own.
fn file(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Done<String> {
    if call.arg(index)? == 0 {
        return Err(call.fail("win.ini is not modelled").into());
    }
    let name = text(call, index, wide)?;
    Ok(match name.contains(['\\', '/', ':']) {
        true => name,
        false => format!(r"C:\Windows\{name}"),
    })
}

fn optional(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Done<Option<String>> {
    Ok(match call.arg(index)? {
        0 => None,
        _ => Some(text(call, index, wide)?.trim().to_string()),
    })
}

/// The name of the section a line starts.
fn section(line: &str) -> Option<&str> {
    let name = line.trim().strip_prefix('[')?;
    Some(name.split(']').next().unwrap_or(name).trim())
}

/// The name and the value in a line.
fn pair(line: &str) -> Option<(&str, &str)> {
    let (name, value) = line.split_once('=')?;
    let name = name.trim();
    (!name.starts_with(';')).then_some((name, value.trim()))
}

/// Where the first section with this name is, after its own line.
fn within(lines: &[String], name: &str) -> Option<std::ops::Range<usize>> {
    let is = |line: &String| section(line).is_some_and(|own| own.eq_ignore_ascii_case(name));
    let start = lines.iter().position(is)? + 1;
    let size = lines[start..].iter().position(|l| section(l).is_some());
    Some(start..size.map_or(lines.len(), |size| start + size))
}

/// Give the program `value`, or as much as there is room for, with an end more than that of
/// each text when it is a `list`.
fn give(
    call: &mut ApiCall<'_>,
    at: (u64, u32),
    value: &str,
    list: bool,
    wide: bool,
) -> Done<(u64, bool)> {
    if !value.is_ascii() {
        return Err(call
            .fail("letters beyond ASCII in settings are not modelled")
            .into());
    }
    let (to, size) = at;
    let ends = if list { "\0\0" } else { "\0" };
    let room = (size as usize).saturating_sub(ends.len());
    let part = &value[..value.len().min(room)];
    let fits = part.len() == value.len();
    // A whole list has the end of its last text already.
    let ends = if list && fits { "\0" } else { ends };
    if size as usize >= ends.len() {
        probe_work::write(call.engine(), to, &encode(&format!("{part}{ends}"), wide))?;
    }
    Ok((part.len() as u64, fits))
}

/// The value of a key, a list of keys, or a list of sections.
fn find(lines: &[String], name: Option<&str>, key: Option<&str>) -> Option<String> {
    let list = |names: Vec<&str>| String::from_iter(names.iter().flat_map(|name| [*name, "\0"]));
    let Some(name) = name else {
        return Some(list(lines.iter().filter_map(|l| section(l)).collect()));
    };
    let lines = &lines[within(lines, name)?];
    let mut pairs = lines.iter().filter_map(|line| pair(line));
    let Some(key) = key else {
        return Some(list(pairs.map(|(name, _)| name).collect()));
    };
    let (_, value) = pairs.find(|(name, _)| name.eq_ignore_ascii_case(key))?;
    let quoted = ['"', '\''].into_iter().find_map(|quote| {
        let inner = value.strip_prefix(quote)?.strip_suffix(quote)?;
        Some(inner.to_string())
    });
    Some(quoted.unwrap_or_else(|| value.to_string()))
}

/// `DWORD GetPrivateProfileString(LPCTSTR section, LPCTSTR key, LPCTSTR otherwise, LPTSTR to,
/// DWORD size, LPCTSTR file)`.
fn get(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (name, key) = (optional(call, 0, wide)?, optional(call, 1, wide)?);
        let path = file(call, 5, wide)?;
        let otherwise = match call.arg(2)? {
            0 => String::new(),
            _ => text(call, 2, wide)?,
        };
        let found = match lines(call, &path) {
            Ok(lines) => find(&lines, name.as_deref(), key.as_deref()),
            Err(Failure::Code(_)) => None,
            Err(stop) => return Err(stop),
        };
        let list = found.is_some() && (name.is_none() || key.is_none());
        let value = found.as_deref().unwrap_or(otherwise.trim_end());
        let at = (call.arg(3)?, call.arg_u32(4)?);
        let (length, fits) = give(call, at, value, list, wide)?;
        call.set_last_error(match (found.is_some(), fits) {
            (false, _) => NOT_FOUND,
            (_, false) => MORE_DATA,
            _ => 0,
        })?;
        Ok(length)
    })
}

/// `UINT GetPrivateProfileInt(LPCTSTR section, LPCTSTR key, INT otherwise, LPCTSTR file)`.
fn number(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (name, key) = (optional(call, 0, wide)?, optional(call, 1, wide)?);
        let path = file(call, 3, wide)?;
        let found = match lines(call, &path) {
            Ok(lines) => find(&lines, name.as_deref(), key.as_deref()),
            Err(Failure::Code(_)) => None,
            Err(stop) => return Err(stop),
        };
        let Some(value) = found.filter(|value| !value.is_empty()) else {
            return Ok(call.arg_u32(2)?.into());
        };
        let (negative, digits) = match value.strip_prefix('-') {
            Some(digits) => (true, digits),
            None => (false, value.strip_prefix('+').unwrap_or(&value)),
        };
        let hex = digits.strip_prefix("0x").or(digits.strip_prefix("0X"));
        let (digits, base) = hex.map_or((digits, 10), |digits| (digits, 16));
        let digits = digits.chars().map_while(|digit| digit.to_digit(base));
        let number = digits.fold(0u32, |all, digit| {
            all.wrapping_mul(base).wrapping_add(digit)
        });
        Ok(if negative {
            number.wrapping_neg()
        } else {
            number
        }
        .into())
    })
}

/// `DWORD GetPrivateProfileSection(LPCTSTR section, LPTSTR, DWORD, LPCTSTR file)`.
fn whole(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let name = text(call, 0, wide)?;
        let (path, at) = (file(call, 3, wide)?, (call.arg(1)?, call.arg_u32(2)?));
        let lines = match lines(call, &path) {
            Ok(lines) => lines,
            Err(Failure::Code(_)) => Vec::new(),
            Err(stop) => return Err(stop),
        };
        let Some(own) = within(&lines, name.trim()) else {
            give(call, at, "", false, wide)?;
            return Err(Failure::Code(NOT_FOUND));
        };
        let mut list = String::new();
        for line in &lines[own] {
            match pair(line) {
                Some((name, value)) => list.push_str(&format!("{name}={value}\0")),
                // Without a value, it is there as it is.
                None if line.trim().is_empty() || line.trim().starts_with(';') => {}
                None => list.push_str(&format!("{}\0", line.trim())),
            }
        }
        Ok(give(call, at, &list, true, wide)?.0)
    })
}

/// `DWORD GetPrivateProfileSectionNames(LPTSTR, DWORD, LPCTSTR file)`.
fn names(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (path, at) = (file(call, 2, wide)?, (call.arg(0)?, call.arg_u32(1)?));
        let lines = lines(call, &path)?;
        let list = find(&lines, None, None).unwrap_or_default();
        Ok(give(call, at, &list, true, wide)?.0)
    })
}

/// `BOOL WritePrivateProfileString(LPCTSTR section, LPCTSTR key, LPCTSTR value, LPCTSTR
/// file)`: without a value the key goes, and without a key the section.
fn set(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (name, key) = (optional(call, 0, wide)?, optional(call, 1, wide)?);
        let path = file(call, 3, wide)?;
        let value = match call.arg(2)? {
            0 => None,
            _ => Some(text(call, 2, wide)?),
        };
        let Some(name) = name else {
            return Err(Failure::Code(NOT_FOUND));
        };
        let mut lines = match lines(call, &path) {
            Err(Failure::Code(NOT_FOUND)) => Vec::new(),
            lines => lines?,
        };
        if let Some(last) = lines.last_mut()
            && !last.ends_with('\n')
        {
            last.push_str("\r\n");
        }
        let own = within(&lines, &name);
        match (key, value, own) {
            (None, _, Some(own)) => _ = lines.drain(own.start - 1..own.end),
            (Some(key), value, Some(own)) => {
                let is = |line: &String| pair(line).is_some_and(|p| p.0.eq_ignore_ascii_case(&key));
                let at = lines[own.clone()].iter().position(is);
                match (at.map(|at| own.start + at), value) {
                    (Some(at), None) => _ = lines.remove(at),
                    (Some(at), Some(value)) => {
                        let line = &lines[at];
                        let start = line.split('=').next().unwrap_or_default();
                        let end = &line[line.trim_end_matches(['\r', '\n']).len()..];
                        lines[at] = format!("{start}={value}{end}");
                    }
                    (None, Some(value)) => {
                        let filled = lines[own.clone()]
                            .iter()
                            .rposition(|line| !line.trim().is_empty());
                        let at = own.start + filled.map_or(0, |last| last + 1);
                        lines.insert(at, format!("{key}={value}\r\n"));
                    }
                    (None, None) => {}
                }
            }
            (Some(key), Some(value), None) => {
                lines.push(format!("[{name}]\r\n{key}={value}\r\n"));
            }
            (_, _, None) => {}
        }
        // What was read has a letter for every byte.
        let bytes = Vec::from_iter(lines.concat().chars().map(|letter| letter as u8));
        store(call, &path, &bytes)?;
        call.set_last_error(0)?;
        Ok(1)
    })
}

pub(in crate::winapi::world) const PAIRS: &[Row] = pairs! {
    "GetPrivateProfileStringA" "GetPrivateProfileStringW" 6 get;
    "GetPrivateProfileIntA" "GetPrivateProfileIntW" 4 number;
    "GetPrivateProfileSectionA" "GetPrivateProfileSectionW" 4 whole;
    "GetPrivateProfileSectionNamesA" "GetPrivateProfileSectionNamesW" 3 names;
    "WritePrivateProfileStringA" "WritePrivateProfileStringW" 4 set;
};
