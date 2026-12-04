//! The environment variables of a simulated world.

use std::collections::BTreeMap;

use remu64::Result;

use super::{ApiCall, Row, ShimAbi, encode, give, grow, place, probe_work, text, world_of};
use crate::winapi::text::letters::upper;

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;

/// What a new machine has.
#[cfg(feature = "emulate")]
const ENVIRONMENT: [(&str, &str); 20] = [
    ("ALLUSERSPROFILE", r"C:\ProgramData"),
    ("APPDATA", r"C:\Users\User\AppData\Roaming"),
    ("COMPUTERNAME", "DESKTOP"),
    ("ComSpec", r"C:\Windows\system32\cmd.exe"),
    ("HOMEDRIVE", "C:"),
    ("HOMEPATH", r"\Users\User"),
    ("LOCALAPPDATA", r"C:\Users\User\AppData\Local"),
    ("NUMBER_OF_PROCESSORS", "4"),
    ("OS", "Windows_NT"),
    ("Path", r"C:\Windows\system32;C:\Windows"),
    ("PATHEXT", ".COM;.EXE;.BAT;.CMD"),
    ("ProgramData", r"C:\ProgramData"),
    ("ProgramFiles", r"C:\Program Files"),
    ("SystemDrive", "C:"),
    ("SystemRoot", r"C:\Windows"),
    ("TEMP", r"C:\Users\User\AppData\Local\Temp"),
    ("TMP", r"C:\Users\User\AppData\Local\Temp"),
    ("USERNAME", "User"),
    ("USERPROFILE", r"C:\Users\User"),
    ("windir", r"C:\Windows"),
];

/// Names and values in the order Windows keeps them: by the name in upper case.
#[derive(Clone)]
pub(super) struct Variables(BTreeMap<Vec<u16>, (String, String)>);

fn key(name: &str) -> Vec<u16> {
    name.encode_utf16().map(upper).collect()
}

impl Variables {
    #[cfg(feature = "emulate")]
    pub fn new() -> Self {
        let own = |&(name, value): &(&str, &str)| (key(name), (name.into(), value.into()));
        Self(ENVIRONMENT.iter().map(own).collect())
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(&key(name)).map(|(_, value)| value.as_str())
    }

    pub fn block(&self) -> String {
        let mut text = String::new();
        for (name, value) in self.0.values() {
            text.extend([name, "=", value, "\0"]);
        }
        text.push('\0');
        text
    }
}

/// `LPWCH GetEnvironmentStringsW(void)`.
fn strings(call: &mut ApiCall<'_>) -> Result<u64> {
    let block = world_of(call).variables.block();
    let (engine, state) = call.split();
    place(engine, state, &block, true)
}

/// `BOOL FreeEnvironmentStringsW(LPWCH)`.
fn free_strings(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    Ok(u64::from(call.state_mut().heap.free(at)))
}

/// `DWORD GetEnvironmentVariable(LPCTSTR, LPTSTR, DWORD)`.
fn get(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let name = text(call, 0, wide)?;
    let (buffer, size) = (call.arg(1)?, call.arg_u32(2)?);
    let found = world_of(call).variables.get(&name).map(str::to_string);
    let Some(value) = found else {
        call.set_last_error(ERROR_ENVVAR_NOT_FOUND)?;
        return Ok(0);
    };
    call.set_last_error(0)?;
    give(call, &value, buffer, size, wide)
}

/// `BOOL SetEnvironmentVariable(LPCTSTR, LPCTSTR)`: no value takes it away.
fn set(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let name = text(call, 0, wide)?;
    // `=C:` is a name: the folder of a drive.
    if name.is_empty() || name[1..].contains('=') {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    let value = match call.arg(1)? {
        0 => None,
        _ => Some(text(call, 1, wide)?),
    };
    let size = name.len() + value.as_ref().map_or(0, String::len);
    grow(call, size as u64)?;
    let variables = &mut world_of(call).variables.0;
    match value {
        Some(value) => _ = variables.insert(key(&name), (name, value)),
        None => _ = variables.remove(&key(&name)),
    }
    Ok(1)
}

/// `source` with the variables it names between `%` replaced.
pub(super) fn expand(call: &mut ApiCall<'_>, source: &str) -> Result<String> {
    let mut out = String::new();
    let mut rest = source;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        let value = after.find('%').and_then(|end| {
            let value = world_of(call).variables.get(&after[..end])?;
            Some((value.to_string(), end))
        });
        rest = match value {
            Some((value, end)) => {
                grow(call, value.len() as u64)?;
                out.push_str(&value);
                &after[end + 1..]
            }
            None => {
                out.push('%');
                after
            }
        };
    }
    out.push_str(rest);
    Ok(out)
}

/// `DWORD ExpandEnvironmentStrings(LPCTSTR, LPTSTR, DWORD)`.
fn expand_strings(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let source = text(call, 0, wide)?;
    let (buffer, size) = (call.arg(1)?, call.arg_u32(2)?);
    let out = expand(call, &source)?;
    let bytes = encode(&format!("{out}\0"), wide);
    let length = bytes.len() as u32 / if wide { 2 } else { 1 };
    // The narrow form wants room for one more.
    let room = if wide { length } else { length + 1 };
    if size < room {
        return Ok(room.into());
    }
    probe_work::write(call.engine(), buffer, &bytes)?;
    Ok(length.into())
}

pub(super) const PAIRS: &[Row] = pairs! {
    "GetEnvironmentVariableA" "GetEnvironmentVariableW" 3 get;
    "SetEnvironmentVariableA" "SetEnvironmentVariableW" 2 set;
    "ExpandEnvironmentStringsA" "ExpandEnvironmentStringsW" 3 expand_strings;
};

pub(super) const ROWS: &[Row] = &[
    ("GetEnvironmentStringsW", ShimAbi::stdcall(0), strings),
    ("FreeEnvironmentStringsW", ShimAbi::stdcall(1), free_strings),
];
