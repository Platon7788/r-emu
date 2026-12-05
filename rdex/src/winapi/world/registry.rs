//! The registry of a simulated world, held in memory.
//!
//! The answers, errors included, are those of Windows 11 26300;
//! `rdex/tests/whole_programs/registry.c` compares them with the host again. A
//! 32-bit program sees the same keys as a 64-bit one.

use std::collections::BTreeMap;

use remu64::Result;

use super::environment::expand;
use super::tree::{Done, Failure, Paths, inside, issue, key, last_part, next_in};
use super::{
    ApiCall, Row, ShimAbi, WorldState, encode, grow, probe_work, security, text, world_of,
};
use crate::winapi::object::{HandleStatus, INVALID_HANDLE_VALUE, close_own};

pub(super) mod native;

const NOT_FOUND: u32 = 2;
const ACCESS_DENIED: u32 = 5;
const INVALID_HANDLE: u32 = 6;
const INVALID_PARAMETER: u32 = 87;
const BAD_PATH: u32 = 161;
const MORE_DATA: u32 = 234;
const NO_MORE_ITEMS: u32 = 259;
const NO_ACCESS: u32 = 998;
const BAD_KEY: u32 = 1010;
const KEY_DELETED: u32 = 1018;
const UNSUPPORTED_TYPE: u32 = 1630;

const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_MULTI_SZ: u32 = 7;

const QUERY: u32 = 1;
const SET: u32 = 2;
const ENUMERATE: u32 = 8;
const ALL: u32 = 0x3F | REMOVE;
/// `DELETE`, which only `ntdll` asks for.
const REMOVE: u32 = 0x1_0000;

const LONGEST_NAME: usize = 256;
/// What keeping a name costs a run, beside its letters.
const NAME_COST: u64 = 256;
const BLOCK: u64 = 4096;

const MACHINE: &str = "HKEY_LOCAL_MACHINE";
const USER: &str = "HKEY_CURRENT_USER";
const CLASSES: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes";
const USERS: &str = "HKEY_USERS";

/// The machine's Windows, as its texts below and the PEB say.
pub(super) const BUILD: u32 = 26100;
/// What a new machine has: key, name, text.
const TEXTS: [(&str, &str, &str); 12] = [
    (WINDOWS_NT, "ProductName", "Windows 10 Pro"),
    (WINDOWS_NT, "EditionID", "Professional"),
    (WINDOWS_NT, "DisplayVersion", "24H2"),
    (WINDOWS_NT, "CurrentVersion", "6.3"),
    (WINDOWS_NT, "CurrentBuild", "26100"),
    (WINDOWS_NT, "CurrentBuildNumber", "26100"),
    (WINDOWS_NT, "SystemRoot", r"C:\Windows"),
    (WINDOWS_NT, "RegisteredOwner", "User"),
    (
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography",
        "MachineGuid",
        "5eadd15c-0000-4000-8000-000000000001",
    ),
    (
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion",
        "ProgramFilesDir",
        r"C:\Program Files",
    ),
    (
        r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName",
        "ComputerName",
        "DESKTOP",
    ),
    (
        r"HKEY_CURRENT_USER\Environment",
        "TEMP",
        r"%USERPROFILE%\AppData\Local\Temp",
    ),
];
const WINDOWS_NT: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const KEYS: [&str; 8] = [
    USERS,
    CLASSES,
    r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce",
];

/// A value of the registry, as a world is given it.
#[cfg(feature = "emulate")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryValue {
    /// The key's full path, such as `HKEY_CURRENT_USER\Software\Example`.
    pub key: String,
    /// The value's name; empty for the key's default value.
    pub name: String,
    /// Its type, such as 1 for `REG_SZ`.
    pub kind: u32,
    /// Its bytes. Text is UTF-16 with a zero at its end.
    pub data: Vec<u8>,
}

/// A key, or a value of one, that the program named.
#[cfg(feature = "emulate")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldRegistry {
    /// The key's full path.
    pub key: String,
    /// The value's name, or `None` for the key itself.
    pub name: Option<String>,
    /// It was there before the program first named it.
    pub existed: bool,
    /// It is there at the end.
    pub exists: bool,
    /// The type and the bytes of a value the program set.
    pub written: Option<(u32, Vec<u8>)>,
}

#[derive(Clone)]
struct Value {
    name: String,
    kind: u32,
    data: Vec<u8>,
    /// The program set it.
    changed: bool,
}

#[derive(Clone, Default)]
struct Key {
    name: String,
    values: Vec<Value>,
    /// The longest subkey name, value name and data it ever had.
    longest: [u32; 3],
}

impl Key {
    fn find(&self, name: &str) -> Option<usize> {
        let name = key(name);
        self.values.iter().position(|v| key(&v.name) == name)
    }

    fn set(&mut self, value: Value) {
        let name = value.name.encode_utf16().count() as u32;
        self.longest[1] = self.longest[1].max(name);
        self.longest[2] = self.longest[2].max(value.data.len() as u32);
        match self.find(&value.name) {
            // It keeps its place and its name's letters.
            Some(at) => {
                let name = std::mem::take(&mut self.values[at].name);
                self.values[at] = Value { name, ..value };
            }
            None => self.values.push(value),
        }
    }
}

#[derive(Clone)]
struct Open {
    node: usize,
    path: String,
    access: u32,
}

#[derive(Clone)]
struct Seen {
    key: String,
    name: Option<String>,
    existed: bool,
}

type SeenKey = (Vec<u16>, Option<Vec<u16>>);

#[derive(Clone, Default)]
pub(super) struct Registry {
    paths: Paths,
    keys: Vec<Key>,
    open: BTreeMap<u32, Open>,
    seen: BTreeMap<SeenKey, Seen>,
}

impl Registry {
    /// A new machine's keys and `values`. An error names the key that has no
    /// place there.
    #[cfg(feature = "emulate")]
    pub fn new(values: &[RegistryValue]) -> std::result::Result<Self, String> {
        let mut registry = Self::default();
        for path in KEYS {
            registry.create(path);
        }
        let own = TEXTS.map(|(path, name, text)| RegistryValue {
            key: path.into(),
            name: name.into(),
            kind: if text.starts_with('%') {
                REG_EXPAND_SZ
            } else {
                REG_SZ
            },
            data: encode(&format!("{text}\0"), true),
        });
        for value in own.iter().chain(values) {
            let mut parts = value.key.split('\\');
            let root = parts.next().unwrap_or_default();
            if ![MACHINE, USER, USERS].contains(&root)
                || parts.any(|part| part.is_empty() || part.encode_utf16().count() > LONGEST_NAME)
            {
                return Err(format!("{:?} is no place for a value", value.key));
            }
            let node = registry.create(&value.key);
            registry.keys[node].set(Value {
                name: value.name.clone(),
                kind: value.kind,
                data: value.data.clone(),
                changed: false,
            });
        }
        Ok(registry)
    }

    /// The key at a full path, made if need be with those above it.
    fn create(&mut self, path: &str) -> usize {
        let mut above: Option<usize> = None;
        let ends = path.match_indices('\\').map(|(at, _)| at);
        for end in ends.chain([path.len()]) {
            let path = &path[..end];
            let node = self.paths.get(&key(path)).copied();
            above = Some(node.unwrap_or_else(|| {
                let name = last_part(path);
                if let Some(above) = above {
                    let length = name.encode_utf16().count() as u32;
                    let longest = &mut self.keys[above].longest[0];
                    *longest = length.max(*longest);
                }
                self.keys.push(Key {
                    name: name.into(),
                    ..Key::default()
                });
                self.paths.insert(key(path), self.keys.len() - 1);
                self.keys.len() - 1
            }));
        }
        above.unwrap_or_default()
    }

    pub fn closed(&mut self, object: u32) {
        self.open.remove(&object);
    }

    #[cfg(feature = "emulate")]
    pub fn named(self) -> Vec<WorldRegistry> {
        let Self {
            paths, keys, seen, ..
        } = self;
        seen.into_iter()
            .map(|((path, _), seen)| {
                let node = paths.get(&path).map(|&node| &keys[node]);
                let (exists, value) = match (&seen.name, node) {
                    (Some(name), Some(node)) => {
                        let value = node.find(name).map(|at| &node.values[at]);
                        (value.is_some(), value.filter(|value| value.changed))
                    }
                    (_, node) => (seen.name.is_none() && node.is_some(), None),
                };
                WorldRegistry {
                    key: seen.key,
                    name: seen.name,
                    existed: seen.existed,
                    exists,
                    written: value.map(|value| (value.kind, value.data.clone())),
                }
            })
            .collect()
    }
}

fn registry_of<'a>(call: &'a mut ApiCall<'_>) -> &'a mut Registry {
    let WorldState { registry, .. } = world_of(call);
    registry
}

/// What a registry function returns is its error.
fn status(call: &mut ApiCall<'_>, body: impl FnOnce(&mut ApiCall<'_>) -> Done<()>) -> Result<u64> {
    world_of(call);
    match body(call) {
        Ok(()) => Ok(0),
        Err(Failure::Code(code)) => Ok(code.into()),
        Err(Failure::Stop(error)) => Err(error),
    }
}

/// The program named a key or a value: the run's result says so.
fn note(call: &mut ApiCall<'_>, path: &str, name: Option<&str>) -> Result<()> {
    let seen = (key(path), name.map(key));
    let registry = registry_of(call);
    if registry.seen.contains_key(&seen) {
        return Ok(());
    }
    let node = registry
        .paths
        .get(&seen.0)
        .map(|&node| &registry.keys[node]);
    let existed = node.is_some_and(|node| name.is_none_or(|name| node.find(name).is_some()));
    grow(
        call,
        (path.len() + name.map_or(0, str::len)) as u64 + NAME_COST,
    )?;
    let what = Seen {
        key: path.into(),
        name: name.map(Into::into),
        existed,
    };
    registry_of(call).seen.insert(seen, what);
    Ok(())
}

/// The root a predefined handle names. `None` for any other handle.
fn root(call: &mut ApiCall<'_>, handle: u64) -> Result<Option<&'static str>> {
    if handle >> 31 != u64::MAX >> 31 || handle as u32 >= 0x8000_0100 {
        return Ok(None);
    }
    match handle as u32 {
        0x8000_0000 => Ok(Some(CLASSES)),
        0x8000_0001 => Ok(Some(USER)),
        0x8000_0002 => Ok(Some(MACHINE)),
        0x8000_0003 => Ok(Some(USERS)),
        _ => Err(call.fail(format!("the root {:#x} is not modelled", handle as u32))),
    }
}

/// The key at argument 0, which must allow `access`.
fn own(call: &mut ApiCall<'_>, access: u32) -> Done<Open> {
    let handle = call.arg_handle(0)?;
    opened(call, handle, access)
}

/// The key behind a handle, which must allow `access`.
fn opened(call: &mut ApiCall<'_>, handle: u64, access: u32) -> Done<Open> {
    if let Some(path) = root(call, handle)? {
        let node = registry_of(call).create(path);
        return Ok(Open {
            node,
            path: path.into(),
            access: ALL,
        });
    }
    let object = call.state().objects.foreign_object(handle);
    let registry = registry_of(call);
    let Some(open) = object.and_then(|object| registry.open.get(&object)) else {
        if handle != 0
            && handle != INVALID_HANDLE_VALUE
            && call.state().objects.status(handle) == HandleStatus::Unknown
        {
            return Err(call
                .fail(format!("{handle:#x} is no key of this world"))
                .into());
        }
        return Err(Failure::Code(INVALID_HANDLE));
    };
    let open = open.clone();
    if registry.paths.get(&key(&open.path)) != Some(&open.node) {
        return Err(Failure::Code(KEY_DELETED));
    }
    if open.access & access != access {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    Ok(open)
}

/// The full path of `sub` below `path`.
fn below(path: &str, sub: &str) -> Done<String> {
    if sub.starts_with('\\') {
        return Err(Failure::Code(BAD_PATH));
    }
    let mut full = path.to_string();
    for part in sub.split('\\').filter(|part| !part.is_empty()) {
        if part.encode_utf16().count() > LONGEST_NAME {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        full.push('\\');
        full.push_str(part);
    }
    // The user's keys are among all users' keys too.
    let user = format!(r"{USERS}\{}", security::user());
    match full.split_at_checked(user.len()) {
        Some((start, rest))
            if start.eq_ignore_ascii_case(&user) && (rest.is_empty() || rest.starts_with('\\')) =>
        {
            Ok(format!("{USER}{rest}"))
        }
        _ => Ok(full),
    }
}

/// The text at argument `index`, or none for a null pointer.
fn optional(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Result<Option<String>> {
    Ok(match call.arg(index)? {
        0 => None,
        _ => Some(text(call, index, wide)?),
    })
}

/// The key at `path`, and `access` to it.
fn find(call: &mut ApiCall<'_>, path: String, access: u32) -> Done<Open> {
    note(call, &path, None)?;
    let node = registry_of(call).paths.get(&key(&path)).copied();
    let node = node.ok_or(Failure::Code(NOT_FOUND))?;
    Ok(Open { node, path, access })
}

/// What a `REGSAM` allows here.
fn allowed(asked: u32) -> u32 {
    let mut access = asked & ALL;
    for (bits, means) in [
        (0x8000_0000, QUERY | ENUMERATE),
        (0x4000_0000, SET | 4),
        (0x1200_0000, ALL),
    ] {
        if asked & bits != 0 {
            access |= means;
        }
    }
    access
}

fn put(call: &mut ApiCall<'_>, at: u64, value: u32) -> Result<()> {
    if at == 0 {
        return Ok(());
    }
    probe_work::write(call.engine(), at, &value.to_le_bytes())
}

/// Give the program a handle to `open` at `to`.
fn give_key(call: &mut ApiCall<'_>, open: Open, to: u64) -> Done<()> {
    let (handle, object) = issue(call, "Key")?;
    registry_of(call).open.insert(object, open);
    call.write_pointer(to, handle)?;
    Ok(())
}

fn open_at(call: &mut ApiCall<'_>, asked: u32, to: u64, wide: bool) -> Result<u64> {
    status(call, |call| {
        let sub = optional(call, 1, wide)?.unwrap_or_default();
        let found = own(call, 0)
            .and_then(|open| below(&open.path, &sub))
            .and_then(|path| find(call, path, allowed(asked)));
        match found {
            Ok(open) => give_key(call, open, to),
            Err(failure) => {
                if let Failure::Code(_) = failure {
                    call.write_pointer(to, 0)?;
                }
                Err(failure)
            }
        }
    })
}

/// `LSTATUS RegOpenKeyEx(HKEY, LPCTSTR, DWORD, REGSAM, PHKEY)`.
fn open_ex(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (asked, to) = (call.arg_u32(3)?, call.arg(4)?);
    open_at(call, asked, to, wide)
}

/// `LSTATUS RegOpenKey(HKEY, LPCTSTR, PHKEY)`.
fn open(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let to = call.arg(2)?;
    open_at(call, 0x0200_0000, to, wide)
}

fn create_at(
    call: &mut ApiCall<'_>,
    asked: u32,
    to: u64,
    disposition: u64,
    wide: bool,
) -> Result<u64> {
    status(call, |call| {
        let sub = optional(call, 1, wide)?.ok_or(Failure::Code(BAD_KEY))?;
        let path = below(&own(call, 0)?.path, &sub)?;
        note(call, &path, None)?;
        let existed = registry_of(call).paths.contains_key(&key(&path));
        if !existed {
            let parts = path.split('\\').count() as u64;
            grow(call, parts * (path.len() as u64 + NAME_COST))?;
        }
        let node = registry_of(call).create(&path);
        let access = allowed(asked);
        give_key(call, Open { node, path, access }, to)?;
        put(call, disposition, 1 + u32::from(existed))?;
        Ok(())
    })
}

/// `LSTATUS RegCreateKeyEx(HKEY, LPCTSTR, DWORD, LPTSTR class, DWORD options,
/// REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD disposition)`.
fn create_ex(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (class, options) = (optional(call, 3, wide)?, call.arg_u32(4)?);
    if class.is_some_and(|class| !class.is_empty()) || options & !1 != 0 {
        return Err(call.fail("a class, a link or a backup is not modelled"));
    }
    let (asked, to, disposition) = (call.arg_u32(5)?, call.arg(7)?, call.arg(8)?);
    create_at(call, asked, to, disposition, wide)
}

/// `LSTATUS RegCreateKey(HKEY, LPCTSTR, PHKEY)`.
fn create(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let to = call.arg(2)?;
    create_at(call, 0x0200_0000, to, 0, wide)
}

/// `LSTATUS RegCloseKey(HKEY)`.
fn close(call: &mut ApiCall<'_>) -> Result<u64> {
    status(call, |call| {
        let handle = call.arg_handle(0)?;
        if root(call, handle)?.is_some() {
            return Ok(());
        }
        match own(call, 0) {
            Ok(_) | Err(Failure::Code(KEY_DELETED)) => {
                close_own(call.state_mut(), handle);
                Ok(())
            }
            Err(failure) => Err(failure),
        }
    })
}

/// `LSTATUS RegFlushKey(HKEY)`.
fn flush(call: &mut ApiCall<'_>) -> Result<u64> {
    status(call, |call| own(call, 0).map(|_| ()))
}

fn is_text(kind: u32) -> bool {
    [REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ].contains(&kind)
}

/// A value's data as the program's form of the function gives it.
fn shown(call: &ApiCall<'_>, kind: u32, data: Vec<u8>, wide: bool) -> Result<Vec<u8>> {
    if wide || !is_text(kind) {
        return Ok(data);
    }
    if data
        .as_chunks::<2>()
        .0
        .iter()
        .any(|unit| unit[0] > 0x7F || unit[1] != 0)
    {
        return Err(call.fail("text beyond ASCII depends on the machine's code page"));
    }
    Ok(data.as_chunks::<2>().0.iter().map(|unit| unit[0]).collect())
}

/// How many of the last units of `data` are zero, up to `most`.
fn ending(data: &[u8], unit: usize, most: usize) -> usize {
    let units = data.chunks_exact(unit).rev();
    units
        .take(most)
        .take_while(|unit| unit.iter().all(|byte| *byte == 0))
        .count()
}

/// Where a function puts a value: its type, its bytes and their count.
struct Target {
    kind: u64,
    data: u64,
    size: u64,
}

impl Target {
    /// The pointers at argument `first` and after it.
    fn new(call: &mut ApiCall<'_>, first: usize) -> Done<Self> {
        let [kind, data, size] = [call.arg(first)?, call.arg(first + 1)?, call.arg(first + 2)?];
        if data != 0 && size == 0 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        Ok(Self { kind, data, size })
    }

    fn room(&self, call: &ApiCall<'_>) -> Result<u32> {
        match self.size {
            0 => Ok(0),
            at => call.read_u32(at),
        }
    }

    /// There is no such value.
    fn missing(&self, call: &mut ApiCall<'_>) -> Done<()> {
        put(call, self.kind, 0)?;
        if self.data == 0 {
            put(call, self.size, 0)?;
        }
        Err(Failure::Code(NOT_FOUND))
    }

    /// `RegQueryValueEx` and `RegEnumValue`: the bytes as they are. Text without a
    /// zero at its end gets one that is not counted, where there is room.
    fn give(&self, call: &mut ApiCall<'_>, value: &Value, wide: bool) -> Done<()> {
        let room = self.room(call)? as usize;
        let mut data = shown(call, value.kind, value.data.clone(), wide)?;
        put(call, self.kind, value.kind)?;
        put(call, self.size, data.len() as u32)?;
        if self.data == 0 {
            return Ok(());
        }
        if data.len() > room {
            return Err(Failure::Code(MORE_DATA));
        }
        let unit = if wide { 2 } else { 1 };
        let end = data.len() / unit * unit;
        if is_text(value.kind)
            && end != 0
            && ending(&data[..end], unit, 1) == 0
            && end + unit <= room
        {
            data.truncate(end);
            data.extend(&[0; 2][..unit]);
        }
        probe_work::write(call.engine(), self.data, &data)?;
        Ok(())
    }
}

/// `LSTATUS RegQueryValueEx(HKEY, LPCTSTR, LPDWORD, LPDWORD kind, LPBYTE, LPDWORD)`.
fn query(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    status(call, |call| {
        let name = optional(call, 1, wide)?.unwrap_or_default();
        if call.arg(2)? != 0 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        let to = Target::new(call, 3)?;
        let open = own(call, QUERY)?;
        note(call, &open.path, Some(&name))?;
        let node = &registry_of(call).keys[open.node];
        let Some(value) = node.find(&name).map(|at| node.values[at].clone()) else {
            return to.missing(call);
        };
        to.give(call, &value, wide)
    })
}

/// `LSTATUS RegGetValue(HKEY, LPCTSTR sub, LPCTSTR name, DWORD flags, LPDWORD kind,
/// PVOID, LPDWORD)`: text always ends in a zero, and variables in it are replaced.
fn get(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let flags = call.arg_u32(3)?;
    let mut zero = 0;
    let code = status(call, |call| {
        let sub = optional(call, 1, wide)?.unwrap_or_default();
        let name = optional(call, 2, wide)?.unwrap_or_default();
        let to = Target::new(call, 4)?;
        let room = to.room(call)?;
        zero = if to.data == 0 { 0 } else { room };
        let open = own(call, if sub.is_empty() { QUERY } else { 0 })?;
        let path = below(&open.path, &sub)?;
        let open = find(call, path, QUERY)?;
        note(call, &open.path, Some(&name))?;
        let node = &registry_of(call).keys[open.node];
        let Some(value) = node.find(&name).map(|at| node.values[at].clone()) else {
            return to.missing(call);
        };
        let unit = if wide { 2 } else { 1 };
        let mut kind = value.kind;
        let mut data = shown(call, kind, value.data, wide)?;
        let mut size = data.len();
        if kind == REG_EXPAND_SZ && flags & 0x1000_0000 == 0 {
            kind = REG_SZ;
            let units: Vec<u16> = match wide {
                true => data
                    .as_chunks()
                    .0
                    .iter()
                    .map(|unit| u16::from_le_bytes(*unit))
                    .collect(),
                false => data.into_iter().map(u16::from).collect(),
            };
            let text = units.split(|unit| *unit == 0).next().unwrap_or_default();
            let text = expand(call, &String::from_utf16_lossy(text))?;
            data = encode(&format!("{text}\0"), wide);
            size = data.len() + usize::from(to.data == 0 && !wide);
        } else if is_text(kind) {
            let zeros = 1 + usize::from(kind == REG_MULTI_SZ);
            if to.data != 0 && size <= room as usize {
                let missing = zeros - ending(&data, unit, zeros);
                data.extend(&[0; 4][..missing * unit]);
                size = data.len();
            } else {
                // Not knowing how the text ends, it asks for room for all zeros.
                size += zeros * unit;
            }
        }
        let bit = match kind {
            0..=4 => 1 << kind,
            REG_MULTI_SZ => 0x20,
            11 => 0x40,
            _ => 0,
        };
        put(call, to.kind, kind)?;
        put(call, to.size, size as u32)?;
        if flags & 0xFFFF != 0xFFFF && flags & bit == 0 {
            return Err(Failure::Code(UNSUPPORTED_TYPE));
        }
        if to.data == 0 {
            return Ok(());
        }
        if size > room as usize {
            return Err(Failure::Code(MORE_DATA));
        }
        probe_work::write(call.engine(), to.data, &data)?;
        Ok(())
    })?;
    if code != 0 && flags & 0x2000_0000 != 0 {
        let at = call.arg(5)?;
        for done in (0..u64::from(zero)).step_by(BLOCK as usize) {
            let count = (u64::from(zero) - done).min(BLOCK) as usize;
            probe_work::write(
                call.engine(),
                at.wrapping_add(done),
                &[0; BLOCK as usize][..count],
            )?;
        }
    }
    Ok(code)
}

/// `size` of the program's bytes, to be kept.
fn bytes_at(call: &mut ApiCall<'_>, from: u64, size: u64) -> Result<Vec<u8>> {
    grow(call, size + NAME_COST)?;
    let mut data = Vec::new();
    let mut block = [0; BLOCK as usize];
    while (data.len() as u64) < size {
        let at = data.len() as u64;
        let block = &mut block[..(size - at).min(BLOCK) as usize];
        probe_work::read(call.engine_ref(), from.wrapping_add(at), block)?;
        data.extend_from_slice(block);
    }
    Ok(data)
}

/// `LSTATUS RegSetValueEx(HKEY, LPCTSTR, DWORD, DWORD kind, const BYTE *, DWORD)`.
fn set(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    status(call, |call| {
        let name = optional(call, 1, wide)?.unwrap_or_default();
        let (kind, from, size) = (call.arg_u32(3)?, call.arg(4)?, u64::from(call.arg_u32(5)?));
        let open = own(call, SET)?;
        note(call, &open.path, Some(&name))?;
        if from == 0 && size != 0 {
            return Err(Failure::Code(NO_ACCESS));
        }
        let mut data = bytes_at(call, from, size)?;
        if is_text(kind) {
            // A zero right behind the text goes with it.
            let unit = if wide { 2 } else { 1 };
            let end = data.len() / unit * unit;
            let mut after = [0xFF; 2];
            if end != 0 && ending(&data[..end], unit, 1) == 0 {
                let at = from.wrapping_add(end as u64);
                let read = probe_work::read(call.engine_ref(), at, &mut after[..unit]);
                if read.is_ok() && after[..unit] == [0; 2][..unit] {
                    data.truncate(end);
                    data.extend_from_slice(&after[..unit]);
                }
            }
            if !wide {
                if !data.is_ascii() {
                    return Err(call
                        .fail("text beyond ASCII depends on the machine's code page")
                        .into());
                }
                data = data.into_iter().flat_map(|byte| [byte, 0]).collect();
            }
        }
        registry_of(call).keys[open.node].set(Value {
            name,
            kind,
            data,
            changed: true,
        });
        Ok(())
    })
}

/// Keep a value, as Windows does for the program.
pub(super) fn store(
    call: &mut ApiCall<'_>,
    path: &str,
    name: &str,
    kind: u32,
    data: Vec<u8>,
) -> Result<()> {
    note(call, path, None)?;
    note(call, path, Some(name))?;
    grow(call, (path.len() + data.len()) as u64 + NAME_COST)?;
    let registry = registry_of(call);
    let node = registry.create(path);
    registry.keys[node].set(Value {
        name: name.into(),
        kind,
        data,
        changed: true,
    });
    Ok(())
}

/// Take a key away, with all that is below it.
pub(super) fn forget(call: &mut ApiCall<'_>, path: &str) -> Result<()> {
    note(call, path, None)?;
    remove_tree(call, &key(path))
}

fn remove_tree(call: &mut ApiCall<'_>, path: &[u16]) -> Result<()> {
    let start = inside(path);
    let registry = registry_of(call);
    probe_work::access(registry.paths.len() as u64)?;
    registry
        .paths
        .retain(|own, _| own != path && !own.starts_with(&start));
    Ok(())
}

/// `LSTATUS RegDeleteValue(HKEY, LPCTSTR)`.
fn delete_value(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    status(call, |call| {
        let name = optional(call, 1, wide)?.unwrap_or_default();
        let open = own(call, SET)?;
        note(call, &open.path, Some(&name))?;
        let node = &mut registry_of(call).keys[open.node];
        let at = node.find(&name).ok_or(Failure::Code(NOT_FOUND))?;
        node.values.remove(at);
        Ok(())
    })
}

/// The key argument 1 names, to be deleted.
fn doomed(call: &mut ApiCall<'_>, wide: bool) -> Done<Vec<u16>> {
    let sub = optional(call, 1, wide)?.ok_or(Failure::Code(INVALID_PARAMETER))?;
    let path = below(&own(call, 0)?.path, &sub)?;
    if !path.contains('\\') {
        return Err(Failure::Code(ACCESS_DENIED));
    }
    Ok(key(&find(call, path, 0)?.path))
}

/// `LSTATUS RegDeleteKey(HKEY, LPCTSTR)`, and `RegDeleteKeyEx`, whose `REGSAM`
/// picks between the 32-bit and the 64-bit keys.
fn delete(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    status(call, |call| {
        let path = doomed(call, wide)?;
        let registry = registry_of(call);
        if next_in(&registry.paths, &path, &inside(&path))?.is_some() {
            return Err(Failure::Code(ACCESS_DENIED));
        }
        registry.paths.remove(&path);
        Ok(())
    })
}

/// `LSTATUS RegDeleteTree(HKEY, LPCTSTR)`.
fn delete_tree(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    status(call, |call| {
        if optional(call, 1, wide)?.is_none_or(|sub| sub.is_empty()) {
            return Err(call.fail("emptying a key itself is not modelled").into());
        }
        let path = doomed(call, wide)?;
        remove_tree(call, &path)?;
        Ok(())
    })
}

/// The `index`th key below `open`.
fn nth(call: &mut ApiCall<'_>, open: &Open, index: u32) -> Done<String> {
    let registry = registry_of(call);
    let folder = key(&open.path);
    let mut last = inside(&folder);
    let mut left = index;
    loop {
        let next = next_in(&registry.paths, &folder, &last)?;
        let (path, node) = next.ok_or(Failure::Code(NO_MORE_ITEMS))?;
        if left == 0 {
            return Ok(registry.keys[node].name.clone());
        }
        left -= 1;
        last = path.clone();
    }
}

/// Put a name of at most `room` letters, its zero included, at `to`.
fn give_name(call: &mut ApiCall<'_>, name: &str, to: u64, room: u32, wide: bool) -> Done<u32> {
    let length = name.encode_utf16().count() as u32;
    if length >= room {
        return Err(Failure::Code(MORE_DATA));
    }
    if !wide && !name.is_ascii() {
        let error = call.fail("a name beyond ASCII depends on the machine's code page");
        return Err(error.into());
    }
    probe_work::write(call.engine(), to, &encode(&format!("{name}\0"), wide))?;
    Ok(length)
}

/// An empty class, and no time of the last change.
fn give_class(call: &mut ApiCall<'_>, class: usize, time: usize, wide: bool) -> Result<()> {
    let (to, size, time) = (call.arg(class)?, call.arg(class + 1)?, call.arg(time)?);
    if to != 0 {
        probe_work::write(call.engine(), to, &[0; 2][..if wide { 2 } else { 1 }])?;
    }
    put(call, size, 0)?;
    if time != 0 {
        let start = crate::winapi::clock::EMULATED_EPOCH_FILETIME;
        probe_work::write(call.engine(), time, &start.to_le_bytes())?;
    }
    Ok(())
}

/// `LSTATUS RegEnumKeyEx(HKEY, DWORD, LPTSTR, LPDWORD, LPDWORD, LPTSTR class,
/// LPDWORD, PFILETIME)`.
fn enumerate_ex(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    status(call, |call| {
        let (index, to, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg(3)?);
        let open = own(call, ENUMERATE)?;
        let name = nth(call, &open, index)?;
        let room = call.read_u32(size)?;
        let length = give_name(call, &name, to, room, wide)?;
        put(call, size, length)?;
        give_class(call, 5, 7, wide)?;
        Ok(())
    })
}

/// `LSTATUS RegEnumKey(HKEY, DWORD, LPTSTR, DWORD)`.
fn enumerate(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    status(call, |call| {
        let (index, to, room) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)?);
        let open = own(call, ENUMERATE)?;
        let name = nth(call, &open, index)?;
        give_name(call, &name, to, room, wide).map(|_| ())
    })
}

/// `LSTATUS RegEnumValue(HKEY, DWORD, LPTSTR, LPDWORD, LPDWORD, LPDWORD kind,
/// LPBYTE, LPDWORD)`.
fn enumerate_values(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    status(call, |call| {
        let (index, name, size) = (call.arg_u32(1)?, call.arg(2)?, call.arg(3)?);
        let to = Target::new(call, 5)?;
        let open = own(call, QUERY)?;
        let values = &registry_of(call).keys[open.node].values;
        let value = values.get(index as usize).cloned();
        let value = value.ok_or(Failure::Code(NO_MORE_ITEMS))?;
        let room = call.read_u32(size)?;
        if value.name.encode_utf16().count() as u32 >= room {
            return Err(Failure::Code(MORE_DATA));
        }
        to.give(call, &value, wide)?;
        let length = give_name(call, &value.name, name, room, wide)?;
        put(call, size, length)?;
        Ok(())
    })
}

/// `LSTATUS RegQueryInfoKey(HKEY, LPTSTR class, LPDWORD, LPDWORD, LPDWORD keys,
/// LPDWORD, LPDWORD, LPDWORD values, LPDWORD, LPDWORD, LPDWORD security, PFILETIME)`.
fn information(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    status(call, |call| {
        let open = own(call, QUERY)?;
        if call.arg(10)? != 0 {
            return Err(call.fail("a key's security is not modelled").into());
        }
        let registry = registry_of(call);
        let folder = key(&open.path);
        let (mut last, mut keys) = (inside(&folder), 0);
        while let Some((path, _)) = next_in(&registry.paths, &folder, &last)? {
            last = path.clone();
            keys += 1;
        }
        let node = &registry.keys[open.node];
        let [longest_key, longest_name, longest_data] = node.longest;
        let values = node.values.len() as u32;
        let numbers = [keys, longest_key, 0, values, longest_name, longest_data];
        for (index, number) in numbers.into_iter().enumerate() {
            let to = call.arg(4 + index)?;
            put(call, to, number)?;
        }
        give_class(call, 1, 11, wide)?;
        Ok(())
    })
}

pub(super) const PAIRS: &[Row] = pairs! {
    "RegOpenKeyExA" "RegOpenKeyExW" 5 open_ex;
    "RegOpenKeyA" "RegOpenKeyW" 3 open;
    "RegCreateKeyExA" "RegCreateKeyExW" 9 create_ex;
    "RegCreateKeyA" "RegCreateKeyW" 3 create;
    "RegQueryValueExA" "RegQueryValueExW" 6 query;
    "RegGetValueA" "RegGetValueW" 7 get;
    "RegSetValueExA" "RegSetValueExW" 6 set;
    "RegDeleteValueA" "RegDeleteValueW" 2 delete_value;
    "RegDeleteKeyA" "RegDeleteKeyW" 2 delete;
    "RegDeleteKeyExA" "RegDeleteKeyExW" 4 delete;
    "RegDeleteTreeA" "RegDeleteTreeW" 2 delete_tree;
    "RegEnumKeyExA" "RegEnumKeyExW" 8 enumerate_ex;
    "RegEnumKeyA" "RegEnumKeyW" 4 enumerate;
    "RegEnumValueA" "RegEnumValueW" 8 enumerate_values;
    "RegQueryInfoKeyA" "RegQueryInfoKeyW" 12 information;
};

pub(super) const ROWS: &[Row] = &[
    ("RegCloseKey", ShimAbi::stdcall(1), close),
    ("RegFlushKey", ShimAbi::stdcall(1), flush),
];
