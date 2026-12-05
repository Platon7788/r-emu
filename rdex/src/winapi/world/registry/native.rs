//! The registry as programs ask `ntdll` for it.

use super::*;
use crate::winapi::counted;
use crate::winapi::record::Record;
use crate::winapi::world::security;

const OVERFLOW: u64 = 0x8000_0005;
const TOO_SMALL: u64 = 0xC000_0023;
const HAS_SUBKEYS: u64 = 0xC000_0121;

/// Run `body`; its failure is the answer, as a status.
fn native(call: &mut ApiCall<'_>, body: impl FnOnce(&mut ApiCall<'_>) -> Done<u64>) -> Result<u64> {
    world_of(call);
    match body(call) {
        Ok(status) => Ok(status),
        Err(Failure::Stop(error)) => Err(error),
        Err(Failure::Code(code)) => Ok(match code {
            NOT_FOUND => 0xC000_0034,
            BAD_PATH => 0xC000_003B,
            ACCESS_DENIED => 0xC000_0022,
            INVALID_HANDLE => 0xC000_0008,
            KEY_DELETED => 0xC000_017C,
            NO_MORE_ITEMS => 0x8000_001A,
            INVALID_PARAMETER => 0xC000_000D,
            _ => return Err(call.fail(format!("the status of error {code} is not known"))),
        }),
    }
}

/// The full path of the key that the `OBJECT_ATTRIBUTES` at argument 2 name.
fn named(call: &mut ApiCall<'_>) -> Done<String> {
    let at = call.arg(2)?;
    let (root, name) = counted::object(call, at)?;
    if root != 0 {
        let open = opened(call, call.handle(root), 0)?;
        return below(&open.path, &name);
    }
    let mut parts = name.trim_start_matches('\\').splitn(3, '\\');
    let first = parts.next().unwrap_or_default();
    if !name.starts_with('\\') {
        return Err(Failure::Code(BAD_PATH));
    }
    let is = |part: &str, own| part.eq_ignore_ascii_case(own);
    let root = match parts.next() {
        Some(part) if is(first, "registry") && is(part, "machine") => MACHINE,
        Some(part) if is(first, "registry") && is(part, "user") => USERS,
        _ => return Err(call.fail(format!("{name:?} is not modelled")).into()),
    };
    below(root, parts.next().unwrap_or_default())
}

/// Put a handle at argument 0: of the key, or none.
fn hand(call: &mut ApiCall<'_>, found: Done<Open>) -> Done<u64> {
    let to = call.arg(0)?;
    match found {
        Ok(open) => give_key(call, open, to)?,
        Err(failure) => {
            if let Failure::Code(_) = failure {
                call.write_pointer(to, 0)?;
            }
            return Err(failure);
        }
    }
    Ok(0)
}

/// `NTSTATUS NtOpenKey(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES)`; `NtOpenKeyEx` has
/// options as well.
fn open_key(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let access = allowed(call.arg_u32(1)?);
        let found = named(call).and_then(|path| find(call, path, access));
        hand(call, found)
    })
}

/// `NTSTATUS NtCreateKey(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, PUNICODE_STRING
/// class, ULONG options, PULONG disposition)`.
fn create_key(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let (class, options, how) = (call.arg(4)?, call.arg_u32(5)?, call.arg(6)?);
        if class != 0 || options & !1 != 0 {
            return Err(call
                .fail("a class, a link or a backup is not modelled")
                .into());
        }
        let access = allowed(call.arg_u32(1)?);
        let mut existed = true;
        let found = named(call).and_then(|path| {
            note(call, &path, None)?;
            let registry = registry_of(call);
            existed = registry.paths.contains_key(&key(&path));
            let above = path.rsplit_once('\\').map_or(&path[..], |(above, _)| above);
            // It makes one key, not those above it.
            if !registry.paths.contains_key(&key(above)) {
                return Err(Failure::Code(NOT_FOUND));
            }
            if !existed {
                grow(call, path.len() as u64 + NAME_COST)?;
            }
            let node = registry_of(call).create(&path);
            Ok(Open { node, path, access })
        });
        let status = hand(call, found)?;
        put(call, how, 1 + u32::from(existed))?;
        Ok(status)
    })
}

/// Put `bytes` at argument `first`, for which the next one says the room and the last
/// one gets what is needed. At least `least` of them must fit.
fn give(call: &mut ApiCall<'_>, bytes: &[u8], least: usize, first: usize) -> Done<u64> {
    let (to, room, needed) = (
        call.arg(first)?,
        call.arg_u32(first + 1)? as usize,
        call.arg(first + 2)?,
    );
    probe_work::write(call.engine(), needed, &(bytes.len() as u32).to_le_bytes())?;
    if room < least {
        return Ok(TOO_SMALL);
    }
    probe_work::write(call.engine(), to, &bytes[..bytes.len().min(room)])?;
    Ok(if bytes.len() > room { OVERFLOW } else { 0 })
}

/// A value as a `KEY_VALUE_INFORMATION_CLASS` shows it, with its least size.
fn about_value(call: &ApiCall<'_>, value: &Value, class: u32) -> Done<(Vec<u8>, usize)> {
    let name = encode(&value.name, true);
    let mut record = Record::new(&call.teb_layout());
    let [size, letters] = [value.data.len() as u32, name.len() as u32];
    let least = match class {
        0 => {
            record.numbers(&[0, value.kind, letters]);
            record.bytes.extend(name);
            12
        }
        1 | 3 => {
            let at = match size {
                0 => u32::MAX,
                _ => (20 + letters).next_multiple_of(8),
            };
            record.numbers(&[0, value.kind, at, size, letters]);
            record.bytes.extend(name);
            if size != 0 {
                record.align(8);
            }
            record.bytes.extend(&value.data);
            20
        }
        2 => {
            record.numbers(&[0, value.kind, size]);
            record.bytes.extend(&value.data);
            12
        }
        4 => {
            record.numbers(&[value.kind, size]);
            record.bytes.extend(&value.data);
            8
        }
        _ => return Err(Failure::Code(INVALID_PARAMETER)),
    };
    Ok((record.bytes, least))
}

/// `NTSTATUS NtQueryValueKey(HANDLE, PUNICODE_STRING, KEY_VALUE_INFORMATION_CLASS, PVOID,
/// ULONG, PULONG)`.
fn query_value(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let (name, class) = (call.arg(1)?, call.arg_u32(2)?);
        let name = counted::text(call, name, true)?;
        let open = own(call, QUERY)?;
        note(call, &open.path, Some(&name))?;
        let node = &registry_of(call).keys[open.node];
        let value = node.find(&name).map(|at| node.values[at].clone());
        let value = value.ok_or(Failure::Code(NOT_FOUND))?;
        let (bytes, least) = about_value(call, &value, class)?;
        give(call, &bytes, least, 3)
    })
}

/// `NTSTATUS NtEnumerateValueKey(HANDLE, ULONG index, KEY_VALUE_INFORMATION_CLASS, PVOID,
/// ULONG, PULONG)`.
fn nth_value(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let (index, class) = (call.arg_u32(1)?, call.arg_u32(2)?);
        let open = own(call, QUERY)?;
        let values = &registry_of(call).keys[open.node].values;
        let value = values.get(index as usize).cloned();
        let value = value.ok_or(Failure::Code(NO_MORE_ITEMS))?;
        let (bytes, least) = about_value(call, &value, class)?;
        give(call, &bytes, least, 3)
    })
}

/// `NTSTATUS NtSetValueKey(HANDLE, PUNICODE_STRING, ULONG, ULONG kind, PVOID, ULONG)`.
fn set_value(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let name = call.arg(1)?;
        let name = counted::text(call, name, true)?;
        let (kind, from, size) = (call.arg_u32(3)?, call.arg(4)?, call.arg_u32(5)?);
        let open = own(call, SET)?;
        note(call, &open.path, Some(&name))?;
        let data = bytes_at(call, from, size.into())?;
        registry_of(call).keys[open.node].set(Value {
            name,
            kind,
            data,
            changed: true,
        });
        Ok(0)
    })
}

/// `NTSTATUS NtDeleteValueKey(HANDLE, PUNICODE_STRING)`.
fn delete_value(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let name = call.arg(1)?;
        let name = counted::text(call, name, true)?;
        let open = own(call, SET)?;
        note(call, &open.path, Some(&name))?;
        let node = &mut registry_of(call).keys[open.node];
        let at = node.find(&name).ok_or(Failure::Code(NOT_FOUND))?;
        node.values.remove(at);
        Ok(0)
    })
}

/// `NTSTATUS NtDeleteKey(HANDLE)`.
fn delete_key(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let open = match own(call, REMOVE) {
            Err(Failure::Code(KEY_DELETED)) => return Ok(0),
            open => open?,
        };
        let path = key(&open.path);
        let registry = registry_of(call);
        if next_in(&registry.paths, &path, &inside(&path))?.is_some() {
            return Ok(HAS_SUBKEYS);
        }
        registry.paths.remove(&path);
        Ok(0)
    })
}

/// The path as the system has it.
fn system_path(path: &str) -> String {
    let user = format!(r"\REGISTRY\USER\{}", security::user());
    for (root, own) in [
        (USER, &user[..]),
        (MACHINE, r"\REGISTRY\MACHINE"),
        (USERS, r"\REGISTRY\USER"),
    ] {
        if let Some(rest) = path.strip_prefix(root) {
            return format!("{own}{rest}");
        }
    }
    path.into()
}

/// A key as a `KEY_INFORMATION_CLASS` shows it, with its least size.
fn about_key(call: &mut ApiCall<'_>, path: &str, class: u32) -> Done<(Vec<u8>, usize)> {
    let mut record = Record::new(&call.teb_layout());
    let time = crate::winapi::clock::EMULATED_EPOCH_FILETIME;
    record.numbers(&[time as u32, (time >> 32) as u32, 0]);
    let registry = registry_of(call);
    let folder = key(path);
    let node = *registry
        .paths
        .get(&folder)
        .ok_or(Failure::Code(KEY_DELETED))?;
    let name = encode(&registry.keys[node].name, true);
    let least = match class {
        0 => {
            record.numbers(&[name.len() as u32]);
            record.bytes.extend(name);
            16
        }
        1 => {
            record.numbers(&[u32::MAX, 0, name.len() as u32]);
            record.bytes.extend(name);
            24
        }
        2 => {
            let (mut last, mut keys) = (inside(&folder), 0);
            while let Some((path, _)) = next_in(&registry.paths, &folder, &last)? {
                last = path.clone();
                keys += 1;
            }
            let node = &registry.keys[node];
            let [longest_key, longest_name, longest_data] = node.longest;
            let values = node.values.len() as u32;
            record.numbers(&[u32::MAX, 0, keys, 2 * longest_key, 0, values]);
            record.numbers(&[2 * longest_name, longest_data]);
            44
        }
        _ => return Err(Failure::Code(INVALID_PARAMETER)),
    };
    Ok((record.bytes, least))
}

/// `NTSTATUS NtEnumerateKey(HANDLE, ULONG index, KEY_INFORMATION_CLASS, PVOID, ULONG,
/// PULONG)`.
fn nth_key(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let (index, class) = (call.arg_u32(1)?, call.arg_u32(2)?);
        let open = own(call, ENUMERATE)?;
        let name = nth(call, &open, index)?;
        let path = format!(r"{}\{name}", open.path);
        let (bytes, least) = about_key(call, &path, class)?;
        give(call, &bytes, least, 3)
    })
}

/// `NTSTATUS NtQueryKey(HANDLE, KEY_INFORMATION_CLASS, PVOID, ULONG, PULONG)`.
fn query_key(call: &mut ApiCall<'_>) -> Result<u64> {
    native(call, |call| {
        let class = call.arg_u32(1)?;
        let open = own(call, 0)?;
        let (bytes, least) = match class {
            3 => {
                let path = encode(&system_path(&open.path), true);
                let mut bytes = (path.len() as u32).to_le_bytes().to_vec();
                bytes.extend(path);
                (bytes, 4)
            }
            0..=2 => about_key(call, &open.path, class)?,
            _ => {
                let error = call.fail(format!("class {class} of a key is not modelled"));
                return Err(error.into());
            }
        };
        give(call, &bytes, least, 2)
    })
}

/// `NTSTATUS RtlFormatCurrentUserKeyPath(PUNICODE_STRING)`.
fn user_path(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(0)?;
    world_of(call);
    let path = system_path(USER);
    counted::allocate(call, to, &path)
}

pub(in crate::winapi::world) const ROWS: &[Row] = &[
    ("NtOpenKey", ShimAbi::stdcall(3), open_key),
    ("NtOpenKeyEx", ShimAbi::stdcall(4), open_key),
    ("NtCreateKey", ShimAbi::stdcall(7), create_key),
    ("NtQueryValueKey", ShimAbi::stdcall(6), query_value),
    ("NtEnumerateValueKey", ShimAbi::stdcall(6), nth_value),
    ("NtSetValueKey", ShimAbi::stdcall(6), set_value),
    ("NtDeleteValueKey", ShimAbi::stdcall(2), delete_value),
    ("NtDeleteKey", ShimAbi::stdcall(1), delete_key),
    ("NtEnumerateKey", ShimAbi::stdcall(6), nth_key),
    ("NtQueryKey", ShimAbi::stdcall(5), query_key),
    ("NtFlushKey", ShimAbi::stdcall(1), |call| {
        native(call, |call| own(call, 0).map(|_| 0))
    }),
    (
        "RtlFormatCurrentUserKeyPath",
        ShimAbi::stdcall(1),
        user_path,
    ),
];
