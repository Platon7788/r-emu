//! Who a program runs as, and what it may do.
//!
//! The user of a simulated world is an administrator, and the program has all an
//! administrator's rights.

use std::collections::BTreeSet;

use remu64::Result;

use super::disk::answer;
use super::sids::{Sid, bytes_of, sid_at, written};
use super::tree::{Done, Failure, issue};
use super::{Row, give, text, world_of};
use crate::winapi::record::Record;
use crate::winapi::{ApiCall, CURRENT_PROCESS_HANDLE, ShimAbi, probe_work};

const INVALID_HANDLE: u32 = 6;
const BAD_LENGTH: u32 = 24;
const INSUFFICIENT_BUFFER: u32 = 122;
const NO_TOKEN: u32 = 1008;
const NOT_ALL_ASSIGNED: u32 = 1300;
const NO_SUCH_PRIVILEGE: u32 = 1313;

const ENABLED: u32 = 2;
const REMOVED: u32 = 4;

/// The user: the machine's identifier and the user's number on it.
const USER: [u32; 5] = [21, 1_004_336_348, 1_177_238_915, 682_003_330, 1001];

/// The user's identifier, as text.
pub(super) fn user() -> String {
    written(&(5, USER.to_vec()))
}

/// The user's groups, and how it belongs to them. The last is what it is trusted with.
const GROUPS: [(u64, &[u32], u32); 7] = [
    (5, &[21, 1_004_336_348, 1_177_238_915, 682_003_330, 513], 7),
    (1, &[0], 7),
    (5, &[32, 544], 15),
    (5, &[32, 545], 7),
    (5, &[4], 7),
    (5, &[11], 7),
    (16, &[12288], 0x60),
];

/// Every privilege, from number 2 on.
const PRIVILEGES: [&str; 35] = [
    "CreateToken",
    "AssignPrimaryToken",
    "LockMemory",
    "IncreaseQuota",
    "MachineAccount",
    "Tcb",
    "Security",
    "TakeOwnership",
    "LoadDriver",
    "SystemProfile",
    "Systemtime",
    "ProfileSingleProcess",
    "IncreaseBasePriority",
    "CreatePagefile",
    "CreatePermanent",
    "Backup",
    "Restore",
    "Shutdown",
    "Debug",
    "Audit",
    "SystemEnvironment",
    "ChangeNotify",
    "RemoteShutdown",
    "Undock",
    "SyncAgent",
    "EnableDelegation",
    "ManageVolume",
    "Impersonate",
    "CreateGlobal",
    "TrustedCredManAccess",
    "Relabel",
    "IncreaseWorkingSet",
    "TimeZone",
    "CreateSymbolicLink",
    "DelegateSessionUserImpersonate",
];

/// Which of them an administrator does not have.
const NOT_HELD: [u32; 11] = [2, 3, 4, 6, 7, 16, 21, 26, 27, 31, 32];
/// Which are on from the start.
const ON: [u32; 3] = [23, 29, 30];

#[derive(Clone)]
pub(super) struct Security {
    tokens: BTreeSet<u32>,
    /// The privileges the user has, and their attributes.
    privileges: Vec<(u32, u32)>,
}

impl Default for Security {
    fn default() -> Self {
        let held = (2..2 + PRIVILEGES.len() as u32).filter(|id| !NOT_HELD.contains(id));
        let on = |id| (id, if ON.contains(&id) { ENABLED | 1 } else { 0 });
        Self {
            tokens: BTreeSet::new(),
            privileges: held.map(on).collect(),
        }
    }
}

impl Security {
    pub fn closed(&mut self, object: u32) {
        self.tokens.remove(&object);
    }
}

/// Whether argument `index` is a token.
fn is_token(call: &mut ApiCall<'_>, index: usize) -> Done<()> {
    let handle = call.arg_handle(index)?;
    let object = call.state().objects.foreign_object(handle);
    let known = object.is_some_and(|id| world_of(call).security.tokens.contains(&id));
    // The process's own token without opening it.
    if known || handle == -4i64 as u64 || handle == -6i64 as u64 {
        return Ok(());
    }
    Err(Failure::Code(INVALID_HANDLE))
}

/// `BOOL OpenProcessToken(HANDLE, DWORD, PHANDLE)`.
fn open(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (process, to) = (call.arg_handle(0)?, call.arg(2)?);
        if process != CURRENT_PROCESS_HANDLE {
            let what = "another process's token is not modelled";
            return Err(call.fail(what).into());
        }
        let (handle, object) = issue(call, "Token")?;
        world_of(call).security.tokens.insert(object);
        call.write_pointer(to, handle)?;
        Ok(1)
    })
}

/// `BOOL OpenThreadToken(HANDLE, DWORD, BOOL, PHANDLE)`: a thread acts as its process.
fn open_thread(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |_| Err(Failure::Code(NO_TOKEN)))
}

/// A list of identifiers with their attributes, as it is at `at`.
fn members(call: &ApiCall<'_>, members: &[(Sid, u32)], counted: bool, at: u64) -> Vec<u8> {
    let mut record = Record::new(&call.teb_layout());
    if counted {
        record.numbers(&[members.len() as u32]);
        record.pointers(&[]);
    }
    let mut next = at + (record.bytes.len() + 2 * record.width * members.len()) as u64;
    for (sid, attributes) in members {
        record.pointers(&[next]);
        record.numbers(&[*attributes]);
        record.pointers(&[]);
        next += bytes_of(sid).len() as u64;
    }
    let sids = members.iter().flat_map(|(sid, _)| bytes_of(sid));
    record.bytes.extend(sids);
    record.bytes
}

/// A `TOKEN_PRIVILEGES`.
fn privileges(call: &ApiCall<'_>, privileges: &[(u32, u32)]) -> Vec<u8> {
    let mut record = Record::new(&call.teb_layout());
    record.numbers(&[privileges.len() as u32]);
    for (id, attributes) in privileges {
        record.numbers(&[*id, 0, *attributes]);
    }
    record.bytes
}

/// What a token says, as it is at `at`.
fn fact(call: &mut ApiCall<'_>, class: u32, at: u64) -> Done<Vec<u8>> {
    let user = (5, USER.to_vec());
    let groups = GROUPS.iter();
    let groups = groups.map(|(grants, parts, how)| ((*grants, parts.to_vec()), *how));
    let groups = Vec::from_iter(groups);
    let only = |sid: &Sid| {
        let mut record = Record::new(&call.teb_layout());
        record.pointers(&[at + record.width as u64]);
        record.bytes.extend(bytes_of(sid));
        record.bytes
    };
    let number = |value: u32| value.to_le_bytes().to_vec();
    Ok(match class {
        1 => members(call, &[(user, 0)], false, at),
        2 => members(call, &groups, true, at),
        3 => {
            let held = world_of(call).security.privileges.clone();
            privileges(call, &held)
        }
        4 => only(&user),
        5 => only(&groups[0].0),
        // Of a process, in session 1, with all rights.
        8 | 12 | 20 | 27 => number(1),
        18 => number(2),
        21 => vec![0],
        23 | 24 | 26 | 29 => number(0),
        25 => members(call, &groups[groups.len() - 1..], false, at),
        _ => {
            let what = format!("fact {class} of a token is not modelled");
            return Err(call.fail(what).into());
        }
    })
}

/// `BOOL GetTokenInformation(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD)`.
fn token_facts(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        is_token(call, 0)?;
        let (class, at) = (call.arg_u32(1)?, call.arg(2)?);
        let (room, length) = (call.arg_u32(3)?, call.arg(4)?);
        let bytes = fact(call, class, at)?;
        if length != 0 {
            call.write_u32(length, bytes.len() as u32)?;
        }
        if (room as usize) < bytes.len() {
            let exact = class == 20;
            let error = if exact {
                BAD_LENGTH
            } else {
                INSUFFICIENT_BUFFER
            };
            return Err(Failure::Code(error));
        }
        probe_work::write(call.engine(), at, &bytes)?;
        Ok(1)
    })
}

/// `BOOL LookupPrivilegeValue(LPCTSTR machine, LPCTSTR, PLUID)`.
fn privilege(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (name, to) = (text(call, 1, wide)?, call.arg(2)?);
        let full = |known: &&str| format!("Se{known}Privilege").eq_ignore_ascii_case(&name);
        let at = PRIVILEGES.iter().position(full);
        let at = at.ok_or(Failure::Code(NO_SUCH_PRIVILEGE))?;
        probe_work::write(call.engine(), to, &(at as u64 + 2).to_le_bytes())?;
        Ok(1)
    })
}

/// The `LUID` at `at`.
fn read_id(call: &mut ApiCall<'_>, at: u64) -> Result<u64> {
    let mut bytes = [0; 8];
    probe_work::read(call.engine_ref(), at, &mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

/// `BOOL LookupPrivilegeName(LPCTSTR machine, PLUID, LPTSTR, DWORD *size)`.
fn privilege_name(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (id, to, size) = (call.arg(1)?, call.arg(2)?, call.arg(3)?);
        let at = read_id(call, id)?.checked_sub(2);
        let name = at.and_then(|at| PRIVILEGES.get(at as usize));
        let name = name.ok_or(Failure::Code(NO_SUCH_PRIVILEGE))?;
        let room = call.read_u32(size)?;
        let length = give(call, &format!("Se{name}Privilege"), to, room, wide)?;
        call.write_u32(size, length as u32)?;
        if length > room.into() {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        Ok(1)
    })
}

/// `BOOL AdjustTokenPrivileges(HANDLE, BOOL disable_all, PTOKEN_PRIVILEGES, DWORD size,
/// PTOKEN_PRIVILEGES before, PDWORD)`.
fn adjust(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        is_token(call, 0)?;
        let (disables, wanted) = (call.arg_u32(1)? != 0, call.arg(2)?);
        let (room, before, length) = (call.arg_u32(3)?, call.arg(4)?, call.arg(5)?);
        let mut held = world_of(call).security.privileges.clone();
        let mut asked = Vec::new();
        if disables {
            asked.extend(held.iter().map(|(id, _)| (u64::from(*id), 0)));
        } else if wanted != 0 {
            for index in 0..u64::from(call.read_u32(wanted)?) {
                let at = wanted + 4 + 12 * index;
                asked.push((read_id(call, at)?, call.read_u32(at + 8)?));
            }
        }
        let (mut changed, mut missing) = (Vec::new(), false);
        for (id, attributes) in asked {
            let Some(own) = held.iter().position(|own| u64::from(own.0) == id) else {
                missing = true;
                continue;
            };
            if attributes & REMOVED != 0 {
                changed.push(held.remove(own));
            } else if held[own].1 & ENABLED != attributes & ENABLED {
                changed.push(held[own]);
                held[own].1 ^= ENABLED;
            }
        }
        if before != 0 {
            let bytes = privileges(call, &changed);
            call.write_u32(length, bytes.len() as u32)?;
            if (room as usize) < bytes.len() {
                return Err(Failure::Code(INSUFFICIENT_BUFFER));
            }
            probe_work::write(call.engine(), before, &bytes)?;
        }
        world_of(call).security.privileges = held;
        call.set_last_error(if missing { NOT_ALL_ASSIGNED } else { 0 })?;
        Ok(1)
    })
}

/// `BOOL CheckTokenMembership(HANDLE, PSID, PBOOL)`.
fn is_member(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (sid, to) = (call.arg(1)?, call.arg(2)?);
        let sid = sid_at(call, sid)?;
        let mut groups = GROUPS.iter();
        let own = groups.any(|(grants, parts, _)| (*grants, *parts) == (sid.0, &sid.1[..]));
        let own = own || sid == (5, USER.to_vec());
        call.write_u32(to, own.into())?;
        Ok(1)
    })
}

/// `BOOL IsUserAnAdmin(void)`.
fn is_admin(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(1)
}

pub(super) const PAIRS: &[Row] = pairs! {
    "LookupPrivilegeValueA" "LookupPrivilegeValueW" 3 privilege;
    "LookupPrivilegeNameA" "LookupPrivilegeNameW" 4 privilege_name;
};

pub(super) const ROWS: &[Row] = &[
    ("OpenProcessToken", ShimAbi::stdcall(3), open),
    ("OpenThreadToken", ShimAbi::stdcall(4), open_thread),
    ("GetTokenInformation", ShimAbi::stdcall(5), token_facts),
    ("AdjustTokenPrivileges", ShimAbi::stdcall(6), adjust),
    ("CheckTokenMembership", ShimAbi::stdcall(3), is_member),
    ("IsUserAnAdmin", ShimAbi::stdcall(0), is_admin),
];
