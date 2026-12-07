//! The events, mutants and semaphores of `ntdll`: the objects `kernel32` makes, named by
//! NT paths and answered with statuses. The last error stays as it was.
//!
//! Every answer was taken from Windows 11 26300, x64 and x86. A name is
//! `\BaseNamedObjects\x`, which is Win32's `Global\x`, or `\Sessions\1\BaseNamedObjects\x`,
//! which is Win32's bare `x` (the run is in session 1, as `ProcessIdToSessionId` says). A
//! failure leaves the handle's place alone at x64 and writes 0 there at x86, where the
//! 32-bit layer copies its own back.

use remu64::Result;

use super::object::{
    self, CreateOutcome, HandleStatus, HandleTable, IssueRefusal, ObjectKind, WAIT_FAILED,
};
use super::threads::itself::{quietly, timeout};
use super::world::Row;
use super::{ApiCall, CURRENT_PROCESS_HANDLE, ShimAbi, ShimRefusalReason, counted};

const SUCCESS: u64 = 0;
const NAME_EXISTS: u64 = 0x4000_0000;
const INVALID_INFO_CLASS: u64 = 0xC000_0003;
const LENGTH_MISMATCH: u64 = 0xC000_0004;
const ACCESS_VIOLATION: u64 = 0xC000_0005;
const INVALID_HANDLE: u64 = 0xC000_0008;
const INVALID_PARAMETER: u64 = 0xC000_000D;
const TYPE_MISMATCH: u64 = 0xC000_0024;
const NAME_INVALID: u64 = 0xC000_0033;
const NAME_NOT_FOUND: u64 = 0xC000_0034;
const NAME_COLLISION: u64 = 0xC000_0035;
const PATH_NOT_FOUND: u64 = 0xC000_003A;
const PATH_SYNTAX_BAD: u64 = 0xC000_003B;
const MUTANT_NOT_OWNED: u64 = 0xC000_0046;
const LIMIT_EXCEEDED: u64 = 0xC000_0047;
/// What `ERROR_NO_SYSTEM_RESOURCES`, the answer of a full table, comes from.
const NO_RESOURCES: u64 = 0xC000_009A;
const INVALID_PARAMETER_1: u64 = 0xC000_00EF;
const INVALID_PARAMETER_3: u64 = 0xC000_00F1;

const OBJ_INHERIT: u32 = 0x2;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_OPENIF: u32 = 0x80;
/// The session the run is in.
const SESSION: &str = "1";
/// The size of each `*_BASIC_INFORMATION`.
const BASIC: u32 = 8;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NO_SYSTEM_RESOURCES: u32 = 1450;

/// A status, when it is not what a call goes on with.
type Status<T> = std::result::Result<T, u64>;

/// The Win32 name of the object that the `OBJECT_ATTRIBUTES` at `at` name, `None` for an
/// unnamed one, and their attributes.
fn name(call: &mut ApiCall<'_>, at: u64, opens: bool) -> Result<Status<(Option<String>, u32)>> {
    if at == 0 {
        return Ok(if opens {
            Err(INVALID_PARAMETER)
        } else {
            Ok((None, 0))
        });
    }
    let width = call.teb_layout().pointer_bytes();
    let attributes = call.read_u32(at + 3 * width)?;
    if attributes & !(OBJ_INHERIT | OBJ_CASE_INSENSITIVE | OBJ_OPENIF) != 0 {
        return Err(call.fail(format!(
            "the object attributes {attributes:#x} are not modelled"
        )));
    }
    let (root, path) = counted::object(call, at)?;
    if root != 0 {
        return Err(call.fail("a name below a directory handle is not modelled"));
    }
    if path.is_empty() {
        if opens {
            return Err(call.fail("an open without a name is not modelled"));
        }
        return Ok(Ok((None, attributes)));
    }
    let Some(path) = path.strip_prefix('\\') else {
        return Ok(Err(PATH_SYNTAX_BAD));
    };
    let (global, own) = match path.strip_prefix("BaseNamedObjects\\") {
        Some(own) => (true, own),
        None => match in_session(path) {
            Some(own) => (false, own),
            None => return Ok(Err(PATH_NOT_FOUND)),
        },
    };
    if own.is_empty() {
        return Ok(Err(NAME_INVALID));
    }
    if own.contains('\\') {
        return Ok(Err(PATH_NOT_FOUND));
    }
    let mut name = match global {
        true => format!("Global\\{own}"),
        false => own.to_string(),
    };
    if attributes & OBJ_CASE_INSENSITIVE != 0 {
        name = call.state().objects.name_like(&name).unwrap_or(name);
    }
    Ok(Ok((Some(name), attributes)))
}

/// The name below this session's `BaseNamedObjects`.
fn in_session(path: &str) -> Option<&str> {
    let (number, rest) = path.strip_prefix("Sessions\\")?.split_once('\\')?;
    (number == SESSION).then_some(rest.strip_prefix("BaseNamedObjects\\")?)
}

/// A failed call's status, with the handle's place as the guest's width leaves it.
pub(in crate::winapi) fn failed(call: &mut ApiCall<'_>, to: u64, status: u64) -> Result<u64> {
    if to != 0 && call.teb_layout().pointer_bytes() == 4 {
        call.write_pointer(to, 0)?;
    }
    Ok(status)
}

/// A handle that could not be issued.
fn not_issued(call: &mut ApiCall<'_>, to: u64, why: IssueRefusal) -> Result<u64> {
    match why {
        IssueRefusal::TableFull => failed(call, to, NO_RESOURCES),
        IssueRefusal::Exhausted => object::finish_create(call, why.outcome()),
    }
}

/// Create an object of `kind` with `make`, or open the one of the name with `OBJ_OPENIF`.
fn create(
    call: &mut ApiCall<'_>,
    kind: ObjectKind,
    make: impl FnOnce(&mut HandleTable, Option<&str>) -> CreateOutcome,
) -> Result<u64> {
    let to = call.arg(0)?;
    if to == 0 {
        return Ok(ACCESS_VIOLATION);
    }
    let at = call.arg(2)?;
    let (name, attributes) = match name(call, at, false)? {
        Ok(named) => named,
        Err(status) => return failed(call, to, status),
    };
    if let Some(name) = &name
        && let Some(found) = call.state().objects.kind_named(name)
    {
        if found != kind {
            return failed(call, to, TYPE_MISMATCH);
        }
        if attributes & OBJ_OPENIF == 0 {
            return failed(call, to, NAME_COLLISION);
        }
    }
    let outcome = make(&mut call.state_mut().objects, name.as_deref());
    let (handle, status) = match outcome {
        CreateOutcome::Created(handle) => (handle, SUCCESS),
        CreateOutcome::Existing(handle) => (handle, NAME_EXISTS),
        CreateOutcome::KindMismatch => return failed(call, to, TYPE_MISMATCH),
        CreateOutcome::TableFull => return failed(call, to, NO_RESOURCES),
        CreateOutcome::Exhausted => return object::finish_create(call, outcome),
    };
    call.write_pointer(to, handle)?;
    Ok(status)
}

/// `NTSTATUS NtOpen…(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES)` for an object of `kind`.
fn open(call: &mut ApiCall<'_>, kind: ObjectKind) -> Result<u64> {
    let to = call.arg(0)?;
    let at = call.arg(2)?;
    let name = match name(call, at, true)? {
        Ok((name, _)) => name.expect("an open has a name"),
        Err(status) => return failed(call, to, status),
    };
    if to == 0 {
        return Ok(ACCESS_VIOLATION);
    }
    match call.state().objects.kind_named(&name) {
        None => return failed(call, to, NAME_NOT_FOUND),
        Some(found) if found != kind => return failed(call, to, TYPE_MISMATCH),
        Some(_) => {}
    }
    match call.state_mut().objects.open_named(kind, &name) {
        Ok(Some(handle)) => {
            call.write_pointer(to, handle)?;
            Ok(SUCCESS)
        }
        Ok(None) => Err(call.fail(format!("{name:?} was there a moment ago"))),
        Err(why) => not_issued(call, to, why),
    }
}

/// The object behind argument 0 when it is of `kind`, and what its query says.
fn of_kind(call: &mut ApiCall<'_>, kind: ObjectKind) -> Result<Status<(u64, [u32; 2])>> {
    let handle = call.arg_handle(0)?;
    if handle == 0 {
        return Ok(Err(INVALID_HANDLE));
    }
    if HandleTable::is_pseudo_handle(handle) {
        return Err(call.fail(format!(
            "the pseudo-handle {handle:#x} as an event, a mutant or a semaphore is not modelled"
        )));
    }
    match call.state().objects.status(handle) {
        HandleStatus::Closed => return Ok(Err(INVALID_HANDLE)),
        HandleStatus::Unknown => {
            return Err(call.fail(format!("the handle {handle:#x} was never given out here")));
        }
        HandleStatus::Live(found) if found != kind => return Ok(Err(TYPE_MISMATCH)),
        HandleStatus::Live(_) => {}
    }
    let Some((_, words)) = call.state().objects.basic_information(handle) else {
        return Err(call.fail(format!("the object behind {handle:#x} is not modelled")));
    };
    Ok(Ok((handle, words)))
}

/// Write `value` at the guest's `LONG *` in argument `index`, unless it is none.
fn previous(call: &mut ApiCall<'_>, index: usize, value: u32) -> Result<()> {
    let at = call.arg(index)?;
    if at != 0 {
        call.write_u32(at, value)?;
    }
    Ok(())
}

/// `NTSTATUS NtSetEvent(HANDLE, PLONG)`, `NtResetEvent` and `NtClearEvent(HANDLE)`.
fn signal(call: &mut ApiCall<'_>, to: bool, tells: bool) -> Result<u64> {
    let (handle, [_, before]) = match of_kind(call, ObjectKind::Event)? {
        Ok(found) => found,
        Err(status) => return Ok(status),
    };
    call.state_mut().objects.set_event(handle, to);
    if tells {
        previous(call, 1, before)?;
    }
    Ok(SUCCESS)
}

/// `NTSTATUS NtQuery…(HANDLE, class, PVOID, ULONG, PULONG)`: the basic information only.
fn query(call: &mut ApiCall<'_>, kind: ObjectKind) -> Result<u64> {
    let (class, to) = (call.arg_u32(1)?, call.arg(2)?);
    let (room, told) = (call.arg_u32(3)?, call.arg(4)?);
    let words = match of_kind(call, kind)? {
        Ok((_, words)) => words,
        Err(status) => return Ok(status),
    };
    if class != 0 {
        return Ok(INVALID_INFO_CLASS);
    }
    if told != 0 {
        call.write_u32(told, BASIC)?;
    }
    if room != BASIC {
        return Ok(LENGTH_MISMATCH);
    }
    call.write_u32(to, words[0])?;
    call.write_u32(to + 4, words[1])?;
    Ok(SUCCESS)
}

/// `NTSTATUS NtCreateEvent(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, EVENT_TYPE, BOOLEAN)`:
/// type 0 is reset by hand, 1 by itself.
fn create_event(call: &mut ApiCall<'_>) -> Result<u64> {
    let (kind, signalled) = (call.arg_u32(3)?, call.arg_u32(4)? as u8 != 0);
    if kind > 1 {
        return Ok(INVALID_PARAMETER);
    }
    create(call, ObjectKind::Event, |objects, name| {
        objects.create_event(kind == 0, signalled, name)
    })
}

/// `NTSTATUS NtCreateMutant(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, BOOLEAN owner)`.
fn create_mutant(call: &mut ApiCall<'_>) -> Result<u64> {
    let owned = call.arg_u32(3)? as u8 != 0;
    create(call, ObjectKind::Mutex, |objects, name| {
        objects.create_mutex(owned, name)
    })
}

/// `NTSTATUS NtReleaseMutant(HANDLE, PLONG)`: the count before it.
fn release_mutant(call: &mut ApiCall<'_>) -> Result<u64> {
    let (handle, [before, _]) = match of_kind(call, ObjectKind::Mutex)? {
        Ok(found) => found,
        Err(status) => return Ok(status),
    };
    match call.state_mut().objects.release_mutex(handle) {
        Some(Ok(())) => {
            previous(call, 1, before)?;
            Ok(SUCCESS)
        }
        _ => Ok(MUTANT_NOT_OWNED),
    }
}

/// `NTSTATUS NtCreateSemaphore(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, LONG, LONG)`.
fn create_semaphore(call: &mut ApiCall<'_>) -> Result<u64> {
    let (count, most) = (call.arg_u32(3)? as i32, call.arg_u32(4)? as i32);
    if most <= 0 || count < 0 || count > most {
        return Ok(INVALID_PARAMETER);
    }
    create(call, ObjectKind::Semaphore, |objects, name| {
        objects.create_semaphore(count.into(), most.into(), name)
    })
}

/// `NTSTATUS NtReleaseSemaphore(HANDLE, LONG, PLONG)`: the count before it.
fn release_semaphore(call: &mut ApiCall<'_>) -> Result<u64> {
    let release = call.arg_u32(1)? as i32;
    let handle = match of_kind(call, ObjectKind::Semaphore)? {
        Ok((handle, _)) => handle,
        Err(status) => return Ok(status),
    };
    if release <= 0 {
        return Ok(INVALID_PARAMETER);
    }
    let objects = &mut call.state_mut().objects;
    match objects.release_semaphore(handle, release.into()) {
        Some(Ok(before)) => {
            previous(call, 2, before as u32)?;
            Ok(SUCCESS)
        }
        _ => Ok(LIMIT_EXCEEDED),
    }
}

/// `NTSTATUS NtWaitForMultipleObjects(ULONG, PHANDLE, WAIT_TYPE, BOOLEAN, PLARGE_INTEGER)`:
/// `WaitAll` is 0 and `WaitAny` 1. Alerts are let be, as in `WaitForMultipleObjectsEx`.
fn wait_many(call: &mut ApiCall<'_>) -> Result<u64> {
    let (count, array, kind) = (call.arg_u32(0)?, call.arg(1)?, call.arg_u32(2)?);
    if count == 0 || count > object::MAXIMUM_WAIT_OBJECTS {
        return Ok(INVALID_PARAMETER_1);
    }
    if kind > 1 {
        return Ok(INVALID_PARAMETER_3);
    }
    let at = call.arg(4)?;
    let timeout = timeout(call, at)?;
    let (answer, _) = quietly(call, |call| {
        object::wait_many(call, count, array, kind == 0, timeout)
    })?;
    Ok(match answer {
        answer if answer == u64::from(WAIT_FAILED) => INVALID_HANDLE,
        answer => answer,
    })
}

/// `NTSTATUS NtDuplicateObject(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG)`,
/// within this process. With nowhere to put it, there need be no target process.
fn duplicate(call: &mut ApiCall<'_>) -> Result<u64> {
    let (from, source) = (call.arg_handle(0)?, call.arg_handle(1)?);
    let (into, to, options) = (call.arg_handle(2)?, call.arg(3)?, call.arg_u32(6)?);
    let nowhere = into == 0 && to == 0;
    if from != CURRENT_PROCESS_HANDLE || into != CURRENT_PROCESS_HANDLE && !nowhere {
        return Err(call.refuse(
            ShimRefusalReason::ForeignProcess,
            format!("a handle of another process ({from:#x} to {into:#x}) is not modelled"),
        ));
    }
    if source == 0 {
        return Ok(INVALID_HANDLE);
    }
    let (answer, error) = quietly(call, |call| {
        object::duplicate_own(call, source, to, options)
    })?;
    match (answer, error) {
        (1, _) => Ok(SUCCESS),
        (_, ERROR_INVALID_HANDLE) => Ok(INVALID_HANDLE),
        (_, ERROR_NO_SYSTEM_RESOURCES) => failed(call, to, NO_RESOURCES),
        (_, error) => Err(call.fail(format!("the status of error {error} is not known"))),
    }
}

/// What needs no simulated world.
pub(super) const HANDLERS: &[Row] = &[
    ("NtCreateEvent", ShimAbi::stdcall(5), create_event),
    ("NtOpenEvent", ShimAbi::stdcall(3), |call| {
        open(call, ObjectKind::Event)
    }),
    ("NtSetEvent", ShimAbi::stdcall(2), |call| {
        signal(call, true, true)
    }),
    ("NtResetEvent", ShimAbi::stdcall(2), |call| {
        signal(call, false, true)
    }),
    ("NtClearEvent", ShimAbi::stdcall(1), |call| {
        signal(call, false, false)
    }),
    ("NtQueryEvent", ShimAbi::stdcall(5), |call| {
        query(call, ObjectKind::Event)
    }),
    ("NtCreateMutant", ShimAbi::stdcall(4), create_mutant),
    ("NtOpenMutant", ShimAbi::stdcall(3), |call| {
        open(call, ObjectKind::Mutex)
    }),
    ("NtReleaseMutant", ShimAbi::stdcall(2), release_mutant),
    ("NtQueryMutant", ShimAbi::stdcall(5), |call| {
        query(call, ObjectKind::Mutex)
    }),
    ("NtCreateSemaphore", ShimAbi::stdcall(5), create_semaphore),
    ("NtOpenSemaphore", ShimAbi::stdcall(3), |call| {
        open(call, ObjectKind::Semaphore)
    }),
    ("NtReleaseSemaphore", ShimAbi::stdcall(3), release_semaphore),
    ("NtQuerySemaphore", ShimAbi::stdcall(5), |call| {
        query(call, ObjectKind::Semaphore)
    }),
    ("NtWaitForMultipleObjects", ShimAbi::stdcall(5), wait_many),
    ("NtDuplicateObject", ShimAbi::stdcall(7), duplicate),
];
