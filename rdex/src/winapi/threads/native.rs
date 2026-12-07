//! The threads as `ntdll` names them: opened by client id, ended, and asked about. The
//! last error stays as it was.
//!
//! Every answer was taken from Windows 11 26300, x64 and x86 (`emulate-call/probes/ntt.c`).
//! The dynamic priority a thread is given is not modelled: it is the base one's.

use remu64::Result;

use super::super::object::{CreateOutcome, HandleStatus, HandleTable, finish_create};
use super::super::world::{Row, world_of};
use super::super::{
    ApiCall, CURRENT_THREAD_HANDLE, ShimAbi, environment, native_objects, probe_work,
};
use super::control::{by_id, end};
use super::{STILL_ACTIVE, exit};

const SUCCESS: u64 = 0;
const INVALID_INFO_CLASS: u64 = 0xC000_0003;
const LENGTH_MISMATCH: u64 = 0xC000_0004;
const ACCESS_VIOLATION: u64 = 0xC000_0005;
const INVALID_HANDLE: u64 = 0xC000_0008;
const INVALID_CID: u64 = 0xC000_000B;
const TYPE_MISMATCH: u64 = 0xC000_0024;
const INVALID_PARAMETER_MIX: u64 = 0xC000_0030;
const NO_RESOURCES: u64 = 0xC000_009A;

/// `THREADINFOCLASS`.
const BASIC: u32 = 0;
const HIDE_FROM_DEBUGGER: u32 = 17;
const START_ADDRESS: u32 = 9;
const IS_TERMINATED: u32 = 20;
/// A class Windows 11 26300 does not have.
const NO_CLASS: u32 = 99;

/// The base priority of a thread of the normal class, before its own.
const NORMAL: i32 = 8;

type Status<T> = std::result::Result<T, u64>;

/// What a query tells of a thread.
struct Facts {
    id: u64,
    teb: u64,
    exit: Option<u32>,
    entry: Option<u64>,
}

/// The thread behind argument 0.
fn facts(call: &mut ApiCall<'_>) -> Result<Status<Facts>> {
    let handle = call.arg_handle(0)?;
    if handle == 0 {
        return Ok(Err(INVALID_HANDLE));
    }
    world_of(call);
    let threads = call.state().threads().expect("a world's");
    let n = match call.state().objects.thread(handle) {
        Some(n) => Some(n),
        None if handle == CURRENT_THREAD_HANDLE => {
            (!threads.all.is_empty()).then_some(threads.current)
        }
        None if HandleTable::is_pseudo_handle(handle) => {
            return Err(call.fail(format!("the pseudo-handle {handle:#x} as a thread")));
        }
        None => {
            return match call.state().objects.status(handle) {
                HandleStatus::Closed => Ok(Err(INVALID_HANDLE)),
                HandleStatus::Live(_) => Ok(Err(TYPE_MISMATCH)),
                HandleStatus::Unknown => {
                    Err(call.fail(format!("the handle {handle:#x} was never given out here")))
                }
            };
        }
    };
    let Some(n) = n else {
        // The only thread, before a second one.
        let (id, teb) = (environment::get_current_thread_id(call)?, call.teb());
        return Ok(Ok(Facts {
            id,
            teb,
            exit: None,
            entry: None,
        }));
    };
    let thread = &call.state().threads().expect("a world's").all[n];
    let (id, teb, exit, entry) = (thread.id, thread.teb, thread.exit, thread.entry);
    Ok(Ok(Facts {
        id,
        teb,
        exit,
        entry,
    }))
}

/// `NTSTATUS NtOpenThread(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID)`.
fn open(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, attributes, client) = (call.arg(0)?, call.arg(2)?, call.arg(3)?);
    let width = call.teb_layout().pointer_bytes();
    if attributes == 0 {
        return Ok(ACCESS_VIOLATION);
    }
    if call.read_pointer(attributes + 2 * width)? != 0 {
        return Err(call.fail("a thread opened by name is not modelled"));
    }
    if client == 0 {
        return Ok(INVALID_PARAMETER_MIX);
    }
    let (process, id) = (
        call.read_pointer(client)?,
        call.read_pointer(client + width)?,
    );
    let own = environment::get_current_process_id(call)?;
    if process != 0 && process != own {
        return native_objects::failed(call, to, INVALID_CID);
    }
    match by_id(call, id)? {
        Some(Ok(handle)) => {
            call.write_pointer(to, handle)?;
            Ok(SUCCESS)
        }
        Some(Err(CreateOutcome::TableFull)) => native_objects::failed(call, to, NO_RESOURCES),
        Some(Err(made)) => finish_create(call, made),
        None => native_objects::failed(call, to, INVALID_CID),
    }
}

/// `NTSTATUS NtTerminateThread(HANDLE, NTSTATUS)`. The modules are not told.
fn terminate(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    if handle == 0 {
        return Err(call.fail("a NULL thread handle, which ends the thread unless it is the last"));
    }
    world_of(call);
    let own = call.state().threads().expect("a world's").current;
    match call.state().objects.thread(handle) {
        Some(n) if n != own => {
            end(call, n, 1)?;
            Ok(SUCCESS)
        }
        Some(_) => exit(call, 1),
        None if handle == CURRENT_THREAD_HANDLE => exit(call, 1),
        None => match facts(call)? {
            Err(status) => Ok(status),
            Ok(_) => Err(call.fail(format!("the thread behind {handle:#x} is not modelled"))),
        },
    }
}

/// Write `size`, the length a class has, where argument 4 says.
fn tell(call: &mut ApiCall<'_>, size: u32) -> Result<()> {
    let at = call.arg(4)?;
    if at != 0 {
        call.write_u32(at, size)?;
    }
    Ok(())
}

/// `NTSTATUS NtQueryInformationThread(HANDLE, THREADINFOCLASS, PVOID, ULONG, PULONG)`.
fn query(call: &mut ApiCall<'_>) -> Result<u64> {
    let (class, to, room) = (call.arg_u32(1)?, call.arg(2)?, call.arg_u32(3)?);
    let width = call.teb_layout().pointer_bytes();
    let size = match class {
        BASIC => 4 * width as u32 + 12 + if width == 8 { 4 } else { 0 },
        START_ADDRESS => width as u32,
        IS_TERMINATED => 4,
        HIDE_FROM_DEBUGGER => 1,
        NO_CLASS => return Ok(INVALID_INFO_CLASS),
        _ => return Err(call.fail(format!("the thread information class {class}"))),
    };
    if room != size {
        // The 32-bit layer tells the length always, the 64-bit kernel when it is more.
        if width == 4 || room < size {
            tell(call, size)?;
        }
        return Ok(LENGTH_MISMATCH);
    }
    let facts = match facts(call)? {
        Ok(facts) => facts,
        Err(status) => return Ok(status),
    };
    match class {
        BASIC => {
            let process = environment::get_current_process_id(call)?;
            let base = world_of(call).thread_priority();
            let code = facts.exit.unwrap_or(STILL_ACTIVE);
            call.write_u32(to, code)?;
            if width == 8 {
                call.write_u32(to + 4, 0)?;
            }
            for (n, value) in [facts.teb, process, facts.id, 1].into_iter().enumerate() {
                call.write_pointer(to + width * (n as u64 + 1), value)?;
            }
            call.write_u32(to + 5 * width, (NORMAL + base).clamp(1, 15) as u32)?;
            call.write_u32(to + 5 * width + 4, base as u32)?;
        }
        START_ADDRESS => {
            let Some(entry) = facts.entry else {
                return Err(call.fail("where the first thread started is not modelled"));
            };
            call.write_pointer(to, entry)?;
        }
        IS_TERMINATED => call.write_u32(to, facts.exit.is_some().into())?,
        _ => {
            let threads = call.state().threads().expect("a world's");
            let hidden = threads.hidden.contains(&facts.id);
            probe_work::write(call.engine(), to, &[hidden.into()])?;
        }
    }
    tell(call, size)?;
    Ok(SUCCESS)
}

/// `NTSTATUS NtSetInformationThread(HANDLE, THREADINFOCLASS, PVOID, ULONG)`: only to hide
/// it from a debugger, which there is none of.
fn set(call: &mut ApiCall<'_>) -> Result<u64> {
    let (class, room) = (call.arg_u32(1)?, call.arg_u32(3)?);
    if class != HIDE_FROM_DEBUGGER {
        return Err(call.fail(format!("the thread information class {class} set")));
    }
    if room != 0 {
        return Ok(LENGTH_MISMATCH);
    }
    let facts = match facts(call)? {
        Ok(facts) => facts,
        Err(status) => return Ok(status),
    };
    let threads = call.state_mut().threads_mut().expect("a world's");
    threads.hidden.insert(facts.id);
    Ok(SUCCESS)
}

/// `PTEB NtCurrentTeb(void)`, which only the 32-bit `ntdll` gives out.
fn current_teb(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(call.teb())
}

pub(in crate::winapi) const ROWS: &[Row] = &[
    ("NtOpenThread", ShimAbi::stdcall(4), open),
    ("NtTerminateThread", ShimAbi::stdcall(2), terminate),
    ("NtQueryInformationThread", ShimAbi::stdcall(5), query),
    ("NtSetInformationThread", ShimAbi::stdcall(4), set),
];

/// What needs no simulated world.
pub(in crate::winapi) const HANDLERS: &[Row] =
    &[("NtCurrentTeb", ShimAbi::stdcall(0), current_teb)];
