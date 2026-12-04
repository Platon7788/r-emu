//! Completion ports. No file is read or written behind the program's back, so a port has
//! only what the program itself posts.

use std::collections::{BTreeMap, VecDeque};

use remu64::Result;

use super::disk::answer;
use super::network::{stir, wait, waited};
use super::tree::{Done, Failure, issue};
use super::{ApiCall, Row, ShimAbi, probe_work, world_of};
use crate::winapi::object::INVALID_HANDLE_VALUE;
use crate::winapi::record::Record;

const INVALID_HANDLE: u32 = 6;
const TIMED_OUT: u32 = 258;
const CLOSED: u32 = 735;

/// A size, a key and an address.
type Message = (u32, u64, u64);

#[derive(Clone, Default)]
pub(super) struct Ports(BTreeMap<u32, VecDeque<Message>>);

impl Ports {
    /// `true` when it was a port, and who waits has to look again.
    pub fn closed(&mut self, object: u32) -> bool {
        self.0.remove(&object).is_some()
    }
}

/// `HANDLE CreateIoCompletionPort(HANDLE file, HANDLE port, ULONG_PTR key, DWORD)`.
fn create(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        if call.arg_handle(0)? != INVALID_HANDLE_VALUE {
            return Err(call.fail("a port for a file is not modelled").into());
        }
        let (handle, object) = issue(call, "IoCompletion")?;
        world_of(call).ports.0.insert(object, VecDeque::new());
        Ok(handle)
    })
}

/// The messages of the port at argument 0.
fn port<'a>(call: &'a mut ApiCall<'_>) -> Done<&'a mut VecDeque<Message>> {
    let handle = call.arg_handle(0)?;
    let object = call.state().objects.foreign_object(handle);
    let known = object.filter(|object| world_of(call).ports.0.contains_key(object));
    let Some(object) = known else {
        // It was closed while the program waited.
        let waits = call.woken().is_some();
        waited(call);
        return Err(Failure::Code(if waits { CLOSED } else { INVALID_HANDLE }));
    };
    let port = world_of(call).ports.0.get_mut(&object);
    Ok(port.expect("just found"))
}

/// `BOOL PostQueuedCompletionStatus(HANDLE, DWORD size, ULONG_PTR key, LPOVERLAPPED)`.
fn post(call: &mut ApiCall<'_>) -> Result<u64> {
    let message = (call.arg_u32(1)?, call.arg(2)?, call.arg(3)?);
    answer(call, 0, |call| {
        port(call)?.push_back(message);
        stir(call);
        Ok(1)
    })
}

/// The next messages, `most` at most. `None`: it waits.
fn next(call: &mut ApiCall<'_>, most: u32, timeout: u32) -> Done<Option<Vec<Message>>> {
    let port = port(call)?;
    let count = port.len().min(most as usize);
    let messages = Vec::from_iter(port.drain(..count));
    if !messages.is_empty() {
        waited(call);
        return Ok(Some(messages));
    }
    if wait(call, timeout, "a completion port without messages")? {
        return Ok(None);
    }
    Err(Failure::Code(TIMED_OUT))
}

/// `BOOL GetQueuedCompletionStatus(HANDLE, LPDWORD size, PULONG_PTR key, LPOVERLAPPED *,
/// DWORD)`.
fn get(call: &mut ApiCall<'_>) -> Result<u64> {
    let (size_to, key_to, at_to) = (call.arg(1)?, call.arg(2)?, call.arg(3)?);
    let timeout = call.arg_u32(4)?;
    answer(call, 0, |call| {
        call.write_pointer(at_to, 0)?;
        let Some(messages) = next(call, 1, timeout)? else {
            return Ok(0);
        };
        let (size, key, at) = messages[0];
        call.write_u32(size_to, size)?;
        call.write_pointer(key_to, key)?;
        call.write_pointer(at_to, at)?;
        Ok(1)
    })
}

/// `BOOL GetQueuedCompletionStatusEx(HANDLE, LPOVERLAPPED_ENTRY, ULONG, PULONG, DWORD,
/// BOOL)`.
fn get_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, most, count_to) = (call.arg(1)?, call.arg_u32(2)?, call.arg(3)?);
    let timeout = call.arg_u32(4)?;
    answer(call, 0, |call| {
        let Some(messages) = next(call, most, timeout)? else {
            return Ok(0);
        };
        let mut record = Record::new(&call.teb_layout());
        for (size, key, at) in &messages {
            record.pointers(&[*key, *at, 0]);
            record.numbers(&[*size]);
            record.pointers(&[]);
        }
        probe_work::write(call.engine(), to, &record.bytes)?;
        call.write_u32(count_to, messages.len() as u32)?;
        Ok(1)
    })
}

pub(super) const ROWS: &[Row] = &[
    ("CreateIoCompletionPort", ShimAbi::stdcall(4), create),
    ("PostQueuedCompletionStatus", ShimAbi::stdcall(4), post),
    ("GetQueuedCompletionStatus", ShimAbi::stdcall(5), get),
    ("GetQueuedCompletionStatusEx", ShimAbi::stdcall(6), get_ex),
];
