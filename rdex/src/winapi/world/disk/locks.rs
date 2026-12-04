//! Locked parts of files, and what a program asks a file's device.

use remu64::Result;

use super::super::network::{stir, wait, waited};
use super::super::tree::{Done, Failure};
use super::super::{ApiCall, Row, ShimAbi};
use super::{Disk, INVALID_HANDLE, answer, disk_of, probe_work};

pub(super) const LOCKED: u32 = 33;
const NOT_LOCKED: u32 = 158;
const NOT_A_LINK: u32 = 4390;

const FAIL_IMMEDIATELY: u32 = 1;
const EXCLUSIVE: u32 = 2;
const GET_REPARSE_POINT: u32 = 0x900A8;

#[derive(Clone, Copy)]
pub(super) struct Lock {
    node: usize,
    /// The open file that locked it.
    object: u32,
    start: u64,
    size: u64,
    exclusive: bool,
}

impl Lock {
    fn touches(&self, node: usize, start: u64, size: u64) -> bool {
        let before = |start: u64, size: u64, other: u64| start.saturating_add(size) <= other;
        self.node == node
            && !before(self.start, self.size, start)
            && !before(start, size, self.start)
    }
}

impl Disk {
    /// Whether a lock forbids to read, or write, this part.
    pub(super) fn locked(&self, object: u32, start: u64, size: u64, write: bool) -> bool {
        let Some(open) = self.open.get(&object) else {
            return false;
        };
        let forbids = |lock: &Lock| match lock.exclusive {
            true => lock.object != object,
            false => write,
        };
        let mut locks = self.locks.iter();
        size != 0 && locks.any(|lock| forbids(lock) && lock.touches(open.node, start, size))
    }

    /// `true` when it had locks, and who waits has to look again.
    pub fn unlocked(&mut self, object: u32) -> bool {
        let count = self.locks.len();
        self.locks.retain(|lock| lock.object != object);
        self.locks.len() != count
    }
}

/// The open file at argument 0 and what it is.
fn file(call: &mut ApiCall<'_>) -> Done<(u32, usize)> {
    let handle = call.arg_handle(0)?;
    let object = call.state().objects.foreign_object(handle);
    let disk = disk_of(call);
    let found = object.and_then(|object| Some((object, disk.open.get(&object)?.node)));
    found.ok_or(Failure::Code(INVALID_HANDLE))
}

fn lock(call: &mut ApiCall<'_>, flags: u32, start: u64, size: u64) -> Done<u64> {
    let (object, node) = file(call)?;
    let exclusive = flags & EXCLUSIVE != 0;
    let locks = &mut disk_of(call).locks;
    probe_work::access(locks.len() as u64)?;
    let forbids = |lock: &Lock| lock.exclusive || exclusive;
    if !locks
        .iter()
        .any(|lock| forbids(lock) && lock.touches(node, start, size))
    {
        locks.push(Lock {
            node,
            object,
            start,
            size,
            exclusive,
        });
        waited(call);
        return Ok(1);
    }
    if flags & FAIL_IMMEDIATELY != 0 {
        return Err(Failure::Code(LOCKED));
    }
    wait(call, u32::MAX, "a part of a file that is locked")?;
    Ok(0)
}

fn unlock(call: &mut ApiCall<'_>, start: u64, size: u64) -> Done<u64> {
    let (object, _) = file(call)?;
    let locks = &mut disk_of(call).locks;
    probe_work::access(locks.len() as u64)?;
    let is = |lock: &Lock| (lock.object, lock.start, lock.size) == (object, start, size);
    let found = locks.iter().position(is);
    locks.remove(found.ok_or(Failure::Code(NOT_LOCKED))?);
    stir(call);
    Ok(1)
}

/// Two arguments as one number.
fn wide(call: &mut ApiCall<'_>, low: usize, high: usize) -> Result<u64> {
    Ok(u64::from(call.arg_u32(low)?) | u64::from(call.arg_u32(high)?) << 32)
}

/// The place an `OVERLAPPED` at argument `index` names.
fn place(call: &mut ApiCall<'_>, index: usize) -> Result<u64> {
    let (at, width) = (call.arg(index)?, call.teb_layout().pointer_bytes());
    let at = at + 2 * width;
    if call.read_pointer(at + 8)? != 0 {
        return Err(call.fail("a lock that tells an event is not modelled"));
    }
    Ok(u64::from(call.read_u32(at)?) | u64::from(call.read_u32(at + 4)?) << 32)
}

/// `BOOL LockFile(HANDLE, DWORD at, DWORD, DWORD size, DWORD)`.
fn lock_file(call: &mut ApiCall<'_>) -> Result<u64> {
    let (start, size) = (wide(call, 1, 2)?, wide(call, 3, 4)?);
    answer(call, 0, |call| {
        lock(call, FAIL_IMMEDIATELY | EXCLUSIVE, start, size)
    })
}

/// `BOOL UnlockFile(HANDLE, DWORD at, DWORD, DWORD size, DWORD)`.
fn unlock_file(call: &mut ApiCall<'_>) -> Result<u64> {
    let (start, size) = (wide(call, 1, 2)?, wide(call, 3, 4)?);
    answer(call, 0, |call| unlock(call, start, size))
}

/// `BOOL LockFileEx(HANDLE, DWORD flags, DWORD, DWORD size, DWORD, LPOVERLAPPED)`.
fn lock_file_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let (flags, size, start) = (call.arg_u32(1)?, wide(call, 3, 4)?, place(call, 5)?);
    answer(call, 0, |call| lock(call, flags, start, size))
}

/// `BOOL UnlockFileEx(HANDLE, DWORD, DWORD size, DWORD, LPOVERLAPPED)`.
fn unlock_file_ex(call: &mut ApiCall<'_>) -> Result<u64> {
    let (size, start) = (wide(call, 2, 3)?, place(call, 4)?);
    answer(call, 0, |call| unlock(call, start, size))
}

/// `BOOL DeviceIoControl(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD,
/// LPOVERLAPPED)`: no file is a link.
fn control(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        file(call)?;
        match call.arg_u32(1)? {
            GET_REPARSE_POINT => Err(Failure::Code(NOT_A_LINK)),
            code => {
                let text = format!("the control code {code:#x} is not modelled");
                Err(call.fail(text).into())
            }
        }
    })
}

pub const ROWS: &[Row] = &[
    ("LockFile", ShimAbi::stdcall(5), lock_file),
    ("UnlockFile", ShimAbi::stdcall(5), unlock_file),
    ("LockFileEx", ShimAbi::stdcall(6), lock_file_ex),
    ("UnlockFileEx", ShimAbi::stdcall(5), unlock_file_ex),
    ("DeviceIoControl", ShimAbi::stdcall(8), control),
];
