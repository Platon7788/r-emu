//! What programs ask the system itself, most of them to find a debugger: there is none.

use remu64::Result;

use super::injection::PEB;
use super::processes::{self, running};
use super::{ApiCall, Row, ShimAbi, encode, probe_work, world_of};
use crate::winapi::record::Record;
use crate::winapi::{environment, virtual_memory};

const BAD_CLASS: u64 = 0xC000_0003;
const BAD_LENGTH: u64 = 0xC000_0004;
const BAD_HANDLE: u64 = 0xC000_0008;
const NO_DEBUG_OBJECT: u64 = 0xC000_0353;
const STILL_ACTIVE: u64 = 259;

fn own(call: &mut ApiCall<'_>) -> Result<()> {
    if call.arg_handle(0)? != super::CURRENT_PROCESS_HANDLE {
        return Err(call.fail("another process is not modelled"));
    }
    world_of(call);
    Ok(())
}

/// Write an answer of exactly that size, and its size at argument `length`.
fn exactly(call: &mut ApiCall<'_>, first: usize, length: usize, bytes: &[u8]) -> Result<u64> {
    let (to, size, length) = (
        call.arg(first)?,
        call.arg_u32(first + 1)?,
        call.arg(length)?,
    );
    if size as usize != bytes.len() {
        return Ok(BAD_LENGTH);
    }
    probe_work::write(call.engine(), to, bytes)?;
    if length != 0 {
        call.write_u32(length, size)?;
    }
    Ok(0)
}

/// `NTSTATUS NtQueryInformationProcess(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG)`.
fn process(call: &mut ApiCall<'_>) -> Result<u64> {
    let handle = call.arg_handle(0)?;
    if let Some((id, code)) = processes::facts(call, handle, false) {
        if call.arg_u32(1)? != 0 {
            return Err(call.fail("only the basic facts of another process are modelled"));
        }
        let own = environment::get_current_process_id(call)?;
        let mut record = Record::new(&call.teb_layout());
        record.pointers(&[code.into(), PEB, 1, 8, id, own]);
        return exactly(call, 2, 4, &record.bytes);
    }
    own(call)?;
    let class = call.arg_u32(1)?;
    let (layout, teb) = (call.teb_layout(), call.teb());
    let mut record = Record::new(&layout);
    match class {
        // `ProcessBasicInformation`.
        0 => {
            let peb = call.read_pointer(layout.peb(teb))?;
            let id = environment::get_current_process_id(call)?;
            let all = running(call)?;
            let own = all.iter().find(|(known, ..)| u64::from(*known) == id);
            let parent = own.map_or(0, |(_, parent, _)| u64::from(*parent));
            record.pointers(&[STILL_ACTIVE, peb, 1, 8, id, parent]);
        }
        // `ProcessDebugPort`, `ProcessDebugFlags` and `ProcessBreakOnTermination`.
        7 => record.pointers(&[0]),
        31 => record.numbers(&[1]),
        29 => record.numbers(&[0]),
        // `ProcessWow64Information`: the PEB of a 32-bit program.
        26 => {
            let peb = call.read_pointer(layout.peb(teb))?;
            record.pointers(&[if record.width == 4 { peb } else { 0 }]);
        }
        // `ProcessDebugObjectHandle`.
        30 => {
            record.pointers(&[0]);
            return Ok(match exactly(call, 2, 4, &record.bytes)? {
                0 => NO_DEBUG_OBJECT,
                status => status,
            });
        }
        200.. => return Ok(BAD_CLASS),
        _ => return Err(call.fail(format!("class {class} is not modelled"))),
    }
    exactly(call, 2, 4, &record.bytes)
}

/// `BOOL CheckRemoteDebuggerPresent(HANDLE, PBOOL)`.
fn remote_debugger(call: &mut ApiCall<'_>) -> Result<u64> {
    own(call)?;
    let to = call.arg(1)?;
    call.write_u32(to, 0)?;
    Ok(1)
}

/// `NTSTATUS NtSetInformationThread(HANDLE, THREADINFOCLASS, PVOID, ULONG)`. A thread can
/// hide from a debugger.
fn set_thread(call: &mut ApiCall<'_>) -> Result<u64> {
    let (class, size) = (call.arg_u32(1)?, call.arg_u32(3)?);
    world_of(call);
    match (class, size) {
        (17, 0) => Ok(0),
        (17, _) => Ok(BAD_LENGTH),
        _ => Err(call.fail(format!("class {class} is not modelled"))),
    }
}

/// `NTSTATUS NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG)`.
fn system(call: &mut ApiCall<'_>) -> Result<u64> {
    let class = call.arg_u32(0)?;
    world_of(call);
    let mut record = Record::new(&call.teb_layout());
    match class {
        // `SystemBasicInformation`: 8 GB, one processor.
        0 => {
            let highest = virtual_memory::highest_address(call);
            let pages = (8u64 << 30) / 4096;
            record.numbers(&[0, 156_250, 4096, pages as u32, 1, pages as u32, 0x1_0000]);
            record.pointers(&[0x1_0000, highest, 1, 1]);
        }
        // `SystemProcessInformation`.
        5 => return processes(call),
        // `SystemKernelDebuggerInformation`: not enabled, and not there.
        35 => record.bytes = vec![0, 1],
        _ => return Err(call.fail(format!("class {class} is not modelled"))),
    }
    exactly(call, 1, 3, &record.bytes)
}

/// Every process that runs, with a thread.
fn processes(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, size, length_at) = (call.arg(1)?, call.arg_u32(2)?, call.arg(3)?);
    let all = running(call)?;
    let mut bytes = Vec::new();
    for (n, (id, parent, name)) in all.iter().enumerate() {
        let mut record = Record::new(&call.teb_layout());
        record.numbers(&[0, 1]);
        record.numbers(&[0; 12]);
        let name_at = record.bytes.len();
        record.pointers(&[0, 0]);
        record.numbers(&[8]);
        record.pointers(&[(*id).into(), (*parent).into()]);
        record.numbers(&[1, 1]);
        record.pointers(&[0; 3]);
        record.numbers(&[0]);
        record.pointers(&[0; 9]);
        record.align(8);
        record.numbers(&[0; 12]);
        // Its thread.
        record.numbers(&[0; 7]);
        record.pointers(&[0, (*id).into(), u64::from(*id) + 4]);
        record.numbers(&[8, 8, 0, 5, 0]);
        record.align(8);
        if *id != 0 {
            let start = to + (bytes.len() + record.bytes.len()) as u64;
            let mut place = Record::new(&call.teb_layout());
            place.text(start, name);
            record.bytes[name_at..][..place.bytes.len()].copy_from_slice(&place.bytes);
            record.bytes.extend(encode(&format!("{name}\0"), true));
        }
        record.align(8);
        let next = record.bytes.len();
        if n + 1 != all.len() {
            record.bytes[..4].copy_from_slice(&(next as u32).to_le_bytes());
        }
        bytes.append(&mut record.bytes);
    }
    if length_at != 0 {
        call.write_u32(length_at, bytes.len() as u32)?;
    }
    if (size as usize) < bytes.len() {
        return Ok(BAD_LENGTH);
    }
    probe_work::write(call.engine(), to, &bytes)?;
    Ok(0)
}

/// `NTSTATUS NtQueryObject(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG)`.
fn object(call: &mut ApiCall<'_>) -> Result<u64> {
    let (handle, class) = (call.arg_handle(0)?, call.arg_u32(1)?);
    let (to, size, length_at) = (call.arg(2)?, call.arg_u32(3)?, call.arg(4)?);
    world_of(call);
    let Some(kind) = call.state().objects.type_of(handle) else {
        return Ok(BAD_HANDLE);
    };
    // `ObjectTypeInformation`.
    if class != 2 {
        return Err(call.fail(format!("class {class} is not modelled")));
    }
    let mut record = Record::new(&call.teb_layout());
    let name = 2 * record.width as u64 + 0x58;
    record.text(to + name, &kind);
    record.numbers(&[0; 0x58 / 4]);
    record.bytes.extend(encode(&format!("{kind}\0"), true));
    if length_at != 0 {
        call.write_u32(length_at, record.bytes.len() as u32)?;
    }
    if (size as usize) < record.bytes.len() {
        return Ok(BAD_LENGTH);
    }
    probe_work::write(call.engine(), to, &record.bytes)?;
    Ok(0)
}

pub(super) const ROWS: &[Row] = &[
    ("NtQueryInformationProcess", ShimAbi::stdcall(5), process),
    ("ZwQueryInformationProcess", ShimAbi::stdcall(5), process),
    (
        "CheckRemoteDebuggerPresent",
        ShimAbi::stdcall(2),
        remote_debugger,
    ),
    ("NtSetInformationThread", ShimAbi::stdcall(4), set_thread),
    ("NtQuerySystemInformation", ShimAbi::stdcall(4), system),
    ("NtQueryObject", ShimAbi::stdcall(5), object),
];
