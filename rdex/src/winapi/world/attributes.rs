//! Lists of attributes for new programs. The list is the program's memory, as on Windows;
//! what is in it changes nothing in a simulated world.

use remu64::Result;

use super::disk::answer;
use super::tree::Failure;
use super::{ApiCall, Row, ShimAbi, probe_work, world_of};

const BAD_LENGTH: u32 = 24;
const INSUFFICIENT_BUFFER: u32 = 122;
const IS_THERE: u32 = 698;

/// Attributes whose value is one handle, or handles.
const PARENT: u64 = 0;
const HANDLES: u64 = 2;

/// `BOOL InitializeProcThreadAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST, DWORD count, DWORD,
/// PSIZE_T)`. It keeps which attributes it has, for how many it has room, and their number.
fn initialize(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (list, count, size_at) = (call.arg(0)?, call.arg_u32(1)?, call.arg(3)?);
        let width = call.teb_layout().pointer_bytes();
        let size = 8 + 2 * width + 3 * width * u64::from(count);
        let size = size + if width == 4 { 4 } else { 0 };
        let room = call.read_pointer(size_at)?;
        call.write_pointer(size_at, size)?;
        if list == 0 || room < size {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        let mut head = [0; 12];
        head[4..8].copy_from_slice(&count.to_le_bytes());
        probe_work::write(call.engine(), list, &head)?;
        Ok(1)
    })
}

/// `BOOL UpdateProcThreadAttribute(LPPROC_THREAD_ATTRIBUTE_LIST, DWORD, DWORD_PTR attribute,
/// PVOID value, SIZE_T size, PVOID, PSIZE_T)`.
fn update(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, 0, |call| {
        let (list, attribute, size) = (call.arg(0)?, call.arg(2)?, call.arg(4)?);
        let width = call.teb_layout().pointer_bytes();
        let number = attribute & 0xFFFF;
        let fits = match number {
            PARENT => size == width,
            HANDLES => size != 0 && size.is_multiple_of(width),
            _ => true,
        };
        if !fits {
            return Err(Failure::Code(BAD_LENGTH));
        }
        let (has, room) = (call.read_u32(list)?, call.read_u32(list + 4)?);
        let count = call.read_u32(list + 8)?;
        let bit = 1 << (number % 32);
        if has & bit != 0 {
            return Err(Failure::Code(IS_THERE));
        }
        if count >= room {
            return Err(Failure::Code(INSUFFICIENT_BUFFER));
        }
        call.write_u32(list, has | bit)?;
        call.write_u32(list + 8, count + 1)?;
        Ok(1)
    })
}

/// `void DeleteProcThreadAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST)`.
fn delete(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(0)
}

pub(super) const ROWS: &[Row] = &[
    (
        "InitializeProcThreadAttributeList",
        ShimAbi::stdcall(4),
        initialize,
    ),
    ("UpdateProcThreadAttribute", ShimAbi::stdcall(7), update),
    ("DeleteProcThreadAttributeList", ShimAbi::stdcall(1), delete),
];
