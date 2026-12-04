//! Files with more than one name.

use remu64::Result;

use super::super::tree::Failure;
use super::super::{ApiCall, Row, ShimAbi};
use super::{
    ACCESS_DENIED, ALREADY_EXISTS, Disk, INVALID_HANDLE_VALUE, INVALID_PARAMETER, answer, disk_of,
    look, now, open_path, path, probe_work, text,
};

impl Disk {
    /// How many names a file has.
    pub(super) fn links(&self, node: usize) -> u32 {
        self.paths.values().filter(|found| **found == node).count() as u32
    }
}

/// `BOOL CreateHardLink(LPCTSTR new, LPCTSTR file, LPSECURITY_ATTRIBUTES)`.
fn link(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (new, file) = (path(call, 0, wide)?, path(call, 1, wide)?);
        let disk = disk_of(call);
        let node = file.node(disk)?;
        if disk.nodes[node].data.is_none() {
            return Err(Failure::Code(ACCESS_DENIED));
        }
        if new.node.is_some() {
            return Err(Failure::Code(ALREADY_EXISTS));
        }
        new.free(disk)?;
        probe_work::access(disk.paths.len() as u64)?;
        disk.paths.insert(new.key, node);
        Ok(1)
    })
}

/// `HANDLE CreateFile2(LPCWSTR, DWORD access, DWORD share, DWORD how,
/// LPCREATEFILE2_EXTENDED_PARAMETERS)`.
fn create_file_2(call: &mut ApiCall<'_>) -> Result<u64> {
    answer(call, INVALID_HANDLE_VALUE, |call| {
        let (asked, share, how) = (call.arg_u32(1)?, call.arg_u32(2)? & 7, call.arg_u32(3)?);
        let more = call.arg(4)?;
        if !(1..=5).contains(&how) || how == 5 && asked & 0x4000_0000 == 0 {
            return Err(Failure::Code(INVALID_PARAMETER));
        }
        let flags = match more {
            0 => 0,
            _ => call.read_u32(more + 4)? | call.read_u32(more + 8)?,
        };
        if flags & 0x6000_0000 != 0 {
            let error = call.fail("asynchronous and unbuffered handles are not modelled");
            return Err(error.into());
        }
        let text = text(call, 0, true)?;
        let path = look(call, &text)?;
        now(call);
        open_path(call, path, asked, share, how, flags)
    })
}

pub const PAIRS: &[Row] = pairs! {
    "CreateHardLinkA" "CreateHardLinkW" 3 link;
};

pub const ROWS: &[Row] = &[("CreateFile2", ShimAbi::stdcall(5), create_file_2)];
