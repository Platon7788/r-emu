//! The drive of a simulated world, and where its folders are.

use remu64::Result;

use super::disk::{SERIAL, SYSTEM, TEMP};
use super::{ApiCall, Row, ShimAbi, encode, give, probe_work, text, world_of};

const ERROR_PATH_NOT_FOUND: u32 = 3;
const DRIVE_NO_ROOT_DIR: u64 = 1;
const DRIVE_FIXED: u64 = 3;
/// 256 GB, half of it free.
const DRIVE_SIZE: u64 = 256 << 30;
/// What NTFS says of itself on Windows 11.
const NTFS_FLAGS: u32 = 0x03E7_2EFF;

/// `UINT GetSystemDirectory(LPTSTR, UINT)` and its like.
fn system(call: &mut ApiCall<'_>, path: &str, wide: bool) -> Result<u64> {
    world_of(call);
    let (to, size) = (call.arg(0)?, call.arg_u32(1)?);
    give(call, path, to, size, wide)
}

fn system_folder(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    system(call, SYSTEM, wide)
}

fn windows_folder(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    system(call, r"C:\Windows", wide)
}

/// `DWORD GetTempPath(DWORD, LPTSTR)`.
fn temp(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    world_of(call);
    let (size, to) = (call.arg_u32(0)?, call.arg(1)?);
    give(call, &format!("{TEMP}\\"), to, size, wide)
}

/// Whether the root at argument 0 is this world's drive; none named means the
/// current one.
fn own_drive(call: &mut ApiCall<'_>, wide: bool) -> Result<bool> {
    world_of(call);
    if call.arg(0)? == 0 {
        return Ok(true);
    }
    let root = text(call, 0, wide)?.replace('/', "\\");
    let root = root.strip_suffix('\\').unwrap_or(&root);
    Ok(root.eq_ignore_ascii_case("C:"))
}

/// `UINT GetDriveType(LPCTSTR)`.
fn drive_type(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    Ok(if own_drive(call, wide)? {
        DRIVE_FIXED
    } else {
        DRIVE_NO_ROOT_DIR
    })
}

/// `BOOL GetVolumeInformation(LPCTSTR root, LPTSTR name, DWORD, LPDWORD serial,
/// LPDWORD longest, LPDWORD flags, LPTSTR system, DWORD)`.
fn volume(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    if !own_drive(call, wide)? {
        call.set_last_error(ERROR_PATH_NOT_FOUND)?;
        return Ok(0);
    }
    for (index, value) in [(3, SERIAL), (4, 255), (5, NTFS_FLAGS)] {
        let to = call.arg(index)?;
        if to != 0 {
            probe_work::write(call.engine(), to, &value.to_le_bytes())?;
        }
    }
    for (index, value) in [(1, "\0"), (6, "NTFS\0")] {
        let (to, room) = (call.arg(index)?, call.arg_u32(index + 1)?);
        if to != 0 && room as usize >= value.len() {
            probe_work::write(call.engine(), to, &encode(value, wide))?;
        } else if to != 0 {
            return Err(call.fail("a buffer too small for the answer is not modelled"));
        }
    }
    Ok(1)
}

/// `BOOL GetDiskFreeSpaceEx(LPCTSTR, PULARGE_INTEGER, PULARGE_INTEGER,
/// PULARGE_INTEGER)`.
fn free_space(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let drive = call.arg(0)?;
    if drive != 0 && !own_drive(call, wide)? {
        return Err(call.fail("the free space of a folder is not modelled"));
    }
    world_of(call);
    for (index, value) in [(1, DRIVE_SIZE / 2), (2, DRIVE_SIZE), (3, DRIVE_SIZE / 2)] {
        let to = call.arg(index)?;
        if to != 0 {
            probe_work::write(call.engine(), to, &value.to_le_bytes())?;
        }
    }
    Ok(1)
}

/// `BOOL GetDiskFreeSpace(LPCTSTR, LPDWORD sectors, LPDWORD bytes, LPDWORD free, LPDWORD
/// all)`, in clusters of 8 sectors.
fn free_clusters(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let drive = call.arg(0)?;
    if drive != 0 && !own_drive(call, wide)? {
        return Err(call.fail("the free space of a folder is not modelled"));
    }
    world_of(call);
    let all = DRIVE_SIZE / 4096;
    for (index, value) in [(1, 8), (2, 512), (3, all / 2), (4, all)] {
        let to = call.arg(index)?;
        if to != 0 {
            call.write_u32(to, value as u32)?;
        }
    }
    Ok(1)
}

/// `DWORD GetLogicalDrives(void)`: `C:` only.
fn drives(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(4)
}

pub(super) const PAIRS: &[Row] = pairs! {
    "GetTempPathA" "GetTempPathW" 2 temp;
    "GetTempPath2A" "GetTempPath2W" 2 temp;
    "GetSystemDirectoryA" "GetSystemDirectoryW" 2 system_folder;
    "GetWindowsDirectoryA" "GetWindowsDirectoryW" 2 windows_folder;
    "GetSystemWindowsDirectoryA" "GetSystemWindowsDirectoryW" 2 windows_folder;
    "GetDriveTypeA" "GetDriveTypeW" 1 drive_type;
    "GetVolumeInformationA" "GetVolumeInformationW" 8 volume;
    "GetDiskFreeSpaceExA" "GetDiskFreeSpaceExW" 4 free_space;
    "GetDiskFreeSpaceA" "GetDiskFreeSpaceW" 5 free_clusters;
};

pub(super) const ROWS: &[Row] = &[("GetLogicalDrives", ShimAbi::stdcall(0), drives)];
