//! The modules of the program, as a list, and the ids of what runs.

use remu64::Result;

use super::processes::running;
use super::{Row, encode, world_of};
use crate::process_trait::ModuleInfo;
use crate::winapi::record::Record;
use crate::winapi::{ApiCall, CURRENT_PROCESS_HANDLE, ShimAbi, environment, loader, probe_work};

const INVALID_HANDLE: u32 = 6;
const NO_MORE_FILES: u32 = 18;
const BAD_LENGTH: u32 = 24;
const INSUFFICIENT_BUFFER: u32 = 122;
/// `MAX_MODULE_NAME32 + 1`, and `MAX_PATH`.
const NAME: usize = 256;
const PATH: usize = 260;

fn own_process(call: &mut ApiCall<'_>) -> Result<()> {
    world_of(call);
    if call.arg_handle(0)? != CURRENT_PROCESS_HANDLE {
        return Err(call.fail("the modules of other processes are not modelled"));
    }
    Ok(())
}

fn file_name(module: &ModuleInfo) -> &str {
    let name = module.name.rsplit(['\\', '/']).next();
    name.unwrap_or_default()
}

/// Give up to argument 2 bytes of `values` to argument 1, and to argument `needed` how
/// many there are.
fn list(call: &mut ApiCall<'_>, bytes: &[u8]) -> Result<u64> {
    let (to, room, needed) = (call.arg(1)?, call.arg_u32(2)?, call.arg(3)?);
    let kept = &bytes[..bytes.len().min(room as usize)];
    probe_work::write(call.engine(), to, kept)?;
    call.write_u32(needed, bytes.len() as u32)?;
    Ok(1)
}

/// `BOOL EnumProcessModules(HANDLE, HMODULE *, DWORD, LPDWORD needed)`.
fn modules(call: &mut ApiCall<'_>) -> Result<u64> {
    own_process(call)?;
    let mut record = Record::new(&call.teb_layout());
    let bases = call.state().modules.iter().map(|own| own.base_address);
    record.pointers(&Vec::from_iter(bases));
    list(call, &record.bytes)
}

/// `BOOL EnumProcesses(DWORD *, DWORD, LPDWORD needed)`.
fn processes(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, room, needed) = (call.arg(0)?, call.arg_u32(1)?, call.arg(2)?);
    let running = running(call)?;
    let ids = running.iter().flat_map(|own| own.0.to_le_bytes());
    let ids = Vec::from_iter(ids.take(room as usize / 4 * 4));
    probe_work::write(call.engine(), to, &ids)?;
    call.write_u32(needed, ids.len() as u32)?;
    Ok(1)
}

/// `DWORD GetModuleBaseName(HANDLE, HMODULE, LPTSTR, DWORD)`.
fn base_name(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    own_process(call)?;
    let (base, to, room) = (call.arg(1)?, call.arg(2)?, call.arg_u32(3)? as usize);
    let mut modules = call.state().modules.iter();
    let found = match base {
        0 => modules.next(),
        _ => modules.find(|own| own.base_address == base),
    };
    let Some(module) = found else {
        call.set_last_error(INVALID_HANDLE)?;
        return Ok(0);
    };
    let name = file_name(module).to_string();
    if room <= name.len() {
        return Err(call.fail("a buffer too small for the name is not modelled"));
    }
    let bytes = encode(&format!("{name}\0"), wide);
    probe_work::write(call.engine(), to, &bytes)?;
    Ok(name.len() as u64)
}

/// `DWORD GetModuleFileNameEx(HANDLE, HMODULE, LPTSTR, DWORD)`.
fn path(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    own_process(call)?;
    loader::module_file_name(call, 1, wide)
}

/// `BOOL GetModuleInformation(HANDLE, HMODULE, LPMODULEINFO, DWORD)`.
fn facts(call: &mut ApiCall<'_>) -> Result<u64> {
    own_process(call)?;
    let (base, to, room) = (call.arg(1)?, call.arg(2)?, call.arg_u32(3)? as usize);
    let mut modules = call.state().modules.iter();
    let Some(size) = modules
        .find(|own| own.base_address == base)
        .map(|own| own.size)
    else {
        call.set_last_error(INVALID_HANDLE)?;
        return Ok(0);
    };
    let header = base + u64::from(call.read_u32(base + 0x3c).unwrap_or_default());
    let entry = call.read_u32(header + 0x28).unwrap_or_default();
    let mut record = Record::new(&call.teb_layout());
    record.pointers(&[base]);
    record.numbers(&[size as u32]);
    record.pointers(&[match entry {
        0 => 0,
        _ => base + u64::from(entry),
    }]);
    if room < record.bytes.len() {
        call.set_last_error(INSUFFICIENT_BUFFER)?;
        return Ok(0);
    }
    probe_work::write(call.engine(), to, &record.bytes)?;
    Ok(1)
}

/// Write the `MODULEENTRY32` of `module`, the next of a snapshot, if there is one.
pub(super) fn next(
    call: &mut ApiCall<'_>,
    module: Option<(String, u64, u64)>,
    to: u64,
    wide: bool,
) -> Result<u64> {
    let Some((name, base, size)) = module else {
        call.set_last_error(NO_MORE_FILES)?;
        return Ok(0);
    };
    let room = call.read_u32(to)?;
    let process = environment::get_current_process_id(call)? as u32;
    let mut record = Record::new(&call.teb_layout());
    record.numbers(&[room, 1, process, u32::MAX, u32::MAX]);
    record.pointers(&[base]);
    record.numbers(&[size as u32]);
    record.pointers(&[base]);
    let width = if wide { 2 } else { 1 };
    for (text, units) in [(format!("{name}\0"), NAME), (format!("C:\\{name}\0"), PATH)] {
        let bytes = encode(&text, wide);
        let mut room = [0; 2 * PATH];
        let room = &mut room[..width * units];
        let kept = bytes.len().min(room.len());
        room[..kept].copy_from_slice(&bytes[..kept]);
        record.bytes.extend_from_slice(room);
    }
    record.pointers(&[]);
    if (room as usize) < record.bytes.len() {
        call.set_last_error(BAD_LENGTH)?;
        return Ok(0);
    }
    probe_work::write(call.engine(), to, &record.bytes)?;
    Ok(1)
}

/// What a snapshot of the modules holds.
pub(super) fn all(call: &ApiCall<'_>) -> Vec<(String, u64, u64)> {
    let modules = call.state().modules.iter();
    let modules = modules.map(|own| (file_name(own).into(), own.base_address, own.size));
    modules.collect()
}

pub(super) const PAIRS: &[Row] = pairs! {
    "GetModuleBaseNameA" "GetModuleBaseNameW" 4 base_name;
    "K32GetModuleBaseNameA" "K32GetModuleBaseNameW" 4 base_name;
    "GetModuleFileNameExA" "GetModuleFileNameExW" 4 path;
    "K32GetModuleFileNameExA" "K32GetModuleFileNameExW" 4 path;
};

pub(super) const ROWS: &[Row] = &[
    ("EnumProcessModules", ShimAbi::stdcall(4), modules),
    ("K32EnumProcessModules", ShimAbi::stdcall(4), modules),
    ("EnumProcessModulesEx", ShimAbi::stdcall(5), modules),
    ("K32EnumProcessModulesEx", ShimAbi::stdcall(5), modules),
    ("EnumProcesses", ShimAbi::stdcall(3), processes),
    ("K32EnumProcesses", ShimAbi::stdcall(3), processes),
    ("GetModuleInformation", ShimAbi::stdcall(4), facts),
    ("K32GetModuleInformation", ShimAbi::stdcall(4), facts),
];
