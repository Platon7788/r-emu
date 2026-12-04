//! The version of Windows a simulated world has. A program hears the newest one its
//! manifest names.

use remu64::Result;

use super::{ApiCall, Row, ShimAbi, probe_work, registry, world_of};
use crate::pe_resources::ResourceId;
use crate::winapi::resources::{module_base, resources_of};

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_BAD_ARGUMENTS: u32 = 160;
const ERROR_OLD_WIN_VERSION: u32 = 1150;

const RT_MANIFEST: ResourceId = ResourceId::Id(24);
/// What a manifest calls Windows 10 and 8.1.
const WINDOWS_10: &[u8] = b"8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a";
const WINDOWS_8_1: &[u8] = b"1f676c76-80e1-4239-95bb-83d0f6d0da78";

const VER_PLATFORM_WIN32_NT: u32 = 2;
const VER_SUITE_SINGLEUSERTS: u32 = 0x100;
const VER_NT_WORKSTATION: u32 = 1;

/// Major, minor, build.
fn version(call: &mut ApiCall<'_>) -> Result<[u32; 3]> {
    world_of(call);
    let base = module_base(call, 0)?;
    let resources = resources_of(call, base)?.unwrap_or_default();
    let mut manifest = Vec::new();
    if let Some(found) = resources.iter().find(|found| found.kind == RT_MANIFEST) {
        let mut bytes = [0; 4096];
        for at in (0..found.size).step_by(bytes.len()) {
            let bytes = &mut bytes[..((found.size - at) as usize).min(4096)];
            let at = base + u64::from(found.data_rva) + u64::from(at);
            probe_work::read(call.engine(), at, bytes)?;
            manifest.extend_from_slice(bytes);
        }
    }
    let names = |id: &[u8]| {
        manifest
            .windows(id.len())
            .any(|at| at.eq_ignore_ascii_case(id))
    };
    Ok(match () {
        _ if names(WINDOWS_10) => [10, 0, registry::BUILD],
        _ if names(WINDOWS_8_1) => [6, 3, 9600],
        _ => [6, 2, 9200],
    })
}

/// `DWORD GetVersion(void)`.
fn get_version(call: &mut ApiCall<'_>) -> Result<u64> {
    let [major, minor, build] = version(call)?;
    Ok(u64::from(build << 16 | minor << 8 | major))
}

/// `BOOL GetVersionEx(LPOSVERSIONINFO)`, with or without its `EX` part.
fn get_version_ex(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let to = call.arg(0)?;
    let mut size = [0; 4];
    probe_work::read(call.engine(), to, &mut size)?;
    let short = if wide { 276 } else { 148 };
    let more = u32::from_le_bytes(size) == short + 8;
    if !more && u32::from_le_bytes(size) != short {
        call.set_last_error(ERROR_INSUFFICIENT_BUFFER)?;
        return Ok(0);
    }
    let [major, minor, build] = version(call)?;
    // No service pack: its text and numbers are empty.
    let mut info = [0; 284];
    let end = short as usize;
    for (n, value) in [major, minor, build, VER_PLATFORM_WIN32_NT]
        .into_iter()
        .enumerate()
    {
        info[4 * n..][..4].copy_from_slice(&value.to_le_bytes());
    }
    let suite = VER_SUITE_SINGLEUSERTS | VER_NT_WORKSTATION << 16;
    info[end..][..4].copy_from_slice(&suite.to_le_bytes());
    let written = if more { end + 4 } else { end - 4 };
    probe_work::write(call.engine(), to + 4, &info[..written])?;
    Ok(1)
}

/// `NTSTATUS RtlGetVersion(PRTL_OSVERSIONINFOW)`: the true one, whatever the manifest says.
fn true_version(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(0)?;
    world_of(call);
    let more = call.read_u32(to)? == 284;
    let mut info = [0; 280];
    for (n, value) in [10, 0, registry::BUILD, VER_PLATFORM_WIN32_NT]
        .into_iter()
        .enumerate()
    {
        info[4 * n..][..4].copy_from_slice(&value.to_le_bytes());
    }
    let suite = VER_SUITE_SINGLEUSERTS | VER_NT_WORKSTATION << 16;
    info[276..].copy_from_slice(&suite.to_le_bytes());
    let written = if more { 280 } else { 272 };
    probe_work::write(call.engine(), to + 4, &info[..written])?;
    Ok(0)
}

fn get_version_ex_a(call: &mut ApiCall<'_>) -> Result<u64> {
    get_version_ex(call, false)
}

fn get_version_ex_w(call: &mut ApiCall<'_>) -> Result<u64> {
    get_version_ex(call, true)
}

/// `ULONGLONG VerSetConditionMask(ULONGLONG mask, DWORD types, BYTE condition)`: the
/// highest of `types` gets it.
fn set_condition(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    let mask = call.arg_u64(0)?;
    let next = if call.state().teb_layout.pointer_bytes() == 4 {
        2
    } else {
        1
    };
    let (types, condition) = (call.arg_u32(next)?, call.arg_u32(next + 1)?);
    Ok(match types.checked_ilog2() {
        Some(bit) => mask | u64::from(condition & 7) << (3 * bit) | 1 << 63,
        None => 0,
    })
}

/// Whether this machine's value stands to the asked one as `condition` says.
fn compare(condition: u64, own: u32, asked: u32) -> bool {
    match condition {
        1 => own == asked,
        2 => own > asked,
        3 => own >= asked,
        4 => own < asked,
        5 => own <= asked,
        _ => false,
    }
}

/// `BOOL VerifyVersionInfoW(LPOSVERSIONINFOEXW asked, DWORD types, DWORDLONG mask)`.
/// The rule was compared with Windows' over 41,742 combinations.
fn verify(call: &mut ApiCall<'_>) -> Result<u64> {
    let (from, types, mask) = (call.arg(0)?, call.arg_u32(1)?, call.arg_u64(2)?);
    if types == 0 {
        call.set_last_error(ERROR_BAD_ARGUMENTS)?;
        return Ok(0);
    }
    let [major, minor, build] = version(call)?;
    let mut asked = [0; 284];
    probe_work::read(call.engine(), from, &mut asked)?;
    let number = |at: usize, size: usize| {
        let mut value = [0; 4];
        value[..size].copy_from_slice(&asked[at..][..size]);
        u32::from_le_bytes(value)
    };
    let condition = |bit: u32| mask >> (3 * bit) & 7;
    let has = |bit: u32| types >> bit & 1 == 1;

    let suite = number(280, 2);
    let common = suite & VER_SUITE_SINGLEUSERTS;
    let suites = match condition(6) {
        _ if suite == 0 => true,
        6 => common == suite,
        7 => common != 0,
        _ => false,
    };
    let mut holds = (!has(6) || suites)
        && (!has(7) || compare(condition(7), VER_NT_WORKSTATION, number(282, 1)))
        && (!has(3) || compare(condition(3), VER_PLATFORM_WIN32_NT, number(16, 4)))
        && (!has(2) || compare(condition(2), build, number(12, 4)));
    // Major, minor and the service pack's two numbers are one number, under the first
    // condition that is not "equal". A strict one holds of equal numbers too, but not
    // of the last part.
    let mut current = 1;
    let parts = [
        (1, major, number(4, 4)),
        (0, minor, number(8, 4)),
        (5, 0, number(276, 2)),
        (4, 0, number(278, 2)),
    ];
    for (bit, own, asked) in parts.into_iter().filter(|part| has(part.0)) {
        if current == 1 {
            current = condition(bit);
        }
        if own != asked || bit == 4 {
            holds &= compare(current, own, asked);
            break;
        }
    }
    if !holds {
        call.set_last_error(ERROR_OLD_WIN_VERSION)?;
    }
    Ok(u64::from(holds))
}

/// `void RtlGetNtVersionNumbers(LPDWORD, LPDWORD, LPDWORD build)`: the build has a mark.
fn numbers(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    for (n, value) in [10, 0, registry::BUILD | 0xf000_0000]
        .into_iter()
        .enumerate()
    {
        let to = call.arg(n)?;
        if to != 0 {
            call.write_u32(to, value)?;
        }
    }
    Ok(0)
}

pub(super) const ROWS: &[Row] = &[
    ("GetVersion", ShimAbi::stdcall(0), get_version),
    ("RtlGetVersion", ShimAbi::stdcall(1), true_version),
    ("RtlGetNtVersionNumbers", ShimAbi::stdcall(3), numbers),
    ("GetVersionExA", ShimAbi::stdcall(1), get_version_ex_a),
    ("GetVersionExW", ShimAbi::stdcall(1), get_version_ex_w),
    ("VerSetConditionMask", ShimAbi::stdcall(4), set_condition),
    ("VerifyVersionInfoW", ShimAbi::stdcall(4), verify),
];
