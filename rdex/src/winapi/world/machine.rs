//! Small things a program asks of the machine: random numbers, message boxes, names,
//! memory, the texts of errors.

use remu64::Result;

use super::{ApiCall, Row, ShimAbi, give, place, probe_work, world_of};
use crate::winapi::clock::EMULATED_EPOCH_FILETIME;
use crate::winapi::environment::{get_current_process_id, get_system_info};
use crate::winapi::last_error;
use crate::winapi::record::Record;

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_MORE_DATA: u32 = 234;
/// A thread's stack.
const STACK: u32 = 1 << 20;

/// Random bytes, the same in every run.
pub(super) fn random(call: &mut ApiCall<'_>, to: u64, size: u64) -> Result<()> {
    for at in (0..size).step_by(8) {
        let world = world_of(call);
        world.random += 1;
        let mut value = world.random.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        value = (value ^ value >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ value >> 27).wrapping_mul(0x94D0_49BB_1331_11EB);
        let bytes = (value ^ value >> 31).to_le_bytes();
        let part = &bytes[..(size - at).min(8) as usize];
        probe_work::write(call.engine(), to.wrapping_add(at), part)?;
    }
    Ok(())
}

/// `HRESULT CoCreateGuid(GUID *)`, and `RPC_STATUS UuidCreate(UUID *)`.
fn new_guid(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(0)?;
    random(call, to, 16)?;
    // It says of itself that it is random.
    for (at, kept, set) in [(to + 7, 0xF, 0x40), (to + 8, 0x3F, 0x80)] {
        let byte = probe_work::read_u8(call.engine_ref(), at)?;
        probe_work::write(call.engine(), at, &[byte & kept | set])?;
    }
    Ok(0)
}

/// `BOOL ProcessPrng(PBYTE, SIZE_T)`.
fn process_prng(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, size) = (call.arg(0)?, call.arg(1)?);
    random(call, to, size)?;
    Ok(1)
}

/// `BOOLEAN RtlGenRandom(PVOID, ULONG)`.
fn rtl_gen_random(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, size) = (call.arg(0)?, call.arg_u32(1)?);
    random(call, to, size.into())?;
    Ok(1)
}

/// `NTSTATUS BCryptGenRandom(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG)`.
fn bcrypt_gen_random(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, size) = (call.arg(1)?, call.arg_u32(2)?);
    random(call, to, size.into())?;
    Ok(0)
}

/// `int MessageBox(HWND, LPCTSTR text, LPCTSTR title, UINT type)`: the first button is
/// pressed, unless another is the one that goes on.
fn message_box(call: &mut ApiCall<'_>, _wide: bool) -> Result<u64> {
    world_of(call);
    Ok(match call.arg_u32(3)? & 0xF {
        // OK; or OK and Cancel.
        0 | 1 => 1,
        // Abort, Retry, Ignore.
        2 => 5,
        // Yes and No, with Cancel or without.
        3 | 4 => 6,
        // Retry and Cancel.
        5 => 4,
        // Cancel, Try again, Continue.
        6 => 11,
        _ => {
            call.set_last_error(ERROR_INVALID_PARAMETER)?;
            0
        }
    })
}

/// A name with its size at argument 1, and the sizes `GetComputerName` and
/// `GetUserName` count differently.
fn name(call: &mut ApiCall<'_>, name: &str, counts_end: bool, wide: bool) -> Result<u64> {
    let (to, size_at) = (call.arg(0)?, call.arg(1)?);
    world_of(call);
    let mut size = [0; 4];
    probe_work::read(call.engine(), size_at, &mut size)?;
    let length = name.len() as u32;
    let room = u32::from_le_bytes(size);
    let fits = room > length;
    if fits {
        give(call, name, to, room, wide)?;
    } else {
        let code = if counts_end {
            ERROR_INSUFFICIENT_BUFFER
        } else {
            111
        };
        call.set_last_error(code)?;
    }
    let count = match (counts_end, fits, wide) {
        (false, true, _) => length,
        // It asks for what any letters could take.
        (true, false, false) => 2 * (length + 1),
        _ => length + 1,
    };
    probe_work::write(call.engine(), size_at, &count.to_le_bytes())?;
    Ok(fits.into())
}

/// `BOOL GetComputerName(LPTSTR, LPDWORD)`.
fn computer_name(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    name(call, "DESKTOP", false, wide)
}

/// `BOOL GetComputerNameEx(COMPUTER_NAME_FORMAT, LPTSTR, LPDWORD)`. It is in no domain.
fn computer_name_ex(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (kind, to, size_at) = (call.arg_u32(0)?, call.arg(1)?, call.arg(2)?);
    world_of(call);
    let name = match kind {
        2 | 6 => "",
        0..8 => "DESKTOP",
        _ => {
            call.set_last_error(ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
    };
    let room = call.read_u32(size_at)?;
    let length = give(call, name, to, room, wide)?;
    call.write_u32(size_at, length as u32)?;
    if length > name.len() as u64 {
        call.set_last_error(ERROR_MORE_DATA)?;
        return Ok(0);
    }
    Ok(1)
}

/// `BOOL QueryFullProcessImageName(HANDLE, DWORD, LPTSTR, PDWORD)`.
fn image_name(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (process, flags) = (call.arg_handle(0)?, call.arg_u32(1)?);
    let (to, size_at) = (call.arg(2)?, call.arg(3)?);
    if process != super::CURRENT_PROCESS_HANDLE || flags != 0 {
        return Err(call.fail("another process, or a device's path, is not modelled"));
    }
    world_of(call);
    let modules = &call.state().modules;
    let own = modules.first().map_or("", |module| &module.name);
    let file = own.rsplit(['\\', '/']).next().unwrap_or_default();
    let path = format!("C:\\{file}");
    let room = call.read_u32(size_at)?;
    let length = give(call, &path, to, room, wide)?;
    if length > path.encode_utf16().count() as u64 {
        call.set_last_error(ERROR_INSUFFICIENT_BUFFER)?;
        return Ok(0);
    }
    call.write_u32(size_at, length as u32)?;
    Ok(1)
}

/// `BOOL GetUserName(LPTSTR, LPDWORD)`.
fn user_name(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    name(call, "User", true, wide)
}

/// `BOOL GlobalMemoryStatusEx(LPMEMORYSTATUSEX)`: 8 GB, half of it free.
fn memory_status(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(0)?;
    world_of(call);
    let mut size = [0; 4];
    probe_work::read(call.engine(), to, &mut size)?;
    if size != 64u32.to_le_bytes() {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    let all = 8u64 << 30;
    let space = if call.teb_layout().pointer_bytes() == 8 {
        0x7FFF_FFFE_0000
    } else {
        0x7FFE_0000
    };
    let values = [all, all / 2, 2 * all, all, space, space / 2, 0];
    let mut bytes = 50u32.to_le_bytes().to_vec();
    bytes.extend(values.into_iter().flat_map(u64::to_le_bytes));
    probe_work::write(call.engine(), to + 4, &bytes)?;
    Ok(1)
}

/// `UINT SetErrorMode(UINT)`: what it was before.
fn set_error_mode(call: &mut ApiCall<'_>) -> Result<u64> {
    let mode = call.arg_u32(0)?;
    Ok(std::mem::replace(&mut world_of(call).error_mode, mode).into())
}

/// `UINT GetErrorMode(void)`.
fn get_error_mode(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(world_of(call).error_mode.into())
}

/// `BOOL SetThreadStackGuarantee(PULONG)`: what it was before is left there.
fn stack_guarantee(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    let mut bytes = [0; 4];
    probe_work::read(call.engine(), at, &mut bytes)?;
    let asked = u32::from_le_bytes(bytes);
    let least = if call.teb_layout().pointer_bytes() == 8 {
        0x2000
    } else {
        0x1000
    };
    let known = &mut world_of(call).stack_guarantee;
    let before = *known;
    let fits = asked <= STACK;
    // It only grows, by whole pages.
    if fits && asked != 0 {
        *known = before.max(least).max(asked.next_multiple_of(0x1000));
    }
    probe_work::write(call.engine(), at, &before.to_le_bytes())?;
    if !fits {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
    }
    Ok(fits.into())
}

/// `HRESULT SetThreadDescription(HANDLE, PCWSTR)`, which nothing reads.
fn nothing(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(0)
}

/// `BOOL IsWow64Process(HANDLE, PBOOL)`: a 32-bit program is on a 64-bit Windows.
fn is_wow64(call: &mut ApiCall<'_>) -> Result<u64> {
    let (process, to) = (call.arg_handle(0)?, call.arg(1)?);
    if process != super::CURRENT_PROCESS_HANDLE {
        return Err(call.fail("another process is not modelled"));
    }
    world_of(call);
    let mut record = Record::new(&call.teb_layout());
    let narrow = record.width == 4;
    record.numbers(&[narrow.into()]);
    probe_work::write(call.engine(), to, &record.bytes)?;
    Ok(1)
}

/// `BOOL SetThreadPriority(HANDLE, int)`.
fn set_priority(call: &mut ApiCall<'_>) -> Result<u64> {
    let priority = call.arg_u32(1)?;
    if !matches!(priority as i32, -15 | -2..=2 | 15) {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    world_of(call).priority = priority;
    Ok(1)
}

/// `int GetThreadPriority(HANDLE)`.
fn priority(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(world_of(call).priority.into())
}

/// `DWORD GetPriorityClass(HANDLE)`.
fn priority_class(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(world_of(call).priority_class.into())
}

/// `BOOL SetPriorityClass(HANDLE, DWORD)`.
fn set_priority_class(call: &mut ApiCall<'_>) -> Result<u64> {
    let class = call.arg_u32(1)?;
    world_of(call);
    // From idle to real-time.
    if !matches!(class, 0x20 | 0x40 | 0x80 | 0x100 | 0x4000 | 0x8000) {
        call.set_last_error(ERROR_INVALID_PARAMETER)?;
        return Ok(0);
    }
    world_of(call).priority_class = class;
    Ok(1)
}

/// `NTSTATUS RtlGetLastNtStatus(void)`: what the last error stands for.
fn last_status(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    let (layout, teb) = (call.teb_layout(), call.teb());
    let code = last_error::get(call.engine_ref(), &layout, teb)?;
    match super::disk::status_of(code) {
        _ if code == 0 => Ok(0),
        0xC000_000D if code != ERROR_INVALID_PARAMETER => Err(call.fail(format!(
            "the status behind the error {code} is not modelled"
        ))),
        status => Ok(status.into()),
    }
}

/// `BOOL IsDBCSLeadByte(BYTE)`, and `IsDBCSLeadByteEx(UINT page, BYTE)`. The machine's own
/// page has none.
fn leads(call: &mut ApiCall<'_>) -> Result<u64> {
    let (page, byte) = (call.arg_u32(0)?, call.arg_u32(1)? as u8);
    Ok(u64::from(match page {
        932 => matches!(byte, 0x81..=0x9F | 0xE0..=0xFC),
        936 | 949 | 950 => matches!(byte, 0x81..=0xFE),
        _ => false,
    }))
}

/// `EXECUTION_STATE SetThreadExecutionState(EXECUTION_STATE)`: as it was.
fn execution_state(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(0x8000_0000)
}

/// `BOOL ProcessIdToSessionId(DWORD, DWORD *)`.
fn session(call: &mut ApiCall<'_>) -> Result<u64> {
    let (asked, to) = (call.arg_u32(0)?, call.arg(1)?);
    world_of(call);
    if u64::from(asked) != get_current_process_id(call)? {
        return Err(call.fail("another process is not modelled"));
    }
    probe_work::write(call.engine(), to, &1u32.to_le_bytes())?;
    Ok(1)
}

/// `BOOL GetProcessAffinityMask(HANDLE, PDWORD_PTR, PDWORD_PTR)`: one processor.
fn affinity(call: &mut ApiCall<'_>) -> Result<u64> {
    let (own, all) = (call.arg(1)?, call.arg(2)?);
    world_of(call);
    call.write_pointer(own, 1)?;
    call.write_pointer(all, 1)?;
    Ok(1)
}

/// `BOOL GetProcessTimes(HANDLE, LPFILETIME made, … ended, … kernel, … user)`.
fn process_times(call: &mut ApiCall<'_>) -> Result<u64> {
    let process = call.arg_handle(0)?;
    if process != super::CURRENT_PROCESS_HANDLE {
        return Err(call.fail("another process is not modelled"));
    }
    world_of(call);
    // The clock starts with the program.
    let used = call.engine().cpu.tsc;
    for (n, time) in [EMULATED_EPOCH_FILETIME, 0, 0, used]
        .into_iter()
        .enumerate()
    {
        let to = call.arg(n + 1)?;
        probe_work::write(call.engine(), to, &time.to_le_bytes())?;
    }
    Ok(1)
}

/// The language of the machine and the program: English (United States).
fn language(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(0x409)
}

/// `void GetNativeSystemInfo(LPSYSTEM_INFO)`: a 32-bit program is on a 64-bit Windows.
fn native_system_info(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    get_system_info(call)?;
    if call.teb_layout().pointer_bytes() == 4 {
        let at = call.arg(0)?;
        let native = [(0, 9), (12, 0xFFFE_FFFF), (24, 8664)];
        for (offset, value) in native {
            probe_work::write(call.engine(), at + offset, &u32::to_le_bytes(value))?;
        }
    }
    Ok(0)
}

/// `SIZE_T GetLargePageMinimum(void)`.
fn large_page(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(2 << 20)
}

/// What Windows in English says an error is.
const MESSAGES: &[(u32, &str)] = &[
    (0, "The operation completed successfully."),
    (1, "Incorrect function."),
    (2, "The system cannot find the file specified."),
    (3, "The system cannot find the path specified."),
    (5, "Access is denied."),
    (6, "The handle is invalid."),
    (
        8,
        "Not enough memory resources are available to process this command.",
    ),
    (13, "The data is invalid."),
    (18, "There are no more files."),
    (
        32,
        "The process cannot access the file because it is being used by another process.",
    ),
    (80, "The file exists."),
    (87, "The parameter is incorrect."),
    (109, "The pipe has been ended."),
    (122, "The data area passed to a system call is too small."),
    (
        123,
        "The filename, directory name, or volume label syntax is incorrect.",
    ),
    (126, "The specified module could not be found."),
    (127, "The specified procedure could not be found."),
    (145, "The directory is not empty."),
    (183, "Cannot create a file when that file already exists."),
    (267, "The directory name is invalid."),
];

/// `DWORD FormatMessage(DWORD flags, LPCVOID, DWORD id, DWORD, LPTSTR, DWORD, va_list *)`
/// for the text of a last error.
fn format_message(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (flags, id) = (call.arg_u32(0)?, call.arg_u32(2)?);
    let (to, size) = (call.arg(4)?, call.arg_u32(5)?);
    world_of(call);
    // From the system's texts, perhaps in memory of its own, without arguments.
    if flags & 0x1C00 != 0x1000 || flags & 0xFF != 0 {
        return Err(call.fail(format!("flags {flags:#x} are not modelled")));
    }
    let Some((_, message)) = MESSAGES.iter().find(|(own, _)| *own == id) else {
        return Err(call.fail(format!("the text of error {id} is not modelled")));
    };
    let message = format!("{message}\r\n");
    if flags & 0x100 != 0 {
        let (engine, state) = call.split();
        let at = place(engine, state, &format!("{message}\0"), wide)?;
        call.write_pointer(to, at)?;
        return Ok(message.len() as u64);
    }
    let length = give(call, &message, to, size, wide)?;
    if length > u64::from(size) {
        call.set_last_error(ERROR_INSUFFICIENT_BUFFER)?;
        return Ok(0);
    }
    Ok(length)
}

pub(super) const PAIRS: &[Row] = pairs! {
    "MessageBoxA" "MessageBoxW" 4 message_box;
    "GetComputerNameA" "GetComputerNameW" 2 computer_name;
    "GetComputerNameExA" "GetComputerNameExW" 3 computer_name_ex;
    "QueryFullProcessImageNameA" "QueryFullProcessImageNameW" 4 image_name;
    "GetUserNameA" "GetUserNameW" 2 user_name;
    "FormatMessageA" "FormatMessageW" 7 format_message;
};

pub(super) const ROWS: &[Row] = &[
    ("ProcessPrng", ShimAbi::stdcall(2), process_prng),
    ("SystemFunction036", ShimAbi::stdcall(2), rtl_gen_random),
    ("CoCreateGuid", ShimAbi::stdcall(1), new_guid),
    ("UuidCreate", ShimAbi::stdcall(1), new_guid),
    ("BCryptGenRandom", ShimAbi::stdcall(4), bcrypt_gen_random),
    ("GlobalMemoryStatusEx", ShimAbi::stdcall(1), memory_status),
    ("SetErrorMode", ShimAbi::stdcall(1), set_error_mode),
    ("GetErrorMode", ShimAbi::stdcall(0), get_error_mode),
    (
        "SetThreadStackGuarantee",
        ShimAbi::stdcall(1),
        stack_guarantee,
    ),
    ("SetThreadPriority", ShimAbi::stdcall(2), set_priority),
    ("GetThreadPriority", ShimAbi::stdcall(1), priority),
    ("GetPriorityClass", ShimAbi::stdcall(1), priority_class),
    ("SetPriorityClass", ShimAbi::stdcall(2), set_priority_class),
    ("RtlGetLastNtStatus", ShimAbi::stdcall(0), last_status),
    ("IsDBCSLeadByte", ShimAbi::stdcall(1), nothing),
    ("IsDBCSLeadByteEx", ShimAbi::stdcall(2), leads),
    (
        "SetThreadExecutionState",
        ShimAbi::stdcall(1),
        execution_state,
    ),
    ("ProcessIdToSessionId", ShimAbi::stdcall(2), session),
    ("GetProcessAffinityMask", ShimAbi::stdcall(3), affinity),
    ("GetProcessTimes", ShimAbi::stdcall(5), process_times),
    ("GetThreadLocale", ShimAbi::stdcall(0), language),
    ("GetUserDefaultLCID", ShimAbi::stdcall(0), language),
    ("GetSystemDefaultLCID", ShimAbi::stdcall(0), language),
    ("GetUserDefaultLangID", ShimAbi::stdcall(0), language),
    ("GetSystemDefaultLangID", ShimAbi::stdcall(0), language),
    ("GetUserDefaultUILanguage", ShimAbi::stdcall(0), language),
    ("GetSystemDefaultUILanguage", ShimAbi::stdcall(0), language),
    (
        "GetNativeSystemInfo",
        ShimAbi::stdcall(1),
        native_system_info,
    ),
    ("GetLargePageMinimum", ShimAbi::stdcall(0), large_page),
    ("SetThreadDescription", ShimAbi::stdcall(2), nothing),
    ("IsWow64Process", ShimAbi::stdcall(2), is_wow64),
];
