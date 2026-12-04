//! What a program finds around it: its command line, its environment, the
//! system's modules, its standard handles, and a way to end.
//!
//! All of it is made up and nothing reaches this machine. It answers only a run
//! that asked for it ([`WorldState`]); without one these APIs are not modelled.
//! Every call that read one of these values is marked in the run's result.

use remu64::{EmulatorError, Result};

use super::object::{HandleStatus, INVALID_HANDLE_VALUE};
use super::{
    ApiCall, CURRENT_PROCESS_HANDLE, ShimAbi, ShimRefusalReason, WinEnvState, probe_work,
    record::Record,
};
use crate::syscall::GuestEngine;

mod disk;

use disk::Disk;

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BROKEN_PIPE: u32 = 109;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const FILE_TYPE_DISK: u64 = 1;
const FILE_TYPE_PIPE: u64 = 3;
const STARTF_USESTDHANDLES: u32 = 0x100;
const DESKTOP: &str = "WinSta0\\Default";

/// Standard input, output and error. Pipes, as in a program another one started.
const STANDARD: [u64; 3] = [3, 7, 11];

/// Modules every process can load. The handles are addresses nothing is mapped at.
const MODULES: [&str; 26] = [
    "ntdll.dll",
    "kernel32.dll",
    "KernelBase.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "user32.dll",
    "gdi32.dll",
    "advapi32.dll",
    "sechost.dll",
    "rpcrt4.dll",
    "shell32.dll",
    "shlwapi.dll",
    "ole32.dll",
    "oleaut32.dll",
    "combase.dll",
    "ws2_32.dll",
    "wininet.dll",
    "winhttp.dll",
    "urlmon.dll",
    "iphlpapi.dll",
    "dnsapi.dll",
    "bcrypt.dll",
    "crypt32.dll",
    "psapi.dll",
    "version.dll",
    "winmm.dll",
];
const MODULE_SIZE: u64 = 0x1_0000;

/// The room the module handles take.
#[cfg(feature = "emulate")]
pub(crate) const MODULES_SIZE: u64 = MODULES.len() as u64 * MODULE_SIZE;

/// The environment block, in the order Windows keeps it.
const ENVIRONMENT: [(&str, &str); 20] = [
    ("ALLUSERSPROFILE", r"C:\ProgramData"),
    ("APPDATA", r"C:\Users\User\AppData\Roaming"),
    ("COMPUTERNAME", "DESKTOP"),
    ("ComSpec", r"C:\Windows\system32\cmd.exe"),
    ("HOMEDRIVE", "C:"),
    ("HOMEPATH", r"\Users\User"),
    ("LOCALAPPDATA", r"C:\Users\User\AppData\Local"),
    ("NUMBER_OF_PROCESSORS", "4"),
    ("OS", "Windows_NT"),
    ("Path", r"C:\Windows\system32;C:\Windows"),
    ("PATHEXT", ".COM;.EXE;.BAT;.CMD"),
    ("ProgramData", r"C:\ProgramData"),
    ("ProgramFiles", r"C:\Program Files"),
    ("SystemDrive", "C:"),
    ("SystemRoot", r"C:\Windows"),
    ("TEMP", r"C:\Users\User\AppData\Local\Temp"),
    ("TMP", r"C:\Users\User\AppData\Local\Temp"),
    ("USERNAME", "User"),
    ("USERPROFILE", r"C:\Users\User"),
    ("windir", r"C:\Windows"),
];

/// What a run's world holds.
#[derive(Clone)]
pub(crate) struct WorldState {
    modules: u64,
    /// The command line in guest memory, narrow and wide, once it was asked for.
    command_line: [Option<u64>; 2],
    standard: [u64; 3],
    /// What the program wrote to its output and to its error stream.
    pub written: [Vec<u8>; 2],
    pub disk: Disk,
    /// The code it ended with.
    pub exit: Option<u32>,
}

type Handler = fn(&mut ApiCall<'_>) -> Result<u64>;
type Row = (&'static str, ShimAbi, Handler);

/// The APIs only a world answers.
pub(super) fn handlers() -> impl Iterator<Item = &'static Row> {
    HANDLERS.iter().chain(disk::ROWS).chain(disk::PAIRS)
}

const HANDLERS: &[Row] = &[
    ("ExitProcess", ShimAbi::stdcall(1), exit_process),
    ("TerminateProcess", ShimAbi::stdcall(2), terminate_process),
    ("GetCommandLineA", ShimAbi::stdcall(0), |call| {
        command_line(call, false)
    }),
    ("GetCommandLineW", ShimAbi::stdcall(0), |call| {
        command_line(call, true)
    }),
    ("GetStartupInfoA", ShimAbi::stdcall(1), |call| {
        startup_info(call, false)
    }),
    ("GetStartupInfoW", ShimAbi::stdcall(1), |call| {
        startup_info(call, true)
    }),
    (
        "GetEnvironmentStringsW",
        ShimAbi::stdcall(0),
        environment_strings,
    ),
    (
        "FreeEnvironmentStringsW",
        ShimAbi::stdcall(1),
        free_environment_strings,
    ),
    ("GetEnvironmentVariableA", ShimAbi::stdcall(3), |call| {
        variable(call, false)
    }),
    ("GetEnvironmentVariableW", ShimAbi::stdcall(3), |call| {
        variable(call, true)
    }),
    ("GetStdHandle", ShimAbi::stdcall(1), get_std_handle),
    ("SetStdHandle", ShimAbi::stdcall(2), set_std_handle),
    ("GetFileType", ShimAbi::stdcall(1), get_file_type),
    ("GetConsoleMode", ShimAbi::stdcall(2), get_console_mode),
    ("ReadFile", ShimAbi::stdcall(5), read_file),
    ("WriteFile", ShimAbi::stdcall(5), write_file),
    ("FlushFileBuffers", ShimAbi::stdcall(1), flush_file_buffers),
    ("GetConsoleOutputCP", ShimAbi::stdcall(0), |call| {
        world_of(call);
        Ok(437)
    }),
    (
        "AppPolicyGetProcessTerminationMethod",
        ShimAbi::stdcall(2),
        termination_method,
    ),
];

/// Whether `name`, in upper case, is an API only a world answers.
pub(super) fn answers(name: &str) -> bool {
    handlers().any(|row| row.0.eq_ignore_ascii_case(name))
}

/// Give a run its world: the system's modules at `base`, and the parameters a
/// program finds through its PEB.
#[cfg(feature = "emulate")]
pub(crate) fn install(
    engine: &mut GuestEngine,
    state: &mut WinEnvState,
    base: u64,
    files: &std::collections::BTreeMap<String, Vec<u8>>,
    peb: Option<u64>,
) -> Result<()> {
    use crate::process_trait::ModuleInfo;
    use remu64::memory::MemoryTrait;

    let now = super::clock::EMULATED_EPOCH_FILETIME;
    let disk = Disk::new(files, now).map_err(EmulatorError::InvalidArgument)?;
    let program = program(state);
    let modules = MODULES.iter().zip(0..).map(|(name, n)| ModuleInfo {
        name: (*name).to_string(),
        base_address: base + n * MODULE_SIZE,
        size: MODULE_SIZE,
        path: None,
    });
    state.modules.extend(modules);
    let mut world = WorldState {
        modules: base,
        command_line: [None; 2],
        standard: STANDARD,
        written: Default::default(),
        disk,
        exit: None,
    };
    // A dump's own PEB has its own parameters.
    if let Some(peb) = peb {
        let mut record = Record::new(&state.teb_layout);
        let text = |engine: &mut _, state: &mut _, record: &mut Record, text: &str| {
            let at = place(engine, state, &format!("{text}\0"), true)?;
            record.text(at, text);
            Ok::<_, EmulatorError>(at)
        };
        let size = if record.width == 4 { 0x2c0 } else { 0x440 };
        // The sizes, "its pointers are ready to use", and no debug flags.
        record.numbers(&[size, size, 1, 0]);
        record.pointers(&[0, 0]);
        record.pointers(&STANDARD);
        text(engine, state, &mut record, "C:\\")?;
        record.pointers(&[0]);
        record.pointers(&[0, 0]);
        text(engine, state, &mut record, &program)?;
        let line = text(engine, state, &mut record, &format!("\"{program}\""))?;
        world.command_line[1] = Some(line);
        record.pointers(&[place(engine, state, &environment_block(), true)?]);
        record.numbers(&[0, 0, 0, 0, 0, 0, 0, STARTF_USESTDHANDLES, 0]);
        text(engine, state, &mut record, &program)?;
        text(engine, state, &mut record, DESKTOP)?;
        let mut bytes = [0; 0x440];
        bytes[..record.bytes.len()].copy_from_slice(&record.bytes);
        let at = allocate(engine, state, u64::from(size))?;
        engine.memory.write(at, &bytes[..size as usize])?;
        let layout = state.teb_layout;
        let field = if record.width == 4 { 0x10 } else { 0x20 };
        super::teb::write_pointer(engine, &layout, peb + field, at)?;
    }
    state.run_records.world = Some(world);
    Ok(())
}

/// A handle the loader is about to give out: marked when the world made it up.
pub(super) fn note_module(call: &mut ApiCall<'_>, base: u64) {
    if let Some(world) = &call.state().run_records.world
        && (world.modules..world.modules + MODULES.len() as u64 * MODULE_SIZE).contains(&base)
    {
        world_of(call);
    }
}

/// What a loader call answers about a name no module has. `None` without a
/// world. The API sets are all `KernelBase.dll`, or `ucrtbase.dll` for the C
/// runtime's.
pub(super) fn missing_module(call: &mut ApiCall<'_>, name: &str) -> Option<u64> {
    call.state().run_records.world.as_ref()?;
    world_of(call);
    let lower = name.to_ascii_lowercase();
    let stands_for = if lower.starts_with("api-ms-win-crt-") {
        "ucrtbase.dll"
    } else if lower.starts_with("api-ms-win-") {
        "KernelBase.dll"
    } else {
        return Some(0);
    };
    let module = call.state().find_module(stands_for);
    Some(module.map_or(0, |module| module.base_address))
}

/// The run's world; the call is marked as one that rests on it.
fn world_of<'a>(call: &'a mut ApiCall<'_>) -> &'a mut WorldState {
    let records = &mut call.state_mut().run_records;
    if let Some(entry) = records.assist.as_mut().and_then(|a| a.log.last_mut()) {
        entry.world = true;
    }
    records.world.as_mut().expect("checked before the handler")
}

fn encode(text: &str, wide: bool) -> Vec<u8> {
    if wide {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    } else {
        // Nothing here is beyond ASCII but a file's own name.
        text.chars()
            .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
            .collect()
    }
}

fn allocate(engine: &mut GuestEngine, state: &mut WinEnvState, size: u64) -> Result<u64> {
    let at = state.heap.allocate(engine, size, false)?;
    at.ok_or_else(|| EmulatorError::HookError("the simulated world's heap is full".into()))
}

/// `text` in memory of its own.
fn place(engine: &mut GuestEngine, state: &mut WinEnvState, text: &str, wide: bool) -> Result<u64> {
    let bytes = encode(text, wide);
    let at = allocate(engine, state, bytes.len() as u64)?;
    probe_work::write(engine, at, &bytes)?;
    Ok(at)
}

/// The program's path.
fn program(state: &WinEnvState) -> String {
    let name = state.modules.first().map_or("", |m| m.name.as_str());
    let file = name.rsplit(['\\', '/']).next().unwrap_or_default();
    format!("C:\\{file}")
}

/// `LPWSTR GetCommandLineW(void)`: the program's path in quotes, the same
/// pointer every time.
fn command_line(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    if let Some(at) = world_of(call).command_line[usize::from(wide)] {
        return Ok(at);
    }
    let (engine, state) = call.split();
    let text = format!("\"{}\"\0", program(state));
    let at = place(engine, state, &text, wide)?;
    world_of(call).command_line[usize::from(wide)] = Some(at);
    Ok(at)
}

/// `void GetStartupInfoW(LPSTARTUPINFOW)`.
fn startup_info(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let info = call.arg(0)?;
    let standard = world_of(call).standard;
    let (engine, state) = call.split();
    let title = format!("{}\0", program(state));
    let desktop = place(engine, state, &format!("{DESKTOP}\0"), wide)?;
    let title = place(engine, state, &title, wide)?;
    let mut record = Record::new(&state.teb_layout);
    let size = if record.width == 4 { 68 } else { 104 };
    record.numbers(&[size]);
    record.pointers(&[0, desktop, title]);
    // Place, size, character cells, colours; the flags; how to show the window.
    record.numbers(&[0, 0, 0, 0, 0, 0, 0, STARTF_USESTDHANDLES, 0]);
    record.pointers(&[0]);
    record.pointers(&standard);
    probe_work::write(call.engine(), info, &record.bytes)?;
    Ok(0)
}

/// `LPWCH GetEnvironmentStringsW(void)`.
fn environment_strings(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    let (engine, state) = call.split();
    place(engine, state, &environment_block(), true)
}

fn environment_block() -> String {
    let mut text: String = ENVIRONMENT
        .iter()
        .map(|(name, value)| format!("{name}={value}\0"))
        .collect();
    text.push('\0');
    text
}

/// `BOOL FreeEnvironmentStringsW(LPWCH)`.
fn free_environment_strings(call: &mut ApiCall<'_>) -> Result<u64> {
    let at = call.arg(0)?;
    Ok(u64::from(call.state_mut().heap.free(at)))
}

/// `DWORD GetEnvironmentVariableW(LPCWSTR, LPWSTR, DWORD)`.
fn variable(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    let (name, buffer, size) = (call.arg(0)?, call.arg(1)?, call.arg_u32(2)?);
    let name = if wide {
        call.read_wide_string(name)?
    } else {
        call.read_c_string(name)?
    };
    world_of(call);
    let found = ENVIRONMENT.iter().find(|v| v.0.eq_ignore_ascii_case(&name));
    let Some((_, value)) = found else {
        call.set_last_error(ERROR_ENVVAR_NOT_FOUND)?;
        return Ok(0);
    };
    let length = value.len() as u64;
    if u64::from(size) <= length {
        return Ok(length + 1);
    }
    let bytes = encode(&format!("{value}\0"), wide);
    probe_work::write(call.engine(), buffer, &bytes)?;
    Ok(length)
}

/// Which standard handle a `STD_*_HANDLE` constant names.
fn standard_index(constant: u32) -> Option<usize> {
    [-10i32, -11, -12]
        .iter()
        .position(|&n| n as u32 == constant)
}

/// `HANDLE GetStdHandle(DWORD)`.
fn get_std_handle(call: &mut ApiCall<'_>) -> Result<u64> {
    let index = standard_index(call.arg_u32(0)?);
    match index {
        Some(index) => Ok(world_of(call).standard[index]),
        None => {
            call.set_last_error(ERROR_INVALID_HANDLE)?;
            Ok(u64::MAX)
        }
    }
}

/// `BOOL SetStdHandle(DWORD, HANDLE)`.
fn set_std_handle(call: &mut ApiCall<'_>) -> Result<u64> {
    let (index, handle) = (standard_index(call.arg_u32(0)?), call.arg(1)?);
    let Some(index) = index else {
        call.set_last_error(ERROR_INVALID_HANDLE)?;
        return Ok(0);
    };
    world_of(call).standard[index] = handle;
    Ok(1)
}

/// Which standard stream `handle` is, or `None` when it is nothing to read or
/// write. One from elsewhere ends the run by name.
fn stream(call: &mut ApiCall<'_>, handle: u64) -> Result<Option<usize>> {
    world_of(call);
    let index = STANDARD.iter().position(|&own| own == handle);
    let none = [0, INVALID_HANDLE_VALUE].contains(&handle);
    if index.is_none() && !none && call.state().objects.status(handle) == HandleStatus::Unknown {
        return Err(call.refuse(
            ShimRefusalReason::UnknownObjectHandle,
            format!("{handle:#x} is no handle of this world"),
        ));
    }
    Ok(index)
}

/// What a handle that can be read or written is.
enum Target {
    Stream(usize),
    Disk(u32),
}

/// The one argument 0 is; `None`, and the last error, when it is none.
fn target(call: &mut ApiCall<'_>) -> Result<Option<Target>> {
    let handle = call.arg_handle(0)?;
    if let Some(object) = disk::opened(call, handle) {
        return Ok(Some(Target::Disk(object)));
    }
    let found = stream(call, handle)?.map(Target::Stream);
    if found.is_none() {
        call.set_last_error(ERROR_INVALID_HANDLE)?;
    }
    Ok(found)
}

/// `TRUE` and the count at `to`, or `FALSE` and the last error.
fn moved(call: &mut ApiCall<'_>, to: u64, result: std::result::Result<u64, u32>) -> Result<u64> {
    if to != 0 {
        let count = result.unwrap_or(0) as u32;
        probe_work::write(call.engine(), to, &count.to_le_bytes())?;
    }
    if let Err(code) = result {
        call.set_last_error(code)?;
    }
    Ok(u64::from(result.is_ok()))
}

/// `DWORD GetFileType(HANDLE)`.
fn get_file_type(call: &mut ApiCall<'_>) -> Result<u64> {
    Ok(match target(call)? {
        Some(Target::Stream(_)) => FILE_TYPE_PIPE,
        Some(Target::Disk(_)) => FILE_TYPE_DISK,
        None => 0,
    })
}

/// `BOOL GetConsoleMode(HANDLE, LPDWORD)`: nothing is a console.
fn get_console_mode(call: &mut ApiCall<'_>) -> Result<u64> {
    target(call)?;
    call.set_last_error(ERROR_INVALID_HANDLE)?;
    Ok(0)
}

/// `BOOL FlushFileBuffers(HANDLE)`.
fn flush_file_buffers(call: &mut ApiCall<'_>) -> Result<u64> {
    match target(call)? {
        Some(Target::Disk(object)) if !disk::writable(call, object) => {
            call.set_last_error(ERROR_ACCESS_DENIED)?;
            Ok(0)
        }
        found => Ok(u64::from(found.is_some())),
    }
}

/// `BOOL ReadFile(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED)`: the standard
/// input's other end is closed and nothing is left in it.
fn read_file(call: &mut ApiCall<'_>) -> Result<u64> {
    let (to, size) = (call.arg(1)?, call.arg_u32(2)?);
    let (read, overlapped) = (call.arg(3)?, call.arg(4)?);
    if overlapped != 0 {
        return Err(call.fail("an overlapped read is not modelled"));
    }
    let result = match target(call)? {
        Some(Target::Disk(object)) => disk::read(call, object, to, size.into())?,
        Some(Target::Stream(0)) => Err(ERROR_BROKEN_PIPE),
        Some(Target::Stream(_)) => {
            return Err(call.fail("reading an output stream is not modelled"));
        }
        None => return Ok(0),
    };
    moved(call, read, result)
}

/// `BOOL WriteFile(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED)`. What is
/// written counts against the run's written bytes.
fn write_file(call: &mut ApiCall<'_>) -> Result<u64> {
    let (from, size) = (call.arg(1)?, call.arg_u32(2)?);
    let (written, overlapped) = (call.arg(3)?, call.arg(4)?);
    if overlapped != 0 {
        return Err(call.fail("an overlapped write is not modelled"));
    }
    let index = match target(call)? {
        Some(Target::Disk(object)) => {
            let result = disk::write(call, object, from, size.into())?;
            return moved(call, written, result);
        }
        Some(Target::Stream(0)) => {
            return Err(call.fail("writing the standard input is not modelled"));
        }
        Some(Target::Stream(index)) => index,
        None => return Ok(0),
    };
    let mut bytes = vec![0; 4096];
    let mut done = 0;
    while done < u64::from(size) {
        let chunk = (u64::from(size) - done).min(4096);
        let bytes = &mut bytes[..chunk as usize];
        probe_work::read(call.engine(), from.wrapping_add(done), bytes)?;
        if let Some(work) = &call.state().run_records.work {
            work.check_write(chunk)?;
            work.complete(chunk);
        }
        world_of(call).written[index - 1].extend_from_slice(bytes);
        done += chunk;
    }
    moved(call, written, Ok(done))
}

/// `LONG AppPolicyGetProcessTerminationMethod(HANDLE, AppPolicyProcessTerminationMethod*)`:
/// a desktop program ends with `ExitProcess`.
fn termination_method(call: &mut ApiCall<'_>) -> Result<u64> {
    let policy = call.arg(1)?;
    world_of(call);
    probe_work::write(call.engine(), policy, &[0; 4])?;
    Ok(0)
}

fn end(call: &mut ApiCall<'_>, code: u32) -> Result<u64> {
    world_of(call).exit = Some(code);
    Err(call.fail("the program ended"))
}

/// `void ExitProcess(UINT)`.
fn exit_process(call: &mut ApiCall<'_>) -> Result<u64> {
    let code = call.arg_u32(0)?;
    end(call, code)
}

/// `BOOL TerminateProcess(HANDLE, UINT)`.
fn terminate_process(call: &mut ApiCall<'_>) -> Result<u64> {
    let (process, code) = (call.arg_handle(0)?, call.arg_u32(1)?);
    if process != CURRENT_PROCESS_HANDLE {
        return Err(call.refuse(ShimRefusalReason::ForeignProcess, "another process"));
    }
    end(call, code)
}
