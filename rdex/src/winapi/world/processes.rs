//! Programs that a program starts. Their code does not run: what was asked for is
//! kept, and each one has ended with code 0 as soon as it may run.

use std::collections::BTreeMap;

use remu64::Result;
use remu64::memory::MemoryTrait;

use super::disk::{self, Found, answer};
use super::injection::Memory;
#[cfg(feature = "emulate")]
use super::injection::WorldThread;
use super::tree::{Done, Failure};
use super::{Row, WorldState, encode, grow, modules, program, text, world_of};
use crate::winapi::object::CreateOutcome;
use crate::winapi::record::Record;
use crate::winapi::{ApiCall, CURRENT_PROCESS_HANDLE, ShimAbi, environment, probe_work};

const FILE_NOT_FOUND: u32 = 2;
const ACCESS_DENIED: u32 = 5;
const INVALID_HANDLE: u32 = 6;
const NO_MORE_FILES: u32 = 18;
const INVALID_PARAMETER: u32 = 87;
const BAD_EXE_FORMAT: u32 = 193;
const DIRECTORY: u32 = 267;

const STILL_ACTIVE: u32 = 259;
const CREATE_SUSPENDED: u32 = 4;
/// `SEE_MASK_INVOKEIDLIST`, `SEE_MASK_NOCLOSEPROCESS`.
const SHELL_BY_ITEM: u32 = 0xC;
const SHELL_GIVES_PROCESS: u32 = 0x40;
const SNAP_PROCESS: u32 = 2;
/// With and without those of 32 bits.
const SNAP_MODULE: u32 = 8;
const SNAP_MODULE_32: u32 = 0x10;
/// What `ShellExecute` answers when it worked.
const SHELL_WORKED: u64 = 42;

const FIRST_ID: u32 = 7000;

/// What else runs on the machine, and who started it.
const RUNNING: &[(u32, u32, &str)] = &[
    (0, 0, "[System Process]"),
    (4, 0, "System"),
    (412, 4, "smss.exe"),
    (556, 548, "csrss.exe"),
    (632, 548, "wininit.exe"),
    (640, 624, "csrss.exe"),
    (724, 624, "winlogon.exe"),
    (772, 632, "services.exe"),
    (792, 632, "lsass.exe"),
    (916, 772, "svchost.exe"),
    (1012, 772, "svchost.exe"),
    (1180, 724, "dwm.exe"),
    (1416, 772, "svchost.exe"),
    (2212, 772, "spoolsv.exe"),
    (EXPLORER, 4012, "explorer.exe"),
    (4520, 916, "RuntimeBroker.exe"),
];
const EXPLORER: u32 = 4040;

/// A program that a run started, or asked Windows to open.
#[cfg(feature = "emulate")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldProcess {
    /// The program's path, or the address or document to open.
    pub path: String,
    /// Its whole command line, or the parameters given to open it with.
    pub command: String,
    /// The folder it started in.
    pub folder: String,
    /// It was started suspended and never resumed.
    pub suspended: bool,
    /// It ran before, and was opened.
    pub ran_before: bool,
    /// What the program wrote to its memory, by address; memory it gave back is first.
    pub written: Vec<(u64, Vec<u8>)>,
    /// The code that the program started in it. It did not run.
    pub threads: Vec<WorldThread>,
}

#[derive(Clone)]
#[cfg_attr(
    not(feature = "emulate"),
    expect(dead_code, reason = "read by the run's result (feature emulate)")
)]
struct Process {
    id: u32,
    ran_before: bool,
    memory: Option<Memory>,
    path: String,
    command: String,
    folder: String,
    suspended: u32,
    exit: Option<u32>,
}

/// What a handle of this module names.
#[derive(Clone)]
pub(super) enum Object {
    Process(usize),
    Thread(usize),
    /// A thread that the program started in it.
    Remote(usize),
    /// A list of processes, and the next one to tell of.
    List(Vec<(u32, u32, String)>, usize),
    /// The same for the program's modules.
    Modules(Vec<(String, u64, u64)>, usize),
}

#[derive(Clone, Default)]
pub(super) struct Processes {
    all: Vec<Process>,
    objects: BTreeMap<u32, Object>,
}

impl Processes {
    pub fn closed(&mut self, object: u32) {
        self.objects.remove(&object);
    }

    #[cfg(feature = "emulate")]
    pub fn put(&mut self, n: usize, base: u64, bytes: &[u8]) {
        if let Some(memory) = &mut self.all[n].memory {
            memory.put(base, bytes);
        }
    }

    #[cfg(feature = "emulate")]
    pub fn named(self) -> Vec<WorldProcess> {
        let all = self.all.into_iter().map(|process| {
            let (written, threads) = process.memory.map(Memory::told).unwrap_or_default();
            WorldProcess {
                path: process.path,
                command: process.command,
                folder: process.folder,
                suspended: process.suspended != 0 && process.exit.is_none(),
                ran_before: process.ran_before,
                written,
                threads,
            }
        });
        all.collect()
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or_default()
}

/// Where the program at `path` is.
fn program_at(call: &mut ApiCall<'_>, path: &str) -> Done<String> {
    match disk::file_at(call, path)? {
        Found::Data(full, start) => {
            let lower = full.to_ascii_lowercase();
            if start == *b"MZ" || lower.ends_with(".bat") || lower.ends_with(".cmd") {
                return Ok(full);
            }
            Err(Failure::Code(BAD_EXE_FORMAT))
        }
        Found::Folder(_) => Err(Failure::Code(ACCESS_DENIED)),
        Found::Missing => Err(Failure::Code(FILE_NOT_FOUND)),
    }
}

/// Where Windows looks for programs: beside this one, in the current folder, and in its
/// own folders.
pub(super) const PLACES: [&str; 6] = [
    r"C:\",
    "",
    r"C:\Windows\System32\",
    r"C:\Windows\",
    r"C:\Windows\System32\wbem\",
    r"C:\Windows\System32\WindowsPowerShell\v1.0\",
];

/// Look for `name` where Windows does: beside the program, in the current folder, and
/// in its own folders.
fn search(call: &mut ApiCall<'_>, name: &str) -> Done<String> {
    let mut name = name.to_string();
    if !file_name(&name).contains('.') {
        name.push_str(".exe");
    }
    let folders: &[&str] = match name.contains(['\\', '/', ':']) {
        true => &[""],
        false => &PLACES,
    };
    for folder in folders {
        match program_at(call, &format!("{folder}{name}")) {
            Err(Failure::Code(FILE_NOT_FOUND | ACCESS_DENIED)) => {}
            found => return found,
        }
    }
    Err(Failure::Code(FILE_NOT_FOUND))
}

/// The program a command line starts. Without quotes, it may have spaces in it.
fn program_of(call: &mut ApiCall<'_>, line: &str) -> Done<String> {
    if let Some(quoted) = line.strip_prefix('"') {
        return search(call, quoted.split('"').next().unwrap_or_default());
    }
    if line.is_empty() || line.starts_with([' ', '\t']) {
        return Err(Failure::Code(INVALID_PARAMETER));
    }
    let spaces = line.match_indices([' ', '\t']).map(|(at, _)| at);
    for end in spaces.chain([line.len()]) {
        match search(call, &line[..end]) {
            Err(Failure::Code(FILE_NOT_FOUND)) => {}
            found => return found,
        }
    }
    Err(Failure::Code(FILE_NOT_FOUND))
}

/// The text at argument `index`, or `None` for a null pointer.
fn maybe(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Result<Option<String>> {
    Ok(match call.arg(index)? {
        0 => None,
        _ => Some(text(call, index, wide)?),
    })
}

/// Keep what was started: its number.
fn keep(
    call: &mut ApiCall<'_>,
    path: String,
    command: String,
    folder: Option<String>,
    flags: u32,
) -> Done<usize> {
    let folder = match folder {
        None => disk::current_folder(call),
        Some(folder) => match disk::file_at(call, &folder)? {
            Found::Folder(full) => full,
            _ => return Err(Failure::Code(DIRECTORY)),
        },
    };
    grow(call, (path.len() + command.len() + folder.len()) as u64)?;
    let suspended = u32::from(flags & CREATE_SUSPENDED != 0);
    let all = &mut world_of(call).processes.all;
    all.push(Process {
        id: FIRST_ID + 8 * all.len() as u32,
        ran_before: false,
        memory: None,
        path,
        command,
        folder,
        suspended,
        exit: (suspended == 0).then_some(0),
    });
    Ok(all.len() - 1)
}

/// The process that `handle` names, if it is another.
pub(in crate::winapi) fn process_of(call: &mut ApiCall<'_>, handle: u64) -> Option<usize> {
    match object(call, handle)? {
        Object::Process(number) => Some(*number),
        _ => None,
    }
}

/// The process whose first thread `handle` names.
pub(super) fn thread_of(call: &mut ApiCall<'_>, handle: u64) -> Option<usize> {
    match object(call, handle)? {
        Object::Thread(number) => Some(*number),
        _ => None,
    }
}

pub(super) fn memory(world: &mut WorldState, number: usize, width: u64) -> &mut Memory {
    let memory = &mut world.processes.all[number].memory;
    memory.get_or_insert_with(|| Memory::new(width))
}

/// Say what the handle's object `id` is.
pub(super) fn name(call: &mut ApiCall<'_>, id: u32, object: Object) {
    world_of(call).processes.objects.insert(id, object);
}

/// A handle to a new object, which is signalled when process `number` has ended.
fn handle_to(call: &mut ApiCall<'_>, number: usize, object: Object) -> Result<u64> {
    let ended = world_of(call).processes.all[number].exit.is_some();
    let objects = &mut call.state_mut().objects;
    let CreateOutcome::Created(handle) = objects.create_event(true, ended, None) else {
        return Err(call.fail("there is no room for a handle"));
    };
    let id = objects.id_of(handle).expect("just made");
    world_of(call).processes.objects.insert(id, object);
    Ok(handle)
}

/// `BOOL CreateProcess(LPCTSTR program, LPTSTR line, …, BOOL, DWORD flags, LPVOID,
/// LPCTSTR folder, LPSTARTUPINFO, LPPROCESS_INFORMATION)`.
fn create(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let (program, line) = (maybe(call, 0, wide)?, maybe(call, 1, wide)?);
        let (flags, folder, to) = (call.arg_u32(5)?, maybe(call, 7, wide)?, call.arg(9)?);
        let line = line.or(program.clone()).unwrap_or_default();
        let path = match program {
            Some(program) => program_at(call, &program)?,
            None => program_of(call, &line)?,
        };
        let number = keep(call, path, line, folder, flags)?;
        let process = handle_to(call, number, Object::Process(number))?;
        let thread = handle_to(call, number, Object::Thread(number))?;
        let mut record = Record::new(&call.teb_layout());
        record.pointers(&[process, thread]);
        let id = world_of(call).processes.all[number].id;
        record.numbers(&[id, id + 4]);
        probe_work::write(call.engine(), to, &record.bytes)?;
        Ok(1)
    })
}

/// Start what a command line says, and say its id.
pub(super) fn start(call: &mut ApiCall<'_>, line: &str) -> Done<u32> {
    let path = program_of(call, line)?;
    let number = keep(call, path, line.into(), None, 0)?;
    Ok(world_of(call).processes.all[number].id)
}

/// `UINT WinExec(LPCSTR, UINT)`: an error's code is its answer.
fn exec(call: &mut ApiCall<'_>) -> Result<u64> {
    let line = text(call, 0, false)?;
    world_of(call);
    match program_of(call, &line).and_then(|path| keep(call, path, line, None, 0)) {
        Ok(_) => Ok(33),
        Err(Failure::Code(BAD_EXE_FORMAT)) => Ok(11),
        Err(Failure::Code(error)) => Ok(error.into()),
        Err(Failure::Stop(error)) => Err(error),
    }
}

/// `HINSTANCE ShellExecute(HWND, LPCTSTR verb, LPCTSTR file, LPCTSTR parameters, LPCTSTR
/// folder, INT)`: open a program, a document or an address, as a click on it does.
fn shell(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, FILE_NOT_FOUND.into(), |call| {
        let file = maybe(call, 2, wide)?;
        let parameters = maybe(call, 3, wide)?;
        let folder = maybe(call, 4, wide)?;
        launch(call, file, parameters, folder)?;
        Ok(SHELL_WORKED)
    })
}

/// `BOOL ShellExecuteEx(LPSHELLEXECUTEINFO)`.
fn shell_ex(call: &mut ApiCall<'_>, wide: bool) -> Result<u64> {
    answer(call, 0, |call| {
        let own = call.arg(0)?;
        let width = call.teb_layout().pointer_bytes();
        let flags = call.read_u32(own + 4)?;
        // After the size and the flags: a window, the verb, and these three.
        let mut texts = [None, None, None];
        for (n, text) in (2..).zip(&mut texts) {
            let at = call.read_pointer(own + 8 + n * width)?;
            if at != 0 {
                *text = Some(super::text_at(call, at, wide)?);
            }
        }
        let [file, parameters, folder] = texts;
        if file.is_none() || flags & SHELL_BY_ITEM == SHELL_BY_ITEM {
            return Err(call
                .fail("opening an item of the shell is not modelled")
                .into());
        }
        // Then how it is shown, the answer, four others and an icon.
        let (instance, process) = (own + 8 + 6 * width, own + 8 + 12 * width);
        match launch(call, file, parameters, folder) {
            Ok(number) => {
                call.write_pointer(instance, SHELL_WORKED)?;
                let handle = match flags & SHELL_GIVES_PROCESS {
                    0 => 0,
                    _ => handle_to(call, number, Object::Process(number))?,
                };
                call.write_pointer(process, handle)?;
                Ok(1)
            }
            Err(Failure::Code(code)) => {
                call.write_pointer(instance, code.into())?;
                Err(Failure::Code(code))
            }
            Err(error) => Err(error),
        }
    })
}

/// Open `file` as a click on it does.
fn launch(
    call: &mut ApiCall<'_>,
    file: Option<String>,
    parameters: Option<String>,
    folder: Option<String>,
) -> Done<usize> {
    let file = file.unwrap_or_default();
    let path = match file.contains("://") {
        true => file,
        false => match search(call, &file) {
            Err(Failure::Code(_)) => match disk::file_at(call, &file)? {
                Found::Missing => return Err(Failure::Code(FILE_NOT_FOUND)),
                Found::Folder(full) | Found::Data(full, _) => full,
            },
            found => found?,
        },
    };
    keep(call, path, parameters.unwrap_or_default(), folder, 0)
}

fn object<'a>(call: &'a mut ApiCall<'_>, handle: u64) -> Option<&'a mut Object> {
    let id = call.state().objects.id_of(handle)?;
    let world = call.state_mut().run_records.world.as_mut()?;
    world.processes.objects.get_mut(&id)
}

/// The id of another process, or of its thread, and the code it ended with or has.
pub(in crate::winapi) fn facts(
    call: &mut ApiCall<'_>,
    handle: u64,
    thread: bool,
) -> Option<(u64, u32)> {
    let (number, more) = match object(call, handle)? {
        Object::Process(number) if !thread => (*number, 0),
        Object::Thread(number) if thread => (*number, 4),
        // It has ended, and nobody knows with what.
        Object::Remote(number) if thread => {
            let number = *number;
            return Some((u64::from(world_of(call).processes.all[number].id) + 6, 0));
        }
        _ => return None,
    };
    let process = &world_of(call).processes.all[number];
    let code = process.exit.unwrap_or(STILL_ACTIVE);
    Some(((process.id + more).into(), code))
}

fn end(call: &mut ApiCall<'_>, number: usize, code: u32) {
    let processes = &mut world_of(call).processes;
    processes.all[number].exit = Some(code);
    let own = processes.objects.iter().filter(
        |(_, object)| matches!(object, Object::Process(n) | Object::Thread(n) if *n == number),
    );
    for id in Vec::from_iter(own.map(|(id, _)| *id)) {
        call.state_mut().objects.signal(id);
    }
}

/// End another process; `None` when `handle` names none.
pub(super) fn terminate(call: &mut ApiCall<'_>, handle: u64, code: u32) -> Result<Option<u64>> {
    let Some(Object::Process(number)) = object(call, handle) else {
        return Ok(None);
    };
    let number = *number;
    if world_of(call).processes.all[number].exit.is_some() {
        call.set_last_error(ACCESS_DENIED)?;
        return Ok(Some(0));
    }
    end(call, number, code);
    Ok(Some(1))
}

/// Suspend or resume another process's thread; `None` when `handle` names none.
pub(in crate::winapi) fn suspend(call: &mut ApiCall<'_>, handle: u64, more: bool) -> Option<u32> {
    let Some(Object::Thread(number)) = object(call, handle) else {
        return None;
    };
    let number = *number;
    let process = &mut world_of(call).processes.all[number];
    let before = process.suspended;
    process.suspended = match more {
        true => before + 1,
        false => before.saturating_sub(1),
    };
    if process.suspended == 0 && process.exit.is_none() {
        end(call, number, 0);
    }
    Some(before)
}

/// `HANDLE OpenProcess(DWORD, BOOL, DWORD id)`. The program itself is the pseudo-handle.
fn open_process(call: &mut ApiCall<'_>) -> Result<u64> {
    let id = call.arg_u32(2)?;
    open(call, id)
}

pub(in crate::winapi) fn open(call: &mut ApiCall<'_>, id: u32) -> Result<u64> {
    world_of(call);
    if u64::from(id) == environment::get_current_process_id(call)? {
        return Ok(CURRENT_PROCESS_HANDLE);
    }
    let mut all = world_of(call).processes.all.iter();
    if let Some(number) = all.position(|process| process.id == id) {
        return handle_to(call, number, Object::Process(number));
    }
    if id == EXPLORER {
        // The only one of the user's own.
        let path = r"C:\Windows\explorer.exe".to_string();
        let all = &mut world_of(call).processes.all;
        all.push(Process {
            id,
            ran_before: true,
            memory: None,
            command: path.clone(),
            path,
            folder: r"C:\Windows\system32".into(),
            suspended: 0,
            exit: None,
        });
        let number = all.len() - 1;
        return handle_to(call, number, Object::Process(number));
    }
    let runs = RUNNING.iter().any(|(known, ..)| *known == id && id != 0);
    let error = if runs {
        ACCESS_DENIED
    } else {
        INVALID_PARAMETER
    };
    call.set_last_error(error)?;
    Ok(0)
}

/// The id, the parent's id and the name of every process that runs.
pub(super) fn running(call: &mut ApiCall<'_>) -> Result<Vec<(u32, u32, String)>> {
    let id = environment::get_current_process_id(call)? as u32;
    let program = program(call.state());
    let known = RUNNING.iter();
    let known = known.map(|(id, parent, name)| (*id, *parent, name.to_string()));
    let mut list = Vec::from_iter(known);
    list.push((id, EXPLORER, file_name(&program).into()));
    for process in &world_of(call).processes.all {
        match process.exit {
            None if !process.ran_before => {
                list.push((process.id, id, file_name(&process.path).into()));
            }
            Some(_) => list.retain(|(known, ..)| *known != process.id),
            None => {}
        }
    }
    Ok(list)
}

/// `HANDLE CreateToolhelp32Snapshot(DWORD what, DWORD process)`.
fn snapshot(call: &mut ApiCall<'_>) -> Result<u64> {
    let what = call.arg_u32(0)?;
    let list = match what & 0xFFFF {
        SNAP_PROCESS => Object::List(running(call)?, 0),
        wanted if wanted & !SNAP_MODULE_32 == SNAP_MODULE => {
            let process = call.arg_u32(1)?;
            if ![0, environment::get_current_process_id(call)? as u32].contains(&process) {
                return Err(call.fail("the modules of other processes are not modelled"));
            }
            Object::Modules(modules::all(call), 0)
        }
        _ => return Err(call.fail(format!("a list of {what:#x} is not modelled"))),
    };
    let made = call.state_mut().objects.issue_foreign("Snapshot");
    let Some((handle, object)) = made else {
        return Err(call.fail("there is no room for its handle"));
    };
    let objects = &mut world_of(call).processes.objects;
    objects.insert(object, list);
    Ok(handle)
}

/// `BOOL Module32First(HANDLE, LPMODULEENTRY32)`, and `Module32Next`.
fn next_module(call: &mut ApiCall<'_>, first: bool, wide: bool) -> Result<u64> {
    let (handle, to) = (call.arg_handle(0)?, call.arg(1)?);
    world_of(call);
    let Some(Object::Modules(list, at)) = object(call, handle) else {
        call.set_last_error(INVALID_HANDLE)?;
        return Ok(0);
    };
    *at = if first { 1 } else { *at + 1 };
    let module = list.get(*at - 1).cloned();
    modules::next(call, module, to, wide)
}

/// `BOOL Process32First(HANDLE, LPPROCESSENTRY32)`, and `Process32Next`.
fn next(call: &mut ApiCall<'_>, first: bool, wide: bool) -> Result<u64> {
    let (handle, to) = (call.arg_handle(0)?, call.arg(1)?);
    world_of(call);
    let Some(Object::List(list, at)) = object(call, handle) else {
        call.set_last_error(INVALID_HANDLE)?;
        return Ok(0);
    };
    if first {
        *at = 0;
    }
    let Some((id, parent, name)) = list.get(*at).cloned() else {
        call.set_last_error(NO_MORE_FILES)?;
        return Ok(0);
    };
    *at += 1;
    let size = call.engine().memory.read_u32(to)?;
    let mut record = Record::new(&call.teb_layout());
    record.numbers(&[size, 0, id]);
    record.pointers(&[0]);
    record.numbers(&[0, 1, parent, 8, 0]);
    record.bytes.extend(encode(&format!("{name}\0"), wide));
    if (size as usize) < record.bytes.len() {
        // `ERROR_BAD_LENGTH`.
        call.set_last_error(24)?;
        return Ok(0);
    }
    probe_work::write(call.engine(), to, &record.bytes)?;
    Ok(1)
}

pub(super) const ROWS: &[Row] = &[
    ("CreateProcessA", ShimAbi::stdcall(10), |call| {
        create(call, false)
    }),
    ("CreateProcessW", ShimAbi::stdcall(10), |call| {
        create(call, true)
    }),
    ("WinExec", ShimAbi::stdcall(2), exec),
    ("ShellExecuteExA", ShimAbi::stdcall(1), |call| {
        shell_ex(call, false)
    }),
    ("ShellExecuteExW", ShimAbi::stdcall(1), |call| {
        shell_ex(call, true)
    }),
    ("ShellExecuteA", ShimAbi::stdcall(6), |call| {
        shell(call, false)
    }),
    ("ShellExecuteW", ShimAbi::stdcall(6), |call| {
        shell(call, true)
    }),
    ("OpenProcess", ShimAbi::stdcall(3), open_process),
    ("CreateToolhelp32Snapshot", ShimAbi::stdcall(2), snapshot),
    ("Module32First", ShimAbi::stdcall(2), |call| {
        next_module(call, true, false)
    }),
    ("Module32FirstW", ShimAbi::stdcall(2), |call| {
        next_module(call, true, true)
    }),
    ("Module32Next", ShimAbi::stdcall(2), |call| {
        next_module(call, false, false)
    }),
    ("Module32NextW", ShimAbi::stdcall(2), |call| {
        next_module(call, false, true)
    }),
    ("Process32First", ShimAbi::stdcall(2), |call| {
        next(call, true, false)
    }),
    ("Process32FirstW", ShimAbi::stdcall(2), |call| {
        next(call, true, true)
    }),
    ("Process32Next", ShimAbi::stdcall(2), |call| {
        next(call, false, false)
    }),
    ("Process32NextW", ShimAbi::stdcall(2), |call| {
        next(call, false, true)
    }),
];
