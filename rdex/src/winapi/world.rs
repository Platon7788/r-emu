//! What a program finds around it: its command line, its environment, the
//! system's modules, its standard handles, and a way to end.
//!
//! All of it is made up and nothing reaches this machine. It answers only a run
//! that asked for it ([`WorldState`]); without one these APIs are not modelled.
//! Every call that read one of these values is marked in the run's result.

use remu64::{EmulatorError, Result};

use super::dates;
use super::object::{HandleStatus, INVALID_HANDLE_VALUE};
use super::{
    ApiCall, CURRENT_PROCESS_HANDLE, ShimAbi, ShimRefusalReason, WinEnvState, probe_work,
    record::Record,
};
use crate::syscall::GuestEngine;

/// The functions with a narrow and a wide form.
macro_rules! pairs {
    ($($narrow:literal $wide:literal $arguments:literal $handler:expr;)*) => {
        &[$(
            ($narrow, ShimAbi::stdcall($arguments), |call| $handler(call, false)),
            ($wide, ShimAbi::stdcall($arguments), |call| $handler(call, true)),
        )*]
    };
}
pub(super) use pairs;

mod addresses;
mod atoms;
mod attributes;
pub(super) mod back_calls;
mod clipboard;
mod com;
pub(super) mod crypto;
pub(super) mod descriptors;
pub(super) mod desktop;
mod disk;
mod drives;
mod environment;
pub(super) mod file_versions;
mod hooks;
mod http;
pub(super) mod injection;
mod jobs;
mod keyboard;
pub(super) mod languages;
#[cfg(feature = "emulate")]
mod libraries;
mod machine;
mod messages;
mod modules;
pub(super) mod network;
mod pipes;
mod ports;
pub(super) mod processes;
mod processors;
mod questions;
#[cfg_attr(
    not(feature = "emulate"),
    expect(
        dead_code,
        reason = "only a run with a world makes one (feature emulate)"
    )
)]
mod registry;
mod security;
mod services;
pub(super) mod shell;
pub(super) mod sids;
#[cfg(feature = "emulate")]
mod system;
mod transfers;
mod tree;
mod ui_languages;
mod versions;
mod web;
pub(in crate::winapi) mod windows;

use disk::Disk;
use environment::Variables;
use processes::Processes;
use registry::Registry;
use security::Security;

use super::threads::{self, Threads};
use http::Http;
use jobs::Jobs;
use network::Network;
use pipes::Pipes;
#[cfg(feature = "emulate")]
pub(crate) use processors::tell_stack;
use tree::Failure;

#[cfg(feature = "emulate")]
use crate::pe_image::TlsDirectory;
#[cfg(feature = "emulate")]
use crate::pe_imports::PeImport;
#[cfg(feature = "emulate")]
pub use disk::WorldFile;
#[cfg(feature = "emulate")]
pub use injection::WorldThread;
#[cfg(feature = "emulate")]
pub(crate) use libraries::{Beginning, run};
#[cfg(feature = "emulate")]
pub use network::WorldConnection;
#[cfg(feature = "emulate")]
pub use processes::WorldProcess;
#[cfg(feature = "emulate")]
pub use registry::{RegistryValue, WorldRegistry};
use std::collections::BTreeMap;
use std::sync::Arc;

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BROKEN_PIPE: u32 = 109;
const STATUS_END_OF_FILE: u32 = 0xC000_0011;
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

#[cfg(feature = "emulate")]
/// A simulated machine around the program, the same in every run: a command
/// line without arguments, an environment, the system's modules, and standard
/// handles that are pipes with nothing to read.
///
/// With one, a whole program can run from its entry point. Every call whose
/// answer rests on it is marked `CallModel::World`. Its drive `C:` has the folders of a
/// new machine and the files given to it; its registry has a few keys every
/// machine has and the values given to it. Its network is the program itself, and the
/// servers given to it.
/// `GetProcAddress` gives an address for every name, real or not.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct World {
    /// The files on it: full paths on `C:`, and what is in them.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Values its registry has beside a new machine's.
    pub registry: Vec<RegistryValue>,
    /// Libraries whose own code runs, by file name. Without them, only the
    /// functions rdex models can be called.
    pub libraries: BTreeMap<String, Vec<u8>>,
    /// Windows' own libraries, by file name: see [`with_system_library`](Self::with_system_library).
    pub system: BTreeMap<String, Vec<u8>>,
    /// Servers it can reach, as `name:port` or `name:port/page`, and what each one sends. Without any, it
    /// has no network.
    pub servers: BTreeMap<String, Vec<u8>>,
    /// The text on its clipboard.
    pub clipboard: Option<String>,
}

/// Where a library given to a [`World`] was in memory.
#[cfg(feature = "emulate")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldLibrary {
    /// Its file name, in lower case.
    pub name: String,
    /// Its first address.
    pub base: u64,
    /// Its size in memory.
    pub size: u64,
    /// Its start function, which ran before the program's code.
    pub entry: Option<u64>,
}

#[cfg(feature = "emulate")]
impl World {
    /// Add a file at `path`, such as `C:\Users\User\Desktop\a.txt`.
    pub fn with_file(mut self, path: impl Into<String>, bytes: impl Into<Vec<u8>>) -> Self {
        self.files.insert(path.into(), bytes.into());
        self
    }

    /// Add a library by its file name, such as `ucrtbase.dll`, and what is in the
    /// file. Most programs need that one and `vcruntime140.dll`.
    pub fn with_library(mut self, name: impl Into<String>, file: impl Into<Vec<u8>>) -> Self {
        self.libraries.insert(name.into(), file.into());
        self
    }

    /// Add one of Windows' own libraries by its file name, such as `kernel32.dll`, and
    /// what is in the file. The program finds it in memory as on Windows, and rdex
    /// answers the calls of its functions: its code does not run.
    ///
    /// Packed programs and shellcode look for functions through the loader's lists,
    /// and read these libraries. They need `ntdll.dll`, `kernel32.dll` and
    /// `KernelBase.dll` of the program's own width. Without any, reading the lists
    /// ends the run by name.
    pub fn with_system_library(
        mut self,
        name: impl Into<String>,
        file: impl Into<Vec<u8>>,
    ) -> Self {
        self.system.insert(name.into(), file.into());
        self
    }

    /// Add a server to the network, such as `example.com:80`, and all it sends to
    /// whoever connects; or a page of one, such as `example.com:80/index.html`, with
    /// its headers: `HTTP/1.1 200 OK` and so on. One of `https` (443) sends the same.
    pub fn with_server(mut self, place: impl Into<String>, sends: impl Into<Vec<u8>>) -> Self {
        self.servers.insert(place.into(), sends.into());
        self
    }

    /// Put a text on the clipboard.
    pub fn with_clipboard(mut self, text: impl Into<String>) -> Self {
        self.clipboard = Some(text.into());
        self
    }

    /// Add a text to the registry: `name` of the key at the full path `key`, such
    /// as `HKEY_CURRENT_USER\Software\Example`.
    pub fn with_registry_text(
        self,
        key: impl Into<String>,
        name: impl Into<String>,
        text: &str,
    ) -> Self {
        self.with_registry_value(key, name, 1, encode(&format!("{text}\0"), true))
    }

    /// Add a value of any type to the registry; 4 is a `REG_DWORD`.
    pub fn with_registry_value(
        mut self,
        key: impl Into<String>,
        name: impl Into<String>,
        kind: u32,
        data: impl Into<Vec<u8>>,
    ) -> Self {
        self.registry.push(RegistryValue {
            key: key.into(),
            name: name.into(),
            kind,
            data: data.into(),
        });
        self
    }
}

/// What a run's world holds.
#[derive(Clone)]
pub(crate) struct WorldState {
    modules: u64,
    /// The command line in guest memory, narrow and wide, once it was asked for.
    command_line: [Option<u64>; 2],
    standard: [u64; 3],
    /// What the program wrote to its output and to its error stream.
    pub written: [Vec<u8>; 2],
    variables: Variables,
    disk: Disk,
    registry: Registry,
    processes: Processes,
    jobs: Jobs,
    pipes: Pipes,
    ports: ports::Ports,
    ui_languages: ui_languages::Wanted,
    network: Network,
    http: Http,
    security: Security,
    #[cfg(feature = "emulate")]
    libraries: Vec<WorldLibrary>,
    #[cfg(feature = "emulate")]
    pub system: system::System,
    /// Where each library's exports are, by its first address.
    exports: Arc<BTreeMap<u64, BTreeMap<String, u64>>>,
    /// The code it ended with.
    pub exit: Option<u32>,
    /// What it asked to call on Ctrl+C, which nobody presses.
    interrupts: Vec<u64>,
    /// How many random numbers it took.
    random: u64,
    /// What `SetErrorMode` and `SetThreadStackGuarantee` were given.
    error_mode: u32,
    priority: u32,
    priority_class: u32,
    stack_guarantee: u32,
    /// What to call when the program starts and ends, by the module it is in.
    #[cfg(feature = "emulate")]
    pub callbacks: BTreeMap<u64, Vec<u64>>,
    pub threads: Threads,
    apartments: com::Apartments,
    atoms: atoms::Atoms,
    services: services::Services,
    windows: windows::Windows,
    clipboard: clipboard::Clipboard,
    hooks: hooks::Hooks,
    pub back_calls: back_calls::BackCalls,
    /// Whether the libraries are told of it: `TerminateProcess` does not.
    ends_libraries: bool,
}

impl WorldState {
    /// What the given libraries export: the library, the name and the address.
    #[cfg(feature = "emulate")]
    pub fn exports(&self) -> impl Iterator<Item = (&str, &str, u64)> {
        let own = self.libraries.iter().flat_map(|library| {
            let own = self.exports.get(&library.base).into_iter().flatten();
            own.map(|(name, at)| (&*library.name, &**name, *at))
        });
        own.chain(self.system.functions())
    }

    /// The program ends by itself, and not by a call.
    pub fn end_with(&mut self, code: u32) {
        (self.exit, self.ends_libraries) = (Some(code), true);
    }

    /// The last handle to an object was closed.
    pub fn closed(&mut self, object: u32) {
        let unlocked = self.disk.unlocked(object);
        self.disk.closed(object);
        self.registry.closed(object);
        self.services.closed(object);
        self.processes.closed(object);
        self.jobs.closed(object);
        if self.pipes.closed(object) | self.ports.closed(object) | unlocked {
            self.threads.wake(pipes::WAITING, true);
        }
        self.network.closed(object);
        self.http.closed(object);
        self.security.closed(object);
    }

    /// What is left of it when the run is over.
    #[cfg(feature = "emulate")]
    pub fn finish(
        mut self,
        memory: &remu64::memory::CowMemory<crate::process_trait::VmMemory>,
    ) -> Left {
        self.disk
            .settle(|at, bytes| super::probe_trail::read_any(memory, at, bytes));
        for (n, base, bytes) in self.disk.given() {
            self.processes.put(n, base, bytes);
        }
        Left {
            written: self.written,
            files: self.disk.named(),
            registry: self.registry.named(),
            processes: self.processes.named(),
            connections: self.network.named(),
            clipboard: self.clipboard.left(),
            libraries: self.libraries,
        }
    }
}

/// What a run leaves behind in its world.
#[cfg(feature = "emulate")]
pub struct Left {
    /// What it wrote out, and its errors.
    pub written: [Vec<u8>; 2],
    pub files: Vec<WorldFile>,
    pub registry: Vec<WorldRegistry>,
    pub processes: Vec<WorldProcess>,
    pub connections: Vec<WorldConnection>,
    pub clipboard: Option<String>,
    pub libraries: Vec<WorldLibrary>,
}

pub(super) type Handler = fn(&mut ApiCall<'_>) -> Result<u64>;
pub(super) type Row = (&'static str, ShimAbi, Handler);

/// The APIs only a world answers.
pub(super) fn handlers() -> impl Iterator<Item = &'static Row> {
    let more = [
        dates::LOCAL,
        disk::ROWS,
        disk::PAIRS,
        disk::by_handle::ROWS,
        disk::native::ROWS,
        disk::by_handle::PAIRS,
        disk::mapped::ROWS,
        disk::mapped::PAIRS,
        disk::names::PAIRS,
        disk::settings::PAIRS,
        disk::locks::ROWS,
        processors::ROWS,
        ui_languages::ROWS,
        jobs::ROWS,
        pipes::ROWS,
        transfers::ROWS,
        attributes::ROWS,
        keyboard::ROWS,
        keyboard::PAIRS,
        clipboard::ROWS,
        hooks::ROWS,
        hooks::PAIRS,
        services::ROWS,
        services::PAIRS,
        disk::links::ROWS,
        disk::links::PAIRS,
        ports::ROWS,
        super::threads::pool::ROWS,
        super::threads::control::ROWS,
        super::threads::itself::ROWS,
        super::threads::native::ROWS,
        questions::ROWS,
        pipes::PAIRS,
        jobs::PAIRS,
        languages::ROWS,
        languages::PAIRS,
        crypto::ROWS,
        machine::ROWS,
        processes::ROWS,
        injection::ROWS,
        com::ROWS,
        atoms::ROWS,
        atoms::PAIRS,
        modules::ROWS,
        modules::PAIRS,
        windows::ROWS,
        windows::PAIRS,
        messages::ROWS,
        messages::PAIRS,
        file_versions::PAIRS,
        desktop::ROWS,
        desktop::PAIRS,
        shell::ROWS,
        shell::PAIRS,
        network::ROWS,
        network::PAIRS,
        http::ROWS,
        http::PAIRS,
        threads::ROWS,
        machine::PAIRS,
        drives::ROWS,
        drives::PAIRS,
        environment::ROWS,
        environment::PAIRS,
        registry::ROWS,
        registry::PAIRS,
        registry::native::ROWS,
        security::ROWS,
        security::PAIRS,
        versions::ROWS,
    ];
    HANDLERS.iter().chain(more.into_iter().flatten())
}

const HANDLERS: &[Row] = &[
    ("ExitProcess", ShimAbi::stdcall(1), exit_process),
    ("SetConsoleCtrlHandler", ShimAbi::stdcall(2), set_interrupt),
    ("TerminateProcess", ShimAbi::stdcall(2), terminate_process),
    ("NtTerminateProcess", ShimAbi::stdcall(2), terminate_process),
    ("RtlExitUserProcess", ShimAbi::stdcall(1), exit_process),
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
    ("GetStdHandle", ShimAbi::stdcall(1), get_std_handle),
    ("SetStdHandle", ShimAbi::stdcall(2), set_std_handle),
    ("GetFileType", ShimAbi::stdcall(1), get_file_type),
    ("GetConsoleMode", ShimAbi::stdcall(2), no_console),
    ("SetConsoleMode", ShimAbi::stdcall(2), no_console),
    (
        "GetConsoleScreenBufferInfo",
        ShimAbi::stdcall(2),
        no_console,
    ),
    ("SetConsoleTextAttribute", ShimAbi::stdcall(2), no_console),
    ("WriteConsoleA", ShimAbi::stdcall(5), no_console),
    ("WriteConsoleW", ShimAbi::stdcall(5), no_console),
    ("ReadConsoleA", ShimAbi::stdcall(5), no_console),
    ("ReadConsoleW", ShimAbi::stdcall(5), no_console),
    ("ReadFile", ShimAbi::stdcall(5), read_file),
    ("WriteFile", ShimAbi::stdcall(5), write_file),
    ("FlushFileBuffers", ShimAbi::stdcall(1), flush_file_buffers),
    ("NtReadFile", ShimAbi::stdcall(9), |call| {
        nt_transfer(call, false)
    }),
    ("NtWriteFile", ShimAbi::stdcall(9), |call| {
        nt_transfer(call, true)
    }),
    ("GetConsoleCP", ShimAbi::stdcall(0), console_page),
    ("GetConsoleOutputCP", ShimAbi::stdcall(0), console_page),
    (
        "AppPolicyGetProcessTerminationMethod",
        ShimAbi::stdcall(2),
        policy,
    ),
    (
        "AppPolicyGetThreadInitializationType",
        ShimAbi::stdcall(2),
        policy,
    ),
];

/// Give a run its world: the system's modules at `base`, and the parameters a
/// program finds through its PEB.
#[cfg(feature = "emulate")]
pub(crate) fn install<'a>(
    engine: &mut GuestEngine,
    state: &mut WinEnvState,
    base: u64,
    own: &World,
    peb: Option<u64>,
    imports: impl Iterator<Item = (u64, &'a PeImport)>,
    thread_data: &mut Vec<(u64, TlsDirectory)>,
) -> Result<()> {
    use crate::process_trait::ModuleInfo;
    use remu64::memory::MemoryTrait;

    let now = super::clock::EMULATED_EPOCH_FILETIME;
    let disk = Disk::new(&own.files, now).map_err(EmulatorError::InvalidArgument)?;
    let registry = Registry::new(&own.registry).map_err(EmulatorError::InvalidArgument)?;
    let network = Network::new(&own.servers).map_err(EmulatorError::InvalidArgument)?;
    let program = program(state);
    let modules = MODULES.iter().zip(0..).map(|(name, n)| ModuleInfo {
        name: (*name).to_string(),
        base_address: base + n * MODULE_SIZE,
        size: MODULE_SIZE,
        path: None,
    });
    let given = |name: &str| {
        own.libraries
            .keys()
            .chain(own.system.keys())
            .any(|own| own.eq_ignore_ascii_case(name))
    };
    state
        .modules
        .extend(modules.filter(|module| !given(&module.name)));
    let (libraries, exports, system) = libraries::install(
        engine,
        state,
        base + MODULES_SIZE,
        own,
        imports,
        thread_data,
    )?;
    let mut world = WorldState {
        modules: base,
        command_line: [None; 2],
        standard: STANDARD,
        written: Default::default(),
        variables: Variables::new(),
        disk,
        registry,
        processes: Processes::default(),
        network,
        http: Http::default(),
        jobs: Jobs::default(),
        pipes: Pipes::default(),
        ports: ports::Ports::default(),
        ui_languages: ui_languages::Wanted::new(),
        security: Security::default(),
        libraries,
        system,
        exports: Arc::new(exports),
        exit: None,
        interrupts: Vec::new(),
        random: 0,
        error_mode: 0,
        priority: 0,
        priority_class: 0x20,
        stack_guarantee: 0,
        callbacks: Default::default(),
        threads: Threads::default(),
        apartments: com::Apartments::default(),
        atoms: atoms::Atoms::default(),
        services: services::Services::default(),
        windows: windows::Windows::default(),
        clipboard: clipboard::Clipboard::new(own.clipboard.clone()),
        hooks: hooks::Hooks::default(),
        back_calls: back_calls::BackCalls::default(),
        ends_libraries: false,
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
        record.pointers(&[place(engine, state, &world.variables.block(), true)?]);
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
        // Windows 10.0, as the registry says.
        let field = if record.width == 4 { 0xa4 } else { 0x118 };
        for (number, at) in [10, 0, registry::BUILD, 2].into_iter().zip(0..) {
            engine.memory.write_u32(peb + field + 4 * at, number)?;
        }
        if !own.system.is_empty() {
            let file = |name: &str| name.to_ascii_lowercase();
            let own = own
                .libraries
                .keys()
                .chain(own.system.keys())
                .map(|name| file(name));
            let own = own.filter_map(|name| {
                let module = state.find_module(&name)?;
                Some((name, module.base_address))
            });
            let own = Vec::from_iter(own);
            system::tell_loader(engine, state, &world, peb, &program, &own)?;
        }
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

/// What `GetProcAddress` answers about a library of the world's: 0 if there is no
/// such export. `None` for any other module.
pub(super) fn export(call: &mut ApiCall<'_>, module: u64, name: &str) -> Result<Option<u64>> {
    let world = call.state().run_records.world.as_ref();
    if !world.is_some_and(|world| world.exports.contains_key(&module)) {
        return Ok(None);
    }
    let exports = &world_of(call).exports[&module];
    Ok(Some(exports.get(name).copied().unwrap_or_default()))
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
impl WorldState {
    /// What `GetThreadPriority` says, which is the same for every thread.
    pub(in crate::winapi) fn thread_priority(&self) -> i32 {
        self.priority as i32
    }
}

pub(super) fn world_of<'a>(call: &'a mut ApiCall<'_>) -> &'a mut WorldState {
    let records = &mut call.state_mut().run_records;
    if let Some(entry) = records
        .assist
        .as_mut()
        .and_then(|a| a.log.get_mut(a.answers? as usize))
    {
        entry.world = true;
    }
    records.world.as_mut().expect("checked before the handler")
}

/// The text at argument `index`. Other letters than ASCII in a narrow one depend
/// on the machine's code page, which ends the run by name.
fn text(call: &mut ApiCall<'_>, index: usize, wide: bool) -> Result<String> {
    let at = call.arg(index)?;
    text_at(call, at, wide)
}

/// As [`text`], for the text at `at`.
fn text_at(call: &mut ApiCall<'_>, at: u64, wide: bool) -> Result<String> {
    let text = if wide {
        call.read_wide_string(at)?
    } else {
        call.read_c_string(at)?
    };
    if !wide && !text.is_ascii() || text.contains('\u{FFFD}') {
        return Err(call.fail(format!("the letters of {text:?} are not modelled")));
    }
    Ok(text)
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

/// Give a program `text` in its buffer: the length, or the room it needs.
fn give(call: &mut ApiCall<'_>, text: &str, to: u64, size: u32, wide: bool) -> Result<u64> {
    let bytes = encode(&format!("{text}\0"), wide);
    let length = bytes.len() as u64 / if wide { 2 } else { 1 };
    if u64::from(size) < length {
        return Ok(length);
    }
    probe_work::write(call.engine(), to, &bytes)?;
    Ok(length - 1)
}

/// What the world keeps for the program counts as written by the run.
fn grow(call: &mut ApiCall<'_>, bytes: u64) -> Result<()> {
    if let Some(work) = &call.state().run_records.work {
        work.check_write(bytes)?;
        work.complete(bytes);
    }
    Ok(())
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
    Pipe(u32),
}

/// The one argument 0 is; `None`, and the last error, when it is none.
fn target(call: &mut ApiCall<'_>) -> Result<Option<Target>> {
    let handle = call.arg_handle(0)?;
    if let Some(object) = disk::opened(call, handle) {
        return Ok(Some(Target::Disk(object)));
    }
    if let Some(object) = pipes::end(call, handle) {
        return Ok(Some(Target::Pipe(object)));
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
        Some(Target::Stream(_) | Target::Pipe(_)) => FILE_TYPE_PIPE,
        Some(Target::Disk(_)) => FILE_TYPE_DISK,
        None => 0,
    })
}

/// `UINT GetConsoleCP(void)` and `UINT GetConsoleOutputCP(void)`.
fn console_page(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    Ok(437)
}

/// `BOOL GetConsoleMode(HANDLE, LPDWORD)` and the like: nothing is a console.
fn no_console(call: &mut ApiCall<'_>) -> Result<u64> {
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
        return transfers::transfer(call, false, overlapped);
    }
    let Some(result) = take(call, to, size)? else {
        return Ok(0);
    };
    let answer = moved(call, read, result)?;
    if result == Err(pipes::MORE_DATA) && read != 0 {
        call.write_u32(read, size)?;
    }
    Ok(answer)
}

/// Read from what argument 0 is: how much, or the last error; `None` when it is
/// nothing to read.
fn take(
    call: &mut ApiCall<'_>,
    to: u64,
    size: u32,
) -> Result<Option<std::result::Result<u64, u32>>> {
    Ok(Some(match target(call)? {
        Some(Target::Disk(object)) => disk::read(call, object, to, size.into())?,
        Some(Target::Pipe(object)) => match pipes::read(call, object, to, size) {
            Ok(result) => result.unwrap_or(Ok(0)),
            Err(Failure::Code(code)) => Err(code),
            Err(Failure::Stop(error)) => return Err(error),
        },
        Some(Target::Stream(0)) => Err(ERROR_BROKEN_PIPE),
        Some(Target::Stream(_)) => {
            return Err(call.fail("reading an output stream is not modelled"));
        }
        None => return Ok(None),
    }))
}

/// `BOOL WriteFile(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED)`. What is
/// written counts against the run's written bytes.
fn write_file(call: &mut ApiCall<'_>) -> Result<u64> {
    let (from, size) = (call.arg(1)?, call.arg_u32(2)?);
    let (written, overlapped) = (call.arg(3)?, call.arg(4)?);
    if overlapped != 0 {
        return transfers::transfer(call, true, overlapped);
    }
    match put(call, from, size)? {
        Some(result) => moved(call, written, result),
        None => Ok(0),
    }
}

/// Write to what argument 0 is, like [`take`].
fn put(
    call: &mut ApiCall<'_>,
    from: u64,
    size: u32,
) -> Result<Option<std::result::Result<u64, u32>>> {
    let index = match target(call)? {
        Some(Target::Disk(object)) => {
            return Ok(Some(disk::write(call, object, from, size.into())?));
        }
        Some(Target::Pipe(object)) => {
            return match pipes::write(call, object, from, size) {
                Ok(count) => Ok(Some(Ok(count))),
                Err(Failure::Code(code)) => Ok(Some(Err(code))),
                Err(Failure::Stop(error)) => Err(error),
            };
        }
        Some(Target::Stream(0)) => {
            return Err(call.fail("writing the standard input is not modelled"));
        }
        Some(Target::Stream(index)) => index,
        None => return Ok(None),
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
    Ok(Some(Ok(done)))
}

/// `NTSTATUS NtReadFile(HANDLE, HANDLE event, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
/// PVOID, ULONG, PLARGE_INTEGER at, PULONG)`, and `NtWriteFile`.
fn nt_transfer(call: &mut ApiCall<'_>, write: bool) -> Result<u64> {
    let (event, routine, block) = (call.arg(1)?, call.arg(2)?, call.arg(4)?);
    let (buffer, size, at) = (call.arg(5)?, call.arg_u32(6)?, call.arg(7)?);
    if routine != 0 {
        return Err(call.fail("a transfer that calls a function is not modelled"));
    }
    let place = match at {
        0 => None,
        // The second last number is the current place.
        at => Some(transfers::wide(call, at)?).filter(|&place| place != u64::MAX - 1),
    };
    transfers::begin(call, place, event)?;
    let result = if write {
        put(call, buffer, size)?
    } else {
        take(call, buffer, size)?
    };
    let status = match result {
        Some(Ok(0)) if !write && size != 0 => STATUS_END_OF_FILE,
        Some(Ok(_)) => 0,
        Some(Err(pipes::MORE_DATA)) => {
            return Err(call.fail("a message longer than the read is not modelled"));
        }
        Some(Err(code)) => disk::status_of(code),
        None => disk::status_of(ERROR_INVALID_HANDLE),
    };
    if let Some(Ok(count)) = result {
        let width = call.teb_layout().pointer_bytes();
        call.write_pointer(block, status.into())?;
        call.write_pointer(block + width, count)?;
        transfers::tell(call, event, true);
    }
    Ok(status.into())
}

/// `LONG AppPolicyGetProcessTerminationMethod(HANDLE, AppPolicyProcessTerminationMethod*)`:
/// a desktop program ends with `ExitProcess`.
fn policy(call: &mut ApiCall<'_>) -> Result<u64> {
    let policy = call.arg(1)?;
    world_of(call);
    probe_work::write(call.engine(), policy, &[0; 4])?;
    Ok(0)
}

/// `BOOL SetConsoleCtrlHandler(PHANDLER_ROUTINE, BOOL add)`. Without a handler, it
/// says whether to ignore Ctrl+C.
fn set_interrupt(call: &mut ApiCall<'_>) -> Result<u64> {
    let (handler, add) = (call.arg(0)?, call.arg_u32(1)? != 0);
    let known = &mut world_of(call).interrupts;
    if handler != 0 && add {
        known.push(handler);
    } else if handler != 0 {
        let Some(at) = known.iter().rposition(|own| *own == handler) else {
            call.set_last_error(super::loader::ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };
        known.remove(at);
    }
    Ok(1)
}

fn end(call: &mut ApiCall<'_>, code: u32) -> Result<u64> {
    world_of(call).exit = Some(code);
    Err(call.fail("the program ended"))
}

/// `void ExitProcess(UINT)`.
fn exit_process(call: &mut ApiCall<'_>) -> Result<u64> {
    let code = call.arg_u32(0)?;
    world_of(call).ends_libraries = true;
    end(call, code)
}

/// `BOOL TerminateProcess(HANDLE, UINT)`.
fn terminate_process(call: &mut ApiCall<'_>) -> Result<u64> {
    let (process, code) = (call.arg_handle(0)?, call.arg_u32(1)?);
    if let Some(answer) = processes::terminate(call, process, code)? {
        return Ok(answer);
    }
    if process != CURRENT_PROCESS_HANDLE {
        return Err(call.refuse(ShimRefusalReason::ForeignProcess, "another process"));
    }
    end(call, code)
}
