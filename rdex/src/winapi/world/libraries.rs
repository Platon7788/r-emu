//! Libraries given to a simulated world: their own code runs beside the program's.

use std::collections::{BTreeMap, BTreeSet};

use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Register, Result};

use super::{MODULE_SIZE, MODULES_SIZE, World, WorldLibrary};
use crate::limits::PROBE_MAX_FORWARD_HOPS;
use crate::pe_exports::{PeExportTarget, read_pe_exports};
use crate::pe_image::{PeImage, TlsDirectory};
use crate::pe_imports::{ImportName, PeImport, ThunkWidth, read_pe_imports};
use crate::process_trait::ModuleInfo;
use crate::winapi::exceptions::{GuestHooks, RunEnd, RunError};
use crate::winapi::fls::FLS_MAXIMUM_AVAILABLE;
use crate::winapi::{GuestEngine, WinEnvState, WindowsEnvironment};

const DLL_PROCESS_ATTACH: u64 = 1;
const DLL_PROCESS_DETACH: u64 = 0;

/// The file name of a library, in lower case. The C runtime's API sets are all
/// `ucrtbase.dll`.
fn file_name(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    match name {
        _ if name.starts_with("api-ms-win-crt-") => "ucrtbase.dll".into(),
        _ if name.ends_with(".dll") => name,
        _ => format!("{name}.dll"),
    }
}

/// The room `file` takes in memory, as its header says; loading it checks that.
fn room_of(file: &[u8]) -> u64 {
    let word = |at: usize| Some(u32::from_le_bytes(*file.get(at..)?.first_chunk()?));
    let size = word(0x3c).and_then(|header| word((header as usize).checked_add(0x50)?));
    u64::from(size.unwrap_or_default()).next_multiple_of(MODULE_SIZE)
}

impl World {
    /// The room its module handles and libraries take.
    pub(crate) fn room(&self) -> u64 {
        MODULES_SIZE
            + self
                .libraries
                .values()
                .map(|file| room_of(file))
                .sum::<u64>()
    }
}

fn symbol(name: &ImportName) -> String {
    match name {
        ImportName::Named(name) => name.clone(),
        ImportName::Ordinal(ordinal) => format!("#{ordinal}"),
    }
}

/// Where each library's exports are, by its first address.
type Exports = BTreeMap<u64, BTreeMap<String, u64>>;

struct Library {
    name: String,
    image: PeImage,
    exports: BTreeMap<String, PeExportTarget>,
    imports: Vec<PeImport>,
}

fn load(name: &str, file: &[u8], at: u64) -> anyhow::Result<Library> {
    let image = PeImage::load_at(file, at)?;
    let mut exports = BTreeMap::new();
    for export in read_pe_exports(&image)? {
        for name in export.names() {
            exports.insert(name.into(), export.target.clone());
        }
        exports.insert(format!("#{}", export.ordinal), export.target);
    }
    Ok(Library {
        name: file_name(name),
        imports: read_pe_imports(&image)?,
        exports,
        image,
    })
}

/// Where `symbol` of `library` is, if a library given to the world has it.
fn find(libraries: &[Library], library: &str, symbol: &str, hops: u8) -> Option<u64> {
    let library = file_name(library);
    let library = libraries.iter().find(|own| own.name == library)?;
    let (next, symbol) = match library.exports.get(symbol)? {
        PeExportTarget::Address { rva } => return Some(library.image.base() + u64::from(*rva)),
        PeExportTarget::ForwardByName { library, name } => (library, name.clone()),
        PeExportTarget::ForwardByOrdinal { library, ordinal } => (library, format!("#{ordinal}")),
    };
    let more = hops < PROBE_MAX_FORWARD_HOPS;
    more.then(|| find(libraries, next, &symbol, hops + 1))?
}

/// The order to start libraries in: each after those it imports from.
fn order(libraries: &[Library], at: usize, done: &mut Vec<usize>, seen: &mut BTreeSet<usize>) {
    if !seen.insert(at) {
        return;
    }
    for import in &libraries[at].imports {
        let name = file_name(&import.library);
        if let Some(next) = libraries.iter().position(|own| own.name == name) {
            order(libraries, next, done, seen);
        }
    }
    done.push(at);
}

/// Put the libraries in memory from `at` on, and connect them, the program, whose
/// imports are `program`, and the APIs.
pub(super) fn install<'a>(
    engine: &mut GuestEngine,
    state: &mut WinEnvState,
    mut at: u64,
    own: &World,
    program: impl Iterator<Item = (u64, &'a PeImport)>,
    thread_data: &mut Vec<(u64, TlsDirectory)>,
) -> Result<(Vec<WorldLibrary>, Exports)> {
    let refused = |name: &str, error: String| {
        EmulatorError::InvalidArgument(format!("the library {name:?} cannot be loaded: {error}"))
    };
    let width = state.teb_layout.pointer_bytes() as usize;
    let mut libraries = Vec::new();
    for (name, file) in &own.libraries {
        let library = load(name, file, at).map_err(|e| refused(name, format!("{e:#}")))?;
        if ThunkWidth::of(&library.image).bytes() != width {
            return Err(refused(name, "its pointers have another size".into()));
        }
        let mapped = library.image.map_into(&mut engine.memory);
        mapped.map_err(|e| refused(name, format!("{e:#}")))?;
        let data = library.image.tls_directory();
        let data = data.map_err(|e| refused(name, format!("{e:#}")))?;
        thread_data.extend(data.map(|data| (at, data)));
        at += room_of(file);
        libraries.push(library);
    }
    for (iat, import) in program {
        if let Some(target) = find(&libraries, &import.library, &symbol(&import.name), 0) {
            let bytes = target.to_le_bytes();
            engine.memory.write_code(iat, &bytes[..width])?;
        }
    }
    for library in &libraries {
        for import in &library.imports {
            let target = match find(&libraries, &import.library, &symbol(&import.name), 0) {
                Some(target) => target,
                None => {
                    let target = state.trampolines.reserve(&import.trampoline_name(), None)?;
                    state.run_records.bind_library(target, &import.library);
                    target
                }
            };
            let iat = library.image.base() + u64::from(import.iat_rva);
            engine
                .memory
                .write_code(iat, &target.to_le_bytes()[..width])?;
        }
        state.modules.push(ModuleInfo {
            name: library.name.clone(),
            base_address: library.image.base(),
            size: library.image.size_of_image(),
            path: None,
        });
    }
    let (mut sorted, mut seen) = (Vec::new(), BTreeSet::new());
    for at in 0..libraries.len() {
        order(&libraries, at, &mut sorted, &mut seen);
    }
    let sorted = sorted.into_iter().map(|at| {
        let image = &libraries[at].image;
        WorldLibrary {
            name: libraries[at].name.clone(),
            base: image.base(),
            size: image.size_of_image(),
            entry: image.entry_point(),
        }
    });
    let exports = libraries.iter().map(|library| {
        let at = |symbol| find(&libraries, &library.name, symbol, 0);
        let own = library.exports.keys();
        let own = own.filter_map(|symbol| Some((symbol.clone(), at(symbol)?)));
        (library.image.base(), own.collect())
    });
    Ok((sorted.collect(), exports.collect()))
}

/// Run the code at `entry` between the libraries' start functions and, if it ends
/// with `ExitProcess`, the destructors of its slots and their end functions. `program` is the program's first address.
pub(crate) fn run(
    environment: &mut WindowsEnvironment,
    engine: &mut GuestEngine,
    hooks: &mut GuestHooks<'_>,
    program: u64,
    entry: u64,
    until: u64,
) -> std::result::Result<RunEnd, RunError> {
    let mut starts = Vec::new();
    if let Some(world) = &environment.state().run_records.world {
        let callbacks = |base| world.callbacks.get(&base).into_iter().flatten();
        for library in &world.libraries {
            let name = format!("a thread-local callback of {}", library.name);
            starts.push(Vec::from_iter(
                callbacks(library.base)
                    .map(|at| (*at, library.base, name.clone(), false))
                    .chain(library.entry.map(|at| {
                        let name = format!("DllMain of {}", library.name);
                        (at, library.base, name, true)
                    })),
            ));
        }
        let name = "a thread-local callback of the program";
        starts.push(Vec::from_iter(
            callbacks(program).map(|at| (*at, program, name.into(), false)),
        ));
    }
    for start in starts.iter().flatten() {
        match tell(environment, engine, hooks, until, start, DLL_PROCESS_ATTACH)? {
            RunEnd::Reached => {}
            stopped => return Ok(stopped),
        }
    }
    let result = environment.run_guest(engine, hooks, entry, until, "the function probe");
    let world = environment.state_mut().run_records.world.as_mut();
    let Some(code) = world.and_then(|world| world.exit.take_if(|_| world.ends_libraries)) else {
        return result;
    };
    for index in 0..FLS_MAXIMUM_AVAILABLE {
        let slots = &environment.state().fls;
        let (Some(callback), value @ 1..) = (slots.callback(index), slots.get(index)) else {
            continue;
        };
        let end = (
            callback,
            value,
            format!("the destructor of slot {index}"),
            false,
        );
        match tell(environment, engine, hooks, until, &end, 0)? {
            RunEnd::Reached => environment.state_mut().fls.set(index, 0),
            stopped => return Ok(stopped),
        }
    }
    // The program's own are last both times.
    let own = starts.pop();
    for end in starts.iter().rev().chain(&own).flatten() {
        match tell(environment, engine, hooks, until, end, DLL_PROCESS_DETACH)? {
            RunEnd::Reached => {}
            stopped => return Ok(stopped),
        }
    }
    let world = environment.state_mut().run_records.world.as_mut();
    world.expect("it had one").exit = Some(code);
    result
}

/// Call a module's function: its address, the module's or a value, what it is, and whether its
/// answer 0 stops the program from starting.
fn tell(
    environment: &mut WindowsEnvironment,
    engine: &mut GuestEngine,
    hooks: &mut GuestHooks<'_>,
    until: u64,
    (entry, base, what, answers): &(u64, u64, String, bool),
    reason: u64,
) -> std::result::Result<RunEnd, RunError> {
    let width = environment.state().teb_layout.pointer_bytes() as usize;
    let before = engine.cpu.clone();
    let args = [until, *base, reason, 1];
    let sp = (engine.reg_read(Register::RSP) - 0x100) / 16 * 16 - 8;
    for (value, n) in args.into_iter().zip(0..) {
        let at = sp + n * width as u64;
        let written = engine.memory.write(at, &value.to_le_bytes()[..width]);
        written.map_err(RunError::Engine)?;
    }
    engine.reg_write(Register::RSP, sp);
    engine.reg_write(Register::RIP, *entry);
    if width == 8 {
        let registers = [Register::RCX, Register::RDX, Register::R8];
        for (value, register) in args[1..].iter().zip(registers) {
            engine.reg_write(register, *value);
        }
    }
    let end = environment.run_guest(engine, hooks, *entry, until, what)?;
    if end == RunEnd::Reached {
        if *answers && reason == DLL_PROCESS_ATTACH && engine.reg_read(Register::EAX) == 0 {
            let error = format!("the program did not start: {what} returned 0");
            return Err(RunError::Engine(EmulatorError::HookError(error)));
        }
        engine.cpu = before;
    }
    Ok(end)
}
