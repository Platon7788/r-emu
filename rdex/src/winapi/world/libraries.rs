//! Libraries given to a simulated world: their own code runs beside the program's.

use std::collections::{BTreeMap, BTreeSet};

use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, Result};

use super::system::System;
use super::{MODULE_SIZE, MODULES_SIZE, World, WorldLibrary};
use crate::limits::PROBE_MAX_FORWARD_HOPS;
use crate::pe_exports::{PeExportTarget, read_pe_exports};
use crate::pe_image::{PeImage, TlsDirectory};
use crate::pe_imports::{ImportName, PeImport, ThunkWidth, read_pe_imports};
use crate::process_trait::ModuleInfo;
use crate::winapi::exceptions::{GuestHooks, RunEnd, RunError};
use crate::winapi::threads::DLL_PROCESS_ATTACH;
use crate::winapi::{GuestEngine, WinEnvState, WindowsEnvironment};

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
                .chain(self.system.values())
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

pub(super) struct Library {
    pub name: String,
    pub image: PeImage,
    pub exports: BTreeMap<String, PeExportTarget>,
    imports: Vec<PeImport>,
    /// One of Windows' own, whose code does not run.
    pub system: bool,
    /// Where those of its exports are that it passes on to other libraries.
    passed_on: BTreeMap<String, u64>,
}

fn load(name: &str, file: &[u8], at: u64, system: bool) -> anyhow::Result<Library> {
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
        imports: if system {
            Vec::new()
        } else {
            read_pe_imports(&image)?
        },
        exports,
        image,
        system,
        passed_on: BTreeMap::new(),
    })
}

/// Where `symbol` of `library` is, if a library given to the world has it.
fn find(libraries: &[Library], library: &str, symbol: &str, hops: u8) -> Option<u64> {
    let library = file_name(library);
    let library = libraries.iter().find(|own| own.name == library)?;
    if let Some(at) = library.passed_on.get(symbol) {
        return Some(*at);
    }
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
) -> Result<(Vec<WorldLibrary>, Exports, System)> {
    let refused = |name: &str, error: String| {
        EmulatorError::InvalidArgument(format!("the library {name:?} cannot be loaded: {error}"))
    };
    let width = state.teb_layout.pointer_bytes() as usize;
    let mut libraries = Vec::new();
    let files = own.libraries.iter().map(|file| (file, false));
    let files = files.chain(own.system.iter().map(|file| (file, true)));
    for ((name, file), system) in files {
        let library = load(name, file, at, system);
        let mut library = library.map_err(|e| refused(name, format!("{e:#}")))?;
        if ThunkWidth::of(&library.image).bytes() != width {
            return Err(refused(name, "its pointers have another size".into()));
        }
        let mapped = library.image.map_into(&mut engine.memory);
        mapped.map_err(|e| {
            if matches!(
                e.downcast_ref::<EmulatorError>(),
                Some(EmulatorError::BudgetExhausted { .. })
            ) {
                // Forward the ledger's original error, not a reconstruction.
                e.downcast::<EmulatorError>()
                    .unwrap_or_else(|e| refused(name, format!("{e:#}")))
            } else {
                refused(name, format!("{e:#}"))
            }
        })?;
        if system {
            for (symbol, target) in &library.exports {
                if !matches!(target, PeExportTarget::Address { .. }) && !symbol.starts_with('#') {
                    let to = state.trampolines.reserve(symbol, None)?;
                    state.run_records.bind_library(to, &library.name);
                    library.passed_on.insert(symbol.clone(), to);
                }
            }
        } else {
            let data = library.image.tls_directory();
            let data = data.map_err(|e| refused(name, format!("{e:#}")))?;
            thread_data.extend(data.map(|data| (at, data)));
        }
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
    sorted.retain(|at| !libraries[*at].system);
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
    let system = System::new(engine, state, &libraries);
    Ok((sorted.collect(), exports.collect(), system))
}

/// How a run begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Beginning {
    New,
    /// In the state another left.
    After,
    /// Where another stopped.
    Resumed,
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
    beginning: Beginning,
) -> std::result::Result<RunEnd, RunError> {
    let teb = environment.state().teb;
    let mut paused = false;
    let place = (program, entry, until);
    let result = run_between(environment, engine, hooks, place, beginning, &mut paused);
    let state = environment.state_mut();
    // It may have ended in another thread.
    state.teb = teb;
    state.run_records.paused = paused;
    result
}

fn run_between(
    environment: &mut WindowsEnvironment,
    engine: &mut GuestEngine,
    hooks: &mut GuestHooks<'_>,
    (program, entry, until): (u64, u64, u64),
    beginning: Beginning,
    paused: &mut bool,
) -> std::result::Result<RunEnd, RunError> {
    let mut starts = Vec::new();
    if beginning != Beginning::New {
        let state = environment.state_mut();
        if let Some(threads) = state.threads_mut() {
            threads.forget_calls();
            starts = threads.starts.clone();
            let block = threads.block();
            state.teb = block.unwrap_or(state.teb);
        }
        if let Some(world) = &mut state.run_records.world {
            world.back_calls.forget_calls();
        }
    } else if let Some(world) = &mut environment.state_mut().run_records.world {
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
        world.threads.starts = starts.clone();
    }
    let new = starts.iter().flatten();
    for start in new.filter(|_| beginning == Beginning::New) {
        match environment.tell(engine, hooks, until, start, DLL_PROCESS_ATTACH)? {
            RunEnd::Reached => {}
            stopped => return Ok(stopped),
        }
    }
    if let Some(threads) = environment.state_mut().threads_mut() {
        threads.open = true;
    }
    let result = environment.run_guest(engine, hooks, entry, until, "the function probe");
    if let Some(threads) = environment.state_mut().threads_mut() {
        threads.open = false;
    }
    let records = &mut environment.state_mut().run_records;
    let world = records.world.as_mut();
    *paused = records.paused && world.as_ref().is_none_or(|world| world.exit.is_none());
    let Some(code) = world.and_then(|world| world.exit.take_if(|_| world.ends_libraries)) else {
        return result;
    };
    match environment.end_slots(engine, hooks, until)? {
        RunEnd::Reached => {}
        stopped => return Ok(stopped),
    }
    // The program's own are last both times.
    let own = starts.pop();
    for end in starts.iter().rev().chain(&own).flatten() {
        match environment.tell(engine, hooks, until, end, DLL_PROCESS_DETACH)? {
            RunEnd::Reached => {}
            stopped => return Ok(stopped),
        }
    }
    let world = environment.state_mut().run_records.world.as_mut();
    world.expect("it had one").exit = Some(code);
    result
}
