//! The census of a dump: [`census_of_dump`], the door that gathers the
//! census's inputs the way the rest of rdex proves them.
//!
//! - **Types and code** come from
//!   [`MinidumpLoader::memory_with_disk_images`], so a dump that did not
//!   capture a module's pages (`MiniDumpNormal`, a filtered or
//!   private-read-write dump) is answered from the module's file. Only
//!   sections the process cannot have written are taken from the file.
//! - **Data** is what the dump captured, and nothing else: a heap, a stack
//!   or a writable section the dump lacks holds no object here.
//! - **Threads**: each world of each thread, its stack from its proven TEB
//!   ([`crate::teb_worlds`]), its stack pointer and registers from the
//!   thread's context when that context is of this world.

use remu64::memory::MemoryTrait;

use super::{Census, ImageTypes, ThreadRoots, census_under, function_spans, refused};
use crate::MinidumpLoader;
use crate::cancel::{CancelProbe, Cancelled, Checkpoint, HeldProbe};
use crate::diagnostics::{CENSUS_FUNCTIONS_NOT_RECOVERED, CENSUS_TYPES_NOT_RECOVERED, Refusal};
use crate::dump_heap::DumpHeaps;
use crate::function_map::{FunctionMap, FunctionMapOptions};
use crate::process_trait::ProcessArchitecture;
use crate::rtti::{PeRttiError, RecoverOptions, TypeInfo, recover_types_from_memory_with};
use crate::teb_worlds::{MemoryWords, TebWidth, teb_of_width};

/// How [`census_of_dump`] runs.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct CensusOptions {
    cancel: Option<HeldProbe>,
}

impl CensusOptions {
    /// No probe.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask `probe` between pieces of the census, and return [`Cancelled`]
    /// once it answers `true` — see [`crate::cancel`] for the contract.
    #[must_use]
    pub fn with_cancel(mut self, probe: CancelProbe) -> Self {
        self.cancel = Some(HeldProbe(probe));
        self
    }

    /// The probe, if one was given.
    #[must_use]
    pub fn cancel(&self) -> Option<&CancelProbe> {
        self.cancel.as_ref().map(HeldProbe::get)
    }

    fn checkpoint(&self) -> Checkpoint<'_> {
        Checkpoint::new(self.cancel())
    }
}

/// The object census of the dump `loader` holds, over `heaps` (from
/// [`crate::dump_heap::walk_dump_heaps`]). See the module docs of
/// [`crate::objects`] for what it reports and refuses.
///
/// # Errors
///
/// [`Cancelled`] when `options`' probe answers `true` before the census is
/// done. Everything else is in the result: a module, a thread or a world
/// that cannot be read is a refusal inside [`Census::refusals`].
pub fn census_of_dump(
    loader: &MinidumpLoader<'_>,
    heaps: &DumpHeaps,
    options: &CensusOptions,
) -> Result<Census, Cancelled> {
    let checkpoint = options.checkpoint();
    let result = run(loader, heaps, options, &checkpoint);
    checkpoint.settle(result)
}

fn run(
    loader: &MinidumpLoader<'_>,
    heaps: &DumpHeaps,
    options: &CensusOptions,
    checkpoint: &Checkpoint<'_>,
) -> Result<Census, Cancelled> {
    let code = loader.memory_with_disk_images();
    let mut refusals = Vec::new();
    let modules = module_types(loader, &code, options, checkpoint, &mut refusals)?;
    let images: Vec<ImageTypes<'_>> = modules
        .iter()
        .map(|m| ImageTypes::new(m.base, m.size, &m.types).with_functions(&m.functions))
        .collect();
    let prepared = super::prepare::prepare_under(&images, &code, checkpoint)?;
    let threads = thread_roots(loader);
    let regions: Vec<_> = loader.captured_regions().collect();
    let spans: Vec<(u64, &[u8])> = regions.iter().map(|r| (r.start(), r.bytes())).collect();
    let input = super::CensusInput::new(&spans, heaps, &prepared, &threads, &code);
    let mut census = census_under(&input, checkpoint)?;
    refusals.append(&mut census.refusals);
    census.refusals = refusals;
    Ok(census)
}

struct ModuleTypes {
    base: u64,
    size: u64,
    types: TypeInfo,
    functions: Vec<super::FunctionSpan>,
}

/// Each listed module's types, and its functions when it has any class
/// with a vftable.
fn module_types(
    loader: &MinidumpLoader<'_>,
    code: &dyn MemoryTrait,
    options: &CensusOptions,
    checkpoint: &Checkpoint<'_>,
    refusals: &mut Vec<Refusal>,
) -> Result<Vec<ModuleTypes>, Cancelled> {
    let mut rtti = RecoverOptions::default();
    let mut maps = FunctionMapOptions::new();
    if let Some(probe) = options.cancel() {
        rtti = rtti.with_cancel(probe.clone());
        maps = maps.with_cancel(probe.clone());
    }
    let mut out = Vec::new();
    for (path, base, size) in loader.list_modules() {
        checkpoint.check()?;
        let types = match recover_types_from_memory_with(code, base, None, &rtti) {
            Ok(types) => types,
            Err(PeRttiError::Cancelled) => return Err(Cancelled),
            Err(error) => {
                refusals.push(refused(
                    CENSUS_TYPES_NOT_RECOVERED,
                    path,
                    format!("its types were not recovered, so no object of its classes is reported: {error}"),
                ));
                continue;
            }
        };
        if types.vtables.is_empty() {
            continue;
        }
        let functions = match FunctionMap::of_mapped_memory_with(code, base, Some(&types), &maps) {
            Ok(map) => function_spans(&map),
            Err(error) if crate::cancel::is_cancelled(&error) => return Err(Cancelled),
            Err(error) => {
                refusals.push(refused(
                    CENSUS_FUNCTIONS_NOT_RECOVERED,
                    path,
                    format!("its function map was not built, so no construction or destruction is judged in its code: {error:#}"),
                ));
                Vec::new()
            }
        };
        out.push(ModuleTypes {
            base,
            size,
            types,
            functions,
        });
    }
    Ok(out)
}

/// Every world of every listed thread whose TEB of that world proves:
/// `[StackLimit, StackBase)` from the TEB, and the stack pointer and
/// registers from the thread's context when the context is of that world.
fn thread_roots(loader: &MinidumpLoader<'_>) -> Vec<ThreadRoots> {
    let presented = match loader.architecture() {
        ProcessArchitecture::X64 => TebWidth::Bits64,
        ProcessArchitecture::X86 => TebWidth::Bits32,
        _ => return Vec::new(),
    };
    let memory = loader.memory_view();
    let words = MemoryWords(&memory);
    let listed = loader.listed_tebs();
    let mut out = Vec::new();
    for &(thread_id, teb) in &listed {
        let context = loader.thread_registers(thread_id).ok();
        for width in [presented, presented.other()] {
            let Ok(proven) = teb_of_width(&words, thread_id, teb, width) else {
                continue;
            };
            let bytes = match width {
                TebWidth::Bits32 => 4u8,
                TebWidth::Bits64 => 8u8,
            };
            let layout = width.layout();
            let read = |at: u64| -> Option<u64> {
                match width {
                    TebWidth::Bits32 => memory.read_u32(at).ok().map(u64::from),
                    TebWidth::Bits64 => memory.read_u64(at).ok(),
                }
            };
            let (Some(high), Some(low)) = (
                read(layout.stack_base(proven.address)),
                read(layout.stack_limit(proven.address)),
            ) else {
                continue;
            };
            if low >= high {
                continue;
            }
            let roots = ThreadRoots::new(thread_id, bytes, (low, high));
            out.push(match &context {
                Some(context) if width == presented => {
                    roots.with_context(context.rsp(), context.gprs().to_vec())
                }
                _ => roots,
            });
        }
    }
    out
}
