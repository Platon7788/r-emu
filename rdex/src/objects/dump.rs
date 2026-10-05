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
//!   ([`crate::teb_worlds`]), its stack pointer and registers from
//!   [`MinidumpLoader::thread_context_of_width`]: the dump's own record for
//!   the presented world, the WOW64 CPU area (or a compatibility-mode
//!   frame) for the 32-bit world of a 64-bit writer's WOW64 thread. When
//!   that refuses, the world is unbounded and its refusal's sentence, led by
//!   its code, is the census's `PE0191` message.

use std::collections::{BTreeMap, BTreeSet};

use remu64::memory::MemoryTrait;

use super::{Census, ImageTypes, ThreadRoots, census_under, function_spans, refused};
use crate::cancel::{CancelProbe, Cancelled, Checkpoint, HeldProbe};
use crate::diagnostics::{
    CENSUS_FUNCTIONS_NOT_RECOVERED, CENSUS_STACK_UNBOUNDED, CENSUS_TYPES_NOT_RECOVERED, Refusal,
};
use crate::dump_heap::DumpHeaps;
use crate::function_map::{FunctionMap, FunctionMapOptions};
use crate::process_trait::ProcessArchitecture;
use crate::rtti::{PeRttiError, RecoverOptions, TypeInfo, recover_types_from_memory_with};
use crate::teb_worlds::{MemoryWords, TebWidth, TebWords, teb_of_width};
use crate::{DiskImageOutcome, DumpWithDiskImages, MinidumpLoader};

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
    checkpoint.check()?;
    // A world the dump holds no vftable of has nothing to find: its threads
    // are not read and nothing about them is said (the owner's ruling, task
    // K2 stage GREEN part 2).
    let widths: BTreeSet<u8> = prepared
        .heads
        .iter()
        .map(|h| h.width)
        .filter(|&w| w == 4 || w == 8)
        .collect();
    let threads = thread_roots(loader, &widths, &mut refusals);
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
    code: &DumpWithDiskImages<'_>,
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
        checkpoint.check()?;
        if !types.vtables.is_empty() {
            // Types recovered is not types recovered whole: a section the
            // scan read in part holds classes it never saw, and an object of
            // one of those is not reported (task K2 stage GREEN part 2 — this
            // case was silent, and only an empty answer was said).
            let missing = unread_scanned(code, base, &types.sections_scanned);
            if !missing.is_empty() {
                refusals.push(refused(
                    CENSUS_TYPES_NOT_RECOVERED,
                    path.clone(),
                    format!(
                        "its types are recovered in part only: the type scan read no bytes in {} (neither the dump nor the module's file supplies them; a writable section is process state and is not taken from the file), so a class whose descriptor or vftable lies there is not known and no object of it is reported; {}",
                        missing.join(", "),
                        disk_outcome(code.disk_image_outcome(base)),
                    ),
                ));
            }
        }
        if types.vtables.is_empty() {
            // No types is an answer only when the scan read what it reads.
            // A module whose data sections neither the dump nor its file
            // could supply (a writable `.data` holds MSVC's type
            // descriptors, and a writable section is never taken from the
            // file) is said to be unread, by name.
            let missing = unread_scanned(code, base, &types.sections_scanned);
            if !missing.is_empty() {
                refusals.push(refused(
                    CENSUS_TYPES_NOT_RECOVERED,
                    path,
                    format!(
                        "its types were not recovered, so no object of its classes is reported: the type scan read no bytes in {} (neither the dump nor the module's file supplies them; a writable section is process state and is not taken from the file); {}",
                        missing.join(", "),
                        disk_outcome(code.disk_image_outcome(base)),
                    ),
                ));
            }
            continue;
        }
        let functions = match FunctionMap::of_mapped_memory_with(code, base, Some(&types), &maps) {
            Ok(map) => function_spans(&map),
            Err(error) if crate::cancel::is_cancelled(&error) => return Err(Cancelled),
            Err(error) => {
                refusals.push(refused(
                    CENSUS_FUNCTIONS_NOT_RECOVERED,
                    path,
                    format!("its function map was not built, so the census has no list of its functions and a frame in its code is judged only where a destructor or a called entry names it: {error:#}"),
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
///
/// `widths` are the pointer widths the dump holds a vftable of. A world of
/// another width is passed over whole: there is nothing of it to find, so
/// neither its threads nor a refusal about them say anything (the owner's
/// ruling, task K2 stage GREEN part 2).
///
/// Every world this **drops** is said by name in `refusals` (`PE0191`): a
/// TEB that does not prove, a `StackBase` or `StackLimit` the dump does not
/// hold, a stack whose limit is not below its base, and an architecture
/// whose stacks the census does not read. Before task K2 stage GREEN part 2
/// each of those was a silent `continue`, and the objects on the dropped
/// stack read as nowhere while the objects its thread was constructing read
/// `live`.
fn thread_roots(
    loader: &MinidumpLoader<'_>,
    widths: &BTreeSet<u8>,
    refusals: &mut Vec<Refusal>,
) -> Vec<ThreadRoots> {
    let presented = match loader.architecture() {
        ProcessArchitecture::X64 => TebWidth::Bits64,
        ProcessArchitecture::X86 => TebWidth::Bits32,
        other => {
            if !widths.is_empty() {
                refusals.push(refused(
                    CENSUS_STACK_UNBOUNDED,
                    "every thread's stack",
                    format!("the dump is of a {other:?} process and the census reads the stacks of the x86 and x86-64 worlds only: no thread's stack is read, no object is reported on one, and no construction or destruction is judged"),
                ));
            }
            return Vec::new();
        }
    };
    let memory = loader.memory_view();
    let words = MemoryWords(&memory);
    let listed = loader.listed_tebs();
    let mut out = Vec::new();
    for width in [presented, presented.other()] {
        let bytes = match width {
            TebWidth::Bits32 => 4u8,
            TebWidth::Bits64 => 8u8,
        };
        if !widths.contains(&bytes) {
            continue;
        }
        let world = u32::from(bytes) * 8;
        let drop = |refusals: &mut Vec<Refusal>, thread_id: u32, why: String| {
            refusals.push(refused(
                CENSUS_STACK_UNBOUNDED,
                format!("thread {thread_id} {world}-bit stack"),
                format!("{why}; so this world of the thread is not read: an object on its stack is reported nowhere, and nothing it is constructing or destroying is judged from it"),
            ));
        };
        // Every thread's context at this width in one pass: the thread list
        // and the system-info stream are parsed once, not once per thread.
        let mut contexts: BTreeMap<u32, _> = loader.contexts_of_width(width).into_iter().collect();
        for &(thread_id, teb) in &listed {
            let (low, high) = match world_stack(&words, thread_id, teb, width) {
                Ok(stack) => stack,
                Err(why) => {
                    drop(refusals, thread_id, why);
                    continue;
                }
            };
            let roots = ThreadRoots::new(thread_id, bytes, (low, high));
            out.push(
                match contexts
                    .remove(&thread_id)
                    .unwrap_or_else(|| loader.thread_context_of_width(thread_id, width))
                {
                    Ok(of_width) => {
                        roots.with_context(of_width.context.rsp(), of_width.context.gprs().to_vec())
                    }
                    Err(refusal) => roots.without_context(refusal.to_string()),
                },
            );
        }
    }
    out
}

/// What one world of one thread gives the census: `[StackLimit, StackBase)`
/// out of its proven TEB of that world, or the sentence saying why the
/// census drops the world — the TEB does not prove, the dump does not hold
/// `StackBase` or `StackLimit`, or the limit is not below the base. Each is a
/// `PE0191` in [`thread_roots`]; before task K2 stage GREEN part 2 each was
/// a silent `continue`.
pub(super) fn world_stack(
    words: &dyn TebWords,
    thread_id: u32,
    listed_teb: u64,
    width: TebWidth,
) -> Result<(u64, u64), String> {
    let proven = teb_of_width(words, thread_id, listed_teb, width)
        .map_err(|refusal| format!("its TEB of this world is not proven: {refusal}"))?;
    let layout = width.layout();
    let read = |at: u64| -> Option<u64> {
        match width {
            TebWidth::Bits32 => words.u32_at(at).map(u64::from),
            TebWidth::Bits64 => words.u64_at(at),
        }
    };
    let (Some(high), Some(low)) = (
        read(layout.stack_base(proven.address)),
        read(layout.stack_limit(proven.address)),
    ) else {
        return Err(format!(
            "the dump does not hold StackBase or StackLimit in its TEB at {:#x}",
            proven.address
        ));
    };
    if low >= high {
        return Err(format!(
            "its TEB at {:#x} names StackLimit {low:#x} at or above StackBase {high:#x}, which is no stack",
            proven.address
        ));
    }
    Ok((low, high))
}

use crate::limits::MAX_PAGES_ASKED;

/// Each section named in `scanned` (the sections the type scan read) that
/// holds pages `code` cannot read, as `` `name` (N of M bytes) ``. Empty
/// when every page of them reads, or when the headers do not.
pub(super) fn unread_scanned(code: &dyn MemoryTrait, base: u64, scanned: &[String]) -> Vec<String> {
    use remu64::memory::Stretch;
    const PAGE: u64 = 0x1000;
    let mut out = Vec::new();
    let mut asked = 0u64;
    for (name, start, len) in section_rows(code, base) {
        if !scanned.contains(&name) {
            continue;
        }
        let end = start.saturating_add(len.div_ceil(PAGE) * PAGE);
        let mut at = start;
        let mut absent = 0u64;
        while at < end && asked < MAX_PAGES_ASKED {
            asked += 1;
            let next = match code.stretch_at(at) {
                Stretch::Absent { end: stop } => {
                    let stop = stop.clamp(at + 1, end);
                    absent += stop - at;
                    stop
                }
                Stretch::Held { end: stop } | Stretch::Zero { end: stop } => {
                    stop.clamp(at + 1, end)
                }
                _ => {
                    let page_end = ((at / PAGE) + 1).saturating_mul(PAGE).min(end);
                    if code.read(at, &mut [0u8; 1]).is_err() {
                        absent += page_end - at;
                    }
                    page_end
                }
            };
            at = next;
        }
        if absent != 0 {
            out.push(format!(
                "`{name}` ({absent:#x} of {:#x} bytes)",
                end - start
            ));
        }
    }
    out
}

/// `(name, start, virtual size)` of each section of the image at `base`,
/// read through `code`; empty when its headers do not read.
fn section_rows(code: &dyn MemoryTrait, base: u64) -> Vec<(String, u64, u64)> {
    use super::prepare::read_up_to;
    let dos = read_up_to(code, base, 0x40);
    if dos.len() < 0x40 || dos[0] != b'M' || dos[1] != b'Z' {
        return Vec::new();
    }
    let lfanew = u64::from(u32::from_le_bytes([
        dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f],
    ]));
    let pe = read_up_to(code, base.saturating_add(lfanew), 0x18);
    if pe.len() < 0x18 || &pe[..4] != b"PE\0\0" {
        return Vec::new();
    }
    let count = usize::from(u16::from_le_bytes([pe[6], pe[7]])).min(96);
    let optional = u64::from(u16::from_le_bytes([pe[20], pe[21]]));
    let Some(table) = base
        .checked_add(lfanew)
        .and_then(|a| a.checked_add(0x18 + optional))
    else {
        return Vec::new();
    };
    let rows = read_up_to(code, table, count * 40);
    let (rows, _) = rows.as_chunks::<40>();
    rows.iter()
        .map(|row| {
            let name_len = row[..8].iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&row[..name_len]).into_owned();
            let size = u64::from(u32::from_le_bytes([row[8], row[9], row[10], row[11]]));
            let rva = u64::from(u32::from_le_bytes([row[12], row[13], row[14], row[15]]));
            (name, base.saturating_add(rva), size)
        })
        .collect()
}

/// What the disk-image search said about a module, in the words a refusal
/// carries.
fn disk_outcome(outcome: Option<&DiskImageOutcome>) -> String {
    match outcome {
        Some(DiskImageOutcome::Found {
            path,
            identity_checked,
        }) => format!(
            "its file {} (identity checked: {identity_checked:?}) served the read-only sections",
            path.display()
        ),
        Some(DiskImageOutcome::NoFileMatches { searched, .. }) => {
            format!("no file matched it ({} paths searched)", searched.len())
        }
        Some(DiskImageOutcome::Refused(refusal)) => format!("its file was refused: {refusal}"),
        _ => "no file was searched for it".to_string(),
    }
}
