//! The probe environment and the doors (feature `oracle`): the R21 design's
//! §2.2 (the build and the snapshot), §2.3 steps 1–6 (one run) and the
//! typed endings, work bounds and completed guest writes.

use crate::winapi::probe_pop::{Catalog, Origin, Request};
use crate::winapi::probe_trail::{Trail, Writer, Writers, WrittenBytes, read_any};
use crate::winapi::probe_work::{Stop as WorkStop, Work};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use remu64::memory::MemoryTrait;
use remu64::{
    AccessDirection, AccessKind, CowMemory, CpuState, Engine, FaultOutcome, HookAction,
    HookManager, Permission, Register,
};
use sha2::{Digest, Sha256};

use super::watch::Watch;
use super::*;
use crate::cancel::{Checkpoint, Stride};
use crate::diagnostics::{PROBE_ENGINE_STOPPED, PROBE_STEP_LIMIT, Refusal};
use crate::execution_controller::ExecutionHooks;
use crate::executor::FunctionExecutor;
use crate::fastcall::{ArgumentType, CallingConvention, ReturnKind};
use crate::limits::{
    PROBE_MAX_ACCESSES_CEILING, PROBE_MAX_ARG_SLOTS, PROBE_MAX_BYTES_WRITTEN_CEILING,
    PROBE_MAX_CALLS_RECORDED_CEILING, PROBE_MAX_STACK_WORDS, PROBE_MAX_STEPS_CEILING,
    PROBE_MAX_WRITES_RECORDED_CEILING,
};
use crate::pe_debug::{DebugPayload, read_pe_debug_directory};
use crate::pe_image::PeImage;
use crate::pe_imports::{ImportName, ThunkWidth};
use crate::process_trait::ModuleInfo;
use crate::process_trait::{DynamicFunctionTable, ProcessArchitecture, VmMemory};
use crate::tracer::InstructionTracer;
use crate::win32_call::{Abi, Win32Argument, setup_win32_call};
use crate::winapi::WinEnvState;
use crate::winapi::etw::EtwProviders;
use crate::winapi::exceptions::{
    ExceptionState, RunEnd, RunError, STATUS_ACCESS_VIOLATION, UnhandledException,
};
use crate::winapi::fls::FlsSlots;
use crate::winapi::heap::HeapAllocator;
use crate::winapi::movable::Movable;
use crate::winapi::object::HandleTable;
use crate::winapi::probe_assist::{RunRecords, TrampolineAssist};
#[cfg(test)]
use crate::winapi::probe_assist::{gpr_poison, xmm_poison};
use crate::winapi::thread_data;
use crate::winapi::tls::TlsSlots;
use crate::winapi::trampoline::Trampolines;
use crate::winapi::virtual_memory::VirtualRegions;
use crate::winapi::world::{self, WorldState};

mod contracts;

#[cfg(test)]
mod import_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod measurements;

/// The engine every probe runs on.
type GuestEngine = Engine<CowMemory<VmMemory>>;

/// One page.
const PAGE: u64 = 0x1000;

/// The bytes the probe arena spans: every scratch slot's page and the
/// unmapped guard page after it (the design's R3-3: 224 pages of VA).
pub(crate) const ARENA_BYTES: u64 = 2 * SCRATCH_SLOTS as u64 * PAGE;

/// The step between two candidate sentinel or poison offsets (the design's
/// M-4 and N-8).
const OFFSET_STEP: u64 = 0x0100_0000;

/// The x64 GPR poison range's first value before any offset (§2.3a): a
/// non-canonical address, so it is never mapped; the check is still made.
const POISON_64: u64 = 0x9015_0000_0000_0000;

/// The x86 GPR poison range before any offset: 64 KiB, checked page by page.
const POISON_32: u64 = 0x9015_0000;

/// How often the run asks the caller's cancel probe: every 64 steps.
const CANCEL_STRIDE: u32 = 64;

/// The GPRs by number, at 64 bits; a 32-bit guest uses the first eight.
const GPRS: [Register; 16] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::RBX,
    Register::RSP,
    Register::RBP,
    Register::RSI,
    Register::RDI,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
    Register::R12,
    Register::R13,
    Register::R14,
    Register::R15,
];

/// The XMM registers by number.
const XMMS: [Register; 16] = [
    Register::XMM0,
    Register::XMM1,
    Register::XMM2,
    Register::XMM3,
    Register::XMM4,
    Register::XMM5,
    Register::XMM6,
    Register::XMM7,
    Register::XMM8,
    Register::XMM9,
    Register::XMM10,
    Register::XMM11,
    Register::XMM12,
    Register::XMM13,
    Register::XMM14,
    Register::XMM15,
];

/// The number of the stack pointer among the GPRs: it takes no sentinel.
const RSP_NUMBER: usize = 4;

/// What `rdex::emulate` adds to one run, and what it takes from it.
pub(crate) struct Door<'a> {
    /// Memory mapped for this run: the address, the mapped size and what it
    /// starts with.
    pub buffers: Vec<(u64, u64, &'a [u8])>,
    /// GPR values laid over the ABI's, by number.
    pub registers: &'a [(u8, u64)],
    pub max_commit: u64,
    pub max_returned: usize,
    /// Taken for the run and given back in `out`.
    pub watch: Option<Watch>,
    /// The range whose last writers are wanted: its address and size.
    pub written: Option<(u64, usize)>,
    /// Where the simulated world's module handles go and what is in it, when the
    /// run has a world.
    pub world: Option<(u64, &'a world::World)>,
    /// The state the run starts from, and whether it goes on with the run that left it.
    pub from: Option<(std::rc::Rc<Saved>, bool)>,
    /// Bytes to write first.
    pub writes: &'a [(u64, Vec<u8>)],
    /// Stop at code the run wrote.
    pub until_written: bool,
    /// Stop at this instruction.
    pub until: Option<u64>,
    /// What the function returned that the run stopped at, and how many arguments it
    /// takes from the stack.
    pub answer: Option<(u64, u8)>,
    /// Where the world's libraries are: their code is not the program's own.
    pub libraries: (u64, u64),
    pub out: Option<DoorRun>,
}

pub(crate) struct DoorRun {
    pub work: Arc<Work>,
    pub regions: Regions,
    /// The step of each listed call and its first [`CALL_ARGS`] argument slots.
    pub args: Vec<(u64, Vec<u64>)>,
    pub watch: Watch,
    pub world: Option<WorldState>,
}

/// An import's arity is not known, so a fixed number of slots is kept.
const CALL_ARGS: usize = 8;

/// Everything the environment holds beyond its public face.
pub(crate) struct EnvState<'p> {
    executor: FunctionExecutor<'p>,
    /// The probe's own tracer (disabled): the executor's is private.
    tracer: InstructionTracer,
    width: AddressWidth,
    /// The image's range, for `WriteRegion::Image`.
    image: (u64, u64),
    /// The image's executable sections as `(start, end)`.
    executable: Vec<(u64, u64)>,
    /// The image's `RSDS` key, or its SHA-256: the first part of a derived
    /// `run_id`.
    image_key: Vec<u8>,
    pub(crate) arena_base: u64,
    pub(crate) sentinel_base: u64,
    pub(crate) poison_base: u64,
    /// The synthetic PEB's range, when the process invented one.
    peb: Option<(u64, u64)>,
    /// The image's thread-local data and entry point.
    thread_data: Option<crate::pe_image::TlsDirectory>,
    program_entry: Option<u64>,
    /// The TEB's range.
    teb: (u64, u64),
    pub(crate) snapshot: Snapshot,
    /// How the last run ended, if another can start there.
    ended: Option<Ended>,
    unbound: BTreeMap<u64, u64>,
    bound_iat: BTreeSet<u64>,
    unreadable_modules: Vec<(u64, u64, Refusal)>,
    pop_catalog: Option<Arc<Mutex<Catalog>>>,
    disk_images: Option<crate::disk_image::DiskImageOptions>,
    helper_cache: Option<HelperCache>,
    disk_cache: Option<DiskCache>,
}

struct Ended {
    /// The registers before the call that returned.
    before: Option<CpuState>,
    /// Where a run that did not return stopped.
    point: Option<Point>,
}

/// Where a run stopped.
#[derive(Clone)]
pub(crate) struct Point {
    rip: u64,
    entry_sp: u64,
    /// The addresses and mapped sizes of its buffer arguments.
    pub buffers: Vec<(u64, u64)>,
    pub libraries: (u64, u64),
    /// What it wrote, when it looked for code it wrote and found none yet.
    written: WrittenBytes,
    /// It called a function nothing answers; `rip` is where that returns to.
    pub waits: bool,
    last_instruction: Option<iced_x86::Instruction>,
}

/// What a run left, for others to start from.
pub(crate) struct Saved {
    snapshot: Snapshot,
    pub point: Option<Point>,
}

impl Saved {
    pub fn memory(&self) -> &CowMemory<VmMemory> {
        &self.snapshot.memory
    }

    /// The functions of libraries that the program can have a pointer to: the
    /// libraries known to have each, and its name.
    pub fn functions(&self) -> BTreeMap<u64, (Vec<String>, ImportName)> {
        let name = |name: &str| match name.rsplit_once('#').map(|(_, n)| n.parse()) {
            Some(Ok(ordinal)) => ImportName::Ordinal(ordinal),
            _ => ImportName::Named(name.into()),
        };
        let (trampolines, records) = (&self.snapshot.trampolines, &self.snapshot.run_records);
        let mut functions = BTreeMap::new();
        for own in trampolines.names() {
            let at = trampolines.address_of(own).expect("it has a name");
            let libraries = records.libraries.get(&at).into_iter().flatten();
            functions.insert(at, (Vec::from_iter(libraries.cloned()), name(own)));
        }
        if let Some(world) = &records.world {
            // An ordinal comes before the names, which are better.
            for (library, own, at) in world.exports() {
                functions.insert(at, (vec![library.into()], name(own)));
            }
        }
        functions
    }

    /// Whether the run's own thread was the current one.
    pub fn in_first_thread(&self) -> bool {
        let world = self.snapshot.run_records.world.as_ref();
        world.is_none_or(|world| world.threads.in_first())
    }
}

struct HelperCache {
    helpers: Vec<crate::crt_helpers::CrtHelper>,
    digest: [u8; 32],
    prepared: contracts::Prepared,
}
struct DiskCache {
    options: Option<crate::disk_image::DiskImageOptions>,
    nt: Option<std::ffi::OsString>,
    digest: [u8; 32],
}
impl DiskCache {
    fn get(
        cache: &mut Option<Self>,
        options: Option<&crate::disk_image::DiskImageOptions>,
        nt: Option<std::ffi::OsString>,
    ) -> [u8; 32] {
        // The caller supplies the effective environment value; disabled search
        // must not make a run identity depend on an irrelevant host variable.
        let nt = options.filter(|o| o.uses_nt_symbol_path()).and(nt);
        if !cache
            .as_ref()
            .is_some_and(|old| old.options.as_ref() == options && old.nt == nt)
        {
            *cache = Some(Self {
                options: options.cloned(),
                digest: Sha256::digest(format!("{options:?}|{nt:?}").as_bytes()).into(),
                nt,
            });
        }
        cache.as_ref().expect("cached").digest
    }
}

/// The guest state every probe starts from (§2.2 step 4): the memory, the
/// whole `CpuState`, and the per-run part of the environment's host-side
/// state. The shared caches (`modules`, `resource_languages`, `teb`,
/// `teb_layout`) are not restored; `unwind_tables` keeps the entries present
/// here and drops every entry filled after (R2-4).
/// Memory mapped at install is the frozen backing, so unmapping it is refused.
pub(crate) struct Snapshot {
    memory: CowMemory<VmMemory>,
    cpu: CpuState,
    heap: HeapAllocator,
    movable: BTreeMap<u64, Movable>,
    tls: TlsSlots,
    fls: FlsSlots,
    etw: EtwProviders,
    objects: HandleTable,
    virtual_memory: VirtualRegions,
    trampolines: Trampolines,
    dynamic_function_tables: Vec<DynamicFunctionTable>,
    exceptions: ExceptionState,
    run_records: RunRecords,
    /// How many modules the process has; a run's world adds its own.
    modules: usize,
    more_modules: Vec<ModuleInfo>,
    pub(crate) unwind_bases: BTreeSet<u64>,
}

impl Snapshot {
    /// Keep what is particular to one run of `first`'s environment.
    fn follow(&mut self, first: &Snapshot, state: &WinEnvState) {
        self.modules = first.modules;
        self.more_modules = state.modules[first.modules..].to_vec();
        // Another run may have had other modules at the same addresses.
        self.unwind_bases = first.unwind_bases.clone();
    }

    fn take(engine: &GuestEngine, state: &WinEnvState, peb: Option<(u64, u64)>) -> Snapshot {
        // Freeze the installed environment as the backing of a fresh
        // page-granular overlay. Cloning the installed overlay directly
        // makes its first stack write copy the whole mapped stack region
        // (256 MiB on x64), even though only one page changed.
        let mut memory = engine
            .memory
            .layer_with_shared_budget(|checkpoint| Arc::new(checkpoint) as VmMemory);
        // The overlay is a new one, and so is its record of what was stored in
        // the PEB: without one, a guest could not read back its own store.
        if let Some((base, _)) = peb {
            memory
                .begin_write_watch(base)
                .expect("the executor watched this page");
        }
        Self::take_over(memory, engine, state)
    }

    fn take_over(
        memory: CowMemory<VmMemory>,
        engine: &GuestEngine,
        state: &WinEnvState,
    ) -> Snapshot {
        // By name, so that a new field cannot be forgotten.
        let WinEnvState {
            run_records,
            trampolines,
            heap,
            movable,
            tls,
            fls,
            etw,
            teb: _,
            teb_layout: _,
            modules,
            objects,
            virtual_memory,
            unwind_tables,
            resource_languages: _,
            dynamic_function_tables,
            exceptions,
        } = state;
        Snapshot {
            memory,
            cpu: engine.cpu.clone(),
            heap: heap.clone(),
            movable: movable.clone(),
            tls: tls.clone(),
            fls: fls.clone(),
            etw: etw.clone(),
            objects: objects.clone(),
            virtual_memory: virtual_memory.clone(),
            trampolines: trampolines.clone(),
            dynamic_function_tables: dynamic_function_tables.clone(),
            exceptions: exceptions.clone(),
            run_records: run_records.clone(),
            modules: modules.len(),
            more_modules: Vec::new(),
            unwind_bases: unwind_tables.keys().copied().collect(),
        }
    }

    pub(crate) fn restore(&self, engine: &mut GuestEngine, state: &mut WinEnvState) {
        engine.memory = self.memory.clone();
        engine.cpu = self.cpu.clone();
        state.heap = self.heap.clone();
        state.movable = self.movable.clone();
        state.tls = self.tls.clone();
        state.fls = self.fls.clone();
        state.etw = self.etw.clone();
        state.objects = self.objects.clone();
        state.virtual_memory = self.virtual_memory.clone();
        state.trampolines = self.trampolines.clone();
        state.dynamic_function_tables = self.dynamic_function_tables.clone();
        state.exceptions = self.exceptions.clone();
        state.run_records = self.run_records.clone();
        state.modules.truncate(self.modules);
        state.modules.extend_from_slice(&self.more_modules);
        state
            .unwind_tables
            .retain(|base, _| self.unwind_bases.contains(base));
    }
}

fn budget_refusal(error: &anyhow::Error) -> Option<(crate::BudgetResource, u64, u64)> {
    match error.downcast_ref::<remu64::EmulatorError>() {
        Some(remu64::EmulatorError::BudgetExhausted {
            resource,
            limit,
            spent,
        }) => Some((*resource, *limit, *spent)),
        _ => None,
    }
}

fn not_ready(what: &'static str, error: impl Into<anyhow::Error>) -> ProbeRefusal {
    let error = error.into();
    let cause = match budget_refusal(&error) {
        Some((resource, limit, spent)) => EnvironmentCause::BudgetExhausted {
            operation: what,
            resource,
            limit,
            spent,
        },
        _ => EnvironmentCause::Build {
            message: format!("{what}: {error:#}"),
        },
    };
    ProbeRefusal::EnvironmentNotReady(cause)
}

fn frame_failure(what: &'static str, error: impl Into<anyhow::Error>) -> ProbeRefusal {
    let error = error.into();
    match budget_refusal(&error) {
        Some((resource, limit, spent)) => ProbeRefusal::BudgetExhausted {
            operation: what,
            resource,
            limit,
            spent,
        },
        None => ProbeRefusal::FrameSetup {
            message: format!("{what}: {error:#}"),
        },
    }
}

/// The smallest multiple of [`OFFSET_STEP`] that leaves every one of
/// `candidates` unmapped and, at 32 bits, below 4 GiB; `None` if none of
/// the first 256 does.
fn clear_offset(
    candidates: &[u64],
    width: AddressWidth,
    mapped: impl Fn(u64) -> bool,
) -> Option<u64> {
    (0..256u64).map(|k| k * OFFSET_STEP).find(|offset| {
        candidates
            .iter()
            .all(|value| match value.checked_add(*offset) {
                Some(address) if width == AddressWidth::Bits32 && address > u64::from(u32::MAX) => {
                    false
                }
                Some(address) => !mapped(address),
                None => false,
            })
    })
}

/// A plain value at the guest's width.
fn at_width(value: u64, width: AddressWidth) -> u64 {
    match width {
        AddressWidth::Bits32 => value & 0xFFFF_FFFF,
        AddressWidth::Bits64 => value,
    }
}

impl<'p> ProbeEnvironment<'p> {
    /// The environment for probing functions of `image` in `process`
    /// (§2.2): the executor (zero-fill off), the Windows environment with
    /// its shims, every import slot of `image` bound to a trampoline, the
    /// probe arena, the sentinel and poison offsets, and the snapshot.
    pub fn new(
        process: &'p dyn ProcessTrait,
        image: &PeImage,
    ) -> Result<ProbeEnvironment<'p>, ProbeRefusal> {
        ProbeEnvironment::new_with(process, image, &ProbeOptions::new())
    }

    /// [`new`](Self::new), asking `options`' cancel probe before the build.
    pub fn new_with(
        process: &'p dyn ProcessTrait,
        image: &PeImage,
        options: &ProbeOptions,
    ) -> Result<ProbeEnvironment<'p>, ProbeRefusal> {
        Self::new_with_engine_budget(process, image, options, None)
    }

    pub(crate) fn new_with_engine_budget(
        process: &'p dyn ProcessTrait,
        image: &PeImage,
        options: &ProbeOptions,
        budget: Option<crate::Budget>,
    ) -> Result<ProbeEnvironment<'p>, ProbeRefusal> {
        let checkpoint = Checkpoint::new(options.cancel());
        if checkpoint.poll() {
            return Err(ProbeRefusal::Cancelled);
        }
        let width = match (process.get_architecture(), image.is_64_bit()) {
            (ProcessArchitecture::X64, true) => AddressWidth::Bits64,
            (ProcessArchitecture::X86, false) => AddressWidth::Bits32,
            _ => {
                return Err(ProbeRefusal::EnvironmentNotReady(
                    EnvironmentCause::WidthMismatch,
                ));
            }
        };
        let mut executor =
            FunctionExecutor::new(process).map_err(|e| not_ready("building the executor", e))?;
        if let Some(budget) = budget {
            executor
                .set_budget(budget)
                .map_err(|e| not_ready("installing the engine budget", e))?;
        }
        executor
            .install_windows_environment()
            .map_err(|e| not_ready("installing the Windows environment", e))?;

        let base = image.base();
        let image_key = image_key(image, &checkpoint)?;
        let executable: Vec<(u64, u64)> = image
            .sections()
            .iter()
            .filter(|section| section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0)
            .map(|section| {
                let start = base + u64::from(section.rva);
                let size = section.mapped_size.max(section.virtual_size);
                (start, start + u64::from(size))
            })
            .collect();

        let bound = super::bindings::bind(process, image, &mut executor)
            .map_err(|e| not_ready("binding probe imports", e))?;
        let slots = bound.slots;

        // The arena, below the stack band, placed by the bands' own search.
        let layout = executor.vm_context.layout;
        let arena_base = {
            let engine = &executor.vm_context.engine;
            layout
                .free_region_below_bands(process, ARENA_BYTES, |address| {
                    engine.memory.is_mapped(address)
                })
                .map_err(|e| not_ready("placing the probe arena", e))?
        };
        for slot in 0..u64::from(SCRATCH_SLOTS) {
            executor
                .vm_context
                .engine
                .memory
                .map(
                    arena_base + slot * 2 * PAGE,
                    PAGE as usize,
                    Permission::READ | Permission::WRITE,
                )
                .map_err(|e| not_ready("mapping the probe arena", e))?;
        }

        // The sentinel and poison offsets (M-4, N-8).
        let (sentinel_base, poison_base) = {
            let engine = &executor.vm_context.engine;
            let mapped = |address: u64| engine.memory.is_mapped(address);
            let plain: Vec<u64> = (0..HOME_SLOT_BASE + 4)
                .map(|n| at_width(plain_sentinel(n), width))
                .collect();
            let sentinel_base = clear_offset(&plain, width, mapped).ok_or(
                ProbeRefusal::EnvironmentNotReady(EnvironmentCause::SentinelsMapped),
            )?;
            let poison: Vec<u64> = match width {
                AddressWidth::Bits64 => vec![POISON_64],
                AddressWidth::Bits32 => (0..16).map(|page| POISON_32 + page * PAGE).collect(),
            };
            let poison_base = clear_offset(&poison, width, mapped).ok_or(
                ProbeRefusal::EnvironmentNotReady(EnvironmentCause::PoisonMapped),
            )?;
            (sentinel_base, poison_base)
        };

        executor.reset_call_stack();
        let environment = executor
            .environment
            .as_ref()
            .expect("the environment was installed above");
        let teb = environment.state().teb;
        let peb = process.synthetic_peb().map(|peb| (peb.base(), peb.end()));
        let snapshot = Snapshot::take(&executor.vm_context.engine, environment.state(), peb);

        let pop_catalog = if width == AddressWidth::Bits32 {
            let mut catalog = Catalog::new(process, base, options.disk_images.clone())
                .map_err(|e| not_ready("building x86 pop catalog", e))?;
            catalog.configure(options.disk_images.as_ref(), options.cancel().cloned());
            for (site, requests) in pop_requests(&slots, environment.state()) {
                let name = environment
                    .state()
                    .trampolines
                    .name_at(site)
                    .expect("bound slot");
                if environment.is_implemented(name) {
                    continue;
                }
                for request in requests {
                    if matches!(
                        catalog.resolve(&request),
                        Err(crate::winapi::probe_pop::Refused::Cancelled)
                    ) {
                        return Err(ProbeRefusal::Cancelled);
                    }
                }
            }
            Some(Arc::new(Mutex::new(catalog)))
        } else {
            None
        };
        let bound_iat = slots.iter().map(|slot| slot.iat_va).collect();
        Ok(ProbeEnvironment {
            process,
            slots,
            build_findings: bound.findings.clone(),
            state: Box::new(EnvState {
                executor,
                tracer: InstructionTracer::new(false),
                width,
                image: (base, base + image.size_of_image()),
                executable,
                image_key,
                arena_base,
                sentinel_base,
                poison_base,
                peb,
                thread_data: image.tls_directory().ok().flatten(),
                program_entry: image.entry_point(),
                teb: (teb, teb + layout.teb().size),
                snapshot,
                ended: None,
                unbound: bound.unbound,
                bound_iat,
                pop_catalog,
                disk_images: options.disk_images.clone(),
                helper_cache: None,
                disk_cache: None,
                unreadable_modules: bound.unreadable_ranges,
            }),
        })
    }
}

/// `IMAGE_SCN_MEM_EXECUTE`.
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// The image's `RSDS` GUID and age, or the SHA-256 of its mapped bytes
/// when it has none or was patched.
fn image_key(image: &PeImage, checkpoint: &Checkpoint<'_>) -> Result<Vec<u8>, ProbeRefusal> {
    if !image.is_patched()
        && let Ok(entries) = read_pe_debug_directory(image)
    {
        for entry in entries {
            if let DebugPayload::CodeView(info) = entry.payload {
                let mut key = info.guid.to_vec();
                key.extend_from_slice(&info.age.to_le_bytes());
                return Ok(key);
            }
        }
    }
    let mut hasher = Sha256::new();
    let mut stride = checkpoint.stride(64);
    // Hash the complete mapped image, including headers and zero fill, in
    // bounded chunks. No allocation is sized from a PE-declared count.
    let mut bytes = [0u8; 4096];
    for start in (0..image.image().len()).step_by(bytes.len()) {
        if stride.tick() {
            return Err(ProbeRefusal::Cancelled);
        }
        let length = bytes.len().min(image.image().len() - start);
        image.image().copy_into(start, &mut bytes[..length]);
        hasher.update(&bytes[..length]);
    }
    Ok(hasher.finalize().to_vec())
}

impl<'p> EnvState<'p> {
    /// The engine and the environment's state, restored to the snapshot.
    #[cfg(test)]
    pub(crate) fn restore(&mut self) {
        self.restore_to(None);
    }

    /// Where the last run ended, for others to start there.
    pub(crate) fn save(&self) -> Option<Saved> {
        let ended = self.ended.as_ref()?;
        let environment = self.executor.environment.as_ref().expect("installed");
        let engine = &self.executor.vm_context.engine;
        let mut snapshot = Snapshot::take_over(engine.memory.clone(), engine, environment.state());
        snapshot.follow(&self.snapshot, environment.state());
        if let Some(cpu) = &ended.before {
            snapshot.cpu = cpu.clone();
            snapshot.cpu.tsc = engine.cpu.tsc;
            snapshot.cpu.mxcsr = engine.cpu.mxcsr;
            snapshot.cpu.fpu.control_word = engine.cpu.fpu.control_word;
        }
        Some(Saved {
            snapshot,
            point: ended.point.clone(),
        })
    }

    /// The image's addresses, and how wide its pointers are.
    pub(crate) fn image(&self) -> (u64, u64, ThunkWidth) {
        let width = match self.width {
            AddressWidth::Bits64 => ThunkWidth::Bits64,
            _ => ThunkWidth::Bits32,
        };
        (self.image.0, self.image.1, width)
    }

    /// Memory before any run.
    pub(crate) fn first_memory(&self) -> &CowMemory<VmMemory> {
        &self.snapshot.memory
    }

    /// The same, or restored to what another run left.
    pub(crate) fn restore_to(&mut self, saved: Option<&Saved>) {
        self.ended = None;
        let environment = self
            .executor
            .environment
            .as_mut()
            .expect("the environment was installed at build");
        saved
            .map_or(&self.snapshot, |saved| &saved.snapshot)
            .restore(
                &mut self.executor.vm_context.engine,
                environment.state_mut(),
            );
    }

    /// Where `size` bytes can be mapped for the next run.
    pub(crate) fn place(&self, process: &dyn ProcessTrait, size: u64) -> Result<u64, ProbeRefusal> {
        let context = &self.executor.vm_context;
        let arena = self.arena_base..self.arena_base + ARENA_BYTES;
        context
            .layout
            .free_region_below_bands(process, size, |address| {
                arena.contains(&address) || context.engine.memory.is_mapped(address)
            })
            .map_err(|e| frame_failure("placing the argument buffers", e))
    }

    /// The most bytes `VirtualAlloc` had committed at once in the last run.
    pub(crate) fn peak_commit(&self) -> u64 {
        let environment = self
            .executor
            .environment
            .as_ref()
            .expect("installed at build");
        environment.state().virtual_memory.peak_commit
    }

    /// The engine: as the last run left it, until the next restore.
    pub(crate) fn engine(&mut self) -> &mut GuestEngine {
        &mut self.executor.vm_context.engine
    }

    /// The Windows environment's state (tests and measurements).
    #[cfg(test)]
    pub(crate) fn win_state(&mut self) -> &mut WinEnvState {
        self.executor
            .environment
            .as_mut()
            .expect("installed at build")
            .state_mut()
    }

    /// Take the snapshot again from the state as it is now (tests: seed a
    /// handle the environment holds, as a dump's handle table would).
    #[cfg(test)]
    pub(crate) fn retake_snapshot(&mut self) {
        let environment = self.executor.environment.as_ref().expect("installed");
        let engine = &self.executor.vm_context.engine;
        self.snapshot = Snapshot::take(engine, environment.state(), self.peb);
    }

    fn is_executable(&self, va: u64) -> bool {
        self.executable
            .iter()
            .any(|&(start, end)| start <= va && va < end)
    }

    /// Set the registers and lay the frame of a call. Gives the stack pointer at the
    /// entry and the sentinel words above the arguments.
    fn lay_frame(
        &mut self,
        input: &ProbeInput<'_>,
        return_address: u64,
    ) -> Result<(u64, Vec<u64>), ProbeRefusal> {
        let width = self.width;
        let gprs = match width {
            AddressWidth::Bits32 => 8,
            AddressWidth::Bits64 => 16,
        };

        // Step 3 before step 2: every register takes its sentinel, then the
        // marshaller overwrites the argument registers.
        let gpr_values: Vec<u64> = (0..gprs as u8)
            .map(|n| self.entry_value(&input.sentinels, n))
            .collect();
        let xmm_values: Vec<u128> = (0..gprs as u8)
            .map(|k| {
                input
                    .sentinels
                    .xmm
                    .iter()
                    .find(|(register, _)| *register == k)
                    .map_or(xmm_sentinel(k), |(_, value)| *value)
            })
            .collect();
        let mut slot_values: Vec<(ProbeArg, Option<u64>)> = Vec::new();
        let mut slot = 0u8;
        for arg in &input.args {
            let consumed = match (arg, width) {
                (ProbeArg::Int64Pair(_) | ProbeArg::Double(_), AddressWidth::Bits32) => 2,
                _ => 1,
            };
            let sentinel = matches!(arg, ProbeArg::Sentinel)
                .then(|| self.entry_value(&input.sentinels, ARG_SLOT_BASE + slot));
            slot_values.push((*arg, sentinel));
            slot += consumed;
        }

        let vm = &mut self.executor.vm_context;
        for (n, value) in gpr_values.iter().enumerate() {
            if n != RSP_NUMBER {
                vm.engine.reg_write(GPRS[n], *value);
            }
        }
        for (k, value) in xmm_values.iter().enumerate() {
            vm.engine.xmm_write(XMMS[k], *value);
        }
        vm.engine.reg_write(Register::RFLAGS, 0x202);

        let (entry_sp, words_at, word_bytes) = match width {
            AddressWidth::Bits64 => {
                let args: Vec<ArgumentType> = slot_values
                    .iter()
                    .map(|(arg, sentinel)| match arg {
                        ProbeArg::Int(value) | ProbeArg::Int64Pair(value) => {
                            ArgumentType::Integer(*value)
                        }
                        ProbeArg::Float(bits) => ArgumentType::Float32(f32::from_bits(*bits)),
                        ProbeArg::Double(bits) => ArgumentType::Float(f64::from_bits(*bits)),
                        _ => ArgumentType::Integer(sentinel.unwrap_or_default()),
                    })
                    .collect();
                let stack_args = args.len().saturating_sub(4) as u64;
                CallingConvention::setup_fastcall(vm, args, return_address, ReturnKind::InRegister)
                    .map_err(|e| frame_failure("laying the Win64 frame", e))?;
                let entry_sp = vm.engine.reg_read(Register::RSP);
                (entry_sp, entry_sp + 0x28 + 8 * stack_args, 8)
            }
            AddressWidth::Bits32 => {
                let abi = match input.abi {
                    ProbeAbi::Cdecl => Abi::Cdecl32,
                    ProbeAbi::Stdcall => Abi::Stdcall32,
                    ProbeAbi::Fastcall => Abi::Fastcall32,
                    ProbeAbi::Thiscall => Abi::Thiscall32,
                    ProbeAbi::Win64 => {
                        return Err(ProbeRefusal::AbiNotForWidth {
                            abi: input.abi,
                            width,
                        });
                    }
                };
                let args: Vec<Win32Argument> = slot_values
                    .iter()
                    .map(|(arg, sentinel)| match arg {
                        ProbeArg::Int(value) => Win32Argument::Integer(*value as u32),
                        ProbeArg::Int64Pair(value) => Win32Argument::Integer64(*value),
                        ProbeArg::Float(bits) => Win32Argument::Float(f32::from_bits(*bits)),
                        ProbeArg::Double(bits) => Win32Argument::Double(f64::from_bits(*bits)),
                        _ => Win32Argument::Integer(sentinel.unwrap_or_default() as u32),
                    })
                    .collect();
                let marshalled =
                    setup_win32_call(vm, abi, args, return_address, ReturnKind::InRegister)
                        .map_err(|e| frame_failure("laying the 32-bit frame", e))?;
                (
                    marshalled.entry_esp,
                    marshalled.entry_esp + 4 + marshalled.argument_bytes,
                    4,
                )
            }
        };

        let mut stack_entry = Vec::new();
        for k in 0..input.sentinels.stack_words {
            let value = self.entry_value(&input.sentinels, STACK_SLOT_BASE + k as u8);
            stack_entry.push(value);
            let at = words_at + u64::from(k) * word_bytes;
            self.write_word(at, value, word_bytes)?;
        }
        if width == AddressWidth::Bits64 {
            for h in 0..4u8 {
                let value = plain_sentinel(HOME_SLOT_BASE + h) + self.sentinel_base;
                self.write_word(entry_sp + 8 + 8 * u64::from(h), value, 8)?;
            }
        }
        Ok((entry_sp, stack_entry))
    }

    /// The refusals of §2.3 step 1, in order.
    fn refuse(&self, input: &ProbeInput<'_>) -> Result<(), ProbeRefusal> {
        let x64_abi = input.abi == ProbeAbi::Win64;
        if x64_abi != (self.width == AddressWidth::Bits64) {
            return Err(ProbeRefusal::AbiNotForWidth {
                abi: input.abi,
                width: self.width,
            });
        }
        let slots = argument_slots(input, self.width);
        if slots > PROBE_MAX_ARG_SLOTS {
            return Err(ProbeRefusal::TooManyArguments {
                slots,
                max: PROBE_MAX_ARG_SLOTS,
            });
        }
        let limits = &input.limits;
        for (limit, value, ceiling) in [
            (
                ProbeLimitName::MaxSteps,
                limits.max_steps,
                PROBE_MAX_STEPS_CEILING,
            ),
            (
                ProbeLimitName::MaxBytesWritten,
                limits.max_bytes_written,
                PROBE_MAX_BYTES_WRITTEN_CEILING,
            ),
            (
                ProbeLimitName::MaxAccesses,
                limits.max_accesses,
                PROBE_MAX_ACCESSES_CEILING,
            ),
            (
                ProbeLimitName::MaxWritesRecorded,
                limits.max_writes_recorded as u64,
                PROBE_MAX_WRITES_RECORDED_CEILING as u64,
            ),
            (
                ProbeLimitName::MaxCallsRecorded,
                limits.max_calls_recorded as u64,
                PROBE_MAX_CALLS_RECORDED_CEILING as u64,
            ),
            (
                ProbeLimitName::StackWords,
                u64::from(input.sentinels.stack_words),
                u64::from(PROBE_MAX_STACK_WORDS),
            ),
        ] {
            if value > ceiling {
                return Err(ProbeRefusal::LimitAboveCeiling {
                    limit,
                    value,
                    ceiling,
                });
            }
        }
        if !self.is_executable(input.entry_va) {
            return Err(ProbeRefusal::EntryNotExecutable { va: input.entry_va });
        }
        Ok(())
    }

    /// The entry value of slot `n` (a GPR, a stack word or an argument
    /// slot) under `sentinels`.
    fn entry_value(&self, sentinels: &ProbeSentinels, n: u8) -> u64 {
        match sentinels.kind {
            SentinelKind::ScratchPointers if n < SCRATCH_SLOTS => {
                scratch_pointer(self.arena_base, n)
            }
            _ => {
                let default = at_width(plain_sentinel(n), self.width);
                let chosen = if n < STACK_SLOT_BASE {
                    sentinels
                        .plain_gpr
                        .iter()
                        .find(|(register, _)| *register == n)
                        .map_or(default, |(_, value)| at_width(*value, self.width))
                } else {
                    default
                };
                if chosen == default {
                    default + self.sentinel_base
                } else {
                    at_width(chosen, self.width)
                }
            }
        }
    }

    /// One probe: restore, refuse, lay the frame and the sentinels, run, map
    /// the ending (§2.3).
    pub(crate) fn probe(
        &mut self,
        process: &dyn ProcessTrait,
        slots: &[ProbeImportSlot],
        input: &ProbeInput<'_>,
        checkpoint: &Checkpoint<'_>,
        options: &ProbeOptions,
        mut door: Option<&mut Door<'_>>,
    ) -> Result<ProbeReport, ProbeRefusal> {
        let from = door.as_ref().and_then(|door| door.from.clone());
        self.restore_to(from.as_ref().map(|(saved, _)| &**saved));
        self.refuse(input)?;
        let width = self.width;
        let before = door.is_some().then(|| self.engine().cpu.clone());
        let return_address = self.executor.vm_context.layout.return_sentinel();
        let resumed = from
            .as_ref()
            .and_then(|(saved, resumes)| saved.point.as_ref().filter(|_| *resumes));
        let (entry_sp, stack_entry) = match resumed {
            Some(point) => (point.entry_sp, Vec::new()),
            None => self.lay_frame(input, return_address)?,
        };
        if let Some(door) = &door {
            let engine = &mut self.executor.vm_context.engine;
            for (number, value) in door.registers {
                engine.reg_write(GPRS[usize::from(*number)], at_width(*value, width));
            }
            for (va, bytes) in door.writes {
                engine
                    .memory
                    .write_code(*va, bytes)
                    .map_err(|e| frame_failure("writing into the state", e))?;
            }
            for (va, size, bytes) in door.buffers.iter().filter(|_| resumed.is_none()) {
                engine
                    .memory
                    .map(*va, *size as usize, Permission::READ | Permission::WRITE)
                    .and_then(|()| engine.memory.write(*va, bytes))
                    .map_err(|e| frame_failure("laying an argument buffer", e))?;
            }
        }
        if let Some((value, arguments)) = door.as_ref().and_then(|door| door.answer) {
            // Its return address, and its arguments if it takes them away.
            let words = match width {
                AddressWidth::Bits32 => 4 * (1 + u64::from(arguments)),
                _ => 8,
            };
            let engine = &mut self.executor.vm_context.engine;
            let sp = engine.reg_read(Register::RSP).wrapping_add(words);
            engine.reg_write(Register::RSP, at_width(sp, width));
            engine.reg_write(Register::RAX, at_width(value, width));
        }
        let environment = self.executor.environment.as_mut();
        let environment = environment.expect("installed at build");
        let stack = environment.layout().stack();
        let stack = (stack.base, stack.end());
        let state = environment.state_mut();
        let program = self.image.0;
        let own_data = self.thread_data.clone().map(|data| (program, data));
        let new = door.is_some() && from.is_none();
        let mut thread_data = Vec::from_iter(own_data.filter(|_| new));
        if let Some((base, own)) = door.as_ref().and_then(|door| door.world) {
            let peb = self.peb.map(|(start, _)| start);
            let imports = slots.iter();
            let imports =
                imports.filter_map(|slot| Some((slot.iat_va, slot.imported_as.as_ref()?)));
            let engine = &mut self.executor.vm_context.engine;
            world::install(engine, state, base, own, peb, imports, &mut thread_data)
                .and_then(|()| world::tell_stack(engine, state, stack))
                .map_err(|e| frame_failure("laying out the simulated world", e))?;
        }
        let engine = &mut self.executor.vm_context.engine;
        let new_data = from.is_none()
            && thread_data::install(engine, state, self.teb.0, program, &thread_data)
                .map_err(|e| frame_failure("laying out thread-local data", e))?;
        if let Some(world) = state.run_records.world.as_mut().filter(|_| from.is_none()) {
            world.threads.data = new_data.then(|| thread_data.clone());
            let starts = self.program_entry == Some(input.entry_va);
            thread_data.retain(|(base, _)| starts || *base != program);
            let callbacks = thread_data.into_iter();
            world.callbacks = callbacks.map(|(at, data)| (at, data.callbacks)).collect();
        }
        let regs_entry = self.registers();

        let (helper_digest, prepared) = if let Some(helpers) = input.crt_helpers {
            let matches =
                self.helper_cache.as_ref().is_some_and(|old| {
                    old.helpers.len() == helpers.helpers.len()
                        && old.helpers.iter().zip(&helpers.helpers).all(|(a, b)| {
                            a.body == b.body && a.kind == b.kind && a.effect == b.effect
                        })
                });
            if !matches {
                let roles: Vec<_> = helpers
                    .helpers
                    .iter()
                    .map(|h| (&h.body, &h.kind, &h.effect))
                    .collect();
                let digest = Sha256::digest(format!("{roles:?}").as_bytes()).into();
                let prepared = contracts::build(
                    Some(helpers),
                    slots,
                    self.image.0,
                    &self.executor.vm_context.engine.memory,
                    width,
                    &self.image_key,
                );
                self.helper_cache = Some(HelperCache {
                    helpers: helpers.helpers.clone(),
                    digest,
                    prepared,
                });
            }
            let cached = self.helper_cache.as_ref().expect("cached");
            (cached.digest, cached.prepared.clone())
        } else {
            ([0; 32], contracts::Prepared::default())
        };
        let disk = options.disk_images.as_ref().or(self.disk_images.as_ref());
        let nt = disk
            .filter(|d| d.uses_nt_symbol_path())
            .and_then(|_| std::env::var_os("_NT_SYMBOL_PATH"));
        let disk_digest = DiskCache::get(&mut self.disk_cache, disk, nt);
        let config_digest = (helper_digest, disk_digest);
        // Step 4: the run.
        let engine = &mut self.executor.vm_context.engine;
        let entry = resumed.map_or(input.entry_va, |point| point.rip);
        engine.reg_write(Register::RIP, entry);
        let layout = self.executor.vm_context.layout;
        let regions = Regions {
            arena: (self.arena_base, self.arena_base + ARENA_BYTES),
            stack: (layout.stack().base, layout.stack().end()),
            entry_sp,
            image: self.image,
            heap: (layout.heap().base, layout.heap().end()),
            teb: self.teb,
            peb: self.peb,
        };
        let work = Work::new(
            input.limits.max_bytes_written,
            input.limits.max_accesses,
            options.cancel().cloned(),
        );
        if let Some(door) = &door {
            let mut trail = Trail::new(engine.memory.clone(), regions.edges(), door.max_returned);
            trail.writers = door
                .written
                .map(|(start, size)| Writers::new(&engine.memory, start, size));
            let _ = work.trail.set(Mutex::new(trail));
        }
        let watch = door.as_mut().and_then(|door| door.watch.take());
        let (outcome, record, assist, fatal, syscall, watch, last_instruction) = {
            let mut hooks = ProbeHooks {
                inner: ExecutionHooks::new(process, &mut self.tracer, None),
                limits: input.limits,
                steps: 0,
                stop: None,
                stride: checkpoint.stride(CANCEL_STRIDE),
                work: work.clone(),
                regions,
                writes: Vec::new(),
                write_index: BTreeMap::new(),
                last_write: None,
                writes_truncated: 0,
                pending_write: None,
                pending_bytes: (Vec::new(), Vec::new()),
                args: Vec::new(),
                watch,
                hits: Vec::new(),
                next_hit: 0,
                calls_truncated: 0,
                api_steps: 0,
                first_calls: BTreeMap::new(),
                last_hit_site: entry,
                last_instruction: resumed.and_then(|point| point.last_instruction),
                width,
                trampoline_band: (layout.trampolines().base, layout.trampolines().end()),
                until: door.as_ref().and_then(|door| door.until),
                earlier: resumed.map(|point| &point.written),
                foreign_code: door
                    .as_ref()
                    .filter(|door| door.until_written)
                    .map(|door| door.libraries),
                bound_iat: &self.bound_iat,
            };
            let environment = self
                .executor
                .environment
                .as_mut()
                .expect("installed at build");
            environment.state_mut().run_records.work = Some(work.clone());
            if let Some(door) = &door {
                environment.state_mut().virtual_memory.max_commit = door.max_commit;
            }
            let memory = &mut environment.state_mut().virtual_memory;
            memory.peak_commit = memory.committed_bytes();
            let mut assist = TrampolineAssist::new(
                width == AddressWidth::Bits32,
                self.poison_base,
                self.unbound.clone(),
            );
            assist.max_handler_runs = input.limits.max_calls_recorded;
            assist.continue_unchecked = input.unmodelled == UnmodelledPolicy::ContinueUnchecked;
            assist.pops = input
                .import_pops
                .map(|p| p.pops.clone())
                .unwrap_or_default();
            assist.catalog = self.pop_catalog.clone();
            if let Some(catalog) = &self.pop_catalog {
                catalog
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .configure(options.disk_images.as_ref(), options.cancel().cloned());
            }
            assist.requests = pop_requests(slots, environment.state());
            assist.contracts = prepared.slots;
            assist.preconditions = prepared.preconditions;
            environment.state_mut().run_records.assist = Some(assist);
            let engine = &mut self.executor.vm_context.engine;
            let beginning = match (&from, resumed) {
                (None, _) => world::Beginning::New,
                (_, None) => world::Beginning::After,
                _ => world::Beginning::Resumed,
            };
            let result = world::run(
                environment,
                engine,
                &mut hooks,
                self.image.0,
                entry,
                return_address,
                beginning,
            );
            if result.is_ok() {
                hooks.complete_write();
            }
            hooks.end_step(&self.executor.vm_context.engine, result.is_ok());
            environment.state_mut().run_records.work = None;
            hooks.writes.sort_by_key(|write| write.start);
            (
                result,
                RunRecord {
                    steps: hooks.steps,
                    stop: hooks.stop.or_else(|| {
                        work.stop.get().map(|stop| match stop {
                            WorkStop::Cancelled => ProbeStop::Cancelled,
                            WorkStop::Bytes { count, at } => ProbeStop::WorkLimit {
                                bound: WorkBound::BytesWritten,
                                count,
                                at,
                            },
                            WorkStop::Accesses { count, at } => ProbeStop::WorkLimit {
                                bound: WorkBound::Accesses,
                                count,
                                at,
                            },
                        })
                    }),
                    writes: hooks.writes,
                    writes_truncated: hooks.writes_truncated,
                    bytes_written: work.bytes.get(),
                    accesses: work.accesses.get(),
                    last_hit_site: hooks.last_hit_site,
                    hits: hooks.hits,
                    args: hooks.args,
                    calls_truncated: hooks.calls_truncated,
                    api_steps: hooks.api_steps,
                    first_calls: hooks.first_calls,
                },
                environment
                    .state_mut()
                    .run_records
                    .assist
                    .take()
                    .expect("probe installed an assist"),
                environment.state_mut().run_records.fatal.take(),
                environment.state_mut().run_records.unbound_syscall.take(),
                hooks.watch,
                hooks.last_instruction,
            )
        };

        if let Some(door) = &mut door {
            door.out = Some(DoorRun {
                work: work.clone(),
                regions,
                args: record.args,
                watch: watch.expect("the door gives a watch"),
                world: self
                    .executor
                    .environment
                    .as_ref()
                    .and_then(|e| e.state().run_records.world.clone()),
            });
        }

        // Step 6: the registers the instant the run ended.
        let regs_after = self.registers();
        let engine = &self.executor.vm_context.engine;
        let rip = at_width(engine.reg_read(Register::RIP), width);
        let sp_after = at_width(engine.reg_read(Register::RSP), width);

        // Step 5: the ending, by the order of C-1 (the slices after S1 add
        // their rules in their places).
        if record.stop == Some(ProbeStop::Cancelled) || checkpoint.was_cancelled() {
            return Err(ProbeRefusal::Cancelled);
        }
        // A step at a trampoline is a hit, and a return from a call-back the
        // world made is one too, with no entry in the log: leave those out and
        // pair each other hit with its own entry.
        let back_returns =
            std::mem::take(&mut *work.back_returns.lock().unwrap_or_else(|p| p.into_inner()));
        let log_index = |hit: &Hit| -> Option<u64> {
            if back_returns.binary_search(&hit.step).is_ok() {
                return None;
            }
            Some(hit.index - back_returns.partition_point(|&step| step < hit.step) as u64)
        };
        let calls: Vec<_> = record
            .hits
            .iter()
            .filter_map(|hit| {
                let index = log_index(hit)?;
                let entry = assist.log.get(index as usize)?;
                let environment = self.executor.environment.as_ref().expect("installed");
                let name = environment
                    .state()
                    .trampolines
                    .name_at(entry.site)
                    .unwrap_or("")
                    .to_string();
                let libraries = environment
                    .state()
                    .run_records
                    .libraries
                    .get(&entry.site)
                    .map(|v| v.iter().cloned().collect())
                    .unwrap_or_default();
                let unbound = self.unbound.contains_key(&entry.site);
                Some(ProbeCall {
                    index,
                    call_site: entry.exception_address.unwrap_or(hit.site),
                    return_address: hit.return_address,
                    libraries,
                    name: if unbound { String::new() } else { name },
                    modelled: call_model(entry),
                    returned: entry.returned,
                    iat_va: hit.iat_va,
                    callee_pop_used: if width == AddressWidth::Bits32 {
                        entry
                            .unchecked
                            .as_ref()
                            .map(|pop| (u64::from(pop.bytes), pop_source(&pop.origin)))
                    } else {
                        None
                    },
                    step: hit.step,
                    after_unchecked: entry.after_unchecked,
                    resumed: entry.resumed,
                })
            })
            .collect();
        // The cap counted call-back returns too; those past it are no calls.
        let listed_returns = record
            .hits
            .iter()
            .filter(|hit| log_index(hit).is_none())
            .count();
        let calls_truncated = record.calls_truncated - (back_returns.len() - listed_returns) as u64;
        let imports = {
            let environment = self.executor.environment.as_ref().expect("installed");
            let state = environment.state();
            let mut by_site: BTreeMap<u64, ImportCalls> = BTreeMap::new();
            for entry in &assist.log {
                let import = by_site.entry(entry.site).or_insert_with(|| ImportCalls {
                    name: if self.unbound.contains_key(&entry.site) {
                        String::new()
                    } else {
                        state
                            .trampolines
                            .name_at(entry.site)
                            .unwrap_or("")
                            .to_string()
                    },
                    libraries: state
                        .run_records
                        .libraries
                        .get(&entry.site)
                        .map(|v| v.iter().cloned().collect())
                        .unwrap_or_default(),
                    trampoline: entry.site,
                    calls: 0,
                    // A call the dispatcher made is made at the faulting
                    // instruction, as `ProbeCall::call_site` says.
                    first: record.first_calls.get(&entry.site).map(|&(site, step)| {
                        let site = if entry.dispatcher {
                            entry.exception_address.unwrap_or(site)
                        } else {
                            site
                        };
                        (site, step)
                    }),
                    answered: CallsByModel::default(),
                });
                import.calls += 1;
                import.answered.add(&call_model(entry));
            }
            let mut imports: Vec<_> = by_site.into_values().collect();
            imports.sort_by_key(|import| {
                (
                    import.first.map_or(u64::MAX, |(_, step)| step),
                    import.trampoline,
                )
            });
            imports
        };
        let typed_stop = assist.stop.as_ref().map(|stop| {
            let call_site = stop
                .exception_address
                .or_else(|| {
                    record
                        .hits
                        .iter()
                        .find(|hit| hit.index == stop.index)
                        .map(|hit| hit.site)
                })
                .unwrap_or(record.last_hit_site);
            if let Some(iat_va) = stop.unbound {
                let slot = slots
                    .iter()
                    .find(|slot| slot.iat_va == iat_va)
                    .expect("unbound slot retained");
                let SlotBinding::Unnamed { reason } = slot.binding else {
                    unreachable!("unbound map agrees with slots")
                };
                ProbeEnding::StoppedAtUnboundSlot {
                    iat_va,
                    original_target: slot.original_target.expect("dump target"),
                    reason,
                    call_site,
                }
            } else {
                let entry = &assist.log[stop.index as usize];
                let state = self
                    .executor
                    .environment
                    .as_ref()
                    .expect("installed")
                    .state();
                ProbeEnding::StoppedAtUnmodelledImport {
                    libraries: state
                        .run_records
                        .libraries
                        .get(&entry.site)
                        .map(|v| v.iter().cloned().collect())
                        .unwrap_or_default(),
                    name: state
                        .trampolines
                        .name_at(entry.site)
                        .unwrap_or("")
                        .to_string(),
                    call_site,
                    by_dispatcher: stop.by_dispatcher,
                }
            }
        });
        let records = &self
            .executor
            .environment
            .as_ref()
            .expect("installed")
            .state()
            .run_records;
        let ending = if let Err(RunError::Engine(remu64::EmulatorError::BudgetExhausted {
            resource,
            limit,
            spent,
        })) = &outcome
        {
            // Cancellation was handled above. A real refusal is not an
            // earlier shim observation or a normal per-call stop.
            ProbeEnding::BudgetExhausted {
                at: rip,
                resource: *resource,
                limit: *limit,
                spent: *spent,
            }
        } else if let Some(stop) = record.stop {
            match stop {
                ProbeStop::Cancelled => return Err(ProbeRefusal::Cancelled),
                ProbeStop::StepLimit => ProbeEnding::StepLimit {
                    steps: record.steps,
                },
                ProbeStop::WrittenCode { at } => ProbeEnding::WrittenCode { at },
                ProbeStop::Address { at } => ProbeEnding::ReachedAddress { at },
                ProbeStop::WorkLimit { bound, count, at } => {
                    ProbeEnding::WorkLimit { bound, count, at }
                }
                ProbeStop::PebRefused { field, at } => ProbeEnding::EnvironmentRefused {
                    at,
                    what: EnvironmentRefusal::PebField { field },
                },
            }
        } else if let Some(code) = records.world.as_ref().and_then(|world| world.exit) {
            ProbeEnding::Exited { code }
        } else if let Some((index, stop)) = assist.contract_stop
            && !matches!(stop, crate::winapi::probe_contract::ContractStop::Refused)
        {
            use crate::winapi::probe_contract::ContractStop;
            let at = assist.log[index as usize]
                .exception_address
                .or_else(|| {
                    record
                        .hits
                        .iter()
                        .find(|h| h.index == index)
                        .map(|h| h.site)
                })
                .unwrap_or(record.last_hit_site);
            match stop {
                ContractStop::Underflow {
                    entry_sp,
                    requested,
                } => ProbeEnding::StackOutOfRange {
                    at,
                    entry_sp,
                    requested,
                },
                ContractStop::FastFail => ProbeEnding::FastFail { code: 2, at },
                ContractStop::Stack { address } => ProbeEnding::UnmappedAccess {
                    address,
                    at,
                    kind: AccessKind::Write,
                },
                ContractStop::Cookie { address } => ProbeEnding::UnmappedAccess {
                    address,
                    at,
                    kind: AccessKind::Read,
                },
                ContractStop::Refused => unreachable!("excluded above"),
            }
        } else if let Some(ending) = typed_stop {
            ending
        } else if let Some(refusal) = records.shim_refusal.as_ref().filter(|r| matches!(&outcome, Err(RunError::Engine(error)) if crate::winapi::probe_assist::source_error_id(error) == Some(r.error))) {
            ProbeEnding::ShimRefused {
                at: refusal.at.unwrap_or(work.site.get()),
                api: refusal.api.clone(),
                reason: refusal.reason,
            }
        } else if let Some(unhandled) = records.nested_unhandled.as_ref().filter(|_| matches!(&outcome, Err(RunError::Engine(error)) if records.nested_error.is_some() && records.nested_error == crate::winapi::probe_assist::source_error_id(error))) {
            ending_of_unhandled(unhandled.exception(), engine)
        } else if let Some((at, mnemonic, kind)) = records.unsupported.as_ref().filter(|_| matches!(&outcome, Err(RunError::Engine(error)) if records.unsupported_error.is_some() && records.unsupported_error == crate::winapi::probe_assist::source_error_id(error))) {
            ProbeEnding::UnsupportedInstruction {
                at: at.unwrap_or(work.site.get()),
                mnemonic: mnemonic.clone(),
                kind: *kind,
            }
        } else {
            match outcome {
                Err(RunError::Unhandled(unhandled)) => ending_of_unhandled(&unhandled, engine),
                Err(RunError::UnhandledWithFrameEvidence(report)) => ending_of_unhandled(report.exception(), engine),
                Err(RunError::Engine(error))
                    if crate::winapi::probe_assist::unsupported_instruction(&error).is_some() =>
                {
                    let (at, mnemonic, kind) =
                        crate::winapi::probe_assist::unsupported_instruction(&error)
                            .expect("matched typed variant");
                    ProbeEnding::UnsupportedInstruction {
                        at: at.unwrap_or(work.site.get()),
                        mnemonic,
                        kind,
                    }
                }
                Err(RunError::NoModel(no_model)) => ProbeEnding::StoppedAtUnmodelledImport {
                    libraries: no_model.libraries,
                    name: no_model.name,
                    call_site: record.last_hit_site,
                    by_dispatcher: false,
                },
                _ if fatal.as_ref().is_some_and(|record| record.vector == 0x29) => {
                    let fatal = fatal.expect("checked above");
                    ProbeEnding::FastFail {
                        code: fatal.code,
                        at: fatal.site,
                    }
                }
                _ if syscall.is_some() => {
                    let syscall = syscall.expect("checked above");
                    ProbeEnding::EnvironmentRefused {
                        at: syscall.site,
                        what: match u32::try_from(syscall.number) {
                            Ok(number) => EnvironmentRefusal::UnboundSyscall { number },
                            Err(_) => EnvironmentRefusal::InvalidSyscallNumber {
                                number: syscall.number,
                            },
                        },
                    }
                }
                Ok(RunEnd::Reached) if rip == at_width(return_address, width) => {
                    ProbeEnding::Returned
                }
                Ok(_) => ProbeEnding::EngineStopped {
                    at: rip,
                    reason: EngineStopReason {
                        kind: EngineStopKind::StoppedBeforeReturn,
                        message: "the run stopped before the function returned".into(),
                    },
                },
                Err(error) => ProbeEnding::EngineStopped {
                    at: rip,
                    reason: EngineStopReason {
                        kind: match &error {
                            RunError::Engine(remu64::EmulatorError::HookError(_)) => {
                                EngineStopKind::Hook
                            }
                            RunError::Engine(remu64::EmulatorError::InvalidArgument(_)) => {
                                EngineStopKind::InvalidArgument
                            }
                            RunError::Engine(remu64::EmulatorError::FaultsInUserMode(_)) => {
                                EngineStopKind::FaultsInUserMode
                            }
                            _ => EngineStopKind::Other,
                        },
                        message: match &error {
                            RunError::Engine(error) => crate::winapi::probe_assist::source_error_message(error),
                            other => other.to_string(),
                        },
                    },
                },
            }
        };

        let returned = ending == ProbeEnding::Returned;
        let stopped = matches!(
            ending,
            ProbeEnding::StepLimit { .. }
                | ProbeEnding::WrittenCode { .. }
                | ProbeEnding::ReachedAddress { .. }
        );
        let waits = matches!(
            ending,
            ProbeEnding::StoppedAtUnmodelledImport { .. }
                | ProbeEnding::StoppedAtUnboundSlot { .. }
        );
        let back = match width {
            AddressWidth::Bits32 => engine.memory.read_u32(sp_after).map(u64::from),
            _ => engine.memory.read_u64(sp_after),
        };
        let rip = if waits { back.ok() } else { Some(rip) };
        let rip = rip.filter(|_| (stopped || waits) && records.paused);
        let paused = rip.is_some();
        if let Some(door) = door.filter(|_| returned || paused) {
            let buffers = door.buffers.iter().map(|(va, size, _)| (*va, *size));
            let mut written = WrittenBytes::default();
            if door.until_written && !matches!(ending, ProbeEnding::WrittenCode { .. }) {
                written = resumed.map_or(written, |point| point.written.clone());
                if let Some(trail) = work.trail() {
                    trail.add_written(&mut written);
                }
            }
            self.ended = Some(Ended {
                before: before.filter(|_| returned),
                point: rip.map(|rip| Point {
                    rip,
                    waits,
                    entry_sp,
                    buffers: buffers.collect(),
                    libraries: door.libraries,
                    written,
                    last_instruction,
                }),
            });
        }

        let mut findings = Diagnostics::default();
        for (start, end, finding) in &self.unreadable_modules {
            if assist
                .log
                .iter()
                .filter_map(|entry| self.unbound.get(&entry.site))
                .filter_map(|iat| slots.iter().find(|slot| slot.iat_va == *iat))
                .filter_map(|slot| slot.original_target)
                .any(|target| *start <= target && target < *end)
            {
                findings.push(finding.clone());
            }
        }
        let subject = format!("function at {:#x}", input.entry_va);
        if calls_truncated != 0 {
            findings.push(Refusal::degraded(
                subject.clone(),
                format!(
                    "{} additional trampoline calls were omitted from the public log",
                    calls_truncated
                ),
                crate::diagnostics::PROBE_CALLS_TRUNCATED,
            ));
        }
        if record.writes_truncated != 0 {
            findings.push(Refusal::degraded(
                subject.clone(),
                format!(
                    "{} additional completed guest writes were omitted from the public log",
                    record.writes_truncated
                ),
                crate::diagnostics::PROBE_WRITES_TRUNCATED,
            ));
        }
        if work.unchecked_step.get() != 0 {
            findings.push(Refusal::degraded(subject.clone(),format!("execution continued on a placeholder from step {}; later facts and the ending are Candidate",work.unchecked_step.get()),crate::diagnostics::PROBE_CONTINUED_UNCHECKED));
        }
        for entry in &assist.log {
            if let Some(contract) = &entry.contract {
                findings.push(Refusal::note(
                    subject.clone(),
                    format!("CRT contract {} applied ({})", contract.kind, contract.tier),
                    crate::diagnostics::PROBE_CRT_CONTRACT_APPLIED,
                ));
            }
        }
        let contract_refused = assist.contract_stop.is_some_and(|(_, stop)| {
            matches!(stop, crate::winapi::probe_contract::ContractStop::Refused)
        });
        let refused = assist.stop.as_ref().and_then(|stop| stop.refused);
        match &ending {
            ProbeEnding::StoppedAtUnmodelledImport { .. } if contract_refused => findings.push(Refusal::note(subject,"CRT contract refused: conflicting slot contracts or unmet precondition",crate::diagnostics::PROBE_CONTRACT_REFUSED)),
            ProbeEnding::StoppedAtUnmodelledImport { .. } if refused.is_some()=>findings.push(Refusal::note(subject,format!("continue refused: {:?}",refused.expect("checked")),crate::diagnostics::PROBE_CONTINUE_REFUSED)),
            ProbeEnding::StoppedAtUnmodelledImport { name, .. } => findings.push(Refusal::note(subject, format!("import {name} has no model"), crate::diagnostics::PROBE_STOPPED_AT_UNMODELLED_IMPORT)),
            ProbeEnding::StoppedAtUnboundSlot { iat_va, .. } => findings.push(Refusal::note(subject, format!("dump IAT slot {iat_va:#x} has no loader export name"), crate::diagnostics::PROBE_STOPPED_AT_UNBOUND_SLOT)),
            ProbeEnding::StepLimit { steps } => findings.push(Refusal::degraded(
                subject,
                format!(
                    "the run reached its budget of {steps} instructions: it was not seen to its end, and it is no verdict on the function"
                ),
                PROBE_STEP_LIMIT,
            )),
            ProbeEnding::WorkLimit { bound, count, .. } => findings.push(Refusal::degraded(
                subject, format!("the run reached the {bound:?} work bound at {count}: it was not seen to its end, and it is no verdict on the function"),
                crate::diagnostics::PROBE_WORK_LIMIT,
            )),
            ProbeEnding::BudgetExhausted { resource, limit, spent, at, .. } => findings.push(Refusal::degraded(
                subject,
                format!("the environment's {resource:?} budget stopped at {at:#x}: {spent} against limit {limit} {}; no function result", resource.unit()),
                crate::diagnostics::PROBE_WORK_LIMIT,
            )),
            ProbeEnding::EnvironmentRefused { what, .. } => findings.push(Refusal::note(
                subject, format!("the environment does not model {what:?}"),
                crate::diagnostics::PROBE_ENVIRONMENT_REFUSED,
            )),
            ProbeEnding::ShimRefused { api, reason, .. } => findings.push(Refusal::note(subject, format!("shim {api} refused: {reason}"), crate::diagnostics::PROBE_SHIM_REFUSED)),
            ProbeEnding::EngineStopped { reason, .. } => findings.push(Refusal::degraded(
                subject,
                format!(
                    "the run ended by an engine error that is none of the typed endings: {}",
                    reason.message
                ),
                PROBE_ENGINE_STOPPED,
            )),
            _ => {}
        }

        let reg_provenance = RegisterProvenance {
            gpr: regs_after
                .gpr
                .iter()
                .map(|value| provenance(&assist, u128::from(*value), false))
                .collect(),
            xmm: regs_after
                .xmm
                .iter()
                .map(|value| provenance(&assist, *value, true))
                .collect(),
        };
        let sp_after_minus_entry =
            (ending == ProbeEnding::Returned).then(|| sp_after.wrapping_sub(entry_sp) as i64);
        let run_id = input
            .run_id
            .clone()
            .unwrap_or_else(|| derived_run_id(&self.image_key, input, &config_digest));
        Ok(ProbeReport {
            ending,
            regs_entry,
            stack_entry,
            regs_after,
            reg_provenance,
            sp_after_minus_entry,
            calls,
            guest_handler_dispatches: assist.guest_handler_dispatches,
            handler_runs: assist.handler_runs,
            handler_runs_truncated: assist.handler_runs_truncated,
            calls_truncated,
            imports,
            api_steps: record.api_steps,
            writes: record.writes,
            writes_truncated: record.writes_truncated,
            steps: record.steps,
            bytes_written: record.bytes_written,
            accesses: record.accesses,
            unchecked_from_step: (work.unchecked_step.get() != 0)
                .then(|| work.unchecked_step.get()),
            sentinel_base: self.sentinel_base,
            poison_base: self.poison_base,
            run_id,
            findings,
        })
    }

    fn write_word(&mut self, at: u64, value: u64, bytes: u64) -> Result<(), ProbeRefusal> {
        let data = value.to_le_bytes();
        self.executor
            .vm_context
            .engine
            .memory
            .write(at, &data[..bytes as usize])
            .map_err(|e| frame_failure("writing a sentinel stack word", e))
    }

    fn registers(&self) -> RegisterFile {
        let engine = &self.executor.vm_context.engine;
        let count = match self.width {
            AddressWidth::Bits32 => 8,
            AddressWidth::Bits64 => 16,
        };
        RegisterFile {
            width: self.width,
            gpr: GPRS[..count]
                .iter()
                .map(|register| at_width(engine.reg_read(*register), self.width))
                .collect(),
            xmm: XMMS[..count]
                .iter()
                .map(|register| engine.xmm_read(*register))
                .collect(),
            rflags: engine.reg_read(Register::RFLAGS),
        }
    }
}

/// How many argument slots `input` lays: an `Int64Pair` is two at 32 bits.
fn argument_slots(input: &ProbeInput<'_>, width: AddressWidth) -> usize {
    input
        .args
        .iter()
        .map(|arg| match (arg, width) {
            (ProbeArg::Int64Pair(_) | ProbeArg::Double(_), AddressWidth::Bits32) => 2,
            _ => 1,
        })
        .sum()
}

/// `lowercase hex` of the first 16 bytes of SHA-256(image key, entry,
/// the input's `Debug` text without its references) (§3).
fn derived_run_id(
    image_key: &[u8],
    input: &ProbeInput<'_>,
    config: &([u8; 32], [u8; 32]),
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(image_key);
    hasher.update(input.entry_va.to_le_bytes());
    hasher.update(
        format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
            input.abi,
            input.args,
            input.sentinels,
            input.limits,
            input.unmodelled,
            input.import_pops
        )
        .as_bytes(),
    );
    hasher.update(config.0);
    hasher.update(config.1);
    hasher.finalize()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// An unhandled guest exception as an ending: an access violation on an
/// unmapped address is `UnmappedAccess` (rule 3), every other one a
/// `GuestException` (rule 4).
fn ending_of_unhandled(unhandled: &UnhandledException, engine: &GuestEngine) -> ProbeEnding {
    let record = &unhandled.record;
    if record.code == STATUS_ACCESS_VIOLATION
        && let [operation, address, ..] = record.information[..]
        && !engine.memory.is_mapped(address)
    {
        return ProbeEnding::UnmappedAccess {
            address,
            at: record.address,
            kind: match operation {
                1 => AccessKind::Write,
                8 => AccessKind::Fetch,
                _ => AccessKind::Read,
            },
        };
    }
    ProbeEnding::GuestException {
        code: record.code,
        at: record.address,
        depth: unhandled.depth,
    }
}

/// The probe's own stops (C-1: one channel, written once).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProbeStop {
    Cancelled,
    StepLimit,
    WrittenCode {
        at: u64,
    },
    Address {
        at: u64,
    },
    WorkLimit {
        bound: WorkBound,
        count: u64,
        at: u64,
    },
    PebRefused {
        field: String,
        at: u64,
    },
}

/// What answered the call `entry` records.
fn call_model(entry: &crate::winapi::probe_assist::AssistEntry) -> CallModel {
    if entry.unchecked.is_some() {
        CallModel::Unchecked {
            placeholder: entry.returned.expect("unchecked return"),
        }
    } else if let Some(contract) = &entry.contract {
        CallModel::CrtContract {
            kind: contract.kind.clone(),
            tier: contract.tier.clone(),
        }
    } else if !entry.modelled {
        CallModel::Unmodelled
    } else if entry.dispatcher {
        CallModel::Dispatcher
    } else if entry.world {
        CallModel::World
    } else {
        CallModel::Shim
    }
}

/// What the hooks counted, taken out of them when the run ends.
struct RunRecord {
    steps: u64,
    stop: Option<ProbeStop>,
    writes: Vec<WriteRange>,
    writes_truncated: u64,
    bytes_written: u64,
    accesses: u64,
    hits: Vec<Hit>,
    args: Vec<(u64, Vec<u64>)>,
    calls_truncated: u64,
    api_steps: u64,
    first_calls: BTreeMap<u64, (u64, u64)>,
    last_hit_site: u64,
}

/// Where a write lies (§3 "Write regions").
#[derive(Debug, Clone, Copy)]
pub(crate) struct Regions {
    arena: (u64, u64),
    stack: (u64, u64),
    entry_sp: u64,
    image: (u64, u64),
    heap: (u64, u64),
    teb: (u64, u64),
    peb: Option<(u64, u64)>,
}

impl Regions {
    /// Every address a region starts or ends at.
    fn edges(&self) -> BTreeSet<u64> {
        [self.arena, self.stack, self.image, self.heap, self.teb]
            .into_iter()
            .chain(self.peb)
            .flat_map(|(start, end)| [start, end])
            .chain([self.entry_sp])
            .collect()
    }

    fn boundary_after(&self, address: u64, end: u64) -> u64 {
        let mut boundary = end;
        for (start, finish) in [self.arena, self.stack, self.image, self.heap, self.teb]
            .into_iter()
            .chain(self.peb)
        {
            for candidate in [start, finish] {
                if address < candidate {
                    boundary = boundary.min(candidate);
                }
            }
        }
        if address < self.entry_sp {
            boundary = boundary.min(self.entry_sp);
        }
        if self.arena.0 <= address && address < self.arena.1 {
            boundary =
                boundary.min(self.arena.0 + ((address - self.arena.0) / (2 * PAGE) + 1) * 2 * PAGE);
        }
        boundary
    }

    pub(crate) fn classify(&self, address: u64) -> WriteRegion {
        let inside = |(start, end): (u64, u64)| start <= address && address < end;
        if inside(self.arena) {
            return WriteRegion::Scratch {
                slot: ((address - self.arena.0) >> 13) as u16,
            };
        }
        if inside(self.stack) {
            return if address >= self.entry_sp {
                WriteRegion::ArgumentArea
            } else {
                WriteRegion::OwnFrame
            };
        }
        if inside(self.image) {
            return WriteRegion::Image {
                rva: (address - self.image.0) as u32,
            };
        }
        if inside(self.heap) {
            return WriteRegion::Heap;
        }
        if inside(self.teb) {
            return WriteRegion::Teb;
        }
        if self.peb.is_some_and(inside) {
            return WriteRegion::Peb;
        }
        WriteRegion::Other
    }
}

/// The hooks a probe runs under: its step count and stop channel, the
/// cancel stride, the write log, and the composed `ExecutionHooks` for the
/// synthetic PEB's read refusal.
struct ProbeHooks<'h, 'c, 'p> {
    inner: ExecutionHooks<'h, 'h, dyn ProcessTrait + 'p>,
    limits: ProbeLimits,
    steps: u64,
    stop: Option<ProbeStop>,
    stride: Stride<'c, 'c>,
    work: Arc<Work>,
    regions: Regions,
    writes: Vec<WriteRange>,
    write_index: BTreeMap<(bool, u64), usize>,
    last_write: Option<usize>,
    writes_truncated: u64,
    /// Commit the pre-write notification only after it has succeeded.
    pending_write: Option<(u64, u64)>,
    /// The pending write's old and new bytes, when the run keeps a trail.
    pending_bytes: (Vec<u8>, Vec<u8>),
    args: Vec<(u64, Vec<u64>)>,
    watch: Option<Watch>,
    hits: Vec<Hit>,
    next_hit: u64,
    calls_truncated: u64,
    /// Steps at a trampoline: one for each API call, listed or not.
    api_steps: u64,
    /// Each trampoline's first call: where it was made, and its step. Kept
    /// whatever the call list's cap, so every import has its first call.
    first_calls: BTreeMap<u64, (u64, u64)>,
    last_hit_site: u64,
    last_instruction: Option<iced_x86::Instruction>,
    width: AddressWidth,
    trampoline_band: (u64, u64),
    /// What may be written and run, when the run stops at anything else that was.
    foreign_code: Option<(u64, u64)>,
    until: Option<u64>,
    /// What the run wrote before it stopped and went on.
    earlier: Option<&'h WrittenBytes>,
    bound_iat: &'h BTreeSet<u64>,
}

impl ProbeHooks<'_, '_, '_> {
    fn stop_with(&mut self, engine: &mut GuestEngine, stop: ProbeStop) -> HookAction {
        self.stop.get_or_insert(stop);
        engine.emu_stop();
        HookAction::Stop
    }

    /// Whether the run wrote the instruction there, and is to stop at that.
    fn is_written(&self, address: u64, size: usize) -> bool {
        let Some((start, end)) = self.foreign_code else {
            return false;
        };
        let (band, after) = self.trampoline_band;
        !(start..end).contains(&address)
            && !(band..after).contains(&address)
            && (self.earlier.is_some_and(|bytes| bytes.any(address, size))
                || self
                    .work
                    .trail()
                    .is_some_and(|trail| trail.is_written(address, size)))
    }

    fn instruction_site(&self) -> u64 {
        self.last_instruction.map(|i| i.ip()).unwrap_or(0)
    }

    fn remove_write(&mut self, index: usize) -> WriteRange {
        self.last_write = None;
        let removed = self.writes.swap_remove(index);
        self.write_index
            .remove(&(removed.after_unchecked, removed.start));
        if let Some(moved) = self.writes.get(index) {
            self.write_index
                .insert((moved.after_unchecked, moved.start), index);
        }
        removed
    }

    fn record_write(&mut self, mut start: u64, length: u64) {
        let mut end = start.saturating_add(length);
        let region = self.regions.classify(start);
        let after_unchecked = self.work.unchecked_step.get() != 0;
        if let Some(index) = self.last_write {
            let range = &mut self.writes[index];
            if range.after_unchecked == after_unchecked
                && start == range.end
                && range.region == region
                && self
                    .write_index
                    .range((after_unchecked, start)..=(after_unchecked, end))
                    .next()
                    .is_none()
            {
                range.end = end;
                return;
            }
            if range.after_unchecked == after_unchecked
                && start == range.end
                && matches!(
                    (&range.region, &region),
                    (WriteRegion::Image { .. }, WriteRegion::Image { .. })
                )
                && self
                    .write_index
                    .range((after_unchecked, start)..=(after_unchecked, end))
                    .next()
                    .is_none()
            {
                range.end = end;
                return;
            }
        }
        let compatible = |other: &WriteRegion| {
            *other == region
                || matches!(
                    (&region, other),
                    (WriteRegion::Image { .. }, WriteRegion::Image { .. })
                )
        };
        let mut first_step = self.steps;
        // The index makes out-of-order and bridging writes O(log cap) per
        // range merged, rather than scanning a capped log for every REP byte.
        if let Some((_, &index)) = self
            .write_index
            .range((after_unchecked, 0)..=(after_unchecked, start))
            .next_back()
        {
            let previous = &self.writes[index];
            if previous.end >= start && compatible(&previous.region) {
                let previous = self.remove_write(index);
                start = previous.start;
                end = end.max(previous.end);
                first_step = first_step.min(previous.first_step);
            }
        }
        loop {
            let next = self
                .write_index
                .range((after_unchecked, start)..=(after_unchecked, end))
                .next()
                .map(|(_, &i)| i);
            let Some(index) = next else { break };
            if !compatible(&self.writes[index].region) {
                break;
            }
            let next = self.remove_write(index);
            end = end.max(next.end);
            first_step = first_step.min(next.first_step);
        }
        if self.writes.len() >= self.limits.max_writes_recorded {
            self.writes_truncated += 1;
            return;
        }
        self.last_write = Some(self.writes.len());
        self.write_index
            .insert((after_unchecked, start), self.writes.len());
        self.writes.push(WriteRange {
            start,
            end,
            region: self.regions.classify(start),
            first_step,
            after_unchecked,
        });
    }

    fn complete_write(&mut self) {
        if let Some((start, length)) = self.pending_write.take() {
            self.work.complete(length);
            if let Some(mut trail) = self.work.trail() {
                let (old, new) = &self.pending_bytes;
                let by = Writer {
                    step: self.steps,
                    element: self.watch.as_ref().map_or(0, Watch::element),
                    api: false,
                };
                trail.wrote(start, old, new, by);
                if let Some(watch) = &mut self.watch {
                    watch.access(AccessDirection::Write, start, new);
                }
            }
            let end = start.saturating_add(length);
            let mut part = start;
            while part < end {
                let next = self.regions.boundary_after(part, end);
                self.record_write(part, next - part);
                part = next;
            }
        }
    }
}

impl ProbeHooks<'_, '_, '_> {
    /// The step in progress is over; `completed` says the engine went on from it.
    fn end_step(&mut self, engine: &GuestEngine, completed: bool) {
        let Some(watch) = &mut self.watch else { return };
        let completed = completed && self.work.raised_step.get() != self.steps;
        watch.end(&engine.cpu, completed);
        if self.work.api_step.get() == self.steps
            && let Some(mut trail) = self.work.trail()
            && let Some(writers) = &mut trail.writers
        {
            writers.sync(&engine.memory, self.steps);
        }
    }
}

impl HookManager<CowMemory<VmMemory>> for ProbeHooks<'_, '_, '_> {
    fn on_code(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        self.complete_write();
        self.end_step(engine, true);
        if self.stop.is_some() {
            return Ok(HookAction::Stop);
        }
        // A nonfallible VM search may have recorded a work stop. It remains
        // authoritative even when the guest continues without data accesses.
        self.work.access(0)?;
        if self.steps >= self.limits.max_steps {
            return Ok(self.stop_with(engine, ProbeStop::StepLimit));
        }
        if self.until == Some(address) && self.steps != 0 {
            return Ok(self.stop_with(engine, ProbeStop::Address { at: address }));
        }
        if self.is_written(address, size) {
            return Ok(self.stop_with(engine, ProbeStop::WrittenCode { at: address }));
        }
        self.steps += 1;
        self.work.step.set(self.steps);
        if self.stride.tick() {
            return Ok(self.stop_with(engine, ProbeStop::Cancelled));
        }
        self.work.site.set(address);
        let api = self.trampoline_band.0 <= address && address < self.trampoline_band.1;
        if api {
            let previous = self.last_instruction;
            self.last_hit_site = previous.map(|i| i.ip()).unwrap_or(address);
            self.work.site.set(self.last_hit_site);
            self.api_steps += 1;
            let first = (self.last_hit_site, self.steps);
            self.first_calls.entry(address).or_insert(first);
            if self.hits.len() < self.limits.max_calls_recorded {
                let return_address = previous
                    .filter(|i| {
                        matches!(
                            i.flow_control(),
                            iced_x86::FlowControl::Call | iced_x86::FlowControl::IndirectCall
                        )
                    })
                    .map(|i| i.next_ip());
                let iat_va = previous
                    .filter(|i| {
                        matches!(
                            i.flow_control(),
                            iced_x86::FlowControl::IndirectCall
                                | iced_x86::FlowControl::IndirectBranch
                        ) && matches!(i.op0_kind(), iced_x86::OpKind::Memory)
                            && i.memory_index() == iced_x86::Register::None
                    })
                    .and_then(|i| {
                        if i.is_ip_rel_memory_operand() {
                            Some(i.ip_rel_memory_address())
                        } else if i.memory_base() == iced_x86::Register::None {
                            Some(i.memory_displacement64())
                        } else {
                            None
                        }
                    })
                    .filter(|iat| self.bound_iat.contains(iat));
                self.hits.push(Hit {
                    index: self.next_hit,
                    site: self.last_hit_site,
                    return_address,
                    iat_va,
                    step: self.steps,
                });
                if self.work.trail.get().is_some() {
                    let abi = match self.width {
                        AddressWidth::Bits32 => crate::syscall::CallAbi::Stdcall32,
                        AddressWidth::Bits64 => crate::syscall::CallAbi::Fastcall,
                    };
                    let sp = engine.reg_read(Register::RSP);
                    let args = (0..CALL_ARGS)
                        .map_while(|n| crate::syscall::integer_argument(engine, abi, sp, n).ok());
                    self.args.push((self.steps, args.collect()));
                }
            } else {
                self.calls_truncated += 1;
            }
            self.next_hit += 1;
        }
        let mut bytes = [0u8; 15];
        // The bytes the engine fetched for this instruction, which are the
        // bytes that run (task C5). Reading them back from memory cost about
        // 45 ns of a 190 ns step on copy-on-write memory over a shared
        // backing. The read stays as the answer when the engine has none.
        let code = match engine.instruction_bytes(address) {
            Some(fetched) => fetched,
            None => {
                let len = size.min(bytes.len());
                // The page may be executable and not readable.
                read_any(&engine.memory, address, &mut bytes[..len]);
                &bytes[..len]
            }
        };
        let bits = if self.width == AddressWidth::Bits32 {
            32
        } else {
            64
        };
        let options = iced_x86::DecoderOptions::NONE;
        let mut decoder = iced_x86::Decoder::with_ip(bits, code, address, options);
        self.last_instruction = Some(decoder.decode());
        if let Some(watch) = &mut self.watch {
            let instruction = self.last_instruction.as_ref().filter(|_| !api);
            watch.begin(self.steps, &engine.cpu, instruction);
        }
        Ok(HookAction::Continue)
    }

    fn on_mem_read(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        size: usize,
    ) -> remu64::Result<()> {
        self.complete_write();
        self.work.access(1)?;
        let result = self.inner.on_mem_read(engine, address, size);
        if let Some(field) = self.inner.peb_refusal.take() {
            self.stop.get_or_insert(ProbeStop::PebRefused {
                field,
                at: self.instruction_site(),
            });
        }
        result
    }

    fn on_mem_post_read(
        &mut self,
        _engine: &mut GuestEngine,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        if let Some(watch) = &mut self.watch {
            watch.access(AccessDirection::Read, address, data);
        }
        Ok(())
    }

    fn on_rep_retired(&mut self, _engine: &GuestEngine, _address: u64) {
        if self.watch.is_some() {
            self.complete_write();
        }
        if let Some(watch) = &mut self.watch {
            watch.retired();
        }
    }

    fn on_mem_write(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        self.complete_write();
        self.work.access(1)?;
        self.work.check_write(data.len() as u64)?;
        self.pending_write = Some((address, data.len() as u64));
        if self.work.trail.get().is_some() {
            let (old, new) = &mut self.pending_bytes;
            old.clear();
            old.extend_from_slice(data);
            read_any(&engine.memory, address, old);
            new.clear();
            new.extend_from_slice(data);
        }
        Ok(())
    }

    fn on_mem_fault(
        &mut self,
        engine: &mut GuestEngine,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        if kind != AccessKind::Write {
            self.complete_write();
        }
        let outcome = self.inner.on_mem_fault(engine, kind, address, size);
        if kind == AccessKind::Write && !matches!(outcome, Ok(FaultOutcome::Handled)) {
            self.pending_write = None;
        }
        outcome
    }

    fn on_prot_fault(
        &mut self,
        engine: &mut GuestEngine,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        if kind != AccessKind::Write {
            self.complete_write();
        }
        let outcome = self.inner.on_prot_fault(engine, kind, address, size);
        if kind == AccessKind::Write && !matches!(outcome, Ok(FaultOutcome::Handled)) {
            self.pending_write = None;
        }
        outcome
    }

    fn on_fetch(
        &mut self,
        _engine: &mut GuestEngine,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        self.complete_write();
        Ok(())
    }
}

/// [`probe_function_with`] with no cancel.
#[cfg(any(test, feature = "oracle"))]
pub fn probe_function(
    env: &mut ProbeEnvironment<'_>,
    input: &ProbeInput<'_>,
) -> Result<ProbeReport, ProbeRefusal> {
    probe_function_with(env, input, &ProbeOptions::new())
}

/// Drops what belongs to one run, also when a hook or the cancel probe panics.
pub(crate) struct ProbeCancelGuard<'a, 'p> {
    pub state: &'a mut EnvState<'p>,
}

impl Drop for ProbeCancelGuard<'_, '_> {
    fn drop(&mut self) {
        if let Some(environment) = self.state.executor.environment.as_mut() {
            environment.state_mut().run_records.work = None;
            environment.state_mut().run_records.assist = None;
        }
        if let Some(catalog) = &self.state.pop_catalog {
            catalog
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .cancel = None;
        }
    }
}

/// Run the function `input` names once, from the environment's snapshot,
/// and report what the run did (§2.3). A cancel is a refusal, never a
/// partial report: the probe is asked at the door, every 64 steps, and every
/// 4,096 data accesses during long instructions. A cancel seen by any ask
/// refuses; one that turns true after the last ask does not.
#[cfg(any(test, feature = "oracle"))]
pub fn probe_function_with(
    env: &mut ProbeEnvironment<'_>,
    input: &ProbeInput<'_>,
    options: &ProbeOptions,
) -> Result<ProbeReport, ProbeRefusal> {
    let checkpoint = Checkpoint::new(options.cancel());
    if checkpoint.poll() {
        return Err(ProbeRefusal::Cancelled);
    }
    let process = env.process;
    // The catalog is reusable; the callback belongs to this call, including
    // when guest hooks or the callback panic.
    let guard = ProbeCancelGuard {
        state: &mut env.state,
    };
    guard
        .state
        .probe(process, &env.slots, input, &checkpoint, options, None)
}

struct Hit {
    index: u64,
    site: u64,
    return_address: Option<u64>,
    iat_va: Option<u64>,
    step: u64,
}

fn pop_requests(slots: &[ProbeImportSlot], state: &WinEnvState) -> BTreeMap<u64, Vec<Request>> {
    let mut requests: BTreeMap<u64, Vec<Request>> = BTreeMap::new();
    for slot in slots {
        let SlotBinding::Named { bound_as, by } = &slot.binding else {
            continue;
        };
        let (library, symbol) = bound_as
            .loader_name
            .rsplit_once('!')
            .unwrap_or(("", &bound_as.loader_name));
        let Some(site) = state.trampolines.address_of(symbol) else {
            continue;
        };
        let (library, symbol) = slot
            .imported_as
            .as_ref()
            .map(|import| {
                (
                    import.library.clone(),
                    match &import.name {
                        crate::pe_imports::ImportName::Named(name) => name.clone(),
                        crate::pe_imports::ImportName::Ordinal(n) => format!("#{n}"),
                    },
                )
            })
            .unwrap_or_else(|| (library.to_string(), symbol.to_string()));
        let target = match by {
            ProbeNameSource::LoaderExport {
                module,
                export_rva,
                stub_hops,
            } => Some((module.clone(), *export_rva, *stub_hops)),
            _ => None,
        };
        requests.entry(site).or_default().push(Request {
            caller_key: format!(
                "{}!{}",
                crate::winapi::probe_pop::library_key(&library),
                symbol
            ),
            library,
            symbol,
            target,
        });
    }
    requests
}

fn pop_source(origin: &Origin) -> PopSource {
    match origin {
        Origin::Caller => PopSource::Caller,
        Origin::Export(proof) => PopSource::DerivedFromExport {
            module: proof.module.clone(),
            rva: proof.rva,
            stub_hops: proof.stub_hops,
            file: proof.file.as_ref().map(|file| FileIdentity {
                path: file.path.clone(),
                key: match file.rsds {
                    Some((guid, age)) => FileKey::Rsds { guid, age },
                    None => FileKey::Sha256(file.sha256),
                },
            }),
        },
    }
}

fn provenance(assist: &TrampolineAssist, value: u128, xmm: bool) -> Provenance {
    if let Ok(value) = u64::try_from(value)
        && let Some(&call) = assist.model_values.get(&value)
    {
        return if assist.log[call as usize].unchecked.is_some() {
            Provenance::Placeholder { call }
        } else if let Some(contract) = &assist.log[call as usize].contract {
            Provenance::CrtContract {
                call,
                tier: contract.tier.clone(),
            }
        } else {
            Provenance::ShimReturn { call }
        };
    }
    let half = if xmm {
        let low = value as u64;
        if value >> 64 != u128::from(low) {
            return Provenance::Run;
        }
        low
    } else {
        let Ok(value) = u64::try_from(value) else {
            return Provenance::Run;
        };
        let Some(value) = value.checked_sub(assist.poison_base) else {
            return Provenance::Run;
        };
        value
    };
    let narrow = assist.is_x86 && !xmm;
    let (ordinal, register, modulus) = if narrow {
        if half & !0xffff != 0x9015_0000 {
            return Provenance::Run;
        }
        ((half >> 4) & 0xfff, (half & 0xf) as u8, 0x1000u64)
    } else {
        if half & 0xffff_0000_0000_00ff != 0x9015_0000_0000_0000 {
            return Provenance::Run;
        }
        let n = ((half >> 8) & 0xff) as u8;
        let register = if xmm { n.checked_sub(0x10) } else { Some(n) };
        let Some(register) = register.filter(|n| *n < 16) else {
            return Provenance::Run;
        };
        ((half >> 16) & 0xffff_ffff, register, 0x1_0000_0000u64)
    };
    // Only calls with this encoded ordinal can have produced this marker.
    // On x86 walk wrapped ordinals backwards, rather than scan every hit.
    if let Some(last) = (assist.log.len() as u64).checked_sub(1) {
        let mut call = (last / modulus) * modulus + ordinal;
        if call > last {
            let Some(previous) = call.checked_sub(modulus) else {
                return Provenance::Run;
            };
            call = previous;
        }
        loop {
            let entry = &assist.log[call as usize];
            let mask = if xmm {
                entry.poisoned_xmm
            } else {
                entry.poisoned_gpr
            };
            if mask & (1 << register) != 0 {
                return Provenance::Poisoned { call };
            }
            let Some(previous) = call.checked_sub(modulus) else {
                break;
            };
            call = previous;
        }
    }
    Provenance::Run
}
