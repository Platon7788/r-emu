//! Run one function of an image on chosen inputs, and see what it did:
//! decrypt a string, hash a name, unpack a buffer (VectRE's R34).
//!
//! The guest runs in an emulated process. It reaches no file, registry key,
//! network address or process of this machine, and the door reads nothing from
//! disk. A call to an API rdex does not model ends the run and names the API.
//!
//! ```
//! use rdex::emulate::{Arg, Call, EmulateOptions, EmulationEnvironment};
//! use rdex::function_probe::{ProbeAbi, ProbeEnding, ProbeRefusal};
//!
//! fn decrypt(
//!     process: &rdex::PeProcess,
//!     function: u64,
//!     cipher: Vec<u8>,
//! ) -> Result<Option<Vec<u8>>, ProbeRefusal> {
//!     let options = EmulateOptions::new();
//!     let mut env = EmulationEnvironment::new(process, process.image(), &options)?;
//!     let size = cipher.len();
//!     let call = Call::new(function, ProbeAbi::Win64)
//!         .arg(Arg::buffer(cipher))
//!         .arg(Arg::out(size))
//!         .arg(Arg::Int(size as u64));
//!     let mut run = env.call(&call, &options)?;
//!     Ok((run.ending == ProbeEnding::Returned).then(|| run.buffers.remove(1)))
//! }
//! ```
//!
//! [`Emulated::executed`] says which instructions ran.
//! [`EmulationEnvironment::trace`] lists what chosen ones did, and
//! [`EmulationEnvironment::origin`] finds the instruction that wrote a byte.
//!
//! An environment is built once per process and image. Every call starts from
//! the state it was built with, unless it names a [`SavedState`]: prepare a key
//! once, save, and decrypt many strings [after](Call::after) it. A run that its
//! step limit stopped can be [gone on](Call::resume) with, on other data. Like
//! [`ProbeEnvironment`], an environment is not `Send`.

pub use remu64::{EngineStats, F80};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::cancel::{CancelProbe, Checkpoint};
use crate::function_probe::run::{Door, ProbeCancelGuard, Saved};
use crate::function_probe::watch::{Pick, Watch};
pub use crate::function_probe::watch::{Reg, RegisterValue, StepRecord};
use crate::function_probe::{
    CallModel, ImportCalls, ProbeAbi, ProbeArg, ProbeEnding, ProbeEnvironment, ProbeInput,
    ProbeLimitName, ProbeLimits, ProbeOptions, ProbeRefusal, ProbeSentinels, SentinelKind,
    WriteRegion,
};
use crate::limits::{
    EMULATE_MAX_ACCESSES, EMULATE_MAX_BYTES_WRITTEN, EMULATE_MAX_COMMIT, EMULATE_MAX_ORIGIN,
    EMULATE_MAX_RETURNED, EMULATE_MAX_RETURNED_CEILING, EMULATE_MAX_STEPS, EMULATE_MAX_TRACE,
    MAX_GUEST_COMMIT, PROBE_MAX_CALLS_RECORDED,
};
use crate::pe_image::PeImage;
use crate::process_trait::ProcessTrait;
use crate::winapi::ProbeHandlerRun;
pub use crate::winapi::probe_trail::Author;
use crate::winapi::probe_trail::{Writer, bytes_at};
pub use crate::winapi::world::{
    RegistryValue, World, WorldConnection, WorldFile, WorldLibrary, WorldProcess, WorldRegistry,
    WorldThread,
};

#[cfg(test)]
mod tests;

mod program_file;
pub use program_file::ProgramFile;

const PAGE: u64 = 0x1000;
/// Where a module may start.
const MODULE_ALIGNMENT: u64 = 0x1_0000;

/// The door's options.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct EmulateOptions {
    probe: ProbeOptions,
    budget: Option<crate::Budget>,
}

impl EmulateOptions {
    /// No cancel and no cumulative engine budget.
    pub fn new() -> Self {
        Self::default()
    }

    /// Asked during the work; `true` ends it with [`ProbeRefusal::Cancelled`].
    pub fn with_cancel(mut self, cancel: CancelProbe) -> Self {
        self.probe = self.probe.with_cancel(cancel);
        self
    }

    /// Set the engine's cumulative budget at environment creation, before
    /// installing the Windows environment. The executor itself is built
    /// first; its retained payload is charged when the budget is installed.
    /// Passing these options to an existing environment's call or trace does
    /// not reconfigure it. [`Call::limits`] still bounds each call separately.
    pub fn with_budget(mut self, budget: crate::Budget) -> Self {
        self.budget = Some(budget);
        self
    }
}

/// The bounds of one run. A value above its ceiling is refused.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmulateLimits {
    /// Instructions; 1,000,000 by default.
    pub max_steps: u64,
    /// Data reads and writes, one per element of a REP form; 2^24 by default.
    pub max_accesses: u64,
    /// Bytes written; 16 MiB by default.
    pub max_bytes_written: u64,
    /// Memory committed through `VirtualAlloc` at once; 128 MiB by default, at
    /// most [`MAX_GUEST_COMMIT`]. Past it `VirtualAlloc` fails.
    pub max_commit: u64,
    /// Bytes of [`Emulated::written`]; 16 MiB by default. Each range costs 64
    /// more. The buffer arguments together may be no larger either.
    pub max_returned: usize,
    /// Calls listed; 1,024 by default.
    pub max_calls: usize,
}

impl Default for EmulateLimits {
    fn default() -> Self {
        Self {
            max_steps: EMULATE_MAX_STEPS,
            max_accesses: EMULATE_MAX_ACCESSES,
            max_bytes_written: EMULATE_MAX_BYTES_WRITTEN,
            max_commit: EMULATE_MAX_COMMIT,
            max_returned: EMULATE_MAX_RETURNED,
            max_calls: PROBE_MAX_CALLS_RECORDED,
        }
    }
}

/// One argument.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    /// One register or stack slot. An x86 64-bit value is two, low half first.
    Int(u64),
    /// The bytes are copied into guest memory and their address is passed.
    Buffer(Vec<u8>),
    /// This many zero bytes, and their address is passed.
    Out(usize),
    /// The bits of a `float`; see [`Arg::float`].
    Float(u32),
    /// The bits of a `double`, which is two stack slots at x86; see [`Arg::double`].
    Double(u64),
}

impl Arg {
    /// [`Arg::Buffer`].
    pub fn buffer(bytes: impl Into<Vec<u8>>) -> Self {
        Arg::Buffer(bytes.into())
    }

    /// [`Arg::Out`].
    pub fn out(size: usize) -> Self {
        Arg::Out(size)
    }

    /// [`Arg::Float`].
    pub fn float(value: f32) -> Self {
        Arg::Float(value.to_bits())
    }

    /// [`Arg::Double`].
    pub fn double(value: f64) -> Self {
        Arg::Double(value.to_bits())
    }

    /// Whether the argument is the address of memory made for it.
    fn is_memory(&self) -> bool {
        matches!(self, Arg::Buffer(_) | Arg::Out(_))
    }
}

/// What to run.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The function's first instruction.
    pub entry_va: u64,
    /// The calling convention.
    pub abi: ProbeAbi,
    /// The arguments in declaration order.
    pub args: Vec<Arg>,
    /// Starting values of general registers, by number.
    pub registers: Vec<(u8, u64)>,
    /// The run's bounds.
    pub limits: EmulateLimits,
    /// What the program finds around it; `None` ends the run where it asks.
    pub world: Option<World>,
    /// Bytes to write before the run starts, whatever the protection there.
    pub writes: Vec<(u64, Vec<u8>)>,
    /// What the run starts from; `None` is a new process.
    pub start: Option<SavedState>,
    /// Go on with the run that left `start`, and do not call anything.
    pub resumes: bool,
    /// Stop before the first instruction that the run wrote.
    pub until_written: bool,
    /// Stop before the instruction there.
    pub until: Option<u64>,
    /// What the unknown function returned that the run stopped at, and how many
    /// arguments it takes from the stack.
    pub answer: Option<(u64, u8)>,
}

/// A state of the process, kept in the [`EmulationEnvironment`] that
/// [saved](EmulationEnvironment::save) it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SavedState(u64);

impl Call {
    /// The function at `entry_va`, without arguments.
    pub fn new(entry_va: u64, abi: ProbeAbi) -> Self {
        Self {
            entry_va,
            abi,
            args: Vec::new(),
            registers: Vec::new(),
            limits: EmulateLimits::default(),
            world: None,
            writes: Vec::new(),
            start: None,
            resumes: false,
            until_written: false,
            until: None,
            answer: None,
        }
    }

    /// The next argument.
    pub fn arg(mut self, arg: Arg) -> Self {
        self.args.push(arg);
        self
    }

    /// General register `number` (`rax` 0, `rcx` 1, `rdx` 2, `rbx` 3, `rbp` 5,
    /// `rsi` 6, `rdi` 7, `r8` 8, …) starts with `value`, whatever the ABI put
    /// there. The stack pointer, 4, cannot be set. A register nobody sets holds
    /// a value that is no mapped address.
    pub fn register(mut self, number: u8, value: u64) -> Self {
        self.registers.push((number, value));
        self
    }

    /// The run's bounds.
    pub fn limits(mut self, limits: EmulateLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Give the run a simulated world.
    pub fn world(mut self, world: World) -> Self {
        self.world = Some(world);
        self
    }

    /// Write `bytes` at `va` first, whatever the protection there. They are not in
    /// [`Emulated::written`].
    pub fn write(mut self, va: u64, bytes: impl Into<Vec<u8>>) -> Self {
        self.writes.push((va, bytes.into()));
        self
    }

    /// Call the function in the state another run left: its memory, its heap, its
    /// threads and its world, which is why this call cannot have a world of its own.
    pub fn after(mut self, state: SavedState) -> Self {
        (self.start, self.resumes, self.world) = (Some(state), false, None);
        self
    }

    /// Go on where the run that left `state` stopped. This is the call that made it:
    /// its arguments are not laid out again. [`register`](Self::register) and
    /// [`write`](Self::write) change the data it goes on with.
    pub fn resume(mut self, state: SavedState) -> Self {
        (self.start, self.resumes, self.world) = (Some(state), true, None);
        self
    }

    /// Stop before the instruction at `va` ([`ProbeEnding::ReachedAddress`]). Not if it
    /// is the first one, so a run that [goes on](Self::resume) from there can stop at
    /// it again.
    pub fn until(mut self, va: u64) -> Self {
        self.until = Some(va);
        self
    }

    /// Go on after a function that nothing answers
    /// ([`ProbeEnding::StoppedAtUnmodelledImport`]) as if it had returned `value`; for
    /// [`resume`](Self::resume). `arguments` is how many it takes from the stack: for
    /// 32-bit code, where most of Windows' functions do, the number of its arguments.
    /// What it would have written can be given with [`write`](Self::write).
    pub fn answer(mut self, value: u64, arguments: u8) -> Self {
        self.answer = Some((value, arguments));
        self
    }

    /// Stop before the first instruction that this run wrote: a packed program's
    /// own code, as a rule, or the next layer around it
    /// ([`ProbeEnding::WrittenCode`]). A run that [goes on](Self::resume) from there
    /// stops at what it writes after that; one that goes on from its step limit has
    /// not forgotten what it wrote.
    pub fn until_written_code(mut self) -> Self {
        self.until_written = true;
        self
    }
}

/// Whether the byte `size` bytes after the start of `first` is the one in `next`.
fn continues(first: &WriteRegion, size: u64, next: &WriteRegion) -> bool {
    match (first, next) {
        (WriteRegion::Image { rva: a, .. }, WriteRegion::Image { rva: b, .. }) => {
            u64::from(*a) + size == u64::from(*b)
        }
        _ => first == next,
    }
}

/// What one run did. Everything but `result` and `sp_delta` is filled whatever
/// the ending.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Emulated {
    /// How the run ended.
    pub ending: ProbeEnding,
    /// The registers a result is returned in; only for [`ProbeEnding::Returned`].
    pub result: Option<ReturnRegisters>,
    /// Bytes the function popped beyond its return address (`ret 12` gives 12);
    /// only for [`ProbeEnding::Returned`].
    pub sp_delta: Option<i64>,
    /// What the run wrote: freed memory first, in the order it was freed, then
    /// the rest by address.
    pub written: Vec<Written>,
    /// Each buffer argument's contents after the run, in argument order.
    pub buffers: Vec<Vec<u8>>,
    /// The API calls, in order.
    pub calls: Vec<ApiCalled>,
    /// What the program wrote to its standard output; needs a [`World`].
    pub output: Vec<u8>,
    /// What it wrote to its standard error.
    pub errors: Vec<u8>,
    /// The files and folders it named, found or not, by path.
    pub files: Vec<WorldFile>,
    /// The registry keys and values it named, found or not, by path.
    pub registry: Vec<WorldRegistry>,
    /// The programs it started or opened, in order. Their code did not run; what it wrote
    /// to their memory is here too.
    pub processes: Vec<WorldProcess>,
    /// Who the program connected to or asked the address of, in order.
    pub connections: Vec<WorldConnection>,
    /// The text it left on the clipboard, if it changed it.
    pub clipboard: Option<String>,
    /// The libraries the world gave it. Their own work, starting included, is in
    /// the lists of this result too; these addresses tell it apart.
    pub libraries: Vec<WorldLibrary>,
    /// What a limit cut off.
    pub truncated: Truncated,
    /// Instructions executed, one for each API call included.
    pub steps: u64,
    /// The addresses of the instructions that ran, in order of address, and how
    /// often each did: every distinct address once, with no cap of its own (the
    /// step limit bounds it). A REP instruction counts once, and the API layer's
    /// own steps are not listed.
    pub executed: Vec<(u64, u64)>,
    /// What the run spent and where it ended, as counts; equal for two equal runs.
    pub stats: RunStats,
}

/// What one run spent and where it ended. Every figure is this call's own, a
/// resumed run included, and the same for two runs of the same call; wall
/// times and engine figures are in [`EmulationEnvironment::last_measured`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunStats {
    /// Instructions, against [`EmulateLimits::max_steps`]; `used` is
    /// [`Emulated::steps`].
    pub steps: Used,
    /// The guest's own instructions: `steps.used - api_steps`.
    pub guest_steps: u64,
    /// Steps at an API trampoline: one for each API call, and one for each
    /// return from a call-back the [`World`] made into the guest.
    pub api_steps: u64,
    /// Data reads and writes, against [`EmulateLimits::max_accesses`].
    pub accesses: Used,
    /// Bytes written, against [`EmulateLimits::max_bytes_written`].
    pub bytes_written: Used,
    /// The most memory `VirtualAlloc` had committed at once, against
    /// [`EmulateLimits::max_commit`]; what the state the run started from
    /// held counts, as it does against the limit.
    pub commit: Used,
    /// What [`Emulated::written`] cost, against [`EmulateLimits::max_returned`]:
    /// its bytes and 64 for each range.
    pub returned: Used,
    /// Calls listed in [`Emulated::calls`], against [`EmulateLimits::max_calls`].
    pub calls_listed: Used,
    /// Every import called, in the order of its first call, with exact counts
    /// whatever `max_calls` cut. Their `calls` add up to
    /// `calls_listed.used + truncated.calls`.
    pub imports: Vec<ImportCalls>,
    /// The registers where the run stopped, whatever stopped it.
    pub registers: EndRegisters,
    /// Exception handlers the dispatcher ran in the guest. An exception that
    /// no handler took ends the run, and [`Emulated::ending`] says so.
    pub handler_calls: u64,
    /// The first of those handler runs, in order.
    pub handlers: Vec<ProbeHandlerRun>,
    /// Handler runs past those listed.
    pub handlers_cut: u64,
}

/// How much of one limit a run spent.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Used {
    /// What it spent.
    pub used: u64,
    /// The limit it ran under.
    pub limit: u64,
}

impl Used {
    fn of(used: u64, limit: u64) -> Self {
        Self { used, limit }
    }
}

/// The general registers where a run stopped.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndRegisters {
    /// By number (`rax` 0, `rcx` 1, `rdx` 2, `rbx` 3, `rsp` 4, ...): 16 for a
    /// 64-bit image, 8 for a 32-bit one.
    pub gpr: Vec<u64>,
    /// The instruction that would have run next: for a returned run, the
    /// return address the frame gave it.
    pub rip: u64,
    /// RFLAGS.
    pub rflags: u64,
}

/// What [`EmulationEnvironment::last_measured`] gives: how long the last run
/// took and what the engine did in it. Wall times differ from run to run.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Measured {
    /// From the call to the guest's first step: checks, the start state, the
    /// argument buffers.
    pub setup: Duration,
    /// The guest's run, the API layer's included.
    pub run: Duration,
    /// What the engine did in this run alone: decodes and slow fetches.
    pub engine: EngineStats,
    /// The engine's budget spent so far, all runs of this environment
    /// together: the budget is the environment's, not one call's. `None` when
    /// the memory cannot measure its host bytes.
    pub budget: Option<remu64::BudgetSpent>,
}

/// Which steps [`EmulationEnvironment::trace`] lists.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// Instructions at these addresses.
    pub addresses: Range<u64>,
    /// Leave out this many of them first; 0 by default.
    pub skip: u64,
    /// List at most this many; 10,000 by default.
    pub max: usize,
}

impl Trace {
    /// The first 10,000 steps at `addresses`.
    pub fn of(addresses: Range<u64>) -> Self {
        Self {
            addresses,
            skip: 0,
            max: 10_000,
        }
    }

    /// Leave out the first `skip` steps.
    pub fn skip(mut self, skip: u64) -> Self {
        self.skip = skip;
        self
    }

    /// List at most `max` steps.
    pub fn max(mut self, max: usize) -> Self {
        self.max = max;
        self
    }
}

/// What [`EmulationEnvironment::trace`] answers.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Traced {
    /// The run, the same as [`EmulationEnvironment::call`] gives.
    pub run: Emulated,
    /// The steps, in order.
    pub steps: Vec<StepRecord>,
    /// Steps past [`Trace::max`] or past [`EMULATE_MAX_TRACE`] bytes of records.
    pub cut: u64,
}

/// Something that holds a value.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// `size` bytes at `va`, at most [`EMULATE_MAX_ORIGIN`].
    #[non_exhaustive]
    Memory {
        /// The first byte's address.
        va: u64,
        /// How many bytes.
        size: u64,
    },
    /// A register.
    Register(Reg),
}

impl Place {
    /// [`Place::Memory`].
    pub fn memory(va: u64, size: u64) -> Self {
        Place::Memory { va, size }
    }
}

/// Where a value came from.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracedOrigin {
    /// What this answer is about: the register, or adjacent bytes that one
    /// instruction, or one element of a REP instruction, wrote last.
    pub place: Place,
    /// Where the bytes lie; `None` for a register.
    pub region: Option<WriteRegion>,
    /// Who wrote it last.
    pub written: OriginWriter,
}

/// Who wrote a value last.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginWriter {
    /// Nobody: the run started with it.
    Start,
    /// This instruction. To go on from here, ask for the origin of an input it
    /// names, before its step. Of a REP instruction only the accesses of the
    /// element that wrote the value are listed.
    Guest(StepRecord),
    /// The API layer, answering the call with this [`ApiCalled::step`] or
    /// delivering an exception during this step.
    #[non_exhaustive]
    Api {
        /// The step.
        step: u64,
    },
}

/// The registers a result is returned in. Only the one the function's prototype
/// names holds a result; the others hold whatever the run left there.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReturnRegisters {
    /// RAX, or EAX.
    pub rax: u64,
    /// RDX, or EDX.
    pub rdx: u64,
    /// XMM0.
    pub xmm0: u128,
    /// The top of the x87 stack; `None` when it is empty.
    pub st0: Option<F80>,
}

/// Adjacent bytes the run wrote, as they were at the end or at the free.
///
/// Guest stores and the API layer's copies and fills are listed whatever they
/// wrote. Any other write of the API layer is listed where it changed a byte.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The first byte's address.
    pub va: u64,
    /// The bytes.
    pub bytes: Vec<u8>,
    /// Where they lie.
    pub region: WriteRegion,
    /// Who wrote them last.
    pub by: Author,
    /// The memory was freed, with these contents.
    pub freed: bool,
    /// Some of it was written more than once: an earlier text may be gone.
    pub rewritten: bool,
}

/// One API call.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiCalled {
    /// The API's name; empty for a dump's import with no name.
    pub name: String,
    /// Every library the name was imported from.
    pub libraries: Vec<String>,
    /// The instruction that made the call.
    pub call_site: u64,
    /// The call's own step.
    pub step: u64,
    /// The first eight argument slots as they were laid. rdex does not know how
    /// many the API takes, so the later ones may be no arguments.
    pub args: Vec<u64>,
    /// What answered it.
    pub answered: CallModel,
    /// The answer, when there was one.
    pub returned: Option<u64>,
}

/// What a limit cut off; zeros when nothing was.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Truncated {
    /// Written bytes past `max_returned`.
    pub written: u64,
    /// Calls past `max_calls`.
    pub calls: u64,
}

/// An emulated process around one image.
pub struct EmulationEnvironment<'p> {
    probe: ProbeEnvironment<'p>,
    saved: BTreeMap<u64, Rc<Saved>>,
    measured: Option<Measured>,
}

/// The number of the next state: an environment must not take another's.
static NEXT_STATE: AtomicU64 = AtomicU64::new(0);

impl<'p> EmulationEnvironment<'p> {
    /// The environment for running functions of `image` in `process`: a PE the
    /// caller loaded or patched, or a dump's module.
    pub fn new(
        process: &'p dyn ProcessTrait,
        image: &PeImage,
        options: &EmulateOptions,
    ) -> Result<Self, ProbeRefusal> {
        let probe = ProbeEnvironment::new_with_engine_budget(
            process,
            image,
            &options.probe,
            options.budget,
        )?;
        Ok(Self {
            probe,
            saved: BTreeMap::new(),
            measured: None,
        })
    }

    /// How long the last run took and what the engine did in it; also after a
    /// run that ended in a refusal such as a cancel. `None` before the first
    /// run, and when the last call was refused by its own checks before the
    /// run began (a limit above its ceiling, a state it cannot start from, a
    /// register that cannot be set, a cancel already asked for). For
    /// [`origin`](Self::origin), which runs twice at most, the last of them.
    pub fn last_measured(&self) -> Option<Measured> {
        self.measured
    }

    /// Keep the state the last run left, for other calls to start from. It holds the
    /// pages the run wrote until it is [forgotten](Self::forget).
    ///
    /// `None` if the run neither returned nor stopped at its step limit, where it was
    /// asked to, or at a function nothing answers; or if it stopped in a function that
    /// the API layer called.
    pub fn save(&mut self) -> Option<SavedState> {
        let saved = self.probe.state.save()?;
        let id = NEXT_STATE.fetch_add(1, Ordering::Relaxed);
        self.saved.insert(id, Rc::new(saved));
        Some(SavedState(id))
    }

    /// Drop a saved state.
    pub fn forget(&mut self, state: SavedState) {
        self.saved.remove(&state.0);
    }

    /// The state `call` starts from.
    fn start(&self, call: &Call) -> Result<Option<Rc<Saved>>, ProbeRefusal> {
        let Some(state) = call.start else {
            let reason = "no function waits for an answer";
            let waits = call.answer.map(|_| ProbeRefusal::StateNotUsable { reason });
            return waits.map_or(Ok(None), Err);
        };
        let saved = self.saved.get(&state.0);
        let buffers = call.args.iter().filter(|arg| arg.is_memory()).count();
        let reason = match saved {
            None => "this environment has no such state",
            Some(_) if call.world.is_some() => "it has its own world",
            Some(saved) => match &saved.point {
                None if call.resumes => "its run returned",
                Some(point) if call.resumes && point.buffers.len() != buffers => {
                    "another call made it"
                }
                Some(point) if call.resumes && point.waits && call.answer.is_none() => {
                    "the function it stopped at has no answer"
                }
                point
                    if call.answer.is_some()
                        && !(call.resumes && point.as_ref().is_some_and(|point| point.waits)) =>
                {
                    "no function waits for an answer"
                }
                _ if !call.resumes && !saved.in_first_thread() => "another thread was running",
                _ => return Ok(Some(Rc::clone(saved))),
            },
        };
        Err(ProbeRefusal::StateNotUsable { reason })
    }

    /// Run `call` once. A cancel is [`ProbeRefusal::Cancelled`], never a
    /// partial answer.
    pub fn call(
        &mut self,
        call: &Call,
        options: &EmulateOptions,
    ) -> Result<Emulated, ProbeRefusal> {
        Ok(self.run(call, options, Pick::None, None)?.0)
    }

    /// [`call`](Self::call), listing the steps `trace` names.
    pub fn trace(
        &mut self,
        call: &Call,
        trace: &Trace,
        options: &EmulateOptions,
    ) -> Result<Traced, ProbeRefusal> {
        let pick = Pick::Addresses {
            range: trace.addresses.clone(),
            skip: trace.skip,
            max: trace.max,
        };
        let (run, watched) = self.run(call, options, pick, None)?;
        Ok(Traced {
            run,
            steps: watched.watch.records,
            cut: watched.watch.cut,
        })
    }

    /// Where the value in `place` came from: as it was before step `before`, or
    /// at the end of the run. Runs `call` twice at most.
    pub fn origin(
        &mut self,
        call: &Call,
        place: Place,
        before: Option<u64>,
        options: &EmulateOptions,
    ) -> Result<Vec<TracedOrigin>, ProbeRefusal> {
        let mut call = call.clone();
        if let Some(before) = before {
            call.limits.max_steps = call.limits.max_steps.min(before.saturating_sub(1));
        }
        let (pick, memory) = match place {
            Place::Register(register) => (Pick::Register(register), None),
            Place::Memory { va, size } => {
                if size > EMULATE_MAX_ORIGIN {
                    return Err(ProbeRefusal::LimitAboveCeiling {
                        limit: ProbeLimitName::OriginBytes,
                        value: size,
                        ceiling: EMULATE_MAX_ORIGIN,
                    });
                }
                (Pick::None, Some((va, size as usize)))
            }
        };
        let (_, found) = self.run(&call, options, pick, memory)?;
        let mut answers: Vec<(Place, Option<WriteRegion>, Option<Writer>)> = Vec::new();
        match place {
            Place::Register(_) => answers.push((place, None, found.watch.register)),
            Place::Memory { va, .. } => {
                for (n, (by, region)) in found.written.into_iter().enumerate() {
                    match answers.last_mut() {
                        Some((Place::Memory { size, .. }, at, last))
                            if *last == by
                                && at.as_ref().is_some_and(|at| continues(at, *size, &region)) =>
                        {
                            *size += 1;
                        }
                        _ => answers.push((
                            Place::memory(va.wrapping_add(n as u64), 1),
                            Some(region),
                            by,
                        )),
                    }
                }
            }
        }
        let wanted: BTreeSet<_> = answers
            .iter()
            .filter_map(|(.., by)| by.filter(|by| !by.api))
            .map(|by| (by.step, by.element))
            .collect();
        let mut records = BTreeMap::new();
        if let Some(&(last, _)) = wanted.last() {
            call.limits.max_steps = last;
            let keys = wanted.clone();
            let (_, found) = self.run(&call, options, Pick::Steps(wanted), None)?;
            records.extend(keys.into_iter().zip(found.watch.records));
        }
        Ok(answers
            .into_iter()
            .map(|(place, region, by)| TracedOrigin {
                place,
                region,
                written: match by {
                    None => OriginWriter::Start,
                    Some(by) if by.api => OriginWriter::Api { step: by.step },
                    Some(by) => OriginWriter::Guest(records[&(by.step, by.element)].clone()),
                },
            })
            .collect())
    }

    /// Run `call` once and watch the steps `pick` names, and who writes the
    /// bytes of `written`.
    fn run(
        &mut self,
        call: &Call,
        options: &EmulateOptions,
        pick: Pick,
        written_by: Option<(u64, usize)>,
    ) -> Result<(Emulated, Watched), ProbeRefusal> {
        self.measured = None;
        let started = Instant::now();
        let checkpoint = Checkpoint::new(options.probe.cancel());
        if checkpoint.poll() {
            return Err(ProbeRefusal::Cancelled);
        }
        let limits = &call.limits;
        let contents: Vec<&Arg> = call.args.iter().filter(|arg| arg.is_memory()).collect();
        let size = |arg: &Arg| match arg {
            Arg::Buffer(bytes) => bytes.len() as u64,
            Arg::Out(size) => *size as u64,
            _ => 0,
        };
        let total = contents
            .iter()
            .fold(0u64, |sum, arg| sum.saturating_add(size(arg)));
        for (limit, value, ceiling) in [
            (
                ProbeLimitName::MaxCommit,
                limits.max_commit,
                MAX_GUEST_COMMIT,
            ),
            (
                ProbeLimitName::MaxReturned,
                limits.max_returned as u64,
                EMULATE_MAX_RETURNED_CEILING as u64,
            ),
            (
                ProbeLimitName::BufferBytes,
                total,
                limits.max_returned as u64,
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
        let registers = if call.abi == ProbeAbi::Win64 { 16 } else { 8 };
        if let Some(&(register, _)) = call
            .registers
            .iter()
            .find(|(register, _)| *register >= registers || *register == 4)
        {
            return Err(ProbeRefusal::RegisterNotSettable { register });
        }

        let from = self.start(call)?;
        let process = self.probe.process;
        let guard = ProbeCancelGuard {
            state: &mut self.probe.state,
        };
        // Each buffer has pages of its own and an unmapped page on both sides.
        let mapped = |arg: &Arg| size(arg).max(1).next_multiple_of(PAGE);
        let mut buffers: Vec<(u64, u64, &[u8])> = Vec::new();
        let mut base = None;
        let modules = call.world.as_ref().map_or(0, World::room);
        let resumed = from.as_ref().filter(|_| call.resumes);
        if let Some(point) = resumed.and_then(|from| from.point.as_ref()) {
            let places = point.buffers.iter();
            buffers.extend(places.map(|(va, size)| (*va, *size, &[][..])));
        } else if !contents.is_empty() || call.world.is_some() {
            guard.state.restore_to(from.as_deref());
            let mut room = contents.iter().map(|arg| mapped(arg) + PAGE).sum::<u64>() + PAGE;
            if call.world.is_some() {
                room += modules + MODULE_ALIGNMENT;
            }
            let mut va = guard.state.place(process, room)?;
            if call.world.is_some() {
                let start = va.next_multiple_of(MODULE_ALIGNMENT);
                base = Some(start);
                va = start + modules;
            }
            va += PAGE;
            for arg in &contents {
                let bytes = match arg {
                    Arg::Buffer(bytes) => &bytes[..],
                    _ => &[],
                };
                buffers.push((va, mapped(arg), bytes));
                va += mapped(arg) + PAGE;
            }
        }

        let libraries = match resumed.and_then(|from| from.point.as_ref()) {
            Some(point) => point.libraries,
            None => base.map_or((0, 0), |base| (base, base + modules)),
        };
        let mut pointers = buffers.iter().map(|(va, ..)| *va);
        let args = call.args.iter().map(|arg| match arg {
            Arg::Int(value) => ProbeArg::Int(*value),
            Arg::Float(bits) => ProbeArg::Float(*bits),
            Arg::Double(bits) => ProbeArg::Double(*bits),
            Arg::Buffer(_) | Arg::Out(_) => {
                ProbeArg::Int(pointers.next().expect("one address per buffer"))
            }
        });
        let mut input = ProbeInput::new(call.entry_va, call.abi)
            .with_args(args.collect())
            .with_limits(ProbeLimits {
                max_steps: limits.max_steps,
                max_bytes_written: limits.max_bytes_written,
                max_accesses: limits.max_accesses,
                max_writes_recorded: 0,
                max_calls_recorded: limits.max_calls,
            });
        // A pointer the caller did not give must fault, not read zeros.
        input.sentinels = ProbeSentinels {
            kind: SentinelKind::Plain,
            ..ProbeSentinels::default()
        };
        let mut door = Door {
            buffers,
            registers: &call.registers,
            max_commit: limits.max_commit,
            max_returned: limits.max_returned,
            watch: Some(Watch::new(pick, EMULATE_MAX_TRACE)),
            written: written_by,
            world: base.zip(call.world.as_ref()),
            from: from.map(|from| (from, call.resumes)),
            writes: &call.writes,
            until_written: call.until_written,
            until: call.until,
            answer: call.answer,
            libraries,
            out: None,
        };
        let engine_before = guard.state.engine().stats();
        let setup = started.elapsed();
        let report = guard.state.probe(
            process,
            &self.probe.slots,
            &input,
            &checkpoint,
            &options.probe,
            Some(&mut door),
        );
        let ran = started.elapsed() - setup;
        let engine = guard.state.engine();
        let after = engine.stats();
        self.measured = Some(Measured {
            setup,
            run: ran,
            engine: after.since(&engine_before),
            budget: engine.budget_spent().ok(),
        });
        let report = report?;
        let mut run = door.out.expect("the run filled it");
        let peak_commit = guard.state.peak_commit();

        let engine = guard.state.engine();
        let mut stride = checkpoint.stride(64);
        let mut trail = run.work.trail().expect("the door keeps a trail");
        let runs = trail
            .finish(&engine.memory, &mut stride)
            .ok_or(ProbeRefusal::Cancelled)?;
        let region = |va: u64| {
            let buffer = door
                .buffers
                .iter()
                .position(|(start, size, _)| (*start..start + size).contains(&va));
            match buffer {
                Some(index) => WriteRegion::Buffer {
                    index: index as u16,
                },
                None => run.regions.classify(va),
            }
        };
        let writers = trail.writers.take();
        let writers = written_by.zip(writers).map(|((va, _), writers)| {
            let regions = (0..).map(|n| region(va.wrapping_add(n)));
            writers.by.into_iter().zip(regions).collect()
        });
        let mut executed: Vec<_> = std::mem::take(&mut run.watch.executed)
            .into_iter()
            .collect();
        executed.sort_unstable();
        let written = runs
            .into_iter()
            .map(|run| Written {
                va: run.va,
                region: region(run.va),
                bytes: run.bytes,
                by: run.by,
                freed: run.freed,
                rewritten: run.rewritten,
            })
            .collect();
        let buffers = door
            .buffers
            .iter()
            .zip(&contents)
            .map(|((va, ..), arg)| bytes_at(&engine.memory, *va, size(arg), &mut stride))
            .collect::<Option<_>>()
            .ok_or(ProbeRefusal::Cancelled)?;
        let width_mask = if report.regs_after.gpr.len() == 8 {
            u64::from(u32::MAX)
        } else {
            u64::MAX
        };
        let registers = EndRegisters {
            gpr: report.regs_after.gpr.clone(),
            rip: engine.reg_read(remu64::Register::RIP) & width_mask,
            rflags: report.regs_after.rflags,
        };
        let listed = report.calls.len() as u64;
        let stats = RunStats {
            steps: Used::of(report.steps, limits.max_steps),
            guest_steps: report.steps - report.api_steps,
            api_steps: report.api_steps,
            accesses: Used::of(report.accesses, limits.max_accesses),
            bytes_written: Used::of(report.bytes_written, limits.max_bytes_written),
            commit: Used::of(peak_commit, limits.max_commit),
            returned: Used::of(
                (limits.max_returned - trail.room()) as u64,
                limits.max_returned as u64,
            ),
            calls_listed: Used::of(listed, limits.max_calls as u64),
            imports: report.imports.clone(),
            registers,
            handler_calls: report.guest_handler_dispatches,
            handlers: report.handler_runs.clone(),
            handlers_cut: report.handler_runs_truncated,
        };
        let returned = report.ending == ProbeEnding::Returned;
        let fpu = &engine.cpu.fpu;
        let result = returned.then(|| ReturnRegisters {
            rax: report.regs_after.gpr[0],
            rdx: report.regs_after.gpr[2],
            xmm0: report.regs_after.xmm[0],
            st0: (fpu.tag_of(0) != remu64::cpu::FPU_TAG_EMPTY).then(|| fpu.read_st(0)),
        });
        let mut emulated = Emulated {
            output: Vec::new(),
            errors: Vec::new(),
            files: Vec::new(),
            registry: Vec::new(),
            processes: Vec::new(),
            connections: Vec::new(),
            clipboard: None,
            libraries: Vec::new(),
            result,
            sp_delta: report.callee_pop(),
            written,
            buffers,
            truncated: Truncated {
                written: trail.cut,
                calls: report.calls_truncated,
            },
            calls: report
                .calls
                .into_iter()
                .map(|call| ApiCalled {
                    step: run.args[call.index as usize].0,
                    args: run.args[call.index as usize].1.clone(),
                    name: call.name,
                    libraries: call.libraries,
                    call_site: call.call_site,
                    answered: call.modelled,
                    returned: call.returned,
                })
                .collect(),
            ending: report.ending,
            steps: report.steps,
            executed,
            stats,
        };
        drop(trail);
        if let Some(world) = run.world {
            let left = world.finish(&engine.memory);
            [emulated.output, emulated.errors] = left.written;
            emulated.files = left.files;
            emulated.registry = left.registry;
            emulated.processes = left.processes;
            emulated.connections = left.connections;
            emulated.clipboard = left.clipboard;
            emulated.libraries = left.libraries;
        }
        let watched = Watched {
            watch: run.watch,
            written: writers.unwrap_or_default(),
        };
        Ok((emulated, watched))
    }
}

/// What a run's watcher saw.
struct Watched {
    watch: Watch,
    /// Each asked byte's last writer, and where the byte lies.
    written: Vec<(Option<Writer>, WriteRegion)>,
}
