//! The dump → handler → delta loop, in one function, so that the command line
//! and the test that guards it run **the same code** rather than two
//! reimplementations of it.
//!
//! # Why this file is shared by `#[path]` and is not a `rdex` module
//!
//! `remu64::trace::DeltaRecorder` and `remu64::trace::Trace` were, until this
//! file existed, reachable only by reading `remu64/tests/vm_handler_inference.rs`
//! and rewriting it. The capability was proven and unreachable. What closes that
//! is a program with a command line — see `main.rs` next to this file — and the
//! trap a program like that walks into is that `cargo clippy --all-targets`
//! *compiles* examples and nothing ever *runs* them. So the loop lives here, in
//! a module the example and `rdex/tests/handler_trace_loop.rs` both include, and
//! the test drives this function and not a copy of it.
//!
//! It is deliberately not a module of the `rdex` library. The library already
//! has the pieces — [`MinidumpLoader`], [`VMContext`], [`ZeroPageFiller`],
//! [`DeltaRecorder`] — and adding a seventh way to arrange them to the public
//! API would be one more thing to keep compatible for the sake of a program
//! whose whole job is to show the arrangement. `main.rs` argues the placement
//! decision in full.
//!
//! # What this refuses, and why each refusal exists
//!
//! A tool that guesses about a dump is worse than no tool, because its output
//! looks exactly like the real thing. Three guesses are refused outright:
//!
//! * **A dump that does not contain the memory at the start address.** A
//!   `MiniDumpNormal` dump captures thread stacks and little else — measured at
//!   14,839 bytes for this project's own join fixture — so a call out of one
//!   fails at the callee's first fetch. Without [`Refusal::StartNotCaptured`]
//!   that arrives as an `UnmappedMemory` from somewhere inside the engine, which
//!   names an address and not the reason.
//! * **Zero-fill.** `rdex`'s [`ZeroPageFiller`] can invent an all-zero page for
//!   anything the dump did not capture, and a truncated dump plus that policy is
//!   an invented address space that everything downstream believes. It is off
//!   here, and [`ZeroPageFiller::synthesized_pages`] is **asserted empty** after
//!   the run rather than assumed to be — see [`Refusal::PagesSynthesized`].
//! * **Writing an input onto a page the process could not have written.**
//!   `--write` goes through the permission-respecting
//!   [`MemoryTrait::write`], not `write_code`. A tool that could quietly patch a
//!   read-only page would let an operand be placed where the guest itself could
//!   never have put one.
//!
//! And one thing that is reported rather than refused, because a caller may
//! legitimately want it: a run that **never reached the stop address**. A trace
//! that stopped because the guest faulted is not the same artefact as one that
//! completed, and nothing in the serialized bytes distinguishes them — the
//! format records what the state did, not why the run ended. [`RunOutcome`] is
//! that distinction, and the example turns it into an exit code.

// This file is compiled into two crates: the `handler_trace` example and the
// integration test that drives it. Each uses most of it and neither uses all of
// it, and `-D warnings` would turn that into a build failure for whichever one
// happened to use less.
#![allow(dead_code)]

use anyhow::{Context, Result};
use rdex::process_trait::VmMemory;
use rdex::{MinidumpLoader, ProcessTrait, VMContext, ZeroPageFiller, apply_thread_context};
use remu64::memory::{CowMemory, MemoryTrait};
use remu64::trace::{DeltaRecorder, Trace};
use remu64::{AccessKind, CpuState, Engine, FaultOutcome, HookAction, HookManager, Register};
use std::path::PathBuf;

/// The engine the loop runs on: `rdex`'s guest, which is copy-on-write memory
/// over the dump's own bytes. Named once here so the hook impl below and
/// [`run`] cannot disagree about it.
type GuestEngine = Engine<CowMemory<VmMemory>>;

/// Everything the loop needs to know, which is the command line in struct form:
/// a dump, where the handler starts, how it ends, and the inputs.
#[derive(Debug, Clone)]
pub struct HandlerRun {
    /// The minidump to take the world from.
    pub dump: PathBuf,
    /// The first instruction to execute. Must be inside a range the dump
    /// captured — that is [`Refusal::StartNotCaptured`].
    pub start: u64,
    /// Where the run ends: execution stops *before* the instruction at this
    /// address, so it is one past the handler's last byte for a straight-line
    /// handler and the return sentinel for one that returns.
    ///
    /// Zero is refused. The engine reads a zero `until` as "no stop address at
    /// all", so accepting it would silently turn the instruction cap into the
    /// only end condition — see [`Refusal::NoStopCondition`].
    pub stop: u64,
    /// A hard cap on instructions, so a handler that loops forever ends. Zero
    /// means no cap, which is only safe when `stop` is certainly reachable.
    pub max_instructions: usize,
    /// Which thread's captured register file to start from. `None` takes the
    /// dump's first thread, which is what
    /// [`MinidumpLoader::main_thread_context`] means.
    pub thread: Option<u32>,
    /// Register overrides applied *after* the thread context, in order. This is
    /// half of "with known inputs": a VM handler reads its operands through a
    /// pointer register.
    pub register_inputs: Vec<(Register, u64)>,
    /// Memory overrides applied after the register ones, in order. The other
    /// half of the inputs, and the one that lands in the copy-on-write overlay
    /// rather than in the dump file.
    pub memory_inputs: Vec<(u64, Vec<u8>)>,
}

/// Why the loop would not run, or would not believe its own result.
///
/// A separate type rather than a formatted string so that
/// `rdex/tests/handler_trace_loop.rs` can assert *which* refusal happened by
/// downcasting, instead of matching on prose that a later edit would silently
/// change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The dump has no bytes at the start address.
    StartNotCaptured {
        /// The address that was asked for.
        start: u64,
        /// How many ranges the dump captured in total.
        regions: usize,
        /// How many bytes those ranges hold.
        bytes: u64,
    },
    /// `stop` was zero, which the engine reads as "run until something else
    /// ends this".
    NoStopCondition,
    /// A `--write` input landed on a page the dump records as unwritable.
    InputNotWritable {
        /// Where the write started.
        address: u64,
        /// How many bytes it wanted to place.
        length: usize,
        /// The engine's own account of the failure.
        cause: String,
    },
    /// The zero-page policy was enabled before the run. Structurally impossible
    /// through [`run`], which builds its own disabled filler; the check exists
    /// so that "it is off" is a measurement and not a comment.
    ZeroFillEnabled,
    /// Pages were invented during the run. The trace is discarded rather than
    /// returned, because a delta taken against invented memory is
    /// indistinguishable from a real one.
    PagesSynthesized {
        /// Every page the filler invented, as `(base, size)`.
        pages: Vec<(u64, usize)>,
    },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::StartNotCaptured {
                start,
                regions,
                bytes,
            } => write!(
                f,
                "this dump has no bytes at the start address {start:#x}: it captured {regions} \
                 range(s) totalling {bytes} bytes, and none of them covers it. That is what a \
                 dump written with MiniDumpNormal looks like — it holds the thread stacks and \
                 almost nothing else, so every call out of one fails at the callee's entry. \
                 Re-take it with MiniDumpWithFullMemory (Task Manager's \"Create dump file\" \
                 does), or point --start at an address this dump actually holds"
            ),
            Refusal::NoStopCondition => write!(
                f,
                "--stop 0 is not a stop condition: remu64 reads a zero `until` address as \"no \
                 stop address\", so the run would end only at the instruction cap or at a fault, \
                 and a trace that ends that way is not the one that was asked for"
            ),
            Refusal::InputNotWritable {
                address,
                length,
                cause,
            } => write!(
                f,
                "refusing to place {length} byte(s) of input at {address:#x}: the dump records \
                 that page as not writable, and this tool writes guest memory the way the guest \
                 would ({cause}). An operand the process itself could not have stored there is \
                 not an input, it is a patch"
            ),
            Refusal::ZeroFillEnabled => write!(
                f,
                "the zero-page filler was enabled before the run: a page it invents is an \
                 all-zero lie about the process image, and a state delta taken across one cannot \
                 be told apart from a real one"
            ),
            Refusal::PagesSynthesized { pages } => write!(
                f,
                "{} page(s) were synthesized during the run ({}), so part of this trace is a \
                 delta against memory that was invented rather than captured. The trace is \
                 discarded",
                pages.len(),
                pages
                    .iter()
                    .map(|(base, size)| format!("{base:#x}+{size:#x}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// How the run ended, which the serialized trace cannot say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunOutcome {
    /// Execution reached the stop address. This is the only outcome under which
    /// the trace is a record of the whole handler.
    ReachedStop,
    /// The instruction cap was hit first. `rip` is where the run stopped.
    InstructionLimit {
        /// The cap that was reached.
        cap: usize,
        /// The instruction that was next and did not run.
        rip: u64,
    },
    /// The guest faulted. The trace holds everything up to and including the
    /// faulting instruction's partial effect — remu64 does not roll a
    /// mid-instruction fault back.
    Faulted {
        /// The address of the instruction that faulted.
        ///
        /// Captured before fetching the attempted instruction. Final RIP may
        /// already have advanced on a data fault, while the last trace record
        /// belongs to the *previous* instruction if the next fetch failed.
        rip: u64,
        /// The engine's error, rendered.
        error: String,
    },
    /// The engine returned without an error, without reaching the stop address
    /// and without hitting the cap — a hook asked for a stop, or the run timed
    /// out.
    StoppedEarly {
        /// Where the run stopped.
        rip: u64,
    },
}

impl RunOutcome {
    fn from_clean_stop(stop: remu64::RunStop, cap: usize, rip: u64) -> Self {
        match stop {
            remu64::RunStop::Until => Self::ReachedStop,
            remu64::RunStop::InstructionLimit => Self::InstructionLimit { cap, rip },
            // Includes hook stops, deadlines and future non-exhaustive causes.
            // None certifies that the requested address check fired.
            _ => Self::StoppedEarly { rip },
        }
    }

    /// Whether the trace records the whole handler. Everything else is a
    /// partial record that a consumer must not read as a complete one.
    pub fn reached_stop(&self) -> bool {
        matches!(self, RunOutcome::ReachedStop)
    }
}

impl std::fmt::Display for RunOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunOutcome::ReachedStop => write!(f, "reached the stop address"),
            RunOutcome::InstructionLimit { cap, rip } => write!(
                f,
                "stopped at the {cap}-instruction cap, at {rip:#x}, without reaching the stop \
                 address — this trace is a prefix of the handler, not the handler"
            ),
            RunOutcome::Faulted { rip, error } => write!(
                f,
                "the guest faulted at {rip:#x} ({error}) — this trace ends where the run broke, \
                 not where it was asked to"
            ),
            RunOutcome::StoppedEarly { rip } => write!(
                f,
                "the run ended at {rip:#x} without reaching the stop address and without hitting \
                 the instruction cap"
            ),
        }
    }
}

/// What the dump turned out to hold, reported whether or not it was enough.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpCensus {
    /// How many memory ranges the dump captured.
    pub regions: usize,
    /// How many bytes those ranges hold in total.
    pub bytes: u64,
    /// Whether every region's protection was guessed because the dump carries
    /// no `MemoryInfoListStream`. `true` means "this page was executable" is
    /// this code's assumption and not the dump's record — see
    /// [`MinidumpLoader::protections_are_synthetic`].
    pub protections_are_synthetic: bool,
}

/// The loop's answer: the trace, how the run ended, and the measurements that
/// say whether either can be believed.
#[derive(Debug)]
pub struct HandlerTrace {
    /// The delta stream, exactly as [`DeltaRecorder::finish`] closed it.
    pub trace: Trace,
    /// How the run ended. Not derivable from `trace`.
    pub outcome: RunOutcome,
    /// The engine's own `context_save()` afterwards, which is what
    /// [`Trace::replay`] must reproduce bit for bit.
    pub final_state: CpuState,
    /// What the dump held.
    pub census: DumpCensus,
    /// Every page the zero-page filler invented during the run, as
    /// `(base, size)`.
    ///
    /// Always empty on the success path — [`Refusal::PagesSynthesized`] is
    /// returned instead when it is not — and reported anyway so that a caller
    /// can *assert* it is empty rather than infer emptiness from the absence of
    /// an error. Those are the same fact only for as long as nobody edits the
    /// refusal.
    pub synthesized_pages: Vec<(u64, usize)>,
    /// Which thread's register file the run started from.
    pub thread_id: u32,
    /// The captured register state that run started from, before the inputs
    /// were applied — the base a consumer needs to make sense of the first
    /// delta.
    pub entry_rip: u64,
}

/// A [`HookManager`] that records the trace and answers a miss with a refusal.
///
/// Two things rather than one because [`ZeroPageFiller`]'s own documentation
/// says so: `HookManager` is implemented once per type, so a consumer that
/// already has one holds a filler and delegates to
/// [`ZeroPageFiller::fill_page`] from its own `on_mem_fault`. Delegating to a
/// *disabled* filler is not a no-op that could have been left out — it is what
/// makes [`ZeroPageFiller::synthesized_pages`] a value this loop measured
/// rather than one it assumed.
struct TracingHooks {
    attempted_rip: u64,
    recorder: DeltaRecorder,
    zero_fill: ZeroPageFiller,
}

impl HookManager<CowMemory<VmMemory>> for TracingHooks {
    fn on_pre_code(&mut self, _: &mut GuestEngine, address: u64) -> remu64::Result<HookAction> {
        self.attempted_rip = address;
        Ok(HookAction::Continue)
    }

    fn on_code(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        HookManager::on_code(&mut self.recorder, engine, address, size)
    }

    fn on_mem_post_read(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        HookManager::on_mem_post_read(&mut self.recorder, engine, address, data)
    }

    fn on_mem_write(
        &mut self,
        engine: &mut GuestEngine,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        HookManager::on_mem_write(&mut self.recorder, engine, address, data)
    }

    fn on_mem_fault(
        &mut self,
        engine: &mut GuestEngine,
        _kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.zero_fill.fill_page(engine, address, size)
    }
}

/// Whether `address` falls inside one of the `[start, end)` ranges the dump
/// captured.
fn is_captured(ranges: &[(u64, u64)], address: u64) -> bool {
    ranges
        .iter()
        .any(|&(start, end)| address >= start && address < end)
}

/// Take a handler out of a dump, run it with the given inputs, and hand back
/// the state delta.
///
/// The whole loop, end to end: load the dump, refuse it if it cannot answer,
/// build the guest over its memory, start from a captured thread's registers,
/// apply the inputs, run with a [`DeltaRecorder`] installed, and report both
/// the trace and how the run ended.
pub fn run(request: &HandlerRun) -> Result<HandlerTrace> {
    if request.stop == 0 {
        return Err(Refusal::NoStopCondition.into());
    }

    let loader = MinidumpLoader::load(&request.dump)
        .with_context(|| format!("failed to load minidump {:?}", request.dump))?;

    let ranges = loader.captured_ranges();
    let census = DumpCensus {
        regions: ranges.len(),
        bytes: ranges.iter().map(|&(start, end)| end - start).sum(),
        protections_are_synthetic: loader.protections_are_synthetic(),
    };

    if !is_captured(&ranges, request.start) {
        return Err(Refusal::StartNotCaptured {
            start: request.start,
            regions: census.regions,
            bytes: census.bytes,
        }
        .into());
    }

    let context = match request.thread {
        Some(id) => loader
            .get_thread_context(id)
            .with_context(|| format!("failed to recover the context of thread {id}"))?,
        None => loader
            .main_thread_context()
            .context("failed to recover the context of the dump's first thread")?,
    };

    let mut vm = VMContext::new(&loader as &dyn ProcessTrait)
        .context("failed to build a guest over this dump")?;
    apply_thread_context(&mut vm.engine, &context);

    for &(register, value) in &request.register_inputs {
        // The register came from a command line, so the fallible lane: a
        // register of the wrong class must be an error here and never a panic.
        vm.engine
            .try_reg_write(register, value)
            .map_err(|e| anyhow::anyhow!("cannot set {register:?} to {value:#x}: {e}"))?;
    }

    for (address, bytes) in &request.memory_inputs {
        // `write`, not `write_code`: see the module docs. An input the guest
        // could not have stored is a patch, and this tool does not patch.
        vm.engine
            .memory
            .write(*address, bytes)
            .map_err(|e| Refusal::InputNotWritable {
                address: *address,
                length: bytes.len(),
                cause: e.to_string(),
            })?;
    }

    let mut hooks = TracingHooks {
        attempted_rip: request.start,
        recorder: DeltaRecorder::new(),
        zero_fill: ZeroPageFiller::new(),
    };
    if hooks.zero_fill.is_enabled() {
        return Err(Refusal::ZeroFillEnabled.into());
    }

    let result = vm.engine.emu_start_with_reason(
        request.start,
        request.stop,
        0,
        request.max_instructions,
        &mut hooks,
    );

    let final_state = vm.engine.context_save();
    let synthesized = hooks.zero_fill.synthesized_pages().to_vec();
    let trace = hooks.recorder.finish_for_engine(&vm.engine);

    let outcome = match result {
        Err(error) => RunOutcome::Faulted {
            rip: hooks.attempted_rip,
            error: error.to_string(),
        },
        Ok(stop) => RunOutcome::from_clean_stop(stop, request.max_instructions, final_state.rip),
    };

    if !synthesized.is_empty() {
        return Err(Refusal::PagesSynthesized { pages: synthesized }.into());
    }

    Ok(HandlerTrace {
        trace,
        outcome,
        final_state,
        census,
        synthesized_pages: synthesized,
        thread_id: context.thread_id,
        entry_rip: request.start,
    })
}

#[cfg(test)]
mod report_tests {
    use super::RunOutcome;
    use remu64::RunStop;

    #[test]
    fn reporting_hook_and_deadline_are_partial_even_at_the_requested_rip() {
        let rip = 0x1001;
        for reason in [RunStop::Stopped, RunStop::Timeout] {
            let outcome = RunOutcome::from_clean_stop(reason, 1, rip);
            assert_eq!(outcome, RunOutcome::StoppedEarly { rip });
            assert!(!outcome.reached_stop());
        }
        assert_eq!(
            RunOutcome::from_clean_stop(RunStop::InstructionLimit, 1, rip),
            RunOutcome::InstructionLimit { cap: 1, rip }
        );
        assert!(RunOutcome::from_clean_stop(RunStop::Until, 1, rip).reached_stop());
    }
}
