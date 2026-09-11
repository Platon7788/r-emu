use anyhow::Result;
use remu64::{
    AccessKind, CowMemory, CpuState, Engine, FaultOutcome, HookAction, HookManager, hooks::NoHooks,
    memory::MemoryTrait,
};
use std::collections::{BTreeMap, HashMap};
use tracing::{debug, info, warn};

use crate::app::Snapshot;

/// The TUI's half of a hook call: where the run is, and somewhere to say
/// something about it.
///
/// A [`TracerHook`] gets one of these alongside the engine because printing is
/// not available to it. The TUI owns the terminal — `println!` from a hook
/// corrupts the frame — so output goes into a buffer the log panel renders, and
/// [`log`](Self::log) is the only way in.
///
/// Passed by value and rebuilt for every call rather than stored, because it
/// borrows the run's log vector mutably; a hook cannot hold one across
/// instructions.
#[derive(Debug)]
pub struct TuiContext<'a> {
    /// Which instruction of the run this call belongs to, counting from the
    /// start of the trace and not from the start of the function.
    ///
    /// It is the same index [`VmConfig::instruction_actions`](crate::VmConfig)
    /// is keyed by and the same one the UI's goto seeks to, so a hook that
    /// spots something interesting can report an index the user can navigate
    /// to directly.
    ///
    /// **It is not monotonic across a session.** Seeking rewinds the run to a
    /// snapshot and re-executes from there, so a hook will see the same indices
    /// again — see [`VmConfig::hooks`](crate::VmConfig) on hook state being
    /// forked rather than carried.
    pub instruction_index: usize,
    logs: &'a mut Vec<(usize, String)>,
}

impl<'a> TuiContext<'a> {
    /// Record a line against the current instruction index.
    ///
    /// The index is stamped here rather than taken from the caller so that the
    /// log panel can align its entries with the disassembly — a message is
    /// always attributable to the instruction being executed when it was
    /// produced.
    ///
    /// Takes an owned `String` because a hook usually builds one with
    /// `format!`; there is no lazy or level-filtered variant, so a hook that
    /// logs on every instruction of a million-instruction run will build a
    /// million strings.
    pub fn log(&mut self, message: String) {
        self.logs.push((self.instruction_index, message));
    }
}

pub struct Snapshots<M: MemoryTrait + Clone, H: Clone> {
    pub snapshots_map: BTreeMap<usize, crate::app::Snapshot<M, H>>,
    pub most_recent: Option<crate::app::Snapshot<M, H>>,
}

impl<M: MemoryTrait + Clone, H: Clone> Snapshots<M, H> {
    pub fn new() -> Self {
        Self {
            snapshots_map: BTreeMap::new(),
            most_recent: None,
        }
    }

    pub fn find_optimal_start(&self, range_start: usize) -> Option<Snapshot<M, H>> {
        // Check most_recent first if it's available and suitable
        if let Some(ref recent_snapshot) = self.most_recent
            && recent_snapshot.instruction_index <= range_start
        {
            return Some(recent_snapshot.clone());
        }

        // Fall back to searching the snapshots_map
        self.snapshots_map
            .range(..=range_start)
            .next_back()
            .map(|(_, snapshot)| snapshot)
            .cloned()
    }

    pub fn clear(&mut self) {
        self.snapshots_map.clear();
        self.most_recent = None;
    }
}

/// [`remu64::HookManager`] with a [`TuiContext`] threaded through it.
///
/// A consumer implements this instead of `HookManager` directly, and the reason
/// is the extra argument: the TUI's own `CapturingTracer` *is* the engine's
/// `HookManager`, because it has to snapshot state, count instructions and
/// honour `instruction_actions` on every callback. Two `HookManager`s cannot be
/// installed on one run, so the consumer's hooks are called from inside the
/// TUI's, with the run position and the log sink they would otherwise have no
/// way to reach.
///
/// Every method is defaulted to the engine's own do-nothing answer, so an
/// implementation names only what it cares about. [`remu64::hooks::NoHooks`]
/// implements the whole trait that way and is the right choice when there is
/// nothing to observe.
///
/// # `Clone`, and what it means for hook state
///
/// Required because the TUI clones the entire run — engine, config and hooks —
/// every `snapshot_interval` instructions so that seeking backwards does not
/// replay from zero. A hook that accumulates across instructions therefore has
/// its state **forked at each snapshot, not carried linearly**: after a seek,
/// the clone that resumes holds whatever the hook had at the snapshot, and
/// everything since is gone. Counters and "have I seen this yet" flags will not
/// behave the way a single linear run would suggest. State that must survive
/// belongs behind an `Rc<RefCell<_>>` the clone shares, chosen deliberately.
///
/// # The ordering rule that is easy to get wrong
///
/// [`on_code`](Self::on_code) is consulted **before** the TUI applies its own
/// [`InstructionAction::Skip`], and a hook returning [`HookAction::Stop`] or
/// [`HookAction::Skip`] short-circuits everything the TUI does afterwards. The
/// instruction is then not recorded in the trace, so the disassembly panel has
/// a hole where the user expects a line — but the run's instruction counter
/// **does** advance across a hook's `Skip`, exactly as it does across
/// `InstructionAction::Skip`, because the engine advances RIP and carries on.
/// It has to: that counter is what `max_instructions` is compared against and
/// what `instruction_actions` is keyed by, and a counter that stops tracking
/// the run makes the first unreachable and the second wrong from the skip
/// onwards. Return [`HookAction::Continue`] unless steering the run is actually
/// the intent.
///
/// `Stop` is the one that does not advance it, and that is not an oversight:
/// the instruction does not execute and the run ends, so the counter names the
/// instruction the run stopped before, which is the number `TraceRunner`
/// reports as the trace's length.
pub trait TracerHook<M: MemoryTrait>: Clone {
    /// Before the instruction at `_address` is decoded.
    ///
    /// The only hook that runs early enough to stop a run *without* the current
    /// instruction executing; every other one below fires after `step` has
    /// already committed to it. Writing RIP here is discarded — see
    /// [`remu64::HookManager`] on redirection — so use it to observe or to
    /// halt, not to steer.
    fn on_pre_code(
        &mut self,
        _tui_context: TuiContext,
        _engine: &mut Engine<CowMemory<M>>,
        _address: u64,
    ) -> remu64::Result<HookAction> {
        Ok(HookAction::Continue)
    }

    /// After decode, before execution. `_size` is the decoded instruction's
    /// real length, so `_address + _size` is the next instruction.
    ///
    /// This is the hook that sees the CPU state the trace panel will show for
    /// this line, because the engine has finished the previous instruction and
    /// not started this one. See the trait's note on short-circuiting: what is
    /// returned here decides whether the instruction is recorded.
    fn on_code(
        &mut self,
        _tui_context: TuiContext,
        _engine: &mut Engine<CowMemory<M>>,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<HookAction> {
        Ok(HookAction::Continue)
    }

    /// A data read is about to be attempted: `_size` bytes at `_address`.
    ///
    /// Fires *before* the access, so it fires for reads that then fault, and
    /// there are no bytes yet — [`on_mem_post_read`](Self::on_mem_post_read) is
    /// where those arrive. Instruction fetches do **not** come through here;
    /// the engine reports them separately, which is what makes this a record of
    /// what the guest asked for rather than of what the emulator did.
    fn on_mem_read(
        &mut self,
        _tui_context: TuiContext,
        _engine: &mut Engine<CowMemory<M>>,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        Ok(())
    }

    /// A data read succeeded, with `_data` the bytes it produced.
    ///
    /// Only on success — a faulting read reaches
    /// [`on_mem_read`](Self::on_mem_read) and then
    /// [`on_mem_fault`](Self::on_mem_fault), never here — so this is the hook
    /// to watch a value with, and the previous one to watch an *attempt* with.
    fn on_mem_post_read(
        &mut self,
        _tui_context: TuiContext,
        _engine: &mut Engine<CowMemory<M>>,
        _address: u64,
        _data: &[u8],
    ) -> remu64::Result<()> {
        Ok(())
    }

    /// A data write is about to be attempted, with the bytes it intends to
    /// store.
    ///
    /// Fires *before* the store, so `_data` is what the guest wants written and
    /// not proof that it landed; a write that faults reported here anyway.
    /// Reading the destination through `_engine` at this point still yields the
    /// **old** bytes, which is what makes before-and-after comparison possible
    /// — and is a trap if the intent was to observe the result.
    fn on_mem_write(
        &mut self,
        _tui_context: TuiContext,
        _engine: &mut Engine<CowMemory<M>>,
        _address: u64,
        _data: &[u8],
    ) -> remu64::Result<()> {
        Ok(())
    }

    /// Nothing is mapped where an access wanted bytes.
    ///
    /// The one hook here that can *repair* rather than observe: map the page
    /// through `_engine` and return [`FaultOutcome::Handled`] and the engine
    /// retries the access **exactly once**. Claiming `Handled` without mapping
    /// anything yields the second attempt's error rather than a loop.
    ///
    /// `_address` and `_size` describe the *fault*, not the access — the first
    /// byte that could not be satisfied and how many were still wanted from
    /// there — so they name a page a repair can act on even when the access
    /// straddled a boundary. Defaults to
    /// [`FaultOutcome::Declined`], which surfaces the fault in the TUI's error
    /// line, and that is usually the right answer for a minidump: a page the
    /// dump does not contain is a fact worth seeing, not one to invent zeroes
    /// for.
    fn on_mem_fault(
        &mut self,
        _tui_context: TuiContext,
        _engine: &mut Engine<CowMemory<M>>,
        _kind: AccessKind,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        Ok(FaultOutcome::Declined)
    }

    /// A software interrupt or `SYSCALL`, identified by `_intno`.
    ///
    /// Where a consumer emulates the operating system: the guest is asking for
    /// something a memory dump cannot answer, and the hook either services it
    /// by writing the expected registers through `_engine` or leaves the run to
    /// continue past an instruction that did nothing.
    ///
    /// Note the shape — `Result<()>`, not an outcome — so declining is not
    /// expressible. The interrupt is always consumed; `Err` is the only way to
    /// stop, and it ends the run as a failure.
    fn on_interrupt(
        &mut self,
        _tui_context: TuiContext,
        _engine: &mut Engine<CowMemory<M>>,
        _intno: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        Ok(())
    }

    /// The engine could not decode or could not execute the bytes at
    /// `_address`.
    ///
    /// [`FaultOutcome::Handled`] means *the hook did the instruction's job
    /// itself* — there is no retry, and the run continues from wherever RIP now
    /// points. That makes this the seam for anything remu64 has not
    /// implemented, and the honest way to use it is to emulate the instruction,
    /// not to skip past what could not be understood.
    ///
    /// An instruction that faults on real hardware in user mode does **not**
    /// arrive here: that is a statement about the guest rather than about the
    /// emulator's coverage, and the engine keeps it fatal.
    fn on_invalid(
        &mut self,
        _tui_context: TuiContext,
        _engine: &mut Engine<CowMemory<M>>,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        Ok(FaultOutcome::Declined)
    }
}

impl<M: MemoryTrait> TracerHook<M> for NoHooks {}

#[derive(Debug, Clone)]
pub struct TraceEntry {
    pub address: u64,
    pub size: usize,
    pub cpu_state: CpuState,
    pub was_skipped: bool,
}

/// Why a run ended, which the trace itself cannot say.
///
/// Two runs can produce byte-identical traces and mean different things: one
/// that executed the whole function and one that was cut off partway. Before
/// task 88 the TUI could not tell them apart *and reported them backwards* —
/// [`crate::VmConfig::until_address`] was set by every provider and read by
/// nothing, so a function that returned ran on into the unmapped sentinel and
/// was shown as `Error: Execution failed`, while a run cut off at the budget
/// was logged as "completed successfully".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEnd {
    /// Execution reached [`crate::VmConfig::until_address`]. The only outcome
    /// under which the trace is a record of the whole function.
    ReachedStop,
    /// The run had executed `cap` instructions and stopped. Whether that makes
    /// the trace a *prefix of the function* or merely a prefix of the display
    /// window depends on which budget `cap` is — see
    /// [`TraceResult::truncated_by_budget`].
    InstructionLimit {
        /// The ceiling this run was given.
        cap: usize,
    },
    /// The guest faulted. [`TraceResult::error_message`] says how, and the
    /// trace holds everything up to and including the faulting instruction.
    Faulted,
    /// The run ended without reaching the stop address, the cap or a fault —
    /// a [`TracerHook`] answered [`HookAction::Stop`].
    StoppedEarly,
}

#[derive(Clone)]
pub struct TraceResult<M: MemoryTrait + Clone, H: Clone> {
    /// Sparse trace storage - only contains entries for instructions that have been viewed/requested
    pub entries: HashMap<usize, TraceEntry>,
    /// The guest's address space as the UI should read it — the state at
    /// `capture_idx_memory` when the run reached that instruction, and the
    /// state the run ended in when it did not.
    ///
    /// **Not an `Option`, and that is the fix rather than an oversight.** It
    /// was one until task 93, filled by a constructor that could not produce
    /// `None`, and reached through with `unwrap()` by the event loop and the
    /// stack panel. The optionality was real only inside
    /// [`CapturingTracer`], where the snapshot has genuinely not been taken
    /// yet; by the time a `TraceResult` exists the question is settled, so the
    /// type settles it too.
    pub memory_snapshot: CowMemory<M>,
    /// Error message if execution failed
    pub error_message: Option<String>,
    /// Why the run ended.
    pub end: TraceEnd,
    /// Time taken to execute and capture the trace
    pub trace_duration: std::time::Duration,
    /// Final execution snapshot
    pub snapshot: crate::app::Snapshot<M, H>,
}

impl<M: MemoryTrait + Clone, H: Clone> TraceResult<M, H> {
    /// Get a trace entry by index, returning None if not captured
    pub fn get_entry(&self, index: usize) -> Option<&TraceEntry> {
        self.entries.get(&index)
    }

    /// Whether this trace is a prefix of the *function* because the configured
    /// instruction budget ran out.
    ///
    /// Not the same question as "did this run hit its cap": the TUI caps every
    /// display frame at the bottom of the visible window, so hitting *a* cap is
    /// the normal state and says nothing. The cap that means the user is being
    /// shown less than there is, is the one from the config file, which the run
    /// carries on its own [`crate::VmConfig`].
    pub fn truncated_by_budget(&self) -> bool {
        matches!(self.end, TraceEnd::InstructionLimit { cap }
            if cap >= self.snapshot.config.max_instructions)
    }
}

/// Something the config file asks the TUI to do to one instruction of the run.
///
/// One variant today, and the enum exists rather than a `HashSet<usize>` of
/// skips because the TOML carries a *list* per index — adding a second action
/// should not be a breaking change to the config files consumers have already
/// written.
#[derive(Debug, Clone)]
pub enum InstructionAction {
    /// Advance past the instruction without executing it.
    ///
    /// The tool for a call the dump cannot satisfy — something that would block
    /// on a handle or a thread that is not in the capture. It is a blunt one:
    /// the instruction's *entire* effect is dropped, so skipping a `call` skips
    /// the call and leaves no return value, and skipping anything that was
    /// meant to produce a value leaves the previous contents in place.
    ///
    /// The instruction still appears in the trace, flagged as skipped, so the
    /// disassembly does not quietly disagree with the run.
    Skip,
}

/// Actions to apply, keyed by **instruction index in the run**.
///
/// By index and not by address, which is the whole design: the intent is to
/// skip one particular execution — the one call that hangs — and not every
/// execution of an address that might sit in a loop body. The consequence is
/// that these entries are only as stable as the run itself, so anything that
/// changes how many instructions execute before the target invalidates every
/// index after it.
pub type InstructionActions = HashMap<usize, Vec<InstructionAction>>;

/// A session's own skips, keyed by instruction index, overriding whatever the
/// config file said about that index.
///
/// `true` means skip, `false` means run it *even though the file asks for a
/// skip*. Absent means the file decides. Three states and not two, because the
/// `s` key has to be able to undo a skip the file put there as well as add one
/// the file did not — a bare `HashSet` of indices could only ever add.
pub(crate) type SkipOverrides = HashMap<usize, bool>;

/// Whether `index` is skipped under `actions`.
pub(crate) fn is_skipped(actions: &InstructionActions, index: usize) -> bool {
    actions.get(&index).is_some_and(|actions| {
        actions
            .iter()
            .any(|action| matches!(action, InstructionAction::Skip))
    })
}

/// Fold a session's [`SkipOverrides`] into the config file's
/// [`InstructionActions`], producing the list the run actually obeys.
///
/// The file is the base and the session wins, which is the only ordering that
/// lets `s` be a toggle: the provider rebuilds `VmConfig` from the TOML on
/// every frame, so overrides applied the other way round would be erased by
/// the next redraw.
///
/// Only `Skip` is overridden. Other actions at the same index — there are none
/// today, and [`InstructionAction`] is an enum rather than a bool precisely so
/// there can be — are carried through untouched, so a future action is not
/// silently dropped by a keystroke that has nothing to do with it.
pub(crate) fn apply_skip_overrides(
    base: &InstructionActions,
    overrides: &SkipOverrides,
) -> InstructionActions {
    let mut effective = base.clone();

    for (&index, &want_skip) in overrides {
        let actions = effective.entry(index).or_default();
        actions.retain(|a| !matches!(a, InstructionAction::Skip));
        if want_skip {
            actions.push(InstructionAction::Skip);
        }
        if actions.is_empty() {
            // An empty vector and an absent key must not be two ways of saying
            // the same thing: `Config`'s own deserializer drops empty lists, so
            // leaving one here would make a round trip through the config file
            // change the map.
            effective.remove(&index);
        }
    }

    effective
}

pub struct CapturingTracer<'a, M: MemoryTrait + Clone, H: TracerHook<M>> {
    /// Sparse trace storage
    pub trace_entries: HashMap<usize, TraceEntry>,
    /// Snapshot of memory at selected instruction
    pub memory_snapshot: Option<CowMemory<M>>,

    pub max_instructions: usize,
    pub capture_idx_memory: Option<usize>,
    pub instruction_index: usize,
    /// Range of instructions to capture (start, end)
    pub capture_inst_range: Option<(usize, usize)>,
    /// Snapshot interval for creating periodic snapshots
    pub snapshot_interval: usize,
    /// Snapshots container
    pub snapshots: &'a mut Snapshots<M, H>,
    /// Config containing hooks and other settings
    pub config: crate::VmConfig<H>,
    /// Logs collected during execution
    pub logs: &'a mut Vec<(usize, String)>,
    /// Set when execution reached [`crate::VmConfig::until_address`], which is
    /// the only way a run can report that the function finished.
    pub reached_stop: bool,
}

impl<'a, M: MemoryTrait + Clone, H: TracerHook<M>> HookManager<CowMemory<M>>
    for CapturingTracer<'a, M, H>
{
    fn on_pre_code(
        &mut self,
        engine: &mut Engine<CowMemory<M>>,
        address: u64,
    ) -> remu64::Result<HookAction> {
        // The stop address, checked before any decoding or memory access, for
        // the reason remu64's own `until` handling gives at engine.rs:702: the
        // sentinel is never mapped, so anything that reads a byte there turns
        // "the function returned" into an unmapped-fetch error. The TUI used to
        // have no check at all here and that is exactly what it did.
        if self.config.until_address != 0 && address == self.config.until_address {
            self.reached_stop = true;
            return Ok(HookAction::Stop);
        }

        // Create snapshot at interval boundaries
        if self.instruction_index > 0
            && self
                .instruction_index
                .is_multiple_of(self.snapshot_interval)
            && !self
                .snapshots
                .snapshots_map
                .contains_key(&self.instruction_index)
        {
            debug!(
                "Creating snapshot at instruction {} at address 0x{:x}",
                self.instruction_index, address
            );

            self.snapshots.snapshots_map.insert(
                self.instruction_index,
                crate::app::Snapshot {
                    engine: engine.clone(),
                    config: self.config.clone(),
                    instruction_index: self.instruction_index,
                    logs: self.logs.clone(),
                },
            );
        }

        // Check if we've reached the maximum number of instructions
        if self.instruction_index >= self.max_instructions {
            return Ok(HookAction::Stop);
        }

        let tui_context = TuiContext {
            instruction_index: self.instruction_index,
            logs: self.logs,
        };
        self.config.hooks.on_pre_code(tui_context, engine, address)
    }

    fn on_code(
        &mut self,
        engine: &mut Engine<CowMemory<M>>,
        address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        // Call user hooks first
        let tui_context = TuiContext {
            instruction_index: self.instruction_index,
            logs: self.logs,
        };
        let user_action = self
            .config
            .hooks
            .on_code(tui_context, engine, address, size)?;

        // If user hooks want to stop or skip, respect that.
        //
        // The two are not the same case, and the counter is why. `Skip` means
        // the run goes on: the engine advances RIP past the instruction and
        // asks for the next one, so this *was* an instruction of the run and
        // the index has to move with it. It did not, and that had two
        // consequences. `max_instructions` is compared against this counter in
        // `on_pre_code`, so a hook that skipped every instruction made the cap
        // unreachable — the run ran until it walked off mapped memory rather
        // than until the budget was spent. And every `instruction_actions` key
        // after a skipped instruction named a different instruction than the
        // user meant, because the index the map is keyed by had stopped
        // tracking the run.
        //
        // `Stop` has neither problem, and not because it is handled better:
        // there is no next instruction to mis-number and no budget left to
        // spend. The instruction is not executed and the run ends here, so the
        // counter naming the instruction the run stopped *before* is the right
        // answer, and it is the one `TraceRunner::run` reports as the length of
        // the trace.
        match user_action {
            HookAction::Stop => return Ok(HookAction::Stop),
            HookAction::Skip => {
                self.instruction_index += 1;
                return Ok(HookAction::Skip);
            }
            HookAction::Continue => {}
        }

        // Check for actions on this instruction index. One definition of the
        // rule, shared with the UI's `s` key, so the two cannot drift over what
        // counts as skipped.
        let was_skipped = is_skipped(&self.config.instruction_actions, self.instruction_index);
        if was_skipped {
            debug!(
                "Skipping instruction {} at 0x{:x}",
                self.instruction_index, address
            );
        }

        // Only capture trace entry if it's within our requested range
        let should_capture = if let Some((start, end)) = self.capture_inst_range {
            self.instruction_index >= start && self.instruction_index <= end
        } else {
            false // No capture range specified, don't capture entries
        };

        if should_capture {
            // Capture CPU state at this instruction (before any modifications)
            let cpu_state = engine.cpu.clone();

            // Store the trace entry (whether skipped or not)
            self.trace_entries.insert(
                self.instruction_index,
                TraceEntry {
                    address,
                    size,
                    cpu_state,
                    was_skipped,
                },
            );
        }

        // Always capture memory snapshot at selected instruction regardless of range
        if let Some(capture_idx) = self.capture_idx_memory
            && self.instruction_index == capture_idx
        {
            self.memory_snapshot = Some(engine.memory.clone());
        }

        self.instruction_index += 1;

        if was_skipped {
            Ok(HookAction::Skip)
        } else {
            Ok(HookAction::Continue)
        }
    }

    fn on_mem_read(
        &mut self,
        engine: &mut Engine<CowMemory<M>>,
        address: u64,
        size: usize,
    ) -> remu64::Result<()> {
        let tui_context = TuiContext {
            instruction_index: self.instruction_index,
            logs: self.logs,
        };
        self.config
            .hooks
            .on_mem_read(tui_context, engine, address, size)
    }

    fn on_mem_post_read(
        &mut self,
        engine: &mut Engine<CowMemory<M>>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        let tui_context = TuiContext {
            instruction_index: self.instruction_index,
            logs: self.logs,
        };
        self.config
            .hooks
            .on_mem_post_read(tui_context, engine, address, data)
    }

    fn on_mem_write(
        &mut self,
        engine: &mut Engine<CowMemory<M>>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        let tui_context = TuiContext {
            instruction_index: self.instruction_index,
            logs: self.logs,
        };
        self.config
            .hooks
            .on_mem_write(tui_context, engine, address, data)
    }

    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<CowMemory<M>>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        let tui_context = TuiContext {
            instruction_index: self.instruction_index,
            logs: self.logs,
        };
        self.config
            .hooks
            .on_mem_fault(tui_context, engine, kind, address, size)
    }

    fn on_interrupt(
        &mut self,
        engine: &mut Engine<CowMemory<M>>,
        intno: u64,
        size: usize,
    ) -> remu64::Result<()> {
        let tui_context = TuiContext {
            instruction_index: self.instruction_index,
            logs: self.logs,
        };
        self.config
            .hooks
            .on_interrupt(tui_context, engine, intno, size)
    }

    fn on_invalid(
        &mut self,
        engine: &mut Engine<CowMemory<M>>,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        let tui_context = TuiContext {
            instruction_index: self.instruction_index,
            logs: self.logs,
        };
        self.config
            .hooks
            .on_invalid(tui_context, engine, address, size)
    }
}

/// Runner for trace capturing with configurable parameters
pub struct TraceRunner<'a, M: MemoryTrait + Clone, H: TracerHook<M>> {
    pub start_point: Snapshot<M, H>,
    pub capture_idx_memory: Option<usize>,
    pub capture_inst_range: Option<(usize, usize)>,
    pub snapshots: &'a mut Snapshots<M, H>,
    pub snapshot_interval: usize,
    pub max_instructions: usize,
}

impl<M: MemoryTrait + Clone, H: TracerHook<M>> TraceRunner<'_, M, H> {
    /// Find the optimal starting point (engine, config, start_idx) based on available snapshots
    fn find_optimal_start(&mut self) -> Snapshot<M, H> {
        // Determine the range start for snapshot selection
        let range_start = if let Some((start, _)) = self.capture_inst_range {
            start
        } else {
            usize::MAX
        };

        if let Some(snapshot) = self.snapshots.find_optimal_start(range_start) {
            debug!(
                "Found snapshot at instruction {} for range start {}, using snapshot",
                snapshot.instruction_index, range_start
            );
            snapshot
        } else {
            debug!(
                "No snapshot found for range start {}, using base engine",
                range_start
            );
            self.start_point.clone()
        }
    }

    pub fn run(mut self) -> Result<TraceResult<M, H>> {
        // Find the optimal starting point using snapshot selection logic
        let Snapshot {
            mut engine,
            config,
            instruction_index,
            mut logs,
        } = self.find_optimal_start();

        let TraceRunner {
            capture_idx_memory,
            capture_inst_range,
            snapshots,
            snapshot_interval,
            max_instructions,
            ..
        } = self;

        let trace_start_time = std::time::Instant::now();

        debug!(
            "run_trace called: max={}, range={:?}",
            max_instructions, capture_inst_range
        );

        let mut capturing_tracer = CapturingTracer {
            trace_entries: HashMap::new(),
            memory_snapshot: None,
            max_instructions,
            capture_idx_memory,
            instruction_index,
            capture_inst_range,
            snapshot_interval,
            snapshots,
            config,
            logs: &mut logs,
            reached_stop: false,
        };

        debug!("Executing function with CapturingTracer");

        // Execute with hooks - engine should already be properly set up by VmSetupProvider
        let error_message = match engine.emu_resume_with_hooks(&mut capturing_tracer) {
            Ok(_) => {
                info!(
                    "Function execution completed successfully with {} total instructions, captured {} entries in range {:?}",
                    capturing_tracer.instruction_index,
                    capturing_tracer.trace_entries.len(),
                    capture_inst_range
                );
                None
            }
            Err(e) => {
                // Check if this was due to reaching max instructions
                if capturing_tracer.instruction_index >= max_instructions {
                    debug!(
                        "Function execution stopped after reaching max instructions: {} total, {} captured",
                        capturing_tracer.instruction_index,
                        capturing_tracer.trace_entries.len()
                    );
                    None
                } else {
                    let error_msg = format!("Execution failed: {}", e);
                    warn!(
                        "Function execution failed: {}, total {} instructions, captured {} entries",
                        e,
                        capturing_tracer.instruction_index,
                        capturing_tracer.trace_entries.len()
                    );
                    Some(error_msg)
                }
            }
        };

        let end = if capturing_tracer.reached_stop {
            TraceEnd::ReachedStop
        } else if error_message.is_some() {
            TraceEnd::Faulted
        } else if capturing_tracer.instruction_index >= max_instructions {
            TraceEnd::InstructionLimit {
                cap: max_instructions,
            }
        } else {
            TraceEnd::StoppedEarly
        };

        let trace_duration = trace_start_time.elapsed();

        debug!(
            "Returning {} sparse trace entries from {} total instructions in {:?}",
            capturing_tracer.trace_entries.len(),
            capturing_tracer.instruction_index,
            trace_duration
        );

        Ok(TraceResult {
            entries: capturing_tracer.trace_entries,
            // The mid-run capture if it fired, and the run's final memory if
            // it did not — a capture index past the end of a run that stopped
            // early is the ordinary case, not an error. `unwrap_or_else` and
            // not `unwrap_or`, because the fallback clones a whole
            // copy-on-write address space and must not be built when the
            // capture already supplied one.
            memory_snapshot: capturing_tracer
                .memory_snapshot
                .unwrap_or_else(|| engine.memory.clone()),
            error_message,
            end,
            trace_duration,
            snapshot: crate::app::Snapshot {
                engine,
                config: capturing_tracer.config,
                instruction_index: capturing_tracer.instruction_index,
                logs,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::Ram;
    use remu64::EngineMode;
    use remu64::memory::{MemoryRegion, Permission};
    use std::cell::RefCell;
    use std::rc::Rc;

    const BASE: u64 = 0x0001_4000_0000;
    /// 64 KiB of single-byte `nop`, so an unbounded run has 65536 instructions
    /// to walk before it falls off the end of mapped memory. Against a cap of
    /// [`MAX`] that is a factor of 8192 — enough that "the cap was not
    /// enforced" cannot be mistaken for "the cap was enforced late".
    const NOPS: usize = 0x1_0000;
    const MAX: usize = 8;

    /// A hook that steers the run, and counts how many instructions it was
    /// asked about.
    ///
    /// The counter lives behind an `Rc<RefCell<_>>` because the TUI forks hook
    /// state at every snapshot — see [`TracerHook`]'s note on `Clone` — and
    /// what this test needs is the total across the run, not whatever one fork
    /// ended up holding.
    #[derive(Clone)]
    struct Steer {
        action: HookAction,
        seen: Rc<RefCell<usize>>,
    }

    impl TracerHook<Ram> for Steer {
        fn on_code(
            &mut self,
            _tui_context: TuiContext,
            _engine: &mut Engine<CowMemory<Ram>>,
            _address: u64,
            _size: usize,
        ) -> remu64::Result<HookAction> {
            *self.seen.borrow_mut() += 1;
            Ok(self.action)
        }
    }

    fn run_with(action: HookAction) -> (TraceResult<Ram, Steer>, usize) {
        run_with_budget(action, MAX, 0)
    }

    fn run_with_budget(
        action: HookAction,
        budget: usize,
        until_address: u64,
    ) -> (TraceResult<Ram, Steer>, usize) {
        run_full(action, budget, until_address, None)
    }

    /// A short run that captures every instruction, so a test can ask what the
    /// run did to one of them.
    fn run_with_actions(actions: InstructionActions) -> (TraceResult<Ram, Steer>, usize) {
        run_inner(HookAction::Continue, MAX, 0, None, Some((0, MAX)), actions)
    }

    fn run_full(
        action: HookAction,
        budget: usize,
        until_address: u64,
        capture_idx_memory: Option<usize>,
    ) -> (TraceResult<Ram, Steer>, usize) {
        run_inner(
            action,
            budget,
            until_address,
            capture_idx_memory,
            None,
            InstructionActions::new(),
        )
    }

    fn run_inner(
        action: HookAction,
        budget: usize,
        until_address: u64,
        capture_idx_memory: Option<usize>,
        capture_inst_range: Option<(usize, usize)>,
        instruction_actions: InstructionActions,
    ) -> (TraceResult<Ram, Steer>, usize) {
        let mut backing = Ram(MemoryRegion::new(BASE, NOPS, Permission::ALL));
        backing.write_code(BASE, &vec![0x90u8; NOPS]).unwrap();

        let mut engine = Engine::new_memory(EngineMode::Mode64, CowMemory::new(backing));
        engine.cpu.rip = BASE;

        let seen = Rc::new(RefCell::new(0usize));
        let start_point = Snapshot {
            engine,
            config: crate::VmConfig {
                until_address,
                instruction_actions,
                max_instructions: budget,
                hooks: Steer {
                    action,
                    seen: Rc::clone(&seen),
                },
            },
            instruction_index: 0,
            logs: Vec::new(),
        };

        let mut snapshots = Snapshots::new();
        let result = TraceRunner {
            start_point,
            capture_idx_memory,
            capture_inst_range,
            snapshots: &mut snapshots,
            snapshot_interval: 1000,
            max_instructions: budget,
        }
        .run()
        .expect("the trace runner itself does not fail");

        let total = *seen.borrow();
        (result, total)
    }

    /// The defect: a user hook answering [`HookAction::Skip`] returned from
    /// `on_code` before `instruction_index += 1`, so the counter stopped
    /// tracking a run that was still going. `max_instructions` is compared
    /// against that counter in `on_pre_code`, which made the cap **unreachable**
    /// — a hook that skips everything ran until it walked off the end of mapped
    /// memory, 65536 instructions here and unbounded in a real address space,
    /// and then reported the fault as a failure rather than reporting a run
    /// that finished on budget.
    ///
    /// This asserts the run *terminates on the cap*, not merely that a counter
    /// moved: the instruction count, the hook's own tally, and the absence of an
    /// error message all have to agree that the budget was what stopped it.
    #[test]
    fn a_hook_that_skips_everything_still_reaches_max_instructions() {
        let (result, seen) = run_with(HookAction::Skip);

        assert_eq!(
            seen, MAX,
            "the run must stop after {MAX} instructions; it saw {seen}, which \
             means the cap never fired and only running out of mapped memory \
             ended it"
        );
        assert_eq!(
            result.snapshot.instruction_index, MAX,
            "the counter `max_instructions` is compared against, and that \
             `instruction_actions` is keyed by, must count a skipped \
             instruction — otherwise every later key names a different \
             instruction than the user meant"
        );
        assert!(
            result.error_message.is_none(),
            "reaching the budget is not a failure: {:?}",
            result.error_message
        );
    }

    /// [`HookAction::Stop`] returns from the same place without incrementing,
    /// and that is deliberate rather than the same bug twice: the instruction
    /// does not execute and the run ends, so there is no later index to
    /// mis-number and no budget left to overrun. The counter names the
    /// instruction the run stopped *before*, which is the number `TraceRunner`
    /// reports as the trace's length.
    #[test]
    fn a_hook_that_stops_leaves_the_counter_naming_the_instruction_it_stopped_at() {
        let (result, seen) = run_with(HookAction::Stop);

        assert_eq!(seen, 1, "the run ends at the first instruction");
        assert_eq!(
            result.snapshot.instruction_index, 0,
            "nothing executed, so the trace is empty and the counter says so"
        );
        assert!(result.error_message.is_none());
    }

    /// A config file's `[tracing] max_instructions` is the budget the run
    /// obeys.
    ///
    /// This goes through the production path — the TOML text, [`crate::Config`]
    /// and `minidump_provider::vm_config_from`, which is the function the binary
    /// itself calls — rather than re-reading the field, because re-reading the
    /// field is exactly what passed while the setting did nothing.
    ///
    /// Red before task 88, and the shape of the red is the point: the budget the
    /// TUI ran with was `TuiConfig::default().max_instructions`, so a file
    /// asking for 5 executed **65536** — every nop in this fixture — and was
    /// stopped only by walking off the end of mapped memory.
    #[test]
    fn a_budget_written_in_the_config_file_is_the_budget_the_run_obeys() {
        const TOML: &str = r#"
minidump_path = "unused.dmp"
function_address = "0x140000000"

[tracing]
max_instructions = 5
"#;
        let file_config: crate::Config = toml::from_str(TOML).expect("the sample shape parses");
        let from_file = crate::minidump_provider::vm_config_from(&file_config);
        let (result, seen) = run_with_budget(
            HookAction::Continue,
            from_file.max_instructions,
            from_file.until_address,
        );

        assert_eq!(
            result.snapshot.instruction_index, 5,
            "the config file asked for 5 instructions; the run executed {}",
            result.snapshot.instruction_index
        );
        assert_eq!(seen, 5, "the hook was asked about {seen} instructions");
        assert_eq!(
            result.end,
            TraceEnd::InstructionLimit { cap: 5 },
            "and it ended because the budget ran out, not for some other reason"
        );
        assert!(result.truncated_by_budget());
    }

    /// An unset budget is one number in one place. Two of them, with nothing
    /// reading the smaller, is what task 88 found.
    #[test]
    fn an_unset_budget_is_the_one_documented_default() {
        const TOML: &str = r#"
minidump_path = "unused.dmp"
function_address = "0x140000000"
"#;
        let file_config: crate::Config = toml::from_str(TOML).expect("the sample shape parses");
        assert_eq!(
            file_config.tracing.max_instructions,
            crate::DEFAULT_MAX_INSTRUCTIONS
        );
    }

    /// Zero is refused at the file. It is not "no limit": it stops the run
    /// before its first instruction, and `App` then indexes a zero-length trace
    /// at `len - 1`.
    #[test]
    fn a_zero_budget_is_refused_by_the_config_file() {
        const TOML: &str = r#"
minidump_path = "unused.dmp"
function_address = "0x140000000"

[tracing]
max_instructions = 0
"#;
        let err = toml::from_str::<crate::Config>(TOML)
            .expect_err("a budget of zero must not parse")
            .to_string();
        assert!(
            err.contains("at least 1"),
            "the refusal must say what to write instead: {err}"
        );
    }

    /// Reaching the stop address is its own outcome, and it is the one the TUI
    /// could not produce at all before task 88: [`crate::VmConfig::until_address`]
    /// was set by every provider in the workspace and read by nothing, so a
    /// function that returned ran on into its own unmapped return sentinel and
    /// was shown as `Error: Execution failed`, while a run cut off at the budget
    /// was logged as "completed successfully". Backwards in both directions at
    /// once.
    #[test]
    fn reaching_the_stop_address_ends_the_run_and_is_not_a_fault() {
        // Stop at the eighth nop, under a budget of 64 that must not be what
        // ends the run.
        let stop = BASE + 8;
        let (result, _seen) = run_with_budget(HookAction::Continue, 64, stop);

        assert_eq!(result.end, TraceEnd::ReachedStop);
        assert_eq!(
            result.snapshot.instruction_index, 8,
            "the run stops *before* the instruction at the stop address"
        );
        assert!(
            result.error_message.is_none(),
            "a function that returned is not a failure: {:?}",
            result.error_message
        );
        assert!(!result.truncated_by_budget());
    }

    /// A fault is a third outcome and stays distinguishable from both.
    #[test]
    fn walking_off_mapped_memory_is_a_fault_and_says_so() {
        // A budget past the end of the fixture and a stop address behind the
        // start: the only way out is the unmapped fetch at the end.
        let (result, _seen) = run_with_budget(HookAction::Continue, NOPS * 2, BASE - 0x1000);

        assert_eq!(result.end, TraceEnd::Faulted);
        assert!(result.error_message.is_some());
        assert!(!result.truncated_by_budget());
    }

    /// The ordinary path, so neither test above is passing because the runner
    /// stopped for some unrelated reason.
    #[test]
    fn an_unsteered_run_reaches_max_instructions_too() {
        let (result, seen) = run_with(HookAction::Continue);

        assert_eq!(seen, MAX);
        assert_eq!(result.snapshot.instruction_index, MAX);
        assert!(result.error_message.is_none());
    }

    /// Every completed run hands the UI a memory snapshot it can read, whether
    /// or not a capture index was asked for and whether or not the run got
    /// that far.
    ///
    /// This is the invariant `TraceResult::memory_snapshot` existed to carry
    /// and did not state: the field was `Option<CowMemory<M>>`, the constructor
    /// filled it with `.or(Some(engine.memory.clone()))` so it could never be
    /// `None`, and two call sites — `app.rs`'s event loop and `ui.rs`'s stack
    /// panel — reached through it with `unwrap()`. Not a live panic, which is
    /// exactly why it was worth closing before it became one.
    ///
    /// Red by injection: replacing that `.or(Some(engine.memory.clone()))` with
    /// `.or(None)` leaves every case below with no snapshot, and the two
    /// production `unwrap()`s with nothing to unwrap. After the fix the field
    /// is a `CowMemory<M>` and that injection no longer compiles, which is the
    /// point — the guarantee moved from a constructor's habit into the type.
    #[test]
    fn every_run_carries_a_readable_memory_snapshot() {
        let mut byte = [0u8; 1];

        // No capture index at all: the UI still draws a stack, so it still
        // needs memory to read it out of.
        let (no_capture, _) = run_full(HookAction::Continue, MAX, 0, None);
        no_capture
            .memory_snapshot
            .read(BASE, &mut byte)
            .expect("the stack panel reads the guest through this snapshot");
        assert_eq!(byte[0], 0x90);

        // A capture index the run reaches.
        let (reached, _) = run_full(HookAction::Continue, MAX, 0, Some(MAX / 2));
        reached
            .memory_snapshot
            .read(BASE, &mut byte)
            .expect("a snapshot taken mid-run is still a readable address space");
        assert_eq!(byte[0], 0x90);

        // A capture index past the end of the run, so the mid-run capture never
        // fires and the fallback is what the UI gets.
        let (never, _) = run_full(HookAction::Continue, MAX, 0, Some(MAX * 4));
        never
            .memory_snapshot
            .read(BASE, &mut byte)
            .expect("and a capture index the run never reached is not a reason to have none");
        assert_eq!(byte[0], 0x90);
    }

    /// A session's skip overrides reach the run.
    ///
    /// `TODO_REFACTOR.md` listed the `s` key as "logic incomplete — skip
    /// actions stored in app but not properly synchronised with provider", and
    /// it was right in effect and wrong about the cause: nothing was stored
    /// anywhere. The key handler's whole body was a `debug!` and two commented
    /// lines. There was no synchronisation to complete.
    ///
    /// The three cases are the three states the override map has to be able to
    /// express, and the third is the one a `HashSet<usize>` could not: undoing
    /// a skip the *config file* asked for. Without it `s` would be a one-way
    /// switch on exactly the instructions a user is most likely to want to
    /// toggle back and forth.
    #[test]
    fn a_session_skip_override_adds_removes_and_defers_to_the_file() {
        let mut from_file = InstructionActions::new();
        from_file.insert(3, vec![InstructionAction::Skip]);
        from_file.insert(4, vec![InstructionAction::Skip]);

        let mut overrides = SkipOverrides::new();
        overrides.insert(1, true); // add a skip the file did not ask for
        overrides.insert(3, false); // undo a skip the file did ask for

        let effective = apply_skip_overrides(&from_file, &overrides);

        assert!(
            is_skipped(&effective, 1),
            "pressing `s` on an instruction the file says nothing about must skip it"
        );
        assert!(
            !is_skipped(&effective, 3),
            "and pressing it on one the file skips must run it — otherwise `s` is a one-way switch on the very instructions a user toggles most"
        );
        assert!(
            is_skipped(&effective, 4),
            "an index with no override is the file's business and must be left alone"
        );
        assert!(
            !is_skipped(&effective, 2),
            "and so is an index nobody mentioned"
        );
    }

    /// An override does not merely change a map — it changes what executes.
    ///
    /// Through `TraceRunner`, because the map is only worth anything if
    /// `CapturingTracer` reads it: the entry for the overridden index has to
    /// come back flagged `was_skipped`, which is also what the instruction
    /// panel greys out.
    #[test]
    fn an_overridden_skip_changes_what_the_run_does() {
        let effective = apply_skip_overrides(&InstructionActions::new(), &{
            let mut o = SkipOverrides::new();
            o.insert(2, true);
            o
        });

        let (result, _) = run_with_actions(effective);

        assert!(
            result
                .get_entry(2)
                .expect("instruction 2 is inside the captured range")
                .was_skipped,
            "the instruction the user pressed `s` on must be skipped by the run,              and flagged so the disassembly does not disagree with it"
        );
        assert!(
            !result
                .get_entry(1)
                .expect("instruction 1 is inside the captured range")
                .was_skipped,
            "and its neighbours must not be"
        );
    }
}
