//! The single [`HookManager`] rdex installs, and the one place a run's
//! hook-driven behaviour can be composed.
//!
//! `remu64` takes hooks as a trait rather than as callbacks, so a run has
//! exactly one implementor. Tracing, the emulated Windows API layer, the
//! zero-page filler and the synthetic-PEB refusal all need to see the same
//! hooks, so [`ExecutionHooks`] owns them and delegates rather than each
//! installing its own.

use crate::process_trait::{ProcessArchitecture, ProcessTrait, VmMemory};
use crate::symbolizer::Symbolizer;
use crate::syscall::GuestEngine;
use crate::tracer::InstructionTracer;
use crate::winapi::WindowsEnvironment;
use crate::winapi::exceptions::{RunEnd, RunError};
use crate::zero_fill::ZeroPageFiller;
use anyhow::Result;
use iced_x86::Formatter;
use remu64::memory::MemoryTrait;
use remu64::{AccessKind, CowMemory, EmulatorError, Engine, FaultOutcome, HookAction, HookManager};

/// The one [`HookManager`] rdex installs, and therefore the place every
/// hook-driven behaviour has to be composed.
///
/// `HookManager` is a trait with one implementation per type, so a run can have
/// exactly one. Tracing, the emulated Windows API layer and the zero-page filler
/// all need a hook, so they are *owned* here and delegated to rather than being
/// installed alongside each other. Both extras are optional and default to the
/// behaviour rdex had before they existed: no environment means an interrupt is
/// a no-op, and a disabled filler means a fault propagates.
pub struct ExecutionHooks<'a, 'b, P>
where
    P: ProcessTrait + ?Sized,
{
    // The process this run is against. Narrowed from `pub` during the
    // documentation pass, which is what revealed that **nothing reads it** —
    // [`Self::new`] takes the synthetic PEB out of it and the field is then
    // only an anchor holding `P` and `'a` on the struct. Deleting it means a
    // `PhantomData` and a wider change than a docs pass should make, so the
    // attribute records the state rather than hiding it. It is an `expect`,
    // which is that sentence as the compiler understands it: the day something
    // reads the field, the attribute is the thing that goes red.
    #[expect(dead_code)]
    process: &'a P,
    /// The trace sink, shared with the [`FunctionExecutor`](crate::FunctionExecutor)
    /// that owns it — `pub(crate)` only so the executor can ask whether
    /// tracing was on after a run, without a second copy of the flag.
    pub(crate) tracer: &'b mut InstructionTracer,
    symbolizer: Option<&'b mut dyn Symbolizer>,
    /// The emulated Windows API layer, if one is installed. Services emulated
    /// imports and `SYSCALL` from [`Self::on_interrupt`].
    pub environment: Option<&'b mut WindowsEnvironment>,
    /// The opt-in responder for pages the dump never captured. Disabled unless
    /// the caller turned it on, in which case
    /// [`ZeroPageFiller::synthesized_pages`] records every page it invented.
    pub zero_fill: Option<&'b mut ZeroPageFiller>,
    /// The account of the **synthetic** PEB, when the process built one.
    ///
    /// `None` for a dump, whose PEB is real. `Some` turns
    /// [`on_mem_read`](HookManager::on_mem_read) into the refusal production
    /// item **X8** asks for: a guest read of a PEB field this layer does not
    /// model ends the run naming the field, rather than answering with the
    /// mapped zero and letting the guest branch on it.
    ///
    /// Taken from [`ProcessTrait::synthetic_peb`] in [`Self::new`] rather than
    /// asked for per read, so the cost on the read path is two comparisons
    /// against a range for a run that has no synthetic PEB at all.
    peb: Option<crate::peb::SyntheticPeb>,
    /// Instructions executed in this run, counted unconditionally in
    /// [`on_code`](HookManager::on_code).
    ///
    /// Deliberately not the tracer's count, which only advances while tracing
    /// is on: this one is the run's real length, and it is what the executor
    /// reports at the end of a traced run.
    pub(crate) instruction_count: u64,
    /// Typed read-back for a composed probe hook; the public error stays unchanged.
    pub(crate) peb_refusal: Option<String>,
}

impl<'a, 'b, P> ExecutionHooks<'a, 'b, P>
where
    P: ProcessTrait + ?Sized,
{
    /// Hooks that only trace — what rdex installed before the Windows API layer
    /// and the zero-page filler existed.
    pub fn new(
        process: &'a P,
        tracer: &'b mut InstructionTracer,
        symbolizer: Option<&'b mut dyn Symbolizer>,
    ) -> Self {
        Self {
            peb: process.synthetic_peb(),
            process,
            tracer,
            symbolizer,
            environment: None,
            zero_fill: None,
            instruction_count: 0,
            peb_refusal: None,
        }
    }

    /// Route `SYSCALL` and emulated imports to `environment`.
    #[must_use]
    pub fn with_environment(mut self, environment: &'b mut WindowsEnvironment) -> Self {
        self.environment = Some(environment);
        self
    }

    /// Offer unmapped-memory faults to `filler` before letting them propagate.
    #[must_use]
    pub fn with_zero_fill(mut self, filler: &'b mut ZeroPageFiller) -> Self {
        self.zero_fill = Some(filler);
        self
    }
}

impl<'a, 'b, P> HookManager<CowMemory<VmMemory>> for ExecutionHooks<'a, 'b, P>
where
    P: ProcessTrait + ?Sized,
{
    fn on_code(
        &mut self,
        engine: &mut Engine<CowMemory<VmMemory>>,
        address: u64,
        size: usize,
    ) -> remu64::Result<HookAction> {
        self.instruction_count += 1;

        if self.tracer.is_enabled() {
            // The engine has already fetched and decoded these bytes, so the
            // read cannot fault on a mapped instruction; a tracer that cannot
            // write its line is a failure of the run, not of the guest. Both
            // used to `unwrap` here, which turned either into a panic inside
            // a hook — a dead process rather than an `Err` the caller sees.
            let mut instruction_bytes = [0u8; 16];
            let instruction_bytes = &mut instruction_bytes[..size.min(16)];
            engine.memory.read(address, instruction_bytes)?;
            self.tracer
                .trace_instruction(
                    address,
                    instruction_bytes,
                    engine,
                    self.symbolizer.as_deref_mut(),
                )
                .map_err(|error| EmulatorError::HookError(format!("trace sink: {error:#}")))?;
        }

        Ok(HookAction::Continue)
    }

    /// Refuse a read of a synthetic PEB field this layer does not model.
    ///
    /// The whole of production item **X8**'s "where a field cannot be filled
    /// honestly, refuse rather than invent", at the one place it can be
    /// enforced with field granularity. The PEB's page is mapped — a modelled
    /// field has to be readable — so an unmapped-memory fault cannot be the
    /// mechanism; this is.
    ///
    /// Three things keep it cheap and keep it honest:
    ///
    /// - A run whose process built no PEB (every dump) does nothing at all.
    /// - A read outside the PEB's page is two comparisons.
    /// - Inside it, modelled bytes and bytes actually stored in this overlay
    ///   are known, including stored zeroes. A store does not establish
    ///   neighboring bytes just because they belong to the same field.
    ///
    /// Returning `Err` from a hook aborts the run with that error, which is
    /// what [`crate::winapi::loader`] argues for over a plausible null: the
    /// failure arrives at the moment of use, naming what was wanted.
    fn on_mem_read(
        &mut self,
        engine: &mut Engine<CowMemory<VmMemory>>,
        address: u64,
        size: usize,
    ) -> remu64::Result<()> {
        let Some(peb) = self.peb.as_ref() else {
            return Ok(());
        };
        if !peb.contains(address, size) {
            return Ok(());
        }
        match peb.unavailable_byte(address, size, |at| engine.memory.has_witnessed_write(at)) {
            Some(offset) => {
                let (field, message) = peb.refusal_at(offset);
                self.peb_refusal = Some(field);
                Err(EmulatorError::HookError(message))
            }
            None => Ok(()),
        }
    }

    /// Hand an unmapped-memory fault to the zero-page filler.
    ///
    /// The filler's own [`FaultOutcome`] is forwarded unchanged:
    /// `Handled` means it mapped the pages and the engine should retry the
    /// access exactly once, `Declined` means the original fault stands, and
    /// `Stop` — which the filler only returns if the caller asked for
    /// [`ZeroPageFiller::stop_on_declined`] — ends the run cleanly so the
    /// caller can read [`ZeroPageFiller::declined_pages`] instead of an error.
    /// With no filler installed — the default — this is the trait's own "not
    /// handled", which is the behaviour rdex has always had.
    ///
    /// `size` is forwarded verbatim rather than dropped: the fault's size is
    /// what tells the filler how many pages the access spans, and the engine's
    /// single retry means covering only the first page would fault again on the
    /// second.
    ///
    /// This delegation is the wiring [`ZeroPageFiller`] was built for and could
    /// not do for itself: it implements `HookManager` too, and only one
    /// implementation can be installed per run.
    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<CowMemory<VmMemory>>,
        _kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        match self.zero_fill.as_deref_mut() {
            Some(filler) => filler.fill_page(engine, address, size),
            None => Ok(FaultOutcome::Declined),
        }
    }

    /// Service an emulated import or a `SYSCALL`.
    ///
    /// With no environment installed this stays the no-op it has always been.
    /// With one, an unbound syscall number or an unimplemented import ends the
    /// run with an error naming it — see [`crate::winapi`] for why that is the
    /// point rather than a rough edge.
    ///
    /// This is the path of a caller driving these hooks through
    /// [`ExecutionController::execute_with_hooks`] directly. An `int3` or a
    /// `RaiseException` the guest reaches is dispatched to its handlers from
    /// inside this hook, with the rest of these hooks (tracing, the filler)
    /// carried into the guest calls the dispatcher makes: a handler that
    /// continues continues the run, one nothing handles ends it with an
    /// error naming the exception (the typed record is left in the
    /// environment, `WindowsEnvironment::take_unhandled_exception`), and an
    /// `__except` that would unwind is refused by name — only a run rdex
    /// owns can restart the engine at the landing. A hardware fault on this
    /// path stays the engine's error, as it always was: the run's owner is
    /// the only place it can be turned into a record.
    /// [`ExecutionController::execute_guest`] — the executor's path — owns
    /// the run and dispatches all of it, and reports an unhandled exception
    /// as the run's typed error.
    fn on_interrupt(
        &mut self,
        engine: &mut Engine<CowMemory<VmMemory>>,
        interrupt: u64,
        size: usize,
    ) -> remu64::Result<()> {
        let Some(environment) = self.environment.take() else {
            return Ok(());
        };
        // `self` without its environment is the rest of the hooks; the
        // environment routes every trampoline hit of a nested guest call to
        // itself, never through `self.on_interrupt`.
        let result = environment.on_interrupt_with(engine, interrupt, size, self);
        self.environment = Some(environment);
        result
    }
}

/// Namespace for starting a run and turning the engine's error into an
/// `anyhow` one.
///
/// A unit struct with two associated functions and no state. Nothing outside
/// this crate constructs or calls either.
///
/// Task 73 left this `pub` undecided, because narrowing it to `pub(crate)`
/// would make [`format_instruction_error`](Self::format_instruction_error) —
/// which nothing calls at all — `dead_code`, so the two had to be decided
/// together. **Task 78 decided them: both stay.** The function had a live
/// defect in it (a hardcoded 64-bit decoder, in a crate whose 32-bit path is
/// half its purpose), and the choice was to fix that defect or to delete the
/// function and narrow this struct with it. Fixing won on three counts: the
/// correct bitness was already reachable from an argument the function takes,
/// so the fix adds nothing a caller can get wrong; the function is the only
/// thing in `rdex` that renders a *faulting instruction*, which
/// [`execute_with_hooks`](Self::execute_with_hooks) does not do at all; and the
/// worse half of the defect — a corrupted instruction *length*, not just a
/// wrong mnemonic — lives only in that function, so deleting it would have
/// retired the bug without ever proving it. `rdex/tests/mode32_disassembly_test.rs`
/// proves it, and is the function's caller until the wiring lands.
pub struct ExecutionController;

/// Completion of a checked function invocation, not merely a clean run stop.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[must_use = "check whether the function reached its return address before using its result"]
pub enum FunctionCallOutcome<T> {
    /// Execution reached the invocation's return sentinel. This does not
    /// identify the opcode that reached the address.
    ReachedReturnAddress(T),
    /// A clean stop before reaching the return sentinel. Registers and guest
    /// memory remain available for diagnosis, but are not a returned value.
    StoppedEarly {
        /// Guest instruction pointer observed at the end of the run.
        rip: u64,
    },
}

/// A checked guest call stopped without reaching its return address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FunctionStoppedEarly {
    /// Guest instruction pointer observed at the end of the run.
    pub rip: u64,
}

impl std::fmt::Display for FunctionStoppedEarly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "guest call stopped at {:#x} before reaching its return address",
            self.rip
        )
    }
}

impl std::error::Error for FunctionStoppedEarly {}

impl<T> FunctionCallOutcome<T> {
    /// Require completion before using the return value.
    pub fn require_return(self) -> std::result::Result<T, FunctionStoppedEarly> {
        match self {
            Self::ReachedReturnAddress(value) => Ok(value),
            Self::StoppedEarly { rip } => Err(FunctionStoppedEarly { rip }),
        }
    }
}

/// Typed failure of a guest call through an import with no model.
#[non_exhaustive]
#[derive(Debug)]
pub struct GuestCallFailed {
    no_model: crate::winapi::NoModel,
}
impl GuestCallFailed {
    /// The import and trampoline entry that caused the failure.
    pub fn no_model(&self) -> &crate::winapi::NoModel {
        &self.no_model
    }
}
impl std::fmt::Display for GuestCallFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(context) = &self.no_model.context {
            write!(f, "Emulation error: Hook error: {context}")
        } else {
            write!(f, "Emulation error: Hook error: {}", self.no_model)
        }
    }
}
impl std::error::Error for GuestCallFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.no_model)
    }
}

impl ExecutionController {
    /// Run from `start_address` until control reaches `end_address`, with
    /// `hooks` installed and no instruction or time limit.
    ///
    /// The only thing this adds over
    /// [`Engine::emu_start_with_hooks`](remu64::Engine::emu_start_with_hooks)
    /// is the message: an [`EmulatorError::UnmappedMemory`] is rewritten to
    /// name the size, the kind and the address together, because that triple
    /// is what says whether the fix is mapping a page, granting a permission,
    /// or fixing the argument that produced a wild pointer. Every other error
    /// is forwarded with its own `Display`.
    ///
    /// `end_address` is a *sentinel*, not a breakpoint range: callers push it
    /// as the return address so the callee's own `ret` ends the run.
    ///
    /// **A clean stop is `Ok(())` here**, exactly like reaching
    /// `end_address`: a hook's `emu_stop`, the zero-page filler declining a
    /// page, anything that ends the run without an error. That is why it is
    /// deprecated. [`execute_with_hooks_outcome`](Self::execute_with_hooks_outcome)
    /// runs the same thing and says which of the two happened.
    #[deprecated(
        note = "a clean stop before end_address reads as Ok(()); use ExecutionController::execute_with_hooks_outcome, which returns FunctionCallOutcome"
    )]
    pub fn execute_with_hooks<M: MemoryTrait, H: HookManager<M>>(
        engine: &mut Engine<M>,
        start_address: u64,
        end_address: u64,
        hooks: &mut H,
    ) -> Result<()> {
        engine
            .emu_start_with_hooks(start_address, end_address, 0, 0, hooks)
            .map_err(Self::describe)
    }

    /// [`execute_with_hooks`](Self::execute_with_hooks), reporting whether the
    /// run reached `end_address` or stopped cleanly before it.
    ///
    /// [`FunctionCallOutcome::ReachedReturnAddress`] only when the engine
    /// stopped *at* `end_address`; any other clean stop is
    /// [`FunctionCallOutcome::StoppedEarly`] with the guest RIP it left. With
    /// an `end_address` of 0 the run has no sentinel, so a clean end is always
    /// a stop. Errors are described exactly as `execute_with_hooks` describes
    /// them.
    pub fn execute_with_hooks_outcome<M: MemoryTrait, H: HookManager<M>>(
        engine: &mut Engine<M>,
        start_address: u64,
        end_address: u64,
        hooks: &mut H,
    ) -> Result<FunctionCallOutcome<()>> {
        let stop = engine
            .emu_start_with_reason(start_address, end_address, 0, 0, hooks)
            .map_err(Self::describe)?;
        Ok(match stop {
            remu64::RunStop::Until => FunctionCallOutcome::ReachedReturnAddress(()),
            _ => FunctionCallOutcome::StoppedEarly {
                rip: engine.reg_read(remu64::Register::RIP),
            },
        })
    }

    /// The message [`execute_with_hooks`](Self::execute_with_hooks) has
    /// always given an engine error: an `UnmappedMemory` names the size, the
    /// kind and the address together, everything else its own `Display`.
    fn describe(error: EmulatorError) -> anyhow::Error {
        match crate::winapi::probe_assist::public_error(error) {
            e @ EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            } => {
                let message = format!(
                    "Attempted a {}-byte {} of an unmapped page at 0x{:x}",
                    size, kind, address
                );
                anyhow::Error::new(e).context(message)
            }
            e @ EmulatorError::BudgetExhausted { .. } => {
                let message = format!("Emulation error: {e}");
                anyhow::Error::new(e).context(message)
            }
            e => {
                let message = format!("Emulation error: {e}");
                anyhow::Error::new(e).context(message)
            }
        }
    }

    /// [`execute_with_hooks`](Self::execute_with_hooks) for rdex's own
    /// hooks, with the **exception dispatcher in front of the run's error**
    /// when a Windows environment is installed.
    ///
    /// The engine reports a fault as an `Err`; on Windows the same fault is
    /// delivered to the thread's own handlers first, and only one nothing
    /// handles ends the process. So when `hooks` carries an environment, the
    /// run is owned by `WindowsEnvironment::run_guest`: every fault the
    /// engine raises is translated to the `EXCEPTION_RECORD` the host would
    /// have built ([`crate::winapi::exceptions::record_for_fault`]) and
    /// offered to the guest's vectored handlers, frame handlers and unhandled
    /// filter through [`WindowsEnvironment::dispatch_exception`]; a handler
    /// that continues or an `__except` that is chosen continues the run, and
    /// an exception nothing handles is the run's error — an
    /// [`UnhandledException`](crate::winapi::UnhandledException), the same
    /// failure the fault was before the dispatcher existed, now carrying the
    /// record and the frames walked, and `downcast_ref`-able off the
    /// `anyhow::Error`. An engine error that is not a guest exception (an
    /// unsupported instruction, a failing shim) is reported as
    /// `execute_with_hooks` reports it.
    ///
    /// Without an environment nothing changes: a fault is the same error it
    /// has always been. During the run the environment is taken out of
    /// `hooks` and paired with the rest of them; it is put back before this
    /// returns, error or not.
    ///
    /// **A clean stop is `Ok(())` here**, the same answer as reaching
    /// `end_address`, which is why it is deprecated:
    /// [`execute_guest_with_outcome`](Self::execute_guest_with_outcome) is the
    /// same run and tells the two apart.
    #[deprecated(
        note = "a clean stop before end_address reads as Ok(()); use ExecutionController::execute_guest_with_outcome, which returns FunctionCallOutcome"
    )]
    pub fn execute_guest<P: ProcessTrait + ?Sized>(
        engine: &mut GuestEngine,
        start_address: u64,
        end_address: u64,
        hooks: &mut ExecutionHooks<'_, '_, P>,
    ) -> Result<()> {
        Self::execute_guest_outcome(engine, start_address, end_address, hooks).map(|_| ())
    }

    /// [`execute_guest`](Self::execute_guest), reporting whether the run
    /// reached `end_address`.
    ///
    /// [`FunctionCallOutcome::ReachedReturnAddress`] when it did;
    /// [`FunctionCallOutcome::StoppedEarly`], with the guest RIP, when a hook
    /// stopped it cleanly first (the zero-page filler's `Stop`, an
    /// `emu_stop`). This is the answer [`FunctionExecutor`](crate::FunctionExecutor)
    /// already acts on; errors are the ones `execute_guest` gives.
    pub fn execute_guest_with_outcome<P: ProcessTrait + ?Sized>(
        engine: &mut GuestEngine,
        start_address: u64,
        end_address: u64,
        hooks: &mut ExecutionHooks<'_, '_, P>,
    ) -> Result<FunctionCallOutcome<()>> {
        Ok(
            match Self::execute_guest_outcome(engine, start_address, end_address, hooks)? {
                RunEnd::Reached => FunctionCallOutcome::ReachedReturnAddress(()),
                RunEnd::Stopped => FunctionCallOutcome::StoppedEarly {
                    rip: engine.reg_read(remu64::Register::RIP),
                },
            },
        )
    }

    fn execute_guest_outcome<P: ProcessTrait + ?Sized>(
        engine: &mut GuestEngine,
        start_address: u64,
        end_address: u64,
        hooks: &mut ExecutionHooks<'_, '_, P>,
    ) -> Result<RunEnd> {
        let Some(environment) = hooks.environment.take() else {
            return engine
                .emu_start_with_reason(start_address, end_address, 0, 0, hooks)
                .map(|stop| match stop {
                    remu64::RunStop::Until => RunEnd::Reached,
                    _ => RunEnd::Stopped,
                })
                .map_err(Self::describe);
        };
        let result = environment.run_guest(engine, hooks, start_address, end_address, "the run");
        let source = match &result {
            Err(RunError::Engine(error)) => environment.state().run_records.terminal_source(error),
            _ => None,
        };
        hooks.environment = Some(environment);
        match result {
            Ok(end) => Ok(end),
            Err(RunError::NoModel(no_model)) => {
                Err(anyhow::Error::new(GuestCallFailed { no_model }))
            }
            Err(RunError::Unhandled(unhandled)) => Err(anyhow::Error::new(*unhandled)),
            Err(RunError::UnhandledWithFrameEvidence(report)) => Err(report.into_error()),
            Err(RunError::Engine(error)) => {
                let described = Self::describe(error);
                Err(match source {
                    Some(source) => source.context(described.to_string()),
                    None => described,
                })
            }
        }
    }

    pub(crate) fn execute_guest_with_profile<P: ProcessTrait + ?Sized>(
        checked: bool,
        engine: &mut GuestEngine,
        start: u64,
        end: u64,
        hooks: &mut ExecutionHooks<'_, '_, P>,
    ) -> Result<RunEnd> {
        if checked {
            engine
                .with_masked_simd_profile(|e| Self::execute_guest_outcome(e, start, end, hooks))?
        } else {
            Self::execute_guest_outcome(engine, start, end, hooks)
        }
    }

    /// Turn a failure at `rip` into a message naming the module, the
    /// disassembled instruction and its raw bytes — then return it as an
    /// error.
    ///
    /// **Never returns `Ok`.** The `Result<()>` is a convenience for a caller
    /// that wants to `?` it; the body ends in `bail!`.
    ///
    /// # `instruction_bytes` is a window, and this decides where it ends
    ///
    /// The caller hands over whatever it read at `rip` — a fetch window, not
    /// one instruction — and this function finds the instruction's end itself,
    /// then reports that length three ways: the byte column, the `(n bytes)`
    /// figure, and the disassembly. That is why the bitness matters more here
    /// than in [`InstructionTracer::trace_instruction`], which is handed
    /// exactly one instruction and cannot mistake its length.
    ///
    /// It decoded with a hardcoded `64` until task 78. Measured on the roster
    /// in `rdex/tests/mode32_disassembly_test.rs`, that corrupted the reported
    /// **length** of 39 of 45 mode-divergent encodings, not merely the text
    /// beside them: `40 8B 07` is a one-byte `INC EAX` followed by a `MOV` in a
    /// 32-bit guest and a three-byte `MOV EAX,[RDI]` in long mode, so the
    /// message named the wrong bytes as the faulting instruction. The bitness
    /// now comes from [`ProcessTrait::get_architecture`] on the `process`
    /// argument this function already takes — the same authority
    /// [`VMContext::new`](crate::VMContext) uses to choose the engine's
    /// [`EngineMode`](remu64::EngineMode) — rather than from a new parameter a
    /// caller could pass wrongly.
    ///
    /// **Nothing in this workspace calls it**, and it is kept rather than
    /// deleted: it is the only thing in `rdex` that renders a faulting
    /// instruction, the live path
    /// ([`execute_with_hooks`](Self::execute_with_hooks)) reports an address
    /// and a size and no instruction at all, and wiring this in needs the
    /// process threaded into that function — a change to
    /// [`FunctionExecutor`](crate::FunctionExecutor)'s two call sites rather
    /// than to this module. Until then its only caller is the test named above,
    /// which is also what keeps the bitness from silently reverting.
    ///
    /// An `Arm64` process decodes at 64, which is not a claim that x86
    /// disassembly of ARM64 bytes means anything: every path that could produce
    /// a running ARM64 guest —
    /// [`AddressSpaceLayout::for_architecture`](crate::AddressSpaceLayout::for_architecture)
    /// and [`VMContext::new`](crate::VMContext) — refuses it by name first, so
    /// no fault of one can reach here.
    pub fn format_instruction_error<P: ProcessTrait + ?Sized>(
        process: &P,
        rip: u64,
        instruction_bytes: &[u8],
        error: EmulatorError,
    ) -> Result<()> {
        let bitness = match process.get_architecture() {
            ProcessArchitecture::X86 => 32,
            ProcessArchitecture::X64 | ProcessArchitecture::Arm64 => 64,
        };

        let instruction_len = if !instruction_bytes.is_empty() {
            let mut decoder = iced_x86::Decoder::with_ip(
                bitness,
                instruction_bytes,
                rip,
                iced_x86::DecoderOptions::NONE,
            );
            let mut instruction = iced_x86::Instruction::default();
            decoder.decode_out(&mut instruction);
            instruction.len()
        } else {
            1
        };

        let actual_bytes = &instruction_bytes[..instruction_len.min(instruction_bytes.len())];
        let hex_bytes = actual_bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");

        let disasm = if !actual_bytes.is_empty() {
            let mut decoder = iced_x86::Decoder::with_ip(
                bitness,
                actual_bytes,
                rip,
                iced_x86::DecoderOptions::NONE,
            );
            let mut instruction = iced_x86::Instruction::default();
            decoder.decode_out(&mut instruction);
            let mut formatter = iced_x86::IntelFormatter::new();
            let mut output = String::new();
            formatter.format(&instruction, &mut output);
            output
        } else {
            "<unable to decode>".to_string()
        };

        let address_str = match process.find_module_for_address(rip) {
            Some(hit) => format!("0x{:016x} ({}+0x{:x})", rip, hit.name, hit.offset),
            None => format!("0x{:016x}", rip),
        };

        anyhow::bail!(
            "Emulation failed at {}: {} [{}] ({} bytes)\nOriginal error: {}",
            address_str,
            disasm,
            hex_bytes,
            instruction_len,
            error
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_trait::VmMemory;
    use crate::tracer::InstructionTracer;
    use crate::zero_fill::ZeroPageFiller;
    use remu64::{EngineMode, FaultOutcome, OwnedMemory, Permission};
    use std::sync::Arc;

    /// The least a [`ProcessTrait`] can be. `ExecutionHooks` needs one to exist,
    /// but the fault delegation under test never consults it.
    struct NoProcess;

    impl ProcessTrait for NoProcess {
        fn get_module_by_name(&self, _name: &str) -> Option<crate::process_trait::ModuleInfo> {
            None
        }
        fn get_module_base_address(&self, _name: &str) -> Option<u64> {
            None
        }
        fn list_modules(&self) -> Vec<crate::process_trait::ModuleInfo> {
            Vec::new()
        }
        fn find_module_for_address(
            &self,
            _address: u64,
        ) -> Option<crate::process_trait::ModuleHit> {
            None
        }
        fn create_memory(&self) -> Result<VmMemory> {
            Ok(Arc::new(OwnedMemory::new()))
        }
        fn get_teb_address(&self) -> Result<u64> {
            Ok(0)
        }
        fn get_architecture(&self) -> crate::process_trait::ProcessArchitecture {
            crate::process_trait::ProcessArchitecture::X64
        }
    }

    fn engine() -> Engine<CowMemory<VmMemory>> {
        let base: VmMemory = Arc::new(OwnedMemory::new());
        Engine::new_memory(EngineMode::Mode64, CowMemory::new(base))
    }

    /// Every outcome the filler can produce has to survive the delegation
    /// unchanged — `Stop` included, since that is the one that turns a failing
    /// run into a clean one and the controller is the only path a real rdex run
    /// takes to reach the filler at all.
    #[track_caller]
    fn delegated_outcome(filler: Option<&mut ZeroPageFiller>, address: u64) -> FaultOutcome {
        let process = NoProcess;
        let mut tracer = InstructionTracer::new(false);
        let mut engine = engine();
        let mut hooks = ExecutionHooks::new(&process, &mut tracer, None);
        hooks.zero_fill = filler;
        HookManager::on_mem_fault(&mut hooks, &mut engine, AccessKind::Read, address, 8).unwrap()
    }

    #[test]
    fn with_no_filler_the_controller_declines_exactly_as_it_always_did() {
        assert_eq!(delegated_outcome(None, 0x1_0000), FaultOutcome::Declined);
    }

    #[test]
    fn the_controller_forwards_the_fillers_handled() {
        let mut filler = ZeroPageFiller::new().enabled(true);
        assert_eq!(
            delegated_outcome(Some(&mut filler), 0x1_0000),
            FaultOutcome::Handled
        );
        assert_eq!(filler.synthesized_pages(), &[(0x1_0000, 0x1000)]);
    }

    #[test]
    fn the_controller_forwards_the_fillers_declined() {
        let mut filler = ZeroPageFiller::new()
            .enabled(true)
            .captured_ranges_from([(0x2_0800, 0x2_0a00)]);
        assert_eq!(
            delegated_outcome(Some(&mut filler), 0x2_0010),
            FaultOutcome::Declined
        );
        assert_eq!(filler.declined_pages(), &[0x2_0000]);
    }

    #[test]
    fn the_controller_forwards_the_fillers_stop() {
        let mut filler = ZeroPageFiller::new()
            .enabled(true)
            .stop_on_declined(true)
            .captured_ranges_from([(0x2_0800, 0x2_0a00)]);
        assert_eq!(
            delegated_outcome(Some(&mut filler), 0x2_0010),
            FaultOutcome::Stop,
            "a swallowed `Stop` here would silently restore the old error-wins behaviour"
        );
        assert_eq!(
            filler.declined_pages(),
            &[0x2_0000],
            "the record the caller reads instead of an error"
        );
    }

    /// The delegation end to end: a real run through the controller's hooks,
    /// ending `Ok(())` because the filler refused a page.
    #[test]
    fn a_run_through_the_controller_ends_cleanly_when_the_filler_refuses() {
        const CODE: u64 = 0x1000;
        const REFUSED_PAGE: u64 = 0x2_0000;
        /// `mov eax, [rdi]`
        const MOV_EAX_MEM_RDI: [u8; 2] = [0x8B, 0x07];

        let process = NoProcess;
        let mut tracer = InstructionTracer::new(false);
        let mut filler = ZeroPageFiller::new()
            .enabled(true)
            .stop_on_declined(true)
            .captured_ranges_from([(REFUSED_PAGE + 0x800, REFUSED_PAGE + 0xa00)]);

        let mut engine = engine();
        engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
        engine.memory.write(CODE, &MOV_EAX_MEM_RDI).unwrap();
        engine.reg_write(remu64::Register::RDI, REFUSED_PAGE + 0x10);

        let mut hooks =
            ExecutionHooks::new(&process, &mut tracer, None).with_zero_fill(&mut filler);
        engine
            .emu_start_with_hooks(CODE, 0, 0, 2, &mut hooks)
            .expect("the refusal asked for a clean halt, not a failure");

        assert!(engine.stop_requested());
        assert_eq!(filler.declined_pages(), &[REFUSED_PAGE]);
        assert!(filler.synthesized_pages().is_empty());
    }
}

#[cfg(test)]
mod source_error_tests {
    use super::*;
    #[test]
    fn executor_errors_and_run_errors_export_only_the_exact_human_message() {
        let mut records = crate::winapi::probe_assist::RunRecords::default();
        let (error, id) = records.tag_error(EmulatorError::HookError("a handler failed".into()));
        assert_eq!(
            RunError::Engine(id.wrap("a handler failed")).to_string(),
            "Hook error: a handler failed"
        );
        assert_eq!(
            ExecutionController::describe(id.wrap("a handler failed")).to_string(),
            "Emulation error: Hook error: a handler failed"
        );
        assert_eq!(
            crate::winapi::probe_assist::public_error(error).to_string(),
            "Hook error: a handler failed"
        );
    }
}
