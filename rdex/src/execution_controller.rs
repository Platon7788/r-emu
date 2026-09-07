//! The single [`HookManager`] rdex installs, and the one place a run's
//! hook-driven behaviour can be composed.
//!
//! `remu64` takes hooks as a trait rather than as callbacks, so a run has
//! exactly one implementor. Tracing, the emulated Windows API layer, the
//! zero-page filler and the synthetic-PEB refusal all need to see the same
//! hooks, so [`ExecutionHooks`] owns them and delegates rather than each
//! installing its own.

use crate::process_trait::{ProcessTrait, VmMemory};
use crate::symbolizer::Symbolizer;
use crate::tracer::InstructionTracer;
use crate::winapi::WindowsEnvironment;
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
    // `allow` records the state rather than hiding it.
    #[allow(dead_code)]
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
            let mut instruction_bytes = vec![0; size];
            engine.memory.read(address, &mut instruction_bytes).unwrap();
            self.tracer
                .trace_instruction(
                    address,
                    &instruction_bytes,
                    engine,
                    self.symbolizer.as_deref_mut(),
                )
                .unwrap();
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
    /// - A read *inside* it is only refused while the unmodelled bytes still
    ///   hold the mapped zeroes. A field the guest itself wrote reads back what
    ///   the guest put there, and nothing about that is invented — which is
    ///   also what makes it safe to leave on across a `__try` prologue or any
    ///   other guest that scribbles on its own environment block.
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
        match peb.refuse_read(address, size, |at| engine.memory.read_u8(at).ok()) {
            Some(message) => Err(EmulatorError::HookError(message)),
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
    fn on_interrupt(
        &mut self,
        engine: &mut Engine<CowMemory<VmMemory>>,
        interrupt: u64,
        size: usize,
    ) -> remu64::Result<()> {
        match self.environment.as_deref_mut() {
            Some(environment) => environment.on_interrupt(engine, interrupt, size),
            None => Ok(()),
        }
    }
}

/// Namespace for starting a run and turning the engine's error into an
/// `anyhow` one.
///
/// A unit struct with two associated functions and no state. Nothing outside
/// this crate constructs or calls either; it is kept public because narrowing
/// it forces the question of what to do with
/// [`format_instruction_error`](Self::format_instruction_error), which nothing
/// calls at all.
pub struct ExecutionController;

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
    pub fn execute_with_hooks<M: MemoryTrait, H: HookManager<M>>(
        engine: &mut Engine<M>,
        start_address: u64,
        end_address: u64,
        hooks: &mut H,
    ) -> Result<()> {
        match engine.emu_start_with_hooks(start_address, end_address, 0, 0, hooks) {
            Ok(()) => Ok(()),
            Err(EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            }) => Err(anyhow::anyhow!(
                "Attempted a {}-byte {} of an unmapped page at 0x{:x}",
                size,
                kind,
                address
            )),
            Err(e) => Err(anyhow::anyhow!("Emulation error: {}", e)),
        }
    }

    /// Turn a failure at `rip` into a message naming the module, the
    /// disassembled instruction and its raw bytes — then return it as an
    /// error.
    ///
    /// **Never returns `Ok`.** The `Result<()>` is a convenience for a caller
    /// that wants to `?` it; the body ends in `bail!`.
    ///
    /// **Nothing in this workspace calls it.** It is the only remaining
    /// consumer of `iced_x86` in this module, and it decodes with a hardcoded
    /// bitness of 64, so it would disassemble a 32-bit guest's faulting
    /// instruction under the wrong rules. Treat it as a candidate for removal
    /// rather than as the supported way to report a fault; the live path is
    /// [`execute_with_hooks`](Self::execute_with_hooks), which does not
    /// disassemble at all.
    pub fn format_instruction_error<P: ProcessTrait + ?Sized>(
        process: &P,
        rip: u64,
        instruction_bytes: &[u8],
        error: EmulatorError,
    ) -> Result<()> {
        let instruction_len = if !instruction_bytes.is_empty() {
            let mut decoder = iced_x86::Decoder::with_ip(
                64,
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
            let mut decoder =
                iced_x86::Decoder::with_ip(64, actual_bytes, rip, iced_x86::DecoderOptions::NONE);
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
            Some((module_name, _base, offset)) => {
                format!("0x{:016x} ({}+0x{:x})", rip, module_name, offset)
            }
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
    use std::rc::Rc;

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
        fn find_module_for_address(&self, _address: u64) -> Option<(String, u64, u64)> {
            None
        }
        fn create_memory(&self) -> Result<VmMemory> {
            Ok(Rc::new(OwnedMemory::new()))
        }
        fn get_teb_address(&self) -> Result<u64> {
            Ok(0)
        }
        fn get_architecture(&self) -> crate::process_trait::ProcessArchitecture {
            crate::process_trait::ProcessArchitecture::X64
        }
    }

    fn engine() -> Engine<CowMemory<VmMemory>> {
        let base: VmMemory = Rc::new(OwnedMemory::new());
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
