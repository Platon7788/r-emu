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
    pub process: &'a P,
    pub tracer: &'b mut InstructionTracer,
    pub symbolizer: Option<&'b mut dyn Symbolizer>,
    /// The emulated Windows API layer, if one is installed. Services emulated
    /// imports and `SYSCALL` from [`Self::on_interrupt`].
    pub environment: Option<&'b mut WindowsEnvironment>,
    /// The opt-in responder for pages the dump never captured. Disabled unless
    /// the caller turned it on, in which case
    /// [`ZeroPageFiller::synthesized_pages`] records every page it invented.
    pub zero_fill: Option<&'b mut ZeroPageFiller>,
    pub instruction_count: u64,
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

pub struct ExecutionController;

impl ExecutionController {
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
