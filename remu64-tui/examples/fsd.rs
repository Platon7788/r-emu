use anyhow::Result;
use rdex::{
    MinidumpLoader, ProcessTrait as _, address_space::RETURN_SENTINEL_64, call_site_rsp,
    pe_symbolizer::PeSymbolizer, process_trait::VmMemory,
};
use remu64::{CowMemory, Engine, HookAction, Register, memory::MemoryTrait};
use remu64_tui::{
    DEFAULT_MAX_INSTRUCTIONS, TracerHook, TuiConfig, TuiContext, VmConfig, VmSetupProvider,
    map_placed_stack, run_tui,
};
use std::collections::HashMap;

fn main() -> Result<()> {
    let path = "../meatloaf/dumps/FSD-Win64-Shipping.DMP";
    let setup = FsdSetupProvider {
        minidump: MinidumpLoader::load(path)?,
    };

    run_tui(setup, TuiConfig::default())?;

    Ok(())
}

struct FsdSetupProvider {
    pub minidump: rdex::MinidumpLoader<'static>,
}

impl VmSetupProvider for FsdSetupProvider {
    type Memory = VmMemory;
    type Symbolizer = PeSymbolizer;
    type Hooks = FsdHooks;

    fn create_backend(&self) -> Result<(Self::Memory, Self::Symbolizer)> {
        let memory = self.minidump.create_memory()?;
        let symbolizer = PeSymbolizer::new(&self.minidump);
        Ok((memory, symbolizer))
    }

    fn setup_engine(
        &mut self,
        engine: &mut Engine<CowMemory<Self::Memory>>,
    ) -> Result<VmConfig<Self::Hooks>> {
        // The stack goes under rdex's preferred 64-bit stack top, placed past
        // whatever the dump holds there (wave 6 task BAND). It used to be
        // mapped at `0x7fff_f000_0000`, inside the range Windows loads DLLs
        // into, and failed on any dump that captured one there.
        let preferred_top =
            rdex::AddressSpaceLayout::for_architecture(rdex::ProcessArchitecture::X64)?.stack_top();
        let stack_base = map_placed_stack(engine, &self.minidump, preferred_top, 0x100000)?;

        // Where a Win64 call site sits on this stack. The alignment rule is
        // rdex's — one definition, in `rdex::call_site_rsp` — rather than a
        // fourth copy of it.
        let call_site = call_site_rsp(stack_base, 0x1000);
        engine.reg_write(Register::RSP, call_site);

        engine.set_gs_base(self.minidump.get_teb_address()?);

        // Set function address from fsd.toml
        engine.reg_write(Register::RIP, 0x7ff728460d50);

        // Set RCX register from config
        engine.reg_write(Register::RCX, 0x289836c6200);

        // Set up return address
        // The return address a `call` would have pushed, taken from rdex so
        // that "where the run ends" cannot drift between the two crates.
        let entry_rsp = call_site - 8;
        engine
            .memory
            .write(entry_rsp, &RETURN_SENTINEL_64.to_le_bytes())?;
        engine.reg_write(Register::RSP, entry_rsp);

        // Configure instruction actions from fsd.toml
        let mut instruction_actions = HashMap::new();
        instruction_actions.insert(206, vec![remu64_tui::InstructionAction::Skip]);

        Ok(VmConfig {
            until_address: RETURN_SENTINEL_64,
            max_instructions: DEFAULT_MAX_INSTRUCTIONS,
            instruction_actions,
            hooks: FsdHooks::new(),
        })
    }

    fn display_name(&self) -> &str {
        "FSD Analysis"
    }

    fn check_reload_signal(&mut self) -> Result<bool> {
        Ok(false)
    }
}

#[derive(Clone)]
struct FsdHooks {
    // Hook at address 0x7ff728460db1 from fsd.toml
    hook_address: u64,
}

impl FsdHooks {
    fn new() -> Self {
        Self {
            hook_address: 0x7ff728460db1,
        }
    }
}

impl<M: MemoryTrait> TracerHook<M> for FsdHooks {
    fn on_code(
        &mut self,
        mut ctx: TuiContext,
        engine: &mut Engine<CowMemory<M>>,
        address: u64,
        _size: usize,
    ) -> remu64::Result<HookAction> {
        // Python hook equivalent - log when we hit the configured address
        if address == self.hook_address {
            ctx.log(format!(
                "Hit Python hook address: 0x{:x} (RIP: 0x{:x})",
                self.hook_address,
                engine.reg_read(Register::RIP)
            ));

            // Log some register state like the Python hook might do
            let rcx = engine.reg_read(Register::RCX);
            let rdx = engine.reg_read(Register::RDX);
            let r8 = engine.reg_read(Register::R8);

            ctx.log(format!(
                "Registers: RCX=0x{:x}, RDX=0x{:x}, R8=0x{:x}",
                rcx, rdx, r8
            ));
        }

        Ok(HookAction::Continue)
    }

    fn on_mem_write(
        &mut self,
        mut ctx: TuiContext,
        _engine: &mut Engine<CowMemory<M>>,
        address: u64,
        data: &[u8],
    ) -> remu64::Result<()> {
        // Log memory writes for debugging
        ctx.log(format!(
            "Memory write: 0x{:x} ({} bytes)",
            address,
            data.len()
        ));
        Ok(())
    }
}
