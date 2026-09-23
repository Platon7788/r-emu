//! A TUI over a synthetic address space, for measuring what an idle terminal
//! costs.
//!
//! It exists because the CPU claim in task 93 is a claim about
//! `App::run_app_with_provider`'s inner poll loop, and that loop only runs
//! inside a real terminal. Every `VmSetupProvider` shipped in this workspace
//! needs a minidump that is not in the tree, so this one fabricates the
//! smallest address space a trace can run in — a page of `nop` — and runs the
//! *unmodified* loop over it. Nothing here is emulator coverage; the trace is
//! scenery.
//!
//! Run it in a terminal, leave it alone, and sample the process's CPU time.

use anyhow::Result;
use rdex::symbolizer::{ResolvedSymbol, Symbolizer};
use remu64::Result as MemResult;
use remu64::error::EmulatorError;
use remu64::memory::{MemoryRegion, MemoryRegionMut, MemoryRegionRef, MemoryTrait, Permission};
use remu64::{AccessKind, CowMemory, Engine, Register, hooks::NoHooks};
use remu64_tui::{TuiConfig, VmConfig, VmSetupProvider, run_tui};

const BASE: u64 = 0x0001_4000_0000;
const NOPS: usize = 0x1000;
/// Where the stack goes: rdex's preferred 64-bit stack top, read from its
/// layout rather than restated. This example's memory is one region of NOPs,
/// so nothing can already be there; it was `0x7fff_f000_0000`, inside the
/// range Windows loads DLLs into, until wave 6 task BAND.
fn stack_top() -> u64 {
    rdex::AddressSpaceLayout::for_architecture(rdex::ProcessArchitecture::X64)
        .expect("the x64 layout is validated by rdex's own tests")
        .stack_top()
}
const STACK_SIZE: u64 = 0x10000;
const RETURN_SENTINEL: u64 = rdex::address_space::RETURN_SENTINEL_64;

/// One fixed region of guest memory, and `Clone` — which `OwnedMemory` is not,
/// and the TUI requires because it snapshots the whole run.
#[derive(Clone)]
struct Nops(MemoryRegion);

impl MemoryTrait for Nops {
    fn find_region(&self, addr: u64) -> Option<MemoryRegionRef<'_>> {
        self.0.as_ref().contains(addr).then(|| self.0.as_ref())
    }

    fn find_region_mut(&mut self, addr: u64) -> Option<MemoryRegionMut<'_>> {
        if self.0.as_ref().contains(addr) {
            Some(self.0.as_mut())
        } else {
            None
        }
    }

    fn permissions(&self, addr: u64) -> MemResult<Permission> {
        if self.0.as_ref().contains(addr) {
            Ok(Permission::ALL)
        } else {
            Err(EmulatorError::UnmappedMemory {
                address: addr,
                size: 1,
                kind: AccessKind::Read,
            })
        }
    }

    fn map(&mut self, _addr: u64, _size: usize, _perms: Permission) -> MemResult<()> {
        Err(EmulatorError::InternalError("fixed layout".into()))
    }

    fn unmap(&mut self, _addr: u64, _size: usize) -> MemResult<()> {
        Err(EmulatorError::InternalError("fixed layout".into()))
    }

    fn protect(&mut self, _addr: u64, _size: usize, _perms: Permission) -> MemResult<()> {
        Err(EmulatorError::InternalError("fixed layout".into()))
    }
}

/// Resolves nothing. The UI degrades to raw addresses, which is all a
/// fabricated address space has to offer anyway.
struct NoSymbolizer;

impl Symbolizer for NoSymbolizer {
    fn resolve_address(
        &mut self,
        _memory: &dyn MemoryTrait,
        _address: u64,
    ) -> Option<ResolvedSymbol<'_>> {
        None
    }
}

struct IdleProvider;

impl VmSetupProvider for IdleProvider {
    type Memory = Nops;
    type Symbolizer = NoSymbolizer;
    type Hooks = NoHooks;

    fn create_backend(&self) -> Result<(Self::Memory, Self::Symbolizer)> {
        let mut backing = Nops(MemoryRegion::new(BASE, NOPS, Permission::ALL));
        backing.write_code(BASE, &vec![0x90u8; NOPS])?;
        Ok((backing, NoSymbolizer))
    }

    fn setup_engine(
        &mut self,
        engine: &mut Engine<CowMemory<Self::Memory>>,
    ) -> Result<VmConfig<Self::Hooks>> {
        engine.memory.map(
            stack_top() - STACK_SIZE,
            STACK_SIZE as usize,
            Permission::READ | Permission::WRITE,
        )?;
        let call_site = rdex::call_site_rsp(stack_top(), 0x1000);
        engine
            .memory
            .write(call_site - 8, &RETURN_SENTINEL.to_le_bytes())?;
        engine.reg_write(Register::RSP, call_site - 8);
        engine.reg_write(Register::RIP, BASE);

        Ok(VmConfig {
            until_address: RETURN_SENTINEL,
            max_instructions: 64,
            instruction_actions: Default::default(),
            hooks: NoHooks,
        })
    }

    fn check_reload_signal(&mut self) -> Result<bool> {
        Ok(false)
    }

    fn display_name(&self) -> &str {
        "idle_cpu (synthetic nops)"
    }
}

fn main() -> Result<()> {
    run_tui(IdleProvider, TuiConfig::default())
}
