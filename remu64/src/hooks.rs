use crate::error::Result;
use crate::memory::MemoryTrait;
use crate::{DEFAULT_PAGE_SIZE, Engine};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HookType {
    Code,
    Fetch,
    MemRead,
    MemWrite,
    MemAccess,
    MemFault, // Called when memory access fails
    Interrupt,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookAction {
    /// Continue normal execution
    Continue,
    /// Skip the current instruction (advance RIP but don't execute)
    Skip,
    /// Stop emulation immediately
    Stop,
}

/// Callbacks the engine invokes while emulating.
///
/// # Steering emulation from any hook
///
/// Every hook receives `&mut Engine`, so *all* of them — not just the two that
/// return a [`HookAction`] — can steer the run:
///
/// - **Stop:** [`Engine::emu_stop`] sets a flag the engine checks at the top of
///   each instruction. A hook that stops from inside instruction execution
///   (`on_mem_read`, `on_mem_write`, `on_interrupt`, …) lets the *current*
///   instruction finish and the engine stops before the next one; instructions
///   are never torn in half. The run then ends with `Ok(())`, not an error.
/// - **Redirect:** `engine.reg_write(Register::RIP, target)` moves execution.
///   A redirect performed from a hook that runs *during* instruction execution
///   wins, because the engine advances RIP past the instruction *before*
///   executing it and the instruction itself only overwrites RIP when it is a
///   control transfer. So writing RIP from `on_interrupt` on a `SYSCALL`, for
///   example, lands the next step at the target rather than after the
///   `SYSCALL`.
///
/// Returning `Err` from a hook aborts the run with that error — use it only for
/// an actual failure, never as a way to stop a run that is going fine.
///
/// [`Engine::emu_stop`]: crate::Engine::emu_stop
pub trait HookManager<M: MemoryTrait<PS>, const PS: u64 = DEFAULT_PAGE_SIZE> {
    /// Called before instruction decode/execution at the given address
    /// This allows checking conditions like until address before memory access
    fn on_pre_code(&mut self, engine: &mut Engine<M, PS>, address: u64) -> Result<HookAction> {
        let _ = (engine, address);
        Ok(HookAction::Continue)
    }

    fn on_code(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        size: usize,
    ) -> Result<HookAction> {
        let _ = (engine, address, size);
        Ok(HookAction::Continue)
    }

    /// Called when the engine reads instruction bytes, before decoding.
    ///
    /// Fetches are reported here and *only* here — they deliberately do not
    /// also fire `on_mem_read`/`on_mem_post_read`, so a consumer tracking real
    /// data accesses does not have to guess which reads were the engine's own
    /// fetches. Filtering by address does not work for that: protected code
    /// routinely reads its own text section as data.
    ///
    /// `size` is the size of the chunk being read, which is the decoder's
    /// lookahead window rather than the final instruction length. A single
    /// instruction can produce more than one fetch when it straddles a page
    /// boundary.
    fn on_fetch(&mut self, engine: &mut Engine<M, PS>, address: u64, size: usize) -> Result<()> {
        let _ = (engine, address, size);
        Ok(())
    }

    fn on_mem_read(&mut self, engine: &mut Engine<M, PS>, address: u64, size: usize) -> Result<()> {
        let _ = (engine, address, size);
        Ok(())
    }

    fn on_mem_post_read(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        data: &[u8],
    ) -> Result<()> {
        let _ = (engine, address, data);
        Ok(())
    }

    fn on_mem_write(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        data: &[u8],
    ) -> Result<()> {
        let _ = (engine, address, data);
        Ok(())
    }

    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        size: usize,
    ) -> Result<bool> {
        let _ = (engine, address, size);
        Ok(false)
    }

    fn on_interrupt(&mut self, engine: &mut Engine<M, PS>, intno: u64, size: usize) -> Result<()> {
        let _ = (engine, intno, size);
        Ok(())
    }

    /// Called when the engine cannot decode or execute the instruction at
    /// `address` — `UnsupportedInstruction`, `InvalidInstruction` or
    /// `InvalidOpcode`.
    ///
    /// Return `Ok(true)` to say "I handled it": the hook emulated the
    /// instruction itself and the run continues. RIP has already been advanced
    /// past the `size` bytes of the instruction, so continuation resumes at the
    /// following instruction unless the hook redirects RIP itself.
    ///
    /// Return `Ok(false)` (the default) to let the original error propagate and
    /// end the run.
    ///
    /// `FaultsInUserMode` is deliberately *not* routed here: that variant means
    /// "the guest ran something that faults on real hardware", which is a
    /// different finding from "remu64 cannot decode/execute this", and stays
    /// fatal.
    fn on_invalid(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        size: usize,
    ) -> Result<bool> {
        let _ = (engine, address, size);
        Ok(false)
    }
}

/// Default no-op hook manager that does nothing for all hook events
#[derive(Debug, Default, Clone, Copy)]
pub struct NoHooks;

impl<M: MemoryTrait<PS>, const PS: u64> HookManager<M, PS> for NoHooks {
    // All methods use the default implementations which do nothing
}
