use super::{CpuState, Engine, ExecutionContext, RunStop};
use crate::{EmulatorError, HookManager, memory::MemoryTrait};

/// Failure of a run restricted to the modeled, masked SIMD exception profile.
#[derive(Debug)]
#[non_exhaustive]
pub enum MaskedSimdRunError {
    /// An instruction was not admitted because a SIMD exception was unmasked.
    Unmasked {
        /// Address of the instruction presented for admission.
        rip: u64,
        /// Guest MXCSR observed at that boundary.
        mxcsr: u32,
    },
    /// An ordinary engine failure; not a profile refusal.
    Emulation(EmulatorError),
}

impl std::fmt::Display for MaskedSimdRunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unmasked { rip, mxcsr } => write!(
                f,
                "unmasked SIMD exception profile at RIP {rip:#x} (MXCSR {mxcsr:#x})"
            ),
            Self::Emulation(e) => std::fmt::Display::fmt(e, f),
        }
    }
}
impl std::error::Error for MaskedSimdRunError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Emulation(e) => Some(e),
            Self::Unmasked { .. } => None,
        }
    }
}

impl CpuState {
    /// Return unmasked SIMD exceptions, in MXCSR status-bit order (bits 0..=5).
    /// Zero means all six exceptions are masked, irrespective of sticky flags.
    pub fn unmasked_simd_exceptions(&self) -> u8 {
        ((!self.mxcsr >> 7) & 0x3f) as u8
    }
}

impl<M: MemoryTrait<PS>, const PS: u64> Engine<M, PS> {
    /// Like [`Self::emu_start_with_reason`], but admit instructions only while
    /// all six guest SIMD exceptions are masked. This conservatively refuses
    /// even integer instructions under an unsupported profile; it does not
    /// predict or deliver an architectural SIMD fault or rewrite guest MXCSR.
    ///
    /// Bounds take priority. The profile is checked before fetch and user
    /// pre-code hooks, and again after a continuing code hook before dispatch.
    /// Completed instructions and hook effects are not rolled back. Use this
    /// entry on every restart. Hooks are trusted: no check can prevent a hook
    /// from editing guest state during execution or running a nested engine.
    pub fn emu_start_checked_mxcsr<H: HookManager<M, PS>>(
        &mut self,
        begin: u64,
        until: u64,
        timeout: u64,
        count: usize,
        hooks: &mut H,
    ) -> Result<RunStop, MaskedSimdRunError> {
        let mut refusal = None;
        let admit = |rip, cpu: &CpuState| {
            if cpu.unmasked_simd_exceptions() == 0 {
                return true;
            }
            refusal = Some(MaskedSimdRunError::Unmasked {
                rip,
                mxcsr: cpu.mxcsr,
            });
            false
        };
        let stop = if let Some(plain) = hooks.as_no_hooks() {
            ExecutionContext::new(self, plain, true).emu_start(begin, until, timeout, count, admit)
        } else {
            ExecutionContext::new(self, hooks, false).emu_start(begin, until, timeout, count, admit)
        }
        .map_err(MaskedSimdRunError::Emulation)?;
        match refusal {
            Some(e) => Err(e),
            None => Ok(stop),
        }
    }
}
