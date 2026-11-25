use super::{CpuState, Engine, RunStop};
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

// This state belongs to the dynamic call on this engine, not to its guest CPU.
#[derive(Default)]
pub(super) enum Admission {
    #[default]
    Off,
    Checking,
    Refused {
        rip: u64,
        mxcsr: u32,
    },
}
impl Clone for Admission {
    fn clone(&self) -> Self {
        // A fork is a separate worker, not an alias of the checked call.
        Self::Off
    }
}
impl Admission {
    pub(super) fn active(&self) -> bool {
        !matches!(self, Self::Off)
    }
    fn result(&self) -> Result<(), MaskedSimdRunError> {
        match *self {
            Self::Refused { rip, mxcsr } => Err(MaskedSimdRunError::Unmasked { rip, mxcsr }),
            _ => Ok(()),
        }
    }
}
struct Owner<'a, M: MemoryTrait<PS>, const PS: u64>(&'a mut Engine<M, PS>);
impl<M: MemoryTrait<PS>, const PS: u64> Drop for Owner<'_, M, PS> {
    fn drop(&mut self) {
        self.0.simd_profile = Admission::Off;
    }
}

impl<M: MemoryTrait<PS>, const PS: u64> Engine<M, PS> {
    /// Run host orchestration under the masked SIMD profile. All starts and
    /// resumes on this engine share admission, including those from hooks.
    /// A real refusal is sticky until the outermost scope ends: catching a child
    /// error or restoring registers cannot turn it into a successful call.
    /// Otherwise the closure's return value (including any ordinary error) is
    /// unchanged. On panic the outer scope is removed. Independent engines or
    /// forks and arbitrary work performed directly by host callbacks are not guarded.
    pub fn with_masked_simd_profile<T>(
        &mut self,
        run: impl FnOnce(&mut Self) -> T,
    ) -> Result<T, MaskedSimdRunError> {
        if self.simd_profile.active() {
            self.simd_profile.result()?;
            let value = run(self);
            self.simd_profile.result()?;
            return Ok(value);
        }
        self.simd_profile = Admission::Checking;
        let owner = Owner(self);
        let value = run(owner.0);
        owner.0.simd_profile.result()?;
        Ok(value)
    }

    pub(super) fn admit_masked_simd(rip: u64, engine: &mut Self) -> crate::Result<()> {
        if matches!(engine.simd_profile, Admission::Checking)
            && engine.cpu.unmasked_simd_exceptions() != 0
        {
            engine.simd_profile = Admission::Refused {
                rip,
                mxcsr: engine.cpu.mxcsr,
            };
        }
        if matches!(engine.simd_profile, Admission::Refused { .. }) {
            // Only unwinds legacy Result<_, EmulatorError> paths. The scope
            // returns the recorded boundary, never classifies a message or RIP after unwind.
            return Err(EmulatorError::InvalidArgument(
                "guest SIMD profile refused during checked execution".into(),
            ));
        }
        Ok(())
    }

    /// Like [`Self::emu_start_with_reason`], but admit instructions only while
    /// all six guest SIMD exceptions are masked. This conservatively refuses
    /// even integer instructions under an unsupported profile; it does not
    /// predict or deliver an architectural SIMD fault or rewrite guest MXCSR.
    ///
    /// Bounds take priority. The profile is checked before fetch and user
    /// pre-code hooks, and again after a continuing code hook before dispatch.
    /// Completed instructions and hook effects are not rolled back. Use this entry on each independent
    /// restart. Nested calls on this engine inherit the check; host code and
    /// separate engines do not.
    pub fn emu_start_checked_mxcsr<H: HookManager<M, PS>>(
        &mut self,
        begin: u64,
        until: u64,
        timeout: u64,
        count: usize,
        hooks: &mut H,
    ) -> Result<RunStop, MaskedSimdRunError> {
        self.with_masked_simd_profile(|e| {
            e.emu_start_with_reason(begin, until, timeout, count, hooks)
        })?
        .map_err(MaskedSimdRunError::Emulation)
    }
}
