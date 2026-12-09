//! What the engine did that only the engine can see: counters a run report
//! cannot rebuild from the guest's state.
//!
//! Each counter is incremented once on its own path, never per byte or per
//! hook. The fast road's count is a difference the caller already has
//! (instructions retired, from [`Engine::budget_spent`](super::Engine::budget_spent)).

/// Counters of this engine's own work since it was created.
///
/// Cumulative and never reset; take the difference of two readings to measure
/// one run. A clone starts at zero, as its decode cache starts empty: the
/// figures describe one engine's work, not a history it inherited. Restoring
/// the CPU does not touch them.
///
/// These are diagnostics, not guest state: they depend on what this engine
/// decoded before (the decode cache survives across runs), so two identical
/// runs on two engines can differ here and nowhere else.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EngineStats {
    /// Decoder runs in the step's decode loop, that is decode-cache misses.
    /// A hit validates the cached instruction against the fetched bytes and is
    /// not counted. An instruction crossing a fetch chunk can run the decoder
    /// once per chunk before its bytes are all there, and each run counts.
    pub decodes: u64,
    /// Fetch windows the memory could not prove readable and executable in
    /// one lookup, which took the ordinary read with its faults and hooks: a straddling
    /// instruction's continuation, an execute-only page, a window running into
    /// another region. `OwnedMemory` and `CowMemory` offer that lookup; a
    /// backing that does not takes this road on every fetch, and there this
    /// counts every fetch.
    pub slow_fetches: u64,
}

impl EngineStats {
    /// What was counted after `earlier`, a reading of the same engine.
    pub fn since(&self, earlier: &EngineStats) -> EngineStats {
        EngineStats {
            decodes: self.decodes.saturating_sub(earlier.decodes),
            slow_fetches: self.slow_fetches.saturating_sub(earlier.slow_fetches),
        }
    }
}

#[derive(Default)]
pub(super) struct Counters(pub(super) EngineStats);

impl Clone for Counters {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl<M: crate::memory::MemoryTrait<PS>, const PS: u64> super::Engine<M, PS> {
    /// This engine's own counters; see [`EngineStats`].
    pub fn stats(&self) -> EngineStats {
        self.counters.0
    }
}
