//! Terminal UI over remu64. Rendering and input only — the emulation it
//! displays happens in `remu64` and `rdex` — so nothing here needs `unsafe`.
#![forbid(unsafe_code)]
// Every public item carries a doc comment, and this is what keeps it that way:
// `cargo xtask gate` runs clippy with `-D warnings`, so a new `pub` item with
// nothing to say about itself fails the gate rather than accumulating quietly.
#![warn(missing_docs)]
// A dependency this crate declares and never uses is a compile error (task
// DEPS, fix round 1). The instrument that found rdex's dead `memmap2` was
// rustc's own `unused_crate_dependencies` lint on the library target, and
// `cargo udeps` missed it because a test used the crate. Denying the lint here
// makes both clippy steps of the gate enforce it. `not(test)`: the unit-test
// build of this target also receives every dev-dependency, which the library
// is not supposed to use.
#![cfg_attr(not(test), deny(unused_crate_dependencies))]

// Two dependencies belong to the `remu64-tui` binary (`src/main.rs`: argument
// parsing and the log subscriber), and cargo cannot declare a dependency for
// one target only. They are anchored here, named, so that the lint still
// guards the other eleven. Removing either from `main.rs` would leave it
// anchored rather than reported, and that is the price of these two lines.
use clap as _;
use tracing_subscriber as _;

use anyhow::Result;
use rdex::symbolizer::Symbolizer;
use remu64::{CowMemory, memory::MemoryTrait};

mod app;
mod config;
mod minidump_provider;
/// The serving half of `remu64-protocol`.
///
/// Public so that the client in `remu64-protocol` can be tested against the
/// server that actually exists rather than against a stand-in written to agree
/// with it — including its refusal of every write, which is the behaviour a
/// remote-memory client most needs to get right.
pub mod protocol_server;
#[cfg(test)]
mod test_support;
mod tracer;
mod ui;

pub use config::{Config, ConfigLoader, StackConfig};
pub use minidump_provider::{MinidumpSetupProvider, map_placed_stack};
pub use protocol_server::ProtocolServer;
pub use tracer::{InstructionAction, InstructionActions, TracerHook, TuiContext};

/// User-provided trait for VM initialization and per-frame setup
pub trait VmSetupProvider {
    /// The backing the guest's address space is read from — a minidump, a
    /// remote process over `remu64-protocol`, anything.
    ///
    /// `Clone` is not incidental: the TUI wraps this in a
    /// [`remu64::CowMemory`] and clones the whole engine every
    /// `snapshot_interval` instructions so a seek does not have to replay from
    /// zero. A backing whose clone is expensive makes seeking expensive; one
    /// whose clone is *shallow over mutable state* makes seeking wrong.
    type Memory: MemoryTrait + Clone;
    /// Turns addresses into names for the disassembly panel. An
    /// implementation that resolves nothing is a valid choice — the UI degrades
    /// to raw addresses — and there is one in `remu64-tui/examples/idle_cpu.rs`
    /// to copy. The workspace ships no `NoSymbolizer` type; this doc comment
    /// claimed it did until task 93.
    type Symbolizer: Symbolizer;
    /// The consumer's own [`TracerHook`], carried on every
    /// [`VmConfig`] this provider produces.
    ///
    /// Use [`remu64::hooks::NoHooks`] when there is nothing to observe — it
    /// implements `TracerHook` with every method defaulted.
    type Hooks: TracerHook<Self::Memory>;

    /// Create the memory and symbolizer instances (called once)
    fn create_backend(&self) -> Result<(Self::Memory, Self::Symbolizer)>;

    /// Configure the engine for this frame (called each frame)
    fn setup_engine(
        &mut self,
        engine: &mut remu64::Engine<CowMemory<Self::Memory>>,
    ) -> Result<VmConfig<Self::Hooks>>;

    /// Check for reload signals (called during event polling)
    /// Returns Ok(true) if reload happened, Ok(false) if no reload, Err on error
    fn check_reload_signal(&mut self) -> Result<bool>;

    /// Get display name for UI
    fn display_name(&self) -> &str;
}

/// Configuration for the TUI itself
#[derive(Debug, Clone)]
pub struct TuiConfig {
    /// Serve the guest's memory over `remu64-protocol` on this loopback port
    /// while the TUI runs, so another tool can read the address space being
    /// displayed. `None` starts no listener at all.
    ///
    /// The server refuses every write; see
    /// [`protocol_server::ProtocolServer`].
    pub tcp_port: Option<u16>,
    /// How many instructions between the state snapshots that make seeking
    /// cheap.
    ///
    /// The trade is memory against seek latency, and it is a real one: each
    /// snapshot clones the whole engine, including its copy-on-write overlay.
    /// Smaller means a seek re-executes fewer instructions and the process
    /// holds more copies of the guest.
    ///
    /// It doubles as the goto step size — a seek advances by at most one
    /// interval per frame so the UI keeps redrawing instead of freezing.
    pub snapshot_interval: usize,
}

impl Default for TuiConfig {
    fn default() -> Self {
        Self {
            tcp_port: None,
            snapshot_interval: 100000,
        }
    }
}

/// The instruction budget a trace run gets when nothing says otherwise.
///
/// **One number, in one place.** It used to be two: `TuiConfig` defaulted to
/// this value and `config::TracingConfig` defaulted to 10 000, and since
/// nothing read the second one a user who set `[tracing] max_instructions`
/// watched it round-trip through the config file and then ran to a million
/// anyway. Both defaults now name this constant and the budget travels on
/// [`VmConfig`], which is rebuilt from the config file every frame — so
/// editing the setting takes effect on the next hot reload rather than at the
/// next process start, which is how every other field of that file behaves.
pub const DEFAULT_MAX_INSTRUCTIONS: usize = 1_000_000;

/// Configuration for a single trace run
#[derive(Clone)]
pub struct VmConfig<H> {
    /// Where the run is finished. The engine stops when RIP reaches it,
    /// *before* executing anything there.
    ///
    /// Every provider in this workspace sets it to a sentinel it pushed as the
    /// return address of the function under test — a non-canonical address such
    /// as [`rdex::address_space::RETURN_SENTINEL_64`] — so "the function
    /// returned" and "the guest jumped somewhere real" cannot be confused. Zero
    /// disables the check rather than meaning address zero.
    pub until_address: u64,
    /// Ceiling on instructions executed by this run. Reaching it ends the run
    /// **without an error message** — the TUI shows the trace it has rather
    /// than reporting a failure, because a run that is merely longer than the
    /// budget has not gone wrong. It is therefore also the "end" the
    /// `Goto::End` key seeks to, which is why the two are the same number and
    /// not two settings.
    ///
    /// It lives here, on the per-run config, rather than on [`TuiConfig`],
    /// because that is what makes it come from the same place as every other
    /// thing the run is configured with: a provider rebuilds this struct on
    /// every frame, so a budget edited in a config file is picked up by the
    /// same hot reload that picks up a changed register or a new skip.
    /// [`DEFAULT_MAX_INSTRUCTIONS`] is the value to use when a provider has no
    /// opinion.
    ///
    /// Zero is not "unlimited": it stops the run before its first instruction,
    /// which is why `config::TracingConfig` refuses it at the file rather than
    /// letting the TUI draw an empty trace.
    pub max_instructions: usize,
    /// Instructions to skip, keyed by *instruction index in the trace* and not
    /// by address.
    ///
    /// By index because the point is to skip one particular execution — the
    /// call that blocks on something the dump cannot provide — and not every
    /// execution of that address. A loop body would otherwise be skipped
    /// entirely by an entry meant for one iteration of it.
    ///
    /// A skipped instruction still appears in the trace, flagged, so the
    /// disassembly does not silently disagree with the index numbering.
    pub instruction_actions: InstructionActions,
    /// The consumer's observer for this run.
    ///
    /// Cloned into every snapshot along with the engine, which is why
    /// [`TracerHook`] requires `Clone`: a seek resumes from a snapshot and the
    /// hook has to resume with it. A hook accumulating state across
    /// instructions will see that state forked at each snapshot rather than
    /// carried linearly.
    pub hooks: H,
}

/// Main library entry point - runs the TUI with user-provided VM setup
pub fn run_tui<P: VmSetupProvider>(setup_provider: P, config: TuiConfig) -> Result<()> {
    app::App::new(config)?.run_with_provider(setup_provider)
}
