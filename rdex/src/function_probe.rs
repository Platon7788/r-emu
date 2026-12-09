//! One function run on synthetic inputs, and what the run did: VectRE's
//! request R21, a per-function check of a static summary ("saves `rbx`",
//! "pops 8", "reads `rcx`") against an execution of the real bytes.
//!
//! The types here are compiled in every feature shape (the coordinator's
//! ruling at S0: the facade names them without a `cfg`). The environment and
//! the doors — `probe_function`, `probe_function_with` — are behind the
//! `oracle` feature, off by default: an oracle for a consumer's summaries, not
//! a reader. The environment and the run are behind `emulate`, which `oracle`
//! turns on and `rdex::emulate` shares. The gate builds and runs them
//! (`--features rdex/oracle` in its `clippy` and `test` steps).
//!
//! # What a report states
//!
//! Every fact is true **of this run on these inputs**, never of every input,
//! and says what it rests on: the run, a shim, an R22 CRT helper contract,
//! or a placeholder ([`Provenance`]). No ending stands in for another
//! ([`ProbeEnding`]), and a cancel is never a report
//! ([`ProbeRefusal::Cancelled`]).
//!
//! # One-function execution (task R21)
//!
//! The environment is built once per process and image: the executor, the
//! Windows environment with its shims, the image's import slots bound to
//! trampolines, a scratch arena, and a snapshot every probe is restored
//! from. A run reports `Returned`, `StepLimit`, `UnmappedAccess`,
//! `GuestException`, `FastFail`, `EnvironmentRefused`, `WorkLimit` or
//! `EngineStopped`, and a cancel refuses. Calls through
//! imports are logged and typed unmodelled/unbound stops are reported. Normal
//! shim returns poison ABI volatiles; model answers and surviving poison carry
//! provenance, independent of the public call-log cap. Resumed contexts are
//! preserved. Dump slots use captured loader exports and import witnesses.
//! Byte/access work limits include REP and bulk shim work. ContinueUnchecked
//! is opt-in and labels later evidence Candidate; x86 imports require a known
//! or bounded derived pop. CRT helpers execute by default; eligible usable
//! contracts substitute only when the body cannot run.
//!
//! # Not `Send`
//!
//! [`ProbeEnvironment`] holds the process as `&dyn ProcessTrait`, and S1's
//! shim handlers are `Box<dyn FnMut>`: it is neither `Send` nor `Sync`, by
//! decision. Parallel probing is one environment per thread.
//!
//! ```
//! fn names_it(_: &rdex::function_probe::ProbeEnvironment<'_>) {}
//! ```
//!
//! ```compile_fail,E0277
//! fn needs_send<T: Send>() {}
//! needs_send::<rdex::function_probe::ProbeEnvironment<'static>>();
//! ```
//!
//! The first block compiles, so the path resolves and the module is built;
//! the second differs from it only by the `Send` bound. On a stable
//! toolchain rustdoc does not check a `compile_fail` block's error code (it
//! does so on nightly only), so the pair is what keeps an unrelated compile
//! error from passing the second; the unit test
//! `the_environment_is_neither_send_nor_sync` pins the same property without
//! rustdoc.

use std::collections::BTreeMap;
use std::path::PathBuf;

use remu64::AccessKind;

use crate::cancel::CancelProbe;
use crate::crt_helpers::{CrtHelperKind, CrtHelpers};
use crate::diagnostics::Diagnostics;
use crate::disk_image::DiskImageOptions;
use crate::evidence::Tier;
use crate::limits::{
    PROBE_MAX_ACCESSES, PROBE_MAX_BYTES_WRITTEN, PROBE_MAX_CALLS_RECORDED, PROBE_MAX_STEPS,
    PROBE_MAX_WRITES_RECORDED,
};
use crate::pe_imports::PeImport;
use crate::piece_memory::AddressWidth;
use crate::process_trait::ProcessTrait;

#[cfg(feature = "emulate")]
mod bindings;
#[cfg(feature = "emulate")]
pub(crate) mod run;
#[cfg(feature = "emulate")]
pub(crate) mod watch;
#[cfg(feature = "oracle")]
pub use run::{probe_function, probe_function_with};

#[cfg(test)]
mod tests;

// --- the environment ------------------------------------------------------

/// The guest environment probes run in: built once per process and image
/// (`ProbeEnvironment::new`, feature `emulate`), restored before every probe.
/// One per thread (not `Send`, see the module doc).
#[non_exhaustive]
pub struct ProbeEnvironment<'p> {
    /// The process the image is probed in.
    #[cfg_attr(
        not(feature = "emulate"),
        expect(dead_code, reason = "only the emulate feature builds an environment")
    )]
    pub(crate) process: &'p dyn ProcessTrait,
    /// Every IAT slot of the probed image, as bound.
    pub(crate) slots: Vec<ProbeImportSlot>,
    build_findings: Diagnostics,
    /// The executor, the snapshot and the arena (feature `emulate`).
    #[cfg(feature = "emulate")]
    pub(crate) state: Box<run::EnvState<'p>>,
}

impl ProbeEnvironment<'_> {
    /// Module metadata issues found once while building the environment.
    /// A probe repeats an issue only when it actually reaches that module's unreadable slot.
    pub fn build_findings(&self) -> &Diagnostics {
        &self.build_findings
    }

    /// Every bound IAT slot: captured loader exports on dumps, directory names on files.
    pub fn slots(&self) -> &[ProbeImportSlot] {
        &self.slots
    }
}

/// One IAT slot of the probed image.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeImportSlot {
    /// The slot's address.
    pub iat_va: u64,
    /// The slot's value in the dump before binding; `None` on a disk image.
    pub original_target: Option<u64>,
    /// What the slot was bound as, or why it has no name.
    pub binding: SlotBinding,
    /// The witness: the module's import directory entry for this slot.
    pub imported_as: Option<PeImport>,
    /// Whether the loader's name and the witness agree; `None` on a plain
    /// PE file, where the import directory is the name.
    pub agreement: Option<NameAgreement>,
    /// A delay-load slot that still holds the image's own thunk (never
    /// called before the dump).
    pub delay_unresolved: bool,
}

/// How a slot is named.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotBinding {
    /// Bound by a name.
    #[non_exhaustive]
    Named {
        /// The name, and the name a shim was found under.
        bound_as: BoundAs,
        /// Where the name comes from.
        by: ProbeNameSource,
    },
    /// No name: a call through the slot ends `StoppedAtUnboundSlot`.
    #[non_exhaustive]
    Unnamed {
        /// Why.
        reason: UnboundReason,
    },
}

/// The name a slot is bound as.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundAs {
    /// `module!export` by the loader's address.
    pub loader_name: String,
    /// The name a shim was found under, which may be the import
    /// directory's name; `None` when no shim models the slot.
    pub shim_found_under: Option<String>,
}

/// Where a slot's name comes from.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeNameSource {
    /// The import directory: a disk image, or an unresolved delay slot.
    ImportDirectory,
    /// The export of a snapshot module at the slot's address (a dump).
    #[non_exhaustive]
    LoaderExport {
        /// The exporting module.
        module: String,
        /// The export's RVA in it.
        export_rva: u32,
        /// Own-IAT `jmp` stubs followed to reach it.
        stub_hops: u8,
    },
}

/// Why a dump slot has no name.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnboundReason {
    /// The target lies in no snapshot module.
    OutsideModules,
    /// The target lies in a module at no export, and is no own-IAT stub.
    NotAnExport,
    /// An export that jumps out of its module, a stub chain that lands
    /// nowhere, or one past `PROBE_MAX_FORWARD_HOPS`.
    ExportRedirected,
    /// The target module's headers, exports or IAT were unreadable.
    Unreadable,
}

/// Whether the loader's name and the import directory's agree.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameAgreement {
    /// The directory's name is one of the export's names, or reaches one in
    /// at most four forwarder or stub steps.
    Agree,
    /// It does not; the loader's name is kept.
    Disagree,
}

// --- options and input -----------------------------------------------------

/// The probe's options: owned, `Send + Sync`, built once per session.
#[non_exhaustive]
#[derive(Clone, Default)]
pub struct ProbeOptions {
    /// Read by the probe door.
    cancel: Option<CancelProbe>,
    /// Read by the x86 pop derivation (slice S4).
    disk_images: Option<DiskImageOptions>,
}

impl ProbeOptions {
    /// The caller's cancel probe.
    #[cfg_attr(
        not(feature = "emulate"),
        expect(dead_code, reason = "read by the emulate feature's doors")
    )]
    pub(crate) fn cancel(&self) -> Option<&CancelProbe> {
        self.cancel.as_ref()
    }

    /// No cancel, no disk images.
    pub fn new() -> Self {
        ProbeOptions::default()
    }

    /// Asked between pieces of work; `true` cancels the probe, which then
    /// answers [`ProbeRefusal::Cancelled`], never a partial report.
    pub fn with_cancel(mut self, cancel: CancelProbe) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Where an x86 pop derivation on a disk image may read the target
    /// DLLs from. Without it, the probe reads no file the caller did not
    /// name, and a disk image's derived pop is unknown. Environment construction
    /// sets the default; a probe-door option overrides it for that run only.
    pub fn with_disk_images(mut self, disk_images: DiskImageOptions) -> Self {
        self.disk_images = Some(disk_images);
        self
    }
}

/// What to probe, and how.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ProbeInput<'a> {
    /// The function's first instruction.
    pub entry_va: u64,
    /// The calling convention the arguments are laid by.
    pub abi: ProbeAbi,
    /// The arguments in declaration order.
    pub args: Vec<ProbeArg>,
    /// The entry values of every register and stack slot that is no
    /// argument.
    pub sentinels: ProbeSentinels,
    /// The run's bounds.
    pub limits: ProbeLimits,
    /// What a call to an import with no model does.
    pub unmodelled: UnmodelledPolicy,
    /// The image's CRT helpers (R22), computed once per image by the caller.
    pub crt_helpers: Option<&'a CrtHelpers>,
    /// x86: the stack pop per import the caller knows; overrides the pop
    /// rdex derives.
    pub import_pops: Option<&'a ImportPops>,
    /// The run's id; `None` derives one from the image and the input.
    pub run_id: Option<String>,
}

impl<'a> ProbeInput<'a> {
    /// A probe of the function at `entry_va` under `abi`, with no arguments,
    /// the default sentinels and limits, and [`UnmodelledPolicy::Stop`].
    pub fn new(entry_va: u64, abi: ProbeAbi) -> Self {
        ProbeInput {
            entry_va,
            abi,
            args: Vec::new(),
            sentinels: ProbeSentinels::default(),
            limits: ProbeLimits::default(),
            unmodelled: UnmodelledPolicy::Stop,
            crt_helpers: None,
            import_pops: None,
            run_id: None,
        }
    }

    /// The arguments, in declaration order.
    pub fn with_args(mut self, args: Vec<ProbeArg>) -> Self {
        self.args = args;
        self
    }

    /// The entry values of every non-argument register and slot.
    pub fn with_sentinels(mut self, sentinels: ProbeSentinels) -> Self {
        self.sentinels = sentinels;
        self
    }

    /// The run's bounds.
    pub fn with_limits(mut self, limits: ProbeLimits) -> Self {
        self.limits = limits;
        self
    }

    /// What a call to an import with no model does.
    pub fn with_unmodelled(mut self, unmodelled: UnmodelledPolicy) -> Self {
        self.unmodelled = unmodelled;
        self
    }

    /// The image's CRT helpers (R22).
    pub fn with_crt_helpers(mut self, crt_helpers: &'a CrtHelpers) -> Self {
        self.crt_helpers = Some(crt_helpers);
        self
    }

    /// x86: the stack pops the caller knows.
    pub fn with_import_pops(mut self, import_pops: &'a ImportPops) -> Self {
        self.import_pops = Some(import_pops);
        self
    }

    /// The run's id, instead of the derived one.
    pub fn with_run_id(mut self, run_id: impl Into<String>) -> Self {
        self.run_id = Some(run_id.into());
        self
    }
}

/// A calling convention.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeAbi {
    /// x64 Windows.
    Win64,
    /// x86 `__cdecl`: the caller pops.
    Cdecl,
    /// x86 `__stdcall`: the callee pops with `ret N`.
    Stdcall,
    /// x86 `__fastcall`: two slots in ECX and EDX, the callee pops the rest.
    Fastcall,
    /// x86 `__thiscall`: slot 0 in ECX, the callee pops the rest.
    Thiscall,
}

/// One argument.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeArg {
    /// One register or stack slot.
    Int(u64),
    /// x86: two slots, low half first (an `__int64`, or a `double`'s bits).
    Int64Pair(u64),
    /// The sentinel value in this argument's position.
    Sentinel,
    /// A `float`'s bits, in an XMM register or a stack slot.
    Float(u32),
    /// A `double`'s bits: in an XMM register or a stack slot, two slots at x86.
    Double(u64),
}

/// The entry values of every non-argument register and stack slot.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeSentinels {
    /// Scratch pointers (the default) or plain values.
    pub kind: SentinelKind,
    /// The GPR values under [`SentinelKind::Plain`], by register number.
    pub plain_gpr: Vec<(u8, u64)>,
    /// One pattern per XMM register, both kinds.
    pub xmm: Vec<(u8, u128)>,
    /// Sentinel words above the argument area; at most
    /// `PROBE_MAX_STACK_WORDS`.
    pub stack_words: u16,
}

/// The entry slots, by index: GPR `n` is slot `n` (0..16), stack word `k`
/// is [`STACK_SLOT_BASE`]` + k`, argument slot `j` is
/// [`ARG_SLOT_BASE`]` + j`, and (plain values only) x64 home word `h` is
/// [`HOME_SLOT_BASE`]` + h`.
pub const STACK_SLOT_BASE: u8 = 16;
/// The first argument slot's index; see [`STACK_SLOT_BASE`].
pub const ARG_SLOT_BASE: u8 = 80;
/// The first x64 home-area word's index; see [`STACK_SLOT_BASE`].
pub const HOME_SLOT_BASE: u8 = 112;
/// How many slots have a scratch page in the probe arena: 16 GPRs, 64 stack
/// words and 32 argument slots. The home area has none (task R21 S1: the
/// design names no value for it; it takes its plain value under both kinds).
pub const SCRATCH_SLOTS: u8 = 112;

/// The plain sentinel of slot `n` at 64 bits: R22's
/// `0x5EED_0000_5EED_0000 | n << 8`. The x86 value is its low 32 bits,
/// `0x5EED_0000 | n << 8`. Every slot index is below 256, so the values are
/// pairwise distinct at both widths (the design's M-4).
pub const fn plain_sentinel(n: u8) -> u64 {
    0x5EED_0000_5EED_0000 | (n as u64) << 8
}

/// The literal pattern of XMM register `k`, both sentinel kinds: four
/// `0x5EED_0000` lanes, the register's number `0x10 + k` in the second
/// byte of the low and of the third lane.
pub const fn xmm_sentinel(k: u8) -> u128 {
    let n = (0x10 + k as u128) << 8;
    0x5EED_0000_5EED_0000_5EED_0000_5EED_0000 | n | n << 64
}

/// The scratch pointer of slot `i`: the middle of its own zeroed 4 KiB page
/// of the probe arena, each slot page followed by an unmapped guard page
/// (the design's R3-3).
pub const fn scratch_pointer(arena_base: u64, i: u8) -> u64 {
    arena_base + (i as u64) * 0x2000 + 0x800
}

impl Default for ProbeSentinels {
    /// [`SentinelKind::ScratchPointers`], the 16 plain GPR values of
    /// [`plain_sentinel`], the 16 XMM patterns of [`xmm_sentinel`], and 8
    /// stack words. Hand-written: a derived default would give empty tables.
    fn default() -> Self {
        ProbeSentinels {
            kind: SentinelKind::ScratchPointers,
            plain_gpr: (0..16).map(|n| (n, plain_sentinel(n))).collect(),
            xmm: (0..16).map(|k| (k, xmm_sentinel(k))).collect(),
            stack_words: 8,
        }
    }
}

/// What a sentinel register or slot holds at entry.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentinelKind {
    /// A pointer into the middle of the slot's own zeroed 4 KiB page of the
    /// probe arena, an unmapped guard page after it.
    ScratchPointers,
    /// A literal value that is no mapped address.
    Plain,
}

/// The run's bounds. Each has a ceiling in `rdex::limits`; a value above it
/// is refused before any run.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeLimits {
    /// Instructions; `PROBE_MAX_STEPS` by default.
    pub max_steps: u64,
    /// Bytes written; `PROBE_MAX_BYTES_WRITTEN` by default.
    pub max_bytes_written: u64,
    /// Data reads and writes, one per element of a REP form;
    /// `PROBE_MAX_ACCESSES` by default. Bulk shim byte accesses and virtual
    /// memory page visits also spend this bound.
    pub max_accesses: u64,
    /// Write ranges listed; `PROBE_MAX_WRITES_RECORDED` by default.
    pub max_writes_recorded: usize,
    /// Import calls and handler calls listed in their respective logs; `PROBE_MAX_CALLS_RECORDED` by default.
    pub max_calls_recorded: usize,
}

impl Default for ProbeLimits {
    fn default() -> Self {
        ProbeLimits {
            max_steps: PROBE_MAX_STEPS,
            max_bytes_written: PROBE_MAX_BYTES_WRITTEN,
            max_accesses: PROBE_MAX_ACCESSES,
            max_writes_recorded: PROBE_MAX_WRITES_RECORDED,
            max_calls_recorded: PROBE_MAX_CALLS_RECORDED,
        }
    }
}

/// What a call to an import with no model does.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnmodelledPolicy {
    /// The run ends there, naming the import (the default).
    #[default]
    Stop,
    /// The call returns a declared placeholder and the run goes on; every
    /// fact after it is `Candidate`.
    ContinueUnchecked,
}

/// x86: the stack pop of each import the caller knows, keyed by
/// `library!name` (the library lower case, without `.dll`), or `!name` for
/// a slot `GetProcAddress` declares.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportPops {
    pops: BTreeMap<String, u32>,
}

impl ImportPops {
    /// No entries.
    pub fn new() -> Self {
        ImportPops::default()
    }

    /// `key` pops `pop` bytes beyond its return address.
    pub fn with(mut self, key: &str, pop: u32) -> Self {
        self.pops.insert(key.to_string(), pop);
        self
    }

    /// The pop the caller gave for `key`.
    pub fn get(&self, key: &str) -> Option<u32> {
        self.pops.get(key).copied()
    }
}

// --- the report ------------------------------------------------------------

/// What one run did.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    /// How the run ended.
    pub ending: ProbeEnding,
    /// What each register held at entry.
    pub regs_entry: RegisterFile,
    /// What each sentinel stack word held at entry.
    pub stack_entry: Vec<u64>,
    /// The registers the instant the run ended.
    pub regs_after: RegisterFile,
    /// What each register's value at the end rests on.
    pub reg_provenance: RegisterProvenance,
    /// The stack pointer after the run less the one at entry (which points
    /// at the return address); only when the run returned.
    pub sp_after_minus_entry: Option<i64>,
    /// The calls the run made, in order, capped.
    pub calls: Vec<ProbeCall>,
    /// Number of dispatcher calls into guest handlers, including handlers
    /// that call no imports. Reset for each probe.
    pub guest_handler_dispatches: u64,
    /// Dispatcher guest calls with their registration metadata and outcomes.
    pub handler_runs: Vec<crate::winapi::ProbeHandlerRun>,
    /// Additional handler calls omitted from the bounded trace.
    pub handler_runs_truncated: u64,
    /// Calls past the cap.
    pub calls_truncated: u64,
    /// Every import the run called, in the order of its first call, with
    /// exact counts whatever the cap on `calls`. Their `calls` add up to
    /// `calls.len() + calls_truncated`.
    pub imports: Vec<ImportCalls>,
    /// Steps at an API trampoline: one for each API call, and one for each
    /// return from a call-back the simulated world made into the guest.
    /// `steps - api_steps` are the guest's own instructions.
    pub api_steps: u64,
    /// Guest instruction writes, coalesced, capped, sorted by start address.
    /// Shim bulk writes spend the work budgets but are not logged here.
    pub writes: Vec<WriteRange>,
    /// Write ranges past the cap.
    pub writes_truncated: u64,
    /// Instructions executed.
    pub steps: u64,
    /// Completed guest-store and metered bulk-shim bytes; shim bytes are not
    /// included in the instruction write log. Committing zeroed pages does
    /// not count: page commits spend the access budget only.
    pub bytes_written: u64,
    /// Data reads and writes seen.
    pub accesses: u64,
    /// The step of the first call continued with a placeholder.
    pub unchecked_from_step: Option<u64>,
    /// The offset applied to the default plain sentinels; 0 when none.
    pub sentinel_base: u64,
    /// The offset applied to the poison range; 0 when none.
    pub poison_base: u64,
    /// The run's id.
    pub run_id: String,
    /// What was found along the way (`PE0336`..`PE0349`).
    pub findings: Diagnostics,
}

impl ProbeReport {
    /// Evidence tier of this ending: a placeholder makes it Candidate.
    pub fn ending_tier(&self) -> Tier {
        if self.unchecked_from_step.is_some() {
            Tier::Candidate
        } else {
            Tier::Observed {
                evidence: crate::evidence::ObservedEvidence::Emulation {
                    run_id: self.run_id.clone(),
                },
            }
        }
    }
    /// Evidence tier of the reported SP delta, when the function returned.
    pub fn sp_after_minus_entry_tier(&self) -> Option<Tier> {
        self.sp_after_minus_entry.map(|_| self.ending_tier())
    }
    /// Evidence tier of a GPR by its number (`rax` 0, `rbx` 3, etc.).
    /// `Run` is Observed only when no unchecked call occurred; otherwise it
    /// is Candidate, including values computed from a placeholder. Shim
    /// answers and poison have no evidence tier; invalid numbers return None.
    pub fn register_tier(&self, reg: u8) -> Option<Tier> {
        match self.reg_provenance.gpr.get(usize::from(reg))? {
            Provenance::Run => Some(self.ending_tier()),
            Provenance::Placeholder { .. } => Some(Tier::Candidate),
            Provenance::CrtContract { tier, .. } => Some(if self.unchecked_from_step.is_some() {
                Tier::Candidate
            } else {
                tier.clone()
            }),
            Provenance::ShimReturn { .. } | Provenance::Poisoned { .. } => None,
        }
    }
    /// The consumer's `sp_delta`: bytes the callee popped beyond its return
    /// address. `ret` gives 0, an x86 `ret 12` gives 12, a Win64 `ret` 0.
    /// `None` when the run did not return.
    pub fn callee_pop(&self) -> Option<i64> {
        let width = match self.regs_after.width {
            AddressWidth::Bits32 => 4,
            AddressWidth::Bits64 => 8,
        };
        self.sp_after_minus_entry
            .map(|delta| delta.wrapping_sub(width))
    }
}

/// The integer and XMM registers, at the image's width.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterFile {
    /// The image's width: 8 GPRs and XMM0..7 at 32 bits, 16 of each at 64.
    pub width: AddressWidth,
    /// The GPRs by number (`rax` 0, `rcx` 1, `rdx` 2, `rbx` 3, `rsp` 4, …).
    pub gpr: Vec<u64>,
    /// The XMM registers by number.
    pub xmm: Vec<u128>,
    /// RFLAGS.
    pub rflags: u64,
}

/// What each register's value at the end rests on.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterProvenance {
    /// Per GPR, by number.
    pub gpr: Vec<Provenance>,
    /// Per XMM register, by number.
    pub xmm: Vec<Provenance>,
}

/// What one register's value rests on. `Run` after an unchecked call is Candidate.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provenance {
    /// The image's bytes and remu64's semantics.
    Run,
    /// A shim's answer (or a bit-equal copy of it).
    #[non_exhaustive]
    ShimReturn {
        /// The call's index.
        call: u64,
    },
    /// A placeholder a `ContinueUnchecked` call returned.
    #[non_exhaustive]
    Placeholder {
        /// The call's index.
        call: u64,
    },
    /// The poison a call wrote into a register it may clobber, unchanged.
    #[non_exhaustive]
    Poisoned {
        /// The call's index.
        call: u64,
    },
    /// A value an R22 contract set.
    #[non_exhaustive]
    CrtContract {
        /// The call's index.
        call: u64,
        /// The contract's tier.
        tier: Tier,
    },
}

/// One call the run made through a trampoline.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCall {
    /// The ordinal of the trampoline hit in the run, from 0.
    pub index: u64,
    /// The transferring `call` or `jmp`.
    pub call_site: u64,
    /// `None` for a tail `jmp`.
    pub return_address: Option<u64>,
    /// Every library the name was imported from.
    pub libraries: Vec<String>,
    /// The import's name.
    pub name: String,
    /// What answered the call.
    pub modelled: CallModel,
    /// RAX/EAX as the shim or contract left it.
    pub returned: Option<u64>,
    /// A reentrant shim resumed a restored context instead of returning.
    pub resumed: bool,
    /// The slot the call went through, when it was a bound slot.
    pub iat_va: Option<u64>,
    /// x86, a continued call: the pop used and where it came from.
    pub callee_pop_used: Option<(u64, PopSource)>,
    /// The step of the call.
    pub step: u64,
    /// Made after the first placeholder.
    pub after_unchecked: bool,
}

/// The calls one import got in a run, counted whether the run's call list
/// kept them or its cap cut them off.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportCalls {
    /// The name, as [`ProbeCall::name`] gives it: the API's name; for an import
    /// by ordinal whose name rdex does not know, the library as the file names
    /// it, `#`, and the ordinal in decimal (`WS2_32.dll#115`); empty for a
    /// dump's import with no name.
    pub name: String,
    /// Every library the name was imported from, as [`ProbeCall::libraries`].
    pub libraries: Vec<String>,
    /// Its trampoline: two imports of one name from two places are two entries.
    pub trampoline: u64,
    /// Calls in all.
    pub calls: u64,
    /// The instruction that made the first call (for a call the exception
    /// dispatcher made, the faulting instruction, as [`ProbeCall::call_site`]),
    /// and that call's step.
    pub first: Option<(u64, u64)>,
    /// The calls by what answered them.
    pub answered: CallsByModel,
}

/// Calls counted by what answered them, one count per [`CallModel`] kind.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CallsByModel {
    /// [`CallModel::Shim`].
    pub shim: u64,
    /// [`CallModel::World`].
    pub world: u64,
    /// [`CallModel::Dispatcher`].
    pub dispatcher: u64,
    /// [`CallModel::CrtContract`].
    pub crt_contract: u64,
    /// [`CallModel::Unchecked`].
    pub unchecked: u64,
    /// [`CallModel::Unmodelled`].
    pub unmodelled: u64,
}

impl CallsByModel {
    /// Count one call answered by `model`.
    #[cfg_attr(
        not(feature = "emulate"),
        expect(dead_code, reason = "counted by the probe run, built with emulate")
    )]
    pub(crate) fn add(&mut self, model: &CallModel) {
        let count = match model {
            CallModel::Shim => &mut self.shim,
            CallModel::World => &mut self.world,
            CallModel::Dispatcher => &mut self.dispatcher,
            CallModel::CrtContract { .. } => &mut self.crt_contract,
            CallModel::Unchecked { .. } => &mut self.unchecked,
            CallModel::Unmodelled => &mut self.unmodelled,
        };
        *count += 1;
    }
}

/// What answered a call.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallModel {
    /// A shim.
    Shim,
    /// No model answered the call; the run stopped.
    Unmodelled,
    /// An R22 CRT helper contract, applied at the import's trampoline.
    #[non_exhaustive]
    CrtContract {
        /// The helper's role.
        kind: CrtHelperKind,
        /// The contract's tier.
        tier: Tier,
    },
    /// No model: a placeholder, under `ContinueUnchecked`.
    #[non_exhaustive]
    Unchecked {
        /// The value returned in RAX/EAX.
        placeholder: u64,
    },
    /// A reentrant shim the exception dispatcher ran.
    Dispatcher,
    /// A shim whose answer rests on the simulated world of `rdex::emulate`.
    World,
}

/// Where an x86 continued call's pop came from.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PopSource {
    /// The caller's `import_pops`.
    Caller,
    /// The export's own code, by a bounded decode (tier `Inferred`).
    #[non_exhaustive]
    DerivedFromExport {
        /// The exporting module.
        module: String,
        /// The export's RVA.
        rva: u32,
        /// The file the bytes came from, on a disk image; `None` on a dump.
        file: Option<FileIdentity>,
        /// Own-IAT stubs followed to reach the body.
        stub_hops: u8,
    },
}

/// Which bytes a derived pop was read from.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileIdentity {
    /// The file's path, as the caller's disk-image options found it.
    pub path: PathBuf,
    /// Its `RSDS` key, or its SHA-256 when it has none.
    pub key: FileKey,
}

/// A file's identity.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileKey {
    /// The CodeView `RSDS` GUID and age.
    #[non_exhaustive]
    Rsds {
        /// The GUID's bytes.
        guid: [u8; 16],
        /// The age.
        age: u32,
    },
    /// The file's SHA-256.
    Sha256([u8; 32]),
}

/// One coalesced range the guest wrote.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRange {
    /// First byte.
    pub start: u64,
    /// One past the last byte.
    pub end: u64,
    /// Where it lies.
    pub region: WriteRegion,
    /// The step of the first write in it.
    pub first_step: u64,
    /// Written after the first placeholder.
    pub after_unchecked: bool,
}

/// Where a write lies.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteRegion {
    /// Below the stack pointer at entry.
    OwnFrame,
    /// At or above it: the return address, the x64 home area, the stack
    /// arguments.
    ArgumentArea,
    /// In the image.
    #[non_exhaustive]
    Image {
        /// The RVA of the first byte.
        rva: u32,
    },
    /// In the heap.
    Heap,
    /// In the TEB.
    Teb,
    /// In the PEB.
    Peb,
    /// Through an entry scratch pointer, in the probe arena.
    #[non_exhaustive]
    Scratch {
        /// The slot the page belongs to.
        slot: u16,
    },
    /// In a buffer argument of `rdex::emulate`.
    #[non_exhaustive]
    Buffer {
        /// Its place among the buffer arguments.
        index: u16,
    },
    /// Anywhere else.
    Other,
}

/// How a run ended.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeEnding {
    /// The function returned to the probe's sentinel.
    Returned,
    /// The program ended itself. Only with a world of `rdex::emulate`.
    #[non_exhaustive]
    Exited {
        /// Its exit code.
        code: u32,
    },
    /// At an import with no model (`PE0336`).
    #[non_exhaustive]
    StoppedAtUnmodelledImport {
        /// Every candidate library.
        libraries: Vec<String>,
        /// The import's name.
        name: String,
        /// The transferring instruction, or the dispatched record's
        /// address when the dispatcher itself made the call.
        call_site: u64,
        /// The call was made inside a run the exception dispatcher started.
        by_dispatcher: bool,
    },
    /// At a dump IAT slot with no name (`PE0347`).
    #[non_exhaustive]
    StoppedAtUnboundSlot {
        /// The slot.
        iat_va: u64,
        /// Its value in the dump.
        original_target: u64,
        /// Why it has no name.
        reason: UnboundReason,
        /// The transferring instruction.
        call_site: u64,
    },
    /// A CRT stack allocation underflowed the guest address space.
    #[non_exhaustive]
    StackOutOfRange {
        /// The helper entry instruction.
        at: u64,
        /// Stack pointer at helper entry.
        entry_sp: u64,
        /// Requested allocation size.
        requested: u64,
    },
    /// An access to an unmapped address.
    #[non_exhaustive]
    UnmappedAccess {
        /// The address accessed.
        address: u64,
        /// The instruction.
        at: u64,
        /// Read, write or fetch.
        kind: AccessKind,
    },
    /// The instruction budget (`PE0337`): no verdict on the function.
    #[non_exhaustive]
    StepLimit {
        /// Instructions executed.
        steps: u64,
    },
    /// Before the instruction that a call of `rdex::emulate` was to stop at.
    #[non_exhaustive]
    ReachedAddress {
        /// The instruction.
        at: u64,
    },
    /// Before an instruction that the run itself wrote. Only for a call of
    /// `rdex::emulate` that asks for it.
    #[non_exhaustive]
    WrittenCode {
        /// The instruction.
        at: u64,
    },
    /// A work bound (`PE0344`): no verdict on the function.
    #[non_exhaustive]
    WorkLimit {
        /// Which bound.
        bound: WorkBound,
        /// That bound's counter when it stopped the run.
        count: u64,
        /// The instruction.
        at: u64,
    },
    /// The environment's cumulative engine budget stopped the run. This is
    /// not a guest exception or a function return.
    ///
    /// For [`BudgetResource::WallTime`](crate::BudgetResource::WallTime), the
    /// engine reads the clock once a step, just before the instruction runs and
    /// after the probe has counted it. So the instruction at `at` is in the
    /// step count, and it did not run. An exhausted instruction budget stops
    /// before the step is counted.
    #[non_exhaustive]
    BudgetExhausted {
        /// The guest instruction pointer when the engine stopped.
        at: u64,
        /// The resource that refused further work.
        resource: crate::BudgetResource,
        /// The configured ceiling, in the resource's units.
        limit: u64,
        /// Observed usage when the engine stopped, in the same units.
        spent: u64,
    },
    /// `int 29h`, or a stepped-over cookie check's mismatch.
    #[non_exhaustive]
    FastFail {
        /// The fail-fast code.
        code: u64,
        /// The instruction.
        at: u64,
    },
    /// An exception nothing in the guest handled.
    #[non_exhaustive]
    GuestException {
        /// The exception code.
        code: u32,
        /// Where it was raised.
        at: u64,
        /// Guest-call depth (zero for the probed function).
        depth: usize,
    },
    /// The environment was asked for what it does not model (`PE0345`).
    #[non_exhaustive]
    EnvironmentRefused {
        /// The instruction.
        at: u64,
        /// What was asked.
        what: EnvironmentRefusal,
    },
    /// A shim cannot model this input (`PE0349`).
    #[non_exhaustive]
    ShimRefused {
        /// The transferring guest instruction.
        at: u64,
        /// The invoked API.
        api: String,
        /// The structured refusal from the shim.
        reason: crate::winapi::ShimRefusalReason,
    },
    /// A decoded instruction cannot execute: missing implementation or a refused far transfer.
    #[non_exhaustive]
    UnsupportedInstruction {
        /// The typed engine limitation.
        kind: crate::winapi::UnsupportedInstructionKind,
        /// The guest instruction.
        at: u64,
        /// The engine's instruction description.
        mnemonic: String,
    },
    /// An engine error none of the endings above names (`PE0343`).
    #[non_exhaustive]
    EngineStopped {
        /// The instruction.
        at: u64,
        /// The engine's account.
        reason: EngineStopReason,
    },
}

/// Which work bound stopped a run.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkBound {
    /// `max_bytes_written`.
    BytesWritten,
    /// `max_accesses`.
    Accesses,
}

/// What the environment was asked for and does not model.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvironmentRefusal {
    /// A synthetic PEB field with no model.
    #[non_exhaustive]
    PebField {
        /// The field.
        field: String,
    },
    /// A service identifier with a nonzero high half (no lookup is attempted).
    #[non_exhaustive]
    InvalidSyscallNumber {
        /// The full refused identifier.
        number: u64,
    },
    /// A system call with no binding.
    #[non_exhaustive]
    UnboundSyscall {
        /// The service number.
        number: u32,
    },
}

/// An engine error none of the typed endings names.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineStopReason {
    /// Structured source of the remaining error (not a new ending).
    pub kind: EngineStopKind,
    /// The engine's message.
    pub message: String,
}

/// Structured source of an error still counted in the engine-stop cap.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineStopKind {
    /// A consumer hook failed.
    Hook,
    /// The engine rejected a memory-management argument.
    InvalidArgument,
    /// Hardware would fault, but this path did not deliver a guest exception.
    FaultsInUserMode,
    /// The engine stopped without reaching the return sentinel.
    StoppedBeforeReturn,
    /// An engine error outside the categories above.
    Other,
}

/// Why no run was made. Never a partial report.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeRefusal {
    /// The caller's cancel answered `true`.
    Cancelled,
    /// The entry is not in an executable section of the image.
    #[non_exhaustive]
    EntryNotExecutable {
        /// The entry.
        va: u64,
    },
    /// `Win64` on an x86 image, or a 32-bit convention on x64.
    #[non_exhaustive]
    AbiNotForWidth {
        /// The convention asked.
        abi: ProbeAbi,
        /// The image's width.
        width: AddressWidth,
    },
    /// More argument slots than `PROBE_MAX_ARG_SLOTS`.
    #[non_exhaustive]
    TooManyArguments {
        /// The slots asked.
        slots: usize,
        /// The most allowed.
        max: usize,
    },
    /// A starting register the guest has not, or the stack pointer.
    #[non_exhaustive]
    RegisterNotSettable {
        /// The register's number.
        register: u8,
    },
    /// A limit above its ceiling.
    #[non_exhaustive]
    LimitAboveCeiling {
        /// Which limit.
        limit: ProbeLimitName,
        /// The value asked.
        value: u64,
        /// Its ceiling.
        ceiling: u64,
    },
    /// The environment cannot be built or used.
    EnvironmentNotReady(EnvironmentCause),
    /// The call cannot start from the saved state it names.
    #[non_exhaustive]
    StateNotUsable {
        /// Why.
        reason: &'static str,
    },
    /// The environment's budget refused call preparation, before any guest
    /// instruction of this call. No run report or function result exists.
    #[non_exhaustive]
    BudgetExhausted {
        /// The preparation operation that was refused.
        operation: &'static str,
        /// The resource that refused further work.
        resource: crate::BudgetResource,
        /// The configured ceiling, in the resource's units.
        limit: u64,
        /// Observed usage at refusal, in the same units.
        spent: u64,
    },
    /// This input's frame or sentinel words could not be laid out. The
    /// reusable environment itself is still valid.
    #[non_exhaustive]
    FrameSetup {
        /// What failed while setting up this probe.
        message: String,
    },
}

/// A caller-set limit, by name.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeLimitName {
    /// `max_steps`.
    MaxSteps,
    /// `max_bytes_written`.
    MaxBytesWritten,
    /// `max_accesses`.
    MaxAccesses,
    /// `max_writes_recorded`.
    MaxWritesRecorded,
    /// `max_calls_recorded`.
    MaxCallsRecorded,
    /// `ProbeSentinels::stack_words` (ceiling `PROBE_MAX_STACK_WORDS`).
    StackWords,
    /// `EmulateLimits::max_commit`.
    MaxCommit,
    /// `EmulateLimits::max_returned`.
    MaxReturned,
    /// The buffer arguments' bytes (ceiling: the call's `max_returned`).
    BufferBytes,
    /// The bytes whose origin is asked for (ceiling `EMULATE_MAX_ORIGIN`).
    OriginBytes,
}

/// Why the environment is not ready.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvironmentCause {
    /// The image's width is not the guest's.
    WidthMismatch,
    /// No offset clears the plain sentinels of every mapped address.
    SentinelsMapped,
    /// No offset clears the poison range of every mapped address.
    PoisonMapped,
    /// The cumulative budget refused an operation during environment build;
    /// no guest call took place.
    #[non_exhaustive]
    BudgetExhausted {
        /// The construction operation that was refused.
        operation: &'static str,
        /// The resource that refused further work.
        resource: crate::BudgetResource,
        /// The configured ceiling, in the resource's units.
        limit: u64,
        /// Observed usage at refusal, in the same units.
        spent: u64,
    },
    /// The executor, the Windows environment, the binding or the arena
    /// could not be built.
    #[non_exhaustive]
    Build {
        /// What failed, as the layer below reported it.
        message: String,
    },
}
