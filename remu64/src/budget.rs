//! How much a run is allowed to spend, and of what.
//!
//! A [`Budget`] is a ceiling on four resources a guest can consume without
//! ever executing anything the engine would call wrong: instructions, wall
//! time, hook-serviced calls, and host memory. A guest that loops forever, or
//! that reserves a terabyte one page at a time, is not running an unsupported
//! instruction and is not faulting — it is simply not stopping, and nothing in
//! [`EmulatorError`](crate::EmulatorError) described that until
//! [`EmulatorError::BudgetExhausted`](crate::EmulatorError::BudgetExhausted).
//!
//! # What is enforced
//!
//! Pass [`Budget::instructions`] to
//! [`Engine::set_instruction_budget`](crate::Engine::set_instruction_budget)
//! to enforce deterministic retirement across starts, resumes and nested runs.
//! Pass [`Budget::calls`] to [`Engine::set_call_budget`](crate::Engine::set_call_budget)
//! to limit admissions to host services. [`Engine::set_wall_time_budget`](crate::Engine::set_wall_time_budget)
//! bounds cumulative time in runs. Host payload admission is supported by [`OwnedMemory`](crate::OwnedMemory) and [`CowMemory`](crate::CowMemory), not by every backing.
//!
//! # "Unlimited" is spelled `None`
//!
//! Every field of [`Budget`] is an [`Option`], and `None` means *no ceiling on
//! this resource*: today's behaviour, unchanged, for a run that can spend it
//! freely. [`Budget::default()`] is `None` in all four, so a default budget is
//! no budget — the value that changes nothing. There is deliberately no
//! sentinel: `Some(u64::MAX)` is a limit that happens to be enormous, `None` is
//! the absence of one. For instruction retirement, an
//! unset limit skips work that a huge one still does.
//!
//! # Where a budget lives
//!
//! On the engine, not on a run (design GU-5). Every `emu_start` and every
//! `emu_resume` on that engine draws from the same allowance, including each
//! restart inside an embedder's run loop and each nested run started from a
//! hook. The engine is the one object every nested run shares by construction,
//! so a nested start cannot quietly be handed a fresh allowance.

use std::fmt;
use std::time::Duration;

/// A ceiling on what one engine's runs may spend, with `None` meaning
/// unlimited in every field.
///
/// See the [module documentation](self) for what `None` means and why a budget
/// belongs to an engine rather than to a run. The engine limits are independent; host-byte enforcement also requires a capable backing.
///
/// # `Copy`, and why that is safe to offer here
///
/// `Budget` is [`Copy`], which is worth a word because one of its fields is a
/// [`Duration`] and the other three are integers. A `Duration` is two integers
/// — a `u64` of seconds and a `u32` of nanoseconds — rather than a handle to
/// anything, so it is itself `Copy`, and copying one is copying 16 bytes. The
/// whole struct is four `Option`s and 64 bytes on x86-64: no allocation, no
/// `Drop`, nothing shared. Making it `Copy` means a caller can hand the same
/// budget to two engines, or keep the value it passed to `set_budget`, without
/// a `clone()` that would only be ceremony.
///
/// The alternative worth naming, so the next reader does not have to re-argue
/// it: `Clone` alone would make every hand-off explicit and buy nothing, since
/// there is no resource whose duplication is worth noticing. Neither would
/// force a move and make `set_budget(b)` cost the caller its `b`, for a plain
/// configuration record. `Copy` is the shape the value already has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Budget {
    /// How many instructions may retire across every run on this engine.
    ///
    /// Counted after an instruction completes, so the instruction that reaches
    /// the limit has already had its effect. A repeated string instruction
    /// costs one *per iteration* rather than one for the whole repeat, which is
    /// the difference between a budget that sees a `rep lodsb` over a 48 GiB
    /// reservation and one that counts it as a single instruction.
    ///
    /// `None`: unlimited. Deterministic when set: the same guest from the same
    /// state stops at the same instruction on any host.
    ///
    /// Enforced by [`Engine::set_instruction_budget`](crate::Engine::set_instruction_budget).
    pub instructions: Option<u64>,
    /// How long every run on this engine may take, measured as wall-clock time
    /// on the host.
    ///
    /// **Not reproducible, and the refusal says so.** Two runs of the same
    /// guest from the same state can stop at different instructions, because
    /// this ceiling is a property of the machine remu64 is running on rather
    /// than of the guest. Prefer [`instructions`](Self::instructions) when the
    /// answer has to be the same twice; use this one as the backstop for
    /// guest work whose instruction cost cannot be predicted.
    ///
    /// Not the same thing as a per-call timeout: a timeout bounds one run, this
    /// bounds the sum of every run on this engine.
    ///
    /// `None`: unlimited, and the clock is never read.
    ///
    /// Enforced cooperatively by [`Engine::set_wall_time_budget`](crate::Engine::set_wall_time_budget).
    pub wall_time: Option<Duration>,
    /// How many hook-serviced calls the embedder may charge across every run on
    /// this engine.
    ///
    /// The engine does not decide what a "call" is: the embedder charges one
    /// when it services something on the guest's behalf. In `rdex` those are
    /// emulated API calls and syscalls. A guest that makes no progress but
    /// hammers one import is bounded by this and by nothing else, since it is
    /// spending the *host's* work rather than its own instructions.
    ///
    /// `None`: unlimited.
    ///
    /// The embedder calls [`Engine::charge_call`](crate::Engine::charge_call)
    /// before servicing a call. Admitted work is not refunded on error.
    pub calls: Option<u64>,
    /// How many bytes of **host** memory the guest's mappings may cost.
    ///
    /// Guest address space and host bytes are not the same quantity, and this
    /// is the second one: a guest reservation that is mapped but never written
    /// costs address space and, with demand-zero backing, no host bytes at all.
    /// This is what stops a guest from turning a `VirtualAlloc` loop into the
    /// host's out-of-memory killer, and address-space accounting is not its
    /// job.
    ///
    /// `None`: unlimited.
    ///
    /// Apply via [`Engine::set_host_byte_limit`](crate::Engine::set_host_byte_limit).
    /// The eager owned backing counts retained buffer capacities, including
    /// simultaneous payloads needed for a split. Metadata, allocator overhead
    /// and external bases are excluded; this is not process memory usage.
    /// A partial unmap may retain spare capacity to stay within the peak limit.
    /// A metered COW family counts each shared overlay buffer once, plus
    /// in-flight materialization and copy buffers; it excludes the external base.
    pub host_bytes: Option<u64>,
}

/// Which of a [`Budget`]'s four resources ran out.
///
/// Carried by
/// [`EmulatorError::BudgetExhausted`](crate::EmulatorError::BudgetExhausted) so
/// that a consumer can branch on *what* was exhausted without parsing the
/// message: "the guest ran too long" and "the guest asked for too much host
/// memory" are different findings and usually want different answers.
///
/// One variant per [`Budget`] field, in the same order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetResource {
    /// [`Budget::instructions`]. Counted in retired instructions.
    Instructions,
    /// [`Budget::wall_time`]. Counted in milliseconds, which is what
    /// [`unit`](Self::unit) reports and what the error's numbers are in.
    WallTime,
    /// [`Budget::calls`]. Counted in calls the embedder charged.
    Calls,
    /// [`Budget::host_bytes`]. Counted in host bytes.
    HostMemory,
}

impl BudgetResource {
    /// What the `limit` and `spent` numbers beside this resource are counted
    /// in, as a plural noun for a message: `"instructions"`, `"ms"`,
    /// `"calls"`, `"bytes"`.
    ///
    /// Public because the numbers in
    /// [`EmulatorError::BudgetExhausted`](crate::EmulatorError::BudgetExhausted)
    /// and in [`BudgetSpent`] are bare `u64`s, so a consumer that renders them
    /// itself needs the same answer the error's `Display` uses, and two
    /// independent tables of units would be one table too many. Wall time in
    /// particular is **milliseconds** in those `u64`s, not nanoseconds and not
    /// seconds, and this is where that is decided.
    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            BudgetResource::Instructions => "instructions",
            BudgetResource::WallTime => "ms",
            BudgetResource::Calls => "calls",
            BudgetResource::HostMemory => "bytes",
        }
    }
}

impl fmt::Display for BudgetResource {
    /// The resource's name as it reads in the middle of a sentence:
    /// `"instruction"`, `"wall time"`, `"call"`, `"host memory"`.
    ///
    /// Singular and adjectival, because every use so far is of the form "the
    /// *instruction* limit"; the plural that goes with a number is
    /// [`unit`](Self::unit).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BudgetResource::Instructions => "instruction",
            BudgetResource::WallTime => "wall time",
            BudgetResource::Calls => "call",
            BudgetResource::HostMemory => "host memory",
        })
    }
}

/// What an engine has spent so far, in the same four resources a [`Budget`]
/// bounds.
///
/// Plain counters rather than `Option`s: a run has always spent *some* amount
/// of each, even when nothing is limiting it, so there is no "unlimited" to
/// express here. [`BudgetSpent::default()`] is a run that has spent nothing.
///
/// This four-resource report is not produced by the engine yet. Use
/// [`Engine::instruction_budget`](crate::Engine::instruction_budget) for the
/// limit and actual retirement count of an explicitly configured epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct BudgetSpent {
    /// Instructions retired, against [`Budget::instructions`].
    pub instructions: u64,
    /// Wall-clock time spent in runs, against [`Budget::wall_time`]. A
    /// [`Duration`] here, where the error carries milliseconds, because this
    /// is a measurement rather than a message.
    pub wall_time: Duration,
    /// Calls the embedder charged, against [`Budget::calls`].
    pub calls: u64,
    /// Host bytes the guest's mappings cost, against [`Budget::host_bytes`].
    pub host_bytes: u64,
}
