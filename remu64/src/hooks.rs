//! Observing and steering a run.
//!
//! **Hooks here are a trait, not a registry of callbacks.** A consumer
//! implements [`HookManager`] once and passes it to
//! [`Engine::emu_start_with_hooks`](crate::Engine::emu_start_with_hooks); there
//! is no `hook_add`, no handle to remove, and no dispatch cost for the hooks a
//! consumer did not override, because every method has a default body that does
//! nothing. That is the deliberate departure from Unicorn's API, whose shape
//! this crate otherwise follows.
//!
//! [`HookManager`]'s own documentation is the contract — what each hook may
//! change, which of them can redirect RIP and which have their writes
//! discarded, and what `address`/`size` mean on a fault. Read it before
//! implementing one. The types in this module are the vocabulary it uses:
//! [`HookAction`] for the hooks that watch execution, [`FaultOutcome`] and
//! [`PortInOutcome`] for the five that are handed something that has gone
//! wrong, and [`CpuidOutcome`], [`TscOutcome`], [`DescriptorTableOutcome`],
//! [`SystemRegisterOutcome`] and [`XcrOutcome`] for the five that are merely
//! offered first refusal on an answer the engine already has. Those last five
//! are the *machine-identity* hooks; see
//! ["Answering for the whole machine"](HookManager#answering-for-the-whole-machine)
//! for what a caller has to supply to close every tell at once, and for why
//! this crate ships no preset that does it for them.

use crate::cpu::DescriptorTableRegister;
use crate::error::{AccessKind, Result};
use crate::memory::MemoryTrait;
use crate::{DEFAULT_PAGE_SIZE, Engine};

/// What an execution-watching hook decided about the instruction it was shown.
///
/// Returned by [`HookManager::on_pre_code`], [`HookManager::on_code`] and
/// [`HookManager::on_rep_iteration`].
/// The hooks that are handed a *failure* answer with [`FaultOutcome`] instead,
/// because declining a failure and halting on it are different intentions that
/// this three-way cannot express.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookAction {
    /// Continue normal execution
    Continue,
    /// Skip the current instruction (advance RIP but don't execute).
    ///
    /// Only [`HookManager::on_code`] may answer this. From
    /// [`on_pre_code`](HookManager::on_pre_code) nothing is decoded yet, so
    /// there is no length to advance by, and the engine raises
    /// [`EmulatorError::InvalidInstruction`](crate::EmulatorError::InvalidInstruction)
    /// rather than guess.
    Skip,
    /// Stop emulation immediately
    Stop,
}

/// What a hook that was handed a fault decided to do about it.
///
/// Returned by [`HookManager::on_mem_fault`], [`HookManager::on_prot_fault`],
/// [`HookManager::on_invalid`] and [`HookManager::on_port_out`];
/// [`HookManager::on_port_in`] answers with a [`PortInOutcome`] instead,
/// because its "handled" carries the value the port read produced.
///
/// The question is three-way, not two, because *declining* and *halting* are
/// different intentions and the engine cannot tell them apart from a bare
/// `false`. See ["Handled, declined, or
/// stop"](HookManager#handled-declined-or-stop) for the whole contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultOutcome {
    /// The hook dealt with the situation.
    ///
    /// For [`on_mem_fault`](HookManager::on_mem_fault) and
    /// [`on_prot_fault`](HookManager::on_prot_fault) this means **retry the
    /// faulting access**, which the engine does exactly once. For
    /// [`on_invalid`](HookManager::on_invalid) and
    /// [`on_port_out`](HookManager::on_port_out) it means **continue past the
    /// instruction**: the hook did the instruction's job itself and nothing is
    /// retried.
    Handled,
    /// The hook did not deal with it. The engine raises the original error,
    /// which propagates out of the run as `Err(..)`. This is the default for
    /// every one of these hooks, and it is exactly what happens with no hook
    /// installed at all.
    Declined,
    /// The hook did not deal with it and wants the run to end **cleanly**
    /// anyway: `Ok(())`, with the fault's own error discarded.
    ///
    /// Identical to [`Declined`](Self::Declined) in every other respect — no
    /// retry, the faulting operation does not complete — and it sets the stop
    /// flag, so [`Engine::stop_requested`] answers `true` afterwards.
    ///
    /// Choosing this is choosing to lose an accurate error, so record whatever
    /// the caller will need before returning it.
    Stop,
}

/// What [`HookManager::on_port_in`] decided about a port read.
///
/// The same three outcomes as [`FaultOutcome`], except that "handled" has to
/// carry the value the port produced — which is the whole point of the hook,
/// so it is named for the value rather than for the handling. The two arms
/// that produce no value keep the [`FaultOutcome`] names, so the three-way
/// shape reads the same across all five hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortInOutcome {
    /// The hook answered the read. `value` is written into AL/AX/EAX truncated
    /// to the operand size, and the run continues past the `IN`.
    Value(u64),
    /// The hook did not answer. The engine raises the same `FaultsInUserMode`
    /// it raises with no hook installed. The default.
    Declined,
    /// The hook did not answer and wants the run to end cleanly: `Ok(())`,
    /// with the `FaultsInUserMode` discarded. See [`FaultOutcome::Stop`].
    Stop,
}

/// The four registers `CPUID` writes: EAX, EBX, ECX, EDX.
///
/// The same shape is what [`Engine::cpuid_default`] returns and what
/// [`CpuidOutcome::Values`] carries, deliberately: "what the engine would have
/// said" and "what the hook says instead" are one type, so a hook that only
/// wants to change one bit can start from the default rather than re-derive
/// twelve leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CpuidResult {
    /// The value to leave in `EAX`.
    pub eax: u32,
    /// The value to leave in `EBX`.
    pub ebx: u32,
    /// The value to leave in `ECX`.
    pub ecx: u32,
    /// The value to leave in `EDX`.
    pub edx: u32,
}

/// What [`HookManager::on_cpuid`] decided about a `CPUID`.
///
/// Two arms, not the three of [`FaultOutcome`], and the missing one is a
/// decision rather than an omission. The three-way question exists where the
/// engine **cannot proceed** without the hook: declining raises a fault, and
/// "declined" and "declined, but end the run cleanly" are then different
/// intentions a bare `false` cannot express. `CPUID` always has an answer, so
/// declining costs nothing and discards no error — there is nothing for a
/// `Stop` arm to be the discarding of. A hook that wants the run to end still
/// calls [`Engine::emu_stop`], which every hook may do.
///
/// [`Engine::emu_stop`]: crate::Engine::emu_stop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuidOutcome {
    /// The hook answered. The four words are written to EAX/EBX/ECX/EDX by the
    /// engine's normal 32-bit register rules — which zero-extend into
    /// RAX/RBX/RCX/RDX in 64-bit mode, exactly as the engine's own answer does.
    Values(CpuidResult),
    /// The hook did not answer, and the engine answers as it would with no hook
    /// installed — [`Engine::cpuid_default`], bit for bit. The default.
    Declined,
}

/// Which time-stamp encoding is asking [`HookManager::on_rdtsc`].
///
/// `RDTSC` and `RDTSCP` are two encodings — `isa_surface.expected` carries a
/// row for each, in both bitnesses — but they read **one** counter and differ
/// only in that `RDTSCP` additionally reports `IA32_TSC_AUX` in ECX. One arm
/// with a discriminant is therefore the honest shape rather than two arms that
/// would have to be kept agreeing with each other: a hook modelling a clock
/// writes it once, and a hook that wants to answer the two differently still
/// can, because it is told which one it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TscRead {
    /// `RDTSC`. Writes EDX:EAX and nothing else.
    Rdtsc,
    /// `RDTSCP`. Writes EDX:EAX and, additionally, `IA32_TSC_AUX` into ECX.
    Rdtscp,
}

/// What [`HookManager::on_rdtsc`] decided about a `RDTSC`/`RDTSCP`.
///
/// Two arms for the same reason [`CpuidOutcome`] has two: reading the counter
/// cannot fail, so there is no error a third arm could discard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TscOutcome {
    /// The hook answered. `tsc` is the whole 64-bit counter and is split into
    /// EDX:EAX.
    ///
    /// `aux` is `IA32_TSC_AUX` and reaches ECX **only** for
    /// [`TscRead::Rdtscp`]. For [`TscRead::Rdtsc`] it is not read at all,
    /// because `RDTSC` does not write ECX on hardware and a hook must not be
    /// able to make it.
    ///
    /// Answering here does **not** advance the engine's own emulated counter:
    /// [`Engine::tsc_default`] is what advances it, and it is not called on
    /// this arm. A hook that answers every read therefore owns the clock
    /// outright rather than racing a second one running underneath it, and a
    /// hook that answers only some reads sees the engine's counter pick up
    /// exactly where the last declined read left it. Either is reachable, and a
    /// hook that wants the engine's next value as its starting point can call
    /// `engine.tsc_default()` itself.
    Value {
        /// The full 64-bit counter, split into EDX:EAX.
        tsc: u64,
        /// `IA32_TSC_AUX`, written to ECX for [`TscRead::Rdtscp`] only.
        aux: u32,
    },
    /// The hook did not answer. The engine reads and advances its own emulated
    /// counter ([`Engine::tsc_default`]) and `RDTSCP` reports the same `0` for
    /// `IA32_TSC_AUX` it always has — bit for bit what happens with no hook
    /// installed. The default.
    Declined,
}

/// Which descriptor-table register a `SGDT`/`SIDT` is being asked for.
///
/// One arm covers both encodings for the reason [`TscRead`] covers both
/// time-stamp encodings: the *answer* has one shape — a pseudo-descriptor, a
/// 16-bit limit and a base — and the two differ only in which register it is
/// read from. A hook modelling "where this machine's tables live" writes one
/// function and is told which table is being asked about, rather than two arms
/// that would have to be kept agreeing about the same fiction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DescriptorTable {
    /// The global descriptor table, read by `SGDT` from `CpuState::gdtr`.
    Gdt,
    /// The interrupt descriptor table, read by `SIDT` from `CpuState::idtr`.
    Idt,
}

/// What [`HookManager::on_descriptor_table_read`] decided about a `SGDT`/`SIDT`.
///
/// Two arms, on [`CpuidOutcome`]'s rule rather than [`FaultOutcome`]'s: the
/// engine always has a pseudo-descriptor to store, so declining raises nothing
/// and there is no error a third arm could be the discarding of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorTableOutcome {
    /// The hook answered. The limit and base are stored by the engine's normal
    /// `SGDT`/`SIDT` rules — 2 bytes of limit then the base, 8 bytes wide for
    /// the 64-bit forms and 4 for the 32-bit ones, with the 16-bit operand size
    /// storing only 24 bits of base as the SDM's pseudocode does. A hook
    /// supplies the register's contents, not the bytes written, so it cannot
    /// make an encoding store a width the architecture does not give it.
    Value(DescriptorTableRegister),
    /// The hook did not answer, and the engine stores its own `gdtr`/`idtr` —
    /// [`Engine::descriptor_table_default`], bit for bit, which is zeroed
    /// unless a consumer set it on [`CpuState`](crate::CpuState). The default.
    ///
    /// [`Engine::descriptor_table_default`]: crate::Engine::descriptor_table_default
    Declined,
}

/// Which single-word system register a `SLDT`/`SMSW` is being asked for.
///
/// Separate from [`DescriptorTable`] on the same rule that merged `SGDT` with
/// `SIDT`: an arm is one *question*, and its payload is the shape of the
/// answer. `LDTR` and `CR0` are both a scalar the instruction stores into an
/// `r/m` operand, so one arm serves them; a pseudo-descriptor is not, and
/// folding the two together would hang a limit field on `CR0` that nothing
/// could read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SystemRegister {
    /// The local descriptor table selector, read by `SLDT` from
    /// `CpuState::ldtr`. **16 bits wide**, and the engine masks any answer to
    /// that before storing it — `SLDT r32`/`r64` zero-extends a selector on
    /// hardware, so a hook must not be able to make the register wider than it
    /// is.
    Ldtr,
    /// Control register 0, read by `SMSW` from `CpuState::cr0`. The full 64-bit
    /// register: `SMSW` to memory stores its low 16 bits and `SMSW` to a
    /// register stores it across the whole operand size, and that choice stays
    /// the engine's.
    Cr0,
}

/// What [`HookManager::on_system_register_read`] decided about a `SLDT`/`SMSW`.
///
/// Two arms, for [`DescriptorTableOutcome`]'s reason: the engine always has a
/// value and declining raises nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemRegisterOutcome {
    /// The hook answered. The value is the *register's* contents; the engine
    /// then applies the storing instruction's own width rules to it — see
    /// [`SystemRegister::Ldtr`] for the one place that truncates.
    Value(u64),
    /// The hook did not answer, and the engine answers from its own state —
    /// [`Engine::system_register_default`], bit for bit. The default.
    ///
    /// [`Engine::system_register_default`]: crate::Engine::system_register_default
    Declined,
}

/// What [`HookManager::on_xgetbv`] decided about an `XGETBV`.
///
/// **Three arms, and this is the one of the machine-identity hooks where the
/// third is earned.** The rule is `on_port_in`'s, not `on_cpuid`'s: a third arm
/// exists exactly where *declining raises a fault*, so that "declined" and
/// "declined, and discard the error" are different intentions. `XGETBV` with
/// `ECX != 0` is such a case — the engine models one extended control register
/// and raises the `#GP` real hardware raises for any other index — so a hook
/// that wants such a probe to end the run cleanly needs somewhere to say it.
/// `CPUID` and `RDTSC` have no such index and therefore no third arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XcrOutcome {
    /// The hook answered. The 64-bit value is split into EDX:EAX exactly as
    /// the engine's own answer is, for **any** index — which is the point of
    /// being consulted before the index check.
    Value(u64),
    /// The hook did not answer. For `ECX = 0` the engine answers with its own
    /// `XCR0` ([`Engine::xcr_default`]); for any other index it raises the same
    /// `FaultsInUserMode` it raises with no hook installed. The default.
    ///
    /// [`Engine::xcr_default`]: crate::Engine::xcr_default
    Declined,
    /// The hook did not answer and wants the run to end **cleanly**: `Ok(())`,
    /// with the stop flag set, EDX:EAX left alone, and whatever error a
    /// [`Declined`](Self::Declined) would have raised discarded.
    ///
    /// For an unsupported index that discards the `#GP`, which is what the arm
    /// is for. For `ECX = 0` there is no error to discard and it means only
    /// "stop here, without answering" — the honest reading of an arm that says
    /// *decline and halt*, and worth knowing before choosing it over
    /// [`Engine::emu_stop`] from a hook that also answered.
    ///
    /// [`Engine::emu_stop`]: crate::Engine::emu_stop
    Stop,
}

/// Callbacks the engine invokes while emulating.
///
/// # Steering emulation from a hook
///
/// Mutable hooks receive `&mut Engine`, so all of them — not just the ones
/// returning a [`HookAction`] — can ask the run to **stop**. Only some can
/// **redirect** it, and five of them say so through their return value instead
/// (see [below](#handled-declined-or-stop)).
///
/// ## Stop
///
/// [`Engine::emu_stop`] ends the run with `Ok(())`, not an error. Where it
/// takes effect depends on when the hook runs:
///
/// - `on_pre_code`, `on_fetch`, and `on_mem_fault`/`on_prot_fault` on a *fetch*
///   run before decoding finishes, so a stop from them prevents the current
///   instruction from executing at all and leaves RIP pointing *at* it.
/// - `on_code`, `on_mem_read`, `on_mem_post_read`, `on_mem_write`,
///   `on_mem_fault`/`on_prot_fault` on a *data* access, `on_interrupt`,
///   `on_port_in`/`on_port_out`, `on_cpuid`, `on_rdtsc`, and `on_invalid` run
///   during execution, so a stop from them lets the current instruction
///   finish — instructions are never torn in half — and RIP ends up past it.
///
/// The first group needs care when resuming: the stop flag is cleared on
/// entry to a run, so resuming with the same hooks re-runs the fetch that
/// stopped you and stops again at the same address. See [`Engine::emu_stop`]
/// for that and for why a `REP` string operation counts as one instruction.
///
/// [`on_rep_iteration`](Self::on_rep_iteration) is the read-only control hook:
/// return `Stop` to pause between completed string elements. Its default is
/// `Continue`, preserving the legacy mutable-hook stop behaviour above. A
/// separately enabled REP checkpoint or deadline can still pause a repeat;
/// no individual memory element is torn in half. The read-only notification
/// [`on_rep_retired`](Self::on_rep_retired) reports the other side of that
/// boundary, after a successful element.
///
/// ### Handled, declined, or stop
///
/// Five hooks are handed a situation the engine cannot proceed through on its
/// own and answer with an outcome rather than a [`HookAction`]:
/// [`on_mem_fault`](Self::on_mem_fault), [`on_prot_fault`](Self::on_prot_fault),
/// [`on_invalid`](Self::on_invalid), [`on_port_in`](Self::on_port_in), and
/// [`on_port_out`](Self::on_port_out). Four return a [`FaultOutcome`];
/// `on_port_in` returns a [`PortInOutcome`], whose "handled" carries the value
/// the port read produced. All three answers are reachable from every one of
/// them:
///
/// - **Handled** ([`FaultOutcome::Handled`], [`PortInOutcome::Value`]) — the
///   hook dealt with it. That means two different things across the five, and
///   it is worth keeping straight: for `on_mem_fault`/`on_prot_fault` it means
///   **retry the same access**, exactly once; for
///   `on_invalid`/`on_port_in`/`on_port_out` it means **continue past it** —
///   the hook did the instruction's job itself and nothing is retried.
/// - **Declined** — the hook did not deal with it. The engine raises the
///   original error right there; it propagates out of `step` and the run ends
///   `Err(..)`. This is every one of these hooks' default, and it is exactly
///   what happens with no hook installed.
/// - **Stop** — the hook did not deal with it *and* wants the run to end
///   cleanly regardless. The engine's state matches `Declined` in every
///   respect — no retry, the faulting operation does not complete, and (for
///   `on_invalid` at decode time) RIP goes back onto the faulting bytes. The
///   one difference is the run's result: `Ok(())`, with **the fault's own
///   error discarded**. `Stop` also sets the stop flag, so
///   [`Engine::stop_requested`] answers `true` afterwards, which is how a
///   caller tells this ending from reaching `until`.
///
/// `Stop` is a consumer explicitly choosing to lose an accurate error, and the
/// only reason that is honest is that it had to say so. A hook taking it is
/// expected to have recorded whatever its caller will need *first*: rdex's
/// `ZeroPageFiller` is the shape — refuse the page, record the refusal in
/// `declined_pages()`, halt cleanly, and let the caller read the record rather
/// than an `Err`. If the failure should be reported instead, decline and let
/// the `Err` be the run's result; nothing is lost either way but the exit
/// code.
///
/// Calling [`Engine::emu_stop`] and *declining* is not the same thing and
/// cannot be: the flag alone cannot tell the engine to drop the error, which
/// is precisely why the outcome has to say it. Such a hook still ends the run
/// with the fault's `Err`, and the flag it set is simply visible afterwards.
///
/// A refused **data access** aborts its instruction, the same for `Stop` as for
/// `Declined`, and RIP is put back on that instruction, where the hardware
/// reports a `#PF`. Repair the page and resume from RIP to run it. Inside the
/// hook itself RIP still reads as the next instruction, and a hook that writes
/// RIP keeps its redirect. An instruction that commits in steps restarts from
/// what it has done: a REP from its updated count and pointers, a gather from
/// its updated mask. Other faults raised during an instruction (`#DE`, a
/// privileged instruction, an encoding remu64 does not execute) may still leave
/// RIP past it; see [`on_invalid`](Self::on_invalid).
///
/// ### Five more outcomes, which are not this contract
///
/// [`on_cpuid`](Self::on_cpuid), [`on_rdtsc`](Self::on_rdtsc),
/// [`on_descriptor_table_read`](Self::on_descriptor_table_read),
/// [`on_system_register_read`](Self::on_system_register_read) and
/// [`on_xgetbv`](Self::on_xgetbv) also answer with an outcome rather than a
/// [`HookAction`], and they are deliberately **not** part of the five above.
/// Nothing has gone wrong when they are called: the engine has a perfectly good
/// answer of its own and is offering the hook the first refusal. So
/// [`CpuidOutcome`], [`TscOutcome`], [`DescriptorTableOutcome`] and
/// [`SystemRegisterOutcome`] have two arms and not three — `Declined` means
/// "engine, answer as you would have" rather than "raise the error", and there
/// is no error a third arm could discard.
///
/// [`XcrOutcome`] is the exception, and it is the rule applied rather than a
/// break from it: `XGETBV` takes an *index* in ECX, and the engine models one
/// extended control register, so declining an index it does not model raises
/// the `#GP` real hardware raises. That is the `on_port_in` condition exactly —
/// declining raises a fault — so `XGETBV` gets the third arm and the other four
/// do not. Count the arms from what the instruction can do, never from
/// symmetry.
///
/// All five keep the `Declined` name and all five name their handled arm for
/// the value it carries, so the vocabulary reads the same across all ten.
///
/// ### Answering for the whole machine
///
/// The five machine-identity hooks exist because a packed or VM-obfuscated
/// guest asks the machine what it is before it does anything else, and remu64
/// answers **for remu64** — honestly, and therefore recognisably. Each hook
/// hands one of those answers to the embedder. What this crate deliberately
/// does **not** ship is a preset that answers them all as some particular real
/// CPU, and the reason is that a half-finished disguise is worse than none:
/// `tests/cpuid_honesty_test.rs` forbids advertising a feature whose
/// instruction does not dispatch, so a believable Intel feature word would have
/// to claim `SEP`, `MMX`, `RDRAND`, `RDSEED`, `FSGSBASE` and
/// the AVX-512 family that `engine/evex.rs` refuses on purpose. Closing some
/// tells and leaving the rest is a *more* distinctive fingerprint than
/// answering plainly.
///
/// A caller who wants the disguise anyway now has every surface, and this is
/// the whole list of what they must supply. It is written down here because it
/// is the part that cannot be inferred from the signatures:
///
/// | Surface | Hook | What remu64 says | What a caller must supply |
/// | --- | --- | --- | --- |
/// | Vendor, brand, features | [`on_cpuid`](Self::on_cpuid) | `"RemuEmulator"`, max basic leaf `0x0D`, a feature word that matches what dispatches | a whole leaf table — and every feature bit it sets over an instruction with no dispatch arm is a guest crash waiting to happen, not merely a lie |
/// | Above-max `CPUID` leaves | [`on_cpuid`](Self::on_cpuid) | zeros | the SDM's rule instead: a basic leaf above the reported maximum returns *the highest basic leaf's* data. Already reachable — the hook is called for every leaf, including ones no arm answers |
/// | `RDTSC`/`RDTSCP` pacing | [`on_rdtsc`](Self::on_rdtsc) | a deterministic counter, `+100` per read | a rate, and a policy for what a `rdtsc`-difference probe should see. Owning the clock means owning it entirely; see [`TscOutcome::Value`] |
/// | `SGDT`/`SIDT` | [`on_descriptor_table_read`](Self::on_descriptor_table_read) | zeroed `gdtr`/`idtr` | a plausible kernel base and limit per table. A zero base is the single loudest tell of the five: no real machine has one, and the value is per-processor on a live host |
/// | `SLDT`/`SMSW` | [`on_system_register_read`](Self::on_system_register_read) | `ldtr = 0`, `cr0 = 0x8005_0033` | usually nothing — measured, a Windows x64 host answers with exactly those two constants. It is a coincidence of two constants rather than a property, which is why the hook exists at all |
/// | `XGETBV` | [`on_xgetbv`](Self::on_xgetbv) | `XCR0 = 0x7`, the three state components remu64 holds | the target OS's enabled mask — but only alongside a `CPUID` leaf `0x0D` that agrees with it, because a guest that sizes an `XSAVE` buffer from one and executes with the other writes past its own allocation |
///
/// The last column is the argument for keeping this out of the crate: four of
/// the six rows need a value the *embedder* knows and remu64 cannot, and two of
/// them are unsafe to change without changing something else in step.
///
/// ## Redirect — only from hooks that run during execution
///
/// `engine.reg_write(Register::RIP, target)` moves execution, but only from
/// `on_mem_read`, `on_mem_post_read`, `on_mem_write`,
/// `on_mem_fault`/`on_prot_fault` on a data access, `on_interrupt`,
/// `on_port_in`/`on_port_out`, `on_cpuid`, `on_rdtsc`, and `on_invalid`. Those
/// run after `step` has already advanced RIP past the instruction, and the
/// instruction itself only
/// overwrites RIP when it is a control transfer, so the hook's write survives.
/// Writing RIP from `on_interrupt` on a `SYSCALL`, for example, lands the next
/// step at the target rather than after the `SYSCALL`.
///
/// One carve-out: `on_invalid` fires from two places, and the **decode-time**
/// one keeps the hook's RIP write only on [`FaultOutcome::Handled`]. Decline
/// or stop there and `step` restores RIP to the faulting bytes, discarding
/// whatever the hook wrote — nothing executed, so the address the error names
/// (or would have named) is where RIP belongs. The execute-time arm has no
/// such restore. See [`on_invalid`](Self::on_invalid) for the full table.
///
/// A RIP write from `on_pre_code`, `on_fetch`, `on_code`, or
/// `on_mem_fault`/`on_prot_fault` on a fetch does not redirect an instruction
/// that is allowed to continue: `step` advances from the original IP.
/// Before decoding finishes, write RIP and request a clean stop before
/// resuming. In `on_code`, write RIP and return [`HookAction::Stop`].
/// Calling [`Engine::emu_stop`] from `on_code` and returning
/// [`HookAction::Continue`] instead finishes the current instruction and
/// does not preserve that RIP write.
///
/// Returning `Err` from a hook aborts the run with that error — use it only for
/// an actual failure, never as a way to stop a run that is going fine. The one
/// exception is [`EmulatorError::EmulationStopped`](crate::EmulatorError::EmulationStopped),
/// the engine's internal stop signal: it is absorbed rather than reported, so
/// the run still ends `Ok(())` with the flag set.
///
/// It is **not** a substitute for the `Stop` outcome, and one site proves it:
/// raised from `on_invalid` at **decode time**, the sentinel unwinds through
/// the call before `step` can restore RIP, so RIP is left at `address + size`
/// where `FaultOutcome::Stop` would have put it back on `address`. A consumer
/// that halts on undecodable bytes, patches them and resumes would skip the
/// bytes it just fixed. Return the outcome, not the error.
///
/// # Repairing a fault
///
/// [`on_mem_fault`](Self::on_mem_fault) and
/// [`on_prot_fault`](Self::on_prot_fault) are the two hooks that can *fix* a
/// failed access instead of merely watching it fail. Both answer the same
/// question — "did you handle it?" — and both are subject to the same retry
/// discipline: the engine retries the faulting operation **exactly once**, so a
/// hook that returns [`FaultOutcome::Handled`] without fixing anything produces
/// the second attempt's error rather than an infinite loop.
///
/// ## What `address` and `size` mean
///
/// Not the access — the *fault*. An access is satisfied region by region, and
/// what both hooks receive is the first byte that could not be satisfied and
/// how many bytes were still wanted from there. For an access wholly inside one
/// region those are just its address and length; for one that straddles a
/// boundary they are not, and only the faulting address names the page a repair
/// has to act on. A `mov [0x1FFC], rax` running off a writable page into a
/// read-only one reports `0x2000`/`4`, because re-protecting `0x1FFC`'s page
/// would fix nothing.
///
/// Two honest limits:
///
/// - `[address, address + size)` is what still needs to work, not a span you
///   can necessarily hand straight to
///   [`map`](crate::memory::MemoryTrait::map): part of it may already be
///   mapped, and `map` rejects an overlap with `InvalidArgument`. Map the page
///   the address falls in, or the sub-range that is actually missing —
///   [`is_mapped`](crate::memory::MemoryTrait::is_mapped) is how to ask which
///   is which, and note that a read probe is not: it says "no" for a page that
///   is mapped without `READ`.
/// - The engine's executability check has no size or kind to report — it asks
///   memory about a single address — so it reports `1` and
///   [`AccessKind::Fetch`], meaning "at least one instruction byte is wanted
///   here".
///
/// ### The one exception: a copy-on-write page copy
///
/// [`CowMemory`](crate::memory::CowMemory) has to copy a page out of its base
/// before it can write to it, and that copy reads the **whole page** — bytes
/// the access itself never touches. When the byte the copy trips over lies
/// *outside* `[address, address + size)`, the reported address is deliberately
/// replaced by the access base rather than naming that byte, because a byte
/// nobody asked for is not something a hook should be told to repair.
///
/// So a base with `[DATA, DATA+0x800)` mapped `READ | WRITE` and
/// `[DATA+0x800, DATA+0x1000)` mapped `WRITE`-only — one page, two regions —
/// answers a 4-byte write at `DATA` with
/// `PermissionDenied { address: DATA, size: 4, kind: Write }`, even though
/// `DATA` itself is perfectly writable and the unsatisfiable byte is at
/// `DATA+0x800`. The address names the access, the page it falls in is still
/// the page a repair must act on, and the error is still an honest "this write
/// cannot be completed" — but a hook that assumes the address is always the
/// exact offending byte will be wrong here. It is the only place the
/// convention above bends.
///
/// [`Engine::emu_stop`]: crate::Engine::emu_stop
pub trait HookManager<M: MemoryTrait<PS>, const PS: u64 = DEFAULT_PAGE_SIZE> {
    /// Substitute the actual no-op handler for this entire run. Normally
    /// only NoHooks does this. Returning Some bypasses all other callbacks
    /// on this instance; it does not certify arbitrary callbacks as pure.
    #[doc(hidden)]
    fn as_no_hooks(&mut self) -> Option<&mut NoHooks> {
        None
    }

    /// Called before instruction decode/execution at the given address
    /// This allows checking conditions like until address before memory access
    fn on_pre_code(&mut self, engine: &mut Engine<M, PS>, address: u64) -> Result<HookAction> {
        let _ = (engine, address);
        Ok(HookAction::Continue)
    }

    /// Called once per instruction, after it has decoded and before it
    /// executes.
    ///
    /// This is the hook a tracer wants. `size` is the **decoded instruction's
    /// real length** — unlike [`on_fetch`](Self::on_fetch)'s, which is the
    /// decoder's lookahead window, and unlike
    /// [`on_pre_code`](Self::on_pre_code), which runs before the bytes have
    /// been read and so has no length to offer at all. `address` is where the
    /// instruction starts; RIP still points there, and `step` advances it only
    /// after this returns.
    ///
    /// It is also the only hook that may answer [`HookAction::Skip`], for the
    /// same reason: it is the only one that knows how far to skip.
    ///
    /// To redirect without executing the current instruction, write RIP and
    /// return [`HookAction::Stop`], then resume. A RIP write followed by
    /// [`HookAction::Continue`] is not a redirect; even if this hook calls
    /// [`Engine::emu_stop`](crate::Engine::emu_stop), the current instruction
    /// finishes before the run stops.
    fn on_code(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        size: usize,
    ) -> Result<HookAction> {
        let _ = (engine, address, size);
        Ok(HookAction::Continue)
    }

    /// A read-only checkpoint before the next element of a REP string operation.
    ///
    /// Unlike `on_code`, this may run many times for one instruction. It is
    /// not called for a zero repeat count or an unrepeated string operation,
    /// and does not consume another instruction-count slot. `address` is the
    /// original instruction pointer; the engine has already advanced its RIP
    /// internally. Address-size entry normalization has already happened.
    ///
    /// `Stop` pauses before the next element, retaining completed elements,
    /// pointers and remaining count, and restores RIP to the REP instruction.
    /// Conditional SCAS/CMPS restore their entry flags as on a restartable
    /// fault. The stop flag is set; disarm the hook before resuming. `Skip`
    /// is rejected as an invalid argument, rather than dropping guest work.
    ///
    /// The immutable engine prevents a callback from invalidating loop-local
    /// registers. A consumer can inspect progress or poll a cancellation token.
    /// The default preserves existing hooks. High-level `emu_start` also
    /// checks its nonzero timeout here; zero does not read the clock here.
    fn on_rep_iteration(&mut self, engine: &Engine<M, PS>, address: u64) -> Result<HookAction> {
        let _ = (engine, address);
        Ok(HookAction::Continue)
    }

    /// Observe one completed REP string element (MOVS/STOS/LODS/SCAS/CMPS).
    ///
    /// Unlike [`on_rep_iteration`](Self::on_rep_iteration), this is a
    /// notification, not a request for permission. Data, pointers, count and
    /// any comparison flags already reflect the element; `address` is the
    /// original REP instruction pointer. The terminating comparison is
    /// included even when the remaining count is nonzero. Nothing is reported
    /// for a faulting or refused element, a zero count, or an unrepeated form.
    /// A later architectural fault can still restore the instruction's entry
    /// flags. This callback cannot stop or undo a committed element.
    ///
    /// A caller may share a meter across its own runs and consult it before
    /// the next element. This does not install an engine-wide budget.
    fn on_rep_retired(&mut self, _engine: &Engine<M, PS>, _address: u64) {}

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
    /// boundary. A repair can retry a chunk without another `on_fetch` call.
    /// If that window ends after the instruction, the engine can re-read the
    /// available prefix without another callback; an unused, unavailable
    /// suffix does not cause a fault hook.
    fn on_fetch(&mut self, engine: &mut Engine<M, PS>, address: u64, size: usize) -> Result<()> {
        let _ = (engine, address, size);
        Ok(())
    }

    /// A data read is **about to be attempted**: `address` and `size` are what
    /// the guest asked for.
    ///
    /// It fires before memory is consulted, so it fires for reads that then
    /// fault — a consumer counting accesses here is counting *attempts*. The
    /// bytes are not available yet; [`on_mem_post_read`](Self::on_mem_post_read)
    /// is where they are, and it fires only if the read succeeds.
    ///
    /// Instruction fetches do not arrive here. They go to
    /// [`on_fetch`](Self::on_fetch) and only there, so a consumer tracking real
    /// data accesses does not have to guess which reads were the engine's own.
    fn on_mem_read(&mut self, engine: &mut Engine<M, PS>, address: u64, size: usize) -> Result<()> {
        let _ = (engine, address, size);
        Ok(())
    }

    /// A data read **succeeded**, and `data` is the bytes it produced.
    ///
    /// The only hook that sees guest data being read, which is why
    /// [`trace::DeltaRecorder`](crate::trace::DeltaRecorder) records reads from
    /// here and not from [`on_mem_read`](Self::on_mem_read): a record of what an
    /// access *wanted* cannot be replayed, and a record of what it *got* can.
    ///
    /// `address` is the base of the access, not a fault address — nothing
    /// faulted. A read repaired by [`on_mem_fault`](Self::on_mem_fault) and
    /// retried arrives here once, on the retry that worked.
    fn on_mem_post_read(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        data: &[u8],
    ) -> Result<()> {
        let _ = (engine, address, data);
        Ok(())
    }

    /// A data write is **about to be attempted**, with the bytes it intends to
    /// store.
    ///
    /// Unmasked-invalid x87 integer/BCD stores produce no data bytes and do
    /// not call this hook. Their destination permission check can still call
    /// the appropriate mapping/protection fault hook.
    ///
    /// The asymmetry with reads is deliberate and worth knowing: a write's
    /// bytes exist before the access, so there is nothing a post-write hook
    /// would add and there is none. The consequence is that this fires for
    /// writes that then fault, and a consumer replaying the stream must not
    /// assume every write here reached memory. A run that ended in
    /// `Err(PermissionDenied)` reported its last write through this hook.
    fn on_mem_write(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        data: &[u8],
    ) -> Result<()> {
        let _ = (engine, address, data);
        Ok(())
    }

    /// Called when an access finds **nothing mapped** at `address`.
    ///
    /// `kind` says what the access was doing — a data read, a data write, or
    /// the engine fetching instruction bytes — and `size` how many bytes it
    /// still wanted from `address`. The three want different repairs, which is
    /// why the kind is worth branching on: mapping a data page, mapping a
    /// writable page, and paging in code are different decisions.
    ///
    /// Return [`FaultOutcome::Handled`] to say the memory is now there: the
    /// engine retries the faulting operation **exactly once** and, if it fails
    /// again, returns the error from that retry. There is deliberately no
    /// loop — a hook that claims `Handled` without mapping anything ends the
    /// run with an error rather than spinning. Return
    /// [`FaultOutcome::Declined`] (the default) to let the original
    /// [`UnmappedMemory`](crate::EmulatorError::UnmappedMemory) error
    /// propagate, or [`FaultOutcome::Stop`] to decline *and* end the run
    /// cleanly with `Ok(())`, discarding that error — see ["Handled, declined,
    /// or stop"](#handled-declined-or-stop).
    ///
    /// A mapped page with the wrong permissions is *not* this hook — see
    /// [`on_prot_fault`](Self::on_prot_fault).
    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<M, PS>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> Result<FaultOutcome> {
        let _ = (engine, kind, address, size);
        Ok(FaultOutcome::Declined)
    }

    /// Called when an access finds a page mapped at `address` but **without the
    /// permission it needs** — a write to a read-only page, a read of a page
    /// with no `READ`, or execution from a page with no `EXEC`.
    ///
    /// The counterpart of [`on_mem_fault`](Self::on_mem_fault), kept separate
    /// on purpose: "map me a page" and "change this page's protection" are
    /// different repairs, and a consumer usually wants exactly one of them.
    ///
    /// Return [`FaultOutcome::Handled`] to say the protection is now right —
    /// typically after `engine.memory.protect(..)`. The engine retries the
    /// faulting operation **exactly once** and, if it fails again, returns the
    /// error from that retry; there is no loop, so a hook that lies about
    /// having fixed the protection ends the run with an error. Return
    /// [`FaultOutcome::Declined`] (the default) to let the original
    /// [`PermissionDenied`](crate::EmulatorError::PermissionDenied) error
    /// propagate, or [`FaultOutcome::Stop`] to decline *and* end the run
    /// cleanly with `Ok(())`, discarding that error — see ["Handled, declined,
    /// or stop"](#handled-declined-or-stop).
    ///
    /// A fetch reaches this hook from two different places, and they retry
    /// differently:
    ///
    /// - The **executability check** fires when a page lacks `EXEC`. It asks
    ///   for permissions again before fetching the instruction. If a repair
    ///   instead occurs after reading a decoder chunk (for example on a
    ///   continuation page), the engine refreshes that chunk once before
    ///   decoding, without firing another hook. The backing must still allow
    ///   reading it. This is not a snapshot of all previously fetched chunks.
    /// - The **fetch itself** fires when the code page cannot be *read* — it is
    ///   mapped `EXEC` but without `READ` — and its retry is a real re-read. A
    ///   hook that grants only `EXEC` there has not fixed anything and will get
    ///   the retry's error.
    ///
    /// Granting both is the way to be right in either case.
    ///
    /// # Not every backing can complete the repair
    ///
    /// `engine.memory.protect(..)` is the recommended repair, but whether it
    /// can actually run depends on what is behind `engine.memory`:
    ///
    /// - [`OwnedMemory`](crate::memory::OwnedMemory) owns its pages and can
    ///   always re-protect them. The repair works.
    /// - [`CowMemory`](crate::memory::CowMemory) edits only its overlay, so it
    ///   must first copy the page out of its base — and copying is a *read*.
    ///   When the fault is precisely that the **base** page is mapped but not
    ///   readable, that copy cannot be made, and
    ///   [`protect`](crate::memory::CowMemory) returns
    ///   [`PermissionDenied`](crate::EmulatorError::PermissionDenied) having
    ///   changed nothing. `unmap` is further out of reach still: it refuses
    ///   *any* base-backed page, readable or not, with
    ///   [`InvalidArgument`](crate::EmulatorError::InvalidArgument) — see
    ///   [`CowMemory::unmap`](crate::memory::CowMemory::unmap) for why.
    ///
    /// So a hook written for the documented pattern can get an error back from
    /// the repair itself. **Do not propagate it with `?`** — that aborts the
    /// run outright and skips the one-retry flow described above. Either
    /// handle it and return [`FaultOutcome::Declined`], which lets the
    /// original, accurate `PermissionDenied` reach the caller (or
    /// [`FaultOutcome::Stop`], if the run should end cleanly instead of
    /// reporting it), or return [`FaultOutcome::Handled`] only when the
    /// `protect` actually succeeded.
    ///
    /// A page the overlay already owns re-protects normally; only a page still
    /// held solely by an unreadable base is out of reach. If a hook needs to
    /// service those, it has to make the base readable by whatever means the
    /// base itself offers — `CowMemory` has no way to ask on its behalf.
    fn on_prot_fault(
        &mut self,
        engine: &mut Engine<M, PS>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> Result<FaultOutcome> {
        let _ = (engine, kind, address, size);
        Ok(FaultOutcome::Declined)
    }

    /// Called when the guest traps: `INT imm8`, `INT3`, or `SYSCALL`.
    ///
    /// There is no default delivery — remu64 has no IDT and no kernel — so if
    /// this hook returns `Ok(())` the trap is simply a no-op and the run
    /// continues at the next instruction. Everything a trap is supposed to
    /// *do* is this hook's job. Returning `Err` ends the run with that error;
    /// that is how "this trap is fatal, and here is why" is expressed.
    ///
    /// `intno` is the vector: the immediate for `INT imm8`, `3` for the
    /// one-byte `INT3`, and — the one synthetic value — **`0x80` for
    /// `SYSCALL`**, which has no vector of its own. A hook servicing both
    /// Linux `int 0x80` and `SYSCALL` cannot tell them apart from `intno`
    /// alone; nothing in this engine emits `int 0x80` for anything else, but
    /// a guest can.
    ///
    /// # Where the trap was, and where RIP is
    ///
    /// `size` is the length of the **trapping instruction**, so
    /// `RIP - size` is the address it sits at. RIP itself has already been
    /// advanced past it — `step` advances RIP before executing, and none of
    /// the three trap instructions rewrites it — so a hook that wants the trap
    /// site must compute it, not read RIP.
    ///
    /// That also makes this hook one of the ones that can **redirect**:
    /// `engine.reg_write(Register::RIP, target)` from here survives, because
    /// nothing downstream overwrites RIP. Writing `[RSP]` into RIP and adding
    /// 8 to RSP is a hand-rolled `ret`, which is how a one-byte `INT3` planted
    /// at a synthetic address becomes a callable stand-in for a real function.
    /// See the "Steering emulation from a hook" section above.
    ///
    /// # `SYSCALL` has already clobbered RCX and R11
    ///
    /// Per the architecture, `SYSCALL` writes the return address into RCX and
    /// RFLAGS into R11, and remu64 does both **before** calling this hook. A
    /// hook reading arguments out of a `SYSCALL` therefore sees the return
    /// address in RCX, not whatever the guest put there — which matters most
    /// for the Win64 calling convention, where RCX is the *first* argument.
    /// `INT3` and `INT imm8` touch no registers at all, which is what makes a
    /// one-byte `INT3` the right trap for an emulated-function trampoline.
    fn on_interrupt(&mut self, engine: &mut Engine<M, PS>, intno: u64, size: usize) -> Result<()> {
        let _ = (engine, intno, size);
        Ok(())
    }

    /// Called for `IN`'s register/immediate forms — `on_port_out` is the
    /// write side. `port` is the I/O port and `size` the operand width in
    /// bytes (1, 2, or 4; the accumulator register is AL/AX/EAX accordingly).
    ///
    /// Real hardware #GPs every port access in user mode (CPL 3 vs. IOPL 0),
    /// which is what happens by default here too: return
    /// [`PortInOutcome::Declined`] (the default) to say "not answered" and the
    /// engine raises the same `FaultsInUserMode` it always has. Return
    /// [`PortInOutcome::Value(value)`](PortInOutcome::Value) to model a device
    /// or a VM-detection port (e.g. the VMware backdoor port `0x5658`) —
    /// `value` is written into AL/AX/EAX truncated to `size`, following the
    /// engine's normal partial-register rules (a 4-byte write to EAX
    /// zero-extends into RAX; 1- and 2-byte writes preserve the rest of RAX).
    /// Return [`PortInOutcome::Stop`] to decline *and* end the run cleanly
    /// with `Ok(())`, discarding the fault — see ["Handled, declined, or
    /// stop"](#handled-declined-or-stop).
    ///
    /// This is the one of the five whose outcome carries a payload, which is
    /// why it has its own enum rather than reusing [`FaultOutcome`]: the value
    /// *is* the answer, and `Value(v)` says so where a unit `Handled` beside
    /// an out-parameter would not. The other two arms keep the `FaultOutcome`
    /// names.
    ///
    /// `INS*` (the string form) is deliberately **not** routed here: it moves
    /// memory and adjusts RSI/RCX on every iteration, which is a separate
    /// piece of work, so it keeps unconditionally faulting regardless of what
    /// this hook returns.
    fn on_port_in(
        &mut self,
        engine: &mut Engine<M, PS>,
        port: u16,
        size: usize,
    ) -> Result<PortInOutcome> {
        let _ = (engine, port, size);
        Ok(PortInOutcome::Declined)
    }

    /// Called for `OUT`'s register/immediate forms — the write counterpart of
    /// [`on_port_in`](Self::on_port_in). `port` and `size` mean the same
    /// thing; `value` is the source already read from AL/AX/EAX and masked to
    /// `size`.
    ///
    /// Return [`FaultOutcome::Handled`] to say "handled" and the run continues
    /// past the `OUT`. Return [`FaultOutcome::Declined`] (the default) to let
    /// the same `FaultsInUserMode` propagate as when no hook is installed, or
    /// [`FaultOutcome::Stop`] to decline *and* end the run cleanly with
    /// `Ok(())`, discarding that fault — see ["Handled, declined, or
    /// stop"](#handled-declined-or-stop).
    ///
    /// `OUTS*` (the string form) is not routed here either — see
    /// [`on_port_in`](Self::on_port_in).
    fn on_port_out(
        &mut self,
        engine: &mut Engine<M, PS>,
        port: u16,
        size: usize,
        value: u64,
    ) -> Result<FaultOutcome> {
        let _ = (engine, port, size, value);
        Ok(FaultOutcome::Declined)
    }

    /// Called for `CPUID`, before the engine computes its own answer.
    ///
    /// `leaf` is EAX and `subleaf` is ECX on entry — both truncated to 32 bits,
    /// which is what the instruction reads. Return
    /// [`CpuidOutcome::Values`] to answer for the machine yourself, or
    /// [`CpuidOutcome::Declined`] (the default) to let the engine answer as it
    /// always has.
    ///
    /// # Why this hook exists, and what remu64 still says without it
    ///
    /// remu64 answers `CPUID` **for remu64**: leaf 0 reports the vendor string
    /// `"RemuEmulator"` and a maximum basic leaf of `0x0D`, and every feature
    /// bit is set only where an instruction actually dispatches
    /// (`tests/cpuid_honesty_test.rs` enforces that in both directions). That
    /// is deliberate and this hook does not change it: **with no hook installed
    /// — or with one that declines — every answer is bit for bit what it was
    /// before this hook existed**, and [`Engine::cpuid_default`] is that answer
    /// as a value.
    ///
    /// What was missing is that an *embedder* could not answer differently, and
    /// for the workload remu64 is pointed at that is not a detail: a packed or
    /// VM-obfuscated binary asks `CPUID` for the vendor as its first
    /// anti-analysis step, and `"RemuEmulator"` is an immediate tell. Whether
    /// to answer that question honestly is the analyst's decision, not the
    /// engine's, which is what this arm hands over.
    ///
    /// Because the engine's own answer is a value, a hook does not have to
    /// replace the whole leaf to change one thing:
    ///
    /// ```
    /// # use remu64::hooks::{CpuidOutcome, HookManager};
    /// # use remu64::{Engine, OwnedMemory, Result};
    /// # struct MaskHypervisor;
    /// # impl HookManager<OwnedMemory> for MaskHypervisor {
    /// fn on_cpuid(
    ///     &mut self,
    ///     engine: &mut Engine<OwnedMemory>,
    ///     leaf: u32,
    ///     subleaf: u32,
    /// ) -> Result<CpuidOutcome> {
    ///     let mut answer = engine.cpuid_default(leaf, subleaf);
    ///     if leaf == 1 {
    ///         answer.ecx &= !(1 << 31); // the hypervisor-present bit
    ///     }
    ///     Ok(CpuidOutcome::Values(answer))
    /// }
    /// # }
    /// ```
    ///
    /// # Where it runs
    ///
    /// During execution, like `on_port_in`: RIP has already been advanced past
    /// the `CPUID`, so [`Engine::emu_stop`] from here lets the instruction
    /// finish and a `reg_write(Register::RIP, ..)` from here survives. See
    /// ["Steering emulation from a hook"](#steering-emulation-from-a-hook).
    ///
    /// One encoding reaches this arm — `Code::Cpuid`, `0F A2` — and it reaches
    /// it in every mode the engine runs, because there is one handler behind
    /// the `CODE64` and `CODE32` rows of `tests/isa_surface.expected` alike.
    ///
    /// [`Engine::emu_stop`]: crate::Engine::emu_stop
    fn on_cpuid(
        &mut self,
        engine: &mut Engine<M, PS>,
        leaf: u32,
        subleaf: u32,
    ) -> Result<CpuidOutcome> {
        let _ = (engine, leaf, subleaf);
        Ok(CpuidOutcome::Declined)
    }

    /// Called for `RDTSC` and `RDTSCP`, before the engine reads its own
    /// counter. `kind` says which of the two encodings is asking.
    ///
    /// Return [`TscOutcome::Value`] to answer the read yourself — `tsc` goes to
    /// EDX:EAX, and `aux` to ECX for [`TscRead::Rdtscp`] only — or
    /// [`TscOutcome::Declined`] (the default) to let the engine answer as it
    /// always has.
    ///
    /// # Why one arm for two encodings
    ///
    /// They are two encodings (`0F 31` and `0F 01 F9`) and
    /// `tests/isa_surface.expected` carries a row for each in both bitnesses,
    /// but there is one counter behind them; `RDTSCP` differs only in also
    /// reporting `IA32_TSC_AUX` in ECX. Two arms would have to be kept
    /// agreeing about the same clock. One arm plus [`TscRead`] does not, and a
    /// hook that genuinely wants to answer the two differently still can.
    ///
    /// # What remu64 says without a hook
    ///
    /// A deterministic emulated counter, advancing by a fixed step per read —
    /// **not** the host clock — so that a trace which branches on the TSC takes
    /// the same path every run. That is deliberate, the differential oracle
    /// exempts `RDTSC` from comparison against the host precisely because of
    /// it, and this hook does not change it: with no hook installed, or with
    /// one that declines, the sequence is bit for bit what it was before this
    /// hook existed. [`Engine::tsc_default`] is that read, as a call.
    ///
    /// What an embedder gains is the ability to model a clock the engine
    /// deliberately will not — a plausible wall-clock rate for a timing check,
    /// or a counter that answers a `rdtsc`-difference probe the way real
    /// hardware would.
    ///
    /// # Where it runs
    ///
    /// During execution, exactly as [`on_cpuid`](Self::on_cpuid) does; the same
    /// stop and redirect rules apply.
    ///
    /// [`Engine::emu_stop`]: crate::Engine::emu_stop
    fn on_rdtsc(&mut self, engine: &mut Engine<M, PS>, kind: TscRead) -> Result<TscOutcome> {
        let _ = (engine, kind);
        Ok(TscOutcome::Declined)
    }

    /// Called for `SGDT` and `SIDT`, before the engine reads its own
    /// descriptor-table register. `table` says which one is being asked for.
    ///
    /// Return [`DescriptorTableOutcome::Value`] to answer for the machine
    /// yourself, or [`DescriptorTableOutcome::Declined`] (the default) to let
    /// the engine answer as it always has.
    ///
    /// # What remu64 says without a hook, and why it is a tell
    ///
    /// A zeroed limit and base, because remu64 has no descriptor tables — there
    /// is no table walk anywhere in the engine, and `LAR`/`LSL`/`VERR`/`VERW`/
    /// `STR`, the instructions that would need one, are refused rather than
    /// answered from a fiction (see
    /// [`DescriptorTableRegister`]). Zero
    /// is the honest answer to "where is a table I do not have".
    ///
    /// It is also, measured, the single loudest of the five machine-identity
    /// surfaces. A live Windows x64 host answers `SGDT` with
    /// `0xFFFF_F853_4B59_0000` and `SIDT` with `0xFFFF_F800_0010_0000`, and
    /// those values are *per-processor* — they move when the thread migrates.
    /// No real machine stores zero. This is exactly why the differential oracle
    /// exempts both encodings from comparison rather than writing a case that
    /// could never be green: there is no subset of any input for which a zeroed
    /// `gdtr` equals a live kernel address. That exemption is a statement about
    /// what the *oracle* can decide, not about what a consumer must live with,
    /// and this arm is the part a consumer can change.
    ///
    /// # What is the hook's and what stays the engine's
    ///
    /// The hook supplies the **register's contents**; the engine then applies
    /// the encoding's own store rules — limit first as two bytes, then the base
    /// at 8 bytes for `Sgdt_m1664`/`Sidt_m1664`, 4 for the 32-bit forms, and 4
    /// bytes holding only 24 bits of base for the 16-bit-operand forms, which
    /// is the SDM's pseudocode. So a hook cannot make an encoding store a width
    /// the architecture does not give it, and the same answer is stored
    /// correctly at every one of the six rows
    /// `tests/isa_surface.expected` carries for this pair.
    ///
    /// Note that this hook *replaces the answer*, it does not write
    /// [`CpuState`](crate::CpuState). A consumer that wants the same values
    /// visible to everything, permanently and with no hook, can still set
    /// `engine.cpu.gdtr`/`idtr` directly; the hook is for answering
    /// per-instruction, or differently from what the engine holds.
    ///
    /// # Where it runs
    ///
    /// During execution, exactly as [`on_cpuid`](Self::on_cpuid) does; the same
    /// stop and redirect rules apply. It is consulted before the destination
    /// address is computed, so it is reached even when the store itself is
    /// about to fault.
    fn on_descriptor_table_read(
        &mut self,
        engine: &mut Engine<M, PS>,
        table: DescriptorTable,
    ) -> Result<DescriptorTableOutcome> {
        let _ = (engine, table);
        Ok(DescriptorTableOutcome::Declined)
    }

    /// Called for `SLDT` and `SMSW`, before the engine reads its own `ldtr` or
    /// `cr0`. `reg` says which one is being asked for.
    ///
    /// Return [`SystemRegisterOutcome::Value`] to answer for the machine
    /// yourself, or [`SystemRegisterOutcome::Declined`] (the default) to let
    /// the engine answer as it always has.
    ///
    /// # What remu64 says without a hook, and why that is not the same fact as
    /// `SGDT`
    ///
    /// `CpuState::new` sets `ldtr = 0` and `cr0 = 0x8005_0033`, and neither is
    /// computed from anything — they are plausible constants. **Measured, a
    /// Windows x64 host answers identically**: `0x8005_0033` is the standard
    /// `CR0` for that platform and Windows x64 uses no LDT. So unlike
    /// `SGDT`/`SIDT`, this pair is not currently a tell at all.
    ///
    /// That agreement is why the differential oracle exempts these rows, and
    /// the exemption reads the opposite way to the descriptor-table one: not
    /// "they can never agree" but "they agree by coincidence of two constants,
    /// and a case would pin remu64's constant to this host's". Which is also
    /// why the arm is worth having. The constant is right by luck, luck is not
    /// a property, and a consumer emulating something that is not Windows x64
    /// has no other way to say so.
    ///
    /// # What is the hook's and what stays the engine's
    ///
    /// The hook supplies the **register's contents**, and the storing
    /// instruction's width rules stay with the engine:
    ///
    /// * [`SystemRegister::Ldtr`] is a 16-bit selector register, so the answer
    ///   is masked to 16 bits before it is stored. `SLDT r32`/`r64`
    ///   zero-extends a selector on hardware and a hook does not get to widen
    ///   the register — the same rule that stops a hook making `RDTSC` write
    ///   ECX.
    /// * [`SystemRegister::Cr0`] is the whole 64-bit register. `SMSW` to memory
    ///   stores its low 16 bits and `SMSW` to a register stores it across the
    ///   operand size; that choice is the encoding's, not the hook's.
    ///
    /// # Where it runs
    ///
    /// During execution, exactly as [`on_cpuid`](Self::on_cpuid) does; the same
    /// stop and redirect rules apply.
    fn on_system_register_read(
        &mut self,
        engine: &mut Engine<M, PS>,
        reg: SystemRegister,
    ) -> Result<SystemRegisterOutcome> {
        let _ = (engine, reg);
        Ok(SystemRegisterOutcome::Declined)
    }

    /// Called for `XGETBV`, before the engine checks the index or reads its own
    /// `XCR0`. `xcr` is ECX on entry, truncated to 32 bits.
    ///
    /// Return [`XcrOutcome::Value`] to answer for the machine yourself,
    /// [`XcrOutcome::Declined`] (the default) to let the engine answer as it
    /// always has, or [`XcrOutcome::Stop`] to decline *and* end the run
    /// cleanly — see [`XcrOutcome`] for why this is the one machine-identity
    /// hook with three arms.
    ///
    /// **It is consulted for every index, including ones the engine refuses.**
    /// That is deliberate: the engine models exactly one extended control
    /// register, so `ECX != 0` is a `#GP` with no hook installed, and a hook
    /// consulted only after that check could never model a machine with more.
    /// Declining still produces that identical `#GP`.
    ///
    /// # What remu64 says without a hook
    ///
    /// `XCR0 = 0x7` — x87, SSE and `YMM_Hi128`, the three state components this
    /// engine actually holds. **It is an invented constant, and nothing here
    /// claims otherwise.** The host this was written on answers `0xFF`, because
    /// its OS enabled AVX-512 and MPX state as well; reporting that would
    /// promise components the engine cannot save or restore. The differential
    /// oracle exempts the encoding for exactly this reason: both sides are
    /// constants and they are not the same constant, permanently and by
    /// construction.
    ///
    /// # The one thing a hook must keep in step
    ///
    /// `XCR0` is not free-standing. The same constant is what `CPUID` leaf
    /// `0x0D` enumerates, what it derives the `XSAVE` area size from, and what
    /// `XSAVE`/`XSAVEC`/`XRSTOR` mask their request against — one value, three
    /// readers, which is what makes them agree. A hook that answers `XGETBV`
    /// with a wider mask and leaves [`on_cpuid`](Self::on_cpuid) alone has
    /// broken that: a guest that sizes its save area from `CPUID` and then
    /// executes `XSAVE` under the hook's `XCR0` is told to allocate for three
    /// components and asked to store more. Change both or neither.
    ///
    /// # Where it runs
    ///
    /// During execution, exactly as [`on_cpuid`](Self::on_cpuid) does; the same
    /// stop and redirect rules apply.
    fn on_xgetbv(&mut self, engine: &mut Engine<M, PS>, xcr: u32) -> Result<XcrOutcome> {
        let _ = (engine, xcr);
        Ok(XcrOutcome::Declined)
    }

    /// Called when the engine cannot decode or execute the instruction at
    /// `address`. Two distinct situations reach it, and they differ in what has
    /// already happened:
    ///
    /// - **Decode-time** — the bytes are not any instruction
    ///   (`InvalidInstruction`). Nothing ran. `size` is what the decoder
    ///   consumed before giving up.
    /// - **Execute-time** — the bytes decoded but remu64 has no handler, or the
    ///   instruction is architecturally undefined (`UnsupportedInstruction`,
    ///   `InvalidOpcode`). Here the instruction **may already have applied part
    ///   of its effect**: `UnsupportedInstruction` is raised from hundreds of
    ///   sites, including `write_operand`'s catch-all, which runs after the
    ///   handler has done whatever it does. A hook that emulates the
    ///   instruction should compute the result from scratch rather than assume
    ///   the guest state it sees is untouched.
    ///
    /// Return [`FaultOutcome::Handled`] to say "I handled it": the hook
    /// emulated the instruction itself and the run continues. Return
    /// [`FaultOutcome::Declined`] (the default) to let the original error
    /// propagate and end the run, or [`FaultOutcome::Stop`] to decline *and*
    /// end the run cleanly with `Ok(())`, discarding that error — see
    /// ["Handled, declined, or stop"](#handled-declined-or-stop).
    ///
    /// # What RIP holds
    ///
    /// On entry RIP is always `address + size`, so a hook that handles the
    /// instruction can simply return and the run resumes after it — or write
    /// RIP to redirect instead. What differs is the *declined* case, and
    /// `Stop` follows `Declined` here exactly:
    ///
    /// | | `Handled` | `Declined` / `Stop` |
    /// | --- | --- | --- |
    /// | decode-time | `address + size` (or wherever the hook wrote) | **restored to `address`** |
    /// | decoded UD2 | `address + size` (or wherever the hook wrote) | **restored to `address`** |
    /// | other execute-time errors | `address + size` (or wherever the hook wrote) | left at `address + size` |
    ///
    /// The asymmetry on decline is deliberate. Nothing executed at decode time,
    /// so RIP goes back onto the faulting bytes — the address the error names —
    /// and a consumer that patches them and resumes re-runs them instead of
    /// skipping them. A decoded UD2 also has no partial effects and restarts at
    /// its own address when declined. For other execution errors RIP is past the instruction because
    /// `execute_instruction` requires it, not because `on_invalid` moved it;
    /// and the instruction may have half-run, so there is nothing coherent to
    /// restore to.
    ///
    /// `Stop` shares the restore because it is a decline: a run halted at
    /// decode time leaves RIP pointing *at* the bytes that did not run, which
    /// is the same place every other pre-execution stop leaves it. A hook that
    /// wants to redirect and then halt should return `Handled` with RIP
    /// written and call [`Engine::emu_stop`] instead.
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
    ) -> Result<FaultOutcome> {
        let _ = (engine, address, size);
        Ok(FaultOutcome::Declined)
    }
}

/// Default no-op hook manager that does nothing for all hook events
#[derive(Debug, Default, Clone, Copy)]
pub struct NoHooks;

impl<M: MemoryTrait<PS>, const PS: u64> HookManager<M, PS> for NoHooks {
    fn as_no_hooks(&mut self) -> Option<&mut NoHooks> {
        Some(self)
    }
}
