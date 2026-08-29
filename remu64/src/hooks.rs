use crate::error::{AccessKind, Result};
use crate::memory::MemoryTrait;
use crate::{DEFAULT_PAGE_SIZE, Engine};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HookType {
    Code,
    Fetch,
    MemRead,
    MemWrite,
    MemAccess,
    MemFault,  // Called when an access hits unmapped memory
    ProtFault, // Called when an access hits a mapped page with the wrong permissions
    Interrupt,
    Invalid,
    Port, // Called for IN/OUT's register/immediate forms; INS*/OUTS* still fault unconditionally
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

/// Callbacks the engine invokes while emulating.
///
/// # Steering emulation from a hook
///
/// Every hook receives `&mut Engine`, so *all* of them — not just the two that
/// return a [`HookAction`] — can ask the run to **stop**. Only some of them can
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
///   `on_port_in`/`on_port_out`, and `on_invalid` run during execution, so a
///   stop from them lets the current instruction finish — instructions are
///   never torn in half — and RIP ends up past it.
///
/// The first group needs care when resuming: the stop flag is cleared on
/// entry to a run, so resuming with the same hooks re-runs the fetch that
/// stopped you and stops again at the same address. See [`Engine::emu_stop`]
/// for that and for why a `REP` string operation counts as one instruction.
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
/// One caveat, and it is the same for `Stop` as for `Declined`: a fault raised
/// **during** an instruction aborts that instruction. It does not run to
/// completion, it may already have applied part of its effect, and RIP is left
/// past it (`step` advances RIP before executing). That is the one place the
/// "instructions are never torn in half" rule above does not hold — a failing
/// access ends the instruction wherever it got to, and choosing `Stop` only
/// changes what the *run* returns. Halting without tearing anything is what
/// [`Engine::emu_stop`] from an ordinary hook is for.
///
/// ## Redirect — only from hooks that run during execution
///
/// `engine.reg_write(Register::RIP, target)` moves execution, but only from
/// `on_mem_read`, `on_mem_post_read`, `on_mem_write`,
/// `on_mem_fault`/`on_prot_fault` on a data access, `on_interrupt`,
/// `on_port_in`/`on_port_out`, and `on_invalid`. Those run after `step` has
/// already advanced RIP past the instruction, and the instruction itself only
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
/// `on_mem_fault`/`on_prot_fault` on a fetch is **silently discarded**: `step`
/// snapshots RIP before `on_pre_code` and unconditionally rewrites it from that
/// snapshot once the instruction is decoded. To redirect from those, write RIP
/// *and* call
/// [`Engine::emu_stop`] — the stop leaves RIP where you put it — then start or
/// resume the run again.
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
    /// - The **executability check** before an instruction is fetched fires
    ///   when a page lacks `EXEC`, and its retry only asks for the permissions
    ///   again. Granting `EXEC` is enough; the page's bytes are not re-read
    ///   because they were never read.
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
    /// | execute-time | `address + size` (or wherever the hook wrote) | left at `address + size` |
    ///
    /// The asymmetry on decline is deliberate. Nothing executed at decode time,
    /// so RIP goes back onto the faulting bytes — the address the error names —
    /// and a consumer that patches them and resumes re-runs them instead of
    /// skipping them. At execute time RIP is past the instruction because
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
    // All methods use the default implementations which do nothing
}
