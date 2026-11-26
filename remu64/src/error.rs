//! The one error type every fallible path in this crate returns.
//!
//! [`EmulatorError`] answers five different questions with a single type, and
//! keeping them apart is what most of the variant names are for:
//!
//! * **The memory the caller set up could not satisfy an access.**
//!   [`EmulatorError::UnmappedMemory`] and [`EmulatorError::PermissionDenied`]
//!   — the only two a hook can *repair*, and the only two the engine retries
//!   after. Both carry an [`AccessKind`], because mapping a data page, making a
//!   page writable and paging in code are three different consumer decisions.
//! * **remu64 has not implemented this.**
//!   [`EmulatorError::UnsupportedInstruction`],
//!   [`EmulatorError::InvalidInstruction`] and [`EmulatorError::InvalidOpcode`]
//!   are exactly the three `step` offers to
//!   [`on_invalid`](crate::hooks::HookManager::on_invalid), because they are the
//!   three a hook could answer by emulating the instruction itself.
//! * **The guest ran something that faults on real hardware.**
//!   [`EmulatorError::FaultsInUserMode`], which is a statement about the trace
//!   rather than about this engine's coverage, and is deliberately *not* offered
//!   to `on_invalid`: there is nothing for a hook to emulate.
//! * **The guest left the code width this engine runs at.**
//!   [`EmulatorError::FarTransferChangesCodeWidth`]: a far transfer to a code
//!   segment of another width (or of a width nobody told the engine), which
//!   the engine refuses because its mode is fixed and running on would decode
//!   the target in the wrong width; and its sibling
//!   [`EmulatorError::FarReturnToOuterPrivilege`], a far return to a less
//!   privileged level, which the engine does not model either.
//! * **The guest spent more than it was allowed.**
//!   [`EmulatorError::BudgetExhausted`], which says nothing at all about
//!   whether the guest did anything wrong: a loop that never ends and a
//!   reservation loop that never stops asking are both perfectly legal machine
//!   code, and a [`Budget`](crate::Budget) is how an embedder bounds them. It
//!   is the only variant whose cause is a ceiling the *caller* set.
//!
//! Everything else is an operand or argument failure raised on a path that has
//! no guest-visible fault to report, plus [`EmulatorError::EmulationStopped`],
//! which is a control-flow signal wearing an error's clothes and never escapes a
//! run.

use std::fmt;

/// What the guest (or the engine on its behalf) was trying to do to memory
/// when a fault was raised.
///
/// A bare address cannot tell a failed load from a failed store from a failed
/// instruction fetch, and those want different repairs: mapping a data page,
/// making a page writable, and mapping code are three different consumer
/// decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessKind {
    /// A data read.
    Read,
    /// A data write.
    Write,
    /// An instruction fetch by the engine's decoder.
    ///
    /// [`MemoryTrait`](crate::memory::MemoryTrait) cannot produce this: from
    /// inside memory a fetch is just a read. The engine's fetch path is what
    /// labels it, either by constructing the error itself or by rewriting the
    /// kind of one that came back from `read` (see
    /// [`EmulatorError::with_access_kind`]).
    Fetch,
}

impl fmt::Display for AccessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AccessKind::Read => "read",
            AccessKind::Write => "write",
            AccessKind::Fetch => "fetch",
        })
    }
}

/// Everything that can go wrong in a run, in one enum. See the [module
/// documentation](self) for the five questions the variants answer.
///
/// Not `#[non_exhaustive]`, deliberately: a consumer that matches every arm and
/// stops compiling when a new one appears is being told something useful, and
/// this crate is small enough to say so.
#[derive(Debug)]
pub enum EmulatorError {
    /// Nothing is mapped at `address`.
    UnmappedMemory {
        /// The **first byte that could not be satisfied**, not the address the
        /// access began at. An access is served region by region, so a `mov`
        /// running off the end of a mapped page names the next page here — the
        /// only address a page-granular repair can act on.
        address: u64,
        /// How many bytes were still wanted from `address`: the *remainder* of
        /// the access, not its original length.
        size: usize,
        /// What the access was doing. The three want different repairs, which
        /// is why it is worth branching on.
        kind: AccessKind,
    },
    /// Something *is* mapped at `address`, but not with the permission `kind`
    /// needs.
    ///
    /// Distinct from [`UnmappedMemory`](Self::UnmappedMemory) because the
    /// repairs are not interchangeable: mapping over a region that already
    /// exists shadows it at fresh permissions with zeroed bytes, so a consumer
    /// that treats the two alike destroys the data it meant to reach.
    PermissionDenied {
        /// The first byte that could not be satisfied. Same convention as
        /// [`UnmappedMemory::address`](Self::UnmappedMemory), with one
        /// documented exception for a copy-on-write page copy — see
        /// [`HookManager`](crate::hooks::HookManager#what-address-and-size-mean).
        address: u64,
        /// How many bytes were still wanted from `address`.
        size: usize,
        /// What the access was doing.
        kind: AccessKind,
    },
    /// The bytes at this address are not something the engine will run, and the
    /// address is where they start.
    ///
    /// Three unrelated situations share it, which is worth knowing before
    /// matching on it: iced could not decode the bytes at all; a decoded
    /// instruction reached a handler with an operand width that handler has no
    /// arm for (the BMI family in `bitwise.rs`, and `MULX` in `misc.rs`, at a
    /// size that is not 4 or 8); or a hook answered
    /// [`on_pre_code`](crate::hooks::HookManager::on_pre_code) with
    /// [`HookAction::Skip`](crate::HookAction), which the engine cannot honour
    /// because nothing is decoded yet and it does not know what to skip.
    ///
    /// On the decode-time path RIP is left **on** the faulting bytes rather than
    /// past them, so a consumer that patches them and resumes re-runs them.
    InvalidInstruction(u64),
    /// remu64 has no handler for this encoding. The string names what was asked
    /// for.
    ///
    /// By a wide margin the most-raised variant — the engine constructs it in
    /// over three hundred places — and it is a statement about *this emulator*,
    /// never about the guest. That is the distinction
    /// [`FaultsInUserMode`](Self::FaultsInUserMode) exists to hold on the other
    /// side, and the reason this one is offered to
    /// [`on_invalid`](crate::hooks::HookManager::on_invalid): a consumer that
    /// knows the instruction can emulate it and carry on.
    UnsupportedInstruction(String),
    /// The guest executed an instruction that raises an exception on real
    /// hardware at the privilege level this engine models, and the engine does
    /// not deliver guest exceptions.
    ///
    /// Distinct from [`EmulatorError::UnsupportedInstruction`] on purpose, and
    /// the distinction is the whole point of the variant: "remu64 has not
    /// implemented this" and "the guest ran something that would have faulted"
    /// are different findings for whoever is reading a trace. The second one
    /// usually means the trace is on a path a correctly-initialised run would
    /// never have taken, so implementing the instruction as a no-op to keep the
    /// trace moving would hide the very thing worth knowing.
    FaultsInUserMode(String),
    /// A register was handed to an accessor that does not serve it.
    ///
    /// Raised only by the fallible `try_*` lane on [`CpuState`](crate::CpuState)
    /// and [`Engine`](crate::Engine) — the panicking `reg_read`/`xmm_read`/
    /// `ymm_read` lane panics with this same message, so the two lanes cannot
    /// disagree about what is wrong. Two things produce it, and the string says
    /// which: the register does not fit the accessor's return type (`XMM0`
    /// through `try_read_reg`), or it belongs to a different register file
    /// (`ECX` through `try_read_xmm`).
    InvalidRegister(String),
    /// The engine's internal "unwind out of this instruction and end the run
    /// cleanly" signal, raised when a hook answers a fault with
    /// [`FaultOutcome::Stop`](crate::hooks::FaultOutcome::Stop) or
    /// [`PortInOutcome::Stop`](crate::hooks::PortInOutcome::Stop).
    ///
    /// A fault reaches the engine from deep inside an instruction, where the
    /// only way to abandon what is in flight is to fail out of it. This variant
    /// is that failure, and `step` absorbs it: it **never escapes a run**, which
    /// ends `Ok(())` with [`Engine::stop_requested`](crate::Engine::stop_requested)
    /// set.
    ///
    /// A hook may raise it by hand and will get that clean ending — but it is
    /// not interchangeable with the `Stop` outcome. `Stop` is answered *at* the
    /// call site, so the engine can still fix up guest state before unwinding;
    /// the raw sentinel unwinds immediately. The difference is observable at
    /// `on_invalid`'s decode-time arm, where `Stop` restores RIP to the
    /// faulting bytes and the sentinel leaves it past them. Prefer the outcome.
    EmulationStopped,
    /// For a [`HookManager`](crate::hooks::HookManager) implementation to raise
    /// when its own work fails.
    ///
    /// The engine never constructs it. It is here so that a hook has a variant
    /// that unmistakably means "the *consumer* failed", rather than borrowing
    /// one of the engine's and making a trace read as though remu64 was the
    /// thing that broke. Returning any `Err` from a hook aborts the run with it;
    /// see [`HookManager`](crate::hooks::HookManager) for why that is not a way
    /// to stop a run that is going fine.
    HookError(String),
    /// A *caller's* request was malformed, as opposed to a guest's.
    ///
    /// This is the memory-management variant. It is what
    /// [`map`](crate::memory::MemoryTrait::map) answers an overlapping range
    /// with — which is why a fault hook cannot blindly `map` the
    /// `[address, size)` it was handed — and what
    /// [`CowMemory`](crate::memory::CowMemory) refuses an `unmap` of a
    /// base-backed page with, in a message
    /// `tests/memory_model_test.rs`'s reference model compares by equality, so
    /// the wording is load-bearing.
    InvalidArgument(String),
    /// The guest divided by zero — **or produced a quotient too large for the
    /// destination**, which is the same `#DE` on hardware and reaches this same
    /// variant.
    ///
    /// So the classification is right and the message is not: `Display` prints
    /// "Division by zero" for both. A reader debugging a `DIV` whose divisor was
    /// plainly nonzero should look at `arithmetic.rs`'s `quotient > quotient_max`
    /// arms before doubting the divisor.
    DivisionByZero,
    /// The decoded operand is not a kind this handler accepts.
    ///
    /// Raised from arms that are unreachable for any encoding iced actually
    /// produces — `BSWAP` on a non-register operand, `CLFLUSH` on a
    /// non-memory one — so it marks "the decoder handed us something the SDM
    /// says cannot exist" rather than a guest error. Interchangeable in practice
    /// with [`UnsupportedOperandType`](Self::UnsupportedOperandType); which of
    /// the two a given handler uses is historical, not a taxonomy, so match on
    /// both or on neither.
    InvalidOperand,
    /// The same finding as [`InvalidOperand`](Self::InvalidOperand), from the
    /// SSE handlers. See there.
    UnsupportedOperandType,
    /// `UD2` — the guest deliberately executed the architecturally-undefined
    /// opcode.
    ///
    /// Offered to [`on_invalid`](crate::hooks::HookManager::on_invalid) with the
    /// two "remu64 cannot run this" variants even though it is neither: a
    /// consumer whose target uses `UD2` as an inline trap word wants first
    /// refusal on it, and that is the hook it would use.
    InvalidOpcode,
    /// A memory operand that hardware requires to be aligned was not.
    ///
    /// Raised from exactly one place — `CMPXCHG16B` with an operand that is not
    /// 16-byte aligned. The aligned-move family (`MOVAPS`, `VMOVDQA`, …) refuses
    /// the architecturally identical condition with
    /// [`FaultsInUserMode`](Self::FaultsInUserMode) instead, because that
    /// carries a string and can name the mnemonic *and* the width required,
    /// where this variant carries only an address and cannot tell a 16-byte
    /// `MOVAPS` from a 32-byte `VMOVAPS`. `CMPXCHG16B` keeps this one because
    /// changing the error a published path returns was not that family's
    /// change to make; see `Engine::required_operand_alignment`.
    UnalignedMemoryAccess(u64),
    /// An invariant this crate believes in did not hold.
    ///
    /// Three places construct it, and none expects to.
    ///
    /// `remu64-protocol` does, for a memory peer that *refused* a request — a
    /// case that must not be reported as
    /// [`UnmappedMemory`](Self::UnmappedMemory), because that is a repairable
    /// fault and a consumer would answer it by inventing the bytes the peer
    /// declined to send. See `remu64_protocol::client`'s `peer_refused`.
    ///
    /// The engine does, in `decode_instruction_with_page_boundaries`, in two
    /// places: when the bytes of one instruction would overrun its 31-byte
    /// stack buffer, and when a fetch leaves the accumulated length where it
    /// was. The bound is argued from the 15-byte maximum instruction length
    /// and the 16-byte fetch, and measured against iced in
    /// `tests/decode_buffer_test.rs`. Both arms exist because the alternative
    /// failure is silent: a short window makes the decoder say `NoMoreBytes`,
    /// which the decode loop answers by fetching again, so either bug is a
    /// **hang** rather than an error unless something refuses it.
    ///
    /// `CowMemory::read` does, when an overlay region starts at the address
    /// being read and its page filter hid it from `find_region`: the filter
    /// and the overlay map have fallen out of step. The base branch would
    /// otherwise read a zero-length chunk and loop forever — the same shape
    /// as above, a hang unless refused (task COWSNAP, review finding 1).
    InternalError(String),
    /// A far `JMP`, far `CALL` or `RETF` would load a CS selector whose code
    /// width is not the engine's own, or that the engine cannot show is — and
    /// the engine does not switch its code width, so it refused rather than go
    /// on decoding the target in the old one.
    ///
    /// `to_width` says which of the two it was. `Some(width)`: the embedder's
    /// code-segment model (see
    /// [`Engine::set_code_segment_width`](crate::Engine::set_code_segment_width))
    /// names `to_selector` at another width — a real mode switch, such as a
    /// WOW64 `jmp 0x33:…` from 32-bit code, which is not implemented. `None`:
    /// the model does not name `to_selector` at all, so the width might change
    /// and the engine will not guess. A transfer that keeps the code segment
    /// is refused only when the model names that segment at another width
    /// than the engine's — an engine left on the wrong CS for its mode.
    ///
    /// Raised before the instruction changes anything a guest can see — no
    /// push, no pop, no selector load — except RIP, which is past the
    /// instruction as for every error raised while one executes; `address` is
    /// where it starts. Not offered to
    /// [`on_invalid`](crate::hooks::HookManager::on_invalid): nothing a hook
    /// could emulate would change the engine's mode.
    ///
    /// The fields are behind a [`Box`] ([`FarTransferDetail`]) so that this
    /// variant does not set the width of every `Result` the engine returns;
    /// see the size assertion below the enum for what that is worth.
    FarTransferChangesCodeWidth(Box<FarTransferDetail>),
    /// A `RETF` popped a CS selector whose requested privilege level is
    /// numerically above the current one (`CPL = CS & 3`): a return to an
    /// outer, less privileged level.
    ///
    /// On hardware that return also pops the outer `SS:ESP` and re-validates
    /// `DS`/`ES`/`FS`/`GS` (SDM Vol. 2, RET, "RETURN-TO-OUTER-PRIVILEGE-LEVEL").
    /// This engine models neither privilege levels nor that second pop, so it
    /// refuses rather than return with the stack of the wrong level. It only
    /// arises when the embedder put the guest on a CS with RPL below 3. Raised
    /// before anything moves, like
    /// [`FarTransferChangesCodeWidth`](Self::FarTransferChangesCodeWidth).
    ///
    /// Boxed for the same reason as its sibling; the fields are
    /// [`FarReturnDetail`]'s.
    FarReturnToOuterPrivilege(Box<FarReturnDetail>),
    /// A [`Budget`](crate::Budget) the embedder set on this engine ran out, and
    /// the run ended rather than spend past it.
    ///
    /// **Not a statement that the guest did anything wrong**, which is what
    /// separates it from every other variant here: a guest that loops forever
    /// is running legal machine code, and this is the ceiling the *caller* put
    /// under it. A consumer that classifies errors into "remu64 cannot do this"
    /// and "the trace is broken" wants a third bucket for this one.
    ///
    /// Raised between instructions, so guest state is the state after the last
    /// instruction that completed and RIP is where a resumption would start —
    /// except in a repeated string instruction, which is architecturally
    /// interruptible between iterations and leaves RIP *on* itself with `RCX`
    /// counting what is left.
    ///
    /// `resource` says which of the four ceilings it was.
    /// [`BudgetResource::unit`](crate::BudgetResource::unit) says what `limit`
    /// and `spent` are counted in — milliseconds for
    /// [`WallTime`](crate::BudgetResource::WallTime), bytes for
    /// [`HostMemory`](crate::BudgetResource::HostMemory), and a plain count for
    /// the other two. `spent` is the total at the moment of the refusal, so it
    /// is expressed in the same unit as `limit`.
    ///
    /// An engine with an instruction budget refuses before the next
    /// instruction or REP element; a call budget refuses admission to the next
    /// service. Both report `spent == limit`. A wall deadline may overshoot
    /// during in-flight work. A host-payload refusal reports actual retained
    /// bytes before the rejected allocation, which can be below the limit. See [`budget`](crate::budget).
    ///
    /// The three fields are inline rather than boxed because they come to 24
    /// bytes, which is exactly what the `String` variants already cost — the
    /// size assertions below this enum are what checked that, before and after
    /// the variant was added.
    BudgetExhausted {
        /// Which of the four resources ran out.
        resource: crate::budget::BudgetResource,
        /// The ceiling that was set, in `resource`'s unit.
        limit: u64,
        /// What had been spent when the run stopped, in the same unit. At or
        /// above `limit` for elapsed time; possibly below it for memory admission.
        spent: u64,
    },
}

/// The fields of [`EmulatorError::FarTransferChangesCodeWidth`], which are
/// boxed inside it.
///
/// They live in a struct rather than in the variant because the variant's
/// payload would otherwise be the widest in [`EmulatorError`] — 46 bytes —
/// and so would set the size of every `Result` the per-instruction path
/// returns, for a refusal that ends the run. Constructing one allocates; that
/// happens once, on the way out of a run that is over.
#[derive(Debug)]
pub struct FarTransferDetail {
    /// Address of the far transfer.
    pub address: u64,
    /// The instruction, as iced's `Code` name (`Jmp_ptr1632`, `Retfq`, …),
    /// which carries the operand size the frame was read at.
    pub instruction: String,
    /// The CS selector before the transfer.
    pub from_selector: u16,
    /// The CS selector the transfer would load.
    pub to_selector: u16,
    /// The offset it would continue at.
    pub target: u64,
    /// The code width the engine runs at, which is its mode.
    pub from_width: crate::EngineMode,
    /// What the code-segment model names `to_selector` as, if anything.
    pub to_width: Option<crate::EngineMode>,
}

/// The fields of [`EmulatorError::FarReturnToOuterPrivilege`], which are boxed
/// inside it. Boxed for the reason [`FarTransferDetail`] gives.
#[derive(Debug)]
pub struct FarReturnDetail {
    /// Address of the `RETF`.
    pub address: u64,
    /// The instruction, as iced's `Code` name (`Retfd`, `Retfq_imm16`, …).
    pub instruction: String,
    /// The CS selector before the return; its low two bits are the CPL.
    pub from_selector: u16,
    /// The CS selector popped; its low two bits are the outer level.
    pub to_selector: u16,
    /// The offset popped with it.
    pub target: u64,
}

/// Pin the measured hot-path return sizes: 32 bytes on x86-64, 24 on Win32 MSVC.
///
/// The number is measured, not added up from the fields: a probe of the form
/// `const _: [(); 0] = [(); size_of::<EmulatorError>()];` was compiled and the
/// mismatch it printed is the 32 below (stable 1.98.1, x86-64, 2026-09-23).
/// The same probe puts `Result<u64>` and `Result<()>` at 32 as well — the tag
/// of this enum leaves a niche wide enough for `Ok`'s payload, so a `Result`
/// built from it costs exactly what the error does and not a word more. Those
/// two are pinned below, because they are what the engine actually returns.
///
/// Why it is worth a line here at all: this type is the `E` of every `Result`
/// the per-instruction path returns — `read_operand`'s `Result<u64>`, the
/// `Result<()>` of every handler — so a variant that widens the enum widens
/// every one of those returns at once. That happened once already and nothing
/// said so: the two far-transfer variants took it from 32 bytes to 48 in
/// `5b26101`. They are boxed now (see [`FarTransferDetail`]), which is what
/// brought all three numbers back to 32 — measured before and after, in the
/// commit that did it, not inferred.
///
/// The same three probes were run again either side of
/// [`BudgetExhausted`](EmulatorError::BudgetExhausted) in wave 6 task H2-0, and
/// read 32 both times: a `(BudgetResource, u64, u64)` payload is 24 bytes, the
/// width the `String` variants already set, so it fits beside them without
/// widening the tag. That measurement is why those fields are inline and not in
/// a `Box` like the far-transfer details.
///
/// **Where the edge actually is was measured too, because guessing it was wrong
/// once.** The headroom is three 8-byte words, not two: the one-byte
/// `BudgetResource` costs nothing at all, because it sits in the padding beside
/// the discriminant rather than in the payload. A variant of
/// `{ BudgetResource, u64, u64, u64 }` still measures **32**; a fourth `u64`
/// takes it to **40**, and then all three assertions below fire together. So
/// the rule to carry forward is about words, not fields — and it is the
/// assertions rather than this paragraph that the next payload has to get past.
///
/// Written as `==` rather than `<=` on purpose. A shrink is as much a change
/// to the per-instruction path as a growth, so the next payload that moves
/// one of these has to say so in a reviewed diff rather than pass under a
/// ceiling. What is *not* claimed here is a speed win: whether 32 rather than
/// 48 costs anything on `hot_loop` is a question only an idle-host
/// `cargo xtask bench` answers, and it has not been asked yet.
// Guest bitness doesn't change these sizes; the compiler's host ABI does.
// The i686-pc-windows-msvc layout was measured separately for all three types.
// Keep the existing exact guard on other targets; don't silently widen it.
const HOT_RESULT_BYTES: usize = if cfg!(all(
    target_arch = "x86",
    target_os = "windows",
    target_env = "msvc"
)) {
    24
} else {
    32
};
const _: () = assert!(std::mem::size_of::<EmulatorError>() == HOT_RESULT_BYTES);
const _: () = assert!(std::mem::size_of::<Result<u64>>() == HOT_RESULT_BYTES);
const _: () = assert!(std::mem::size_of::<Result<()>>() == HOT_RESULT_BYTES);

/// `16`, `32` or `64`: the bits of a code width, for a message.
fn code_width_bits(width: crate::EngineMode) -> u32 {
    match width {
        crate::EngineMode::Mode16 => 16,
        crate::EngineMode::Mode32 => 32,
        crate::EngineMode::Mode64 => 64,
    }
}

impl fmt::Display for EmulatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            } => {
                write!(
                    f,
                    "Memory not mapped for {}-byte {} at address: {:#x}",
                    size, kind, address
                )
            }
            EmulatorError::PermissionDenied {
                address,
                size,
                kind,
            } => {
                write!(
                    f,
                    "Permission denied for {}-byte {} at address: {:#x}",
                    size, kind, address
                )
            }
            EmulatorError::InvalidInstruction(addr) => {
                write!(f, "Invalid instruction at address: {:#x}", addr)
            }
            EmulatorError::UnsupportedInstruction(instr) => {
                write!(f, "Unsupported instruction: {}", instr)
            }
            EmulatorError::FaultsInUserMode(what) => {
                write!(f, "Faults on real hardware in user mode: {}", what)
            }
            EmulatorError::InvalidRegister(reg) => write!(f, "Invalid register: {}", reg),
            EmulatorError::EmulationStopped => write!(f, "Emulation stopped"),
            EmulatorError::HookError(msg) => write!(f, "Hook error: {}", msg),
            EmulatorError::InvalidArgument(msg) => write!(f, "Invalid argument: {}", msg),
            EmulatorError::DivisionByZero => write!(f, "Division by zero"),
            EmulatorError::InvalidOperand => write!(f, "Invalid operand"),
            EmulatorError::UnsupportedOperandType => write!(f, "Unsupported operand type"),
            EmulatorError::InvalidOpcode => write!(f, "Invalid opcode (UD2 instruction)"),
            EmulatorError::UnalignedMemoryAccess(addr) => {
                write!(f, "Unaligned memory access at address: {:#x}", addr)
            }
            EmulatorError::InternalError(msg) => write!(f, "Internal error: {}", msg),
            EmulatorError::FarTransferChangesCodeWidth(detail) => {
                let FarTransferDetail {
                    address,
                    instruction,
                    from_selector,
                    to_selector,
                    target,
                    from_width,
                    to_width,
                } = &**detail;
                let from = code_width_bits(*from_width);
                write!(
                    f,
                    "Far transfer refused: {instruction} at {address:#x} goes from CS {from_selector:#06x} ({from}-bit code) to {to_selector:#06x}:{target:#x}, "
                )?;
                match to_width {
                    Some(to) => write!(
                        f,
                        "which the code-segment model names as {}-bit code; switching the code width is not implemented, and running on would decode the target as {from}-bit code",
                        code_width_bits(*to)
                    ),
                    None if *from_width == crate::EngineMode::Mode16 => write!(
                        f,
                        "another 16-bit segment: this engine's Mode16 is flat and applies no segment base, so a transfer to another segment would run the target at the wrong address; the code-segment model does not name it either (name it with Engine::set_code_segment_width only if its base really is the current one)"
                    ),
                    None => write!(
                        f,
                        "a selector the code-segment model does not name, so the engine cannot show the width is unchanged (name it with Engine::set_code_segment_width)"
                    ),
                }
            }
            EmulatorError::FarReturnToOuterPrivilege(detail) => {
                let FarReturnDetail {
                    address,
                    instruction,
                    from_selector,
                    to_selector,
                    target,
                } = &**detail;
                write!(
                    f,
                    "Far return refused: {instruction} at {address:#x} returns from CS {from_selector:#06x} (privilege level {}) to {to_selector:#06x}:{target:#x} (privilege level {}), a return to an outer privilege level, which also pops the outer SS:ESP; privilege levels are not modelled",
                    from_selector & 3,
                    to_selector & 3
                )
            }
            EmulatorError::BudgetExhausted {
                resource,
                limit,
                spent,
            } => {
                let unit = resource.unit();
                write!(
                    f,
                    "Budget exhausted: the engine's {resource} limit of {limit} {unit} was reached ({spent} {unit} spent)"
                )
            }
        }
    }
}

impl EmulatorError {
    /// Relabel a memory fault's [`AccessKind`], keeping its address and size.
    ///
    /// Only [`EmulatorError::UnmappedMemory`] and
    /// [`EmulatorError::PermissionDenied`] carry a kind; every other variant
    /// passes through untouched.
    ///
    /// This exists for the engine's instruction-fetch path.
    /// [`MemoryTrait::read`](crate::memory::MemoryTrait::read) has no way to
    /// know that a particular read is really a fetch, so it always reports
    /// [`AccessKind::Read`]; where the fetch path forwards such an error it
    /// rewrites the kind to [`AccessKind::Fetch`] on the way out.
    #[must_use]
    pub fn with_access_kind(self, kind: AccessKind) -> Self {
        match self {
            EmulatorError::UnmappedMemory { address, size, .. } => EmulatorError::UnmappedMemory {
                address,
                size,
                kind,
            },
            EmulatorError::PermissionDenied { address, size, .. } => {
                EmulatorError::PermissionDenied {
                    address,
                    size,
                    kind,
                }
            }
            other => other,
        }
    }
}

impl std::error::Error for EmulatorError {}

/// `Result` with this crate's error already filled in.
///
/// Shadows `std::result::Result` inside `remu64`, which is why the `impl`
/// blocks here write `std::result::Result` in full when they mean the standard
/// one.
pub type Result<T> = std::result::Result<T, EmulatorError>;
