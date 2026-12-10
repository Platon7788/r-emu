//! The interpreter: decode at RIP, execute, repeat.
//!
//! [`Engine`] is the whole public surface of a run. It is generic over its
//! memory ([`crate::memory::MemoryTrait`]) and over the page size,
//! holds a [`CpuState`] it will let you read and write
//! directly, and executes through
//! [`emu_start`](Engine::emu_start)/[`emu_start_with_hooks`](Engine::emu_start_with_hooks).
//! Instruction semantics live in the `instructions` submodules, split by family;
//! `evex.rs` is the guard that **refuses** AVX-512 encodings rather than running
//! them on the VEX handlers that would silently get them wrong.
//!
//! Two things a caller should know before reaching for the accessors:
//!
//! * **Register access has two lanes.** [`reg_read`](Engine::reg_read) and its
//!   siblings panic on a register of the wrong class; the
//!   [`try_reg_read`](Engine::try_reg_read) lane returns `Err`. The first is for
//!   callers that name the register in source, where a wrong class is a bug in
//!   the file you are reading. The second is for a register that came from
//!   somewhere else — decoded input, a protocol, a UI — where it is data.
//! * **Hooks are a trait, not a registry.** See [`crate::hooks`].
//!
//! What this engine deliberately does not model — the descriptor queries,
//! extended state beyond x87/SSE/AVX, and real-mode segmentation — is on the
//! [crate root](crate), together with which of them fail loudly and which one
//! does not.

mod aggregate_budget;
mod call_budget;
mod decode_cache;
mod dispatched;
mod stats;
pub use stats::EngineStats;
mod host_refusal;
use host_refusal::{Recovery, Worker};
mod instruction_budget;
mod wall_time_budget;
use instruction_budget::{InstructionBudget, Phase, RunScope};
mod evex;
mod mxcsr_profile;
pub use mxcsr_profile::MaskedSimdRunError;
pub(crate) mod instructions;

use core::cmp::Ordering;

use crate::DEFAULT_PAGE_SIZE;
use crate::OwnedMemory;
use crate::cpu::DescriptorTableRegister;
use crate::cpu::{CpuState, Flags, Register};
use crate::engine::decode_cache::DecodeCache;
use crate::engine::instructions::SseFloat;
use crate::engine::instructions::fp_exceptions::compare_flags;
use crate::engine::instructions::mask_to_width;
use crate::error::{AccessKind, EmulatorError, Result};
use crate::hooks::{
    CpuidOutcome, DescriptorTable, DescriptorTableOutcome, FaultOutcome, HookAction, HookManager,
    NoHooks, PortInOutcome, SystemRegister, SystemRegisterOutcome, TscOutcome, TscRead, XcrOutcome,
};
use crate::memory::{MemoryTrait, Permission, PermissionSpan};
use iced_x86::{
    Decoder, DecoderOptions, EncodingKind, Instruction, Mnemonic, OpKind, Register as IcedRegister,
};

/// The processor mode the engine decodes and executes in.
///
/// **This selects a decoding width and an address width. It does not select a
/// memory model: remu64 is flat-address-space only in all three modes.** The
/// engine reads this enum in exactly five places, of which **four are live**:
///
/// * [`Engine::stack_width`] — the width the *stack pointer* is masked to, so
///   `SP` wraps within 16 bits in `Mode16`. It is not the size of a push/pop
///   slot: that comes from iced's `Instruction::stack_pointer_increment`, and
///   therefore from the decode width, not from here.
/// * [`Engine::ip_width`] — the width the *instruction pointer* is masked to
///   after a sequential advance, so `EIP` wraps at 2^32 in `Mode32` and `IP` at
///   2^16 in `Mode16`. Added by task 113; before it, an instruction ending at
///   the top of a 32-bit address space advanced past it instead of wrapping.
/// * The decoder's bitness.
/// * The far-transfer width check — the width a far `JMP`/`CALL`/`RETF` must
///   stay at, compared against what
///   [`Engine::set_code_segment_width`] names for the new CS selector. The
///   mode is fixed, so a transfer to code of another width is refused rather
///   than decoded in this one; `tests/far_branch_test.rs` executes it.
/// * `calculate_memory_address`'s `CodeSize::Unknown` arm, which is a **dead
///   fallback**. iced stamps `code_size()` from the decoder's bitness, so
///   `Unknown` never occurs on a decoded instruction, and address truncation is
///   really driven by `inst.code_size()` — which the mode reaches through that
///   same bitness. Mutating this arm alone changes nothing observable.
///
/// Nothing else in the engine reads it, and in particular nothing derives a
/// segment base from it. `tests/mode16_semantics_test.rs` executes the two live
/// consults that existed when it was written — the stack pointer's width and the
/// decoder's bitness — plus the flat-address-space consequence below;
/// `tests/ip_width_test.rs` executes the third, which task 113 added.
///
/// A segment base is whatever a caller wrote into
/// [`CpuState::segments`](crate::CpuState) (see [`Engine::set_fs_base`]), it is
/// added only when the instruction carries an explicit segment prefix, and
/// loading a segment register writes the selector without touching the base. So
/// segmentation is a thing a *host* sets up for the guest, not something the
/// guest can establish for itself.
// `PartialEq`/`Eq` so a consumer can compare the mode a `trace::Trace` was
// taken in against the one it expects. Three fieldless variants; there is no
// second sensible definition of equality here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineMode {
    /// 16-bit decoding, a 2-byte stack slot with `SP` wrapping at 16 bits, and
    /// addresses truncated to 16 bits — **on a flat address space, with no
    /// real-mode segmentation**. This is the whole of what `Mode16` does, and
    /// `tests/mode16_semantics_test.rs` executes all of it.
    ///
    /// It is deliberately not a real-mode model, and the difference is not
    /// subtle: `mov ax, 0x1234` / `mov ds, ax` writes `ds.selector` and leaves
    /// `ds.base` alone, and a following `[bx]` carries no segment prefix so no
    /// base is added to it at all. On hardware that address is `DS * 16 + BX`;
    /// here it is `BX`. Anything that walks memory through segment registers —
    /// which is every real-mode program, a BIOS call, and a DOS binary — will
    /// read and write the wrong addresses without any error being raised.
    ///
    /// This is a decision (plan items P5.5 and X5), taken because there is no
    /// way to hold it honest: the differential oracle proves 32- and 64-bit
    /// behaviour against this CPU through a compatibility-mode excursion, and an
    /// exhaustive scan of every user-reachable descriptor on the development
    /// host found **no 16-bit code segment** to make the same excursion into. A
    /// segmentation model built here could be verified against the manual and
    /// against nothing else. Building one is a real project — descriptor caches,
    /// base-and-limit checks on every access, and the A20/wrap behaviour — and
    /// nothing in this workspace uses `Mode16` today, so it has not been built.
    /// Use `Mode16` to decode and execute 16-bit code in a flat space; do not
    /// use it to emulate a real-mode machine.
    Mode16,
    /// 32-bit decoding, a 4-byte stack slot, and addresses truncated to 32 bits.
    /// Protected-mode flat model: segment bases are zero unless a host sets
    /// them, which is what Win32 does anyway apart from `FS`.
    Mode32,
    /// 64-bit decoding, an 8-byte stack slot, and no address truncation. The
    /// mode everything else in this workspace runs in.
    Mode64,
}

/// Alignment policy for the seven legacy SHA-1/SHA-256 memory-source
/// instructions. This is a guest property, never inferred from the host.
/// It does not change CPUID, memory permissions, or any other SIMD operand.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ShaMemoryAlignment {
    /// Default guest: a memory source must be aligned to 16 bytes.
    #[default]
    Require16,
    /// Accept byte-aligned memory, as observed on the Ryzen 9 9950X3D.
    AllowUnaligned,
}

/// Replay policy for the upper halves of address-size-32 REP string
/// registers in long mode, before an element has completed. Select this
/// from the source machine's observed behavior, not the replay host's vendor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RepEntryWriteback {
    /// Historical guest: clear the high half of the count, and, for MOVS
    /// and STOS, of their updated pointers, on entry to the instruction.
    #[default]
    Eager,
    /// Keep upper halves until an element commits a write to that register.
    AfterFirstElement,
}

/// Status flags reported after an unresolved operand read in REPE/REPNE CMPS or SCAS.
/// This setting belongs to the captured guest, not the machine running the replay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RepReadFaultFlags {
    /// Restore the flags at instruction entry (Intel SDM, Vol. 2, REP prefixes).
    #[default]
    InstructionEntry,
    /// Preserve the latest completed comparison. Before the first comparison
    /// this is still the entry state. Select only when the source warrants it.
    LastComparison,
}

/// Which code segment `selector` names in `mode`: without its RPL bits in the
/// protected modes, exactly itself in the flat `Mode16`. See
/// [`Engine::set_code_segment_width`].
fn segment_key(mode: EngineMode, selector: u16) -> u16 {
    match mode {
        EngineMode::Mode16 => selector,
        EngineMode::Mode32 | EngineMode::Mode64 => selector & !3,
    }
}

/// Why a bounded start ended without an execution error.
///
/// This describes the condition the engine actually observed, not a guess
/// from the final RIP. It does not certify completion of a guest function.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStop {
    /// The next instruction address equalled the nonzero `until` address.
    Until,
    /// The per-call instruction admission limit was exhausted.
    InstructionLimit,
    /// The cooperative wall-clock deadline was observed to have expired.
    Timeout,
    /// Execution stopped independently of the three bounds (e.g. a hook).
    Stopped,
}

/// One emulated processor and the address space it runs in.
///
/// `M` is the memory backing and `PS` its page size; see
/// [`memory`](crate::memory) for what varies between backings.
///
/// [`cpu`](Self::cpu) and [`memory`](Self::memory) are public fields rather than
/// accessors on purpose. Setting up a run means writing registers and mapping
/// pages, resuming one means restoring a saved state, and inspecting one from a
/// hook means reading arbitrary parts of both — an accessor for each would be a
/// hundred methods that add nothing. The invariants the engine does hold for
/// itself are the ones a caller cannot see: `mode` and the stop flag are
/// private.
///
/// # Fork a stopped execution
///
/// Clone the **engine**, not just its CPU, when a branch needs the registers,
/// instruction pointer and guest writes from the same stop. The default
/// [`OwnedMemory`] is not cloneable. With [`CowMemory`](crate::CowMemory),
/// clones share the overlay until a write; cloning the base costs whatever
/// its own `Clone` costs. An `Arc` to an immutable base shares that base
/// without duplicating its bytes. Host callback side effects are not part
/// of the snapshot.
///
/// Here the first load has retired when the engine stops. Changing both
/// input vectors in a branch affects its *next* load, not the value already
/// in XMM0 or the saved engine's memory.
///
/// ```
/// use remu64::{CowMemory, Engine, EngineMode, OwnedMemory, Permission, Register, RunStop};
/// use remu64::{hooks::NoHooks, memory::MemoryTrait};
/// use std::sync::Arc;
///
/// let mut base = OwnedMemory::<4096>::new();
/// let start = 0x1000;
/// let data = 0x2000;
/// // movdqu xmm0,[rsi]; movdqu xmm1,[rsi+16]; pavgb xmm0,xmm1
/// let code = [0xf3,0x0f,0x6f,0x06, 0xf3,0x0f,0x6f,0x4e,0x10, 0x66,0x0f,0xe0,0xc1];
/// let end = start + code.len() as u64;
/// base.map(start, 4096, Permission::READ | Permission::EXEC)?;
/// base.write_code(start, &code)?;
/// base.map(data, 4096, Permission::READ | Permission::WRITE)?;
/// base.write(data, &[10; 16])?;
/// base.write(data + 16, &[20; 16])?;
///
/// let mut saved = Engine::new_memory(EngineMode::Mode64, CowMemory::new(Arc::new(base)));
/// saved.reg_write(Register::RSI, data);
/// assert_eq!(saved.emu_start_with_reason(start, end, 0, 1, &mut NoHooks)?,
///            RunStop::InstructionLimit);
/// let resume = saved.reg_read(Register::RIP);
/// assert_eq!(resume, start + 4);
///
/// let mut branch = saved.clone();
/// branch.memory.write(data, &[100; 16])?;
/// branch.memory.write(data + 16, &[50; 16])?;
/// for (engine, expected) in [(&mut branch, 30), (&mut saved, 15)] {
///     assert_eq!(engine.emu_start_with_reason(resume, end, 0, 2, &mut NoHooks)?,
///                RunStop::Until);
///     assert_eq!(engine.ymm_read(Register::YMM0)[0], u128::from_le_bytes([expected; 16]));
/// }
/// # Ok::<(), remu64::EmulatorError>(())
/// ```
#[derive(Clone)]
pub struct Engine<M: MemoryTrait<PS>, const PS: u64 = DEFAULT_PAGE_SIZE> {
    /// Architectural state: registers, flags, segments, x87, the TSC. Written
    /// directly to set a run up and read directly to inspect one.
    pub cpu: CpuState,
    /// The guest address space. Map pages here before running; seed their
    /// contents with [`write_code`](crate::memory::MemoryTrait::write_code),
    /// which is the one writer that ignores [`Permission`].
    pub memory: M,
    mode: EngineMode,
    /// Set by [`Engine::emu_stop`]. Nothing consumes it: it is cleared only at
    /// the entry of a run, so [`Engine::stop_requested`] still answers
    /// truthfully after the run a stop ended.
    stop_requested: bool,
    host_worker: Worker,
    simd_profile: mxcsr_profile::Admission,
    sha_memory_alignment: ShaMemoryAlignment,
    rep_entry_writeback: RepEntryWriteback,
    rep_read_fault_flags: RepReadFaultFlags,
    work: InstructionBudget,
    calls: call_budget::CallBudget,
    wall: wall_time_budget::WallTimeBudget,
    /// Decoded instructions, keyed by address and **validated against the bytes
    /// on every hit**, so that nothing a caller or a hook does to
    /// [`memory`](Self::memory) can make it answer with a stale instruction.
    ///
    /// Private, derived, and observable only as speed: it changes when bytes
    /// are decoded and never which encodings dispatch or how. It lives on the
    /// engine rather than on a run so that it survives across
    /// [`emu_start_with_hooks`](Self::emu_start_with_hooks) calls — a host that
    /// calls one guest function ten thousand times is the shape `rdex` has.
    /// Cloning an engine gives the clone an empty one; see
    /// `engine::decode_cache`.
    decode_cache: DecodeCache,
    /// The bytes of the instruction being dispatched, for
    /// [`instruction_bytes`](Self::instruction_bytes). Not guest state; see
    /// `engine::dispatched`.
    dispatched: dispatched::Dispatched,
    /// Slow-path counters for [`stats`](Self::stats); see `engine::stats`.
    counters: stats::Counters,
    /// Which code width each CS selector the embedder has named stands for —
    /// see [`set_code_segment_width`](Self::set_code_segment_width). Empty by
    /// default. Read only by a far transfer that changes the selector.
    code_segments: Vec<(u16, EngineMode)>,
}

/// `Engine` is `Send + Sync` whenever its memory is, and that is a contract:
/// `rdex::process_trait::VmMemory` is `Arc<dyn MemoryTrait + Send + Sync>` so
/// that an engine over a process memory can live in a salsa input and run on a
/// worker thread (VectRE, 2026-09-18). Every field is plain data or a memory;
/// the only interior mutability anywhere under an engine is the region hints
/// in `memory.rs`, which are atomic for this reason. A `Cell`, `Rc` or
/// `RefCell` added to `Engine` refuses to compile here, in the crate that
/// broke the contract, rather than one crate away in rdex's pin test.
const _: () = {
    crate::memory::assert_send_sync::<Engine<OwnedMemory>>();
};

impl Engine<OwnedMemory, DEFAULT_PAGE_SIZE> {
    /// An engine over a fresh [`OwnedMemory`] with nothing mapped and every
    /// register zero except the ones a real thread does not start at zero — see
    /// [`CpuState::new`](crate::CpuState::new) for `MXCSR`, `RFLAGS` and `CR0`.
    ///
    /// Fixed to the default memory and page size, so a caller writes
    /// `Engine::new(..)` without naming either. For any other backing use
    /// [`new_memory`](Engine::new_memory).
    pub fn new(mode: EngineMode) -> Self {
        Self {
            cpu: CpuState::new(),
            memory: OwnedMemory::new(),
            mode,
            stop_requested: false,
            host_worker: Worker::Ready,
            simd_profile: Default::default(),
            sha_memory_alignment: ShaMemoryAlignment::default(),
            rep_entry_writeback: RepEntryWriteback::default(),
            rep_read_fault_flags: RepReadFaultFlags::default(),
            work: InstructionBudget::default(),
            calls: Default::default(),
            wall: Default::default(),
            decode_cache: DecodeCache::new(),
            dispatched: Default::default(),
            counters: Default::default(),
            code_segments: Vec::new(),
        }
    }
}
impl<M: MemoryTrait<PS>, const PS: u64> Engine<M, PS> {
    /// Configure the backing's owned payload-byte ceiling while the engine is idle.
    /// A refused change leaves the previous ceiling intact. This is not an RSS
    /// limit; external providers and already-shared unmetered COW overlays may refuse
    /// enforcement. CPU snapshot/restore does not change backing policy.
    ///
    /// A metered COW execution using NoHooks restores scalar CPU state, stores
    /// and backing charges on a host-payload refusal. Completed REP elements
    /// remain retired. Opaque hooks can have externally visible effects; on
    /// HostMemory refusal that worker is terminal (see [`Self::requires_discard`]).
    /// Discard it and use a pre-run CPU and memory checkpoint. External effects
    /// and other resource ledgers require their own recovery policy. The
    /// checkpoint covers guest state, not external I/O by a backing provider.
    /// Its CPU scratch holds register state and the preimages of stores from
    /// the current scalar instruction or REP element, not the whole address space.
    pub fn set_host_byte_limit(&mut self, limit: Option<u64>) -> Result<()> {
        if self.work.phase != Phase::Idle {
            return Err(EmulatorError::InvalidArgument(
                "cannot replace host-byte limit during execution".into(),
            ));
        }
        self.memory.set_host_byte_limit(limit)
    }

    /// An engine over a memory the caller already has — a
    /// [`CowMemory`](crate::CowMemory) wrapping a minidump, a socket-backed
    /// peer, anything implementing the trait.
    ///
    /// Takes the backing by value. An engine owns its address space, which is
    /// what makes [`Engine`]`: Clone` mean something; share a backing between
    /// engines by making the shared part the *base* of two `CowMemory`s rather
    /// than by handing the same object to both.
    pub fn new_memory(mode: EngineMode, memory: M) -> Self {
        Self {
            cpu: CpuState::new(),
            memory,
            mode,
            stop_requested: false,
            host_worker: Worker::Ready,
            simd_profile: Default::default(),
            sha_memory_alignment: ShaMemoryAlignment::default(),
            rep_entry_writeback: RepEntryWriteback::default(),
            rep_read_fault_flags: RepReadFaultFlags::default(),
            work: InstructionBudget::default(),
            calls: Default::default(),
            wall: Default::default(),
            decode_cache: DecodeCache::new(),
            dispatched: Default::default(),
            counters: Default::default(),
            code_segments: Vec::new(),
        }
    }

    /// Request that emulation stop, from anywhere that holds `&mut Engine` —
    /// most usefully from inside a hook that has no other way to halt a run.
    /// Mirrors Unicorn's `uc_emu_stop`. The run ends cleanly with `Ok(())`;
    /// stopping is not an error.
    ///
    /// # Where the run actually stops
    ///
    /// The flag is checked at two boundaries, and **which one you hit decides
    /// whether the current instruction runs**:
    ///
    /// - **Before the instruction, RIP unchanged.** A stop from a hook that
    ///   runs before decoding finishes prevents the current instruction from
    ///   executing at all. Fetching has no guest-visible effect, so there is
    ///   nothing to finish. RIP still points *at* the instruction that did not
    ///   run.
    /// - **After the instruction, RIP past it.** A stop from a hook that runs
    ///   *during* execution lets the **current** instruction run to
    ///   completion; the engine then stops before the next one. Instructions
    ///   are never torn in half.
    ///
    /// Which hooks fall in which group — and how the five that answer a fault
    /// with an outcome say "stop" through that outcome instead of through this
    /// flag — is written down **once**, under "Steering emulation from a hook"
    /// on [`HookManager`]. It is deliberately not repeated here: two copies of
    /// that list drifted apart the first time a hook was added.
    ///
    /// The first case needs care when resuming. Because the flag is cleared at
    /// the entry of a run, calling
    /// [`emu_resume_with_hooks`](Self::emu_resume_with_hooks) with the same
    /// hooks re-runs the very fetch that stopped you, which stops you again at
    /// the same address: a livelock with no error to show for it. Either
    /// disarm the hook before resuming, or move RIP first.
    ///
    /// # A REP string operation is one instruction
    ///
    /// The legacy stop flag still finishes the current instruction. So
    /// `emu_stop()` from an
    /// `on_mem_write` hook on the first iteration of
    /// `rep stosb` with `RCX = 0x1000_0000` still runs all 268M iterations
    /// before the engine looks at the flag. For an opt-in pause between
    /// completed elements, use [`HookManager::on_rep_iteration`]. A nonzero
    /// `emu_start` timeout is also checked at those boundaries. `count`
    /// continues to count the REP as one instruction, not one per element.
    /// A nested run has its own stop request; its outcome does not clear
    /// or set a stop request in the calling run.
    pub fn emu_stop(&mut self) {
        self.stop_requested = true;
    }

    /// The stop flag of the active run or, while idle, the last top-level run.
    /// A run clears its flag on entry. A nested run restores its caller's
    /// flag on return; use [`emu_start_with_reason`](Self::emu_start_with_reason)
    /// to observe the nested outcome independently.
    /// A cooperative REP pause, including an in-flight timeout, also sets it.
    /// This flag alone does not identify the stop reason or prove completion.
    pub fn stop_requested(&self) -> bool {
        self.stop_requested
    }

    /// Read the emulated time-stamp counter and advance it — **exactly what
    /// `RDTSC` and `RDTSCP` do with no hook installed**, and the only thing
    /// they do.
    ///
    /// The counter is deterministic and advances by
    /// [`TSC_TICKS_PER_READ`](crate::cpu::TSC_TICKS_PER_READ) per read; it is
    /// not the host clock, deliberately, so that a trace which branches on the
    /// TSC takes the same path every run.
    ///
    /// Public so that a [`HookManager::on_rdtsc`]
    /// can build its answer on the engine's rather than re-deriving it, and so
    /// that a test can pin the default by value without going through an
    /// instruction. Calling it advances the counter, so calling it from a hook
    /// that then answers with its own value makes that read cost two ticks —
    /// which is the honest arithmetic, not a wart.
    pub fn tsc_default(&mut self) -> u64 {
        let tsc = self.cpu.tsc;
        self.cpu.tsc = tsc.wrapping_add(crate::cpu::TSC_TICKS_PER_READ);
        tsc
    }

    /// What `SGDT`/`SIDT` store with **no hook installed** — the engine's own
    /// `gdtr` or `idtr`, as a value.
    ///
    /// Public for [`HookManager::on_descriptor_table_read`]'s sake, on
    /// [`cpuid_default`](Self::cpuid_default)'s pattern: a hook that wants to
    /// change the base but keep the limit starts here rather than reaching into
    /// [`CpuState`] itself, and a test can pin the default by
    /// value without executing a store and reading memory back.
    ///
    /// The default is zeroed, which is the honest answer for an engine with no
    /// descriptor tables and, measured, the loudest of the machine-identity
    /// tells. The hook's documentation carries the numbers.
    pub fn descriptor_table_default(&self, table: DescriptorTable) -> DescriptorTableRegister {
        match table {
            DescriptorTable::Gdt => self.cpu.gdtr,
            DescriptorTable::Idt => self.cpu.idtr,
        }
    }

    /// What `SLDT`/`SMSW` store with **no hook installed** — the engine's own
    /// `ldtr` or `cr0`, as a value.
    ///
    /// `Ldtr` comes back zero-extended from the 16-bit register it is, which is
    /// also the width the storing instruction is held to; `Cr0` is the whole
    /// 64-bit register, and `SMSW`'s own memory/register rule decides how much
    /// of it is stored.
    ///
    /// Public for [`HookManager::on_system_register_read`]'s sake, on
    /// [`cpuid_default`](Self::cpuid_default)'s pattern.
    pub fn system_register_default(&self, reg: SystemRegister) -> u64 {
        match reg {
            SystemRegister::Ldtr => u64::from(self.cpu.ldtr),
            SystemRegister::Cr0 => self.cpu.cr0,
        }
    }

    /// # Panics
    ///
    /// If `reg` is a vector register. Callers that name the register in
    /// source cannot trip this; those handed one from elsewhere should use
    /// [`try_reg_read`](Self::try_reg_read).
    pub fn reg_read(&self, reg: Register) -> u64 {
        self.cpu.read_reg(reg)
    }

    /// Read a scalar register, returning `Err` instead of panicking when
    /// `reg` is one this accessor does not serve.
    ///
    /// **This is the lane for a register that came from somewhere else** - a
    /// decoded operand, a protocol message, a user typing a register name. The
    /// panicking [`reg_read`](Self::reg_read) is for callers that name the
    /// register in source, where a wrong class is a bug in the file you are
    /// reading rather than input to validate.
    ///
    /// Everything that fits in a `u64` is served: general-purpose registers at
    /// all four widths, `RIP`, `RFLAGS`, the mask registers, and the six segment
    /// registers - for which this returns the **selector**, not the base. Only
    /// `XMM*` and `YMM*` are refused, with an
    /// [`InvalidRegister`](crate::EmulatorError::InvalidRegister) naming the
    /// accessor that would have worked.
    pub fn try_reg_read(&self, reg: Register) -> Result<u64> {
        self.cpu.try_read_reg(reg)
    }

    /// # Panics
    ///
    /// If `reg` is a vector register. See [`reg_read`](Self::reg_read).
    pub fn reg_write(&mut self, reg: Register, value: u64) {
        self.cpu.write_reg(reg, value)
    }

    /// Write a scalar register, returning `Err` rather than panicking on the
    /// wrong class. See [`try_reg_read`](Self::try_reg_read) for which
    /// registers those are and why the two lanes exist.
    ///
    /// A narrow register writes the way the architecture says: `EAX` clears the
    /// high 32 bits of `RAX`, `AX` and `AL` leave them alone.
    pub fn try_reg_write(&mut self, reg: Register, value: u64) -> Result<()> {
        self.cpu.try_write_reg(reg, value)
    }

    /// # Panics
    ///
    /// If `reg` is not an XMM register. See [`reg_read`](Self::reg_read).
    pub fn xmm_read(&self, reg: Register) -> u128 {
        self.cpu.read_xmm(reg)
    }

    /// Read the low 128 bits of a vector register, or `Err` if `reg` is not an
    /// `XMM*`. The fallible lane of [`xmm_read`](Self::xmm_read); see
    /// [`try_reg_read`](Self::try_reg_read) for the distinction.
    pub fn try_xmm_read(&self, reg: Register) -> Result<u128> {
        self.cpu.try_read_xmm(reg)
    }

    /// Write the low 128 bits of `reg`, **zeroing the upper 128** — see
    /// [`try_xmm_write`](Self::try_xmm_write), which this is the panicking lane
    /// of.
    ///
    /// # Panics
    ///
    /// If `reg` is not an XMM register. See [`reg_read`](Self::reg_read).
    pub fn xmm_write(&mut self, reg: Register, value: u128) {
        self.cpu.write_xmm(reg, value);
    }

    /// Write the low 128 bits of a vector register, **zeroing the upper 128** —
    /// the VEX rule, which is what a caller setting up guest state almost always
    /// wants. `Err` if `reg` is not an `XMM*`.
    ///
    /// If you need the legacy-SSE behaviour, where bits 255:128 survive, this is
    /// not it: go through
    /// [`CpuState::try_write_xmm_legacy`](crate::CpuState::try_write_xmm_legacy)
    /// on [`Engine::cpu`]. The engine exposes only the zeroing form because a
    /// host writing an XMM register between runs has no meaningful upper half to
    /// preserve, and silently leaving stale AVX bytes behind is the failure that
    /// costs an afternoon.
    pub fn try_xmm_write(&mut self, reg: Register, value: u128) -> Result<()> {
        self.cpu.try_write_xmm(reg, value)
    }

    /// # Panics
    ///
    /// If `reg` is not a YMM register. See [`reg_read`](Self::reg_read).
    pub fn ymm_read(&self, reg: Register) -> [u128; 2] {
        self.cpu.read_ymm(reg)
    }

    /// Read a whole 256-bit vector register as `[low_128, high_128]`, or `Err`
    /// if `reg` is not a `YMM*`.
    ///
    /// `XMM*` is refused rather than widened: the two register names denote the
    /// same storage, so silently accepting one here would hide which half a
    /// caller meant.
    pub fn try_ymm_read(&self, reg: Register) -> Result<[u128; 2]> {
        self.cpu.try_read_ymm(reg)
    }

    /// # Panics
    ///
    /// If `reg` is not a YMM register. See [`reg_read`](Self::reg_read).
    pub fn ymm_write(&mut self, reg: Register, value: [u128; 2]) {
        self.cpu.write_ymm(reg, value);
    }

    /// Write both halves of a 256-bit vector register, or `Err` if `reg` is
    /// not a `YMM*`.
    pub fn try_ymm_write(&mut self, reg: Register, value: [u128; 2]) -> Result<()> {
        self.cpu.try_write_ymm(reg, value)
    }

    /// A full copy of the architectural state, for restoring later with
    /// [`context_restore`](Self::context_restore).
    ///
    /// Registers only - **not** memory. Saving and restoring a context around a
    /// call does not undo what that call stored, which is what
    /// [`CowMemory::reset_to_base`](crate::CowMemory::reset_to_base) is for.
    ///
    /// This is also the reference a [`Trace`](crate::trace::Trace) is checked
    /// against: replaying a trace's deltas onto its initial state must be
    /// bit-equal to this, which is why every field of [`CpuState`] has a delta
    /// arm.
    pub fn context_save(&self) -> CpuState {
        self.cpu.clone()
    }

    /// Overwrite the architectural state wholesale. The inverse of
    /// [`context_save`](Self::context_save), and like it, memory is untouched.
    pub fn context_restore(&mut self, state: &CpuState) {
        self.cpu = state.clone();
    }

    /// Run a closure with the current guest registers and restore every field of
    /// [`CpuState`] when it returns (including an `Err`) or unwinds. The closure
    /// receives this engine, not a clone, and its return value is passed through.
    /// Nested calls restore their own entry states.
    ///
    /// This is a CPU scope, **not a transaction on the engine**. Memory writes,
    /// hooks' external effects and engine configuration are not reverted. Use
    /// [`CowMemory::reset_to_base`](crate::CowMemory::reset_to_base) separately
    /// if the whole memory overlay should be discarded.
    pub fn with_saved_cpu_context<R>(&mut self, run: impl FnOnce(&mut Self) -> R) -> R {
        struct Restore<'a, M: MemoryTrait<PS>, const PS: u64> {
            engine: &'a mut Engine<M, PS>,
            saved: CpuState,
        }
        impl<M: MemoryTrait<PS>, const PS: u64> Drop for Restore<'_, M, PS> {
            fn drop(&mut self) {
                std::mem::swap(&mut self.engine.cpu, &mut self.saved);
            }
        }

        let saved = self.context_save();
        let guard = Restore {
            engine: self,
            saved,
        };
        run(guard.engine)
    }

    /// `RFLAGS`, as a [`Flags`] rather than as bits.
    ///
    /// A convenience over `engine.cpu.rflags`, which is public. [`Flags`] names
    /// only the bits the architecture defines, so `flags_read().bits()` is not
    /// necessarily every bit the register holds - a trace records the raw `u64`
    /// for that reason.
    pub fn flags_read(&self) -> Flags {
        self.cpu.rflags
    }

    /// Set the linear base address of the GS segment. On x64 Windows this is
    /// the TEB pointer, which user-mode code reaches through `gs:[X]`.
    ///
    /// The base is a thing the **host** establishes for the guest: loading a
    /// segment register from guest code writes the selector and leaves the base
    /// alone, so a run against a minidump has to be told the TEB address here
    /// rather than expecting the guest to install it. The 32-bit counterpart is
    /// [`set_fs_base`](Self::set_fs_base).
    pub fn set_gs_base(&mut self, base: u64) {
        self.cpu.segments.gs.base = base;
    }

    /// Set the linear base address of the FS segment. On x86 Windows
    /// this is the TEB pointer (accessed via `fs:[X]` reads in
    /// user-mode code). On x64 Windows FS is unused for that role
    /// (GS is used instead — see `set_gs_base`).
    pub fn set_fs_base(&mut self, base: u64) {
        self.cpu.segments.fs.base = base;
    }

    /// Width in bytes the **stack pointer** is masked to in the current mode, so
    /// that `SP` wraps at 16 bits in `Mode16` and `ESP` at 32 in `Mode32`.
    ///
    /// This is not the size of a push/pop slot. Every caller takes that from
    /// `stack_operand_size` — iced's `stack_pointer_increment` for the decoded
    /// instruction — and uses this only to mask `RSP` before and after moving
    /// it. The two agree in ordinary code and are separable at a wrap, which is
    /// what `tests/mode16_semantics_test.rs` separates them with.
    pub fn stack_width(&self) -> usize {
        match self.mode {
            EngineMode::Mode64 => 8,
            EngineMode::Mode32 => 4,
            EngineMode::Mode16 => 2,
        }
    }

    /// Width in bytes the **instruction pointer** is masked to in the current
    /// mode, so that `EIP` wraps at 2^32 in `Mode32` and `IP` at 2^16 in
    /// `Mode16`. The counterpart of [`Engine::stack_width`], and deliberately
    /// the same shape: three arms and no wildcard, because a wildcard equal to
    /// the widest arm shadows that arm and makes it untestable — the idiom
    /// commit `f070a5a` removed from three other width helpers.
    ///
    /// Only the *sequential* advance is masked with this, in two places: the
    /// `rip += len` at the end of an instruction and the running address the
    /// fetch loop reads the next chunk from. Branch targets do not need it:
    /// iced's `near_branch_target()` is already the mode's width, a `JMP r/m32`
    /// reads a 32-bit register, and a `RET` reads a 4-byte stack slot — all
    /// three are within 2^32 by construction. `emu_start`'s initial `RIP` is not
    /// masked either, because that is a value the *host* supplied and silently
    /// truncating it would hide a caller's mistake rather than model a
    /// processor's wrap.
    ///
    /// The `Mode16 => 2` arm is the architecture (SDM Vol. 1 §3.5: with a 16-bit
    /// code segment the upper two bytes of `EIP` are not used) applied to a mode
    /// this engine already documents as flat-address-space only. It is the same
    /// bargain `stack_width` already strikes for `SP`, and it means `Mode16` code
    /// above 64 KiB executes one instruction and then wraps — which is what
    /// hardware does with no segment base, and what `Mode16`'s doc comment
    /// already warns about for every other address this mode computes.
    pub fn ip_width(&self) -> usize {
        match self.mode {
            EngineMode::Mode64 => 8,
            EngineMode::Mode32 => 4,
            EngineMode::Mode16 => 2,
        }
    }

    /// Select the long-mode addr32 REP entry policy. Engine clones preserve
    /// it; restoring CPU registers does not select a policy for a new engine.
    pub fn with_rep_entry_writeback(mut self, policy: RepEntryWriteback) -> Self {
        self.rep_entry_writeback = policy;
        self
    }

    /// The REP replay policy selected for this guest.
    pub fn rep_entry_writeback(&self) -> RepEntryWriteback {
        self.rep_entry_writeback
    }

    /// Select flags for a repeated comparison returning a typed unmapped or
    /// permission-denied operand read. Does not change quotas, cooperative
    /// stops, successful comparisons or which accesses are allowed.
    pub fn with_rep_read_fault_flags(mut self, policy: RepReadFaultFlags) -> Self {
        self.rep_read_fault_flags = policy;
        self
    }

    /// The guest replay policy for repeated comparison read errors.
    pub fn rep_read_fault_flags(&self) -> RepReadFaultFlags {
        self.rep_read_fault_flags
    }

    /// Choose how this guest handles legacy SHA memory operands. Cloning the
    /// engine preserves this choice; changing it does not alter operand data.
    pub fn with_sha_memory_alignment(mut self, alignment: ShaMemoryAlignment) -> Self {
        self.sha_memory_alignment = alignment;
        self
    }

    /// The legacy SHA memory alignment selected for this engine.
    pub fn sha_memory_alignment(&self) -> ShaMemoryAlignment {
        self.sha_memory_alignment
    }

    /// The mode this engine decodes and executes in.
    ///
    /// Added because a `HookManager` — a tracer, most of all — has to know the
    /// bitness of the code it is watching in order to record it usefully, and
    /// `EngineMode` was write-only: `Engine::new` took it and nothing gave it
    /// back. The information was already reachable through
    /// [`Engine::stack_width`], which is 8, 4 or 2 for the three modes, so this
    /// exposes nothing new — it just stops callers inferring a mode from a
    /// stack slot width.
    pub fn mode(&self) -> EngineMode {
        self.mode
    }

    /// Tell the engine that CS selector `selector` is a code segment of width
    /// `width`. Naming the same code segment again replaces what was named.
    ///
    /// # Why the engine has to be told
    ///
    /// The mode is fixed when the engine is built, and there is no GDT for a
    /// selector's width to be read from. A far `JMP`, far `CALL` or `RETF`
    /// that loads a selector for a code segment of another width would, on
    /// hardware, switch the code width; here it would go on decoding the
    /// target in the old one, which is a silently wrong answer. So a far
    /// transfer runs only if this model names the target segment at the
    /// engine's own width, or names nothing for it and it is the segment
    /// already in CS. Otherwise it is refused as
    /// [`EmulatorError::FarTransferChangesCodeWidth`]
    /// — both when the model names another width (switching is not
    /// implemented) and when it names nothing (the engine cannot show the
    /// width is unchanged). The current segment is checked too: an engine left
    /// on a CS its own model names at another width refuses even a transfer
    /// that keeps the selector.
    ///
    /// Which selector is which width is the operating system's knowledge, not
    /// the processor's, so it is the embedder's to supply. On Windows under
    /// WOW64, `0x23` is 32-bit compatibility mode and `0x33` is 64-bit mode;
    /// `rdex`'s `VMContext` registers exactly those two. The engine starts
    /// with nothing named.
    ///
    /// # What "the same code segment" is
    ///
    /// In `Mode32` and `Mode64` a selector's low two bits are its requested
    /// privilege level (RPL), not part of which descriptor it names, so the
    /// model is keyed by `selector & !3`: `0x20` and `0x23` are one segment,
    /// and a far `JMP`/`CALL` to either from CPL 3 loads `0x23`
    /// (`CS(RPL) <- CPL`, SDM Vol. 2, JMP/CALL). A `RETF` whose popped RPL is
    /// below the CPL faults (`#GP`), and one above it — a return to an outer
    /// privilege level — is refused as
    /// [`EmulatorError::FarReturnToOuterPrivilege`].
    /// `Mode16` is this engine's flat 16-bit mode, not protected mode: it has
    /// no RPL, and its selectors match exactly.
    pub fn set_code_segment_width(&mut self, selector: u16, width: EngineMode) {
        let key = self.code_segment_key(selector);
        match self
            .code_segments
            .iter_mut()
            .find(|(s, _)| segment_key(self.mode, *s) == key)
        {
            Some(entry) => *entry = (selector, width),
            None => self.code_segments.push((selector, width)),
        }
    }

    /// The width [`set_code_segment_width`](Self::set_code_segment_width)
    /// named for the code segment `selector` names — RPL ignored in `Mode32`
    /// and `Mode64`, exact in `Mode16` — or `None` if nothing did.
    pub fn code_segment_width(&self, selector: u16) -> Option<EngineMode> {
        let key = self.code_segment_key(selector);
        self.code_segments
            .iter()
            .find(|(s, _)| segment_key(self.mode, *s) == key)
            .map(|&(_, width)| width)
    }

    /// Which code segment `selector` names, for the model: the selector
    /// without its RPL in `Mode32`/`Mode64`, the selector itself in `Mode16`.
    pub(crate) fn code_segment_key(&self, selector: u16) -> u16 {
        segment_key(self.mode, selector)
    }

    /// Start emulation with default no-op hooks.
    ///
    /// `timeout` is in microseconds and `0` means no timeout. **It is measured
    /// against the host wall clock, so a run bounded only by `timeout` is not
    /// reproducible** — the number of instructions executed before it fires
    /// varies with host speed and load. For a deterministic bound use `count`
    /// (`0` means unlimited). A decoded instruction that runs or is skipped,
    /// or a decode failure the invalid hook handles, uses one slot. A repeated
    /// string instruction still uses one slot. The count is checked before
    /// fetching the next instruction. `until` stops at the given address
    /// (`0` means no address stop).
    ///
    /// A nonzero timeout is also checked between REP string elements. It is
    /// cooperative: an element or callback already in flight is not preempted.
    /// A paused repeat retains its remaining count and instruction pointer;
    /// resuming with a new run does not inherit the previous run's deadline.
    pub fn emu_start(&mut self, begin: u64, until: u64, timeout: u64, count: usize) -> Result<()> {
        let mut no_hooks = NoHooks;
        self.emu_start_with_hooks(begin, until, timeout, count, &mut no_hooks)
    }

    /// Execute from the current instruction pointer. Clears the stop flag on
    /// entry but does not reset guest registers or memory. A previous call's
    /// address stop, timeout and instruction count are **not** inherited.
    /// Supply your own stopping hook, or use
    /// [`emu_start_with_hooks`](Self::emu_start_with_hooks) with the current RIP
    /// and fresh bounds. A normal stop returns `Ok(())`, an execution error
    /// returns `Err`.
    pub fn emu_resume_with_hooks<H: HookManager<M, PS>>(&mut self, hooks: &mut H) -> Result<()> {
        if self.work.enabled() || self.wall.limit.is_some() || self.simd_profile.active() {
            return self.emu_start_with_hooks(self.cpu.rip, 0, 0, 0, hooks);
        }
        let scope = RunScope::enter(self)?;
        scope.engine.stop_requested = false;
        if let Some(plain) = hooks.as_no_hooks() {
            return ExecutionContext::new(scope.engine, plain, true).emu_resume();
        }
        ExecutionContext::new(scope.engine, hooks, false).emu_resume()
    }

    /// Start emulation at `begin` with a [`HookManager`] installed. The full
    /// form of [`emu_start`](Self::emu_start), whose bounds — `until`,
    /// `timeout`, `count` — mean exactly the same thing here.
    ///
    /// The hook is borrowed for the run rather than held by the engine, which
    /// is what lets it own state the caller reads afterwards (a
    /// [`DeltaRecorder`](crate::trace::DeltaRecorder) is exactly that) without
    /// any interior mutability. It also means a hook cannot outlive the call:
    /// resuming a stopped run installs it again.
    ///
    /// Clears the stop flag on entry, so a run that a previous hook stopped
    /// restarts rather than returning immediately. See
    /// [`HookManager`] for what a hook may and may
    /// not change while it holds the engine.
    ///
    /// For memory backings with different rights inside a page, the
    /// decoded byte range is checked after fetching and before the code
    /// hook (including on a decode-cache hit). An exact-range refusal
    /// returns a fetch error directly: the already fetched bytes are not
    /// replayed through mapping or protection hooks. A caller may
    /// repair the mapping explicitly and resume at the same address.
    /// Existing fetch and page-start repair callbacks are unchanged.
    pub fn emu_start_with_hooks<H: HookManager<M, PS>>(
        &mut self,
        begin: u64,
        until: u64,
        timeout: u64,
        count: usize,
        hooks: &mut H,
    ) -> Result<()> {
        self.emu_start_with_reason(begin, until, timeout, count, hooks)
            .map(|_| ())
    }

    /// Like [`Self::emu_start_with_hooks`], but reports the observed clean
    /// stop. Pass [`crate::hooks::NoHooks`] for an uninstrumented run.
    /// At the same instruction boundary, `until` wins over timeout, then
    /// count. A prior stop request need not reach that boundary check.
    /// Execution errors propagate unchanged. No reason persists across runs.
    pub fn emu_start_with_reason<H: HookManager<M, PS>>(
        &mut self,
        begin: u64,
        until: u64,
        timeout: u64,
        count: usize,
        hooks: &mut H,
    ) -> Result<RunStop> {
        // Select at entry. Ordinary hot dispatch retains its no-op admission closure.
        if self.simd_profile.active() {
            if let Some(plain) = hooks.as_no_hooks() {
                return ExecutionContext::new(self, plain, true).emu_start(
                    begin,
                    until,
                    timeout,
                    count,
                    Self::admit_masked_simd,
                );
            }
            return ExecutionContext::new(self, hooks, false).emu_start(
                begin,
                until,
                timeout,
                count,
                Self::admit_masked_simd,
            );
        }
        if let Some(plain) = hooks.as_no_hooks() {
            return ExecutionContext::new(self, plain, true).emu_start(
                begin,
                until,
                timeout,
                count,
                |_, _| Ok(()),
            );
        }
        ExecutionContext::new(self, hooks, false)
            .emu_start(begin, until, timeout, count, |_, _| Ok(()))
    }
}

/// Does this x87 instruction record its own address in the FPU instruction
/// pointer (FIP)?
///
/// Per Intel SDM Vol. 1 8.1.8 every x87 instruction does, *except* the control
/// subset — FNINIT, FNCLEX, FNSTSW, FNSTCW, FNSTENV, FNSAVE, FLDCW, FLDENV,
/// FRSTOR. That exception is precisely what makes the packer `GetEIP` idiom
/// `fldz; fnstenv [esp-0Ch]; pop eax` yield the address of the `fldz`.
///
/// The 287-era leftovers `FNENI`, `FNDISI` and `FNSETPM` are *absent*, and that
/// is a measurement too: on this host `fldz; fneni; fnstenv` reports the
/// `FLDZ`'s address, so they are in the control subset with `FNSTENV` and not
/// with `FNOP`. `FFREEP`, `FSTPNCE`, `FBLD` and `FBSTP` are present for the same
/// reason in the other direction — each of them moves FIP to its own address.
/// `obsolete_287_control_instructions`, `undocumented_free_and_store_aliases`
/// and `packed_decimal_stores` in `tests/differential/x87.rs` carry a
/// `fip_case` apiece for all seven, so both halves are held by execution.
///
/// Listed positively rather than derived from iced's CPUID data, which spreads
/// x87 over FPU/FPU287/FPU387/FPU_and_CMOV; extend it alongside any new x87
/// handler.
fn updates_fpu_instruction_pointer(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Fld
            | Mnemonic::Fld1
            | Mnemonic::Fldz
            | Mnemonic::Fst
            | Mnemonic::Fstp
            | Mnemonic::Fadd
            | Mnemonic::Faddp
            | Mnemonic::Fsub
            | Mnemonic::Fsubp
            | Mnemonic::Fsubr
            | Mnemonic::Fsubrp
            | Mnemonic::Fmul
            | Mnemonic::Fmulp
            | Mnemonic::Fdiv
            | Mnemonic::Fdivp
            | Mnemonic::Fdivr
            | Mnemonic::Fdivrp
            | Mnemonic::Fild
            | Mnemonic::Fcom
            | Mnemonic::Fcomp
            | Mnemonic::Fcompp
            | Mnemonic::Fucom
            | Mnemonic::Fucomp
            | Mnemonic::Fucompp
            | Mnemonic::Fcomi
            | Mnemonic::Fcomip
            | Mnemonic::Fucomi
            | Mnemonic::Fucomip
            | Mnemonic::Fist
            | Mnemonic::Fistp
            | Mnemonic::Fisttp
            | Mnemonic::Fiadd
            | Mnemonic::Fimul
            | Mnemonic::Fisub
            | Mnemonic::Fisubr
            | Mnemonic::Fidiv
            | Mnemonic::Fidivr
            | Mnemonic::Ficom
            | Mnemonic::Ficomp
            | Mnemonic::Ftst
            | Mnemonic::Fxam
            | Mnemonic::Fxtract
            | Mnemonic::Fsqrt
            | Mnemonic::Fabs
            | Mnemonic::Fchs
            | Mnemonic::Frndint
            | Mnemonic::Fprem
            | Mnemonic::Fprem1
            | Mnemonic::Fscale
            | Mnemonic::F2xm1
            | Mnemonic::Fyl2x
            | Mnemonic::Fyl2xp1
            | Mnemonic::Fsin
            | Mnemonic::Fcos
            | Mnemonic::Fsincos
            | Mnemonic::Fptan
            | Mnemonic::Fpatan
            | Mnemonic::Fldpi
            | Mnemonic::Fldl2e
            | Mnemonic::Fldl2t
            | Mnemonic::Fldlg2
            | Mnemonic::Fldln2
            | Mnemonic::Fxch
            | Mnemonic::Fdecstp
            | Mnemonic::Fincstp
            | Mnemonic::Ffree
            | Mnemonic::Ffreep
            | Mnemonic::Fstpnce
            | Mnemonic::Fbld
            | Mnemonic::Fbstp
            | Mnemonic::Fcmovb
            | Mnemonic::Fcmove
            | Mnemonic::Fcmovbe
            | Mnemonic::Fcmovu
            | Mnemonic::Fcmovnb
            | Mnemonic::Fcmovne
            | Mnemonic::Fcmovnbe
            | Mnemonic::Fcmovnu
            | Mnemonic::Fnop
    )
}

/// Every `iced_x86::Register` this engine models, as the register it models it
/// with, and `None` for every one it does not.
///
/// **This is a mapping and not an error path, and separating the two is the
/// point of it.** The version this replaced answered both questions in one
/// `match` that returned `Result<Register>`, and what that compiled to was not
/// a mapping: 147 arms of `Ok(Register::X)` plus one arm that builds a
/// `String`, monomorphised per `Engine` instantiation, is far too large to
/// inline, so every one of its ~460 call sites paid a `call`, a 96-byte stack
/// frame, an indirect `jmp` through a 180-entry jump table, and a store of the
/// two live bytes into the 32-byte `Result` the caller had to hand it a slot
/// for. The `Result` is 32 bytes because `EmulatorError::UnmappedMemory` is,
/// and a register conversion that cannot fail still pays for the size of the
/// error it will not return.
///
/// Returning `Option<Register>` makes every arm a constant and the default arm
/// a constant too, which is the shape LLVM lowers to a **data** lookup table
/// rather than a jump table — a bounds check and one `movzbl` from a 256-byte
/// array, with no indirect branch to mispredict. It also makes the function
/// small enough to inline, which is the larger half: the call, the frame and
/// the `sret` store all go away with it.
///
/// It is `const fn` so that the table is built at compile time and so that a
/// caller in const context can use it; it takes no `self` so that one copy
/// serves every `Engine<M, PS>` rather than one per instantiation.
///
/// The arms are the ones the `Result`-returning match had, mechanically
/// rewritten rather than retyped. `register_map_tests` at the foot of this
/// file is what holds that true: it walks all 256 `iced_x86::Register`
/// discriminants and checks this function against the *names*, which is a
/// check independent of the arm it is checking, so a transcription slip is a
/// red test rather than a register that silently emulates the wrong one.
#[inline]
const fn map_iced_register(iced_reg: IcedRegister) -> Option<Register> {
    use IcedRegister as IR;
    match iced_reg {
        IR::RAX => Some(Register::RAX),
        IR::RBX => Some(Register::RBX),
        IR::RCX => Some(Register::RCX),
        IR::RDX => Some(Register::RDX),
        IR::RSI => Some(Register::RSI),
        IR::RDI => Some(Register::RDI),
        IR::RBP => Some(Register::RBP),
        IR::RSP => Some(Register::RSP),
        IR::R8 => Some(Register::R8),
        IR::R9 => Some(Register::R9),
        IR::R10 => Some(Register::R10),
        IR::R11 => Some(Register::R11),
        IR::R12 => Some(Register::R12),
        IR::R13 => Some(Register::R13),
        IR::R14 => Some(Register::R14),
        IR::R15 => Some(Register::R15),
        IR::EAX => Some(Register::EAX),
        IR::EBX => Some(Register::EBX),
        IR::ECX => Some(Register::ECX),
        IR::EDX => Some(Register::EDX),
        IR::ESI => Some(Register::ESI),
        IR::EDI => Some(Register::EDI),
        IR::EBP => Some(Register::EBP),
        IR::ESP => Some(Register::ESP),
        IR::R8D => Some(Register::R8D),
        IR::R9D => Some(Register::R9D),
        IR::R10D => Some(Register::R10D),
        IR::R11D => Some(Register::R11D),
        IR::R12D => Some(Register::R12D),
        IR::R13D => Some(Register::R13D),
        IR::R14D => Some(Register::R14D),
        IR::R15D => Some(Register::R15D),
        IR::RIP => Some(Register::RIP),
        // 16-bit registers
        IR::AX => Some(Register::AX),
        IR::BX => Some(Register::BX),
        IR::CX => Some(Register::CX),
        IR::DX => Some(Register::DX),
        IR::SI => Some(Register::SI),
        IR::DI => Some(Register::DI),
        IR::BP => Some(Register::BP),
        IR::SP => Some(Register::SP),
        IR::R8W => Some(Register::R8W),
        IR::R9W => Some(Register::R9W),
        IR::R10W => Some(Register::R10W),
        IR::R11W => Some(Register::R11W),
        IR::R12W => Some(Register::R12W),
        IR::R13W => Some(Register::R13W),
        IR::R14W => Some(Register::R14W),
        IR::R15W => Some(Register::R15W),
        // 8-bit registers
        IR::AL => Some(Register::AL),
        IR::BL => Some(Register::BL),
        IR::CL => Some(Register::CL),
        IR::DL => Some(Register::DL),
        IR::AH => Some(Register::AH),
        IR::BH => Some(Register::BH),
        IR::CH => Some(Register::CH),
        IR::DH => Some(Register::DH),
        IR::SIL => Some(Register::SIL),
        IR::DIL => Some(Register::DIL),
        IR::BPL => Some(Register::BPL),
        IR::SPL => Some(Register::SPL),
        IR::R8L => Some(Register::R8B),
        IR::R9L => Some(Register::R9B),
        IR::R10L => Some(Register::R10B),
        IR::R11L => Some(Register::R11B),
        IR::R12L => Some(Register::R12B),
        IR::R13L => Some(Register::R13B),
        IR::R14L => Some(Register::R14B),
        IR::R15L => Some(Register::R15B),
        // YMM registers
        IR::YMM0 => Some(Register::YMM0),
        IR::YMM1 => Some(Register::YMM1),
        IR::YMM2 => Some(Register::YMM2),
        IR::YMM3 => Some(Register::YMM3),
        IR::YMM4 => Some(Register::YMM4),
        IR::YMM5 => Some(Register::YMM5),
        IR::YMM6 => Some(Register::YMM6),
        IR::YMM7 => Some(Register::YMM7),
        IR::YMM8 => Some(Register::YMM8),
        IR::YMM9 => Some(Register::YMM9),
        IR::YMM10 => Some(Register::YMM10),
        IR::YMM11 => Some(Register::YMM11),
        IR::YMM12 => Some(Register::YMM12),
        IR::YMM13 => Some(Register::YMM13),
        IR::YMM14 => Some(Register::YMM14),
        IR::YMM15 => Some(Register::YMM15),
        IR::YMM16 => Some(Register::YMM16),
        IR::YMM17 => Some(Register::YMM17),
        IR::YMM18 => Some(Register::YMM18),
        IR::YMM19 => Some(Register::YMM19),
        IR::YMM20 => Some(Register::YMM20),
        IR::YMM21 => Some(Register::YMM21),
        IR::YMM22 => Some(Register::YMM22),
        IR::YMM23 => Some(Register::YMM23),
        IR::YMM24 => Some(Register::YMM24),
        IR::YMM25 => Some(Register::YMM25),
        IR::YMM26 => Some(Register::YMM26),
        IR::YMM27 => Some(Register::YMM27),
        IR::YMM28 => Some(Register::YMM28),
        IR::YMM29 => Some(Register::YMM29),
        IR::YMM30 => Some(Register::YMM30),
        IR::YMM31 => Some(Register::YMM31),
        // XMM registers
        IR::XMM0 => Some(Register::XMM0),
        IR::XMM1 => Some(Register::XMM1),
        IR::XMM2 => Some(Register::XMM2),
        IR::XMM3 => Some(Register::XMM3),
        IR::XMM4 => Some(Register::XMM4),
        IR::XMM5 => Some(Register::XMM5),
        IR::XMM6 => Some(Register::XMM6),
        IR::XMM7 => Some(Register::XMM7),
        IR::XMM8 => Some(Register::XMM8),
        IR::XMM9 => Some(Register::XMM9),
        IR::XMM10 => Some(Register::XMM10),
        IR::XMM11 => Some(Register::XMM11),
        IR::XMM12 => Some(Register::XMM12),
        IR::XMM13 => Some(Register::XMM13),
        IR::XMM14 => Some(Register::XMM14),
        IR::XMM15 => Some(Register::XMM15),
        IR::XMM16 => Some(Register::XMM16),
        IR::XMM17 => Some(Register::XMM17),
        IR::XMM18 => Some(Register::XMM18),
        IR::XMM19 => Some(Register::XMM19),
        IR::XMM20 => Some(Register::XMM20),
        IR::XMM21 => Some(Register::XMM21),
        IR::XMM22 => Some(Register::XMM22),
        IR::XMM23 => Some(Register::XMM23),
        IR::XMM24 => Some(Register::XMM24),
        IR::XMM25 => Some(Register::XMM25),
        IR::XMM26 => Some(Register::XMM26),
        IR::XMM27 => Some(Register::XMM27),
        IR::XMM28 => Some(Register::XMM28),
        IR::XMM29 => Some(Register::XMM29),
        IR::XMM30 => Some(Register::XMM30),
        IR::XMM31 => Some(Register::XMM31),
        // Mask registers
        IR::K0 => Some(Register::K0),
        IR::K1 => Some(Register::K1),
        IR::K2 => Some(Register::K2),
        IR::K3 => Some(Register::K3),
        IR::K4 => Some(Register::K4),
        IR::K5 => Some(Register::K5),
        IR::K6 => Some(Register::K6),
        IR::K7 => Some(Register::K7),
        // Segment registers
        IR::CS => Some(Register::CS),
        IR::DS => Some(Register::DS),
        IR::ES => Some(Register::ES),
        IR::FS => Some(Register::FS),
        IR::GS => Some(Register::GS),
        IR::SS => Some(Register::SS),
        _ => None,
    }
}

/// The error `convert_register` returns for a register this engine does not
/// model.
///
/// `#[cold]` and `#[inline(never)]` on purpose: it formats a `String`, and
/// leaving that inline is what made the mapping too large to inline in the
/// first place. Out of line, the happy path is a table load and the failing
/// path pays a call it was going to pay a `format!` for anyway.
#[cold]
#[inline(never)]
fn unsupported_register(iced_reg: IcedRegister) -> EmulatorError {
    EmulatorError::UnsupportedInstruction(format!("Unsupported register: {:?}", iced_reg))
}

/// The **address size** of `inst`'s memory operand, in bits — the width at
/// which the architecture wraps `base + index*scale + disp` before the segment
/// base is added.
///
/// # Why this is not `inst.code_size()`
///
/// `code_size()` is the *code segment's* default operand/address size, which
/// iced stamps from the decoder's bitness and its own documentation calls
/// informational. The address size is a per-instruction attribute: a `0x67`
/// prefix moves it one step (64→32 in long mode, 32→16 and 16→32 outside it),
/// and nothing in `code_size()` records that. Reading the mask off `code_size()`
/// — which this engine did until `docs/plans/dual-architecture.md` task 4B.2
/// landed — means a `67`-prefixed operand is never wrapped in Mode64 and is
/// wrapped at the wrong width in Mode32.
///
/// # Why the register class is the authority
///
/// The `0x67` prefix and the register file the ModRM/SIB fields name are *the
/// same decision*: an address-size override is exactly what makes `8B 40 10`
/// mean `[rax+10h]` rather than `[eax+10h]`. iced reports the outcome of that
/// decision through [`Instruction::memory_base`] and
/// [`Instruction::memory_index`], so the class of those registers carries the
/// address size with no prefix decoding of our own. Measured on iced 1.21, at
/// bitness 64:
///
/// ```text
///    8B 40 10  ->  mov eax,[rax+10h]   base=RAX   -> 64-bit addressing
/// 67 8B 40 10  ->  mov eax,[eax+10h]   base=EAX   -> 32-bit addressing
/// ```
///
/// and at bitness 32, `67 8B 47 10` reports `base=BX` — 16-bit addressing.
///
/// # The fallback, and why it is not a guess
///
/// A displacement-only operand has neither a base nor an index, so there is no
/// register class to read and the function falls back to `code_size()` — which
/// is what the whole function used to do, so those encodings are byte-for-byte
/// unchanged. That is safe rather than merely convenient, because **iced has
/// already applied the address size to the displacement itself**, also measured
/// at bitness 64:
///
/// ```text
///    8B 04 25 00 00 00 80  ->  mov eax,[0FFFFFFFF80000000h]  (disp32 sign-extended)
/// 67 8B 04 25 00 00 00 80  ->  mov eax,[80000000h]           (disp32 zero-extended)
/// ```
///
/// The 32-bit form is already wrapped, so masking it at 64 bits is the identity
/// and masking it at 32 would be too. The 64-bit form must *not* be masked at
/// 32, and the fallback does not.
///
/// `RIP` and `EIP` are named explicitly because neither is a GPR: iced resolves
/// an IP-relative operand to an absolute address at decode time and, for the
/// `67`-prefixed `EIP` form, has already truncated it to 32 bits — so both arms
/// are the identity here and exist to say which width applies rather than to
/// change an address. The common operand path consumes iced's resolved IP
/// address directly, without converting RIP or EIP to a general register.
///
/// `mode` serves only the `CodeSize::Unknown` arm, which no decoded instruction
/// reaches — iced stamps the field from the decoder's bitness — and which is
/// kept so the function is total rather than because it fires.
pub(crate) fn address_size_bits(inst: &Instruction, mode: EngineMode) -> u32 {
    for reg in [inst.memory_base(), inst.memory_index()] {
        match reg {
            IcedRegister::RIP => return 64,
            IcedRegister::EIP => return 32,
            r if r.is_gpr64() => return 64,
            r if r.is_gpr32() => return 32,
            r if r.is_gpr16() => return 16,
            // A vector index (VSIB) says nothing about the address size; the
            // base register does, and it is the other half of this loop.
            _ => {}
        }
    }

    use iced_x86::CodeSize;
    match inst.code_size() {
        CodeSize::Code16 => 16,
        CodeSize::Code32 => 32,
        CodeSize::Code64 => 64,
        CodeSize::Unknown => match mode {
            EngineMode::Mode16 => 16,
            EngineMode::Mode32 => 32,
            EngineMode::Mode64 => 64,
        },
    }
}

/// Where the elements of a multi-element memory operand live. An element
/// `delta` bytes in has the offset `offset + delta` wrapped to `bits`, then
/// the segment base added: the rule gather uses, and the one a masked store
/// at the top of a 32-bit address space needs, because a 64-bit sum there
/// names `0x1_0000_0000` and up where the guest named the bottom of memory.
#[derive(Clone, Copy)]
struct ElementBase {
    offset: u64,
    segment_base: u64,
    bits: u32,
}

impl ElementBase {
    fn at(self, delta: usize) -> u64 {
        mask_to_width(
            self.offset.wrapping_add(delta as u64),
            (self.bits / 8) as usize,
        )
        .wrapping_add(self.segment_base)
    }
}

struct ExecutionContext<'a, H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> {
    engine: &'a mut Engine<M, PS>,
    hooks: &'a mut H,
    plain: bool,
    recovery: Recovery,
}

/// A fetch asks for up to 16 bytes, but a decoded instruction uses at most 15.
const FETCH_CHUNK_SIZE: usize = 16;
pub(super) const MAX_INSTRUCTION_LEN: usize = 15;
const DECODE_BUFFER_LEN: usize = MAX_INSTRUCTION_LEN + FETCH_CHUNK_SIZE;

/// Whether the instruction asks for write access before it reads its memory
/// operand. `ARPL` does not: it reads, and asks only when it has to write.
fn changes_memory_in_place(inst: &Instruction) -> bool {
    use iced_x86::{InstructionInfoFactory, OpAccess, OpKind};
    inst.op_count() != 0
        && inst.op0_kind() == OpKind::Memory
        && inst.mnemonic() != iced_x86::Mnemonic::Arpl
        && matches!(
            InstructionInfoFactory::new().info(inst).op0_access(),
            OpAccess::ReadWrite | OpAccess::ReadCondWrite
        )
}

/// What came back from trying to turn the bytes at RIP into an instruction.
///
/// Fetching runs hooks (`on_fetch`, plus `on_mem_fault` when a fetch crosses
/// into unmapped memory and `on_prot_fault` when it crosses into a page that
/// is not executable), so decoding is not a pure operation: it can be told
/// to stop, and it can fail in a way a consumer may want to handle rather than
/// treat as fatal. Both need to reach `step` as outcomes rather than as errors.
enum DecodeOutcome {
    /// The bytes decoded.
    Decoded(Instruction),
    /// A hook called [`Engine::emu_stop`] while fetching. Nothing has executed
    /// and RIP is untouched.
    Stopped,
    /// The bytes are not a valid instruction. `len` is what the decoder
    /// consumed before giving up — non-zero in practice, but not guaranteed by
    /// iced's API, so callers must handle zero.
    Invalid { len: usize },
}

/// Orchestrating hook wrapper that adds timeout, instruction counting, and until address logic
/// on top of user-provided hooks for the high-level emu_start functions
struct OrchestratingHooks<'a, H, M, const PS: u64, A>
where
    H: HookManager<M, PS>,
    M: MemoryTrait<PS>,
{
    user_hooks: &'a mut H,
    admit: A,
    until_address: u64,
    instruction_count: usize,
    max_instructions: usize,
    stop: RunStop,
    // An execute-time invalid instruction already used a slot in on_code.
    counted_this_step: bool,
    timeout: Option<(std::time::Instant, std::time::Duration)>,
    _phantom: std::marker::PhantomData<M>,
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64, A>
    OrchestratingHooks<'_, H, M, PS, A>
{
    fn stop_if_timed_out(&mut self) -> bool {
        if self
            .timeout
            .is_some_and(|(start, limit)| start.elapsed() > limit)
        {
            self.stop = RunStop::Timeout;
            true
        } else {
            false
        }
    }
}

impl<'a, H, M, const PS: u64, A> HookManager<M, PS> for OrchestratingHooks<'a, H, M, PS, A>
where
    A: FnMut(u64, &mut Engine<M, PS>) -> Result<()>,
    H: HookManager<M, PS>,
    M: MemoryTrait<PS>,
{
    fn on_pre_code(&mut self, engine: &mut Engine<M, PS>, address: u64) -> Result<HookAction> {
        // Check until address condition before any decoding/memory access
        if self.until_address != 0 && address == self.until_address {
            self.stop = RunStop::Until;
            return Ok(HookAction::Stop);
        }

        // Check timeout condition
        if self.stop_if_timed_out() {
            return Ok(HookAction::Stop);
        }

        // Stop before the user's hooks, permission checks, or decoding for
        // an instruction that the remaining count does not allow.
        if self.max_instructions != 0 {
            if self.instruction_count >= self.max_instructions {
                self.stop = RunStop::InstructionLimit;
                return Ok(HookAction::Stop);
            }
            self.counted_this_step = false;
        }

        engine.check_step_boundary()?;
        (self.admit)(address, engine)?;
        let action = self.user_hooks.on_pre_code(engine, address)?;
        if action == HookAction::Continue && !engine.stop_requested() {
            (self.admit)(address, engine)?;
        }
        Ok(action)
    }

    fn on_code(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        size: usize,
    ) -> Result<HookAction> {
        (self.admit)(address, engine)?;
        let user_action = self.user_hooks.on_code(engine, address, size)?;
        if user_action == HookAction::Continue {
            (self.admit)(address, engine)?;
        }
        if self.max_instructions != 0 && user_action != HookAction::Stop {
            self.instruction_count += 1;
            self.counted_this_step = true;
        }
        Ok(user_action)
    }

    fn on_rep_iteration(&mut self, engine: &Engine<M, PS>, address: u64) -> Result<HookAction> {
        if self.stop_if_timed_out() {
            return Ok(HookAction::Stop);
        }
        let action = self.user_hooks.on_rep_iteration(engine, address)?;
        if action == HookAction::Continue && self.stop_if_timed_out() {
            Ok(HookAction::Stop)
        } else {
            Ok(action)
        }
    }

    fn on_rep_retired(&mut self, engine: &Engine<M, PS>, address: u64) {
        self.user_hooks.on_rep_retired(engine, address);
    }

    fn on_fetch(&mut self, engine: &mut Engine<M, PS>, address: u64, size: usize) -> Result<()> {
        self.user_hooks.on_fetch(engine, address, size)
    }

    fn on_mem_read(&mut self, engine: &mut Engine<M, PS>, address: u64, size: usize) -> Result<()> {
        self.user_hooks.on_mem_read(engine, address, size)
    }

    fn on_mem_post_read(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        data: &[u8],
    ) -> Result<()> {
        self.user_hooks.on_mem_post_read(engine, address, data)
    }

    fn on_mem_write(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        data: &[u8],
    ) -> Result<()> {
        self.user_hooks.on_mem_write(engine, address, data)
    }

    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<M, PS>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> Result<FaultOutcome> {
        self.user_hooks.on_mem_fault(engine, kind, address, size)
    }

    fn on_prot_fault(
        &mut self,
        engine: &mut Engine<M, PS>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> Result<FaultOutcome> {
        self.user_hooks.on_prot_fault(engine, kind, address, size)
    }

    fn on_interrupt(&mut self, engine: &mut Engine<M, PS>, intno: u64, size: usize) -> Result<()> {
        self.user_hooks.on_interrupt(engine, intno, size)
    }

    fn on_port_in(
        &mut self,
        engine: &mut Engine<M, PS>,
        port: u16,
        size: usize,
    ) -> Result<PortInOutcome> {
        self.user_hooks.on_port_in(engine, port, size)
    }

    fn on_port_out(
        &mut self,
        engine: &mut Engine<M, PS>,
        port: u16,
        size: usize,
        value: u64,
    ) -> Result<FaultOutcome> {
        self.user_hooks.on_port_out(engine, port, size, value)
    }

    fn on_cpuid(
        &mut self,
        engine: &mut Engine<M, PS>,
        leaf: u32,
        subleaf: u32,
    ) -> Result<CpuidOutcome> {
        self.user_hooks.on_cpuid(engine, leaf, subleaf)
    }

    fn on_rdtsc(&mut self, engine: &mut Engine<M, PS>, kind: TscRead) -> Result<TscOutcome> {
        self.user_hooks.on_rdtsc(engine, kind)
    }

    fn on_descriptor_table_read(
        &mut self,
        engine: &mut Engine<M, PS>,
        table: DescriptorTable,
    ) -> Result<DescriptorTableOutcome> {
        self.user_hooks.on_descriptor_table_read(engine, table)
    }

    fn on_system_register_read(
        &mut self,
        engine: &mut Engine<M, PS>,
        reg: SystemRegister,
    ) -> Result<SystemRegisterOutcome> {
        self.user_hooks.on_system_register_read(engine, reg)
    }

    fn on_xgetbv(&mut self, engine: &mut Engine<M, PS>, xcr: u32) -> Result<XcrOutcome> {
        self.user_hooks.on_xgetbv(engine, xcr)
    }

    fn on_invalid(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        size: usize,
    ) -> Result<FaultOutcome> {
        let outcome = self.user_hooks.on_invalid(engine, address, size)?;
        if self.max_instructions != 0 && !self.counted_this_step && outcome == FaultOutcome::Handled
        {
            // Decode-time handling advances the run without going through
            // on_code. Execute-time handling has already used its slot.
            self.instruction_count += 1;
        }
        Ok(outcome)
    }
}

impl<H: HookManager<M, PS>, M: MemoryTrait<PS>, const PS: u64> ExecutionContext<'_, H, M, PS> {
    /// Low-level execution that resumes from current state
    /// Executes instructions until hook returns Stop
    fn emu_resume(&mut self) -> Result<()> {
        while self.step()? {}
        Ok(())
    }

    /// Start emulation with custom hooks
    fn emu_start(
        &mut self,
        begin: u64,
        until: u64,
        timeout: u64,
        count: usize,
        admit: impl FnMut(u64, &mut Engine<M, PS>) -> Result<()>,
    ) -> Result<RunStop> {
        let scope = RunScope::enter(self.engine)?;
        scope.engine.stop_requested = false;
        scope.engine.cpu.rip = begin;

        // Create orchestrating hooks wrapper
        let timeout_duration = if timeout > 0 {
            Some(std::time::Duration::from_micros(timeout))
        } else {
            None
        };

        let mut orchestrating_hooks = OrchestratingHooks {
            user_hooks: self.hooks,
            admit,
            until_address: until,
            instruction_count: 0,
            max_instructions: count,
            stop: RunStop::Stopped,
            counted_this_step: false,
            timeout: timeout_duration.map(|limit| (std::time::Instant::now(), limit)),
            _phantom: std::marker::PhantomData,
        };

        // Use the low-level resume function
        ExecutionContext::new(scope.engine, &mut orchestrating_hooks, self.plain).emu_resume()?;
        scope.finish(orchestrating_hooks.stop)
    }

    /// Ask a hook that answered a fault with `Stop` to be obeyed.
    ///
    /// A fault is raised from deep inside an instruction, so the only way to
    /// abandon what is in flight is to fail out of it. The returned error is
    /// the engine's internal stop signal, and [`Self::step`] is what turns it
    /// back into a clean ending — including setting the stop flag. Deliberately
    /// not set here as well: nothing between this raise and that funnel reads
    /// the flag, so a second writer would only be a second place to keep right.
    fn hook_requested_stop(&self) -> EmulatorError {
        EmulatorError::EmulationStopped
    }

    /// [`Self::hook_requested_stop`] for a hook that refused a data access, so
    /// the instruction that made it can be restarted.
    fn stop_at_access(&mut self) -> EmulatorError {
        self.recovery.stopped_at_access = true;
        self.hook_requested_stop()
    }

    /// Put RIP back on an instruction whose data access was refused, as the
    /// hardware reports a `#PF`.
    ///
    /// RIP moves only if the sequential advance is still in it: a hook's
    /// redirect and the restart a REP already arranged both stand. An
    /// instruction that has transferred to its handler is not refused; the
    /// error is the handler's.
    ///
    /// The processor asks for write access before it reads what an instruction
    /// changes in place, so the refused read of one is reported as a write.
    #[cold]
    #[inline(never)]
    pub(super) fn restart_refused_access(
        &mut self,
        mut error: EmulatorError,
        rip: u64,
        inst: &Instruction,
    ) -> EmulatorError {
        let stopped = std::mem::take(&mut self.recovery.stopped_at_access);
        let refused = match &error {
            EmulatorError::UnmappedMemory { kind, .. }
            | EmulatorError::PermissionDenied { kind, .. } => *kind != AccessKind::Fetch,
            EmulatorError::EmulationStopped => stopped,
            _ => false,
        };
        if refused
            && self.engine.work.phase == Phase::Scalar
            && self.engine.cpu.rip == self.next_ip(rip, inst.len())
        {
            self.engine.cpu.rip = rip;
            if let EmulatorError::UnmappedMemory { kind, .. }
            | EmulatorError::PermissionDenied { kind, .. } = &mut error
                && changes_memory_in_place(inst)
            {
                *kind = AccessKind::Write;
            }
        }
        error
    }

    /// `rip + len`, the way the architecture does it: wrapping, and within the
    /// current mode's instruction-pointer width.
    ///
    /// Two defects in one expression, and they are not the same defect. The
    /// plain `+` panics with `attempt to add with overflow` in a debug build at
    /// the very top of the address space and wraps silently in release — the
    /// shape task 111 found seven times in `memory.rs`. And the missing mask
    /// meant that in `Mode32` an instruction ending at `0x1_0000_0000` advanced
    /// *past* the 32-bit address space instead of wrapping to `0x0`: the next
    /// fetch went to an address `EIP` cannot hold, so it faulted as unmapped
    /// where hardware would have executed whatever sits at zero.
    ///
    /// Every sequential advance in this file goes through here, which is the
    /// point — there were four of them and they had drifted apart.
    fn next_ip(&self, rip: u64, len: usize) -> u64 {
        mask_to_width(rip.wrapping_add(len as u64), self.engine.ip_width())
    }

    /// One instruction, with the internal stop signal absorbed.
    ///
    /// Every hook outcome that means "end the run cleanly" from inside an
    /// instruction arrives here as [`EmulatorError::EmulationStopped`]; this is
    /// the single place it stops being an error, which is what keeps it from
    /// ever escaping a run, and the single place the stop flag is set on its
    /// behalf.
    fn step(&mut self) -> Result<bool> {
        self.begin_step();
        let step = self.step_inner();
        match self.check_step(step) {
            Err(EmulatorError::EmulationStopped) => {
                // A hook returned `Stop` (or raised the signal by hand). The
                // fault's own error is deliberately discarded here — that is
                // the whole point of the outcome — and the flag records that
                // the ending was asked for.
                self.engine.stop_requested = true;
                Ok(false)
            }
            other => other,
        }
    }

    fn step_inner(&mut self) -> Result<bool> {
        // A stop requested from anywhere — including a hook that ran in the
        // middle of the previous instruction — takes effect here, at an
        // instruction boundary, so no instruction is ever torn in half.
        if self.engine.stop_requested {
            return Ok(false);
        }

        let rip = self.engine.cpu.rip;

        self.engine.work.phase = Phase::Boundary(rip);
        self.engine.dispatched.clear();

        // Call pre-code hook before any memory access or decoding
        let pre_action = self.hooks.on_pre_code(self.engine, rip)?;
        match pre_action {
            HookAction::Stop => return Ok(false),
            HookAction::Skip => {
                // Skip is invalid for pre_code hook since we don't know instruction size yet
                return Err(EmulatorError::InvalidInstruction(rip));
            }
            HookAction::Continue => {}
        }
        // A pre-code hook may request a clean stop and rewrite RIP. Honor
        // that before checking permissions at the old, snapshotted address.
        if self.engine.stop_requested {
            return Ok(false);
        }

        // Check that we can execute at this address, giving the fault hooks a
        // chance to map the page or to make it executable. This runs *before*
        // any instruction byte is read, which is the point of it: a page that
        // may not be executed is refused without the engine reading it, and the
        // fault it raises describes executability rather than the decoder's
        // 16-byte lookahead. The decode loop checks again, per fetched chunk,
        // for the continuation page of a straddling instruction; see
        // `check_executable`'s doc comment for why both calls stay.
        // TODO refactor the decoder to do memory reads instead of operate on a slice of data
        self.engine.check_step_boundary()?;
        self.check_executable(rip)?;

        // Decode instruction with page boundary awareness
        let bitness = match self.engine.mode {
            EngineMode::Mode16 => 16,
            EngineMode::Mode32 => 32,
            EngineMode::Mode64 => 64,
        };

        let mut inst_bytes = [0u8; DECODE_BUFFER_LEN];
        let inst =
            match self.decode_instruction_with_page_boundaries(rip, bitness, &mut inst_bytes)? {
                DecodeOutcome::Decoded(inst) => inst,
                // A hook stopped us while fetching. Fetching has no guest-visible
                // side effects, so there is nothing to finish: RIP is left
                // untouched, pointing at the instruction that did not run.
                DecodeOutcome::Stopped => return Ok(false),
                DecodeOutcome::Invalid { len } => {
                    // Bytes that are not any instruction at all.
                    if len == 0 {
                        // Cannot skip a zero-length nothing without looping
                        // forever. iced does not do this, but its API does not
                        // forbid it.
                        return Err(EmulatorError::InvalidInstruction(rip));
                    }
                    // RIP goes past the bytes before the hook runs, so a hook that
                    // takes responsibility for them can just return and the run
                    // continues after them.
                    self.engine.cpu.rip = self.next_ip(rip, len);
                    let outcome = self.hooks.on_invalid(self.engine, rip, len)?;
                    if outcome == FaultOutcome::Handled {
                        // The bytes are dealt with and RIP is the hook's answer, so
                        // a refusal here must not rewind to them: resuming would
                        // call the hook a second time and lose its redirect.
                        self.engine.work.phase = Phase::Boundary(self.engine.cpu.rip);
                        self.engine.check_work_boundary()?;
                    }
                    return match outcome {
                        FaultOutcome::Handled => Ok(true),
                        // Declined, and nothing executed — so put RIP back on the
                        // faulting bytes, where it was before this task existed and
                        // where `InvalidInstruction(rip)` says it is. A consumer
                        // that patches those bytes and resumes must re-run them,
                        // not skip them. (The execute-time arm below cannot do
                        // this: RIP is past the instruction there because
                        // `execute_instruction` requires it, not because
                        // `on_invalid` moved it.)
                        FaultOutcome::Declined => {
                            self.engine.cpu.rip = rip;
                            Err(EmulatorError::InvalidInstruction(rip))
                        }
                        // A decline that ends the run cleanly instead of reporting
                        // the error. Everything else matches the arm above — RIP
                        // included: nothing ran, so it belongs on the bytes that
                        // did not run. Restore it first, then hand the stop to the
                        // funnel like every other `Stop` does.
                        FaultOutcome::Stop => {
                            self.engine.cpu.rip = rip;
                            Err(self.hook_requested_stop())
                        }
                    };
                }
            };

        // The single point every instruction this engine executes passes
        // through, and therefore the only place from which "which encodings
        // does the hand-written test suite run at all" can be answered by
        // measurement. Off unless `REMU64_INSN_CENSUS` is set; see
        // `crate::insn_census`.
        crate::insn_census::record(inst.code(), bitness);

        // Every `Decoded` return holds the instruction's own bytes, fully
        // fetched, at the front of the buffer (a cache hit compares them).
        if let Some(head) = inst_bytes.first_chunk::<MAX_INSTRUCTION_LEN>() {
            self.engine.dispatched.set(rip, head, inst.len());
        }
        let hook_action = self.hooks.on_code(self.engine, rip, inst.len())?;

        if hook_action != HookAction::Stop {
            self.engine.check_work_boundary()?;
        }
        match hook_action {
            HookAction::Continue => {
                self.engine.work.phase = Phase::Scalar;
                match self.execute_with_recovery(&inst, rip) {
                    Ok(()) => {
                        if self.engine.work.phase == Phase::Scalar {
                            self.engine.work.retire();
                        }
                        Ok(true)
                    }
                    // "remu64 cannot decode/execute this" — offer it to the
                    // invalid-instruction hook, which may emulate it itself.
                    // `FaultsInUserMode` is deliberately excluded: that is a
                    // statement about the guest, not about remu64's coverage,
                    // and stays fatal.
                    Err(
                        err @ (EmulatorError::UnsupportedInstruction(_)
                        | EmulatorError::InvalidInstruction(_)
                        | EmulatorError::InvalidOpcode),
                    ) => {
                        match self.hooks.on_invalid(self.engine, rip, inst.len())? {
                            // Handled. RIP was advanced past the instruction
                            // before execution, so resume from wherever it now
                            // points — the hook may have redirected it.
                            FaultOutcome::Handled => Ok(true),
                            outcome @ (FaultOutcome::Declined | FaultOutcome::Stop) => {
                                // UD2 is an architectural fault with no partial effects.
                                // Keep the advance visible to a handling hook, but a
                                // declined UD2 must be restartable at its first byte.
                                if inst.mnemonic() == Mnemonic::Ud2
                                    && matches!(err, EmulatorError::InvalidOpcode)
                                {
                                    self.engine.cpu.rip = rip;
                                }
                                if outcome == FaultOutcome::Stop {
                                    Err(self.hook_requested_stop())
                                } else {
                                    Err(err)
                                }
                            }
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            HookAction::Skip => {
                // Just advance RIP, don't execute the instruction
                self.engine.cpu.rip = self.next_ip(rip, inst.len());
                Ok(true) // Continue emulation
            }
            HookAction::Stop => {
                Ok(false) // Stop emulation
            }
        }
    }

    /// Read data for the guest, offering a fault to the hook that can repair it.
    ///
    /// The hook is told what *memory* reported - the first byte that could not
    /// be satisfied and the bytes still wanted from there - not the base and
    /// full length of the access. For an access that straddles two regions
    /// those differ, and only the former names a page a page-granular repair
    /// can act on.
    ///
    /// Either repair gets **one** retry and no more: see
    /// [`HookManager::on_mem_fault`](crate::hooks::HookManager::on_mem_fault).
    fn mem_read_with_hooks(&mut self, address: u64, buf: &mut [u8]) -> Result<()> {
        self.hooks.on_mem_read(self.engine, address, buf.len())?;

        // Try to read memory, handle faults with hooks
        let result = match self.engine.memory.read(address, buf) {
            Ok(()) => Ok(()),
            Err(EmulatorError::UnmappedMemory {
                address: fault_addr,
                size: fault_size,
                ..
            }) => {
                // Nothing mapped there - the mapping hook may fix it.
                match self.hooks.on_mem_fault(
                    self.engine,
                    AccessKind::Read,
                    fault_addr,
                    fault_size,
                )? {
                    // Hook handled the fault, retry the whole access - once.
                    FaultOutcome::Handled => self.engine.memory.read(address, buf),
                    // No hook handled the fault, return the original error
                    FaultOutcome::Declined => Err(EmulatorError::UnmappedMemory {
                        address: fault_addr,
                        size: fault_size,
                        kind: AccessKind::Read,
                    }),
                    // Declined, and the run is to end cleanly rather than
                    // report it.
                    FaultOutcome::Stop => Err(self.stop_at_access()),
                }
            }
            Err(EmulatorError::PermissionDenied {
                address: fault_addr,
                size: fault_size,
                ..
            }) => {
                // Mapped but not readable - the protection hook may fix it.
                match self.hooks.on_prot_fault(
                    self.engine,
                    AccessKind::Read,
                    fault_addr,
                    fault_size,
                )? {
                    FaultOutcome::Handled => self.engine.memory.read(address, buf),
                    FaultOutcome::Declined => Err(EmulatorError::PermissionDenied {
                        address: fault_addr,
                        size: fault_size,
                        kind: AccessKind::Read,
                    }),
                    FaultOutcome::Stop => Err(self.stop_at_access()),
                }
            }
            Err(e) => Err(e),
        };

        // Call post-read hook if read was successful
        if result.is_ok() {
            self.hooks.on_mem_post_read(self.engine, address, buf)?;
        }

        result
    }

    /// Read instruction bytes for the decoder.
    ///
    /// Deliberately separate from [`Self::mem_read_with_hooks`]: fetches report
    /// through `on_fetch` so they stay out of the data-access hooks. Faults
    /// still route through `on_mem_fault`/`on_prot_fault`, which is how a
    /// consumer maps code pages on demand - each with a single retry.
    ///
    /// This is also where a fetch stops looking like a read: `memory.read`
    /// labels everything [`AccessKind::Read`] because memory has no way to know
    /// better, so the kind is rewritten to [`AccessKind::Fetch`] on the way out.
    /// Address and size are memory's - the byte that faulted and the bytes
    /// still wanted from it - so a hook repairing a fetch that straddles a page
    /// boundary is told the page that actually needs the repair.
    ///
    /// Unlike [`Self::check_executable`], the retry here is a real re-read: a
    /// code page that is mapped `EXEC` but not `READ` reaches this, and a hook
    /// that only grants `EXEC` will fault again.
    fn fetch_with_hooks(
        &mut self,
        address: u64,
        buf: &mut [u8],
        prior: &[u8],
        rip: u64,
        bitness: u32,
    ) -> Result<(usize, bool)> {
        self.hooks.on_fetch(self.engine, address, buf.len())?;
        if self.engine.stop_requested {
            // A plain fetch hook can stop before the access. Do not send a
            // read to an external backing or let its fault replace the stop.
            return Err(self.hook_requested_stop());
        }
        self.engine.check_step_boundary()?;

        let wanted = buf.len();
        if prior.is_empty() && self.engine.memory.try_read_execute_window(address, buf) {
            return Ok((wanted, true));
        }

        self.engine.counters.0.slow_fetches += 1;
        let fault = match self.read_decode_window(address, buf, prior, rip, bitness) {
            Ok(size) => return Ok((size, false)),
            Err(error) => error,
        };

        match fault {
            EmulatorError::UnmappedMemory {
                address: fault_addr,
                size: fault_size,
                ..
            } => {
                match self.hooks.on_mem_fault(
                    self.engine,
                    AccessKind::Fetch,
                    fault_addr,
                    fault_size,
                )? {
                    FaultOutcome::Handled => {
                        self.engine.check_work_boundary()?;
                        self.read_decode_window(address, buf, prior, rip, bitness)
                            .map(|size| (size, false))
                            .map_err(|e| e.with_access_kind(AccessKind::Fetch))
                    }
                    FaultOutcome::Declined => Err(EmulatorError::UnmappedMemory {
                        address: fault_addr,
                        size: fault_size,
                        kind: AccessKind::Fetch,
                    }),
                    FaultOutcome::Stop => Err(self.hook_requested_stop()),
                }
            }
            EmulatorError::PermissionDenied {
                address: fault_addr,
                size: fault_size,
                ..
            } => {
                match self.hooks.on_prot_fault(
                    self.engine,
                    AccessKind::Fetch,
                    fault_addr,
                    fault_size,
                )? {
                    FaultOutcome::Handled => {
                        self.engine.check_work_boundary()?;
                        self.read_decode_window(address, buf, prior, rip, bitness)
                            .map(|size| (size, false))
                            .map_err(|e| e.with_access_kind(AccessKind::Fetch))
                    }
                    FaultOutcome::Declined => Err(EmulatorError::PermissionDenied {
                        address: fault_addr,
                        size: fault_size,
                        kind: AccessKind::Fetch,
                    }),
                    FaultOutcome::Stop => Err(self.hook_requested_stop()),
                }
            }
            // Every error that gets here is some other variant - the two arms
            // above take both kinds `with_access_kind` would touch - so there
            // is nothing to relabel.
            e => Err(e),
        }
    }

    #[inline]
    fn read_decode_window(
        &self,
        address: u64,
        buf: &mut [u8],
        prior: &[u8],
        rip: u64,
        bitness: u32,
    ) -> Result<usize> {
        match self.engine.memory.read(address, buf) {
            Ok(()) => Ok(buf.len()),
            Err(error) => self
                .complete_fetch_prefix(address, buf, prior, rip, bitness, &error)?
                .ok_or(error),
        }
    }

    /// A sparse source can supply every byte of this instruction while
    /// refusing the tail of the lookahead window. Never trust bytes left by
    /// the failed read. Read only the proven prefix again and omit the fault
    /// callback only when those actual bytes are sufficient to decode.
    #[cold]
    fn complete_fetch_prefix(
        &self,
        address: u64,
        buf: &mut [u8],
        prior: &[u8],
        rip: u64,
        bitness: u32,
        fault: &EmulatorError,
    ) -> Result<Option<usize>> {
        let (&fault_at, &missing) = match fault {
            EmulatorError::UnmappedMemory { address, size, .. }
            | EmulatorError::PermissionDenied { address, size, .. } => (address, size),
            _ => return Ok(None),
        };
        let Some(prefix) = fault_at
            .checked_sub(address)
            .and_then(|n| usize::try_from(n).ok())
        else {
            return Ok(None);
        };
        if prefix == 0 || missing == 0 || buf.len().checked_sub(prefix) != Some(missing) {
            return Ok(None);
        }

        let mut probe = [0; DECODE_BUFFER_LEN];
        let end = prior.len() + prefix;
        probe[..prior.len()].copy_from_slice(prior);
        self.engine
            .memory
            .read(address, &mut probe[prior.len()..end])?;
        let mut decoder = Decoder::with_ip(bitness, &probe[..end], rip, DecoderOptions::NONE);
        let inst = decoder.decode();
        if decoder.last_error() == iced_x86::DecoderError::NoMoreBytes
            || !(1..=end).contains(&inst.len())
        {
            return Ok(None);
        }
        buf[..prefix].copy_from_slice(&probe[prior.len()..end]);
        Ok(Some(prefix))
    }

    /// Write data for the guest, offering a fault to the hook that can repair it.
    ///
    /// As with [`Self::mem_read_with_hooks`], the hook is told the byte that
    /// actually faulted and the bytes still wanted from it. A `mov [0x1FFC],
    /// rax` across a writable page into a read-only one reports `0x2000`, not
    /// `0x1FFC` - the latter names a page that is already perfectly writable,
    /// and a hook that re-protected it would fault again on the retry.
    ///
    /// Either repair gets **one** retry and no more: see
    /// [`HookManager::on_prot_fault`](crate::hooks::HookManager::on_prot_fault).
    fn mem_write_with_hooks(&mut self, address: u64, buf: &[u8]) -> Result<()> {
        self.hooks.on_mem_write(self.engine, address, buf)?;

        if let Err(error) = self.guest_store(address, buf) {
            self.repair_write_fault(error)?;
            return self.guest_store(address, buf);
        }
        Ok(())
    }

    /// The caller retries its original operation exactly once after a repair.
    /// A permission-only probe must not turn into a byte write on retry.
    #[cold]
    fn repair_write_fault(&mut self, error: EmulatorError) -> Result<()> {
        self.repair_access_fault(error, AccessKind::Write)
    }

    /// Offer a fault a permission-only probe found to the hook of its kind:
    /// `on_mem_fault` for an unmapped byte, `on_prot_fault` for a refused one.
    /// `Handled` means the caller probes once more; anything else ends the
    /// instruction with the fault, restated as `kind`.
    pub(crate) fn repair_access_fault(
        &mut self,
        error: EmulatorError,
        kind: AccessKind,
    ) -> Result<()> {
        let action = match error {
            EmulatorError::UnmappedMemory { address, size, .. } => {
                self.hooks.on_mem_fault(self.engine, kind, address, size)?
            }
            EmulatorError::PermissionDenied { address, size, .. } => {
                self.hooks.on_prot_fault(self.engine, kind, address, size)?
            }
            other => return Err(other),
        };
        match action {
            FaultOutcome::Handled => Ok(()),
            FaultOutcome::Declined => Err(error.with_access_kind(kind)),
            FaultOutcome::Stop => Err(self.stop_at_access()),
        }
    }

    /// Confirm that the page at `address` is mapped and executable, giving each
    /// fault hook one chance to fix what is wrong.
    ///
    /// `MemoryTrait::permissions` answers about a single address and carries
    /// neither a size nor a kind, so the faults raised here report a size of 1:
    /// at this point the only thing actually known is that at least one
    /// instruction byte is about to be fetched from `address`. They are all
    /// [`AccessKind::Fetch`] - this check exists only to decide whether code may
    /// run here.
    ///
    /// Each repair is retried **exactly once**. An unmapped page goes to
    /// `on_mem_fault`, and if that hook maps something non-executable the flow
    /// falls through to `on_prot_fault` - still one attempt each, never a loop.
    /// A hook that returns `FaultOutcome::Handled` without fixing anything ends
    /// the run with an error.
    ///
    /// This fall-through makes it the **only** path where one access can reach
    /// both hooks, and it is deliberate: mapping a page and making it
    /// executable are two repairs, and a page can need both. The three
    /// data/fetch paths return their retry's failure raw and never re-offer it,
    /// so they are strictly one hook per access.
    ///
    /// The retry here only asks for permissions again. A successful result is
    /// `true` if a repair hook ran: if the caller fetched a chunk before the
    /// permissions check, it must refresh that chunk before decoding it.
    ///
    /// # How often this runs, and how many faults one instruction can offer
    ///
    /// There are two callers, and both are deliberate:
    ///
    /// 1. [`Self::step_inner`], once per instruction, **before any byte is
    ///    fetched**. This is what makes a page that may not be executed fault
    ///    without the engine ever reading it, the way hardware refuses.
    /// 2. [`Self::decode_instruction_with_page_boundaries`], once per fetched
    ///    chunk. An instruction that straddles a page boundary needs its
    ///    *continuation* page checked too, and only this caller sees that page.
    ///
    /// So a single-page instruction calls this **twice** and a straddling one
    /// three times or more. The duplicate call is nearly free in *faults*,
    /// though, which is what a consumer counting fault offers cares about: a
    /// repair persists, so the second call finds the page already executable
    /// and offers nothing. The counts a `HookManager` actually sees are:
    ///
    /// | shape | offers |
    /// |---|---|
    /// | non-executable page, hook declines | 1 (`on_prot_fault`, size 1) |
    /// | non-executable page, hook repairs | 1 - the repair persists |
    /// | unmapped page, hook maps it non-executable | 2 - `on_mem_fault` then `on_prot_fault`, the fall-through above |
    /// | instruction straddling two non-executable pages | 1 per page |
    ///
    /// Deleting caller 1 was measured in Stage 3A and rejected, and the
    /// measurement is worth recording because it does *not* say what one might
    /// expect. It does not change how many faults an instruction offers. It
    /// changes two other things, both for the worse:
    ///
    /// - **Fault size stops being honest.** With caller 1 gone, the first thing
    ///   to touch the page is `fetch_with_hooks`' 16-byte lookahead read, so an
    ///   unmapped fetch reports `size: 16` where it reported the single byte it
    ///   actually wanted. Three `mem_fault_test` cases fail on exactly that,
    ///   all three reading `(Fetch, 0x90000, 16)` against `(Fetch, 0x90000, 1)`.
    ///   A consumer that maps `[address, address + size)` would be told to map
    ///   sixteen times what the access needed, which is the confidently-wrong
    ///   shape this crate's fault contract exists to prevent.
    /// - **`on_fetch` starts firing for an address not yet cleared to execute.**
    ///   Measured on a non-executable page: with caller 1 the offers arrive as
    ///   `prot(addr, 1)`, `fetch(addr, 16)`; without it, `fetch(addr, 16)`,
    ///   `prot(addr, 1)`. The count is identical; the order inverts, and a hook
    ///   observing the fetch of a page the engine has not yet agreed to execute
    ///   is a worse contract than one that cannot.
    ///
    /// - **One shape really does get an extra offer**, and it is worth naming
    ///   precisely, because the neighbouring shape does not and the two are
    ///   easy to conflate. A page mapped **`WRITE` only** — no `READ`, no
    ///   `EXEC` — offers `prot(addr, 1)` once with caller 1. Without it, and
    ///   with a hook that repairs exactly what it was told about, it offers
    ///   `fetch(addr, 16)`, `prot(addr, 16)`, `prot(addr, 1)`: the read denial
    ///   first, then the executability denial, because the minimal repair for
    ///   the first says nothing about the second. So deleting a call to halve
    ///   the *calls* would have doubled the *offers* here.
    ///
    ///   A page mapped **`EXEC` without `READ`** does **not** behave that way,
    ///   though the phrase "mapped without READ" covers both: it offers exactly
    ///   one fault with the call and without it, because `check_executable`
    ///   demands only `EXEC`, finds it, and passes the page straight through to
    ///   the fetch that denies the read. Both were measured.
    ///
    /// The regression pins are `remu64/tests/fetch_hook_test.rs` for the counts
    /// and the ordering, and `mem_fault_test.rs` for the sizes.
    fn check_executable(&mut self, address: u64) -> Result<bool> {
        /// A permission check knows only that *some* instruction byte is wanted.
        const PROBE_SIZE: usize = 1;

        let unmapped = || EmulatorError::UnmappedMemory {
            address,
            size: PROBE_SIZE,
            kind: AccessKind::Fetch,
        };
        let denied = || EmulatorError::PermissionDenied {
            address,
            size: PROBE_SIZE,
            kind: AccessKind::Fetch,
        };

        let (perms, repaired) = match self.engine.memory.permissions(address) {
            Ok(perms) => (perms, false),
            Err(EmulatorError::UnmappedMemory { .. }) => {
                match self.hooks.on_mem_fault(
                    self.engine,
                    AccessKind::Fetch,
                    address,
                    PROBE_SIZE,
                )? {
                    FaultOutcome::Handled => {}
                    // Hook couldn't handle it, return the original error
                    FaultOutcome::Declined => return Err(unmapped()),
                    FaultOutcome::Stop => return Err(self.hook_requested_stop()),
                }
                self.engine.check_work_boundary()?;
                // The hook says it mapped the page: look exactly once more.
                let perms = self
                    .engine
                    .memory
                    .permissions(address)
                    .map_err(|e| e.with_access_kind(AccessKind::Fetch))?;
                (perms, true)
            }
            // Any other variant is fatal. Relabel it anyway, so a custom
            // `MemoryTrait` that answers with something else does not have its
            // error escape unlabelled while everything around it is labelled.
            Err(e) => return Err(e.with_access_kind(AccessKind::Fetch)),
        };

        if perms.contains(Permission::EXEC) {
            return Ok(repaired);
        }

        match self
            .hooks
            .on_prot_fault(self.engine, AccessKind::Fetch, address, PROBE_SIZE)?
        {
            FaultOutcome::Handled => {}
            FaultOutcome::Declined => return Err(denied()),
            FaultOutcome::Stop => return Err(self.hook_requested_stop()),
        }

        self.engine.check_work_boundary()?;
        // The hook says it fixed the protection: check exactly once more. If it
        // lied, this is where the run ends - there is no second round.
        let perms = self
            .engine
            .memory
            .permissions(address)
            .map_err(|e| e.with_access_kind(AccessKind::Fetch))?;
        if perms.contains(Permission::EXEC) {
            Ok(true)
        } else {
            Err(denied())
        }
    }

    /// Turn the bytes at `rip` into an instruction, fetching a page at a time.
    ///
    /// # Why the bytes live on the stack, and how big the buffer has to be
    ///
    /// The accumulator here used to be a `Vec`, so every instruction the engine
    /// executed paid for a heap allocation and its `Drop` — for a loop that
    /// only ever runs twice when an instruction straddles a page boundary, and
    /// once otherwise. Measured with `cargo xtask bench` — seven believed runs
    /// against the `Vec` and eleven against this buffer, same binary, same
    /// host, same hour — removing it took the `hot_loop` workload from 124.88
    /// to 63.79 ns per instruction, **1.96x**, while `decode`, `fetch` and
    /// `exec_check` did not move. `benches/perf.recorded` carries the rest.
    ///
    /// A stack buffer needs a size, and the size is the whole risk: too small
    /// does *not* announce itself. A decoder handed fewer bytes than the
    /// instruction needs reports [`iced_x86::DecoderError::NoMoreBytes`], which
    /// the loop below treats as "fetch more" — so a buffer one byte short would
    /// spin forever rather than fail. Hence both halves of what follows: a
    /// bound that is argued, and a refusal for the case where the argument is
    /// wrong.
    ///
    /// The bound. The loop iterates again only on `NoMoreBytes`, and iced
    /// reports that only when it ran out of bytes part-way through an
    /// instruction — which cannot happen once the buffer holds `FETCH_CHUNK_SIZE`
    /// = 16 bytes, because no x86-64 instruction is longer than
    /// `MAX_INSTRUCTION_LEN` = 15 (SDM Vol. 2 §2.3.11); with 16 bytes in hand
    /// iced either decodes or says `InvalidInstruction`. So a fetch only ever
    /// happens with at most 15 bytes already accumulated, and it adds at most
    /// 16 more: **15 + 16 = 31 bytes is the bound**, and it does not depend on
    /// `PS`. `remu64/tests/decode_buffer_test.rs` measures the `NoMoreBytes`
    /// half of that argument against iced rather than assuming it, over a
    /// randomised sweep and the adversarial shapes a sweep will not draw.
    ///
    /// The refusals, of which there are two, because there are two roads to
    /// the hang and only one of them is about the buffer. If the bound is ever
    /// wrong — a future iced, a `PS` nobody considered — the slice below does
    /// not exist and this returns [`EmulatorError::InternalError`] instead of
    /// truncating or looping. And if the accumulated length ever fails to
    /// *advance*, the same error says so, because a length that does not grow
    /// never overruns anything and so is invisible to the first check while
    /// hanging just as hard. Both are real checks in release builds too, which
    /// a `debug_assert` would not be: the gate's `test` step and the sweep
    /// profile do not agree about whether debug assertions are on.
    ///
    /// The deepest straddle actually reachable is 30 bytes, not 31: a first
    /// chunk of 15 that says `NoMoreBytes` would need a 16-byte instruction, so
    /// the first chunk is at most 14 whenever there is a second one.
    /// `decode_buffer_test.rs` runs that case.
    ///
    /// # The decode cache, and where in this loop it is allowed to sit
    ///
    /// Since P4.1 the `Decoder::with_ip` below is skipped for an address whose
    /// bytes have not changed since the last time it was decoded; `decode_cache`
    /// carries the design and, more to the point, the argument that it cannot
    /// go stale. Two things about its *placement* belong here rather than
    /// there, because they are facts about this loop:
    ///
    /// * **It is the last thing in the iteration, not the first.** A hit
    ///   happens after both `stop_requested` checks that precede it, after
    ///   `fetch_with_hooks` (so `on_fetch` fires, and an unmapped or unreadable
    ///   page still faults), and after `check_executable` (so a page that has
    ///   been made non-executable since the last execution still refuses). A
    ///   cache consulted at the top of this function would skip all four, and
    ///   the last of those is a permission check: skipping it on a hit would be
    ///   a security hole invented by an optimisation.
    /// * **A straddling instruction is validated against both of its pages**,
    ///   because the lookup is inside the loop and the first iteration's window
    ///   is shorter than the cached instruction, so it misses; the hit can only
    ///   happen on an iteration whose accumulated window covers the whole
    ///   instruction, and reaching that iteration means the continuation page
    ///   was fetched and checked on this execution too. `tests/mem_fault_test.rs`
    ///   and `tests/decode_cache_test.rs` pin that from the outside.
    ///
    /// What is cached is the instruction's own `inst.len()` bytes and not the
    /// fetch window, so patching the *next* instruction does not evict this one.
    fn decode_instruction_with_page_boundaries(
        &mut self,
        rip: u64,
        bitness: u32,
        inst_bytes: &mut [u8; DECODE_BUFFER_LEN],
    ) -> Result<DecodeOutcome> {
        // All returns that consume decoded bytes use the same exact check.
        // Refusing here neither replays the fetch hooks nor retires any work.
        let mut inst_len = 0usize;
        // The embedding host supplies the initial IP. Only sequential
        // advancement (including a continuation fetch) wraps at guest width.
        let first = rip;
        let mut next_addr = first;
        // The guest IP can wrap before the next backing page does. Both
        // boundaries are powers of two, so the smaller interval supplies
        // the nearer boundary even at a host-supplied starting address.
        let fetch_boundary = match bitness {
            16 => PS.min(1 << 16),
            32 => PS.min(1 << 32),
            _ => PS,
        };
        // A host IP can first lose its upper bits, and then sequential
        // fetches can wrap the guest IP. Even the narrowest IP is 16 bits,
        // so the decoder window is too short for a second sequential wrap.
        let mut restarts: FetchRestarts = [None; 2];

        loop {
            // A stop requested before we got here (from `on_pre_code`) or by a
            // hook that ran during the previous iteration's fetch. Bailing out
            // here rather than after the loop matters: an instruction that
            // straddles into unmapped memory would otherwise keep fetching and
            // turn the consumer's clean stop into `UnmappedMemory`.
            if self.engine.stop_requested {
                return Ok(DecodeOutcome::Stopped);
            }

            if decoded_fetch_address(first, &restarts, inst_len) != next_addr {
                let Some(slot) = restarts.iter_mut().find(|slot| slot.is_none()) else {
                    return Err(EmulatorError::InternalError(format!(
                        "unexpected third fetch address discontinuity at {next_addr:#x}"
                    )));
                };
                *slot = Some((inst_len, next_addr));
            }

            // How many bytes we can read before the next page or IP boundary.
            //
            // Written as the distance from the page *offset* rather than as
            // `page_start + PS - next_addr`, which is the fifth plain `+` this
            // function used to make on an address: on the last page of the
            // address space `page_start + PS` is 2^64, which panics in a debug
            // build and wraps to 0 in release — and a release build then
            // computed `0 - next_addr`, underflowing to a huge `wanted` that
            // the buffer-bound check below would have reported as an internal
            // error. This form cannot overflow: the offset is always < PS.
            let bytes_until_boundary = fetch_boundary - (next_addr & (fetch_boundary - 1));

            // Clamp before converting to the host's address width. A sparse
            // backing can expose a logical page larger than host usize.
            let wanted = bytes_until_boundary.min(FETCH_CHUNK_SIZE as u64) as usize;

            // The refusal the buffer bound is worth having. `get_mut` is what
            // decides it, so a violation is an error rather than a shortened
            // read: fetching fewer bytes than the page allows would hand the
            // decoder a truncated window, and a truncated window says
            // `NoMoreBytes`, which this loop answers by fetching again. That is
            // the infinite loop this whole design exists to make impossible.
            let (prior, remaining) = inst_bytes.split_at_mut(inst_len);
            let Some(chunk) = remaining.get_mut(..wanted) else {
                return Err(EmulatorError::InternalError(format!(
                    "decoding at {rip:#x}: {inst_len} bytes accumulated and {wanted} more \
                     wanted at {next_addr:#x} overruns the {DECODE_BUFFER_LEN}-byte instruction \
                     buffer, which the bound on `decode_instruction_with_page_boundaries` \
                     says cannot happen"
                )));
            };

            // Read more bytes
            let (mut fetched, fetched_with_exec) =
                self.fetch_with_hooks(next_addr, chunk, prior, rip, bitness)?;

            // `on_fetch` and the fault hooks just ran and may have asked to stop.
            if self.engine.stop_requested {
                return Ok(DecodeOutcome::Stopped);
            }

            // Check execute permissions (the fetch above already handled page
            // faults). An instruction that straddles a page boundary reaches
            // this for its continuation page too, so the same hook that can
            // make the first page executable can fix that one as well.
            //
            // For a single fetched window a fresh homogeneous span can
            // prove both the start byte and every potential decoded byte.
            // There are no hooks between this proof and the decoder. Never
            // reuse it on a later chunk: its fetch/repair hooks may revoke
            // the first chunk's rights, including on a decode-cache hit.
            let proven_single_fetch = fetched_with_exec
                || (inst_len == 0
                    && matches!(
                        self.engine.memory.permission_span(next_addr),
                        PermissionSpan::Mapped { end, permissions }
                            if end.checked_sub(next_addr).is_some_and(|n| n >= fetched as u64)
                                && permissions.contains(Permission::EXEC)
                    ));
            let refresh = !proven_single_fetch && self.check_executable(next_addr)?;

            // That check can run the fault hooks too, so it is another place a
            // consumer can ask to stop before this instruction executes.
            if self.engine.stop_requested {
                return Ok(DecodeOutcome::Stopped);
            }

            if refresh {
                // Retry the original window, not the old prefix: the repair
                // may have replaced it with a shorter or longer instruction.
                // The same bounded read proof applies, without another hook.
                fetched = self
                    .read_decode_window(next_addr, chunk, prior, rip, bitness)
                    .map_err(|e| e.with_access_kind(AccessKind::Fetch))?;
            }

            // The bytes are already in place; this is the *only* thing that
            // moves the accumulated length, and that length is what drives the
            // address of the next fetch above.
            let before = inst_len;
            inst_len += fetched;

            // The second refusal, guarding the other road to the same hang.
            // The buffer check above catches an accumulated length that grows
            // too fast; this catches one that does not grow. `wanted` is at
            // least one — the distance from an address to the end of its
            // current interval cannot be zero — so a fetch that leaves the
            // accumulator where it was
            // means the next iteration re-reads the same bytes, decodes the
            // same too-short window, and asks for more again, forever.
            //
            // This is not a hypothetical. Written as `inst_len += wanted - 1`,
            // the loop hangs at a one-byte first chunk, and it hangs rather
            // than failing: four tests in `tests/decode_buffer_test.rs` ran for
            // over four minutes before being killed by hand, with nothing in
            // the output but "has been running for over 60 seconds". The
            // buffer check cannot see it, because a length that never grows
            // never overruns anything. `step_inner` refuses a zero-length
            // `Invalid` for the same reason, one outcome along.
            if inst_len <= before {
                return Err(EmulatorError::InternalError(format!(
                    "decoding at {rip:#x}: a fetch of {fetched} bytes at {next_addr:#x} left \
                     the accumulated length at {inst_len}, so the next iteration would read \
                     the same bytes again and this loop would not terminate"
                )));
            }

            // The decode cache, and **everything above this line still ran**.
            // The stop checks, the fetch with its `on_fetch` hook and its two
            // fault offers, and `check_executable` on this chunk's page are all
            // behind us; a hit skips `Decoder::with_ip` and nothing else. That
            // is what keeps a page unmapped or de-executabled between two runs
            // of the same address from being executed anyway.
            //
            // The bytes just fetched are the validation. See
            // `engine::decode_cache` for why this is a validated cache rather
            // than an invalidated one — the short version is that
            // `Engine::memory` is a public field over a public trait, so there
            // is no complete list of events to flush on.
            if let Some(inst) =
                self.engine
                    .decode_cache
                    .lookup(rip, bitness, &inst_bytes[..inst_len])
            {
                if !proven_single_fetch {
                    self.validate_instruction_execute(first, &restarts, inst.len())?;
                }
                return Ok(DecodeOutcome::Decoded(inst));
            }

            // Try to decode with current bytes
            let mut decoder =
                Decoder::with_ip(bitness, &inst_bytes[..inst_len], rip, DecoderOptions::NONE);
            self.engine.counters.0.decodes += 1;
            let inst = decoder.decode();

            match decoder.last_error() {
                iced_x86::DecoderError::None => {
                    if !proven_single_fetch {
                        self.validate_instruction_execute(first, &restarts, inst.len())?;
                    }
                    // Only the instruction's own `inst.len()` bytes are what
                    // the cache compares, even though a fixed-width prefix of
                    // the buffer is what gets stored: the tail of the fetch
                    // window belongs to whatever comes next, and comparing it
                    // would turn every patch of a *following* instruction into
                    // a miss here.
                    //
                    // `first_chunk` cannot fail — `DECODE_BUFFER_LEN` is
                    // `MAX_INSTRUCTION_LEN + FETCH_CHUNK_SIZE` — and if it ever did,
                    // not caching is the right answer for a cache.
                    if let Some(head) = inst_bytes.first_chunk::<MAX_INSTRUCTION_LEN>() {
                        self.engine
                            .decode_cache
                            .insert(rip, bitness, inst.len(), head, inst);
                    }
                    return Ok(DecodeOutcome::Decoded(inst));
                }
                iced_x86::DecoderError::InvalidInstruction => {
                    // iced still reports how many bytes it consumed before
                    // giving up, which is what lets `on_invalid` skip past
                    // undecodable bytes instead of the run dying here.
                    if !proven_single_fetch {
                        self.validate_instruction_execute(first, &restarts, inst.len())?;
                    }
                    return Ok(DecodeOutcome::Invalid { len: inst.len() });
                }
                iced_x86::DecoderError::NoMoreBytes => {
                    next_addr = self.next_ip(rip, inst_len);
                }
                err => unreachable!("Unhandled iced_x86 error {err:?}"),
            }
        }
    }

    fn validate_instruction_execute(
        &self,
        first: u64,
        restarts: &FetchRestarts,
        len: usize,
    ) -> Result<()> {
        validate_decoded_execute(
            len,
            |offset| decoded_fetch_address(first, restarts, offset),
            |addr| self.engine.memory.permission_span(addr),
            |addr| self.engine.memory.permissions(addr),
        )
    }

    fn execute_instruction(&mut self, inst: &Instruction) -> Result<()> {
        // The single funnel every executed instruction passes through, and the
        // only caller of this function is `step_inner`, so there is no second
        // way into the dispatch table below.
        //
        // It runs *first*, ahead of even the x87 instruction-pointer update,
        // because an instruction remu64 is about to refuse must not leave a
        // trace of having half-happened. See `engine/evex.rs` for why the
        // refusal is per-feature rather than per-encoding, and for why placing
        // it here — rather than in each arm — is what stops a future handler
        // from silently widening the AVX-512 exposure.
        evex::guard(inst)?;

        // MMX shares its mnemonics with SSE, so it is told apart by its operands
        // before the mnemonic dispatch (`engine/instructions/mmx.rs`).
        if instructions::mmx::is_mmx(inst) {
            return self.execute_mmx(inst);
        }

        if !updates_fpu_instruction_pointer(inst.mnemonic()) {
            return self.dispatch_instruction(inst);
        }

        // A pending #MF belongs to the previous x87 instruction. An operand
        // fault or a declined hook also leaves that instruction's FIP intact.
        // A new deferred x87 exception, by contrast, is recorded by the data
        // handler as a successful state update and names this instruction.
        self.check_x87_wait(inst.ip())?;
        self.dispatch_instruction(inst)?;
        self.engine.cpu.fpu.last_instruction_pointer = inst.ip();
        Ok(())
    }

    pub(crate) fn dispatch_instruction(&mut self, inst: &Instruction) -> Result<()> {
        match inst.mnemonic() {
            Mnemonic::Mov => self.execute_mov(inst),
            Mnemonic::Movbe => self.execute_movbe(inst),
            Mnemonic::Push => self.execute_push(inst),
            // 64/32/16-bit PUSHF/POPF all funnel to the same handler,
            // which dispatches on inst.code() for width.
            Mnemonic::Pushfq | Mnemonic::Pushfd | Mnemonic::Pushf => self.execute_pushfq(inst),
            Mnemonic::Popfq | Mnemonic::Popfd | Mnemonic::Popf => self.execute_popfq(inst),
            Mnemonic::Sub => self.execute_sub(inst),
            Mnemonic::Call => self.execute_call(inst),
            Mnemonic::Test => self.execute_test(inst),
            Mnemonic::Jne => self.execute_jcc(inst, !self.engine.cpu.rflags.contains(Flags::ZF)),
            Mnemonic::Je => self.execute_jcc(inst, self.engine.cpu.rflags.contains(Flags::ZF)),
            Mnemonic::Jg => {
                let sf = self.engine.cpu.rflags.contains(Flags::SF);
                let of = self.engine.cpu.rflags.contains(Flags::OF);
                let zf = self.engine.cpu.rflags.contains(Flags::ZF);
                self.execute_jcc(inst, !zf && (sf == of))
            }
            Mnemonic::Jge => {
                let sf = self.engine.cpu.rflags.contains(Flags::SF);
                let of = self.engine.cpu.rflags.contains(Flags::OF);
                self.execute_jcc(inst, sf == of)
            }
            Mnemonic::Jns => self.execute_jcc(inst, !self.engine.cpu.rflags.contains(Flags::SF)),
            Mnemonic::Js => self.execute_jcc(inst, self.engine.cpu.rflags.contains(Flags::SF)),
            Mnemonic::Jl => {
                let sf = self.engine.cpu.rflags.contains(Flags::SF);
                let of = self.engine.cpu.rflags.contains(Flags::OF);
                self.execute_jcc(inst, sf != of)
            }
            Mnemonic::Jle => {
                let sf = self.engine.cpu.rflags.contains(Flags::SF);
                let of = self.engine.cpu.rflags.contains(Flags::OF);
                let zf = self.engine.cpu.rflags.contains(Flags::ZF);
                self.execute_jcc(inst, zf || (sf != of))
            }
            Mnemonic::Jae => self.execute_jcc(inst, !self.engine.cpu.rflags.contains(Flags::CF)),
            Mnemonic::Ja => {
                let cf = self.engine.cpu.rflags.contains(Flags::CF);
                let zf = self.engine.cpu.rflags.contains(Flags::ZF);
                self.execute_jcc(inst, !cf && !zf)
            }
            Mnemonic::Jb => self.execute_jcc(inst, self.engine.cpu.rflags.contains(Flags::CF)),
            Mnemonic::Jbe => {
                let cf = self.engine.cpu.rflags.contains(Flags::CF);
                let zf = self.engine.cpu.rflags.contains(Flags::ZF);
                self.execute_jcc(inst, cf || zf)
            }
            Mnemonic::Cmp => self.execute_cmp(inst),
            Mnemonic::Xor => self.execute_xor(inst),
            Mnemonic::Jmp => self.execute_jmp(inst),
            Mnemonic::Lea => self.execute_lea(inst),
            // The far-pointer loads. The segment is named at the dispatch site
            // rather than re-derived from the mnemonic inside the handler, which
            // is this table'''s convention (see `execute_jcc`) and leaves the
            // handler with no match to get wrong.
            Mnemonic::Lfs => self.execute_load_far_pointer(inst, Register::FS),
            Mnemonic::Lgs => self.execute_load_far_pointer(inst, Register::GS),
            Mnemonic::Lss => self.execute_load_far_pointer(inst, Register::SS),
            Mnemonic::Add => self.execute_add(inst),
            Mnemonic::Pop => self.execute_pop(inst),
            Mnemonic::In
            | Mnemonic::Out
            | Mnemonic::Insb
            | Mnemonic::Insw
            | Mnemonic::Insd
            | Mnemonic::Outsb
            | Mnemonic::Outsw
            | Mnemonic::Outsd => self.execute_port_io(inst),
            Mnemonic::Into => self.execute_into(),
            Mnemonic::Iret | Mnemonic::Iretd | Mnemonic::Iretq => self.execute_iret(inst),
            Mnemonic::Ret => self.execute_ret(inst),
            Mnemonic::Retf => self.execute_retf(inst),
            Mnemonic::Cdq => self.execute_cdq(inst),
            Mnemonic::Cdqe => self.execute_cdqe(inst),
            Mnemonic::Cbw => self.execute_cbw(inst),
            Mnemonic::Cwde => self.execute_cwde(inst),
            Mnemonic::Cwd => self.execute_cwd(inst),
            // SAL is an alias for SHL — same opcode, same semantics.
            Mnemonic::Sal => self.execute_shl(inst),
            Mnemonic::And => self.execute_and(inst),
            Mnemonic::Or => self.execute_or(inst),
            Mnemonic::Sar => self.execute_sar(inst),
            Mnemonic::Movsxd => self.execute_movsxd(inst),
            Mnemonic::Movzx => self.execute_movzx(inst),
            Mnemonic::Movsx => self.execute_movsx(inst),
            Mnemonic::Inc => self.execute_inc(inst),
            Mnemonic::Dec => self.execute_dec(inst),
            Mnemonic::Setbe => self.execute_setbe(inst),
            Mnemonic::Sete => self.execute_sete(inst),
            Mnemonic::Setne => self.execute_setne(inst),
            Mnemonic::Setle => self.execute_setle(inst),
            Mnemonic::Seta => self.execute_seta(inst),
            Mnemonic::Setae => self.execute_setae(inst),
            Mnemonic::Setb => self.execute_setb(inst),
            Mnemonic::Setg => self.execute_setg(inst),
            Mnemonic::Setge => self.execute_setge(inst),
            Mnemonic::Setl => self.execute_setl(inst),
            Mnemonic::Sets => self.execute_sets(inst),
            Mnemonic::Setns => self.execute_setns(inst),
            Mnemonic::Seto => self.execute_seto(inst),
            Mnemonic::Setno => self.execute_setno(inst),
            Mnemonic::Setp => self.execute_setp(inst),
            Mnemonic::Setnp => self.execute_setnp(inst),
            Mnemonic::Shr => self.execute_shr(inst),
            Mnemonic::Shl => self.execute_shl(inst),
            Mnemonic::Cmovb => self.execute_cmovb(inst),
            Mnemonic::Cmovg => self.execute_cmovg(inst),
            Mnemonic::Cmovbe => self.execute_cmovbe(inst),
            Mnemonic::Cmovns => self.execute_cmovns(inst),
            Mnemonic::Cmova => self.execute_cmova(inst),
            Mnemonic::Cmovl => self.execute_cmovl(inst),
            Mnemonic::Cmovle => self.execute_cmovle(inst),
            Mnemonic::Cmove => self.execute_cmove(inst),
            Mnemonic::Cmovne => self.execute_cmovne(inst),
            Mnemonic::Cmovae => self.execute_cmovae(inst),
            Mnemonic::Cmovge => self.execute_cmovge(inst),
            Mnemonic::Cmovs => self.execute_cmovs(inst),
            Mnemonic::Cmovo => self.execute_cmovo(inst),
            Mnemonic::Cmovno => self.execute_cmovno(inst),
            Mnemonic::Cmovp => self.execute_cmovp(inst),
            Mnemonic::Cmovnp => self.execute_cmovnp(inst),
            Mnemonic::Vmovdqu => self.execute_vmovdqu(inst),
            Mnemonic::Vmovdqa => self.execute_vmovdqa(inst),
            Mnemonic::Movups => self.execute_movups(inst),
            // MOVUPD is bit-for-bit identical to MOVUPS: both move 128 bits unaligned with no
            // numeric interpretation. The only architectural difference between the SSE packed
            // move mnemonics is the domain (float vs. integer) tag used by real hardware to avoid
            // a bypass-forwarding delay when an operation in one domain consumes data produced in
            // another; remu64 does not model execution timing, so that penalty is invisible here
            // and reusing the PS handler is exact, not an approximation.
            Mnemonic::Movupd => self.execute_movups(inst),
            Mnemonic::Vmovups => self.execute_vmovups(inst),
            // VMOVUPD vs. VMOVUPS: same reasoning as MOVUPD/MOVUPS above, extended to the VEX
            // encoding (128-bit zeros the upper YMM half; 256-bit moves the full register) that
            // execute_vmovups already implements width-generically.
            Mnemonic::Vmovupd => self.execute_vmovups(inst),
            Mnemonic::Vmovaps => self.execute_vmovaps(inst),
            // VMOVAPD vs. VMOVAPS: same bit move, same VEX zero/full-width behavior as above,
            // and the same alignment requirement -- 16 bytes at VEX.128, 32 at VEX.256, enforced
            // by `vex_move` and measured against the host by `tests/differential/faults.rs`.
            Mnemonic::Vmovapd => self.execute_vmovaps(inst),
            Mnemonic::Movdqu => self.execute_movdqu(inst),
            Mnemonic::Movdqa => self.execute_movdqa(inst),
            Mnemonic::Movd => self.execute_movd(inst),
            Mnemonic::Movq => self.execute_movq(inst),
            // `VMOVD`/`VMOVQ` are not the pair above under a VEX prefix: they
            // zero the upper lane the legacy forms preserve. See
            // `execute_vex_move_gpr`.
            Mnemonic::Vmovd => self.execute_vmovd(inst),
            Mnemonic::Vmovq => self.execute_vmovq(inst),
            Mnemonic::Movss => self.execute_movss(inst),
            // The half-moves. `MOVLHPS` dispatched and its five relatives did
            // not, including its own mirror `MOVHLPS` — which is how a compiler
            // spills and reloads half a vector, and shares an opcode with
            // `MOVLPS` so that a decoder-level confusion between them is a live
            // possibility rather than a hypothetical one. Each pair is one
            // handler told which half it moves; see `XmmHalf`.
            Mnemonic::Movhps => self.execute_movhps(inst),
            Mnemonic::Movlps => self.execute_movlps(inst),
            Mnemonic::Movhpd => self.execute_movhpd(inst),
            Mnemonic::Movlpd => self.execute_movlpd(inst),
            Mnemonic::Movhlps => self.execute_movhlps(inst),
            Mnemonic::Movlhps => self.execute_movlhps(inst),
            // The non-temporal stores and the streaming load. Every one of them
            // is its ordinary sibling plus a cache hint remu64 has no cache to
            // apply it to, so they route to the same 128-bit move — see
            // `sse_move_128`, which sets out why that is exact rather than an
            // approximation. LDDQU is not even a hint: it is MOVDQU with a
            // permission about how the bus may be used.
            Mnemonic::Movntps => self.execute_movntps(inst),
            Mnemonic::Movntpd => self.execute_movntpd(inst),
            Mnemonic::Movntdq => self.execute_movntdq(inst),
            Mnemonic::Movntdqa => self.execute_movntdqa(inst),
            Mnemonic::Movnti => self.execute_movnti(inst),
            Mnemonic::Lddqu => self.execute_lddqu(inst),
            // The one vector store with an implicit address and a per-byte
            // mask. A masked-off byte must not be written at all, which is
            // observable through the write hooks even where the value would
            // have been the same.
            Mnemonic::Maskmovdqu | Mnemonic::Vmaskmovdqu => self.execute_maskmovdqu(inst),
            Mnemonic::Vzeroupper => self.execute_vzeroupper(inst),
            Mnemonic::Vaddps => self.execute_vaddps(inst),
            Mnemonic::Vsubps => self.execute_vsubps(inst),
            Mnemonic::Vmulps => self.execute_vmulps(inst),
            Mnemonic::Vdivps => self.execute_vdivps(inst),
            Mnemonic::Vaddpd => self.execute_vaddpd(inst),
            Mnemonic::Vsubpd => self.execute_vsubpd(inst),
            Mnemonic::Vmulpd => self.execute_vmulpd(inst),
            Mnemonic::Vdivpd => self.execute_vdivpd(inst),
            Mnemonic::Vsqrtps => self.execute_vsqrtps(inst),
            Mnemonic::Vsqrtpd => self.execute_vsqrtpd(inst),
            Mnemonic::Vmaxps => self.execute_vmaxps(inst),
            Mnemonic::Vmaxpd => self.execute_vmaxpd(inst),
            Mnemonic::Vminps => self.execute_vminps(inst),
            Mnemonic::Vminpd => self.execute_vminpd(inst),
            // The AVX *scalar* forms. Three operands, not two: the bits above
            // lane 0 come from source 1 rather than from the destination, and
            // bits 255:128 are zeroed. See engine/instructions/avx_arithmetic.rs.
            Mnemonic::Vaddss => self.execute_vaddss(inst),
            Mnemonic::Vsubss => self.execute_vsubss(inst),
            Mnemonic::Vmulss => self.execute_vmulss(inst),
            Mnemonic::Vdivss => self.execute_vdivss(inst),
            Mnemonic::Vsqrtss => self.execute_vsqrtss(inst),
            Mnemonic::Vaddsd => self.execute_vaddsd(inst),
            Mnemonic::Vsubsd => self.execute_vsubsd(inst),
            Mnemonic::Vmulsd => self.execute_vmulsd(inst),
            Mnemonic::Vdivsd => self.execute_vdivsd(inst),
            Mnemonic::Vsqrtsd => self.execute_vsqrtsd(inst),
            Mnemonic::Vmovss => self.execute_vmovss(inst),
            Mnemonic::Vmovsd => self.execute_vmovsd(inst),
            // VCOMISS/VUCOMISS/VCOMISD/VUCOMISD have the same two operands as
            // their SSE originals and write nothing but EFLAGS, so there is no
            // destination for the VEX zero-upper rule to apply to and no
            // behaviour left for a separate handler to hold. They dispatch to
            // the SSE handlers rather than to copies of them.
            Mnemonic::Vcomiss => self.execute_comiss(inst),
            Mnemonic::Vucomiss => self.execute_ucomiss(inst),
            Mnemonic::Vcomisd => self.execute_comisd(inst),
            Mnemonic::Vucomisd => self.execute_ucomisd(inst),
            Mnemonic::Vandps => self.execute_vandps(inst),
            Mnemonic::Vandpd => self.execute_vandpd(inst),
            // `(NOT SRC1) AND SRC2`, and the one member of this family whose
            // operands are not interchangeable — see `execute_vandnps`. Its
            // legacy sibling `ANDNPS` dispatched, and so did every other VEX
            // member beside it, which is exactly the shape a reader's list
            // never catches.
            Mnemonic::Vandnps => self.execute_vandnps(inst),
            Mnemonic::Vandnpd => self.execute_vandnpd(inst),
            Mnemonic::Vorps => self.execute_vorps(inst),
            Mnemonic::Vorpd => self.execute_vorpd(inst),
            Mnemonic::Vxorps => self.execute_vxorps(inst),
            Mnemonic::Vxorpd => self.execute_vxorpd(inst),
            Mnemonic::Vpxor => self.execute_vpxor(inst),
            Mnemonic::Vpxorq => self.execute_vpxorq(inst),
            // AVX/AVX2 packed-integer arithmetic (VEX.128 and VEX.256; see
            // engine/instructions/avx2_integer.rs).
            Mnemonic::Vpaddb => self.execute_vpaddb(inst),
            Mnemonic::Vpaddw => self.execute_vpaddw(inst),
            Mnemonic::Vpaddd => self.execute_vpaddd(inst),
            Mnemonic::Vpaddq => self.execute_vpaddq(inst),
            Mnemonic::Vpsubb => self.execute_vpsubb(inst),
            Mnemonic::Vpsubw => self.execute_vpsubw(inst),
            Mnemonic::Vpsubd => self.execute_vpsubd(inst),
            Mnemonic::Vpsubq => self.execute_vpsubq(inst),
            Mnemonic::Vpaddsb => self.execute_vpaddsb(inst),
            Mnemonic::Vpaddsw => self.execute_vpaddsw(inst),
            Mnemonic::Vpaddusb => self.execute_vpaddusb(inst),
            Mnemonic::Vpaddusw => self.execute_vpaddusw(inst),
            Mnemonic::Vpsubsb => self.execute_vpsubsb(inst),
            Mnemonic::Vpsubsw => self.execute_vpsubsw(inst),
            Mnemonic::Vpsubusb => self.execute_vpsubusb(inst),
            Mnemonic::Vpsubusw => self.execute_vpsubusw(inst),
            Mnemonic::Vpmullw => self.execute_vpmullw(inst),
            Mnemonic::Vpmulld => self.execute_vpmulld(inst),
            Mnemonic::Vpmulhw => self.execute_vpmulhw(inst),
            Mnemonic::Vpmulhuw => self.execute_vpmulhuw(inst),
            Mnemonic::Vpmulhrsw => self.execute_vpmulhrsw(inst),
            Mnemonic::Vpmuludq => self.execute_vpmuludq(inst),
            Mnemonic::Vpmuldq => self.execute_vpmuldq(inst),
            Mnemonic::Vpavgb => self.execute_vpavgb(inst),
            Mnemonic::Vpavgw => self.execute_vpavgw(inst),
            Mnemonic::Vpminsb => self.execute_vpminsb(inst),
            Mnemonic::Vpminsw => self.execute_vpminsw(inst),
            Mnemonic::Vpminsd => self.execute_vpminsd(inst),
            Mnemonic::Vpminub => self.execute_vpminub(inst),
            Mnemonic::Vpminuw => self.execute_vpminuw(inst),
            Mnemonic::Vpminud => self.execute_vpminud(inst),
            Mnemonic::Vpmaxsb => self.execute_vpmaxsb(inst),
            Mnemonic::Vpmaxsw => self.execute_vpmaxsw(inst),
            Mnemonic::Vpmaxsd => self.execute_vpmaxsd(inst),
            Mnemonic::Vpmaxub => self.execute_vpmaxub(inst),
            Mnemonic::Vpmaxuw => self.execute_vpmaxuw(inst),
            Mnemonic::Vpmaxud => self.execute_vpmaxud(inst),
            Mnemonic::Vpabsb => self.execute_vpabsb(inst),
            Mnemonic::Vpabsw => self.execute_vpabsw(inst),
            Mnemonic::Vpabsd => self.execute_vpabsd(inst),
            Mnemonic::Vpsignb => self.execute_vpsignb(inst),
            Mnemonic::Vpsignw => self.execute_vpsignw(inst),
            Mnemonic::Vpsignd => self.execute_vpsignd(inst),
            Mnemonic::Vpsadbw => self.execute_vpsadbw(inst),
            Mnemonic::Vpand => self.execute_vpand(inst),
            Mnemonic::Vpandn => self.execute_vpandn(inst),
            Mnemonic::Vpor => self.execute_vpor(inst),
            Mnemonic::Vpcmpeqd => self.execute_vpcmpeqd(inst),
            Mnemonic::Vpcmpeqq => self.execute_vpcmpeqq(inst),
            Mnemonic::Vpcmpgtb => self.execute_vpcmpgtb(inst),
            Mnemonic::Vpcmpgtw => self.execute_vpcmpgtw(inst),
            Mnemonic::Vpcmpgtd => self.execute_vpcmpgtd(inst),
            Mnemonic::Vpcmpgtq => self.execute_vpcmpgtq(inst),
            Mnemonic::Vpsllw => self.execute_vpsllw(inst),
            Mnemonic::Vpslld => self.execute_vpslld(inst),
            Mnemonic::Vpsllq => self.execute_vpsllq(inst),
            Mnemonic::Vpsrlw => self.execute_vpsrlw(inst),
            Mnemonic::Vpsrld => self.execute_vpsrld(inst),
            Mnemonic::Vpsrlq => self.execute_vpsrlq(inst),
            Mnemonic::Vpsraw => self.execute_vpsraw(inst),
            Mnemonic::Vpsrad => self.execute_vpsrad(inst),
            Mnemonic::Vpslldq => self.execute_vpslldq(inst),
            Mnemonic::Vpsrldq => self.execute_vpsrldq(inst),
            Mnemonic::Vpsllvd => self.execute_vpsllvd(inst),
            Mnemonic::Vpsllvq => self.execute_vpsllvq(inst),
            Mnemonic::Vpsrlvd => self.execute_vpsrlvd(inst),
            Mnemonic::Vpsrlvq => self.execute_vpsrlvq(inst),
            Mnemonic::Vpsravd => self.execute_vpsravd(inst),
            // AVX/AVX2 packed-integer lane movement — shuffle, unpack, pack,
            // align, blend (VEX.128 and VEX.256; see
            // engine/instructions/avx2_integer.rs).
            Mnemonic::Vpshufb => self.execute_vpshufb(inst),
            Mnemonic::Vpshufd => self.execute_vpshufd(inst),
            Mnemonic::Vpshufhw => self.execute_vpshufhw(inst),
            Mnemonic::Vpshuflw => self.execute_vpshuflw(inst),
            Mnemonic::Vpunpcklbw => self.execute_vpunpcklbw(inst),
            Mnemonic::Vpunpckhbw => self.execute_vpunpckhbw(inst),
            Mnemonic::Vpunpcklwd => self.execute_vpunpcklwd(inst),
            Mnemonic::Vpunpckhwd => self.execute_vpunpckhwd(inst),
            Mnemonic::Vpunpckldq => self.execute_vpunpckldq(inst),
            Mnemonic::Vpunpckhdq => self.execute_vpunpckhdq(inst),
            Mnemonic::Vpunpcklqdq => self.execute_vpunpcklqdq(inst),
            Mnemonic::Vpunpckhqdq => self.execute_vpunpckhqdq(inst),
            Mnemonic::Vpacksswb => self.execute_vpacksswb(inst),
            Mnemonic::Vpackssdw => self.execute_vpackssdw(inst),
            Mnemonic::Vpackuswb => self.execute_vpackuswb(inst),
            Mnemonic::Vpackusdw => self.execute_vpackusdw(inst),
            Mnemonic::Vpalignr => self.execute_vpalignr(inst),
            Mnemonic::Vpblendw => self.execute_vpblendw(inst),
            Mnemonic::Vpblendd => self.execute_vpblendd(inst),
            // AVX2 CROSS-LANE permute/broadcast/insert-extract/variable-blend —
            // these move data across the 128-bit lane boundary, so they are
            // handled on the full 256-bit value rather than per 128-bit half
            // (see engine/instructions/avx2_integer.rs).
            Mnemonic::Vpermilps if inst.encoding() == EncodingKind::VEX => {
                self.execute_vpermilps(inst)
            }
            Mnemonic::Vpermilpd if inst.encoding() == EncodingKind::VEX => {
                self.execute_vpermilpd(inst)
            }
            Mnemonic::Vpermd | Mnemonic::Vpermps => self.execute_vpermd(inst),
            Mnemonic::Vpermq | Mnemonic::Vpermpd => self.execute_vpermq(inst),
            // VPERM2F128 and VEXTRACTF128 move 128-bit lanes and do not look at
            // what is in them, so they are their integer twins bit for bit —
            // the float/integer domain tag the two mnemonics differ by is a
            // bypass-latency hint the hardware acts on and the architecture's
            // result does not. Same argument as VMOVAPS/VMOVAPD.
            Mnemonic::Vperm2i128 | Mnemonic::Vperm2f128 => self.execute_vperm2i128(inst),
            Mnemonic::Vinserti128 => self.execute_vinserti128(inst),
            Mnemonic::Vextracti128 | Mnemonic::Vextractf128 => self.execute_vextracti128(inst),
            // The VEX widening moves. Not per-128-bit-half: at VEX.256 they read
            // only the *low* half of the source, so they cannot go through
            // `execute_vex_unop`. See engine/instructions/packed_conversion.rs.
            Mnemonic::Vpmovsxbw => self.execute_vpmovsxbw(inst),
            Mnemonic::Vpmovsxbd => self.execute_vpmovsxbd(inst),
            Mnemonic::Vpmovsxbq => self.execute_vpmovsxbq(inst),
            Mnemonic::Vpmovsxwd => self.execute_vpmovsxwd(inst),
            Mnemonic::Vpmovsxwq => self.execute_vpmovsxwq(inst),
            Mnemonic::Vpmovsxdq => self.execute_vpmovsxdq(inst),
            Mnemonic::Vpmovzxbw => self.execute_vpmovzxbw(inst),
            Mnemonic::Vpmovzxbd => self.execute_vpmovzxbd(inst),
            Mnemonic::Vpmovzxbq => self.execute_vpmovzxbq(inst),
            Mnemonic::Vpmovzxwd => self.execute_vpmovzxwd(inst),
            Mnemonic::Vpmovzxwq => self.execute_vpmovzxwq(inst),
            Mnemonic::Vpmovzxdq => self.execute_vpmovzxdq(inst),
            // The VEX horizontals and multiply-adds — per 128-bit lane, which
            // for the horizontals is the whole surprise.
            Mnemonic::Vphaddw => self.execute_vphaddw(inst),
            Mnemonic::Vphaddd => self.execute_vphaddd(inst),
            Mnemonic::Vphaddsw => self.execute_vphaddsw(inst),
            Mnemonic::Vphsubw => self.execute_vphsubw(inst),
            Mnemonic::Vphsubd => self.execute_vphsubd(inst),
            Mnemonic::Vphsubsw => self.execute_vphsubsw(inst),
            Mnemonic::Vpmaddwd => self.execute_vpmaddwd(inst),
            Mnemonic::Vpmaddubsw => self.execute_vpmaddubsw(inst),
            Mnemonic::Vmpsadbw => self.execute_vmpsadbw(inst),
            Mnemonic::Vpbroadcastb => self.execute_vpbroadcastb(inst),
            Mnemonic::Vpbroadcastw => self.execute_vpbroadcastw(inst),
            Mnemonic::Vpbroadcastd => self.execute_vpbroadcastd(inst),
            Mnemonic::Vpbroadcastq => self.execute_vpbroadcastq(inst),
            Mnemonic::Vbroadcastss => self.execute_vbroadcastss(inst),
            Mnemonic::Vbroadcastsd => self.execute_vbroadcastsd(inst),
            Mnemonic::Vbroadcasti128 => self.execute_vbroadcasti128(inst),
            Mnemonic::Vpblendvb => self.execute_vpblendvb(inst),
            // AVX2 masked load/store (per-element vector mask) and gather (VSIB
            // per-element index + per-element mask) — see
            // engine/instructions/avx2_integer.rs.
            Mnemonic::Vpmaskmovd => self.execute_vpmaskmovd(inst),
            Mnemonic::Vpmaskmovq => self.execute_vpmaskmovq(inst),
            Mnemonic::Vmaskmovps => self.execute_vmaskmovps(inst),
            Mnemonic::Vmaskmovpd => self.execute_vmaskmovpd(inst),
            Mnemonic::Vpgatherdd => self.execute_vpgatherdd(inst),
            Mnemonic::Vpgatherqd => self.execute_vpgatherqd(inst),
            Mnemonic::Vpgatherdq => self.execute_vpgatherdq(inst),
            Mnemonic::Vpgatherqq => self.execute_vpgatherqq(inst),
            Mnemonic::Vgatherdps => self.execute_vgatherdps(inst),
            Mnemonic::Vgatherqps => self.execute_vgatherqps(inst),
            Mnemonic::Vgatherdpd => self.execute_vgatherdpd(inst),
            Mnemonic::Vgatherqpd => self.execute_vgatherqpd(inst),
            Mnemonic::Vcmpps => self.execute_vcmpps(inst),
            Mnemonic::Vcmppd => self.execute_vcmppd(inst),
            // The scalar compares, whose imm8 carries the same predicate table
            // as the packed ones — see `compare_predicate`, which is now the
            // single copy of it for both precisions and all thirty-two values.
            Mnemonic::Vcmpss => self.execute_vcmpss(inst),
            Mnemonic::Vcmpsd => self.execute_vcmpsd(inst),

            // ---------------------------------------------------------------
            // The VEX conversions. Each names the same handler its legacy twin
            // does wherever the two encodings genuinely are one instruction —
            // the float-to-GPR forms, where there is no upper 128 bits to zero
            // and no source 1 to merge from — and a `V`-prefixed sibling
            // otherwise, which differs from the legacy one only in the two
            // rules `sse_conversion.rs`'s module comment states.
            // ---------------------------------------------------------------
            Mnemonic::Vcvtph2ps
                if matches!(
                    inst.code(),
                    iced_x86::Code::VEX_Vcvtph2ps_xmm_xmmm64
                        | iced_x86::Code::VEX_Vcvtph2ps_ymm_xmmm128
                ) =>
            {
                self.execute_vcvtph2ps(inst)
            }
            Mnemonic::Vcvtps2ph
                if matches!(
                    inst.code(),
                    iced_x86::Code::VEX_Vcvtps2ph_xmmm64_xmm_imm8
                        | iced_x86::Code::VEX_Vcvtps2ph_xmmm128_ymm_imm8
                ) =>
            {
                self.execute_vcvtps2ph(inst)
            }
            Mnemonic::Vcvtps2pd => self.execute_vcvtps2pd(inst),
            Mnemonic::Vcvtpd2ps => self.execute_vcvtpd2ps(inst),
            Mnemonic::Vcvtdq2pd => self.execute_vcvtdq2pd(inst),
            Mnemonic::Vcvtdq2ps => self.execute_vcvtdq2ps(inst),
            Mnemonic::Vcvtps2dq => self.execute_vcvtps2dq(inst),
            Mnemonic::Vcvttps2dq => self.execute_vcvttps2dq(inst),
            Mnemonic::Vcvtpd2dq => self.execute_vcvtpd2dq(inst),
            Mnemonic::Vcvttpd2dq => self.execute_vcvttpd2dq(inst),
            Mnemonic::Vcvtss2sd => self.execute_vcvtss2sd(inst),
            Mnemonic::Vcvtsd2ss => self.execute_vcvtsd2ss(inst),
            Mnemonic::Vcvtsi2ss => self.execute_vcvtsi2ss(inst),
            Mnemonic::Vcvtsi2sd => self.execute_vcvtsi2sd(inst),
            // Destination is a GPR: identical to the legacy form in every way
            // this engine models, so it dispatches to the same function rather
            // than to a copy that could drift.
            Mnemonic::Vcvtss2si => self.execute_cvtss2si(inst),
            Mnemonic::Vcvtsd2si => self.execute_cvtsd2si(inst),
            Mnemonic::Vcvttss2si => self.execute_cvttss2si(inst),
            Mnemonic::Vcvttsd2si => self.execute_cvttsd2si(inst),

            // MOVMSK writes a GPR, so — like the conversions above — the VEX
            // forms are the legacy handler. What they add is a second vector
            // length: `VMOVMSKPS r32, ymm` collects eight sign bits, and
            // `movmsk` reads the count off the source register.
            Mnemonic::Vmovmskps => self.execute_movmskps(inst),
            Mnemonic::Vmovmskpd => self.execute_movmskpd(inst),
            Mnemonic::Vpmovmskb => self.execute_pmovmskb(inst),

            // The half-moves and the register-source mirrors, in the VEX
            // three-operand shape that merges from source 1.
            Mnemonic::Vmovhps => self.execute_movhps(inst),
            Mnemonic::Vmovlps => self.execute_movlps(inst),
            Mnemonic::Vmovhpd => self.execute_movhpd(inst),
            Mnemonic::Vmovlpd => self.execute_movlpd(inst),
            Mnemonic::Vmovhlps => self.execute_movhlps(inst),
            Mnemonic::Vmovlhps => self.execute_movlhps(inst),

            // Blends. VBLENDVPS/VBLENDVPD take their mask in an explicit fourth
            // register operand and select on its sign bit — not on the implicit
            // XMM0 of the SSE forms, and not on the whole lane being non-zero.
            Mnemonic::Vblendps => self.execute_vblendps(inst),
            Mnemonic::Vblendpd => self.execute_vblendpd(inst),
            Mnemonic::Vblendvps => self.execute_vblendvps(inst),
            Mnemonic::Vblendvpd => self.execute_vblendvpd(inst),

            // ROUND, whose imm8 bit 2 chooses between MXCSR.RC and imm8[1:0].
            Mnemonic::Vroundps => self.execute_vroundps(inst),
            Mnemonic::Vroundpd => self.execute_vroundpd(inst),
            Mnemonic::Vroundss => self.execute_vroundss(inst),
            Mnemonic::Vroundsd => self.execute_vroundsd(inst),

            // PTEST writes only flags; the 256-bit form tests all 256 bits.
            Mnemonic::Vptest => self.execute_ptest(inst),
            Mnemonic::Vtestps => {
                self.execute_vector_test(inst, 0x8000_0000_8000_0000_8000_0000_8000_0000)
            }
            Mnemonic::Vtestpd => {
                self.execute_vector_test(inst, 0x8000_0000_0000_0000_8000_0000_0000_0000)
            }
            Mnemonic::Vdpps => self.execute_vdpps(inst),
            Mnemonic::Vdppd => self.execute_vdppd(inst),

            // The VEX moves that were missing: LDDQU and the four non-temporal
            // forms, all of them `vex_move` for the reasons stated there.
            Mnemonic::Vlddqu => self.execute_vlddqu(inst),
            Mnemonic::Vmovntps => self.execute_vmovntps(inst),
            Mnemonic::Vmovntpd => self.execute_vmovntpd(inst),
            Mnemonic::Vmovntdq => self.execute_vmovntdq(inst),
            Mnemonic::Vmovntdqa => self.execute_vmovntdqa(inst),

            // EXTRACTPS writes a GPR or memory, so its VEX form is the legacy
            // handler; INSERTPS writes a vector and so takes the VEX merge.
            Mnemonic::Vextractps => self.execute_extractps(inst),
            Mnemonic::Vinsertps => self.execute_vinsertps(inst),

            // The lane insert/extract family. The extracts write a GPR or
            // memory and are their legacy siblings' computation exactly, the
            // way VEXTRACTPS above is; the inserts are not — they take a
            // separate source 1 and zero the upper lane the legacy forms
            // preserve. See `execute_vpinsr`.
            Mnemonic::Vpinsrb => self.execute_vpinsrb(inst),
            Mnemonic::Vpinsrw => self.execute_vpinsrw(inst),
            Mnemonic::Vpinsrd => self.execute_vpinsrd(inst),
            Mnemonic::Vpinsrq => self.execute_vpinsrq(inst),
            Mnemonic::Vpextrb => self.execute_vpextrb(inst),
            Mnemonic::Vpextrw => self.execute_vpextrw(inst),
            Mnemonic::Vpextrd => self.execute_vpextrd(inst),
            Mnemonic::Vpextrq => self.execute_vpextrq(inst),
            // Bit for bit VBROADCASTI128 — see `execute_vbroadcastf128`.
            Mnemonic::Vbroadcastf128 => self.execute_vbroadcastf128(inst),
            // VZEROALL is NOT VZEROUPPER: it clears the XMM halves too.
            Mnemonic::Vzeroall => self.execute_vzeroall(inst),

            // SSE3's float family under a VEX prefix, per 128-bit lane.
            Mnemonic::Vhaddps => self.execute_vhaddps(inst),
            Mnemonic::Vhaddpd => self.execute_vhaddpd(inst),
            Mnemonic::Vhsubps => self.execute_vhsubps(inst),
            Mnemonic::Vhsubpd => self.execute_vhsubpd(inst),
            Mnemonic::Vaddsubps => self.execute_vaddsubps(inst),
            Mnemonic::Vaddsubpd => self.execute_vaddsubpd(inst),
            Mnemonic::Vmovddup => self.execute_vmovddup(inst),
            Mnemonic::Vmovshdup => self.execute_vmovshdup(inst),
            Mnemonic::Vmovsldup => self.execute_vmovsldup(inst),

            // Found missing by the probe rather than by any list: the scalar
            // MIN/MAX, the reciprocal approximations, and the float unpacks.
            Mnemonic::Vmaxss => self.execute_vmaxss(inst),
            Mnemonic::Vminss => self.execute_vminss(inst),
            Mnemonic::Vmaxsd => self.execute_vmaxsd(inst),
            Mnemonic::Vminsd => self.execute_vminsd(inst),
            Mnemonic::Vrcpps => self.execute_vrcpps(inst),
            Mnemonic::Vrcpss => self.execute_vrcpss(inst),
            Mnemonic::Vrsqrtps => self.execute_vrsqrtps(inst),
            Mnemonic::Vrsqrtss => self.execute_vrsqrtss(inst),
            Mnemonic::Vunpcklps => self.execute_vunpcklps(inst),
            Mnemonic::Vunpckhps => self.execute_vunpckhps(inst),
            Mnemonic::Vunpcklpd => self.execute_vunpcklpd(inst),
            Mnemonic::Vunpckhpd => self.execute_vunpckhpd(inst),
            Mnemonic::Vshufps => self.execute_vshufps(inst),
            Mnemonic::Vshufpd => self.execute_vshufpd(inst),

            // The FMA family -- 60 mnemonics over one arithmetic core, split
            // apart by the table in engine/instructions/fma.rs rather than by
            // 60 arms here. Four sign variants times three operand orders
            // times four widths, all differing only in which operand
            // multiplies, which is added, and two sign flips; the arithmetic,
            // and the exact residual that makes the three directed rounding
            // modes right, are written once.
            Mnemonic::Vfmadd132ps
            | Mnemonic::Vfmadd132pd
            | Mnemonic::Vfmadd132ss
            | Mnemonic::Vfmadd132sd
            | Mnemonic::Vfmadd213ps
            | Mnemonic::Vfmadd213pd
            | Mnemonic::Vfmadd213ss
            | Mnemonic::Vfmadd213sd
            | Mnemonic::Vfmadd231ps
            | Mnemonic::Vfmadd231pd
            | Mnemonic::Vfmadd231ss
            | Mnemonic::Vfmadd231sd
            | Mnemonic::Vfmsub132ps
            | Mnemonic::Vfmsub132pd
            | Mnemonic::Vfmsub132ss
            | Mnemonic::Vfmsub132sd
            | Mnemonic::Vfmsub213ps
            | Mnemonic::Vfmsub213pd
            | Mnemonic::Vfmsub213ss
            | Mnemonic::Vfmsub213sd
            | Mnemonic::Vfmsub231ps
            | Mnemonic::Vfmsub231pd
            | Mnemonic::Vfmsub231ss
            | Mnemonic::Vfmsub231sd
            | Mnemonic::Vfnmadd132ps
            | Mnemonic::Vfnmadd132pd
            | Mnemonic::Vfnmadd132ss
            | Mnemonic::Vfnmadd132sd
            | Mnemonic::Vfnmadd213ps
            | Mnemonic::Vfnmadd213pd
            | Mnemonic::Vfnmadd213ss
            | Mnemonic::Vfnmadd213sd
            | Mnemonic::Vfnmadd231ps
            | Mnemonic::Vfnmadd231pd
            | Mnemonic::Vfnmadd231ss
            | Mnemonic::Vfnmadd231sd
            | Mnemonic::Vfnmsub132ps
            | Mnemonic::Vfnmsub132pd
            | Mnemonic::Vfnmsub132ss
            | Mnemonic::Vfnmsub132sd
            | Mnemonic::Vfnmsub213ps
            | Mnemonic::Vfnmsub213pd
            | Mnemonic::Vfnmsub213ss
            | Mnemonic::Vfnmsub213sd
            | Mnemonic::Vfnmsub231ps
            | Mnemonic::Vfnmsub231pd
            | Mnemonic::Vfnmsub231ss
            | Mnemonic::Vfnmsub231sd
            | Mnemonic::Vfmaddsub132ps
            | Mnemonic::Vfmaddsub132pd
            | Mnemonic::Vfmaddsub213ps
            | Mnemonic::Vfmaddsub213pd
            | Mnemonic::Vfmaddsub231ps
            | Mnemonic::Vfmaddsub231pd
            | Mnemonic::Vfmsubadd132ps
            | Mnemonic::Vfmsubadd132pd
            | Mnemonic::Vfmsubadd213ps
            | Mnemonic::Vfmsubadd213pd
            | Mnemonic::Vfmsubadd231ps
            | Mnemonic::Vfmsubadd231pd => self.execute_fma(inst),
            Mnemonic::Imul => self.execute_imul(inst),
            Mnemonic::Mul => self.execute_mul(inst),
            Mnemonic::Div => self.execute_div(inst),
            Mnemonic::Idiv => self.execute_idiv(inst),
            Mnemonic::Nop => self.execute_nop(inst),
            Mnemonic::Neg => self.execute_neg(inst),
            Mnemonic::Sbb => self.execute_sbb(inst),
            Mnemonic::Rol => self.execute_rol(inst),
            Mnemonic::Cmpxchg => self.execute_cmpxchg(inst),
            Mnemonic::Bt => self.execute_bt(inst),
            Mnemonic::Bts => self.execute_bts(inst),
            Mnemonic::Btr => self.execute_btr(inst),
            Mnemonic::Btc => self.execute_btc(inst),
            Mnemonic::Bsf => self.execute_bsf(inst),
            Mnemonic::Bsr => self.execute_bsr(inst),
            Mnemonic::Enter => self.execute_enter(inst),
            Mnemonic::Leave => self.execute_leave(inst),
            Mnemonic::Crc32 => self.execute_crc32(inst),
            Mnemonic::Popcnt => self.execute_popcnt(inst),
            Mnemonic::Lzcnt => self.execute_lzcnt(inst),
            Mnemonic::Tzcnt => self.execute_tzcnt(inst),
            Mnemonic::Andn => self.execute_andn(inst),
            Mnemonic::Bextr => self.execute_bextr(inst),
            Mnemonic::Blsi => self.execute_blsi(inst),
            Mnemonic::Blsmsk => self.execute_blsmsk(inst),
            Mnemonic::Blsr => self.execute_blsr(inst),
            Mnemonic::Bzhi => self.execute_bzhi(inst),
            Mnemonic::Mulx => self.execute_mulx(inst),
            Mnemonic::Pdep => self.execute_pdep(inst),
            Mnemonic::Pext => self.execute_pext(inst),
            Mnemonic::Rorx => self.execute_rorx(inst),
            Mnemonic::Sarx => self.execute_sarx(inst),
            Mnemonic::Shlx => self.execute_shlx(inst),
            Mnemonic::Shrx => self.execute_shrx(inst),
            Mnemonic::Cqo => self.execute_cqo(inst),
            Mnemonic::Xadd => self.execute_xadd(inst),
            Mnemonic::Cpuid => self.execute_cpuid(inst),
            Mnemonic::Xgetbv => self.execute_xgetbv(inst),
            Mnemonic::Rdtsc => self.execute_rdtsc(inst),
            Mnemonic::Rdtscp => self.execute_rdtscp(inst),
            Mnemonic::Punpcklwd => self.execute_punpcklwd(inst),
            Mnemonic::Pshufd => self.execute_pshufd(inst),
            Mnemonic::Pshuflw => self.execute_pshuflw(inst),
            Mnemonic::Pshufhw => self.execute_pshufhw(inst),
            Mnemonic::Pshufb => self.execute_pshufb(inst),
            Mnemonic::Pabsb => self.execute_pabsb(inst),
            Mnemonic::Pabsw => self.execute_pabsw(inst),
            Mnemonic::Pabsd => self.execute_pabsd(inst),
            Mnemonic::Psignb => self.execute_psignb(inst),
            Mnemonic::Psignw => self.execute_psignw(inst),
            Mnemonic::Psignd => self.execute_psignd(inst),
            Mnemonic::Phaddw => self.execute_phaddw(inst),
            Mnemonic::Phaddd => self.execute_phaddd(inst),
            Mnemonic::Phaddsw => self.execute_phaddsw(inst),
            Mnemonic::Phsubw => self.execute_phsubw(inst),
            Mnemonic::Phsubd => self.execute_phsubd(inst),
            Mnemonic::Phsubsw => self.execute_phsubsw(inst),
            Mnemonic::Pmaddubsw => self.execute_pmaddubsw(inst),
            Mnemonic::Pmulhrsw => self.execute_pmulhrsw(inst),
            Mnemonic::Palignr => self.execute_palignr(inst),
            // Carry-less multiply, both encodings. The VEX arm also takes the
            // unmasked EVEX.128/256 forms, by evex.rs's standing policy.
            Mnemonic::Pclmulqdq => self.execute_pclmulqdq(inst),
            Mnemonic::Vpclmulqdq => self.execute_vpclmulqdq(inst),
            // AES-NI. Six primitives behind two bits that promise different
            // things: `CPUID.(01H):ECX` bit 25 covers the legacy encodings and,
            // with AVX, their VEX.128 forms; `CPUID.(07H,0):ECX` bit 9 covers
            // the VEX.256 ones. The VEX arms also take the unmasked
            // EVEX.128/256 forms, by evex.rs's standing policy. See
            // `engine/instructions/aes.rs`.
            Mnemonic::Aesenc => self.execute_aesenc(inst),
            Mnemonic::Aesenclast => self.execute_aesenclast(inst),
            Mnemonic::Aesdec => self.execute_aesdec(inst),
            Mnemonic::Aesdeclast => self.execute_aesdeclast(inst),
            Mnemonic::Aesimc => self.execute_aesimc(inst),
            Mnemonic::Aeskeygenassist => self.execute_aeskeygenassist(inst),
            Mnemonic::Vaesenc => self.execute_vaesenc(inst),
            Mnemonic::Vaesenclast => self.execute_vaesenclast(inst),
            Mnemonic::Vaesdec => self.execute_vaesdec(inst),
            Mnemonic::Vaesdeclast => self.execute_vaesdeclast(inst),
            Mnemonic::Vaesimc => self.execute_vaesimc(inst),
            Mnemonic::Vaeskeygenassist => self.execute_vaeskeygenassist(inst),
            // SHA-NI, all seven of what `CPUID.(07H,0):EBX` bit 29 promises.
            // See `engine/instructions/sha.rs`.
            Mnemonic::Sha1msg1 => self.execute_sha1msg1(inst),
            Mnemonic::Sha1msg2 => self.execute_sha1msg2(inst),
            Mnemonic::Sha1nexte => self.execute_sha1nexte(inst),
            Mnemonic::Sha1rnds4 => self.execute_sha1rnds4(inst),
            Mnemonic::Sha256msg1 => self.execute_sha256msg1(inst),
            Mnemonic::Sha256msg2 => self.execute_sha256msg2(inst),
            Mnemonic::Sha256rnds2 => self.execute_sha256rnds2(inst),
            Mnemonic::Pextrw => self.execute_pextrw(inst),
            Mnemonic::Pinsrw => self.execute_pinsrw(inst),
            Mnemonic::Pmovmskb => self.execute_pmovmskb(inst),
            Mnemonic::Pavgb => self.execute_pavgb(inst),
            Mnemonic::Pavgw => self.execute_pavgw(inst),
            Mnemonic::Pmaxub => self.execute_pmaxub(inst),
            Mnemonic::Pmaxsw => self.execute_pmaxsw(inst),
            Mnemonic::Pminub => self.execute_pminub(inst),
            Mnemonic::Pminsw => self.execute_pminsw(inst),
            Mnemonic::Pminud => self.execute_pminud(inst),
            Mnemonic::Pmaxud => self.execute_pmaxud(inst),
            Mnemonic::Pminsb => self.execute_pminsb(inst),
            Mnemonic::Pmaxsb => self.execute_pmaxsb(inst),
            Mnemonic::Pminsd => self.execute_pminsd(inst),
            Mnemonic::Pmaxsd => self.execute_pmaxsd(inst),
            Mnemonic::Ptest => self.execute_ptest(inst),
            Mnemonic::Roundps => self.execute_roundps(inst),
            Mnemonic::Roundpd => self.execute_roundpd(inst),
            Mnemonic::Roundss => self.execute_roundss(inst),
            Mnemonic::Roundsd => self.execute_roundsd(inst),
            Mnemonic::Insertps => self.execute_insertps(inst),
            Mnemonic::Extractps => self.execute_extractps(inst),
            Mnemonic::Pinsrb => self.execute_pinsrb(inst),
            Mnemonic::Pinsrd => self.execute_pinsrd(inst),
            Mnemonic::Pinsrq => self.execute_pinsrq(inst),
            Mnemonic::Pextrb => self.execute_pextrb(inst),
            Mnemonic::Pextrd => self.execute_pextrd(inst),
            Mnemonic::Pextrq => self.execute_pextrq(inst),
            Mnemonic::Blendps => self.execute_blendps(inst),
            Mnemonic::Blendpd => self.execute_blendpd(inst),
            Mnemonic::Pblendw => self.execute_pblendw(inst),
            Mnemonic::Blendvps => self.execute_blendvps(inst),
            Mnemonic::Blendvpd => self.execute_blendvpd(inst),
            Mnemonic::Pblendvb => self.execute_pblendvb(inst),
            Mnemonic::Pminuw => self.execute_pminuw(inst),
            Mnemonic::Pmaxuw => self.execute_pmaxuw(inst),
            Mnemonic::Pmulld => self.execute_pmulld(inst),
            Mnemonic::Pmuldq => self.execute_pmuldq(inst),
            Mnemonic::Packusdw => self.execute_packusdw(inst),
            Mnemonic::Pcmpeqq => self.execute_pcmpeqq(inst),
            Mnemonic::Pcmpgtq => self.execute_pcmpgtq(inst),
            Mnemonic::Phminposuw | Mnemonic::Vphminposuw => self.execute_phminposuw(inst),
            Mnemonic::Mpsadbw => self.execute_mpsadbw(inst),
            Mnemonic::Dpps => self.execute_dpps(inst),
            Mnemonic::Dppd => self.execute_dppd(inst),
            Mnemonic::Psadbw => self.execute_psadbw(inst),
            Mnemonic::Xorps => self.execute_xorps(inst),
            Mnemonic::Cmpps => self.execute_cmpps(inst),
            Mnemonic::Cmpss => self.execute_cmpss(inst),
            Mnemonic::Comiss => self.execute_comiss(inst),
            Mnemonic::Ucomiss => self.execute_ucomiss(inst),
            // The double-precision compares, and the packed-double predicate
            // form. Like the packed-double arithmetic below, these were the
            // missing half of a family CPUID has advertised all along: every
            // comparison of two doubles a compiler emits is one of these three.
            Mnemonic::Cmppd => self.execute_cmppd(inst),
            Mnemonic::Comisd => self.execute_comisd(inst),
            Mnemonic::Ucomisd => self.execute_ucomisd(inst),
            // The sign-bit masks, which appear in essentially every vectorised
            // loop: they are how branchy code asks "did any lane match".
            Mnemonic::Movmskps => self.execute_movmskps(inst),
            Mnemonic::Movmskpd => self.execute_movmskpd(inst),
            Mnemonic::Movaps => self.execute_movaps(inst),
            // MOVAPD is bit-for-bit identical to MOVAPS: a 128-bit register/memory move with no
            // numeric interpretation of the bits it copies. The only real architectural
            // difference between the packed-single and packed-double move mnemonics is the
            // float-domain tag used by real hardware to avoid an SSE domain-crossing forwarding
            // penalty; remu64 does not model execution timing, so aliasing the handler is exact.
            // Alignment: MOVAPS/MOVAPD both #GP(0) on a memory operand that is not 16-byte
            // aligned, which `sse_move_128` raises for the whole family at once, so MOVAPD is
            // neither laxer nor stricter than the opcode it shares a handler with.
            Mnemonic::Movapd => self.execute_movaps(inst),
            Mnemonic::Addps => self.execute_addps(inst),
            Mnemonic::Subps => self.execute_subps(inst),
            Mnemonic::Mulps => self.execute_mulps(inst),
            Mnemonic::Divps => self.execute_divps(inst),
            // The packed-double siblings. CPUID has advertised SSE2 all along
            // while these fell to the unsupported arm, so every one of them is
            // an advertised instruction the engine refused to run.
            Mnemonic::Addpd => self.execute_addpd(inst),
            Mnemonic::Subpd => self.execute_subpd(inst),
            Mnemonic::Mulpd => self.execute_mulpd(inst),
            Mnemonic::Divpd => self.execute_divpd(inst),
            // MIN/MAX at both widths and both shapes. Their NaN and signed-zero
            // rules are the SDM's, not the language's — see `sse_max`.
            Mnemonic::Maxps => self.execute_maxps(inst),
            Mnemonic::Minps => self.execute_minps(inst),
            Mnemonic::Maxpd => self.execute_maxpd(inst),
            Mnemonic::Minpd => self.execute_minpd(inst),
            Mnemonic::Maxss => self.execute_maxss(inst),
            Mnemonic::Minss => self.execute_minss(inst),
            Mnemonic::Maxsd => self.execute_maxsd(inst),
            Mnemonic::Minsd => self.execute_minsd(inst),
            Mnemonic::Sqrtps => self.execute_sqrtps(inst),
            Mnemonic::Sqrtpd => self.execute_sqrtpd(inst),
            Mnemonic::Sqrtss => self.execute_sqrtss(inst),
            Mnemonic::Sqrtsd => self.execute_sqrtsd(inst),
            Mnemonic::Rcpps => self.execute_rcpps(inst),
            Mnemonic::Rcpss => self.execute_rcpss(inst),
            Mnemonic::Rsqrtps => self.execute_rsqrtps(inst),
            Mnemonic::Rsqrtss => self.execute_rsqrtss(inst),
            // SSE3. The nine of them land together with CPUID.1:ECX.SSE3,
            // which was correctly clear until this arm existed: the horizontal
            // adds are what a compiler emits to reduce a vector to a scalar,
            // ADDSUB is the complex-multiply idiom, and the three duplicating
            // moves are how a scalar is splatted before one.
            Mnemonic::Haddps => self.execute_haddps(inst),
            Mnemonic::Haddpd => self.execute_haddpd(inst),
            Mnemonic::Hsubps => self.execute_hsubps(inst),
            Mnemonic::Hsubpd => self.execute_hsubpd(inst),
            Mnemonic::Addsubps => self.execute_addsubps(inst),
            Mnemonic::Addsubpd => self.execute_addsubpd(inst),
            Mnemonic::Movddup => self.execute_movddup(inst),
            Mnemonic::Movshdup => self.execute_movshdup(inst),
            Mnemonic::Movsldup => self.execute_movsldup(inst),
            Mnemonic::Andps => self.execute_andps(inst),
            Mnemonic::Orps => self.execute_orps(inst),
            // The bitwise family, closed. `ANDPS`/`ORPS`/`XORPS` dispatched and
            // their `pd` siblings did not, and neither `ANDNPS` nor `ANDNPD`
            // existed at all — which matters more than the symmetry: ANDN is
            // how a compiler *clears* the bits a mask selects, and it is the one
            // member of the family whose operands are not interchangeable.
            Mnemonic::Andpd => self.execute_andpd(inst),
            Mnemonic::Xorpd => self.execute_xorpd(inst),
            Mnemonic::Orpd => self.execute_orpd(inst),
            Mnemonic::Andnps => self.execute_andnps(inst),
            Mnemonic::Andnpd => self.execute_andnpd(inst),
            Mnemonic::Cvtps2pd => self.execute_cvtps2pd(inst),
            Mnemonic::Cvtpd2ps => self.execute_cvtpd2ps(inst),
            Mnemonic::Cvtss2sd => self.execute_cvtss2sd(inst),
            Mnemonic::Cvtsd2ss => self.execute_cvtsd2ss(inst),
            Mnemonic::Cvtps2dq => self.execute_cvtps2dq(inst),
            // Scalar double-precision floating-point operations
            Mnemonic::Addsd => self.execute_addsd(inst),
            Mnemonic::Subsd => self.execute_subsd(inst),
            Mnemonic::Mulsd => self.execute_mulsd(inst),
            Mnemonic::Divsd => self.execute_divsd(inst),
            // Scalar single-precision floating-point operations
            Mnemonic::Addss => self.execute_addss(inst),
            Mnemonic::Subss => self.execute_subss(inst),
            Mnemonic::Mulss => self.execute_mulss(inst),
            Mnemonic::Divss => self.execute_divss(inst),
            Mnemonic::Cvttps2dq => self.execute_cvttps2dq(inst),
            Mnemonic::Cvtdq2ps => self.execute_cvtdq2ps(inst),
            // The packed-double conversions, the missing half of the family
            // above. CVTPD2DQ rounds under MXCSR.RC and CVTTPD2DQ ignores it;
            // both narrow two doubles into the low half and zero the high one,
            // which is the rule with no packed-single analogue. CVTDQ2PD is the
            // way back, and reads only the source's low 64 bits.
            Mnemonic::Cvtpd2dq => self.execute_cvtpd2dq(inst),
            Mnemonic::Cvttpd2dq => self.execute_cvttpd2dq(inst),
            Mnemonic::Cvtdq2pd => self.execute_cvtdq2pd(inst),
            Mnemonic::Cvtsi2ss => self.execute_cvtsi2ss(inst),
            Mnemonic::Cvtsi2sd => self.execute_cvtsi2sd(inst),
            Mnemonic::Cvtss2si => self.execute_cvtss2si(inst),
            Mnemonic::Cvtsd2si => self.execute_cvtsd2si(inst),
            Mnemonic::Cvttss2si => self.execute_cvttss2si(inst),
            Mnemonic::Cvttsd2si => self.execute_cvttsd2si(inst),
            Mnemonic::Movsb => self.execute_movsb(inst),
            Mnemonic::Stosb => self.execute_stosb(inst),
            Mnemonic::Lodsb => self.execute_lodsb(inst),
            Mnemonic::Scasb => self.execute_scasb(inst),
            Mnemonic::Cmpsb => self.execute_cmpsb(inst),
            Mnemonic::Movsw => self.execute_movsw(inst),
            Mnemonic::Movsd => {
                // Differentiate between SSE movsd and string movsd
                // SSE movsd involves XMM registers, string movsd does not
                if inst.op_count() >= 1
                    && (inst.op_kind(0) == OpKind::Register && inst.op_register(0).is_xmm())
                    || (inst.op_kind(1) == OpKind::Register && inst.op_register(1).is_xmm())
                {
                    self.execute_movsd_sse(inst)
                } else {
                    self.execute_movsd_string(inst)
                }
            }
            Mnemonic::Movsq => self.execute_movsq(inst),
            Mnemonic::Stosw => self.execute_stosw(inst),
            Mnemonic::Stosd => self.execute_stosd(inst),
            Mnemonic::Stosq => self.execute_stosq(inst),
            Mnemonic::Lodsw => self.execute_lodsw(inst),
            Mnemonic::Lodsd => self.execute_lodsd(inst),
            Mnemonic::Lodsq => self.execute_lodsq(inst),
            Mnemonic::Scasw => self.execute_scasw(inst),
            Mnemonic::Scasd => self.execute_scasd(inst),
            Mnemonic::Scasq => self.execute_scasq(inst),
            Mnemonic::Cmpsw => self.execute_cmpsw(inst),
            Mnemonic::Cmpsd => self.execute_cmpsd(inst),
            Mnemonic::Cmpsq => self.execute_cmpsq(inst),
            Mnemonic::Pcmpistri => self.execute_pcmpistri(inst),
            Mnemonic::Pcmpestri => self.execute_pcmpestri(inst),
            Mnemonic::Pcmpistrm => self.execute_pcmpistrm(inst),
            Mnemonic::Pcmpestrm => self.execute_pcmpestrm(inst),
            // The REX.W explicit-length forms are their **own** iced
            // `Mnemonic`, not a wider operand on the four above — which is why
            // the arms above never caught them, and the reason P1.11 recorded
            // that "every mnemonic dispatches in all its `Code` forms" cannot
            // work as a rule. They read RAX/RDX rather than EAX/EDX.
            Mnemonic::Pcmpestri64 => self.execute_pcmpestri64(inst),
            Mnemonic::Pcmpestrm64 => self.execute_pcmpestrm64(inst),
            // The VEX forms. The index ones are their legacy originals exactly;
            // the mask ones zero YMM0[255:128] the legacy forms preserve.
            Mnemonic::Vpcmpistri => self.execute_vpcmpistri(inst),
            Mnemonic::Vpcmpestri => self.execute_vpcmpestri(inst),
            Mnemonic::Vpcmpestri64 => self.execute_vpcmpestri64(inst),
            Mnemonic::Vpcmpistrm => self.execute_vpcmpistrm(inst),
            Mnemonic::Vpcmpestrm => self.execute_vpcmpestrm(inst),
            Mnemonic::Vpcmpestrm64 => self.execute_vpcmpestrm64(inst),
            Mnemonic::Bswap => self.execute_bswap(inst),
            Mnemonic::Jo => self.execute_jcc(inst, self.engine.cpu.rflags.contains(Flags::OF)),
            Mnemonic::Jno => self.execute_jcc(inst, !self.engine.cpu.rflags.contains(Flags::OF)),
            Mnemonic::Jp => self.execute_jcc(inst, self.engine.cpu.rflags.contains(Flags::PF)),
            Mnemonic::Jnp => self.execute_jcc(inst, !self.engine.cpu.rflags.contains(Flags::PF)),
            Mnemonic::Cld => self.execute_cld(inst),
            Mnemonic::Std => self.execute_std(inst),
            Mnemonic::Cli => self.execute_cli(inst),
            Mnemonic::Sti => self.execute_sti(inst),
            Mnemonic::Lahf => self.execute_lahf(inst),
            Mnemonic::Sahf => self.execute_sahf(inst),
            // PUSHA/PUSHAD and POPA/POPAD differ only in slot width, which the
            // handlers read off the instruction itself.
            Mnemonic::Pusha | Mnemonic::Pushad => self.execute_pushad(inst),
            Mnemonic::Popa | Mnemonic::Popad => self.execute_popad(inst),
            // The counter width is fixed by the mnemonic, not the CPU mode.
            Mnemonic::Jcxz => self.execute_jcxz(inst, 2),
            Mnemonic::Jecxz => self.execute_jcxz(inst, 4),
            Mnemonic::Jrcxz => self.execute_jcxz(inst, 8),
            Mnemonic::Int => self.execute_int(inst),
            Mnemonic::Int3 => self.execute_int3(inst),
            // Note: INTO is not valid in 64-bit mode, only supported in 32-bit mode
            Mnemonic::Syscall => self.execute_syscall(inst),
            Mnemonic::Mfence => self.execute_mfence(inst),
            Mnemonic::Sfence => self.execute_sfence(inst),
            Mnemonic::Lfence => self.execute_lfence(inst),
            Mnemonic::Clflush => self.execute_clflush(inst),
            Mnemonic::Arpl => self.execute_arpl(inst),
            Mnemonic::Cmpxchg8b => self.execute_cmpxchg8b(inst),
            Mnemonic::Sgdt | Mnemonic::Sidt => self.execute_store_descriptor_table(inst),
            Mnemonic::Sldt => self.execute_sldt(inst),
            Mnemonic::Smsw => self.execute_smsw(inst),
            Mnemonic::Salc => self.execute_salc(),
            Mnemonic::Aaa => self.execute_aaa(),
            Mnemonic::Aas => self.execute_aas(),
            Mnemonic::Daa => self.execute_daa(),
            Mnemonic::Das => self.execute_das(),
            Mnemonic::Aam => self.execute_aam(inst),
            Mnemonic::Aad => self.execute_aad(inst),
            Mnemonic::Fld => self.execute_fld(inst),
            Mnemonic::Fld1 => self.execute_fld_const(crate::f80::F80::ONE),
            Mnemonic::Fldz => self.execute_fld_const(crate::f80::F80::ZERO),
            // The D9 D8+i alias also goes through the x87 wait check above.
            Mnemonic::Fst | Mnemonic::Fstp | Mnemonic::Fstpnce => self.execute_fst(inst),
            Mnemonic::Fbld => self.execute_fbld(inst),
            Mnemonic::Fbstp => self.execute_fbstp(inst),
            Mnemonic::Fadd => self.execute_fpu_arith(inst),
            Mnemonic::Faddp => self.execute_fpu_arith(inst),
            Mnemonic::Fsub => self.execute_fpu_arith(inst),
            Mnemonic::Fsubp => self.execute_fpu_arith(inst),
            Mnemonic::Fsubr => self.execute_fpu_arith(inst),
            Mnemonic::Fsubrp => self.execute_fpu_arith(inst),
            Mnemonic::Fmul => self.execute_fpu_arith(inst),
            Mnemonic::Fmulp => self.execute_fpu_arith(inst),
            Mnemonic::Fdiv => self.execute_fpu_arith(inst),
            Mnemonic::Fdivp => self.execute_fpu_arith(inst),
            Mnemonic::Fdivr => self.execute_fpu_arith(inst),
            Mnemonic::Fdivrp => self.execute_fpu_arith(inst),
            Mnemonic::Fild => self.execute_fild(inst),
            Mnemonic::Fcom | Mnemonic::Fcomp | Mnemonic::Fcompp => self.execute_fcom(inst),
            Mnemonic::Fucom | Mnemonic::Fucomp | Mnemonic::Fucompp => self.execute_fcom(inst),
            Mnemonic::Fcomi | Mnemonic::Fcomip | Mnemonic::Fucomi | Mnemonic::Fucomip => {
                self.execute_fcomi(inst)
            }
            Mnemonic::Fist | Mnemonic::Fistp => self.execute_fist(inst),
            Mnemonic::Fisttp => self.execute_fisttp(inst),
            Mnemonic::Fiadd
            | Mnemonic::Fimul
            | Mnemonic::Fisub
            | Mnemonic::Fisubr
            | Mnemonic::Fidiv
            | Mnemonic::Fidivr => self.execute_fpu_int_arith(inst),
            Mnemonic::Ficom | Mnemonic::Ficomp => self.execute_ficom(inst),
            Mnemonic::Ftst => self.execute_ftst(),
            Mnemonic::Fxam => self.execute_fxam(),
            Mnemonic::Fxtract => self.execute_fxtract(),
            Mnemonic::Fldcw => {
                self.check_x87_wait(inst.ip())?;
                self.execute_fldcw(inst)
            }
            Mnemonic::Fnstsw => self.execute_fnstsw(inst),
            Mnemonic::Fstsw => {
                self.check_x87_wait(inst.ip())?;
                self.execute_fnstsw(inst)
            }
            Mnemonic::Fnstenv => self.execute_fnstenv(inst),
            Mnemonic::Fldenv => {
                self.check_x87_wait(inst.ip())?;
                self.execute_fldenv(inst)
            }
            Mnemonic::Fnsave => self.execute_fnsave(inst),
            Mnemonic::Frstor => {
                self.check_x87_wait(inst.ip())?;
                self.execute_frstor(inst)
            }
            Mnemonic::Fnstcw => self.execute_fnstcw(inst),
            Mnemonic::Fstcw => {
                self.check_x87_wait(inst.ip())?;
                self.execute_fnstcw(inst)
            }
            Mnemonic::Ldmxcsr | Mnemonic::Vldmxcsr => self.execute_ldmxcsr(inst),
            Mnemonic::Stmxcsr | Mnemonic::Vstmxcsr => self.execute_stmxcsr(inst),
            Mnemonic::Fxrstor | Mnemonic::Fxrstor64 => self.execute_fxrstor(inst),
            Mnemonic::Fxsave | Mnemonic::Fxsave64 => self.execute_fxsave(inst),
            Mnemonic::Fsqrt => self.execute_fsqrt(inst),
            Mnemonic::Fabs => self.execute_fabs(inst),
            Mnemonic::Fchs => self.execute_fchs(inst),
            Mnemonic::Frndint => self.execute_frndint(inst),
            Mnemonic::Fprem | Mnemonic::Fprem1 => self.execute_fprem(inst),
            Mnemonic::Fscale => self.execute_fscale(inst),
            Mnemonic::F2xm1 => self.execute_f2xm1(inst),
            Mnemonic::Fyl2x => self.execute_fyl2x(inst),
            Mnemonic::Fyl2xp1 => self.execute_fyl2xp1(inst),
            Mnemonic::Fsin => self.execute_fsin(inst),
            Mnemonic::Fcos => self.execute_fcos(inst),
            Mnemonic::Fsincos => self.execute_fsincos(inst),
            Mnemonic::Fptan => self.execute_fptan(inst),
            Mnemonic::Fpatan => self.execute_fpatan(inst),
            Mnemonic::Fldpi => self.execute_fld_const(crate::f80::F80::PI),
            Mnemonic::Fldl2e => self.execute_fld_const(crate::f80::F80::LOG2_E),
            Mnemonic::Fldl2t => self.execute_fld_const(crate::f80::F80::LOG2_10),
            Mnemonic::Fldlg2 => self.execute_fld_const(crate::f80::F80::LOG10_2),
            Mnemonic::Fldln2 => self.execute_fld_const(crate::f80::F80::LN_2),
            Mnemonic::Fxch => self.execute_fxch(inst),
            Mnemonic::Fcmovb
            | Mnemonic::Fcmove
            | Mnemonic::Fcmovbe
            | Mnemonic::Fcmovu
            | Mnemonic::Fcmovnb
            | Mnemonic::Fcmovne
            | Mnemonic::Fcmovnbe
            | Mnemonic::Fcmovnu => self.execute_fcmovcc(inst),
            Mnemonic::Fnop => self.execute_fnop(),
            // WAIT/FWAIT is not an x87 instruction the assembler shows you:
            // it is the `9B` byte in front of every waiting FN-form, and the
            // decoder hands it over separately. See `check_x87_wait`.
            Mnemonic::Wait => self.check_x87_wait(inst.ip()),
            Mnemonic::Fninit => self.execute_fninit(),
            Mnemonic::Fnclex => self.execute_fnclex(),
            Mnemonic::Fdecstp => self.execute_fdecstp(),
            Mnemonic::Fincstp => self.execute_fincstp(),
            // FFREEP is the undocumented `DF /0` alias: free ST(i), then pop.
            Mnemonic::Ffree | Mnemonic::Ffreep => self.execute_ffree(inst),
            // The 287-era control instructions, which are no-ops on every
            // processor since the 387 — measured on this host rather than
            // assumed. See `execute_x87_obsolete_noop`.
            Mnemonic::Fneni | Mnemonic::Fndisi | Mnemonic::Fnsetpm => {
                self.execute_x87_obsolete_noop()
            }
            // Shadow stack off (CET_SS clear): RDSSP is a NOP. See `execute_rdssp`.
            Mnemonic::Rdsspd | Mnemonic::Rdsspq => self.execute_rdssp(inst),
            Mnemonic::Clflushopt => self.execute_clflush(inst), // Same as CLFLUSH for emulation
            Mnemonic::Adc => self.execute_adc(inst),
            // ADX. Same addition as ADC, but each carries through one flag and
            // leaves the other five alone — see `execute_adx`, and
            // `CPUID.(07H,0):EBX` bit 19, which promises exactly this pair.
            Mnemonic::Adcx => self.execute_adcx(inst),
            Mnemonic::Adox => self.execute_adox(inst),
            Mnemonic::Not => self.execute_not(inst),
            Mnemonic::Ror => self.execute_ror(inst),
            Mnemonic::Xchg => self.execute_xchg(inst),
            Mnemonic::Vinsertf128 => self.execute_vinsertf128(inst),
            Mnemonic::Loop => self.execute_loop(inst),
            Mnemonic::Loope => self.execute_loope(inst),
            Mnemonic::Loopne => self.execute_loopne(inst),
            Mnemonic::Shld => self.execute_shld(inst),
            Mnemonic::Shrd => self.execute_shrd(inst),
            Mnemonic::Rcl => self.execute_rcl(inst),
            Mnemonic::Rcr => self.execute_rcr(inst),
            Mnemonic::Stc => self.execute_stc(inst),
            Mnemonic::Clc => self.execute_clc(inst),
            Mnemonic::Cmc => self.execute_cmc(inst),
            Mnemonic::Xlatb => self.execute_xlat(inst),
            Mnemonic::Pause => self.execute_pause(inst),
            Mnemonic::Ud2 => self.execute_ud2(inst),
            Mnemonic::Shufps => self.execute_shufps(inst),
            Mnemonic::Unpcklps => self.execute_unpcklps(inst),
            Mnemonic::Unpckhps => self.execute_unpckhps(inst),
            Mnemonic::Shufpd => self.execute_shufpd(inst),
            Mnemonic::Unpcklpd => self.execute_unpcklpd(inst),
            Mnemonic::Unpckhpd => self.execute_unpckhpd(inst),
            Mnemonic::Paddb => self.execute_paddb(inst),
            Mnemonic::Paddw => self.execute_paddw(inst),
            Mnemonic::Paddd => self.execute_paddd(inst),
            Mnemonic::Paddq => self.execute_paddq(inst),
            Mnemonic::Psubb => self.execute_psubb(inst),
            Mnemonic::Psubw => self.execute_psubw(inst),
            Mnemonic::Psubd => self.execute_psubd(inst),
            Mnemonic::Psubq => self.execute_psubq(inst),
            // The saturating half of the same family. Their `VPADDS*` siblings
            // dispatched from `avx2_integer.rs` while these eight did not,
            // which is the wrong way round: the SSE2 forms are what a compiler
            // emits without `-march=`. Same math, `try_write_xmm_legacy`
            // instead of the VEX write. See `sse_saturating`.
            Mnemonic::Paddsb => self.execute_paddsb(inst),
            Mnemonic::Paddsw => self.execute_paddsw(inst),
            Mnemonic::Paddusb => self.execute_paddusb(inst),
            Mnemonic::Paddusw => self.execute_paddusw(inst),
            Mnemonic::Psubsb => self.execute_psubsb(inst),
            Mnemonic::Psubsw => self.execute_psubsw(inst),
            Mnemonic::Psubusb => self.execute_psubusb(inst),
            Mnemonic::Psubusw => self.execute_psubusw(inst),
            Mnemonic::Pmullw => self.execute_pmullw(inst),
            Mnemonic::Pmulhw => self.execute_pmulhw(inst),
            Mnemonic::Pmulhuw => self.execute_pmulhuw(inst),
            Mnemonic::Pmuludq => self.execute_pmuludq(inst),
            Mnemonic::Pmaddwd => self.execute_pmaddwd(inst),
            Mnemonic::Pand => self.execute_pand(inst),
            Mnemonic::Pandn => self.execute_pandn(inst),
            Mnemonic::Por => self.execute_por(inst),
            Mnemonic::Pxor => self.execute_pxor(inst),
            Mnemonic::Pcmpeqb => self.execute_pcmpeqb(inst),
            Mnemonic::Pcmpeqw => self.execute_pcmpeqw(inst),
            Mnemonic::Pcmpeqd => self.execute_pcmpeqd(inst),
            Mnemonic::Vpcmpeqb => self.execute_vpcmpeqb(inst),
            Mnemonic::Vpcmpeqw => self.execute_vpcmpeqw(inst),
            Mnemonic::Pcmpgtb => self.execute_pcmpgtb(inst),
            Mnemonic::Pcmpgtw => self.execute_pcmpgtw(inst),
            Mnemonic::Pcmpgtd => self.execute_pcmpgtd(inst),
            Mnemonic::Psllw => self.execute_psllw(inst),
            Mnemonic::Pslld => self.execute_pslld(inst),
            Mnemonic::Psllq => self.execute_psllq(inst),
            Mnemonic::Psrlw => self.execute_psrlw(inst),
            Mnemonic::Psrld => self.execute_psrld(inst),
            Mnemonic::Psrlq => self.execute_psrlq(inst),
            Mnemonic::Psraw => self.execute_psraw(inst),
            Mnemonic::Psrad => self.execute_psrad(inst),
            Mnemonic::Psrldq => self.execute_psrldq(inst),
            Mnemonic::Pslldq => self.execute_pslldq(inst),
            Mnemonic::Packsswb => self.execute_packsswb(inst),
            Mnemonic::Packuswb => self.execute_packuswb(inst),
            Mnemonic::Packssdw => self.execute_packssdw(inst),
            Mnemonic::Punpcklbw => self.execute_punpcklbw(inst),
            Mnemonic::Punpckhbw => self.execute_punpckhbw(inst),
            Mnemonic::Punpckhwd => self.execute_punpckhwd(inst),
            Mnemonic::Punpckldq => self.execute_punpckldq(inst),
            Mnemonic::Punpckhdq => self.execute_punpckhdq(inst),
            Mnemonic::Punpcklqdq => self.execute_punpcklqdq(inst),
            Mnemonic::Punpckhqdq => self.execute_punpckhqdq(inst),
            // SSE4.1 move with sign/zero extension
            Mnemonic::Pmovsxbw => self.execute_pmovsxbw(inst),
            Mnemonic::Pmovsxbd => self.execute_pmovsxbd(inst),
            Mnemonic::Pmovsxbq => self.execute_pmovsxbq(inst),
            Mnemonic::Pmovsxwd => self.execute_pmovsxwd(inst),
            Mnemonic::Pmovsxwq => self.execute_pmovsxwq(inst),
            Mnemonic::Pmovsxdq => self.execute_pmovsxdq(inst),
            Mnemonic::Pmovzxbw => self.execute_pmovzxbw(inst),
            Mnemonic::Pmovzxbd => self.execute_pmovzxbd(inst),
            Mnemonic::Pmovzxbq => self.execute_pmovzxbq(inst),
            Mnemonic::Pmovzxwd => self.execute_pmovzxwd(inst),
            Mnemonic::Pmovzxwq => self.execute_pmovzxwq(inst),
            Mnemonic::Pmovzxdq => self.execute_pmovzxdq(inst),
            Mnemonic::Prefetch
            | Mnemonic::Prefetchw
            | Mnemonic::Prefetchwt1
            | Mnemonic::Prefetcht0
            | Mnemonic::Prefetcht1
            | Mnemonic::Prefetcht2
            | Mnemonic::Prefetchnta => self.execute_prefetch(inst),
            Mnemonic::Cmpxchg16b => self.execute_cmpxchg16b(inst),
            Mnemonic::Endbr64 => self.execute_endbr64(inst),
            Mnemonic::Kmovd => self.execute_kmovd(inst),
            // The XSAVE family. `XSAVE64`/`XRSTOR64` differ from `XSAVE`/
            // `XRSTOR` only in the width of the legacy region's FIP/FDP
            // fields, which this engine writes as zero either way — the same
            // reason `Fxsave` and `Fxsave64` share an arm above.
            Mnemonic::Xsave | Mnemonic::Xsave64 => self.execute_xsave(inst),
            Mnemonic::Xsavec | Mnemonic::Xsavec64 => self.execute_xsavec(inst),
            Mnemonic::Xrstor | Mnemonic::Xrstor64 => self.execute_xrstor(inst),
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "{:?}",
                inst.mnemonic()
            ))),
        }
    }

    /// The EFLAGS result COMISS and UCOMISS write (Intel SDM Vol. 2, COMISS).
    ///
    /// ZF/PF/CF encode the four outcomes — unordered 111, greater-than 000,
    /// less-than 001, equal 100 — and OF, SF and AF are *cleared*, not
    /// preserved. Clearing them is the whole reason this writes six flags
    /// rather than three: leaving them alone makes a subsequent JS or JO read
    /// whatever arithmetic ran before the compare.
    ///
    /// COMISS and UCOMISS differ only in which NaN raises the invalid-operation
    /// exception — a signalling one for both, a quiet one for COMISS alone — and
    /// not at all in the flags. `quiet_nan_signals` therefore selects nothing in
    /// the EFLAGS table below and everything in the `MXCSR` one: it was
    /// `_unordered_on_nan`, carried unused since the handlers were written
    /// against the day the exception would be modelled, and task 104 is that
    /// day. Measured on this host: `COMISD qnan, 1.0` reports `IE` where
    /// `UCOMISD qnan, 1.0` reports nothing, and both report `DE` for a
    /// subnormal operand — but *neither* reports it beside a NaN.
    ///
    /// Generic over the precision, like [`compare_floats`](Self::compare_floats)
    /// and for the same reason: `COMISD`/`UCOMISD` write this identical table
    /// over 64-bit operands, and a second copy is a second place for the
    /// clearing of OF, SF and AF to be forgotten. Compare the guest lane bits
    /// so the embedding thread's DAZ cannot change a branch condition.
    fn set_comparison_flags<T: SseFloat>(&mut self, a: T, b: T, quiet_nan_signals: bool) {
        // DAZ changes both the branch condition and denormal exception reporting.
        let mxcsr = self.engine.cpu.mxcsr;
        let (a, b) = (a.with_daz(mxcsr), b.with_daz(mxcsr));
        self.raise_mxcsr(compare_flags(a, b, quiet_nan_signals));
        self.engine
            .cpu
            .rflags
            .remove(Flags::ZF | Flags::CF | Flags::PF | Flags::OF | Flags::SF | Flags::AF);

        match instructions::sse_order(a, b) {
            None => self
                .engine
                .cpu
                .rflags
                .insert(Flags::ZF | Flags::CF | Flags::PF),
            Some(Ordering::Equal) => self.engine.cpu.rflags.insert(Flags::ZF),
            Some(Ordering::Less) => self.engine.cpu.rflags.insert(Flags::CF),
            // Greater than: no flags set (all clear)
            Some(Ordering::Greater) => {}
        }
    }

    fn read_ymm_memory(&mut self, inst: &Instruction, operand_idx: u32) -> Result<[u128; 2]> {
        let addr = self.calculate_memory_address(inst, operand_idx)?;

        // Retry the whole operand after a fault: the repair hook can also
        // change bytes on the page that was readable before the fault.
        let mut lanes = [[0; 16]; 2];
        self.mem_read_with_hooks(addr, lanes.as_flattened_mut())?;
        Ok(lanes.map(u128::from_le_bytes))
    }

    fn write_ymm_memory(
        &mut self,
        inst: &Instruction,
        operand_idx: u32,
        data: [u128; 2],
    ) -> Result<()> {
        let addr = self.calculate_memory_address(inst, operand_idx)?;

        // One guest store: let the backing validate the entire range before
        // committing either lane. The hook sees the same operand as memory.
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(&data[0].to_le_bytes());
        bytes[16..].copy_from_slice(&data[1].to_le_bytes());
        self.mem_write_with_hooks(addr, &bytes)
    }

    fn read_memory_32(&mut self, addr: u64) -> Result<u32> {
        let mut buf = [0u8; 4];
        self.mem_read_with_hooks(addr, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn read_memory_64(&mut self, addr: u64) -> Result<u64> {
        let mut buf = [0u8; 8];
        self.mem_read_with_hooks(addr, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn read_memory_128(&mut self, addr: u64) -> Result<u128> {
        let mut buf = [0u8; 16];
        self.mem_read_with_hooks(addr, &mut buf)?;
        Ok(u128::from_le_bytes(buf))
    }

    fn write_memory_128(&mut self, addr: u64, value: u128) -> Result<()> {
        let bytes = value.to_le_bytes();
        self.mem_write_with_hooks(addr, &bytes)
    }

    /// The half-width store `MOVHPS`/`MOVLPS`/`MOVHPD`/`MOVLPD` need: eight
    /// bytes and no more, so the eight the instruction does not name stay as
    /// they were.
    fn write_memory_64(&mut self, addr: u64, value: u64) -> Result<()> {
        let bytes = value.to_le_bytes();
        self.mem_write_with_hooks(addr, &bytes)
    }

    /// One masked store (`VMASKMOV`, `VPMASKMOV`, `[V]MASKMOVDQU`): all of
    /// `pieces` land or none of them does.
    ///
    /// `pieces` are the elements the mask selects, each at its own linear
    /// address, and are what the write hook sees, one call each, in element
    /// order. `checked` is what the instruction needs write rights to before
    /// it commits anything. For `VMASKMOV` that is the selected elements and
    /// nothing else; for `MASKMOVDQU` it is all sixteen bytes, because that is
    /// what this host's silicon checks (see the oracle row set
    /// `masked_stores_at_a_guard_page` in `tests/differential/veh.rs`).
    ///
    /// The store used to be one write per element, so a fault on element k
    /// left elements 0..k-1 in memory: the oracle measured the host committing
    /// nothing in every such row. The rights are now proven first, through the
    /// permission-only probe [`Self::check_store_rights`], and the fault offered
    /// to the repair hooks names the first byte that failed. A repair gets one
    /// retry of the probe, as a plain store gets one retry of its write. Only
    /// then is each piece committed, through `guest_store`, so a precise worker
    /// still journals every byte. A backing whose `permissions` answer
    /// disagrees with its own `write` can still fail a later piece after an
    /// earlier one landed; that is the backing breaking the contract
    /// [`MemoryTrait::permission_span`] states, not a guest fault.
    fn masked_store(&mut self, pieces: &[(u64, &[u8])], checked: &[(u64, usize)]) -> Result<()> {
        for &(at, bytes) in pieces {
            self.hooks.on_mem_write(self.engine, at, bytes)?;
        }
        if let Err(error) = self.check_store_rights(checked) {
            self.repair_write_fault(error)?;
            self.check_store_rights(checked)?;
        }
        for &(at, bytes) in pieces {
            self.guest_store(at, bytes)?;
        }
        Ok(())
    }

    /// A memory operand split into the three things a per-element address
    /// needs: its offset (already wrapped to the address size), the segment
    /// base, and the address size in bits. It goes through
    /// [`Self::calculate_memory_address`] first, so every check that makes
    /// runs before any element is touched.
    fn element_operand(&mut self, inst: &Instruction, operand_idx: u32) -> Result<ElementBase> {
        let linear = self.calculate_memory_address(inst, operand_idx)?;
        let offset = self.effective_offset(inst)?;
        Ok(ElementBase {
            offset,
            segment_base: linear.wrapping_sub(offset),
            bits: address_size_bits(inst, self.engine.mode),
        })
    }

    /// Prove write rights to every byte of `ranges` without writing any.
    ///
    /// The walk steps by the backing's [`MemoryTrait::permission_span`], a run
    /// of bytes with one set of rights, and by one byte where the backing has
    /// no such proof. It used to step by page, on the belief that regions are
    /// whole pages; `CowMemory` holds sub-page permission runs, so an element
    /// whose first byte sat in a writable run and whose tail did not passed
    /// the probe and then failed mid-commit, after earlier elements had landed
    /// (independent review of task 1.2, 2026-12-10). The fault names the first byte refused, in range
    /// order, and a size reaching the end of the furthest range from there
    /// on: one repair that maps or unprotects `[address, address + size)` has
    /// then fixed every later range too, not only the element that failed
    /// first. Ranges before the failing one are left out, because they were
    /// proven already and, past a 32-bit wrap, lie *above* the fault address.
    fn check_store_rights(&self, ranges: &[(u64, usize)]) -> Result<()> {
        for (index, &(start, len)) in ranges.iter().enumerate() {
            let end = start.saturating_add(len as u64);
            let mut at = start;
            while at < end {
                let (next, rights) = match self.engine.memory.permission_span(at) {
                    PermissionSpan::Mapped {
                        end: run_end,
                        permissions,
                    } if run_end > at => (Some(run_end), Ok(permissions)),
                    PermissionSpan::Unmapped { end: run_end } if run_end > at => (
                        Some(run_end),
                        Err(EmulatorError::UnmappedMemory {
                            address: at,
                            size: 1,
                            kind: AccessKind::Write,
                        }),
                    ),
                    _ => (at.checked_add(1), self.engine.memory.permissions(at)),
                };
                let unmapped = match rights {
                    Ok(rights) if rights.contains(Permission::WRITE) => None,
                    Ok(_) | Err(EmulatorError::PermissionDenied { .. }) => Some(false),
                    Err(EmulatorError::UnmappedMemory { .. }) => Some(true),
                    Err(other) => return Err(other),
                };
                if let Some(unmapped) = unmapped {
                    let size = ranges[index..]
                        .iter()
                        .map(|&(s, l)| s.saturating_add(l as u64).saturating_sub(at))
                        .max()
                        .unwrap_or(1) as usize;
                    let (address, kind) = (at, AccessKind::Write);
                    return Err(if unmapped {
                        EmulatorError::UnmappedMemory {
                            address,
                            size,
                            kind,
                        }
                    } else {
                        EmulatorError::PermissionDenied {
                            address,
                            size,
                            kind,
                        }
                    });
                }
                at = match next {
                    Some(next) => next,
                    None => break,
                };
            }
        }
        Ok(())
    }

    /// Compute the effective linear address for a memory operand.
    ///
    /// Consolidates the logic previously duplicated across LEA,
    /// `read_operand::OpKind::Memory`, and `write_operand::OpKind::Memory`.
    /// All three had the same shape and the same bug (no address-size
    /// mask), so fixing it in one place is both cleaner and safer.
    ///
    /// The effective address `base + index*scale + disp` is masked
    /// BEFORE the segment base is added. Real x86 CPUs wrap effective
    /// addresses at the address-size boundary; without the mask, a
    /// 32-bit `[esp + edx*1 + disp32]` crossing 0xFFFFFFFF gets garbage
    /// in bits 32-63 and hits "Memory not mapped" for an address that
    /// hardware would have wrapped.
    ///
    /// **The width comes from [`address_size_bits`]**, which reads the
    /// register class of `memory_base()`/`memory_index()` — the same
    /// decision the `0x67` prefix makes — and falls back to
    /// `inst.code_size()` only when the operand names neither. That
    /// function's doc comment carries the measurement and the reason.
    ///
    /// **Two revisions of this comment were wrong before that landed, in
    /// opposite directions, and the history is the point.** The first
    /// claimed "32 bits in Mode32 by default, 16 bits under a `0x67`
    /// prefix", describing behaviour the function has never had. The
    /// second replaced it with an honest description of the defect — the
    /// mask read `code_size()`, so in Mode64 `mov rax, 0xFFFFFFF8`
    /// followed by `67 8B 40 10` computed `0x1_0000_0008` and returned
    /// `UnmappedMemory` where hardware reads `[0x8]` — and named
    /// `docs/plans/dual-architecture.md` task 4B.2 as the item that would
    /// make the first sentence true. 4B.2 has now landed, and that exact
    /// sequence is a named case in `tests/address_size_override_test.rs`
    /// rather than a sentence in a comment.
    ///
    /// This yields the offset used by LEA, before any segment base is added.
    fn effective_offset(&self, inst: &Instruction) -> Result<u64> {
        let mut addr;

        if inst.is_ip_rel_memory_operand() {
            // iced has already added the next IP and applied the address size.
            addr = inst.ip_rel_memory_address();
        } else {
            addr = inst.memory_displacement64();

            if inst.memory_base() != IcedRegister::None {
                let base_reg = self.convert_register(inst.memory_base())?;
                addr = addr.wrapping_add(self.engine.cpu.try_read_reg(base_reg)?);
            }

            if inst.memory_index() != IcedRegister::None {
                let index_reg = self.convert_register(inst.memory_index())?;
                let scale = inst.memory_index_scale();
                addr = addr.wrapping_add(
                    self.engine
                        .cpu
                        .try_read_reg(index_reg)?
                        .wrapping_mul(scale as u64),
                );
            }
        }

        let addr_bits = address_size_bits(inst, self.engine.mode);
        if addr_bits < 64 {
            addr &= (1u64 << addr_bits) - 1;
        }

        Ok(addr)
    }

    /// Translate a normal memory operand to a linear address. The segment
    /// base is added after truncating the offset to its address width.
    fn effective_address(&self, inst: &Instruction, _operand_idx: u32) -> Result<u64> {
        let offset = self.effective_offset(inst)?;
        if inst.has_segment_prefix() {
            Ok(offset.wrapping_add(self.get_segment_base(inst.segment_prefix())?))
        } else {
            Ok(offset)
        }
    }

    /// POP memory uses the incremented stack pointer to form its destination,
    /// without publishing that pointer to hooks before the store succeeds.
    fn pop_memory_address(&self, inst: &Instruction, post_rsp: u64) -> Result<u64> {
        let mut offset = self.effective_offset(inst)?;
        let base = match inst.memory_base() {
            IcedRegister::SP => Some((Register::SP, post_rsp & 0xFFFF)),
            IcedRegister::ESP => Some((Register::ESP, post_rsp & 0xFFFFFFFF)),
            IcedRegister::RSP => Some((Register::RSP, post_rsp)),
            _ => None,
        };
        if let Some((reg, post_base)) = base {
            // SP cannot be an x86 index. Replace only its base contribution,
            // then repeat address-width truncation before segment translation.
            offset = offset
                .wrapping_sub(self.engine.cpu.try_read_reg(reg)?)
                .wrapping_add(post_base);
            let addr_bits = address_size_bits(inst, self.engine.mode);
            if addr_bits < 64 {
                offset &= (1u64 << addr_bits) - 1;
            }
        }
        if inst.has_segment_prefix() {
            Ok(offset.wrapping_add(self.get_segment_base(inst.segment_prefix())?))
        } else {
            Ok(offset)
        }
    }

    /// The alignment this encoding requires of its own memory operand's
    /// address, or `None` where it permits any — **the type-2 / type-4 split,
    /// measured per encoding rather than read off a table.**
    ///
    /// # What was measured, how, and what the denominator was
    ///
    /// The population is not a list somebody wrote down: it is every `Code`
    /// that `tests/isa_surface.expected` records as `CODE64 ... Executes` —
    /// the encodings remu64 *claims and runs* — whose memory shape carries a
    /// 128- or 256-bit memory operand, plus the ten state-save encodings whose
    /// operand is a region rather than a vector. There are **1,026** of them.
    /// A probe built each one mechanically from iced's own `OpCodeInfo`,
    /// assembled it with its memory base pointing into a 64-byte-aligned page,
    /// and ran it on the host under a vectored exception handler of the kind
    /// `tests/differential/veh.rs` installs, at displacements 0, 1, 4, 8, 16,
    /// 32 (and 64, 128 for the state-save forms). Every one of the 1,026
    /// answered — no `#UD`, no unbuildable form, no encoding that faulted at
    /// displacement 0 and could therefore not be classified.
    ///
    /// **The measurement is not a one-off.** `tests/alignment_rule.rs` is that
    /// probe, kept: it rebuilds the population, asks the host and this function
    /// the same question at five displacements, and compares the two answers as
    /// an equality — so a change here that disagrees with silicon in either
    /// direction fails a test rather than a review.
    ///
    /// ```text
    ///   legacy, 16-byte operand         173 fault at 1, 4, 8   not at 0, 16
    ///   legacy, 16-byte, the 14 below    14 fault nowhere
    ///   VEX.128 vmova*/vmovnt*           10 fault at 1, 4, 8   not at 0, 16
    ///   VEX.256 vmova*/vmovnt*           10 fault at 1,4,8,16  not at 0, 32
    ///   EVEX.128 vmova*/vmovnt*           8 fault at 1, 4, 8   not at 0, 16
    ///   EVEX.256 vmova*/vmovnt*           8 fault at 1,4,8,16  not at 0, 32
    ///   every other VEX/EVEX form       793 fault nowhere
    ///   fxsave/fxrstor (m512byte)         4 fault at 1, 4, 8   not at 0, 16
    ///   xsave/xrstor/xsavec               6 fault at 1..32     not at 0, 64
    ///  ------------------------------------------------------------------
    ///                                  1026   219 refuse, 807 do not
    /// ```
    ///
    /// So **807 of the 1,026 must not fault**, and that is the half of the
    /// rule this function is most easily got wrong about. A `#GP` remu64 fails
    /// to raise is a wrong answer that looks right; a `#GP` it raises where
    /// the hardware does not is *worse*, because it is indistinguishable from
    /// a real fault and it halts a guest that was working. Which is why the
    /// legacy arm's exception list and the VEX arm's inclusion list are both
    /// written as the measurement found them, and why
    /// `tests/differential/faults.rs` carries cases in **both** directions
    /// with a floor under each.
    ///
    /// # The split itself
    ///
    /// A legacy SSE instruction and its VEX twin do not have the same rule.
    /// `ADDPS xmm, m128` is SDM exception type 2 and refuses a misaligned
    /// operand; `VADDPS xmm, xmm, m128` is type 4 and does not. The only VEX
    /// and EVEX encodings that refuse one are the **aligned moves** —
    /// `VMOVAPS`, `VMOVAPD`, `VMOVDQA`, `VMOVDQA32`, `VMOVDQA64` and the four
    /// non-temporal forms — and they refuse on the *whole operand's* width,
    /// 16 at VEX.128 and 32 at VEX.256, not per element.
    ///
    /// `VMOVDQA32`/`VMOVDQA64` are EVEX-only and every EVEX spelling of them is
    /// refused by `engine/evex.rs`'s guard before a handler sees it, so those
    /// two arms are **unreachable today and were not part of the population
    /// measured above** — `tests/alignment_rule.rs`'s
    /// `the_population_is_taken_from_the_surface_file` is what says so out
    /// loud. They are listed on the strength of the measurement task 57
    /// recorded (`tests/differential/faults.rs`'s table: an EVEX aligned move
    /// obeys the VEX rule of its own width, and a masked one faults only when
    /// the opmask is non-zero), so that the wave which lifts the guard finds
    /// the answer here rather than rediscovering it — not on the strength of
    /// anything this task ran.
    ///
    /// # Why the refusal is `FaultsInUserMode` and not `UnalignedMemoryAccess`
    ///
    /// Both variants exist, and `execute_cmpxchg16b` already answers the
    /// architecturally identical condition — a 16-byte memory operand that is
    /// not 16-byte aligned — with `UnalignedMemoryAccess(addr)`. The caller of
    /// this function uses [`EmulatorError::FaultsInUserMode`] instead, for the
    /// reason that variant was introduced with: it is the engine's one way of
    /// saying *the guest ran something that faults on real hardware at the
    /// privilege level this engine models*, which is a statement about the
    /// trace rather than about remu64's coverage. That is what makes it the
    /// same class of answer `execute_iret` and `INTO` give — and, unlike
    /// `UnsupportedInstruction`, `step` deliberately does **not** offer it to
    /// `on_invalid`, because a hook cannot repair it by emulating the
    /// instruction itself. It also carries a string, so the message can name
    /// the mnemonic *and* the alignment the encoding required;
    /// `UnalignedMemoryAccess(u64)` carries only an address, from which a
    /// reader cannot tell a 16-byte `MOVAPS` from a 32-byte `VMOVAPS`.
    ///
    /// # The two encodings this deliberately does not speak for
    ///
    /// * **`CMPXCHG16B`** faults on a misaligned operand — measured, with the
    ///   rest — and remu64 already refuses it in `misc.rs`, with
    ///   `UnalignedMemoryAccess(addr)`. Changing the error variant a published
    ///   path returns for an unrelated instruction is not this family's to
    ///   make, so it is excluded here and keeps its own.
    /// * **`XSAVEOPT`, `XSAVES` and `XRSTORS`** have no dispatch arm at all
    ///   (`isa_surface.expected` does not record them as executing), so they
    ///   were outside the population and are not claimed here. A wave that
    ///   adds one has to measure it.
    fn required_operand_alignment(&self, inst: &Instruction) -> Option<u64> {
        match inst.mnemonic() {
            // The state-save family, whose operand is one region rather than a
            // vector and whose requirement therefore does not come from a
            // width. Measured: 16 for the FXSAVE pair, 64 for the XSAVE ones.
            Mnemonic::Fxsave | Mnemonic::Fxsave64 | Mnemonic::Fxrstor | Mnemonic::Fxrstor64 => {
                return Some(16);
            }
            Mnemonic::Xsave
            | Mnemonic::Xsave64
            | Mnemonic::Xrstor
            | Mnemonic::Xrstor64
            | Mnemonic::Xsavec
            | Mnemonic::Xsavec64 => return Some(64),
            // Refuses on its own path, with its own error variant. See above.
            Mnemonic::Cmpxchg16b => return None,
            _ => {}
        }

        // Everything below is keyed on the *operand's* width, which is iced's
        // answer for this encoding and not a guess from the mnemonic: a form
        // whose memory operand is 8 bytes (`MOVLPS`, `MOVDDUP`, `PMOVZXBW`)
        // never reaches an arm here, whatever family it belongs to.
        let width = inst.memory_size().size() as u64;
        if !matches!(width, 16 | 32) {
            return None;
        }

        match inst.encoding() {
            // Exception type 2 by default, and the fourteen encodings that are
            // type 4 instead. Measured, and seven of the fourteen are the
            // reason this is a list rather than a rule about names: the `U`
            // moves and `LDDQU` are the expected half, while `MASKMOVDQU`
            // writes through a 16-byte operand and does not fault, and the six
            // `PCMPxSTRx` encodings take an explicit `m128` and do not either.
            //
            // **`MASKMOVDQU`'s arm is not reachable today, and that is worth
            // knowing before someone trusts it.** Its destination is the
            // implicit `DS:(E)DI`, so `execute_maskmovdqu` takes the address
            // from `implicit_di_pointer` and never calls
            // `calculate_memory_address` — the only caller of this function.
            // Deleting the arm therefore changes nothing observable, which was
            // checked by deleting it: `alignment_rule.rs` stays green, because
            // remu64 agrees with the host here by never asking rather than by
            // this list. The arm stays because the host's answer for that
            // encoding *is* "does not fault", so it is the right entry the day
            // the handler is routed through the choke point like every other —
            // but the six `PCMPxSTRx` rows are what this list is currently
            // load-bearing for, and removing them turns the test red naming
            // each one.
            EncodingKind::Legacy => match inst.mnemonic() {
                Mnemonic::Sha1msg1
                | Mnemonic::Sha1msg2
                | Mnemonic::Sha1nexte
                | Mnemonic::Sha1rnds4
                | Mnemonic::Sha256msg1
                | Mnemonic::Sha256msg2
                | Mnemonic::Sha256rnds2
                    if self.engine.sha_memory_alignment == ShaMemoryAlignment::AllowUnaligned =>
                {
                    None
                }
                Mnemonic::Movups
                | Mnemonic::Movupd
                | Mnemonic::Movdqu
                | Mnemonic::Lddqu
                | Mnemonic::Maskmovdqu
                | Mnemonic::Pcmpestrm
                | Mnemonic::Pcmpestrm64
                | Mnemonic::Pcmpestri
                | Mnemonic::Pcmpestri64
                | Mnemonic::Pcmpistrm
                | Mnemonic::Pcmpistri => None,
                _ => Some(16),
            },
            // Exception type 4 by default — the whole reason this function is
            // a split and not a width check — and the aligned moves, which
            // require the full vector length.
            EncodingKind::VEX | EncodingKind::EVEX => match inst.mnemonic() {
                Mnemonic::Vmovaps
                | Mnemonic::Vmovapd
                | Mnemonic::Vmovdqa
                | Mnemonic::Vmovdqa32
                | Mnemonic::Vmovdqa64
                | Mnemonic::Vmovntps
                | Mnemonic::Vmovntpd
                | Mnemonic::Vmovntdq
                | Mnemonic::Vmovntdqa => Some(width),
                _ => None,
            },
            _ => None,
        }
    }

    /// Compute a memory operand's effective address, and refuse it if the
    /// encoding requires an alignment the address does not have.
    ///
    /// **The check is here, and not at the hundred-odd handlers that read a
    /// vector operand, because there is nothing per-handler about it.** The
    /// rule is a property of the *encoding* -- see
    /// [`required_operand_alignment`](Self::required_operand_alignment) -- and
    /// every path in the engine that touches a 128- or 256-bit memory operand
    /// reaches it through this function, so one place is both sufficient and
    /// the only place where a form that must **not** fault cannot be
    /// forgotten. The alternative was 81 near-identical
    /// `let addr = ...; read_memory_128` sites each deciding for itself, which
    /// is exactly the shape that produces an over-eager `#GP` on the VEX twin
    /// of an instruction somebody fixed.
    ///
    /// It runs **before** the address is handed back, so it runs before any
    /// read and before a 256-bit store reaches its memory hook: a `#GP`
    /// means the instruction did not happen, and a half-written destination is
    /// not that.
    fn calculate_memory_address(&mut self, inst: &Instruction, operand_idx: u32) -> Result<u64> {
        if inst.op_kind(operand_idx) != OpKind::Memory {
            return Err(EmulatorError::UnsupportedInstruction(
                "Expected memory operand for LEA".to_string(),
            ));
        }
        let addr = self.effective_address(inst, operand_idx)?;
        if let Some(align) = self.required_operand_alignment(inst)
            && addr & (align - 1) != 0
        {
            return Err(EmulatorError::FaultsInUserMode(format!(
                "{:?}: memory operand {addr:#x} is not {align}-byte aligned, \
                 which raises #GP(0)",
                inst.mnemonic()
            )));
        }
        Ok(addr)
    }

    fn arithmetic_flag_size(&self, inst: &Instruction) -> Result<usize> {
        let size = self.get_operand_size_from_instruction(inst, 0)?;
        match size {
            1 | 2 | 4 | 8 => Ok(size),
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported size: {}",
                size
            ))),
        }
    }

    fn update_flags_arithmetic_iced(
        &mut self,
        dst: u64,
        src: u64,
        result: u64,
        is_sub: bool,
        inst: &Instruction,
    ) -> Result<()> {
        let size = self.arithmetic_flag_size(inst)?;
        self.update_flags_arithmetic_sized(dst, src, result, is_sub, size);
        Ok(())
    }

    // `size` was checked before the destination write. No fallible work remains
    // when ADD/SUB/INC/DEC publish their arithmetic flags after that write.
    fn update_flags_arithmetic_sized(
        &mut self,
        dst: u64,
        src: u64,
        result: u64,
        is_sub: bool,
        size: usize,
    ) {
        let mask = match size {
            1 => 0xFF,
            2 => 0xFFFF,
            4 => 0xFFFFFFFF,
            8 => 0xFFFFFFFFFFFFFFFF,
            _ => unreachable!("validated arithmetic flag width"),
        };

        let masked_result = result & mask;
        let masked_dst = dst & mask;
        let masked_src = src & mask;

        // Zero flag
        if masked_result == 0 {
            self.engine.cpu.rflags.insert(Flags::ZF);
        } else {
            self.engine.cpu.rflags.remove(Flags::ZF);
        }

        // Sign flag (check MSB of result)
        let sign_bit = match size {
            1 => 0x80,
            2 => 0x8000,
            4 => 0x80000000,
            8 => 0x8000000000000000,
            _ => unreachable!(),
        };

        if masked_result & sign_bit != 0 {
            self.engine.cpu.rflags.insert(Flags::SF);
        } else {
            self.engine.cpu.rflags.remove(Flags::SF);
        }

        // Carry flag
        if is_sub {
            // For subtraction, carry is set if dst < src
            if masked_dst < masked_src {
                self.engine.cpu.rflags.insert(Flags::CF);
            } else {
                self.engine.cpu.rflags.remove(Flags::CF);
            }
        } else {
            // For addition, check if result overflowed by detecting wraparound
            // Carry occurs when the result is smaller than either operand due to overflow
            if masked_result < masked_dst || masked_result < masked_src {
                self.engine.cpu.rflags.insert(Flags::CF);
            } else {
                self.engine.cpu.rflags.remove(Flags::CF);
            }
        }

        // Overflow flag - check if sign changed inappropriately
        let dst_sign = (masked_dst & sign_bit) != 0;
        let src_sign = (masked_src & sign_bit) != 0;
        let result_sign = (masked_result & sign_bit) != 0;

        let overflow = if is_sub {
            // Overflow in subtraction: dst and src have different signs, and result has same sign as src
            dst_sign != src_sign && result_sign == src_sign
        } else {
            // Overflow in addition: dst and src have same sign, but result has different sign
            dst_sign == src_sign && result_sign != dst_sign
        };

        if overflow {
            self.engine.cpu.rflags.insert(Flags::OF);
        } else {
            self.engine.cpu.rflags.remove(Flags::OF);
        }

        // Auxiliary carry - carry out of, or borrow into, bit 3. The same
        // expression covers ADD/SUB/ADC/SBB/INC/DEC/CMP/NEG because `result`
        // already accounts for any incoming carry.
        let aux = (masked_dst ^ masked_src ^ masked_result) & 0x10 != 0;
        self.engine.cpu.rflags.set(Flags::AF, aux);

        // Parity flag - count 1-bits in low byte of result
        let low_byte = (masked_result & 0xFF) as u8;
        if low_byte.count_ones().is_multiple_of(2) {
            self.engine.cpu.rflags.insert(Flags::PF);
        } else {
            self.engine.cpu.rflags.remove(Flags::PF);
        }
    }

    // Validate before a destination write; flag publication afterwards is infallible.
    fn logical_flag_size(&self, inst: &Instruction) -> Result<usize> {
        let size = self.get_operand_size_from_instruction(inst, 0)?;
        match size {
            1 | 2 | 4 | 8 => Ok(size),
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported size: {}",
                size
            ))),
        }
    }

    fn update_flags_logical_iced(&mut self, result: u64, inst: &Instruction) -> Result<()> {
        let size = self.logical_flag_size(inst)?;
        self.update_flags_logical_sized(result, size);
        Ok(())
    }

    // `size` was validated before the write. Preserve the existing formula and
    // mutate only owned bits on the live, potentially hook-modified RFLAGS.
    fn update_flags_logical_sized(&mut self, result: u64, size: usize) {
        // Mask result based on operand size
        let mask = match size {
            1 => 0xFF,
            2 => 0xFFFF,
            4 => 0xFFFFFFFF,
            8 => 0xFFFFFFFFFFFFFFFF,
            _ => unreachable!("validated logical flag width"),
        };

        let masked_result = result & mask;

        // Zero flag
        if masked_result == 0 {
            self.engine.cpu.rflags.insert(Flags::ZF);
        } else {
            self.engine.cpu.rflags.remove(Flags::ZF);
        }

        // Sign flag (check MSB of result)
        let sign_bit = match size {
            1 => 0x80,
            2 => 0x8000,
            4 => 0x80000000,
            8 => 0x8000000000000000,
            _ => unreachable!(),
        };

        if masked_result & sign_bit != 0 {
            self.engine.cpu.rflags.insert(Flags::SF);
        } else {
            self.engine.cpu.rflags.remove(Flags::SF);
        }

        // Carry and Overflow are cleared for logical operations
        self.engine.cpu.rflags.remove(Flags::CF);
        self.engine.cpu.rflags.remove(Flags::OF);
        // AF is architecturally undefined after the logical ops, but every
        // real CPU clears it and VMP snapshots the real EFLAGS.
        self.engine.cpu.rflags.remove(Flags::AF);

        // Parity flag - count 1-bits in low byte of result
        let low_byte = (masked_result & 0xFF) as u8;
        if low_byte.count_ones().is_multiple_of(2) {
            self.engine.cpu.rflags.insert(Flags::PF);
        } else {
            self.engine.cpu.rflags.remove(Flags::PF);
        }
    }

    fn read_operand(&mut self, inst: &Instruction, operand_idx: u32) -> Result<u64> {
        match inst.op_kind(operand_idx) {
            OpKind::Register => {
                let iced_reg = inst.op_register(operand_idx);
                let our_reg = self.convert_register(iced_reg)?;
                // Handle XMM/YMM registers specially - return low 64 bits
                if our_reg.is_xmm() {
                    Ok(self.engine.cpu.try_read_xmm(our_reg)? as u64)
                } else if our_reg.is_ymm() {
                    Ok(self.engine.cpu.try_read_ymm(our_reg)?[0] as u64)
                } else {
                    Ok(self.engine.cpu.try_read_reg(our_reg)?)
                }
            }
            OpKind::Immediate8 => Ok(inst.immediate8() as u64),
            OpKind::Immediate8to16 => Ok(inst.immediate8to16() as u64),
            OpKind::Immediate8to32 => Ok(inst.immediate8to32() as u64),
            OpKind::Immediate8to64 => Ok(inst.immediate8to64() as u64),
            OpKind::Immediate16 => Ok(inst.immediate16() as u64),
            OpKind::Immediate32 => Ok(inst.immediate32() as u64),
            OpKind::Immediate32to64 => Ok(inst.immediate32to64() as u64),
            OpKind::Immediate64 => Ok(inst.immediate64()),
            OpKind::NearBranch16 => Ok(inst.near_branch16() as u64),
            OpKind::NearBranch32 => Ok(inst.near_branch32() as u64),
            OpKind::NearBranch64 => Ok(inst.near_branch64()),
            OpKind::Memory => {
                let addr = self.effective_address(inst, operand_idx)?;
                let size = self.get_operand_size_from_instruction(inst, operand_idx)?;
                self.read_memory_sized(addr, size)
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported operand kind: {:?}",
                inst.op_kind(operand_idx)
            ))),
        }
    }

    fn write_operand(&mut self, inst: &Instruction, operand_idx: u32, value: u64) -> Result<()> {
        match inst.op_kind(operand_idx) {
            OpKind::Register => {
                let iced_reg = inst.op_register(operand_idx);
                let our_reg = self.convert_register(iced_reg)?;
                // Handle XMM/YMM registers specially - write to low 64 bits
                if our_reg.is_xmm() {
                    self.engine.cpu.try_write_xmm(our_reg, value as u128)?;
                } else if our_reg.is_ymm() {
                    self.engine.cpu.try_write_ymm(our_reg, [value as u128, 0])?;
                } else {
                    self.engine.cpu.try_write_reg(our_reg, value)?;
                }
                Ok(())
            }
            OpKind::Memory => {
                let addr = self.effective_address(inst, operand_idx)?;
                let size = self.get_operand_size_from_instruction(inst, operand_idx)?;
                self.write_memory_sized(addr, value, size)
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Cannot write to operand kind: {:?}",
                inst.op_kind(operand_idx)
            ))),
        }
    }

    fn is_64bit_register(&self, reg: Register) -> bool {
        use Register::*;
        matches!(
            reg,
            RAX | RBX
                | RCX
                | RDX
                | RSI
                | RDI
                | RBP
                | RSP
                | R8
                | R9
                | R10
                | R11
                | R12
                | R13
                | R14
                | R15
        )
    }

    /// One `iced_x86::Register` as the [`Register`] this engine models it with.
    ///
    /// The mapping is [`map_iced_register`]; this wrapper is only the
    /// `Option` -> `Result` adaptation, kept because ~460 call sites name it and
    /// because the error wants an `iced_reg` to print. Both halves are `#[inline]`
    /// and the failing half is `#[cold]`, so a call site gets the table load and
    /// nothing else.
    #[inline]
    fn convert_register(&self, iced_reg: IcedRegister) -> Result<Register> {
        match map_iced_register(iced_reg) {
            Some(reg) => Ok(reg),
            None => Err(unsupported_register(iced_reg)),
        }
    }

    fn get_segment_base(&self, segment: IcedRegister) -> Result<u64> {
        use IcedRegister as IR;
        match segment {
            IR::CS => Ok(self.engine.cpu.segments.cs.base),
            IR::DS => Ok(self.engine.cpu.segments.ds.base),
            IR::ES => Ok(self.engine.cpu.segments.es.base),
            IR::FS => Ok(self.engine.cpu.segments.fs.base),
            IR::GS => Ok(self.engine.cpu.segments.gs.base),
            IR::SS => Ok(self.engine.cpu.segments.ss.base),
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported segment register: {:?}",
                segment
            ))),
        }
    }

    fn get_operand_size_from_instruction(
        &self,
        inst: &Instruction,
        operand_idx: u32,
    ) -> Result<usize> {
        match inst.op_kind(operand_idx) {
            OpKind::Memory => {
                let memory_size = inst.memory_size();
                let size = memory_size.size();
                if size == 0 {
                    return Err(EmulatorError::UnsupportedInstruction(format!(
                        "Cannot determine memory size for operand {}",
                        operand_idx
                    )));
                }
                Ok(size)
            }
            OpKind::Register => {
                let reg = inst.op_register(operand_idx);
                Ok(reg.size())
            }
            _ => {
                // For immediate operands, use the instruction's memory size as a fallback
                let memory_size = inst.memory_size();
                let size = memory_size.size();
                if size > 0 {
                    Ok(size)
                } else {
                    Ok(8) // Default to 64-bit for 64-bit mode
                }
            }
        }
    }

    fn read_memory_sized(&mut self, addr: u64, size: usize) -> Result<u64> {
        match size {
            1 => {
                let mut buf = [0u8; 1];
                self.mem_read_with_hooks(addr, &mut buf)?;
                Ok(buf[0] as u64)
            }
            2 => {
                let mut buf = [0u8; 2];
                self.mem_read_with_hooks(addr, &mut buf)?;
                Ok(u16::from_le_bytes(buf) as u64)
            }
            4 => {
                let mut buf = [0u8; 4];
                self.mem_read_with_hooks(addr, &mut buf)?;
                Ok(u32::from_le_bytes(buf) as u64)
            }
            8 => {
                let mut buf = [0u8; 8];
                self.mem_read_with_hooks(addr, &mut buf)?;
                Ok(u64::from_le_bytes(buf))
            }
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported memory size: {}",
                size
            ))),
        }
    }

    fn write_memory_sized(&mut self, addr: u64, value: u64, size: usize) -> Result<()> {
        match size {
            1 => self.mem_write_with_hooks(addr, &[value as u8]),
            2 => self.mem_write_with_hooks(addr, &(value as u16).to_le_bytes()),
            4 => self.mem_write_with_hooks(addr, &(value as u32).to_le_bytes()),
            8 => self.mem_write_with_hooks(addr, &value.to_le_bytes()),
            _ => Err(EmulatorError::UnsupportedInstruction(format!(
                "Unsupported memory size: {}",
                size
            ))),
        }
    }
}

#[cfg(test)]
mod register_map_tests {
    use super::{IcedRegister, Register, map_iced_register};

    /// The name this crate gives the register `iced` calls `iced_name`.
    ///
    /// The two naming schemes agree everywhere except the eight 8-bit registers
    /// of `r8`-`r15`, which iced spells `R8L`-`R15L` and this crate spells
    /// `R8B`-`R15B`. `AL`, `BL`, `CL`, `DL`, `SIL`, `DIL`, `BPL` and `SPL` also
    /// end in `L` and are **not** renamed, which is why this matches on the
    /// digits between the `R` and the `L` rather than on the suffix alone.
    fn our_name_for(iced_name: &str) -> String {
        if let Some(mid) = iced_name
            .strip_prefix('R')
            .and_then(|s| s.strip_suffix('L'))
            && !mid.is_empty()
            && mid.bytes().all(|b| b.is_ascii_digit())
        {
            return format!("R{mid}B");
        }
        iced_name.to_string()
    }

    /// Every register the map claims is the register of the same name.
    ///
    /// This is the check that a mechanical rewrite of 147 match arms into a
    /// lookup table cannot be trusted without: a slip that sent `IR::RCX` to
    /// `Register::RDX` compiles, runs, and silently emulates the wrong
    /// register. Comparing the two `Debug` names is independent of the arm it
    /// is checking, which is the property that makes it worth having.
    #[test]
    fn every_mapped_register_has_the_name_of_the_one_it_maps_to() {
        for iced in IcedRegister::values() {
            if let Some(ours) = map_iced_register(iced) {
                assert_eq!(
                    our_name_for(&format!("{iced:?}")),
                    format!("{ours:?}"),
                    "iced_x86::Register::{iced:?} maps to Register::{ours:?}"
                );
            }
        }
    }

    /// No two `iced` registers map to the same one of ours.
    ///
    /// The name check above cannot see a *duplicated* arm on its own; this can.
    #[test]
    fn the_map_is_injective() {
        let mut seen: Vec<(IcedRegister, Register)> = Vec::new();
        for iced in IcedRegister::values() {
            if let Some(ours) = map_iced_register(iced) {
                if let Some((other, _)) = seen.iter().find(|(_, r)| *r == ours) {
                    panic!("both {other:?} and {iced:?} map to Register::{ours:?}");
                }
                seen.push((iced, ours));
            }
        }
        assert_eq!(
            seen.len(),
            147,
            "the number of iced registers this engine models"
        );
    }

    /// The refusals this crate decided on are refusals in the table too.
    ///
    /// `MM0`-`MM7` are views of the x87 registers that the MMX module reads
    /// itself (see the [crate root](crate)), and AVX-512 is refused by feature
    /// rather than run on the VEX handlers, so `MM0`-`MM7` and `ZMM0`-`ZMM31`
    /// must have no register to map to: an SSE handler handed an `MM` operand
    /// must refuse it rather than alias it. `None` is iced's
    /// "no register" and is not one either. A table that quietly grew an entry
    /// for any of these would make an unsupported encoding execute.
    #[test]
    fn the_registers_this_engine_refuses_map_to_nothing() {
        for iced in IcedRegister::values() {
            let name = format!("{iced:?}");
            let refused = name == "None"
                || (name.starts_with("MM") && name[2..].bytes().all(|b| b.is_ascii_digit()))
                || name.starts_with("ZMM")
                || name.starts_with("TMM")
                || name.starts_with("ST")
                || name.starts_with("CR")
                || name.starts_with("DR")
                || name.starts_with("TR")
                || name.starts_with("BND");
            if refused {
                assert_eq!(
                    map_iced_register(iced),
                    None,
                    "iced_x86::Register::{iced:?} must not map to a register this engine models"
                );
            }
        }
    }
}

// Bytes within a chunk come from consecutive linear addresses. Record
// the actual discontinuities when a later chunk starts somewhere else.
type FetchRestarts = [Option<(usize, u64)>; 2];

fn decoded_fetch_address(first: u64, restarts: &FetchRestarts, offset: usize) -> u64 {
    if let Some((split, at)) = restarts[0] {
        if let Some((later, at_later)) = restarts[1]
            && offset >= later
        {
            return at_later.wrapping_add((offset - later) as u64);
        }
        if offset >= split {
            return at.wrapping_add((offset - split) as u64);
        }
    }
    first.wrapping_add(offset as u64)
}

// Only permission metadata is consulted; the caller names the instruction's
// bytes, not any extra bytes fetched for decoder lookahead.
fn validate_decoded_execute(
    len: usize,
    address: impl Fn(usize) -> u64,
    mut span: impl FnMut(u64) -> PermissionSpan,
    mut point: impl FnMut(u64) -> Result<Permission>,
) -> Result<()> {
    let mut offset = 0;
    while offset < len {
        let at = address(offset);
        let (permissions, end) = match span(at) {
            PermissionSpan::Mapped { end, permissions } if end > at => (permissions, end),
            PermissionSpan::Unmapped { end } if end > at => {
                return Err(EmulatorError::UnmappedMemory {
                    address: at,
                    size: 1,
                    kind: AccessKind::Fetch,
                });
            }
            // No progress or no proof: a byte query must answer, even for
            // an adapter whose storage does not lend a contiguous region.
            _ => (
                point(at).map_err(|e| e.with_access_kind(AccessKind::Fetch))?,
                at,
            ),
        };
        if !permissions.contains(Permission::EXEC) {
            return Err(EmulatorError::PermissionDenied {
                address: at,
                size: 1,
                kind: AccessKind::Fetch,
            });
        }
        let count = (end - at).min((len - offset) as u64).max(1) as usize;
        let delta = count - 1;
        // A proof about consecutive linear addresses does not prove a
        // wrapped guest IP. At most one byte is charged on that iteration.
        if at.checked_add(delta as u64) == Some(address(offset + delta)) {
            offset += count;
        } else {
            offset += 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod execute_range_tests {
    use super::*;
    use PermissionSpan::{Mapped, Unknown, Unmapped};

    #[test]
    fn source_addresses_follow_the_actual_fetch_chunks() {
        // The metadata path treats bytes within a chunk as linear, even
        // for a backing whose page is bigger than the guest IP space.
        let first = 0xffff;
        assert_eq!(decoded_fetch_address(first, &[None, None], 1), 0x10000);
        let split = [Some((1, 0)), None];
        assert_eq!(decoded_fetch_address(first, &split, 0), 0xffff);
        assert_eq!(decoded_fetch_address(first, &split, 1), 0);
        assert_eq!(decoded_fetch_address(first, &split, 2), 1);
    }

    #[test]
    fn permission_proof_does_not_cover_bytes_past_the_instruction() {
        let mut queries = Vec::new();
        let result = validate_decoded_execute(
            2,
            |offset| 10 + offset as u64,
            |at| {
                queries.push(at);
                Mapped {
                    end: 12,
                    permissions: Permission::EXEC,
                }
            },
            |_| panic!("the known range needs no point probe"),
        );
        assert!(result.is_ok());
        assert_eq!(queries, [10]);
    }

    #[test]
    fn the_first_non_executable_byte_is_reported_as_a_fetch_denial() {
        let result = validate_decoded_execute(
            3,
            |offset| 10 + offset as u64,
            |at| {
                if at < 12 {
                    Mapped {
                        end: 12,
                        permissions: Permission::READ | Permission::EXEC,
                    }
                } else {
                    Mapped {
                        end: 15,
                        permissions: Permission::READ,
                    }
                }
            },
            |_| panic!("known coverage needs no point probe"),
        );
        assert!(
            matches!(
                result,
                Err(EmulatorError::PermissionDenied {
                    address: 12,
                    size: 1,
                    kind: AccessKind::Fetch
                })
            ),
            "{result:?}"
        );
    }

    #[test]
    fn a_malformed_or_unknown_span_requires_an_exact_point_answer() {
        let mut queries = Vec::new();
        let result = validate_decoded_execute(
            3,
            |offset| 10 + offset as u64,
            |at| {
                if at == 10 {
                    Mapped {
                        end: at,
                        permissions: Permission::EXEC,
                    }
                } else {
                    Unknown
                }
            },
            |at| {
                queries.push(at);
                if at == 10 {
                    Ok(Permission::EXEC)
                } else {
                    Err(EmulatorError::UnmappedMemory {
                        address: at,
                        size: 1,
                        kind: AccessKind::Read,
                    })
                }
            },
        );
        assert!(
            matches!(
                result,
                Err(EmulatorError::UnmappedMemory {
                    address: 11,
                    size: 1,
                    kind: AccessKind::Fetch
                })
            ),
            "{result:?}"
        );
        assert_eq!(queries, [10, 11]);
    }

    #[test]
    fn an_interval_proof_cannot_jump_over_ip_width_wrap() {
        let mut queries = Vec::new();
        let result = validate_decoded_execute(
            3,
            |offset| (65535 + offset as u64) & 0xffff,
            |at| {
                queries.push(at);
                if at == 65535 {
                    Mapped {
                        end: 65539,
                        permissions: Permission::EXEC,
                    }
                } else {
                    Unmapped { end: 16 }
                }
            },
            |_| panic!("known coverage needs no point probe"),
        );
        assert!(
            matches!(
                result,
                Err(EmulatorError::UnmappedMemory {
                    address: 0,
                    size: 1,
                    kind: AccessKind::Fetch
                })
            ),
            "{result:?}"
        );
        assert_eq!(queries, [65535, 0]);
    }

    #[test]
    fn unknown_backing_can_prove_the_whole_range_byte_by_byte() {
        let mut queries = Vec::new();
        let result = validate_decoded_execute(
            3,
            |offset| 10 + offset as u64,
            |_| Unknown,
            |at| {
                queries.push(at);
                Ok(Permission::EXEC)
            },
        );
        assert!(result.is_ok());
        assert_eq!(queries, [10, 11, 12]);
    }
}
