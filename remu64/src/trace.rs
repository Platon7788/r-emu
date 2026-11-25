//! A machine-readable per-instruction state delta, and the format it is written
//! in.
//!
//! # What this is for, which is what decided the schema
//!
//! Devirtualizing a VM-obfuscated binary means running one handler with known
//! inputs, taking the state delta, and inferring what that handler means. If the
//! delta is wrong in one flag, the lifted IR is wrong everywhere that handler
//! appears. So the question this module answers is not "what could be
//! serialized" but "what does that consumer need in order to be sure", and
//! every field below is here because `tests/vm_handler_inference.rs` — a
//! consumer that reads this format back and infers a handler's semantics from
//! it — would fail without it.
//!
//! Concretely, that consumer needs three things and uses exactly three:
//!
//! * **the values of memory reads**, because a VM handler's operands arrive
//!   from the interpreter's virtual register file in memory, so a record of
//!   "read 8 bytes from `0x…`" without the bytes says nothing about what the
//!   handler was given;
//! * **the values of memory writes**, for the same reason in the other
//!   direction — the handler's result is a store; and
//! * **the register and flag writes**, because the flag word a handler produces
//!   is half of what the lifted operation means, and because the two paths must
//!   be able to check each other. The inference test asserts that the `RFLAGS`
//!   *state delta* recorded for the handler's arithmetic equals the flag word
//!   the handler itself later pushes and stores as *memory*. Two independent
//!   routes through the same record have to agree.
//!
//! # What is deliberately not here
//!
//! **The encoded instruction bytes.** [`InstructionDelta`] carries `rip` and
//! `length` but not the bytes at `rip`. That is a decision, not an oversight:
//! the premise of handler inference is that the encoding is obfuscated and the
//! *delta* is what is true, so a consumer that reads the bytes to decide what
//! happened has stopped doing the thing this record exists for. `length` is
//! kept — one byte — because it is what lets such a consumer slice the handler's
//! instruction out of the image itself, and because for self-modifying code it
//! is the only record of how long that instruction was *at the moment it ran*.
//! If a future consumer needs the bytes, adding a record kind for them is a
//! backward-compatible change to this format; inventing them from the image is
//! not.
//!
//! **Fetches.** [`HookManager::on_fetch`] reports the engine reading its own
//! instruction bytes, and those are deliberately not memory accesses here. The
//! hook's own documentation explains why the engine keeps them separate:
//! protected code routinely reads its own text section as data, so a consumer
//! filtering by address cannot recover the distinction. A trace that mixed them
//! would report every instruction as a memory read of itself.
//!
//! **Faults, interrupts and ports.** A trace is a record of what the state did,
//! and those hooks report what the *host* was asked to decide. They belong to a
//! different artefact.
//!
//! # Why a delta rather than a snapshot
//!
//! A [`CpuState`] is on the order of a kilobyte and a VM handler trace is
//! millions of instructions. `remu64-tui` keeps its per-instruction snapshot
//! machinery because time-travel debugging needs to jump to an arbitrary point;
//! this is a different artefact for a different job, and for that job a
//! snapshot per instruction is the wrong shape by three orders of magnitude.
//!
//! # Why there is no serialization dependency
//!
//! `remu64` has exactly three dependencies and that restraint is deliberate.
//! The writer and reader below are hand-written, in the same style as
//! `remu64-protocol`: one enum per record kind, explicit little-endian
//! integers, no derive crate. The format is small enough that a derive crate
//! would be more code than it saves, and — the actual argument — a format whose
//! encoding is generated is a format nobody has read. Every field here is
//! written by hand and read back by hand, and `tests/trace_delta_test.rs`
//! compares the result against the engine's own state field by field.

use crate::cpu::{CpuState, DescriptorTableRegister, FpuState, SegmentDescriptor};
use crate::engine::{Engine, EngineMode};
use crate::f80::F80;
use crate::hooks::HookManager;
use crate::memory::MemoryTrait;
use std::io::{Error, ErrorKind, Result as IoResult, Write};
use std::ops::ControlFlow;

/// First eight bytes of every trace file.
pub const MAGIC: [u8; 8] = *b"RMU64TRC";

/// Bumped whenever an existing field changes meaning or moves. A reader refuses
/// a version it does not know rather than parsing a different format's bytes
/// into the right-shaped struct.
pub const FORMAT_VERSION: u16 = 1;

const REC_INSTRUCTION: u8 = 1;
const REC_END: u8 = 2;

const MODE16: u8 = 0;
const MODE32: u8 = 1;
const MODE64: u8 = 2;

const DIR_READ: u8 = 0;
const DIR_WRITE: u8 = 1;

const W_GPR: u8 = 1;
const W_YMM: u8 = 2;
const W_MASK: u8 = 3;
const W_MXCSR: u8 = 4;
const W_RIP: u8 = 5;
const W_RFLAGS: u8 = 6;
const W_SEGMENT: u8 = 7;
const W_FPU: u8 = 8;
const W_GDTR: u8 = 9;
const W_IDTR: u8 = 10;
const W_LDTR: u8 = 11;
const W_CR0: u8 = 12;
const W_TSC: u8 = 13;

/// Which direction a memory access went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessDirection {
    /// A data read, reported with the bytes it produced
    /// ([`HookManager::on_mem_post_read`]).
    Read,
    /// A data write, reported with the bytes it stored
    /// ([`HookManager::on_mem_write`]).
    Write,
}

/// One data access, with its bytes.
///
/// The bytes are the point. See the module documentation for why an
/// address-and-width record would not support the consumer this exists for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryAccess {
    /// Which way the bytes went.
    pub direction: AccessDirection,
    /// The base of the access, never a fault address — the partial-satisfaction
    /// convention that governs [`EmulatorError::UnmappedMemory`]'s address does
    /// not apply here.
    ///
    /// A `Read` is recorded from `on_mem_post_read` and so is always one that
    /// succeeded. A `Write` is recorded from `on_mem_write`, which fires
    /// *before* the store, so the last write of a run that ended in
    /// `Err(PermissionDenied)` is in the trace and never reached memory.
    ///
    /// [`EmulatorError::UnmappedMemory`]: crate::EmulatorError::UnmappedMemory
    pub address: u64,
    /// The bytes read or written. `data.len()` is the access width; it is not
    /// stored separately.
    pub data: Vec<u8>,
}

/// One field of [`CpuState`] that changed, and its new value.
///
/// Every field of `CpuState` has an arm here. That is not completeness for its
/// own sake: [`Trace::replay`] applies these to the state the run started from
/// and the result must be **bit-equal** to the engine's own `context_save()`
/// afterwards, so a field with no arm would be a field the replay silently gets
/// wrong.
#[derive(Debug, Clone)]
pub enum StateWrite {
    /// `CpuState::regs[index]`.
    Gpr {
        /// Index into [`CpuState::regs`], which is the architecture's encoding
        /// order — `RAX`, `RCX`, `RDX`, `RBX`, `RSP`, `RBP`, `RSI`, `RDI`, then
        /// `R8`-`R15`. One index per *storage*: `EAX`, `AX`, `AL` and `AH` are
        /// all writes to index 0.
        index: u8,
        /// The **full 64 bits** afterwards, not the operand that was written.
        /// Deltas are taken by comparing whole [`CpuState`]s, so a 32-bit write
        /// appears here already zero-extended and an 8-bit one appears with the
        /// surviving high bytes — which is what makes [`Trace::replay`]
        /// bit-exact.
        value: u64,
    },
    /// `CpuState::ymm_regs[index]`, both halves.
    Ymm {
        /// 0-31. The engine holds 32 slots even though only 16 are reachable
        /// without AVX-512, which this crate refuses by feature.
        index: u8,
        /// `[low_128, high_128]`. An XMM write appears here as a full YMM
        /// value, because that is what it is: XMM *is* `ymm_regs[i][0]`, and
        /// whether the high half was zeroed or preserved — the VEX/SSE
        /// difference — is visible in the recorded value rather than implied.
        value: [u128; 2],
    },
    /// `CpuState::k_regs[index]`.
    Mask {
        /// 0-7, `K0` through `K7`.
        index: u8,
        /// All 64 bits of the mask register.
        value: u64,
    },
    /// `CpuState::mxcsr`, whole. The sticky exception flags in bits 0-5 mean an
    /// arithmetic instruction that raised one shows up here even when it wrote
    /// no other state.
    Mxcsr(u32),
    /// `CpuState::rip`.
    ///
    /// Present on nearly every instruction, since almost all of them advance
    /// it. It is recorded rather than derived so that [`Trace::replay`] does not
    /// have to re-decode anything to know where the run went.
    Rip(u64),
    /// The raw `RFLAGS` bits, not a `Flags` — a trace records what the register
    /// held, including any bit `Flags` does not name.
    Rflags(u64),
    /// `CpuState::segments`, indexed CS, DS, ES, FS, GS, SS.
    Segment {
        /// 0 = CS, 1 = DS, 2 = ES, 3 = FS, 4 = GS, 5 = SS — the order the
        /// struct declares, not the architectural selector encoding.
        index: u8,
        /// The whole descriptor. A guest can only move the selector (loading a
        /// segment register writes the selector and leaves the base alone), so
        /// a change to `base` in a trace came from the *host* — an
        /// [`Engine::set_gs_base`](crate::Engine::set_gs_base) between steps,
        /// say — and is worth noticing for that reason.
        value: SegmentDescriptor,
    },
    /// The whole x87 state, as one write.
    ///
    /// Deliberately not decomposed. A partial x87 diff would need to name the
    /// register stack, `top`, three control words and the instruction pointer
    /// separately, and every x87 instruction moves several of them at once, so
    /// the diff would rarely be smaller and the machinery would be four times
    /// the size. An `FpuState` is 96 bytes and appears only in traces that
    /// execute x87 at all.
    Fpu(FpuState),
    /// `CpuState::gdtr`. No guest instruction writes it — `SGDT` only reads —
    /// so an arm here can only record a host having set it between steps. It
    /// exists because [`Trace::replay`] must reproduce every field of
    /// [`CpuState`], not because the engine expects to emit it.
    Gdtr(DescriptorTableRegister),
    /// `CpuState::idtr`. Read-only to the guest, as
    /// [`Gdtr`](Self::Gdtr) is.
    Idtr(DescriptorTableRegister),
    /// `CpuState::ldtr`. Read-only to the guest: `SLDT` reads it and `LLDT` has
    /// no dispatch arm.
    Ldtr(u16),
    /// `CpuState::cr0`. Read-only to the guest: `SMSW` reads it and the
    /// instructions that write CR0 are CPL-0 and unimplemented.
    Cr0(u64),
    /// `CpuState::tsc`, which advances by
    /// [`TSC_TICKS_PER_READ`](crate::cpu::TSC_TICKS_PER_READ) on every
    /// `RDTSC`/`RDTSCP`. Unlike the four above, this one *does* appear in
    /// ordinary traces — it is how a replay stays bit-equal through a guest
    /// that reads the clock.
    Tsc(u64),
}

impl PartialEq for StateWrite {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (StateWrite::Gpr { index: a, value: x }, StateWrite::Gpr { index: b, value: y }) => {
                a == b && x == y
            }
            (StateWrite::Ymm { index: a, value: x }, StateWrite::Ymm { index: b, value: y }) => {
                a == b && x == y
            }
            (StateWrite::Mask { index: a, value: x }, StateWrite::Mask { index: b, value: y }) => {
                a == b && x == y
            }
            (StateWrite::Mxcsr(a), StateWrite::Mxcsr(b)) => a == b,
            (StateWrite::Rip(a), StateWrite::Rip(b)) => a == b,
            (StateWrite::Rflags(a), StateWrite::Rflags(b)) => a == b,
            (
                StateWrite::Segment { index: a, value: x },
                StateWrite::Segment { index: b, value: y },
            ) => a == b && segments_equal(x, y),
            (StateWrite::Fpu(a), StateWrite::Fpu(b)) => fpu_equal(a, b),
            (StateWrite::Gdtr(a), StateWrite::Gdtr(b)) => dtr_equal(a, b),
            (StateWrite::Idtr(a), StateWrite::Idtr(b)) => dtr_equal(a, b),
            (StateWrite::Ldtr(a), StateWrite::Ldtr(b)) => a == b,
            (StateWrite::Cr0(a), StateWrite::Cr0(b)) => a == b,
            (StateWrite::Tsc(a), StateWrite::Tsc(b)) => a == b,
            _ => false,
        }
    }
}

/// `SegmentDescriptor`, `DescriptorTableRegister` and `FpuState` do not derive
/// `PartialEq` in `cpu.rs`, and this module does not add it to them: whether
/// two CPU states are "equal" is a question with more than one answer in an
/// emulator, and forcing one on those types from here would be a decision made
/// in the wrong file. These three helpers are this module's answer for its own
/// purposes — plain field equality — and nothing else depends on them.
fn segments_equal(a: &SegmentDescriptor, b: &SegmentDescriptor) -> bool {
    a.selector == b.selector
        && a.base == b.base
        && a.limit == b.limit
        && a.attributes == b.attributes
}

fn dtr_equal(a: &DescriptorTableRegister, b: &DescriptorTableRegister) -> bool {
    a.base == b.base && a.limit == b.limit
}

fn fpu_equal(a: &FpuState, b: &FpuState) -> bool {
    a.st_regs == b.st_regs
        && a.top == b.top
        && a.control_word == b.control_word
        && a.status_word == b.status_word
        && a.tag_word == b.tag_word
        && a.last_instruction_pointer == b.last_instruction_pointer
}

/// Everything one instruction did.
#[derive(Debug, Clone, PartialEq)]
pub struct InstructionDelta {
    /// Ordinal within the run, starting at zero.
    pub index: u64,
    /// The address the instruction was fetched from — `RIP` *before* it ran.
    pub rip: u64,
    /// Its encoded length in bytes. See the module docs for why the bytes
    /// themselves are not here.
    pub length: u8,
    /// The `CpuState` fields this instruction changed, and what to.
    pub writes: Vec<StateWrite>,
    /// Its data accesses, in the order the engine performed them.
    pub accesses: Vec<MemoryAccess>,
}

/// A whole run: where the state started, and what every instruction did to it.
#[derive(Debug, Clone)]
pub struct Trace {
    /// The mode the engine was decoding in, which is what tells a consumer how
    /// wide the addresses in `rip` are.
    pub mode: EngineMode,
    /// The state at the first instruction. A delta stream is meaningless
    /// without the base it is a delta from, so this is the one full snapshot in
    /// the file.
    pub initial: CpuState,
    /// One entry per instruction the recorder was shown, in execution order.
    ///
    /// Entry *n* is closed at `on_code` for instruction *n+1*, so the last one
    /// exists only because [`DeltaRecorder::finish`] closes it against the state
    /// the run ended in. That is what makes a faulting instruction appear here
    /// like any other, holding whatever part of its effect had landed before the
    /// access failed — a mid-instruction fault does not roll anything back.
    pub deltas: Vec<InstructionDelta>,
    /// Data accesses the recorder saw with no instruction to attribute them to.
    ///
    /// This should be zero for every run: the engine reports data accesses from
    /// inside an instruction, and `on_code` for that instruction has already
    /// run. It is recorded and serialized anyway rather than dropped, because a
    /// recorder that silently discarded an access it could not place would be
    /// exactly the failure this format exists to make impossible. A consumer
    /// that reads a trace with a non-zero count here is holding an incomplete
    /// record and should say so.
    pub unattributed_accesses: u64,
}

impl Trace {
    /// Total data accesses across every instruction. A floor on this is how a
    /// test says "a program that touched memory produced a trace that contains
    /// those accesses" — a recorder that emitted none would round-trip
    /// perfectly, because nothing would round-trip.
    pub fn access_count(&self) -> usize {
        self.deltas.iter().map(|d| d.accesses.len()).sum()
    }

    /// Accesses in one direction.
    pub fn accesses_in(&self, direction: AccessDirection) -> impl Iterator<Item = &MemoryAccess> {
        self.deltas
            .iter()
            .flat_map(|d| d.accesses.iter())
            .filter(move |a| a.direction == direction)
    }

    /// Apply the recorded deltas to [`Trace::initial`] and hand back the state
    /// they add up to.
    ///
    /// This is what makes the record checkable rather than merely plausible:
    /// the result must be bit-equal to the engine's own `context_save()` at the
    /// end of the run.
    pub fn replay(&self) -> CpuState {
        let mut state = self.initial.clone();
        for delta in &self.deltas {
            apply_writes(&mut state, &delta.writes);
        }
        state
    }

    /// Visit CPU states in execution order without replaying earlier deltas twice.
    ///
    /// Boundary zero is the initial state. Boundary `i + 1` is the state after
    /// applying `deltas[i]`; the last boundary equals [`Self::replay`]. An empty
    /// trace visits just the initial state. A repeated RIP or an instruction
    /// with no register writes still has its own boundary.
    ///
    /// Return [`ControlFlow::Break`] to stop with a value before applying the
    /// next delta. The callback borrows the current state: copy only the fields
    /// you need, or clone the state if you want to keep a snapshot. The scan
    /// uses at most one working copy of the CPU and does not modify the trace.
    ///
    /// ```
    /// use remu64::trace::Trace;
    /// use std::ops::ControlFlow;
    ///
    /// fn first_at(trace: &Trace, rip: u64) -> Option<usize> {
    ///     trace.visit_states(|i, cpu| {
    ///         if cpu.rip == rip { ControlFlow::Break(i) } else { ControlFlow::Continue(()) }
    ///     }).break_value()
    /// }
    /// ```
    pub fn visit_states<B>(
        &self,
        mut visit: impl FnMut(usize, &CpuState) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        visit(0, &self.initial)?;
        if !self.deltas.is_empty() {
            let mut state = self.initial.clone();
            for (i, delta) in self.deltas.iter().enumerate() {
                apply_writes(&mut state, &delta.writes);
                visit(i + 1, &state)?;
            }
        }
        ControlFlow::Continue(())
    }

    /// The state as of just *before* instruction `index` ran, reconstructed
    /// from the base state and the deltas ahead of it.
    ///
    /// `index == deltas.len()` yields the final state, which is what
    /// [`Trace::replay`] returns. Use [`Self::visit_states`] to scan multiple
    /// consecutive boundaries in one pass.
    pub fn state_before(&self, index: usize) -> CpuState {
        let mut state = self.initial.clone();
        for delta in self.deltas.iter().take(index) {
            apply_writes(&mut state, &delta.writes);
        }
        state
    }
}

fn apply_writes(state: &mut CpuState, writes: &[StateWrite]) {
    for write in writes {
        match write {
            StateWrite::Gpr { index, value } => state.regs[*index as usize] = *value,
            StateWrite::Ymm { index, value } => state.ymm_regs[*index as usize] = *value,
            StateWrite::Mask { index, value } => state.k_regs[*index as usize] = *value,
            StateWrite::Mxcsr(v) => state.mxcsr = *v,
            StateWrite::Rip(v) => state.rip = *v,
            StateWrite::Rflags(v) => state.rflags = crate::cpu::Flags::from_bits_retain(*v),
            StateWrite::Segment { index, value } => {
                *segment_mut(state, *index) = *value;
            }
            StateWrite::Fpu(v) => state.fpu = v.clone(),
            StateWrite::Gdtr(v) => state.gdtr = *v,
            StateWrite::Idtr(v) => state.idtr = *v,
            StateWrite::Ldtr(v) => state.ldtr = *v,
            StateWrite::Cr0(v) => state.cr0 = *v,
            StateWrite::Tsc(v) => state.tsc = *v,
        }
    }
}

/// CS, DS, ES, FS, GS, SS — the order [`StateWrite::Segment`]'s index means.
fn segment_ref(state: &CpuState, index: u8) -> &SegmentDescriptor {
    match index {
        0 => &state.segments.cs,
        1 => &state.segments.ds,
        2 => &state.segments.es,
        3 => &state.segments.fs,
        4 => &state.segments.gs,
        _ => &state.segments.ss,
    }
}

fn segment_mut(state: &mut CpuState, index: u8) -> &mut SegmentDescriptor {
    match index {
        0 => &mut state.segments.cs,
        1 => &mut state.segments.ds,
        2 => &mut state.segments.es,
        3 => &mut state.segments.fs,
        4 => &mut state.segments.gs,
        _ => &mut state.segments.ss,
    }
}

/// Every field of `CpuState` that differs between `prev` and `now`, as writes
/// that turn the first into the second.
///
/// The order is fixed and the arms are exhaustive over `CpuState`'s fields; a
/// field added to `CpuState` without an arm here is a field [`Trace::replay`]
/// would silently leave at its old value, which is what
/// `tests/trace_delta_test.rs`'s field-by-field comparison exists to catch.
pub fn diff(prev: &CpuState, now: &CpuState) -> Vec<StateWrite> {
    let mut out = Vec::new();

    for i in 0..16 {
        if prev.regs[i] != now.regs[i] {
            out.push(StateWrite::Gpr {
                index: i as u8,
                value: now.regs[i],
            });
        }
    }
    for i in 0..32 {
        if prev.ymm_regs[i] != now.ymm_regs[i] {
            out.push(StateWrite::Ymm {
                index: i as u8,
                value: now.ymm_regs[i],
            });
        }
    }
    for i in 0..8 {
        if prev.k_regs[i] != now.k_regs[i] {
            out.push(StateWrite::Mask {
                index: i as u8,
                value: now.k_regs[i],
            });
        }
    }
    if prev.mxcsr != now.mxcsr {
        out.push(StateWrite::Mxcsr(now.mxcsr));
    }
    if prev.rip != now.rip {
        out.push(StateWrite::Rip(now.rip));
    }
    if prev.rflags.bits() != now.rflags.bits() {
        out.push(StateWrite::Rflags(now.rflags.bits()));
    }
    for i in 0..6u8 {
        let (a, b) = (segment_ref(prev, i), segment_ref(now, i));
        if !segments_equal(a, b) {
            out.push(StateWrite::Segment {
                index: i,
                value: *b,
            });
        }
    }
    if !fpu_equal(&prev.fpu, &now.fpu) {
        out.push(StateWrite::Fpu(now.fpu.clone()));
    }
    if !dtr_equal(&prev.gdtr, &now.gdtr) {
        out.push(StateWrite::Gdtr(now.gdtr));
    }
    if !dtr_equal(&prev.idtr, &now.idtr) {
        out.push(StateWrite::Idtr(now.idtr));
    }
    if prev.ldtr != now.ldtr {
        out.push(StateWrite::Ldtr(now.ldtr));
    }
    if prev.cr0 != now.cr0 {
        out.push(StateWrite::Cr0(now.cr0));
    }
    if prev.tsc != now.tsc {
        out.push(StateWrite::Tsc(now.tsc));
    }

    out
}

// ---------------------------------------------------------------------------
// The recorder
// ---------------------------------------------------------------------------

struct Pending {
    index: u64,
    rip: u64,
    length: u8,
    accesses: Vec<MemoryAccess>,
}

/// A [`HookManager`] that records a [`Trace`].
///
/// It steers nothing — every hook returns the default outcome — so installing
/// it cannot change what the run does. Bounding a run is the caller's job,
/// through `emu_start`'s `count` or a hook of their own; a recorder that also
/// held a stopping policy would be two things.
///
/// The state for instruction *n*'s delta is sampled at `on_code` for
/// instruction *n+1*, which is the moment the engine has finished *n* and not
/// started *n+1* — `Engine::step_inner` advances `RIP` only after `on_code`
/// returns. [`DeltaRecorder::finish`] closes the last instruction against the
/// state the run actually ended in.
pub struct DeltaRecorder {
    mode: Option<EngineMode>,
    initial: Option<CpuState>,
    prev: Option<CpuState>,
    pending: Option<Pending>,
    deltas: Vec<InstructionDelta>,
    unattributed: u64,
    next_index: u64,
}

impl Default for DeltaRecorder {
    fn default() -> Self {
        Self::new()
    }
}

impl DeltaRecorder {
    /// An empty recorder, holding no state until the first `on_code`.
    ///
    /// It does not know the engine's mode or starting state yet: both are taken
    /// from the first instruction it is shown, which is why a recorder installed
    /// after a run has already started records a trace whose `initial` is not
    /// the run's beginning.
    pub fn new() -> Self {
        Self {
            mode: None,
            initial: None,
            prev: None,
            pending: None,
            deltas: Vec::new(),
            unattributed: 0,
            next_index: 0,
        }
    }

    /// How many instructions have been closed so far. The one in flight is not
    /// counted, because its delta is not known yet.
    pub fn recorded(&self) -> usize {
        self.deltas.len()
    }

    /// Finish against the engine that ran with this recorder. Prefer this when
    /// the run can stop or fault before its first instruction: even an empty
    /// trace then carries the correct decoding mode as well as the final CPU
    /// snapshot. No instruction or access is synthesized.
    pub fn finish_for_engine<M: MemoryTrait<PS>, const PS: u64>(
        mut self,
        engine: &Engine<M, PS>,
    ) -> Trace {
        self.mode.get_or_insert(engine.mode());
        self.finish(&engine.cpu)
    }

    /// Close the run against the state it ended in and hand back the trace.
    ///
    /// A CPU snapshot alone does not identify the decoding mode. For backward
    /// compatibility an empty recorder finished this way uses `Mode64`. Use
    /// [`Self::finish_for_engine`] if an empty trace must identify its mode.
    ///
    /// `final_state` is the engine's `context_save()` after the run returned.
    /// It has to be passed in rather than taken from a stored engine reference
    /// because a recorder borrows the engine only for the duration of a hook.
    pub fn finish(mut self, final_state: &CpuState) -> Trace {
        self.close_pending(final_state);
        Trace {
            // Only the snapshot-only API can lack a mode here.
            mode: self.mode.unwrap_or(EngineMode::Mode64),
            initial: self.initial.unwrap_or_else(|| final_state.clone()),
            deltas: self.deltas,
            unattributed_accesses: self.unattributed,
        }
    }

    fn close_pending(&mut self, now: &CpuState) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let prev = self.prev.as_ref().expect("prev is set with pending");
        self.deltas.push(InstructionDelta {
            index: pending.index,
            rip: pending.rip,
            length: pending.length,
            writes: diff(prev, now),
            accesses: pending.accesses,
        });
    }

    fn push_access(&mut self, direction: AccessDirection, address: u64, data: &[u8]) {
        match self.pending.as_mut() {
            Some(pending) => pending.accesses.push(MemoryAccess {
                direction,
                address,
                data: data.to_vec(),
            }),
            None => self.unattributed += 1,
        }
    }
}

impl<M: MemoryTrait<PS>, const PS: u64> HookManager<M, PS> for DeltaRecorder {
    fn on_code(
        &mut self,
        engine: &mut Engine<M, PS>,
        address: u64,
        size: usize,
    ) -> crate::Result<crate::HookAction> {
        self.close_pending(&engine.cpu);

        if self.initial.is_none() {
            self.initial = Some(engine.cpu.clone());
            self.mode = Some(engine.mode());
        }
        self.prev = Some(engine.cpu.clone());

        let index = self.next_index;
        self.next_index += 1;
        self.pending = Some(Pending {
            index,
            rip: address,
            // An instruction is at most 15 bytes, so this cannot truncate.
            length: size.min(u8::MAX as usize) as u8,
            accesses: Vec::new(),
        });

        Ok(crate::HookAction::Continue)
    }

    fn on_mem_post_read(
        &mut self,
        _engine: &mut Engine<M, PS>,
        address: u64,
        data: &[u8],
    ) -> crate::Result<()> {
        self.push_access(AccessDirection::Read, address, data);
        Ok(())
    }

    fn on_mem_write(
        &mut self,
        _engine: &mut Engine<M, PS>,
        address: u64,
        data: &[u8],
    ) -> crate::Result<()> {
        self.push_access(AccessDirection::Write, address, data);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The wire format
// ---------------------------------------------------------------------------

fn put_u8<W: Write + ?Sized>(buf: &mut W, v: u8) -> IoResult<()> {
    buf.write_all(&v.to_le_bytes())
}

fn put_u16<W: Write + ?Sized>(buf: &mut W, v: u16) -> IoResult<()> {
    buf.write_all(&v.to_le_bytes())
}

fn put_u32<W: Write + ?Sized>(buf: &mut W, v: u32) -> IoResult<()> {
    buf.write_all(&v.to_le_bytes())
}

fn put_u64<W: Write + ?Sized>(buf: &mut W, v: u64) -> IoResult<()> {
    buf.write_all(&v.to_le_bytes())
}

fn put_u128<W: Write + ?Sized>(buf: &mut W, v: u128) -> IoResult<()> {
    buf.write_all(&v.to_le_bytes())
}

fn put_f80<W: Write + ?Sized>(buf: &mut W, v: F80) -> IoResult<()> {
    put_u64(buf, v.significand)?;
    put_u16(buf, v.sign_exponent)?;
    Ok(())
}

fn put_segment<W: Write + ?Sized>(buf: &mut W, v: &SegmentDescriptor) -> IoResult<()> {
    put_u16(buf, v.selector)?;
    put_u64(buf, v.base)?;
    put_u32(buf, v.limit)?;
    put_u16(buf, v.attributes)?;
    Ok(())
}

fn put_dtr<W: Write + ?Sized>(buf: &mut W, v: &DescriptorTableRegister) -> IoResult<()> {
    put_u64(buf, v.base)?;
    put_u16(buf, v.limit)?;
    Ok(())
}

fn put_fpu<W: Write + ?Sized>(buf: &mut W, v: &FpuState) -> IoResult<()> {
    for reg in &v.st_regs {
        put_f80(buf, *reg)?;
    }
    put_u8(buf, v.top)?;
    put_u16(buf, v.control_word)?;
    put_u16(buf, v.status_word)?;
    put_u16(buf, v.tag_word)?;
    put_u64(buf, v.last_instruction_pointer)?;
    Ok(())
}

fn put_cpu_state<W: Write + ?Sized>(buf: &mut W, s: &CpuState) -> IoResult<()> {
    for r in &s.regs {
        put_u64(buf, *r)?;
    }
    for y in &s.ymm_regs {
        put_u128(buf, y[0])?;
        put_u128(buf, y[1])?;
    }
    for k in &s.k_regs {
        put_u64(buf, *k)?;
    }
    put_u32(buf, s.mxcsr)?;
    put_u64(buf, s.rip)?;
    put_u64(buf, s.rflags.bits())?;
    for i in 0..6u8 {
        put_segment(buf, segment_ref(s, i))?;
    }
    put_fpu(buf, &s.fpu)?;
    put_dtr(buf, &s.gdtr)?;
    put_dtr(buf, &s.idtr)?;
    put_u16(buf, s.ldtr)?;
    put_u64(buf, s.cr0)?;
    put_u64(buf, s.tsc)?;
    Ok(())
}

/// A bounds-checked cursor. Every `take` that runs off the end is a truncated
/// file, and says so.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

fn truncated(what: &str) -> Error {
    Error::new(
        ErrorKind::UnexpectedEof,
        format!("trace truncated while reading {what}"),
    )
}

fn invalid(msg: String) -> Error {
    Error::new(ErrorKind::InvalidData, msg)
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize, what: &str) -> IoResult<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| truncated(what))?;
        if end > self.data.len() {
            return Err(truncated(what));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self, what: &str) -> IoResult<u8> {
        Ok(self.take(1, what)?[0])
    }

    fn u16(&mut self, what: &str) -> IoResult<u16> {
        let b = self.take(2, what)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, what: &str) -> IoResult<u32> {
        let b = self.take(4, what)?;
        Ok(u32::from_le_bytes(b.try_into().expect("4 bytes")))
    }

    fn u64(&mut self, what: &str) -> IoResult<u64> {
        let b = self.take(8, what)?;
        Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    fn u128(&mut self, what: &str) -> IoResult<u128> {
        let b = self.take(16, what)?;
        Ok(u128::from_le_bytes(b.try_into().expect("16 bytes")))
    }

    fn f80(&mut self, what: &str) -> IoResult<F80> {
        let significand = self.u64(what)?;
        let sign_exponent = self.u16(what)?;
        Ok(F80 {
            significand,
            sign_exponent,
        })
    }

    fn segment(&mut self, what: &str) -> IoResult<SegmentDescriptor> {
        Ok(SegmentDescriptor {
            selector: self.u16(what)?,
            base: self.u64(what)?,
            limit: self.u32(what)?,
            attributes: self.u16(what)?,
        })
    }

    fn dtr(&mut self, what: &str) -> IoResult<DescriptorTableRegister> {
        Ok(DescriptorTableRegister {
            base: self.u64(what)?,
            limit: self.u16(what)?,
        })
    }

    fn fpu(&mut self, what: &str) -> IoResult<FpuState> {
        let mut st_regs = [F80::ZERO; 8];
        for reg in &mut st_regs {
            *reg = self.f80(what)?;
        }
        let fpu = FpuState {
            st_regs,
            top: self.u8(what)?,
            control_word: self.u16(what)?,
            status_word: self.u16(what)?,
            tag_word: self.u16(what)?,
            last_instruction_pointer: self.u64(what)?,
        };
        if fpu.top >= 8 {
            return Err(invalid(format!(
                "x87 TOP {} is outside 0..=7 while reading {what}",
                fpu.top
            )));
        }
        Ok(fpu)
    }

    fn cpu_state(&mut self) -> IoResult<CpuState> {
        let what = "cpu state";
        let mut state = CpuState::new();
        for r in &mut state.regs {
            *r = self.u64(what)?;
        }
        for y in &mut state.ymm_regs {
            y[0] = self.u128(what)?;
            y[1] = self.u128(what)?;
        }
        for k in &mut state.k_regs {
            *k = self.u64(what)?;
        }
        state.mxcsr = self.u32(what)?;
        state.rip = self.u64(what)?;
        state.rflags = crate::cpu::Flags::from_bits_retain(self.u64(what)?);
        state.segments.cs = self.segment(what)?;
        state.segments.ds = self.segment(what)?;
        state.segments.es = self.segment(what)?;
        state.segments.fs = self.segment(what)?;
        state.segments.gs = self.segment(what)?;
        state.segments.ss = self.segment(what)?;
        state.fpu = self.fpu(what)?;
        state.gdtr = self.dtr(what)?;
        state.idtr = self.dtr(what)?;
        state.ldtr = self.u16(what)?;
        state.cr0 = self.u64(what)?;
        state.tsc = self.u64(what)?;
        Ok(state)
    }
}

impl Trace {
    /// Serialize the whole trace.
    ///
    /// Returns `Err` rather than truncating when a single memory access is
    /// wider than the 16-bit length this format gives it. Nothing the engine
    /// produces is — the widest data access is 32 bytes — but a silent
    /// truncation is exactly the class of bug an unread format hides, so it is
    /// an error and not a `min`.
    pub fn to_bytes(&self) -> IoResult<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write_to(&mut bytes)?;
        Ok(bytes)
    }

    /// Write the same wire format as [`Self::to_bytes`] directly to a sink,
    /// without allocating a second buffer proportional to the trace size.
    /// The trace itself remains in memory. Short writes are retried; a sink
    /// or encoding error may leave a prefix in the destination. The caller
    /// owns flushing (and atomic file replacement if needed).
    ///
    /// For a file, buffer the small metadata fields:
    ///
    /// ```
    /// use std::{fs::File, io::{self, BufWriter, Write}};
    /// use remu64::trace::Trace;
    ///
    /// fn export(trace: &Trace, file: File) -> io::Result<()> {
    ///     let mut out = BufWriter::new(file);
    ///     trace.write_to(&mut out)?;
    ///     out.flush()
    /// }
    /// ```
    pub fn write_to<W: Write + ?Sized>(&self, buf: &mut W) -> IoResult<()> {
        buf.write_all(&MAGIC)?;
        put_u16(buf, FORMAT_VERSION)?;
        put_u8(
            buf,
            match self.mode {
                EngineMode::Mode16 => MODE16,
                EngineMode::Mode32 => MODE32,
                EngineMode::Mode64 => MODE64,
            },
        )?;
        put_u8(buf, 0)?; // reserved, so the header is 12 bytes
        put_u64(buf, self.unattributed_accesses)?;
        put_cpu_state(buf, &self.initial)?;

        for delta in &self.deltas {
            put_u8(buf, REC_INSTRUCTION)?;
            put_u64(buf, delta.index)?;
            put_u64(buf, delta.rip)?;
            put_u8(buf, delta.length)?;

            put_u32(
                buf,
                u32::try_from(delta.writes.len())
                    .map_err(|_| invalid("too many state writes in one instruction".into()))?,
            )?;
            for write in &delta.writes {
                match write {
                    StateWrite::Gpr { index, value } => {
                        put_u8(buf, W_GPR)?;
                        put_u8(buf, *index)?;
                        put_u64(buf, *value)?;
                    }
                    StateWrite::Ymm { index, value } => {
                        put_u8(buf, W_YMM)?;
                        put_u8(buf, *index)?;
                        put_u128(buf, value[0])?;
                        put_u128(buf, value[1])?;
                    }
                    StateWrite::Mask { index, value } => {
                        put_u8(buf, W_MASK)?;
                        put_u8(buf, *index)?;
                        put_u64(buf, *value)?;
                    }
                    StateWrite::Mxcsr(v) => {
                        put_u8(buf, W_MXCSR)?;
                        put_u32(buf, *v)?;
                    }
                    StateWrite::Rip(v) => {
                        put_u8(buf, W_RIP)?;
                        put_u64(buf, *v)?;
                    }
                    StateWrite::Rflags(v) => {
                        put_u8(buf, W_RFLAGS)?;
                        put_u64(buf, *v)?;
                    }
                    StateWrite::Segment { index, value } => {
                        put_u8(buf, W_SEGMENT)?;
                        put_u8(buf, *index)?;
                        put_segment(buf, value)?;
                    }
                    StateWrite::Fpu(v) => {
                        put_u8(buf, W_FPU)?;
                        put_fpu(buf, v)?;
                    }
                    StateWrite::Gdtr(v) => {
                        put_u8(buf, W_GDTR)?;
                        put_dtr(buf, v)?;
                    }
                    StateWrite::Idtr(v) => {
                        put_u8(buf, W_IDTR)?;
                        put_dtr(buf, v)?;
                    }
                    StateWrite::Ldtr(v) => {
                        put_u8(buf, W_LDTR)?;
                        put_u16(buf, *v)?;
                    }
                    StateWrite::Cr0(v) => {
                        put_u8(buf, W_CR0)?;
                        put_u64(buf, *v)?;
                    }
                    StateWrite::Tsc(v) => {
                        put_u8(buf, W_TSC)?;
                        put_u64(buf, *v)?;
                    }
                }
            }

            put_u32(
                buf,
                u32::try_from(delta.accesses.len())
                    .map_err(|_| invalid("too many memory accesses in one instruction".into()))?,
            )?;
            for access in &delta.accesses {
                put_u8(
                    buf,
                    match access.direction {
                        AccessDirection::Read => DIR_READ,
                        AccessDirection::Write => DIR_WRITE,
                    },
                )?;
                put_u64(buf, access.address)?;
                let len = u16::try_from(access.data.len()).map_err(|_| {
                    invalid(format!(
                        "memory access of {} bytes at 0x{:x} does not fit this format's 16-bit length",
                        access.data.len(),
                        access.address
                    ))
                })?;
                put_u16(buf, len)?;
                buf.write_all(&access.data)?;
            }
        }

        // The trailer, and it is load-bearing: without it a file cut short
        // after a whole record parses cleanly and reports fewer instructions
        // than the run had, which is the failure mode of every export nobody
        // reads back.
        put_u8(buf, REC_END)?;
        put_u64(buf, self.deltas.len() as u64)?;
        Ok(())
    }

    /// Parse a trace written by [`Trace::to_bytes`].
    ///
    /// Refuses a wrong magic, an unknown version, an unknown record or field
    /// tag, a short read anywhere, and a trailer whose instruction count does
    /// not match the records that preceded it. Instruction ordinals must be
    /// consecutive from zero and encoded lengths must be 1–15 bytes. Repeated
    /// instruction addresses (loops and restarted instructions) are valid.
    pub fn from_bytes(data: &[u8]) -> IoResult<Trace> {
        let mut r = Reader::new(data);

        let magic = r.take(8, "magic")?;
        if magic != MAGIC {
            return Err(invalid(format!(
                "not a remu64 trace: magic {magic:02x?} != {MAGIC:02x?}"
            )));
        }
        let version = r.u16("version")?;
        if version != FORMAT_VERSION {
            return Err(invalid(format!(
                "trace format version {version}, this build reads {FORMAT_VERSION}"
            )));
        }
        let mode = match r.u8("mode")? {
            MODE16 => EngineMode::Mode16,
            MODE32 => EngineMode::Mode32,
            MODE64 => EngineMode::Mode64,
            other => return Err(invalid(format!("unknown engine mode {other}"))),
        };
        let _reserved = r.u8("reserved")?;
        let unattributed_accesses = r.u64("unattributed access count")?;
        let initial = r.cpu_state()?;

        let mut deltas = Vec::new();
        let declared = loop {
            match r.u8("record tag")? {
                REC_END => break r.u64("trailer instruction count")?,
                REC_INSTRUCTION => {}
                other => return Err(invalid(format!("unknown record tag {other}"))),
            }

            let index = r.u64("instruction index")?;
            let rip = r.u64("instruction rip")?;
            let length = r.u8("instruction length")?;
            if index != deltas.len() as u64 {
                return Err(invalid(format!(
                    "instruction ordinal {index}, expected {}",
                    deltas.len()
                )));
            }
            if !(1..=15).contains(&length) {
                return Err(invalid(format!("invalid x86 instruction length {length}")));
            }

            let write_count = r.u32("write count")? as usize;
            let mut writes = Vec::with_capacity(write_count.min(1024));
            for _ in 0..write_count {
                let what = "state write";
                let write = match r.u8("write tag")? {
                    W_GPR => StateWrite::Gpr {
                        index: r.u8(what)?,
                        value: r.u64(what)?,
                    },
                    W_YMM => StateWrite::Ymm {
                        index: r.u8(what)?,
                        value: [r.u128(what)?, r.u128(what)?],
                    },
                    W_MASK => StateWrite::Mask {
                        index: r.u8(what)?,
                        value: r.u64(what)?,
                    },
                    W_MXCSR => StateWrite::Mxcsr(r.u32(what)?),
                    W_RIP => StateWrite::Rip(r.u64(what)?),
                    W_RFLAGS => StateWrite::Rflags(r.u64(what)?),
                    W_SEGMENT => StateWrite::Segment {
                        index: r.u8(what)?,
                        value: r.segment(what)?,
                    },
                    W_FPU => StateWrite::Fpu(r.fpu(what)?),
                    W_GDTR => StateWrite::Gdtr(r.dtr(what)?),
                    W_IDTR => StateWrite::Idtr(r.dtr(what)?),
                    W_LDTR => StateWrite::Ldtr(r.u16(what)?),
                    W_CR0 => StateWrite::Cr0(r.u64(what)?),
                    W_TSC => StateWrite::Tsc(r.u64(what)?),
                    other => return Err(invalid(format!("unknown state-write tag {other}"))),
                };
                writes.push(write);
            }

            let access_count = r.u32("access count")? as usize;
            let mut accesses = Vec::with_capacity(access_count.min(1024));
            for _ in 0..access_count {
                let direction = match r.u8("access direction")? {
                    DIR_READ => AccessDirection::Read,
                    DIR_WRITE => AccessDirection::Write,
                    other => return Err(invalid(format!("unknown access direction {other}"))),
                };
                let address = r.u64("access address")?;
                let len = r.u16("access length")? as usize;
                let data = r.take(len, "access data")?.to_vec();
                accesses.push(MemoryAccess {
                    direction,
                    address,
                    data,
                });
            }

            deltas.push(InstructionDelta {
                index,
                rip,
                length,
                writes,
                accesses,
            });
        };

        if declared != deltas.len() as u64 {
            return Err(invalid(format!(
                "trailer claims {declared} instructions, {} records present",
                deltas.len()
            )));
        }

        let trace = Trace {
            mode,
            initial,
            deltas,
            unattributed_accesses,
        };
        trace.validate()?;
        Ok(trace)
    }

    /// Refuse a parsed trace whose indices could not have come from this
    /// engine, so [`Trace::replay`] cannot be made to index out of range by a
    /// file that did not come from [`Trace::to_bytes`].
    fn validate(&self) -> IoResult<()> {
        for delta in &self.deltas {
            for write in &delta.writes {
                let (index, limit, what) = match write {
                    StateWrite::Gpr { index, .. } => (*index, 16u8, "gpr"),
                    StateWrite::Mask { index, .. } => (*index, 8, "mask"),
                    StateWrite::Ymm { index, .. } => (*index, 32, "ymm"),
                    StateWrite::Segment { index, .. } => (*index, 6, "segment"),
                    _ => continue,
                };
                if index >= limit {
                    return Err(invalid(format!(
                        "{what} index {index} is past this engine's {limit}"
                    )));
                }
            }
        }
        Ok(())
    }
}
