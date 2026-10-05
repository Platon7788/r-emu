//! What one function's code says about the object it is handed, read by a
//! small forward data flow over the instructions its own flow reaches
//! ([`flow_from`]): which vftable heads it stores **through its incoming
//! `this`** (review finding 2: a `lea` or a `mov` of a head that no store
//! writes, or a store through another pointer, is not one), and whether it
//! is a **deleting destructor** (a test of the low bit of its flags argument
//! guarding a call; task K2, ruling R2).
//!
//! # What is tracked
//!
//! A value is tracked in a register (by its full register) or in a stack
//! slot (by its offset from the stack pointer at the entry, through `rsp`
//! or a frame pointer set by `mov rbp, rsp`). The values are the incoming
//! `this` (x64 `rcx`, x86 `ecx`) plus a constant, the flags argument (x64
//! `rdx`, x86 the first stack argument `[esp+4]`), its low bit (`and r, 1`)
//! and a vftable head (x64 `lea r, [rip+head]`, x86 `mov r, head`). A plain
//! copy (`mov`, `push`/`pop`, a spill and its reload) carries a value; any
//! other write to a location forgets it; a call forgets the registers the
//! callee may change (and, on x86, the stack pointer, which a callee that
//! pops its arguments moves).
//!
//! The instructions are visited in address order. A branch carries its
//! state to its target, and where paths meet only what they agree on is
//! kept; code reached only by a backward branch starts knowing nothing.
//! What this cannot follow it does not claim: an unproven store is no
//! store through `this`, and an unproven test is no deleting destructor.
//!
//! # The shapes MSVC emits (read from the witness's builds, task K2)
//!
//! - Deleting destructors: x64 `/O1` `/O2` `test dl, 1` or a copy
//!   (`mov edi, edx` … `test dil, 1`; `mov esi, edx; and esi, 1` …
//!   `test esi, esi` in a vector deleting destructor); x64 `/Od` a spill
//!   `mov [rsp+10h], edx` reloaded after `sub rsp, 28h` as `[rsp+38h]`, then
//!   `and eax, 1; test eax, eax`; x86 `/O1` `/O2` `test byte ptr [esp+4], 1`
//!   or `mov edi, [ebp+8]; and edi, 1` … `test edi, edi`; x86 `/Od`
//!   `mov eax, [ebp+8]; and eax, 1; je`.
//! - Stores through `this`: x64 `lea rax, [head]; mov [rcx], rax` (or
//!   through `rbx` after `mov rbx, rcx`); x64 `/Od` the spill
//!   `mov [rsp+8], rcx` reloaded as `[rsp+30h]`; x86 `mov dword ptr
//!   [esi], head` after `mov esi, ecx`, and `/Od` `mov [ebp-4], ecx`
//!   reloaded.

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use remu64::memory::MemoryTrait;

use super::Prepared;
use super::prepare::{Budget, FLOW_WINDOW, flow_from, read_up_to};

/// How many instructions after the conditional branch a test guards the
/// call it guards may be: the deleting destructor's `je` skips the size
/// argument's load, the pointer's, and the call to `operator delete`.
const GUARD_WINDOW: usize = 12;
/// The most stack slots one state keeps: past it the oldest is forgotten.
const MAX_SLOTS: usize = 64;

/// What [`facts_of`] reads from one function.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FnFacts {
    /// The heads it stores through its incoming `this`, ascending.
    pub(crate) this_heads: Vec<u64>,
    /// Each call instruction the flow reaches, ascending, with the heads
    /// stored through `this` on every path to it: an object a frame parked
    /// at that call works on already holds one of them (a constructor
    /// parked in its base's constructor has not yet stored its own head).
    pub(crate) before_call: Vec<(u64, Vec<u64>)>,
    /// It tests its flags argument's low bit, and a call follows the
    /// branch on it: the deleting destructor's shape.
    pub(crate) deleting: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Val {
    /// The incoming `this`, plus a constant.
    This(i64),
    /// The flags argument.
    Flags,
    /// The flags argument's low bit.
    Low,
    /// A vftable head.
    Head(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    regs: Vec<(Register, Val)>,
    slots: Vec<(i64, Val)>,
    /// The stack pointer's offset from its value at the entry.
    sp: Option<i64>,
    /// The frame pointer's (`rbp`/`ebp`), when it was set from the stack
    /// pointer.
    bp: Option<i64>,
    /// The heads stored through `this` on every path here, ascending.
    stored: Vec<u64>,
}

impl State {
    fn entry(width: u8) -> Self {
        let mut s = Self::unknown();
        s.sp = Some(0);
        if width == 8 {
            s.regs.push((Register::RCX, Val::This(0)));
            s.regs.push((Register::RDX, Val::Flags));
        } else {
            // `full_register` names the 64-bit register in 32-bit code too.
            s.regs.push((Register::RCX, Val::This(0)));
            s.slots.push((4, Val::Flags));
        }
        s
    }

    fn unknown() -> Self {
        Self {
            regs: Vec::new(),
            slots: Vec::new(),
            sp: None,
            bp: None,
            stored: Vec::new(),
        }
    }

    fn reg(&self, r: Register) -> Option<Val> {
        if r == Register::None {
            return None;
        }
        let r = r.full_register();
        self.regs.iter().find(|(k, _)| *k == r).map(|&(_, v)| v)
    }

    fn set_reg(&mut self, r: Register, v: Option<Val>) {
        let r = r.full_register();
        self.regs.retain(|(k, _)| *k != r);
        if let Some(v) = v {
            self.regs.push((r, v));
        }
    }

    fn slot(&self, at: i64) -> Option<Val> {
        self.slots.iter().find(|(k, _)| *k == at).map(|&(_, v)| v)
    }

    fn set_slot(&mut self, at: i64, v: Option<Val>) {
        self.slots.retain(|(k, _)| *k != at);
        if let Some(v) = v {
            if self.slots.len() >= MAX_SLOTS {
                self.slots.remove(0);
            }
            self.slots.push((at, v));
        }
    }

    /// What both paths agree on.
    fn meet(&self, other: &Self) -> Self {
        Self {
            regs: self
                .regs
                .iter()
                .filter(|e| other.regs.contains(e))
                .copied()
                .collect(),
            slots: self
                .slots
                .iter()
                .filter(|e| other.slots.contains(e))
                .copied()
                .collect(),
            sp: if self.sp == other.sp { self.sp } else { None },
            bp: if self.bp == other.bp { self.bp } else { None },
            stored: self
                .stored
                .iter()
                .filter(|h| other.stored.contains(h))
                .copied()
                .collect(),
        }
    }
}

fn is_sp(r: Register) -> bool {
    r != Register::None && r.full_register() == Register::RSP
}

fn is_bp(r: Register) -> bool {
    r != Register::None && r.full_register() == Register::RBP
}

fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

/// The registers a call may change: the volatile ones of the calling
/// convention (x64: `rax rcx rdx r8-r11`; x86: `eax ecx edx`).
fn volatile(width: u8) -> &'static [Register] {
    if width == 8 {
        &[
            Register::RAX,
            Register::RCX,
            Register::RDX,
            Register::R8,
            Register::R9,
            Register::R10,
            Register::R11,
        ]
    } else {
        &[Register::RAX, Register::RCX, Register::RDX]
    }
}

/// The function at `entry`'s facts, within `budget`: `None` when it ran out.
pub(crate) fn facts_of(
    entry: u64,
    width: u8,
    code: &dyn MemoryTrait,
    prepared: &Prepared,
    budget: &mut Budget,
) -> Option<FnFacts> {
    let flow = flow_from(entry, width, code, prepared, budget)?;
    let bytes = read_up_to(code, entry, FLOW_WINDOW as usize);
    let bitness = if width == 8 { 64 } else { 32 };
    let is_head = |v: u64| {
        prepared
            .heads
            .binary_search_by_key(&(v, width), |h| (h.head, h.width))
            .is_ok()
    };
    let mut walk = Walk {
        width,
        state: Some(State::entry(width)),
        pending: std::collections::BTreeMap::new(),
        expect: Some(entry),
        tested: false,
        guard: None,
        out: FnFacts::default(),
        info: InstructionInfoFactory::new(),
        call_pops: None,
    };
    let mut pops_of: std::collections::BTreeMap<u64, Option<u64>> =
        std::collections::BTreeMap::new();
    for (k, at) in flow.instructions().enumerate() {
        if !budget.take(1) {
            return None;
        }
        let offset = usize::try_from(at - entry).ok()?;
        let mut decoder = Decoder::with_ip(bitness, &bytes[offset..], at, DecoderOptions::NONE);
        let insn = decoder.decode();
        if insn.is_invalid() {
            walk.state = None;
            walk.expect = None;
            continue;
        }
        walk.call_pops = None;
        let callee = if width != 4 {
            None
        } else if insn.is_call_near() {
            Some(insn.near_branch_target())
        } else if insn.is_call_near_indirect()
            && insn.op0_kind() == OpKind::Memory
            && insn.memory_base() == Register::None
            && insn.memory_index() == Register::None
        {
            // `call [import]`: the pointer the import address table holds.
            pointer32(code, u64::from(insn.memory_displacement32()))
        } else {
            None
        };
        if let Some(target) = callee {
            walk.call_pops = match pops_of.get(&target) {
                Some(&pops) => pops,
                None => {
                    let pops = ret_pops(target, code, budget)?;
                    pops_of.insert(target, pops);
                    pops
                }
            };
        }
        walk.step(k, at, &insn, &is_head);
    }
    let mut out = walk.out;
    out.this_heads.sort_unstable();
    out.this_heads.dedup();
    Some(out)
}

/// The 32-bit pointer `code` holds at `at`.
fn pointer32(code: &dyn MemoryTrait, at: u64) -> Option<u64> {
    let b = read_up_to(code, at, 4);
    (b.len() == 4).then(|| u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]])))
}

/// `at` past up to three thunks: a direct `jmp`, or a `jmp [import]` to the
/// pointer it names (an import forwarded to another module).
fn behind_import_thunks(mut at: u64, code: &dyn MemoryTrait) -> u64 {
    for _ in 0..3 {
        let bytes = read_up_to(code, at, 16);
        let mut decoder = Decoder::with_ip(32, &bytes, at, DecoderOptions::NONE);
        if !decoder.can_decode() {
            break;
        }
        let insn = decoder.decode();
        if insn.is_jmp_short_or_near() {
            at = insn.near_branch_target();
        } else if insn.is_jmp_near_indirect()
            && insn.op0_kind() == OpKind::Memory
            && insn.memory_base() == Register::None
            && insn.memory_index() == Register::None
        {
            match pointer32(code, u64::from(insn.memory_displacement32())) {
                Some(next) => at = next,
                None => break,
            }
        } else {
            break;
        }
    }
    at
}

/// The most instructions [`ret_pops`] decodes looking for a callee's
/// return.
const RET_SCAN: usize = 512;

/// The bytes the 32-bit function at `target` (past `jmp` thunks) pops on
/// return: its first `ret`'s immediate, read straight on from its entry.
/// `Some(None)` when no `ret` is reached before an `int3`, an undecodable
/// byte or [`RET_SCAN`] instructions; `None` when `budget` ran out.
fn ret_pops(target: u64, code: &dyn MemoryTrait, budget: &mut Budget) -> Option<Option<u64>> {
    let entry = behind_import_thunks(target, code);
    let bytes = read_up_to(code, entry, RET_SCAN * 4);
    let mut decoder = Decoder::with_ip(32, &bytes, entry, DecoderOptions::NONE);
    for _ in 0..RET_SCAN {
        if !decoder.can_decode() {
            break;
        }
        if !budget.take(1) {
            return None;
        }
        let insn = decoder.decode();
        if insn.is_invalid() {
            break;
        }
        match insn.flow_control() {
            FlowControl::Return => {
                let pops = if insn.op_count() > 0 && is_immediate(insn.op0_kind()) {
                    insn.immediate(0)
                } else {
                    0
                };
                return Some(Some(pops));
            }
            FlowControl::Interrupt | FlowControl::IndirectBranch => break,
            _ => {}
        }
    }
    Some(None)
}

struct Walk {
    width: u8,
    /// The state before the instruction being visited; `None` after an
    /// unconditional transfer, until a branch's state or a fall-through
    /// says.
    state: Option<State>,
    /// The states branches carried to their targets.
    pending: std::collections::BTreeMap<u64, State>,
    /// Where the last instruction falls through to.
    expect: Option<u64>,
    /// The last instruction that set the flags tested the flags argument's
    /// low bit.
    tested: bool,
    /// The index of the conditional branch on that test.
    guard: Option<usize>,
    out: FnFacts,
    info: InstructionInfoFactory,
    /// For the x86 call being visited: the bytes its callee's `ret`
    /// pops, when the call is direct and the callee's return was read.
    call_pops: Option<u64>,
}

impl Walk {
    fn displacement(&self, insn: &Instruction) -> i64 {
        if self.width == 8 {
            insn.memory_displacement64() as i64
        } else {
            i64::from(insn.memory_displacement32() as i32)
        }
    }

    /// The stack slot a memory operand names, when it is one.
    fn slot_of(&self, st: &State, insn: &Instruction) -> Option<i64> {
        if insn.memory_index() != Register::None || insn.is_ip_rel_memory_operand() {
            return None;
        }
        let base = insn.memory_base();
        let disp = self.displacement(insn);
        if is_sp(base) {
            st.sp.map(|sp| sp.wrapping_add(disp))
        } else if is_bp(base) {
            st.bp.map(|bp| bp.wrapping_add(disp))
        } else {
            None
        }
    }

    /// The value a memory operand's address is based on `this`.
    fn through_this(st: &State, insn: &Instruction) -> bool {
        matches!(st.reg(insn.memory_base()), Some(Val::This(_)))
            || matches!(st.reg(insn.memory_index()), Some(Val::This(_)))
    }

    /// `v` as a register of `size` bytes holds it: `this` and a head only
    /// at the pointer's width, the flags at any width of 32 bits or more.
    fn fits(&self, v: Option<Val>, size: usize) -> Option<Val> {
        match v? {
            Val::This(_) | Val::Head(_) if size == usize::from(self.width) => v,
            Val::Flags | Val::Low if size >= 4 => v,
            _ => None,
        }
    }

    fn step(&mut self, k: usize, at: u64, insn: &Instruction, is_head: &dyn Fn(u64) -> bool) {
        if self.expect != Some(at) {
            self.state = None;
        }
        if let Some(saved) = self.pending.remove(&at) {
            self.state = Some(match self.state.take() {
                Some(s) => s.meet(&saved),
                None => saved,
            });
        }
        let mut st = self.state.take().unwrap_or_else(State::unknown);
        let m = insn.mnemonic();
        let op0 = insn.op0_kind();
        let op1 = if insn.op_count() > 1 {
            insn.op1_kind()
        } else {
            OpKind::Register
        };

        // The flags argument's low bit, tested.
        let read0 = match op0 {
            OpKind::Register => st.reg(insn.op0_register()),
            OpKind::Memory => self.slot_of(&st, insn).and_then(|s| st.slot(s)),
            _ => None,
        };
        let imm1 = (insn.op_count() > 1 && is_immediate(op1)).then(|| insn.immediate(1));
        let bit_test = match m {
            Mnemonic::Test => match (read0, imm1) {
                (Some(Val::Flags | Val::Low), Some(1)) => true,
                (Some(Val::Low), None) => {
                    op1 == OpKind::Register
                        && op0 == OpKind::Register
                        && insn.op0_register().full_register()
                            == insn.op1_register().full_register()
                }
                _ => false,
            },
            Mnemonic::And => matches!((read0, imm1), (Some(Val::Flags), Some(1))),
            Mnemonic::Bt => matches!((read0, imm1), (Some(Val::Flags | Val::Low), Some(0))),
            _ => false,
        };
        let flow = insn.flow_control();
        if flow == FlowControl::ConditionalBranch {
            if self.tested {
                self.guard = Some(k);
            }
        } else if bit_test {
            self.tested = true;
        } else if insn.rflags_modified() != 0 {
            self.tested = false;
        }
        if matches!(flow, FlowControl::Call | FlowControl::IndirectCall) {
            if self.guard.is_some_and(|g| k - g <= GUARD_WINDOW) {
                self.out.deleting = true;
            }
            self.out.before_call.push((at, st.stored.clone()));
        }

        // A head stored through `this`.
        if m == Mnemonic::Mov && op0 == OpKind::Memory && Self::through_this(&st, insn) {
            let stored = match op1 {
                OpKind::Register => match st.reg(insn.op1_register()) {
                    Some(Val::Head(h)) if insn.op1_register().size() == usize::from(self.width) => {
                        Some(h)
                    }
                    _ => None,
                },
                kind if is_immediate(kind) && self.width == 4 => {
                    let v = insn.immediate(1) & 0xffff_ffff;
                    is_head(v).then_some(v)
                }
                _ => None,
            };
            if let Some(h) = stored {
                self.out.this_heads.push(h);
                if let Err(i) = st.stored.binary_search(&h) {
                    st.stored.insert(i, h);
                }
            }
        }

        self.update(&mut st, insn, m, op0, op1, is_head);

        let next = insn.next_ip();
        match flow {
            FlowControl::ConditionalBranch => {
                self.carry(insn.near_branch_target(), &st);
                self.state = Some(st);
                self.expect = Some(next);
            }
            FlowControl::UnconditionalBranch => {
                if insn.is_jmp_short_or_near() {
                    self.carry(insn.near_branch_target(), &st);
                }
                self.state = None;
                self.expect = None;
            }
            FlowControl::Return
            | FlowControl::IndirectBranch
            | FlowControl::Interrupt
            | FlowControl::Exception => {
                self.state = None;
                self.expect = None;
            }
            _ => {
                self.state = Some(st);
                self.expect = Some(next);
            }
        }
    }

    fn carry(&mut self, target: u64, st: &State) {
        let merged = match self.pending.get(&target) {
            Some(saved) => saved.meet(st),
            None => st.clone(),
        };
        self.pending.insert(target, merged);
    }

    fn update(
        &mut self,
        st: &mut State,
        insn: &Instruction,
        m: Mnemonic,
        op0: OpKind,
        op1: OpKind,
        is_head: &dyn Fn(u64) -> bool,
    ) {
        let w = i64::from(self.width);
        match (m, op0, op1) {
            (Mnemonic::Mov, OpKind::Register, OpKind::Register) => {
                let (dst, src) = (insn.op0_register(), insn.op1_register());
                if is_sp(dst) && is_bp(src) {
                    st.sp = st.bp;
                } else if is_bp(dst) && is_sp(src) {
                    st.bp = st.sp;
                    st.set_reg(dst, None);
                } else {
                    let v = self.fits(st.reg(src), dst.size());
                    if is_sp(dst) {
                        st.sp = None;
                    } else if is_bp(dst) {
                        st.bp = None;
                    }
                    st.set_reg(dst, v);
                }
                return;
            }
            (Mnemonic::Mov, OpKind::Register, OpKind::Memory) => {
                let dst = insn.op0_register();
                let v = self
                    .slot_of(st, insn)
                    .and_then(|s| st.slot(s))
                    .and_then(|v| self.fits(Some(v), dst.size()));
                self.kill_frame_register(st, dst);
                st.set_reg(dst, v);
                return;
            }
            (Mnemonic::Mov, OpKind::Register, kind) if is_immediate(kind) => {
                let dst = insn.op0_register();
                let imm = insn.immediate(1);
                let v = (dst.size() == usize::from(self.width) && is_head(imm))
                    .then_some(Val::Head(imm));
                self.kill_frame_register(st, dst);
                st.set_reg(dst, v);
                return;
            }
            (Mnemonic::Mov, OpKind::Memory, _) => {
                if let Some(slot) = self.slot_of(st, insn) {
                    let v = match op1 {
                        OpKind::Register => {
                            let src = insn.op1_register();
                            self.fits(st.reg(src), src.size())
                        }
                        _ => None,
                    };
                    st.set_slot(slot, v);
                }
                return;
            }
            (Mnemonic::Lea, OpKind::Register, OpKind::Memory) => {
                let dst = insn.op0_register();
                let disp = self.displacement(insn);
                let v = if insn.is_ip_rel_memory_operand() {
                    let target = insn.ip_rel_memory_address();
                    is_head(target).then_some(Val::Head(target))
                } else if insn.memory_index() == Register::None {
                    match st.reg(insn.memory_base()) {
                        Some(Val::This(k)) => Some(Val::This(k.wrapping_add(disp))),
                        _ => None,
                    }
                } else {
                    None
                };
                if is_sp(dst) {
                    st.sp = if is_bp(insn.memory_base()) && insn.memory_index() == Register::None
                    {
                        st.bp.map(|bp| bp.wrapping_add(disp))
                    } else if is_sp(insn.memory_base())
                        && insn.memory_index() == Register::None
                    {
                        st.sp.map(|sp| sp.wrapping_add(disp))
                    } else {
                        None
                    };
                    return;
                }
                self.kill_frame_register(st, dst);
                st.set_reg(dst, self.fits(v, dst.size()));
                return;
            }
            (Mnemonic::And, OpKind::Register, kind) if is_immediate(kind) => {
                let dst = insn.op0_register();
                if is_sp(dst) {
                    st.sp = None;
                    return;
                }
                let v = match (st.reg(dst), insn.immediate(1)) {
                    (Some(Val::Flags | Val::Low), 1) if dst.size() >= 4 => Some(Val::Low),
                    _ => None,
                };
                self.kill_frame_register(st, dst);
                st.set_reg(dst, v);
                return;
            }
            (Mnemonic::Sub | Mnemonic::Add, OpKind::Register, kind)
                if is_immediate(kind) && is_sp(insn.op0_register()) =>
            {
                let imm = insn.immediate(1) as i64;
                st.sp = st.sp.map(|sp| {
                    if m == Mnemonic::Sub {
                        sp.wrapping_sub(imm)
                    } else {
                        sp.wrapping_add(imm)
                    }
                });
                return;
            }
            (Mnemonic::Push, _, _) => {
                let v = match op0 {
                    OpKind::Register => {
                        let src = insn.op0_register();
                        self.fits(st.reg(src), src.size())
                    }
                    OpKind::Memory => self.slot_of(st, insn).and_then(|s| st.slot(s)),
                    _ => None,
                };
                st.sp = st.sp.map(|sp| sp - w);
                if let Some(sp) = st.sp {
                    st.set_slot(sp, v);
                }
                return;
            }
            (Mnemonic::Pop, OpKind::Register, _) => {
                let dst = insn.op0_register();
                let v = st.sp.and_then(|sp| st.slot(sp));
                st.sp = st.sp.map(|sp| sp + w);
                if is_bp(dst) {
                    st.bp = None;
                }
                st.set_reg(dst, v);
                return;
            }
            (Mnemonic::Leave, _, _) => {
                st.sp = st.bp.map(|bp| bp + w);
                st.bp = None;
                return;
            }
            _ => {}
        }
        if matches!(
            insn.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            for &r in volatile(self.width) {
                st.set_reg(r, None);
            }
            if self.width == 4 {
                // A callee that pops its arguments moves the stack pointer
                // by its `ret imm16`: known for a direct call, else not.
                st.sp = match self.call_pops {
                    Some(pops) => st.sp.map(|sp| sp.wrapping_add(pops as i64)),
                    None => None,
                };
            }
            return;
        }
        // Anything else forgets what it writes.
        let info = self.info.info(insn);
        let mut written = Vec::new();
        for used in info.used_registers() {
            if matches!(
                used.access(),
                OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            ) {
                written.push(used.register());
            }
        }
        let memory_written = info.used_memory().iter().any(|mem| {
            matches!(
                mem.access(),
                OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            )
        });
        for r in written {
            if is_sp(r) {
                st.sp = None;
            } else if is_bp(r) {
                st.bp = None;
            }
            st.set_reg(r, None);
        }
        if memory_written && op0 == OpKind::Memory {
            if let Some(slot) = self.slot_of(st, insn) {
                st.set_slot(slot, None);
            }
        }
    }

    /// A write to the frame pointer forgets where it points.
    fn kill_frame_register(&self, st: &mut State, dst: Register) {
        if is_sp(dst) {
            st.sp = None;
        } else if is_bp(dst) {
            st.bp = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use remu64::memory::{OwnedMemory, Permission};

    use super::*;
    use crate::limits::MAX_FLOW_STEPS;
    use crate::objects::VftableHead;

    const TEXT: u64 = 0x20_0000;

    fn facts(bytes: &[u8], width: u8, heads: &[u64]) -> FnFacts {
        let mut memory = OwnedMemory::new();
        memory.map(TEXT, 0x1000, Permission::ALL).unwrap();
        memory.write(TEXT, bytes).unwrap();
        let mut heads: Vec<VftableHead> = heads
            .iter()
            .map(|&h| VftableHead::primary(h, width))
            .collect();
        heads.sort_by_key(|h| (h.head, h.width));
        let prepared = Prepared::from_heads(heads);
        let mut budget = Budget::new(MAX_FLOW_STEPS);
        facts_of(TEXT, width, &memory, &prepared, &mut budget).unwrap()
    }

    fn lea_rip(reg: u8, at: u64, to: u64) -> Vec<u8> {
        // lea r64, [rip+disp32]: 48 8d (reg<<3 | 5)
        let end = at + 7;
        let mut b = vec![0x48, 0x8d, (reg << 3) | 5];
        b.extend_from_slice(&(to.wrapping_sub(end) as u32).to_le_bytes());
        b
    }

    const HEAD: u64 = 0x21_0000;

    /// x64 `/O1`: `lea rax, [head]; mov [rcx], rax` stores through `this`;
    /// `mov rbx, rcx` carries it.
    #[test]
    fn a_store_through_this_and_through_a_copy_of_it() {
        let mut b = lea_rip(0, TEXT, HEAD);
        b.extend([0x48, 0x89, 0x01]); // mov [rcx], rax
        b.push(0xc3);
        assert_eq!(facts(&b, 8, &[HEAD]).this_heads, vec![HEAD]);
        let mut b = vec![0x48, 0x89, 0xcb]; // mov rbx, rcx
        b.extend(lea_rip(0, TEXT + 3, HEAD));
        b.extend([0x48, 0x89, 0x03]); // mov [rbx], rax
        b.push(0xc3);
        assert_eq!(facts(&b, 8, &[HEAD]).this_heads, vec![HEAD]);
    }

    /// Review finding 2: a `lea` of a head compared and never stored is no
    /// store; a store through a pointer `operator new` returned (`rax`) is
    /// not through `this`.
    #[test]
    fn a_lea_and_a_compare_or_a_store_through_another_pointer_is_not_one() {
        let mut b = lea_rip(0, TEXT, HEAD);
        b.extend([0x48, 0x39, 0x01]); // cmp [rcx], rax
        b.push(0xc3);
        assert!(facts(&b, 8, &[HEAD]).this_heads.is_empty());
        // call rel32 (operator new): rax is the new pointer, rcx forgotten.
        let mut b = vec![0xe8, 0, 0, 0, 0];
        b.extend(lea_rip(2, TEXT + 5, HEAD)); // lea rdx, [head]
        b.extend([0x48, 0x89, 0x10]); // mov [rax], rdx
        b.extend([0x48, 0x89, 0x11]); // mov [rcx], rdx: rcx is not `this` after the call
        b.push(0xc3);
        assert!(facts(&b, 8, &[HEAD]).this_heads.is_empty());
    }

    /// x64 `/Od`: `this` spilled to the shadow space and reloaded after the
    /// frame is made.
    #[test]
    fn a_spilled_this_reloaded_through_the_frame() {
        let mut b = vec![0x48, 0x89, 0x4c, 0x24, 0x08]; // mov [rsp+8], rcx
        b.extend([0x48, 0x83, 0xec, 0x28]); // sub rsp, 28h
        b.extend([0x48, 0x8b, 0x44, 0x24, 0x30]); // mov rax, [rsp+30h]
        let at = TEXT + b.len() as u64;
        b.extend(lea_rip(1, at, HEAD)); // lea rcx, [head]
        b.extend([0x48, 0x89, 0x08]); // mov [rax], rcx
        b.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]); // add rsp, 28h; ret
        assert_eq!(facts(&b, 8, &[HEAD]).this_heads, vec![HEAD]);
    }

    /// The deleting destructor's shapes: x64 `test dl, 1; je; call`, a copy
    /// `mov edi, edx` tested later, and `/Od`'s spill, `and eax, 1;
    /// test eax, eax`. A test of bit 1 (the vector form's array branch) is
    /// not one, and neither is a test that guards no call.
    #[test]
    fn the_deleting_destructor_shapes() {
        // test dl,1; je +5; call rel32; ret
        let b = [0xf6, 0xc2, 0x01, 0x74, 0x05, 0xe8, 0, 0, 0, 0, 0xc3];
        assert!(facts(&b, 8, &[]).deleting);
        // mov edi, edx; call x; test dil, 1; je +5; call y; ret
        let b = [
            0x89, 0xd7, 0xe8, 0, 0, 0, 0, 0x40, 0xf6, 0xc7, 0x01, 0x74, 0x05, 0xe8, 0, 0, 0, 0,
            0xc3,
        ];
        assert!(facts(&b, 8, &[]).deleting);
        // mov [rsp+10h], edx; sub rsp, 28h; mov eax, [rsp+38h]; and eax, 1;
        // test eax, eax; je +5; call; add rsp, 28h; ret
        let b = [
            0x89, 0x54, 0x24, 0x10, 0x48, 0x83, 0xec, 0x28, 0x8b, 0x44, 0x24, 0x38, 0x83, 0xe0,
            0x01, 0x85, 0xc0, 0x74, 0x05, 0xe8, 0, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3,
        ];
        assert!(facts(&b, 8, &[]).deleting);
        // test dl, 2; je; call: the array branch, not the delete.
        let b = [0xf6, 0xc2, 0x02, 0x74, 0x05, 0xe8, 0, 0, 0, 0, 0xc3];
        assert!(!facts(&b, 8, &[]).deleting);
        // test dl, 1; je +1; nop; ret: no call.
        let b = [0xf6, 0xc2, 0x01, 0x74, 0x01, 0x90, 0xc3];
        assert!(!facts(&b, 8, &[]).deleting);
        // The flags register overwritten first: mov edx, 1; test dl, 1.
        let b = [
            0xba, 1, 0, 0, 0, 0xf6, 0xc2, 0x01, 0x74, 0x05, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        assert!(!facts(&b, 8, &[]).deleting);
    }

    /// x86: `test byte ptr [esp+4], 1` at the entry, and `/Od`'s frame
    /// `push ebp; mov ebp, esp` … `mov eax, [ebp+8]; and eax, 1; je`; and the
    /// store `mov dword ptr [esi], head` after `mov esi, ecx`.
    #[test]
    fn the_x86_shapes() {
        const H32: u64 = 0x0040_9a04;
        // test byte [esp+4],1; push esi; mov esi,ecx; mov dword [esi],H;
        // je +5; call; pop esi; ret 4
        let mut b = vec![0xf6, 0x44, 0x24, 0x04, 0x01, 0x56, 0x8b, 0xf1, 0xc7, 0x06];
        b.extend((H32 as u32).to_le_bytes());
        b.extend([0x74, 0x05, 0xe8, 0, 0, 0, 0, 0x5e, 0xc2, 0x04, 0x00]);
        let f = facts(&b, 4, &[H32]);
        assert!(f.deleting);
        assert_eq!(f.this_heads, vec![H32]);
        // push ebp; mov ebp,esp; push ecx; mov [ebp-4],ecx; mov eax,[ebp+8];
        // and eax,1; je +5; call; mov eax,[ebp-4]; mov dword [eax],H; leave; ret 4
        let mut b = vec![
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0x08, 0x83, 0xe0, 0x01, 0x74,
            0x05, 0xe8, 0, 0, 0, 0, 0x8b, 0x45, 0xfc, 0xc7, 0x00,
        ];
        b.extend((H32 as u32).to_le_bytes());
        b.extend([0xc9, 0xc2, 0x04, 0x00]);
        let f = facts(&b, 4, &[H32]);
        assert!(f.deleting);
        assert_eq!(f.this_heads, vec![H32]);
    }
}
