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
//! `this` (x64 `rcx`, x86 `ecx`) plus a constant `k`, the flags argument
//! (x64 `rdx`, x86 the first stack argument `[esp+4]`), its low bit
//! (`and r, 1`) and a vftable head (x64 `lea r, [rip+head]`, x86
//! `mov r, head`). A plain copy (`mov`, `push`/`pop`, a spill and its reload)
//! carries a value; any other write to a location forgets it; a call forgets
//! the registers the callee may change (and, on x86, the stack pointer, which
//! a callee that pops its arguments moves).
//!
//! **A store of a head counts as a store of that object's vptr only at the
//! head's own offset** (task K2 fix round G3, the re-review's C1 amplifier):
//! `mov [this+k+disp], head` writes the vptr of the object `this` points at
//! only when `k + disp` is the head's `COL.offset`; a store at another offset
//! (an inlined member's or an inlined base's constructor) or through `this`
//! plus an index is a store **through** `this` that may be the vptr — kept in
//! the may-set, never in the must-set.
//!
//! **The stack slots are forgotten where they may be aliased** (fix round
//! G3, M2): a write overlapping a slot forgets it, whatever its width; once a
//! stack address is taken (`lea r, [rsp+…]`, `mov r, rsp`), a call or a
//! write through a pointer the flow cannot place forgets every slot; a call
//! forgets the x64 outgoing home area (the callee may write it); a write
//! relative to a stack pointer the flow lost forgets every slot; and an x86
//! callee that moves the stack pointer other than by its `ret` (`__chkstk`'s
//! `xchg esp, eax`) leaves it unknown.
//!
//! The instructions are visited in address order. A branch carries its
//! state to its target, and where paths meet only what they agree on is
//! kept (the must-set), or what either holds (the may-set); code reached only
//! by a backward branch starts knowing nothing and is **marked so** (fix
//! round G3, C2): a call reached that way is not "stores nothing before", it
//! is "not known". So is every instruction from a loop head on — the target
//! of a backward branch, whose back edge the address-order walk has not
//! visited when it reaches the head (fix round G4, M-2: an `/O2` rotated loop
//! entered forward kept its forward state). So is a call the flow never reaches (a `switch` case
//! behind `jmp [table]`), and every call of a flow cut short or leaving
//! through an indirect jump that is not a tail call ([`FnFacts::open`]).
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
//!   `mov eax, [ebp+8]; and eax, 1; je`. A high byte register (`test dh, 1`)
//!   is bit 8, never the flag (fix round G3, M3), and the test and its guard
//!   belong to the path they are on, not to whatever is visited next.
//! - Stores through `this`: x64 `lea rax, [head]; mov [rcx], rax` (or
//!   through `rbx` after `mov rbx, rcx`); x64 `/Od` the spill
//!   `mov [rsp+8], rcx` reloaded as `[rsp+30h]`; x86 `mov dword ptr
//!   [esi], head` after `mov esi, ecx`, and `/Od` `mov [ebp-4], ecx`
//!   reloaded.
//! - A switch (fix round G3, the witness's `Switch10`): x64 `/O2` and `/Od`
//!   `jmp rcx` / `jmp rax` after a table load, x86 every level
//!   `jmp dword ptr [eax*4+table]`; x64 `/O1` makes a tree of compares even
//!   at twenty-four dense cases, so there the call is in the flow.

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use remu64::memory::MemoryTrait;

use super::Prepared;
use super::prepare::{Budget, FLOW_WINDOW, flow_from, read_up_to};
use crate::limits::MAX_TRACKED_SLOTS;

/// How many instructions after the conditional branch a test guards the
/// call it guards may be: the deleting destructor's `je` skips the size
/// argument's load, the pointer's, and the call to `operator delete`.
const GUARD_WINDOW: usize = 12;

/// The x64 outgoing home area: the four register slots a callee may write
/// just above its return address.
const HOME_AREA: i64 = 32;

/// What one call instruction of a function sees.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CallFacts {
    /// The call instruction.
    pub(crate) at: u64,
    /// The state at the call comes from the entry along decoded paths only:
    /// `false` for a call reached only by a backward branch or after an
    /// undecodable byte, where nothing below is known.
    pub(crate) known: bool,
    /// The heads stored through `this`, at their own offset, on every path
    /// to the call, ascending: an object a frame parked at that call works
    /// on already holds one of them (a constructor parked in its base's
    /// constructor has not yet stored its own head).
    pub(crate) must: Vec<u64>,
    /// The heads stored on some path to the call, ascending: through `this`
    /// at any offset, or through any other pointer that is not the stack (an
    /// inlined `new` stores through the pointer `operator new` returned). A
    /// head not here was stored by no recognised store of this function
    /// before the call.
    pub(crate) may: Vec<u64>,
}

/// What [`facts_of`] reads from one function.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FnFacts {
    /// The heads it stores through its incoming `this` at their own offset,
    /// ascending.
    pub(crate) this_heads: Vec<u64>,
    /// Each call instruction the flow reaches, ascending.
    pub(crate) calls: Vec<CallFacts>,
    /// It tests its flags argument's low bit, and a call that receives its
    /// `this` (`operator delete`, the destructor's body) follows the branch
    /// on it: the deleting destructor's shape (fix round G4, M-3: a call of
    /// anything used to do, so `virtual void f(int flags) { if (flags & 1)
    /// g(); }` read as one).
    pub(crate) deleting: bool,
    /// It also tests the flags argument's bit 1 (`flags & 2`): the vector
    /// deleting destructor's array branch, which MSVC emits for a class
    /// some `new[]` allocates (fix round G4, I-3).
    pub(crate) vector: bool,
    /// The flow was cut short ([`Flow::truncated`](super::prepare::Flow)) or
    /// leaves through an indirect jump that is not a tail call (a register,
    /// or a table indexed by one): code the flow does not see may join any
    /// path, so no call's sets are a proof.
    pub(crate) open: bool,
}

impl FnFacts {
    /// What the call at `at` sees, when the flow reaches it.
    pub(crate) fn call(&self, at: u64) -> Option<&CallFacts> {
        self.calls
            .binary_search_by_key(&at, |c| c.at)
            .ok()
            .map(|i| &self.calls[i])
    }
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
    /// The heads stored through `this` at their own offset on every path
    /// here, ascending.
    stored: Vec<u64>,
    /// The heads stored through any pointer but the stack on some path
    /// here, ascending.
    may: Vec<u64>,
    /// Every path here was followed from the entry.
    known: bool,
    /// The last instruction that set the flags on this path tested the
    /// flags argument's low bit.
    tested: bool,
    /// The flow index of the conditional branch on that test, on this path.
    guard: Option<usize>,
    /// A stack address was taken on some path here: a callee or a store
    /// through an unplaced pointer may write any slot.
    escaped: bool,
}

impl State {
    fn entry(width: u8) -> Self {
        let mut s = Self::unknown();
        s.known = true;
        s.sp = Some(0);
        // `full_register` names the 64-bit register in 32-bit code too.
        s.regs.push((Register::RCX, Val::This(0)));
        if width == 8 {
            s.regs.push((Register::RDX, Val::Flags));
        } else {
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
            may: Vec::new(),
            known: false,
            tested: false,
            guard: None,
            escaped: false,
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

    /// `size` bytes written at `at`: every slot the write overlaps is
    /// forgotten (a slot is taken as a pointer wide, `width`), then `v`
    /// is kept at `at`.
    fn set_slot(&mut self, at: i64, size: i64, width: i64, v: Option<Val>) {
        let size = size.max(1);
        self.slots
            .retain(|&(k, _)| !(k < at.wrapping_add(size) && at < k.wrapping_add(width)));
        if let Some(v) = v {
            if self.slots.len() >= MAX_TRACKED_SLOTS {
                self.slots.remove(0);
            }
            self.slots.push((at, v));
        }
    }

    /// What both paths agree on (the must-set), and what either may hold
    /// (the may-set).
    fn meet(&self, other: &Self) -> Self {
        let mut may: Vec<u64> = self.may.iter().chain(&other.may).copied().collect();
        may.sort_unstable();
        may.dedup();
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
            may,
            known: self.known && other.known,
            tested: self.tested && other.tested,
            guard: if self.guard == other.guard {
                self.guard
            } else {
                None
            },
            escaped: self.escaped || other.escaped,
        }
    }
}

fn is_sp(r: Register) -> bool {
    r != Register::None && r.full_register() == Register::RSP
}

fn is_bp(r: Register) -> bool {
    r != Register::None && r.full_register() == Register::RBP
}

/// `ah`, `ch`, `dh`, `bh`: bits 8 to 15 of their register, never its low
/// bit (fix round G3, M3: `test dh, 1` used to count as the flag's test).
fn is_high_byte(r: Register) -> bool {
    matches!(r, Register::AH | Register::CH | Register::DH | Register::BH)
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

/// An indirect jump the flow cannot follow and that is not a tail call:
/// through a register, or through a memory operand indexed by one (a jump
/// table). `jmp [rip+x]`, `jmp [import]` and `jmp [reg+disp]` (a call
/// through a vftable) leave the function.
fn opens_the_flow(insn: &Instruction) -> bool {
    match insn.op0_kind() {
        OpKind::Register => true,
        OpKind::Memory => insn.memory_index() != Register::None,
        _ => false,
    }
}

/// The function at `entry`'s facts, within `budget`: `None` when it ran out.
///
/// Only the calls in `queries` (ascending) have their sets recorded, each
/// set element cloned a step of `budget`: a census asks for the calls its
/// return addresses follow, a destructor search for none.
pub(crate) fn facts_of(
    entry: u64,
    width: u8,
    code: &dyn MemoryTrait,
    prepared: &Prepared,
    budget: &mut Budget,
    queries: &[u64],
) -> Option<FnFacts> {
    let flow = flow_from(entry, width, code, prepared, budget)?;
    let bytes = read_up_to(code, entry, FLOW_WINDOW as usize);
    // The window read is work too: a step per 64 bytes (fix round G5).
    if !budget.take(bytes.len() as u64 / 64) {
        return None;
    }
    let bitness = if width == 8 { 64 } else { 32 };
    // One decode of the flow, kept: the loop heads are found first.
    let mut decoded: Vec<(u64, Instruction)> = Vec::new();
    let mut loop_heads = std::collections::BTreeSet::new();
    for at in flow.instructions() {
        if !budget.take(1) {
            return None;
        }
        let offset = usize::try_from(at - entry).ok()?;
        let mut decoder = Decoder::with_ip(bitness, &bytes[offset..], at, DecoderOptions::NONE);
        let insn = decoder.decode();
        // Every near branch with a target: `jcc`, `jmp`, and `loop`,
        // `loopcc`, `jrcxz`/`jecxz` (fix round G5: those were missed).
        if !insn.is_invalid()
            && matches!(
                insn.flow_control(),
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            )
            && matches!(
                insn.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
            && insn.near_branch_target() <= at
        {
            loop_heads.insert(insn.near_branch_target());
        }
        decoded.push((at, insn));
    }
    let head_offset = |v: u64| -> Option<i64> {
        prepared
            .heads
            .binary_search_by_key(&(v, width), |h| (h.head, h.width))
            .ok()
            .map(|i| prepared.heads[i].offset)
    };
    let mut walk = Walk {
        width,
        state: Some(State::entry(width)),
        pending: std::collections::BTreeMap::new(),
        expect: Some(entry),
        out: FnFacts {
            open: flow.truncated(),
            ..FnFacts::default()
        },
        info: InstructionInfoFactory::new(),
        call_pops: None,
        queries: queries.to_vec(),
        cloned: 0,
        loop_heads,
        vector_test: false,
    };
    let mut pops_of: std::collections::BTreeMap<u64, Option<u64>> =
        std::collections::BTreeMap::new();
    // Each instruction was charged once, when it was decoded above.
    for (k, (at, insn)) in decoded.into_iter().enumerate() {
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
        let before = walk.cloned;
        walk.step(k, at, &insn, &head_offset);
        if !budget.take(walk.cloned - before) {
            return None;
        }
    }
    walk.out.vector = walk.out.deleting && walk.vector_test;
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
/// byte or [`RET_SCAN`] instructions, and when the code before it moves the
/// stack pointer other than by a `push` or a `pop` (`__chkstk`'s
/// `xchg esp, eax`, `mov esp, …`: the caller's stack pointer after the call
/// is then not its own minus the pops; fix round G3, M2); `None` when
/// `budget` ran out.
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
        // The ways a callee leaves the stack pointer other than where its
        // `ret` puts it: an exchange with it (`__chkstk`'s `xchg esp, eax`),
        // a move into it from a register that is not the frame pointer, or a
        // register added to or subtracted from it. An epilogue's
        // `mov esp, ebp`, `leave` or `lea esp, [ebp-n]` restores the frame,
        // and is not one (a test of this round found `mov esp, ebp` in
        // `~Phase` and lost the deleting destructor's flag after the call).
        let sp_at = |k: u32| -> bool {
            insn.op_count() > k && insn.op_kind(k) == OpKind::Register && is_sp(insn.op_register(k))
        };
        let reg_at = |k: u32| -> Option<Register> {
            (insn.op_count() > k && insn.op_kind(k) == OpKind::Register)
                .then(|| insn.op_register(k))
        };
        let writes_sp = match insn.mnemonic() {
            Mnemonic::Xchg => sp_at(0) || sp_at(1),
            Mnemonic::Mov => sp_at(0) && reg_at(1).is_some_and(|r| !is_bp(r)),
            Mnemonic::Add | Mnemonic::Sub => sp_at(0) && reg_at(1).is_some(),
            _ => false,
        };
        if writes_sp {
            return Some(None);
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
    out: FnFacts,
    info: InstructionInfoFactory,
    /// For the x86 call being visited: the bytes its callee's `ret`
    /// pops, when the call is direct and the callee's return was read.
    call_pops: Option<u64>,
    /// The calls whose sets are recorded, ascending: the call sites before
    /// the return addresses that point into this function (fix round G4,
    /// I-1 — every call's sets used to be cloned, `calls × heads` a
    /// function).
    queries: Vec<u64>,
    /// The set elements cloned into recorded calls: charged to the budget.
    cloned: u64,
    /// The targets of backward branches: a loop head, whose state from its
    /// forward predecessors alone is not every path's (fix round G4, M-2).
    loop_heads: std::collections::BTreeSet<u64>,
    /// A test of the flags argument's bit 1 was seen.
    vector_test: bool,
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

    /// The offset from `this` a memory operand's address lies at, when it
    /// is `this + displacement`. An operand through `this` with an index, or
    /// indexed by `this`, is at an offset the flow cannot say: no offset,
    /// which is all the caller asks (K2 mutation sweep: a third answer for
    /// that case was kept apart from "not through `this`" and read nowhere).
    fn this_offset(&self, st: &State, insn: &Instruction) -> Option<i64> {
        if insn.is_ip_rel_memory_operand() || insn.memory_index() != Register::None {
            return None;
        }
        match st.reg(insn.memory_base()) {
            Some(Val::This(k)) => Some(k.wrapping_add(self.displacement(insn))),
            _ => None,
        }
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

    fn step(
        &mut self,
        k: usize,
        at: u64,
        insn: &Instruction,
        head_offset: &dyn Fn(u64) -> Option<i64>,
    ) {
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
        if self.loop_heads.contains(&at) {
            // A loop head: a back edge the walk has not visited yet joins
            // here, so nothing below is every path's.
            st.known = false;
        }
        let m = insn.mnemonic();
        let op0 = insn.op0_kind();
        let op1 = if insn.op_count() > 1 {
            insn.op1_kind()
        } else {
            OpKind::Register
        };

        // The flags argument's low bit, tested.
        let read0 = match op0 {
            OpKind::Register if !is_high_byte(insn.op0_register()) => st.reg(insn.op0_register()),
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
        if matches!(
            (m, read0, imm1),
            (Mnemonic::Test | Mnemonic::And, Some(Val::Flags), Some(2))
                | (Mnemonic::Bt, Some(Val::Flags), Some(1))
        ) {
            self.vector_test = true;
        }
        let flow = insn.flow_control();
        if flow == FlowControl::ConditionalBranch {
            if st.tested {
                st.guard = Some(k);
            }
        } else if bit_test {
            st.tested = true;
        } else if insn.rflags_modified() != 0 {
            st.tested = false;
        }
        if flow == FlowControl::IndirectBranch && opens_the_flow(insn) {
            self.out.open = true;
        }
        if matches!(flow, FlowControl::Call | FlowControl::IndirectCall) {
            // The guarded call is `operator delete` handed `this` (`this + k`:
            // `operator delete[]` gets the cookie's address): on x64 in `rcx`,
            // with `rdx` no longer the flags (it is the size, or anything but
            // the flags passed on); on x86 as the first stack argument of the
            // cdecl call (`ecx` still holding `this` is only what a thiscall
            // left there). A virtual `f(int flags)` that calls `g()` when
            // `flags & 1` leaves `rcx`/`ecx` and `rdx` as they came, and is
            // not one (fix round G4, M-3).
            let gets_this = if self.width == 8 {
                matches!(st.reg(Register::RCX), Some(Val::This(_)))
                    && !matches!(st.reg(Register::RDX), Some(Val::Flags | Val::Low))
            } else {
                matches!(st.sp.and_then(|sp| st.slot(sp)), Some(Val::This(_)))
            };
            if st.guard.is_some_and(|g| k - g <= GUARD_WINDOW) && gets_this {
                self.out.deleting = true;
            }
            if self.queries.binary_search(&at).is_ok() {
                self.cloned += (st.stored.len() + st.may.len()) as u64 + 1;
                self.out.calls.push(CallFacts {
                    at,
                    known: st.known,
                    must: st.stored.clone(),
                    may: st.may.clone(),
                });
            }
        }

        // A head stored through `this`, or through another pointer that is
        // not the stack (a spill of a loaded head is not a store of it).
        if m == Mnemonic::Mov
            && op0 == OpKind::Memory
            && !is_sp(insn.memory_base())
            && !(is_bp(insn.memory_base()) && st.bp.is_some())
        {
            let place = self.this_offset(&st, insn);
            let stored = match op1 {
                OpKind::Register => match st.reg(insn.op1_register()) {
                    Some(Val::Head(h)) if insn.op1_register().size() == usize::from(self.width) => {
                        Some(h)
                    }
                    _ => None,
                },
                kind if is_immediate(kind) && self.width == 4 => {
                    let v = insn.immediate(1) & 0xffff_ffff;
                    head_offset(v).is_some().then_some(v)
                }
                _ => None,
            };
            if let Some(h) = stored {
                if let Err(i) = st.may.binary_search(&h) {
                    st.may.insert(i, h);
                }
                if let Some(offset) = place
                    && head_offset(h) == Some(offset)
                {
                    self.out.this_heads.push(h);
                    if let Err(i) = st.stored.binary_search(&h) {
                        st.stored.insert(i, h);
                    }
                }
            }
        }

        self.update(&mut st, insn, m, op0, op1, head_offset);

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

    /// A memory write the flow cannot place among the stack slots: through
    /// a stack pointer it lost, every slot may be overwritten; through a
    /// pointer it cannot place at all, every slot may be once a stack
    /// address has been taken. A write through `this` is to the object, not
    /// to this frame's slots.
    fn unplaced_write(&self, st: &mut State, insn: &Instruction) {
        let explicit = insn.op0_kind() == OpKind::Memory;
        let base = if explicit {
            insn.memory_base()
        } else {
            Register::None
        };
        if explicit && (is_sp(base) || is_bp(base)) {
            st.slots.clear();
            return;
        }
        if explicit && matches!(st.reg(base), Some(Val::This(_))) {
            return;
        }
        // A write through `fs:` or `gs:` is to the thread's TEB (the x86
        // SEH registration's `mov fs:[0], eax`), never this frame's slots:
        // it used to clear them after `lea eax, [ebp-0Ch]`, and every x86
        // `/O1` vector deleting destructor lost its flags (fix round G4).
        if explicit && matches!(insn.memory_segment(), Register::FS | Register::GS) {
            return;
        }
        if st.escaped {
            st.slots.clear();
        }
    }

    fn update(
        &mut self,
        st: &mut State,
        insn: &Instruction,
        m: Mnemonic,
        op0: OpKind,
        op1: OpKind,
        head_offset: &dyn Fn(u64) -> Option<i64>,
    ) {
        let w = i64::from(self.width);
        let is_head = |v: u64| head_offset(v).is_some();
        match (m, op0, op1) {
            (Mnemonic::Mov, OpKind::Register, OpKind::Register) => {
                let (dst, src) = (insn.op0_register(), insn.op1_register());
                if is_sp(dst) && is_bp(src) {
                    st.sp = st.bp;
                } else if is_bp(dst) && is_sp(src) {
                    st.bp = st.sp;
                    st.set_reg(dst, None);
                } else {
                    // A copy of the stack pointer, or of a frame pointer set
                    // from it, is a stack address taken.
                    if is_sp(src) || (is_bp(src) && st.bp.is_some()) {
                        st.escaped = true;
                    }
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
                    let size = insn.memory_size().size() as i64;
                    st.set_slot(slot, if size == 0 { w } else { size }, w, v);
                } else {
                    self.unplaced_write(st, insn);
                }
                return;
            }
            (Mnemonic::Lea, OpKind::Register, OpKind::Memory) => {
                let dst = insn.op0_register();
                let disp = self.displacement(insn);
                let base = insn.memory_base();
                let v = if insn.is_ip_rel_memory_operand() {
                    let target = insn.ip_rel_memory_address();
                    is_head(target).then_some(Val::Head(target))
                } else if insn.memory_index() == Register::None {
                    match st.reg(base) {
                        Some(Val::This(k)) => Some(Val::This(k.wrapping_add(disp))),
                        _ => None,
                    }
                } else {
                    None
                };
                if is_sp(dst) {
                    st.sp = if is_bp(base) && insn.memory_index() == Register::None {
                        st.bp.map(|bp| bp.wrapping_add(disp))
                    } else if is_sp(base) && insn.memory_index() == Register::None {
                        st.sp.map(|sp| sp.wrapping_add(disp))
                    } else {
                        None
                    };
                    return;
                }
                if is_sp(base) || (is_bp(base) && st.bp.is_some()) {
                    // A stack address taken: a callee or a store through it
                    // may now write any slot.
                    st.escaped = true;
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
                        if is_sp(src) {
                            st.escaped = true;
                        }
                        self.fits(st.reg(src), src.size())
                    }
                    OpKind::Memory => self.slot_of(st, insn).and_then(|s| st.slot(s)),
                    _ => None,
                };
                st.sp = st.sp.map(|sp| sp - w);
                // A push through a stack pointer the flow lost writes below
                // the stack pointer, under every live slot: nothing to forget.
                if let Some(sp) = st.sp {
                    st.set_slot(sp, w, w, v);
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
            if st.escaped {
                // The callee may write through the stack address it was
                // handed, anywhere in this frame.
                st.slots.clear();
            } else if self.width == 8
                && let Some(sp) = st.sp
            {
                // The callee's home area, just above its return address.
                st.slots
                    .retain(|&(k, _)| !(sp <= k && k < sp.wrapping_add(HOME_AREA)));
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
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            ) {
                written.push(used.register());
            }
        }
        let memory_written = info.used_memory().iter().any(|mem| {
            matches!(
                mem.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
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
        if memory_written {
            match (op0 == OpKind::Memory)
                .then(|| self.slot_of(st, insn))
                .flatten()
            {
                Some(slot) => {
                    let size = insn.memory_size().size() as i64;
                    st.set_slot(slot, if size == 0 { w } else { size }, w, None);
                }
                // A string instruction's `[rdi]`, or a write the flow
                // cannot place.
                None => self.unplaced_write(st, insn),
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

    /// Every address of the test page, as the queried calls: each test
    /// reads the calls it names.
    fn every_call() -> Vec<u64> {
        (TEXT..TEXT + 0x1000).collect()
    }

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
        facts_of(TEXT, width, &memory, &prepared, &mut budget, &every_call()).unwrap()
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
        // test dl,1; je +10; mov edx, 18h (the size); call rel32; ret
        let b = [
            0xf6, 0xc2, 0x01, 0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        assert!(facts(&b, 8, &[]).deleting);
        // Fix round G4, M-3: the call not handed the size, `rdx` still the
        // flags (`if (flags & 1) g();`), is not `operator delete`.
        let b = [0xf6, 0xc2, 0x01, 0x74, 0x05, 0xe8, 0, 0, 0, 0, 0xc3];
        assert!(!facts(&b, 8, &[]).deleting);
        // mov rbx, rcx; mov edi, edx; call x; test dil, 1; je +8;
        // mov rcx, rbx; call y; ret
        let b = [
            0x48, 0x89, 0xcb, 0x89, 0xd7, 0xe8, 0, 0, 0, 0, 0x40, 0xf6, 0xc7, 0x01, 0x74, 0x08,
            0x48, 0x8b, 0xcb, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        assert!(facts(&b, 8, &[]).deleting);
        // Fix round G4, M-3: the same with the guarded call not handed
        // `this` (`virtual void f(int flags) { if (flags & 1) g(); }`).
        let b = [
            0x89, 0xd7, 0xe8, 0, 0, 0, 0, 0x40, 0xf6, 0xc7, 0x01, 0x74, 0x05, 0xe8, 0, 0, 0, 0,
            0xc3,
        ];
        assert!(!facts(&b, 8, &[]).deleting, "g() receives no this");
        // mov [rsp+10h], edx; sub rsp, 28h; mov eax, [rsp+38h]; and eax, 1;
        // test eax, eax; je +10; mov edx, 18h; call; add rsp, 28h; ret
        let b = [
            0x89, 0x54, 0x24, 0x10, 0x48, 0x83, 0xec, 0x28, 0x8b, 0x44, 0x24, 0x38, 0x83, 0xe0,
            0x01, 0x85, 0xc0, 0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x48, 0x83, 0xc4,
            0x28, 0xc3,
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
        // je +6; push esi; call; pop esi; ret 4
        let mut b = vec![0xf6, 0x44, 0x24, 0x04, 0x01, 0x56, 0x8b, 0xf1, 0xc7, 0x06];
        b.extend((H32 as u32).to_le_bytes());
        b.extend([0x74, 0x06, 0x56, 0xe8, 0, 0, 0, 0, 0x5e, 0xc2, 0x04, 0x00]);
        let f = facts(&b, 4, &[H32]);
        assert!(f.deleting);
        assert_eq!(f.this_heads, vec![H32]);
        // push ebp; mov ebp,esp; push ecx; mov [ebp-4],ecx; mov eax,[ebp+8];
        // and eax,1; je +8; push dword [ebp-4]; call; mov eax,[ebp-4];
        // mov dword [eax],H; leave; ret 4
        let mut b = vec![
            0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0x08, 0x83, 0xe0, 0x01, 0x74,
            0x08, 0xff, 0x75, 0xfc, 0xe8, 0, 0, 0, 0, 0x8b, 0x45, 0xfc, 0xc7, 0x00,
        ];
        b.extend((H32 as u32).to_le_bytes());
        b.extend([0xc9, 0xc2, 0x04, 0x00]);
        let f = facts(&b, 4, &[H32]);
        assert!(f.deleting);
        assert_eq!(f.this_heads, vec![H32]);
    }

    /// `facts` with each head at its own offset.
    fn facts_at(bytes: &[u8], width: u8, heads: &[(u64, i64)]) -> FnFacts {
        let mut memory = OwnedMemory::new();
        memory.map(TEXT, 0x1000, Permission::ALL).unwrap();
        memory.write(TEXT, bytes).unwrap();
        let mut heads: Vec<VftableHead> = heads
            .iter()
            .map(|&(h, offset)| {
                let mut v = VftableHead::primary(h, width);
                v.offset = offset;
                v
            })
            .collect();
        heads.sort_by_key(|h| (h.head, h.width));
        let prepared = Prepared::from_heads(heads);
        let mut budget = Budget::new(MAX_FLOW_STEPS);
        facts_of(TEXT, width, &memory, &prepared, &mut budget, &every_call()).unwrap()
    }

    /// Fix round G3, C1's amplifier: a head stored at `this + 16` is the
    /// vptr of the object `this` points at only when 16 is the head's own
    /// offset; otherwise it is a store through `this` that may be the
    /// vptr (the may-set), never one that is (the must-set).
    #[test]
    fn a_store_through_this_counts_only_at_the_heads_offset() {
        let mut b = lea_rip(0, TEXT, HEAD);
        b.extend([0x48, 0x89, 0x41, 0x10]); // mov [rcx+10h], rax
        b.extend([0xe8, 0, 0, 0, 0, 0xc3]); // call; ret
        let call = TEXT + 11;
        let f = facts_at(&b, 8, &[(HEAD, 0)]);
        assert!(f.this_heads.is_empty());
        let c = f.call(call).unwrap();
        assert!(c.must.is_empty());
        assert_eq!(c.may, vec![HEAD]);
        let f = facts_at(&b, 8, &[(HEAD, 0x10)]);
        assert_eq!(f.this_heads, vec![HEAD]);
        assert_eq!(f.call(call).unwrap().must, vec![HEAD]);
    }

    /// Fix round G3, C2: a call reached only by a backward branch has no
    /// known state; an indirect jump through a register opens the flow; a
    /// call through a vftable at the end (`jmp [rdx+8]`) does not.
    #[test]
    fn a_back_edge_call_is_unknown_and_a_table_jump_opens_the_flow() {
        // jmp +5 -> 7; call (2); ret (7)?: 0: jmp +6 -> 8; 2: call; 7: ret;
        // 8: jmp -> 2
        let b = [0xeb, 0x06, 0xe8, 0, 0, 0, 0, 0xc3, 0xeb, 0xf8];
        let f = facts(&b, 8, &[]);
        assert!(!f.call(TEXT + 2).unwrap().known);
        assert!(!f.open);
        // lea rax, [rip+0]; jmp rax
        let b = [0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xff, 0xe0];
        assert!(facts(&b, 8, &[]).open);
        // jmp qword ptr [rdx+8]: a tail call through a vftable.
        let b = [0xff, 0x62, 0x08];
        assert!(!facts(&b, 8, &[]).open);
        // x86: jmp dword ptr [eax*4+table]
        let b = [0xff, 0x24, 0x85, 0, 0x10, 0x40, 0];
        assert!(facts(&b, 4, &[]).open);
    }

    /// Fix round G3, M3: `test dh, 1` tests bit 8 of the flags argument, not
    /// its low bit; and a test on one path does not guard a call on
    /// another that the walk visits next in address order.
    #[test]
    fn the_flag_test_is_the_low_bit_and_belongs_to_its_path() {
        // test dh, 1; je +5; call; ret
        let b = [0xf6, 0xc6, 0x01, 0x74, 0x05, 0xe8, 0, 0, 0, 0, 0xc3];
        assert!(!facts(&b, 8, &[]).deleting);
        // 0: cmp ecx, 0; 3: je +4 -> 9; 5: test dl, 1; 8: ret;
        // 9: je +5; 11: call; 16: ret
        let b = [
            0x83, 0xf9, 0x00, 0x74, 0x04, 0xf6, 0xc2, 0x01, 0xc3, 0x74, 0x05, 0xe8, 0, 0, 0, 0,
            0xc3,
        ];
        assert!(!facts(&b, 8, &[]).deleting);
    }

    /// Fix round G3, M2: a slot is forgotten by a write that overlaps it, by
    /// a call once a stack address has been taken, and when it lies in the
    /// callee's home area; a spill above the home area survives a call.
    #[test]
    fn a_slot_is_forgotten_where_it_may_be_written() {
        // mov [rsp+8], rcx; sub rsp, 28h; <mid>; mov rax, [rsp+30h];
        // lea rcx, [head]; mov [rax], rcx; add rsp, 28h; ret
        let with = |mid: &[u8]| -> FnFacts {
            let mut b = vec![0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0x83, 0xec, 0x28];
            b.extend_from_slice(mid);
            b.extend([0x48, 0x8b, 0x44, 0x24, 0x30]);
            let at = TEXT + b.len() as u64;
            b.extend(lea_rip(1, at, HEAD));
            b.extend([0x48, 0x89, 0x08, 0x48, 0x83, 0xc4, 0x28, 0xc3]);
            facts(&b, 8, &[HEAD])
        };
        let call = [0xe8, 0, 0, 0, 0];
        assert_eq!(with(&call).this_heads, vec![HEAD], "above the home area");
        // lea rdx, [rsp+20h]: a stack address taken, then a call.
        let mut escaped = vec![0x48, 0x8d, 0x54, 0x24, 0x20];
        escaped.extend(call);
        assert!(with(&escaped).this_heads.is_empty(), "escaped");
        // mov byte ptr [rsp+34h], 0: inside the spilled `this`.
        assert!(
            with(&[0xc6, 0x44, 0x24, 0x34, 0x00]).this_heads.is_empty(),
            "overlapped"
        );
        // The spill in the callee's home area: mov [rsp+10h], rcx after the
        // frame is made, a call, then a reload.
        let mut b = vec![0x48, 0x83, 0xec, 0x28, 0x48, 0x89, 0x4c, 0x24, 0x10];
        b.extend(call);
        b.extend([0x48, 0x8b, 0x44, 0x24, 0x10]);
        let at = TEXT + b.len() as u64;
        b.extend(lea_rip(1, at, HEAD));
        b.extend([0x48, 0x89, 0x08, 0x48, 0x83, 0xc4, 0x28, 0xc3]);
        assert!(facts(&b, 8, &[HEAD]).this_heads.is_empty(), "home area");
    }

    /// Fix round G3, M2: an x86 callee that moves the stack pointer by
    /// other than its `ret` (`__chkstk`'s `xchg esp, eax`) leaves the
    /// caller's stack pointer unknown; one that only pops leaves it known.
    #[test]
    fn a_callee_that_moves_the_stack_pointer_is_not_believed() {
        let mut memory = OwnedMemory::new();
        memory.map(TEXT, 0x1000, Permission::ALL).unwrap();
        // xchg esp, eax; ret
        memory.write(TEXT, &[0x94, 0xc3]).unwrap();
        // push ecx; pop ecx; ret 8
        memory
            .write(TEXT + 0x10, &[0x51, 0x59, 0xc2, 0x08, 0x00])
            .unwrap();
        // push ebp; mov ebp, esp; push esi; pop esi; mov esp, ebp; pop ebp;
        // ret: an epilogue restores the frame, the pops are known.
        memory
            .write(
                TEXT + 0x20,
                &[0x55, 0x8b, 0xec, 0x56, 0x5e, 0x8b, 0xe5, 0x5d, 0xc3],
            )
            .unwrap();
        // sub esp, eax; ret
        memory.write(TEXT + 0x30, &[0x2b, 0xe0, 0xc3]).unwrap();
        let mut budget = Budget::new(MAX_FLOW_STEPS);
        assert_eq!(ret_pops(TEXT, &memory, &mut budget), Some(None));
        assert_eq!(ret_pops(TEXT + 0x10, &memory, &mut budget), Some(Some(8)));
        assert_eq!(ret_pops(TEXT + 0x20, &memory, &mut budget), Some(Some(0)));
        assert_eq!(ret_pops(TEXT + 0x30, &memory, &mut budget), Some(None));
    }

    /// Fix round G3: the x86 `/O1` scalar deleting destructor of the
    /// witness's `Phase` — `push esi; mov esi, ecx; call ~Phase;
    /// test byte ptr [esp+8], 1; je; …` — whose `~Phase` ends in the
    /// epilogue `mov esp, ebp; pop ebp; ret`: still the deleting shape (the
    /// first draft of the `__chkstk` rule read that epilogue as a moved
    /// stack pointer and lost the flag).
    #[test]
    fn the_x86_deleting_destructor_after_a_framed_destructor() {
        let mut b = vec![0x56, 0x8b, 0xf1, 0xe8];
        // call rel32 to TEXT+0x40
        b.extend(((0x40i32) - 8).to_le_bytes());
        b.extend([
            0xf6, 0x44, 0x24, 0x08, 0x01, 0x74, 0x0a, 0x6a, 0x08, 0x56, 0xe8,
        ]);
        b.extend(((0x50i32) - 0x17).to_le_bytes());
        b.extend([0x59, 0x59, 0x8b, 0xc6, 0x5e, 0xc2, 0x04, 0x00]);
        b.resize(0x40, 0xcc);
        // ~Phase: push ebp; mov ebp, esp; mov esp, ebp; pop ebp; ret
        b.extend([0x55, 0x8b, 0xec, 0x8b, 0xe5, 0x5d, 0xc3]);
        b.resize(0x50, 0xcc);
        // operator delete: ret
        b.push(0xc3);
        assert!(facts(&b, 4, &[]).deleting);
    }

    /// Fix round G4, M-2: a loop head a backward branch joins (an `/O2`
    /// rotated loop, entered forward) is not known: a call in the loop is
    /// reached on paths the forward walk has not seen.
    #[test]
    fn a_call_at_a_loop_head_entered_forward_is_unknown() {
        // 0: call (5) ; 5: dec ecx (2); 7: jne -> 0 (2); 9: ret
        let b = [0xe8, 0, 0, 0, 0, 0xff, 0xc9, 0x75, 0xf7, 0xc3];
        let f = facts(&b, 8, &[]);
        assert!(!f.call(TEXT).unwrap().known);
        // Without the back edge the same call is known.
        let b = [0xe8, 0, 0, 0, 0, 0xff, 0xc9, 0x90, 0x90, 0xc3];
        assert!(facts(&b, 8, &[]).call(TEXT).unwrap().known);
    }

    /// Fix round G4, I-1: only the queried calls' sets are recorded, and
    /// each set element cloned is a step of the budget.
    #[test]
    fn only_the_queried_calls_are_recorded_and_their_sets_charged() {
        // lea rax,[head]; mov [rcx],rax; then 64 calls; ret
        let mut b = lea_rip(0, TEXT, HEAD);
        b.extend([0x48, 0x89, 0x01]);
        for _ in 0..64 {
            b.extend([0xe8, 0, 0, 0, 0]);
        }
        b.push(0xc3);
        let mut memory = OwnedMemory::new();
        memory.map(TEXT, 0x1000, Permission::ALL).unwrap();
        memory.write(TEXT, &b).unwrap();
        let prepared = Prepared::from_heads(vec![VftableHead::primary(HEAD, 8)]);
        let run = |queries: &[u64]| {
            let mut budget = Budget::new(MAX_FLOW_STEPS);
            let f = facts_of(TEXT, 8, &memory, &prepared, &mut budget, queries).unwrap();
            (f.calls.len(), MAX_FLOW_STEPS - budget.left())
        };
        let (none, base) = run(&[]);
        let (one, with_one) = run(&[TEXT + 10]);
        let all: Vec<u64> = (0..64).map(|k| TEXT + 10 + 5 * k).collect();
        let (every, with_all) = run(&all);
        assert_eq!((none, one, every), (0, 1, 64));
        // must {head} + may {head} + 1 per recorded call.
        assert_eq!(with_one - base, 3);
        assert_eq!(with_all - base, 3 * 64);
    }

    /// Fix round G4, I-3: a deleting destructor that also tests bit 1 of its
    /// flags (`test dl, 2`: the vector deleting destructor's array branch)
    /// is the vector shape; the scalar one is not.
    #[test]
    fn the_vector_deleting_destructor_is_told_by_its_bit_one_test() {
        // test dl,2; je +0; test dl,1; je +10; mov edx,18h; call; ret
        let b = [
            0xf6, 0xc2, 0x02, 0x74, 0x00, 0xf6, 0xc2, 0x01, 0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8,
            0, 0, 0, 0, 0xc3,
        ];
        let f = facts(&b, 8, &[]);
        assert!(f.deleting && f.vector);
        let b = [
            0xf6, 0xc2, 0x01, 0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        let f = facts(&b, 8, &[]);
        assert!(f.deleting && !f.vector);
    }

    /// Fix round G4: the x86 SEH registration (`lea eax, [ebp-0Ch];
    /// mov fs:[0], eax`) at a vector deleting destructor's entry writes the
    /// TEB, not a slot: the flags argument at `[ebp+8]` is still read, so its
    /// bit-1 and low-bit tests are found.
    #[test]
    fn an_seh_registration_does_not_forget_the_flags() {
        // push ebp; mov ebp,esp; lea eax,[ebp-0Ch]; mov fs:[0],eax;
        // mov esi,ecx; mov edi,[ebp+8]; and edi,1; test byte [ebp+8],2;
        // je +0; test edi,edi; je +6; push esi; call; ret 4
        let b = [
            0x55, 0x8b, 0xec, 0x8d, 0x45, 0xf4, 0x64, 0xa3, 0, 0, 0, 0, 0x8b, 0xf1, 0x8b, 0x7d,
            0x08, 0x83, 0xe7, 0x01, 0xf6, 0x45, 0x08, 0x02, 0x74, 0x00, 0x85, 0xff, 0x74, 0x06,
            0x56, 0xe8, 0, 0, 0, 0, 0xc2, 0x04, 0x00,
        ];
        let f = facts(&b, 4, &[]);
        assert!(f.deleting && f.vector);
    }

    /// Fix round G5, M-2: a `loop`, `loopcc` or `jrcxz` back to a call makes
    /// that call a loop head too.
    #[test]
    fn a_loop_instruction_back_edge_makes_a_loop_head() {
        // 0: call (5); 5: loop -> 0 (2: E2 F9); 7: ret
        let b = [0xe8, 0, 0, 0, 0, 0xe2, 0xf9, 0xc3];
        assert!(!facts(&b, 8, &[]).call(TEXT).unwrap().known);
        // 0: call; 5: jrcxz -> 0 (E3 F9); 7: ret
        let b = [0xe8, 0, 0, 0, 0, 0xe3, 0xf9, 0xc3];
        assert!(!facts(&b, 8, &[]).call(TEXT).unwrap().known);
    }

    /// An x86 scalar deleting destructor whose first call goes through
    /// `call_bytes` (6 bytes: `call [IAT]` or `call [eax+IAT]`) to a callee
    /// that pops the argument it was pushed (`ret 4`); `layout` writes the
    /// IAT, thunks and callee into the code after the function. Whether the
    /// census reads it as the deleting shape: only when the callee's pops
    /// are known can `[esp+8]` after the call be the flags.
    fn deleting_through(call_bytes: [u8; 6], layout: &dyn Fn(&mut Vec<u8>)) -> bool {
        // 0: push esi; 1: mov esi, ecx; 3: push 0; 5: call ...;
        // b: test byte ptr [esp+8], 1; 10: je +0a; 12: push 8; 14: push esi;
        // 15: call delete (0x50); 1a: pop ecx; pop ecx; 1c: mov eax, esi;
        // 1e: pop esi; 1f: ret 4
        let mut b = vec![0x56, 0x8b, 0xf1, 0x6a, 0x00];
        b.extend(call_bytes);
        b.extend([
            0xf6, 0x44, 0x24, 0x08, 0x01, 0x74, 0x0a, 0x6a, 0x08, 0x56, 0xe8,
        ]);
        b.extend((0x50i32 - 0x1a).to_le_bytes());
        b.extend([0x59, 0x59, 0x8b, 0xc6, 0x5e, 0xc2, 0x04, 0x00]);
        b.resize(0x40, 0xcc);
        b.extend([0xc2, 0x04, 0x00]); // 0x40: the callee, ret 4
        b.resize(0x50, 0xcc);
        b.push(0xc3); // 0x50: operator delete
        b.resize(0x80, 0xcc);
        layout(&mut b);
        facts(&b, 4, &[]).deleting
    }

    fn put32(b: &mut Vec<u8>, at: usize, v: u64) {
        if b.len() < at + 4 {
            b.resize(at + 4, 0xcc);
        }
        b[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
    }

    /// K2 mutation sweep: an x86 call through the import address table
    /// (`call [IAT]`) is a call whose callee's `ret imm16` is read — past a
    /// `jmp` thunk or a `jmp [IAT]` thunk, and up to the scan's length — so
    /// the stack pointer after it is known. A call through a register-based
    /// operand, or a thunk that jumps through one, is not followed.
    #[test]
    fn a_call_through_the_import_table_is_followed_to_its_callee() {
        let iat = TEXT + 0x80;
        let direct = |at: u64| {
            let mut c = [0xff, 0x15, 0, 0, 0, 0];
            c[2..].copy_from_slice(&(at as u32).to_le_bytes());
            c
        };
        let based = {
            let mut c = [0xff, 0x90, 0, 0, 0, 0];
            c[2..].copy_from_slice(&(iat as u32).to_le_bytes());
            c
        };
        // The IAT names the callee.
        assert!(deleting_through(direct(iat), &|b| put32(
            b,
            0x80,
            TEXT + 0x40
        )));
        // The IAT names a `jmp [IAT2]` thunk at 0x90; IAT2 (0x88) the callee.
        assert!(deleting_through(direct(iat), &|b| {
            put32(b, 0x80, TEXT + 0x90);
            put32(b, 0x88, TEXT + 0x40);
            b.resize(0x96, 0xcc);
            b[0x90..0x92].copy_from_slice(&[0xff, 0x25]);
            put32(b, 0x92, TEXT + 0x88);
        }));
        // The IAT names a `jmp rel8` thunk at 0xa0 to the callee.
        assert!(deleting_through(direct(iat), &|b| {
            put32(b, 0x80, TEXT + 0xa0);
            b.resize(0xa2, 0xcc);
            b[0xa0..0xa2].copy_from_slice(&[0xeb, (0x40i32 - 0xa2) as u8]);
        }));
        // The callee's `ret 4` 600 bytes in (200 three-byte nops).
        assert!(deleting_through(direct(iat), &|b| {
            put32(b, 0x80, TEXT + 0x100);
            b.resize(0x100, 0xcc);
            for _ in 0..200 {
                b.extend([0x0f, 0x1f, 0x00]);
            }
            b.extend([0xc2, 0x04, 0x00]);
        }));
        // `call [eax+IAT]`: not an import, not followed.
        assert!(!deleting_through(based, &|b| put32(b, 0x80, TEXT + 0x40)));
        // A thunk `jmp [eax+IAT2]`: not followed.
        assert!(!deleting_through(direct(iat), &|b| {
            put32(b, 0x80, TEXT + 0x90);
            put32(b, 0x88, TEXT + 0x40);
            b.resize(0x96, 0xcc);
            b[0x90..0x92].copy_from_slice(&[0xff, 0xa0]);
            put32(b, 0x92, TEXT + 0x88);
        }));
    }

    /// K2 mutation sweep: `test dh, 1` reads bits 8 to 15 of the flags
    /// register, never the low bit: with the size handed to the guarded
    /// call it is still not the deleting shape (the low-bit test is).
    #[test]
    fn a_high_byte_test_is_not_the_flag_test() {
        // test dh, 1; je +10; mov edx, 18h; call; ret
        let b = [
            0xf6, 0xc6, 0x01, 0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        assert!(!facts(&b, 8, &[]).deleting);
        let mut low = b;
        low[1] = 0xc2; // test dl, 1
        assert!(facts(&low, 8, &[]).deleting);
    }

    /// K2 mutation sweep: a slot is forgotten only by a write that
    /// overlaps it: a byte written just past the spilled `this` keeps it;
    /// and a join of two paths that agree on the stack pointer keeps the
    /// frame's slots readable.
    #[test]
    fn a_write_just_past_a_slot_and_an_agreeing_join_keep_it() {
        let with = |mid: &[u8]| -> FnFacts {
            let mut b = vec![0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0x83, 0xec, 0x28];
            b.extend_from_slice(mid);
            b.extend([0x48, 0x8b, 0x44, 0x24, 0x30]);
            let at = TEXT + b.len() as u64;
            b.extend(lea_rip(1, at, HEAD));
            b.extend([0x48, 0x89, 0x08, 0x48, 0x83, 0xc4, 0x28, 0xc3]);
            facts(&b, 8, &[HEAD])
        };
        // mov byte ptr [rsp+38h], 0: the byte after the spill at 30h.
        assert_eq!(with(&[0xc6, 0x44, 0x24, 0x38, 0x00]).this_heads, vec![HEAD]);
        // test edx, edx; je +0: two paths, one stack pointer.
        assert_eq!(with(&[0x85, 0xd2, 0x74, 0x00]).this_heads, vec![HEAD]);
    }

    /// K2 mutation sweep: a join of a path the walk followed from the entry
    /// and one from a loop head (not known) is not known.
    #[test]
    fn a_join_with_an_unknown_path_is_unknown() {
        // 0: cmp ecx, 0; 3: je -> a; 5: nop (the loop head); 6: dec ecx;
        // 8: jne -> 5; a: call; f: ret
        let b = [
            0x83, 0xf9, 0x00, 0x74, 0x05, 0x90, 0xff, 0xc9, 0x75, 0xfb, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        assert!(!facts(&b, 8, &[]).call(TEXT + 0xa).unwrap().known);
    }

    /// K2 mutation sweep: on x64 a call may change `r8`..`r11`: `this`
    /// copied into `r8` before a call is not `this` after it.
    #[test]
    fn r8_is_volatile_across_an_x64_call() {
        // mov r8, rcx; call; lea rax, [head]; mov [r8], rax; ret
        let mut b = vec![0x4c, 0x8b, 0xc1, 0xe8, 0, 0, 0, 0];
        let at = TEXT + b.len() as u64;
        b.extend(lea_rip(0, at, HEAD));
        b.extend([0x49, 0x89, 0x00, 0xc3]);
        assert!(facts(&b, 8, &[HEAD]).this_heads.is_empty());
        // Without the call, r8 still holds `this`.
        let mut b = vec![0x4c, 0x8b, 0xc1];
        let at = TEXT + b.len() as u64;
        b.extend(lea_rip(0, at, HEAD));
        b.extend([0x49, 0x89, 0x00, 0xc3]);
        assert_eq!(facts(&b, 8, &[HEAD]).this_heads, vec![HEAD]);
    }

    /// K2 mutation sweep (fix round G5's charge): the window `facts_of`
    /// reads is charged a step per 64 bytes — a 4 KiB window, 64 steps, on
    /// top of the flow's own read of it, whatever the function's few
    /// instructions cost.
    #[test]
    fn the_window_read_is_charged_a_step_per_64_bytes() {
        let mut memory = OwnedMemory::new();
        memory.map(TEXT, 0x1000, Permission::ALL).unwrap();
        memory.write(TEXT, &[0xc3]).unwrap();
        let prepared = Prepared::from_heads(Vec::new());
        let mut budget = Budget::new(MAX_FLOW_STEPS);
        facts_of(TEXT, 8, &memory, &prepared, &mut budget, &[]).unwrap();
        let spent = MAX_FLOW_STEPS - budget.left();
        // The flow's own read of the window (64) and this one's (64), and
        // the one instruction.
        assert!((128..128 + 8).contains(&spent), "{spent}");
    }

    /// K2 mutation sweep: only a backward branch makes a loop head — a
    /// forward `je` to a call, or a `call` back to the function's entry
    /// (recursion, not a branch), leaves the call known.
    #[test]
    fn only_a_backward_branch_makes_a_loop_head() {
        // 0: test edx, edx; 2: je -> 9; 4: nop x5; 9: call; e: ret
        let b = [
            0x85, 0xd2, 0x74, 0x05, 0x90, 0x90, 0x90, 0x90, 0x90, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        assert!(facts(&b, 8, &[]).call(TEXT + 9).unwrap().known);
        // 0: nop; 1: call 0; 6: ret
        let mut b = vec![0x90, 0xe8];
        b.extend((-6i32).to_le_bytes());
        b.push(0xc3);
        assert!(facts(&b, 8, &[]).call(TEXT + 1).unwrap().known);
    }

    /// K2 mutation sweep: what a callee does to the stack pointer before its
    /// `ret imm16`. Only a write *to* `esp` is believed to move it — an
    /// exchange or an add of other registers is not one; `mov esp, eax` is;
    /// an `int3` or a jump through a register ends the scan with nothing
    /// known, whatever follows.
    #[test]
    fn only_a_write_to_the_stack_pointer_unsettles_a_callee() {
        let pops = |code: &[u8]| {
            let mut memory = OwnedMemory::new();
            memory.map(TEXT, 0x1000, Permission::ALL).unwrap();
            memory.write(TEXT, code).unwrap();
            let mut budget = Budget::new(MAX_FLOW_STEPS);
            ret_pops(TEXT, &memory, &mut budget).unwrap()
        };
        // xchg ebx, eax; ret 4
        assert_eq!(pops(&[0x93, 0xc2, 0x04, 0x00]), Some(4));
        // add eax, ebx; ret 4
        assert_eq!(pops(&[0x01, 0xd8, 0xc2, 0x04, 0x00]), Some(4));
        // mov esp, eax; ret
        assert_eq!(pops(&[0x8b, 0xe0, 0xc3]), None);
        // int3; ret 4
        assert_eq!(pops(&[0xcc, 0xc2, 0x04, 0x00]), None);
        // jmp eax; ret 4
        assert_eq!(pops(&[0xff, 0xe0, 0xc2, 0x04, 0x00]), None);
    }

    /// K2 mutation sweep: an x86 frame slot written through `ebp` at a
    /// negative displacement is the slot read through `esp` at the same
    /// address: `push ebp; mov ebp, esp; push ecx; mov [ebp-4], ecx;
    /// mov eax, [esp]; lea edx, head; mov [eax], edx`.
    #[test]
    fn a_negative_displacement_names_the_same_slot_through_either_base() {
        let head = HEAD;
        let mut b = vec![0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x04, 0x24];
        // mov edx, head (imm32); mov [eax], edx
        b.push(0xba);
        b.extend((head as u32).to_le_bytes());
        b.extend([0x89, 0x10, 0x59, 0x5d, 0xc3]);
        assert_eq!(facts(&b, 4, &[head]).this_heads, vec![head]);
    }

    /// K2 mutation sweep: a memory operand with an index register is no
    /// stack slot — `mov rax, [rsp+rbx+8]` does not read the spilled `this`
    /// at `[rsp+8]`.
    #[test]
    fn an_indexed_operand_is_no_stack_slot() {
        // mov [rsp+8], rcx; mov rax, [rsp+rbx+8]; lea rcx, [head]; mov [rax], rcx; ret
        let mut b = vec![0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0x8b, 0x44, 0x1c, 0x08];
        let at = TEXT + b.len() as u64;
        b.extend(lea_rip(1, at, HEAD));
        b.extend([0x48, 0x89, 0x08, 0xc3]);
        assert!(facts(&b, 8, &[HEAD]).this_heads.is_empty());
        // Without the index it is the slot.
        let mut b = vec![0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0x8b, 0x44, 0x24, 0x08];
        let at = TEXT + b.len() as u64;
        b.extend(lea_rip(1, at, HEAD));
        b.extend([0x48, 0x89, 0x08, 0xc3]);
        assert_eq!(facts(&b, 8, &[HEAD]).this_heads, vec![HEAD]);
    }

    /// K2 mutation sweep: `this` is a pointer, followed only in a register
    /// of the pointer's width (`mov eax, ecx` on x64 truncates it); the
    /// flags are followed in 32 or 64 bits, not in a byte register.
    #[test]
    fn a_value_is_followed_only_in_a_register_it_fits() {
        // mov eax, ecx; lea rdx, [head]; mov [rax], rdx; ret
        let mut b = vec![0x89, 0xc8];
        let at = TEXT + b.len() as u64;
        b.extend(lea_rip(2, at, HEAD));
        b.extend([0x48, 0x89, 0x10, 0xc3]);
        assert!(facts(&b, 8, &[HEAD]).this_heads.is_empty());
        // mov al, dl; test al, 1; je +10; mov edx, 18h; call; ret
        let b = [
            0x88, 0xd0, 0xa8, 0x01, 0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        assert!(!facts(&b, 8, &[]).deleting);
        // mov eax, edx; test al, 1 reads the low byte of a 32-bit copy.
        let b = [
            0x89, 0xd0, 0xa8, 0x01, 0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        assert!(facts(&b, 8, &[]).deleting);
    }

    /// K2 mutation sweep: the deleting shape's flag tests — `bt edx, 0`
    /// counts; a low bit (`and eax, 1`) is tested by `test eax, eax`, not by
    /// `test eax, ebx`.
    #[test]
    fn the_flag_test_shapes_bt_and_a_tested_low_bit() {
        // bt edx, 0; jae +10; mov edx, 18h; call; ret
        let b = [
            0x0f, 0xba, 0xe2, 0x00, 0x73, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        assert!(facts(&b, 8, &[]).deleting);
        // mov eax, edx; and eax, 1; test eax, <r>; je +10; mov edx, 18h; call; ret
        let low = |test: [u8; 2]| {
            let mut b = vec![0x89, 0xd0, 0x83, 0xe0, 0x01];
            b.extend(test);
            b.extend([0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3]);
            facts(&b, 8, &[]).deleting
        };
        assert!(low([0x85, 0xc0]), "test eax, eax");
        assert!(!low([0x85, 0xd8]), "test eax, ebx");
    }

    /// K2 mutation sweep: the guarded call must come within twelve
    /// instructions of the branch that guards it, wherever in the function
    /// that branch is.
    #[test]
    fn the_guarded_call_lies_within_the_guard_window() {
        // nop x20; test dl, 1; je; nop x<n>; mov edx, 18h; call; ret
        let shape = |n: usize| {
            let mut b = vec![0x90; 20];
            b.extend([0xf6, 0xc2, 0x01, 0x74, (n + 5 + 5) as u8]);
            b.extend(std::iter::repeat_n(0x90, n));
            b.extend([0xba, 0x18, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3]);
            facts(&b, 8, &[]).deleting
        };
        assert!(shape(9), "the call 11 instructions after the branch");
        assert!(!shape(13), "the call 15 instructions after the branch");
    }

    /// x64: `mov [rsp+8], rcx` (the spill), `mid`, then a reload of the
    /// spill and a store of the head through it — `reload` names the reload
    /// (`mov rax, [rsp+8]` unless the frame moved), `lea rcx, [head];
    /// mov [rax], rcx; ret`. The heads stored through `this`: whether the
    /// spilled `this` survived `mid`.
    fn spill_survives(mid: &[u8], reload: &[u8]) -> bool {
        let mut b = vec![0x48, 0x89, 0x4c, 0x24, 0x08];
        b.extend_from_slice(mid);
        b.extend_from_slice(reload);
        let at = TEXT + b.len() as u64;
        b.extend(lea_rip(1, at, HEAD));
        b.extend([0x48, 0x89, 0x08, 0xc3]);
        facts(&b, 8, &[HEAD]).this_heads == vec![HEAD]
    }

    const RELOAD_RSP8: [u8; 5] = [0x48, 0x8b, 0x44, 0x24, 0x08]; // mov rax, [rsp+8]
    const RELOAD_RBP16: [u8; 4] = [0x48, 0x8b, 0x45, 0x10]; // mov rax, [rbp+16]

    /// K2 mutation sweep: how the frame's registers move the stack pointer
    /// the spill is read back through.
    #[test]
    fn the_stack_pointer_follows_the_frame() {
        // Nothing: read back.
        assert!(spill_survives(&[], &RELOAD_RSP8));
        // push rbx; pop rbx: the pop restores the stack pointer.
        assert!(spill_survives(&[0x53, 0x5b], &RELOAD_RSP8));
        // add rax, 8: not the stack pointer.
        assert!(spill_survives(&[0x48, 0x83, 0xc0, 0x08], &RELOAD_RSP8));
        // lea rsp, [rsp-10h]: the stack pointer moved by -16.
        assert!(spill_survives(
            &[0x48, 0x8d, 0x64, 0x24, 0xf0],
            &[0x48, 0x8b, 0x44, 0x24, 0x18]
        ));
        // lea rsp, [rax]: lost.
        assert!(!spill_survives(&[0x48, 0x8d, 0x20], &RELOAD_RSP8));
        // push rbp; mov rbp, rsp; sub rsp, 20h; leave: back where it was.
        assert!(spill_survives(
            &[0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0xc9],
            &RELOAD_RSP8
        ));
        // push rbp; mov rbp, rsp; sub rsp, 20h; mov rax, rbp: a copy of the
        // frame pointer moves no stack pointer.
        assert!(spill_survives(
            &[
                0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x48, 0x89, 0xe8
            ],
            &[0x48, 0x8b, 0x44, 0x24, 0x30]
        ));
        // push rbp; mov rbp, rsp; lea rsp, [rbp+rax]: lost (an index).
        assert!(!spill_survives(
            &[0x55, 0x48, 0x89, 0xe5, 0x48, 0x8d, 0x64, 0x05, 0x00],
            &[0x48, 0x8b, 0x44, 0x24, 0x10]
        ));
    }

    /// K2 mutation sweep: what forgets the spill — a write through a lost
    /// stack or frame pointer, a write through an unknown pointer once a
    /// stack address escaped, a call once one escaped (a copy of `rsp` or
    /// of a frame pointer set from it, or a `lea` of a frame address) — and
    /// what does not (a copy of another register, a byte written below it).
    #[test]
    fn what_may_overwrite_a_spill() {
        // push rbp; mov rbp, rsp; and rsp, -16; mov [rsp], rdx: the stack
        // pointer lost, the write may land anywhere in the frame.
        assert!(!spill_survives(
            &[
                0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xe4, 0xf0, 0x48, 0x89, 0x14, 0x24
            ],
            &RELOAD_RBP16
        ));
        // mov rbp, rax; mov [rbp], rdx: through a frame pointer not known.
        assert!(!spill_survives(
            &[0x48, 0x89, 0xc5, 0x48, 0x89, 0x55, 0x00],
            &RELOAD_RSP8
        ));
        // lea rdx, [rsp+8]; mov [rax], rdx: escaped, then a write through
        // an unknown pointer.
        assert!(!spill_survives(
            &[0x48, 0x8d, 0x54, 0x24, 0x08, 0x48, 0x89, 0x10],
            &RELOAD_RSP8
        ));
        // A frame: push rbp; mov rbp, rsp; sub rsp, 20h; <copy>; call.
        let framed = |copy: &[u8]| {
            let mut mid = vec![0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20];
            mid.extend_from_slice(copy);
            mid.extend([0xe8, 0, 0, 0, 0]);
            spill_survives(&mid, &RELOAD_RBP16)
        };
        assert!(framed(&[]), "nothing escaped");
        assert!(!framed(&[0x48, 0x89, 0xe3]), "mov rbx, rsp");
        assert!(!framed(&[0x48, 0x89, 0xeb]), "mov rbx, rbp");
        assert!(framed(&[0x48, 0x89, 0xc3]), "mov rbx, rax");
        assert!(framed(&[0x48, 0x8d, 0x50, 0x08]), "lea rdx, [rax+8]");
        // sub rsp, 28h; mov byte ptr [rsp+2fh], 0: the byte below the
        // spill (now at [rsp+30h]).
        assert!(spill_survives(
            &[0x48, 0x83, 0xec, 0x28, 0xc6, 0x44, 0x24, 0x2f, 0x00],
            &[0x48, 0x8b, 0x44, 0x24, 0x30]
        ));
    }

    /// K2 mutation sweep: which writes of a head are the vptr's store — the
    /// pointer-wide register or immediate (x86), through `this` or a `lea`
    /// copy of it — and which are not: a 32-bit half on x64, an x64
    /// immediate, a pointer-wide register loaded with a head only through
    /// its 32-bit half.
    #[test]
    fn which_writes_of_a_head_are_its_store() {
        let heads = |b: &[u8], width: u8| facts(b, width, &[HEAD]).this_heads;
        // x64: lea rax, [head]; mov [rcx], eax
        let mut b = lea_rip(0, TEXT, HEAD);
        b.extend([0x89, 0x01, 0xc3]);
        assert!(heads(&b, 8).is_empty(), "a 32-bit half");
        // x64: mov qword ptr [rcx], imm32 (the head's value)
        let mut b = vec![0x48, 0xc7, 0x01];
        b.extend((HEAD as u32).to_le_bytes());
        b.push(0xc3);
        assert!(heads(&b, 8).is_empty(), "an x64 immediate");
        // x64: mov eax, head; mov [rcx], rax
        let mut b = vec![0xb8];
        b.extend((HEAD as u32).to_le_bytes());
        b.extend([0x48, 0x89, 0x01, 0xc3]);
        assert!(heads(&b, 8).is_empty(), "loaded through its 32-bit half");
        // x64: mov rax, head (sign-extended imm32); mov [rcx], rax
        let mut b = vec![0x48, 0xc7, 0xc0];
        b.extend((HEAD as u32).to_le_bytes());
        b.extend([0x48, 0x89, 0x01, 0xc3]);
        assert_eq!(heads(&b, 8), vec![HEAD], "a pointer-wide load");
        // x64: lea rdx, [rcx]; lea rax, [head]; mov [rdx], rax
        let mut b = vec![0x48, 0x8d, 0x11];
        let at = TEXT + b.len() as u64;
        b.extend(lea_rip(0, at, HEAD));
        b.extend([0x48, 0x89, 0x02, 0xc3]);
        assert_eq!(heads(&b, 8), vec![HEAD], "through a lea of this");
        // x86: mov eax, head; mov [ecx], eax
        let mut b = vec![0xb8];
        b.extend((HEAD as u32).to_le_bytes());
        b.extend([0x89, 0x01, 0xc3]);
        assert_eq!(heads(&b, 4), vec![HEAD], "x86 register");
    }

    /// K2 mutation sweep: the walk carries a state along every edge — a
    /// conditional branch's to its target, an unconditional jump's to its
    /// target — and a `ret` ends its path (its state does not fall into the
    /// next instruction).
    #[test]
    fn a_state_follows_the_edges_of_the_flow() {
        // test edx, edx; je L; ret; L: call; ret — the call on the branch's
        // path only, from the entry: known.
        let b = [0x85, 0xd2, 0x74, 0x01, 0xc3, 0xe8, 0, 0, 0, 0, 0xc3];
        assert!(facts(&b, 8, &[]).call(TEXT + 5).unwrap().known);
        // jmp L; ret; L: call; ret
        let b = [0xeb, 0x01, 0xc3, 0xe8, 0, 0, 0, 0, 0xc3];
        assert!(facts(&b, 8, &[]).call(TEXT + 3).unwrap().known);
        // test edx, edx; je L; xor ecx, ecx; ret; L: lea rax, [head];
        // mov [rcx], rax; ret — `this` on the branch's path is kept: the
        // other path's cleared rcx ended at its ret.
        let mut b = vec![0x85, 0xd2, 0x74, 0x03, 0x31, 0xc9, 0xc3];
        let at = TEXT + b.len() as u64;
        b.extend(lea_rip(0, at, HEAD));
        b.extend([0x48, 0x89, 0x01, 0xc3]);
        assert_eq!(facts(&b, 8, &[HEAD]).this_heads, vec![HEAD]);
    }

    /// K2 mutation sweep: a low bit is followed in a 32- or 64-bit register
    /// only: `and dl, 1; test dl, dl` is not read as the flags' test.
    #[test]
    fn a_low_bit_in_a_byte_register_is_not_followed() {
        // and dl, 1; test dl, dl; je +10; mov edx, 18h; call; ret
        let b = [
            0x80, 0xe2, 0x01, 0x84, 0xd2, 0x74, 0x0a, 0xba, 0x18, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3,
        ];
        assert!(!facts(&b, 8, &[]).deleting);
    }
}
