//! A body of the image that throws a C++ exception and so never returns: a statically
//! linked `_CxxThrowException`, recognised by what it does rather than by its bytes.
//!
//! Every MSVC runtime throws by calling `RaiseException(0xE06D7363,
//! EXCEPTION_NONCONTINUABLE, n, args)`. A non-continuable raise never returns normally:
//! a handler that asks to continue gets `STATUS_NONCONTINUABLE_EXCEPTION` raised
//! instead. So a body every path of which reaches such a call before any `ret` never
//! returns normally, whatever its bytes after the call say (both the static x86 body of
//! today's runtime and an older one end in a `ret 8` that is never reached).
//!
//! The walk follows every path from the body's first byte. A call that is not the raise
//! is stepped over: it either returns, and the path goes on, or it does not, which only
//! helps the claim, or it unwinds past the body, which is not a normal return. A `ret`,
//! an indirect jump, a trap, a branch out of the image's code, an undecodable byte or
//! the budget running out refuses the body: silence is never a yes.
//!
//! The raise is a call through an import slot of `kernel32!RaiseException`, a `jmp
//! [slot]` stub on one, or, in a dump whose import calls were bound to direct calls, a
//! direct call to the address of that export in the process.
//!
//! At the raise, the code and flags must be proven constants on every path: on x86 the
//! two words at `ESP` (the last two pushes), on x64 `ecx` and `edx`.
//!
//! x86 tracks what it can prove and forgets the rest:
//! * the words the body put on the stack since `ESP` was last known; a call whose stack
//!   effect is not known makes `ESP` unknown, and what was pushed before it is
//!   forgotten;
//! * the dwords of its frame below `EBP`, which a `push [ebp+d]` reads back;
//! * a register holding a constant or a frame address: `push n; pop ecx`, `mov esi,
//!   imm`, `lea edi, [ebp+d]`;
//! * `rep movsd` from a constant address in a section of the image that is not
//!   writable, with no base relocation in the words it copies, a constant count and a
//!   frame destination, which fills the frame with those words. The direction flag is
//!   taken to be clear, as the calling convention guarantees at entry and across calls.
//!
//! Two assumptions are named rather than proven:
//! * a callee writes its caller's frame only through an address the caller gave it: a
//!   call forgets the frame once a frame address was pushed or stored, or is in a
//!   register other than `ESP` and `EBP` at the call;
//! * a store through `EBP` into the frame the prologue reserved (`push ebp; mov ebp,
//!   esp; sub esp, L`, `EBP` never written since), made while words are pushed and
//!   `ESP` is unknown, misses them because `ESP` stays at or below `EBP - L`; the answer
//!   says so ([`NoReturnBasis::RaisesCxxAssumingEspBelowFrame`]). Any other store whose
//!   address cannot be compared with the pushed words forgets them.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use iced_x86::{
    Code, FlowControl, Instruction, InstructionInfoFactory, OpAccess, OpKind, Register,
};
use remu64::memory::Permission;

use super::{NoReturnBasis, decode_in, follow_in};
use crate::pe_image::PeImage;
use crate::pe_relocations::relocation_blocks_typed;

/// The code of a C++ exception, `'msc' | 0xE0000000`.
const CXX_EXCEPTION_CODE: u32 = 0xE06D_7363;
/// `EXCEPTION_NONCONTINUABLE`.
const NONCONTINUABLE: u32 = 1;
/// How many instructions one body's walk decodes, over all its paths.
const STATIC_THROW_BUDGET: usize = 1024;
/// The most dwords one `rep movsd` is followed for.
const MOST_COPIED: u32 = 64;

/// Where the raise is: the import slots of `kernel32!RaiseException`, and its addresses
/// in the process a dump was taken of.
pub(crate) struct Raise<'a> {
    pub(crate) slots: &'a BTreeSet<u32>,
    pub(crate) addresses: &'a BTreeSet<u64>,
    /// The image's relocation sites, sorted, read from its directory once: `None` when
    /// the directory could not be read.
    pub(crate) relocations: &'a OnceLock<Option<Vec<u32>>>,
}

/// Every site the relocation directory of `image` names, sorted; `None` when the
/// directory cannot be read. `ABSOLUTE` entries are padding and name none.
fn relocation_sites(image: &PeImage) -> Option<Vec<u32>> {
    let (blocks, _) = relocation_blocks_typed(image).ok()?;
    let mut sites: Vec<u32> = blocks
        .iter()
        .flat_map(|block| {
            block
                .entries
                .iter()
                .filter(|(kind, _)| *kind != 0)
                .map(move |(_, offset)| block.page_rva.wrapping_add(u32::from(*offset)))
        })
        .collect();
    sites.sort_unstable();
    Some(sites)
}

impl Raise<'_> {
    pub(crate) fn is_empty(&self) -> bool {
        self.slots.is_empty() && self.addresses.is_empty()
    }
}

/// How `body`'s every path ends in a non-continuable raise of a C++ exception through
/// `raise`, or `None` when that is not proven.
pub(crate) fn raises_cxx(
    image: &PeImage,
    body: u32,
    raise: &Raise<'_>,
    bits: u32,
) -> Option<NoReturnBasis> {
    if raise.is_empty() {
        return None;
    }
    let body = follow_in(image, body, bits).ok()?;
    let frame = match bits {
        32 => prologue_frame(image, body),
        _ => None,
    };
    let relocations = match bits {
        32 => raise
            .relocations
            .get_or_init(|| relocation_sites(image))
            .as_deref(),
        _ => None,
    };
    let mut info = InstructionInfoFactory::new();
    let mut paths = vec![(body, State::entry(frame))];
    let mut seen = BTreeSet::new();
    let mut left = STATIC_THROW_BUDGET;
    let mut raised = false;
    let mut assumed = false;
    while let Some((at, mut state)) = paths.pop() {
        if !seen.insert((at, state.clone())) {
            continue;
        }
        left = left.checked_sub(1)?;
        if !image.is_code_rva(at) {
            return None;
        }
        let instruction = decode_in(image, at, bits)?;
        let next = instruction.next_ip() as u32;
        match instruction.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => {
                if is_raise(image, &instruction, raise, bits) {
                    let assumes = state.raises_cxx(bits)?;
                    raised = true;
                    assumed |= assumes;
                    continue;
                }
                state.after_call(bits);
                paths.push((next, state));
            }
            FlowControl::Next => {
                state.step(image, relocations, &instruction, bits, &mut info);
                paths.push((next, state));
            }
            FlowControl::UnconditionalBranch => {
                paths.push((instruction.near_branch_target() as u32, state));
            }
            FlowControl::ConditionalBranch => {
                // `loop` writes its counter.
                state.forget_written(&instruction, &mut info);
                paths.push((instruction.near_branch_target() as u32, state.clone()));
                paths.push((next, state));
            }
            _ => return None,
        }
    }
    match (raised, assumed) {
        (false, _) => None,
        (true, false) => Some(NoReturnBasis::RaisesCxx),
        (true, true) => Some(NoReturnBasis::RaisesCxxAssumingEspBelowFrame),
    }
}

/// Whether `call` goes to `kernel32!RaiseException`: through one of its slots, to a `jmp
/// [slot]` stub on one, or directly to its address in the process.
fn is_raise(image: &PeImage, call: &Instruction, raise: &Raise<'_>, bits: u32) -> bool {
    let slot = |instruction: &Instruction| match bits {
        64 => instruction
            .is_ip_rel_memory_operand()
            .then(|| u32::try_from(instruction.ip_rel_memory_address()).ok())
            .flatten(),
        _ => (instruction.memory_base() == Register::None
            && instruction.memory_index() == Register::None)
            .then(|| u64::from(instruction.memory_displacement32()).checked_sub(image.base()))
            .flatten()
            .and_then(|slot| u32::try_from(slot).ok()),
    };
    let (through, near, stub) = match bits {
        64 => (Code::Call_rm64, Code::Call_rel32_64, Code::Jmp_rm64),
        _ => (Code::Call_rm32, Code::Call_rel32_32, Code::Jmp_rm32),
    };
    let code = call.code();
    if code == through && call.op0_kind() == OpKind::Memory {
        return slot(call).is_some_and(|slot| raise.slots.contains(&slot));
    }
    if code != near {
        return false;
    }
    // The decoder counts from the RVA, so the target is an RVA, which may lie outside
    // the image: add the base the way the processor adds the displacement.
    let target = call.near_branch_target();
    let address = match bits {
        64 => image.base().wrapping_add(target),
        _ => u64::from((image.base() as u32).wrapping_add(target as u32)),
    };
    if raise.addresses.contains(&address) {
        return true;
    }
    follow_in(image, target as u32, bits)
        .ok()
        .and_then(|body| decode_in(image, body, bits))
        .filter(|jump| jump.code() == stub)
        .and_then(|jump| slot(&jump))
        .is_some_and(|slot| raise.slots.contains(&slot))
}

/// The size of the frame an x86 body's prologue reserves below `EBP`: `push ebp; mov
/// ebp, esp; sub esp, L` as its first three instructions.
fn prologue_frame(image: &PeImage, body: u32) -> Option<u32> {
    let push = decode_in(image, body, 32)?;
    if push.code() != Code::Push_r32 || push.op0_register() != Register::EBP {
        return None;
    }
    let mov = decode_in(image, push.next_ip() as u32, 32)?;
    let sets = matches!(mov.code(), Code::Mov_r32_rm32 | Code::Mov_rm32_r32)
        && mov.op0_register() == Register::EBP
        && mov.op1_register() == Register::ESP;
    if !sets {
        return None;
    }
    let sub = decode_in(image, mov.next_ip() as u32, 32)?;
    let reserves = matches!(sub.code(), Code::Sub_rm32_imm8 | Code::Sub_rm32_imm32)
        && sub.op0_register() == Register::ESP;
    reserves.then(|| sub.immediate(1) as u32)
}

/// What a register holds, when that is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Held {
    Constant(u32),
    /// `EBP + d`.
    Frame(i64),
    /// An address on the stack whose place is not known.
    Stack,
}

/// The general registers a body may hold something in, by their 32-bit name.
fn tracked(register: Register) -> Option<u8> {
    let at = [
        Register::EAX,
        Register::ECX,
        Register::EDX,
        Register::EBX,
        Register::ESI,
        Register::EDI,
    ]
    .iter()
    .position(|&tracked| tracked == register.full_register32())?;
    u8::try_from(at).ok()
}

/// What a path knows. A value is `Some` when it is a proven constant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct State {
    /// x86: `ESP`, as an offset from where it was when it was last known (`epoch`).
    esp: i64,
    /// x86: counts the times `ESP` became unknown.
    epoch: u32,
    /// x86: the dwords at `ESP`-relative offsets of this epoch.
    stack: BTreeMap<i64, Option<u32>>,
    /// x86: `EBP` as `(epoch, offset)` when it was set from `ESP`.
    ebp: Option<(u32, i64)>,
    /// x86: the dwords of the frame below `EBP`, by displacement.
    frame: BTreeMap<i64, Option<u32>>,
    /// x86: the size the prologue reserved below `EBP`, while `EBP` is the prologue's.
    reserved: Option<u32>,
    /// x86: what the general registers hold.
    registers: BTreeMap<u8, Held>,
    /// x86: a frame or stack address was pushed or stored, where a callee may find it.
    escaped: bool,
    /// A store relied on [`reserved`](Self::reserved) while words were pushed.
    assumed: bool,
    /// x64: `ecx` and `edx`.
    ecx: Option<u32>,
    edx: Option<u32>,
}

impl State {
    fn entry(reserved: Option<u32>) -> Self {
        State {
            esp: 0,
            epoch: 0,
            stack: BTreeMap::new(),
            ebp: None,
            frame: BTreeMap::new(),
            reserved,
            registers: BTreeMap::new(),
            escaped: false,
            assumed: false,
            ecx: None,
            edx: None,
        }
    }

    /// Whether the raise is reached with the code and flags of a non-continuable C++
    /// exception, and whether that relied on the frame assumption.
    fn raises_cxx(&self, bits: u32) -> Option<bool> {
        let (code, flags) = match bits {
            64 => (self.ecx, self.edx),
            _ => (
                self.stack.get(&self.esp).copied().flatten(),
                self.stack.get(&(self.esp + 4)).copied().flatten(),
            ),
        };
        (code == Some(CXX_EXCEPTION_CODE) && flags == Some(NONCONTINUABLE)).then_some(self.assumed)
    }

    /// A call that is not the raise: what it does to the stack and the registers is not
    /// known, and it may write the frame through an address it was given.
    fn after_call(&mut self, bits: u32) {
        match bits {
            64 => {
                self.ecx = None;
                self.edx = None;
            }
            _ => {
                let given = self.escaped
                    || self
                        .registers
                        .values()
                        .any(|held| matches!(held, Held::Frame(_) | Held::Stack));
                if given {
                    self.frame.clear();
                }
                self.registers.clear();
                self.lose_esp();
            }
        }
    }

    fn lose_esp(&mut self) {
        self.epoch += 1;
        self.esp = 0;
        self.stack.clear();
        self.assumed = false;
    }

    /// Forget every register `instruction` writes.
    fn forget_written(&mut self, instruction: &Instruction, info: &mut InstructionInfoFactory) {
        let written: Vec<Register> = info
            .info(instruction)
            .used_registers()
            .iter()
            .filter(|used| !matches!(used.access(), OpAccess::Read | OpAccess::CondRead))
            .map(|used| used.register())
            .collect();
        for register in written {
            match register.full_register() {
                Register::RCX => self.ecx = None,
                Register::RDX => self.edx = None,
                _ => {}
            }
            if let Some(at) = tracked(register) {
                self.registers.remove(&at);
            }
        }
    }

    /// One instruction that goes on to the next.
    fn step(
        &mut self,
        image: &PeImage,
        relocations: Option<&[u32]>,
        instruction: &Instruction,
        bits: u32,
        info: &mut InstructionInfoFactory,
    ) {
        match bits {
            64 => self.step64(instruction, info),
            _ => self.step32(image, relocations, instruction, info),
        }
    }

    fn step64(&mut self, instruction: &Instruction, info: &mut InstructionInfoFactory) {
        let to = instruction.op0_register();
        let constant = match instruction.code() {
            Code::Mov_r32_imm32 => Some(instruction.immediate(1) as u32),
            Code::Mov_rm32_imm32 if instruction.op0_kind() == OpKind::Register => {
                Some(instruction.immediate(1) as u32)
            }
            Code::Xor_r32_rm32 | Code::Xor_rm32_r32 if instruction.op1_register() == to => Some(0),
            _ => None,
        };
        self.forget_written(instruction, info);
        if let Some(value) = constant {
            match to {
                Register::ECX => self.ecx = Some(value),
                Register::EDX => self.edx = Some(value),
                _ => {}
            }
        }
    }

    fn held(&self, register: Register) -> Option<Held> {
        if register.full_register32() == Register::EBP {
            return self.ebp.map(|_| Held::Frame(0));
        }
        if register.full_register32() == Register::ESP {
            return Some(Held::Stack);
        }
        tracked(register).and_then(|at| self.registers.get(&at).copied())
    }

    fn set(&mut self, register: Register, held: Option<Held>) {
        let Some(at) = tracked(register) else {
            return;
        };
        match held {
            Some(held) => self.registers.insert(at, held),
            None => self.registers.remove(&at),
        };
    }

    fn step32(
        &mut self,
        image: &PeImage,
        relocations: Option<&[u32]>,
        instruction: &Instruction,
        info: &mut InstructionInfoFactory,
    ) {
        let code = instruction.code();
        let to = instruction.op0_register();
        match code {
            Code::Pushd_imm8 | Code::Pushd_imm32 => {
                return self.push(Some(instruction.immediate(0) as u32));
            }
            Code::Push_r32 => {
                let value = match self.held(to) {
                    Some(Held::Constant(value)) => Some(value),
                    Some(Held::Frame(_) | Held::Stack) => {
                        self.escaped = true;
                        None
                    }
                    None => None,
                };
                return self.push(value);
            }
            Code::Push_rm32 if instruction.op0_kind() == OpKind::Memory => {
                let value = self.read(instruction);
                return self.push(value);
            }
            Code::Pop_r32 => {
                let value = self.stack.remove(&self.esp).flatten();
                self.esp += 4;
                if to == Register::EBP {
                    self.lose_ebp();
                } else if to != Register::ESP {
                    self.set(to, value.map(Held::Constant));
                }
                return;
            }
            Code::Mov_r32_rm32 | Code::Mov_rm32_r32
                if to == Register::EBP && instruction.op1_register() == Register::ESP =>
            {
                // Only the prologue's `EBP` has the frame it reserved.
                if self.ebp.is_some() {
                    self.reserved = None;
                }
                self.ebp = Some((self.epoch, self.esp));
                self.frame.clear();
                return;
            }
            Code::Mov_r32_rm32 | Code::Mov_rm32_r32
                if to == Register::ESP && instruction.op1_register() == Register::EBP =>
            {
                match self.ebp {
                    Some((epoch, at)) if epoch == self.epoch => {
                        self.esp = at;
                        self.stack.retain(|&offset, _| offset >= at);
                    }
                    _ => self.lose_esp(),
                }
                return;
            }
            Code::Sub_rm32_imm8
            | Code::Sub_rm32_imm32
            | Code::Add_rm32_imm8
            | Code::Add_rm32_imm32
                if to == Register::ESP && instruction.op0_kind() == OpKind::Register =>
            {
                let by = i64::from(instruction.immediate(1) as i32);
                let sub = matches!(code, Code::Sub_rm32_imm8 | Code::Sub_rm32_imm32);
                self.esp += if sub { -by } else { by };
                let esp = self.esp;
                self.stack.retain(|&offset, _| offset >= esp);
                return;
            }
            Code::Movsd_m32_m32
                if instruction.has_rep_prefix() && self.copy(image, relocations) =>
            {
                return;
            }
            _ => {}
        }
        let used = info.info(instruction);
        let writes_esp = used.used_registers().iter().any(|used| {
            used.register() == Register::ESP
                && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
        });
        let writes_ebp = used.used_registers().iter().any(|used| {
            used.register().full_register32() == Register::EBP
                && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
        });
        let stores: Vec<(Register, Register, i64, usize)> = used
            .used_memory()
            .iter()
            .filter(|memory| {
                !matches!(
                    memory.access(),
                    OpAccess::Read | OpAccess::CondRead | OpAccess::NoMemAccess
                )
            })
            .map(|memory| {
                (
                    memory.base(),
                    memory.index(),
                    memory.displacement() as i64,
                    memory.memory_size().size(),
                )
            })
            .collect();
        // What the instruction sets a register or a stored dword to, before the writes
        // it makes are forgotten.
        let source = match code {
            Code::Mov_rm32_imm32 | Code::Mov_r32_imm32 => {
                Some(Held::Constant(instruction.immediate(1) as u32))
            }
            Code::Mov_r32_rm32 | Code::Mov_rm32_r32
                if instruction.op1_kind() == OpKind::Register =>
            {
                self.held(instruction.op1_register())
            }
            Code::Xor_r32_rm32 | Code::Xor_rm32_r32
                if instruction.op1_kind() == OpKind::Register
                    && instruction.op1_register() == to =>
            {
                Some(Held::Constant(0))
            }
            Code::Lea_r32_m if instruction.memory_index() == Register::None => {
                let displacement = i64::from(instruction.memory_displacement32() as i32);
                match instruction.memory_base() {
                    Register::EBP if self.ebp.is_some() => Some(Held::Frame(displacement)),
                    Register::ESP => Some(Held::Stack),
                    _ => None,
                }
            }
            _ => None,
        };
        if !stores.is_empty() && matches!(source, Some(Held::Frame(_) | Held::Stack)) {
            self.escaped = true;
        }
        let stored = match source {
            Some(Held::Constant(value)) => Some(value),
            _ => None,
        };
        for (base, index, displacement, size) in stores {
            let displacement = displacement as i32 as i64;
            let size = i64::try_from(size.max(1)).unwrap_or(i64::MAX);
            match (base, index) {
                (Register::ESP, Register::None) => {
                    let at = self.esp + displacement;
                    self.store_stack(at, size, stored);
                    if let Some((epoch, ebp)) = self.ebp
                        && epoch == self.epoch
                    {
                        self.store_frame(at - ebp, size, stored);
                    }
                }
                (Register::EBP, Register::None) if self.ebp.is_some() => {
                    self.store_frame(displacement, size, stored);
                    match self.ebp {
                        Some((epoch, ebp)) if epoch == self.epoch => {
                            self.store_stack(ebp + displacement, size, stored);
                        }
                        _ => {
                            let inside = self.reserved.is_some_and(|reserved| {
                                displacement < 0
                                    && -displacement <= i64::from(reserved)
                                    && displacement + size <= 0
                            });
                            match inside {
                                true if !self.stack.is_empty() => self.assumed = true,
                                true => {}
                                false => self.stack.clear(),
                            }
                        }
                    }
                }
                _ => {
                    self.stack.clear();
                    self.frame.clear();
                }
            }
        }
        self.forget_written(instruction, info);
        if matches!(instruction.op0_kind(), OpKind::Register) {
            self.set(to, source);
        }
        if writes_esp {
            self.lose_esp();
        }
        if writes_ebp {
            self.lose_ebp();
        }
    }

    /// `rep movsd` from a constant address of the image that is not writable and holds
    /// no relocation, into the frame: whether it was followed. A relocated word would
    /// hold a different value at another base, so it is no constant; an image whose
    /// relocation directory cannot be read has no word proven unrelocated.
    fn copy(&mut self, image: &PeImage, relocations: Option<&[u32]>) -> bool {
        let (Some(Held::Constant(count)), Some(Held::Constant(from)), Some(Held::Frame(to))) = (
            self.held(Register::ECX),
            self.held(Register::ESI),
            self.held(Register::EDI),
        ) else {
            return false;
        };
        if count > MOST_COPIED {
            return false;
        }
        let Some(rva) = u64::from(from)
            .checked_sub(image.base())
            .and_then(|rva| u32::try_from(rva).ok())
        else {
            return false;
        };
        let bytes = count * 4;
        let Some(end) = rva.checked_add(bytes) else {
            return false;
        };
        let read_only = image.sections().iter().any(|section| {
            section.rva <= rva
                && end <= section.rva.saturating_add(section.mapped_size)
                && !section.permission.contains(Permission::WRITE)
        });
        // A site relocates up to eight bytes from where it is.
        let relocated = relocations.is_none_or(|sites| {
            let first = sites.partition_point(|&site| site.saturating_add(8) <= rva);
            sites.get(first).is_some_and(|&site| site < end)
        });
        if !read_only || relocated {
            return false;
        }
        let Some(words) = image.image().get(rva as usize..end as usize) else {
            return false;
        };
        for (index, word) in words.as_chunks::<4>().0.iter().enumerate() {
            let word = u32::from_le_bytes(*word);
            let at = to + 4 * index as i64;
            self.store_frame(at, 4, Some(word));
            if let Some((epoch, ebp)) = self.ebp
                && epoch == self.epoch
            {
                self.store_stack(ebp + at, 4, Some(word));
            }
        }
        self.set(Register::ECX, Some(Held::Constant(0)));
        self.set(
            Register::ESI,
            Some(Held::Constant(from.wrapping_add(bytes))),
        );
        self.set(Register::EDI, Some(Held::Frame(to + i64::from(bytes))));
        true
    }

    fn push(&mut self, value: Option<u32>) {
        self.esp -= 4;
        let at = self.esp;
        self.stack.insert(at, value);
        if let Some((epoch, ebp)) = self.ebp
            && epoch == self.epoch
        {
            self.frame.insert(at - ebp, value);
        }
    }

    /// The dword `push [mem]` reads.
    fn read(&self, instruction: &Instruction) -> Option<u32> {
        if instruction.memory_index() != Register::None {
            return None;
        }
        let displacement = i64::from(instruction.memory_displacement32() as i32);
        match instruction.memory_base() {
            Register::ESP => self
                .stack
                .get(&(self.esp + displacement))
                .copied()
                .flatten(),
            Register::EBP if self.ebp.is_some() => self.frame.get(&displacement).copied().flatten(),
            _ => None,
        }
    }

    fn lose_ebp(&mut self) {
        self.ebp = None;
        self.frame.clear();
        self.reserved = None;
        self.registers
            .retain(|_, held| !matches!(held, Held::Frame(_)));
    }

    fn store_stack(&mut self, at: i64, size: i64, value: Option<u32>) {
        self.stack
            .retain(|&offset, _| offset + 4 <= at || offset >= at + size);
        if size == 4 {
            self.stack.insert(at, value);
        }
    }

    fn store_frame(&mut self, at: i64, size: i64, value: Option<u32>) {
        self.frame
            .retain(|&offset, _| offset + 4 <= at || offset >= at + size);
        if size == 4 {
            self.frame.insert(at, value);
        }
    }
}
