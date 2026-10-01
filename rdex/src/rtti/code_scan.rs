//! One linear decode of a module's code for the two facts type recovery
//! takes from instructions (task P2 of the class-recovery plan):
//!
//! * **the addresses code names as data** — a RIP-relative operand, an
//!   absolute displacement, an immediate that is an address of the image —
//!   kept when the word there is a code address, because only such a word
//!   can sit inside a slot run: a slot run is cut where code names the word
//!   (`VTableEnd::Referenced`). A vftable's interior is reached through a
//!   vptr, never named by an instruction; the next object is (measured on
//!   `mfc140u.dll`: every overrun was a `messageMap` that its
//!   `GetMessageMap` names with a `lea`);
//! * **the stores of an address into memory** at `[reg + k]`, with a light,
//!   local dataflow that follows the `this` pointer a function receives
//!   (`rcx`/`ecx` on entry; on x86 also the first stack argument) through
//!   register copies, `lea`/`add`/`sub` by a constant, and spills to the
//!   stack. A store of a vftable head to `[this + k]` is a constructor's (or
//!   destructor's) vptr write: the class-to-vtable binding without RTTI, and
//!   the subobject offset `k`.
//!
//! The dataflow is deliberately local — one straight pass over the bytes,
//! state reset at every function start and dropped after every block end —
//! because VectRE owns the general one (the plan, "One dataflow engine").
//! It never follows a branch, and it forgets what it cannot model: every
//! register an instruction may write that the pass does not model is
//! cleared.

use std::collections::{BTreeMap, HashSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use super::scan::Module;
use crate::cancel::{self, Checkpoint};
use crate::limits::{MAX_CODE_SCAN_BYTES_PER_IMAGE, MAX_CODE_SCAN_STORES_PER_IMAGE};

/// How the pointer a store writes through relates to the function's `this`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum StoreBase {
    /// `this + offset`: the function's first argument (`rcx`/`ecx` on entry,
    /// or the first stack argument on x86) plus a constant.
    This(i64),
    /// Any other register (an object `operator new` returned, a local on the
    /// stack, a pointer loaded from memory): the store's displacement.
    Other(i64),
}

/// One store of an image address into memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AddressStore {
    /// The storing instruction.
    pub at: u64,
    /// The function the store is in, when the pass knows where it starts: a
    /// `.pdata` begin, or the first instruction after a block end and its
    /// alignment filler.
    pub function: Option<u64>,
    /// The address stored.
    pub value: u64,
    /// Through what.
    pub base: StoreBase,
}

/// What the decode found.
#[derive(Debug, Default)]
pub(crate) struct CodeFacts {
    /// Addresses code names as data, each holding a code address.
    pub referenced: HashSet<u64>,
    /// Pointer-sized stores of an image address into `[reg + k]`, in address
    /// order.
    pub stores: Vec<AddressStore>,
    /// Bytes handed to the decoder.
    pub decoded: u64,
    /// The ceiling that stopped the pass, when one did.
    pub capped: Option<&'static str>,
    /// Code segments not decoded because their bytes are bytes another code
    /// section already maps (a crafted section table: legitimate sections
    /// never share bytes). Decoded once, what they hold is found once, so
    /// what the scan keeps follows the bytes the image holds, not the
    /// address space its headers claim.
    pub aliased: usize,
    /// Absolute operands that are addresses of the image, and how many of
    /// them the image's code relocations vouch for.
    pub absolute_operands: u64,
    pub relocated_operands: u64,
    /// `Some((vouched, absolute))` when the relocations vouched for fewer
    /// than half and the scan was made again without them.
    pub relocations_disowned: Option<(u64, u64)>,
    /// Named addresses not yet settled into `referenced`.
    named: Vec<u64>,
}

/// How many stores the scan keeps once it has decoded `decoded` bytes:
/// [`MAX_CODE_SCAN_STORES_PER_IMAGE`], or one per 16 bytes decoded when that
/// is fewer — so a crafted section of back-to-back three-byte stores holds
/// memory in proportion to its bytes (a kept store is 48 bytes). Real code
/// stores an image address about once per 750 bytes (`mfc140u.dll` x64:
/// 3,896 in 2,903,040, measured 2026-09-29).
fn store_ceiling(decoded: u64) -> usize {
    usize::try_from(decoded / 16)
        .unwrap_or(usize::MAX)
        .saturating_add(64)
        .min(MAX_CODE_SCAN_STORES_PER_IMAGE)
}

/// The 16 general-purpose registers, by their full register's index.
fn gpr(register: Register) -> Option<usize> {
    let full = register.full_register();
    let index = (full as u32).checked_sub(Register::RAX as u32)? as usize;
    (index < 16).then_some(index)
}

const RSP: usize = 4;
const RBP: usize = 5;

/// A stack slot holding `this + offset`: its address relative to the stack
/// pointer on entry.
#[derive(Debug, Clone, Copy)]
struct Spill {
    slot: i64,
    offset: i64,
}

/// The pass's knowledge at one instruction.
#[derive(Debug, Clone)]
struct State {
    /// A register holding a known image address.
    constant: [Option<u64>; 16],
    /// A register holding `this + k`.
    this: [Option<i64>; 16],
    /// The stack pointer relative to its value on entry, while known.
    sp: Option<i64>,
    /// The frame pointer relative to the stack pointer on entry, once set.
    frame: Option<i64>,
    /// The first `spilled` are live; an array, so a function start allocates
    /// nothing.
    spills: [Spill; SPILLS],
    spilled: usize,
    /// The function's start, when known.
    function: Option<u64>,
}

/// The most spills followed in one function: a constructor spills `this`
/// once or twice (`/Od`); a longer list is not a constructor's.
const SPILLS: usize = 8;

impl State {
    /// Nothing known: the continuation of a block the pass did not enter.
    fn unknown() -> Self {
        State {
            constant: [None; 16],
            this: [None; 16],
            sp: None,
            frame: None,
            spills: [Spill { slot: 0, offset: 0 }; SPILLS],
            spilled: 0,
            function: None,
        }
    }

    /// A function's first instruction: `this` in `rcx`/`ecx`, and on x86
    /// also the first stack argument (`[esp + 4]`).
    fn entry(at: u64, is_64: bool) -> Self {
        let mut state = State::unknown();
        state.this[1] = Some(0);
        state.sp = Some(0);
        if !is_64 {
            state.set_spill(4, Some(0));
        }
        state.function = Some(at);
        state
    }

    fn clear(&mut self, r: usize) {
        self.constant[r] = None;
        self.this[r] = None;
        if r == RSP {
            self.sp = None;
        }
        if r == RBP {
            self.frame = None;
        }
    }

    fn clear_volatile(&mut self, is_64: bool) {
        // rax, rcx, rdx; r8–r11 on x64.
        for r in [0usize, 1, 2] {
            self.clear(r);
        }
        if is_64 {
            for r in 8..12 {
                self.clear(r);
            }
        }
    }

    /// The entry-relative stack slot a memory operand names, when its base
    /// is the stack or frame pointer and that pointer is known.
    fn slot_of(&self, instruction: &Instruction) -> Option<i64> {
        if instruction.memory_index() != Register::None {
            return None;
        }
        let displacement = instruction.memory_displacement64() as i64;
        match gpr(instruction.memory_base())? {
            RSP => self.sp.map(|sp| sp.wrapping_add(displacement)),
            RBP => self.frame.map(|fp| fp.wrapping_add(displacement)),
            _ => None,
        }
    }

    fn spill_at(&self, slot: i64) -> Option<i64> {
        self.spills[..self.spilled]
            .iter()
            .rev()
            .find(|s| s.slot == slot)
            .map(|s| s.offset)
    }

    fn set_spill(&mut self, slot: i64, offset: Option<i64>) {
        let mut kept = 0;
        for i in 0..self.spilled {
            if self.spills[i].slot != slot {
                self.spills[kept] = self.spills[i];
                kept += 1;
            }
        }
        self.spilled = kept;
        if let Some(offset) = offset
            && self.spilled < SPILLS
        {
            self.spills[self.spilled] = Spill { slot, offset };
            self.spilled += 1;
        }
    }
}

/// The addresses one instruction names: its memory operand's, when that is
/// a fixed address (RIP-relative, or absolute with no base register), and
/// its immediate's, when that is wide enough to be an address. Each is
/// kept only where the image would relocate it, when the image lists its
/// code's relocations ([`Module::code_relocations`]): a RIP-relative
/// operand needs none and is always kept.
#[derive(Debug, Clone, Copy, Default)]
struct Operands {
    fixed: Option<u64>,
    immediate: Option<u64>,
    /// Absolute operands (not RIP-relative) that are addresses of the
    /// image, and how many of them the relocations vouch for.
    absolute: u8,
    relocated: u8,
}

impl Operands {
    /// `here`: the image's code relocation sites inside the instruction's
    /// bytes, as RVAs, or `None` when the image lists none.
    fn of(
        module: &Module<'_>,
        decoder: &Decoder<'_>,
        instruction: &Instruction,
        here: Option<&[u32]>,
    ) -> Self {
        let is_64 = module.is_64;
        let fixed = if instruction.is_ip_rel_memory_operand() {
            Some((instruction.ip_rel_memory_address(), true))
        } else if instruction.memory_base() == Register::None
            && instruction.memory_displ_size() >= 4
        {
            // An absolute memory operand: no base, a full displacement (an
            // instruction with no memory operand has neither).
            Some((instruction.memory_displacement64(), false))
        } else {
            None
        };
        let immediate = (0..instruction.op_count()).find_map(|i| match instruction.op_kind(i) {
            OpKind::Immediate64 if is_64 => Some(instruction.immediate64()),
            OpKind::Immediate32to64 if is_64 => Some(instruction.immediate32to64() as u64),
            OpKind::Immediate32 if !is_64 => Some(u64::from(instruction.immediate32())),
            _ => None,
        });
        let inside = |value: u64| module.contains_va(value);
        if !fixed.is_some_and(|(v, _)| inside(v)) && !immediate.is_some_and(inside) {
            return Operands::default();
        }
        let absolute = u8::from(fixed.is_some_and(|(v, rip)| !rip && inside(v)))
            + u8::from(immediate.is_some_and(inside));
        let Some(sites) = here else {
            return Operands {
                fixed: fixed.map(|(v, _)| v),
                immediate,
                absolute,
                relocated: absolute,
            };
        };
        if sites.is_empty() {
            return Operands {
                fixed: fixed.filter(|(_, rip)| *rip).map(|(v, _)| v),
                immediate: None,
                absolute,
                relocated: 0,
            };
        }
        let offsets = decoder.get_constant_offsets(instruction);
        let relocated = |offset: usize| {
            module
                .rva_of(instruction.ip() + offset as u64)
                .is_some_and(|rva| sites.contains(&rva))
        };
        let fixed_kept = fixed.and_then(|(value, rip)| {
            (rip || (offsets.has_displacement() && relocated(offsets.displacement_offset())))
                .then_some((value, rip))
        });
        let immediate =
            immediate.filter(|_| offsets.has_immediate() && relocated(offsets.immediate_offset()));
        Operands {
            fixed: fixed_kept.map(|(v, _)| v),
            immediate,
            absolute,
            relocated: u8::from(fixed_kept.is_some_and(|(v, rip)| !rip && inside(v)))
                + u8::from(immediate.is_some_and(inside)),
        }
    }
}

/// Mnemonics that write registers other than their first operand; the pass
/// forgets every register when it meets one.
fn writes_implicitly(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Mul
            | Mnemonic::Div
            | Mnemonic::Idiv
            | Mnemonic::Cdq
            | Mnemonic::Cqo
            | Mnemonic::Cwd
            | Mnemonic::Xchg
            | Mnemonic::Cmpxchg
            | Mnemonic::Cmpxchg8b
            | Mnemonic::Cmpxchg16b
            | Mnemonic::Xadd
            | Mnemonic::Cpuid
            | Mnemonic::Rdtsc
            | Mnemonic::Rdtscp
            | Mnemonic::Pushad
            | Mnemonic::Popad
            | Mnemonic::Pusha
            | Mnemonic::Popa
            | Mnemonic::Leave
            | Mnemonic::Enter
            | Mnemonic::Syscall
            | Mnemonic::Sysenter
            | Mnemonic::Lahf
            | Mnemonic::Rdmsr
            | Mnemonic::Xgetbv
            | Mnemonic::Rdrand
            | Mnemonic::Rdseed
            | Mnemonic::Mulx
    )
}

/// Instructions that read their first register operand without writing it.
fn reads_only(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Bt
            | Mnemonic::Push
            | Mnemonic::Call
            | Mnemonic::Jmp
            | Mnemonic::Nop
    )
}

/// Decode every code section of `module` once — twice when the image's
/// relocations turn out not to describe its code (below). `Err` once
/// `checkpoint` says the call is cancelled.
///
/// Where the image lists its code's relocations, an absolute operand counts
/// only at a relocated site. A table that vouches for fewer than half of the
/// absolute operands that are addresses of the image is not this code's (a
/// protected module in a dump: `NWindow.dll` of the P0 target keeps a
/// relocation directory that names none of its 20 MB of code), and the
/// scan is made again without it, which [`CodeFacts::relocations_disowned`]
/// records. Measured 2026-09-29: `mfc140u.dll` x86 vouches for the great
/// majority; see the report of task P2 for the figures.
pub(crate) fn scan_code(
    module: &Module<'_>,
    checkpoint: &Checkpoint<'_>,
) -> Result<CodeFacts, cancel::Cancelled> {
    let sites = module.code_relocations.as_deref();
    let mut facts = scan_with(module, sites, checkpoint)?;
    if sites.is_some() && facts.relocated_operands.saturating_mul(2) < facts.absolute_operands {
        let mut again = scan_with(module, None, checkpoint)?;
        again.relocations_disowned = Some((facts.relocated_operands, facts.absolute_operands));
        facts = again;
    }
    settle(module, &mut facts);
    facts.named = Vec::new();
    Ok(facts)
}

/// [`scan_code`] with `sites` as the code's relocation sites, or none.
fn scan_with(
    module: &Module<'_>,
    sites: Option<&[u32]>,
    checkpoint: &Checkpoint<'_>,
) -> Result<CodeFacts, cancel::Cancelled> {
    let mut facts = CodeFacts::default();
    let bitness = if module.is_64 { 64 } else { 32 };
    let width = module.width() as u64;
    // `.pdata` begins, ascending: a function starts there whatever the
    // bytes before it hold.
    let starts: Vec<u64> = module
        .functions
        .iter()
        .map(|f| module.base + u64::from(f.begin))
        .collect();
    let mut stride = checkpoint.stride(cancel::PER_DECODED_KIB);
    let mut kib = 0u64;
    // The memory each decoded segment occupies, start -> end.
    let mut decoded_memory: BTreeMap<usize, usize> = BTreeMap::new();
    for section in module.sections.iter().filter(|s| s.is_code) {
        for (offset, bytes) in section.bytes.segments() {
            let ip = module.base + u64::from(section.rva) + *offset as u64;
            let (from, to) = (
                bytes.as_ptr() as usize,
                bytes.as_ptr() as usize + bytes.len(),
            );
            if decoded_memory
                .range(..to)
                .next_back()
                .is_some_and(|(_, end)| *end > from)
            {
                facts.aliased += 1;
                continue;
            }
            decoded_memory.insert(from, to);
            if facts.decoded + bytes.len() as u64 > MAX_CODE_SCAN_BYTES_PER_IMAGE {
                facts.capped = Some("MAX_CODE_SCAN_BYTES_PER_IMAGE");
                return Ok(facts);
            }
            facts.decoded += bytes.len() as u64;
            let mut decoder = Decoder::with_ip(bitness, &bytes[..], ip, DecoderOptions::NONE);
            let mut instruction = Instruction::default();
            let mut next_start = starts.partition_point(|s| *s < ip);
            let first = (ip - module.base) as u32;
            let mut cursor = sites.map_or(0, |s| s.partition_point(|r| *r < first));
            // A section's first instruction starts a function; a later
            // segment's (past a page a dump did not hold) starts nothing
            // known.
            let mut state = State::unknown();
            let mut after_end = true;
            let mut filler = *offset == 0;
            while decoder.can_decode() {
                decoder.decode_out(&mut instruction);
                let at = instruction.ip();
                if (at - ip) / 1024 > kib {
                    kib = (at - ip) / 1024;
                    if stride.tick() {
                        return Err(cancel::Cancelled);
                    }
                }
                while next_start < starts.len() && starts[next_start] < at {
                    next_start += 1;
                }
                if starts.get(next_start) == Some(&at) {
                    state = State::entry(at, module.is_64);
                    after_end = false;
                    filler = false;
                }
                if instruction.is_invalid() {
                    state = State::unknown();
                    after_end = true;
                    continue;
                }
                let mnemonic = instruction.mnemonic();
                if after_end {
                    if matches!(mnemonic, Mnemonic::Int3 | Mnemonic::Nop) {
                        filler = true;
                        continue;
                    }
                    // A new function when filler or an alignment boundary
                    // separates it from the block end; the rest of the same
                    // function otherwise, of which nothing is known.
                    state = if filler || at % 16 == 0 {
                        State::entry(at, module.is_64)
                    } else {
                        State::unknown()
                    };
                    after_end = false;
                    filler = false;
                }
                let here = sites.map(|sites| {
                    let rva = (at - module.base) as u32;
                    while cursor < sites.len() && sites[cursor] < rva {
                        cursor += 1;
                    }
                    let end = rva.saturating_add(instruction.len() as u32);
                    let mut last = cursor;
                    while last < sites.len() && sites[last] < end {
                        last += 1;
                    }
                    &sites[cursor..last]
                });
                let operands = Operands::of(module, &decoder, &instruction, here);
                facts.absolute_operands += u64::from(operands.absolute);
                facts.relocated_operands += u64::from(operands.relocated);
                references(module, operands, width, &mut facts);
                if !step(module, &instruction, operands, &mut state, &mut facts) {
                    facts.capped = Some(
                        "MAX_CODE_SCAN_STORES_PER_IMAGE (or one store per 16 bytes decoded, when fewer)",
                    );
                    return Ok(facts);
                }
                match instruction.flow_control() {
                    FlowControl::Return
                    | FlowControl::UnconditionalBranch
                    | FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::Exception => {
                        after_end = true;
                        filler = false;
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(facts)
}

/// Record the data addresses `instruction` names.
/// How many named addresses the scan holds before it settles them: each is
/// checked once per batch rather than once per instruction that names it
/// (a global is named from hundreds of places).
const NAMED_BATCH: usize = 1 << 16;

/// Hold the data addresses `operands` names, settling a full batch.
fn references(module: &Module<'_>, operands: Operands, width: u64, facts: &mut CodeFacts) {
    for address in [operands.fixed, operands.immediate].into_iter().flatten() {
        if address % width == 0 && module.contains_va(address) {
            facts.named.push(address);
        }
    }
    if facts.named.len() >= NAMED_BATCH {
        settle(module, facts);
    }
}

/// Keep, of the addresses held, each one the word at which is a code
/// address, once.
fn settle(module: &Module<'_>, facts: &mut CodeFacts) {
    let mut named = std::mem::take(&mut facts.named);
    named.sort_unstable();
    named.dedup();
    for address in named.drain(..) {
        if !facts.referenced.contains(&address)
            && module
                .read_ptr(address)
                .is_some_and(|word| module.is_code_va(word))
        {
            facts.referenced.insert(address);
        }
    }
    facts.named = named;
}

/// Apply `instruction` to `state`, recording a store of an image address.
/// `false` once the store ceiling is reached.
fn step(
    module: &Module<'_>,
    instruction: &Instruction,
    operands: Operands,
    state: &mut State,
    facts: &mut CodeFacts,
) -> bool {
    let mnemonic = instruction.mnemonic();
    let is_64 = module.is_64;
    let width = module.width() as i64;
    let op0 = instruction.op0_kind();
    let op1 = if instruction.op_count() > 1 {
        Some(instruction.op1_kind())
    } else {
        None
    };
    // Stores.
    if mnemonic == Mnemonic::Mov && op0 == OpKind::Memory {
        let value = match op1 {
            Some(OpKind::Register) => {
                let r = gpr(instruction.op1_register());
                (
                    r.and_then(|r| state.constant[r]),
                    r.and_then(|r| state.this[r]),
                )
            }
            Some(OpKind::Immediate32 | OpKind::Immediate32to64) => (operands.immediate, None),
            _ => (None, None),
        };
        let pointer_sized = instruction.memory_size().size() as i64 == width;
        if let Some(slot) = state.slot_of(instruction) {
            // A spill: `this` (or not) into a stack slot.
            state.set_spill(slot, value.1.filter(|_| pointer_sized));
        }
        if let (Some(address), true) = (value.0, pointer_sized)
            && module.contains_va(address)
            && let Some(base) = gpr(instruction.memory_base())
        {
            let displacement = instruction.memory_displacement64() as i64;
            // With an index register the offset is not a constant: a virtual
            // base's vptr, stored at the displacement its vbtable gives.
            let indexed = instruction.memory_index() != Register::None;
            let base = match state.this[base] {
                Some(k) if !indexed => StoreBase::This(k.wrapping_add(displacement)),
                _ => StoreBase::Other(displacement),
            };
            if facts.stores.len() >= store_ceiling(facts.decoded) {
                return false;
            }
            facts.stores.push(AddressStore {
                at: instruction.ip(),
                function: state.function,
                value: address,
                base,
            });
        }
        return true;
    }
    if writes_implicitly(mnemonic) || instruction.is_string_instruction() {
        let function = state.function;
        *state = State::unknown();
        state.function = function;
        return true;
    }
    match instruction.flow_control() {
        FlowControl::Call | FlowControl::IndirectCall => {
            state.clear_volatile(is_64);
            if !is_64 {
                // The callee may pop its arguments (stdcall, thiscall).
                state.sp = None;
            }
            return true;
        }
        FlowControl::Next | FlowControl::ConditionalBranch => {}
        _ => return true,
    }
    match mnemonic {
        Mnemonic::Push => {
            let pushed = match op0 {
                OpKind::Register => gpr(instruction.op0_register()).and_then(|r| state.this[r]),
                _ => None,
            };
            if let Some(sp) = state.sp {
                let sp = sp - width;
                state.sp = Some(sp);
                state.set_spill(sp, pushed);
            }
            return true;
        }
        Mnemonic::Pop => {
            let popped = state.sp.and_then(|sp| state.spill_at(sp));
            state.sp = state.sp.map(|sp| sp + width);
            if op0 == OpKind::Register
                && let Some(r) = gpr(instruction.op0_register())
            {
                state.clear(r);
                if r != RSP {
                    state.this[r] = popped;
                }
            }
            return true;
        }
        _ => {}
    }
    if op0 != OpKind::Register || reads_only(mnemonic) {
        return true;
    }
    let Some(dst) = gpr(instruction.op0_register()) else {
        return true;
    };
    let full = instruction.op0_register().size() as i64 == width;
    let source = |state: &State| match op1 {
        Some(OpKind::Register) => {
            gpr(instruction.op1_register()).map(|r| (state.constant[r], state.this[r]))
        }
        _ => None,
    };
    let imm = || match op1 {
        Some(OpKind::Immediate8to32 | OpKind::Immediate8to64 | OpKind::Immediate8) => {
            Some(instruction.immediate(1) as i64)
        }
        Some(OpKind::Immediate32) => Some(i64::from(instruction.immediate32() as i32)),
        Some(OpKind::Immediate32to64) => Some(instruction.immediate32to64()),
        _ => None,
    };
    match mnemonic {
        Mnemonic::Mov if full => {
            let (constant, this) = match op1 {
                Some(OpKind::Register) => source(state).unwrap_or((None, None)),
                Some(OpKind::Memory) => {
                    let spilled = state.slot_of(instruction).and_then(|s| state.spill_at(s));
                    (None, spilled)
                }
                _ => (operands.immediate, None),
            };
            let register = gpr(instruction.op1_register());
            if dst == RBP && register == Some(RSP) {
                state.clear(RBP);
                state.frame = state.sp;
                return true;
            }
            if dst == RSP {
                let sp = (register == Some(RBP)).then_some(state.frame).flatten();
                state.clear(RSP);
                state.sp = sp;
                return true;
            }
            state.clear(dst);
            state.constant[dst] = constant;
            state.this[dst] = this;
        }
        Mnemonic::Lea if full => {
            let base = gpr(instruction.memory_base());
            let displacement = instruction.memory_displacement64() as i64;
            let no_index = instruction.memory_index() == Register::None;
            let constant = instruction
                .is_ip_rel_memory_operand()
                .then(|| instruction.ip_rel_memory_address())
                .or_else(|| {
                    (base.is_none() && no_index).then(|| instruction.memory_displacement64())
                });
            let this = base
                .filter(|_| no_index)
                .and_then(|b| state.this[b])
                .map(|k| k.wrapping_add(displacement));
            if dst == RBP && base == Some(RSP) && no_index {
                state.clear(RBP);
                state.frame = state.sp.map(|sp| sp.wrapping_add(displacement));
                return true;
            }
            if dst == RSP {
                let sp = match base {
                    Some(RSP) if no_index => state.sp.map(|sp| sp.wrapping_add(displacement)),
                    Some(RBP) if no_index => state.frame.map(|fp| fp.wrapping_add(displacement)),
                    _ => None,
                };
                state.clear(RSP);
                state.sp = sp;
                return true;
            }
            state.clear(dst);
            state.constant[dst] = constant;
            state.this[dst] = this;
        }
        Mnemonic::Add | Mnemonic::Sub if full && imm().is_some() => {
            let delta = imm().unwrap_or(0);
            let delta = if mnemonic == Mnemonic::Sub {
                delta.wrapping_neg()
            } else {
                delta
            };
            if dst == RSP {
                state.sp = state.sp.map(|sp| sp.wrapping_add(delta));
                return true;
            }
            let this = state.this[dst].map(|k| k.wrapping_add(delta));
            state.clear(dst);
            state.this[dst] = this;
        }
        _ => state.clear(dst),
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtti::scan::{SectionBytes, SectionView};
    use std::borrow::Cow;
    use std::collections::HashMap;

    /// A module of `.text` (the code) at 0x1000 and `.rdata` at 0x2000 whose
    /// first words point into `.text`.
    fn module(is_64: bool, code: Vec<u8>) -> Module<'static> {
        let base: u64 = if is_64 { 0x1_4000_0000 } else { 0x40_0000 };
        let mut text = code;
        text.resize(0x1000, 0xCC);
        let w = if is_64 { 8 } else { 4 };
        let mut rdata = vec![0u8; 0x1000];
        for i in 0..16 {
            let value = base + 0x1800 + i as u64 * 16;
            rdata[i * w..i * w + w].copy_from_slice(&value.to_le_bytes()[..w]);
        }
        Module {
            base,
            is_64,
            size_of_image: 0x3000,
            sections: vec![
                SectionView {
                    name: ".text".to_string(),
                    rva: 0x1000,
                    bytes: SectionBytes::whole(Cow::Owned(text)),
                    is_code: true,
                    initialised: true,
                    scanned: false,
                    writable: false,
                },
                SectionView {
                    name: ".rdata".to_string(),
                    rva: 0x2000,
                    bytes: SectionBytes::whole(Cow::Owned(rdata)),
                    is_code: false,
                    initialised: true,
                    scanned: true,
                    writable: false,
                },
            ],
            functions: Vec::new(),
            functions_refused: None,
            exports: HashMap::new(),
            imports: Vec::new(),
            imports_refused: None,
            imports_unnamed: Vec::new(),
            missing: Vec::new(),
            source: "test",
            rich_verified: false,
            guard_fids: None,
            code_relocations: None,
            data_pointers: Vec::new(),
        }
    }

    fn scan(module: &Module<'_>) -> CodeFacts {
        scan_code(module, &Checkpoint::never()).expect("not cancelled")
    }

    /// x86 `/O2` thiscall constructor: `push esi; mov esi, ecx; mov dword
    /// ptr [esi], vt; mov dword ptr [esi+8], vt2; mov eax, esi; pop esi; ret`.
    #[test]
    fn an_x86_thiscall_constructor_writes_through_this() {
        let mut code = vec![0x56, 0x8B, 0xF1, 0xC7, 0x06];
        code.extend_from_slice(&0x40_2000u32.to_le_bytes());
        code.extend_from_slice(&[0xC7, 0x46, 0x08]);
        code.extend_from_slice(&0x40_2008u32.to_le_bytes());
        code.extend_from_slice(&[0x8B, 0xC6, 0x5E, 0xC3]);
        let facts = scan(&module(false, code));
        let stores: Vec<(u64, StoreBase)> =
            facts.stores.iter().map(|s| (s.value, s.base)).collect();
        assert_eq!(
            stores,
            [
                (0x40_2000, StoreBase::This(0)),
                (0x40_2008, StoreBase::This(8))
            ]
        );
        assert!(facts.stores.iter().all(|s| s.function == Some(0x40_1000)));
        assert!(facts.referenced.contains(&0x40_2000));
        assert!(facts.referenced.contains(&0x40_2008));
    }

    /// x86 `/Od`: `this` spilled to `[ebp-4]` and reloaded into `eax`.
    #[test]
    fn an_x86_od_constructor_is_followed_through_its_spill() {
        // push ebp; mov ebp, esp; push ecx; mov [ebp-4], ecx;
        // mov eax, [ebp-4]; mov dword ptr [eax], vt; mov esp, ebp; pop ebp; ret
        let mut code = vec![
            0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0xFC, 0xC7, 0x00,
        ];
        code.extend_from_slice(&0x40_2004u32.to_le_bytes());
        code.extend_from_slice(&[0x8B, 0xE5, 0x5D, 0xC3]);
        let facts = scan(&module(false, code));
        assert_eq!(facts.stores.len(), 1);
        assert_eq!(facts.stores[0].base, StoreBase::This(0));
    }

    /// x64: `lea rax, [rip+vt]; mov [rcx+16], rax; ret`, and the same with
    /// `this` moved to `rbx` across a call first.
    #[test]
    fn an_x64_constructor_writes_a_lea_constant_through_this() {
        // lea rax, [rip + disp]: 48 8D 05 disp32 (7 bytes), at 0x1000.
        let disp = (0x2000i64 - (0x1000 + 7)) as i32;
        let mut code = vec![0x48, 0x8D, 0x05];
        code.extend_from_slice(&disp.to_le_bytes());
        // mov [rcx+16], rax: 48 89 41 10
        code.extend_from_slice(&[0x48, 0x89, 0x41, 0x10, 0xC3]);
        let facts = scan(&module(true, code));
        assert_eq!(facts.stores.len(), 1);
        assert_eq!(facts.stores[0].value, 0x1_4000_2000);
        assert_eq!(facts.stores[0].base, StoreBase::This(16));
        assert!(facts.referenced.contains(&0x1_4000_2000));
    }

    /// A call clears the volatile registers: `this` in `rcx` is gone after
    /// it, so the store through `rcx` is `Other`.
    #[test]
    fn a_call_forgets_the_volatile_registers() {
        let disp = (0x2000i64 - (0x1000 + 7)) as i32;
        let mut code = vec![0x48, 0x8D, 0x05];
        code.extend_from_slice(&disp.to_le_bytes());
        // call rel32 to 0x1800: E8 rel32 at 0x1007 (next 0x100C)
        code.push(0xE8);
        code.extend_from_slice(&((0x1800i64 - 0x100C) as i32).to_le_bytes());
        // lea rax again (rax was cleared): at 0x100C
        let disp2 = (0x2000i64 - (0x100C + 7)) as i32;
        code.extend_from_slice(&[0x48, 0x8D, 0x05]);
        code.extend_from_slice(&disp2.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x89, 0x01, 0xC3]);
        let facts = scan(&module(true, code));
        assert_eq!(facts.stores.len(), 1);
        assert_eq!(facts.stores[0].base, StoreBase::Other(0));
    }

    /// x86 `mov dword ptr [esi], vt` at 0x1000, then `ret`: one absolute
    /// operand, its immediate at RVA 0x1002.
    fn one_store() -> Vec<u8> {
        let mut code = vec![0xC7, 0x06];
        code.extend_from_slice(&0x40_2000u32.to_le_bytes());
        code.push(0xC3);
        code
    }

    /// Where the relocations vouch for the operand it counts; where they
    /// name other sites only, the decode's absolute operand is not the
    /// image's (a straight decode through data) and does not.
    #[test]
    fn an_absolute_operand_counts_only_at_a_relocated_site() {
        let mut module = module(false, one_store());
        module.code_relocations = Some(vec![0x1002]);
        let facts = scan(&module);
        assert_eq!(facts.stores.len(), 1);
        assert_eq!((facts.relocated_operands, facts.absolute_operands), (1, 1));
        assert_eq!(facts.relocations_disowned, None);
        // A table that names other sites, and another operand it vouches
        // for: one of two, not fewer than half, so the table is kept and
        // the unrelocated store is not.
        let mut code = one_store();
        code.pop();
        code.extend_from_slice(&[0xC7, 0x06]);
        code.extend_from_slice(&0x40_2004u32.to_le_bytes());
        code.push(0xC3);
        let mut module = super::tests::module(false, code);
        module.code_relocations = Some(vec![0x1008]);
        let facts = scan(&module);
        assert_eq!((facts.relocated_operands, facts.absolute_operands), (1, 2));
        assert_eq!(facts.stores.len(), 1, "{:?}", facts.stores);
        assert_eq!(facts.stores[0].value, 0x40_2004);
    }

    /// A table that vouches for fewer than half of the absolute operands is
    /// not this code's: the scan is made again without it, and says so.
    #[test]
    fn relocations_that_do_not_describe_the_code_are_disowned() {
        let mut module = module(false, one_store());
        module.code_relocations = Some(vec![0x1800]);
        let facts = scan(&module);
        assert_eq!(facts.relocations_disowned, Some((0, 1)));
        assert_eq!(facts.stores.len(), 1);
    }

    /// Two code sections over one buffer: its bytes are decoded once, and
    /// what they hold is found once.
    #[test]
    fn bytes_two_code_sections_share_are_decoded_once() {
        use crate::rtti::scan::Segment;
        use std::sync::Arc;
        let mut module = module(false, one_store());
        let mut page = one_store();
        page.resize(0x1000, 0xCC);
        let shared = Arc::new(page);
        let view = |rva: u32| SectionView {
            name: format!(".t{rva:x}"),
            rva,
            bytes: SectionBytes::new(
                0x1000,
                vec![(0, Segment::Shared(Arc::clone(&shared), 0..0x1000))],
            ),
            is_code: true,
            initialised: true,
            scanned: false,
            writable: false,
        };
        module.sections = vec![view(0x1000), view(0x3000), module.sections.remove(1)];
        module.size_of_image = 0x4000;
        let facts = scan(&module);
        assert_eq!(facts.aliased, 1);
        assert_eq!(facts.stores.len(), 1);
        assert_eq!(facts.decoded, 0x1000);
    }

    /// The store ceiling: 64 at the start, one per 16 bytes decoded, the
    /// registry's constant at most (mutation sweep: `/` for `%` and the
    /// bound's `min` survived the layouts, which store a handful).
    #[test]
    fn the_store_ceiling_grows_with_the_bytes_decoded() {
        assert_eq!(store_ceiling(0), 64);
        assert_eq!(store_ceiling(16_000), 1_064);
        assert_eq!(store_ceiling(15), 64);
        assert_eq!(store_ceiling(u64::MAX), MAX_CODE_SCAN_STORES_PER_IMAGE);
    }

    /// x86 `__stdcall`/`__cdecl` method: `this` is the first stack argument,
    /// `[esp + 4]` on entry — and only on x86 (mutation sweep: the entry
    /// state's `!is_64` survived).
    #[test]
    fn this_is_the_first_stack_argument_on_x86_only() {
        // mov eax, [esp+4]; mov dword ptr [eax], vt; ret
        let mut code = vec![0x8B, 0x44, 0x24, 0x04, 0xC7, 0x00];
        code.extend_from_slice(&0x40_2000u32.to_le_bytes());
        code.push(0xC3);
        let facts = scan(&module(false, code));
        assert_eq!(facts.stores.len(), 1);
        assert_eq!(facts.stores[0].base, StoreBase::This(0));
        // x64: `[rsp + 8]` on entry is the return address's neighbour, not
        // `this`: mov rax, [rsp+8]; lea rcx, [rip+vt]; mov [rax], rcx; ret
        let mut code = vec![0x48, 0x8B, 0x44, 0x24, 0x08];
        let disp = (0x2000i64 - (0x1005 + 7)) as i32;
        code.extend_from_slice(&[0x48, 0x8D, 0x0D]);
        code.extend_from_slice(&disp.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x89, 0x08, 0xC3]);
        let facts = scan(&module(true, code));
        assert_eq!(facts.stores.len(), 1);
        assert_eq!(facts.stores[0].base, StoreBase::Other(0));
        // Nor `[rsp + 4]`, the slot the x86 rule names.
        let mut code = vec![0x48, 0x8B, 0x44, 0x24, 0x04];
        code.extend_from_slice(&[0x48, 0x8D, 0x0D]);
        code.extend_from_slice(&disp.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x89, 0x08, 0xC3]);
        let facts = scan(&module(true, code));
        assert_eq!(facts.stores[0].base, StoreBase::Other(0));
    }

    /// A store through `rip` is to a global, not through a register: it is
    /// not a vptr write and must not index the register file (mutation
    /// sweep: `gpr`'s bound `<` for `<=` survived; `rip` follows `r15`).
    #[test]
    fn a_rip_relative_store_is_no_object_store() {
        assert_eq!(gpr(Register::R15), Some(15));
        assert_eq!(gpr(Register::RIP), None);
        assert_eq!(gpr(Register::EIP), None);
        // lea rax, [rip+vt]; mov [rip+0x100], rax; ret
        let disp = (0x2000i64 - (0x1000 + 7)) as i32;
        let mut code = vec![0x48, 0x8D, 0x05];
        code.extend_from_slice(&disp.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x89, 0x05]);
        code.extend_from_slice(&0x100i32.to_le_bytes());
        code.push(0xC3);
        let facts = scan(&module(true, code));
        assert!(facts.stores.is_empty(), "{:?}", facts.stores);
    }

    /// The x86 vptr value used by the tests below.
    const VT: u32 = 0x40_2000;

    /// `mov dword ptr [reg], VT` for `eax` (C7 00) and friends.
    fn store_through(modrm: u8) -> Vec<u8> {
        let mut code = vec![0xC7, modrm];
        code.extend_from_slice(&VT.to_le_bytes());
        code
    }

    fn bases(facts: &CodeFacts) -> Vec<StoreBase> {
        facts.stores.iter().map(|s| s.base).collect()
    }

    /// x64 `/Od`: `this` spilled to the caller's home slot `[rsp+8]`, the
    /// frame moved by a push and a `sub`, and reloaded through `[rsp+30h]`
    /// (mutation sweep: the slot's `RSP` arm, `spill_at`'s match, the push's
    /// and the `sub`'s stack arithmetic survived).
    #[test]
    fn an_x64_od_constructor_is_followed_through_its_home_slot() {
        // mov [rsp+8], rcx; push rdi; sub rsp, 20h; mov rax, [rsp+30h]
        let mut code = vec![
            0x48, 0x89, 0x4C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0x44, 0x24,
            0x30,
        ];
        // lea rcx, [rip + vt]; mov [rax], rcx
        let at = 0x1000 + code.len() as i64;
        code.extend_from_slice(&[0x48, 0x8D, 0x0D]);
        code.extend_from_slice(&((0x2000 - (at + 7)) as i32).to_le_bytes());
        code.extend_from_slice(&[0x48, 0x89, 0x08]);
        // and a load from a slot nothing spilled: mov rax, [rsp+38h]; mov [rax], rcx
        code.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x38, 0x48, 0x89, 0x08]);
        // add rsp, 20h; pop rdi; ret
        code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3]);
        let facts = scan(&module(true, code));
        assert_eq!(bases(&facts), [StoreBase::This(0), StoreBase::Other(0)]);
    }

    /// x86: `this` pushed, the stack moved, then read back through `esp`
    /// (the push's slot arithmetic), and after a call the stack pointer is
    /// unknown, since the callee may pop its arguments (the `!is_64` of the
    /// call arm survived the sweep).
    #[test]
    fn an_x86_push_spills_this_and_a_call_forgets_the_stack() {
        // push ecx; mov eax, [esp]; mov dword ptr [eax], VT
        let mut code = vec![0x51, 0x8B, 0x04, 0x24];
        code.extend(store_through(0x00));
        // call +0; mov eax, [esp]; mov dword ptr [eax], VT; pop ecx; ret
        code.extend_from_slice(&[0xE8, 0, 0, 0, 0, 0x8B, 0x04, 0x24]);
        code.extend(store_through(0x00));
        code.extend_from_slice(&[0x59, 0xC3]);
        let facts = scan(&module(false, code));
        assert_eq!(bases(&facts), [StoreBase::This(0), StoreBase::Other(0)]);
    }

    /// An instruction that writes registers it does not name forgets them
    /// (`cdq` writes `edx`), and one that only reads its first operand
    /// (`cmp`) keeps it (mutation sweep: both predicates answered `false`).
    #[test]
    fn implicit_writes_forget_and_reads_keep() {
        // cmp ecx, 0; mov dword ptr [ecx], VT
        let mut code = vec![0x83, 0xF9, 0x00];
        code.extend(store_through(0x01));
        // mov edx, ecx; cdq; mov dword ptr [edx], VT; ret
        code.extend_from_slice(&[0x8B, 0xD1, 0x99]);
        code.extend(store_through(0x02));
        code.push(0xC3);
        let facts = scan(&module(false, code));
        assert_eq!(bases(&facts), [StoreBase::This(0), StoreBase::Other(0)]);
    }

    /// After a block end, the next instruction starts a function only past
    /// alignment filler or on a 16-byte boundary; otherwise it is the rest
    /// of a function, and nothing is known (the boundary test survived).
    #[test]
    fn a_function_starts_past_filler_or_on_a_boundary_only() {
        // ret; mov dword ptr [ecx], VT  (unaligned, no filler: unknown)
        let mut code = vec![0xC3];
        code.extend(store_through(0x01));
        code.push(0xC3);
        // filler to 0x1010, then mov dword ptr [ecx], VT (a function)
        code.resize(0x10, 0xCC);
        code.extend(store_through(0x01));
        code.push(0xC3);
        // no filler, but on 0x1020: a function (mov eax, eax up to 0x101f,
        // then ret, then the store at 0x1020)
        while code.len() < 0x1F {
            code.extend_from_slice(&[0x8B, 0xC0]);
        }
        code.truncate(0x1F);
        code.push(0xC3);
        code.extend(store_through(0x01));
        code.push(0xC3);
        let facts = scan(&module(false, code));
        assert_eq!(
            bases(&facts),
            [StoreBase::Other(0), StoreBase::This(0), StoreBase::This(0)]
        );
        // A `.pdata` begin starts a function wherever it is, every one of
        // them (the cursor over the begins survived the sweep).
        let mut code = vec![0x8B, 0xC8]; // mov ecx, eax (this lost)
        code.extend(store_through(0x01));
        code.extend_from_slice(&[0x8B, 0xC8]);
        code.extend(store_through(0x01));
        let mut m = module(false, code);
        m.functions = [0x1002, 0x100A]
            .into_iter()
            .map(|begin| crate::pe_exception::PeRuntimeFunction {
                begin,
                end: begin + 6,
                unwind_info: 0,
            })
            .collect();
        let facts = scan(&m);
        assert_eq!(bases(&facts), [StoreBase::This(0), StoreBase::This(0)]);
        assert_eq!(facts.stores[0].function, Some(0x40_1002));
        assert_eq!(facts.stores[1].function, Some(0x40_100A));
    }

    /// x64 `mov rax, imm64` is an address the code names and a constant a
    /// store writes (the `Immediate64` arm's `is_64` guard survived).
    #[test]
    fn an_x64_imm64_is_named_and_stored() {
        // mov rax, 0x1_4000_2000; mov [rcx], rax; ret
        let mut code = vec![0x48, 0xB8];
        code.extend_from_slice(&0x1_4000_2000u64.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x89, 0x01, 0xC3]);
        let facts = scan(&module(true, code));
        assert_eq!(bases(&facts), [StoreBase::This(0)]);
        assert!(facts.referenced.contains(&0x1_4000_2000));
        assert_eq!(facts.absolute_operands, 1);
    }

    /// x86 `mov eax, [abs]` names its address as data, and `mov eax,
    /// [ecx+abs]` does not (the absolute-operand test survived).
    #[test]
    fn only_a_base_free_operand_names_an_address() {
        // mov eax, [0x402008]; mov eax, [ecx + 0x402010]; ret
        let mut code = vec![0xA1];
        code.extend_from_slice(&0x40_2008u32.to_le_bytes());
        code.extend_from_slice(&[0x8B, 0x81]);
        code.extend_from_slice(&0x40_2010u32.to_le_bytes());
        code.push(0xC3);
        let facts = scan(&module(false, code));
        assert!(facts.referenced.contains(&0x40_2008));
        assert!(!facts.referenced.contains(&0x40_2010));
        assert_eq!(facts.absolute_operands, 1);
    }

    /// More spills than the state holds: the ninth is dropped, never written
    /// past the array (the bound's `<` for `<=` survived).
    #[test]
    fn spills_past_the_bound_are_dropped() {
        // push ecx nine times (each a spill of `this`), then ret.
        let mut code = vec![0x51; 9];
        code.push(0xC3);
        let facts = scan(&module(false, code));
        assert!(facts.stores.is_empty());
    }

    /// `pop` restores what `push` spilled: `this` comes back in another
    /// register (the pop's register arm survived the sweep).
    #[test]
    fn a_pop_restores_a_pushed_this() {
        // push ecx; mov ecx, eax; pop esi; mov dword ptr [esi], VT; ret
        let mut code = vec![0x51, 0x8B, 0xC8, 0x5E];
        code.extend(store_through(0x06));
        code.push(0xC3);
        let facts = scan(&module(false, code));
        assert_eq!(bases(&facts), [StoreBase::This(0)]);
    }

    /// x64 frame function: `lea rbp, [rsp+20h]` sets the frame, `this` is
    /// spilled and reloaded through it, and the epilogue's `lea rsp,
    /// [rbp+10h]` gives the stack pointer back (the `lea`-frame arm
    /// survived the sweep).
    #[test]
    fn an_x64_frame_pointer_is_followed() {
        // push rbp; sub rsp, 30h; lea rbp, [rsp+20h]; mov [rbp+20h], rcx;
        // mov rax, [rbp+20h]
        let mut code = vec![
            0x55, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8D, 0x6C, 0x24, 0x20, 0x48, 0x89, 0x4D, 0x20,
            0x48, 0x8B, 0x45, 0x20,
        ];
        // lea rcx, [rip + vt]; mov [rax], rcx
        let at = 0x1000 + code.len() as i64;
        code.extend_from_slice(&[0x48, 0x8D, 0x0D]);
        code.extend_from_slice(&((0x2000 - (at + 7)) as i32).to_le_bytes());
        code.extend_from_slice(&[0x48, 0x89, 0x08]);
        // lea rsp, [rbp+10h]; mov rax, [rsp+10h]; mov [rax], rcx; pop rbp; ret
        code.extend_from_slice(&[0x48, 0x8D, 0x65, 0x10, 0x48, 0x8B, 0x44, 0x24, 0x10]);
        code.extend_from_slice(&[0x48, 0x89, 0x08, 0x5D, 0xC3]);
        let facts = scan(&module(true, code));
        assert_eq!(bases(&facts), [StoreBase::This(0), StoreBase::This(0)]);
        // A RIP-relative operand is never an absolute one.
        assert_eq!(facts.absolute_operands, 0);
    }

    /// Each operand counts at its own relocated site: the displacement's or
    /// the immediate's, not the other's (the filter's `&&`s survived).
    #[test]
    fn each_operand_needs_its_own_relocation() {
        // mov dword ptr [0x402010], 0x402000: disp at +2, imm at +6
        let mut code = vec![0xC7, 0x05];
        code.extend_from_slice(&0x40_2010u32.to_le_bytes());
        code.extend_from_slice(&VT.to_le_bytes());
        code.push(0xC3);
        let mut m = module(false, code.clone());
        m.code_relocations = Some(vec![0x1002]);
        let facts = scan(&m);
        assert!(facts.referenced.contains(&0x40_2010));
        assert!(!facts.referenced.contains(&0x40_2000));
        assert_eq!((facts.relocated_operands, facts.absolute_operands), (1, 2));
        let mut m = module(false, code);
        m.code_relocations = Some(vec![0x1006]);
        let facts = scan(&m);
        assert!(!facts.referenced.contains(&0x40_2010));
        assert!(facts.referenced.contains(&0x40_2000));
        assert_eq!((facts.relocated_operands, facts.absolute_operands), (1, 2));
    }

    /// Two code sections over distinct bytes are both decoded (the aliasing
    /// test's range arithmetic survived the sweep).
    #[test]
    fn distinct_code_sections_are_each_decoded() {
        let mut m = module(false, store_through(0x01));
        let mut second = store_through(0x01);
        second.push(0xC3);
        second.resize(0x1000, 0xCC);
        m.sections.push(SectionView {
            name: ".text2".to_string(),
            rva: 0x3000,
            bytes: SectionBytes::whole(Cow::Owned(second)),
            is_code: true,
            initialised: true,
            scanned: false,
            writable: false,
        });
        m.size_of_image = 0x4000;
        let facts = scan(&m);
        assert_eq!(facts.aliased, 0);
        assert_eq!(facts.stores.len(), 2);
        assert_eq!(facts.decoded, 0x2000);
    }
}
