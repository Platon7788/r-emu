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

use std::collections::{BTreeMap, HashMap, HashSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use super::scan::Module;
use crate::cancel::{self, Checkpoint};
use crate::limits::{
    MAX_CODE_SCAN_BYTES_PER_IMAGE, MAX_CODE_SCAN_STORES_PER_IMAGE,
    MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE,
};

/// How the pointer a store writes through relates to the function's `this`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum StoreBase {
    /// `this + offset`: the function's first argument (`rcx`/`ecx` on entry,
    /// or the first stack argument on x86) plus a constant.
    This(i64),
    /// Any other register (an object `operator new` returned, a local on the
    /// stack, a pointer loaded from memory): the store's displacement.
    Other(i64),
    /// A fixed image address (task K3e): `mov [rip+X], r`, an x86
    /// `mov dword ptr [X], imm`, or `mov [r+d], ...` where `r` holds the
    /// image constant `X - d`. Only [`scan_function`] records it.
    Image(u64),
    /// `[this + k + index]`: through `this` with an index register, the
    /// offset not a constant (a virtual base's vptr, stored at the
    /// displacement its vbtable gives). Only [`scan_function`] records it;
    /// [`scan_code`] keeps such a store as [`Other`](Self::Other).
    ThisIndexed(i64),
    /// `[X + index]`: an image address `X` (a register's image constant or
    /// the displacement) plus a register the pass cannot place (task K3e).
    /// Only [`scan_function`] records it.
    ImageIndexed(u64),
}

/// One write of any width through `this` or an image address, recorded by
/// [`scan_function`] only (task K3e): the bytes of an object its
/// constructor or initializer writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FieldWrite {
    /// The writing instruction.
    pub at: u64,
    /// Through what: [`StoreBase::This`] or [`StoreBase::Image`].
    pub base: StoreBase,
    /// How many bytes.
    pub size: u8,
}

/// What a call (or a tail jump) recorded by [`scan_function`] hands its
/// callee as `this` (`rcx`, x86 `ecx`), task K3e.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ThisArg {
    /// The caller's own `this` plus a constant.
    This(i64),
    /// An image address, and whether the relocations vouch for it.
    Image(u64, bool),
}

/// One call or tail jump recorded by [`scan_function`] (task K3e).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ThisCall {
    /// The calling instruction.
    pub at: u64,
    /// The direct target, or `None` for an indirect call.
    pub target: Option<u64>,
    /// What `rcx`/`ecx` holds at the call, when the pass knows.
    pub this: Option<ThisArg>,
    /// A tail jump, not a call.
    pub tail: bool,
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
    /// `function` is the pass's guess (a block end, filler, a 16-byte
    /// boundary, a section's first byte), not a `.pdata` begin.
    pub function_guessed: bool,
    /// The address stored.
    pub value: u64,
    /// Through what.
    pub base: StoreBase,
    /// Where the image lists its code relocations, whether they vouch for
    /// the stored address (a RIP-relative operand needs none).
    pub vouched: bool,
}

/// What the decode found.
#[derive(Debug, Default)]
pub(crate) struct CodeFacts {
    /// Addresses code names as data, each holding a code address.
    pub referenced: HashSet<u64>,
    /// Pointer-sized stores of an image address into `[reg + k]`, in address
    /// order.
    pub stores: Vec<AddressStore>,
    /// Writes of any width through `this` or an image address
    /// ([`scan_function`] only), in address order.
    pub writes: Vec<FieldWrite>,
    /// The calls and tail jumps ([`scan_function`] only), in address order.
    pub calls: Vec<ThisCall>,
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
    /// than half, so that every absolute operand was kept.
    pub relocations_disowned: Option<(u64, u64)>,
    /// Named addresses not yet settled, with whether this occurrence was
    /// vouched for.
    named: Vec<(u64, bool)>,
    /// Every named address settled so far: bit 0, the word there is a code
    /// address; bit 1, some occurrence was vouched for. A negative answer is
    /// kept too, so no address is read twice.
    settled: HashMap<u64, u8>,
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
    /// A register holding a known image address, and whether the image's
    /// relocations vouch for it.
    constant: [Option<(u64, bool)>; 16],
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
    /// `function` is guessed, not a `.pdata` begin.
    function_guessed: bool,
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
            function_guessed: false,
        }
    }

    /// A function's first instruction: `this` in `rcx`/`ecx`, and on x86
    /// also the first stack argument (`[esp + 4]`).
    fn entry(at: u64, is_64: bool, guessed: bool) -> Self {
        let mut state = State::unknown();
        state.this[1] = Some(0);
        state.sp = Some(0);
        if !is_64 {
            state.set_spill(4, Some(0));
        }
        state.function = Some(at);
        state.function_guessed = guessed;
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
/// its immediate's, when that is wide enough to be an address of the image.
/// Each carries whether the image's code relocations vouch for it: a
/// RIP-relative operand needs none, and an image that lists none vouches
/// for everything ([`Module::code_relocations`]).
#[derive(Debug, Clone, Copy, Default)]
struct Operands {
    fixed: Option<(u64, bool)>,
    immediate: Option<(u64, bool)>,
    /// Absolute operands (not RIP-relative) that are addresses of the
    /// image, and how many of them the relocations vouch for.
    absolute: u8,
    relocated: u8,
    /// A base register's displacement that is an address of the image is
    /// vouched for by a relocation (or the image lists none): what
    /// [`scan_function`] needs of an x86 `[reg + X]` (task K3e).
    displacement_vouched: bool,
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
        let fixed = fixed.filter(|(v, _)| inside(*v));
        let immediate = immediate.filter(|v| inside(*v));
        if fixed.is_none() && immediate.is_none() {
            return Operands {
                displacement_vouched: here.is_none(),
                ..Operands::default()
            };
        }
        let absolute = u8::from(fixed.is_some_and(|(_, rip)| !rip)) + u8::from(immediate.is_some());
        let Some(sites) = here else {
            return Operands {
                fixed: fixed.map(|(v, _)| (v, true)),
                immediate: immediate.map(|v| (v, true)),
                absolute,
                relocated: absolute,
                displacement_vouched: true,
            };
        };
        let offsets = (!sites.is_empty()).then(|| decoder.get_constant_offsets(instruction));
        let relocated = |offset: usize| {
            module
                .rva_of(instruction.ip() + offset as u64)
                .is_some_and(|rva| sites.contains(&rva))
        };
        let fixed = fixed.map(|(value, rip)| {
            let vouched = rip
                || offsets
                    .is_some_and(|o| o.has_displacement() && relocated(o.displacement_offset()));
            (value, rip, vouched)
        });
        let immediate = immediate.map(|value| {
            let vouched =
                offsets.is_some_and(|o| o.has_immediate() && relocated(o.immediate_offset()));
            (value, vouched)
        });
        Operands {
            fixed: fixed.map(|(v, _, vouched)| (v, vouched)),
            immediate,
            absolute,
            relocated: u8::from(fixed.is_some_and(|(_, rip, vouched)| !rip && vouched))
                + u8::from(immediate.is_some_and(|(_, vouched)| vouched)),
            displacement_vouched: offsets
                .is_some_and(|o| o.has_displacement() && relocated(o.displacement_offset())),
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
            // eax/rax from al/ax/eax (review M6), ecx by a loop, al by xlat.
            | Mnemonic::Cbw
            | Mnemonic::Cwde
            | Mnemonic::Cdqe
            | Mnemonic::Loop
            | Mnemonic::Loope
            | Mnemonic::Loopne
            | Mnemonic::Xlatb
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

/// Decode every code section of `module` once. `Err` once `checkpoint` says
/// the call is cancelled.
///
/// Where the image lists its code's relocations, an absolute operand counts
/// only at a relocated site — unless the table vouches for fewer than half
/// of the absolute operands that are addresses of the image, which makes it
/// not this code's, and then every absolute operand counts
/// ([`CodeFacts::relocations_disowned`]). One pass decides it: each named
/// address and each store carries whether it was vouched for, and the
/// choice is made at the end (task P2 fix round 1, review I5a: the first
/// version decoded the code a second time).
///
/// **The threshold.** Measured 2026-09-29/30 the fraction is bimodal, not a
/// spread a threshold has to split: `mfc140u.dll` x86 vouches for 51,336 of
/// 51,604 (99.5%; the rest is a straight decode through data in `.text`),
/// while the AdenLand modules read from the P0 dump (`Core.dll`,
/// `Engine.dll`, `NWindow.dll`) vouch for none of 27,528, 359,972 and
/// 346,277 — their relocation directory in the dump describes no code. Half
/// sits far from both. When the store ceiling stopped the pass
/// ([`CodeFacts::capped`]), both counts are those of the bytes decoded
/// before it.
///
/// `stores`: whether the stores are wanted (the vtables without RTTI read
/// them; a caller that reads only the cuts skips the dataflow).
pub(crate) fn scan_code(
    module: &Module<'_>,
    stores: bool,
    checkpoint: &Checkpoint<'_>,
) -> Result<CodeFacts, cancel::Cancelled> {
    let sites = module.code_relocations.as_deref();
    let sections = Sections::of(module);
    let mut facts = scan_with(
        module,
        &sections,
        sites,
        stores,
        MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE,
        checkpoint,
    )?;
    settle(module, &sections, &mut facts);
    let keep_unvouched = match sites {
        None => true,
        Some(_) => {
            let disowned = facts.relocated_operands.saturating_mul(2) < facts.absolute_operands;
            if disowned {
                facts.relocations_disowned =
                    Some((facts.relocated_operands, facts.absolute_operands));
            }
            disowned
        }
    };
    facts.referenced = facts
        .settled
        .iter()
        .filter(|(_, bits)| **bits & 1 != 0 && (keep_unvouched || **bits & 2 != 0))
        .map(|(address, _)| *address)
        .collect();
    if !keep_unvouched {
        facts.stores.retain(|s| s.vouched);
    }
    facts.settled = HashMap::new();
    facts.named = Vec::new();
    Ok(facts)
}

/// How [`scan_function`]'s decode ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FunctionEnd {
    /// A return.
    Return,
    /// A direct tail jump (recorded in [`CodeFacts::calls`]).
    TailJump,
    /// An indirect jump, an interrupt or an undecodable byte: what follows
    /// is not known.
    Open,
    /// The bytes ran out (the window or the code section) before an end.
    Cut,
    /// The instruction budget ran out.
    Budget,
    /// `entry` is not in a code section the module holds.
    NotCode,
}

/// One function's facts by the same data flow as [`scan_code`], in
/// [`step`]'s image mode (task K3e, the data map's initializers and the
/// constructors they call): the stores (through `this`, a fixed image
/// address, indexed), the writes of any width through `this` or an image
/// address, and each call and tail jump with what `rcx`/`ecx` holds. The
/// decode runs straight from `entry` (`this` in `rcx`/`ecx`, and on x86 the
/// first stack argument) through `[entry, end)`, conditional branches
/// fallen through, and stops at the first return, unconditional jump,
/// interrupt or undecodable byte; at most `budget` instructions, each
/// charged. Answers the facts, how the decode ended, and the instructions
/// charged.
pub(crate) fn scan_function(
    module: &Module<'_>,
    entry: u64,
    end: u64,
    budget: u64,
) -> (CodeFacts, FunctionEnd, u64) {
    let mut facts = CodeFacts::default();
    let Some(section) = module.sections.iter().find(|s| {
        let start = module.base.checked_add(u64::from(s.rva));
        start.is_some_and(|start| {
            s.is_code && entry >= start && entry - start < s.bytes.len() as u64
        })
    }) else {
        return (facts, FunctionEnd::NotCode, 0);
    };
    let start = module.base + u64::from(section.rva);
    let offset = (entry - start) as usize;
    let available = section.bytes.len() - offset;
    // The window: the caller's `end`, the bytes the section holds, and never
    // more than one function's ceiling, whatever `end` says.
    let len = usize::try_from(end.saturating_sub(entry))
        .unwrap_or(usize::MAX)
        .min(available)
        .min(crate::limits::MAX_INITIALIZER_BYTES as usize);
    let mut bytes = vec![0u8; len];
    if !section.bytes.read(offset, &mut bytes) {
        return (facts, FunctionEnd::NotCode, 0);
    }
    facts.decoded = len as u64;
    let bitness = if module.is_64 { 64 } else { 32 };
    let sites = module.code_relocations.as_deref();
    let mut decoder = Decoder::with_ip(bitness, &bytes, entry, DecoderOptions::NONE);
    let mut instruction = Instruction::default();
    let mut state = State::entry(entry, module.is_64, false);
    let mut charged = 0u64;
    while decoder.can_decode() {
        if charged >= budget {
            return (facts, FunctionEnd::Budget, charged);
        }
        charged += 1;
        crate::work_meter::decode_out(&mut decoder, &mut instruction);
        if instruction.is_invalid() {
            return (facts, FunctionEnd::Open, charged);
        }
        let at = instruction.ip();
        let here = sites.map(|sites| {
            let rva = module.rva_of(at).unwrap_or(u32::MAX);
            let end = rva.saturating_add(instruction.len() as u32);
            let first = sites.partition_point(|r| *r < rva);
            let last = sites.partition_point(|r| *r < end);
            &sites[first..last.max(first)]
        });
        let operands = Operands::of(module, &decoder, &instruction, here);
        let flow = instruction.flow_control();
        let direct = matches!(
            instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
        .then(|| instruction.near_branch_target());
        // A jump out of the window is a tail call; one inside it is a
        // branch of the function's own, past which nothing is known.
        let window = entry..entry.saturating_add(len as u64);
        let tail_target = direct.filter(|t| !window.contains(t));
        if matches!(
            flow,
            FlowControl::Call | FlowControl::IndirectCall | FlowControl::UnconditionalBranch
        ) {
            let this = state.this[1].map(ThisArg::This).or_else(|| {
                state.constant[1].map(|(address, vouched)| ThisArg::Image(address, vouched))
            });
            let tail = flow == FlowControl::UnconditionalBranch;
            if !tail || tail_target.is_some() {
                facts.calls.push(ThisCall {
                    at,
                    target: direct,
                    this,
                    tail,
                });
            }
        }
        if !step(
            module,
            &instruction,
            flow,
            operands,
            &mut state,
            &mut facts,
            true,
        ) {
            return (facts, FunctionEnd::Budget, charged);
        }
        match flow {
            FlowControl::Return => return (facts, FunctionEnd::Return, charged),
            FlowControl::UnconditionalBranch if tail_target.is_some() => {
                return (facts, FunctionEnd::TailJump, charged);
            }
            FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::Interrupt
            | FlowControl::Exception => return (facts, FunctionEnd::Open, charged),
            _ => {}
        }
    }
    (facts, FunctionEnd::Cut, charged)
}

/// The image's sections as sorted address ranges, searched by halving, for
/// the word reads the settling makes (review I5b: `Module::read_ptr` finds
/// a section by a linear search, once per address).
struct Sections {
    /// (start VA, end VA, index into `Module::sections`), ascending.
    ranges: Vec<(u64, u64, usize)>,
}

impl Sections {
    fn of(module: &Module<'_>) -> Self {
        let mut ranges: Vec<(u64, u64, usize)> = Vec::new();
        for (index, section) in module.sections.iter().enumerate() {
            let start = module.base + u64::from(section.rva);
            ranges.push((start, start + section.bytes.len() as u64, index));
        }
        ranges.sort_unstable();
        Sections { ranges }
    }

    /// The section holding `va`, and its start.
    fn find(&self, va: u64) -> Option<(u64, usize)> {
        let i = self.ranges.partition_point(|r| r.0 <= va);
        let &(start, end, index) = self.ranges.get(i.checked_sub(1)?)?;
        (va < end).then_some((start, index))
    }

    /// Whether the word at `address` is a code address of the image.
    fn holds_code(&self, module: &Module<'_>, address: u64) -> bool {
        let width = module.width();
        let Some((start, index)) = self.find(address) else {
            return false;
        };
        let mut word = [0u8; 8];
        if !module.sections[index]
            .bytes
            .read((address - start) as usize, &mut word[..width])
        {
            return false;
        }
        let value = u64::from_le_bytes(word);
        self.find(value)
            .is_some_and(|(_, index)| module.sections[index].is_code)
    }
}

/// [`scan_code`]'s one pass, with `sites` as the code's relocation sites, or
/// none, decoding at most `ceiling` bytes
/// ([`MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE`], or a test's small one).
///
/// **The ceiling bounds the work; it never erases the answer** (task
/// ARCH-AUDIT-3d fix round 1, O1). Each segment is decoded straight
/// through by one decoder over its bytes — borrowed from the source, so a
/// segment of any size holds no memory of its own — and the ceiling is
/// checked per instruction: a segment that would pass it is decoded up to
/// it, what was found before it stands, and [`CodeFacts::capped`] names the
/// constant (a `PE0046` `Degraded` entry). Until fix round 1 the check was
/// per segment, before decoding it: `msedge.dll`'s `.text`, one segment of
/// more than 256 MiB in a file image, was refused whole and the scan found
/// nothing, where the same bytes read page by page from a memory decoded
/// 256 MiB and found 62,476 vtables without RTTI.
fn scan_with(
    module: &Module<'_>,
    sections: &Sections,
    sites: Option<&[u32]>,
    stores: bool,
    ceiling: u64,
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
    // The probe's stride counts KiB decoded over the whole image (review I3:
    // a count per segment never reached the next KiB in an image of small
    // segments, so a dump of many sparse pages ran to its end unasked), and
    // the probe is asked between segments too.
    let mut stride = checkpoint.stride(cancel::PER_DECODED_KIB);
    let mut next_kib = 1024u64;
    // The memory each decoded segment occupies, start -> end.
    let mut decoded_memory: BTreeMap<usize, usize> = BTreeMap::new();
    for section in module.sections.iter().filter(|s| s.is_code) {
        for (offset, bytes) in section.bytes.segments() {
            if checkpoint.poll() {
                return Err(cancel::Cancelled);
            }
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
            // The ceiling, per segment, before it is decoded (as 12af10f7
            // checked it): a segment that would pass it is refused whole.
            if facts.decoded + bytes.len() as u64 > ceiling {
                facts.capped = Some("MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE");
                return Ok(facts);
            }
            let budget = bytes.len() as u64;
            let before = facts.decoded;
            facts.decoded += budget;
            let mut decoder = Decoder::with_ip(bitness, &bytes[..], ip, DecoderOptions::NONE);
            let mut instruction = Instruction::default();
            let mut next_start = starts.partition_point(|s| *s < ip);
            let first = (ip - module.base) as u32;
            let mut cursor = sites.map_or(0, |s| s.partition_point(|r| *r < first));
            // A section's first instruction starts a function (a guess); a
            // later segment's — past a page a dump did not hold — starts
            // nothing known, aligned or not (review M5).
            let mut state = State::unknown();
            let mut after_end = *offset == 0;
            let mut filler = *offset == 0;
            while decoder.can_decode() {
                let next = decoder.ip();
                // The ceiling, per instruction: an instruction that would
                // begin at or past it is not decoded, and the answer so far
                // stands, named.
                if next - ip >= budget {
                    facts.capped = Some("MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE");
                    return Ok(facts);
                }
                crate::work_meter::decode_out(&mut decoder, &mut instruction);
                let at = instruction.ip();
                // A tick per KiB passed, with no division on the common path.
                let position = before + (at - ip);
                while position >= next_kib {
                    next_kib += 1024;
                    if stride.tick() {
                        return Err(cancel::Cancelled);
                    }
                }
                while next_start < starts.len() && starts[next_start] < at {
                    next_start += 1;
                }
                if starts.get(next_start) == Some(&at) {
                    state = State::entry(at, module.is_64, false);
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
                        State::entry(at, module.is_64, true)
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
                let taken = mnemonic == Mnemonic::Lea;
                references(module, sections, operands, taken, width, &mut facts);
                let flow = instruction.flow_control();
                if stores
                    && !step(
                        module,
                        &instruction,
                        flow,
                        operands,
                        &mut state,
                        &mut facts,
                        false,
                    )
                {
                    facts.capped = Some(
                        "MAX_CODE_SCAN_STORES_PER_IMAGE (or one store per 16 bytes decoded, when fewer)",
                    );
                    return Ok(facts);
                }
                match flow {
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

/// How many named addresses the scan holds before it settles them: each
/// address's word is read once, ever (a global is named from hundreds of
/// places).
const NAMED_BATCH: usize = 1 << 16;

/// Hold the data addresses `operands` names (`taken`: the instruction is a
/// `lea`, whose memory operand is an address and not an access), settling a
/// full batch.
fn references(
    module: &Module<'_>,
    sections: &Sections,
    operands: Operands,
    taken: bool,
    width: u64,
    facts: &mut CodeFacts,
) {
    // An address the code *takes* — a `lea`, an immediate — names an object.
    // A memory operand that reads or writes through the address does not:
    // code with Control Flow Guard reads a known vtable's slot directly
    // (`mov rax, [vt + 48h]` before the guarded call), and on
    // `Windows.UI.Xaml.dll` such loads cut 12 vtables short (task P2 fix
    // round 1, review I6).
    let fixed = operands.fixed.filter(|_| taken);
    for (address, vouched) in [fixed, operands.immediate].into_iter().flatten() {
        if address % width == 0 && module.contains_va(address) {
            facts.named.push((address, vouched));
        }
    }
    if facts.named.len() >= NAMED_BATCH {
        settle(module, sections, facts);
    }
}

/// Settle the addresses held: each one's word is read once, ever (a negative
/// answer is kept too), and whether any occurrence was vouched for
/// accumulates.
fn settle(module: &Module<'_>, sections: &Sections, facts: &mut CodeFacts) {
    let mut named = std::mem::take(&mut facts.named);
    named.sort_unstable();
    let mut i = 0;
    while i < named.len() {
        let address = named[i].0;
        let mut vouched = false;
        while i < named.len() && named[i].0 == address {
            vouched |= named[i].1;
            i += 1;
        }
        let bits = facts
            .settled
            .entry(address)
            .or_insert_with(|| u8::from(sections.holds_code(module, address)));
        if vouched {
            *bits |= 2;
        }
    }
    named.clear();
    facts.named = named;
}

/// Where a memory operand points, for [`scan_function`]'s stores and
/// writes (task K3e): through `this`, through an image address, indexed or
/// not; `None` when the pass cannot place it. Every sum wraps, as the
/// pass's other offsets do: a wrapped address is one no item holds.
fn placed(
    module: &Module<'_>,
    instruction: &Instruction,
    operands: Operands,
    state: &State,
) -> Option<(StoreBase, bool)> {
    let displacement = instruction.memory_displacement64() as i64;
    let base = gpr(instruction.memory_base());
    let index = instruction.memory_index();
    let index_reg = gpr(index);
    let indexed = index != Register::None;
    let inside = |va: u64| module.contains_va(va);
    match base {
        None if instruction.memory_base() == Register::None
            || instruction.is_ip_rel_memory_operand() =>
        {
            // RIP-relative, or an absolute address with no base register.
            let (address, vouched) = operands.fixed?;
            if !indexed {
                Some((StoreBase::Image(address), vouched))
            } else {
                Some((StoreBase::ImageIndexed(address), vouched))
            }
        }
        None => None,
        Some(b) => {
            if let Some(k) = state.this[b] {
                let k = k.wrapping_add(displacement);
                return Some(if indexed {
                    (StoreBase::ThisIndexed(k), true)
                } else {
                    (StoreBase::This(k), true)
                });
            }
            if let Some((constant, vouched)) = state.constant[b] {
                let address = constant.wrapping_add(displacement as u64);
                return inside(address).then_some(if indexed {
                    (StoreBase::ImageIndexed(address), vouched)
                } else {
                    (StoreBase::Image(address), vouched)
                });
            }
            // `[unknown + X]` with an image address `X` as the index's
            // constant (scale 1) or the displacement.
            if let Some(i) = index_reg
                && instruction.memory_index_scale() == 1
            {
                if let Some(k) = state.this[i] {
                    return Some((StoreBase::ThisIndexed(k.wrapping_add(displacement)), true));
                }
                if let Some((constant, vouched)) = state.constant[i] {
                    let address = constant.wrapping_add(displacement as u64);
                    return inside(address).then_some((StoreBase::ImageIndexed(address), vouched));
                }
            }
            let address = displacement as u64;
            (!module.is_64 && instruction.memory_displ_size() >= 4 && inside(address)).then_some((
                StoreBase::ImageIndexed(address),
                operands.displacement_vouched,
            ))
        }
    }
}

/// Apply `instruction` to `state`, recording a store of an image address.
/// `false` once the store ceiling is reached. `image`: [`scan_function`]'s
/// mode (task K3e), which also records the stores through a fixed image
/// address, the indexed ones by their own kinds, and every write through
/// `this` or an image address; [`scan_code`] passes `false` and records
/// what it always has.
#[allow(clippy::too_many_arguments)]
fn step(
    module: &Module<'_>,
    instruction: &Instruction,
    flow: FlowControl,
    operands: Operands,
    state: &mut State,
    facts: &mut CodeFacts,
    image: bool,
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
    // Writes of any width, for the extents (task K3e).
    if image
        && op0 == OpKind::Memory
        && !reads_only(mnemonic)
        && let Ok(size) = u8::try_from(instruction.memory_size().size())
        && size != 0
        && let Some((base @ (StoreBase::This(_) | StoreBase::Image(_)), _)) =
            placed(module, instruction, operands, state)
    {
        facts.writes.push(FieldWrite {
            at: instruction.ip(),
            base,
            size,
        });
    }
    // Stores.
    if image && mnemonic == Mnemonic::Mov && op0 == OpKind::Memory {
        let value = match op1 {
            Some(OpKind::Register) => {
                gpr(instruction.op1_register()).and_then(|r| state.constant[r])
            }
            Some(OpKind::Immediate32 | OpKind::Immediate32to64) => operands.immediate,
            _ => None,
        };
        let this_value = match op1 {
            Some(OpKind::Register) => gpr(instruction.op1_register()).and_then(|r| state.this[r]),
            _ => None,
        };
        let pointer_sized = instruction.memory_size().size() as i64 == width;
        if let Some(slot) = state.slot_of(instruction) {
            state.set_spill(slot, this_value.filter(|_| pointer_sized));
        }
        if let (Some((address, vouched)), true) = (value, pointer_sized)
            && module.contains_va(address)
            && let Some((base, base_vouched)) = placed(module, instruction, operands, state)
        {
            if facts.stores.len() >= store_ceiling(facts.decoded) {
                return false;
            }
            facts.stores.push(AddressStore {
                at: instruction.ip(),
                function: state.function,
                function_guessed: state.function_guessed,
                value: address,
                base,
                vouched: vouched && base_vouched,
            });
        }
        return true;
    }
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
        if let (Some((address, vouched)), true) = (value.0, pointer_sized)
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
                function_guessed: state.function_guessed,
                value: address,
                base,
                vouched,
            });
        }
        return true;
    }
    if writes_implicitly(mnemonic)
        || instruction.is_string_instruction()
        || (mnemonic == Mnemonic::Imul && instruction.op_count() == 1)
    {
        let (function, guessed) = (state.function, state.function_guessed);
        *state = State::unknown();
        state.function = function;
        state.function_guessed = guessed;
        return true;
    }
    match flow {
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
            // The address a `lea` computes is the instruction's fixed operand,
            // filtered as every other (review M3: in the image, and with its
            // relocation's verdict).
            let constant = operands.fixed.filter(|_| no_index);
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

// ===========================================================================
// The data references (task K3f): what the data map reads from the code
// ===========================================================================

/// How many distinct access widths one address keeps by name; a fifth and
/// later width is counted in [`AccessTally::others`].
const TALLY_WIDTHS: usize = 4;

/// The accesses of one address, by width.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AccessTally {
    /// `(bytes, count)`, the first `len` in use, in the order first seen.
    widths: [(u8, u32); TALLY_WIDTHS],
    len: u8,
    /// Accesses at a width past the [`TALLY_WIDTHS`] kept.
    pub others: u32,
}

impl AccessTally {
    pub(crate) fn add(&mut self, bytes: u8) {
        let used = usize::from(self.len);
        if let Some(slot) = self.widths[..used].iter_mut().find(|w| w.0 == bytes) {
            slot.1 = slot.1.saturating_add(1);
        } else if used < TALLY_WIDTHS {
            self.widths[used] = (bytes, 1);
            self.len += 1;
        } else {
            self.others = self.others.saturating_add(1);
        }
    }

    /// The widths seen, `(bytes, count)`.
    pub(crate) fn widths(&self) -> &[(u8, u32)] {
        &self.widths[..usize::from(self.len)]
    }

    /// Every access counted, at whatever width.
    pub(crate) fn count(&self) -> u32 {
        self.widths()
            .iter()
            .fold(self.others, |n, w| n.saturating_add(w.1))
    }

    /// Accessed at more than one width.
    pub(crate) fn mixed(&self) -> bool {
        self.len > 1 || self.others > 0
    }

    /// The summary width: the one accessed most often, the wider on a tie.
    pub(crate) fn summary(&self) -> Option<u8> {
        self.widths()
            .iter()
            .max_by_key(|(bytes, count)| (*count, *bytes))
            .map(|w| w.0)
    }
}

/// One address of the image the code names through a fixed operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DataReference {
    /// The first instruction that names it.
    pub site: u64,
    /// The first instruction that **takes** it: a `lea`, a `push imm`, a
    /// `mov` of an immediate, or an immediate a relocation vouches for. Only
    /// a taking can start an object such as a string (task K3h); a load or a
    /// store through it (`mov r, [X]`, `call [X]`, `cmp [X], ...`) is an
    /// access at a width, never a taking. `None`: only accessed.
    pub taken: Option<u64>,
    /// An indexed operand is based at it (`[reg*s + X]`): an array access
    /// whose element is not known, so neither an access at X nor a taking
    /// of X, only a hint that an array starts there (task K3h).
    pub array_base: bool,
    /// Some instruction writes through it (its memory operand is the first
    /// operand of an instruction that does not only read it): the bytes
    /// there are not only the file's (task K3h).
    pub written: bool,
    /// The reads and writes through it, by width.
    pub accesses: AccessTally,
    /// Where the image lists its code relocations, whether one vouches for
    /// some occurrence (a RIP-relative operand needs none).
    vouched: bool,
}

/// What [`scan_data_references`] found.
#[derive(Debug, Default)]
pub(crate) struct DataReferences {
    /// By address.
    pub refs: BTreeMap<u64, DataReference>,
    /// Bytes handed to the decoder.
    pub decoded: u64,
    /// The ceiling that stopped the decode, when one did.
    pub capped: Option<&'static str>,
    /// Distinct addresses named past `ceiling`, not kept.
    pub dropped: u64,
    /// The ceiling on distinct addresses this scan ran under.
    pub ceiling: usize,
}

/// Decode every code section of `module` once and keep each data address
/// an instruction names through a fixed operand — a RIP-relative or an
/// absolute memory operand with no base and no index, or an immediate that
/// is an address of the image — with how: taken (`lea`, an immediate) or
/// read and written at a width (the memory operand's size). An indexed
/// absolute operand (`[reg*s + disp]`) is an array access, not a scalar one
/// at `disp`: it is kept as an array-base hint at `disp`
/// ([`DataReference::array_base`]), never as an access or a taking. The relocation rule is
/// [`scan_code`]'s: an absolute operand counts at a relocated site, unless
/// the table vouches for fewer than half of them.
///
/// At most `ceiling` distinct addresses are kept; the rest are counted in
/// [`DataReferences::dropped`]. `Err` once `checkpoint` says the call is
/// cancelled.
pub(crate) fn scan_data_references(
    module: &Module<'_>,
    ceiling: usize,
    checkpoint: &Checkpoint<'_>,
) -> Result<DataReferences, cancel::Cancelled> {
    scan_data_references_within(module, ceiling, MAX_CODE_SCAN_BYTES_PER_IMAGE, checkpoint)
}

/// [`scan_data_references`] that decodes at most `max_bytes`: the
/// registry's [`MAX_CODE_SCAN_BYTES_PER_IMAGE`], or a test's small one, so
/// the ceiling's edge is tested without decoding 256 MiB (task K3h-d).
fn scan_data_references_within(
    module: &Module<'_>,
    ceiling: usize,
    max_bytes: u64,
    checkpoint: &Checkpoint<'_>,
) -> Result<DataReferences, cancel::Cancelled> {
    let sites = module.code_relocations.as_deref();
    let bitness = if module.is_64 { 64 } else { 32 };
    let mut out = DataReferences {
        ceiling,
        ..DataReferences::default()
    };
    let (mut absolute, mut relocated) = (0u64, 0u64);
    let mut stride = checkpoint.stride(cancel::PER_DECODED_KIB);
    let mut next_kib = 1024u64;
    let mut decoded_memory: BTreeMap<usize, usize> = BTreeMap::new();
    'sections: for section in module.sections.iter().filter(|s| s.is_code) {
        for (offset, bytes) in section.bytes.segments() {
            if checkpoint.poll() {
                return Err(cancel::Cancelled);
            }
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
                continue;
            }
            decoded_memory.insert(from, to);
            if out.decoded + bytes.len() as u64 > max_bytes {
                out.capped = Some("MAX_CODE_SCAN_BYTES_PER_IMAGE");
                break 'sections;
            }
            let before = out.decoded;
            out.decoded += bytes.len() as u64;
            let mut decoder = Decoder::with_ip(bitness, &bytes[..], ip, DecoderOptions::NONE);
            let mut instruction = Instruction::default();
            let first = (ip - module.base) as u32;
            let mut cursor = sites.map_or(0, |s| s.partition_point(|r| *r < first));
            while decoder.can_decode() {
                crate::work_meter::decode_out(&mut decoder, &mut instruction);
                let at = instruction.ip();
                let position = before + (at - ip);
                while position >= next_kib {
                    next_kib += 1024;
                    if stride.tick() {
                        return Err(cancel::Cancelled);
                    }
                }
                if instruction.is_invalid() {
                    continue;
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
                if operands.fixed.is_none() && operands.immediate.is_none() {
                    continue;
                }
                absolute += u64::from(operands.absolute);
                relocated += u64::from(operands.relocated);
                let lea = instruction.mnemonic() == Mnemonic::Lea;
                // `[reg*s + disp]` with an absolute `disp` is an array access
                // based at `disp`: the operand's width is the element's and
                // the scale a stride, and which element is read is not
                // known. It is never a scalar access of that width at
                // `disp`, nor a taking of `disp` (task K3h): it is kept as
                // an array-base hint only. (`[reg + disp]` has a base and is
                // never a fixed operand.)
                let indexed = instruction.memory_index() != Register::None;
                if let Some((address, vouched)) = operands.fixed {
                    let width = u8::try_from(instruction.memory_size().size())
                        .ok()
                        .filter(|w| *w != 0);
                    if indexed {
                        note(&mut out, address, at, vouched, Naming::ArrayBase);
                    } else if lea {
                        note(&mut out, address, at, vouched, Naming::Taken);
                    } else if let Some(width) = width {
                        let write = instruction.op0_kind() == OpKind::Memory
                            && !reads_only(instruction.mnemonic());
                        note(&mut out, address, at, vouched, Naming::Access(width, write));
                    }
                }
                if let Some((address, vouched)) = operands.immediate {
                    // An immediate takes the address it names where it is
                    // pushed or moved (a value handed on), or where a
                    // relocation, not the absence of a table, vouches for
                    // it: a `cmp eax, imm` equal to an address takes nothing.
                    let moved = matches!(instruction.mnemonic(), Mnemonic::Push | Mnemonic::Mov);
                    if moved || (sites.is_some() && vouched) {
                        note(&mut out, address, at, vouched, Naming::Taken);
                    }
                }
            }
        }
    }
    let keep_unvouched = sites.is_none() || relocated.saturating_mul(2) < absolute;
    if !keep_unvouched {
        out.refs.retain(|_, r| r.vouched);
    }
    Ok(out)
}

/// How an instruction names an address.
#[derive(Debug, Clone, Copy)]
enum Naming {
    /// Read or written at this many bytes; `true`: written.
    Access(u8, bool),
    /// Its address taken.
    Taken,
    /// The base of an indexed operand.
    ArrayBase,
}

/// Count one naming of `address` at `site`.
fn note(out: &mut DataReferences, address: u64, site: u64, vouched: bool, naming: Naming) {
    let len = out.refs.len();
    let entry = match out.refs.entry(address) {
        std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::btree_map::Entry::Vacant(e) => {
            if len >= out.ceiling {
                out.dropped += 1;
                return;
            }
            e.insert(DataReference {
                site,
                taken: None,
                array_base: false,
                written: false,
                accesses: AccessTally::default(),
                vouched: false,
            })
        }
    };
    entry.vouched |= vouched;
    match naming {
        Naming::Access(width, write) => {
            entry.accesses.add(width);
            entry.written |= write;
        }
        Naming::Taken => {
            entry.taken.get_or_insert(site);
        }
        Naming::ArrayBase => entry.array_base = true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtti::scan::{SectionBytes, SectionView, Segment};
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
            holes: Vec::new(),
            facts_refused: Vec::new(),
            source: "test",
            rich_verified: false,
            guard_fids: None,
            code_relocations: None,
            data_pointers: Vec::new(),
        }
    }

    /// O1 (task ARCH-AUDIT-3d fix round 1): a code segment larger than what
    /// is left of the ceiling is decoded up to the ceiling — what lies
    /// before it is found, what lies past it is not, and the ceiling is
    /// named — rather than refused whole. One `.text` segment of 0x3000
    /// bytes under a ceiling of 0x2000: a `lea` of a word holding a code
    /// address at 0x100 (before the ceiling) and one at 0x2800 (past it).
    #[test]
    fn a_segment_past_the_ceiling_is_decoded_up_to_it() {
        let base = 0x1_4000_0000u64;
        let mut text = vec![0x90u8; 0x3000];
        for (offset, target) in [(0x100usize, 0x4000u64), (0x2800, 0x4008)] {
            let next = base + 0x1000 + offset as u64 + 7;
            let disp = (base + target).wrapping_sub(next) as i32;
            text[offset..offset + 3].copy_from_slice(&[0x48, 0x8D, 0x05]);
            text[offset + 3..offset + 7].copy_from_slice(&disp.to_le_bytes());
        }
        let mut module = module(true, Vec::new());
        module.size_of_image = 0x5000;
        module.sections[0].bytes = SectionBytes::whole(Cow::Owned(text));
        module.sections[1].rva = 0x4000;
        let names_code = |facts: &CodeFacts, target: u64| {
            facts
                .settled
                .get(&(base + target))
                .is_some_and(|bits| bits & 1 != 0)
        };
        let sections = Sections::of(&module);
        let mut facts =
            scan_with(&module, &sections, None, true, 0x2000, &Checkpoint::never()).unwrap();
        settle(&module, &sections, &mut facts);
        assert_eq!(facts.capped, Some("MAX_TYPE_CODE_SCAN_BYTES_PER_IMAGE"));
        assert!(
            (0x2000 - 15..=0x2000).contains(&facts.decoded),
            "decoded {:#x}",
            facts.decoded
        );
        assert!(
            names_code(&facts, 0x4000),
            "the lea before the ceiling is found"
        );
        assert!(
            !names_code(&facts, 0x4008),
            "the lea past the ceiling is not"
        );
        // Under a ceiling the segment fits in, both, and nothing is named.
        let mut facts =
            scan_with(&module, &sections, None, true, 0x3000, &Checkpoint::never()).unwrap();
        settle(&module, &sections, &mut facts);
        assert_eq!(facts.capped, None);
        assert_eq!(facts.decoded, 0x3000);
        assert!(names_code(&facts, 0x4000) && names_code(&facts, 0x4008));
    }

    fn scan(module: &Module<'_>) -> CodeFacts {
        scan_code(module, true, &Checkpoint::never()).expect("not cancelled")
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

    /// x86 `lea eax, [abs]` names its address, `lea eax, [ecx+abs]` does
    /// not (the absolute-operand test survived), and a read through an
    /// absolute address, `mov eax, [abs]`, does not either: code with
    /// Control Flow Guard reads a known vtable's slot that way (review I6).
    #[test]
    fn only_a_base_free_address_taken_names_an_address() {
        // lea eax, [0x402008]; lea eax, [ecx + 0x402010]; mov eax, [0x402018]; ret
        let mut code = vec![0x8D, 0x05];
        code.extend_from_slice(&0x40_2008u32.to_le_bytes());
        code.extend_from_slice(&[0x8D, 0x81]);
        code.extend_from_slice(&0x40_2010u32.to_le_bytes());
        code.push(0xA1);
        code.extend_from_slice(&0x40_2018u32.to_le_bytes());
        code.push(0xC3);
        let facts = scan(&module(false, code));
        assert!(facts.referenced.contains(&0x40_2008));
        assert!(!facts.referenced.contains(&0x40_2010));
        assert!(
            !facts.referenced.contains(&0x40_2018),
            "a read names nothing"
        );
        assert_eq!(facts.absolute_operands, 2);
        // x64: `mov rax, [rip + vt + 8]` before a guarded call.
        let mut code = vec![0x48, 0x8B, 0x05];
        code.extend_from_slice(&((0x2008i64 - (0x1000 + 7)) as i32).to_le_bytes());
        code.push(0xC3);
        let facts = scan(&module(true, code));
        assert!(facts.referenced.is_empty(), "{:?}", facts.referenced);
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
        // lea eax, [0x402010] (disp at 0x1002); mov eax, 0x402000 (imm at 0x1007)
        let mut code = vec![0x8D, 0x05];
        code.extend_from_slice(&0x40_2010u32.to_le_bytes());
        code.push(0xB8);
        code.extend_from_slice(&VT.to_le_bytes());
        code.push(0xC3);
        let mut m = module(false, code.clone());
        m.code_relocations = Some(vec![0x1002]);
        let facts = scan(&m);
        assert!(facts.referenced.contains(&0x40_2010));
        assert!(!facts.referenced.contains(&0x40_2000));
        assert_eq!((facts.relocated_operands, facts.absolute_operands), (1, 2));
        let mut m = module(false, code);
        m.code_relocations = Some(vec![0x1007]);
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

    /// A module whose one code section is `count` segments of `size` bytes
    /// of `nop`s, each followed by a hole of the same size.
    fn sparse(count: usize, size: usize) -> Module<'static> {
        let mut m = module(false, vec![0xC3]);
        let segments = (0..count)
            .map(|i| (i * 2 * size, Segment::Cow(Cow::Owned(vec![0x90u8; size]))))
            .collect();
        m.sections[0] = SectionView {
            name: ".text".to_string(),
            rva: 0x10_0000,
            bytes: SectionBytes::new(count * 2 * size, segments),
            is_code: true,
            initialised: true,
            scanned: false,
            writable: false,
        };
        m.size_of_image = 0x10_0000 + (count * 2 * size) as u32;
        m
    }

    /// Review I3: the probe is asked between segments, and the stride
    /// counts the KiB of the whole image. Before, a count per segment never
    /// reached the next KiB in segments of half a KiB, and 600 of them
    /// (300 KiB) ran to the end unasked.
    #[test]
    fn the_probe_is_asked_across_small_segments() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let asked = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&asked);
        let probe: crate::cancel::CancelProbe = Arc::new(move || {
            counter.fetch_add(1, Ordering::Relaxed);
            false
        });
        let checkpoint = Checkpoint::new(Some(&probe));
        let facts = scan_code(&sparse(600, 0x200), true, &checkpoint).expect("not cancelled");
        assert_eq!(facts.decoded, 600 * 0x200);
        // One ask per segment, and the stride's: one per 256 KiB of the
        // 300 decoded (the stride's arithmetic survived the sweep while
        // this said only "more than 600").
        assert_eq!(asked.load(Ordering::Relaxed), 601);
        let yes: crate::cancel::CancelProbe = Arc::new(|| true);
        assert!(scan_code(&sparse(600, 0x200), true, &Checkpoint::new(Some(&yes))).is_err());
    }

    /// Review M7: two code sections whose bytes touch in one buffer (the end
    /// of one is the start of the other) share none, and both are decoded.
    #[test]
    fn touching_segments_are_both_decoded() {
        use std::sync::Arc;
        let mut m = module(false, vec![0xC3]);
        let mut page = store_through(0x01);
        page.push(0xC3);
        page.resize(0x800, 0xCC);
        page.extend(store_through(0x01));
        page.push(0xC3);
        page.resize(0x1000, 0xCC);
        let shared = Arc::new(page);
        let view = |rva: u32, range: std::ops::Range<usize>| SectionView {
            name: format!(".t{rva:x}"),
            rva,
            bytes: SectionBytes::new(
                0x800,
                vec![(0, Segment::Shared(Arc::clone(&shared), range))],
            ),
            is_code: true,
            initialised: true,
            scanned: false,
            writable: false,
        };
        m.sections[0] = view(0x1000, 0..0x800);
        m.sections.push(view(0x3000, 0x800..0x1000));
        m.size_of_image = 0x4000;
        let facts = scan(&m);
        assert_eq!(facts.aliased, 0);
        assert_eq!(facts.stores.len(), 2);
    }

    /// Review M7: `mov ecx, eax` replaces `this` in `ecx`; it does not
    /// carry it.
    #[test]
    fn a_register_overwritten_from_another_is_not_this() {
        // mov ecx, eax; mov dword ptr [ecx], VT; ret
        let mut code = vec![0x8B, 0xC8];
        code.extend(store_through(0x01));
        code.push(0xC3);
        let facts = scan(&module(false, code));
        assert_eq!(bases(&facts), [StoreBase::Other(0)]);
    }

    /// Review M6: `cwde`, `cdqe`, `cbw`, one-operand `imul`, `loop` and
    /// `xlat` write registers they do not name; after each, nothing is known.
    #[test]
    fn more_implicit_writes_forget() {
        // (bytes, is_64): each between `mov eax, ecx` (this in eax) and a
        // store through eax.
        for (insn, is_64) in [
            (vec![0x98u8], false),     // cwde
            (vec![0x66, 0x98], false), // cbw
            (vec![0xF7, 0xEB], false), // imul ebx
            (vec![0xE2, 0x00], false), // loop +0
            (vec![0xD7], false),       // xlatb
            (vec![0x48, 0x98], true),  // cdqe
        ] {
            let mut code = if is_64 {
                vec![0x48, 0x8B, 0xC1] // mov rax, rcx
            } else {
                vec![0x8B, 0xC1] // mov eax, ecx
            };
            code.extend_from_slice(&insn);
            if is_64 {
                // lea rcx, [rip + vt]; mov [rax], rcx; ret
                let at = 0x1000 + code.len() as i64;
                code.extend_from_slice(&[0x48, 0x8D, 0x0D]);
                code.extend_from_slice(&((0x2000 - (at + 7)) as i32).to_le_bytes());
                code.extend_from_slice(&[0x48, 0x89, 0x08, 0xC3]);
            } else {
                code.extend(store_through(0x00));
                code.push(0xC3);
            }
            let facts = scan(&module(is_64, code));
            assert_eq!(bases(&facts), [StoreBase::Other(0)], "{insn:02x?}");
        }
    }

    /// Review M3: an x86 `lea eax, [abs]` is filtered as every absolute
    /// operand is: where the relocations do not vouch for it, the constant
    /// it loads is not stored as a vtable.
    #[test]
    fn a_lea_constant_needs_its_relocation() {
        // lea eax, [0x402000]; mov [ecx], eax; mov eax, 0x402008 (relocated)
        let mut code = vec![0x8D, 0x05];
        code.extend_from_slice(&VT.to_le_bytes());
        code.extend_from_slice(&[0x89, 0x01, 0xB8]);
        code.extend_from_slice(&0x40_2008u32.to_le_bytes());
        code.push(0xC3);
        let mut m = module(false, code);
        // The second instruction's... the `mov eax, imm` at 0x1008 has its
        // immediate at 0x1009: vouched; the lea's displacement is not.
        m.code_relocations = Some(vec![0x1009]);
        let facts = scan(&m);
        assert_eq!((facts.relocated_operands, facts.absolute_operands), (1, 2));
        assert!(facts.stores.is_empty(), "{:?}", facts.stores);
    }

    /// Review M4: a start the pass guessed is marked so; a `.pdata` begin is
    /// not.
    #[test]
    fn a_guessed_function_start_is_marked() {
        let mut code = store_through(0x01);
        code.push(0xC3);
        let facts = scan(&module(false, code.clone()));
        assert!(facts.stores[0].function_guessed);
        let mut m = module(false, code);
        m.functions = vec![crate::pe_exception::PeRuntimeFunction {
            begin: 0x1000,
            end: 0x1008,
            unwind_info: 0,
        }];
        let facts = scan(&m);
        assert!(!facts.stores[0].function_guessed);
    }

    /// Review M5: a segment that begins past a hole (a page a dump did not
    /// hold) starts nothing known, even on a 16-byte boundary.
    #[test]
    fn a_segment_past_a_hole_starts_no_function() {
        let mut m = module(false, vec![0xC3]);
        let mut second = store_through(0x01);
        second.push(0xC3);
        m.sections[0] = SectionView {
            name: ".text".to_string(),
            rva: 0x1000,
            bytes: SectionBytes::new(
                0x1000,
                vec![
                    (0, Segment::Cow(Cow::Owned(vec![0xC3]))),
                    (0x800, Segment::Cow(Cow::Owned(second))),
                ],
            ),
            is_code: true,
            initialised: true,
            scanned: false,
            writable: false,
        };
        let facts = scan(&m);
        assert_eq!(bases(&facts), [StoreBase::Other(0)]);
    }

    /// Review I5a: each operand's own site decides its vote, the
    /// displacement's and the immediate's apart (the `&&`s survived).
    #[test]
    fn each_operand_votes_with_its_own_site() {
        // mov dword ptr [0x402010], 0x402000: disp at 0x1002, imm at 0x1006
        let mut code = vec![0xC7, 0x05];
        code.extend_from_slice(&0x40_2010u32.to_le_bytes());
        code.extend_from_slice(&VT.to_le_bytes());
        code.push(0xC3);
        for site in [0x1002, 0x1006] {
            let mut m = module(false, code.clone());
            m.code_relocations = Some(vec![site]);
            let facts = scan(&m);
            assert_eq!(
                (facts.relocated_operands, facts.absolute_operands),
                (1, 2),
                "site {site:#x}"
            );
        }
    }

    /// Review I5b: an address whose word is not a code address, or points
    /// past every section, is not referenced (the settled bits and the
    /// section ranges survived the sweep).
    #[test]
    fn an_address_whose_word_is_not_code_is_not_named() {
        let mut m = module(false, Vec::new());
        // Word 40 holds zero; word 41 an address of the image past both
        // sections (0x403800, inside SizeOfImage 0x4000).
        let mut rdata = vec![0u8; 0x1000];
        rdata[41 * 4..41 * 4 + 4].copy_from_slice(&0x40_3800u32.to_le_bytes());
        rdata[42 * 4..42 * 4 + 4].copy_from_slice(&0x40_1800u32.to_le_bytes());
        m.sections[1].bytes = SectionBytes::whole(Cow::Owned(rdata));
        m.size_of_image = 0x4000;
        // lea eax, [w40]; lea eax, [w41]; lea eax, [w42]; ret
        let mut code = Vec::new();
        for word in [40u32, 41, 42] {
            code.extend_from_slice(&[0x8D, 0x05]);
            code.extend_from_slice(&(0x40_2000 + word * 4).to_le_bytes());
        }
        code.push(0xC3);
        let mut text = code;
        text.resize(0x1000, 0xC3);
        m.sections[0].bytes = SectionBytes::whole(Cow::Owned(text));
        let facts = scan(&m);
        let named: Vec<u64> = facts.referenced.iter().copied().collect();
        assert_eq!(named, [0x40_2000 + 42 * 4]);
    }

    /// Review I5b: a word that points past a code section's end, or exactly
    /// at it, is not a code address (the section ranges' end arithmetic
    /// survived the sweep).
    #[test]
    fn a_word_past_a_code_section_is_not_code() {
        let mut m = module(false, Vec::new());
        // A second code section at 0x3000..0x3800, and words pointing at
        // 0x403400 (inside it), 0x403800 (its end) and 0x403C00 (past it).
        m.sections.push(SectionView {
            name: ".text2".to_string(),
            rva: 0x3000,
            bytes: SectionBytes::whole(Cow::Owned(vec![0xC3; 0x800])),
            is_code: true,
            initialised: true,
            scanned: false,
            writable: false,
        });
        m.size_of_image = 0x4000;
        let mut rdata = vec![0u8; 0x1000];
        for (word, value) in [(50usize, 0x40_3400u32), (51, 0x40_3800), (52, 0x40_3C00)] {
            rdata[word * 4..word * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        m.sections[1].bytes = SectionBytes::whole(Cow::Owned(rdata));
        let mut code = Vec::new();
        for word in [50u32, 51, 52] {
            code.extend_from_slice(&[0x8D, 0x05]);
            code.extend_from_slice(&(0x40_2000 + word * 4).to_le_bytes());
        }
        code.push(0xC3);
        code.resize(0x1000, 0xC3);
        m.sections[0].bytes = SectionBytes::whole(Cow::Owned(code));
        let facts = scan(&m);
        let named: Vec<u64> = facts.referenced.iter().copied().collect();
        assert_eq!(named, [0x40_2000 + 50 * 4]);
    }

    // -----------------------------------------------------------------------
    // Task K3e: `scan_function`, the image mode
    // -----------------------------------------------------------------------

    /// The x64 test module's base.
    const B64: u64 = 0x1_4000_0000;

    /// `rel32` from the instruction ending at `next` (an RVA) to `target`.
    fn rel(target: u32, next: u32) -> [u8; 4] {
        ((i64::from(target) - i64::from(next)) as i32).to_le_bytes()
    }

    fn function(module: &Module<'_>, budget: u64) -> (CodeFacts, FunctionEnd, u64) {
        let entry = module.base + 0x1000;
        scan_function(module, entry, entry + 0x100, budget)
    }

    /// x64 `/O2`: `lea rax, [rip+vt]; mov [rip+g], rax; ret` stores the head
    /// to a fixed image address; `scan_code` does not record it.
    #[test]
    fn a_rip_relative_store_is_an_image_store_in_the_image_mode() {
        let mut code = vec![0x48, 0x8D, 0x05];
        code.extend_from_slice(&rel(0x2000, 0x1007));
        code.extend_from_slice(&[0x48, 0x89, 0x05]);
        code.extend_from_slice(&rel(0x2800, 0x100E));
        code.push(0xC3);
        let m = module(true, code);
        assert!(scan(&m).stores.is_empty());
        let (facts, ended, charged) = function(&m, 100);
        assert_eq!(ended, FunctionEnd::Return);
        assert_eq!(charged, 3);
        assert_eq!(bases(&facts), [StoreBase::Image(B64 + 0x2800)]);
        assert_eq!(facts.stores[0].value, B64 + 0x2000);
        assert!(facts.stores[0].vouched);
        assert_eq!(
            facts.writes,
            [FieldWrite {
                at: B64 + 0x1007,
                base: StoreBase::Image(B64 + 0x2800),
                size: 8
            }]
        );
    }

    /// x86 `/O2`: `mov dword ptr [g], vt` and `mov dword ptr [eax+g], vt`
    /// (a virtual base's vptr through the vbtable's displacement).
    #[test]
    fn x86_absolute_and_indexed_image_stores() {
        let g = 0x40_2800u32;
        let mut code = vec![0xC7, 0x05];
        code.extend_from_slice(&g.to_le_bytes());
        code.extend_from_slice(&VT.to_le_bytes());
        // mov eax, [g]; mov dword ptr [eax+g], vt
        code.push(0xA1);
        code.extend_from_slice(&g.to_le_bytes());
        code.extend_from_slice(&[0xC7, 0x80]);
        code.extend_from_slice(&g.to_le_bytes());
        code.extend_from_slice(&VT.to_le_bytes());
        code.push(0xC3);
        let m = module(false, code);
        let entry = m.base + 0x1000;
        let (facts, ended, _) = scan_function(&m, entry, entry + 0x100, 100);
        assert_eq!(ended, FunctionEnd::Return);
        assert_eq!(
            bases(&facts),
            [
                StoreBase::Image(u64::from(g)),
                StoreBase::ImageIndexed(u64::from(g))
            ]
        );
    }

    /// x64: a register holding an image address places `[reg + 8]`; an
    /// index register makes it indexed; `this` plus an index is
    /// `ThisIndexed`.
    #[test]
    fn a_register_constant_and_an_index_place_the_store() {
        let mut code = vec![0x48, 0x8D, 0x05]; // lea rax, [vt]
        code.extend_from_slice(&rel(0x2000, 0x1007));
        code.extend_from_slice(&[0x4C, 0x8D, 0x05]); // lea r8, [g]
        code.extend_from_slice(&rel(0x2800, 0x100E));
        code.extend_from_slice(&[0x49, 0x89, 0x40, 0x08]); // mov [r8+8], rax
        code.extend_from_slice(&[0x4A, 0x89, 0x04, 0x01]); // mov [rcx+r8], rax
        code.extend_from_slice(&[0x48, 0x8B, 0x15]); // mov rdx, [rip+x]
        code.extend_from_slice(&rel(0x2900, 0x101D));
        code.extend_from_slice(&[0x4A, 0x89, 0x04, 0x02]); // mov [rdx+r8], rax
        code.push(0xC3);
        let m = module(true, code);
        let (facts, ended, _) = function(&m, 100);
        assert_eq!(ended, FunctionEnd::Return);
        assert_eq!(
            bases(&facts),
            [
                StoreBase::Image(B64 + 0x2808),
                StoreBase::ThisIndexed(0),
                StoreBase::ImageIndexed(B64 + 0x2800)
            ]
        );
    }

    /// The calls and the tail jump, with what `rcx` holds: an image address,
    /// the incoming `this` plus a constant; a jump inside the window is a
    /// branch, past which nothing is known.
    #[test]
    fn calls_and_tail_jumps_carry_their_this() {
        let mut code = vec![0x48, 0x8D, 0x0D]; // lea rcx, [g]
        code.extend_from_slice(&rel(0x2800, 0x1007));
        code.push(0xE8); // call 0x1800
        code.extend_from_slice(&rel(0x1800, 0x100C));
        code.extend_from_slice(&[0x48, 0x8D, 0x0D]); // lea rcx, [g]
        code.extend_from_slice(&rel(0x2800, 0x1013));
        code.push(0xE9); // jmp 0x1900 (past the window: a tail call)
        code.extend_from_slice(&rel(0x1900, 0x1018));
        let m = module(true, code);
        let (facts, ended, _) = function(&m, 100);
        assert_eq!(ended, FunctionEnd::TailJump);
        let calls: Vec<(Option<u64>, Option<ThisArg>, bool)> = facts
            .calls
            .iter()
            .map(|c| (c.target, c.this, c.tail))
            .collect();
        assert_eq!(
            calls,
            [
                (
                    Some(B64 + 0x1800),
                    Some(ThisArg::Image(B64 + 0x2800, true)),
                    false
                ),
                (
                    Some(B64 + 0x1900),
                    Some(ThisArg::Image(B64 + 0x2800, true)),
                    true
                ),
            ]
        );
        // A constructor: `add rcx, 10h; call f` hands `this + 0x10` on; a
        // `jmp` back inside the window is open.
        let mut code = vec![0x48, 0x83, 0xC1, 0x10, 0xE8];
        code.extend_from_slice(&rel(0x1800, 0x1009));
        code.extend_from_slice(&[0xEB, 0xF5]);
        let m = module(true, code);
        let (facts, ended, _) = function(&m, 100);
        assert_eq!(ended, FunctionEnd::Open);
        assert_eq!(facts.calls[0].this, Some(ThisArg::This(0x10)));
    }

    /// Writes of any width through `this` are recorded with their size; the
    /// instruction budget ends the decode; an entry outside the code is no
    /// function.
    #[test]
    fn writes_the_budget_and_an_entry_outside_the_code() {
        // mov [rcx+8], eax; mov word ptr [rcx+0Ch], ax; cmp [rcx], eax; ret
        let code = vec![0x89, 0x41, 0x08, 0x66, 0x89, 0x41, 0x0C, 0x39, 0x01, 0xC3];
        let m = module(true, code);
        let (facts, ended, charged) = function(&m, 100);
        assert_eq!(ended, FunctionEnd::Return);
        assert_eq!(charged, 4);
        let writes: Vec<(StoreBase, u8)> = facts.writes.iter().map(|w| (w.base, w.size)).collect();
        assert_eq!(writes, [(StoreBase::This(8), 4), (StoreBase::This(12), 2)]);
        let (_, ended, charged) = function(&m, 2);
        assert_eq!((ended, charged), (FunctionEnd::Budget, 2));
        let (facts, ended, charged) = scan_function(&m, B64 + 0x2000, B64 + 0x2100, 100);
        assert_eq!((ended, charged), (FunctionEnd::NotCode, 0));
        assert!(facts.stores.is_empty());
        // An entry near the top of the address space neither overflows nor
        // finds code.
        let (_, ended, _) = scan_function(&m, u64::MAX - 4, u64::MAX, 100);
        assert_eq!(ended, FunctionEnd::NotCode);
    }
}

// Task K3h-d: the tests the mutation sweep over this file asked for.
#[cfg(test)]
mod sweep_tests;
