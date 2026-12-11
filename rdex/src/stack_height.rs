//! Stack height computed from 32-bit code: where ESP and EBP stand, counted
//! from a function's entry, at a given instruction (task x86-call-stack,
//! tier 2).
//!
//! # What it answers
//!
//! [`HeightAnalysis::height_at`] decodes every path from a function's entry
//! (to a fixed point: loops and joins included) and answers, at one
//! instruction, the ESP height (the bytes between the entry's
//! return-address slot and ESP) and what EBP holds: the entry's EBP, or
//! ESP's value at a known height (a frame pointer). Each answer is given
//! only when every path that reaches the instruction agrees on it.
//! [`HeightAnalysis::callee`] summarises what a called function does to its
//! caller's ESP and EBP when it returns ([`Summary`]), that it never
//! returns, or that it cannot say.
//!
//! The summary is computed from the callee's own code, never from its name,
//! and it is general enough for the MSVC frame helpers: `__SEH_prolog4` and
//! `_EH_prolog3` return with the caller's EBP set to a frame pointer and its
//! ESP moved by a size read from the stack (EBP known, ESP not), and
//! `__SEH_epilog4`/`_EH_epilog3` return with ESP rebuilt from the caller's
//! EBP and EBP reloaded from the caller's frame.
//!
//! It decodes; it never executes. The bytes come from the caller's memory,
//! and the work is bounded by [`MAX_STACK_HEIGHT_STEPS`] decoded
//! instructions per analysis (one analysis serves a whole stack walk, and
//! every function's result is kept unless the budget cut it), at most
//! [`MAX_STACK_HEIGHT_STEPS_PER_FRAME`] of them for one frame's step, and
//! [`MAX_STACK_HEIGHT_CALLEE_DEPTH`] nested callee summaries.
//!
//! # Unknown is carried, not dropped
//!
//! An instruction whose effect it cannot state (`and esp, -16`, `_alloca`'s
//! `sub esp, eax`, a call through a register, a callee with no summary)
//! does not end the path: the path goes on with that value *unknown*, which
//! a later instruction may restore (`mov esp, ebp`, `leave`, `lea esp,
//! [ebp-n]` while EBP is a known frame pointer). An unknown value that
//! reaches the point is no answer for that value, so a path the analysis
//! cannot follow cannot be silently left out of "every path agrees". Two
//! paths that reach one instruction with different known heights make the
//! whole function's answer `None`.
//!
//! # What it still assumes
//!
//! - A path ends, without poisoning anything, where control provably does
//!   not go on (a callee that never returns, `jmp $`, `ud2`) and also at an
//!   indirect jump it cannot read (a `switch` jump table): the cases such a
//!   table reaches are not followed. That they reach the point (if they do)
//!   with what the followed paths give is one reason the frames this tier
//!   produces are reported as heuristic.
//! - A callee it cannot summarise (a call through a register) keeps EBP and
//!   EBX, ESI, EDI, as every x86 calling convention requires; a callee it
//!   can summarise is taken at its word.
//! - A memory write does not overwrite the slot the entry EBP was saved to.
//!
//! [`MAX_STACK_HEIGHT_STEPS`]: crate::limits::MAX_STACK_HEIGHT_STEPS
//! [`MAX_STACK_HEIGHT_STEPS_PER_FRAME`]: crate::limits::MAX_STACK_HEIGHT_STEPS_PER_FRAME
//! [`MAX_STACK_HEIGHT_CALLEE_DEPTH`]: crate::limits::MAX_STACK_HEIGHT_CALLEE_DEPTH

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic,
    OpAccess, OpKind, Register,
};
use remu64::memory::MemoryTrait;

use crate::limits::{
    MAX_STACK_HEIGHT_CALLEE_DEPTH, MAX_STACK_HEIGHT_STEPS, MAX_STACK_HEIGHT_STEPS_PER_FRAME,
};

/// What ESP holds, as far as the paths decoded so far can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Esp {
    /// `entry_esp - h`: `h` bytes pushed since the entry.
    Height(i64),
    /// `entry_ebp + o`: rebuilt from the entry's EBP (`mov esp, ebp` in an
    /// epilogue helper, whose EBP is its caller's frame pointer).
    FromEntryEbp(i64),
    Unknown,
}

impl Esp {
    /// ESP moved by `delta` bytes (positive: up, as a pop moves it).
    fn moved(self, delta: i64) -> Self {
        match self {
            Esp::Height(h) => Esp::Height(h - delta),
            Esp::FromEntryEbp(o) => Esp::FromEntryEbp(o + delta),
            Esp::Unknown => Esp::Unknown,
        }
    }

    fn height(self) -> Option<i64> {
        match self {
            Esp::Height(h) => Some(h),
            _ => None,
        }
    }
}

/// What EBP holds, as far as the paths decoded so far can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ebp {
    /// The value it had at the function's entry: the caller's EBP.
    Entry,
    /// `entry_esp - h`, ESP's value at height `h`: a frame pointer.
    Height(i64),
    /// The word at the entry EBP's address (an epilogue's `pop ebp` after
    /// `mov esp, ebp`): the caller's saved EBP.
    CallersSaved,
    /// The word popped from `entry_esp - h` (a `pop ebp` that restores a
    /// value the analysis did not see saved): read from memory, it is
    /// that word only while nothing wrote the slot since.
    Word(i64),
    /// Anything else.
    Unknown,
}

/// What a general register (EAX, ECX, EDX, EBX, ESI, EDI) holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    Const(u32),
    /// `entry_esp - x`, an address on the stack.
    StackAddress(i64),
}

/// The state a path carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct State {
    esp: Esp,
    ebp: Ebp,
    /// The height before the push that saved the entry EBP (the slot is
    /// `entry_esp - saved - 4`), while that slot still holds it.
    saved: Option<i64>,
    /// EAX, ECX, EDX, EBX, (ESP), (EBP), ESI, EDI by register number; the
    /// ESP and EBP entries are never used.
    registers: [Option<Value>; 8],
}

fn pick<T: PartialEq>(a: T, b: T, unknown: T) -> T {
    if a == b { a } else { unknown }
}

impl State {
    const ENTRY: Self = Self {
        esp: Esp::Height(0),
        ebp: Ebp::Entry,
        saved: None,
        registers: [None; 8],
    };

    /// The state where two paths meet; `None` when their known heights
    /// differ.
    fn join(self, other: Self) -> Option<Self> {
        if let (Esp::Height(a), Esp::Height(b)) = (self.esp, other.esp)
            && a != b
        {
            return None;
        }
        let mut registers = [None; 8];
        for (i, slot) in registers.iter_mut().enumerate() {
            *slot = pick(self.registers[i], other.registers[i], None);
        }
        Some(Self {
            esp: pick(self.esp, other.esp, Esp::Unknown),
            ebp: pick(self.ebp, other.ebp, Ebp::Unknown),
            saved: pick(self.saved, other.saved, None),
            registers,
        })
    }

    fn register(&self, register: Register) -> Option<Value> {
        gpr_index(register).and_then(|i| self.registers[i])
    }

    /// A register's value as a stack address `entry_esp - x`, ESP and EBP
    /// included.
    fn stack_address(&self, register: Register) -> Option<i64> {
        match register {
            Register::ESP => self.esp.height(),
            Register::EBP => match self.ebp {
                Ebp::Height(h) => Some(h),
                _ => None,
            },
            _ => match self.register(register)? {
                Value::StackAddress(x) => Some(x),
                Value::Const(_) => None,
            },
        }
    }

    /// ESP set to EBP's value.
    fn esp_from_ebp(&self) -> Esp {
        match self.ebp {
            Ebp::Height(h) => Esp::Height(h),
            Ebp::Entry => Esp::FromEntryEbp(0),
            _ => Esp::Unknown,
        }
    }

    /// What `pop ebp` loads with ESP at `esp` (before the pop).
    fn popped_ebp(&self, esp: Esp) -> Ebp {
        match (esp, self.saved) {
            (Esp::Height(h), Some(saved)) if h == saved + 4 => Ebp::Entry,
            (Esp::FromEntryEbp(0), _) => Ebp::CallersSaved,
            (Esp::Height(h), _) => Ebp::Word(h),
            _ => Ebp::Unknown,
        }
    }
}

/// EAX..EDI by register number; `None` for any other register.
fn gpr_index(register: Register) -> Option<usize> {
    let full = register.full_register32();
    let index = (full as usize).checked_sub(Register::EAX as usize)?;
    (index < 8 && !matches!(full, Register::ESP | Register::EBP)).then_some(index)
}

/// The answer at a point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AtPoint {
    /// Bytes pushed since the entry, the return address not counted, when
    /// every path agrees.
    pub(crate) height: Option<u32>,
    /// EBP at the point.
    pub(crate) ebp: Ebp,
    /// The height at which the entry EBP was saved, when it was and the
    /// slot still holds it: it sits at `entry_esp - saved - 4`.
    pub(crate) entry_ebp_saved_at: Option<i64>,
}

/// Where ESP stands at a `ret` reached from a point, relative to that
/// point's registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReturnEsp {
    /// `point_esp - h`.
    BelowPointEsp(i64),
    /// `point_ebp + o`.
    AbovePointEbp(i64),
    Unknown,
}

/// One `ret` reached from a point: ESP (where the return address is),
/// EBP (relative to the point's, as [`Ebp`] is to an entry's), and its
/// count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReturnFrom {
    pub(crate) esp: ReturnEsp,
    pub(crate) ebp: Ebp,
    pub(crate) count: u32,
}

/// What a returning callee leaves in its caller's ESP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EspOut {
    /// `ret N` at height 0: ESP is the call's plus N.
    Pops(u32),
    /// ESP is the callee's entry EBP (the caller's EBP) plus this.
    AboveEntryEbp(i64),
    /// The `ret` reads its return address from a known slot that is not
    /// the one the `call` wrote (`_chkstk` returns below it): ESP after it
    /// is not stated, and the callee is no ordinary function.
    Moved,
    Unknown,
}

/// What a returning callee leaves in its caller's EBP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EbpOut {
    Kept,
    /// `callee_entry_esp - h`.
    Height(i64),
    /// The word at the caller's EBP.
    CallersSaved,
    Unknown,
}

/// What a returning callee does to its caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(crate) esp: EspOut,
    pub(crate) ebp: EbpOut,
    /// The callee saved its entry EBP (its caller's EBP) at
    /// `callee_entry_esp - saved - 4`, and the slot still holds it.
    pub(crate) saved: Option<i64>,
}

/// What a call does to its caller's stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Callee {
    Returns(Summary),
    /// Every path was followed and none returns (`abort`, `jmp $`).
    NeverReturns,
    /// A call the bytes do not resolve, or one past the depth limit: the
    /// caller's ESP after the call is unknown, its EBP kept (as every
    /// convention requires).
    Unknown,
    /// A callee whose code was decoded and gives no answer (two heights
    /// meet, or every `ret` is on a lost path): the caller's ESP after the
    /// call is unknown and its EBP kept by the convention, as for
    /// [`Callee::Unknown`]; it is told apart so that nothing takes it for
    /// an ordinary function.
    Opaque,
}

impl Callee {
    /// `ret N` with EBP kept: an ordinary function's `N`.
    pub(crate) fn pops(self) -> Option<u32> {
        match self {
            Callee::Returns(Summary {
                esp: EspOut::Pops(n),
                ebp: EbpOut::Kept,
                ..
            }) => Some(n),
            _ => None,
        }
    }

    /// Whether the code shows the callee is not an ordinary function: it
    /// returns through a slot other than the one its `call` wrote, rebuilds
    /// ESP from EBP, or changes its caller's EBP (`__SEH_prolog4`,
    /// `_chkstk`, the epilogue helpers). A callee it cannot summarise is
    /// not shown to be one.
    pub(crate) fn is_frame_helper(self) -> bool {
        match self {
            Callee::Returns(summary) => {
                matches!(summary.esp, EspOut::Moved | EspOut::AboveEntryEbp(_))
                    || matches!(summary.ebp, EbpOut::Height(_) | EbpOut::CallersSaved)
            }
            Callee::NeverReturns | Callee::Unknown | Callee::Opaque => false,
        }
    }

    /// The `N` of its `ret N`, whatever it does to EBP.
    #[cfg(test)]
    pub(crate) fn esp_pops(self) -> Option<u32> {
        match self {
            Callee::Returns(Summary {
                esp: EspOut::Pops(n),
                ..
            }) => Some(n),
            _ => None,
        }
    }
}

/// Every instruction one function reaches, with its joined state.
struct Function {
    states: HashMap<u32, State>,
    /// Each `ret` reached: its count and its state.
    returns: Vec<(u32, State)>,
    /// A path ended somewhere the analysis could not follow (an indirect
    /// jump, undecodable bytes, `int3`): "never returns" cannot be claimed.
    incomplete: bool,
}

/// What a function reaches by control flow alone ([`HeightAnalysis::reach`]).
struct Reach {
    addresses: HashSet<u32>,
    sets_ebp: bool,
}

/// One analysis: a memory to decode from, a step budget, and every
/// function and callee result found so far.
pub(crate) struct HeightAnalysis<'m> {
    memory: &'m dyn MemoryTrait,
    pub(crate) steps: usize,
    /// Keyed by entry and level (see [`Self::callee`]): each result is a
    /// function of the memory alone, so an answer never depends on the
    /// order of the questions. One the budget cut is not kept.
    functions: HashMap<(u32, usize), Option<Rc<Function>>>,
    callees: HashMap<(u32, usize), Callee>,
    /// [`Self::returns_from`]'s walks, by point and level.
    forwards: HashMap<(u32, usize), Option<Rc<Function>>>,
    /// The call at the point a forward walk starts from: the call into the
    /// frame above, which is running, so it is no callee that never returns.
    active_call: Option<u32>,
    /// Each entry's flow-only reach ([`Self::reaches`]).
    reached: HashMap<u32, Rc<Reach>>,
    /// The level of the function being decoded: its calls take their
    /// callees' summaries one level lower.
    level: usize,
    /// Where decoding stops: [`MAX_STACK_HEIGHT_STEPS`], or less inside
    /// [`with_slice`](Self::with_slice).
    limit: usize,
    /// How often decoding stopped at `limit`: a result computed meanwhile
    /// is not kept.
    exhausted: usize,
    info: InstructionInfoFactory,
}

/// The call instruction that ends right before `return_address`, and its
/// target when the bytes say it: `call rel32`, or `call [abs32]` through a
/// pointer the memory holds (an import slot).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallSite {
    pub(crate) at: u32,
    pub(crate) target: Option<u32>,
}

/// Decode the `call` that ends at `return_address`, trying every length a
/// call has; `None` when no call ends there.
pub(crate) fn call_before(memory: &dyn MemoryTrait, return_address: u32) -> Option<CallSite> {
    // Each length reads only its own bytes, so a call at the very start of
    // a mapped range is still seen. More than one length can decode as a
    // call (`e8 50 51 ff d0` is a `call rel32` and ends in `call eax`): a
    // direct target that is not readable code marks the bytes as the tail
    // of something else, so a candidate whose target reads, or one with no
    // target the bytes give, is preferred to it.
    let mut fallback = None;
    for length in [5u32, 6, 2, 3, 4, 7] {
        let Some(at) = return_address.checked_sub(length) else {
            continue;
        };
        let mut bytes = [0u8; 7];
        let bytes = &mut bytes[..length as usize];
        if memory.read(u64::from(at), bytes).is_err() {
            continue;
        }
        let mut decoder = Decoder::with_ip(32, bytes, u64::from(at), DecoderOptions::NONE);
        let instruction = decoder.decode();
        if instruction.is_invalid()
            || instruction.len() != length as usize
            || instruction.mnemonic() != Mnemonic::Call
        {
            continue;
        }
        let site = CallSite {
            at,
            target: branch_target(memory, &instruction),
        };
        let plausible = match site.target {
            Some(target) => memory.read(u64::from(target), &mut [0u8; 1]).is_ok(),
            None => true,
        };
        if plausible {
            return Some(site);
        }
        fallback = fallback.or(Some(site));
    }
    fallback
}

/// A call's or a `jmp`'s target when the bytes say it.
fn branch_target(memory: &dyn MemoryTrait, instruction: &Instruction) -> Option<u32> {
    match instruction.op0_kind() {
        OpKind::NearBranch32 => Some(instruction.near_branch32()),
        OpKind::Memory
            if matches!(instruction.code(), Code::Call_rm32 | Code::Jmp_rm32)
                && instruction.memory_base() == Register::None
                && instruction.memory_index() == Register::None
                && instruction.segment_prefix() == Register::None =>
        {
            memory
                .read_u32(u64::from(instruction.memory_displacement32()))
                .ok()
        }
        _ => None,
    }
}

/// `call dword ptr fs:[0C0h]`: a WoW64 system-call stub's transition.
fn is_wow64_gate_call(instruction: &Instruction) -> bool {
    instruction.code() == Code::Call_rm32
        && instruction.op0_kind() == OpKind::Memory
        && instruction.segment_prefix() == Register::FS
        && instruction.memory_base() == Register::None
        && instruction.memory_index() == Register::None
        && instruction.memory_displacement32() == 0xC0
}

/// `int 29h`: `__fastfail`, documented never to return.
fn is_fastfail(instruction: &Instruction) -> bool {
    instruction.code() == Code::Int_imm8 && instruction.immediate8() == 0x29
}

/// Whether straight-line code from `at` reaches an instruction that ends
/// control (`__fastfail`, `ud2`) within a few instructions, with no branch,
/// call or `ret` on the way.
fn ends_straight(memory: &dyn MemoryTrait, mut at: u32) -> bool {
    for _ in 0..8 {
        let Some(instruction) = decode(memory, at) else {
            return false;
        };
        if is_fastfail(&instruction) || instruction.flow_control() == FlowControl::Exception {
            return true;
        }
        if instruction.flow_control() != FlowControl::Next {
            return false;
        }
        at = instruction.next_ip32();
    }
    false
}

fn decode(memory: &dyn MemoryTrait, at: u32) -> Option<Instruction> {
    let mut bytes = [0u8; 15];
    let length = [15usize, 8, 4, 2, 1]
        .into_iter()
        .find(|&n| memory.read(u64::from(at), &mut bytes[..n]).is_ok())?;
    let mut decoder = Decoder::with_ip(32, &bytes[..length], u64::from(at), DecoderOptions::NONE);
    let instruction = decoder.decode();
    (!instruction.is_invalid()).then_some(instruction)
}

fn is_esp(register: Register) -> bool {
    matches!(register, Register::ESP | Register::SP | Register::SPL)
}

fn is_ebp(register: Register) -> bool {
    matches!(register, Register::EBP | Register::BP | Register::BPL)
}

/// A memory operand `[base + disp]` with no index or segment, as a stack
/// address `entry_esp - x` when its base is one.
fn stack_operand(instruction: &Instruction, state: &State) -> Option<i64> {
    if instruction.memory_index() != Register::None
        || !matches!(
            instruction.segment_prefix(),
            Register::None | Register::SS | Register::DS
        )
    {
        return None;
    }
    let displacement = i64::from(instruction.memory_displacement32() as i32);
    Some(state.stack_address(instruction.memory_base())? - displacement)
}

/// What one instruction does to a path.
enum Step {
    /// Continue at these addresses with this state.
    Next(Vec<u32>, State),
    /// A `ret` with this count.
    Return(u32, State),
    /// Control provably does not go on.
    End,
    /// The path cannot be followed further (an unread indirect jump).
    Lost,
}

impl<'m> HeightAnalysis<'m> {
    pub(crate) fn new(memory: &'m dyn MemoryTrait) -> Self {
        Self {
            memory,
            steps: 0,
            functions: HashMap::new(),
            callees: HashMap::new(),
            reached: HashMap::new(),
            forwards: HashMap::new(),
            active_call: None,
            level: 0,
            limit: MAX_STACK_HEIGHT_STEPS,
            exhausted: 0,
            info: InstructionInfoFactory::new(),
        }
    }

    /// ESP's height and EBP at `point` over every path from `entry`;
    /// `None` if no path reaches it, two known heights disagree, or the
    /// budget ran out. Each part is known only when every path agrees.
    /// Levels are tried from 1 up (see [`Self::callee_at`]); each is sound
    /// on its own, and the answer is the lowest level's that knows the
    /// most: the height first, then EBP. A level the budget cut ends the
    /// search.
    pub(crate) fn height_at(&mut self, entry: u32, point: u32) -> Option<AtPoint> {
        let mut best: Option<(u8, AtPoint)> = None;
        for level in 1..=MAX_STACK_HEIGHT_CALLEE_DEPTH {
            let exhausted_before = self.exhausted;
            let function = self.function(entry, level);
            if self.exhausted != exhausted_before {
                // A result the budget shaped is no answer.
                break;
            }
            let Some(state) = function.and_then(|function| function.states.get(&point).copied())
            else {
                continue;
            };
            let at = AtPoint {
                height: state.esp.height().and_then(|h| u32::try_from(h).ok()),
                ebp: state.ebp,
                entry_ebp_saved_at: state.saved,
            };
            let score = 2 * u8::from(at.height.is_some()) + u8::from(at.ebp != Ebp::Unknown);
            if best.is_none_or(|(known, _)| score > known) {
                best = Some((score, at));
            }
            if score == 3 {
                break;
            }
        }
        best.map(|(_, at)| at)
    }

    /// Every `ret` reached from `point` decoded as if it were an entry:
    /// where ESP and EBP stand at each, relative to ESP and EBP at `point`
    /// (see [`ReturnFrom`]). This is the frame's return slot without its
    /// function's entry, for a function reached through a call the bytes do
    /// not resolve (a virtual call, a callback). `None` when two known
    /// heights meet, a path is lost, no `ret` is reached, or the budget
    /// runs out. Levels are tried from 1 up, and the answer is the lowest
    /// level's whose least-known `ret` knows the most: ESP, then EBP.
    pub(crate) fn returns_from(&mut self, point: u32) -> Option<Vec<ReturnFrom>> {
        let mut best: Option<(u8, Vec<ReturnFrom>)> = None;
        for level in 1..=MAX_STACK_HEIGHT_CALLEE_DEPTH {
            let function = match self.forwards.get(&(point, level)) {
                Some(known) => known.clone(),
                None => {
                    let exhausted_before = self.exhausted;
                    self.active_call = Some(point);
                    let function = self.walk(point, level).map(Rc::new);
                    self.active_call = None;
                    if self.exhausted != exhausted_before {
                        // A result the budget shaped is no answer.
                        break;
                    }
                    self.forwards.insert((point, level), function.clone());
                    function
                }
            };
            // Every path must be followed to its end: with a path lost (a
            // jump table, `int3`), the `ret`s reached need not be the
            // frame's only exits, and a few of them must not decide its
            // slot.
            let Some(function) = function.filter(|function| !function.incomplete) else {
                continue;
            };
            let returns: Vec<_> = function
                .returns
                .iter()
                .map(|&(count, state)| ReturnFrom {
                    esp: match state.esp {
                        Esp::Height(h) => ReturnEsp::BelowPointEsp(h),
                        Esp::FromEntryEbp(o) => ReturnEsp::AbovePointEbp(o),
                        Esp::Unknown => ReturnEsp::Unknown,
                    },
                    ebp: state.ebp,
                    count,
                })
                .collect();
            let Some(score) = returns
                .iter()
                .map(|at| match at.esp {
                    ReturnEsp::Unknown => 0,
                    _ => 1 + u8::from(at.ebp != Ebp::Unknown),
                })
                .min()
            else {
                continue;
            };
            if best.as_ref().is_none_or(|(known, _)| score > *known) {
                best = Some((score, returns));
            }
            if score == 2 {
                break;
            }
        }
        best.map(|(_, returns)| returns)
    }

    /// [`callee`](Self::callee), or `None` when the budget cut the answer.
    pub(crate) fn callee_within_budget(&mut self, entry: u32) -> Option<Callee> {
        let before = self.exhausted;
        let answer = self.callee(entry);
        (self.exhausted == before).then_some(answer)
    }

    /// `work` with at most [`MAX_STACK_HEIGHT_STEPS_PER_FRAME`] more
    /// decoded instructions (and never past [`MAX_STACK_HEIGHT_STEPS`]).
    pub(crate) fn with_slice<T>(&mut self, work: impl FnOnce(&mut Self) -> T) -> T {
        self.limit = MAX_STACK_HEIGHT_STEPS.min(self.steps + MAX_STACK_HEIGHT_STEPS_PER_FRAME);
        let result = work(self);
        self.limit = MAX_STACK_HEIGHT_STEPS;
        result
    }

    /// What a call to `entry` does to its caller, at the highest level.
    pub(crate) fn callee(&mut self, entry: u32) -> Callee {
        self.callee_at(entry, MAX_STACK_HEIGHT_CALLEE_DEPTH)
    }

    /// What a call to `entry` does to its caller, from its code decoded at
    /// `level`: a call it makes takes its callee's summary at `level - 1`.
    /// At level 0 a call is not summarised: ESP is unknown after it, and
    /// EBP is kept as the calling convention requires, unless the callee's
    /// own code writes EBP the way a helper that sets its caller's frame
    /// pointer does (`_EH_prolog`), when EBP is unknown too.
    /// So a leaf (`__SEH_prolog4`, `_chkstk`) is exact at every level, a
    /// summary is a function of the memory alone (whoever asks, and in
    /// whatever order), each level's is sound on its own, and a recursion
    /// cannot loop: each step is a level lower. A callee whose code was
    /// decoded but gives no answer is [`Callee::Opaque`], taken as one not
    /// summarised.
    pub(crate) fn callee_at(&mut self, entry: u32, level: usize) -> Callee {
        if let Some(known) = self.callees.get(&(entry, level)) {
            return *known;
        }
        let exhausted_before = self.exhausted;
        let function = self.function(entry, level);
        let exhausted = self.exhausted != exhausted_before;
        let answer = match function {
            None if exhausted => Callee::Unknown,
            None => Callee::Opaque,
            Some(function) => {
                let mut summaries = function
                    .returns
                    .iter()
                    .map(|&(count, state)| summary_of(count, state));
                match summaries.next() {
                    None if function.incomplete => Callee::Opaque,
                    None => Callee::NeverReturns,
                    Some(first) => Callee::Returns(summaries.fold(first, |a, b| Summary {
                        // One `ret` that reads a moved slot marks a helper.
                        esp: match (a.esp, b.esp) {
                            (EspOut::Moved, _) | (_, EspOut::Moved) => EspOut::Moved,
                            (a, b) => pick(a, b, EspOut::Unknown),
                        },
                        ebp: pick(a.ebp, b.ebp, EbpOut::Unknown),
                        saved: pick(a.saved, b.saved, None),
                    })),
                }
            }
        };
        if !exhausted {
            self.callees.insert((entry, level), answer);
        }
        answer
    }

    /// Every instruction `entry` reaches at `level`, to a fixed point;
    /// `None` when two known heights meet or the budget runs out.
    fn function(&mut self, entry: u32, level: usize) -> Option<Rc<Function>> {
        if let Some(known) = self.functions.get(&(entry, level)) {
            return known.clone();
        }
        let exhausted_before = self.exhausted;
        let function = self.walk(entry, level).map(Rc::new);
        if self.exhausted == exhausted_before {
            self.functions.insert((entry, level), function.clone());
        }
        function
    }

    /// Whether any path from `entry` reaches `point`, following control
    /// flow only: every call is taken to return, so this holds wherever
    /// [`height_at`](Self::height_at) can answer, and it costs one decode
    /// per instruction, no callee and no fixed point. It is how a stale
    /// return address's function is passed over without summarising its
    /// callees. `true` when the budget cuts it.
    pub(crate) fn reaches(&mut self, entry: u32, point: u32) -> bool {
        self.reach(entry)
            .is_none_or(|reach| reach.addresses.contains(&point))
    }

    /// Every address `entry` reaches by control flow alone, and whether any
    /// of them writes EBP other than as a frame does (`mov ebp, esp`, `pop
    /// ebp`, `leave`). `None` when the budget cuts it.
    fn reach(&mut self, entry: u32) -> Option<Rc<Reach>> {
        if let Some(known) = self.reached.get(&entry) {
            return Some(known.clone());
        }
        let mut addresses = HashSet::new();
        let mut sets_ebp = false;
        let mut work = vec![entry];
        while let Some(address) = work.pop() {
            if !addresses.insert(address) {
                continue;
            }
            if self.steps >= self.limit {
                self.exhausted += 1;
                return None;
            }
            self.steps += 1;
            let Some(instruction) = decode(self.memory, address) else {
                continue;
            };
            sets_ebp = sets_ebp || self.writes_ebp_unlike_a_frame(&instruction);
            let next = instruction.next_ip32();
            match instruction.flow_control() {
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {
                    work.push(next);
                }
                FlowControl::ConditionalBranch => {
                    work.push(next);
                    if instruction.op0_kind() == OpKind::NearBranch32 {
                        work.push(instruction.near_branch32());
                    }
                }
                FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                    if instruction.op0_kind() != OpKind::FarBranch32
                        && let Some(target) = branch_target(self.memory, &instruction)
                    {
                        work.push(target);
                    }
                }
                _ => {}
            }
        }
        let reach = Rc::new(Reach {
            addresses,
            sets_ebp,
        });
        self.reached.insert(entry, reach.clone());
        Some(reach)
    }

    /// An instruction that writes EBP, other than a frame's `mov ebp, esp`,
    /// `pop ebp` or `leave`: what a helper that hands its caller a frame
    /// pointer does (`lea ebp, [esp+0Ch]` in `_EH_prolog`).
    fn writes_ebp_unlike_a_frame(&mut self, instruction: &Instruction) -> bool {
        let framing = match instruction.code() {
            Code::Pop_r32 | Code::Leaved => true,
            Code::Mov_r32_rm32 | Code::Mov_rm32_r32 => {
                instruction.op0_kind() == OpKind::Register
                    && instruction.op1_kind() == OpKind::Register
                    && is_esp(instruction.op1_register())
            }
            _ => false,
        };
        if framing {
            return false;
        }
        self.info
            .info(instruction)
            .used_registers()
            .iter()
            .any(|used| {
                matches!(
                    used.register(),
                    Register::EBP | Register::BP | Register::BPL
                ) && matches!(
                    used.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                )
            })
    }

    fn walk(&mut self, entry: u32, level: usize) -> Option<Function> {
        let outer = std::mem::replace(&mut self.level, level);
        let function = self.walk_at_level(entry);
        self.level = outer;
        function
    }

    fn walk_at_level(&mut self, entry: u32) -> Option<Function> {
        let mut function = Function {
            states: HashMap::new(),
            returns: Vec::new(),
            incomplete: false,
        };
        let mut work = vec![(entry, State::ENTRY)];
        while let Some((address, arriving)) = work.pop() {
            let state = match function.states.entry(address) {
                Entry::Vacant(slot) => *slot.insert(arriving),
                Entry::Occupied(mut slot) => {
                    let Some(joined) = slot.get().join(arriving) else {
                        // A shared failure block (`push 3; pop ecx; int
                        // 29h`) is reached at any height: where control
                        // provably ends, the heights do not matter.
                        if ends_straight(self.memory, address) {
                            continue;
                        }
                        return None;
                    };
                    if joined == *slot.get() {
                        continue;
                    }
                    // Lowered: decode it again so its successors see it.
                    *slot.get_mut() = joined;
                    joined
                }
            };
            if self.steps >= self.limit {
                self.exhausted += 1;
                return None;
            }
            self.steps += 1;
            let Some(instruction) = decode(self.memory, address) else {
                function.incomplete = true;
                continue;
            };
            match self.step(&instruction, state) {
                Step::Next(targets, next) => {
                    work.extend(targets.into_iter().map(|target| (target, next)));
                }
                Step::Return(count, at) => function.returns.push((count, at)),
                Step::End => {}
                Step::Lost => function.incomplete = true,
            }
        }
        Some(function)
    }

    fn step(&mut self, instruction: &Instruction, state: State) -> Step {
        let next = instruction.next_ip32();
        match instruction.flow_control() {
            FlowControl::Return => {
                return match instruction.code() {
                    Code::Retnd => Step::Return(0, state),
                    Code::Retnd_imm16 => Step::Return(u32::from(instruction.immediate16()), state),
                    _ => Step::Lost,
                };
            }
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                if instruction.op0_kind() == OpKind::FarBranch32 {
                    // WoW64's transition to 64-bit code (`jmp 0033:...` in
                    // wow64cpu): the 64-bit side returns to the 32-bit
                    // return address on the stack and pops nothing else,
                    // so for the 32-bit caller it is a `ret`.
                    return if instruction.far_branch_selector() == 0x33 {
                        Step::Return(0, state)
                    } else {
                        Step::Lost
                    };
                }
                return match branch_target(self.memory, instruction) {
                    Some(target) if target == instruction.ip32() => Step::End,
                    Some(target) => Step::Next(vec![target], state),
                    // A jump table, or a jump through a register.
                    None => Step::Lost,
                };
            }
            FlowControl::ConditionalBranch => {
                return match instruction.op0_kind() {
                    OpKind::NearBranch32 => {
                        Step::Next(vec![instruction.near_branch32(), next], state)
                    }
                    _ => Step::Lost,
                };
            }
            FlowControl::Call | FlowControl::IndirectCall => return self.call(instruction, state),
            FlowControl::Next => {}
            // `int3` returns under a debugger (`DbgBreakPoint` is `int3;
            // ret`), so it ends the path without proving "never returns".
            FlowControl::Interrupt if instruction.code() == Code::Int3 => return Step::Lost,
            // `int 29h`: `__fastfail`, which never returns.
            FlowControl::Interrupt if is_fastfail(instruction) => return Step::End,
            FlowControl::Exception => return Step::End,
            _ => return Step::Lost,
        }
        Step::Next(vec![next], self.straight(instruction, state))
    }

    /// A call: its target's summary applied to the caller.
    fn call(&mut self, instruction: &Instruction, mut state: State) -> Step {
        let next = instruction.next_ip32();
        let target = branch_target(self.memory, instruction).or_else(|| {
            let register = (instruction.code() == Code::Call_rm32
                && instruction.op0_kind() == OpKind::Register)
                .then(|| instruction.op0_register())?;
            match state.register(register)? {
                Value::Const(value) => Some(value),
                Value::StackAddress(_) => None,
            }
        });
        if target == Some(next) {
            // `call $+5`: a push of its own address.
            state.esp = state.esp.moved(-4);
            return Step::Next(vec![next], release(state));
        }
        let at_call = state;
        // EAX, ECX and EDX are the callee's to change.
        for register in [Register::EAX, Register::ECX, Register::EDX] {
            if let Some(i) = gpr_index(register) {
                state.registers[i] = None;
            }
        }
        let active = self.active_call == Some(instruction.ip32());
        // A callee's own decoding runs with no active call of its own.
        let saved_active = self.active_call.take();
        let callee = if is_wow64_gate_call(instruction) {
            // `call fs:[0C0h]` (TEB.WOW32Reserved): WoW64's system-call
            // transition, which comes back as a plain `ret` would (see the
            // far `jmp` in [`Self::step`]).
            Callee::Returns(Summary {
                esp: EspOut::Pops(0),
                ebp: EbpOut::Kept,
                saved: None,
            })
        } else {
            match (target, self.level.checked_sub(1)) {
                (Some(target), Some(below)) => self.callee_at(target, below),
                _ => Callee::Unknown,
            }
        };
        self.active_call = saved_active;
        // The call into the frame above is running: whatever its code shows
        // about never returning, or nothing at all, the frame's own code
        // goes on after it as after a call the bytes do not resolve.
        let callee = match callee {
            Callee::NeverReturns | Callee::Opaque if active => Callee::Unknown,
            callee => callee,
        };
        match callee {
            Callee::NeverReturns => return Step::End,
            // A target the bytes do not give (a virtual call, a callback):
            // the calling convention says EBP is kept, and the functions
            // that break it (`_EH_prolog`, `__SEH_prolog4`) are only ever
            // called directly.
            Callee::Unknown | Callee::Opaque if target.is_none() => state.esp = Esp::Unknown,
            // A target the bytes give but whose code was not summarised
            // (the level ran out, or it gives no answer): EBP is kept as
            // the convention says unless its own code writes EBP the way
            // those helpers do.
            Callee::Unknown | Callee::Opaque => {
                let keeps_ebp = target
                    .and_then(|target| self.reach(target))
                    .is_some_and(|reach| !reach.sets_ebp);
                state.esp = Esp::Unknown;
                if !keeps_ebp {
                    state.ebp = Ebp::Unknown;
                }
            }
            Callee::Returns(summary) => {
                state.esp = match summary.esp {
                    // `call` pushes 4, `ret N` pops 4 + N.
                    EspOut::Pops(n) => at_call.esp.moved(i64::from(n)),
                    EspOut::AboveEntryEbp(v) => at_call.esp_from_ebp().moved(v),
                    EspOut::Moved | EspOut::Unknown => Esp::Unknown,
                };
                // The callee's entry ESP: the call's ESP less the return
                // address.
                let callee_entry = at_call.esp.moved(-4);
                state.ebp = match summary.ebp {
                    EbpOut::Kept => at_call.ebp,
                    EbpOut::Height(x) => match callee_entry {
                        Esp::Height(h) => Ebp::Height(h + x),
                        Esp::FromEntryEbp(o) if o - x == 0 => Ebp::Entry,
                        _ => Ebp::Unknown,
                    },
                    EbpOut::CallersSaved => match at_call.ebp {
                        Ebp::Height(h) if at_call.saved == Some(h - 4) => Ebp::Entry,
                        Ebp::Entry => Ebp::CallersSaved,
                        _ => Ebp::Unknown,
                    },
                    EbpOut::Unknown => Ebp::Unknown,
                };
                // The callee saved the EBP the caller had at the call: the
                // caller's entry EBP only when that was still it.
                if let (Some(x), Esp::Height(h), Ebp::Entry) =
                    (summary.saved, callee_entry, at_call.ebp)
                {
                    state.saved = Some(h + x);
                }
            }
        }
        Step::Next(vec![next], release(state))
    }

    /// Every instruction that falls through.
    fn straight(&mut self, instruction: &Instruction, before: State) -> State {
        let mut state = before;
        let mut ebp_written = false;
        let mut esp_written = false;
        let mut written = [false; 8];
        let info = self.info.info(instruction);
        let writes_memory = info.used_memory().iter().any(|used| {
            matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
        });
        for used in info.used_registers() {
            let writes = matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            );
            if !writes {
                continue;
            }
            esp_written |= is_esp(used.register());
            ebp_written |= is_ebp(used.register());
            if let Some(i) = gpr_index(used.register()) {
                written[i] = true;
            }
        }
        let op0 = (instruction.op_count() > 0 && instruction.op0_kind() == OpKind::Register)
            .then(|| instruction.op0_register());
        let op1 = (instruction.op_count() > 1 && instruction.op1_kind() == OpKind::Register)
            .then(|| instruction.op1_register());
        let memory_address = (instruction.op_count() > 0
            && (0..instruction.op_count()).any(|i| instruction.op_kind(i) == OpKind::Memory))
        .then(|| stack_operand(instruction, &before))
        .flatten();

        // The general registers: what a write leaves, before anything else.
        for (i, &was_written) in written.iter().enumerate() {
            if was_written {
                state.registers[i] = None;
            }
        }
        if let Some(destination) = op0.and_then(gpr_index) {
            state.registers[destination] = match instruction.code() {
                Code::Mov_r32_imm32 => Some(Value::Const(instruction.immediate32())),
                Code::Mov_r32_rm32 | Code::Mov_rm32_r32 => match op1 {
                    Some(source) => before
                        .stack_address(source)
                        .map(Value::StackAddress)
                        .or_else(|| before.register(source)),
                    None => None,
                },
                Code::Lea_r32_m => memory_address.map(Value::StackAddress),
                _ => state.registers[destination],
            };
        }

        // ESP.
        let explicit_esp = esp_written
            && instruction.mnemonic() != Mnemonic::Push
            && (0..instruction.op_count()).any(|i| {
                instruction.op_kind(i) == OpKind::Register && is_esp(instruction.op_register(i))
            });
        match instruction.mnemonic() {
            Mnemonic::Leave if instruction.code() == Code::Leaved => {
                let at_slot = before.esp_from_ebp();
                state.ebp = before.popped_ebp(at_slot);
                state.esp = at_slot.moved(4);
            }
            // `66 C9` pops two bytes into BP.
            Mnemonic::Leave | Mnemonic::Enter => {
                state.esp = Esp::Unknown;
                state.ebp = Ebp::Unknown;
            }
            _ if explicit_esp => state.esp = explicit_esp_value(instruction, &before, op1),
            _ if instruction.stack_pointer_increment() != 0 => {
                if instruction.code() == Code::Push_r32
                    && instruction.op0_register() == Register::EBP
                    && before.ebp == Ebp::Entry
                {
                    state.saved = before.esp.height();
                }
                let increment = i64::from(instruction.stack_pointer_increment());
                state.esp = before.esp.moved(increment);
            }
            // An implicit ESP write with no stated increment.
            _ if esp_written => state.esp = Esp::Unknown,
            _ => {}
        }

        // EBP.
        if ebp_written && instruction.mnemonic() != Mnemonic::Leave {
            state.ebp = if instruction.code() == Code::Pop_r32 {
                before.popped_ebp(before.esp)
            } else if op0 == Some(Register::EBP) {
                match (instruction.code(), op1) {
                    (Code::Mov_r32_rm32 | Code::Mov_rm32_r32, Some(source)) => before
                        .stack_address(source)
                        .map_or(Ebp::Unknown, Ebp::Height),
                    (Code::Lea_r32_m, _) => memory_address.map_or(Ebp::Unknown, Ebp::Height),
                    _ => Ebp::Unknown,
                }
            } else {
                Ebp::Unknown
            };
            // `mov ebp, esp` with ESP rebuilt from the entry EBP is the
            // entry EBP again.
            if instruction.code() == Code::Mov_r32_rm32
                && op1 == Some(Register::ESP)
                && before.esp == Esp::FromEntryEbp(0)
            {
                state.ebp = Ebp::Entry;
            }
        }

        // A store over the slot the entry EBP was saved in ends what it
        // holds (it sits at `entry_esp - saved - 4`).
        if let (Some(saved), Some(address)) = (before.saved, memory_address)
            && address == saved + 4
            && writes_memory
        {
            state.saved = None;
        }

        // The entry EBP stored to the stack (`mov [esp+d], ebp`, through a
        // register that holds a stack address too): `__SEH_prolog4` and
        // `_EH_prolog3` save it that way.
        if instruction.code() == Code::Mov_rm32_r32
            && op1 == Some(Register::EBP)
            && before.ebp == Ebp::Entry
            && let Some(address) = memory_address
        {
            state.saved = Some(address - 4);
        }
        release(state)
    }
}

/// ESP after an explicit write to it, for the forms followed: `add`/`sub
/// esp, imm`, `mov esp, ebp`/`mov esp, r32` (a stack address), `lea esp,
/// [base+d]`. Anything else is unknown.
fn explicit_esp_value(instruction: &Instruction, state: &State, op1: Option<Register>) -> Esp {
    if instruction.op0_kind() != OpKind::Register || instruction.op0_register() != Register::ESP {
        return Esp::Unknown;
    }
    // `83 /0 ib` sign-extends its byte: iced keeps it raw in
    // `immediate32()`, so `immediate8to32()` is the one to read.
    let immediate = || match instruction.op1_kind() {
        OpKind::Immediate8to32 => Some(i64::from(instruction.immediate8to32())),
        OpKind::Immediate32 => Some(i64::from(instruction.immediate32() as i32)),
        _ => None,
    };
    match instruction.mnemonic() {
        Mnemonic::Add => immediate().map_or(Esp::Unknown, |n| state.esp.moved(n)),
        Mnemonic::Sub => immediate().map_or(Esp::Unknown, |n| state.esp.moved(-n)),
        Mnemonic::Mov => match op1 {
            Some(Register::EBP) => state.esp_from_ebp(),
            Some(source) => state
                .stack_address(source)
                .map_or(Esp::Unknown, Esp::Height),
            None => Esp::Unknown,
        },
        Mnemonic::Lea if instruction.memory_index() == Register::None => {
            let displacement = i64::from(instruction.memory_displacement32() as i32);
            match instruction.memory_base() {
                Register::ESP => state.esp.moved(displacement),
                Register::EBP => state.esp_from_ebp().moved(displacement),
                base => state
                    .stack_address(base)
                    .map_or(Esp::Unknown, |x| Esp::Height(x - displacement)),
            }
        }
        _ => Esp::Unknown,
    }
}

/// A `ret N` in a state, as its caller sees it.
fn summary_of(count: u32, state: State) -> Summary {
    Summary {
        esp: match state.esp {
            Esp::Height(0) => EspOut::Pops(count),
            Esp::Height(_) => EspOut::Moved,
            // ESP after the `ret`: past the return address and N.
            Esp::FromEntryEbp(o) => EspOut::AboveEntryEbp(o + 4 + i64::from(count)),
            _ => EspOut::Unknown,
        },
        ebp: match state.ebp {
            Ebp::Entry => EbpOut::Kept,
            Ebp::Height(h) => EbpOut::Height(h),
            Ebp::CallersSaved => EbpOut::CallersSaved,
            Ebp::Word(_) => EbpOut::Unknown,
            Ebp::Unknown => EbpOut::Unknown,
        },
        saved: state.saved,
    }
}

/// Forget the saved-EBP slot once the stack has been popped past it.
fn release(mut state: State) -> State {
    if let (Some(saved), Esp::Height(height)) = (state.saved, state.esp)
        && height <= saved
    {
        state.saved = None;
    }
    state
}

#[cfg(test)]
mod tests;
