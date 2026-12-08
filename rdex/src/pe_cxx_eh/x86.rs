//! The C++ exception data of an x86 function, found from the function.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic,
    OpAccess, Register,
};

use super::{
    ContinuationGap, Continuations, Layout, PeCxxEhError, TryBlock, UnwindAction, UnwindEntry,
    read_func_info3_typed, x86_eh_thunk,
};
use crate::pe_image::PeImage;
use crate::pe_imports::ImportName;

mod static_throw;
mod unwind_shapes;

/// An x86 function's C++ exception data ([`x86_cxx_frame`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct X86CxxFrame {
    /// The function's own exception handler, which its frame registers.
    pub handler_rva: u32,
    /// The `FuncInfo` that handler names.
    pub func_info_rva: u32,
    /// Its `magicNumber`, one of the three `EH_MAGIC_NUMBER*`: what the fields after
    /// the try map mean.
    pub magic: u32,
    /// Its `bbtFlags`, the top three bits of the first word.
    pub bbt_flags: u32,
    /// Its `EHFlags` when the magic has them (`EH_MAGIC_NUMBER3`), else 0:
    /// [`FI_EHS_FLAG`](super::FI_EHS_FLAG) is `/EHs` (clear is `/EHa`),
    /// [`FI_DYNSTKALIGN_FLAG`](super::FI_DYNSTKALIGN_FLAG) and
    /// [`FI_EHNOEXCEPT_FLAG`](super::FI_EHNOEXCEPT_FLAG).
    pub flags: u32,
    /// Its `pESTypeList` as an RVA, when the magic has it and it is not null.
    pub es_type_list_rva: Option<u32>,
    /// How the prologue registers the frame's exception record, and where the record is.
    pub prolog: X86EhProlog,
    /// What the handler's thunk jumps to: the language's frame handler, read from its
    /// code or its import.
    pub handler_target: X86HandlerTarget,
    /// What unwinding each state runs, by state.
    pub unwind_map: Vec<UnwindEntry>,
    /// What the funclet of each state does, read from its code, by state: `None` where
    /// the state runs no funclet.
    pub unwind_funclets: Vec<Option<UnwindFunclet>>,
    /// The `try` blocks and their `catch` clauses. The continuations of a clause
    /// are read from its code, which returns the address to go on at.
    pub try_blocks: Vec<TryBlock>,
}

/// How an x86 C++ function registers its exception record ([`X86CxxFrame::prolog`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct X86EhProlog {
    /// Who builds the record.
    pub form: PrologForm,
    /// Where the record is in the frame, when that was measured.
    pub record: RecordAt,
}

/// Who builds an x86 function's exception record.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PrologForm {
    /// The function's own code: `push -1; push handler; push fs:[0]` below `EBP`.
    Inline,
    /// A CRT helper it calls with the handler in `eax` (`__EH_prolog`,
    /// `__EH_prolog3` and their kin), known by the helper's first instruction: the
    /// helpers rdex measured say which is which ([`crate::crt_helpers::FrameHelper`]).
    #[non_exhaustive]
    Helper {
        /// The helper's first instruction.
        rva: u32,
    },
    /// The handler is named in `eax`, and no direct call follows to say by whom.
    Unrecognized,
}

/// Where an x86 function's exception record is, as displacements from its `EBP`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RecordAt {
    /// Measured.
    Known(RecordPlace),
    /// Not measured, and why.
    #[non_exhaustive]
    Unknown {
        /// What kept it from being measured.
        reason: RecordGap,
    },
}

/// What the displacements of a [`RecordPlace`] are from.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RecordBase {
    /// `EBP`, as the function's prologue set it from `ESP`.
    Ebp,
    /// `ESP` as it was when the function was entered, pointing at the return address:
    /// a function that keeps no frame pointer and builds its record with pushes.
    EntryEsp,
}

/// The fields of an x86 C++ exception record, as displacements from `base`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RecordPlace {
    /// What the displacements are from.
    pub base: RecordBase,
    /// The previous record, `fs:[0]` as it was: the record's start.
    pub next_disp: i32,
    /// The handler.
    pub handler_disp: i32,
    /// The state the frame is in, which the code stores as it goes.
    pub state_disp: i32,
}

impl RecordPlace {
    /// The place of a record whose start is `next_disp` from `base`.
    pub fn starting_at(base: RecordBase, next_disp: i32) -> Self {
        RecordPlace {
            base,
            next_disp,
            handler_disp: next_disp + 4,
            state_disp: next_disp + 8,
        }
    }
}

/// Why a [`RecordAt`] is [`RecordAt::Unknown`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RecordGap {
    /// A helper builds it, and no measured helpers were given
    /// ([`crate::crt_helpers::x86_cxx_frame_with`] joins them).
    HelperNotJoined,
    /// A helper builds it, and the helpers given do not have it as one that sets a
    /// frame up.
    HelperNotMeasured,
    /// The prologue is not one this reader knows.
    Unrecognized,
}

/// What an x86 handler thunk jumps to ([`X86CxxFrame::handler_target`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct X86HandlerTarget {
    /// The thunk's own `jmp` target, before any hop.
    pub rva: u32,
    /// What it turned out to be.
    pub via: HandlerTargetKind,
}

impl X86HandlerTarget {
    /// Whether it is the C++ frame handler: an import whose name starts with
    /// `__CxxFrameHandler`, or a body of the C runtime's forwarder shape. Which
    /// version is the `FuncInfo` magic's to say, never the name's.
    pub fn is_cxx_frame_handler(&self) -> bool {
        match &self.via {
            HandlerTargetKind::Import {
                name: ImportName::Named(name),
                ..
            } => name.starts_with("__CxxFrameHandler"),
            HandlerTargetKind::Import { .. } => false,
            HandlerTargetKind::Forwarder { .. } => true,
            HandlerTargetKind::Unknown { .. } => false,
        }
    }
}

/// What a handler thunk's target is.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum HandlerTargetKind {
    /// A `jmp [slot]` through an import slot that an import descriptor owns.
    #[non_exhaustive]
    Import {
        /// The slot, in the import address table.
        iat_rva: u32,
        /// The library as the descriptor spells it.
        library: String,
        /// The function as the image names it.
        name: ImportName,
    },
    /// A body of the shape every C runtime's `__CxxFrameHandler`, `2` and `3` have:
    /// it keeps `eax` (the `FuncInfo`), pushes three zeros, that `eax` and its own
    /// four arguments, and calls one function, which does the work.
    #[non_exhaustive]
    Forwarder {
        /// The body, after any `jmp rel32` hop.
        body_rva: u32,
        /// The function it calls, after any `jmp rel32` hop.
        inner_rva: u32,
    },
    /// Not known, and why.
    #[non_exhaustive]
    Unknown {
        /// What kept it from being known.
        reason: TargetGap,
        /// The import slot jumped through, when there is one.
        iat_rva: Option<u32>,
    },
}

/// Why a [`HandlerTargetKind`] is [`HandlerTargetKind::Unknown`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TargetGap {
    /// It jumps through an import slot, and the imports were not read
    /// ([`crate::crt_helpers::CxxContext`] reads them once).
    ImportsNotJoined,
    /// The imports could not be read.
    ImportsUnreadable,
    /// No import descriptor owns the slot.
    SlotNotOwned,
    /// The body is not the forwarder's shape.
    NotForwarder,
    /// Bytes on the way do not decode.
    Undecodable,
    /// More `jmp rel32` hops than [`HOPS`] in a row.
    TooManyHops,
}

/// What an x86 unwind funclet does ([`X86CxxFrame::unwind_funclets`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct UnwindFunclet {
    /// The funclet.
    pub action_rva: u32,
    /// What its code is.
    pub kind: UnwindFuncletKind,
}

/// What the code of an x86 unwind funclet is.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum UnwindFuncletKind {
    /// `lea ecx, [ebp + object_disp]; jmp dtor`: the destructor of the object in the frame.
    #[non_exhaustive]
    TailToDtor {
        /// The object, from `EBP`.
        object_disp: i32,
        /// The destructor, after any `jmp rel32` hop.
        dtor_rva: u32,
    },
    /// `mov ecx, [ebp + pointer_disp]; jmp dtor`: the destructor of the object a pointer
    /// in the frame points at.
    #[non_exhaustive]
    TailToDtorByPointer {
        /// The pointer, from `EBP`.
        pointer_disp: i32,
        /// The destructor, after any `jmp rel32` hop.
        dtor_rva: u32,
    },
    /// Any other code; what it does is not claimed.
    Body,
    /// `ecx` set from the frame (`lea`, `mov`, or `mov` then `add ecx, imm`), an
    /// optional no-op, then `jmp`: a tail call with `this` in `ecx`. Given where
    /// [`TailToDtor`](Self::TailToDtor) and [`TailToDtorByPointer`](Self::TailToDtorByPointer)
    /// are not: for a member (`FrameThis::Member`), or a target outside the image. What
    /// the target is (a destructor, as a rule) is not claimed.
    #[non_exhaustive]
    TailCall {
        /// What `ecx` is.
        this: FrameThis,
        /// Where the jump leads.
        target: FuncletTarget,
    },
    /// `[push size;] mov r, [ebp + pointer_disp]; push r` (or `push [ebp + pointer_disp]`),
    /// `call`, the arguments popped by the caller, `ret`: a pointer in the frame (and a
    /// size) handed to one function, `operator delete` as a rule, which is not claimed.
    #[non_exhaustive]
    Delete {
        /// The pointer, from `EBP`.
        pointer_disp: i32,
        /// The size pushed first, when one is.
        size: Option<u32>,
        /// Where the call leads.
        target: FuncletTarget,
    },
    /// `mov r, [ebp + flag_disp]; and r, mask` (or `test`), `je` to a `ret`,
    /// `and [ebp + flag_disp], ~mask`, then what [`TailCall`](Self::TailCall) is: the
    /// tail call made only when the flag's bits are set, which it clears first (a
    /// temporary's "constructed" flag, as a rule).
    #[non_exhaustive]
    ConditionalTailCall {
        /// The flags, from `EBP`.
        flag_disp: i32,
        /// The bits tested and cleared.
        mask: u32,
        /// What `ecx` is.
        this: FrameThis,
        /// Where the jump leads.
        target: FuncletTarget,
    },
    /// `call; ret`: one call, then back. Whether the callee returns is not claimed;
    /// either way the funclet is the call.
    #[non_exhaustive]
    CallThenReturn {
        /// Where the call leads.
        target: FuncletTarget,
    },
    /// Registers set and arguments pushed from constants, the frame and globals, then
    /// one `call` followed by words popped and `ret`, or, with no argument, one `jmp`.
    /// Given where no kind above is. What the target is is not claimed.
    #[non_exhaustive]
    Call {
        /// What `ecx` holds at the transfer, when the funclet set it.
        this: Option<FuncletThis>,
        /// The arguments, the first one first (the last pushed).
        args: Vec<FuncletArg>,
        /// Where the call or jump leads.
        target: FuncletTarget,
        /// How the funclet ends.
        ends: CallEnd,
    },
}

/// An argument an unwind funclet pushes ([`UnwindFuncletKind::Call`]).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FuncletArg {
    /// A constant. An address in the image pushed as a constant is this too.
    Imm(u32),
    /// The word at `[ebp + disp]`.
    #[non_exhaustive]
    FrameWord {
        /// From `EBP`.
        disp: i32,
    },
    /// The address `ebp + disp`.
    #[non_exhaustive]
    FrameAddress {
        /// From `EBP`.
        disp: i32,
    },
    /// The word at `[ebp + disp]`, plus `offset` (an `imm8` sign-extended).
    #[non_exhaustive]
    FrameWordPlus {
        /// From `EBP`.
        disp: i32,
        /// Added to the word.
        offset: i32,
    },
    /// The word at this address (a global).
    GlobalWord(u64),
}

/// What an unwind funclet puts in `ecx` before its call or jump.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FuncletThis {
    /// From the frame.
    Frame(FrameThis),
    /// A constant (the address of a global object, as a rule).
    Imm(u32),
}

/// How an [`UnwindFuncletKind::Call`] ends.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CallEnd {
    /// After the call it removes `popped` words (`pop`, `add esp`) and returns. Equal to
    /// the arguments' count is the caller-cleans shape; any other count is given as it
    /// is, since whether the callee pops is not seen here.
    #[non_exhaustive]
    Return {
        /// Words removed after the call.
        popped: u8,
    },
    /// A `jmp` with nothing pushed.
    TailJump,
}

/// What an unwind funclet puts in `ecx` from its frame ([`UnwindFuncletKind::TailCall`]).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FrameThis {
    /// `lea ecx, [ebp + object_disp]`: an object in the frame.
    #[non_exhaustive]
    At {
        /// The object, from `EBP`.
        object_disp: i32,
    },
    /// `mov ecx, [ebp + pointer_disp]`: the object a pointer in the frame points at.
    #[non_exhaustive]
    ByPointer {
        /// The pointer, from `EBP`.
        pointer_disp: i32,
    },
    /// `mov ecx, [ebp + pointer_disp]; add ecx, offset`: a member of that object.
    #[non_exhaustive]
    Member {
        /// The pointer, from `EBP`.
        pointer_disp: i32,
        /// The member's offset (an `imm8` sign-extended).
        offset: i32,
    },
}

/// Where an unwind funclet's call or jump leads.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FuncletTarget {
    /// Into the image, at this RVA after any `jmp rel32` hops.
    Rva(u32),
    /// Outside the image, at this address from the image's base: in a dump, another
    /// module's code. Which module is the caller's to say.
    Outside(u64),
}

/// What the funclet at `rva` does.
fn unwind_funclet(image: &PeImage, action_rva: u32) -> UnwindFunclet {
    UnwindFunclet {
        action_rva,
        kind: unwind_shapes::kind(image, action_rva).unwrap_or(UnwindFuncletKind::Body),
    }
}

/// How many `jmp rel32` hops (an incremental link's) are followed to a body.
pub const HOPS: usize = 4;

/// Where a run of `jmp rel32` from `rva` ends.
fn follow(image: &PeImage, rva: u32) -> Result<u32, TargetGap> {
    follow_in(image, rva, 32)
}

/// [`follow`] in code of `bits`.
fn follow_in(image: &PeImage, mut rva: u32, bits: u32) -> Result<u32, TargetGap> {
    let hop = match bits {
        64 => Code::Jmp_rel32_64,
        _ => Code::Jmp_rel32_32,
    };
    for _ in 0..=HOPS {
        let instruction = decode_in(image, rva, bits).ok_or(TargetGap::Undecodable)?;
        if instruction.code() != hop {
            return Ok(rva);
        }
        rva = instruction.near_branch_target() as u32;
    }
    Err(TargetGap::TooManyHops)
}

/// What the thunk's `jmp` at `rva` reaches, with an import slot left unnamed.
pub(crate) fn handler_target(image: &PeImage, rva: u32) -> X86HandlerTarget {
    let unknown = |reason, iat_rva| X86HandlerTarget {
        rva,
        via: HandlerTargetKind::Unknown { reason, iat_rva },
    };
    let body = match follow(image, rva) {
        Ok(body) => body,
        Err(reason) => return unknown(reason, None),
    };
    let Some(first) = decode(image, body) else {
        return unknown(TargetGap::Undecodable, None);
    };
    if first.code() == Code::Jmp_rm32
        && first.memory_base() == Register::None
        && first.memory_index() == Register::None
    {
        let slot = u64::from(first.memory_displacement32()).checked_sub(image.base());
        let slot = slot.and_then(|slot| u32::try_from(slot).ok());
        return match slot {
            Some(slot) => unknown(TargetGap::ImportsNotJoined, Some(slot)),
            None => unknown(TargetGap::SlotNotOwned, None),
        };
    }
    match forwarder(image, body) {
        Ok(inner_rva) => X86HandlerTarget {
            rva,
            via: HandlerTargetKind::Forwarder {
                body_rva: body,
                inner_rva,
            },
        },
        Err(reason) => unknown(reason, None),
    }
}

/// How many instructions of a body come before it keeps `eax`.
const FORWARDER_PROLOGUE: usize = 8;

/// The function the forwarder at `body` calls: `push ebp; mov ebp, esp`, then, with
/// nothing that writes `eax` between, `mov [ebp - n], eax`, then three zeros, `push
/// [ebp - n]`, `push [ebp + 14h]`, `[ebp + 10h]`, `[ebp + 0Ch]`, `[ebp + 8]` and a
/// `call rel32`. The zeros are `push 0` three times, or, in an older CRT's body
/// (`sub esp, 8; push ebx; push esi; push edi; cld` before `eax` is kept, which the
/// prologue allows), `xor eax, eax` and `push eax` three times.
fn forwarder(image: &PeImage, body: u32) -> Result<u32, TargetGap> {
    let mut at = body;
    let mut next = || {
        let instruction = decode(image, at).ok_or(TargetGap::Undecodable)?;
        at = instruction.next_ip() as u32;
        Ok::<_, TargetGap>(instruction)
    };
    let pushes = |instruction: &Instruction, register| {
        instruction.code() == Code::Push_r32 && instruction.op0_register() == register
    };
    if !pushes(&next()?, Register::EBP) {
        return Err(TargetGap::NotForwarder);
    }
    let frame = next()?;
    if !(matches!(frame.code(), Code::Mov_r32_rm32 | Code::Mov_rm32_r32)
        && frame.op0_register() == Register::EBP
        && frame.op1_register() == Register::ESP)
    {
        return Err(TargetGap::NotForwarder);
    }
    let on_frame = |instruction: &Instruction, disp: i32| {
        instruction.memory_base() == Register::EBP
            && instruction.memory_index() == Register::None
            && instruction.memory_displacement32() as i32 == disp
    };
    let mut kept = None;
    for _ in 0..FORWARDER_PROLOGUE {
        let instruction = next()?;
        if instruction.code() == Code::Mov_rm32_r32
            && instruction.op1_register() == Register::EAX
            && instruction.memory_base() == Register::EBP
            && instruction.memory_index() == Register::None
            && (instruction.memory_displacement32() as i32) < 0
        {
            kept = Some(instruction.memory_displacement32() as i32);
            break;
        }
        let mut info = InstructionInfoFactory::new();
        let writes_eax = info.info(&instruction).used_registers().iter().any(|used| {
            used.register().full_register32() == Register::EAX
                && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
        });
        if writes_eax || instruction.flow_control() != FlowControl::Next {
            return Err(TargetGap::NotForwarder);
        }
    }
    let kept = kept.ok_or(TargetGap::NotForwarder)?;
    let first = next()?;
    let cleared = matches!(first.code(), Code::Xor_r32_rm32 | Code::Xor_rm32_r32)
        && first.op0_register() == Register::EAX
        && first.op1_register() == Register::EAX;
    let zero = |instruction: &Instruction| match cleared {
        true => pushes(instruction, Register::EAX),
        false => instruction.code() == Code::Pushd_imm8 && instruction.immediate(0) == 0,
    };
    let mut zeros = usize::from(!cleared && zero(&first));
    if !cleared && zeros == 0 {
        return Err(TargetGap::NotForwarder);
    }
    while zeros < 3 {
        if !zero(&next()?) {
            return Err(TargetGap::NotForwarder);
        }
        zeros += 1;
    }
    for disp in [kept, 0x14, 0x10, 0xC, 8] {
        let push = next()?;
        if !(push.code() == Code::Push_rm32 && on_frame(&push, disp)) {
            return Err(TargetGap::NotForwarder);
        }
    }
    let call = next()?;
    if call.code() != Code::Call_rel32_32 {
        return Err(TargetGap::NotForwarder);
    }
    follow(image, call.near_branch_target() as u32)
}

/// How many instructions of a function are looked at for its handler.
const PROLOGUE: usize = 40;
/// How many instructions of one function's `catch` clauses are read.
const CATCHES: usize = 1 << 14;

fn decode(image: &PeImage, rva: u32) -> Option<Instruction> {
    decode_in(image, rva, 32)
}

/// [`decode`] in code of `bits`.
fn decode_in(image: &PeImage, rva: u32, bits: u32) -> Option<Instruction> {
    let memory = crate::work_meter::image(image);
    let at = rva as usize;
    let end = at.checked_add(15)?;
    let code = memory.get(at..end.min(image.image().len()))?;
    let mut decoder = Decoder::with_ip(bits, &code, rva.into(), DecoderOptions::NONE);
    let instruction = crate::work_meter::decode(&mut decoder);
    (!instruction.is_invalid()).then_some(instruction)
}

/// The code of `image` the immediate of `instruction` points at.
fn code_immediate(image: &PeImage, instruction: &Instruction) -> Option<u32> {
    let rva = u64::from(instruction.immediate32()).checked_sub(image.base())?;
    let rva = u32::try_from(rva).ok()?;
    image.is_code_rva(rva).then_some(rva)
}

/// The C++ exception data of the x86 function that starts at `function_rva`:
/// its prologue names its handler, and the handler names the data. `None`
/// when the prologue names no such handler, or the image is not x86. A jump is
/// followed only as the function's first instruction, so a function that ends in a
/// jump to another one is not given that one's frame.
pub fn x86_cxx_frame(
    image: &PeImage,
    function_rva: u32,
) -> Result<Option<X86CxxFrame>, PeCxxEhError> {
    if image.is_64_bit() {
        return Ok(None);
    }
    let memory = image.as_memory();
    let mut at = function_rva;
    let mut seen = Vec::new();
    for _ in 0..PROLOGUE {
        let Some(instruction) = decode(image, at) else {
            break;
        };
        seen.push(instruction);
        at = instruction.next_ip() as u32;
        match instruction.flow_control() {
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {}
            // Only a function that begins with a jump (an incremental linker's hop) is
            // followed: a jump after other work is a tail call, and the frame it lands
            // in is its target's, not this function's.
            FlowControl::UnconditionalBranch if seen.len() == 1 => {
                at = instruction.near_branch_target() as u32;
            }
            _ => break,
        }
        let names = matches!(instruction.code(), Code::Pushd_imm32)
            || instruction.code() == Code::Mov_r32_imm32
                && instruction.op0_register() == Register::EAX;
        if !names {
            continue;
        }
        let Some(handler_rva) = code_immediate(image, &instruction) else {
            continue;
        };
        let Some(thunk) = x86_eh_thunk(&memory, image.base(), handler_rva) else {
            continue;
        };
        let read = read_func_info3_typed(
            &memory,
            image.base(),
            thunk.func_info_rva,
            Layout::X86Absolute,
        );
        let func_info = match read {
            Ok(func_info) => func_info,
            // The immediate was some other function's address.
            Err(
                PeCxxEhError::BadMagic { .. }
                | PeCxxEhError::Unreadable {
                    what: "FuncInfo header",
                    ..
                },
            ) => continue,
            Err(error) => return Err(error),
        };
        let mut try_blocks = func_info.try_blocks;
        find_continuations(image, &mut try_blocks, &NO_THROWS);
        let prolog = match instruction.code() {
            Code::Pushd_imm32 => inline(image, &seen, at),
            _ => helper(image, at),
        };
        return Ok(Some(X86CxxFrame {
            handler_rva,
            func_info_rva: thunk.func_info_rva,
            magic: func_info.magic,
            bbt_flags: func_info.bbt_flags,
            flags: func_info.flags,
            es_type_list_rva: func_info.es_type_list_rva,
            handler_target: handler_target(image, thunk.jump_target_rva),
            unwind_funclets: func_info
                .unwind_map
                .iter()
                .map(|entry| match entry.action {
                    UnwindAction::Funclet { action_rva } => Some(unwind_funclet(image, action_rva)),
                    _ => None,
                })
                .collect(),
            prolog,
            unwind_map: func_info.unwind_map,
            try_blocks,
        }));
    }
    Ok(None)
}

/// How many instructions after the handler is named the rest of the record's building is
/// looked for in.
const AFTER: usize = 6;

/// The record a function builds itself: `seen` ends with the push of the handler, and
/// the code goes on at `at`. The push before it must be the state, -1, and the one after
/// it the old `fs:[0]`. Its place is counted from `EBP` when the function set `EBP` from
/// `ESP` before it, and otherwise from `ESP` at entry, through every push and
/// `sub esp, n` of the way there; anything else that moves `ESP` first leaves it unknown.
fn inline(image: &PeImage, seen: &[Instruction], at: u32) -> X86EhProlog {
    let unrecognized = X86EhProlog {
        form: PrologForm::Inline,
        record: RecordAt::Unknown {
            reason: RecordGap::Unrecognized,
        },
    };
    let Some((_, before)) = seen.split_last() else {
        return unrecognized;
    };
    // Counted from `ESP` at entry until `EBP` is set from it.
    let mut base = RecordBase::EntryEsp;
    let mut below: Option<i32> = Some(0);
    let mut state = None;
    // The register `fs:[0]` was read into, which may be before the pushes.
    let mut from_list = Register::None;
    for instruction in before {
        if reads_list(instruction)
            && matches!(
                instruction.code(),
                Code::Mov_r32_rm32 | Code::Mov_EAX_moffs32
            )
        {
            from_list = instruction.op0_register();
        } else if writes(instruction, from_list) {
            from_list = Register::None;
        }
        let pushes = instruction.mnemonic() == Mnemonic::Push;
        match (instruction.code(), below) {
            (Code::Mov_r32_rm32 | Code::Mov_rm32_r32, _)
                if instruction.op0_register() == Register::EBP
                    && instruction.op1_register() == Register::ESP =>
            {
                (base, below) = (RecordBase::Ebp, Some(0));
            }
            (_, None) => {}
            (Code::Sub_rm32_imm8 | Code::Sub_rm32_imm32, Some(depth))
                if instruction.op0_register() == Register::ESP =>
            {
                // An `imm8` is sign-extended: `immediate` gives it so.
                below = Some(depth - instruction.immediate(1) as u32 as i32);
            }
            (_, Some(depth)) if pushes => {
                // The form first: only an immediate push has an immediate to read.
                state = (matches!(instruction.code(), Code::Pushd_imm8 | Code::Pushd_imm32)
                    && instruction.immediate(0) as u32 == u32::MAX)
                    .then_some(depth - 4);
                below = Some(depth - 4);
            }
            // From `EBP`, nothing else may move `ESP`; from entry, a frame set later
            // may still give the place.
            (_, Some(_)) if writes_esp(instruction) => match base {
                RecordBase::Ebp => return unrecognized,
                RecordBase::EntryEsp => below = None,
            },
            _ => {}
        }
    }
    let (Some(depth), Some(state_disp)) = (below, state) else {
        return unrecognized;
    };
    // The state was the push just before the handler's.
    let handler_disp = depth - 4;
    if state_disp != depth {
        return unrecognized;
    }
    let mut at = at;
    for _ in 0..AFTER {
        let Some(instruction) = decode(image, at) else {
            break;
        };
        at = instruction.next_ip() as u32;
        let reads_list = reads_list(&instruction);
        match instruction.code() {
            Code::Push_rm32 if reads_list => return known(base, handler_disp - 4),
            // `mov eax, fs:[0]` is usually `A1` with an absolute offset.
            Code::Mov_r32_rm32 | Code::Mov_EAX_moffs32 if reads_list => {
                from_list = instruction.op0_register();
            }
            Code::Push_r32 if instruction.op0_register() == from_list => {
                return known(base, handler_disp - 4);
            }
            _ if instruction.mnemonic() == Mnemonic::Push || writes_esp(&instruction) => break,
            _ if writes(&instruction, from_list) => from_list = Register::None,
            _ => {}
        }
    }
    unrecognized
}

/// Whether `instruction` reads `fs:[0]`, the head of the thread's record list.
fn reads_list(instruction: &Instruction) -> bool {
    instruction.memory_segment() == Register::FS
        && instruction.memory_base() == Register::None
        && instruction.memory_index() == Register::None
        && instruction.memory_displacement64() == 0
}

/// Whether `instruction` writes any part of `register`.
fn writes(instruction: &Instruction, register: Register) -> bool {
    if register == Register::None {
        return false;
    }
    let mut info = InstructionInfoFactory::new();
    info.info(instruction).used_registers().iter().any(|used| {
        used.register().full_register32() == register
            && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
    })
}

/// A record the function's own code builds at `next_disp`.
fn known(base: RecordBase, next_disp: i32) -> X86EhProlog {
    X86EhProlog {
        form: PrologForm::Inline,
        record: RecordAt::Known(RecordPlace::starting_at(base, next_disp)),
    }
}

/// Whether `instruction` changes `ESP` other than by a push.
fn writes_esp(instruction: &Instruction) -> bool {
    let mut info = InstructionInfoFactory::new();
    info.info(instruction).used_registers().iter().any(|used| {
        used.register() == Register::ESP
            && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
    })
}

/// The helper called after the handler is put in `eax`, the code going on at `at`.
fn helper(image: &PeImage, mut at: u32) -> X86EhProlog {
    for _ in 0..AFTER {
        let Some(instruction) = decode(image, at) else {
            break;
        };
        at = instruction.next_ip() as u32;
        if instruction.flow_control() == FlowControl::Call {
            return X86EhProlog {
                form: PrologForm::Helper {
                    rva: instruction.near_branch_target() as u32,
                },
                record: RecordAt::Unknown {
                    reason: RecordGap::HelperNotJoined,
                },
            };
        }
        if instruction.flow_control() != FlowControl::Next {
            break;
        }
    }
    X86EhProlog {
        form: PrologForm::Unrecognized,
        record: RecordAt::Unknown {
            reason: RecordGap::Unrecognized,
        },
    }
}

/// The code of a `catch` clause, as [`x86_cxx_frame`] or
/// [`crate::crt_helpers::x64_cxx_func_info_in`] walked it
/// ([`CatchHandler::funclet`](super::CatchHandler::funclet)).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CatchFunclet {
    /// The bytes the walk reached, as `[start, end)` RVA ranges, ascending and merged.
    pub extent: Vec<(u32, u32)>,
    /// Where each path of it ends, ascending by address.
    pub exits: Vec<FuncletExit>,
    /// The continuations an x64 v4 clause's metadata records that no path of the walk
    /// returns to, ascending. A diagnostic: the clause's continuations are what the walk
    /// reached, and this never widens them. Empty for every other clause.
    pub unreached: Vec<u32>,
}

/// Where a path through a `catch` clause ends ([`CatchFunclet::exits`]).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum FuncletExit {
    /// A `ret`, handing back `eax` or `rax`: where normal flow goes on, when it is known.
    #[non_exhaustive]
    Return {
        /// The `ret`.
        at: u32,
        /// What the path set the register to: an address of the image as an RVA (x86,
        /// x64 v3, and x64 v4 without recorded continuations), or an index into the
        /// continuations an x64 v4 clause's metadata records. `None` when the path did
        /// not set it to a constant.
        value: Option<u32>,
    },
    /// A call that is known not to return: to the import `_CxxThrowException`, or to a
    /// body of the image that raises a C++ exception non-continuably (a statically linked
    /// `_CxxThrowException`). Only [`crate::crt_helpers::x86_cxx_frame_in`] and
    /// [`crate::crt_helpers::x64_cxx_func_info_in`] name them; any other call is taken
    /// to return.
    #[non_exhaustive]
    NoReturnCall {
        /// The call.
        at: u32,
        /// What it calls: the body after any hop, or the slot of a `call [slot]`.
        target: u32,
        /// The import slot it goes through; `None` for a body of the image.
        iat_rva: Option<u32>,
        /// Why it does not return.
        basis: NoReturnBasis,
    },
    /// `int3`, `ud2` or another trap.
    #[non_exhaustive]
    Trap {
        /// The instruction.
        at: u32,
    },
    /// The path runs on past a call into the start of another clause of the function:
    /// the call is taken to throw, as the compiler only lays a clause there after one.
    #[non_exhaustive]
    IntoClause {
        /// The other clause.
        at: u32,
    },
    /// The path runs on past a call out of the bytes the x64 clause's own `.pdata`
    /// gives it (into padding or the next funclet): the call is taken to throw, as the
    /// compiler lays nothing of the clause there.
    #[non_exhaustive]
    PastEnd {
        /// The first address outside the clause.
        at: u32,
    },
    /// The walk could not follow the path past here.
    #[non_exhaustive]
    Unknown {
        /// The instruction.
        at: u32,
        /// Why.
        reason: ContinuationGap,
    },
}

impl FuncletExit {
    /// Where the path ends.
    pub fn at(&self) -> u32 {
        match *self {
            FuncletExit::Return { at, .. }
            | FuncletExit::NoReturnCall { at, .. }
            | FuncletExit::Trap { at }
            | FuncletExit::IntoClause { at }
            | FuncletExit::PastEnd { at }
            | FuncletExit::Unknown { at, .. } => at,
        }
    }
}

/// Why a call does not return ([`FuncletExit::NoReturnCall`]).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum NoReturnBasis {
    /// It calls the import `_CxxThrowException`.
    ImportedThrow,
    /// It calls a body of the image every path of which, before any `ret`, calls
    /// `kernel32!RaiseException` with the proven constants `0xE06D7363` (a C++
    /// exception) and `EXCEPTION_NONCONTINUABLE`: a statically linked
    /// `_CxxThrowException`. A non-continuable raise never returns normally.
    RaisesCxx,
    /// The same, where a store through `EBP` between the pushes of the raise's
    /// arguments and the raise was taken to miss them because it lies in the frame the
    /// body's prologue reserved (`push ebp; mov ebp, esp; sub esp, L`, `EBP` never
    /// written since): an assumption that `ESP` stays at or below `EBP - L`, made
    /// where a call of unknown stack effect left `ESP` unknown.
    RaisesCxxAssumingEspBelowFrame,
}

/// Where a clause walk learns which calls throw: the import slots of
/// `_CxxThrowException`, the import slots of `kernel32!RaiseException` a body of the
/// image may throw through, and the bodies already judged.
pub(crate) struct ThrowSites<'a> {
    pub(crate) imports: &'a BTreeSet<u32>,
    pub(crate) raises: &'a BTreeSet<u32>,
    /// `kernel32!RaiseException`'s addresses in the process a dump was taken of, for a
    /// call bound directly to it.
    pub(crate) raise_addresses: &'a BTreeSet<u64>,
    pub(crate) bodies: &'a Mutex<BTreeMap<u32, Option<NoReturnBasis>>>,
    /// The image's relocation sites, read once when a body's template is judged.
    pub(crate) relocations: &'a OnceLock<Option<Vec<u32>>>,
}

impl ThrowSites<'_> {
    /// Whether no call can be known to throw.
    pub(crate) fn is_empty(&self) -> bool {
        self.imports.is_empty() && self.raises.is_empty() && self.raise_addresses.is_empty()
    }

    /// Why the body at `body` does not return, judged once.
    fn body(&self, image: &PeImage, body: u32, bits: u32) -> Option<NoReturnBasis> {
        if let Some(known) = self
            .bodies
            .lock()
            .ok()
            .and_then(|bodies| bodies.get(&body).copied())
        {
            return known;
        }
        let raise = static_throw::Raise {
            slots: self.raises,
            addresses: self.raise_addresses,
            relocations: self.relocations,
        };
        let basis = static_throw::raises_cxx(image, body, &raise, bits);
        if let Ok(mut bodies) = self.bodies.lock() {
            bodies.insert(body, basis);
        }
        basis
    }
}

static NO_SLOTS: BTreeSet<u32> = BTreeSet::new();
static NO_ADDRESSES: BTreeSet<u64> = BTreeSet::new();
// Never read: with no raise known, no body is judged.
static NO_RELOCATIONS: OnceLock<Option<Vec<u32>>> = OnceLock::new();
static NO_BODIES: Mutex<BTreeMap<u32, Option<NoReturnBasis>>> = Mutex::new(BTreeMap::new());

/// Sites that know no throw.
pub(crate) const NO_THROWS: ThrowSites<'static> = ThrowSites {
    imports: &NO_SLOTS,
    raises: &NO_SLOTS,
    raise_addresses: &NO_ADDRESSES,
    bodies: &NO_BODIES,
    relocations: &NO_RELOCATIONS,
};

/// Give each `catch` clause its walk: the addresses its code returns in `eax`, and
/// its extent and exits. A call that `throws` knows to throw does not return.
pub(crate) fn find_continuations(
    image: &PeImage,
    try_blocks: &mut [TryBlock],
    throws: &ThrowSites<'_>,
) {
    let starts = clause_starts(try_blocks);
    let mut left = CATCHES;
    let code = ClauseCode {
        bits: 32,
        bound: None,
    };
    let handlers = try_blocks.iter_mut().flat_map(|block| &mut block.handlers);
    for handler in handlers {
        let walk = walk_clause(
            image,
            handler.handler_rva,
            &starts,
            &mut left,
            throws,
            &code,
        );
        let (continuations, _) = continuations_of(&walk, None);
        handler.continuations = continuations;
        handler.funclet = Some(walk.funclet);
    }
}

/// [`find_continuations`] for an x64 function's clauses. Each is read within the bytes
/// `bound` gives it, its own `.pdata` range and its chained parts, or, when it has
/// none, as an x86 clause is. A v4 clause whose metadata records its continuations
/// returns an index into them; any other returns the address.
pub(crate) fn find_x64_continuations(
    image: &PeImage,
    try_blocks: &mut [TryBlock],
    throws: &ThrowSites<'_>,
    bound: &dyn Fn(u32) -> Option<Vec<(u32, u32)>>,
) {
    let starts = clause_starts(try_blocks);
    let mut left = CATCHES;
    let handlers = try_blocks.iter_mut().flat_map(|block| &mut block.handlers);
    for handler in handlers {
        let ranges = bound(handler.handler_rva);
        let code = ClauseCode {
            bits: 64,
            bound: ranges.as_deref(),
        };
        let walk = walk_clause(
            image,
            handler.handler_rva,
            &starts,
            &mut left,
            throws,
            &code,
        );
        let recorded = handler
            .continuations
            .exact()
            .filter(|recorded| !recorded.is_empty())
            .map(<[u32]>::to_vec);
        let (continuations, unreached) = continuations_of(&walk, recorded.as_deref());
        let mut funclet = walk.funclet;
        funclet.unreached = unreached;
        handler.continuations = continuations;
        handler.funclet = Some(funclet);
    }
}

/// The first byte of every clause of a function.
fn clause_starts(try_blocks: &[TryBlock]) -> BTreeSet<u32> {
    try_blocks
        .iter()
        .flat_map(|block| &block.handlers)
        .map(|handler| handler.handler_rva)
        .collect()
}

/// How a clause's code is read: its width, and on x64 the bytes its `.pdata` gives it.
struct ClauseCode<'a> {
    bits: u32,
    bound: Option<&'a [(u32, u32)]>,
}

impl ClauseCode<'_> {
    /// Whether `rva` lies outside the bytes the clause is given.
    fn outside(&self, rva: u32) -> bool {
        self.bound
            .is_some_and(|ranges| !ranges.iter().any(|&(from, to)| from <= rva && rva < to))
    }
}

/// What a path leaves in `eax` or `rax`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Held {
    /// An address of the image's code, as an RVA.
    Address(u32),
    /// A number: what an x64 v4 clause returns, an index into its recorded continuations.
    Number(u32),
}

impl Held {
    fn raw(self) -> u32 {
        match self {
            Held::Address(value) | Held::Number(value) => value,
        }
    }
}

/// What [`walk_clause`] found: why it stopped short, what the `ret`s hand back, and the
/// clause's extent and exits.
struct Walk {
    gap: Option<ContinuationGap>,
    found: BTreeSet<Held>,
    funclet: CatchFunclet,
}

/// A clause's continuations from its walk, and the recorded ones it did not reach.
/// With `recorded` (an x64 v4 clause's metadata), each `ret` must hand back an index
/// into it, and the continuations are the ones reached, in the recorded order; a walk
/// that stopped short leaves the recorded ones, which the compiler wrote whole. Without
/// it, each must hand back an address.
fn continuations_of(walk: &Walk, recorded: Option<&[u32]>) -> (Continuations, Vec<u32>) {
    let Some(recorded) = recorded else {
        let mut gap = walk.gap;
        let mut addresses = Vec::new();
        for held in &walk.found {
            match *held {
                Held::Address(address) => addresses.push(address),
                Held::Number(_) => gap = gap.or(Some(ContinuationGap::Computed)),
            }
        }
        let continuations = match (gap, addresses.is_empty()) {
            (Some(reason), _) => Continuations::unknown_after(reason, addresses),
            (None, true) => Continuations::NeverReturns,
            (None, false) => Continuations::Exact(addresses),
        };
        return (continuations, Vec::new());
    };
    if walk.gap.is_some() {
        return (Continuations::Exact(recorded.to_vec()), Vec::new());
    }
    let mut gap = None;
    let mut reached = BTreeSet::new();
    for held in &walk.found {
        match *held {
            Held::Number(index) if (index as usize) < recorded.len() => {
                reached.insert(index as usize);
            }
            Held::Number(_) => gap = gap.or(Some(ContinuationGap::IndexOutOfRange)),
            Held::Address(_) => gap = gap.or(Some(ContinuationGap::Computed)),
        }
    }
    let addresses: Vec<u32> = reached.iter().map(|&index| recorded[index]).collect();
    if let Some(reason) = gap {
        return (Continuations::unknown_after(reason, addresses), Vec::new());
    }
    let mut unreached: Vec<u32> = recorded
        .iter()
        .enumerate()
        .filter(|(index, _)| !reached.contains(index))
        .map(|(_, &address)| address)
        .collect();
    unreached.sort_unstable();
    unreached.dedup();
    let continuations = match addresses.is_empty() {
        true => Continuations::NeverReturns,
        false => Continuations::Exact(addresses),
    };
    (continuations, unreached)
}

/// What a call that does not return calls, the import slot it goes through, and why
/// it does not return; `None` for a call `throws` does not know to throw.
fn throwing_call(
    image: &PeImage,
    call: &Instruction,
    throws: &ThrowSites<'_>,
    bits: u32,
) -> Option<(u32, Option<u32>, NoReturnBasis)> {
    if throws.is_empty() {
        return None;
    }
    let slot_of = |instruction: &Instruction| match bits {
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
    if code == through {
        let slot = slot_of(call)?;
        let imported = throws.imports.contains(&slot);
        return imported.then_some((slot, Some(slot), NoReturnBasis::ImportedThrow));
    }
    if code != near {
        return None;
    }
    let body = follow_in(image, call.near_branch_target() as u32, bits).ok()?;
    let jump = decode_in(image, body, bits)?;
    if jump.code() == stub {
        let slot = slot_of(&jump)?;
        let imported = throws.imports.contains(&slot);
        return imported.then_some((body, Some(slot), NoReturnBasis::ImportedThrow));
    }
    throws
        .body(image, body, bits)
        .map(|basis| (body, None, basis))
}

/// What `instruction` leaves in `eax` (`rax` in 64-bit code), given `held` before it.
fn held_after(
    image: &PeImage,
    instruction: &Instruction,
    held: Option<Held>,
    bits: u32,
    info: &mut InstructionInfoFactory,
) -> Option<Held> {
    let (eax, rax) = (Register::EAX, Register::RAX);
    let to = instruction.op0_register();
    let set = match (bits, instruction.code()) {
        (32, Code::Mov_r32_imm32) if to == eax => {
            return code_immediate(image, instruction).map(Held::Address);
        }
        (64, Code::Lea_r64_m) if to == rax && instruction.is_ip_rel_memory_operand() => {
            let rva = u32::try_from(instruction.ip_rel_memory_address()).ok();
            return rva.filter(|&rva| image.is_code_rva(rva)).map(Held::Address);
        }
        (64, Code::Mov_r64_imm64) if to == rax => u32::try_from(instruction.immediate64()).ok(),
        (64, Code::Mov_rm64_imm32) if to == rax => {
            u32::try_from(instruction.immediate32to64()).ok()
        }
        (64, Code::Mov_r32_imm32) if to == eax => Some(instruction.immediate32()),
        (64, Code::Xor_r32_rm32 | Code::Xor_rm32_r32)
            if to == eax && instruction.op1_register() == eax =>
        {
            Some(0)
        }
        _ => {
            let mut writes = || {
                info.info(instruction).used_registers().iter().any(|used| {
                    used.register().full_register32() == eax
                        && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
                })
            };
            return match instruction.mnemonic() != Mnemonic::Nop && writes() {
                true => None,
                false => held,
            };
        }
    };
    set.map(Held::Number)
}

/// The walk of the clause at `start`, every path followed to its end. An x86 clause has
/// no bounds, and the next one can follow a call that throws, so another clause's start
/// reached by running on past a call ends a path; an x64 clause is bounded by its
/// `.pdata`, and running out of it past a call (and the `nop` after it) ends one. A trap and a call known not to
/// return end a path too; any other call is taken to return. Another clause's start
/// reached by a jump is code the two share (`throw;` in both, say), and is followed. What
/// the `ret`s hand back is [`Walk::found`]; a `ret` that hands back nothing the walk saw
/// set, or a path whose end cannot be vouched for, is [`Walk::gap`].
fn walk_clause(
    image: &PeImage,
    start: u32,
    starts: &BTreeSet<u32>,
    left: &mut usize,
    throws: &ThrowSites<'_>,
    code: &ClauseCode<'_>,
) -> Walk {
    let mut info = InstructionInfoFactory::new();
    let mut found = BTreeSet::new();
    let mut seen: BTreeSet<(u32, Option<Held>)> = BTreeSet::new();
    let mut reached = BTreeSet::new();
    let mut exits = BTreeSet::new();
    let mut paths = vec![(start, None, false)];
    let gap = loop {
        let Some((at, held, after_call)) = paths.pop() else {
            break None;
        };
        if code.outside(at) {
            if after_call {
                exits.insert(ExitKey(FuncletExit::PastEnd { at }));
                continue;
            }
            break Some((at, ContinuationGap::Unfollowed));
        }
        if after_call && code.bound.is_none() && starts.contains(&at) {
            exits.insert(ExitKey(FuncletExit::IntoClause { at }));
            continue;
        }
        if !seen.insert((at, held)) {
            continue;
        }
        if *left == 0 {
            break Some((at, ContinuationGap::Budget));
        }
        *left -= 1;
        let Some(instruction) = decode_in(image, at, code.bits) else {
            break Some((at, ContinuationGap::Undecodable));
        };
        let next = instruction.next_ip() as u32;
        reached.insert((at, next));
        match instruction.flow_control() {
            FlowControl::Return => match held {
                Some(value) => {
                    exits.insert(ExitKey(FuncletExit::Return {
                        at,
                        value: Some(value.raw()),
                    }));
                    found.insert(value);
                }
                None => break Some((at, ContinuationGap::Computed)),
            },
            FlowControl::UnconditionalBranch => {
                paths.push((instruction.near_branch_target() as u32, held, false));
            }
            FlowControl::ConditionalBranch => {
                paths.push((instruction.near_branch_target() as u32, held, false));
                paths.push((next, held, false));
            }
            FlowControl::Call | FlowControl::IndirectCall => {
                match throwing_call(image, &instruction, throws, code.bits) {
                    Some((target, iat_rva, basis)) => {
                        exits.insert(ExitKey(FuncletExit::NoReturnCall {
                            at,
                            target,
                            iat_rva,
                            basis,
                        }));
                    }
                    None => paths.push((next, None, true)),
                }
            }
            FlowControl::Next => {
                // The `nop` a compiler lays after a call that does not return keeps the
                // path past that call.
                let still_after_call = after_call && instruction.mnemonic() == Mnemonic::Nop;
                let held = held_after(image, &instruction, held, code.bits, &mut info);
                paths.push((next, held, still_after_call));
            }
            FlowControl::Interrupt | FlowControl::Exception => {
                exits.insert(ExitKey(FuncletExit::Trap { at }));
            }
            FlowControl::IndirectBranch | FlowControl::XbeginXabortXend => {
                break Some((at, ContinuationGap::Unfollowed));
            }
        }
    };
    if let Some((at, reason)) = gap {
        exits.insert(ExitKey(FuncletExit::Unknown { at, reason }));
    }
    let mut extent: Vec<(u32, u32)> = Vec::new();
    for (from, to) in reached {
        match extent.last_mut() {
            Some(last) if from <= last.1 => last.1 = last.1.max(to),
            _ => extent.push((from, to)),
        }
    }
    Walk {
        gap: gap.map(|(_, reason)| reason),
        found,
        funclet: CatchFunclet {
            extent,
            exits: exits.into_iter().map(|key| key.0).collect(),
            unreached: Vec::new(),
        },
    }
}

/// A [`FuncletExit`] ordered by its address, then by what it is.
#[derive(PartialEq, Eq)]
struct ExitKey(FuncletExit);

impl ExitKey {
    fn order(&self) -> (u32, u8, Option<u32>) {
        match self.0 {
            FuncletExit::Return { at, value } => (at, 0, value),
            FuncletExit::NoReturnCall { at, .. } => (at, 1, None),
            FuncletExit::Trap { at } => (at, 2, None),
            FuncletExit::IntoClause { at } => (at, 3, None),
            FuncletExit::PastEnd { at } => (at, 4, None),
            FuncletExit::Unknown { at, .. } => (at, 5, None),
        }
    }
}

impl PartialOrd for ExitKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ExitKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.order().cmp(&other.order())
    }
}
