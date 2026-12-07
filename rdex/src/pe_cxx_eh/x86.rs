//! The C++ exception data of an x86 function, found from the function.

use std::collections::BTreeSet;

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic,
    OpAccess, Register,
};

use super::{
    ContinuationGap, Continuations, Layout, PeCxxEhError, TryBlock, UnwindEntry,
    read_func_info3_typed, x86_eh_thunk,
};
use crate::pe_image::PeImage;
use crate::pe_imports::ImportName;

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

/// The fields of an x86 C++ exception record, as displacements from `EBP`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RecordPlace {
    /// The previous record, `fs:[0]` as it was: the record's start.
    pub next_disp: i32,
    /// The handler.
    pub handler_disp: i32,
    /// The state the frame is in, which the code stores as it goes.
    pub state_disp: i32,
}

impl RecordPlace {
    /// The place of a record whose start is `next_disp` from `EBP`.
    pub fn starting_at(next_disp: i32) -> Self {
        RecordPlace {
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
    /// ([`crate::crt_helpers::X86CxxContext`] reads them once).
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

/// How many `jmp rel32` hops (an incremental link's) are followed to a body.
pub const HOPS: usize = 4;

/// Where a run of `jmp rel32` from `rva` ends.
fn follow(image: &PeImage, mut rva: u32) -> Result<u32, TargetGap> {
    for _ in 0..=HOPS {
        let instruction = decode(image, rva).ok_or(TargetGap::Undecodable)?;
        if instruction.code() != Code::Jmp_rel32_32 {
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
/// nothing that writes `eax` between, `mov [ebp - n], eax`, then `push 0` three
/// times, `push [ebp - n]`, `push [ebp + 14h]`, `[ebp + 10h]`, `[ebp + 0Ch]`,
/// `[ebp + 8]` and a `call rel32`.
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
    for _ in 0..3 {
        let zero = next()?;
        if !(zero.code() == Code::Pushd_imm8 && zero.immediate(0) == 0) {
            return Err(TargetGap::NotForwarder);
        }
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
    let memory = crate::work_meter::image(image);
    let at = rva as usize;
    let end = at.checked_add(15)?;
    let code = memory.get(at..end.min(image.image().len()))?;
    let mut decoder = Decoder::with_ip(32, &code, rva.into(), DecoderOptions::NONE);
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
/// when the prologue names no such handler, or the image is not x86.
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
            FlowControl::UnconditionalBranch => {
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
        find_continuations(image, &mut try_blocks);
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
/// the code goes on at `at`. `EBP` must have been set from `ESP` before it, and the
/// push before it must be the state, -1, and the one after it the old `fs:[0]`.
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
    let mut below: Option<i32> = None;
    let mut state = None;
    for instruction in before {
        let pushes = instruction.mnemonic() == Mnemonic::Push;
        match (instruction.code(), below) {
            (Code::Mov_r32_rm32 | Code::Mov_rm32_r32, _)
                if instruction.op0_register() == Register::EBP
                    && instruction.op1_register() == Register::ESP =>
            {
                below = Some(0);
            }
            (_, None) => {}
            (Code::Sub_rm32_imm8 | Code::Sub_rm32_imm32, Some(depth))
                if instruction.op0_register() == Register::ESP =>
            {
                // An `imm8` is sign-extended: `immediate` gives it so.
                below = Some(depth - instruction.immediate(1) as u32 as i32);
            }
            (_, Some(depth)) if pushes => {
                state = (instruction.immediate(0) as u32 == u32::MAX
                    && matches!(instruction.code(), Code::Pushd_imm8 | Code::Pushd_imm32))
                .then_some(depth - 4);
                below = Some(depth - 4);
            }
            (_, Some(_)) if writes_esp(instruction) => return unrecognized,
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
    let mut from_list = Register::None;
    let mut at = at;
    for _ in 0..AFTER {
        let Some(instruction) = decode(image, at) else {
            break;
        };
        at = instruction.next_ip() as u32;
        let reads_list = instruction.memory_segment() == Register::FS
            && instruction.memory_base() == Register::None
            && instruction.memory_index() == Register::None
            && instruction.memory_displacement64() == 0;
        match instruction.code() {
            Code::Push_rm32 if reads_list => return known(handler_disp - 4),
            // `mov eax, fs:[0]` is usually `A1` with an absolute offset.
            Code::Mov_r32_rm32 | Code::Mov_EAX_moffs32 if reads_list => {
                from_list = instruction.op0_register();
            }
            Code::Push_r32 if instruction.op0_register() == from_list => {
                return known(handler_disp - 4);
            }
            _ if instruction.mnemonic() == Mnemonic::Push || writes_esp(&instruction) => break,
            _ => {}
        }
    }
    unrecognized
}

/// A record the function's own code builds at `next_disp`.
fn known(next_disp: i32) -> X86EhProlog {
    X86EhProlog {
        form: PrologForm::Inline,
        record: RecordAt::Known(RecordPlace::starting_at(next_disp)),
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

/// Give each `catch` clause the addresses its code returns in `eax`.
fn find_continuations(image: &PeImage, try_blocks: &mut [TryBlock]) {
    let starts: BTreeSet<u32> = try_blocks
        .iter()
        .flat_map(|block| &block.handlers)
        .map(|handler| handler.handler_rva)
        .collect();
    let mut left = CATCHES;
    let handlers = try_blocks.iter_mut().flat_map(|block| &mut block.handlers);
    for handler in handlers {
        handler.continuations = returned_addresses(image, handler.handler_rva, &starts, &mut left);
    }
}

/// Not known, with what was seen.
fn gap(reason: ContinuationGap, found: BTreeSet<u32>) -> Continuations {
    Continuations::unknown_after(reason, found.into_iter().collect())
}

/// The code addresses the clause at `start` can return, when every path is followed to
/// its end. A clause has no prologue, and the next one can follow a call that throws,
/// so the code of another clause ends a path, as `int3` and `ud2` do; a call is taken
/// to return. Any path whose end is not one of those, or a `ret` with an address
/// named, leaves the answer [`Continuations::Unknown`].
fn returned_addresses(
    image: &PeImage,
    start: u32,
    starts: &BTreeSet<u32>,
    left: &mut usize,
) -> Continuations {
    let mut info = InstructionInfoFactory::new();
    let mut found = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut paths = vec![(start, None)];
    while let Some((at, eax)) = paths.pop() {
        if !seen.insert((at, eax)) || (at != start && starts.contains(&at)) {
            continue;
        }
        if *left == 0 {
            return gap(ContinuationGap::Budget, found);
        }
        *left -= 1;
        let Some(instruction) = decode(image, at) else {
            return gap(ContinuationGap::Undecodable, found);
        };
        let next = instruction.next_ip() as u32;
        match instruction.flow_control() {
            FlowControl::Return => match eax {
                Some(address) => {
                    found.insert(address);
                }
                None => return gap(ContinuationGap::Computed, found),
            },
            FlowControl::UnconditionalBranch => {
                paths.push((instruction.near_branch_target() as u32, eax));
            }
            FlowControl::ConditionalBranch => {
                paths.push((instruction.near_branch_target() as u32, eax));
                paths.push((next, eax));
            }
            FlowControl::Call | FlowControl::IndirectCall => paths.push((next, None)),
            FlowControl::Next => {
                let mut writes = || {
                    info.info(&instruction).used_registers().iter().any(|used| {
                        used.register().full_register32() == Register::EAX
                            && !matches!(used.access(), OpAccess::Read | OpAccess::CondRead)
                    })
                };
                let eax = match instruction.code() {
                    Code::Mov_r32_imm32 if instruction.op0_register() == Register::EAX => {
                        code_immediate(image, &instruction)
                    }
                    _ if instruction.mnemonic() != Mnemonic::Nop && writes() => None,
                    _ => eax,
                };
                paths.push((next, eax));
            }
            // A dead end.
            FlowControl::Interrupt | FlowControl::Exception => {}
            FlowControl::IndirectBranch | FlowControl::XbeginXabortXend => {
                return gap(ContinuationGap::Unfollowed, found);
            }
        }
    }
    match found.is_empty() {
        true => Continuations::NeverReturns,
        false => Continuations::Exact(found.into_iter().collect()),
    }
}
