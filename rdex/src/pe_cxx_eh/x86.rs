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
