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
    /// What unwinding each state runs, by state.
    pub unwind_map: Vec<UnwindEntry>,
    /// The `try` blocks and their `catch` clauses. The continuations of a clause
    /// are read from its code, which returns the address to go on at.
    pub try_blocks: Vec<TryBlock>,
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
    for _ in 0..PROLOGUE {
        let Some(instruction) = decode(image, at) else {
            break;
        };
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
        return Ok(Some(X86CxxFrame {
            handler_rva,
            func_info_rva: thunk.func_info_rva,
            magic: func_info.magic,
            bbt_flags: func_info.bbt_flags,
            flags: func_info.flags,
            es_type_list_rva: func_info.es_type_list_rva,
            unwind_map: func_info.unwind_map,
            try_blocks,
        }));
    }
    Ok(None)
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
