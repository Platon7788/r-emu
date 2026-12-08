//! The shapes an x86 unwind funclet's code is recognised by ([`UnwindFuncletKind`]).
//!
//! Each matcher reads the funclet from its first byte and answers only when every
//! instruction it reads is the shape's, so a funclet that does anything more is
//! [`UnwindFuncletKind::Body`]. A call or jump target is followed through `jmp rel32`
//! hops while it lies in the image; one that lies outside is answered as its address
//! ([`FuncletTarget::Outside`]), which in a dump is another module's code.

use iced_x86::{Code, Instruction, OpKind, Register};

use super::{
    CallEnd, FrameThis, FuncletArg, FuncletTarget, FuncletThis, HOPS, UnwindFuncletKind, decode,
};
use crate::pe_image::PeImage;

/// What the funclet at `rva` is, when it is one of the shapes.
pub(super) fn kind(image: &PeImage, rva: u32) -> Option<UnwindFuncletKind> {
    if let Some((this, target)) = tail(image, rva) {
        return Some(match (this, target) {
            (FrameThis::At { object_disp }, FuncletTarget::Rva(dtor_rva)) => {
                UnwindFuncletKind::TailToDtor {
                    object_disp,
                    dtor_rva,
                }
            }
            (FrameThis::ByPointer { pointer_disp }, FuncletTarget::Rva(dtor_rva)) => {
                UnwindFuncletKind::TailToDtorByPointer {
                    pointer_disp,
                    dtor_rva,
                }
            }
            (this, target) => UnwindFuncletKind::TailCall { this, target },
        });
    }
    delete(image, rva)
        .or_else(|| conditional(image, rva))
        .or_else(|| call_then_return(image, rva))
        .or_else(|| call(image, rva))
}

/// Where a `jmp`'s or `call`'s target at `rva` leads: through `jmp rel32` hops while
/// it is in the image, else its address. `None` when a hop in the image does not
/// decode, or there are more than [`HOPS`].
fn target_of(image: &PeImage, mut rva: u32) -> Option<FuncletTarget> {
    for _ in 0..=HOPS {
        if u64::from(rva) >= image.size_of_image() {
            let va = image.base().wrapping_add(u64::from(rva)) & u64::from(u32::MAX);
            return Some(FuncletTarget::Outside(va));
        }
        let instruction = decode(image, rva)?;
        if instruction.code() != Code::Jmp_rel32_32 {
            return Some(FuncletTarget::Rva(rva));
        }
        rva = instruction.near_branch_target() as u32;
    }
    None
}

/// Whether `instruction`'s memory operand is `[ebp + disp32]` on the stack.
fn on_frame(instruction: &Instruction) -> bool {
    instruction.memory_base() == Register::EBP
        && instruction.memory_index() == Register::None
        && instruction.memory_segment() == Register::SS
}

/// The instruction after `instruction`.
fn next(image: &PeImage, instruction: &Instruction) -> Option<Instruction> {
    decode(image, instruction.next_ip() as u32)
}

/// Whether `instruction` is a no-op (`90`, `66 90`, `0F 1F /0`).
fn is_nop(instruction: &Instruction) -> bool {
    matches!(
        instruction.code(),
        Code::Nopd | Code::Nopw | Code::Nop_rm32 | Code::Nop_rm16
    )
}

/// `instruction`'s immediate as the 32 bits it is used as: an `imm8` sign-extended.
fn imm32(instruction: &Instruction, operand: u32) -> u32 {
    instruction.immediate(operand) as u32
}

/// `add ecx, imm`: the offset it adds.
fn add_to_ecx(instruction: &Instruction) -> Option<i32> {
    let adds = matches!(
        instruction.code(),
        Code::Add_rm32_imm8 | Code::Add_rm32_imm32
    ) && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register() == Register::ECX;
    adds.then(|| imm32(instruction, 1) as i32)
}

/// `lea ecx, [ebp+d]` or `mov ecx, [ebp+d]` (then `add ecx, imm`), an optional no-op,
/// and `jmp rel32`: `ecx` and where the jump leads.
fn tail(image: &PeImage, rva: u32) -> Option<(FrameThis, FuncletTarget)> {
    let load = decode(image, rva)?;
    if load.op0_register() != Register::ECX || !on_frame(&load) {
        return None;
    }
    let disp = load.memory_displacement32() as i32;
    let mut after = next(image, &load)?;
    let this = match load.code() {
        Code::Lea_r32_m => FrameThis::At { object_disp: disp },
        Code::Mov_r32_rm32 => match add_to_ecx(&after) {
            Some(offset) => {
                after = next(image, &after)?;
                FrameThis::Member {
                    pointer_disp: disp,
                    offset,
                }
            }
            None => FrameThis::ByPointer { pointer_disp: disp },
        },
        _ => return None,
    };
    if is_nop(&after) {
        after = next(image, &after)?;
    }
    if after.code() != Code::Jmp_rel32_32 {
        return None;
    }
    Some((this, target_of(image, after.near_branch_target() as u32)?))
}

/// `[push size;] mov r, [ebp+d]; push r` or `push [ebp+d]`, `call rel32`, the
/// arguments popped (`add esp, n` or `pop ecx`), `ret`.
fn delete(image: &PeImage, rva: u32) -> Option<UnwindFuncletKind> {
    let mut at = decode(image, rva)?;
    let mut pushed = 0u32;
    let size = match at.code() {
        Code::Pushd_imm8 | Code::Pushd_imm32 => {
            pushed += 4;
            let size = imm32(&at, 0);
            at = next(image, &at)?;
            Some(size)
        }
        _ => None,
    };
    let pointer_disp = match at.code() {
        Code::Push_rm32 if at.op0_kind() == OpKind::Memory && on_frame(&at) => {
            at.memory_displacement32() as i32
        }
        Code::Mov_r32_rm32 if on_frame(&at) => {
            let register = at.op0_register();
            let disp = at.memory_displacement32() as i32;
            at = next(image, &at)?;
            if at.code() != Code::Push_r32 || at.op0_register() != register {
                return None;
            }
            disp
        }
        _ => return None,
    };
    pushed += 4;
    let call = next(image, &at)?;
    if call.code() != Code::Call_rel32_32 {
        return None;
    }
    let target = target_of(image, call.near_branch_target() as u32)?;
    let clean = next(image, &call)?;
    let popped = match clean.code() {
        Code::Add_rm32_imm8 | Code::Add_rm32_imm32
            if clean.op0_kind() == OpKind::Register && clean.op0_register() == Register::ESP =>
        {
            imm32(&clean, 1)
        }
        Code::Pop_r32 if clean.op0_register() == Register::ECX => 4,
        _ => return None,
    };
    if popped != pushed || next(image, &clean)?.code() != Code::Retnd {
        return None;
    }
    Some(UnwindFuncletKind::Delete {
        pointer_disp,
        size,
        target,
    })
}

/// `mov r, [ebp+f]; and r, mask` (or `test`), `je` to a `ret`, `and [ebp+f], ~mask`,
/// then a [`tail`].
fn conditional(image: &PeImage, rva: u32) -> Option<UnwindFuncletKind> {
    let load = decode(image, rva)?;
    if load.code() != Code::Mov_r32_rm32 || !on_frame(&load) {
        return None;
    }
    let register = load.op0_register();
    let flag_disp = load.memory_displacement32() as i32;
    let test = next(image, &load)?;
    let mask = match test.code() {
        Code::And_EAX_imm32 | Code::Test_EAX_imm32 if register == Register::EAX => imm32(&test, 1),
        Code::And_rm32_imm8 | Code::And_rm32_imm32 | Code::Test_rm32_imm32
            if test.op0_kind() == OpKind::Register && test.op0_register() == register =>
        {
            imm32(&test, 1)
        }
        _ => return None,
    };
    let branch = next(image, &test)?;
    if !matches!(branch.code(), Code::Je_rel8_32 | Code::Je_rel32_32)
        || decode(image, branch.near_branch_target() as u32)?.code() != Code::Retnd
    {
        return None;
    }
    let clear = next(image, &branch)?;
    let clears = matches!(clear.code(), Code::And_rm32_imm8 | Code::And_rm32_imm32)
        && clear.op0_kind() == OpKind::Memory
        && on_frame(&clear)
        && clear.memory_displacement32() as i32 == flag_disp
        && imm32(&clear, 1) == !mask;
    if !clears {
        return None;
    }
    let (this, target) = tail(image, clear.next_ip() as u32)?;
    Some(UnwindFuncletKind::ConditionalTailCall {
        flag_disp,
        mask,
        this,
        target,
    })
}

/// `call rel32; ret`.
fn call_then_return(image: &PeImage, rva: u32) -> Option<UnwindFuncletKind> {
    let call = decode(image, rva)?;
    if call.code() != Code::Call_rel32_32 || next(image, &call)?.code() != Code::Retnd {
        return None;
    }
    let target = target_of(image, call.near_branch_target() as u32)?;
    Some(UnwindFuncletKind::CallThenReturn { target })
}

/// What a register of [`call`] holds: a value an argument or `ecx` can be.
#[derive(Clone, Copy)]
enum Held {
    Imm(u32),
    FrameWord(i32),
    FrameAddress(i32),
    FrameWordPlus(i32, i32),
    GlobalWord(u64),
}

impl Held {
    fn arg(self) -> FuncletArg {
        match self {
            Held::Imm(value) => FuncletArg::Imm(value),
            Held::FrameWord(disp) => FuncletArg::FrameWord { disp },
            Held::FrameAddress(disp) => FuncletArg::FrameAddress { disp },
            Held::FrameWordPlus(disp, offset) => FuncletArg::FrameWordPlus { disp, offset },
            Held::GlobalWord(va) => FuncletArg::GlobalWord(va),
        }
    }

    fn this(self) -> Option<FuncletThis> {
        Some(match self {
            Held::Imm(value) => FuncletThis::Imm(value),
            Held::FrameWord(pointer_disp) => {
                FuncletThis::Frame(FrameThis::ByPointer { pointer_disp })
            }
            Held::FrameAddress(object_disp) => FuncletThis::Frame(FrameThis::At { object_disp }),
            Held::FrameWordPlus(pointer_disp, offset) => FuncletThis::Frame(FrameThis::Member {
                pointer_disp,
                offset,
            }),
            Held::GlobalWord(_) => return None,
        })
    }
}

/// The most instructions [`call`] reads before its `call` or `jmp`.
const CALL_SETUP: usize = 16;

/// Which of the eight registers `register` is, when it is a 32-bit one.
/// `ESP` and `EBP` are not slots: a funclet that sets either is not this shape.
fn slot(register: Register) -> Option<usize> {
    let number = register.number();
    (register.is_gpr32() && number != 4 && number != 5).then_some(number)
}

/// A memory operand with no base and no index: the address it names.
fn global(instruction: &Instruction) -> Option<u64> {
    (instruction.memory_base() == Register::None
        && instruction.memory_index() == Register::None
        && instruction.memory_segment() == Register::DS)
        .then(|| u64::from(instruction.memory_displacement32()))
}

/// What a source operand of `instruction` is, for `mov r, src` and `push src`.
fn source(instruction: &Instruction, operand: u32, held: &[Option<Held>; 8]) -> Option<Held> {
    match instruction.op_kind(operand) {
        OpKind::Register => slot(instruction.op_register(operand)).and_then(|at| held[at]),
        OpKind::Memory if on_frame(instruction) => {
            Some(Held::FrameWord(instruction.memory_displacement32() as i32))
        }
        OpKind::Memory => global(instruction).map(Held::GlobalWord),
        OpKind::Immediate8to32 | OpKind::Immediate32 => {
            Some(Held::Imm(imm32(instruction, operand)))
        }
        _ => None,
    }
}

/// Arguments pushed and registers set from constants, the frame and globals, one call,
/// then the words popped and `ret`; or no argument and a `jmp`.
fn call(image: &PeImage, rva: u32) -> Option<UnwindFuncletKind> {
    let mut held: [Option<Held>; 8] = [None; 8];
    let mut pushed: Vec<Held> = Vec::new();
    let mut at = decode(image, rva)?;
    for _ in 0..CALL_SETUP {
        match at.code() {
            Code::Call_rel32_32 | Code::Jmp_rel32_32 => break,
            _ if is_nop(&at) => {}
            Code::Mov_r32_imm32 | Code::Mov_r32_rm32 => {
                let value = source(&at, 1, &held)?;
                held[slot(at.op0_register())?] = Some(value);
            }
            Code::Mov_EAX_moffs32 => {
                held[0] = Some(Held::GlobalWord(at.memory_displacement64()));
            }
            Code::Lea_r32_m if on_frame(&at) => {
                held[slot(at.op0_register())?] =
                    Some(Held::FrameAddress(at.memory_displacement32() as i32));
            }
            Code::Add_rm32_imm8 | Code::Add_rm32_imm32 | Code::Add_EAX_imm32
                if at.op0_kind() == OpKind::Register =>
            {
                let register = slot(at.op0_register())?;
                let add = imm32(&at, 1) as i32;
                held[register] = Some(match held[register]? {
                    Held::FrameWord(disp) => Held::FrameWordPlus(disp, add),
                    Held::FrameWordPlus(disp, offset) => {
                        Held::FrameWordPlus(disp, offset.checked_add(add)?)
                    }
                    Held::FrameAddress(disp) => Held::FrameAddress(disp.checked_add(add)?),
                    _ => return None,
                });
            }
            Code::Pushd_imm8 | Code::Pushd_imm32 | Code::Push_r32 | Code::Push_rm32 => {
                pushed.push(source(&at, 0, &held)?);
            }
            _ => return None,
        }
        at = next(image, &at)?;
    }
    let this = match held[1] {
        Some(value) => Some(value.this()?),
        None => None,
    };
    let target = target_of(image, at.near_branch_target() as u32)?;
    let args: Vec<FuncletArg> = pushed.iter().rev().map(|held| held.arg()).collect();
    let ends = match at.code() {
        Code::Jmp_rel32_32 if args.is_empty() => CallEnd::TailJump,
        Code::Call_rel32_32 => {
            let mut popped = 0u32;
            let mut clean = next(image, &at)?;
            loop {
                match clean.code() {
                    Code::Retnd => break,
                    Code::Pop_r32 => popped += 1,
                    Code::Add_rm32_imm8 | Code::Add_rm32_imm32
                        if clean.op0_kind() == OpKind::Register
                            && clean.op0_register() == Register::ESP
                            && imm32(&clean, 1).is_multiple_of(4) =>
                    {
                        popped = popped.checked_add(imm32(&clean, 1) / 4)?;
                    }
                    _ => return None,
                }
                if popped > 64 {
                    return None;
                }
                clean = next(image, &clean)?;
            }
            CallEnd::Return {
                popped: u8::try_from(popped).ok()?,
            }
        }
        _ => return None,
    };
    Some(UnwindFuncletKind::Call {
        this,
        args,
        target,
        ends,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::function_map::test_image;

    /// Synthetic funclets, laid out by hand in one code section at `0x1000` of an image
    /// based at `0x1000_0000`; everything else is `int3`.
    struct Code(Vec<u8>);

    const BASE: u64 = 0x1000_0000;
    /// Where a target outside the image is: below the base, as another module would be.
    const OUTSIDE: u32 = 0x0500_F1B0;

    impl Code {
        fn new() -> Self {
            Self(vec![0xCC; 0x1000])
        }
        fn put(&mut self, rva: u32, bytes: &[u8]) -> u32 {
            let at = (rva - 0x1000) as usize;
            self.0[at..at + bytes.len()].copy_from_slice(bytes);
            rva + bytes.len() as u32
        }
        /// `opcode rel32` at `rva` to the RVA `target`.
        fn rel(&mut self, rva: u32, opcode: u8, target: u32) -> u32 {
            let end = self.put(rva, &[opcode]);
            self.put(end, &target.wrapping_sub(rva + 5).to_le_bytes())
        }
        /// `opcode rel32` at `rva` to the address `va` outside the image.
        fn rel_out(&mut self, rva: u32, opcode: u8, va: u32) -> u32 {
            self.rel(rva, opcode, va.wrapping_sub(BASE as u32))
        }
        fn image(&self) -> PeImage {
            test_image::build(
                false,
                &[(".text", 0x1000, test_image::CODE, self.0.clone())],
                &[],
                0x1000,
            )
        }
    }

    fn of(code: &Code, rva: u32) -> Option<UnwindFuncletKind> {
        kind(&code.image(), rva)
    }

    /// The shapes, each from its first byte, and the one change to each that makes it
    /// any other code.
    #[test]
    fn each_shape_is_known_and_nothing_more_is() {
        let mut c = Code::new();
        let body = 0x1F00;
        c.put(body, &[0xC3]);
        // A thunk to the body.
        let thunk = 0x1F10;
        c.rel(thunk, 0xE9, body);
        let outside = FuncletTarget::Outside(u64::from(OUTSIDE));

        // lea ecx, [ebp-B8h]; nop; jmp outside.
        let lea_out = 0x1000;
        let end = c.put(lea_out, &[0x8D, 0x8D, 0x48, 0xFF, 0xFF, 0xFF, 0x90]);
        c.rel_out(end, 0xE9, OUTSIDE);
        // lea ecx, [ebp-2Ch]; nop; jmp thunk: the kind it has always been.
        let lea_in = 0x1020;
        let end = c.put(lea_in, &[0x8D, 0x4D, 0xD4, 0x90]);
        c.rel(end, 0xE9, thunk);
        // mov ecx, [ebp-10h]; xchg ax, ax; jmp outside.
        let mov_out = 0x1040;
        let end = c.put(mov_out, &[0x8B, 0x4D, 0xF0, 0x66, 0x90]);
        c.rel_out(end, 0xE9, OUTSIDE);
        // mov ecx, [ebp-14h]; nop dword [eax]; jmp body.
        let mov_in = 0x1060;
        let end = c.put(mov_in, &[0x8B, 0x4D, 0xEC, 0x0F, 0x1F, 0x00]);
        c.rel(end, 0xE9, body);
        // mov ecx, [ebp-10h]; add ecx, 84h; jmp body.
        let member32 = 0x1080;
        let end = c.put(member32, &[0x8B, 0x4D, 0xF0, 0x81, 0xC1, 0x84, 0, 0, 0]);
        c.rel(end, 0xE9, body);
        // mov ecx, [ebp-10h]; add ecx, -4; jmp outside.
        let member8 = 0x10A0;
        let end = c.put(member8, &[0x8B, 0x4D, 0xF0, 0x83, 0xC1, 0xFC]);
        c.rel_out(end, 0xE9, OUTSIDE);
        // push 10h; mov eax, [ebp-1Ch]; push eax; call thunk; add esp, 8; ret.
        let sized = 0x10C0;
        let end = c.put(sized, &[0x6A, 0x10, 0x8B, 0x45, 0xE4, 0x50]);
        let end = c.rel(end, 0xE8, thunk);
        c.put(end, &[0x83, 0xC4, 0x08, 0xC3]);
        // push [ebp-10h]; call outside; pop ecx; ret.
        let no_size = 0x10E0;
        let end = c.put(no_size, &[0xFF, 0x75, 0xF0]);
        let end = c.rel_out(end, 0xE8, OUTSIDE);
        c.put(end, &[0x59, 0xC3]);
        // mov eax, [ebp-18h]; and eax, 80h; je ret; and [ebp-18h], ~80h;
        // lea ecx, [ebp-88h]; jmp outside; a stray byte never run; ret.
        let cond32 = 0x1100;
        let end = c.put(cond32, &[0x8B, 0x45, 0xE8, 0x25, 0x80, 0, 0, 0, 0x0F, 0x84]);
        let je = end;
        let end = c.put(end, &[0; 4]);
        let end = c.put(end, &[0x81, 0x65, 0xE8, 0x7F, 0xFF, 0xFF, 0xFF]);
        let end = c.put(end, &[0x8D, 0x8D, 0x78, 0xFF, 0xFF, 0xFF]);
        let end = c.rel_out(end, 0xE9, OUTSIDE);
        let end = c.put(end, &[0xC7]);
        c.put(end, &[0xC3]);
        c.put(je, &(end - (je + 4)).to_le_bytes());
        // mov ecx, [ebp-14h]; and ecx, 1; je ret; and [ebp-14h], ~1;
        // mov ecx, [ebp-20h]; jmp body; ret.
        let cond8 = 0x1140;
        let end = c.put(cond8, &[0x8B, 0x4D, 0xEC, 0x83, 0xE1, 0x01, 0x74, 0x0C]);
        let end = c.put(end, &[0x83, 0x65, 0xEC, 0xFE, 0x8B, 0x4D, 0xE0]);
        let end = c.rel(end, 0xE9, body);
        c.put(end, &[0xC3]);
        // call thunk; ret.
        let call_in = 0x1160;
        let end = c.rel(call_in, 0xE8, thunk);
        c.put(end, &[0xC3]);
        // call outside; ret.
        let call_out = 0x1170;
        let end = c.rel_out(call_out, 0xE8, OUTSIDE);
        c.put(end, &[0xC3]);

        let at = |object_disp| FrameThis::At { object_disp };
        let by = |pointer_disp| FrameThis::ByPointer { pointer_disp };
        let member = |pointer_disp, offset| FrameThis::Member {
            pointer_disp,
            offset,
        };
        let known = [
            (
                lea_out,
                UnwindFuncletKind::TailCall {
                    this: at(-0xB8),
                    target: outside,
                },
            ),
            (
                lea_in,
                UnwindFuncletKind::TailToDtor {
                    object_disp: -0x2C,
                    dtor_rva: body,
                },
            ),
            (
                mov_out,
                UnwindFuncletKind::TailCall {
                    this: by(-0x10),
                    target: outside,
                },
            ),
            (
                mov_in,
                UnwindFuncletKind::TailToDtorByPointer {
                    pointer_disp: -0x14,
                    dtor_rva: body,
                },
            ),
            (
                member32,
                UnwindFuncletKind::TailCall {
                    this: member(-0x10, 0x84),
                    target: FuncletTarget::Rva(body),
                },
            ),
            (
                member8,
                UnwindFuncletKind::TailCall {
                    this: member(-0x10, -4),
                    target: outside,
                },
            ),
            (
                sized,
                UnwindFuncletKind::Delete {
                    pointer_disp: -0x1C,
                    size: Some(0x10),
                    target: FuncletTarget::Rva(body),
                },
            ),
            (
                no_size,
                UnwindFuncletKind::Delete {
                    pointer_disp: -0x10,
                    size: None,
                    target: outside,
                },
            ),
            (
                cond32,
                UnwindFuncletKind::ConditionalTailCall {
                    flag_disp: -0x18,
                    mask: 0x80,
                    this: at(-0x88),
                    target: outside,
                },
            ),
            (
                cond8,
                UnwindFuncletKind::ConditionalTailCall {
                    flag_disp: -0x14,
                    mask: 1,
                    this: by(-0x20),
                    target: FuncletTarget::Rva(body),
                },
            ),
            (
                call_in,
                UnwindFuncletKind::CallThenReturn {
                    target: FuncletTarget::Rva(body),
                },
            ),
            (
                call_out,
                UnwindFuncletKind::CallThenReturn { target: outside },
            ),
        ];
        for (rva, expected) in &known {
            assert_eq!(of(&c, *rva).as_ref(), Some(expected), "{rva:#x}");
        }

        // One byte changed each, and the funclet is any other code.
        let broken: [(&str, u32, &[u8]); 9] = [
            ("two no-ops", lea_in + 3, &[0x90, 0x90]),
            ("ecx from esp", lea_in, &[0x8D, 0x4C, 0x24]),
            ("a jmp rel8", lea_in + 4, &[0xEB]),
            ("another register pushed", sized + 5, &[0x51]),
            ("ret 4", call_in + 5, &[0xC2, 0x04]),
            ("a mask that is not cleared", cond32 + 0x0E + 3, &[0x7E]),
            ("another flag cleared", cond32 + 0x0E + 2, &[0xE4]),
            ("a je to code", cond8 + 0x07, &[0x0A]),
            ("a branch on not zero", cond8 + 0x06, &[0x75]),
        ];
        for (what, rva, bytes) in broken {
            let mut c2 = Code(c.0.clone());
            c2.put(rva, bytes);
            let start = known
                .iter()
                .map(|(start, _)| *start)
                .filter(|&start| start <= rva)
                .max()
                .unwrap();
            assert_eq!(of(&c2, start), None, "{what}");
        }
        // One argument popped of two is no delete: the call is given with what it pops.
        let mut c2 = Code(c.0.clone());
        c2.put(sized + 0x0B + 2, &[0x04]);
        assert_eq!(
            of(&c2, sized),
            Some(UnwindFuncletKind::Call {
                this: None,
                args: vec![FuncletArg::FrameWord { disp: -0x1C }, FuncletArg::Imm(0x10)],
                target: FuncletTarget::Rva(body),
                ends: CallEnd::Return { popped: 1 },
            })
        );
    }

    /// A call with its arguments from constants, the frame and globals, and a tail jump
    /// with `this` a constant, each as VectRE's groups have them; and what is not one.
    #[test]
    fn a_call_with_arguments_says_them_and_nothing_more_is() {
        let mut c = Code::new();
        let body = 0x1F00;
        c.put(body, &[0xC3]);
        let global = 0x1000_3010u32;
        let outside = FuncletTarget::Outside(u64::from(OUTSIDE));
        let to = FuncletTarget::Rva(body);

        // push 1234h; call body; pop ecx; ret.
        let constant = 0x1000;
        let end = c.put(constant, &[0x68, 0x34, 0x12, 0, 0]);
        let end = c.rel(end, 0xE8, body);
        c.put(end, &[0x59, 0xC3]);
        // mov ecx, 10003010h; jmp outside.
        let global_this = 0x1020;
        let end = c.put(global_this, &[0xB9]);
        let end = c.put(end, &global.to_le_bytes());
        c.rel_out(end, 0xE9, OUTSIDE);
        // mov ecx, 10003010h; nop; jmp body.
        let global_this_nop = 0x1040;
        let end = c.put(global_this_nop, &[0xB9]);
        let end = c.put(end, &global.to_le_bytes());
        let end = c.put(end, &[0x90]);
        c.rel(end, 0xE9, body);
        // mov eax, [ebp+8]; push eax; mov eax, [ebp-10h]; push eax; call; add esp, 8; ret.
        let two = 0x1060;
        let end = c.put(two, &[0x8B, 0x45, 0x08, 0x50, 0x8B, 0x45, 0xF0, 0x50]);
        let end = c.rel(end, 0xE8, body);
        c.put(end, &[0x83, 0xC4, 0x08, 0xC3]);
        // mov eax, [g]; push eax; push 3; push 0Ch; mov eax, [ebp-10h]; add eax, 4;
        // push eax; call outside; ret (the callee pops).
        let vector = 0x1080;
        let end = c.put(vector, &[0xA1]);
        let end = c.put(end, &global.to_le_bytes());
        let end = c.put(
            end,
            &[
                0x50, 0x6A, 0x03, 0x6A, 0x0C, 0x8B, 0x45, 0xF0, 0x83, 0xC0, 0x04, 0x50,
            ],
        );
        let end = c.rel_out(end, 0xE8, OUTSIDE);
        c.put(end, &[0xC3]);
        // lea eax, [ebp-20h]; push eax; push [ebp-14h]; call; pop ecx; pop ecx; ret.
        let address = 0x10C0;
        let end = c.put(address, &[0x8D, 0x45, 0xE0, 0x50, 0xFF, 0x75, 0xEC]);
        let end = c.rel(end, 0xE8, body);
        c.put(end, &[0x59, 0x59, 0xC3]);
        // jmp body: a bare jump.
        let bare = 0x10E0;
        c.rel(bare, 0xE9, body);

        let call = |this, args: Vec<FuncletArg>, target, ends| UnwindFuncletKind::Call {
            this,
            args,
            target,
            ends,
        };
        let back = |popped| CallEnd::Return { popped };
        let word = |disp| FuncletArg::FrameWord { disp };
        let known = [
            (
                constant,
                call(None, vec![FuncletArg::Imm(0x1234)], to, back(1)),
            ),
            (
                global_this,
                call(
                    Some(FuncletThis::Imm(global)),
                    vec![],
                    outside,
                    CallEnd::TailJump,
                ),
            ),
            (
                global_this_nop,
                call(
                    Some(FuncletThis::Imm(global)),
                    vec![],
                    to,
                    CallEnd::TailJump,
                ),
            ),
            (two, call(None, vec![word(-0x10), word(8)], to, back(2))),
            (
                vector,
                call(
                    None,
                    vec![
                        FuncletArg::FrameWordPlus {
                            disp: -0x10,
                            offset: 4,
                        },
                        FuncletArg::Imm(0x0C),
                        FuncletArg::Imm(3),
                        FuncletArg::GlobalWord(u64::from(global)),
                    ],
                    outside,
                    back(0),
                ),
            ),
            (
                address,
                call(
                    None,
                    vec![word(-0x14), FuncletArg::FrameAddress { disp: -0x20 }],
                    to,
                    back(2),
                ),
            ),
            (bare, call(None, vec![], to, CallEnd::TailJump)),
        ];
        for (rva, expected) in &known {
            assert_eq!(of(&c, *rva).as_ref(), Some(expected), "{rva:#x}");
        }

        let broken: [(&str, u32, &[u8]); 7] = [
            ("an argument before a jump", bare, &[0x6A, 0x01, 0xE9]),
            ("a register nothing set pushed", two + 3, &[0x51]),
            ("a read through a register", two, &[0x8B, 0x40, 0x08]),
            ("esp set", two, &[0x8B, 0x65, 0x08]),
            ("ret 4", constant + 0x0B, &[0xC2, 0x04, 0x00]),
            (
                "an add to a global word",
                vector + 0x0A,
                &[0x90, 0x90, 0x90],
            ),
            ("a cleanup of three bytes", two + 0x0D + 2, &[0x03]),
        ];
        for (what, rva, bytes) in broken {
            let mut c2 = Code(c.0.clone());
            c2.put(rva, bytes);
            let start = known
                .iter()
                .map(|(start, _)| *start)
                .filter(|&start| start <= rva)
                .max()
                .unwrap();
            assert_eq!(of(&c2, start), None, "{what}");
        }
    }
}
