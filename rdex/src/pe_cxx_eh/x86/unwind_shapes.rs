//! The shapes an x86 unwind funclet's code is recognised by ([`UnwindFuncletKind`]).
//!
//! Each matcher reads the funclet from its first byte and answers only when every
//! instruction it reads is the shape's, so a funclet that does anything more is
//! [`UnwindFuncletKind::Body`]. A call or jump target is followed through `jmp rel32`
//! hops while it lies in the image; one that lies outside is answered as its address
//! ([`FuncletTarget::Outside`]), which in a dump is another module's code.

use iced_x86::{Code, Instruction, OpKind, Register};

use super::{FrameThis, FuncletTarget, HOPS, UnwindFuncletKind, decode};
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
        let broken: [(&str, u32, &[u8]); 10] = [
            ("two no-ops", lea_in + 3, &[0x90, 0x90]),
            ("ecx from esp", lea_in, &[0x8D, 0x4C, 0x24]),
            ("a jmp rel8", lea_in + 4, &[0xEB]),
            ("one argument popped of two", sized + 0x0B + 2, &[0x04]),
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
    }
}
