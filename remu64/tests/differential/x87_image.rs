//! An x87 image into and out of a case, so an MMX instruction can be a case's
//! whole blob.
//!
//! # Why
//!
//! The stub transfers GPRs, vectors, RFLAGS and MXCSR and no x87 state at all:
//! its prologue issues `FNINIT` and nothing reads the FPU back. So every MMX
//! case in `mmx.rs` is a sequence that builds its `MM` operands from `XMM`
//! first and reads the answer back through `XMM` and `FNSTENV`, and a sequence
//! is never a case's own subject. The census's twin rule declines to compose
//! with that (`twin-scaffolding-only`), which left the `CODE32` MMX rows with
//! no check at all.
//!
//! # How
//!
//! A case built with [`crate::Case::x87_image`] is run by both engines as
//!
//! ```text
//! FRSTOR [rsp + X87_IMAGE_IN]; <the case's bytes>; FNSAVE [rsp + X87_IMAGE_OUT]
//! ```
//!
//! with the input image drawn into the scratch page both engines are handed,
//! and the output image compared byte for byte with the rest of that page.
//! `FRSTOR` and `FNSAVE` load and store the registers raw — never `MOVQ mm`,
//! which would make the x87-to-MMX transition itself and hide the subject's.
//! The census records only the case's own bytes, so the instruction is the
//! case's subject; the wrapper is state transfer, the role the stub's register
//! loads play, and it runs on the host and in remu64 alike, so a remu64
//! `FRSTOR`/`FNSAVE` that disagreed with the host would show as a divergence
//! rather than hide one.
//!
//! The image's TOP, tags, condition codes and register contents are drawn, so
//! the transition (TOP to 0, every register in use, tags from the contents) is
//! visible in the output on almost every draw. What no comparison can hold is
//! erased after the store: the instruction and data pointers (each engine's
//! own addresses) and the reserved upper halves of the three state words (this
//! host writes ones, remu64 zeros, and the SDM reserves them).

use iced_x86::code_asm::*;

use crate::oracle::{STACK_LO, STACK_OFF};
use crate::state::Rng;

/// The 108-byte `FRSTOR` image, as an offset from the entry RSP: the lowest
/// bytes of the scratch page, below every other slot.
pub const X87_IMAGE_IN: i32 = -0x800;
/// The 108-byte `FNSAVE` image.
pub const X87_IMAGE_OUT: i32 = -0x780;
/// Its length in the 32-bit format both instructions use without REX.W.
const IMAGE_LEN: usize = 108;

/// The bytes both engines run for a case's `insn`.
pub fn wrap(insn: &[u8]) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    a.frstor(ptr(rsp + X87_IMAGE_IN)).expect("frstor");
    a.db(insn).expect("the case's bytes");
    a.fnsave(ptr(rsp + X87_IMAGE_OUT)).expect("fnsave");
    crate::x87::erase_env_and_fip(&mut a, X87_IMAGE_OUT, true).expect("erase");
    a.assemble(0).expect("assemble the x87 image wrapper")
}

/// Where the case's own bytes start inside [`wrap`]'s output.
pub fn prefix_len() -> usize {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    a.frstor(ptr(rsp + X87_IMAGE_IN)).expect("frstor");
    a.assemble(0).expect("assemble").len()
}

/// One drawn 64-bit `MM` value: an edge or a small count half the time.
fn mm_value(rng: &mut Rng) -> u64 {
    match rng.next_u64() % 8 {
        0 => 0,
        1 => u64::MAX,
        2 => 0x8000_0000_0000_0000,
        3 => 0x7FFF_7FFF_7FFF_7FFF,
        // A shift count inside every lane width, so `psll mm,mm` and its
        // kin compute rather than answer zero or all sign.
        4 => rng.next_u64() % 64,
        _ => rng.next_u64(),
    }
}

/// Draw an input image and plant it in `stack` (the scratch page, `STACK_LO`
/// at index 0). Returns the drawn TOP and the abridged tag word (a bit set
/// for each physical register in use), which is the state a faulting
/// instruction must leave as it found it.
///
/// `pending`: the image unmasks the invalid-operation exception and holds it
/// flagged (IE, with ES and B as the hardware would have set them), so the
/// next waiting instruction takes #MF. Every other exception flag is clear,
/// so the one pending is the one the host's exception code names.
pub fn plant(stack: &mut [u8], rng: &mut Rng, pending: bool) -> (u8, u8) {
    let mut image = [0u8; IMAGE_LEN];
    let top = (rng.next_u64() % 8) as u8;
    // Every exception masked, so nothing the image holds can be pending;
    // or IM clear, for a pending one.
    let control: u16 = if pending { 0x037E } else { 0x037F };
    image[0..2].copy_from_slice(&control.to_le_bytes());
    // TOP, the condition codes and the sticky flags; never ES or B, whose
    // meaning depends on the rest, unless an exception is to be pending.
    let drawn = rng.next_u64() as u16;
    let status = (u16::from(top) << 11)
        | if pending {
            (drawn & 0x4700) | 0x8081
        } else {
            drawn & 0x473F
        };
    image[4..6].copy_from_slice(&status.to_le_bytes());
    // Each physical register in use (00) or empty (11), drawn.
    let empty = rng.next_u64() as u16;
    let tag_word = (0..8).fold(0u16, |w, i| {
        if empty >> i & 1 == 1 {
            w | 3 << (2 * i)
        } else {
            w
        }
    });
    image[8..10].copy_from_slice(&tag_word.to_le_bytes());
    // ST(i) is physical register (TOP + i) & 7, and MMi is physical register
    // i's significand, so the image is filled by physical number.
    for physical in 0..8u8 {
        let st = usize::from(physical.wrapping_sub(top) & 7);
        let at = 28 + st * 10;
        let exponent: u16 = match rng.next_u64() % 4 {
            0 => 0x0000,
            1 => rng.next_u64() as u16,
            _ => 0xFFFF,
        };
        image[at..at + 8].copy_from_slice(&mm_value(rng).to_le_bytes());
        image[at + 8..at + 10].copy_from_slice(&exponent.to_le_bytes());
    }
    let start = (STACK_OFF as i32 + X87_IMAGE_IN) as usize - STACK_LO;
    stack[start..start + IMAGE_LEN].copy_from_slice(&image);
    (top, !empty as u8)
}

#[test]
fn the_two_images_fit_the_scratch_page_and_miss_every_other_slot() {
    let lowest = STACK_LO as i32 - STACK_OFF as i32;
    assert!(X87_IMAGE_IN >= lowest);
    assert!(X87_IMAGE_IN + IMAGE_LEN as i32 <= X87_IMAGE_OUT);
    assert!(X87_IMAGE_OUT + IMAGE_LEN as i32 <= crate::X87_SRC_A);
}

#[test]
fn the_wrapper_holds_the_case_bytes_whole() {
    let insn = [0x0f, 0xfc, 0xc1]; // paddb mm0, mm1
    let wrapped = wrap(&insn);
    let at = prefix_len();
    assert_eq!(&wrapped[at..at + insn.len()], &insn);
}
