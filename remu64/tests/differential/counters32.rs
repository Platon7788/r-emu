//! `LOOP`, `LOOPE`, `LOOPNE`, `JECXZ` and `JCXZ`: the counter is ECX here.
//!
//! # What actually differs between the modes, and what does not
//!
//! A bare `E2` is `Loop_rel8_32_ECX` read as 32-bit code and `Loop_rel8_64_RCX`
//! read as 64-bit code, and a bare `E3` is `Jecxz_rel8_32` against `Jrcxz_rel8`
//! — different `Code` variants reaching a different width in remu64's
//! `loop_counter_width` and a different argument to `execute_jcxz`. All eight
//! `CODE32` rows execute today and none has ever been compared against silicon
//! in this mode.
//!
//! But **ECX and RCX cannot be told apart here, and that is architecture rather
//! than a gap in the roster**. A Mode32 input is narrowed to 32 bits before
//! either engine sees it (`oracle::narrow_to_mode32`), and the comparison is 32
//! bits wide (`Case::gpr_mask_for`), because in 32-bit mode there is nothing
//! above bit 31 to compare. So an implementation that decremented the full RCX
//! would produce the same low 32 bits from the same low 32 bits, and this
//! oracle would be right to say it agreed. That was measured and not reasoned
//! about: taking `Loop_rel8_32_ECX` out of `loop_counter_width`'s four-byte arm
//! so it falls through to the eight-byte default — which *is* "reads RCX where
//! it must read ECX" — leaves these cases green, and should.
//!
//! The distinction that *is* observable is **ECX against CX**, and it is the
//! one a real mistake reaches: the `67`-prefixed forms select CX in this mode,
//! `Loop_rel8_32_CX` and `Jcxz_rel8_32` have no 64-bit counterpart at all, and
//! the two widths are one table row apart in `loop_counter_width`.
//!
//! # Why the counter is shaped
//!
//! ECX and CX give the same answer for every value except one shape: a counter
//! whose low 16 bits are zero while the register is not. `gen_state` produces
//! that about twice in a hundred draws — almost entirely from the single edge
//! value `0x8000_0000` — so a default-length run could easily see it never
//! happen, and a case that never saw it compared the two widths only where they
//! agree.
//!
//! So each sequence begins by masking the drawn counter down to
//! [`COUNTER_SHAPE`], bit 16 and bit 0:
//!
//! ```text
//!     and ecx, 0x00010001     ; -> one of 0, 1, 0x10000, 0x10001
//!     cmp eax, ebx            ; LOOPE/LOOPNE only: a ZF that is not the AND's
//!     <loop or jcxz> taken
//!     mov edi, NOT_TAKEN
//!     jmp end
//! taken:
//!     mov edi, TAKEN
//! end:
//! ```
//!
//! The counter is still *drawn* — the mask keeps two bits of the draw rather
//! than replacing them — and [`Mode32Reach::Counter`] requires all four shapes
//! to have been reached, so a run that missed one fails instead of passing
//! quietly. The four are what the two width mistakes turn on:
//!
//! | shaped ECX | correct (ECX/CX) | a wrong width gives |
//! |---|---|---|
//! | `0x10000` | `LOOP` leaves `0xFFFF` / `0x1FFFF` | the other value — caught in ECX |
//! | `0x10001` | `LOOP` taken / not taken | the other side — caught in EDI |
//! | `1` | falls through | agrees |
//! | `0` | wraps | caught in ECX |
//!
//! `loop 0x10000` and `jecxz 0x10000` are therefore the named cases whose
//! counter has bits above 16 set: the first separates the widths in the
//! register, the second in the branch.
//!
//! EDI is the witness, and no instruction in these sequences names it for
//! anything else, so its final value is which way the branch went. It is not
//! declared `Case::branch`, because that field means "the witness is
//! `WITNESS_REG`" and `WITNESS_REG` is R15 — a register this mode does not
//! have. A disagreement therefore reads as an EDI divergence rather than as the
//! harness's "branch: hardware=taken remu64=not-taken" line, which is a
//! cosmetic loss and not a coverage one.
//!
//! # Not here
//!
//! - **The 16-bit-address forms of these in 64-bit mode** (`67 E2` there is
//!   `Loop_rel8_64_ECX`). That is a 64-bit case, and this file is about the
//!   mode.
//! - **`LOOP` with a displacement that goes backwards**, which is what real
//!   code does. The harness stops remu64 at one byte past the blob and compares
//!   against the hardware's single pass through the excursion; a backward
//!   branch would run the sequence again in one engine and not the other. The
//!   *decision* is what differs between the modes, and one pass tests it.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions};

use crate::mode32::host_supports_mode32;
use crate::stack32::verify_codes32;
use crate::{BRANCH_NOT_TAKEN, BRANCH_TAKEN, COUNTER_SHAPE, Case, Harness, Mode32Reach, asm32};

/// Index of ECX in a generated state — the register every case here counts in.
const ECX: usize = 1;

/// Assemble the sequence in the module header around one counter instruction.
///
/// `prefix67` is emitted as a raw byte before the instruction rather than
/// encoded, because `code_asm` has no width-selecting spelling of `LOOP`: it
/// offers `loop_`, and at bitness 32 that is the ECX form. Inserting the byte
/// through `db` is safe for the displacement — every byte at or after the
/// insertion point moves together, the branch target included, so the `rel8`
/// the assembler computes is unchanged — and [`verify_counter32`] checks the
/// resulting encoding and its target rather than trusting that.
fn sequence(
    prefix67: bool,
    cmp_first: bool,
    branch: impl FnOnce(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>,
) -> Vec<u8> {
    asm32(|a| {
        let mut taken = a.create_label();
        let mut end = a.create_label();

        a.and(ecx, COUNTER_SHAPE as i32)?;
        if cmp_first {
            a.cmp(eax, ebx)?;
        }
        if prefix67 {
            a.db(&[0x67])?;
        }
        branch(a, taken)?;
        a.mov(edi, BRANCH_NOT_TAKEN as u32)?;
        a.jmp(end)?;
        a.set_label(&mut taken)?;
        a.mov(edi, BRANCH_TAKEN as u32)?;
        a.set_label(&mut end)?;
        a.zero_bytes()
    })
}

/// Pin what the blob is: the counter instruction's exact encoding, and that its
/// displacement really names the taken arm.
///
/// The encoding check is the one that matters and the reason `bcd::verify32`'s
/// mnemonic test is not enough here — `Loop_rel8_32_ECX` and `Loop_rel8_32_CX`
/// are the same mnemonic over the same nominal operand, differing only in the
/// register width, which is the entire content of these cases. The target check
/// is the second: a displacement off by one would land mid-instruction, and
/// both engines would run the same wrong bytes and could agree about them.
fn verify_counter32(bytes: &[u8], name: &str, counter: Code, cmp_first: bool) {
    let mut expected = vec![Code::And_rm32_imm32];
    if cmp_first {
        expected.push(Code::Cmp_rm32_r32);
    }
    expected.extend([
        counter,
        Code::Mov_r32_imm32,
        Code::Jmp_rel8_32,
        Code::Mov_r32_imm32,
    ]);
    verify_codes32(bytes, name, &expected);

    let mut decoder = Decoder::with_ip(32, bytes, 0, DecoderOptions::NONE);
    let mut starts = Vec::new();
    let mut insns = Vec::new();
    while decoder.can_decode() {
        starts.push(decoder.ip());
        insns.push(decoder.decode());
    }
    let counter_at = if cmp_first { 2 } else { 1 };
    assert_eq!(
        insns[counter_at].near_branch_target(),
        starts[insns.len() - 1],
        "{name}: the counter instruction does not branch to the taken arm"
    );
}

/// One case: assemble, pin, and declare the input shapes its draws must reach.
///
/// `reads_zf` decides three things at once, and deliberately: whether the
/// sequence carries the `cmp` that installs a ZF the `AND` did not, whether
/// [`verify_counter32`] expects that `cmp` in the encoding, and whether the
/// coverage check requires both settings of it. They are one decision — this
/// instruction folds a flag in, or it does not — and splitting them into three
/// arguments would let a case emit the `cmp` and then not require it, which is
/// a case with an instruction in it that nothing tests.
fn counter(
    name: &str,
    code: Code,
    prefix67: bool,
    reads_zf: bool,
    branch: impl FnOnce(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>,
) -> Case {
    let bytes = sequence(prefix67, reads_zf, branch);
    verify_counter32(&bytes, name, code, reads_zf);
    Case::mode32(name, bytes).reaching(Mode32Reach::Counter { reg: ECX, reads_zf })
}

/// `LOOP`, `LOOPE`, `LOOPNE` — at both counter widths this mode can select.
#[test]
fn the_loop_family_counts_in_ecx() {
    if !host_supports_mode32() {
        return;
    }

    let cases = vec![
        counter("loop", Code::Loop_rel8_32_ECX, false, false, |a, l| {
            a.loop_(l)
        }),
        counter(
            "loop (67, cx)",
            Code::Loop_rel8_32_CX,
            true,
            false,
            |a, l| a.loop_(l),
        ),
        counter("loope", Code::Loope_rel8_32_ECX, false, true, |a, l| {
            a.loope(l)
        }),
        counter(
            "loope (67, cx)",
            Code::Loope_rel8_32_CX,
            true,
            true,
            |a, l| a.loope(l),
        ),
        counter("loopne", Code::Loopne_rel8_32_ECX, false, true, |a, l| {
            a.loopne(l)
        }),
        counter(
            "loopne (67, cx)",
            Code::Loopne_rel8_32_CX,
            true,
            true,
            |a, l| a.loopne(l),
        ),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `JECXZ` and `JCXZ`: the same register question with no decrement in front of
/// it, so the whole answer is the branch.
///
/// Neither reads a flag, which is why these two carry no `cmp` and declare
/// `reads_zf` false — a coverage requirement an instruction cannot fail is one
/// that stops being read.
#[test]
fn the_jcxz_family_tests_ecx() {
    if !host_supports_mode32() {
        return;
    }

    let cases = vec![
        counter("jecxz", Code::Jecxz_rel8_32, false, false, |a, l| {
            a.jecxz(l)
        }),
        counter("jcxz (67)", Code::Jcxz_rel8_32, true, false, |a, l| {
            a.jecxz(l)
        }),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}
