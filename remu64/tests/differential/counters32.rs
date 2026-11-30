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

    let insns: Vec<_> = Decoder::with_ip(32, bytes, 0, DecoderOptions::NONE)
        .into_iter()
        .collect();
    // An opcode match alone allows a different count, equal arm markers, or a
    // fallthrough path that also executes the taken MOV. Two engines could
    // agree on any such sequence without distinguishing the counter widths.
    let mask = &insns[0];
    assert_eq!(
        mask.op0_register(),
        iced_x86::Register::ECX,
        "{name}: mask register"
    );
    assert_eq!(mask.immediate32(), COUNTER_SHAPE, "{name}: mask immediate");
    if cmp_first {
        let cmp = &insns[1];
        assert_eq!(
            (cmp.op0_register(), cmp.op1_register()),
            (iced_x86::Register::EAX, iced_x86::Register::EBX),
            "{name}: comparison operands",
        );
    }
    let at = 1 + usize::from(cmp_first);
    let (fall, skip, taken) = (&insns[at + 1], &insns[at + 2], &insns[at + 3]);
    for (marker, value) in [(fall, BRANCH_NOT_TAKEN), (taken, BRANCH_TAKEN)] {
        assert_eq!(
            marker.op0_register(),
            iced_x86::Register::EDI,
            "{name}: marker register"
        );
        assert_eq!(u64::from(marker.immediate32()), value, "{name}: arm marker");
    }
    assert_ne!(
        fall.immediate32(),
        taken.immediate32(),
        "{name}: indistinguishable arms"
    );
    assert_eq!(
        insns[at].near_branch_target(),
        taken.ip(),
        "{name}: counter target"
    );
    assert_eq!(
        skip.near_branch_target(),
        taken.next_ip(),
        "{name}: fallthrough must skip the taken arm"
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

/// An opcode roster by itself does not prove which register supplied the
/// count, or that the two control-flow paths leave distinct markers.
#[test]
fn the_counter_fixture_distinguishes_both_paths() {
    let mut escaped = Vec::new();
    for prefix in [false, true] {
        for cmp in [false, true] {
            // LOOP(E) and JCXZ share the prefix and the marker scaffold.
            let (code, bytes) = if cmp {
                (
                    if prefix {
                        Code::Loope_rel8_32_CX
                    } else {
                        Code::Loope_rel8_32_ECX
                    },
                    sequence(prefix, true, |a, l| a.loope(l)),
                )
            } else {
                (
                    if prefix {
                        Code::Jcxz_rel8_32
                    } else {
                        Code::Jecxz_rel8_32
                    },
                    sequence(prefix, false, |a, l| a.jecxz(l)),
                )
            };
            verify_counter32(&bytes, "unchanged fixture", code, cmp);
            let starts: Vec<_> = Decoder::with_ip(32, &bytes, 0, DecoderOptions::NONE)
                .into_iter()
                .map(|ins| ins.ip() as usize)
                .collect();
            let at = 1 + usize::from(cmp);
            let mut changes = vec![
                ("mask register", starts[0] + 1, 0xe0), // AND EAX instead of ECX
                ("mask immediate", starts[0] + 2, 0x02),
                ("counter target", starts[at + 1] - 1, 0),
                ("fallthrough register", starts[at + 1], 0xbe), // MOV ESI
                ("fallthrough marker", starts[at + 1] + 1, BRANCH_TAKEN as u8),
                ("skip target", starts[at + 2] + 1, 0), // runs the taken MOV too
                ("taken register", starts[at + 3], 0xbe),
                ("taken marker", starts[at + 3] + 1, BRANCH_NOT_TAKEN as u8),
            ];
            if cmp {
                changes.push(("comparison operands", starts[1] + 1, 0xc0)); // CMP EAX,EAX
            }
            for (label, index, replacement) in changes {
                let mut broken = bytes.clone();
                assert_ne!(broken[index], replacement, "{label} is not a mutation");
                broken[index] = replacement;
                if std::panic::catch_unwind(|| verify_counter32(&broken, label, code, cmp)).is_ok()
                {
                    escaped.push((prefix, cmp, label));
                }
            }
        }
    }
    assert!(
        escaped.is_empty(),
        "accepted invalid counter fixtures: {escaped:?}"
    );
}
