//! The `CODE32` rows that have **no `CODE64` twin at all**, and can therefore
//! only ever be closed by a case that runs in 32-bit mode.
//!
//! # Why this file exists, and why it is not larger
//!
//! X9's twin rule (`mode_probe.rs`) reaches a `CODE32` row by composing its
//! `CODE64` twin's hardware comparison with a measurement that remu64 executes
//! the encoding the same way in both modes. A row with **no `CODE64` `Executes`
//! row of the same `Code`** has nothing to compose with — there is no twin to
//! find — so the rule cannot reach it however the rule is written. The census
//! generates that set rather than anybody listing it; on this tree it is 110
//! rows, and this file is where the writable part of it gets written.
//!
//! What is here, by category:
//!
//! * **The sixteen conditional branches at both 32-bit widths** — 32 rows, the
//!   largest block. `Ja_rel8_32` and `Ja_rel32_32` have no 64-bit counterpart
//!   because 64-bit mode's `Jcc rel8`/`rel32` are `Ja_rel8_64`/`Ja_rel32_64`,
//!   a different `Code` reaching a different branch-target width.
//! * **The eight group-1 `82` aliases** — `82 /r ib` is a second encoding of
//!   `80 /r ib` that exists only outside 64-bit mode, where the opcode is
//!   invalid. Eight rows, one per group-1 operation.
//! * **`INC r16` and `DEC r16`** — the one-byte `40+r`/`48+r` forms, which
//!   64-bit mode reads as REX prefixes. `decode.rs`'s
//!   `inc_and_dec_are_not_rex_prefixes` is the precedent and covers the 32-bit
//!   register forms; these are their `66`-prefixed siblings.
//! * **`PUSH r/m32` and `POP r/m32`** — `stack32.rs` names both on its "not
//!   covered" list, on the argument that they reach the same two helpers
//!   through the ordinary operand path. That argument is about *semantics* and
//!   it is right; the census counts *encodings*, and these two are encodings
//!   with nothing behind them, so they are here.
//! * **The near transfers that survive the mode** — `CALL rel32`, `CALL r/m32`,
//!   `JMP rel32`, `JMP r/m32`, `RET` and `RET imm16` at 32-bit operand size.
//! * **`ARPL r/m16, r16`** — the `66`-prefixed second encoding of the
//!   instruction `decode.rs` already covers. That file leaves it out because it
//!   is not a second *decode divergence*, which is what that file is about;
//!   this one is about encodings with no case behind them, and it is one.
//!
//! # What is deliberately **not** here, and why each cannot be written
//!
//! * **Every near branch at 16-bit operand size** — the `_rel16`, `_rel8_16`
//!   and `_rm16` forms of `Jcc`, `JMP`, `CALL`, `RET`, `LOOP`, `JCXZ` and
//!   `JECXZ`, 47 rows in all. The SDM is explicit: a near branch taken with a
//!   16-bit operand size **clears the upper two bytes of EIP**. The excursion's
//!   code page is placed by `VirtualAlloc`, which never hands out an address
//!   below 64 KiB, so every one of those branches leaves the code page for an
//!   address nothing is mapped at — and a fault inside the stub takes the test
//!   process down rather than failing a case. They are not hard to write; they
//!   are impossible to *survive*, and moving the code page is not something a
//!   test can do.
//! * **`PUSH CS`/`DS`/`ES`/`SS` at both widths**, 10 rows. These read a segment
//!   register, and the Mode32 side of `remu::run_mode32` deliberately seeds
//!   none: the excursion runs under selectors it installs itself, so handing
//!   remu64 this *thread's* would be giving the two engines different inputs
//!   rather than the same one. `final_forms.rs`'s `the_segment_reads` covers
//!   the 64-bit direction by seeding what `oracle::host_selectors` reads; the
//!   32-bit direction needs the excursion's own selectors threaded into the
//!   Mode32 state transfer, which is a change to the harness rather than a
//!   case.
//! * **`SGDT`/`SIDT m16&32`**, 2 rows. Their 64-bit siblings are exempt in
//!   `oracle.rs` because the host stores a live kernel descriptor-table base
//!   that moves between boots and threads against remu64's zeroed `gdtr`. The
//!   same fact holds here and the same argument applies; they are left in the
//!   gap list rather than swept into that exemption, because widening an
//!   exemption is a decision and this wave has not taken it.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions};

use crate::mode32::host_supports_mode32;
use crate::stack32::verify_codes32;
use crate::state::{RAX_INDEX, RBX_INDEX};
use crate::{
    AF, BRANCH_NOT_TAKEN, BRANCH_TAKEN, CF, Case, Harness, Mode32Reach, OF, PF, SF, ZF, asm32,
};

/// Every flag the harness compares. `ARPL` writes `ZF` and the SDM's flag line
/// stops there — which, by the manual's own convention, means the other five
/// are **unaffected** rather than undefined, so they belong in the comparison
/// as a preservation check rather than out of it.
const ALL: u64 = CF | PF | AF | ZF | SF | OF;

/// The sixteen `tttn` condition encodings, in opcode order, with the two `Code`
/// variants each one has at 32-bit operand size.
///
/// In opcode order rather than alphabetical because the order *is* the
/// encoding: `0x70 | cc` is the short form and `0x0F, 0x80 | cc` the near one,
/// so a row out of place produces the wrong instruction and
/// [`verify_branch32`] says so.
const CONDITIONS: [(&str, Code, Code); 16] = [
    ("jo", Code::Jo_rel8_32, Code::Jo_rel32_32),
    ("jno", Code::Jno_rel8_32, Code::Jno_rel32_32),
    ("jb", Code::Jb_rel8_32, Code::Jb_rel32_32),
    ("jae", Code::Jae_rel8_32, Code::Jae_rel32_32),
    ("je", Code::Je_rel8_32, Code::Je_rel32_32),
    ("jne", Code::Jne_rel8_32, Code::Jne_rel32_32),
    ("jbe", Code::Jbe_rel8_32, Code::Jbe_rel32_32),
    ("ja", Code::Ja_rel8_32, Code::Ja_rel32_32),
    ("js", Code::Js_rel8_32, Code::Js_rel32_32),
    ("jns", Code::Jns_rel8_32, Code::Jns_rel32_32),
    ("jp", Code::Jp_rel8_32, Code::Jp_rel32_32),
    ("jnp", Code::Jnp_rel8_32, Code::Jnp_rel32_32),
    ("jl", Code::Jl_rel8_32, Code::Jl_rel32_32),
    ("jge", Code::Jge_rel8_32, Code::Jge_rel32_32),
    ("jle", Code::Jle_rel8_32, Code::Jle_rel32_32),
    ("jg", Code::Jg_rel8_32, Code::Jg_rel32_32),
];

/// The branch sequence, in the shape `counters32.rs` established:
///
/// ```text
///     cmp eax, ebx            ; the drawn flags every condition reads
///     j<cc> taken
///     mov edi, NOT_TAKEN
///     jmp end
/// taken:
///     mov edi, TAKEN
/// end:
/// ```
///
/// EDI is the witness and nothing else in the blob names it, so its final value
/// is which way the branch went. It is not `Case::branch`, for the reason
/// `counters32.rs` gives: that flag means the witness is `WITNESS_REG`, which
/// is R15, a register this mode does not have.
///
/// **Both branch instructions are written as raw bytes rather than assembled.**
/// `code_asm` has no spelling that selects the near form — it emits the
/// shortest encoding that reaches the label, which is the `rel8` one for a
/// sequence this size — and the only way to make it choose `rel32` is to pad
/// the not-taken arm past 127 bytes, which puts a hundred `NOP`s inside every
/// draw of every case. Writing both by hand also makes the two widths one line
/// apart, which is what they are. The displacements are fixed because the
/// sequence around them is: [`verify_branch32`] re-decodes the result and
/// checks the branch target is the taken arm rather than trusting the
/// arithmetic here.
fn branch_sequence(cc: u8, near: bool) -> Vec<u8> {
    asm32(|a| {
        let mut end = a.create_label();
        a.cmp(eax, ebx)?;
        if near {
            // 0F 8x rel32: six bytes, so the taken arm is seven past the end
            // of it (five for `mov edi, imm32`, two for the `jmp`).
            a.db(&[0x0f, 0x80 | cc, 0x07, 0x00, 0x00, 0x00])?;
        } else {
            a.db(&[0x70 | cc, 0x07])?;
        }
        a.mov(edi, BRANCH_NOT_TAKEN as u32)?;
        a.jmp(end)?;
        a.mov(edi, BRANCH_TAKEN as u32)?;
        a.set_label(&mut end)?;
        a.zero_bytes()
    })
}

/// Pin the encodings, and pin that the branch really names the taken arm.
///
/// The second check is the one hand-written displacements need: a byte out and
/// the branch lands mid-instruction, where **both engines run the same wrong
/// bytes and can agree about them** — a case that tests nothing while passing.
fn verify_branch32(bytes: &[u8], name: &str, branch: Code) {
    verify_codes32(
        bytes,
        name,
        &[
            Code::Cmp_rm32_r32,
            branch,
            Code::Mov_r32_imm32,
            Code::Jmp_rel8_32,
            Code::Mov_r32_imm32,
        ],
    );

    let mut decoder = Decoder::with_ip(32, bytes, 0, DecoderOptions::NONE);
    let mut starts = Vec::new();
    let mut insns = Vec::new();
    while decoder.can_decode() {
        starts.push(decoder.ip());
        insns.push(decoder.decode());
    }
    assert_eq!(
        insns[1].near_branch_target(),
        starts[4],
        "{name}: the conditional branch does not land on the taken arm"
    );
    assert_eq!(
        insns[3].near_branch_target(),
        bytes.len() as u64,
        "{name}: the not-taken arm's jump does not land past the end of the blob"
    );
}

/// The sixteen conditions at both 32-bit widths — 32 `CODE32` rows with no
/// 64-bit twin, and the largest single block of the no-twin residue.
///
/// Each case declares [`Mode32Reach::Condition`], so a run whose draws only
/// ever took the branch one way **fails** rather than passing on half a test.
/// That is not a theoretical worry for `JO`, whose condition a random 32-bit
/// `CMP` reaches about a quarter of the time, but it is the difference between
/// measuring the requirement and arguing it.
#[test]
fn the_conditional_branches() {
    if !host_supports_mode32() {
        return;
    }

    let mut cases = Vec::new();
    for (cc, (mnemonic, short, near)) in CONDITIONS.into_iter().enumerate() {
        for (width, code) in [("rel8", short), ("rel32", near)] {
            let name = format!("mode32 {mnemonic} {width}");
            let bytes = branch_sequence(cc as u8, width == "rel32");
            verify_branch32(&bytes, &name, code);
            cases.push(Case::mode32(name, bytes).reaching(Mode32Reach::Condition {
                cc: cc as u8,
                left: RAX_INDEX,
                right: RBX_INDEX,
            }));
        }
    }

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The eight group-1 operations, in ModRM `reg`-field order — which is the
/// order the opcode map puts them in, so the index is the encoding.
const GROUP1: [(&str, Code); 8] = [
    ("add", Code::Add_rm8_imm8_82),
    ("or", Code::Or_rm8_imm8_82),
    ("adc", Code::Adc_rm8_imm8_82),
    ("sbb", Code::Sbb_rm8_imm8_82),
    ("and", Code::And_rm8_imm8_82),
    ("sub", Code::Sub_rm8_imm8_82),
    ("xor", Code::Xor_rm8_imm8_82),
    ("cmp", Code::Cmp_rm8_imm8_82),
];

/// `82 /r ib`: the group-1 byte-immediate alias that exists in every mode but
/// 64-bit, where the opcode is invalid.
///
/// Eight rows, and they are worth their own test rather than a footnote on the
/// `80` forms, because the whole content of the encoding is *which opcode byte*
/// selects the group: a decoder that folded `82` onto `80` would be right about
/// the semantics and wrong about the surface, and only a case that hands the
/// silicon a `82` can tell.
///
/// Written as raw bytes because no assembler emits `82` — iced's encoder
/// produces the documented `80` form for the same mnemonic, which would make
/// every case here a duplicate of a covered row.
#[test]
fn the_group1_imm8_aliases() {
    if !host_supports_mode32() {
        return;
    }

    let mut cases = Vec::new();
    for (op, (mnemonic, code)) in GROUP1.into_iter().enumerate() {
        // mod=11, reg=<operation>, rm=001 — the register form over CL.
        let modrm = 0xc0 | ((op as u8) << 3) | 1;
        let name = format!("mode32 {mnemonic} cl, imm8 (82)");
        let bytes = asm32(|a| a.db(&[0x82, modrm, 0x5a]));
        verify_codes32(&bytes, &name, &[code]);
        cases.push(Case::mode32(name, bytes));
    }

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The eight registers the one-byte `INC`/`DEC` forms name, in opcode order.
const GPR16: [(AsmRegister16, &str); 8] = [
    (ax, "ax"),
    (cx, "cx"),
    (dx, "dx"),
    (bx, "bx"),
    (sp, "sp"),
    (bp, "bp"),
    (si, "si"),
    (di, "di"),
];

/// `INC r16` and `DEC r16` — `66 40+r` and `66 48+r`, whose unprefixed siblings
/// 64-bit mode reads as REX prefixes.
///
/// Every register of both forms, because the row is about the opcode-embedded
/// register field and a sample of it would leave seven eighths of the encoding
/// untested. `SP` is included: the instruction is an ordinary arithmetic write
/// there, and nothing in the blob pushes or pops.
///
/// The flag mask is the default — INC and DEC define SF, ZF, AF, PF and OF and
/// **leave CF alone**, which the harness's full-flag comparison checks for
/// free: an INC routed through the ADD helper writes a CF the SDM says it must
/// not, and the incoming CF is drawn.
#[test]
fn the_sixteen_bit_inc_and_dec() {
    if !host_supports_mode32() {
        return;
    }

    let mut cases = Vec::new();
    for (reg, label) in GPR16 {
        cases.push(one(&format!("mode32 inc {label}"), Code::Inc_r16, |a| {
            a.inc(reg)
        }));
    }
    for (reg, label) in GPR16 {
        cases.push(one(&format!("mode32 dec {label}"), Code::Dec_r16, |a| {
            a.dec(reg)
        }));
    }

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// One single-instruction case: assemble at bitness 32, pin the encoding.
fn one(
    name: &str,
    code: Code,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    let bytes = asm32(f);
    verify_codes32(&bytes, name, &[code]);
    Case::mode32(name, bytes)
}

/// `PUSH r/m32` and `POP r/m32` — the memory forms, which `stack32.rs` names on
/// its "not covered" list and which are `CODE32` rows with nothing behind them.
///
/// The pointer is built by the sequence rather than drawn, because the only
/// register a Mode32 case can rely on pointing anywhere mapped is ESP: every
/// other GPR arrives from `gen_state` holding noise. `lea ebx, [esp+0x40]` puts
/// EBX inside the compared stack window and well clear of the slot the push
/// itself writes, so "wrote the right value in the wrong place" is a memory
/// divergence rather than an accident that cancels out.
#[test]
fn the_stack_memory_forms() {
    if !host_supports_mode32() {
        return;
    }

    let cases = vec![
        sequence(
            "mode32 push dword [ebx]",
            &[Code::Lea_r32_m, Code::Push_rm32],
            |a| {
                a.lea(ebx, dword_ptr(esp + 0x40))?;
                a.push(dword_ptr(ebx))
            },
        ),
        sequence(
            "mode32 pop dword [ebx]",
            &[Code::Lea_r32_m, Code::Pop_rm32],
            |a| {
                a.lea(ebx, dword_ptr(esp + 0x40))?;
                a.pop(dword_ptr(ebx))
            },
        ),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// A short sequence: assemble at bitness 32, pin every encoding in it.
fn sequence(
    name: &str,
    codes: &[Code],
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    let bytes = asm32(f);
    verify_codes32(&bytes, name, codes);
    Case::mode32(name, bytes)
}

/// `CALL rel32`, `CALL r/m32`, `JMP rel32`, `JMP r/m32`, `RET` and `RET imm16`:
/// the near transfers whose 32-bit operand size makes them `Code` variants with
/// no 64-bit twin.
///
/// # Why every indirect transfer here goes through `call $+0; pop eax`
///
/// An indirect `CALL` or `JMP` needs an absolute target, and the two engines do
/// not agree on one: remu64 runs the blob at `remu::CODE_BASE` and the host
/// runs it wherever `VirtualAlloc` put the excursion's code page. A case that
/// loaded a constant address would be handing the two engines different
/// instructions to jump to. So the sequences read their own EIP the way
/// position-independent 32-bit code has always had to — `call` the next
/// instruction and `pop` the pushed return address — and add a fixed offset to
/// it. The register is zeroed before the blob ends, because the value in it is
/// an absolute address and absolute addresses are exactly what the two engines
/// disagree about.
///
/// # Why each sequence scrubs the slot it pushed
///
/// The stack window is compared byte for byte, and a return address left in it
/// is the same absolute address, so `mov dword [esp-4], 0` after each pop or
/// return puts both engines' stacks back to a value they agree on. The scrub is
/// below ESP by four, which is exactly the slot the `call` wrote.
#[test]
fn the_near_transfers() {
    if !host_supports_mode32() {
        return;
    }

    let mut cases = Vec::new();

    // `JMP rel32`, jumping over an arm that would set the wrong witness. A
    // near jump whose displacement was read at the wrong width lands in the
    // middle of the skipped `mov` instead of past it.
    cases.push(sequence(
        "mode32 jmp rel32",
        &[Code::Jmp_rel32_32, Code::Mov_r32_imm32, Code::Mov_r32_imm32],
        |a| {
            a.db(&[0xe9, 0x05, 0x00, 0x00, 0x00])?;
            a.mov(edi, BRANCH_NOT_TAKEN as u32)?;
            a.mov(edi, BRANCH_TAKEN as u32)
        },
    ));

    // `CALL rel32` and `JMP r/m32`.
    cases.push(sequence(
        "mode32 call rel32 then jmp eax",
        &[
            Code::Call_rel32_32,
            Code::Pop_r32,
            Code::Mov_rm32_imm32,
            Code::Add_EAX_imm32,
            Code::Jmp_rm32,
            Code::Xor_rm32_r32,
        ],
        |a| {
            a.db(&[0xe8, 0x00, 0x00, 0x00, 0x00])?; // call $+0   -> pushes 5
            a.pop(eax)?; //                             eax = base + 5
            a.mov(dword_ptr(esp - 4), 0)?; //           scrub the pushed address
            a.add(eax, 16)?; //                         eax = base + 21
            a.db(&[0xff, 0xe0])?; //                    jmp eax  -> the xor below
            a.xor(eax, eax)
        },
    ));

    // `CALL r/m32` and `RET`.
    cases.push(sequence(
        "mode32 call eax then ret",
        &[
            Code::Call_rel32_32,
            Code::Pop_r32,
            Code::Mov_rm32_imm32,
            Code::Add_EAX_imm32,
            Code::Call_rm32,
            Code::Mov_rm32_imm32,
            Code::Xor_rm32_r32,
            Code::Jmp_rel8_32,
            Code::Retnd,
        ],
        |a| {
            let mut end = a.create_label();
            a.db(&[0xe8, 0x00, 0x00, 0x00, 0x00])?; // 0  call $+0
            a.pop(eax)?; //                            5  eax = base + 5
            a.mov(dword_ptr(esp - 4), 0)?; //          6
            a.add(eax, 28)?; //                       14  eax = base + 33, the ret
            a.db(&[0xff, 0xd0])?; //                  19  call eax -> pushes 21
            a.mov(dword_ptr(esp - 4), 0)?; //         21  back from the call
            a.xor(eax, eax)?; //                      29
            a.jmp(end)?; //                           31  over the callee
            a.db(&[0xc3])?; //                        33  ret
            a.set_label(&mut end)?; //                34
            a.zero_bytes()
        },
    ));

    // `RET imm16`, which pops the return address and *then* adds its immediate
    // to ESP. The `sub esp, 4` is what puts the pointer back where the
    // comparison expects it; without it every draw would differ by four and the
    // case would say nothing about the immediate.
    cases.push(sequence(
        "mode32 call eax then ret 4",
        &[
            Code::Call_rel32_32,
            Code::Pop_r32,
            Code::Mov_rm32_imm32,
            Code::Add_EAX_imm32,
            Code::Call_rm32,
            Code::Sub_rm32_imm8,
            Code::Mov_rm32_imm32,
            Code::Xor_rm32_r32,
            Code::Jmp_rel8_32,
            Code::Retnd_imm16,
        ],
        |a| {
            let mut end = a.create_label();
            a.db(&[0xe8, 0x00, 0x00, 0x00, 0x00])?; // 0  call $+0
            a.pop(eax)?; //                            5
            a.mov(dword_ptr(esp - 4), 0)?; //          6
            a.add(eax, 31)?; //                       14  eax = base + 36, the ret 4
            a.db(&[0xff, 0xd0])?; //                  19  call eax -> pushes 21
            a.sub(esp, 4)?; //                        21  undo the ret's immediate
            a.mov(dword_ptr(esp - 4), 0)?; //         24
            a.xor(eax, eax)?; //                      32
            a.jmp(end)?; //                           34  over the callee
            a.db(&[0xc2, 0x04, 0x00])?; //            36  ret 4
            a.set_label(&mut end)?; //                39
            a.zero_bytes()
        },
    ));

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `ARPL r/m16, r16` — the `66`-prefixed encoding of the instruction
/// `decode.rs` covers unprefixed.
///
/// That file leaves this one out on the grounds that it is "a second encoding
/// of the same instruction and not a second decode divergence", which is right
/// about what *that* file is for. The census counts encodings, and this is an
/// encoding with no case behind it and no 64-bit twin — `63` is `MOVSXD` there
/// — so it is one row this file can close for two lines.
///
/// The flag mask and the coverage requirement are `decode.rs`'s, for its
/// reasons: the SDM defines ZF and says nothing about the other five, and a run
/// whose draws never had the destination's RPL below the source's never ran the
/// adjustment at all.
#[test]
fn the_prefixed_arpl() {
    if !host_supports_mode32() {
        return;
    }

    let name = "mode32 arpl cx, dx";
    let bytes = asm32(|a| a.arpl(cx, dx));
    verify_codes32(&bytes, name, &[Code::Arpl_rm16_r16]);
    assert_eq!(
        bytes[0], 0x66,
        "{name}: this row exists because it is the 66-prefixed encoding"
    );

    let mut h = Harness::new();
    h.run_all(vec![
        Case::mode32(name, bytes)
            .defined(ALL)
            .reaching(Mode32Reach::ArplReg { dest: 1, src: 2 }),
    ]);
    h.finish();
}
