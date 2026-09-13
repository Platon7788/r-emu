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
//! * **The six `moffs` forms** — added by task 114, and the one block here
//!   that is *not* a no-twin row. They are the census's `not-the-same-encoding`
//!   class: the `Code` exists at both bitnesses and names a different
//!   instruction at each, because a `moffs` operand is as wide as the mode's
//!   address size. The twin rule runs the `CODE64` case's **own bytes** in
//!   both modes, and those bytes carry an eight-byte address, so there is
//!   nothing to compose and the row can only be reached by running the
//!   four-byte encoding in the mode. They are here rather than in a file of
//!   their own because what they need is this file's machinery — `asm32`,
//!   `verify_codes32` and a harness-supplied data base — and not because the
//!   file's first paragraph covers them; it does not, and this bullet is the
//!   correction.
//!
//! # What is deliberately **not** here, and why each cannot be written
//!
//! * **Every near branch at 16-bit operand size** — the `_rel16`, `_rel8_16`
//!   and `_rm16` forms of `Jcc`, `JMP`, `CALL`, `RET`, `LOOP`, `JCXZ` and
//!   `JECXZ`, 47 rows in all, and still the largest single block of the
//!   residue. The SDM is explicit: a near branch taken with a 16-bit operand
//!   size **clears the upper two bytes of EIP**. The excursion's code page is
//!   placed by `VirtualAlloc`, and the lowest address Windows hands any
//!   user-mode allocation is `0x10000` — so the truncated target, which is
//!   below `0x10000` by construction, is an address **no** process on this
//!   platform can map, not merely one this harness did not. The branch is
//!   taken, the fetch faults, and the fault is inside the compatibility-mode
//!   excursion, where `veh.rs`'s net is not armed — see `oracle.rs`'s
//!   "faults inside the 32-bit excursion" exemption, which names two things
//!   that would have to be written first: a handler that repairs CS as well as
//!   RIP, and room below the faulting ESP for the dispatch
//!   (`DISPATCH_HEADROOM`). Task 114 found a **third**, and it comes first in
//!   the path: `veh.rs`'s handler decides a fault is its own by testing the
//!   faulting *address* against the armed code page, and a truncated branch
//!   target is outside every window this harness could arm — so the handler
//!   declines it and the process dies before either of the other two is
//!   reached. A compatibility-mode fault is recognisable by its
//!   `CONTEXT.SegCs` instead, since no other code in this process runs with
//!   CS = `COMPAT32_CS`.
//!   Task 114 measured the other half rather than assuming it — that remu64
//!   gets the truncation rule right in the place nothing compares it — in
//!   `remu64/tests/mode32_near_branch_test.rs`.
//! * (`PUSH CS`/`DS`/`ES`/`SS` at both widths, 10 rows, **were** here. They
//!   are now [`the_segment_pushes`], and what moved is not the rows but a
//!   fact: the bullet said the excursion "runs under selectors it installs
//!   itself", so seeding remu64 with this thread's would be handing the two
//!   engines different inputs. That was never measured, and it is wrong
//!   about five of the six — the far jump loads CS and nothing else.)
//! * **`SGDT`/`SIDT m16&32`**, 2 rows. Their 64-bit siblings are exempt in
//!   `oracle.rs` because the host stores a live kernel descriptor-table base
//!   that moves between boots and threads against remu64's zeroed `gdtr`. The
//!   same fact holds here and the same argument applies; they are left in the
//!   gap list rather than swept into that exemption, because widening an
//!   exemption is a decision and this wave has not taken it. **Task 114 did not
//!   take it either**, and adds the second half of the cost: `census.rs`'s
//!   `the_population_nothing_checks` requires every exempt row to be executed
//!   by some hand-written test in the crate — it went red on task 113 for
//!   exactly that — so the exemption owes a `Mode32` pin for both rows, which
//!   is a case each and not a line each.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions, OpKind, Register as IcedRegister};

use crate::mode32::host_supports_mode32;
use crate::oracle::{STACK_LO, STACK_OFF};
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

// ---------------------------------------------------------------------------
// The `moffs` block: a different residue class, in the same mode.
// ---------------------------------------------------------------------------

/// Where the `moffs` cases point, as an offset into the shared data page.
///
/// The same two requirements `decode.rs`'s `ABS_OFF` carries — inside the
/// window both engines compare, clear of the stack the harness installs — and
/// deliberately a *different* number from it, so that an address computed
/// wrongly in the same way by both families cannot land on one byte and have
/// the two agree with each other.
const MOFFS_OFF: usize = 0x520;

const _: () = {
    assert!(
        MOFFS_OFF >= STACK_LO,
        "the absolute address must be inside the window both engines compare"
    );
    assert!(
        MOFFS_OFF + 4 + 0x100 <= STACK_OFF,
        "the absolute address must stay clear of the stack the harness installs"
    );
};

/// The six `CODE32` `moffs` rows: `MOV AL, moffs8` through `MOV moffs32, EAX`.
///
/// # Why these are residue, given that `final_forms.rs` covers the same names
///
/// They are the census's `not-the-same-encoding` class, and it is right about
/// them. `Mov_AL_moffs8` exists at both bitnesses and is a *different
/// instruction* at each: the `moffs` operand is the whole address, with no
/// ModRM to modify it, so it is eight bytes wide at `CODE64` and four at
/// `CODE32`. The twin rule composes a `CODE64` case's hardware comparison with
/// a probe that runs **that case's own bytes** in both modes; here those bytes
/// are `A0` followed by eight bytes of address, which at bitness 32 is `A0`
/// followed by four bytes of address and then four bytes of something else
/// entirely. There is nothing to compose, and the only way to reach these rows
/// is to run the four-byte encoding in the mode. That is what this does.
///
/// # The address, and why it comes from the harness
///
/// `decode.rs`'s absolute-`disp32` reasoning, one encoding along: the address
/// is part of the encoding, `Mode32Oracle`'s data page is placed at run time,
/// and `remu::run_mode32` maps the same base — so `mode32_data_base()` is the
/// one number that names the same byte to both engines. A constant would be
/// unmapped in one of them and the case would report a fault instead of a
/// comparison.
///
/// Four bytes of address and no ModRM is exactly what [`verify_moffs32`]
/// checks, because the encoding that would otherwise be tested here is a real
/// one: `8B 0D <disp32>` reads the same byte through a ModRM and would agree
/// with the hardware while testing a row these cases are not named for. It is
/// the same trap `decode.rs` guards from the opposite side.
///
/// Three loads and three stores, because the direction is the whole difference
/// between `A0`/`A1` and `A2`/`A3` — an implementation that read a ModRM `reg`
/// field to decide it has no ModRM field to read.
#[test]
fn the_absolute_accumulator_moves() {
    if !host_supports_mode32() {
        return;
    }

    let mut h = Harness::new();
    let abs = h.mode32_data_base() + MOFFS_OFF as u64;

    let mut cases = Vec::new();
    for (name, prefix, opcode, code) in [
        (
            "mode32 mov al, [moffs8]",
            &[][..],
            0xA0u8,
            Code::Mov_AL_moffs8,
        ),
        (
            "mode32 mov ax, [moffs16]",
            &[0x66][..],
            0xA1,
            Code::Mov_AX_moffs16,
        ),
        (
            "mode32 mov eax, [moffs32]",
            &[][..],
            0xA1,
            Code::Mov_EAX_moffs32,
        ),
        (
            "mode32 mov [moffs8], al",
            &[][..],
            0xA2,
            Code::Mov_moffs8_AL,
        ),
        (
            "mode32 mov [moffs16], ax",
            &[0x66][..],
            0xA3,
            Code::Mov_moffs16_AX,
        ),
        (
            "mode32 mov [moffs32], eax",
            &[][..],
            0xA3,
            Code::Mov_moffs32_EAX,
        ),
    ] {
        let mut bytes = prefix.to_vec();
        bytes.push(opcode);
        bytes.extend_from_slice(&(abs as u32).to_le_bytes());
        verify_codes32(&bytes, name, &[code]);
        verify_moffs32(&bytes, name, abs);
        cases.push(Case::mode32(name, bytes).reaching(Mode32Reach::Data { offset: MOFFS_OFF }));
    }

    h.run_all(cases);
    h.finish();
}

/// Pin that a `CODE32` `moffs` blob really is the ModRM-less absolute form, and
/// that its address is four bytes rather than eight.
///
/// The displacement *size* is the discriminator and the reason this row is not
/// its `CODE64` namesake: a `moffs` address is as wide as the mode's address
/// size, so an eight-byte one here would mean the bytes were built for the
/// other bitness. `final_forms.rs`'s `verify_moffs` asserts the same field
/// against 8 for exactly the same reason.
fn verify_moffs32(bytes: &[u8], name: &str, abs: u64) {
    let mut decoder = Decoder::with_ip(32, bytes, 0, DecoderOptions::NONE);
    let insn = decoder.decode();
    assert_eq!(
        insn.memory_displ_size(),
        4,
        "{name}: a 32-bit moffs operand carries a four-byte address; eight \
         would mean these bytes were built for the other bitness"
    );
    assert_eq!(
        insn.memory_base(),
        IcedRegister::None,
        "{name}: a moffs operand has no base register"
    );
    assert_eq!(
        insn.memory_index(),
        IcedRegister::None,
        "{name}: a moffs operand has no index register"
    );
    assert_eq!(
        insn.memory_displacement64(),
        abs,
        "{name}: the displacement must name the address both engines map"
    );
    let mem_op = u32::from(insn.op0_kind() != OpKind::Memory);
    assert_eq!(
        insn.op_kind(mem_op),
        OpKind::Memory,
        "{name}: one of the two operands has to be the memory one"
    );
}

// ---------------------------------------------------------------------------
// Reading a segment register, one mode down.
// ---------------------------------------------------------------------------

/// Where the `PUSHD` cases blank the slot they are about to push into. See
/// [`the_segment_pushes`] for the whole of the argument; it is the four bytes
/// the push lands on, named as an offset from the entry ESP.
const PUSH_SLOT: i32 = -4;

/// `PUSH CS`/`SS`/`DS`/`ES`/`FS`/`GS` at both operand sizes, in 32-bit mode.
///
/// # Why these rows were unreachable until the inputs were measured
///
/// `final_forms.rs`'s `the_segment_reads` covers the 64-bit direction by
/// seeding remu64 with what `oracle::host_selectors` reads off this thread, on
/// the argument that a selector is an **input** and both engines must be handed
/// the same one. The 32-bit direction was left out of it, and this file's
/// header carried the reason: the excursion "runs under selectors it installs
/// itself", so the thread's would be the wrong values.
///
/// That was an argument, not a measurement, and it is wrong about five of the
/// six. A far `JMP` through an `m16:32` pointer loads **CS** and nothing else,
/// so inside the excursion SS, DS, ES, FS and GS still hold exactly what
/// `host_selectors` reads, and CS holds [`COMPAT32_CS`]. Measured by pushing
/// each of the six in the excursion and reading the bytes back before any of
/// this was written; `remu.rs`'s `run_mode32` seeds those six values, and the
/// comment there says where they come from.
///
/// # Why every `PUSHD` case blanks its slot first, which is the delicate part
///
/// **The upper two bytes of a 32-bit `PUSH Sreg` are not architecturally
/// determined, and the two engines genuinely differ on them.** SDM Vol. 2B,
/// `PUSH`: with a segment-register source and a 32-bit operand size, "either a
/// zero-extended value is pushed on the stack or the segment selector is
/// written on the stack using a 16-bit move", and for the second case "all
/// recent Intel Core and Intel Atom processors perform a 16-bit move, leaving
/// the upper portion of the stack location unmodified".
///
/// Both halves of that were measured here rather than read: over a scratch page
/// filled with `0xAA`, this host's `push cs` leaves `23 00 AA AA` in the slot
/// and remu64's leaves `23 00 00 00`. Each is one of the two answers the manual
/// permits, so **neither engine is wrong and a case comparing those two bytes
/// would be red for no defect** — which is the `BSWAP r16` situation, and it
/// would have been silenced by whoever hit it next.
///
/// [`Case::zeroing`] is the way out that does not need a change to `compare`:
/// the four bytes of the slot are blanked *after the draw and before either
/// engine sees them*, so the host's "unmodified" upper half and remu64's
/// zero-extended one are both zero and agree. What is left under comparison is
/// the whole of what the architecture does specify — which selector was
/// written, that it went to the slot the pointer names, that ESP moved by four,
/// and that nothing else on the page moved. The undetermined bytes are excluded
/// by making them determined, not by excluding them from the comparison.
///
/// The `PUSHW` forms need none of that: two bytes are written and two bytes are
/// specified, and remu64 and this host agree on them byte for byte.
///
/// # Why all six registers at both widths, and not only the ten residue rows
///
/// `Pushw_FS` and `Pushw_GS` are already twin-covered at `CODE32` — `PUSH FS`
/// and `PUSH GS` exist in 64-bit mode, so those two have a twin and the other
/// ten do not. They are in the roster anyway, for the reason task 113's
/// nine-way `LFS` loop is nine-way: a roster that names four of six registers
/// invites a later reader to tidy it down to the ones that were "needed", and
/// the segment a `PUSH` names is the whole content of these encodings.
#[test]
fn the_segment_pushes() {
    if !host_supports_mode32() {
        return;
    }

    let mut cases = Vec::new();
    for (label, wide, narrow) in [
        ("cs", &[0x0Eu8][..], Code::Pushd_CS),
        ("ss", &[0x16][..], Code::Pushd_SS),
        ("ds", &[0x1E][..], Code::Pushd_DS),
        ("es", &[0x06][..], Code::Pushd_ES),
        ("fs", &[0x0F, 0xA0][..], Code::Pushd_FS),
        ("gs", &[0x0F, 0xA8][..], Code::Pushd_GS),
    ] {
        let name = format!("mode32 push {label} (32-bit operand)");
        let bytes = wide.to_vec();
        verify_codes32(&bytes, &name, &[narrow]);
        cases.push(Case::mode32(name, bytes).zeroing(PUSH_SLOT, 4));
    }
    for (label, wide, narrow) in [
        ("cs", &[0x66u8, 0x0E][..], Code::Pushw_CS),
        ("ss", &[0x66, 0x16][..], Code::Pushw_SS),
        ("ds", &[0x66, 0x1E][..], Code::Pushw_DS),
        ("es", &[0x66, 0x06][..], Code::Pushw_ES),
        ("fs", &[0x66, 0x0F, 0xA0][..], Code::Pushw_FS),
        ("gs", &[0x66, 0x0F, 0xA8][..], Code::Pushw_GS),
    ] {
        let name = format!("mode32 push {label} (16-bit operand)");
        let bytes = wide.to_vec();
        verify_codes32(&bytes, &name, &[narrow]);
        cases.push(Case::mode32(name, bytes));
    }

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}
