//! Conditional branches: does remu64 go the same *way* the hardware goes?
//!
//! # Why a sequence, when every other case is one instruction
//!
//! The single-instruction cases compare flags directly, which sounds like it
//! should subsume this. It does not, for two reasons.
//!
//! The first is that a wrong flag and a wrong branch are not the same bug.
//! `e12389d` fixed XADD computing subtraction flags; the symptom that led there
//! was a trace taking a mistaken `jge`, because a flag nobody reads is a flag
//! nobody notices. Flag comparison catches the cause, but only for the
//! instructions someone thought to enumerate — and it says nothing about
//! whether the *consumer* of those flags agrees with the silicon. `jge` reads
//! SF and OF and compares them; `jle` folds ZF in as well. Those composites are
//! their own small pieces of arithmetic, implemented separately from the flag
//! writers, and until now nothing checked them against hardware at all.
//!
//! The second is that flags are only comparable where the SDM defines them.
//! A branch is comparable wherever it is *reachable*, which is a strictly
//! larger set, and it collapses six flag bits into the one bit that actually
//! changes program behaviour.
//!
//! # The shape
//!
//! ```text
//!     <flag-setting instruction>
//!     jcc  taken
//!     mov  r15, NOT_TAKEN
//!     jmp  end
//! taken:
//!     mov  r15, TAKEN
//! end:
//! ```
//!
//! R15 is the witness: no generated instruction here names it, so its final
//! value says which side ran. MOV and JMP write no flags, so the flags captured
//! at `end` are still exactly the flag-setter's output and the existing flag
//! comparison keeps working unchanged — these cases test strictly more than the
//! single-instruction ones they mirror, not something different.
//!
//! Both paths converge on `end`, which is what lets the harness stop remu64 at
//! a fixed address rather than an instruction count, and what makes "did it
//! stop where it should" a meaningful check (see `remu.rs`).
//!
//! Relative displacements are safe here even though RIP-relative *data* is not:
//! the oracle and remu64 run the same bytes at different addresses, so an
//! absolute address would name different memory in each, but a branch
//! displacement is relative to itself and lands at the same offset in both.
//!
//! # Coverage, precisely
//!
//! Every setter below is paired with all 16 condition codes. The pairing is
//! exhaustive rather than sampled because it is cheap; the *inputs* are the
//! structured-random part, drawn from the same edge-biased generator the
//! single-instruction cases use, so the interesting draws are the ones where
//! sign, carry and overflow disagree.
//!
//! Sixteen is every distinct condition x86 encodes. The extra mnemonics — JC
//! for JB, JZ for JE, JNGE for JL and so on — are aliases that assemble to the
//! *same opcode byte*, so testing them would re-run an identical byte sequence
//! under a different name and inflate the coverage claim without touching a new
//! path. They are deliberately not enumerated.
//!
//! Not covered here:
//!
//! - **CL-count shifts as the flag setter.** Past the operand width the SDM
//!   leaves CF undefined, and for any count but 1 it leaves OF undefined; a
//!   branch reading an undefined flag has an undefined *direction*, so hardware
//!   and remu64 would be free to disagree and the case would report noise. The
//!   shift-by-1 forms, where both are defined, stand in. The CL forms' flags are
//!   still compared by `cases.rs`.
//! - **Rotates as the flag setter.** They write only CF and OF, so half the
//!   conditions would be reading preserved input flags rather than anything the
//!   rotate computed.
//! - **JCXZ/JECXZ/JRCXZ and LOOP/LOOPE/LOOPNE.** These read RCX rather than
//!   flags, so they belong to no flag writer's cross product. `loop_test.rs`
//!   covers them hand-written.
//! - **CALL/RET and the indirect transfers.** They compare an absolute address
//!   rather than a flag, which needs its own normalisation; `transfers.rs` does
//!   them under the oracle.
//! - **Far branches**, which load CS — the oracle's stub cannot change its own
//!   code segment and survive. `far_branch_test.rs` covers them hand-written.
//! - **CMOVcc and SETcc.** Same condition-code evaluation, no branch. Worth
//!   folding in later, and cheap, but they are not control flow.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Decoder, DecoderOptions};

use crate::{AF, BRANCH_NOT_TAKEN, BRANCH_TAKEN, CF, Case, Harness, OF, PF, SF, ZF};

/// Flags every arithmetic setter here defines.
const ALL: u64 = CF | PF | AF | ZF | SF | OF;
/// The logic and shift family leaves AF undefined; everything a condition code
/// can read is still defined.
const NO_AF: u64 = CF | PF | ZF | SF | OF;

/// Padding that pushes the jump target past rel8 range so the assembler is
/// forced to widen the Jcc to its rel32 form. Sized with margin over the 127
/// byte limit; `sequence` asserts the encoding actually came out as intended, so
/// a miscalculation here fails the test instead of quietly testing rel8 twice.
const REL32_PAD: usize = 128;

type Setter = Box<dyn Fn(&mut CodeAssembler) -> Result<(), IcedError>>;
type Jump = Box<dyn Fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>>;
/// A flag writer to pair with every condition code: display name, encoder, and
/// the flags the SDM defines for it.
type FlagSetter = (&'static str, Setter, u64);

fn setter(f: impl Fn(&mut CodeAssembler) -> Result<(), IcedError> + 'static) -> Setter {
    Box::new(f)
}

fn jump(f: impl Fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError> + 'static) -> Jump {
    Box::new(f)
}

/// Assemble the branch sequence described in the module header.
fn sequence(setter: &Setter, jcc: &Jump, rel32: bool) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    let mut taken = a.create_label();
    let mut end = a.create_label();

    setter(&mut a).expect("encode flag-setting instruction");
    jcc(&mut a, taken).expect("encode conditional jump");
    a.mov(r15, BRANCH_NOT_TAKEN).expect("encode not-taken mark");
    if rel32 {
        a.db(&[0x90; REL32_PAD]).expect("encode displacement pad");
    }
    a.jmp(end).expect("encode skip over taken body");
    a.set_label(&mut taken).expect("bind taken label");
    a.mov(r15, BRANCH_TAKEN).expect("encode taken mark");
    a.set_label(&mut end).expect("bind end label");
    a.zero_bytes().expect("terminate at end label");

    let bytes = a.assemble(0).expect("assemble branch sequence");
    assert_jcc_form(&bytes, rel32);
    bytes
}

/// Confirm the Jcc came out in the encoding the case meant to exercise. Without
/// this the rel32 cases would silently degrade into duplicates of the rel8 ones
/// the moment the padding stopped being enough.
fn assert_jcc_form(bytes: &[u8], rel32: bool) {
    let mut decoder = Decoder::with_ip(64, bytes, 0, DecoderOptions::NONE);
    while decoder.can_decode() {
        let insn = decoder.decode();
        if insn.is_jcc_short() {
            assert!(
                !rel32,
                "expected a rel32 Jcc, assembler chose the short form"
            );
            return;
        }
        if insn.is_jcc_near() {
            assert!(rel32, "expected a rel8 Jcc, assembler chose the near form");
            return;
        }
    }
    panic!("branch sequence contains no conditional jump");
}

/// The 16 distinct condition codes. See the module header on why the aliases are
/// absent.
fn conditions() -> Vec<(&'static str, Jump)> {
    vec![
        ("jo", jump(|a, l| a.jo(l))),
        ("jno", jump(|a, l| a.jno(l))),
        ("jb", jump(|a, l| a.jb(l))),
        ("jae", jump(|a, l| a.jae(l))),
        ("je", jump(|a, l| a.je(l))),
        ("jne", jump(|a, l| a.jne(l))),
        ("jbe", jump(|a, l| a.jbe(l))),
        ("ja", jump(|a, l| a.ja(l))),
        ("js", jump(|a, l| a.js(l))),
        ("jns", jump(|a, l| a.jns(l))),
        ("jp", jump(|a, l| a.jp(l))),
        ("jnp", jump(|a, l| a.jnp(l))),
        ("jl", jump(|a, l| a.jl(l))),
        ("jge", jump(|a, l| a.jge(l))),
        ("jle", jump(|a, l| a.jle(l))),
        ("jg", jump(|a, l| a.jg(l))),
    ]
}

/// Pairings the architecture pins to one direction, so the harness knows not to
/// demand that they branch both ways.
///
/// Every other pairing *must* be observed going both ways, which is what stops a
/// case from passing merely because its condition never varied. Declaring one
/// here is therefore a claim that needs a reason, and the harness checks the
/// claim in both directions: if one of these ever varies, the reason below is
/// wrong and the test fails.
fn is_constant(setter: &str, jcc: &str) -> bool {
    let logic = matches!(
        setter,
        "and r64,r64" | "or r32,r32" | "xor r8,r8" | "test r64,r64"
    );
    match (setter, jcc) {
        // SDM: AND/OR/XOR/TEST clear OF and CF outright.
        (_, "jo" | "jno" | "jb" | "jae") if logic => true,
        // SDM: SAR clears OF for a 1-bit shift.
        ("sar r32,1", "jo" | "jno") => true,
        // SHR shifts a zero into the vacated MSB, so the result's sign bit —
        // and with it SF — is always clear.
        ("shr r8,1", "js" | "jns") => true,
        // SDM: NEG sets CF iff the source is non-zero, and ZF iff the result is
        // zero, which happens iff the source *is* zero. The two are exactly
        // complementary, so CF|ZF — the JBE condition — always holds and its
        // negation JA never does.
        ("neg r64", "jbe" | "ja") => true,
        _ => false,
    }
}

/// Build the full cross product of `setters` against every condition code.
fn cross(setters: Vec<FlagSetter>) -> Vec<Case> {
    let conditions = conditions();
    let mut cases = Vec::with_capacity(setters.len() * conditions.len());
    for (setter_name, build, defined) in &setters {
        for (jcc_name, jcc) in &conditions {
            let mut case = Case::new(
                format!("{setter_name} + {jcc_name}"),
                sequence(build, jcc, false),
            )
            .defined(*defined)
            .branch();
            if is_constant(setter_name, jcc_name) {
                case = case.constant();
            }
            cases.push(case);
        }
    }
    cases
}

// ---------------------------------------------------------------------------
// The additive family, whose flags drive the signed and unsigned comparisons
// that VMProtect traces branch on constantly. XADD is here because it is the
// instruction whose flag bug this whole harness was extended to catch, and
// INC/DEC because they *preserve* CF — so `inc; jb` must branch on the carry
// that was already there, which is exactly the kind of thing an emulator
// recomputes by accident.
// ---------------------------------------------------------------------------

#[test]
fn branch_on_additive_flags() {
    let cases = cross(vec![
        ("add r64,r64", setter(|a| a.add(rax, rbx)), ALL),
        ("add r32,r32", setter(|a| a.add(eax, ebx)), ALL),
        ("add r8,r8", setter(|a| a.add(al, bl)), ALL),
        ("sub r64,r64", setter(|a| a.sub(rax, rbx)), ALL),
        ("sub r16,r16", setter(|a| a.sub(ax, bx)), ALL),
        ("adc r64,r64", setter(|a| a.adc(rax, rbx)), ALL),
        ("sbb r32,r32", setter(|a| a.sbb(eax, ebx)), ALL),
        ("cmp r64,r64", setter(|a| a.cmp(rax, rbx)), ALL),
        ("cmp r32,r32", setter(|a| a.cmp(eax, ebx)), ALL),
        ("cmp r8,r8", setter(|a| a.cmp(al, bl)), ALL),
        ("xadd r64,r64", setter(|a| a.xadd(rax, rbx)), ALL),
        ("xadd r32,r32", setter(|a| a.xadd(eax, ebx)), ALL),
        ("inc r64", setter(|a| a.inc(rax)), ALL),
        ("dec r32", setter(|a| a.dec(eax)), ALL),
        ("neg r64", setter(|a| a.neg(rax)), ALL),
    ]);
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Logic and shifts. These clear CF and OF outright (or, for the shifts, derive
// CF from a shifted-out bit), so the signed conditions here are testing that a
// condition code built from a *constant* flag still evaluates correctly — the
// degenerate case an implementation is most likely to get subtly right for the
// wrong reason.
// ---------------------------------------------------------------------------

#[test]
fn branch_on_logic_and_shift_flags() {
    let cases = cross(vec![
        ("and r64,r64", setter(|a| a.and(rax, rbx)), NO_AF),
        ("or r32,r32", setter(|a| a.or(eax, ebx)), NO_AF),
        ("xor r8,r8", setter(|a| a.xor(al, bl)), NO_AF),
        ("test r64,r64", setter(|a| a.test(rax, rbx)), NO_AF),
        ("shl r64,1", setter(|a| a.shl(rax, 1i32)), NO_AF),
        ("sar r32,1", setter(|a| a.sar(eax, 1i32)), NO_AF),
        ("shr r8,1", setter(|a| a.shr(al, 1i32)), NO_AF),
    ]);
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The same conditions in the rel32 encoding. A Jcc's condition evaluation and
// its displacement decoding are separate pieces of code, and only the rel8 form
// gets exercised above — every sequence there is short enough that the
// assembler picks the two-byte encoding. A near-form displacement is sign
// extended from four bytes instead of one, which is its own opportunity to be
// wrong.
// ---------------------------------------------------------------------------

#[test]
fn branch_displacement_near_form() {
    let build = setter(|a| a.cmp(rax, rbx));
    let cases: Vec<Case> = conditions()
        .iter()
        .map(|(jcc_name, jcc)| {
            Case::new(
                format!("cmp r64,r64 + {jcc_name} rel32"),
                sequence(&build, jcc, true),
            )
            .defined(ALL)
            .branch()
        })
        .collect();
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}
