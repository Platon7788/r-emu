//! The ALU **operand forms** — the 122 `ADD`/`ADC`/`SUB`/`SBB`/`AND`/`OR`/
//! `XOR`/`CMP`/`TEST` encodings that dispatch in remu64 and had never been
//! compared against hardware.
//!
//! # Why this is a separate file from `cases.rs`, and not more of it
//!
//! `cases.rs` is organised by *arithmetic family*, and its cases are there
//! because the arithmetic is what was at risk — the ADC carry-out story in
//! `main.rs` is the whole reason that roster exists. **Nothing in this file is
//! about the arithmetic.** Every encoding here shares a handler with a case
//! `cases.rs` already runs: `execute_add` reads operand 0, reads operand 1,
//! adds, writes operand 0, and the same four lines serve `ADD AL, imm8`,
//! `ADD r/m64, imm8` and `ADD r64, r/m64` alike. What separates them is
//! `Engine::read_operand` and `Engine::write_operand` — **operand decode and
//! write-back** — and those are what this roster is pointed at.
//!
//! That is also why every entry carries the `Code` variant it claims to
//! assemble, and why [`the_alu_form_roster_covers_the_encodings_it_claims`]
//! decodes the bytes back and checks it. A roster whose subject is *which
//! encoding ran* is worthless if nobody checks which encoding ran, and iced's
//! assembler silently prefers a shorter form: `a.adc(rax, 1i32)` does **not**
//! produce `Adc_rm64_imm8`, it produces `Adc_RAX_imm32`, because the
//! `CodeAsmAdc<AsmRegister64, i32>` impl tests `op0 == RAX` before it tests
//! whether the immediate fits in a byte. `cases.rs` has a case named
//! `"adc r64,imm8sx"` that is exactly that mistake — it assembles the imm32
//! accumulator form and has never touched a sign-extended imm8. Every
//! `_rm*_imm*` case below therefore uses a **non-accumulator** destination.
//!
//! # The four decode properties, and where each is pinned
//!
//! 1. **The direction bit.** `00 /r` is `ADD r/m8, r8` and `02 /r` is
//!    `ADD r8, r/m8`; they differ only in which operand is written.
//!    [`direction_bit_with_a_memory_source`] gives every one of the 32
//!    `_r*_rm*` rows a **register destination and a memory source**, so an
//!    implementation that swapped them would write the scratch page instead of
//!    the register and miss both — the register comparison and the byte-for-byte
//!    page comparison each catch it on their own.
//!    [`direction_bit_between_two_registers`] then does the same thing where
//!    both operands are registers, which is the form the brief names: the
//!    generated RAX and RBX differ on essentially every draw, so a handler that
//!    read the pair the other way round lands the answer in the wrong one.
//!    `SUB` and `CMP` are in that second test alongside `ADD` on purpose —
//!    `ADD` is commutative, so reversing it changes only *where* the answer
//!    goes, while reversing `SUB` changes the answer and the flags too.
//!
//! 2. **`imm8` is sign-extended to the operand size.**
//!    [`sign_extended_imm8_and_byte_immediates`] uses `-0x5B` for every
//!    `_rm16_imm8`, `_rm32_imm8` and `_rm64_imm8` row. Bit 7 is set, so an
//!    implementation that zero-extended computes with `+0xA5` instead of
//!    `-0x5B` and diverges in the destination *and* in CF, OF and SF. A roster
//!    of small positive immediates cannot see that, which is why none appears
//!    here.
//!
//! 3. **16-bit destinations preserve bits 63:16; 32-bit destinations clear bits
//!    63:32.** Opposite rules, both in this batch. Most 16-bit cases write `BX`
//!    and most 32-bit ones write `EBX`, out of a state whose RBX is drawn
//!    full-width, so the upper half is non-zero on essentially every draw: a
//!    16-bit write that zero-extended, or a 32-bit write that merged, is a
//!    divergence in RBX's high bits even when the low half is right.
//!    **Both register files are pinned, not just B.** The `_rm16_r16` rows
//!    write `AX` or (for `CMP`/`TEST`) nothing, `add`/`sub`/`cmp r16,r16`
//!    write `AX`, and every accumulator and direction row writes `EAX` — a
//!    review confirmed it by zero-extending the `AX` write instead of the `BX`
//!    one and watching nine cases across three rosters go red. See
//!    [`sixteen_bit_full_immediates`] and [`thirty_two_and_sixty_four_bit_full_immediates`].
//!
//! 4. **The accumulator short forms have no ModRM byte.** `04 ib` is
//!    `ADD AL, imm8` and the register is in the opcode.
//!    [`accumulator_short_forms`] runs all 24 of them. remu64 cannot get these
//!    wrong *in isolation* — it never special-cases the accumulator, it asks
//!    iced for operand 0 and iced returns a register — so what these cases
//!    actually stand behind is that pairing: iced's decode of the no-ModRM
//!    forms plus remu64's use of it, against the silicon.
//!
//! # `TEST`'s undocumented `/1` alias
//!
//! `F6 /1 ib` and `F7 /1 iz` are `TEST` with a `ModRM.reg` the SDM does not
//! document, and iced gives them their own `Code`. They **do** reach a handler
//! in this tree — they are in the census's gap list, and the census partitions
//! the `Executes` set only, so a row that appeared there had already been shown
//! to dispatch. No `NoArm` finding here. They are assembled through
//! `Instruction::with2` rather than the assembler, which will never choose an
//! alias.
//!
//! # `CMP` and `TEST` write flags and nothing else
//!
//! Which is not something this file weakens an assertion for. The harness
//! compares every register, every flag the case declares defined, and the whole
//! scratch page; a `CMP` that wrote its destination fails on the register it
//! should not have touched, and one that wrote nothing at all passes only if
//! its flags are right too.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions, Encoder, Instruction, Mnemonic, OpKind, Register};

use crate::{AF, CF, Case, Harness, IntReach, OF, PF, SF, X87_SRC_A, ZF, asm};

/// `ADD`/`ADC`/`SUB`/`SBB`/`CMP` define all six arithmetic flags.
const ARITH: u64 = CF | PF | AF | ZF | SF | OF;
/// `AND`/`OR`/`XOR`/`TEST` leave AF undefined and clear CF and OF, so those two
/// stay in the comparison and AF comes out of it.
const LOGIC: u64 = CF | PF | ZF | SF | OF;

/// An immediate with bit 7 set, so a byte immediate that should be
/// sign-extended to the operand size is `-0x5B` and not `0xA5`.
const IMM8_NEG: i32 = -0x5B;
/// A 16-bit immediate too large for the byte form, so iced cannot quietly
/// shorten a `_rm16_imm16` case into a `_rm16_imm8` one.
const IMM16: u32 = 0xF00D;
/// A 32-bit immediate that is negative, so the `_rm64_imm32` rows also show
/// whether the imm32 was sign-extended to 64 bits.
const IMM32: i32 = -0x1234_5678;

/// One roster entry: a name, the bytes, the encoding it claims to be, and the
/// flags the SDM defines for it.
struct Form {
    name: &'static str,
    bytes: Vec<u8>,
    code: Code,
    flags: u64,
}

fn arith(name: &'static str, bytes: Vec<u8>, code: Code) -> Form {
    Form {
        name,
        bytes,
        code,
        flags: ARITH,
    }
}

fn logic(name: &'static str, bytes: Vec<u8>, code: Code) -> Form {
    Form {
        name,
        bytes,
        code,
        flags: LOGIC,
    }
}

/// Encode one instruction built by `Code` and operands rather than by the
/// assembler.
///
/// Two things need this. The `/1` `TEST` aliases have no assembler spelling at
/// all — `a.test(..)` will always choose the documented `/0`. And the
/// register/register *direction* forms are unreachable the same way: given two
/// registers the assembler emits the `_rm_r` encoding, so `_r_rm` over the same
/// pair can only be asked for by name.
fn encode(inst: Instruction) -> Vec<u8> {
    let mut encoder = Encoder::new(64);
    encoder
        .encode(&inst, 0)
        .expect("encode instruction by Code");
    encoder.take_buffer()
}

fn by_code(code: Code, op0: Register, op1: Register) -> Vec<u8> {
    encode(Instruction::with2(code, op0, op1).expect("build register form"))
}

/// Decode a form's own bytes back, so the two predicates below are read off
/// the encoding rather than off its name.
///
/// The same move [`the_alu_form_roster_covers_the_encodings_it_claims`] makes
/// and for the same reason: a name is a label a person typed, and what the
/// draws can reach is decided by the operands that are actually there.
fn decode_one(bytes: &[u8]) -> Instruction {
    Decoder::new(64, bytes, DecoderOptions::NONE).decode()
}

/// Whether a zero result is something this row's operands can produce at all.
///
/// It is a reachability question and not an architectural one, which is why it
/// is stated here in terms of the operands rather than assumed:
///
/// * `AND` and `TEST` come out zero whenever **either** operand is zero, and
///   `gen_value` draws zero as one of its 24 edge values on nearly half its
///   draws, so every row of those two reaches it however the second operand is
///   supplied.
/// * Every other mnemonic here needs the second operand to **cancel** the
///   first — equality for `SUB`/`CMP`/`XOR`, negation for `ADD`/`ADC`/`SBB`,
///   both operands zero for `OR`. Only the register/register rows can do that:
///   `gen_state` relates RBX to RAX five draws in sixteen for exactly this
///   reason, and it says so. Where the second operand is a fixed immediate the
///   drawn register would have to land on one specific constant, and where it
///   is a word of the scratch page that word is uniform noise — both are
///   `2^-w` events in the operand width, and 92 of this file's rows duly
///   reached no zero result in 256 draws when this tally was first run.
///
/// So ZF is asserted where the roster can supply it and reported where it
/// cannot. The rule itself is not left untested by the suite: the
/// register/register rows here and `cases.rs`'s whole additive roster reach it.
fn zero_result_in_reach(insn: &Instruction) -> bool {
    match insn.mnemonic() {
        Mnemonic::And | Mnemonic::Test => true,
        _ => insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register,
    }
}

/// Whether this row's second operand is an immediate rather than a register or
/// a word of memory.
fn immediate_source(insn: &Instruction) -> bool {
    !matches!(insn.op1_kind(), OpKind::Register | OpKind::Memory)
}

/// Which of a form's defined flags its own operands can produce **both**
/// answers of.
///
/// Three subtractions, each of them a rule about this row and not a
/// convenience:
///
/// 1. **CF and OF for the logic family.** The SDM says "The OF and CF flags
///    are cleared" for `AND`/`OR`/`XOR`/`TEST`, so those two have a single
///    architecturally correct answer and demanding both would be demanding a
///    violation. They stay in [`LOGIC`], so a handler that set them is still a
///    divergence; they are simply not two-sided.
/// 2. **SF for `OR` with an immediate.** Every immediate in this file has its
///    sign bit set by construction — [`IMM8_NEG`], [`IMM16`] and [`IMM32`] are
///    negative on purpose, so the sign-extension rules have something to fail
///    on — and `OR`ing a 1 into the destination's most-significant bit makes
///    the result negative whatever was drawn. Ten rows, and the pin is the
///    architecture's: no operand makes SF come out clear there.
/// 3. **ZF where the operands cannot cancel.** See [`zero_result_in_reach`];
///    this one is the generator's limit rather than the architecture's, and it
///    is the finding this tally was added to produce.
fn two_sided_flags(f: &Form) -> u64 {
    let insn = decode_one(&f.bytes);
    let mut two_sided = f.flags;
    if f.flags == LOGIC {
        two_sided &= !(CF | OF);
    }
    if insn.mnemonic() == Mnemonic::Or && immediate_source(&insn) {
        two_sided &= !SF;
    }
    if !zero_result_in_reach(&insn) {
        two_sided &= !ZF;
    }
    two_sided
}

/// Whether this form reads the incoming CF as an operand.
///
/// `ADC` and `SBB` and nothing else in this roster. The check is on the
/// mnemonic at the front of the case name, which is also what
/// [`every_form`] and the census key on.
fn reads_carry(name: &str) -> bool {
    name.starts_with("adc") || name.starts_with("sbb")
}

fn run(forms: Vec<Form>) {
    let cases = forms
        .into_iter()
        .map(|f| {
            let reach = IntReach {
                two_sided: two_sided_flags(&f),
                carry_in: reads_carry(f.name),
            };
            Case::new(f.name, f.bytes).defined(f.flags).integer(reach)
        })
        .collect();
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// 1. The direction bit.
// ---------------------------------------------------------------------------

/// The 32 `_r*_rm*` rows, each with the register as destination and the shared
/// scratch window as source.
///
/// This is the shape a compiler emits (`add rbx, [rsp+8]`) and it is the
/// strongest available separation of the two directions: the two operands are
/// not merely two registers holding different numbers, they are a register and
/// a memory location, so a handler that treated `02 /r` as `00 /r` writes the
/// scratch page — which the harness compares byte for byte against a page
/// refilled with fresh noise every iteration — and leaves the register alone.
///
/// The source bytes are real drawn input, not a constant: the harness fills the
/// whole scratch page with fresh RNG output each iteration and hands the same
/// bytes to both engines, which is the same mechanism `cases.rs`'s ADCX
/// memory-source cases rely on.
#[test]
fn direction_bit_with_a_memory_source() {
    run(direction_memory_forms());
}

/// The roster [`direction_bit_with_a_memory_source`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn direction_memory_forms() -> Vec<Form> {
    vec![
        arith(
            "adc r8,m8",
            asm(|a| a.adc(bl, byte_ptr(rsp + X87_SRC_A))),
            Code::Adc_r8_rm8,
        ),
        arith(
            "adc r16,m16",
            asm(|a| a.adc(bx, word_ptr(rsp + X87_SRC_A))),
            Code::Adc_r16_rm16,
        ),
        arith(
            "adc r32,m32",
            asm(|a| a.adc(ebx, dword_ptr(rsp + X87_SRC_A))),
            Code::Adc_r32_rm32,
        ),
        arith(
            "adc r64,m64",
            asm(|a| a.adc(rbx, qword_ptr(rsp + X87_SRC_A))),
            Code::Adc_r64_rm64,
        ),
        arith(
            "add r8,m8",
            asm(|a| a.add(bl, byte_ptr(rsp + X87_SRC_A))),
            Code::Add_r8_rm8,
        ),
        arith(
            "add r16,m16",
            asm(|a| a.add(bx, word_ptr(rsp + X87_SRC_A))),
            Code::Add_r16_rm16,
        ),
        arith(
            "add r32,m32",
            asm(|a| a.add(ebx, dword_ptr(rsp + X87_SRC_A))),
            Code::Add_r32_rm32,
        ),
        arith(
            "add r64,m64",
            asm(|a| a.add(rbx, qword_ptr(rsp + X87_SRC_A))),
            Code::Add_r64_rm64,
        ),
        logic(
            "and r8,m8",
            asm(|a| a.and(bl, byte_ptr(rsp + X87_SRC_A))),
            Code::And_r8_rm8,
        ),
        logic(
            "and r16,m16",
            asm(|a| a.and(bx, word_ptr(rsp + X87_SRC_A))),
            Code::And_r16_rm16,
        ),
        logic(
            "and r32,m32",
            asm(|a| a.and(ebx, dword_ptr(rsp + X87_SRC_A))),
            Code::And_r32_rm32,
        ),
        logic(
            "and r64,m64",
            asm(|a| a.and(rbx, qword_ptr(rsp + X87_SRC_A))),
            Code::And_r64_rm64,
        ),
        arith(
            "cmp r8,m8",
            asm(|a| a.cmp(bl, byte_ptr(rsp + X87_SRC_A))),
            Code::Cmp_r8_rm8,
        ),
        arith(
            "cmp r16,m16",
            asm(|a| a.cmp(bx, word_ptr(rsp + X87_SRC_A))),
            Code::Cmp_r16_rm16,
        ),
        arith(
            "cmp r32,m32",
            asm(|a| a.cmp(ebx, dword_ptr(rsp + X87_SRC_A))),
            Code::Cmp_r32_rm32,
        ),
        arith(
            "cmp r64,m64",
            asm(|a| a.cmp(rbx, qword_ptr(rsp + X87_SRC_A))),
            Code::Cmp_r64_rm64,
        ),
        logic(
            "or r8,m8",
            asm(|a| a.or(bl, byte_ptr(rsp + X87_SRC_A))),
            Code::Or_r8_rm8,
        ),
        logic(
            "or r16,m16",
            asm(|a| a.or(bx, word_ptr(rsp + X87_SRC_A))),
            Code::Or_r16_rm16,
        ),
        logic(
            "or r32,m32",
            asm(|a| a.or(ebx, dword_ptr(rsp + X87_SRC_A))),
            Code::Or_r32_rm32,
        ),
        logic(
            "or r64,m64",
            asm(|a| a.or(rbx, qword_ptr(rsp + X87_SRC_A))),
            Code::Or_r64_rm64,
        ),
        arith(
            "sbb r8,m8",
            asm(|a| a.sbb(bl, byte_ptr(rsp + X87_SRC_A))),
            Code::Sbb_r8_rm8,
        ),
        arith(
            "sbb r16,m16",
            asm(|a| a.sbb(bx, word_ptr(rsp + X87_SRC_A))),
            Code::Sbb_r16_rm16,
        ),
        arith(
            "sbb r32,m32",
            asm(|a| a.sbb(ebx, dword_ptr(rsp + X87_SRC_A))),
            Code::Sbb_r32_rm32,
        ),
        arith(
            "sbb r64,m64",
            asm(|a| a.sbb(rbx, qword_ptr(rsp + X87_SRC_A))),
            Code::Sbb_r64_rm64,
        ),
        arith(
            "sub r8,m8",
            asm(|a| a.sub(bl, byte_ptr(rsp + X87_SRC_A))),
            Code::Sub_r8_rm8,
        ),
        arith(
            "sub r16,m16",
            asm(|a| a.sub(bx, word_ptr(rsp + X87_SRC_A))),
            Code::Sub_r16_rm16,
        ),
        arith(
            "sub r32,m32",
            asm(|a| a.sub(ebx, dword_ptr(rsp + X87_SRC_A))),
            Code::Sub_r32_rm32,
        ),
        arith(
            "sub r64,m64",
            asm(|a| a.sub(rbx, qword_ptr(rsp + X87_SRC_A))),
            Code::Sub_r64_rm64,
        ),
        logic(
            "xor r8,m8",
            asm(|a| a.xor(bl, byte_ptr(rsp + X87_SRC_A))),
            Code::Xor_r8_rm8,
        ),
        logic(
            "xor r16,m16",
            asm(|a| a.xor(bx, word_ptr(rsp + X87_SRC_A))),
            Code::Xor_r16_rm16,
        ),
        logic(
            "xor r32,m32",
            asm(|a| a.xor(ebx, dword_ptr(rsp + X87_SRC_A))),
            Code::Xor_r32_rm32,
        ),
        logic(
            "xor r64,m64",
            asm(|a| a.xor(rbx, qword_ptr(rsp + X87_SRC_A))),
            Code::Xor_r64_rm64,
        ),
    ]
}

/// The same direction bit where both operands are registers, which is the form
/// the assembler cannot be asked for and the form where a wrong answer is
/// hardest to notice.
///
/// `add al, bl` assembled normally is `00 D8` — `Add_rm8_r8`, already covered.
/// The same *operation* is also `02 C3`, `Add_r8_rm8`, and the two differ in
/// nothing but which ModRM field names the destination. Whether that matters
/// depends entirely on RAX and RBX holding different values, which `gen_state`
/// makes true on essentially every draw and which a roster that used the same
/// register twice would destroy.
///
/// `SUB` and `CMP` are here as well as `ADD` because `ADD` is commutative:
/// reversing it changes only where the answer lands, so it tests write-back and
/// not much else. Reversing `SUB` computes `b - a` instead of `a - b`, and
/// reversing `CMP` — which writes no register at all — is visible *only* in the
/// flags, which is the one case in this file where the destination assertion
/// has nothing to say.
#[test]
fn direction_bit_between_two_registers() {
    run(direction_register_forms());
}

/// The roster [`direction_bit_between_two_registers`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn direction_register_forms() -> Vec<Form> {
    vec![
        arith(
            "add r8,r8 (02 /r)",
            by_code(Code::Add_r8_rm8, Register::AL, Register::BL),
            Code::Add_r8_rm8,
        ),
        arith(
            "add r16,r16 (03 /r)",
            by_code(Code::Add_r16_rm16, Register::AX, Register::BX),
            Code::Add_r16_rm16,
        ),
        arith(
            "add r32,r32 (03 /r)",
            by_code(Code::Add_r32_rm32, Register::EAX, Register::EBX),
            Code::Add_r32_rm32,
        ),
        arith(
            "add r64,r64 (03 /r)",
            by_code(Code::Add_r64_rm64, Register::RAX, Register::RBX),
            Code::Add_r64_rm64,
        ),
        arith(
            "sub r8,r8 (2A /r)",
            by_code(Code::Sub_r8_rm8, Register::AL, Register::BL),
            Code::Sub_r8_rm8,
        ),
        arith(
            "sub r16,r16 (2B /r)",
            by_code(Code::Sub_r16_rm16, Register::AX, Register::BX),
            Code::Sub_r16_rm16,
        ),
        arith(
            "sub r32,r32 (2B /r)",
            by_code(Code::Sub_r32_rm32, Register::EAX, Register::EBX),
            Code::Sub_r32_rm32,
        ),
        arith(
            "sub r64,r64 (2B /r)",
            by_code(Code::Sub_r64_rm64, Register::RAX, Register::RBX),
            Code::Sub_r64_rm64,
        ),
        arith(
            "cmp r8,r8 (3A /r)",
            by_code(Code::Cmp_r8_rm8, Register::AL, Register::BL),
            Code::Cmp_r8_rm8,
        ),
        arith(
            "cmp r16,r16 (3B /r)",
            by_code(Code::Cmp_r16_rm16, Register::AX, Register::BX),
            Code::Cmp_r16_rm16,
        ),
        arith(
            "cmp r32,r32 (3B /r)",
            by_code(Code::Cmp_r32_rm32, Register::EAX, Register::EBX),
            Code::Cmp_r32_rm32,
        ),
        arith(
            "cmp r64,r64 (3B /r)",
            by_code(Code::Cmp_r64_rm64, Register::RAX, Register::RBX),
            Code::Cmp_r64_rm64,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 2. The accumulator short forms.
// ---------------------------------------------------------------------------

/// All 24 of them: `04 ib`, `05 iw`, `05 id`, `REX.W 3D id` and their
/// relatives, where the destination register is part of the opcode and there is
/// no ModRM byte for anything to reach for.
///
/// The brief that sized this batch said there were 14; the census says 24, and
/// the census is the authority. They are the forms a compiler emits constantly
/// — `cmp eax, 0` and `test al, 1` are these encodings — and until now the only
/// ones the oracle had run were the handful `cases.rs` reaches by accident,
/// through `a.adc(rax, ..)` and `a.or(eax, ..)`, because iced prefers the
/// accumulator form whenever the destination is the accumulator.
#[test]
fn accumulator_short_forms() {
    run(accumulator_forms());
}

/// The roster [`accumulator_short_forms`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn accumulator_forms() -> Vec<Form> {
    vec![
        // 04 ib and friends: AL, imm8.
        arith(
            "add al,imm8",
            asm(|a| a.add(al, 0xA5u32)),
            Code::Add_AL_imm8,
        ),
        logic(
            "and al,imm8",
            asm(|a| a.and(al, 0xA5u32)),
            Code::And_AL_imm8,
        ),
        arith(
            "cmp al,imm8",
            asm(|a| a.cmp(al, 0xA5u32)),
            Code::Cmp_AL_imm8,
        ),
        logic("or al,imm8", asm(|a| a.or(al, 0xA5u32)), Code::Or_AL_imm8),
        arith(
            "sub al,imm8",
            asm(|a| a.sub(al, 0xA5u32)),
            Code::Sub_AL_imm8,
        ),
        logic(
            "test al,imm8",
            asm(|a| a.test(al, 0xA5u32)),
            Code::Test_AL_imm8,
        ),
        logic(
            "xor al,imm8",
            asm(|a| a.xor(al, 0xA5u32)),
            Code::Xor_AL_imm8,
        ),
        // 05 iw: AX, imm16.
        arith(
            "add ax,imm16",
            asm(|a| a.add(ax, IMM16)),
            Code::Add_AX_imm16,
        ),
        arith(
            "cmp ax,imm16",
            asm(|a| a.cmp(ax, IMM16)),
            Code::Cmp_AX_imm16,
        ),
        // `AND AX, imm16` is not part of the original gap batch: the census
        // called it covered. It was covered **as scaffolding** — some
        // sequence's `66 25` on its way somewhere else — which is a weaker
        // thing, and X9 made that weakness visible by refusing to let a
        // CODE32 row lean on a scaffolding-only twin. One line here makes it a
        // subject at both bitnesses at once.
        logic(
            "and ax,imm16",
            asm(|a| a.and(ax, IMM16)),
            Code::And_AX_imm16,
        ),
        logic("or ax,imm16", asm(|a| a.or(ax, IMM16)), Code::Or_AX_imm16),
        arith(
            "sbb ax,imm16",
            asm(|a| a.sbb(ax, IMM16)),
            Code::Sbb_AX_imm16,
        ),
        arith(
            "sub ax,imm16",
            asm(|a| a.sub(ax, IMM16)),
            Code::Sub_AX_imm16,
        ),
        logic(
            "test ax,imm16",
            asm(|a| a.test(ax, IMM16)),
            Code::Test_AX_imm16,
        ),
        logic(
            "xor ax,imm16",
            asm(|a| a.xor(ax, IMM16)),
            Code::Xor_AX_imm16,
        ),
        // 05 id: EAX, imm32.
        arith(
            "add eax,imm32",
            asm(|a| a.add(eax, IMM32)),
            Code::Add_EAX_imm32,
        ),
        logic(
            "and eax,imm32",
            asm(|a| a.and(eax, IMM32)),
            Code::And_EAX_imm32,
        ),
        arith(
            "cmp eax,imm32",
            asm(|a| a.cmp(eax, IMM32)),
            Code::Cmp_EAX_imm32,
        ),
        arith(
            "sub eax,imm32",
            asm(|a| a.sub(eax, IMM32)),
            Code::Sub_EAX_imm32,
        ),
        logic(
            "test eax,imm32",
            asm(|a| a.test(eax, IMM32)),
            Code::Test_EAX_imm32,
        ),
        logic(
            "xor eax,imm32",
            asm(|a| a.xor(eax, IMM32)),
            Code::Xor_EAX_imm32,
        ),
        // REX.W 05 id: RAX, imm32 sign-extended to 64.
        arith(
            "cmp rax,imm32",
            asm(|a| a.cmp(rax, IMM32)),
            Code::Cmp_RAX_imm32,
        ),
        logic(
            "or rax,imm32",
            asm(|a| a.or(rax, IMM32)),
            Code::Or_RAX_imm32,
        ),
        logic(
            "test rax,imm32",
            asm(|a| a.test(rax, IMM32)),
            Code::Test_RAX_imm32,
        ),
        logic(
            "xor rax,imm32",
            asm(|a| a.xor(rax, IMM32)),
            Code::Xor_RAX_imm32,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 3. Byte immediates: the `_rm8_imm8` forms, and the sign-extended `imm8`.
// ---------------------------------------------------------------------------

/// The `80 /r ib` byte-operand forms and the `83 /r ib` sign-extended forms.
///
/// The immediate is [`IMM8_NEG`] = `-0x5B` for every one of the sign-extended
/// rows, so the byte on the wire is `0xA5` and the value the instruction must
/// use is `0xFFFF_FFFF_FFFF_FFA5`. An implementation that zero-extended adds
/// `165` where the architecture subtracts `91`: the destination differs, and so
/// do CF, OF and SF. There is deliberately no small positive immediate in this
/// test, because a roster of those agrees with the hardware either way.
///
/// The `_rm8_imm8` rows share the test because they are the same opcode group
/// with the same `ModRM.reg` extension and nothing to sign-extend — the operand
/// is already a byte. `AND r/m32, imm8` is absent because the census says it is
/// already covered; the other 31 rows are not.
#[test]
fn sign_extended_imm8_and_byte_immediates() {
    run(byte_immediate_forms());
}

/// The roster [`sign_extended_imm8_and_byte_immediates`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn byte_immediate_forms() -> Vec<Form> {
    vec![
        // 80 /r ib — r/m8, imm8.
        arith(
            "adc r8,imm8",
            asm(|a| a.adc(bl, 0xA5u32)),
            Code::Adc_rm8_imm8,
        ),
        arith(
            "add r8,imm8",
            asm(|a| a.add(bl, 0xA5u32)),
            Code::Add_rm8_imm8,
        ),
        logic(
            "and r8,imm8",
            asm(|a| a.and(bl, 0xA5u32)),
            Code::And_rm8_imm8,
        ),
        arith(
            "cmp r8,imm8",
            asm(|a| a.cmp(bl, 0xA5u32)),
            Code::Cmp_rm8_imm8,
        ),
        logic("or r8,imm8", asm(|a| a.or(bl, 0xA5u32)), Code::Or_rm8_imm8),
        arith(
            "sbb r8,imm8",
            asm(|a| a.sbb(bl, 0xA5u32)),
            Code::Sbb_rm8_imm8,
        ),
        arith(
            "sub r8,imm8",
            asm(|a| a.sub(bl, 0xA5u32)),
            Code::Sub_rm8_imm8,
        ),
        logic(
            "xor r8,imm8",
            asm(|a| a.xor(bl, 0xA5u32)),
            Code::Xor_rm8_imm8,
        ),
        // `TEST r/m8, imm8` (`F6 /0`), for the reason `and ax,imm16` above is
        // here: covered, but only as scaffolding, which X9's twin rule declines
        // to lean a CODE32 row on. Its `/1` alias was already a subject — see
        // `slash_one_forms` — which is what made the gap easy to miss.
        logic(
            "test r8,imm8",
            asm(|a| a.test(bl, 0xA5u32)),
            Code::Test_rm8_imm8,
        ),
        // 66 83 /r ib — r/m16, imm8 sign-extended to 16.
        arith(
            "adc r16,imm8sx",
            asm(|a| a.adc(bx, IMM8_NEG)),
            Code::Adc_rm16_imm8,
        ),
        arith(
            "add r16,imm8sx",
            asm(|a| a.add(bx, IMM8_NEG)),
            Code::Add_rm16_imm8,
        ),
        logic(
            "and r16,imm8sx",
            asm(|a| a.and(bx, IMM8_NEG)),
            Code::And_rm16_imm8,
        ),
        arith(
            "cmp r16,imm8sx",
            asm(|a| a.cmp(bx, IMM8_NEG)),
            Code::Cmp_rm16_imm8,
        ),
        logic(
            "or r16,imm8sx",
            asm(|a| a.or(bx, IMM8_NEG)),
            Code::Or_rm16_imm8,
        ),
        arith(
            "sbb r16,imm8sx",
            asm(|a| a.sbb(bx, IMM8_NEG)),
            Code::Sbb_rm16_imm8,
        ),
        arith(
            "sub r16,imm8sx",
            asm(|a| a.sub(bx, IMM8_NEG)),
            Code::Sub_rm16_imm8,
        ),
        logic(
            "xor r16,imm8sx",
            asm(|a| a.xor(bx, IMM8_NEG)),
            Code::Xor_rm16_imm8,
        ),
        // 83 /r ib — r/m32, imm8 sign-extended to 32.
        arith(
            "adc r32,imm8sx",
            asm(|a| a.adc(ebx, IMM8_NEG)),
            Code::Adc_rm32_imm8,
        ),
        arith(
            "add r32,imm8sx",
            asm(|a| a.add(ebx, IMM8_NEG)),
            Code::Add_rm32_imm8,
        ),
        arith(
            "cmp r32,imm8sx",
            asm(|a| a.cmp(ebx, IMM8_NEG)),
            Code::Cmp_rm32_imm8,
        ),
        // `AND r/m32, imm8` was left out of the first revision of this roster
        // on the grounds that the census already called it covered. It does —
        // but **only SEQUENCE-ONLY**, and its one site is `transfers.rs`'s
        // `and r9d, 1`: a *positive* immediate inside scaffolding, which is
        // exactly the input this test's doc says cannot see the sign extension.
        // Measured rather than argued: with `Immediate8to32` zero-extended,
        // `transfers.rs` stays green and only this roster fails. One table row
        // closes the one hole in an otherwise complete 8/16/32/64 x 9-mnemonic
        // matrix.
        logic(
            "and r32,imm8sx",
            asm(|a| a.and(ebx, IMM8_NEG)),
            Code::And_rm32_imm8,
        ),
        logic(
            "or r32,imm8sx",
            asm(|a| a.or(ebx, IMM8_NEG)),
            Code::Or_rm32_imm8,
        ),
        arith(
            "sbb r32,imm8sx",
            asm(|a| a.sbb(ebx, IMM8_NEG)),
            Code::Sbb_rm32_imm8,
        ),
        arith(
            "sub r32,imm8sx",
            asm(|a| a.sub(ebx, IMM8_NEG)),
            Code::Sub_rm32_imm8,
        ),
        logic(
            "xor r32,imm8sx",
            asm(|a| a.xor(ebx, IMM8_NEG)),
            Code::Xor_rm32_imm8,
        ),
        // REX.W 83 /r ib — r/m64, imm8 sign-extended to 64.
        arith(
            "adc r64,imm8sx",
            asm(|a| a.adc(rbx, IMM8_NEG)),
            Code::Adc_rm64_imm8,
        ),
        arith(
            "add r64,imm8sx",
            asm(|a| a.add(rbx, IMM8_NEG)),
            Code::Add_rm64_imm8,
        ),
        logic(
            "and r64,imm8sx",
            asm(|a| a.and(rbx, IMM8_NEG)),
            Code::And_rm64_imm8,
        ),
        arith(
            "cmp r64,imm8sx",
            asm(|a| a.cmp(rbx, IMM8_NEG)),
            Code::Cmp_rm64_imm8,
        ),
        logic(
            "or r64,imm8sx",
            asm(|a| a.or(rbx, IMM8_NEG)),
            Code::Or_rm64_imm8,
        ),
        arith(
            "sbb r64,imm8sx",
            asm(|a| a.sbb(rbx, IMM8_NEG)),
            Code::Sbb_rm64_imm8,
        ),
        arith(
            "sub r64,imm8sx",
            asm(|a| a.sub(rbx, IMM8_NEG)),
            Code::Sub_rm64_imm8,
        ),
        logic(
            "xor r64,imm8sx",
            asm(|a| a.xor(rbx, IMM8_NEG)),
            Code::Xor_rm64_imm8,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 4. Full-width immediates, and the two opposite write-back rules.
// ---------------------------------------------------------------------------

/// The 16-bit destination rows: `66 81 /r iw`, plus the four `_rm16_r16` rows
/// the census still had open.
///
/// Most write `BX`; the `_rm16_r16` rows write `AX` or nothing, so both files are pinned, and RBX is drawn full width, so **bits 63:16 are
/// non-zero on essentially every draw and must come out unchanged**. That is
/// the assertion; it is the harness's ordinary full-width register comparison
/// and it needs nothing declared, but it only means something because the
/// destination is a 16-bit subregister of a register whose upper half is
/// interesting. This is the half of trap 3 that goes the *opposite* way from
/// the 32-bit rows below.
#[test]
fn sixteen_bit_full_immediates() {
    run(sixteen_bit_forms());
}

/// The roster [`sixteen_bit_full_immediates`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn sixteen_bit_forms() -> Vec<Form> {
    vec![
        arith(
            "adc r16,imm16",
            asm(|a| a.adc(bx, IMM16)),
            Code::Adc_rm16_imm16,
        ),
        arith(
            "add r16,imm16",
            asm(|a| a.add(bx, IMM16)),
            Code::Add_rm16_imm16,
        ),
        logic(
            "and r16,imm16",
            asm(|a| a.and(bx, IMM16)),
            Code::And_rm16_imm16,
        ),
        arith(
            "cmp r16,imm16",
            asm(|a| a.cmp(bx, IMM16)),
            Code::Cmp_rm16_imm16,
        ),
        logic(
            "or r16,imm16",
            asm(|a| a.or(bx, IMM16)),
            Code::Or_rm16_imm16,
        ),
        arith(
            "sbb r16,imm16",
            asm(|a| a.sbb(bx, IMM16)),
            Code::Sbb_rm16_imm16,
        ),
        arith(
            "sub r16,imm16",
            asm(|a| a.sub(bx, IMM16)),
            Code::Sub_rm16_imm16,
        ),
        logic(
            "test r16,imm16",
            asm(|a| a.test(bx, IMM16)),
            Code::Test_rm16_imm16,
        ),
        logic(
            "xor r16,imm16",
            asm(|a| a.xor(bx, IMM16)),
            Code::Xor_rm16_imm16,
        ),
        // The `_rm16_r16` rows: the 16-bit width the register/register roster
        // in `cases.rs` skipped for these four mnemonics.
        arith("cmp r16,r16", asm(|a| a.cmp(ax, bx)), Code::Cmp_rm16_r16),
        logic("or r16,r16", asm(|a| a.or(ax, bx)), Code::Or_rm16_r16),
        logic("test r16,r16", asm(|a| a.test(ax, bx)), Code::Test_rm16_r16),
        logic("xor r16,r16", asm(|a| a.xor(ax, bx)), Code::Xor_rm16_r16),
    ]
}

/// The 32- and 64-bit destination rows: `81 /r id` and `REX.W 81 /r id`.
///
/// Most 32-bit cases write `EBX`, and the accumulator and direction rows write `EAX` out of a full-width RBX, so **bits 63:32 must
/// come out zero** — the opposite rule from the test above, applied to the same
/// register in the same harness, which is what makes an implementation that
/// used one rule for both impossible to pass. The 64-bit cases use the same
/// negative [`IMM32`], where the imm32 is sign-extended to the operand size, so
/// they also pin that separately from the `imm8` sign-extension above.
#[test]
fn thirty_two_and_sixty_four_bit_full_immediates() {
    run(wide_immediate_forms());
}

/// The roster [`thirty_two_and_sixty_four_bit_full_immediates`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn wide_immediate_forms() -> Vec<Form> {
    vec![
        arith(
            "adc r32,imm32",
            asm(|a| a.adc(ebx, IMM32)),
            Code::Adc_rm32_imm32,
        ),
        arith(
            "add r32,imm32",
            asm(|a| a.add(ebx, IMM32)),
            Code::Add_rm32_imm32,
        ),
        logic(
            "and r32,imm32",
            asm(|a| a.and(ebx, IMM32)),
            Code::And_rm32_imm32,
        ),
        arith(
            "cmp r32,imm32",
            asm(|a| a.cmp(ebx, IMM32)),
            Code::Cmp_rm32_imm32,
        ),
        logic(
            "or r32,imm32",
            asm(|a| a.or(ebx, IMM32)),
            Code::Or_rm32_imm32,
        ),
        arith(
            "sbb r32,imm32",
            asm(|a| a.sbb(ebx, IMM32)),
            Code::Sbb_rm32_imm32,
        ),
        arith(
            "sub r32,imm32",
            asm(|a| a.sub(ebx, IMM32)),
            Code::Sub_rm32_imm32,
        ),
        logic(
            "test r32,imm32",
            asm(|a| a.test(ebx, IMM32)),
            Code::Test_rm32_imm32,
        ),
        logic(
            "xor r32,imm32",
            asm(|a| a.xor(ebx, IMM32)),
            Code::Xor_rm32_imm32,
        ),
        arith(
            "adc r64,imm32",
            asm(|a| a.adc(rbx, IMM32)),
            Code::Adc_rm64_imm32,
        ),
        arith(
            "add r64,imm32",
            asm(|a| a.add(rbx, IMM32)),
            Code::Add_rm64_imm32,
        ),
        logic(
            "and r64,imm32",
            asm(|a| a.and(rbx, IMM32)),
            Code::And_rm64_imm32,
        ),
        arith(
            "cmp r64,imm32",
            asm(|a| a.cmp(rbx, IMM32)),
            Code::Cmp_rm64_imm32,
        ),
        logic(
            "or r64,imm32",
            asm(|a| a.or(rbx, IMM32)),
            Code::Or_rm64_imm32,
        ),
        arith(
            "sbb r64,imm32",
            asm(|a| a.sbb(rbx, IMM32)),
            Code::Sbb_rm64_imm32,
        ),
        arith(
            "sub r64,imm32",
            asm(|a| a.sub(rbx, IMM32)),
            Code::Sub_rm64_imm32,
        ),
        logic(
            "test r64,imm32",
            asm(|a| a.test(rbx, IMM32)),
            Code::Test_rm64_imm32,
        ),
        logic(
            "xor r64,imm32",
            asm(|a| a.xor(rbx, IMM32)),
            Code::Xor_rm64_imm32,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 5. TEST's undocumented `/1` alias.
// ---------------------------------------------------------------------------

/// `F6 /1 ib` and `F7 /1 iz` — the same `TEST` semantics reached through a
/// `ModRM.reg` of 1 instead of 0.
///
/// The SDM's opcode map documents only `/0`; hardware decodes `/1` identically,
/// iced gives it its own `Code`, and an emulator that dispatched on the reg
/// field rather than on the mnemonic would refuse it or, worse, run whatever
/// `/1` means for a neighbouring opcode group. They dispatch correctly here —
/// the census lists them as `Executes`, which is measured, not assumed — and
/// this is the first time their result has been compared with the silicon's.
///
/// They can only be built by naming the `Code`; the assembler always chooses
/// `/0`.
#[test]
fn test_the_undocumented_slash_one_alias() {
    run(slash_one_forms());
}

/// The roster [`test_the_undocumented_slash_one_alias`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn slash_one_forms() -> Vec<Form> {
    vec![
        logic(
            "test r8,imm8 (F6 /1)",
            encode(
                Instruction::with2(Code::Test_rm8_imm8_F6r1, Register::BL, 0xA5u32)
                    .expect("build F6 /1"),
            ),
            Code::Test_rm8_imm8_F6r1,
        ),
        logic(
            "test r16,imm16 (F7 /1)",
            encode(
                Instruction::with2(Code::Test_rm16_imm16_F7r1, Register::BX, IMM16)
                    .expect("build 66 F7 /1"),
            ),
            Code::Test_rm16_imm16_F7r1,
        ),
        logic(
            "test r32,imm32 (F7 /1)",
            encode(
                Instruction::with2(Code::Test_rm32_imm32_F7r1, Register::EBX, IMM32)
                    .expect("build F7 /1"),
            ),
            Code::Test_rm32_imm32_F7r1,
        ),
        logic(
            "test r64,imm32 (F7 /1)",
            encode(
                Instruction::with2(Code::Test_rm64_imm32_F7r1, Register::RBX, IMM32)
                    .expect("build REX.W F7 /1"),
            ),
            Code::Test_rm64_imm32_F7r1,
        ),
    ]
}

// ---------------------------------------------------------------------------
// The assertion that makes the rest of this file mean anything.
// ---------------------------------------------------------------------------

/// Every case above assembles to the encoding it names, and to exactly one
/// instruction.
///
/// This roster's entire subject is *which encoding ran*, and the assembler
/// chooses encodings by rules that are easy to be wrong about — the
/// accumulator check comes before the short-immediate check, so an
/// accumulator destination silently redirects a case meant for the ModRM form.
/// `cases.rs` has one of those in it (`"adc r64,imm8sx"`, which is
/// `Adc_RAX_imm32`), and it survived because nothing checked. The same argument
/// `clmul.rs` makes: the encodings are asserted, not intended.
///
/// Every mismatch is collected rather than the first one panicking, because
/// when this fails it usually fails for a whole group at once and one name at a
/// time is a slow way to learn that.
#[test]
fn the_alu_form_roster_covers_the_encodings_it_claims() {
    let mut wrong = Vec::new();
    for form in every_form() {
        let mut decoder = Decoder::with_ip(64, &form.bytes, 0x1000, DecoderOptions::NONE);
        let inst = decoder.decode();
        if inst.len() != form.bytes.len() {
            wrong.push(format!(
                "  {}: assembled to {} bytes but the first instruction is {}",
                form.name,
                form.bytes.len(),
                inst.len()
            ));
            continue;
        }
        if inst.code() != form.code {
            wrong.push(format!(
                "  {}: claims {:?} but assembles to {:?}",
                form.name,
                form.code,
                inst.code()
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "\n{} ALU form case(s) do not assemble to the encoding they name:\n{}\n",
        wrong.len(),
        wrong.join("\n")
    );
}

/// Every distinct `Code` this file claims, once.
///
/// The number is asserted rather than described: this batch is defined by a
/// census gap list of 122 `CODE64` rows, and a roster that quietly lost one
/// would leave that row uncovered while every test here still passed. The
/// census would catch it — its covered floor is the real ratchet — but it
/// catches it as a number nobody can attribute, and this catches it by name.
///
/// **123, not 122.** The gap list held 122; the 123rd is `And_rm32_imm8`, which
/// the census already called covered — but **`SEQUENCE-ONLY`**, from
/// `transfers.rs`'s `and r9d, 1`, a positive immediate inside scaffolding.
/// That is exactly the input this file's sign-extension test says cannot see
/// the property, and a review proved it by measurement: with `Immediate8to32`
/// zero-extended, `transfers.rs` stays green and only this roster fails. So the
/// batch closes one row more than the list named, and the extra row is the
/// difference between "some case ran this encoding" and "a case is pointed at
/// what this encoding does".
///
/// **125 since X9.** Two more rows for the same reason as the 123rd, found the
/// same way one wave later: `And_AX_imm16` and `Test_rm8_imm8` were covered
/// only as scaffolding, and X9's twin rule refuses to let a `CODE32` row lean
/// on a scaffolding-only twin, so the census named them. Promoting them to
/// subjects here closes a `CODE64` solo row and a `CODE32` twin row apiece.
#[test]
fn the_roster_claims_one_hundred_and_twenty_five_distinct_encodings() {
    use std::collections::BTreeSet;

    let claimed: BTreeSet<Code> = every_form().into_iter().map(|f| f.code).collect();
    assert_eq!(
        claimed.len(),
        125,
        "this file is the census's 122-row ALU gap batch, plus And_rm32_imm8 \
         and the two rows X9 promoted from scaffolding to subject; it now \
         claims {} distinct encodings",
        claimed.len()
    );
}

/// The union of every roster in this file, for the two tests above.
///
/// Kept as one function rather than a shared constant because each roster is
/// built by running the assembler, and a `const` cannot.
fn every_form() -> Vec<Form> {
    let mut all = Vec::new();
    all.extend(direction_memory_forms());
    all.extend(direction_register_forms());
    all.extend(accumulator_forms());
    all.extend(byte_immediate_forms());
    all.extend(sixteen_bit_forms());
    all.extend(wide_immediate_forms());
    all.extend(slash_one_forms());
    all
}
