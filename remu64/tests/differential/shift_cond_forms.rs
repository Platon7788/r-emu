//! The **count sources** and the **condition codes** — the 98 shift, rotate,
//! `CMOVcc` and `SETcc` encodings that dispatch in remu64 and had never been
//! compared against hardware.
//!
//! # Why this is a separate file from `cases.rs`
//!
//! The same reason `alu_forms.rs` is. `cases.rs::shifts_and_rotates` is
//! organised around the *arithmetic* — the carry plumbing in RCL/RCR, the sign
//! fill in SAR — and it reaches every one of those handlers through the CL
//! forms. Nothing in this file is about that arithmetic. What separates the
//! rows here is **where the count comes from** (`D0`/`D1`'s implicit 1,
//! `D2`/`D3`'s CL, `C0`/`C1`'s `imm8`, and `/6` instead of `/4`) and, for the
//! conditionals, **which write-back rule a width implies**. Adding 98 rows to a
//! roster whose subject is the arithmetic would bury both.
//!
//! It also needs machinery `cases.rs` has no use for: twelve of these rows are
//! `SAL`, the undocumented `/6` alias of `SHL`, and the assembler will never
//! choose `/6`. They can only be asked for by naming the `Code`, exactly as
//! `alu_forms.rs` asks for `TEST`'s `/1` alias.
//!
//! And, like `alu_forms.rs`, every entry carries the `Code` variant it claims
//! and [`the_shift_and_condition_roster_covers_the_encodings_it_claims`]
//! decodes the bytes back and checks it. A roster whose subject is *which
//! encoding ran* is worthless if nobody checks which encoding ran, and the
//! assembler chooses among these by rules that are easy to be wrong about:
//! `a.shl(bx, 1i32)` is `Shl_rm16_1` and `a.shl(bx, 2i32)` is `Shl_rm16_imm8`,
//! two different `Code`s from one spelling.
//!
//! # The five properties, and where each is pinned
//!
//! 1. **The count is masked — to 5 bits, or 6 for a 64-bit operand.**
//!    [`counts_above_the_mask`] gives every `_imm8` row a count of
//!    [`COUNT_ABOVE_MASK`] = 37. For an 8-, 16- or 32-bit operand that is a
//!    shift by 5; for a 64-bit operand the mask is wider and it is a shift by
//!    37. So one immediate separates all three wrong answers at once: no mask
//!    at all (37 is at or past the width for every operand but the 64-bit one),
//!    a mask of `0x3F` everywhere (the narrow rows shift by 37), and a mask of
//!    `0x1F` everywhere (the 64-bit rows shift by 5). A roster whose counts are
//!    all below 32 sees none of the three.
//!
//!    **ROL and ROR are the exception, and it is an architectural one rather
//!    than a gap in this roster.** Their handler reduces the count modulo the
//!    operand width, and 32 and 64 are multiples of every operand width in
//!    play, so `(n & 0x1F) MOD w` and `n MOD w` are the same number for every
//!    `n` and every `w` in {8, 16, 32}, and likewise `(n & 0x3F) MOD 64`
//!    against `n MOD 64`. The mask cannot change a plain rotate's *result*.
//!    Where it can be seen is the count that masks to **zero**: `rol ebx, 32`
//!    is architecturally a no-op, and an unmasked implementation reduces 32 to
//!    an identity rotation but still **writes CF**, which the architecture
//!    leaves alone — which is why [`a_masked_count_of_zero_changes_nothing`]
//!    carries ROL and ROR rows and [`counts_above_the_mask`]'s claim about them
//!    is deliberately weaker. RCL and RCR are *not* in that position: they
//!    reduce modulo width **+ 1**, which 32 and 64 are not multiples of, so
//!    `(37 & 0x1F) MOD 9 = 5` and `37 MOD 9 = 1` and the mask is visible in the
//!    result.
//!
//! 2. **A count of zero changes nothing, flags included.** Not "recomputes them
//!    to the same value": the architecture makes the instruction a no-op and
//!    every flag keeps its prior value. [`a_masked_count_of_zero_changes_nothing`]
//!    is the roster for it, and the comparison can tell the two apart only
//!    because the incoming flags are *distinctive* — `gen_state` draws CF, PF,
//!    AF, ZF, SF and OF at random into every input state, so a handler that
//!    recomputed them from the unchanged result would have to land on the same
//!    six bits it was handed, which it can only do by coincidence.
//!    Those rows therefore declare **every** flag defined, which is the one
//!    place in this file where OF is compared on a count other than 1: at a
//!    masked count of zero OF is not "undefined", it is *preserved*.
//!
//!    Most of that roster reaches zero *through the mask* — an immediate of 32
//!    on a narrow operand, 64 on a wide one — so each row makes the property-2
//!    claim and the property-1 claim at once. Two rows use a literal `imm8` of
//!    0 as well, because an implementation could mask correctly and still
//!    special-case only the literal zero.
//!
//! 3. **OF is defined only for a count of 1.** Every row in this file whose
//!    count is not 1 leaves OF out of `Case::defined`, and the count-1 rows —
//!    [`the_count_one_forms_define_of`] and the `_1` rows in
//!    [`sal_is_shl_under_another_modrm_extension`] — keep it. The `D0`/`D1`
//!    forms are the reason the gap list calls the twelve RCL/RCR rows
//!    architecturally distinct rather than another operand form, so narrowing
//!    OF there would delete the only thing that makes them worth a row.
//!
//! 4. **`CMOVcc` with a 32-bit operand writes the destination even when the
//!    condition is false.** The 32-bit form always zero-extends to 64 bits, so
//!    a false `cmovne ebx, eax` **clears bits 63:32 of RBX**. An implementation
//!    that treats a false condition as "do nothing" is right for the 16- and
//!    64-bit forms and wrong for the 32-bit one, and passes any test whose
//!    destination's upper half was already zero. [`cmovcc_writes_even_when_the_condition_is_false`]
//!    is the named case: `xor ecx, ecx` pins ZF to 1, so the following
//!    `cmovne` is false on **every** draw rather than on half of them, and RBX
//!    is drawn full width so its upper half is non-zero on essentially every
//!    draw. Its 16-bit sibling in the same test makes the opposite claim from
//!    the same setup, which is what stops an implementation from applying one
//!    rule to both.
//!
//! 5. **`SETcc` writes one byte and leaves the other 56 bits alone.** Same
//!    shape, opposite rule. [`setcc_writes_one_byte_and_leaves_the_rest`]
//!    writes `BL` out of a full-width RBX, so the 56 bits above it are
//!    non-zero on essentially every draw and must come out unchanged whichever
//!    way the condition goes. A case whose destination register was zero cannot
//!    tell a byte write from a full one.
//!
//! # What is deliberately not here
//!
//! **Memory destinations.** Every row is a register form. The census keys on
//! `Code`, and `C1 /4 ib` is `Shl_rm32_imm8` whether the `r/m` is a register or
//! a memory operand, so a register form closes the row. The read-modify-write
//! path a memory destination would add is not a count source or a condition
//! code, and `alu_forms.rs` already runs it for the same `write_operand`.
//!
//! **The `CMOVcc` and `SETcc` conditions `cases.rs` already runs.** Nine
//! `(condition, width)` pairs out of forty-eight, and eight `SETcc` out of
//! sixteen, are already covered as a case's own subject; the rows below are the
//! exact complement, and their names say `r16`/`r32`/`r64` into `B` where
//! `cases.rs` says the same into `A`. Two cases sharing a name would share an
//! RNG stream, so the split is checked by
//! [`no_two_cases_in_this_file_share_a_name`], not assumed.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions, Encoder, Instruction, Register};

use crate::state::RCX_INDEX;
use crate::{AF, CF, Case, Harness, OF, PF, SF, SelectorReach, ZF, asm};

/// SHL/SHR/SAR/SAL with a count other than 1: AF and OF are both undefined.
const SHIFT: u64 = CF | PF | ZF | SF;
/// The same instructions with a count of exactly 1, where OF becomes defined.
const SHIFT_1: u64 = CF | PF | ZF | SF | OF;
/// ROL/ROR/RCL/RCR with a count other than 1. SF, ZF, AF and PF are
/// *unaffected* by a rotate, so comparing them checks preservation; OF is
/// undefined.
const ROTATE: u64 = CF | PF | AF | ZF | SF;
/// Every flag the harness knows about. Used for the count-1 rotates (where OF
/// joins the five above) and for the zero-count rows, where nothing may change.
const ALL: u64 = CF | PF | AF | ZF | SF | OF;

/// A count larger than the 5-bit mask and smaller than the 6-bit one.
///
/// `37 & 0x1F` is 5 and `37 & 0x3F` is 37, so the same immediate is a shift by
/// 5 on an 8-, 16- or 32-bit operand and a shift by 37 on a 64-bit one. See
/// property 1 in the module header for the three wrong answers it separates.
const COUNT_ABOVE_MASK: i32 = 37;

/// A count that masks to zero on an 8-, 16- or 32-bit operand.
const MASKS_TO_ZERO_NARROW: i32 = 32;
/// And on a 64-bit one, where the mask is a bit wider.
const MASKS_TO_ZERO_WIDE: i32 = 64;

/// A count above the 5-bit mask whose masked value still leaves a 16-bit
/// `SHLD`/`SHRD` inside the range the SDM defines.
///
/// `43 & 0x1F` is 11. The SDM leaves a 16-bit double shift's *result* — not
/// merely its flags — undefined once the masked count exceeds 16, which is why
/// `cases.rs` caps its CL rows at `cl_max(16)`; an immediate is chosen rather
/// than drawn, so these rows narrow by construction instead of by declaration.
const COUNT_ABOVE_MASK_16: i32 = 43;

/// One roster entry: a name, the bytes, the encoding it claims to be, the flags
/// the SDM defines for it, and — for the CL forms — the operand width whose
/// overshoot takes CF out of the comparison.
struct Form {
    name: &'static str,
    bytes: Vec<u8>,
    code: Code,
    flags: u64,
    cl_width: Option<u64>,
}

fn form(name: &'static str, bytes: Vec<u8>, code: Code, flags: u64) -> Form {
    Form {
        name,
        bytes,
        code,
        flags,
        cl_width: None,
    }
}

/// A CL-count row. `width` is the operand width in bits: `Case::cl_shift` drops
/// CF from the comparison on exactly the draws whose masked count reaches it,
/// which is where the SDM stops defining CF, and [`Case::of_by_count`] puts OF
/// *back* on exactly the draws whose masked count is 0 or 1, which is where the
/// SDM defines it. The second is not optional here for the same reason it is
/// not optional in `cases.rs`: a CL row that declares [`SHIFT`] and stops is
/// the shape that hid `ae06a7e`.
fn cl_form(name: &'static str, bytes: Vec<u8>, code: Code, flags: u64, width: u64) -> Form {
    Form {
        name,
        bytes,
        code,
        flags,
        cl_width: Some(width),
    }
}

/// Encode one instruction built by `Code` and operands rather than by the
/// assembler.
///
/// The twelve `SAL` rows need it: `/6` is an alias of `/4` that the SDM does
/// not document, and `a.shl(..)` will always choose `/4`. Same mechanism, and
/// the same reason, as `alu_forms.rs`'s `TEST /1` rows.
fn encode(inst: Instruction) -> Vec<u8> {
    let mut encoder = Encoder::new(64);
    encoder
        .encode(&inst, 0)
        .expect("encode instruction by Code");
    encoder.take_buffer()
}

/// `SAL r/m, 1` and `SAL r/m, imm8`: a register and an immediate.
fn by_code_imm(code: Code, op0: Register, imm: u32) -> Vec<u8> {
    encode(Instruction::with2(code, op0, imm).expect("build immediate form by Code"))
}

/// `SAL r/m, CL`: two registers.
fn by_code_reg(code: Code, op0: Register, op1: Register) -> Vec<u8> {
    encode(Instruction::with2(code, op0, op1).expect("build register form by Code"))
}

/// The count classes a **drawn** `CL` count over a `width`-bit operand has to
/// land in.
///
/// These four `SAL ..., CL` rows are the only ones in this file whose count is
/// not a constant, and they are the only ones that carry a tally. The `imm8`
/// and `_1` rows put their count in the encoding, so they land in the same
/// class on every draw and a tally over them would restate the immediate rather
/// than measure the run — what they pin they pin at assembly time, which is the
/// subject of the roster each of them sits in and what the module header's
/// properties 1, 2 and 3 are about.
///
/// `D2`/`D3` read **CL and nothing above it**, so a bit set in RCX above bit 7
/// is not part of the count and must not be counted as one. Which classes that
/// leaves, and the argument for the ones it subtracts, is
/// [`SelectorReach::drawn_count`].
fn drawn_cl_count(width: u64) -> SelectorReach {
    SelectorReach::drawn_count(width, RCX_INDEX, 0xFF)
}

fn run(forms: Vec<Form>) {
    let cases = forms
        .into_iter()
        .map(|f| {
            let case = Case::new(f.name, f.bytes).defined(f.flags);
            match f.cl_width {
                Some(width) => case
                    .cl_shift(width)
                    .of_by_count(width, 0xFF)
                    .selector(drawn_cl_count(width)),
                None => case,
            }
        })
        .collect();
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// 1. SAL — the `/6` alias, all twelve rows.
// ---------------------------------------------------------------------------

/// `C0 /6`, `C1 /6`, `D0 /6`, `D1 /6`, `D2 /6` and `D3 /6` — twelve `Code`
/// variants that are `SHL` reached through a `ModRM.reg` of 6 instead of 4.
///
/// The SDM's opcode map documents `/4` and lists `/6` as an alias; hardware
/// decodes the two identically, iced gives each its own `Code`, and remu64
/// routes `Mnemonic::Sal` to `execute_shl`. That routing is what these rows
/// check against the silicon, and it is the whole content of them — closing one
/// closes nothing else, because each of the twelve is a separate `Code`.
///
/// They are the reason this file needs [`encode`] at all: no spelling of the
/// assembler produces `/6`.
///
/// The count-1 rows keep OF; the CL and `imm8` rows do not. The CL rows carry
/// `cl_shift`, so CF leaves the comparison on the draws whose masked count
/// reaches the operand width — the same declaration `cases.rs` makes for the
/// `/4` CL rows, for the same reason.
#[test]
fn sal_is_shl_under_another_modrm_extension() {
    run(sal_forms());
}

/// The roster [`sal_is_shl_under_another_modrm_extension`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn sal_forms() -> Vec<Form> {
    vec![
        // D0 /6 and D1 /6 — the implicit count of 1, where OF is defined.
        form(
            "sal r8,1",
            by_code_imm(Code::Sal_rm8_1, Register::BL, 1),
            Code::Sal_rm8_1,
            SHIFT_1,
        ),
        form(
            "sal r16,1",
            by_code_imm(Code::Sal_rm16_1, Register::BX, 1),
            Code::Sal_rm16_1,
            SHIFT_1,
        ),
        form(
            "sal r32,1",
            by_code_imm(Code::Sal_rm32_1, Register::EBX, 1),
            Code::Sal_rm32_1,
            SHIFT_1,
        ),
        form(
            "sal r64,1",
            by_code_imm(Code::Sal_rm64_1, Register::RBX, 1),
            Code::Sal_rm64_1,
            SHIFT_1,
        ),
        // D2 /6 and D3 /6 — the count in CL, drawn per iteration.
        cl_form(
            "sal r8,cl",
            by_code_reg(Code::Sal_rm8_CL, Register::BL, Register::CL),
            Code::Sal_rm8_CL,
            SHIFT,
            8,
        ),
        cl_form(
            "sal r16,cl",
            by_code_reg(Code::Sal_rm16_CL, Register::BX, Register::CL),
            Code::Sal_rm16_CL,
            SHIFT,
            16,
        ),
        cl_form(
            "sal r32,cl",
            by_code_reg(Code::Sal_rm32_CL, Register::EBX, Register::CL),
            Code::Sal_rm32_CL,
            SHIFT,
            32,
        ),
        cl_form(
            "sal r64,cl",
            by_code_reg(Code::Sal_rm64_CL, Register::RBX, Register::CL),
            Code::Sal_rm64_CL,
            SHIFT,
            64,
        ),
        // C0 /6 ib and C1 /6 ib — the count above the mask. See property 1.
        form(
            "sal r8,37",
            by_code_imm(Code::Sal_rm8_imm8, Register::BL, COUNT_ABOVE_MASK as u32),
            Code::Sal_rm8_imm8,
            SHIFT,
        ),
        form(
            "sal r16,37",
            by_code_imm(Code::Sal_rm16_imm8, Register::BX, COUNT_ABOVE_MASK as u32),
            Code::Sal_rm16_imm8,
            SHIFT,
        ),
        form(
            "sal r32,37",
            by_code_imm(Code::Sal_rm32_imm8, Register::EBX, COUNT_ABOVE_MASK as u32),
            Code::Sal_rm32_imm8,
            SHIFT,
        ),
        form(
            "sal r64,37",
            by_code_imm(Code::Sal_rm64_imm8, Register::RBX, COUNT_ABOVE_MASK as u32),
            Code::Sal_rm64_imm8,
            SHIFT,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 2. The `imm8` count sources, every one of them above the mask.
// ---------------------------------------------------------------------------

/// The 24 `C0 /r ib` and `C1 /r ib` rows the census still had open, each with a
/// count of [`COUNT_ABOVE_MASK`].
///
/// The immediate does three jobs at once (property 1 in the module header):
/// on the narrow rows it separates a masked count from an unmasked one, on the
/// narrow rows it *also* separates a `0x1F` mask from a `0x3F` one, and on the
/// 64-bit rows it separates them the other way round — `37 & 0x3F` is 37 and
/// `37 & 0x1F` is 5, two visibly different shifts of the same drawn value.
///
/// For RCL and RCR it does a fourth: their count is reduced modulo the operand
/// width **plus one**, and 9, 17, 33 and 65 do not divide 32 or 64, so
/// `(37 & 0x1F) MOD 9 = 5` where an unmasked `37 MOD 9 = 1`. For plain ROL and
/// ROR the reduction *is* modulo the width, which the mask width is a multiple
/// of, so those four pairs are here to cover their rows and their claim about
/// the mask is made in [`a_masked_count_of_zero_changes_nothing`] instead.
///
/// OF is out of the comparison on every row — the count is 37, not 1 — and AF
/// stays in for the rotates, which do not affect it, and out for the shifts,
/// which leave it undefined.
#[test]
fn counts_above_the_mask() {
    run(imm8_forms());
}

/// The roster [`counts_above_the_mask`] runs. Split out so [`every_form`] can
/// assert what the whole file claims.
fn imm8_forms() -> Vec<Form> {
    vec![
        form(
            "sar r16,37",
            asm(|a| a.sar(bx, COUNT_ABOVE_MASK)),
            Code::Sar_rm16_imm8,
            SHIFT,
        ),
        form(
            "sar r32,37",
            asm(|a| a.sar(ebx, COUNT_ABOVE_MASK)),
            Code::Sar_rm32_imm8,
            SHIFT,
        ),
        form(
            "sar r64,37",
            asm(|a| a.sar(rbx, COUNT_ABOVE_MASK)),
            Code::Sar_rm64_imm8,
            SHIFT,
        ),
        form(
            "shl r8,37",
            asm(|a| a.shl(bl, COUNT_ABOVE_MASK)),
            Code::Shl_rm8_imm8,
            SHIFT,
        ),
        form(
            "shl r16,37",
            asm(|a| a.shl(bx, COUNT_ABOVE_MASK)),
            Code::Shl_rm16_imm8,
            SHIFT,
        ),
        form(
            "shr r8,37",
            asm(|a| a.shr(bl, COUNT_ABOVE_MASK)),
            Code::Shr_rm8_imm8,
            SHIFT,
        ),
        form(
            "shr r32,37",
            asm(|a| a.shr(ebx, COUNT_ABOVE_MASK)),
            Code::Shr_rm32_imm8,
            SHIFT,
        ),
        form(
            "shr r64,37",
            asm(|a| a.shr(rbx, COUNT_ABOVE_MASK)),
            Code::Shr_rm64_imm8,
            SHIFT,
        ),
        form(
            "rol r8,37",
            asm(|a| a.rol(bl, COUNT_ABOVE_MASK)),
            Code::Rol_rm8_imm8,
            ROTATE,
        ),
        form(
            "rol r16,37",
            asm(|a| a.rol(bx, COUNT_ABOVE_MASK)),
            Code::Rol_rm16_imm8,
            ROTATE,
        ),
        form(
            "rol r32,37",
            asm(|a| a.rol(ebx, COUNT_ABOVE_MASK)),
            Code::Rol_rm32_imm8,
            ROTATE,
        ),
        form(
            "rol r64,37",
            asm(|a| a.rol(rbx, COUNT_ABOVE_MASK)),
            Code::Rol_rm64_imm8,
            ROTATE,
        ),
        form(
            "ror r8,37",
            asm(|a| a.ror(bl, COUNT_ABOVE_MASK)),
            Code::Ror_rm8_imm8,
            ROTATE,
        ),
        form(
            "ror r16,37",
            asm(|a| a.ror(bx, COUNT_ABOVE_MASK)),
            Code::Ror_rm16_imm8,
            ROTATE,
        ),
        form(
            "ror r32,37",
            asm(|a| a.ror(ebx, COUNT_ABOVE_MASK)),
            Code::Ror_rm32_imm8,
            ROTATE,
        ),
        form(
            "ror r64,37",
            asm(|a| a.ror(rbx, COUNT_ABOVE_MASK)),
            Code::Ror_rm64_imm8,
            ROTATE,
        ),
        form(
            "rcl r8,37",
            asm(|a| a.rcl(bl, COUNT_ABOVE_MASK)),
            Code::Rcl_rm8_imm8,
            ROTATE,
        ),
        form(
            "rcl r16,37",
            asm(|a| a.rcl(bx, COUNT_ABOVE_MASK)),
            Code::Rcl_rm16_imm8,
            ROTATE,
        ),
        form(
            "rcl r32,37",
            asm(|a| a.rcl(ebx, COUNT_ABOVE_MASK)),
            Code::Rcl_rm32_imm8,
            ROTATE,
        ),
        form(
            "rcl r64,37",
            asm(|a| a.rcl(rbx, COUNT_ABOVE_MASK)),
            Code::Rcl_rm64_imm8,
            ROTATE,
        ),
        form(
            "rcr r8,37",
            asm(|a| a.rcr(bl, COUNT_ABOVE_MASK)),
            Code::Rcr_rm8_imm8,
            ROTATE,
        ),
        form(
            "rcr r16,37",
            asm(|a| a.rcr(bx, COUNT_ABOVE_MASK)),
            Code::Rcr_rm16_imm8,
            ROTATE,
        ),
        form(
            "rcr r32,37",
            asm(|a| a.rcr(ebx, COUNT_ABOVE_MASK)),
            Code::Rcr_rm32_imm8,
            ROTATE,
        ),
        form(
            "rcr r64,37",
            asm(|a| a.rcr(rbx, COUNT_ABOVE_MASK)),
            Code::Rcr_rm64_imm8,
            ROTATE,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 3. The count that masks to zero.
// ---------------------------------------------------------------------------

/// A count of zero is architecturally a no-op — the destination is rewritten
/// with the value it already held, and **not one flag moves**.
///
/// Every row here declares [`ALL`] six flags defined, which is the only place
/// in this file OF is compared on a count other than 1. That is not a widening:
/// at a masked count of zero OF is not left undefined, it is *preserved*, and
/// comparing it is how "unchanged" is told apart from "recomputed". The other
/// half of telling them apart is that the incoming flags are distinctive rather
/// than a fixed pattern — `gen_state` draws all six at random for every
/// iteration — so a handler that recomputed them from the unchanged result
/// would have to reproduce the six bits it was handed, which it can only do by
/// coincidence.
///
/// Most rows reach zero **through the mask**, which is why the immediate is 32
/// on a narrow operand and 64 on a wide one: they make the property-2 claim and
/// the property-1 claim in the same row, and they are the only rows that can
/// make the property-1 claim for plain ROL and ROR at all (see the module
/// header). Two rows use a literal `imm8` of 0, because an implementation could
/// mask correctly and still special-case only the literal zero.
///
/// The `Code`s here are all claimed by another roster in this file or already
/// covered by `cases.rs`; these rows exist for the property, not for the
/// census, and their names differ from every other row's for the reason the
/// module header gives.
#[test]
fn a_masked_count_of_zero_changes_nothing() {
    run(zero_count_forms());
}

/// The roster [`a_masked_count_of_zero_changes_nothing`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn zero_count_forms() -> Vec<Form> {
    vec![
        form(
            "shl r32,32 (masks to 0)",
            asm(|a| a.shl(ebx, MASKS_TO_ZERO_NARROW)),
            Code::Shl_rm32_imm8,
            ALL,
        ),
        form(
            "shl r64,64 (masks to 0)",
            asm(|a| a.shl(rbx, MASKS_TO_ZERO_WIDE)),
            Code::Shl_rm64_imm8,
            ALL,
        ),
        form(
            "shr r16,32 (masks to 0)",
            asm(|a| a.shr(bx, MASKS_TO_ZERO_NARROW)),
            Code::Shr_rm16_imm8,
            ALL,
        ),
        form(
            "sar r64,64 (masks to 0)",
            asm(|a| a.sar(rbx, MASKS_TO_ZERO_WIDE)),
            Code::Sar_rm64_imm8,
            ALL,
        ),
        form(
            "rol r32,32 (masks to 0)",
            asm(|a| a.rol(ebx, MASKS_TO_ZERO_NARROW)),
            Code::Rol_rm32_imm8,
            ALL,
        ),
        form(
            "rol r64,64 (masks to 0)",
            asm(|a| a.rol(rbx, MASKS_TO_ZERO_WIDE)),
            Code::Rol_rm64_imm8,
            ALL,
        ),
        form(
            "ror r8,32 (masks to 0)",
            asm(|a| a.ror(bl, MASKS_TO_ZERO_NARROW)),
            Code::Ror_rm8_imm8,
            ALL,
        ),
        form(
            "rcl r16,32 (masks to 0)",
            asm(|a| a.rcl(bx, MASKS_TO_ZERO_NARROW)),
            Code::Rcl_rm16_imm8,
            ALL,
        ),
        form(
            "rcr r64,64 (masks to 0)",
            asm(|a| a.rcr(rbx, MASKS_TO_ZERO_WIDE)),
            Code::Rcr_rm64_imm8,
            ALL,
        ),
        form(
            "shld r32,r32,32 (masks to 0)",
            asm(|a| a.shld(ebx, eax, MASKS_TO_ZERO_NARROW)),
            Code::Shld_rm32_r32_imm8,
            ALL,
        ),
        form(
            "shrd r64,r64,64 (masks to 0)",
            asm(|a| a.shrd(rbx, rax, MASKS_TO_ZERO_WIDE)),
            Code::Shrd_rm64_r64_imm8,
            ALL,
        ),
        // The literal zero, for an implementation that masks correctly and then
        // special-cases only the immediate it can see.
        form(
            "shl r32,0",
            asm(|a| a.shl(ebx, 0i32)),
            Code::Shl_rm32_imm8,
            ALL,
        ),
        form(
            "rcr r8,0",
            asm(|a| a.rcr(bl, 0i32)),
            Code::Rcr_rm8_imm8,
            ALL,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 4. The count-1 forms, where OF is defined.
// ---------------------------------------------------------------------------

/// `D0 /r` and `D1 /r` — the eleven remaining encodings whose count is not an
/// operand at all but part of the opcode.
///
/// These are the rows the gap list calls architecturally distinct rather than
/// another operand form, and OF is why: for a count of 1 the SDM *defines* it —
/// MSB XOR CF for a left shift or rotate, the two top bits XORed for a right
/// one — and for every other count it does not. So OF stays in the comparison
/// here and is out of it everywhere else in this file. Narrowing it here would
/// leave nothing behind that the CL rows in `cases.rs` do not already run.
///
/// The rotates additionally keep AF, ZF, SF and PF, which a rotate does not
/// affect: comparing them is how preservation is checked. The shifts leave AF
/// undefined and so leave it out.
#[test]
fn the_count_one_forms_define_of() {
    run(count_one_forms());
}

/// The roster [`the_count_one_forms_define_of`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn count_one_forms() -> Vec<Form> {
    vec![
        form("rol r16,1", asm(|a| a.rol(bx, 1i32)), Code::Rol_rm16_1, ALL),
        form(
            "rol r32,1",
            asm(|a| a.rol(ebx, 1i32)),
            Code::Rol_rm32_1,
            ALL,
        ),
        form("ror r16,1", asm(|a| a.ror(bx, 1i32)), Code::Ror_rm16_1, ALL),
        form(
            "ror r32,1",
            asm(|a| a.ror(ebx, 1i32)),
            Code::Ror_rm32_1,
            ALL,
        ),
        form("rcl r16,1", asm(|a| a.rcl(bx, 1i32)), Code::Rcl_rm16_1, ALL),
        form(
            "rcl r32,1",
            asm(|a| a.rcl(ebx, 1i32)),
            Code::Rcl_rm32_1,
            ALL,
        ),
        form("rcr r16,1", asm(|a| a.rcr(bx, 1i32)), Code::Rcr_rm16_1, ALL),
        form(
            "rcr r32,1",
            asm(|a| a.rcr(ebx, 1i32)),
            Code::Rcr_rm32_1,
            ALL,
        ),
        form(
            "sar r16,1",
            asm(|a| a.sar(bx, 1i32)),
            Code::Sar_rm16_1,
            SHIFT_1,
        ),
        form(
            "shl r16,1",
            asm(|a| a.shl(bx, 1i32)),
            Code::Shl_rm16_1,
            SHIFT_1,
        ),
        form(
            "shr r16,1",
            asm(|a| a.shr(bx, 1i32)),
            Code::Shr_rm16_1,
            SHIFT_1,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 5. SHLD and SHRD with an immediate count.
// ---------------------------------------------------------------------------

/// The four `0F A4` / `0F AC` rows: a double shift whose count is an immediate
/// rather than CL.
///
/// Three operands, and the bits shifted in come from the *second* register
/// rather than from zero or from the sign — so a handler that read the operands
/// the other way round, or that filled from the destination, produces a
/// different answer on essentially every draw. RBX and RAX are related by
/// `gen_state` in five draws out of sixteen and independent in the other
/// eleven, which is what makes that visible.
///
/// **The 16-bit rows are narrowed by construction, not by declaration.** The
/// SDM leaves a 16-bit double shift's *result* undefined once the masked count
/// exceeds 16 — not just a flag, the result — so `cases.rs` caps its CL rows
/// with `cl_max(16)`. An immediate is chosen rather than drawn, so these two
/// rows simply use [`COUNT_ABOVE_MASK_16`] = 43, whose masked value is 11:
/// above the mask, so the mask is still under test, and inside the range the
/// architecture defines. The 32- and 64-bit rows use [`COUNT_ABOVE_MASK`] = 37,
/// which is a shift by 5 for the 32-bit row and by 37 for the 64-bit one — the
/// two mask widths, told apart by one immediate — plus the two literal-zero
/// rows the family did not have.
///
/// OF is out on the first four: the count is not 1. It is **in** on the last
/// two, and that is the point of them. `SHLD`/`SHRD` at a count of zero is `IF
/// COUNT = 0 THEN no operation`, so every flag is preserved and all six are
/// comparable — measured on the host, `shld r32,r32,cl` at `CL = 0` came out
/// with `OF` exactly as it went in, both ways round. The file already had the
/// *masked*-to-zero rows (`shld r32,r32,32`, `shrd r64,r64,64`); what it did
/// not have is the literal zero, which is the immediate an implementation that
/// masks correctly and then special-cases only the value it can see would get
/// wrong — the same argument the `shl r32,0` and `rcr r8,0` rows already make
/// for the single shifts, applied to the family that had a live `OF` bug.
#[test]
fn double_shifts_with_an_immediate_count() {
    run(double_shift_forms())
}

/// The roster [`double_shifts_with_an_immediate_count`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn double_shift_forms() -> Vec<Form> {
    vec![
        form(
            "shld r16,r16,43",
            asm(|a| a.shld(bx, ax, COUNT_ABOVE_MASK_16)),
            Code::Shld_rm16_r16_imm8,
            SHIFT,
        ),
        form(
            "shld r32,r32,37",
            asm(|a| a.shld(ebx, eax, COUNT_ABOVE_MASK)),
            Code::Shld_rm32_r32_imm8,
            SHIFT,
        ),
        form(
            "shrd r16,r16,43",
            asm(|a| a.shrd(bx, ax, COUNT_ABOVE_MASK_16)),
            Code::Shrd_rm16_r16_imm8,
            SHIFT,
        ),
        form(
            "shrd r64,r64,37",
            asm(|a| a.shrd(rbx, rax, COUNT_ABOVE_MASK)),
            Code::Shrd_rm64_r64_imm8,
            SHIFT,
        ),
        form(
            "shld r32,r32,0",
            asm(|a| a.shld(ebx, eax, 0i32)),
            Code::Shld_rm32_r32_imm8,
            ALL,
        ),
        form(
            "shrd r64,r64,0",
            asm(|a| a.shrd(rbx, rax, 0i32)),
            Code::Shrd_rm64_r64_imm8,
            ALL,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 6. CMOVcc — every condition the census still had open, at every width.
// ---------------------------------------------------------------------------

/// The 39 `0F 4x /r` rows: sixteen conditions at three widths, less the nine
/// pairs `cases.rs` already runs.
///
/// `CMOVcc` writes no flags, so every row keeps all six in the comparison and
/// what they check is preservation.
///
/// The destination is `B` and the source is `A`, the mirror of `cases.rs`,
/// which pins both register files and keeps every name in this roster distinct
/// from every name in that one — two cases sharing a name would share an RNG
/// stream, and `seed_for` would hand them the identical inputs.
///
/// The 32-bit rows carry the trap: RBX is drawn full width, so a false
/// condition must still clear bits 63:32 of it, and roughly half the draws have
/// a false condition because the flags are drawn too. That makes these rows
/// *able* to see it; [`cmovcc_writes_even_when_the_condition_is_false`] is the
/// case that makes them see it on every draw.
#[test]
fn cmovcc_every_condition_and_width() {
    run(cmov_forms());
}

/// The roster [`cmovcc_every_condition_and_width`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn cmov_forms() -> Vec<Form> {
    vec![
        form(
            "cmova r16,r16",
            asm(|a| a.cmova(bx, ax)),
            Code::Cmova_r16_rm16,
            ALL,
        ),
        form(
            "cmova r32,r32",
            asm(|a| a.cmova(ebx, eax)),
            Code::Cmova_r32_rm32,
            ALL,
        ),
        form(
            "cmova r64,r64",
            asm(|a| a.cmova(rbx, rax)),
            Code::Cmova_r64_rm64,
            ALL,
        ),
        form(
            "cmovae r16,r16",
            asm(|a| a.cmovae(bx, ax)),
            Code::Cmovae_r16_rm16,
            ALL,
        ),
        form(
            "cmovae r32,r32",
            asm(|a| a.cmovae(ebx, eax)),
            Code::Cmovae_r32_rm32,
            ALL,
        ),
        form(
            "cmovae r64,r64",
            asm(|a| a.cmovae(rbx, rax)),
            Code::Cmovae_r64_rm64,
            ALL,
        ),
        form(
            "cmovb r16,r16",
            asm(|a| a.cmovb(bx, ax)),
            Code::Cmovb_r16_rm16,
            ALL,
        ),
        form(
            "cmovb r32,r32",
            asm(|a| a.cmovb(ebx, eax)),
            Code::Cmovb_r32_rm32,
            ALL,
        ),
        form(
            "cmovbe r16,r16",
            asm(|a| a.cmovbe(bx, ax)),
            Code::Cmovbe_r16_rm16,
            ALL,
        ),
        form(
            "cmovbe r64,r64",
            asm(|a| a.cmovbe(rbx, rax)),
            Code::Cmovbe_r64_rm64,
            ALL,
        ),
        form(
            "cmove r16,r16",
            asm(|a| a.cmove(bx, ax)),
            Code::Cmove_r16_rm16,
            ALL,
        ),
        form(
            "cmove r32,r32",
            asm(|a| a.cmove(ebx, eax)),
            Code::Cmove_r32_rm32,
            ALL,
        ),
        form(
            "cmovg r16,r16",
            asm(|a| a.cmovg(bx, ax)),
            Code::Cmovg_r16_rm16,
            ALL,
        ),
        form(
            "cmovg r32,r32",
            asm(|a| a.cmovg(ebx, eax)),
            Code::Cmovg_r32_rm32,
            ALL,
        ),
        form(
            "cmovg r64,r64",
            asm(|a| a.cmovg(rbx, rax)),
            Code::Cmovg_r64_rm64,
            ALL,
        ),
        form(
            "cmovge r16,r16",
            asm(|a| a.cmovge(bx, ax)),
            Code::Cmovge_r16_rm16,
            ALL,
        ),
        form(
            "cmovge r32,r32",
            asm(|a| a.cmovge(ebx, eax)),
            Code::Cmovge_r32_rm32,
            ALL,
        ),
        form(
            "cmovge r64,r64",
            asm(|a| a.cmovge(rbx, rax)),
            Code::Cmovge_r64_rm64,
            ALL,
        ),
        form(
            "cmovl r16,r16",
            asm(|a| a.cmovl(bx, ax)),
            Code::Cmovl_r16_rm16,
            ALL,
        ),
        form(
            "cmovl r32,r32",
            asm(|a| a.cmovl(ebx, eax)),
            Code::Cmovl_r32_rm32,
            ALL,
        ),
        form(
            "cmovle r16,r16",
            asm(|a| a.cmovle(bx, ax)),
            Code::Cmovle_r16_rm16,
            ALL,
        ),
        form(
            "cmovle r64,r64",
            asm(|a| a.cmovle(rbx, rax)),
            Code::Cmovle_r64_rm64,
            ALL,
        ),
        form(
            "cmovne r16,r16",
            asm(|a| a.cmovne(bx, ax)),
            Code::Cmovne_r16_rm16,
            ALL,
        ),
        form(
            "cmovne r32,r32",
            asm(|a| a.cmovne(ebx, eax)),
            Code::Cmovne_r32_rm32,
            ALL,
        ),
        form(
            "cmovno r16,r16",
            asm(|a| a.cmovno(bx, ax)),
            Code::Cmovno_r16_rm16,
            ALL,
        ),
        form(
            "cmovno r32,r32",
            asm(|a| a.cmovno(ebx, eax)),
            Code::Cmovno_r32_rm32,
            ALL,
        ),
        form(
            "cmovno r64,r64",
            asm(|a| a.cmovno(rbx, rax)),
            Code::Cmovno_r64_rm64,
            ALL,
        ),
        form(
            "cmovnp r16,r16",
            asm(|a| a.cmovnp(bx, ax)),
            Code::Cmovnp_r16_rm16,
            ALL,
        ),
        form(
            "cmovnp r32,r32",
            asm(|a| a.cmovnp(ebx, eax)),
            Code::Cmovnp_r32_rm32,
            ALL,
        ),
        form(
            "cmovnp r64,r64",
            asm(|a| a.cmovnp(rbx, rax)),
            Code::Cmovnp_r64_rm64,
            ALL,
        ),
        form(
            "cmovns r16,r16",
            asm(|a| a.cmovns(bx, ax)),
            Code::Cmovns_r16_rm16,
            ALL,
        ),
        form(
            "cmovns r32,r32",
            asm(|a| a.cmovns(ebx, eax)),
            Code::Cmovns_r32_rm32,
            ALL,
        ),
        form(
            "cmovns r64,r64",
            asm(|a| a.cmovns(rbx, rax)),
            Code::Cmovns_r64_rm64,
            ALL,
        ),
        form(
            "cmovo r16,r16",
            asm(|a| a.cmovo(bx, ax)),
            Code::Cmovo_r16_rm16,
            ALL,
        ),
        form(
            "cmovo r32,r32",
            asm(|a| a.cmovo(ebx, eax)),
            Code::Cmovo_r32_rm32,
            ALL,
        ),
        form(
            "cmovp r16,r16",
            asm(|a| a.cmovp(bx, ax)),
            Code::Cmovp_r16_rm16,
            ALL,
        ),
        form(
            "cmovp r64,r64",
            asm(|a| a.cmovp(rbx, rax)),
            Code::Cmovp_r64_rm64,
            ALL,
        ),
        form(
            "cmovs r16,r16",
            asm(|a| a.cmovs(bx, ax)),
            Code::Cmovs_r16_rm16,
            ALL,
        ),
        form(
            "cmovs r32,r32",
            asm(|a| a.cmovs(ebx, eax)),
            Code::Cmovs_r32_rm32,
            ALL,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 7. The trap: a false condition still writes, at 32 bits and only at 32 bits.
// ---------------------------------------------------------------------------

/// `xor ecx, ecx` pins ZF to 1, so the `CMOVcc` after it takes a **known**
/// direction on every single draw instead of on about half of them.
///
/// Three claims out of one setup:
///
/// - `cmovne ebx, eax` is **false** on every draw, and must still write EBX,
///   which in 64-bit mode clears bits 63:32 of RBX. RBX is drawn full width, so
///   its upper half is non-zero on essentially every draw and an implementation
///   that returned early on a false condition leaves it there. This is the
///   named case for the trap.
/// - `cmovne bx, ax` is false on every draw too, and must leave RBX **entirely**
///   alone — the opposite rule, from the identical setup, so an implementation
///   cannot satisfy both by picking one write-back rule for all widths.
/// - `cmove ebx, eax` is **true** on every draw, which is the control: it says
///   the zero-extension the first row demands is the zero-extension of the
///   *moved* value and not of whatever was already there.
///
/// The flags declared are XOR's, which leaves AF undefined; that is the flag
/// set for the whole two-instruction blob, since `CMOVcc` writes none of its
/// own.
#[test]
fn cmovcc_writes_even_when_the_condition_is_false() {
    run(cmov_false_forms());
}

/// The roster [`cmovcc_writes_even_when_the_condition_is_false`] runs. Split
/// out so [`every_form`] can assert what the whole file claims.
///
/// The `Code` each row claims is the `CMOVcc`, not the `XOR` — these blobs are
/// two instructions, and [`the_shift_and_condition_roster_covers_the_encodings_it_claims`]
/// checks the last one.
fn cmov_false_forms() -> Vec<Form> {
    /// XOR defines CF, PF, ZF, SF and OF, and leaves AF undefined.
    const XOR_FLAGS: u64 = CF | PF | ZF | SF | OF;
    vec![
        form(
            "xor ecx,ecx; cmovne r32 (false, must still zero-extend)",
            asm(|a| {
                a.xor(ecx, ecx)?;
                a.cmovne(ebx, eax)
            }),
            Code::Cmovne_r32_rm32,
            XOR_FLAGS,
        ),
        form(
            "xor ecx,ecx; cmovne r16 (false, must touch nothing)",
            asm(|a| {
                a.xor(ecx, ecx)?;
                a.cmovne(bx, ax)
            }),
            Code::Cmovne_r16_rm16,
            XOR_FLAGS,
        ),
        form(
            "xor ecx,ecx; cmove r32 (true, moves and zero-extends)",
            asm(|a| {
                a.xor(ecx, ecx)?;
                a.cmove(ebx, eax)
            }),
            Code::Cmove_r32_rm32,
            XOR_FLAGS,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 8. SETcc — one byte, and 56 bits that must not move.
// ---------------------------------------------------------------------------

/// The eight `0F 9x /r` rows the census still had open.
///
/// The destination is `BL`, a byte of a register `gen_state` draws full width,
/// so the 56 bits above it are non-zero on essentially every draw and must come
/// out unchanged — whichever way the condition goes, because `SETcc` writes a
/// zero byte just as literally as a one. An implementation that wrote the whole
/// register would put `0` or `1` into RBX and lose all of them; one that wrote
/// only when the condition held would leave a stale byte. Both are register
/// divergences on the first draw.
///
/// `SETcc` writes no flags, so all six stay in the comparison as a preservation
/// check.
///
/// `cases.rs` runs the other eight conditions into `AL`, so the sixteen are
/// split across two register files and no name appears twice.
#[test]
fn setcc_writes_one_byte_and_leaves_the_rest() {
    run(setcc_forms());
}

/// The roster [`setcc_writes_one_byte_and_leaves_the_rest`] runs. Split out so
/// [`every_form`] can assert what the whole file claims.
fn setcc_forms() -> Vec<Form> {
    vec![
        form("seta r8", asm(|a| a.seta(bl)), Code::Seta_rm8, ALL),
        form("setae r8", asm(|a| a.setae(bl)), Code::Setae_rm8, ALL),
        form("setg r8", asm(|a| a.setg(bl)), Code::Setg_rm8, ALL),
        form("setge r8", asm(|a| a.setge(bl)), Code::Setge_rm8, ALL),
        form("setne r8", asm(|a| a.setne(bl)), Code::Setne_rm8, ALL),
        form("setno r8", asm(|a| a.setno(bl)), Code::Setno_rm8, ALL),
        form("setnp r8", asm(|a| a.setnp(bl)), Code::Setnp_rm8, ALL),
        form("setns r8", asm(|a| a.setns(bl)), Code::Setns_rm8, ALL),
    ]
}

// ---------------------------------------------------------------------------
// The assertions that make the rest of this file mean anything.
// ---------------------------------------------------------------------------

/// Every case above assembles to the encoding it names.
///
/// This roster's subject is *which count source and which condition ran*, and
/// the assembler picks between them by rules that are easy to be wrong about:
/// `a.shl(bx, 1i32)` produces `Shl_rm16_1` and `a.shl(bx, 2i32)` produces
/// `Shl_rm16_imm8`, two different `Code`s from one spelling, so a roster that
/// meant to cover both and wrote `1` twice would cover one of them twice and
/// still be green. `alu_forms.rs` makes the same argument and found a case in
/// `cases.rs` that had been assembling the wrong encoding for its whole life.
///
/// The check is on the **last** instruction of the blob rather than the first,
/// because three of the cases are a two-instruction sequence whose subject is
/// the second one. The bytes must decode with nothing left over, so a claim
/// cannot be satisfied by a prefix of the blob.
///
/// Every mismatch is collected rather than the first one panicking: when this
/// fails it usually fails for a whole group at once.
#[test]
fn the_shift_and_condition_roster_covers_the_encodings_it_claims() {
    let mut wrong = Vec::new();
    for form in every_form() {
        let mut decoder = Decoder::with_ip(64, &form.bytes, 0x1000, DecoderOptions::NONE);
        let mut last = None;
        let mut consumed = 0usize;
        while decoder.can_decode() {
            let inst = decoder.decode();
            consumed += inst.len();
            last = Some(inst);
        }
        if consumed != form.bytes.len() {
            wrong.push(format!(
                "  {}: {} bytes assembled but {consumed} decoded",
                form.name,
                form.bytes.len(),
            ));
            continue;
        }
        match last {
            Some(inst) if inst.code() == form.code => {}
            Some(inst) => wrong.push(format!(
                "  {}: claims {:?} but its last instruction is {:?}",
                form.name,
                form.code,
                inst.code()
            )),
            None => wrong.push(format!("  {}: assembled to nothing", form.name)),
        }
    }
    assert!(
        wrong.is_empty(),
        "\n{} shift/condition case(s) do not assemble to the encoding they name:\n{}\n",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The 98 rows this batch is defined by, plus three the gap list did not name.
///
/// The number is asserted rather than described: the batch is a census gap list
/// of 98 `CODE64` rows — 51 shift and rotate, 39 `CMOVcc`, 8 `SETcc` — and a
/// roster that quietly lost one would leave that row uncovered while every test
/// here still passed. The census's covered floor would catch it, but as a
/// number nobody can attribute; this catches it by name.
///
/// **101, not 98.** [`ALREADY_COVERED`] are three encodings the census does
/// *not* list as gaps, and the reason they are here is the reason
/// `alu_forms.rs` gives for `And_rm32_imm8`: what covers a row matters as much
/// as whether something does. Each of the three is covered by exactly one case
/// in `cases.rs` — `shl r32,31`, `shl r64,63` and `shr r16,15` — and every one
/// of those counts is fixed, non-zero and below its mask, which is precisely
/// the input that cannot see either property
/// [`a_masked_count_of_zero_changes_nothing`] is about. Three rows there close
/// the hole without claiming any new census coverage, and this test names them
/// so nobody has to work out later why the count is not 98.
///
/// It counts **distinct** `Code`s, so the other property-only rows — the rest
/// of the zero-count roster, and
/// [`cmovcc_writes_even_when_the_condition_is_false`], all of which reuse an
/// encoding another roster in this file already claims — cannot pad the number.
#[test]
fn the_roster_claims_ninety_eight_gap_rows_and_three_more() {
    use std::collections::BTreeSet;

    /// Encodings this file runs that were **not** in the census gap list. See
    /// the doc comment above for why each is here anyway.
    const ALREADY_COVERED: [Code; 3] = [
        Code::Shl_rm32_imm8,
        Code::Shl_rm64_imm8,
        Code::Shr_rm16_imm8,
    ];

    let claimed: BTreeSet<Code> = every_form().into_iter().map(|f| f.code).collect();
    for code in ALREADY_COVERED {
        assert!(
            claimed.contains(&code),
            "{code:?} is named as one of the three non-gap rows this file adds, \
             but no case claims it any more"
        );
    }
    assert_eq!(
        claimed.len(),
        98 + ALREADY_COVERED.len(),
        "this file is the census's 98-row shift/CMOVcc/SETcc gap batch plus \
         {ALREADY_COVERED:?}; it now claims {} distinct encodings",
        claimed.len()
    );
}

/// No two cases in this file share a name.
///
/// `seed_for` derives a case's entire RNG stream from its name, so two cases
/// with one name draw the *identical* input sequence: the second buys nothing
/// and a divergence line cannot say which of the two produced it. This is not
/// hypothetical and it is not rare — `avx.rs` carried `vmpsadbw ymm 0x38`
/// under one name in **four** separate tests, so three of them re-drew the
/// first one's inputs, and `packed.rs` had `pminud` twice. Both were found and
/// renamed by the waves that tripped over them, which is what makes this worth
/// asserting rather than intending.
///
/// This can only speak for this file. The cross-file half is in the naming
/// convention the module header describes: every destination here is a `B`
/// register where `cases.rs` uses an `A` one.
#[test]
fn no_two_cases_in_this_file_share_a_name() {
    use std::collections::BTreeSet;

    let mut seen = BTreeSet::new();
    let mut repeated = Vec::new();
    for form in every_form() {
        if !seen.insert(form.name) {
            repeated.push(form.name);
        }
    }
    assert!(
        repeated.is_empty(),
        "these case names appear more than once, so they share an RNG stream: {repeated:?}"
    );
}

/// The union of every roster in this file, for the three tests above.
///
/// Kept as one function rather than a shared constant because each roster is
/// built by running the assembler, and a `const` cannot.
fn every_form() -> Vec<Form> {
    let mut all = Vec::new();
    all.extend(sal_forms());
    all.extend(imm8_forms());
    all.extend(zero_count_forms());
    all.extend(count_one_forms());
    all.extend(double_shift_forms());
    all.extend(cmov_forms());
    all.extend(cmov_false_forms());
    all.extend(setcc_forms());
    all
}
