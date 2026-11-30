//! The same count sources and condition codes, one mode down: the 128 `CODE32`
//! shift, rotate, `CMOVcc` and `SETcc` rows that are the twins of the 98
//! `CODE64` rows in `shift_cond_forms.rs`.
//!
//! # What this buys, and what it does not
//!
//! Not the arithmetic, and not the flags — `shift_cond_forms.rs` and `cases.rs`
//! run those against the silicon at 64 bits, through handlers that do not
//! branch on the engine mode: `execute_shl` takes its operand size from the
//! decoded instruction, not from `EngineMode`. `stack32.rs` makes the argument
//! against re-running a shared handler in a second mode, and it is a good one.
//!
//! What is *not* shared, and is what these rows are pointed at:
//!
//! - **The decode is a different decode.** remu64 decodes at bitness 32 here,
//!   through `Engine`'s Mode32 path, and iced's 32-bit decoder is a different
//!   table from its 64-bit one. `D3 /6` reaches `Sal_rm32_CL` in both, but
//!   nothing had ever checked that it does — the whole `CODE32` half of the
//!   census stood at 55 covered rows out of 2,257 before this file, and not one
//!   of them was a shift or a conditional.
//! - **The dispatch is reached with a different register file.** Eight GPRs,
//!   compared 32 bits wide, out of a state `narrow_to_mode32` builds. A handler
//!   that read a count or a condition out of the wrong place in that state has
//!   nothing at 64 bits to disagree with it.
//!
//! So the claim here is narrow and it is stated rather than implied: these 128
//! rows compare decode, dispatch and architectural outputs at bitness 32.
//! On Windows x64 the fixed WHP catalogue runs them in a protected-mode
//! guest; the legacy compatibility-mode oracle is the hardware fallback.
//!
//! # The two rules that shape the roster
//!
//! **Counts.** Every `imm8` row uses [`COUNT_ABOVE_MASK`] = 37 for the same
//! reason `shift_cond_forms.rs` does: the count is masked to five bits, `37 &
//! 0x1F` is 5, and an unmasked implementation shifts a byte or a word by 37.
//! There is no 64-bit operand in this mode, so the six-bit half of that
//! property has nowhere to appear and does not.
//!
//! A word double shift has a specified result up to and **including 16**.
//! The two original sequences bound the count to 0..=15 with an AND;
//! retain them as sequence coverage. A separate direct-instruction group
//! supplies all defined CL values without changing flags in a preamble.
//!
//! # Naming
//!
//! Every case here names its **concrete 32-bit register** — `shl ebx,37`,
//! `cmova bx,ax` — where `shift_cond_forms.rs` names the register *class*
//! (`shl r32,37`). That is not decoration: `seed_for` derives a case's whole
//! RNG stream from its name, so a name shared with a 64-bit case would hand the
//! two the identical inputs and a divergence line could not say which mode
//! produced it. `stack32.rs` already spells its registers this way, so the
//! convention is the file's, not a new one.
//!
//! # What is deliberately not here
//!
//! **The zero-count rows.** `shift_cond_forms.rs` pins that property with fixed
//! immediates at 64 bits, and it is not a mode-dependent property — the
//! `shift_count == 0` early return in each handler is the same line. The CL
//! rows below reach a zero count anyway, and often: `gen_value` biases the low
//! bits of the drawn count toward 0, 1, 31 and 32.

#![cfg(test)]

use std::collections::BTreeSet;

use iced_x86::code_asm::*;
use iced_x86::{Code, Encoder, Instruction, Register};

use crate::stack32::verify_codes32;
use crate::state::RCX_INDEX;
use crate::{AF, CF, Case, FixedGroup, OF, PF, SF, SelectorReach, ZF, asm32};

/// SHL/SHR/SAR/SAL with a count other than 1: AF and OF are both undefined.
const SHIFT: u64 = CF | PF | ZF | SF;
/// The same with a count of exactly 1, where OF becomes defined.
const SHIFT_1: u64 = CF | PF | ZF | SF | OF;
/// ROL/ROR/RCL/RCR with a count other than 1: SF, ZF, AF and PF are unaffected
/// and comparing them checks preservation; OF is undefined.
const ROTATE: u64 = CF | PF | AF | ZF | SF;
/// Every flag the harness compares — the count-1 rotates, `CMOVcc` and `SETcc`,
/// none of which may lose one.
const ALL: u64 = CF | PF | AF | ZF | SF | OF;

/// A count above the five-bit mask. `37 & 0x1F` is 5.
const COUNT_ABOVE_MASK: i32 = 37;
/// The same for a 16-bit `SHLD`/`SHRD`, where the masked count must also stay
/// at or below 16 or the SDM stops defining the result. `43 & 0x1F` is 11.
const COUNT_ABOVE_MASK_16: i32 = 43;

/// A roster under construction: the cases, and the distinct encodings they
/// claim.
///
/// The `Code` is checked at construction rather than by a separate test —
/// [`verify_codes32`] decodes the assembled bytes back **at bitness 32** and
/// panics unless they are exactly the encodings the row names. That is
/// `stack32.rs`'s `one`, and it matters more here than in a 64-bit roster: the
/// same mnemonic can encode differently at the two bitnesses and the same bytes
/// can decode as different instructions, so a Mode32 case built without that
/// check is the one way this design fails silently.
#[derive(Default)]
struct Roster {
    cases: Vec<Case>,
    codes: BTreeSet<Code>,
    names: Vec<String>,
}

impl Roster {
    /// One single-instruction row.
    fn one(
        &mut self,
        name: &str,
        code: Code,
        flags: u64,
        f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) {
        let bytes = asm32(f);
        verify_codes32(&bytes, name, &[code]);
        self.record(name, code);
        self.cases.push(Case::mode32(name, bytes).defined(flags));
    }

    /// One CL-count row: `width` is the operand width whose overshoot takes CF
    /// out of the comparison, which is where the SDM stops defining it.
    fn one_cl(
        &mut self,
        name: &str,
        code: Code,
        flags: u64,
        width: u64,
        f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) {
        let bytes = asm32(f);
        verify_codes32(&bytes, name, &[code]);
        self.record(name, code);
        self.cases.push(
            Case::mode32(name, bytes)
                .defined(flags)
                .cl_shift(width)
                .of_by_count(width, 0xFF)
                .with_direct_shift_af()
                .selector(drawn_cl_count(width)),
        );
    }

    /// One row whose count is drawn out of CL but whose CF stays in the
    /// comparison at every count.
    ///
    /// `cl_shift` is what drops CF on the draws the SDM stops defining it for,
    /// and it is a **shift** rule: SAR's CF is the last bit shifted out and is
    /// defined however large the count is, and a rotate's CF is defined at
    /// every count too. Those rows therefore want the count tally without the
    /// CF narrowing, which is the difference between this and
    /// [`Roster::one_cl`].
    fn one_counted(
        &mut self,
        name: &str,
        code: Code,
        flags: u64,
        width: u64,
        f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) {
        let bytes = asm32(f);
        verify_codes32(&bytes, name, &[code]);
        self.record(name, code);
        self.cases.push(
            Case::mode32(name, bytes)
                .defined(flags)
                .of_by_count(width, 0xFF)
                .with_direct_shift_af()
                .selector(drawn_cl_count(width)),
        );
    }

    /// The same for a double shift reached through a preamble that has already
    /// narrowed the count.
    ///
    /// Both callers are that shape, so the count parameters are not optional:
    /// `reads` is what is left of ECX by the time the subject reads it —
    /// `0x0F` for the two `and ecx, 15` rows — and both the tally and the
    /// per-draw `OF` rule claim only the counts those bits can still produce.
    /// See [`SelectorReach::drawn_count`] and [`Case::of_by_count`].
    fn sequence(
        &mut self,
        name: &str,
        codes: &[Code],
        width: u64,
        reads: u64,
        f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) {
        let bytes = asm32(f);
        verify_codes32(&bytes, name, codes);
        self.record(name, *codes.last().expect("a sequence names its subject"));
        self.cases.push(
            Case::mode32(name, bytes)
                .defined(SHIFT)
                .of_by_count(width, reads)
                .selector(SelectorReach::drawn_count(width, RCX_INDEX, reads)),
        );
    }

    /// One row whose bytes were built by naming a `Code` instead of by the
    /// assembler — the nine `SAL` rows, which are the `/6` alias of `SHL` and
    /// which no spelling of the assembler will choose.
    fn by_code(&mut self, name: &str, code: Code, flags: u64, op0: Register, op1: SalCount) {
        let inst = match op1 {
            SalCount::One => Instruction::with2(code, op0, 1u32),
            SalCount::Cl => Instruction::with2(code, op0, Register::CL),
            SalCount::Imm(imm) => Instruction::with2(code, op0, imm),
        }
        .expect("build SAL form by Code");
        let mut encoder = Encoder::new(32);
        encoder
            .encode(&inst, 0)
            .expect("encode SAL form at bitness 32");
        let bytes = encoder.take_buffer();
        verify_codes32(&bytes, name, &[code]);
        self.record(name, code);
        let case = Case::mode32(name, bytes).defined(flags);
        self.cases.push(match op1 {
            SalCount::Cl => {
                let width = sal_width(code);
                case.cl_shift(width)
                    .of_by_count(width, 0xFF)
                    .with_direct_shift_af()
                    .selector(drawn_cl_count(width))
            }
            _ => case,
        });
    }

    fn record(&mut self, name: &str, code: Code) {
        self.codes.insert(code);
        self.names.push(name.to_string());
    }
}

/// Which of `SAL`'s three count sources a row uses.
enum SalCount {
    /// `D0 /6`, `D1 /6` — the count is part of the opcode.
    One,
    /// `D2 /6`, `D3 /6`.
    Cl,
    /// `C0 /6 ib`, `C1 /6 ib`.
    Imm(u32),
}

/// The count classes a **drawn** `CL` count over a `width`-bit operand has to
/// land in.
///
/// `D2`/`D3` and their `SAL` aliases read **CL and nothing above it**, so a bit
/// set in ECX above bit 7 is not part of the count. Which classes that leaves,
/// and the argument for the ones it subtracts at 32 bits, is
/// [`SelectorReach::drawn_count`].
///
/// The `imm8` and `_1` rows carry no tally: their count is in the encoding, so
/// it lands in the same class on every draw and a tally over it would restate
/// the immediate rather than measure the run.
fn drawn_cl_count(width: u64) -> SelectorReach {
    SelectorReach::drawn_count(width, RCX_INDEX, 0xFF)
}

/// The operand width, in bits, of a `SAL ..., CL` encoding — for `cl_shift`.
fn sal_width(code: Code) -> u64 {
    match code {
        Code::Sal_rm8_CL => 8,
        Code::Sal_rm16_CL => 16,
        Code::Sal_rm32_CL => 32,
        other => panic!("{other:?} is not a SAL CL form"),
    }
}

// Appended *after* every original seeded draw. For the CL forms qualify
// all 256 input bytes with each incoming CF, not just masked-count classes.
static RAW_CL_CF: [(u8, bool); 512] = {
    let mut pairs = [(0, false); 512];
    let mut i = 0;
    while i < pairs.len() {
        pairs[i] = ((i / 2) as u8, i % 2 == 1);
        i += 1;
    }
    pairs
};

fn counted_cases(mut roster: Roster) -> Vec<Case> {
    for case in &mut roster.cases {
        if case.selector.is_some() {
            case.cl_cf_tail = &RAW_CL_CF;
        }
    }
    roster.cases
}

// ---------------------------------------------------------------------------
// 1. The shifts: SHL, SHR, SAR and SAL's `/6` alias, at three widths and three
//    count sources.
// ---------------------------------------------------------------------------

/// 36 rows: `{SHL, SHR, SAR, SAL} x {r8, r16, r32} x {1, CL, imm8}`.
///
/// The count-1 rows keep OF, which the SDM defines only there. The CL rows
/// carry `cl_shift`, so CF leaves the comparison on the draws whose masked
/// count reaches the operand width. The `imm8` rows use [`COUNT_ABOVE_MASK`],
/// so an implementation that used the raw count shifts a byte by 37 where the
/// architecture shifts it by 5.
///
/// The nine `SAL` rows are `/6`, an alias of `/4` the SDM's opcode map lists
/// and no assembler will emit; they are built by naming the `Code`, and
/// [`verify_codes32`] decodes them back at bitness 32 to check that `/6` is
/// what came out.
#[test]
fn shifts_at_bitness_32() {
    crate::run_fixed_group(FixedGroup::Shifts, counted_cases(shift_roster()));
}

/// The roster [`shifts_at_bitness_32`] runs. Split out so the two whole-file
/// assertions at the bottom can see what it claims.
fn shift_roster() -> Roster {
    let mut r = Roster::default();

    r.one("shl bl,1", Code::Shl_rm8_1, SHIFT_1, |a| a.shl(bl, 1i32));
    r.one("shl bx,1", Code::Shl_rm16_1, SHIFT_1, |a| a.shl(bx, 1i32));
    r.one("shl ebx,1", Code::Shl_rm32_1, SHIFT_1, |a| a.shl(ebx, 1i32));
    r.one_cl("shl bl,cl", Code::Shl_rm8_CL, SHIFT, 8, |a| a.shl(bl, cl));
    r.one_cl("shl bx,cl", Code::Shl_rm16_CL, SHIFT, 16, |a| a.shl(bx, cl));
    r.one_cl("shl ebx,cl", Code::Shl_rm32_CL, SHIFT, 32, |a| {
        a.shl(ebx, cl)
    });
    r.one("shl bl,37", Code::Shl_rm8_imm8, SHIFT, |a| {
        a.shl(bl, COUNT_ABOVE_MASK)
    });
    r.one("shl bx,37", Code::Shl_rm16_imm8, SHIFT, |a| {
        a.shl(bx, COUNT_ABOVE_MASK)
    });
    r.one("shl ebx,37", Code::Shl_rm32_imm8, SHIFT, |a| {
        a.shl(ebx, COUNT_ABOVE_MASK)
    });

    r.one("shr bl,1", Code::Shr_rm8_1, SHIFT_1, |a| a.shr(bl, 1i32));
    r.one("shr bx,1", Code::Shr_rm16_1, SHIFT_1, |a| a.shr(bx, 1i32));
    r.one("shr ebx,1", Code::Shr_rm32_1, SHIFT_1, |a| a.shr(ebx, 1i32));
    r.one_cl("shr bl,cl", Code::Shr_rm8_CL, SHIFT, 8, |a| a.shr(bl, cl));
    r.one_cl("shr bx,cl", Code::Shr_rm16_CL, SHIFT, 16, |a| a.shr(bx, cl));
    r.one_cl("shr ebx,cl", Code::Shr_rm32_CL, SHIFT, 32, |a| {
        a.shr(ebx, cl)
    });
    r.one("shr bl,37", Code::Shr_rm8_imm8, SHIFT, |a| {
        a.shr(bl, COUNT_ABOVE_MASK)
    });
    r.one("shr bx,37", Code::Shr_rm16_imm8, SHIFT, |a| {
        a.shr(bx, COUNT_ABOVE_MASK)
    });
    r.one("shr ebx,37", Code::Shr_rm32_imm8, SHIFT, |a| {
        a.shr(ebx, COUNT_ABOVE_MASK)
    });

    r.one("sar bl,1", Code::Sar_rm8_1, SHIFT_1, |a| a.sar(bl, 1i32));
    r.one("sar bx,1", Code::Sar_rm16_1, SHIFT_1, |a| a.sar(bx, 1i32));
    r.one("sar ebx,1", Code::Sar_rm32_1, SHIFT_1, |a| a.sar(ebx, 1i32));
    r.one_counted("sar bl,cl", Code::Sar_rm8_CL, SHIFT, 8, |a| a.sar(bl, cl));
    r.one_counted("sar bx,cl", Code::Sar_rm16_CL, SHIFT, 16, |a| a.sar(bx, cl));
    r.one_counted("sar ebx,cl", Code::Sar_rm32_CL, SHIFT, 32, |a| {
        a.sar(ebx, cl)
    });
    r.one("sar bl,37", Code::Sar_rm8_imm8, SHIFT, |a| {
        a.sar(bl, COUNT_ABOVE_MASK)
    });
    r.one("sar bx,37", Code::Sar_rm16_imm8, SHIFT, |a| {
        a.sar(bx, COUNT_ABOVE_MASK)
    });
    r.one("sar ebx,37", Code::Sar_rm32_imm8, SHIFT, |a| {
        a.sar(ebx, COUNT_ABOVE_MASK)
    });

    r.by_code(
        "sal bl,1",
        Code::Sal_rm8_1,
        SHIFT_1,
        Register::BL,
        SalCount::One,
    );
    r.by_code(
        "sal bx,1",
        Code::Sal_rm16_1,
        SHIFT_1,
        Register::BX,
        SalCount::One,
    );
    r.by_code(
        "sal ebx,1",
        Code::Sal_rm32_1,
        SHIFT_1,
        Register::EBX,
        SalCount::One,
    );
    r.by_code(
        "sal bl,cl",
        Code::Sal_rm8_CL,
        SHIFT,
        Register::BL,
        SalCount::Cl,
    );
    r.by_code(
        "sal bx,cl",
        Code::Sal_rm16_CL,
        SHIFT,
        Register::BX,
        SalCount::Cl,
    );
    r.by_code(
        "sal ebx,cl",
        Code::Sal_rm32_CL,
        SHIFT,
        Register::EBX,
        SalCount::Cl,
    );
    r.by_code(
        "sal bl,37",
        Code::Sal_rm8_imm8,
        SHIFT,
        Register::BL,
        SalCount::Imm(COUNT_ABOVE_MASK as u32),
    );
    r.by_code(
        "sal bx,37",
        Code::Sal_rm16_imm8,
        SHIFT,
        Register::BX,
        SalCount::Imm(COUNT_ABOVE_MASK as u32),
    );
    r.by_code(
        "sal ebx,37",
        Code::Sal_rm32_imm8,
        SHIFT,
        Register::EBX,
        SalCount::Imm(COUNT_ABOVE_MASK as u32),
    );

    r
}

// ---------------------------------------------------------------------------
// 2. The rotates, including the two that rotate through CF.
// ---------------------------------------------------------------------------

/// 36 rows: `{ROL, ROR, RCL, RCR} x {r8, r16, r32} x {1, CL, imm8}`.
///
/// A rotate does not affect SF, ZF, AF or PF, so all four stay in the
/// comparison and what they check is preservation. OF is defined only for a
/// count of 1, so the count-1 rows keep it and nothing else does.
///
/// RCL and RCR read the incoming CF as part of the datapath — the harness draws
/// it at random into every input state — and reduce the count modulo the
/// operand width **plus one**, which 32 is not a multiple of. So
/// [`COUNT_ABOVE_MASK`] separates a masked count from an unmasked one in their
/// *result*: `(37 & 0x1F) MOD 9` is 5 where `37 MOD 9` is 1. For plain ROL and
/// ROR the reduction is modulo the width itself, which 32 *is* a multiple of,
/// so their `imm8` rows cover the encoding without being able to make that
/// claim — the same asymmetry `shift_cond_forms.rs` documents at 64 bits.
#[test]
fn rotates_at_bitness_32() {
    crate::run_fixed_group(FixedGroup::Rotates, counted_cases(rotate_roster()));
}

/// The roster [`rotates_at_bitness_32`] runs. Split out so the two whole-file
/// assertions at the bottom can see what it claims.
fn rotate_roster() -> Roster {
    let mut r = Roster::default();

    r.one("rol bl,1", Code::Rol_rm8_1, ALL, |a| a.rol(bl, 1i32));
    r.one("rol bx,1", Code::Rol_rm16_1, ALL, |a| a.rol(bx, 1i32));
    r.one("rol ebx,1", Code::Rol_rm32_1, ALL, |a| a.rol(ebx, 1i32));
    r.one_counted("rol bl,cl", Code::Rol_rm8_CL, ROTATE, 8, |a| a.rol(bl, cl));
    r.one_counted("rol bx,cl", Code::Rol_rm16_CL, ROTATE, 16, |a| {
        a.rol(bx, cl)
    });
    r.one_counted("rol ebx,cl", Code::Rol_rm32_CL, ROTATE, 32, |a| {
        a.rol(ebx, cl)
    });
    r.one("rol bl,37", Code::Rol_rm8_imm8, ROTATE, |a| {
        a.rol(bl, COUNT_ABOVE_MASK)
    });
    r.one("rol bx,37", Code::Rol_rm16_imm8, ROTATE, |a| {
        a.rol(bx, COUNT_ABOVE_MASK)
    });
    r.one("rol ebx,37", Code::Rol_rm32_imm8, ROTATE, |a| {
        a.rol(ebx, COUNT_ABOVE_MASK)
    });

    r.one("ror bl,1", Code::Ror_rm8_1, ALL, |a| a.ror(bl, 1i32));
    r.one("ror bx,1", Code::Ror_rm16_1, ALL, |a| a.ror(bx, 1i32));
    r.one("ror ebx,1", Code::Ror_rm32_1, ALL, |a| a.ror(ebx, 1i32));
    r.one_counted("ror bl,cl", Code::Ror_rm8_CL, ROTATE, 8, |a| a.ror(bl, cl));
    r.one_counted("ror bx,cl", Code::Ror_rm16_CL, ROTATE, 16, |a| {
        a.ror(bx, cl)
    });
    r.one_counted("ror ebx,cl", Code::Ror_rm32_CL, ROTATE, 32, |a| {
        a.ror(ebx, cl)
    });
    r.one("ror bl,37", Code::Ror_rm8_imm8, ROTATE, |a| {
        a.ror(bl, COUNT_ABOVE_MASK)
    });
    r.one("ror bx,37", Code::Ror_rm16_imm8, ROTATE, |a| {
        a.ror(bx, COUNT_ABOVE_MASK)
    });
    r.one("ror ebx,37", Code::Ror_rm32_imm8, ROTATE, |a| {
        a.ror(ebx, COUNT_ABOVE_MASK)
    });

    r.one("rcl bl,1", Code::Rcl_rm8_1, ALL, |a| a.rcl(bl, 1i32));
    r.one("rcl bx,1", Code::Rcl_rm16_1, ALL, |a| a.rcl(bx, 1i32));
    r.one("rcl ebx,1", Code::Rcl_rm32_1, ALL, |a| a.rcl(ebx, 1i32));
    r.one_counted("rcl bl,cl", Code::Rcl_rm8_CL, ROTATE, 8, |a| a.rcl(bl, cl));
    r.one_counted("rcl bx,cl", Code::Rcl_rm16_CL, ROTATE, 16, |a| {
        a.rcl(bx, cl)
    });
    r.one_counted("rcl ebx,cl", Code::Rcl_rm32_CL, ROTATE, 32, |a| {
        a.rcl(ebx, cl)
    });
    r.one("rcl bl,37", Code::Rcl_rm8_imm8, ROTATE, |a| {
        a.rcl(bl, COUNT_ABOVE_MASK)
    });
    r.one("rcl bx,37", Code::Rcl_rm16_imm8, ROTATE, |a| {
        a.rcl(bx, COUNT_ABOVE_MASK)
    });
    r.one("rcl ebx,37", Code::Rcl_rm32_imm8, ROTATE, |a| {
        a.rcl(ebx, COUNT_ABOVE_MASK)
    });

    r.one("rcr bl,1", Code::Rcr_rm8_1, ALL, |a| a.rcr(bl, 1i32));
    r.one("rcr bx,1", Code::Rcr_rm16_1, ALL, |a| a.rcr(bx, 1i32));
    r.one("rcr ebx,1", Code::Rcr_rm32_1, ALL, |a| a.rcr(ebx, 1i32));
    r.one_counted("rcr bl,cl", Code::Rcr_rm8_CL, ROTATE, 8, |a| a.rcr(bl, cl));
    r.one_counted("rcr bx,cl", Code::Rcr_rm16_CL, ROTATE, 16, |a| {
        a.rcr(bx, cl)
    });
    r.one_counted("rcr ebx,cl", Code::Rcr_rm32_CL, ROTATE, 32, |a| {
        a.rcr(ebx, cl)
    });
    r.one("rcr bl,37", Code::Rcr_rm8_imm8, ROTATE, |a| {
        a.rcr(bl, COUNT_ABOVE_MASK)
    });
    r.one("rcr bx,37", Code::Rcr_rm16_imm8, ROTATE, |a| {
        a.rcr(bx, COUNT_ABOVE_MASK)
    });
    r.one("rcr ebx,37", Code::Rcr_rm32_imm8, ROTATE, |a| {
        a.rcr(ebx, COUNT_ABOVE_MASK)
    });

    r
}

// ---------------------------------------------------------------------------
// 3. SHLD and SHRD.
// ---------------------------------------------------------------------------

/// The ten double-shift rows: two mnemonics, two widths, CL and `imm8` — plus
/// one `imm8` row per mnemonic whose count is **1**.
///
/// The count-1 rows are the twins of `cases.rs`'s six, and they are here for
/// the reason those are there: `OF` is architecturally defined for a double
/// shift at a count of 1 and nowhere else, the roster excluded it
/// unconditionally, and `ae06a7e` is the handler bug that exclusion hid. The CL
/// rows now carry [`Case::of_by_count`], which puts `OF` back for the draws
/// that land on a count of 0 or 1; these two put it back on every draw, with no
/// per-draw rule between the row and the flag.
///
/// The bits shifted in come from the second register, so a handler that read
/// the operands the other way round produces a different answer on essentially
/// every draw — EBX and EAX are drawn independently in eleven draws out of
/// sixteen.
///
/// The two original word CL rows keep their AND preamble. Direct CL rows
/// that also reach exactly 16 live in `word_double_shifts_at_defined_counts`.
#[test]
fn double_shifts_at_bitness_32() {
    crate::run_fixed_group(
        FixedGroup::DoubleShifts,
        counted_cases(double_shift_roster()),
    );
}

/// The roster [`double_shifts_at_bitness_32`] runs. Split out so the two
/// whole-file assertions at the bottom can see what it claims.
fn double_shift_roster() -> Roster {
    let mut r = Roster::default();

    r.one_counted("shld ebx,eax,cl", Code::Shld_rm32_r32_CL, SHIFT, 32, |a| {
        a.shld(ebx, eax, cl)
    });
    r.one("shld ebx,eax,37", Code::Shld_rm32_r32_imm8, SHIFT, |a| {
        a.shld(ebx, eax, COUNT_ABOVE_MASK)
    });
    r.one("shld bx,ax,43", Code::Shld_rm16_r16_imm8, SHIFT, |a| {
        a.shld(bx, ax, COUNT_ABOVE_MASK_16)
    });
    r.one("shld ebx,eax,1", Code::Shld_rm32_r32_imm8, SHIFT_1, |a| {
        a.shld(ebx, eax, 1i32)
    });
    r.sequence(
        "and ecx,15; shld bx,ax,cl",
        &[Code::And_rm32_imm8, Code::Shld_rm16_r16_CL],
        16,
        0x0F,
        |a| {
            a.and(ecx, 15i32)?;
            a.shld(bx, ax, cl)
        },
    );

    r.one_counted("shrd ebx,eax,cl", Code::Shrd_rm32_r32_CL, SHIFT, 32, |a| {
        a.shrd(ebx, eax, cl)
    });
    r.one("shrd ebx,eax,37", Code::Shrd_rm32_r32_imm8, SHIFT, |a| {
        a.shrd(ebx, eax, COUNT_ABOVE_MASK)
    });
    r.one("shrd bx,ax,43", Code::Shrd_rm16_r16_imm8, SHIFT, |a| {
        a.shrd(bx, ax, COUNT_ABOVE_MASK_16)
    });
    r.one("shrd ebx,eax,1", Code::Shrd_rm32_r32_imm8, SHIFT_1, |a| {
        a.shrd(ebx, eax, 1i32)
    });
    r.sequence(
        "and ecx,15; shrd bx,ax,cl",
        &[Code::And_rm32_imm8, Code::Shrd_rm16_r16_CL],
        16,
        0x0F,
        |a| {
            a.and(ecx, 15i32)?;
            a.shrd(bx, ax, cl)
        },
    );

    r
}

// A distinct case set: no AND, hence no side effect on the incoming AF/CF.
// Every low-five-bit result in 0..=16 is defined, including exactly 16.
// All eight aliases in the raw CL byte exercise the same range.
static WORD_CL_CF: [(u8, bool); 8 * 17 * 2] = {
    let mut pairs = [(0, false); 8 * 17 * 2];
    let mut i = 0;
    while i < pairs.len() {
        let n = i / 2;
        pairs[i] = (((n / 17) * 32 + n % 17) as u8, i % 2 == 1);
        i += 1;
    }
    pairs
};

#[test]
fn word_double_shifts_at_defined_counts() {
    // Refuse to run a single undefined count (even if both engines happened
    // to agree on it), or miss a defined count/carry pair.
    let mut visits = [[0u8; 2]; 256];
    for &(raw, carry) in &WORD_CL_CF {
        visits[usize::from(raw)][usize::from(carry)] += 1;
    }
    for (raw, seen) in visits.iter().enumerate() {
        let expected = u8::from((raw & 31) <= 16);
        assert_eq!(*seen, [expected; 2], "raw CL {raw:#x}");
    }

    let mut cases = Vec::new();
    for (name, code, bytes, reads_cl) in [
        (
            "direct shld bx,ax,cl (defined)",
            Code::Shld_rm16_r16_CL,
            asm32(|a| a.shld(bx, ax, cl)),
            true,
        ),
        (
            "direct shld bx,ax,16",
            Code::Shld_rm16_r16_imm8,
            asm32(|a| a.shld(bx, ax, 16i32)),
            false,
        ),
        (
            "direct shrd bx,ax,cl (defined)",
            Code::Shrd_rm16_r16_CL,
            asm32(|a| a.shrd(bx, ax, cl)),
            true,
        ),
        (
            "direct shrd bx,ax,16",
            Code::Shrd_rm16_r16_imm8,
            asm32(|a| a.shrd(bx, ax, 16i32)),
            false,
        ),
    ] {
        verify_codes32(&bytes, name, &[code]);
        let mut case = Case::mode32(name, bytes).defined(SHIFT);
        if reads_cl {
            case = case
                .pin_gpr(RCX_INDEX, 0x5a5a_0110)
                .of_by_count(16, 0xff)
                .with_direct_shift_af();
            case.cl_cf_tail = &WORD_CL_CF;
        }
        cases.push(case);
    }
    crate::run_fixed_group(FixedGroup::WordDoubleDefined, cases);
}

// ---------------------------------------------------------------------------
// 4. CMOVcc — sixteen conditions at both widths this mode has.
// ---------------------------------------------------------------------------

/// 32 rows: every condition, at 16 and at 32 bits.
///
/// There is no 64-bit operand in this mode and therefore no zero-extension
/// trap: a 32-bit destination *is* the whole register. So what these rows check
/// is the condition-code table itself, reached through the Mode32 decode, plus
/// the 16-bit form's preservation of bits 31:16 — which is the same
/// merge-versus-replace question one width down, and the harness's ordinary
/// register comparison answers it, because EBX is drawn full width.
///
/// `CMOVcc` writes no flags, so all six stay in the comparison as a
/// preservation check.
#[test]
fn cmovcc_at_bitness_32() {
    crate::run_fixed_group(crate::FixedGroup::Cmovcc, cmov_roster().cases);
}

/// The roster [`cmovcc_at_bitness_32`] runs. Split out so the two whole-file
/// assertions at the bottom can see what it claims.
fn cmov_roster() -> Roster {
    let mut r = Roster::default();

    r.one("cmova bx,ax", Code::Cmova_r16_rm16, ALL, |a| {
        a.cmova(bx, ax)
    });
    r.one("cmova ebx,eax", Code::Cmova_r32_rm32, ALL, |a| {
        a.cmova(ebx, eax)
    });
    r.one("cmovae bx,ax", Code::Cmovae_r16_rm16, ALL, |a| {
        a.cmovae(bx, ax)
    });
    r.one("cmovae ebx,eax", Code::Cmovae_r32_rm32, ALL, |a| {
        a.cmovae(ebx, eax)
    });
    r.one("cmovb bx,ax", Code::Cmovb_r16_rm16, ALL, |a| {
        a.cmovb(bx, ax)
    });
    r.one("cmovb ebx,eax", Code::Cmovb_r32_rm32, ALL, |a| {
        a.cmovb(ebx, eax)
    });
    r.one("cmovbe bx,ax", Code::Cmovbe_r16_rm16, ALL, |a| {
        a.cmovbe(bx, ax)
    });
    r.one("cmovbe ebx,eax", Code::Cmovbe_r32_rm32, ALL, |a| {
        a.cmovbe(ebx, eax)
    });
    r.one("cmove bx,ax", Code::Cmove_r16_rm16, ALL, |a| {
        a.cmove(bx, ax)
    });
    r.one("cmove ebx,eax", Code::Cmove_r32_rm32, ALL, |a| {
        a.cmove(ebx, eax)
    });
    r.one("cmovg bx,ax", Code::Cmovg_r16_rm16, ALL, |a| {
        a.cmovg(bx, ax)
    });
    r.one("cmovg ebx,eax", Code::Cmovg_r32_rm32, ALL, |a| {
        a.cmovg(ebx, eax)
    });
    r.one("cmovge bx,ax", Code::Cmovge_r16_rm16, ALL, |a| {
        a.cmovge(bx, ax)
    });
    r.one("cmovge ebx,eax", Code::Cmovge_r32_rm32, ALL, |a| {
        a.cmovge(ebx, eax)
    });
    r.one("cmovl bx,ax", Code::Cmovl_r16_rm16, ALL, |a| {
        a.cmovl(bx, ax)
    });
    r.one("cmovl ebx,eax", Code::Cmovl_r32_rm32, ALL, |a| {
        a.cmovl(ebx, eax)
    });
    r.one("cmovle bx,ax", Code::Cmovle_r16_rm16, ALL, |a| {
        a.cmovle(bx, ax)
    });
    r.one("cmovle ebx,eax", Code::Cmovle_r32_rm32, ALL, |a| {
        a.cmovle(ebx, eax)
    });
    r.one("cmovne bx,ax", Code::Cmovne_r16_rm16, ALL, |a| {
        a.cmovne(bx, ax)
    });
    r.one("cmovne ebx,eax", Code::Cmovne_r32_rm32, ALL, |a| {
        a.cmovne(ebx, eax)
    });
    r.one("cmovno bx,ax", Code::Cmovno_r16_rm16, ALL, |a| {
        a.cmovno(bx, ax)
    });
    r.one("cmovno ebx,eax", Code::Cmovno_r32_rm32, ALL, |a| {
        a.cmovno(ebx, eax)
    });
    r.one("cmovnp bx,ax", Code::Cmovnp_r16_rm16, ALL, |a| {
        a.cmovnp(bx, ax)
    });
    r.one("cmovnp ebx,eax", Code::Cmovnp_r32_rm32, ALL, |a| {
        a.cmovnp(ebx, eax)
    });
    r.one("cmovns bx,ax", Code::Cmovns_r16_rm16, ALL, |a| {
        a.cmovns(bx, ax)
    });
    r.one("cmovns ebx,eax", Code::Cmovns_r32_rm32, ALL, |a| {
        a.cmovns(ebx, eax)
    });
    r.one("cmovo bx,ax", Code::Cmovo_r16_rm16, ALL, |a| {
        a.cmovo(bx, ax)
    });
    r.one("cmovo ebx,eax", Code::Cmovo_r32_rm32, ALL, |a| {
        a.cmovo(ebx, eax)
    });
    r.one("cmovp bx,ax", Code::Cmovp_r16_rm16, ALL, |a| {
        a.cmovp(bx, ax)
    });
    r.one("cmovp ebx,eax", Code::Cmovp_r32_rm32, ALL, |a| {
        a.cmovp(ebx, eax)
    });
    r.one("cmovs bx,ax", Code::Cmovs_r16_rm16, ALL, |a| {
        a.cmovs(bx, ax)
    });
    r.one("cmovs ebx,eax", Code::Cmovs_r32_rm32, ALL, |a| {
        a.cmovs(ebx, eax)
    });

    r
}

// ---------------------------------------------------------------------------
// 5. SETcc — all sixteen.
// ---------------------------------------------------------------------------

/// All sixteen `0F 9x /r` rows, into `BL`.
///
/// EBX is drawn full width and compared full width, so the 24 bits above BL
/// must come out unchanged whichever way the condition goes — `SETcc` writes a
/// zero byte just as literally as a one, so both directions are checked on
/// every run. `SETcc` writes no flags, so all six stay in the comparison.
#[test]
fn setcc_at_bitness_32() {
    crate::run_fixed_group(crate::FixedGroup::Setcc, setcc_roster().cases);
}

/// The roster [`setcc_at_bitness_32`] runs. Split out so the two whole-file
/// assertions at the bottom can see what it claims.
fn setcc_roster() -> Roster {
    let mut r = Roster::default();

    r.one("seta bl", Code::Seta_rm8, ALL, |a| a.seta(bl));
    r.one("setae bl", Code::Setae_rm8, ALL, |a| a.setae(bl));
    r.one("setb bl", Code::Setb_rm8, ALL, |a| a.setb(bl));
    r.one("setbe bl", Code::Setbe_rm8, ALL, |a| a.setbe(bl));
    r.one("sete bl", Code::Sete_rm8, ALL, |a| a.sete(bl));
    r.one("setg bl", Code::Setg_rm8, ALL, |a| a.setg(bl));
    r.one("setge bl", Code::Setge_rm8, ALL, |a| a.setge(bl));
    r.one("setl bl", Code::Setl_rm8, ALL, |a| a.setl(bl));
    r.one("setle bl", Code::Setle_rm8, ALL, |a| a.setle(bl));
    r.one("setne bl", Code::Setne_rm8, ALL, |a| a.setne(bl));
    r.one("setno bl", Code::Setno_rm8, ALL, |a| a.setno(bl));
    r.one("setnp bl", Code::Setnp_rm8, ALL, |a| a.setnp(bl));
    r.one("setns bl", Code::Setns_rm8, ALL, |a| a.setns(bl));
    r.one("seto bl", Code::Seto_rm8, ALL, |a| a.seto(bl));
    r.one("setp bl", Code::Setp_rm8, ALL, |a| a.setp(bl));
    r.one("sets bl", Code::Sets_rm8, ALL, |a| a.sets(bl));

    r
}

// ---------------------------------------------------------------------------
// The assertions that make the rest of this file mean anything.
// ---------------------------------------------------------------------------

/// Every roster in this file, built. Building is what checks the encodings —
/// `Roster::one` and its siblings run [`verify_codes32`] on each row — so this
/// function doing anything at all is already an assertion.
fn every_roster() -> Vec<Roster> {
    vec![
        shift_roster(),
        rotate_roster(),
        double_shift_roster(),
        cmov_roster(),
        setcc_roster(),
    ]
}

/// Judge the compared AF bits from decoded instructions, not from the
/// roster metadata used to construct the compare masks.
#[test]
fn raw_counts_cover_both_carries_and_compare_af_only_where_defined() {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind};
    let mut counted = 0;
    for roster in [shift_roster(), rotate_roster(), double_shift_roster()] {
        for case in counted_cases(roster) {
            let insns: Vec<_> = Decoder::new(32, &case.insn, DecoderOptions::NONE)
                .into_iter()
                .collect();
            let subject = insns.last().unwrap();
            let count_op = subject.op_count() - 1;
            if subject.op_kind(count_op) != OpKind::Register
                || subject.op_register(count_op) != Register::CL
            {
                assert!(case.cl_cf_tail.is_empty());
                continue;
            }
            counted += 1;
            let rotates = matches!(
                subject.mnemonic(),
                Mnemonic::Rol | Mnemonic::Ror | Mnemonic::Rcl | Mnemonic::Rcr
            );
            let mut visits = [[0u8; 2]; 256];
            for &(raw, carry) in case.cl_cf_tail {
                visits[usize::from(raw)][usize::from(carry)] += 1;
            }
            assert!(visits.iter().all(|pair| *pair == [1, 1]), "{}", case.name);
            let mut input = crate::X86State::zeroed();
            for raw in 0..=255 {
                input.gpr[RCX_INDEX] = 0xa5a5_0000 | raw;
                // AND before a 16-bit double shift leaves AF undefined
                // even if the subsequent shift does not change it.
                assert_eq!(
                    case.flags_for(&input) & AF != 0,
                    rotates || (insns.len() == 1 && raw & 31 == 0),
                    "{}: CL={raw:#x}",
                    case.name
                );
            }
        }
    }
    assert_eq!(counted, 28);
}

/// The 128 rows this batch is defined by, and no fewer.
///
/// The number is asserted rather than described: the batch is the `CODE32` half
/// of a census gap list — 72 shift and rotate rows, 8 double shifts, 32
/// `CMOVcc` and 16 `SETcc` — and a roster that quietly lost one would leave
/// that row uncovered while every test here still passed. The census's covered
/// floor is the real ratchet, but it catches a loss as a number nobody can
/// attribute; this catches it here.
///
/// It runs on every host, gate or no gate: the rows are *built* without
/// executing anything, so a machine that cannot enter compatibility mode still
/// checks that the roster is the size it says and that every row assembles to
/// the encoding it names.
#[test]
fn the_roster_claims_one_hundred_and_twenty_eight_distinct_encodings() {
    let mut claimed = BTreeSet::new();
    for roster in every_roster() {
        claimed.extend(roster.codes);
    }
    assert_eq!(
        claimed.len(),
        128,
        "this file is the census's 128-row CODE32 shift/CMOVcc/SETcc gap batch; \
         it now claims {} distinct encodings",
        claimed.len()
    );
}

/// No two cases in this file share a name, and none collides with the 64-bit
/// roster.
///
/// `seed_for` derives a case's entire RNG stream from its name, so two cases
/// with one name draw the *identical* input sequence: the second buys nothing,
/// and a divergence line cannot say which of the two produced it. Not
/// hypothetical and not rare — `avx.rs` carried `vmpsadbw ymm 0x38` under one
/// name in **four** separate tests, so three re-drew the first one's inputs,
/// and `packed.rs` had `pminud` twice. Both were renamed by the waves that
/// tripped over them.
///
/// The cross-file half is enforced by construction rather than asserted here:
/// every name in this file spells a concrete 32-bit register and every name in
/// `shift_cond_forms.rs` spells a register class, so `shl ebx,37` and
/// `shl r32,37` cannot collide.
#[test]
fn no_two_cases_in_this_file_share_a_name() {
    let mut seen = BTreeSet::new();
    let mut repeated = Vec::new();
    for roster in every_roster() {
        for name in roster.names {
            if !seen.insert(name.clone()) {
                repeated.push(name);
            }
        }
    }
    assert!(
        repeated.is_empty(),
        "these case names appear more than once, so they share an RNG stream: {repeated:?}"
    );
}
