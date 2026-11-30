//! x87 in 32-bit mode: the largest single block of the census's `CODE32`
//! residue, and the block the twin rule can never reach.
//!
//! # Why these rows are residue rather than twin-covered
//!
//! X9's rule reaches a `CODE32` row by composing its `CODE64` twin's hardware
//! comparison with a probe showing remu64 executes the encoding identically in
//! both modes. It refuses to compose with a twin that is covered *only as
//! scaffolding* inside somebody else's blob — `twin-scaffolding-only` in the
//! gap list — because sequence-only coverage is weak coverage and leaning a
//! second bitness on it would launder that weakness.
//!
//! Every x87 case in `x87.rs` is a sequence, and by construction: the oracle's
//! stub transfers no FPU state at all, so a case has to *build* the stack it
//! needs before it can operate on it. `FADD m64fp` is therefore never a case's
//! whole blob at `CODE64` and cannot become one without an FPU state transfer
//! in the harness. That is what put 146 x87 rows in the residue and what keeps
//! them there: the fix the census suggests for a `twin-scaffolding-only` row —
//! make the `CODE64` twin a subject — is not available to this family at all.
//!
//! What *is* available is the other direction. A `CODE32` row leaves the
//! residue when a Mode32 case executes it, scaffolding or not, and x87 runs in
//! compatibility mode: the same handlers, the same 80-bit stack, the same
//! control and status words. So this file runs x87 in the mode, and the rows
//! close for the ordinary reason — a case ran them against the silicon.
//!
//! # What makes that a real comparison rather than a second copy
//!
//! It is fair to ask what a Mode32 x87 case measures that its `CODE64` sibling
//! does not, given the handlers are shared. Three things:
//!
//! * **The address size.** Every memory operand here is `[esp+disp]` decoded at
//!   address size 32, which is a different ModRM/SIB path and a different
//!   effective-address rule from the `[rsp+disp]` its 64-bit sibling uses. An
//!   x87 memory form that computed its address the 64-bit way reads the wrong
//!   bytes here.
//! * **That the handler runs at all.** `Executes` in the surface file means a
//!   handler ran *to completion or to its own error*, which is not a
//!   correctness claim: eight `VPBROADCAST*` refusals hid behind it for months.
//!   A Mode32 dispatch that refused would still be counted as executing, and
//!   would appear here as "remu64 refused to execute", loudly, on the first
//!   draw. Nothing else in the tree asks that question for this family.
//! * **The state transfer's edges.** The excursion carries eight GPRs, eight
//!   XMMs and EFLAGS and no FPU state, so both engines start from the `FNINIT`
//!   the Mode32 stub's prologue issues — the same `FpuState::default()` the
//!   64-bit stub establishes. A case here that ended on a stack top neither
//!   engine agreed about would say the two starting points had drifted.
//!
//! # The shape, and where it comes from
//!
//! `x87.rs` one mode down: operands arrive as the drawn XMM pair planted at
//! [`X87_SRC_A`] and [`X87_SRC_B`] — `run_mode32_case` plants them, the same
//! block `run_case` runs — results leave through the scratch page, through
//! EFLAGS and through EAX, and the page is compared byte for byte so a store of
//! the wrong width or to the wrong slot lands in the report. The float
//! coverage requirement is the same one too: a case whose draws never carried a
//! NaN, an infinity, a denormal and an all-finite pair fails rather than passes.
//!
//! Every blob is assembled at bitness 32 and re-decoded at bitness 32 by
//! [`subject32`], because a blob built by the 64-bit assembler would hand both
//! engines bytes that mean something else and they would agree about it.
//!
//! # What is deliberately not here
//!
//! * **The named `FBLD`/`FBSTP` boundary values.** `x87.rs` reaches eighteen
//!   digits, the `1e18` boundary and the negative zero by *naming* them, through
//!   a helper that runs one blob on both engines with planted operands
//!   (`both_engines_tbyte`); that helper is 64-bit-only and a Mode32 twin of it
//!   is a harness addition rather than a case. What is here instead is the
//!   fuzzed round trip over a drawn 52-bit integer — see
//!   [`packed_decimal_round_trip`] for why the source is constrained and what
//!   that costs.
//! * **A *planted* environment.** [`load_the_environment_back`] reaches
//!   `FLDENV` with an image the hardware itself wrote, which needs no agreed
//!   constant; loading one this file *built* would mean porting `x87.rs`'s
//!   measured control word, status word and tag word and re-measuring each in
//!   this mode, and none of the three encodings would be new.
//! * **The FPU instruction pointer.** `x87.rs`'s `fip_case` normalises FIP by
//!   subtracting the sequence's own load address, read with the `fldz; fnstenv;
//!   pop` idiom. Here the two engines' FIP *code selectors* differ as well as
//!   their offsets — the host's is `COMPAT32_CS`, remu64 keeps none — so every
//!   image this file stores has its address fields erased by
//!   [`erase_env_and_fip`] before the comparison, exactly as the `CODE64`
//!   aliases roster does for the images no case planted. What that costs is
//!   named rather than hidden: **no case here checks FIP**, and the three
//!   287-era rows below therefore pin "changes no architectural state" without
//!   the "and does not move FIP" half their 64-bit siblings also pin.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Code, Instruction, MemoryOperand, Register as IcedRegister};

use crate::mode32::{host_supports_mode32, subject32};
use crate::state::{RAX_INDEX, RBX_INDEX};
use crate::{
    BRANCH_NOT_TAKEN, BRANCH_TAKEN, CF, Case, Harness, Mode32Reach, OF, PF, SF, X87_DST, X87_ENV,
    X87_SRC_A, X87_SRC_B, ZF, asm32,
};

/// A second destination slot, for the sequences that store twice.
const X87_DST2: i32 = X87_DST + 0x10;
/// And a third, for the ones that store three times.
const X87_DST3: i32 = X87_DST2 + 0x10;
/// Where a control-word load parks the word it is about to install.
const X87_CW: i32 = X87_DST2 + 0x20;
/// The 108-byte `FNSAVE` image, above [`X87_ENV`]'s 28 bytes.
const X87_SAVE: i32 = X87_ENV + 0x20;
/// A second one, for the save-restore-save round trip.
const X87_SAVE2: i32 = X87_SAVE + 0x70;
/// A second environment slot, for the case that stores an environment, loads it
/// back and stores it again.
const X87_ENV2: i32 = X87_SAVE2 + 0x70;
/// Where a packed-decimal case writes its ten bytes.
const X87_BCD: i32 = X87_ENV2 + 0x20;
/// Where the same case builds the 64-bit integer it starts from.
const X87_BCD_SRC: i32 = X87_BCD + 0x10;

/// Build one Mode32 x87 case: assemble at bitness 32, pin the subjects, wrap.
fn seq(
    name: &str,
    lanes: u32,
    subjects: &[Code],
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    let bytes = asm32(f);
    subject32(&bytes, name, subjects);
    Case::x87_mode32(name, lanes, bytes)
}

/// Round to 53-bit significands, all exceptions masked, round-to-nearest — the
/// control word `x87.rs`'s arithmetic rosters run at, kept here so the two are
/// comparable. See `x87.rs`'s `CW_DOUBLE_PRECISION` for what the field means
/// and why the *other* setting is a roster of its own there.
const CW_DOUBLE_PRECISION: i32 = 0x027F;
/// Round toward positive infinity, with PC at the power-up 64 bits and all six
/// exceptions masked — so nothing but the rounding direction separates it from
/// the word `FNINIT` leaves behind.
const CW_UP: i32 = 0x0B7F;

/// Emit an `FLDCW` of `word` through the scratch page — x87 has no immediate
/// form, so the constant has to be stored before it can be loaded.
fn load_control_word(a: &mut CodeAssembler, word: i32) -> Result<(), IcedError> {
    a.mov(word_ptr(esp + X87_CW), word)?;
    a.fldcw(word_ptr(esp + X87_CW))
}

/// Load B then A, so ST(0) is A and ST(1) is B and the pair the generator
/// related is the pair being operated on.
fn load_pair(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fld(qword_ptr(esp + X87_SRC_B))?;
    a.fld(qword_ptr(esp + X87_SRC_A))
}

/// Blank the environment-image fields two engines cannot agree about: the FIP
/// and FDP addresses and their selectors, and the reserved upper halves of the
/// three 32-bit state slots.
///
/// `x87.rs::erase_env_and_fip` one mode down, and it carries more weight here.
/// At 64 bits the address fields differ only by *where* each engine loaded the
/// blob; in compatibility mode the FIP selector is the excursion's own
/// `COMPAT32_CS` against remu64's zero, so the image cannot be compared at all
/// without this. What survives is offsets 0, 4 and 8 — the control, status and
/// tag words — which is the state the case is about.
pub(crate) fn erase_env_and_fip(
    a: &mut CodeAssembler,
    at: i32,
    wide: bool,
) -> Result<(), IcedError> {
    if wide {
        for offset in [2, 6, 10] {
            a.mov(word_ptr(esp + at + offset), 0i32)?;
        }
        for offset in [12, 16, 20, 24] {
            a.mov(dword_ptr(esp + at + offset), 0i32)?;
        }
    } else {
        a.mov(word_ptr(esp + at + 6), 0i32)?;
        a.mov(dword_ptr(esp + at + 8), 0i32)?;
        a.mov(word_ptr(esp + at + 12), 0i32)?;
    }
    Ok(())
}

/// Assemble one instruction named by its `Code` at `offset` from ESP.
///
/// `code_asm`'s `fnstenv`/`fnsave`/`frstor` pick the image size from the
/// assembler's bitness, so at bitness 32 they only ever emit the 28/108-byte
/// forms. The 14/94-byte forms are the same opcodes under a `66` prefix, and
/// this is how the encoder is asked for them by name — `x87.rs::sized`, over
/// ESP instead of RSP.
fn sized(a: &mut CodeAssembler, code: Code, offset: i32) -> Result<(), IcedError> {
    a.add_instruction(Instruction::with1(
        code,
        MemoryOperand::with_base_displ(IcedRegister::ESP, offset as i64),
    )?)
}

// ---------------------------------------------------------------------------
// Load and store, at every memory width and in both directions. What these pin
// is the format conversion: the stack holds one representation and memory
// another, so a load followed by a store is a round trip through it, and a load
// at one width followed by a store at the other is the conversion itself.
// ---------------------------------------------------------------------------

/// `FLD`/`FST`/`FSTP` against `m32fp`, `m64fp` and `m80fp`, and the `ST(i)`
/// forms of all three.
#[test]
fn loads_and_stores() {
    if !host_supports_mode32() {
        return;
    }

    let cases = vec![
        seq(
            "mode32 fld m64fp; fstp m64fp",
            64,
            &[Code::Fld_m64fp, Code::Fstp_m64fp],
            |a| {
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fstp(qword_ptr(esp + X87_DST))
            },
        ),
        seq(
            "mode32 fld m32fp; fstp m32fp",
            32,
            &[Code::Fld_m32fp, Code::Fstp_m32fp],
            |a| {
                a.fld(dword_ptr(esp + X87_SRC_A))?;
                a.fstp(dword_ptr(esp + X87_DST))
            },
        ),
        // Widening: a single loaded and stored as a double is exact, so any
        // difference is a conversion mistake rather than a rounding one.
        seq(
            "mode32 fld m32fp; fstp m64fp",
            32,
            &[Code::Fld_m32fp, Code::Fstp_m64fp],
            |a| {
                a.fld(dword_ptr(esp + X87_SRC_A))?;
                a.fstp(qword_ptr(esp + X87_DST))
            },
        ),
        // Narrowing: this one *does* round, and it is where the overflow to
        // infinity and the underflow to a denormal live.
        seq(
            "mode32 fld m64fp; fstp m32fp",
            64,
            &[Code::Fld_m64fp, Code::Fstp_m32fp],
            |a| {
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fstp(dword_ptr(esp + X87_DST))
            },
        ),
        // FST does not pop, so the second store must find the same value still
        // on the stack — which is the whole difference between the two.
        seq(
            "mode32 fld m64fp; fst m64fp; fstp m64fp",
            64,
            &[Code::Fld_m64fp, Code::Fst_m64fp, Code::Fstp_m64fp],
            |a| {
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fst(qword_ptr(esp + X87_DST))?;
                a.fstp(qword_ptr(esp + X87_DST2))
            },
        ),
        seq(
            "mode32 fld m32fp; fst m32fp; fstp m32fp",
            32,
            &[Code::Fld_m32fp, Code::Fst_m32fp, Code::Fstp_m32fp],
            |a| {
                a.fld(dword_ptr(esp + X87_SRC_A))?;
                a.fst(dword_ptr(esp + X87_DST))?;
                a.fstp(dword_ptr(esp + X87_DST2))
            },
        ),
        // FLD ST(i) reads the source *before* the push, so `fld st(1)` after
        // two loads duplicates the older of the two, not the newer. Getting the
        // order wrong is invisible unless the two differ, which is why the
        // sequence loads both operands rather than one twice.
        seq(
            "mode32 fld st(1); fstp m64fp x3",
            64,
            &[Code::Fld_sti, Code::Fstp_m64fp],
            |a| {
                load_pair(a)?;
                a.fld(st1)?;
                a.fstp(qword_ptr(esp + X87_DST))?;
                a.fstp(qword_ptr(esp + X87_DST2))?;
                a.fstp(qword_ptr(esp + X87_DST3))
            },
        ),
        // FST ST(i) copies without popping; FSTP ST(i) copies then pops, so the
        // slot it names is the one *before* TOP moves. The status word carries
        // TOP, which is where the pop is visible.
        seq(
            "mode32 fst st(2); fstp m64fp x2",
            64,
            &[Code::Fst_sti, Code::Fstp_m64fp],
            |a| {
                load_pair(a)?;
                a.fst(st2)?;
                a.fstp(qword_ptr(esp + X87_DST))?;
                a.fstp(qword_ptr(esp + X87_DST2))
            },
        ),
        seq(
            "mode32 fstp st(2); fnstsw ax; fstp m64fp",
            64,
            &[Code::Fstp_sti, Code::Fnstsw_AX, Code::Fstp_m64fp],
            |a| {
                load_pair(a)?;
                a.fstp(st2)?;
                a.fnstsw(ax)?;
                a.fstp(qword_ptr(esp + X87_DST))
            },
        ),
        // The 80-bit round trip: the stack's own format, reached by storing
        // wide and loading it back. A source built this way is a valid
        // extended-precision encoding on every draw, which raw drawn bytes
        // would not be.
        seq(
            "mode32 fstp m80fp; fld m80fp",
            64,
            &[Code::Fstp_m80fp, Code::Fld_m80fp],
            |a| {
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fstp(tbyte_ptr(esp + X87_DST))?;
                a.fld(tbyte_ptr(esp + X87_DST))?;
                a.fstp(qword_ptr(esp + X87_DST2))
            },
        ),
        // FXCH swaps the top with ST(i): ST(0) is A and ST(1) is B going in, so
        // the store must come back as B or the exchange did not happen.
        seq(
            "mode32 fxch st(1); fstp m64fp",
            64,
            &[Code::Fxch_st0_sti, Code::Fstp_m64fp],
            |a| {
                load_pair(a)?;
                a.fxch(st0, st1)?;
                a.fstp(qword_ptr(esp + X87_DST))
            },
        ),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The integer conversions. FIST is the single most common x87 instruction in
// the VMProtect x86 runtime — which is a 32-bit runtime, so this is the mode it
// runs in — and it is where the two rules that are not an `as` cast live: an
// unrepresentable result is the integer indefinite rather than a saturated
// value, and rounding is to nearest with ties to even.
// ---------------------------------------------------------------------------

/// Every status-word bit except PE (bit 5) and C1 (bit 9), which remu64 does
/// not model after an integer store. `x87.rs`'s
/// `STATUS_WORD_WITHOUT_PE_AND_C1`, and its section note carries the
/// measurement behind the two.
const STATUS_WORD_WITHOUT_PE_AND_C1: i32 = (!(0x0020u16 | 0x0200u16)) as i16 as i32;

/// `FNSTSW AX` with the two unmodelled bits cleared, so what the harness
/// compares is what remu64 claims to model.
fn masked_status_word_to_ax(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fnstsw(ax)?;
    a.and(ax, STATUS_WORD_WITHOUT_PE_AND_C1)
}

#[test]
fn integer_conversions() {
    if !host_supports_mode32() {
        return;
    }

    let cases = vec![
        // FILD, and the round trip back out. Integer sources: there is no NaN
        // to feed an integer load, and the round trip is exact at 16 and 32
        // bits, so a difference is a conversion mistake and not a rounding one.
        seq(
            "mode32 fild m16int; fistp m32int",
            64,
            &[Code::Fild_m16int, Code::Fistp_m32int],
            |a| {
                a.fild(word_ptr(esp + X87_SRC_A))?;
                a.fistp(dword_ptr(esp + X87_DST))
            },
        )
        .integer_sources(),
        // Sign extension: a negative doubleword must come back out negative at
        // the wider width, which an unsigned read gets wrong on half the draws.
        seq(
            "mode32 fild m32int; fstp m64fp",
            64,
            &[Code::Fild_m32int, Code::Fstp_m64fp],
            |a| {
                a.fild(dword_ptr(esp + X87_SRC_A))?;
                a.fstp(qword_ptr(esp + X87_DST))
            },
        )
        .integer_sources(),
        // FILD m64int under the mask `x87.rs::the_wide_integer_load` uses, and
        // for its reason: the low 52 bits sign-extended are exactly the range
        // both engines represent, and the round trip still has to get the sign,
        // the zero and the whole 52-bit magnitude right. The shifts write their
        // own flags, which are the shifts' and not x87's, so none is compared.
        seq(
            "mode32 fild m64int; fistp m64int",
            64,
            &[Code::Fild_m64int, Code::Fistp_m64int],
            |a| {
                a.mov(eax, dword_ptr(esp + X87_SRC_A))?;
                a.mov(edx, dword_ptr(esp + X87_SRC_A + 4))?;
                a.shl(edx, 12u32)?;
                a.sar(edx, 12u32)?;
                a.mov(dword_ptr(esp + X87_DST2), eax)?;
                a.mov(dword_ptr(esp + X87_DST2 + 4), edx)?;
                a.fild(qword_ptr(esp + X87_DST2))?;
                a.fistp(qword_ptr(esp + X87_DST))
            },
        )
        .integer_sources()
        .defined(0),
        // The stores, at all three widths, with the status word the invalid-
        // operation flag lives in. FIST does not pop and FISTP does, and the
        // TOP field FNSTSW reports is what separates them.
        seq(
            "mode32 fist m16int; fnstsw ax",
            64,
            &[Code::Fist_m16int, Code::Fnstsw_AX],
            |a| {
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fist(word_ptr(esp + X87_DST))?;
                masked_status_word_to_ax(a)
            },
        ),
        seq(
            "mode32 fist m32int; fnstsw ax",
            64,
            &[Code::Fist_m32int, Code::Fnstsw_AX],
            |a| {
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fist(dword_ptr(esp + X87_DST))?;
                masked_status_word_to_ax(a)
            },
        ),
        seq(
            "mode32 fistp m16int; fnstsw ax",
            64,
            &[Code::Fistp_m16int, Code::Fnstsw_AX],
            |a| {
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fistp(word_ptr(esp + X87_DST))?;
                masked_status_word_to_ax(a)
            },
        ),
        // FISTP pops; running two of them proves the pop happened, because the
        // second store has to find the *other* operand on top.
        seq("mode32 fistp m32int x2", 64, &[Code::Fistp_m32int], |a| {
            load_pair(a)?;
            a.fistp(dword_ptr(esp + X87_DST))?;
            a.fistp(dword_ptr(esp + X87_DST2))
        }),
        // FISTTP truncates regardless of the rounding-control field, which is
        // the whole of what it is — so it runs under a directed mode, where a
        // handler that read RC gives the other answer.
        seq(
            "mode32 fisttp m16int (rc=up)",
            64,
            &[Code::Fisttp_m16int],
            |a| {
                load_control_word(a, CW_UP)?;
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fisttp(word_ptr(esp + X87_DST))
            },
        ),
        seq(
            "mode32 fisttp m32int (rc=up)",
            64,
            &[Code::Fisttp_m32int],
            |a| {
                load_control_word(a, CW_UP)?;
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fisttp(dword_ptr(esp + X87_DST))
            },
        ),
        seq(
            "mode32 fisttp m64int (rc=up); fnstsw ax",
            64,
            &[Code::Fisttp_m64int, Code::Fnstsw_AX],
            |a| {
                load_control_word(a, CW_UP)?;
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fisttp(qword_ptr(esp + X87_DST))?;
                masked_status_word_to_ax(a)
            },
        ),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Arithmetic, byte for byte. The stack is the hardware's own 80-bit format on
// both sides, so there is no tolerance anywhere in this section — see the
// corresponding one in `x87.rs`, which carries the whole argument and the
// measurement that retired the old one-ulp window.
// ---------------------------------------------------------------------------

/// `fld B; fld A; <op>; fstp` at PC = 53 — the shape `x87.rs::arith_case` uses.
fn arith_case(
    name: &str,
    subject: Code,
    encode: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    seq(name, 64, &[subject], move |a| {
        load_control_word(a, CW_DOUBLE_PRECISION)?;
        load_pair(a)?;
        encode(a)?;
        a.fstp(qword_ptr(esp + X87_DST))
    })
}

/// The register forms, in all three directions the family has: `ST(0)` as
/// destination, `ST(i)` as destination, and the popping forms.
///
/// `FSUB`/`FSUBR` and `FDIV`/`FDIVR` run in both directions because reversal is
/// the classic x87 mistake, and the `DC F0`/`F8` pair is its sharpest corner:
/// `DC F0` is `FDIVR ST(i), ST(0)` and `DC F8` is `FDIV ST(i), ST(0)`, so
/// swapping the destination swaps the operand order too.
#[test]
fn arithmetic_against_a_register() {
    let cases = vec![
        arith_case("mode32 fadd st(0), st(1)", Code::Fadd_st0_sti, |a| {
            a.fadd_2(st0, st1)
        }),
        arith_case("mode32 fsub st(0), st(1)", Code::Fsub_st0_sti, |a| {
            a.fsub_2(st0, st1)
        }),
        arith_case("mode32 fsubr st(0), st(1)", Code::Fsubr_st0_sti, |a| {
            a.fsubr_2(st0, st1)
        }),
        arith_case("mode32 fmul st(0), st(1)", Code::Fmul_st0_sti, |a| {
            a.fmul_2(st0, st1)
        }),
        arith_case("mode32 fdiv st(0), st(1)", Code::Fdiv_st0_sti, |a| {
            a.fdiv_2(st0, st1)
        }),
        arith_case("mode32 fdivr st(0), st(1)", Code::Fdivr_st0_sti, |a| {
            a.fdivr_2(st0, st1)
        }),
        // The `ST(i)` destinations, with the extra `fstp st(0)` that drops the
        // now-stale top so the result reaches the store.
        arith_case("mode32 fadd st(1), st(0)", Code::Fadd_sti_st0, |a| {
            a.fadd_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("mode32 fsub st(1), st(0)", Code::Fsub_sti_st0, |a| {
            a.fsub_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("mode32 fsubr st(1), st(0)", Code::Fsubr_sti_st0, |a| {
            a.fsubr_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("mode32 fmul st(1), st(0)", Code::Fmul_sti_st0, |a| {
            a.fmul_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("mode32 fdiv st(1), st(0)", Code::Fdiv_sti_st0, |a| {
            a.fdiv_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("mode32 fdivr st(1), st(0)", Code::Fdivr_sti_st0, |a| {
            a.fdivr_2(st1, st0)?;
            a.fstp(st0)
        }),
        // And the popping forms, whose destination is ST(1) and which then pop.
        arith_case("mode32 faddp st(1), st(0)", Code::Faddp_sti_st0, |a| {
            a.faddp(st1, st0)
        }),
        arith_case("mode32 fsubp st(1), st(0)", Code::Fsubp_sti_st0, |a| {
            a.fsubp(st1, st0)
        }),
        arith_case("mode32 fsubrp st(1), st(0)", Code::Fsubrp_sti_st0, |a| {
            a.fsubrp(st1, st0)
        }),
        arith_case("mode32 fmulp st(1), st(0)", Code::Fmulp_sti_st0, |a| {
            a.fmulp(st1, st0)
        }),
        arith_case("mode32 fdivp st(1), st(0)", Code::Fdivp_sti_st0, |a| {
            a.fdivp(st1, st0)
        }),
        arith_case("mode32 fdivrp st(1), st(0)", Code::Fdivrp_sti_st0, |a| {
            a.fdivrp(st1, st0)
        }),
        // FSCALE multiplies ST(0) by 2^trunc(ST(1)), which is exact.
        arith_case("mode32 fscale", Code::Fscale, |a| a.fscale()),
    ];

    crate::run_fixed_group(crate::FixedGroup::X87, cases);
}

/// `fld A; <op> mem; fstp` at PC = 53, at one memory width throughout.
fn mem_arith_case(
    name: &str,
    lanes: u32,
    subject: Code,
    encode: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    seq(name, lanes, &[subject], move |a| {
        load_control_word(a, CW_DOUBLE_PRECISION)?;
        if lanes == 64 {
            a.fld(qword_ptr(esp + X87_SRC_A))?;
        } else {
            a.fld(dword_ptr(esp + X87_SRC_A))?;
        }
        encode(a)?;
        if lanes == 64 {
            a.fstp(qword_ptr(esp + X87_DST))
        } else {
            a.fstp(dword_ptr(esp + X87_DST))
        }
    })
}

/// The memory forms at both widths — which is the shape the VMProtect runtime
/// actually emits, `fsub st, qword ptr [edx+41h]`, in this mode.
///
/// The two widths are not the same instruction twice: the `m32fp` forms are
/// opcode `D8` and the `m64fp` forms `DC`, and a handler that read four bytes
/// where it should read eight passes one roster and fails the other.
#[test]
fn arithmetic_against_memory() {
    let cases = vec![
        mem_arith_case("mode32 fadd m64fp", 64, Code::Fadd_m64fp, |a| {
            a.fadd(qword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fsub m64fp", 64, Code::Fsub_m64fp, |a| {
            a.fsub(qword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fsubr m64fp", 64, Code::Fsubr_m64fp, |a| {
            a.fsubr(qword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fmul m64fp", 64, Code::Fmul_m64fp, |a| {
            a.fmul(qword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fdiv m64fp", 64, Code::Fdiv_m64fp, |a| {
            a.fdiv(qword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fdivr m64fp", 64, Code::Fdivr_m64fp, |a| {
            a.fdivr(qword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fadd m32fp", 32, Code::Fadd_m32fp, |a| {
            a.fadd(dword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fsub m32fp", 32, Code::Fsub_m32fp, |a| {
            a.fsub(dword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fsubr m32fp", 32, Code::Fsubr_m32fp, |a| {
            a.fsubr(dword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fmul m32fp", 32, Code::Fmul_m32fp, |a| {
            a.fmul(dword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fdiv m32fp", 32, Code::Fdiv_m32fp, |a| {
            a.fdiv(dword_ptr(esp + X87_SRC_B))
        }),
        mem_arith_case("mode32 fdivr m32fp", 32, Code::Fdivr_m32fp, |a| {
            a.fdivr(dword_ptr(esp + X87_SRC_B))
        }),
    ];

    crate::run_fixed_group(crate::FixedGroup::X87Memory, cases);
}

// ---------------------------------------------------------------------------
// The integer-operand arithmetic and comparisons. The source is a signed word
// or doubleword out of the low half of the drawn pair, converted exactly, and
// the destination is always ST(0) — there are no register forms. So what these
// add over the float arithmetic is the conversion and the operand *order*:
// `FISUBR` computes `m - ST(0)` and `FISUB` computes `ST(0) - m`.
// ---------------------------------------------------------------------------

/// `fld A; <op> B; fstp` — ST(0) against the integer at [`X87_SRC_B`].
fn int_arith_case(
    name: &str,
    subject: Code,
    encode: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    seq(name, 64, &[subject], move |a| {
        load_control_word(a, CW_DOUBLE_PRECISION)?;
        a.fld(qword_ptr(esp + X87_SRC_A))?;
        encode(a)?;
        a.fstp(qword_ptr(esp + X87_DST))
    })
}

#[test]
fn integer_arithmetic() {
    let cases = vec![
        int_arith_case("mode32 fiadd m32int", Code::Fiadd_m32int, |a| {
            a.fiadd(dword_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fiadd m16int", Code::Fiadd_m16int, |a| {
            a.fiadd(word_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fimul m32int", Code::Fimul_m32int, |a| {
            a.fimul(dword_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fimul m16int", Code::Fimul_m16int, |a| {
            a.fimul(word_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fisub m32int", Code::Fisub_m32int, |a| {
            a.fisub(dword_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fisub m16int", Code::Fisub_m16int, |a| {
            a.fisub(word_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fisubr m32int", Code::Fisubr_m32int, |a| {
            a.fisubr(dword_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fisubr m16int", Code::Fisubr_m16int, |a| {
            a.fisubr(word_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fidiv m32int", Code::Fidiv_m32int, |a| {
            a.fidiv(dword_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fidiv m16int", Code::Fidiv_m16int, |a| {
            a.fidiv(word_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fidivr m32int", Code::Fidivr_m32int, |a| {
            a.fidivr(dword_ptr(esp + X87_SRC_B))
        }),
        int_arith_case("mode32 fidivr m16int", Code::Fidivr_m16int, |a| {
            a.fidivr(word_ptr(esp + X87_SRC_B))
        }),
    ];

    crate::run_fixed_group(crate::FixedGroup::X87Integer, cases);
}

/// `fld A; <op> B; fnstsw ax` — the integer compares, read through the
/// condition codes, plus `FTST` and `FXAM` which report the same way.
///
/// The **unordered** encoding — C3, C2 and C0 all set — is what these exist to
/// reach, and no integer operand can produce it: it needs a NaN, and the only
/// place a NaN can come from here is ST(0). `Harness::finish` refuses a case
/// whose draws never included one, so that is checked rather than hoped for.
#[test]
fn integer_compares_and_classification() {
    let compare =
        |name: &str, subject: Code, encode: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
            seq(name, 64, &[subject, Code::Fnstsw_AX], move |a| {
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                encode(a)?;
                a.fnstsw(ax)
            })
        };

    let cases = vec![
        compare("mode32 ficom m32int", Code::Ficom_m32int, |a| {
            a.ficom(dword_ptr(esp + X87_SRC_B))
        }),
        compare("mode32 ficom m16int", Code::Ficom_m16int, |a| {
            a.ficom(word_ptr(esp + X87_SRC_B))
        }),
        // FICOMP pops, and FNSTSW reports TOP in bits 13:11, so the popping
        // form answers with a different AX for identical condition codes.
        compare("mode32 ficomp m32int", Code::Ficomp_m32int, |a| {
            a.ficomp(dword_ptr(esp + X87_SRC_B))
        }),
        compare("mode32 ficomp m16int", Code::Ficomp_m16int, |a| {
            a.ficomp(word_ptr(esp + X87_SRC_B))
        }),
        // FTST compares against +0.0 and takes the same unordered case. -0.0
        // must compare *equal*, which the generator supplies by name.
        compare("mode32 ftst", Code::Ftst, |a| a.ftst()),
        // FXAM's seven-way classification, with C1 carrying the sign of every
        // class — including the zeroes, where it is the only thing that
        // distinguishes the two.
        compare("mode32 fxam", Code::Fxam, |a| a.fxam()),
        // The empty class, which nothing else here can reach: FFREE retags
        // ST(0) without disturbing the bits under it, so FXAM must report
        // `empty` *and* the sign the freed register still carries.
        compare("mode32 ffree st(0); fxam", Code::Ffree_sti, |a| {
            a.ffree(st0)?;
            a.fxam()
        }),
    ];

    crate::run_fixed_group(crate::FixedGroup::X87Classify, cases);
}

// ---------------------------------------------------------------------------
// The floating-point compares. FCOM reports through the status word's C3/C2/C0,
// which only reaches ordinary code through FNSTSW — so these end in one and the
// comparison is of EAX. FCOMI reports in EFLAGS and needs no round trip; what
// it pins includes the half that is easy to miss, that OF, SF and AF are
// *cleared* rather than preserved.
// ---------------------------------------------------------------------------

#[test]
fn compares() {
    let via_status =
        |name: &str, subject: Code, encode: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
            seq(name, 64, &[subject, Code::Fnstsw_AX], move |a| {
                load_pair(a)?;
                encode(a)?;
                a.fnstsw(ax)
            })
        };
    let via_flags =
        |name: &str, subject: Code, encode: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
            seq(name, 64, &[subject], move |a| {
                load_pair(a)?;
                encode(a)
            })
        };

    let mut cases = vec![
        via_status("mode32 fcom st(1)", Code::Fcom_st0_sti, |a| {
            a.fcom_2(st0, st1)
        }),
        // FCOMP pops once and FCOMPP twice, so the TOP field FNSTSW reports is
        // what separates the three forms from each other.
        via_status("mode32 fcomp st(1)", Code::Fcomp_st0_sti, |a| {
            a.fcomp_2(st0, st1)
        }),
        via_status("mode32 fcompp", Code::Fcompp, |a| a.fcompp()),
        // FUCOM differs from FCOM only in which NaN is an invalid operation, so
        // the two run side by side: same condition codes, different IE.
        via_status("mode32 fucom st(1)", Code::Fucom_st0_sti, |a| {
            a.fucom(st0, st1)
        }),
        via_status("mode32 fucomp st(1)", Code::Fucomp_st0_sti, |a| {
            a.fucomp(st0, st1)
        }),
        via_status("mode32 fucompp", Code::Fucompp, |a| a.fucompp()),
        via_flags("mode32 fcomi st(1)", Code::Fcomi_st0_sti, |a| {
            a.fcomi(st0, st1)
        }),
        via_flags("mode32 fcomip st(1)", Code::Fcomip_st0_sti, |a| {
            a.fcomip(st0, st1)
        }),
        via_flags("mode32 fucomi st(1)", Code::Fucomi_st0_sti, |a| {
            a.fucomi(st0, st1)
        }),
        via_flags("mode32 fucomip st(1)", Code::Fucomip_st0_sti, |a| {
            a.fucomip(st0, st1)
        }),
        // The three undocumented compare aliases, read the same way. They are
        // real encodings that obfuscators emit precisely because a naive
        // disassembler does not know them, and no assembler will produce one —
        // so each is raw bytes, and `subject32`'s decode is what says which
        // encoding ran.
        via_status(
            "mode32 fcom st(0), st(1) (DC D1)",
            Code::Fcom_st0_sti_DCD0,
            |a| a.db(&[0xDC, 0xD1]),
        ),
        via_status(
            "mode32 fcomp st(0), st(1) (DC D9)",
            Code::Fcomp_st0_sti_DCD8,
            |a| a.db(&[0xDC, 0xD9]),
        ),
        via_status(
            "mode32 fcomp st(0), st(1) (DE D1)",
            Code::Fcomp_st0_sti_DED0,
            |a| a.db(&[0xDE, 0xD1]),
        ),
    ];

    // The memory forms at both widths, popping and not.
    for (name, lanes, subject, popping) in [
        ("mode32 fcom m64fp", 64u32, Code::Fcom_m64fp, false),
        ("mode32 fcom m32fp", 32, Code::Fcom_m32fp, false),
        ("mode32 fcomp m64fp", 64, Code::Fcomp_m64fp, true),
        ("mode32 fcomp m32fp", 32, Code::Fcomp_m32fp, true),
    ] {
        cases.push(seq(name, lanes, &[subject, Code::Fnstsw_AX], move |a| {
            if lanes == 64 {
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                if popping {
                    a.fcomp(qword_ptr(esp + X87_SRC_B))?;
                } else {
                    a.fcom(qword_ptr(esp + X87_SRC_B))?;
                }
            } else {
                a.fld(dword_ptr(esp + X87_SRC_A))?;
                if popping {
                    a.fcomp(dword_ptr(esp + X87_SRC_B))?;
                } else {
                    a.fcom(dword_ptr(esp + X87_SRC_B))?;
                }
            }
            a.fnstsw(ax)
        }));
    }

    crate::run_fixed_group(crate::FixedGroup::X87Compare, cases);
}

type FlagCompare = fn(&mut CodeAssembler) -> Result<(), IcedError>;

fn flag_compares() -> [(&'static str, Code, FlagCompare); 4] {
    [
        ("mode32 state fcomi", Code::Fcomi_st0_sti, |a| {
            a.fcomi(st0, st1)
        }),
        ("mode32 state fcomip", Code::Fcomip_st0_sti, |a| {
            a.fcomip(st0, st1)
        }),
        ("mode32 state fucomi", Code::Fucomi_st0_sti, |a| {
            a.fucomi(st0, st1)
        }),
        ("mode32 state fucomip", Code::Fucomip_st0_sti, |a| {
            a.fucomip(st0, st1)
        }),
    ]
}

/// Observe both outputs of F(U)COMI(P), not only the integer flags. Classify
/// a temporary +0 so C1 starts clear independently of the real operands:
/// Intel specifies clearing C1, while our AMD witness preserved an incoming
/// one. DX records the starting status, AX the result; neither is masked.
/// The separate PE32 receipt covers negative inputs with C1 set.
/// The final store distinguishes
/// popping the correct value from merely incrementing a TOP counter.
#[test]
fn compare_to_flags_also_reports_status_and_stack() {
    let cases = flag_compares()
        .into_iter()
        .map(|(name, code, op)| {
            seq(name, 64, &[code, Code::Fnstsw_AX], |a| {
                load_pair(a)?;
                a.fldz()?;
                a.fxam()?;
                a.fstp(st0)?;
                a.fnstsw(ax)?;
                a.mov(edx, eax)?;
                op(a)?;
                a.fnstsw(ax)?;
                a.fstp(tbyte_ptr(esp + X87_DST))
            })
        })
        .collect();
    crate::run_fixed_group(crate::FixedGroup::X87CompareState, cases);
}

/// Empty logical operands must not be interpreted using stale data in the
/// physical register. FXAM seeds C1 from ST(0); the subsequent masked stack
/// underflow clears it, sets IE/SF and reports unordered in EFLAGS.
#[test]
fn masked_stack_underflow_in_flag_compares() {
    let mut cases = Vec::new();
    for (name, code, op) in flag_compares() {
        for (slot, reg) in [(0, st0), (1, st1)] {
            let name = format!("{name}, freed st({slot})");
            cases.push(seq(&name, 64, &[code, Code::Fnstsw_AX], |a| {
                load_pair(a)?;
                a.ffree(reg)?;
                a.fxam()?;
                a.fnstsw(ax)?;
                a.mov(edx, eax)?;
                op(a)?;
                a.fnstsw(ax)
            }));
        }
    }
    crate::run_fixed_group(crate::FixedGroup::X87CompareEmpty, cases);
}

// ---------------------------------------------------------------------------
// The constants and the exact unary operations. Every one of these is a value
// or a transformation the architecture pins exactly, so all of it is compared
// byte for byte with no window anywhere.
// ---------------------------------------------------------------------------

#[test]
fn constants_and_unary_operations() {
    if !host_supports_mode32() {
        return;
    }

    let pushed =
        |name: &str, subject: Code, encode: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
            seq(name, 64, &[subject], move |a| {
                encode(a)?;
                a.fstp(qword_ptr(esp + X87_DST))
            })
        };
    let unary =
        |name: &str, subject: Code, encode: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
            seq(name, 64, &[subject], move |a| {
                load_control_word(a, CW_DOUBLE_PRECISION)?;
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                encode(a)?;
                a.fstp(qword_ptr(esp + X87_DST))
            })
        };

    let cases = vec![
        // FLDZ and FLD1 together, so the two pops must come back in the
        // opposite order: an implementation that treated the stack as a single
        // register stores the same value twice.
        seq(
            "mode32 fldz; fld1; fstp m64fp x2",
            64,
            &[Code::Fldz, Code::Fld1],
            |a| {
                a.fldz()?;
                a.fld1()?;
                a.fstp(qword_ptr(esp + X87_DST))?;
                a.fstp(qword_ptr(esp + X87_DST2))
            },
        ),
        pushed("mode32 fldpi", Code::Fldpi, |a| a.fldpi()),
        pushed("mode32 fldl2e", Code::Fldl2e, |a| a.fldl2e()),
        pushed("mode32 fldl2t", Code::Fldl2t, |a| a.fldl2t()),
        pushed("mode32 fldlg2", Code::Fldlg2, |a| a.fldlg2()),
        pushed("mode32 fldln2", Code::Fldln2, |a| a.fldln2()),
        unary("mode32 fabs", Code::Fabs, |a| a.fabs()),
        unary("mode32 fchs", Code::Fchs, |a| a.fchs()),
        unary("mode32 fsqrt", Code::Fsqrt, |a| a.fsqrt()),
        unary("mode32 frndint", Code::Frndint, |a| a.frndint()),
        // FXTRACT splits ST(0) into its unbiased exponent and its significand
        // and pushes, so the significand ends on top and both halves come out.
        // Both are exact — this is compared byte for byte at the default
        // control word with no help at all.
        seq("mode32 fxtract; fstp m64fp x2", 64, &[Code::Fxtract], |a| {
            a.fld(qword_ptr(esp + X87_SRC_A))?;
            a.fxtract()?;
            a.fstp(qword_ptr(esp + X87_DST))?;
            a.fstp(qword_ptr(esp + X87_DST2))
        }),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The control and status words, and the stack-control instructions that only
// the environment image can report on.
//
// Every image stored here has its FIP, FDP and selector fields erased before
// the comparison — see [`erase_env_and_fip`], and the file header for what that
// costs. What survives is the control word, the status word (TOP and the
// condition codes) and the tag word, which is exactly the state these
// instructions move.
// ---------------------------------------------------------------------------

/// A control word that survives this host's `FLDCW` unchanged, so a case may
/// compare the one it loaded. `x87.rs::CW_LOADABLE`, and the measurement behind
/// it is there: `FLDCW` of `0xFFFF` reports `0x1F7F` back, so not every value
/// would do.
const CW_LOADABLE: i32 = 0x0F7F;

#[test]
fn the_control_and_status_words() {
    if !host_supports_mode32() {
        return;
    }

    let cases = vec![
        // FLDCW must install a word and FNSTCW must report the live one rather
        // than the reset value. The value keeps all six exception masks set —
        // an unmasked exception inside the excursion would raise #MF and take
        // the process down — and moves the infinity-control bit, which is inert
        // on anything since the 387 and therefore exactly the bit that shows
        // the word was *stored* rather than reconstructed.
        seq(
            "mode32 fldcw m2byte; fnstcw m2byte",
            64,
            &[Code::Fldcw_m2byte],
            |a| {
                a.mov(word_ptr(esp + X87_DST), CW_LOADABLE)?;
                a.fldcw(word_ptr(esp + X87_DST))?;
                a.fnstcw(word_ptr(esp + X87_DST2))
            },
        ),
        // FNSTSW through memory, which is a different encoding of the read
        // `fnstsw ax` makes everywhere above. Three loads leave TOP at 5.
        seq(
            "mode32 fld m64fp x3; fnstsw m2byte",
            64,
            &[Code::Fnstsw_m2byte],
            |a| {
                for _ in 0..3 {
                    a.fld(qword_ptr(esp + X87_SRC_A))?;
                }
                a.fnstsw(word_ptr(esp + X87_DST))
            },
        ),
        // FNSTENV at both image sizes. The 28-byte image is the 32-bit
        // protected-mode layout — each state word in a 32-bit slot — and the
        // 14-byte image the 16-bit one, the same three words with no padding.
        // Every field but the control word therefore lands somewhere different,
        // and an implementation that used one layout for both writes plausible
        // bytes in the wrong places. Three loads leave TOP at 5 and three tags
        // non-empty, so no state word is at its reset value.
        seq(
            "mode32 fld m64fp x3; fnstenv m28byte",
            64,
            &[Code::Fnstenv_m28byte],
            |a| {
                for _ in 0..3 {
                    a.fld(qword_ptr(esp + X87_SRC_A))?;
                }
                a.fnstenv(ptr(esp + X87_ENV))?;
                erase_env_and_fip(a, X87_ENV, true)
            },
        ),
        seq(
            "mode32 fld m64fp x3; fnstenv m14byte",
            64,
            &[Code::Fnstenv_m14byte],
            |a| {
                for _ in 0..3 {
                    a.fld(qword_ptr(esp + X87_SRC_A))?;
                }
                sized(a, Code::Fnstenv_m14byte, X87_ENV)?;
                erase_env_and_fip(a, X87_ENV, false)
            },
        ),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// Fill all eight stack registers, alternating the two drawn operands, so no
/// slot of an image carries whatever the host's FPU held before the excursion.
///
/// `x87.rs::fill_the_stack`, and here it does a second job that roster does not
/// need. **The stack must be full before any of the state cases below runs**,
/// and the reason is measured rather than reasoned about: with two registers
/// live, `FDECSTP` moves TOP onto an *empty* one, the `FSTP` that follows is a
/// masked stack underflow, and the host stores the QNaN indefinite where remu64
/// stores the register's bits. That is a divergence about what this engine
/// does not model — stack underflow — rather than about `FDECSTP`, and it hid
/// the instruction under test behind it in seven of the fourteen cases when
/// this file was first written. A full stack has no empty register for TOP to
/// land on, so every one of these observes the instruction and nothing else.
fn fill_the_stack(a: &mut CodeAssembler) -> Result<(), IcedError> {
    for i in 0..8 {
        let src = if i % 2 == 0 { X87_SRC_A } else { X87_SRC_B };
        a.fld(qword_ptr(esp + src))?;
    }
    Ok(())
}

/// `fill; fldcw <not the default>; <op>; fnstenv; fstp * stores` — the whole
/// visible state after one instruction, with the control word moved off its
/// reset value so an implementation that rebuilt the environment from nothing
/// is caught.
///
/// `stores` is how many registers the case may read back afterwards, and it is
/// a per-case number rather than a constant because `FNINIT` empties the stack:
/// a store after it is the underflow [`fill_the_stack`] exists to avoid, and
/// what that case has to compare is the reset environment itself.
fn state_case(
    name: &str,
    subject: Code,
    stores: usize,
    op: fn(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    seq(name, 64, &[subject], move |a| {
        fill_the_stack(a)?;
        load_control_word(a, CW_UP)?;
        op(a)?;
        a.fnstenv(ptr(esp + X87_ENV))?;
        for slot in [X87_DST, X87_DST2].iter().take(stores) {
            a.fstp(qword_ptr(esp + *slot))?;
        }
        erase_env_and_fip(a, X87_ENV, true)
    })
}

/// The stack-control instructions, the three 287-era leftovers, and the
/// undocumented `FFREEP`/`FSTPNCE`/`FSTP ST(i)` aliases — everything whose
/// whole effect is on the state words rather than on a value.
///
/// `FNENI` (DB E0), `FNDISI` (DB E1) and `FNSETPM` (DB E4) were the 287's
/// interrupt-enable, interrupt-disable and set-protected-mode instructions, and
/// every processor since the 387 executes them as no-ops. The question this
/// file has to answer is not what the documentation says but what *this host*
/// does in *this mode*, so each runs inside a sequence that exposes the control,
/// status and tag words afterwards and both live register values.
#[test]
fn stack_control_and_the_obsolete_forms() {
    if !host_supports_mode32() {
        return;
    }

    let cases = vec![
        state_case("mode32 fnop", Code::Fnop, 2, |a| a.fnop()),
        state_case("mode32 fdecstp", Code::Fdecstp, 2, |a| a.fdecstp()),
        state_case("mode32 fincstp", Code::Fincstp, 2, |a| a.fincstp()),
        state_case("mode32 fnclex", Code::Fnclex, 2, |a| a.fnclex()),
        state_case("mode32 fneni", Code::Fneni, 2, |a| a.fneni()),
        state_case("mode32 fndisi", Code::Fndisi, 2, |a| a.fndisi()),
        state_case("mode32 fnsetpm", Code::Fnsetpm, 2, |a| a.fnsetpm()),
        // FNINIT wipes everything, which is the opposite claim from the six
        // above and is made the same way: the environment afterwards must be
        // the reset one on both engines, including the control word this
        // sequence moved off it first.
        state_case("mode32 fninit", Code::Fninit, 0, |a| a.fninit()),
        // FFREEP frees ST(i) and *then* pops. ST(0) after the pop must be a
        // register the free did not empty, or the FSTP below reads an empty one
        // — a stack underflow this engine deliberately does not model.
        state_case("mode32 ffreep st(0)", Code::Ffreep_sti, 2, |a| {
            a.ffreep(st0)
        }),
        // FSTPNCE stores ST(0) into ST(i) and pops, which is FSTP ST(i). ST(1)
        // receives ST(0) and the second store reads it back, so the write is
        // checked as well as the pop.
        state_case("mode32 fstpnce st(1)", Code::Fstpnce_sti, 2, |a| {
            a.fstpnce(st1)
        }),
        // The two FSTP ST(i) aliases, which no assembler will emit. Both store
        // ST(0) into ST(1) and pop, so the environment says the pop happened
        // and the store says which value survived.
        state_case("mode32 fstp st(1) (DF D1)", Code::Fstp_sti_DFD0, 2, |a| {
            a.db(&[0xDF, 0xD1])
        }),
        state_case("mode32 fstp st(1) (DF D9)", Code::Fstp_sti_DFD8, 2, |a| {
            a.db(&[0xDF, 0xD9])
        }),
        // And the two FXCH aliases. The filler alternates the two operands, so
        // ST(0) is B and ST(1) is A going in and the first store must come back
        // as A or the exchange did not happen.
        state_case(
            "mode32 fxch st(1) (DD C9)",
            Code::Fxch_st0_sti_DDC8,
            2,
            |a| a.db(&[0xDD, 0xC9]),
        ),
        state_case(
            "mode32 fxch st(1) (DF C9)",
            Code::Fxch_st0_sti_DFC8,
            2,
            |a| a.db(&[0xDF, 0xC9]),
        ),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `FNSAVE` and `FRSTOR` at both image sizes, through a save-restore-save round
/// trip.
///
/// The first image is compared against the hardware's byte for byte, which is
/// what pins the layout rather than letting a store and its own reader agree
/// about a wrong one; the second says the restore put back what the save wrote,
/// which is the only way the load direction is visible at all. `FNSAVE`
/// re-initialises the FPU, so a restore that did nothing leaves the second
/// image at the reset state and the two differ in every field.
///
/// The stack is filled with all eight registers first, alternating the two
/// drawn operands, so no slot of the image carries whatever the host's FPU held
/// before the excursion — the same filler `x87.rs::fill_the_stack` uses and for
/// the same reason.
#[test]
fn save_and_restore_the_whole_state() {
    if !host_supports_mode32() {
        return;
    }

    let mut cases = Vec::new();
    for (what, wide, save, restore) in [
        (
            "m108byte",
            true,
            Code::Fnsave_m108byte,
            Code::Frstor_m108byte,
        ),
        ("m94byte", false, Code::Fnsave_m94byte, Code::Frstor_m94byte),
    ] {
        cases.push(seq(
            &format!("mode32 fnsave/frstor {what}"),
            64,
            &[save, restore],
            move |a| {
                for i in 0..8 {
                    let src = if i % 2 == 0 { X87_SRC_A } else { X87_SRC_B };
                    a.fld(qword_ptr(esp + src))?;
                }
                sized(a, save, X87_SAVE)?;
                sized(a, restore, X87_SAVE)?;
                sized(a, save, X87_SAVE2)?;
                erase_env_and_fip(a, X87_SAVE, wide)?;
                erase_env_and_fip(a, X87_SAVE2, wide)
            },
        ));
    }

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FCMOVcc — the whole family, eight conditions.
//
// These read *EFLAGS*, not the FPU status word, which is why the family exists:
// `FCOMI` leaves its answer in CF/ZF/PF and an `FCMOVcc` acts on it with no
// `FNSTSW AX; SAHF` round trip.
//
// Each sequence opens with `cmp eax, ebx` and closes with the matching `Jcc`
// over an EDI witness, and both halves earn their place:
//
// * The `CMP` is where the condition comes from, and it is what lets the case
//   declare [`Mode32Reach::Condition`] — so a run whose draws happened to take
//   the condition one way every time **fails** instead of passing on half a
//   test. A conditional move whose condition was never true agrees with the
//   hardware no matter what remu64 does with it.
// * The `Jcc` pins the two condition evaluations against each other. `FCMOVB`
//   and `JB` are separate pieces of code reading the same flag, and the
//   sequence stores the moved value *and* the branch witness, so a case where
//   they disagree fails even though each alone might not.
//
// The witness is EDI rather than `Case::branch`'s R15, for `counters32.rs`'s
// reason: that flag means the witness is `WITNESS_REG`, which is a register
// this mode does not have.
//
// Both `FSTP` stores are kept: a wrong-direction move — writing `ST(i)` from
// `ST(0)` instead of the other way round — leaves the correct value in `ST(0)`
// and the wrong one underneath it, and only the second store can see that.
// ---------------------------------------------------------------------------

type Fcmov = fn(&mut CodeAssembler) -> Result<(), IcedError>;
type Jcc = fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>;

fn fcmov_case(name: &str, cc: u8, subject: Code, mov: Fcmov, jcc: Jcc) -> Case {
    seq(name, 64, &[subject], move |a| {
        let mut taken = a.create_label();
        let mut end = a.create_label();

        a.cmp(eax, ebx)?;
        load_pair(a)?;
        mov(a)?;
        a.fstp(qword_ptr(esp + X87_DST))?;
        a.fstp(qword_ptr(esp + X87_DST2))?;

        jcc(a, taken)?;
        a.mov(edi, BRANCH_NOT_TAKEN as u32)?;
        a.jmp(end)?;
        a.set_label(&mut taken)?;
        a.mov(edi, BRANCH_TAKEN as u32)?;
        a.set_label(&mut end)?;
        a.zero_bytes()
    })
    .reaching(Mode32Reach::Condition {
        cc,
        left: RAX_INDEX,
        right: RBX_INDEX,
    })
}

#[test]
fn conditional_moves() {
    if !host_supports_mode32() {
        return;
    }

    // The `tttn` encoding of each condition, which is what
    // `Mode32Reach::Condition` evaluates: B = 2, AE/NB = 3, E = 4, NE = 5,
    // BE = 6, A/NBE = 7, P/U = 10, NP/NU = 11.
    let cases = vec![
        fcmov_case(
            "mode32 fcmovb st(0), st(1)",
            2,
            Code::Fcmovb_st0_sti,
            |a| a.fcmovb(st0, st1),
            |a, l| a.jb(l),
        ),
        fcmov_case(
            "mode32 fcmovnb st(0), st(1)",
            3,
            Code::Fcmovnb_st0_sti,
            |a| a.fcmovnb(st0, st1),
            |a, l| a.jae(l),
        ),
        fcmov_case(
            "mode32 fcmove st(0), st(1)",
            4,
            Code::Fcmove_st0_sti,
            |a| a.fcmove(st0, st1),
            |a, l| a.je(l),
        ),
        fcmov_case(
            "mode32 fcmovne st(0), st(1)",
            5,
            Code::Fcmovne_st0_sti,
            |a| a.fcmovne(st0, st1),
            |a, l| a.jne(l),
        ),
        fcmov_case(
            "mode32 fcmovbe st(0), st(1)",
            6,
            Code::Fcmovbe_st0_sti,
            |a| a.fcmovbe(st0, st1),
            |a, l| a.jbe(l),
        ),
        fcmov_case(
            "mode32 fcmovnbe st(0), st(1)",
            7,
            Code::Fcmovnbe_st0_sti,
            |a| a.fcmovnbe(st0, st1),
            |a, l| a.ja(l),
        ),
        fcmov_case(
            "mode32 fcmovu st(0), st(1)",
            10,
            Code::Fcmovu_st0_sti,
            |a| a.fcmovu(st0, st1),
            |a, l| a.jp(l),
        ),
        fcmov_case(
            "mode32 fcmovnu st(0), st(1)",
            11,
            Code::Fcmovnu_st0_sti,
            |a| a.fcmovnu(st0, st1),
            |a, l| a.jnp(l),
        ),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FPREM / FPREM1, driven to completion, and the transcendentals.
//
// As in the 64-bit suite, loop on C2 until both engines finish: a valid
// partial remainder need not be bit-identical across implementations.
// The FNSTSW / SAHF / JP loop compares the final state. The transcendentals'
// finite results are not compared bit for bit, because x87's 66-bit argument
// reduction makes this host no reference for them; what is compared is what the
// architecture pins, under [`Case::approximate_slot`] and
// [`Case::unpinned_slot`].
//
// `XOR EAX, EAX` closes each looping sequence so both engines finish on
// identical flags whatever the loop did with them, and AF drops out of the
// comparison because XOR leaves it undefined.
// ---------------------------------------------------------------------------

/// Reduce ST(0) by ST(1), driving `FPREM` to completion the way the SDM
/// prescribes.
fn reduce(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut again = a.create_label();
    a.set_label(&mut again)?;
    a.fprem()?;
    a.fnstsw(ax)?;
    a.sahf()?;
    a.jp(again)
}

/// Push the exact constant 0.25, built out of `FLD1` and doublings so both
/// engines hold bit-identical values throughout — `FLDPI` would not do, for the
/// reason `x87.rs::push_quarter` gives.
fn push_quarter(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fld1()?; // 1
    a.fld1()?; // 1, 1
    a.faddp(st1, st0)?; // 2
    a.fld(st0)?; // 2, 2
    a.faddp(st1, st0)?; // 4
    a.fld1()?; // 1, 4
    a.fdivrp(st1, st0) // ST(1) := ST(0)/ST(1) = 1/4, then pop
}

#[test]
fn partial_remainders_and_transcendentals() {
    if !host_supports_mode32() {
        return;
    }

    let prem = |name: &str, subject: Code, op: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        seq(name, 64, &[subject], move |a| {
            let mut again = a.create_label();
            load_pair(a)?;
            a.set_label(&mut again)?;
            op(a)?;
            a.fnstsw(ax)?;
            a.sahf()?;
            a.jp(again)?;
            a.fstp(qword_ptr(esp + X87_DST))?;
            a.fstp(qword_ptr(esp + X87_DST2))?;
            a.xor(eax, eax)
        })
        .defined(CF | PF | ZF | SF | OF)
    };
    // One operand in, one value out, and the result not pinned at all: FSIN and
    // FCOS are the two whose finite values this host is no reference for.
    let trig = |name: &str, subject: Code, op: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        seq(name, 64, &[subject], move |a| {
            a.fld(qword_ptr(esp + X87_SRC_A))?;
            op(a)?;
            a.fstp(qword_ptr(esp + X87_DST))
        })
        .unpinned_slot(X87_DST)
    };
    // Two operands in, one value out, compared under the declared bound.
    let bounded =
        |name: &str, subject: Code, op: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
            seq(name, 64, &[subject], move |a| {
                load_pair(a)?;
                op(a)?;
                a.fstp(qword_ptr(esp + X87_DST))
            })
            .approximate_slot(X87_DST)
        };

    let cases = vec![
        prem("mode32 fprem (looped to completion)", Code::Fprem, |a| {
            a.fprem()
        }),
        prem("mode32 fprem1 (looped to completion)", Code::Fprem1, |a| {
            a.fprem1()
        }),
        // F2XM1's argument has to be reduced into [-1, 1] first, by FPREM
        // against 1.0; the divisor is stored afterwards too, where it must
        // still be exactly 1.0.
        seq("mode32 f2xm1", 64, &[Code::F2xm1], |a| {
            a.fld1()?;
            a.fld(qword_ptr(esp + X87_SRC_A))?;
            reduce(a)?;
            a.f2xm1()?;
            a.fstp(qword_ptr(esp + X87_DST))?;
            a.fstp(qword_ptr(esp + X87_DST2))?;
            a.xor(eax, eax)
        })
        .approximate_slot(X87_DST)
        .defined(CF | PF | ZF | SF | OF),
        bounded("mode32 fyl2x", Code::Fyl2x, |a| a.fyl2x()),
        // FYL2XP1 is defined on ±(1 - sqrt(2)/2); ±0.25 is inside it.
        seq("mode32 fyl2xp1", 64, &[Code::Fyl2xp1], |a| {
            a.fld(qword_ptr(esp + X87_SRC_B))?; // the multiplier, ends as ST(1)
            push_quarter(a)?;
            a.fld(qword_ptr(esp + X87_SRC_A))?;
            reduce(a)?;
            a.fstp(st1)?; // drop the divisor, keep the remainder
            a.fyl2xp1()?;
            a.fstp(qword_ptr(esp + X87_DST))?;
            a.xor(eax, eax)
        })
        .approximate_slot(X87_DST)
        .defined(CF | PF | ZF | SF | OF),
        bounded("mode32 fpatan", Code::Fpatan, |a| a.fpatan()),
        trig("mode32 fsin", Code::Fsin, |a| a.fsin()),
        trig("mode32 fcos", Code::Fcos, |a| a.fcos()),
        // The two that push, over a sentinel zero: two slots come back on both
        // the computed and the out-of-range path, and both are stored. FPTAN
        // pushes the exact constant 1.0 — or, out of range, leaves the operand
        // — so its ST(0) is held to the byte; FSINCOS pushes a cosine.
        seq("mode32 fsincos", 64, &[Code::Fsincos], |a| {
            a.fldz()?;
            a.fld(qword_ptr(esp + X87_SRC_A))?;
            a.fsincos()?;
            a.fstp(qword_ptr(esp + X87_DST))?;
            a.fstp(qword_ptr(esp + X87_DST2))
        })
        .unpinned_slot(X87_DST)
        .unpinned_slot(X87_DST2),
        seq("mode32 fptan", 64, &[Code::Fptan], |a| {
            a.fldz()?;
            a.fld(qword_ptr(esp + X87_SRC_A))?;
            a.fptan()?;
            a.fstp(qword_ptr(esp + X87_DST))?;
            a.fstp(qword_ptr(esp + X87_DST2))
        })
        .unpinned_slot(X87_DST2),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `FLDENV` at both image sizes, over an image the hardware itself wrote.
///
/// The load direction is otherwise unreachable without agreeing on a planted
/// environment first — the busy bit and the exception-summary bit are *derived*
/// rather than loaded, so most 16-bit patterns are ones the two engines
/// legitimately report differently. Storing the live environment and loading it
/// straight back sidesteps that entirely: whatever the image holds, it is an
/// image this processor just produced from a state remu64 also holds.
///
/// The second store is what makes the load visible. `FNSTENV` between them
/// would prove nothing on its own — but the sequence *changes the control word*
/// in between, so an `FLDENV` that did nothing leaves `CW_UP` in the second
/// image where the first image's default belongs, and the byte-for-byte page
/// comparison says so on every draw.
#[test]
fn load_the_environment_back() {
    if !host_supports_mode32() {
        return;
    }

    let mut cases = Vec::new();
    for (what, wide, store, load) in [
        ("m28byte", true, Code::Fnstenv_m28byte, Code::Fldenv_m28byte),
        (
            "m14byte",
            false,
            Code::Fnstenv_m14byte,
            Code::Fldenv_m14byte,
        ),
    ] {
        cases.push(seq(
            &format!("mode32 fnstenv/fldenv {what}"),
            64,
            &[load],
            move |a| {
                a.fld(qword_ptr(esp + X87_SRC_A))?;
                a.fld(qword_ptr(esp + X87_SRC_B))?;
                sized(a, store, X87_ENV)?;
                // Move the control word off what the image holds, so an FLDENV
                // that loaded nothing is visible in the second image.
                load_control_word(a, CW_UP)?;
                sized(a, load, X87_ENV)?;
                sized(a, store, X87_ENV2)?;
                erase_env_and_fip(a, X87_ENV, wide)?;
                erase_env_and_fip(a, X87_ENV2, wide)
            },
        ));
    }

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `FBSTP` and `FBLD`: the packed-decimal round trip, over a drawn integer.
///
/// **The source is constrained, and what that costs is named.** `FBSTP` stores
/// the eighteen-digit packed-decimal indefinite for anything that does not fit,
/// which is nearly every IEEE draw this generator produces — so an unconstrained
/// case would compare two engines that both wrote the same indefinite on almost
/// every iteration and would look exactly like a case that worked. That is the
/// `Executes`-is-not-correctness trap one instruction along, and the answer is
/// the one `x87.rs::the_wide_integer_load` uses: shape the source after the
/// draw. `shl edx, 12; sar edx, 12` keeps the low 52 bits sign-extended, so the
/// value is drawn, reaches both signs and zero, and is always inside the
/// eighteen digits `FBSTP` can represent.
///
/// What is compared is the ten-byte image in the scratch page — the digit
/// encoding itself, byte for byte against the hardware's, which is what pins the
/// nibble packing rather than letting a store and its own reader agree about a
/// wrong one — and then the value `FBLD` reads back out of it.
///
/// What that leaves untested here, and is tested in `x87.rs` at 64 bits: the
/// out-of-range indefinite, the negative zero, and the digits above 2^52. The
/// shifts write their own flags, which are the shifts' and not x87's.
#[test]
fn packed_decimal_round_trip() {
    if !host_supports_mode32() {
        return;
    }

    let cases = vec![
        seq(
            "mode32 fbstp m80bcd; fbld m80bcd",
            64,
            &[Code::Fbstp_m80bcd, Code::Fbld_m80bcd],
            |a| {
                a.mov(eax, dword_ptr(esp + X87_SRC_A))?;
                a.mov(edx, dword_ptr(esp + X87_SRC_A + 4))?;
                a.shl(edx, 12u32)?;
                a.sar(edx, 12u32)?;
                a.mov(dword_ptr(esp + X87_BCD_SRC), eax)?;
                a.mov(dword_ptr(esp + X87_BCD_SRC + 4), edx)?;
                a.fild(qword_ptr(esp + X87_BCD_SRC))?;
                a.fbstp(tbyte_ptr(esp + X87_BCD))?;
                a.fbld(tbyte_ptr(esp + X87_BCD))?;
                a.fistp(qword_ptr(esp + X87_DST))
            },
        )
        .integer_sources()
        .defined(0),
    ];

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}
