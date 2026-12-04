//! x87, against the hardware.
//!
//! # How this works without transferring FPU state
//!
//! The oracle's stub transfers GPRs, XMM, MXCSR and RFLAGS, and no FPU state at
//! all. Adding an FPU transfer would mean saving and restoring the host's 80-bit
//! stack, its control, status and tag words and its instruction pointer, and
//! then deciding what the stub does about a host whose FPU it has just
//! clobbered. That was once impossible for a second reason as well — remu64
//! held its stack as `f64`, so a transferred 80-bit register could not have
//! survived the trip — and that reason is gone; the cost of the transfer is
//! not.
//!
//! Instead every case here is a *sequence* that builds the stack it needs from
//! nothing, exactly as `branches.rs` builds the flags it needs. All the two
//! engines have to agree on is where they start, and they do: the stub issues
//! `FNINIT` in its prologue, which establishes an empty stack with TOP zero,
//! control word `0x037F`, status word zero and every tag empty — bit for bit
//! what remu64's `FpuState::default()` describes.
//!
//! The operands come in through memory, which is where x87 takes them anyway:
//! the harness plants the generated XMM pair at [`X87_SRC_A`] and [`X87_SRC_B`]
//! in the scratch page, so an x87 case is fuzzed on the same edge-biased
//! floating-point values as `floats.rs` and is held to the same requirement
//! that NaNs, infinities and denormals actually reached it.
//!
//! Results come back out through memory too, and through EFLAGS and RAX for
//! `FNSTSW`. Both are already compared byte for byte, so nothing new is needed
//! on that side.
//!
//! # Coverage, precisely
//!
//! Covered: `FLD m32fp`/`m64fp`, `FST`/`FSTP m32fp`/`m64fp` including the
//! narrowing and widening stores, `FLD ST(i)`, `FST`/`FSTP ST(i)`, `FLD1`,
//! `FLDZ`, `FNSTSW AX` and `FNSTSW m2byte` — which is how the TOP field and the
//! condition codes become observable — `FNSTCW`, `FLDCW`, and `FNSTENV
//! m28byte`, including the `fldz; fnstenv; pop` GetEIP idiom that packers use
//! to find their own address. And the integer conversions `FILD m16/m32/m64int`
//! and `FIST`/`FISTP` — and `FISTTP` at all three widths, under all four
//! rounding-control settings, because truncating regardless of RC is the whole
//! of what it is — both for the value they store and for the status word they
//! leave behind, which is where the invalid-operation flag lives — and the
//! compares — `FCOM`/`FCOMP`/`FCOMPP` and the
//! unordered `FUCOM` forms through the status word, `FCOMI`/`FCOMIP` and
//! `FUCOMI`/`FUCOMIP` through EFLAGS. And the arithmetic — `FADD`, `FSUB`,
//! `FSUBR`, `FMUL`, `FDIV`, `FDIVR` against memory at both widths, against
//! `ST(i)` in both directions, and the popping forms. And the exact/algebraic
//! unary and stack-control instructions — `FABS`, `FCHS`, `FSQRT`,
//! `FRNDINT`, `FSCALE`, `FXCH` — and the five constant loads (`FLDPI`,
//! `FLDL2E`, `FLDL2T`, `FLDLG2`, `FLDLN2`).
//!
//! And the integer-operand family at both operand widths — `FIADD`, `FIMUL`,
//! `FISUB`, `FISUBR`, `FIDIV`, `FIDIVR` and the comparisons `FICOM`/`FICOMP` —
//! and the three unary status-word instructions `FTST`, `FXAM` and `FXTRACT`,
//! `FXAM` including the `empty` class that only `FFREE` can reach.
//!
//! And all eight `FCMOVcc`, each paired with the `Jcc` on the same condition so
//! the harness can refuse a case whose condition never varied — see
//! `conditional_moves`. And `FPREM`/`FPREM1`, driven to completion through the
//! SDM's own `fprem; fnstsw ax; sahf; jp` loop, which is what makes them
//! comparable at all; `partial_remainders` sets that out, and it is also where
//! C2 is argued for.
//!
//! And the transcendentals — `F2XM1`, `FYL2X`, `FYL2XP1`, `FPATAN`, `FSIN`,
//! `FCOS`, `FSINCOS`, `FPTAN` — under the split `TRANSCENDENTAL_BOUND`
//! documents: every NaN, infinity and zero bit for bit, the finite values of
//! the four non-trigonometric ones under a declared relative bound, and the
//! trigonometric ones' finite values not at all, because x87's 66-bit-pi
//! argument reduction makes the host no reference for those. The roster's own
//! header carries the whole argument.
//!
//! And the environment and state instructions — `FLDENV`, `FNSAVE` and
//! `FRSTOR`, **at both image sizes**, the 14/94-byte 16-bit layout reached
//! through the operand-size prefix that `code_asm` will not emit on its own.
//! `FNSAVE`'s images are compared against the hardware's byte for byte, which is
//! what pins the two layouts rather than letting a store and its own reader
//! agree about a wrong one; `save_writes_the_whole_state_and_reinitialises`
//! reads the environment back *after* the save, which is the only way the
//! re-initialisation half is visible; and
//! `load_environment_leaves_the_stack_registers_alone` proves the one thing that
//! separates `FLDENV` from `FRSTOR`.
//!
//! And, since the final `CODE64` gap wave, the widths and encodings that were
//! the other half of pairs already here: `FADD`/`FSUB`/`FSUBR`/`FDIV`/`FDIVR`
//! against an `m32fp` and `FMUL` against an `m64fp`; the `DC C0`/`C8`/`F0`/`F8`
//! forms that write `ST(i)` rather than `ST(0)`; `FCOMP` against memory at both
//! widths; `FST m32fp`; `FILD m64int` under a masked source; the 16-bit
//! `FNSTENV m14byte` image; `FDECSTP`, `FINCSTP`, `FNCLEX` and `FNINIT` read
//! back through the environment; `FXSAVE`/`FXRSTOR` at both widths through a
//! save-reinitialise-restore-save round trip; and the seven undocumented
//! aliases of `FCOM`, `FCOMP`, `FSTP` and `FXCH` (`DC D0`, `DC D8`, `DE D0`,
//! `DF D0`, `DF D8`, `DD C8`, `DF C8`) that no assembler will emit and that
//! obfuscators do.
//!
//! And packed BCD — `FBSTP` under all four rounding modes and over the whole
//! IEEE draw, including the indefinite it stores for anything past eighteen
//! digits, and `FBLD` over raw generated bytes, nibbles above 9 included.
//! `packed_decimal_stores` names the negative value, the negative zero, the full
//! eighteen digits and both sides of the `1e18` boundary rather than waiting for
//! a draw to find them.
//!
//! And the 287-era leftovers — `FNENI`, `FNDISI`, `FNSETPM`, `FFREEP` and
//! `FSTPNCE`. All five are implemented rather than refused, because all five are
//! reachable here and the oracle says what they do: the first three change no
//! architectural state at all and do not move FIP, `FFREEP` frees `ST(i)` and
//! pops, and `FSTPNCE` is `FSTP ST(i)`. See
//! `obsolete_287_control_instructions` and `undocumented_free_and_store_aliases`.
//!
//! Not covered, and why:
//!
//! - ~~**`FLD m80fp` and `FSTP m80fp`.**~~ **Covered** — see
//!   [`eighty_bit_memory_operands`]. These two were this file's only *counted*
//!   exemption, and the reason was true when it was written: an `f64` register
//!   cannot hold an 80-bit value, so the round trip was known to diverge and a
//!   case for it would have reported the same divergence on every draw until
//!   someone silenced it. The register file is 80 bits now, the round trip is a
//!   pair of byte copies, and `ORACLE_EXEMPTIONS` below is empty. The entry is
//!   left here struck through rather than deleted because the *shape* of the
//!   argument — do not write a case whose only possible verdict is a known
//!   divergence; fix the engine or count the exemption — is the part worth
//!   keeping.
//! - **The status word after arithmetic.** The precision, overflow and underflow
//!   flags are not modelled — precision alone is set by most
//!   inexact results, so a case that read FNSTSW after an arithmetic operation
//!   would diverge constantly and say nothing. The invalid-operation and
//!   denormal flags *are* modelled and are compared after the loads, stores and
//!   compares, which is where they can be read cleanly. Dedicated masked-division tests
//!   also compare ZE directly, independently of the precision bit, and two
//!   rosters at the end of this file read the status word after arithmetic
//!   on fixed exact operands, where PE and round-up cannot arise.
//! - Integer stores are tested separately from arithmetic: both PE and C1
//!   are observed in [`integer_stores_through_the_status_word`].
//! - **Unmasked FPU exceptions, mostly.** `FNINIT` masks all six, and most
//!   sequences never unmask them: #MF taken inside the stub would take the
//!   test process down, the same reason DIV is excluded. The exception is
//!   `unmasked_arithmetic_exceptions_leave_the_stack_and_set_the_summary`,
//!   which unmasks IE or ZE and then touches only no-wait instructions, ending
//!   in an `FNSAVE` that reinitialises the FPU, so the pending exception is
//!   observed and never delivered.
//! - **Stack overflow.** Pushing onto a full stack is an invalid operation whose
//!   masked result — the QNaN indefinite, with C1 clear and the stack fault flag
//!   set — remu64 does not model. It is a real gap, but one that needs the
//!   emulator changed before a case for it could pass.
//! - Control/environment loads canonicalize the guest control word and derive
//!   ES/B from unmasked exception flags. See `x87_control_word_test`. This is
//!   state-image fidelity, not delivery of deferred guest x87 exceptions.
//! - Packed-decimal load/store round trips cover full eighteen-digit images
//!   and a separate fourteen-digit population for long carries. The register
//!   holds binary80; rounding through binary64 is not the reference. Native
//!   conversion flags and pending exceptions are checked in
//!   `x87_bcd_store_test`, not inferred from a round trip.
//! - **`FPREM`/`FPREM1`'s condition codes.** The remainder *value* is covered
//!   now — it is exact — but the quotient's C0/C1/C3 bits and the "did this
//!   fully reduce" C2 bit are not, for the same reason the arithmetic status
//!   flags are not: remu64's `fmod` always reduces in one step, so C2 never has
//!   a reason to be 1, while the hardware's 80-bit stack sometimes needs
//!   several. `partial_remainders` explains what that does and does not claim.
//!   One further note on those cases: the `FPREM1` tie — where the discarded
//!   fraction is exactly half and the quotient's parity decides — is a rare
//!   draw. It is reached, but not reliably inside the default iteration count;
//!   a mutation of the parity test survives `cargo test` and dies at
//!   `REMU64_DIFF_ITERS=60000`, which is worth knowing before trusting a green
//!   default run about that one branch.
//! - **The transcendentals' finite values, for `FSIN`/`FCOS`/`FSINCOS`/
//!   `FPTAN`.** Their special-value rows *are* compared, exactly; their values
//!   are not, because the host is not a reference for them. See
//!   `TRANSCENDENTAL_BOUND` and the roster header.
//! - **`FNINIT`, `FNCLEX`, `FDECSTP`, `FINCSTP`, `FXSAVE`, `FXRSTOR` were on
//!   this list and are not any more**, and the entry is kept in the past tense
//!   because what it said was a diagnosis of the *shape of a case*, not of the
//!   instructions. It read: these touch control, status or tag state rather
//!   than producing a comparable `ST` value, and `FXSAVE`'s 512-byte image is
//!   the same "no FPU state crosses the oracle boundary" problem the module
//!   preamble explains. The state they touch is exactly what `FNSTENV` reports,
//!   and this file has been storing environments and comparing them byte for
//!   byte since task 16; nothing has to cross the boundary for `FXSAVE`
//!   either, because the sequence *builds* the state it saves. See
//!   `the_stack_and_status_control_instructions` and `the_legacy_save_area`.
//!   `x87_state_test.rs` still covers all six hand-written, directly against
//!   `FpuState`, and is now a second opinion rather than the only one.
//!   `FFREE` was on this list too and is not any more: retagging a register
//!   without disturbing its value *is* diffed against the hardware, in
//!   `test_and_examine`'s `fld; ffree st(0); fxam; fnstsw ax` case, which is
//!   the only way this file reaches `FXAM`'s `empty` class, and in
//!   `undocumented_free_and_store_aliases`'s two `FFREEP` cases (`ffreep
//!   st(0)`, `ffreep st(2)`), which read the retagged tag word back through
//!   `FNSTENV`.
//! - **The x87 instructions that do not dispatch yet — there are none left.**
//!   Re-derived from `tests/isa_surface.expected`, which is generated by
//!   execution and is the authority here: **not one x87 encoding is
//!   classified `NoArm` any more**, in either `CODE64` or `CODE32`. The only
//!   x87 lines that are not `Executes` are the twelve `FWAIT`-prefixed aliases
//!   below, which the decoder splits in two and which are not a gap.
//!   Task 15 moved 20 across — `FISTTP` at all three widths, the
//!   integer-operand arithmetic and comparisons at both operand sizes
//!   (`FIADD`, `FIMUL`, `FISUB`, `FISUBR`, `FIDIV`, `FICOM`, `FICOMP`), and
//!   `FTST`, `FXAM`, `FXTRACT`. Task 16 moved the last 13 — `FLDENV`,
//!   `FNSAVE` and `FRSTOR` at both image sizes, `FBLD`/`FBSTP`, `FFREEP`,
//!   `FSTPNCE` and the obsolete 287 no-ops `FNENI`/`FNDISI`/`FNSETPM` — and
//!   every one of the 33 is covered above rather than merely dispatched.
//!   `tests/isa_surface.expected` is the authority for that count, and it now
//!   has no `NoArm` line in the x87 range at all.
//!
//!   One thing the last 13 found on their way in, which is worth naming
//!   because `f80_to_f64` was already in production code before this task
//!   touched it — the function itself is gone now, replaced by `F80::from_bytes`
//!   when the stack widened, which is why a grep for it comes up empty — at
//!   three call sites covering five `Code` variants — `FLD
//!   m80fp`, `FRSTOR` at both image sizes, and `FXRSTOR` (`FXRSTOR` and
//!   `FXRSTOR64`) — it returned the bare `f64::NAN` for *every* NaN,
//!   discarding the sign and the payload. Nothing had noticed: `FLD m80fp` is
//!   on the Not-covered list above and `FXRSTOR` was on it **at the time** —
//!   the final gap wave took it off, which is what the past-tense entry above
//!   records, so this sentence is about the tree as it was when the bug was
//!   found rather than about the tree now — but the `FNSAVE`/`FRSTOR` round
//!   trip was not on it, and that is the case that
//!   caught it — it saved a negative quiet NaN and restored a positive one on
//!   the oracle's first draw.
//!
//!   `FIDIVR` was never on that list, and was the odd one out. It *did*
//!   dispatch — from a handler that had been left in `system.rs` rather than
//!   beside its family, with its own operand decoding, a bare `int / ST(0)`,
//!   and **no status-word write at all**, so the invalid-operation flag the
//!   rest of the family sets was simply absent. Task 15 deleted it and routed
//!   `FIDIVR` through the family handler with the others.
//!
//!   What that change is and is not worth is worth being exact about, because
//!   it was measured rather than asserted. The old handler's *values* were
//!   right: with the family handler's `x87_binary` replaced by the same bare
//!   host arithmetic, `integer_arithmetic` stayed green over 240,000
//!   comparisons. Rust's `/` lowers to `DIVSD`, whose masked invalid response
//!   is the same QNaN indefinite x87 produces and whose NaN quieting matches
//!   x87's whenever at most one operand is a NaN — which for an integer-source
//!   form is always. So it agreed with the hardware by inheriting the host's
//!   SSE unit rather than by any rule written down, and this file cannot tell
//!   the two apart. The IE difference it *can't* see either, for the reason
//!   the "status word after arithmetic" entry above gives: PE is set by most
//!   inexact results and is not modelled, so no case here may read FNSTSW
//!   after an arithmetic operation. Sharing `x87_binary` is therefore a
//!   one-encoding-of-the-rule choice, not something the oracle forced.
//!
//!   The `FWAIT`-prefixed aliases — `FSTENV`, `FSTCW`, `FCLEX`, `FINIT`,
//!   `FSTSW`, `FSAVE` — were never on that list and were never a gap: each is
//!   two instructions, and since `9b9cf9b` gave `WAIT` a dispatch arm the
//!   prefix executes and the `FN` form behind it runs. `FSAVE` is now the
//!   `FNSAVE` above with the prefix in front of it.
//!
//!   The entry is kept rather than deleted so the next probe's count has
//!   something to be measured against, and so a future encoding that stops
//!   dispatching has somewhere to be recorded.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Code, Instruction, MemoryOperand, Register as IcedRegister};

use crate::{
    BRANCH_NOT_TAKEN, BRANCH_TAKEN, CF, Case, Harness, OF, PF, SF, X87_DST, X87_ENV, X87_SRC_A,
    X87_SRC_B, ZF, asm,
};

/// A second destination slot, for the sequences that store twice.
const X87_DST2: i32 = X87_DST + 0x10;

/// This file owns no exemption any more.
///
/// It used to own exactly one, and the one was `FLD m80fp` / `FSTP m80fp`:
/// remu64 held the FPU stack as an `f64`, so eleven bits of significand and most
/// of the exponent range were gone by construction and the round trip was
/// *known* to diverge. That is now false — the stack is the 80-bit format itself
/// and both instructions are byte copies — so the two rows are covered by
/// [`eighty_bit_memory_operands`] rather than subtracted here.
///
/// The empty slice stays rather than the whole item being deleted, so
/// `census.rs`'s fold still names this file and a future exemption has an
/// obvious place to go.
pub(crate) const ORACLE_EXEMPTIONS: &[crate::census::Exemption] = &[];

/// Assemble a sequence that addresses the scratch page through RSP.
///
/// Unlike `transfers.rs` these need no anchor: every address here is an offset
/// from the stack pointer, which both engines are given the same value for, so
/// nothing engine-specific enters the comparison.
fn seq(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    asm(f)
}

// ---------------------------------------------------------------------------
// Load and store, at both memory widths and in both directions. What these pin
// is the format conversion: the stack holds one representation and memory holds
// another, so a load followed by a store is a round trip through it, and a load
// at one width followed by a store at the other is the conversion itself.
// ---------------------------------------------------------------------------

#[test]
fn load_and_store_round_trips() {
    let cases = vec![
        Case::x87(
            "fld m64fp; fstp m64fp",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fld m32fp; fstp m32fp",
            32,
            seq(|a| {
                a.fld(dword_ptr(rsp + X87_SRC_A))?;
                a.fstp(dword_ptr(rsp + X87_DST))
            }),
        ),
        // Widening: a single loaded and stored as a double is exact, so any
        // difference is a conversion mistake rather than a rounding one.
        Case::x87(
            "fld m32fp; fstp m64fp",
            32,
            seq(|a| {
                a.fld(dword_ptr(rsp + X87_SRC_A))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        // Narrowing: this one *does* round, and it is where the overflow to
        // infinity and the underflow to a denormal live.
        Case::x87(
            "fld m64fp; fstp m32fp",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fstp(dword_ptr(rsp + X87_DST))
            }),
        ),
        // FST does not pop, so the second store must find the same value still
        // on the stack — which is the whole difference between the two.
        Case::x87(
            "fld m64fp; fst m64fp; fstp m64fp",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fst(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The integer conversions. FIST is the single most common x87 instruction in
// the VMProtect x86 runtime, and it is where the two rules that are not an `as`
// cast live: an unrepresentable result is the integer indefinite rather than a
// saturated value, and rounding is to nearest with ties to even. At 16 bits the
// indefinite is 0x8000, so a great many perfectly ordinary doubles land on it.
//
// The generated operands are IEEE-754 draws, so the infinities, the NaNs and
// the values past 2^31 all reach these — which is exactly the population where
// a saturating cast and the architecture disagree.
// ---------------------------------------------------------------------------

#[test]
fn integer_stores() {
    let cases = vec![
        Case::x87(
            "fld m64fp; fist m16int",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fist(word_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fld m64fp; fist m32int",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fist(dword_ptr(rsp + X87_DST))
            }),
        ),
        // FISTP pops; running two of them proves the pop happened, because the
        // second store has to find the *other* operand on top.
        Case::x87(
            "fld m64fp x2; fistp m32int x2",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fistp(dword_ptr(rsp + X87_DST))?;
                a.fistp(dword_ptr(rsp + X87_DST2))
            }),
        ),
        Case::x87(
            "fld m64fp; fistp m16int",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fistp(word_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fld m64fp; fistp m64int",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fistp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Integer stores report sticky IE/PE and the direction of the last rounding
// through C1. Observe FNSTSW directly: no status bits are masked here.
// ---------------------------------------------------------------------------

#[test]
fn integer_stores_through_the_status_word() {
    let cases = vec![
        Case::x87(
            "fist m16int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fist(word_ptr(rsp + X87_DST))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fistp m16int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fistp(word_ptr(rsp + X87_DST))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fistp m32int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fistp(dword_ptr(rsp + X87_DST))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fistp m64int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fistp(qword_ptr(rsp + X87_DST))?;
                a.fnstsw(ax)
            }),
        ),
        // FISTTP runs beside them because it carries a copy of the same rule,
        // and a fix applied to only one of the two handlers would leave these
        // three red.
        Case::x87(
            "fisttp m16int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fisttp(word_ptr(rsp + X87_DST))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fisttp m32int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fisttp(dword_ptr(rsp + X87_DST))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fisttp m64int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fisttp(qword_ptr(rsp + X87_DST))?;
                a.fnstsw(ax)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// Load ST(0), store it as an integer somewhere harmless, and leave the status
/// word at [`X87_DST`] where [`both_engines`] reads it.
fn store_then_status_word(
    store: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Vec<u8> {
    seq(|a| {
        a.fld(qword_ptr(rsp + X87_SRC_A))?;
        store(a)?;
        a.fnstsw(word_ptr(rsp + X87_DST))
    })
}

/// The boundary the fuzz roster reaches but cannot name: a source whose
/// conversion lands exactly on the destination's **minimum**, which is also the
/// integer indefinite value the overflow response uses.
///
/// `-32768.5` rounds in range to `-32768`, and `FISTTP` truncates `-32768.6`
/// there too. Both are ordinary in-range conversions and the host raises no
/// invalid operation for either — only the precision flag, which this engine
/// does not model. An implementation that asks "did the value change?" instead
/// of "does the value fit?" sets IE on every one of them.
///
/// The overflow rows underneath are what stop this from being satisfiable by an
/// implementation that never sets IE at all, and the `FISTP` row for `-32768.6`
/// is the pair to the `FISTTP` one directly above it: the same input, one
/// rounding out of range and the other truncating into it.
#[test]
fn the_destination_minimum_is_not_an_overflow() {
    const IE: u16 = 0x0001;
    for (what, insn, value, invalid) in [
        (
            "fistp m16int -32768.5",
            store_then_status_word(|a| a.fistp(word_ptr(rsp + X87_DST2))),
            -32768.5f64,
            false,
        ),
        (
            "fist m16int -32768.5",
            store_then_status_word(|a| a.fist(word_ptr(rsp + X87_DST2))),
            -32768.5,
            false,
        ),
        (
            "fisttp m16int -32768.5",
            store_then_status_word(|a| a.fisttp(word_ptr(rsp + X87_DST2))),
            -32768.5,
            false,
        ),
        (
            "fisttp m16int -32768.6",
            store_then_status_word(|a| a.fisttp(word_ptr(rsp + X87_DST2))),
            -32768.6,
            false,
        ),
        (
            "fistp m16int -32768.6",
            store_then_status_word(|a| a.fistp(word_ptr(rsp + X87_DST2))),
            -32768.6,
            true,
        ),
        (
            "fistp m32int -2147483648.5",
            store_then_status_word(|a| a.fistp(dword_ptr(rsp + X87_DST2))),
            -2147483648.5,
            false,
        ),
        (
            "fisttp m32int -2147483648.5",
            store_then_status_word(|a| a.fisttp(dword_ptr(rsp + X87_DST2))),
            -2147483648.5,
            false,
        ),
        // -2^63 is the m64int minimum and is representable exactly, so it is
        // the 64-bit shape of the first row. Nothing between it and the next
        // f64 below it is representable, which is why the fractional source the
        // narrower widths trip over has no 64-bit counterpart.
        (
            "fistp m64int -2^63",
            store_then_status_word(|a| a.fistp(qword_ptr(rsp + X87_DST2))),
            -9223372036854775808.0,
            false,
        ),
        (
            "fistp m16int -32769",
            store_then_status_word(|a| a.fistp(word_ptr(rsp + X87_DST2))),
            -32769.0,
            true,
        ),
        (
            "fistp m32int -2147483649",
            store_then_status_word(|a| a.fistp(dword_ptr(rsp + X87_DST2))),
            -2147483649.0,
            true,
        ),
        (
            "fistp m64int -(2^63 + 2048)",
            store_then_status_word(|a| a.fistp(qword_ptr(rsp + X87_DST2))),
            -9223372036854777856.0,
            true,
        ),
        (
            "fistp m16int NaN",
            store_then_status_word(|a| a.fistp(word_ptr(rsp + X87_DST2))),
            f64::NAN,
            true,
        ),
        (
            "fistp m16int +inf",
            store_then_status_word(|a| a.fistp(word_ptr(rsp + X87_DST2))),
            f64::INFINITY,
            true,
        ),
    ] {
        let (hardware, remu) = both_engines(&insn, value.to_bits(), 0);
        assert_eq!(
            hardware as u16 & IE != 0,
            invalid,
            "{what}: the host should {}raise invalid operation",
            if invalid { "" } else { "not " }
        );
        assert_eq!(
            remu as u16 & IE,
            hardware as u16 & IE,
            "{what}: remu64's IE should agree with the host's"
        );
    }
}

/// FILD, and the round trip back out through FIST.
///
/// The operands are drawn as integers rather than floats — there is no NaN to
/// feed an integer load — and the round trip is exact at 16 and 32 bits, so any
/// difference there is a conversion mistake rather than a rounding one.
#[test]
fn integer_loads() {
    let cases = vec![
        Case::x87(
            "fild m16int; fistp m32int",
            64,
            seq(|a| {
                a.fild(word_ptr(rsp + X87_SRC_A))?;
                a.fistp(dword_ptr(rsp + X87_DST))
            }),
        )
        .integer_sources(),
        Case::x87(
            "fild m32int; fistp m64int",
            64,
            seq(|a| {
                a.fild(dword_ptr(rsp + X87_SRC_A))?;
                a.fistp(qword_ptr(rsp + X87_DST))
            }),
        )
        .integer_sources(),
        // Sign extension: a negative doubleword must come back out negative at
        // the wider width, which an unsigned read would get wrong for exactly
        // half the draws.
        Case::x87(
            "fild m32int; fstp m64fp",
            64,
            seq(|a| {
                a.fild(dword_ptr(rsp + X87_SRC_A))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        )
        .integer_sources(),
        Case::x87(
            "fild m16int; fstp m64fp",
            64,
            seq(|a| {
                a.fild(word_ptr(rsp + X87_SRC_A))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        )
        .integer_sources(),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The constants, and the stack discipline that reveals whether a push really
/// moved TOP. Two loads then two pops must come back in the opposite order;
/// an implementation that treated the stack as a single register would store
/// the same value twice.
#[test]
fn constants_and_stack_order() {
    let cases = vec![
        Case::x87(
            "fldz; fld1; fstp m64fp x2",
            64,
            seq(|a| {
                a.fldz()?;
                a.fld1()?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))
            }),
        ),
        Case::x87(
            "fld m64fp x2; fstp m64fp x2",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))
            }),
        ),
        // FLD ST(i) reads the source *before* the push, so `fld st(1)` after two
        // loads duplicates the older of the two, not the newer. Getting the
        // order wrong here is invisible unless the two differ, which is why the
        // sequence loads both operands rather than one twice.
        Case::x87(
            "fld m64fp x2; fld st(1); fstp m64fp x3",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fld(st1)?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))?;
                a.fstp(qword_ptr(rsp + X87_DST2 + 0x10))
            }),
        ),
        // FST ST(i) copies without popping; FSTP ST(i) copies then pops, so the
        // slot it names is the one *before* TOP moves.
        Case::x87(
            "fld m64fp x2; fst st(2); fstp m64fp x2",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fst(st2)?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))
            }),
        ),
        Case::x87(
            "fld m64fp x2; fstp st(2); fstp m64fp",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(st2)?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Arithmetic, and it is byte for byte.
//
// **This section used to open with a page arguing for a one-ulp window**, and
// the window is gone because what it tolerated is gone. The FPU stack is now
// the hardware's own 80-bit format -- see `FpuState::st_regs` and the `f80`
// module -- so remu64 rounds where the hardware rounds: once into a significand
// of whatever width precision control asks for, under a 15-bit exponent, and
// again in the store. It used to round once, into an `f64`. Nothing in this
// file compares an arithmetic result under a tolerance any longer. The
// transcendentals still do, for a reason that is theirs alone and is argued at
// `TRANSCENDENTAL_BOUND`.
//
// Two control words are exercised and both earn their place:
//
// * **`0x027F`, PC = 53**, through [`use_double_precision`]. This was the only
//   setting the old engine could be exact at, and every roster here ran at it.
//   Keeping it is what makes the precision-control field a tested thing rather
//   than a constant nobody reads: an implementation that pinned the register to
//   64 bits would pass the `0x037F` roster and fail this one.
// * **`0x037F`, PC = 64** -- the power-up word, the one `FNINIT` restores, the
//   one no real x87 program changes -- through
//   [`arithmetic_at_the_default_control_word`]. That roster is the deliverable
//   of this change: at this setting the old engine was one ulp adrift on 2.18%
//   of `FDIV` and 2.47% of `FSQRT` draws, and it is where a regression back to
//   a 53-bit register would show first and loudest.
//
// The two pinning tests further down name one draw from each regime by its
// exact bytes. They used to assert that the two engines *disagree*; they now
// assert that they agree, with the hardware's answer still written out so a
// host that behaved differently would be reported rather than absorbed. That
// inversion is the proof the arithmetic moved in the right direction, and their
// going red again is how the next reader learns it moved back.
// ---------------------------------------------------------------------------

/// Round to 53-bit significands, all exceptions masked, round-to-nearest.
///
/// The PC field is bits 9:8, and `0x027F` puts `10b` there — double precision,
/// a 53-bit significand. `11b` (`0x037F`) is double *extended*, the 64-bit
/// significand the FPU powers up in and every real program runs under; `00b`
/// (`0x007F`) is single and `01b` is reserved. Nothing else in the word moves:
/// bits 5:0 mask all six exceptions and RC in bits 11:10 stays at
/// round-to-nearest-even.
///
/// The name is load-bearing, so it is worth saying what it is standing against.
/// **`0x037F` is now a committed roster of its own** --
/// [`arithmetic_at_the_default_control_word`] -- so the two settings are tested
/// side by side rather than one tested and the other described. That was not
/// true while this comment was first written: the figures for `0x037F` came out
/// of a throwaway counting harness, because at 53 bits was the only place the
/// `f64` engine could be exact and so the only place a roster could be green.
///
/// The remaining unmeasured setting is `0x017F`, the encoding the SDM reserves.
/// A throwaway harness at that word saw `fdiv` diverge at draw 50 and `fdivr`
/// at draw 279 against the old engine -- rates that match `0x037F`'s and not
/// `0x027F`'s -- which is the evidence behind `f80::precision_from_control_word`
/// mapping the reserved encoding onto 64 bits. It is evidence, not a roster.
const CW_DOUBLE_PRECISION: i32 = 0x027F;

/// The control word the FPU powers up in, `FNINIT` restores, and no real x87
/// program changes: PC = `11b`, a 64-bit significand.
///
/// The whole point of [`arithmetic_at_the_default_control_word`] is that this is
/// not an exotic setting. It is *the* setting.
const CW_DEFAULT_PRECISION: i32 = 0x037F;

/// Emit the control-word load the arithmetic cases open with.
fn use_double_precision(a: &mut CodeAssembler) -> Result<(), IcedError> {
    load_control_word(a, CW_DOUBLE_PRECISION)
}

/// Emit an `FLDCW` of `word`, through the scratch page — x87 has no immediate
/// form, so the constant has to be stored before it can be loaded.
fn load_control_word(a: &mut CodeAssembler, word: i32) -> Result<(), IcedError> {
    a.mov(word_ptr(rsp + X87_DST2), word)?;
    a.fldcw(word_ptr(rsp + X87_DST2))
}

/// `op` applied to the generated pair, stored back out for comparison.
fn arith_case(
    name: &str,
    encode: impl Fn(&mut CodeAssembler) -> Result<(), IcedError> + 'static,
) -> Case {
    Case::x87(
        name.to_string(),
        64,
        seq(move |a| {
            use_double_precision(a)?;
            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            encode(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    )
}

#[test]
fn arithmetic_against_a_register() {
    let cases = vec![
        arith_case("fadd st(0), st(1)", |a| a.fadd_2(st0, st1)),
        arith_case("fsub st(0), st(1)", |a| a.fsub_2(st0, st1)),
        arith_case("fsubr st(0), st(1)", |a| a.fsubr_2(st0, st1)),
        arith_case("fmul st(0), st(1)", |a| a.fmul_2(st0, st1)),
        arith_case("fdiv st(0), st(1)", |a| a.fdiv_2(st0, st1)),
        arith_case("fdivr st(0), st(1)", |a| a.fdivr_2(st0, st1)),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The memory forms, which are what the VMProtect runtime actually emits —
/// `fsub st, qword ptr [edx+41h]` is the shape that blocked a gate.
#[test]
fn arithmetic_against_memory() {
    let cases = vec![
        Case::x87(
            "fadd m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fadd(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fsub m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fsub(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fsubr m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fsubr(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fmul m32fp",
            32,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(dword_ptr(rsp + X87_SRC_A))?;
                a.fmul(dword_ptr(rsp + X87_SRC_B))?;
                a.fstp(dword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fdiv m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fdiv(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fdivr m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fdivr(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The `ST(i), ST(0)` direction and the popping forms, which are where the
/// destination is *not* the top of the stack and where FSUB and FSUBR are most
/// easily confused with each other.
#[test]
fn arithmetic_into_a_lower_slot() {
    let cases = vec![
        arith_case("fsub st(1), st(0)", |a| {
            a.fsub_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("fsubr st(1), st(0)", |a| {
            a.fsubr_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("faddp st(1), st(0)", |a| a.faddp(st1, st0)),
        arith_case("fsubp st(1), st(0)", |a| a.fsubp(st1, st0)),
        arith_case("fsubrp st(1), st(0)", |a| a.fsubrp(st1, st0)),
        arith_case("fmulp st(1), st(0)", |a| a.fmulp(st1, st0)),
        arith_case("fdivp st(1), st(0)", |a| a.fdivp(st1, st0)),
        arith_case("fdivrp st(1), st(0)", |a| a.fdivrp(st1, st0)),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `op` applied to the generated pair at the **default** control word, stored
/// back out for comparison. See [`arithmetic_at_the_default_control_word`].
fn default_precision_case(
    name: &str,
    encode: impl Fn(&mut CodeAssembler) -> Result<(), IcedError> + 'static,
) -> Case {
    Case::x87(
        name.to_string(),
        64,
        seq(move |a| {
            load_control_word(a, CW_DEFAULT_PRECISION)?;
            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            encode(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    )
}

/// **The deliverable roster.** The same six operations and `FSQRT`, at
/// `0x037F` — the control word the FPU powers up in, `FNINIT` restores, and no
/// real x87 program changes.
///
/// This is the regime nearly every program remu64 runs is in, and it is the one
/// the engine could not be run in at all until the register file became 80 bits
/// wide. The measurement it replaces: over 100,000 draws of this file's own
/// generator at this control word, the `f64` engine diverged from the host on
/// **2.18% of `FDIV`** and **2.47% of `FSQRT`** results, plus `FDIVR` 0.17% and
/// `FMUL` 0.001% — every one of them one ulp, and every one of them in the
/// normal range where no tolerance in this suite applied or could have.
///
/// The mechanism, because it is the whole reason this roster exists: precision
/// control narrows the **significand** and not the exponent, so the hardware
/// computes at 64 significand bits and `FSTP m64fp` rounds a second time at 53.
/// An engine computing straight into an `f64` rounds once. There is no
/// tolerance that repairs that — the two answers are adjacent doubles and both
/// are plausible — so the only fix is to do the first rounding too, which is
/// what `remu64::f80` is for.
///
/// Byte for byte, like every other roster here. If a future change narrows the
/// register file back to 53 bits, this is where it dies first: at the default
/// draw rate above, `fdiv` fails inside the first hundred iterations.
#[test]
fn arithmetic_at_the_default_control_word() {
    let cases = vec![
        default_precision_case("fadd st(0), st(1) @0x037F", |a| a.fadd_2(st0, st1)),
        default_precision_case("fsub st(0), st(1) @0x037F", |a| a.fsub_2(st0, st1)),
        default_precision_case("fsubr st(0), st(1) @0x037F", |a| a.fsubr_2(st0, st1)),
        default_precision_case("fmul st(0), st(1) @0x037F", |a| a.fmul_2(st0, st1)),
        default_precision_case("fdiv st(0), st(1) @0x037F", |a| a.fdiv_2(st0, st1)),
        default_precision_case("fdivr st(0), st(1) @0x037F", |a| a.fdivr_2(st0, st1)),
        // FSQRT takes one operand, so the second FLD would only get in the way.
        Case::x87(
            "fsqrt @0x037F",
            64,
            seq(|a| {
                load_control_word(a, CW_DEFAULT_PRECISION)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fsqrt()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        // And the memory forms, which are the shape real code emits.
        Case::x87(
            "fdiv m64fp @0x037F",
            64,
            seq(|a| {
                load_control_word(a, CW_DEFAULT_PRECISION)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fdiv(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fmul m64fp @0x037F",
            64,
            seq(|a| {
                load_control_word(a, CW_DEFAULT_PRECISION)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fmul(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The third precision-control setting: `0x007F`, PC = `00b`, a 24-bit
/// significand.
///
/// Included because a two-point roster cannot tell "reads the PC field" from
/// "has two branches": an implementation that mapped everything but `10b` onto
/// 64 bits would pass both rosters above. Twenty-four bits is also the one
/// setting where the register is *narrower* than the `m64fp` it is stored into,
/// so the store adds nothing and the result is entirely the register's — which
/// makes this the sharpest test of the width itself.
#[test]
fn arithmetic_at_single_precision_control() {
    let case = |name: &'static str, encode: fn(&mut CodeAssembler) -> Result<(), IcedError>| {
        Case::x87(
            name,
            64,
            seq(move |a| {
                load_control_word(a, 0x007F)?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                encode(a)?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        )
    };
    let cases = vec![
        case("fadd st(0), st(1) @0x007F", |a| a.fadd_2(st0, st1)),
        case("fsub st(0), st(1) @0x007F", |a| a.fsub_2(st0, st1)),
        case("fmul st(0), st(1) @0x007F", |a| a.fmul_2(st0, st1)),
        case("fdiv st(0), st(1) @0x007F", |a| a.fdiv_2(st0, st1)),
    ];
    let mut cases = cases;
    cases.push(Case::x87(
        "fsqrt @0x007F",
        64,
        seq(|a| {
            load_control_word(a, 0x007F)?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fsqrt()?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    ));
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The rounding-control field, which the arithmetic never used to read at all.
///
/// While the stack was an `f64` every arithmetic result came out of a host
/// instruction running under the *host's* MXCSR, so `FLDCW` of a directed
/// rounding mode changed `FIST`, `FRNDINT` and `FBSTP` and changed nothing else.
/// It changes the arithmetic now, because the arithmetic is this engine's own.
///
/// One operation is enough to catch a mode that is ignored — division is inexact
/// on almost every draw — but all four modes have to appear or three of them are
/// only being asserted to compile.
///
/// **What this roster cannot catch, and it is worth saying so beside it:** a
/// wrong precision *width*. Directed rounding is idempotent under a second
/// rounding in the same direction — rounding down at 64 bits and then down at 53
/// gives exactly what rounding down at 53 gives — so double rounding simply does
/// not happen here, and an engine that pinned its register to 53 bits would pass
/// every row of this test. That is measured: with
/// `f80::precision_from_control_word` forced to 53, four tests in this file go
/// red and this is not one of them. Round-to-nearest is the mode where the two
/// roundings can disagree, and
/// [`arithmetic_at_the_default_control_word`] is the roster that covers it.
#[test]
fn arithmetic_honors_the_rounding_control_field() {
    let case = |name: &'static str, control: i32| {
        Case::x87(
            name,
            64,
            seq(move |a| {
                load_control_word(a, control)?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fdiv_2(st0, st1)?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        )
    };
    let cases = vec![
        // RC is bits 11:10 of the control word: 00 nearest, 01 down, 10 up,
        // 11 toward zero, over the default PC = 64.
        case("fdiv rc=down", 0x077F),
        case("fdiv rc=up", 0x0B7F),
        case("fdiv rc=zero", 0x0F7F),
        // And the same three over PC = 53, where the store's second rounding
        // has to take the direction too.
        case("fdiv rc=down pc=53", 0x067F),
        case("fdiv rc=up pc=53", 0x0A7F),
        case("fdiv rc=zero pc=53", 0x0E7F),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The 80-bit memory forms, which used to be this file's counted exemption.
//
// `FLD m80fp` and `FSTP m80fp` were exempt for one reason and it was true: an
// `f64` register cannot hold an 80-bit value, so the round trip was *known* to
// diverge and a case for it would have reported the same divergence on every
// draw until someone silenced it. The register holds one now, so the reason is
// gone and the rows come back.
//
// The operands are the raw drawn bytes at [`X87_SRC_A`], which is deliberate:
// they reach the encodings no `f64` can widen into, and those are exactly the
// population the old stack could not represent. `FLD`/`FSTP` at this width are
// pure moves, so the hardware carries any bit pattern through untouched and so
// must this engine.
//
// Two of those encodings decided a rule the SDM states ambiguously, and it took
// two draws each time:
//
// * a **pseudo-denormal** — integer bit set under a zero exponent field — is a
//   *supported* operand, read exactly as a denormal is. Draw 2. It looks like
//   the other integer-bit disagreements and it is not one, and the first
//   implementation here treated it as one.
// * an **unnormal** is unsupported, and it **outranks NaN propagation**: adding
//   one to a NaN gives the indefinite, not the NaN. Draw 43.
// ---------------------------------------------------------------------------

#[test]
fn eighty_bit_memory_operands() {
    let cases = vec![
        // The round trip. Ten bytes in, ten bytes out, no conversion in either
        // direction on either engine.
        Case::x87(
            "fld m80fp; fstp m80fp",
            64,
            seq(|a| {
                a.fld(tbyte_ptr(rsp + X87_SRC_A))?;
                a.fstp(tbyte_ptr(rsp + X87_DST))
            }),
        ),
        // An 80-bit *result*, which is the half a round trip cannot see: the
        // product of two doubles at PC = 64 has significand bits below what an
        // `m64fp` store would keep, and this is where they become visible.
        Case::x87(
            "fmul m64fp; fstp m80fp",
            64,
            seq(|a| {
                load_control_word(a, CW_DEFAULT_PRECISION)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fmul(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(tbyte_ptr(rsp + X87_DST))
            }),
        ),
        // And an 80-bit *operand* feeding arithmetic, which is the other half:
        // the eleven low significand bits of the loaded value have to reach the
        // adder.
        Case::x87(
            "fld m80fp; fadd m64fp; fstp m80fp",
            64,
            seq(|a| {
                load_control_word(a, CW_DEFAULT_PRECISION)?;
                a.fld(tbyte_ptr(rsp + X87_SRC_A))?;
                a.fadd(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(tbyte_ptr(rsp + X87_DST))
            }),
        ),
        // Narrowing an 80-bit register back down, which is where the two
        // operands an `f64` stack could never hold have to be *converted* rather
        // than moved: a signalling NaN, which the store quiets, and an
        // unsupported encoding, which has no counterpart at this width and
        // becomes the destination format's indefinite. Both are ordinary draws
        // here -- a tenth of the raw bit patterns at [`X87_SRC_A`] land on one or
        // the other.
        Case::x87(
            "fld m80fp; fstp m64fp",
            64,
            seq(|a| {
                a.fld(tbyte_ptr(rsp + X87_SRC_A))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fld m80fp; fstp m32fp",
            64,
            seq(|a| {
                a.fld(tbyte_ptr(rsp + X87_SRC_A))?;
                a.fstp(dword_ptr(rsp + X87_DST))
            }),
        ),
        // **A quotient and a square root stored at eighty bits**, which is the
        // only place either one's *sticky tail* is visible. Everywhere else the
        // register goes out through an `m64fp` store that rounds a second time
        // eleven bits above where the tail lives, so a lost sticky bit changes
        // the stored double only when the 64-bit significand happens to sit on
        // a 53-bit tie. Measured: with the sticky flag deleted from
        // `f80::round_core`, every roster in this file stayed green over
        // 100,000 draws, and these two cases fail on the first hundred. The
        // square root is the sharper of the two — its significand carries 65
        // computed bits and 63 zeros, so the flag is the *only* thing under the
        // round bit.
        Case::x87(
            "fsqrt; fstp m80fp @0x037F",
            64,
            seq(|a| {
                load_control_word(a, CW_DEFAULT_PRECISION)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fsqrt()?;
                a.fstp(tbyte_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fdiv m64fp; fstp m80fp @0x037F",
            64,
            seq(|a| {
                load_control_word(a, CW_DEFAULT_PRECISION)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fdiv(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(tbyte_ptr(rsp + X87_DST))
            }),
        ),
        // `FILD m64int` converts into a 64-bit significand, which holds every
        // `i64` exactly. It used to round anything past 2^53 on the way in, and
        // an `m64fp` store could not have shown that either — so the check has
        // to be at eighty bits too.
        Case::x87(
            "fild m64int; fstp m80fp",
            64,
            seq(|a| {
                a.fild(qword_ptr(rsp + X87_SRC_A))?;
                a.fstp(tbyte_ptr(rsp + X87_DST))
            }),
        )
        .integer_sources(),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The two draws that used to prove the stack was an `f64` — pinned, not
// described, and now pinned the other way round.
//
// These were the only two places in this file that asserted remu64 and the host
// *disagree*. They were written to fail the day someone widened
// `FpuState::st_regs` past `f64`, and that is exactly what happened: both went
// red, and both are now the same operands with the same hardware answers and
// remu64 agreeing with them.
//
// Everything that made them good tests is kept. Both name their operands, so
// neither is a fuzz result that has to be re-found. Both write out what the
// *hardware* answers as a separate assertion, so a host that behaved
// differently would be reported rather than absorbed into an equality check
// that passes whenever the two engines agree with each other about the wrong
// thing. And both still fail the day the register file narrows again — which is
// the only property that ever mattered about them.
// ---------------------------------------------------------------------------

/// Run one hand-built x87 sequence on both engines with `a` at [`X87_SRC_A`]
/// and `b` at [`X87_SRC_B`], and return the `m64fp` each stored at [`X87_DST`].
fn both_engines(insn: &[u8], a: u64, b: u64) -> (u64, u64) {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO, STACK_OFF};
    use crate::remu;
    use crate::state::{RSP_INDEX, X86State};

    let mut oracle = NativeOracle::new();
    oracle
        .compile(insn, false)
        .expect("JIT the pinned sequence");
    let data_base = oracle.data_base();

    let mut input = X86State::zeroed();
    input.gpr[RSP_INDEX] = oracle.stack_pointer();
    let mut stack = vec![0u8; STACK_HI - STACK_LO];
    for (slot, value) in [(X87_SRC_A, a), (X87_SRC_B, b)] {
        let at = (STACK_OFF as i32 + slot) as usize - STACK_LO;
        stack[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    let (_, native_stack) = oracle.run(&input, &stack);
    let (_, emulated_stack, _) =
        remu::run(insn, &input, data_base, &stack, false).expect("remu64 runs the pinned sequence");
    let at = (STACK_OFF as i32 + X87_DST) as usize - STACK_LO;
    let read = |bytes: &[u8]| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight"));
    (read(&native_stack), read(&emulated_stack))
}

/// The ten bytes each engine stores at [`X87_DST`] after running `insn` with no
/// operands at all — for a sequence whose whole input is a constant in the FPU's
/// own ROM.
fn both_engines_tbyte(insn: &[u8]) -> ([u8; 10], [u8; 10]) {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO, STACK_OFF};
    use crate::remu;
    use crate::state::{RSP_INDEX, X86State};

    let mut oracle = NativeOracle::new();
    oracle.compile(insn, false).expect("JIT the ROM sequence");
    let data_base = oracle.data_base();

    let mut input = X86State::zeroed();
    input.gpr[RSP_INDEX] = oracle.stack_pointer();
    let stack = vec![0u8; STACK_HI - STACK_LO];

    let (_, native_stack) = oracle.run(&input, &stack);
    let (_, emulated_stack, _) =
        remu::run(insn, &input, data_base, &stack, false).expect("remu64 runs the ROM sequence");
    let at = (STACK_OFF as i32 + X87_DST) as usize - STACK_LO;
    let read = |bytes: &[u8]| -> [u8; 10] { bytes[at..at + 10].try_into().expect("ten") };
    (read(&native_stack), read(&emulated_stack))
}

/// The ten bytes each engine stores at [`X87_DST`] after running `insn` with the
/// 80-bit operands `a` at [`X87_SRC_A`] and `b` at [`X87_SRC_B`].
fn both_engines_tbyte_pair(insn: &[u8], a: [u8; 10], b: [u8; 10]) -> ([u8; 10], [u8; 10]) {
    use crate::oracle::{NativeOracle, STACK_HI, STACK_LO, STACK_OFF};
    use crate::remu;
    use crate::state::{RSP_INDEX, X86State};

    let mut oracle = NativeOracle::new();
    oracle
        .compile(insn, false)
        .expect("JIT the pinned sequence");
    let data_base = oracle.data_base();

    let mut input = X86State::zeroed();
    input.gpr[RSP_INDEX] = oracle.stack_pointer();
    let mut stack = vec![0u8; STACK_HI - STACK_LO];
    for (slot, value) in [(X87_SRC_A, a), (X87_SRC_B, b)] {
        let at = (STACK_OFF as i32 + slot) as usize - STACK_LO;
        stack[at..at + 10].copy_from_slice(&value);
    }

    let (_, native_stack) = oracle.run(&input, &stack);
    let (_, emulated_stack, _) =
        remu::run(insn, &input, data_base, &stack, false).expect("remu64 runs the pinned sequence");
    let at = (STACK_OFF as i32 + X87_DST) as usize - STACK_LO;
    let read = |bytes: &[u8]| -> [u8; 10] { bytes[at..at + 10].try_into().expect("ten") };
    (read(&native_stack), read(&emulated_stack))
}

/// A quotient whose **only** information below the round bit is the division
/// remainder -- and which no amount of fuzzing will ever draw.
///
/// `f80::div` forms a 128-bit quotient and carries the remainder beside it as a
/// sticky flag. Sixty-three of those bits sit below the round bit at PC = 64, so
/// on almost every operand pair the flag is redundant: the tail is nonzero
/// anyway and the rounding is the same with it or without. Deleting
/// `residue != 0` from the call therefore survives **100,000 draws of every
/// roster in this file** -- that was measured, not assumed.
///
/// It is not redundant, and the witness has to be built rather than found. The
/// low 63 bits of the quotient are zero exactly when the second division step
/// lands on `2^63`, which needs `(A << 63) mod B == (B + 1) / 2` with `B` **odd**
/// -- a 2^-63 event for a drawn pair, and a solvable congruence for a chosen one.
/// `B` odd also means `B` cannot come from an `m64fp` load at all: a double's
/// significand has eleven zero bits at the bottom. So this needs 80-bit operands
/// as well as an 80-bit store, and neither existed before this change.
///
/// `1.EAAA…AB0 / 1.000…003`, both at exponent zero, gives a 64-bit significand
/// that is **even** with the round bit set -- so an implementation that lost the
/// remainder reads it as a tie, rounds to even, and lands one ulp low. The
/// hardware rounds up.
#[test]
fn a_quotient_whose_only_tail_is_the_remainder() {
    let operand = |significand: u64| {
        let mut bytes = [0u8; 10];
        bytes[..8].copy_from_slice(&significand.to_le_bytes());
        bytes[8..].copy_from_slice(&0x3FFFu16.to_le_bytes());
        bytes
    };
    let insn = seq(|a| {
        load_control_word(a, CW_DEFAULT_PRECISION)?;
        a.fld(tbyte_ptr(rsp + X87_SRC_B))?;
        a.fld(tbyte_ptr(rsp + X87_SRC_A))?;
        a.fdiv_2(st0, st1)?;
        a.fstp(tbyte_ptr(rsp + X87_DST))
    });
    let (hardware, remu) = both_engines_tbyte_pair(
        &insn,
        operand(0xEAAA_AAAA_AAAA_AAB0),
        operand(0x8000_0000_0000_0003),
    );

    assert_eq!(
        hardware,
        operand(0xEAAA_AAAA_AAAA_AAAB),
        "the host rounds this quotient up, on the strength of the remainder alone"
    );
    assert_eq!(remu, hardware, "and so must remu64");
    // The answer a lost sticky flag gives: the same significand one ulp lower,
    // because a round bit over an all-zero tail reads as a tie and the retained
    // significand is even.
    assert_ne!(
        remu,
        operand(0xEAAA_AAAA_AAAA_AAAA),
        "...AAAA is what round-to-even gives when the remainder is thrown away"
    );
}

/// `FLDPI`, `FLDL2E`, `FLDL2T`, `FLDLG2` and `FLDLN2` against the FPU's own ROM,
/// **at eighty bits**.
///
/// These are the five constants an `f64` stack could not hold and could not have
/// been checked on: stored as `m64fp` all five agree with `f64`'s nearest
/// double, so a roster at that width would have passed against a handful of
/// `std::f64::consts` values — which is exactly what the engine used to push.
/// Eleven significand bits separate the two, and this is where they show.
///
/// `FLD1` and `FLDZ` are here as well. They are exactly representable at any
/// width and cannot fail; they are the control that says the sequence itself is
/// sound when one of the other five does fail.
///
/// This native comparison exercises the nearest values. The standalone
/// `x87_rom_test` checks the four RC choices, independent of precision control.
#[test]
fn constants_match_the_rom() {
    for (name, encode) in [
        (
            "fld1",
            (|a: &mut CodeAssembler| a.fld1()) as fn(&mut CodeAssembler) -> _,
        ),
        ("fldz", |a: &mut CodeAssembler| a.fldz()),
        ("fldpi", |a: &mut CodeAssembler| a.fldpi()),
        ("fldl2e", |a: &mut CodeAssembler| a.fldl2e()),
        ("fldl2t", |a: &mut CodeAssembler| a.fldl2t()),
        ("fldlg2", |a: &mut CodeAssembler| a.fldlg2()),
        ("fldln2", |a: &mut CodeAssembler| a.fldln2()),
    ] {
        let insn = seq(|a| {
            encode(a)?;
            a.fstp(tbyte_ptr(rsp + X87_DST))
        });
        let (hardware, remu) = both_engines_tbyte(&insn);
        assert_eq!(
            remu, hardware,
            "{name} should store the hardware's own eighty bits, not an f64 widened"
        );
    }
}

/// The draw the 100,000-iteration run found, at the roster's own control word.
///
/// `-0x1.ffffffffffffep-1023 / 2.7516439910684216` — the largest-magnitude
/// subnormal over a value just over 2.75 — has an exact quotient whose 53-bit
/// rounding sits exactly on a halfway point of the subnormal grid it then has
/// to be stored onto. **Precision control narrows the significand and not the
/// exponent**, so at PC = 53 that quotient is an ordinary *normal* value in an
/// 80-bit register and `FSTP m64fp` rounds it a second time; the hardware lands
/// on `…8c`. The old engine rounded once, straight into an `f64`, and landed on
/// `…8b` — the correctly-rounded answer to a question the hardware was not
/// asking.
///
/// remu64 now rounds twice, because it now has the register to round in. This
/// test went red on that change and its new value is the evidence.
#[test]
fn subnormal_quotient_agrees_with_the_hardware() {
    let insn = seq(|a| {
        use_double_precision(a)?;
        a.fld(qword_ptr(rsp + X87_SRC_A))?;
        a.fdiv(qword_ptr(rsp + X87_SRC_B))?;
        a.fstp(qword_ptr(rsp + X87_DST))
    });
    let (hardware, remu) = both_engines(&insn, 0x800f_ffff_ffff_ffff, 0x4006_035d_ecbe_fd85);

    assert_eq!(
        hardware, 0x8005_d090_8d82_8e8c,
        "the host's PC=53 fdiv double-rounds this quotient onto the subnormal grid"
    );
    assert_eq!(
        remu, 0x8005_d090_8d82_8e8c,
        "and remu64 does the same, because it now has an 80-bit register to do \
         the first rounding in"
    );
    // The value the old engine gave, written down so the assertion above cannot
    // be satisfied by an engine that has quietly gone back to rounding once.
    assert_ne!(
        remu, 0x8005_d090_8d82_8e8b,
        "0x…8b is the singly-rounded answer an f64 stack gives"
    );
    assert!(
        (hardware & 0x7fff_ffff_ffff_ffff) < 0x0010_0000_0000_0000,
        "and the whole effect still lives below the smallest normal"
    );
}

/// The same instruction at the control word real programs actually use.
///
/// Nothing sets PC to 53 by itself: `FNINIT` and the power-up state both give
/// `0x037F`, a 64-bit significand, and Windows leaves it there. `2^31` divided
/// by the double immediately below `2^31` is a little over one; the hardware
/// rounds that at 64 bits, which lands on exactly `1.0`, and the store to
/// `m64fp` keeps it. The old engine rounded once at 53 bits and got the next
/// double up.
///
/// This was never an exotic corner and that was the point of the test. Over
/// 100,000 draws of this file's generator at `0x037F`, `FDIV` diverged on 2.18%
/// of them, `FSQRT` on 2.47%, `FDIVR` on 0.17% and `FMUL` on 0.001% — always by
/// one ulp, always in the *normal* range where no subnormal window applies or
/// could have helped. Those four numbers are zero now, and
/// [`arithmetic_at_the_default_control_word`] is the roster that keeps them
/// there; this test is the single draw a reader can check by eye.
#[test]
fn default_precision_control_agrees_with_the_hardware() {
    let insn = seq(|a| {
        a.fld(qword_ptr(rsp + X87_SRC_A))?;
        a.fdiv(qword_ptr(rsp + X87_SRC_B))?;
        a.fstp(qword_ptr(rsp + X87_DST))
    });
    // 2^31 / (2^31 - 2^-22).
    let (hardware, remu) = both_engines(&insn, 0x41e0_0000_0000_0000, 0x41df_ffff_ffff_ffff);

    assert_eq!(
        hardware, 0x3ff0_0000_0000_0000,
        "the host's default PC=64 fdiv rounds this quotient to exactly 1.0"
    );
    assert_eq!(
        remu, 0x3ff0_0000_0000_0000,
        "and so does remu64, which is the whole deliverable of the 80-bit stack"
    );
    // The value the old engine gave. An engine that rounded once at 53 bits
    // would land here, and this is what says so out loud.
    assert_ne!(
        remu, 0x3ff0_0000_0000_0001,
        "0x…01 is what a 53-bit register gives for this quotient"
    );
    assert!(
        (hardware & 0x7fff_ffff_ffff_ffff) > 0x0010_0000_0000_0000,
        "and it happens in the normal range, where no subnormal window applies"
    );
}

// ---------------------------------------------------------------------------
// The exact/algebraic unary and stack-control instructions. FABS/FCHS are
// bit-level and exact by construction; FSQRT and FRNDINT need the same
// double-precision control word the binary arithmetic above needs, for the
// same double-rounding reason. FSCALE is exact algebra over ST(0) and ST(1)
// and needs it too. FXCH is pure stack bookkeeping.
// ---------------------------------------------------------------------------

#[test]
fn unary_operations() {
    let cases = vec![
        Case::x87(
            "fabs",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fabs()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fchs",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fchs()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fsqrt",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fsqrt()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "frndint",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.frndint()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn fscale_and_fxch() {
    let cases = vec![
        // ST(0) = A, ST(1) = B: FSCALE multiplies A by 2^trunc(B).
        arith_case("fscale", |a| a.fscale()),
        // ST(0) = A, ST(1) = B going in; the store after the swap must come
        // back as B, not A, or the exchange did not happen.
        Case::x87(
            "fxch st(1)",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fxch(st0, st1)?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The transcendentals — F2XM1, FYL2X, FSIN, FCOS, FSINCOS, FPTAN, FPATAN.
//
// # What is compared, and on whose authority
//
// Not bit for bit, and not everything. The hardware computes these in the
// 80-bit extended format and rounds once; this engine's stack is an `f64` and
// there is no 80-bit intermediate here to round from, so the last bits of a
// finite result are two different numbers by construction. The split is the one
// [`Approx`] makes for `RCP*`/`RSQRT*` — pin what the architecture pins, and
// say plainly where it declines to — applied to the scratch page instead of to
// a vector register:
//
// * every result that is a **NaN, an infinity or a zero** is compared **bit for
//   bit, sign and payload included**. These are the rows of each instruction's
//   special-value table, they are exactly specified, and they are precisely
//   where a handler built on a host math library goes wrong. Every one of the
//   divergences this roster found on its first run was one of these;
// * a **finite non-zero** result is compared under [`TRANSCENDENTAL_BOUND`] for
//   the four functions where the hardware is a usable reference, and **not
//   compared at all** for the four where it is not. Which is which, and why, is
//   the next section.
//
// # Why the host is not a reference for FSIN, FCOS, FSINCOS and FPTAN's values
//
// x87's trigonometric argument reduction uses a 66-bit approximation to pi. The
// error it introduces into the reduced argument grows in proportion to the
// operand: around 2^62 it is a sizeable fraction of a radian, and the answer is
// wrong in its first digit — not because the silicon is faulty but because that
// is what the instruction was specified to do, and Intel documents the accuracy
// loss. Rust's `sin` reduces at full precision and does not lose it. The
// generator draws operands across the whole IEEE range, so a value comparison
// against the host here would be measuring the *host's* documented inaccuracy
// and calling remu64 wrong for not reproducing it. Measured on the first run:
// `FSIN(-2^31)` differs by 6.8e-13 relative, and it gets worse from there
// without bound.
//
// So these four are gated on their specified rows only, and `unpinned_slot`
// says so at each case. Their values keep the hand tests in
// `x87_transcendental_test.rs`, which check against the mathematically-correct
// answer — a real reference, unlike the host — on chosen arguments.
//
// `FYL2X`, `FYL2XP1`, `FPATAN` and `F2XM1` have no argument reduction and no
// such problem, so their values *are* compared, under the bound.
//
// # Staying inside the defined domain
//
// Two of these have one, and outside it the SDM says the result is *undefined*
// — so a case that fed an arbitrary draw to them would be comparing two
// implementations' arbitrary choices. Measured, they differ: `F2XM1(2^63)`
// leaves the operand untouched on this hardware, where the plain `exp2`
// overflows to infinity. Neither is wrong.
//
// Both cases therefore reduce their operand into the domain first, with an
// `FPREM` against a constant the two engines hold *identically* — which is why
// the divisor is built from `FLD1` and exact doublings rather than loaded with
// `FLDPI`: `1.0`, `4.0` and their quotient are the same number in `f64` and in
// the 80-bit format, where pi is not. `FPREM` itself is exact and separately
// gated (see `partial_remainders`), so the reduced argument is bit-identical in
// both engines and the transcendental is the only thing under test.
//
// * `F2XM1` is defined on [-1, +1]: reduced by `FPREM` against 1.0.
// * `FYL2XP1` is defined on [-(1 - sqrt(2)/2), sqrt(2) - 1], about ±0.29 to
//   ±0.41: reduced against 0.25, comfortably inside.
//
// `FYL2X` needs no reduction — its domain is the whole of [0, +inf) and a
// negative operand is a *defined* invalid operation, not an undefined result.
// `FPATAN` has no domain restriction at all.
//
// # The stack shape, and why every slot is stored
//
// Four of these move the stack, and moving it wrongly is the characteristic
// bug: the SDM's wording for `FYL2X` ("ST(1) := ST(1) * log2(ST(0)); pop") is
// easy to implement as a write to ST(0) followed by a pop, which loses the
// answer entirely. So each case stores every slot the instruction should have
// left behind, and `FSINCOS`/`FPTAN` push a sentinel `FLDZ` underneath first.
//
// That sentinel is load-bearing rather than tidy. On an out-of-range draw those
// two leave the stack *untouched*, so the sequence's second `FSTP` would pop a
// register that was never written — a stack underflow, whose masked result
// remu64 does not model and whose value therefore diverges for a reason that
// has nothing to do with the instruction under test. With the sentinel both
// paths pop two real registers. (Stack underflow stays on this file's
// "not covered" list, where it already was.)
// ---------------------------------------------------------------------------

type Trans = fn(&mut CodeAssembler) -> Result<(), IcedError>;

/// Reduce ST(0) by ST(1), driving `FPREM` to completion the way the SDM
/// prescribes — see `partial_remainders` for why a single `FPREM` is not
/// comparable across the two engines and this loop is.
fn reduce(a: &mut CodeAssembler) -> Result<(), IcedError> {
    let mut again = a.create_label();
    a.set_label(&mut again)?;
    a.fprem()?;
    a.fnstsw(ax)?;
    a.sahf()?;
    a.jp(again)
}

/// Push the exact constant 0.25, built out of `FLD1` and doublings so that both
/// engines hold bit-identical values throughout. See the section above on why
/// `FLDPI` would not do.
fn push_quarter(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fld1()?; // 1
    a.fld1()?; // 1, 1
    a.faddp(st1, st0)?; // 2
    a.fld(st0)?; // 2, 2
    a.faddp(st1, st0)?; // 4
    a.fld1()?; // 1, 4
    a.fdivrp(st1, st0) // ST(1) := ST(0)/ST(1) = 1/4, then pop
}

/// `fld A; <op>; fstp` — one operand in, one value out.
fn transcendental_1(name: &'static str, op: Trans) -> Case {
    Case::x87(
        name,
        64,
        seq(|a| {
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            op(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    )
}

/// `fld B; fld A; <op>; fstp` — ST(0) = A and ST(1) = B going in, one value out.
fn transcendental_2(name: &'static str, op: Trans) -> Case {
    Case::x87(
        name,
        64,
        seq(|a| {
            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            op(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    )
    .approximate_slot(X87_DST)
}

/// A transcendental that pushes, over a sentinel zero: two slots come back on
/// both the computed and the out-of-range path, and both are stored.
fn transcendental_pair(name: &'static str, op: Trans, exact_top: bool) -> Case {
    let case = Case::x87(
        name,
        64,
        seq(|a| {
            a.fldz()?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            op(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))?;
            a.fstp(qword_ptr(rsp + X87_DST2))
        }),
    )
    .unpinned_slot(X87_DST2);
    // FPTAN pushes the exact constant 1.0 — or, out of range, leaves the
    // operand — so its ST(0) is held to the byte. FSINCOS pushes a cosine.
    if exact_top {
        case
    } else {
        case.unpinned_slot(X87_DST)
    }
}

#[test]
fn transcendentals() {
    let cases = vec![
        // Reduced into [-1, +1] by FPREM against 1.0; the divisor is stored
        // afterwards too, where it must still be exactly 1.0.
        Case::x87(
            "f2xm1 (argument reduced into [-1, 1])",
            64,
            seq(|a| {
                a.fld1()?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                reduce(a)?;
                a.f2xm1()?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))?;
                a.xor(eax, eax)
            }),
        )
        .approximate_slot(X87_DST)
        .defined(CF | PF | ZF | SF | OF),
        transcendental_2("fyl2x", |a| a.fyl2x()),
        // Reduced into ±0.25 by FPREM, inside FYL2XP1's defined domain.
        Case::x87(
            "fyl2xp1 (argument reduced into ±0.25)",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_B))?; // the multiplier, ends as ST(1)
                push_quarter(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                reduce(a)?;
                a.fstp(st1)?; // drop the divisor, keep the remainder
                a.fyl2xp1()?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.xor(eax, eax)
            }),
        )
        .approximate_slot(X87_DST)
        .defined(CF | PF | ZF | SF | OF),
        transcendental_2("fpatan", |a| a.fpatan()),
        transcendental_1("fsin", |a| a.fsin()).unpinned_slot(X87_DST),
        transcendental_1("fcos", |a| a.fcos()).unpinned_slot(X87_DST),
        transcendental_pair("fsincos", |a| a.fsincos(), false),
        transcendental_pair("fptan", |a| a.fptan(), true),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FPREM / FPREM1 — the partial remainder, driven to completion.
//
// The exponent reduction per partial step is implementation-dependent. Both
// engines expose their intermediate remainder and set C2 while there is more
// work to do. Compare after the guest's FNSTSW / SAHF / JP loop finishes,
// not after an assumed number of steps. The public remainder test separately
// pauses at the first partial result and resumes from the saved guest IP.
//
// The second `FSTP` is not decoration: `FPREM` must leave ST(1) alone, and a
// handler that wrote the divisor instead of the dividend produces a plausible
// ST(0) on many draws.
//
// `XOR EAX, EAX` closes each sequence so both engines finish on identical
// flags whatever the loop did with them, and AF drops out of the comparison
// because XOR leaves it undefined. Without it the comparison would be reading
// `SAHF`'s image of a status word whose precision and underflow bits this
// engine does not model.
// ---------------------------------------------------------------------------

fn prem_case(name: &'static str, op: fn(&mut CodeAssembler) -> Result<(), IcedError>) -> Case {
    Case::x87(
        name,
        64,
        seq(|a| {
            let mut again = a.create_label();
            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.set_label(&mut again)?;
            op(a)?;
            a.fnstsw(ax)?;
            a.sahf()?;
            a.jp(again)?;
            a.fstp(qword_ptr(rsp + X87_DST))?;
            a.fstp(qword_ptr(rsp + X87_DST2))?;
            a.xor(eax, eax)
        }),
    )
    .defined(CF | PF | ZF | SF | OF)
}

#[test]
fn partial_remainders() {
    let cases = vec![
        prem_case("fprem (looped to completion)", |a| a.fprem()),
        prem_case("fprem1 (looped to completion)", |a| a.fprem1()),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FCMOVcc — the whole family, eight conditions.
//
// These read *EFLAGS*, not the FPU status word, which is the reason the family
// exists: `FCOMI` leaves its answer in CF/ZF/PF and an `FCMOVcc` acts on it
// with no `FNSTSW AX; SAHF` round trip. The oracle transfers RFLAGS as an
// input, so each draw hands both engines the same incoming condition and the
// sequence needs no comparison of its own to set one up.
//
// # Why each case ends in the matching Jcc
//
// Two reasons, and neither is decoration.
//
// The first is coverage. A conditional move whose condition happened to be
// false on every draw agrees with the hardware no matter what remu64 does with
// it — the same failure `branches.rs` exists to rule out. Appending the
// branch-witness tail makes these `Case::branch` cases, so `Harness::finish`
// refuses any of them that did not go both ways. The condition is *proved*
// exercised rather than assumed to be.
//
// The second is that it pins the two condition evaluations against each other.
// `FCMOVB` and `JB` are separate pieces of code in this engine reading the same
// flag, and the sequence stores the moved value *and* the branch witness, so a
// case where they disagree fails even though each alone might not.
//
// Both `FSTP` stores are kept: a wrong-direction move — writing `ST(i)` from
// `ST(0)` instead of the other way round — leaves the correct value in `ST(0)`
// and the wrong one underneath it, and only the second store can see that.
// ---------------------------------------------------------------------------

type Fcmov = fn(&mut CodeAssembler) -> Result<(), IcedError>;
type Jcc = fn(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>;

/// `fld B; fld A; fcmovcc st(0), st(1); fstp; fstp;` then the branch-witness
/// tail from `branches.rs`, under the *same* condition.
fn fcmov_case(name: &'static str, mov: Fcmov, jcc: Jcc) -> Case {
    Case::x87(
        name,
        64,
        seq(|a| {
            let mut taken = a.create_label();
            let mut end = a.create_label();

            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            mov(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))?;
            a.fstp(qword_ptr(rsp + X87_DST2))?;

            jcc(a, taken)?;
            a.mov(r15, BRANCH_NOT_TAKEN)?;
            a.jmp(end)?;
            a.set_label(&mut taken)?;
            a.mov(r15, BRANCH_TAKEN)?;
            a.set_label(&mut end)?;
            a.zero_bytes()
        }),
    )
    .branch()
}

#[test]
fn conditional_moves() {
    let cases = vec![
        fcmov_case(
            "fcmovb st(0), st(1)",
            |a| a.fcmovb(st0, st1),
            |a, l| a.jb(l),
        ),
        fcmov_case(
            "fcmove st(0), st(1)",
            |a| a.fcmove(st0, st1),
            |a, l| a.je(l),
        ),
        fcmov_case(
            "fcmovbe st(0), st(1)",
            |a| a.fcmovbe(st0, st1),
            |a, l| a.jbe(l),
        ),
        fcmov_case(
            "fcmovu st(0), st(1)",
            |a| a.fcmovu(st0, st1),
            |a, l| a.jp(l),
        ),
        fcmov_case(
            "fcmovnb st(0), st(1)",
            |a| a.fcmovnb(st0, st1),
            |a, l| a.jae(l),
        ),
        fcmov_case(
            "fcmovne st(0), st(1)",
            |a| a.fcmovne(st0, st1),
            |a, l| a.jne(l),
        ),
        fcmov_case(
            "fcmovnbe st(0), st(1)",
            |a| a.fcmovnbe(st0, st1),
            |a, l| a.ja(l),
        ),
        fcmov_case(
            "fcmovnu st(0), st(1)",
            |a| a.fcmovnu(st0, st1),
            |a, l| a.jnp(l),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The constants. Each is pushed and immediately stored, so this pins the
/// bit pattern `std::f64::consts` produces against the hardware's, not
/// anything about the stack.
#[test]
fn constant_loads() {
    let cases = vec![
        Case::x87(
            "fldpi",
            64,
            seq(|a| {
                a.fldpi()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fldl2e",
            64,
            seq(|a| {
                a.fldl2e()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fldl2t",
            64,
            seq(|a| {
                a.fldl2t()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fldlg2",
            64,
            seq(|a| {
                a.fldlg2()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        Case::x87(
            "fldln2",
            64,
            seq(|a| {
                a.fldln2()?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The compares. FCOM reports through the status word's C3/C2/C0, which only
// becomes visible to ordinary code through FNSTSW — so these sequences end in
// one, and the comparison is of AX. FCOMI reports in EFLAGS directly and needs
// no such round trip.
//
// The operands are IEEE-754 draws related by `gen_state`, so equality, the two
// one-ULP neighbours of it and NaN on either side all arrive by construction.
// That matters more here than anywhere else in this file: a compare on operands
// in general position answers "greater" or "less" every time and never reaches
// the equal or unordered encodings at all.
// ---------------------------------------------------------------------------

/// Load B then A, so ST(0) is A and ST(1) is B and the pair the generator
/// related is the pair being compared.
fn load_pair(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fld(qword_ptr(rsp + X87_SRC_B))?;
    a.fld(qword_ptr(rsp + X87_SRC_A))
}

#[test]
fn compares_through_the_status_word() {
    let cases = vec![
        Case::x87(
            "fcom st(1); fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fcom_2(st0, st1)?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fcom m64fp; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fcom(qword_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fcom m32fp; fnstsw ax",
            32,
            seq(|a| {
                a.fld(dword_ptr(rsp + X87_SRC_A))?;
                a.fcom(dword_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        // FCOMP pops once and FCOMPP twice, so the TOP field FNSTSW reports is
        // what separates the three forms from each other.
        Case::x87(
            "fcomp st(1); fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fcomp_2(st0, st1)?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fcompp; fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fcompp()?;
                a.fnstsw(ax)
            }),
        ),
        // FUCOM differs from FCOM only in which NaN is an invalid operation, so
        // the two run side by side: same condition codes, different IE.
        Case::x87(
            "fucom st(1); fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fucom(st0, st1)?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fucomp st(1); fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fucomp(st0, st1)?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fucompp; fnstsw ax",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fucompp()?;
                a.fnstsw(ax)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The forms that write EFLAGS. These are compared through the flag comparison
/// every case already runs, so what they pin includes the half that is easy to
/// miss: OF, SF and AF are *cleared*, not preserved.
#[test]
fn compares_through_the_flags() {
    let cases = vec![
        Case::x87(
            "fcomi st(1)",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fcomi(st0, st1)
            }),
        ),
        Case::x87(
            "fcomip st(1)",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fcomip(st0, st1)
            }),
        ),
        Case::x87(
            "fucomi st(1)",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fucomi(st0, st1)
            }),
        ),
        Case::x87(
            "fucomip st(1)",
            64,
            seq(|a| {
                load_pair(a)?;
                a.fucomip(st0, st1)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The status word. FNSTSW is the only way the TOP field and the condition-code
// bits become visible to ordinary code, and it is how every x87 comparison
// reaches a conditional branch — so this is the x87 analogue of `branches.rs`
// checking that a flag reaches its consumer.
// ---------------------------------------------------------------------------

#[test]
fn status_word_reports_the_stack_top() {
    let mut cases = Vec::new();
    // After n pushes TOP is (8 - n) mod 8, which appears in bits 11-13. Running
    // every depth from zero to seven walks TOP through all eight of its values,
    // including the wrap from 0 back to 7 at the first push.
    for pushes in 0..8u32 {
        cases.push(Case::x87(
            format!("fld m64fp x{pushes}; fnstsw ax"),
            64,
            seq(|a| {
                for _ in 0..pushes {
                    a.fld(qword_ptr(rsp + X87_SRC_A))?;
                }
                a.fnstsw(ax)
            }),
        ));
    }
    // And through memory, which is a different encoding of the same read.
    cases.push(Case::x87(
        "fld m64fp x3; fnstsw m2byte",
        64,
        seq(|a| {
            for _ in 0..3 {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
            }
            a.fnstsw(word_ptr(rsp + X87_DST))
        }),
    ));
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The control word, which decides how everything above rounds. FNSTCW must
/// report the live word rather than the reset value, and FLDCW must install
/// one.
///
/// The value loaded keeps all six exception masks set — an unmasked exception
/// inside the stub would raise #MF and take the process down — and leaves the
/// rounding-control field at round-to-nearest, which is the only mode remu64
/// models. What it does change is the infinity-control bit, which is
/// architecturally inert on anything since the 387 and therefore exactly the
/// bit that shows whether the word was *stored* rather than reconstructed.
#[test]
fn control_word_round_trip() {
    const SAFE_CW: i32 = 0x137F;
    let cases = vec![
        Case::x87(
            "fnstcw m2byte",
            64,
            seq(|a| a.fnstcw(word_ptr(rsp + X87_DST))),
        ),
        Case::x87(
            "fldcw m2byte; fnstcw m2byte",
            64,
            seq(|a| {
                a.mov(word_ptr(rsp + X87_DST), SAFE_CW)?;
                a.fldcw(word_ptr(rsp + X87_DST))?;
                a.fnstcw(word_ptr(rsp + X87_DST2))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FNSTENV, and the idiom that makes it matter.
//
// `fldz; fnstenv [esp-0Ch]; pop eax` is how a packed binary finds its own
// address without a CALL, and it works because FNSTENV reports the address of
// the last *non-control* x87 instruction — the FLDZ — rather than its own. The
// FPU instruction pointer that carries it is an absolute code address, so it is
// a different number in each engine; the sequence normalises it the way
// `transfers.rs` does, by subtracting the sequence's own load address.
// ---------------------------------------------------------------------------

/// Blank the parts of the environment image that cannot be compared across two
/// engines, leaving the parts that can. The same erase-then-compare shape
/// `transfers.rs` uses for a return-address slot; MOV writes no flags.
///
/// Two groups go:
///
/// - **The address fields** — FIP and its selector at 12..20, FDP and its
///   selector at 20..28 — which hold the engine's own code and data addresses
///   and differ by construction. FIP is not thereby untested: the second case
///   below reads it first and compares it normalised, which is the only part of
///   it that means anything across two address spaces.
/// - **The upper half of each of the three 16-bit state fields**, at 2..4, 6..8
///   and 10..12. The SDM calls those bits reserved. This host writes all ones
///   into them and remu64 writes zeros, and neither is more correct than the
///   other — holding an emulator to one CPU's choice of reserved-bit fill is
///   the fast-string argument from `main.rs` again. The *low* halves, which are
///   the control, status and tag words themselves, stay in the comparison and
///   are the point of the case.
fn erase_incomparable_env_fields(a: &mut CodeAssembler) -> Result<(), IcedError> {
    for offset in [12, 16, 20, 24] {
        a.mov(dword_ptr(rsp + X87_ENV + offset), 0i32)?;
    }
    for offset in [2, 6, 10] {
        a.mov(word_ptr(rsp + X87_ENV + offset), 0i32)?;
    }
    Ok(())
}

#[test]
fn store_environment_reports_the_state_and_the_instruction_pointer() {
    let cases = vec![
        // The control, status and tag words, which occupy the first 12 bytes of
        // the image at four-byte spacing. Three loads leave TOP at 5 and three
        // tags non-empty, so none of the three words is at its reset value.
        Case::x87(
            "fld m64fp x3; fnstenv m28byte",
            64,
            seq(|a| {
                for _ in 0..3 {
                    a.fld(qword_ptr(rsp + X87_SRC_A))?;
                }
                a.fnstenv(ptr(rsp + X87_ENV))?;
                erase_incomparable_env_fields(a)
            }),
        ),
        // The GetEIP idiom. R14 receives the reported FIP minus this sequence's
        // own load address, which is the same number in both engines and is
        // zero exactly when FNSTENV reported the address of the FLDZ rather
        // than its own.
        Case::x87(
            "fldz; fnstenv m28byte; getEIP",
            64,
            seq(|a| {
                let mut here = a.create_label();
                a.set_label(&mut here)?;
                a.fldz()?;
                a.fnstenv(ptr(rsp + X87_ENV))?;
                a.mov(r14d, dword_ptr(rsp + X87_ENV + 12))?;
                a.lea(r13, qword_ptr(here))?;
                a.sub(r14d, r13d)?;
                a.mov(r13, 0i64)?;
                erase_incomparable_env_fields(a)
            }),
        )
        // SUB is what makes R14 comparable, and it writes the flags; they are
        // its flags rather than anything x87 computed, so there is nothing to
        // compare.
        .defined(0)
        .reads_fip(),
        // Which instructions update FIP at all. The engine keeps a list
        // (`updates_fpu_instruction_pointer` in `engine.rs`) and every entry on
        // it is a claim about the hardware, so the two additions that came with
        // `FCMOVcc` and `FNOP` are checked rather than asserted — as is `WAIT`'s
        // *absence*, which is the same kind of claim in the other direction.
        //
        // The shape is the GetEIP idiom again, with a second x87 instruction
        // between the `FLDZ` and the `FNSTENV`. R14 comes out zero when FIP
        // still names the `FLDZ`, and non-zero when the middle instruction
        // claimed it — so each case pins which of the two the hardware chose,
        // whichever that is, and a wrong list entry moves the number.
        fip_case("fnop updates FIP", |a| a.fnop()),
        fip_case("fcmovnu updates FIP", |a| a.fcmovnu(st0, st0)),
        fip_case("fwait leaves FIP alone", |a| a.wait()),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `fldz; <op>; fnstenv`, reporting the FIP as an offset from the sequence's
/// own start so the two engines' different load addresses cancel. See the
/// GetEIP case above for the mechanism.
fn fip_case(name: &'static str, op: fn(&mut CodeAssembler) -> Result<(), IcedError>) -> Case {
    Case::x87(
        name,
        64,
        seq(|a| {
            let mut here = a.create_label();
            a.set_label(&mut here)?;
            a.fldz()?;
            op(a)?;
            a.fnstenv(ptr(rsp + X87_ENV))?;
            a.mov(r14d, dword_ptr(rsp + X87_ENV + 12))?;
            a.lea(r13, qword_ptr(here))?;
            a.sub(r14d, r13d)?;
            a.mov(r13, 0i64)?;
            erase_incomparable_env_fields(a)
        }),
    )
    .defined(0)
    .reads_fip()
}

// ---------------------------------------------------------------------------
// FISTTP — SSE3's truncating integer store, and the one instruction in this
// file whose defining property is invisible under the control word everything
// else here runs at.
//
// FISTTP truncates toward zero **whatever the rounding-control field says**.
// That is its entire reason for existing: SSE3 added it so `(int)x` in C would
// stop costing an FNSTCW / FLDCW / FISTP / FLDCW round trip. An implementation
// that reads RC like FIST does is therefore correct on every draw whose
// rounded and truncated answers coincide — which under round-to-nearest is
// most integers, most halves (2.5 rounds to even 2 and truncates to 2), every
// infinity and every NaN — so a roster run only at the default control word can
// agree with the hardware for the wrong reason.
//
// So these run the same three widths under **all four** RC settings. Where each
// setting gets its separating power, and how often:
//
// * **RC = up** separates on any positive magnitude below 1, because `ceil`
//   makes it 1 and truncation makes it 0. Every *positive denormal* is such a
//   value, and `float_lane` spends three of its eighteen arms on denormals, so
//   roughly one draw in twelve separates here. It also separates on `+2.5`
//   (3 against 2), which the generator draws by name.
// * **RC = down** is the mirror image, on negative magnitudes below 1 and on
//   `-2.5`, at the same rate.
// * **RC = nearest** separates only on a value with a nonzero fraction whose
//   nearest integer is not the truncated one — 1.7 to 2 against 1. Halves do
//   *not* qualify, because ties go to even and `2.5` rounds to the 2 it also
//   truncates to, and denormals do not either, because both answers are 0. So
//   this one needs the draw to land in the narrow band where a double has a
//   fractional part at all, and it is measurably rarer: with the truncation
//   replaced by a control-word read, the three RC = up and RC = down cases
//   died at iterations 1, 4 and 5, and the three RC = nearest ones survived
//   the whole default run. The pinned test below is what makes the nearest
//   case a certainty rather than a hope.
// * **RC = zero** is the setting under which the two instructions agree by
//   construction, which is exactly what makes it worth running: it is the
//   control. A handler that read RC still passes this one.
//
// `fisttp_ignores_the_rounding_control_field` pins six separations by name,
// with FISTP beside each answering differently, so none of this depends on a
// draw being re-found.
// ---------------------------------------------------------------------------

/// A control-word scratch slot of this section's own.
///
/// [`use_double_precision`] borrows [`X87_DST2`] for the same purpose, and
/// several cases below need a control word *and* two result slots at once, so
/// the two cannot share.
const X87_CW: i32 = X87_DST2 + 0x20;

/// The four control words that differ only in RC, bits 11:10. All six
/// exceptions stay masked and PC stays at the power-up `11b`, so nothing but
/// the rounding direction moves between them — which is what makes a
/// disagreement between two of them attributable.
const CW_NEAREST: i32 = 0x037F;
/// Round toward negative infinity. See [`CW_NEAREST`].
const CW_DOWN: i32 = 0x077F;
/// Round toward positive infinity. See [`CW_NEAREST`].
const CW_UP: i32 = 0x0B7F;
/// Round toward zero. See [`CW_NEAREST`].
const CW_TRUNCATE: i32 = 0x0F7F;

/// Emit the control-word load that puts the FPU in rounding mode `cw`.
fn use_rounding(a: &mut CodeAssembler, cw: i32) -> Result<(), IcedError> {
    a.mov(word_ptr(rsp + X87_CW), cw)?;
    a.fldcw(word_ptr(rsp + X87_CW))
}

#[test]
fn truncating_integer_stores() {
    let mut cases = Vec::new();
    for (mode, cw) in [
        ("rc=nearest", CW_NEAREST),
        ("rc=down", CW_DOWN),
        ("rc=up", CW_UP),
        ("rc=zero", CW_TRUNCATE),
    ] {
        cases.push(Case::x87(
            format!("fisttp m16int ({mode})"),
            64,
            seq(move |a| {
                use_rounding(a, cw)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fisttp(word_ptr(rsp + X87_DST))
            }),
        ));
        cases.push(Case::x87(
            format!("fisttp m32int ({mode})"),
            64,
            seq(move |a| {
                use_rounding(a, cw)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fisttp(dword_ptr(rsp + X87_DST))
            }),
        ));
        cases.push(Case::x87(
            format!("fisttp m64int ({mode})"),
            64,
            seq(move |a| {
                use_rounding(a, cw)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fisttp(qword_ptr(rsp + X87_DST))
            }),
        ));
    }
    // FISTTP always pops — there is no non-popping form — so two of them must
    // come back in the opposite order from the two loads. A handler that
    // forgot the pop stores the same operand twice, which the byte-for-byte
    // page comparison catches on any draw where the two differ.
    cases.push(Case::x87(
        "fld m64fp x2; fisttp m32int x2",
        64,
        seq(|a| {
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            a.fisttp(dword_ptr(rsp + X87_DST))?;
            a.fisttp(dword_ptr(rsp + X87_DST2))
        }),
    ));
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// FISTTP truncates under a *directed* rounding mode, pinned by name — with
/// FISTP beside it under the same control word, answering differently.
///
/// This is the check the roster above cannot make on its own, because a fuzz
/// result has to be re-found and a green run says nothing about which draws
/// carried it. Each row asserts three things: what the hardware stored, that
/// remu64 stored the same, and — the part that makes the row evidence rather
/// than decoration — that the rounding store's answer *differs*. A handler
/// that read the control word would produce the second number for the first
/// instruction.
///
/// The last two rows are the ones worth noticing: they run at the **default**
/// control word, where 1.7 still rounds to 2 and truncates to 1. So the
/// separation does not depend on a directed mode at all; the directed modes are
/// here because they are where the halves — 2.5, whose two answers coincide
/// under nearest — separate too.
#[test]
fn fisttp_ignores_the_rounding_control_field() {
    for (what, value, cw, truncated, rounded) in [
        ("2.5 under RC=up", 2.5f64, CW_UP, 2i32, 3i32),
        ("-2.5 under RC=down", -2.5, CW_DOWN, -2, -3),
        ("0.5 under RC=up", 0.5, CW_UP, 0, 1),
        ("-0.5 under RC=down", -0.5, CW_DOWN, 0, -1),
        ("1.7 under RC=nearest", 1.7, CW_NEAREST, 1, 2),
        ("-1.7 under RC=nearest", -1.7, CW_NEAREST, -1, -2),
    ] {
        assert_ne!(
            truncated, rounded,
            "{what}: the row cannot separate anything unless the two answers differ"
        );

        let truncating = seq(|a| {
            use_rounding(a, cw)?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fisttp(dword_ptr(rsp + X87_DST))
        });
        let (hardware, remu) = both_engines(&truncating, value.to_bits(), 0);
        assert_eq!(
            hardware, truncated as u32 as u64,
            "{what}: the host's FISTTP should truncate"
        );
        assert_eq!(remu, hardware, "{what}: remu64's FISTTP should agree");

        let rounding = seq(|a| {
            use_rounding(a, cw)?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fistp(dword_ptr(rsp + X87_DST))
        });
        let (hardware, remu) = both_engines(&rounding, value.to_bits(), 0);
        assert_eq!(
            hardware, rounded as u32 as u64,
            "{what}: the host's FISTP should follow RC, which is what FISTTP must not do"
        );
        assert_eq!(remu, hardware, "{what}: remu64's FISTP should agree");
    }
}

// ---------------------------------------------------------------------------
// The integer-operand arithmetic: FIADD, FIMUL, FISUB, FISUBR, FIDIV, FIDIVR,
// at both operand widths.
//
// The source is a signed word or doubleword from memory, converted exactly,
// and the destination is always ST(0) — there are no register forms. So what
// these add over the float arithmetic above is the conversion and the operand
// *order*: `FISUBR` computes `m - ST(0)` and `FISUB` computes `ST(0) - m`, and
// a roster that only ever saw equal operands could not tell them apart.
// Reversal is the classic x87 mistake and the reason the pair runs side by
// side here.
//
// They run at the same PC = 53 control word the float arithmetic uses, and it
// is now a *choice* rather than a necessity: both engines compute at whatever
// width the field names, so any of the three settings would be green. Keeping
// this one keeps the roster comparable with the section above it.
//
// The residual these used to inherit is gone with the rest of it. `fidiv m16int`
// used to diverge at iteration 5,916 — one ulp, below `2^-1022`, a subnormal
// quotient the hardware rounded twice and an `f64` engine rounded once — and
// that is exactly what the 80-bit register file removed. Byte for byte now, all
// twelve rows.
//
// The integer operand comes out of the low half of the generated
// floating-point draw at [`X87_SRC_B`], which is exactly the arbitrary bit
// pattern wanted here: an integer has no special classes to reach, so nothing
// is lost by not drawing it as one, and ST(0) stays a full IEEE draw so the
// NaN and infinity rules are still fed.
// ---------------------------------------------------------------------------

/// `fld A; <op> B; fstp` — ST(0) against the integer at [`X87_SRC_B`].
fn int_arith_case(
    name: &'static str,
    encode: impl Fn(&mut CodeAssembler) -> Result<(), IcedError> + 'static,
) -> Case {
    Case::x87(
        name,
        64,
        seq(move |a| {
            use_double_precision(a)?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            encode(a)?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    )
}

#[test]
fn integer_arithmetic() {
    let cases = vec![
        int_arith_case("fiadd m32int", |a| a.fiadd(dword_ptr(rsp + X87_SRC_B))),
        int_arith_case("fiadd m16int", |a| a.fiadd(word_ptr(rsp + X87_SRC_B))),
        int_arith_case("fimul m32int", |a| a.fimul(dword_ptr(rsp + X87_SRC_B))),
        int_arith_case("fimul m16int", |a| a.fimul(word_ptr(rsp + X87_SRC_B))),
        int_arith_case("fisub m32int", |a| a.fisub(dword_ptr(rsp + X87_SRC_B))),
        int_arith_case("fisub m16int", |a| a.fisub(word_ptr(rsp + X87_SRC_B))),
        int_arith_case("fisubr m32int", |a| a.fisubr(dword_ptr(rsp + X87_SRC_B))),
        int_arith_case("fisubr m16int", |a| a.fisubr(word_ptr(rsp + X87_SRC_B))),
        int_arith_case("fidiv m32int", |a| a.fidiv(dword_ptr(rsp + X87_SRC_B))),
        int_arith_case("fidiv m16int", |a| a.fidiv(word_ptr(rsp + X87_SRC_B))),
        int_arith_case("fidivr m32int", |a| a.fidivr(dword_ptr(rsp + X87_SRC_B))),
        int_arith_case("fidivr m16int", |a| a.fidivr(word_ptr(rsp + X87_SRC_B))),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FICOM / FICOMP, and the unary FTST and FXAM. All four report through the
// status word's condition codes, so all four end in FNSTSW AX and the
// comparison is of RAX — the same route `compares_through_the_status_word`
// takes.
//
// The **unordered** encoding — C3, C2 and C0 all set — is what these exist to
// reach, and no integer operand can produce it: it needs a NaN, and the only
// place a NaN can come from here is ST(0). The stack is loaded from
// [`X87_SRC_A`], which is a full IEEE draw, so quiet NaNs, signalling NaNs and
// both infinities all arrive; `Harness::finish` refuses a case whose draws
// never included a NaN, so this is checked rather than hoped for.
//
// FICOMP pops and FICOM does not, and the difference is visible in the very
// value being compared: FNSTSW reports TOP in bits 13:11, so the popping form
// answers with a different AX for identical condition codes.
// ---------------------------------------------------------------------------

#[test]
fn integer_compares() {
    let cases = vec![
        Case::x87(
            "ficom m32int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ficom(dword_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "ficom m16int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ficom(word_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "ficomp m32int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ficomp(dword_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "ficomp m16int; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ficomp(word_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        // FICOMP's pop, shown as a value rather than as a TOP field: the store
        // afterwards must find the *other* operand on the stack.
        Case::x87(
            "fld m64fp x2; ficomp m32int; fstp m64fp",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.ficomp(dword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn test_and_examine() {
    let cases = vec![
        // FTST compares against +0.0 and takes the same unordered case. -0.0
        // must compare *equal*, which the generator supplies by name.
        Case::x87(
            "ftst; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ftst()?;
                a.fnstsw(ax)
            }),
        ),
        // FXAM's seven-way classification. The draws reach NaN (both kinds),
        // both infinities, both zeroes and both denormal extremes, and C1
        // carries the sign of every one of them — including the zeroes, where
        // it is the only thing that distinguishes the two.
        Case::x87(
            "fxam; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fxam()?;
                a.fnstsw(ax)
            }),
        ),
        // The empty class, which nothing else in this file can reach: FFREE
        // retags ST(0) without disturbing the bits under it, so FXAM must
        // report `empty` *and* the sign the freed register still carries.
        Case::x87(
            "fld m64fp; ffree st(0); fxam; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ffree(st0)?;
                a.fxam()?;
                a.fnstsw(ax)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// FXTRACT: split ST(0) into its unbiased exponent and its significand, and
// push, so the significand ends on top.
//
// Both halves are exact — the exponent is an integer and the significand is
// the operand's own fraction field with a new exponent — so this is compared
// byte for byte at the *default* control word, with no precision-control help
// and no window. If either half ever needs one, something is wrong.
//
// Two rows a roster of ordinary values would miss: a zero, whose exponent is
// `-inf` rather than 0, and a negative infinity, which is the one input whose
// two results have opposite signs (exponent `+inf`, significand `-inf`). And
// one row that is not a special case at all but behaves like one — an `f64`
// **subnormal**, whose exponent is that of its *normalized* form (down to
// -1074) rather than the -1022 its stored exponent field encodes, because on
// the hardware's 80-bit stack it is an ordinary normal. `float_lane` draws the
// smallest and the largest subnormal by name, so an implementation that read
// the exponent field straight out of the `f64` fails on the first of them.
// ---------------------------------------------------------------------------

#[test]
fn extract_exponent_and_significand() {
    let cases = vec![Case::x87(
        "fxtract; fstp m64fp x2",
        64,
        seq(|a| {
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fxtract()?;
            // The significand is on top; the exponent is under it.
            a.fstp(qword_ptr(rsp + X87_DST))?;
            a.fstp(qword_ptr(rsp + X87_DST2))
        }),
    )];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The environment and state instructions: FLDENV, FNSAVE and FRSTOR, at both
// image sizes.
//
// # Why the two sizes are the whole difficulty
//
// The 28-byte image is the 32-bit protected-mode layout — each 16-bit state
// word in a 32-bit slot whose upper half is reserved, and a 32-bit instruction
// pointer at +12 — and the 14-byte image is the 16-bit one, the same three
// words packed with no padding and a 16-bit pointer at +6. Every field but the
// control word therefore lands somewhere different. An implementation that used
// one layout for both writes entirely plausible bytes in the wrong places, and
// a round trip through its own store and load agrees with itself perfectly, so
// the store has to be compared against the *hardware's* bytes rather than
// against its own reader. That is what these do: the images live in the scratch
// page, which the harness compares byte for byte.
//
// The operand-size prefix is what selects the narrow form, and `code_asm` in
// 64-bit mode always emits the wide one, so the narrow cases build their
// instruction from the `Code` directly — see [`sized`].
//
// # What has to be blanked, and what must not be
//
// The address fields hold each engine's own code addresses and differ by
// construction; so do the reserved halves of the 32-bit slots, which this host
// fills with ones and remu64 fills with zeros (the same argument
// `erase_incomparable_env_fields` already makes for `FNSTENV`). Everything
// else — the three state words, the FIP field when a case *planted* it as a
// constant, and all eighty bytes of register image — stays in the comparison.
// ---------------------------------------------------------------------------

/// The 108-byte `FNSAVE` image, and a second one for the round trip. Both sit
/// above [`X87_ENV`]'s 28 bytes.
const X87_SAVE: i32 = X87_ENV + 0x20;
/// See [`X87_SAVE`].
const X87_SAVE2: i32 = X87_SAVE + 0x70;
/// A second environment slot, for the cases that store an environment *and*
/// keep the one they loaded from.
const X87_ENV2: i32 = X87_SAVE2 + 0x70;
/// Where a packed-decimal case reads or writes its ten bytes.
const X87_BCD: i32 = X87_ENV2 + 0x20;
/// A second packed-decimal slot, for the round trip through the register.
const X87_BCD2: i32 = X87_BCD + 0x10;

/// Assemble one instruction named by its `Code` at `offset` from RSP.
///
/// `code_asm`'s `fldenv`/`fnsave`/`frstor` pick the image size from the
/// assembler's bitness, so in 64-bit mode they only ever emit the 28/108-byte
/// forms. The 14/94-byte forms are the same opcodes under a `66` prefix, and
/// this is how the encoder is asked for them by name.
fn sized(a: &mut CodeAssembler, code: Code, offset: i32) -> Result<(), IcedError> {
    a.add_instruction(Instruction::with1(
        code,
        MemoryOperand::with_base_displ(IcedRegister::RSP, offset as i64),
    )?)
}

/// Plant an environment image at `at`, writing every byte of it so nothing in
/// the comparison depends on the noise the page arrived with.
///
/// The field offsets are spelled out per size rather than shared with the
/// engine's table, because sharing them would let a layout mistake be
/// reproduced by the test that is supposed to catch it.
fn plant_environment(
    a: &mut CodeAssembler,
    at: i32,
    wide: bool,
    cw: i32,
    sw: i32,
    tw: i32,
    ip: i32,
) -> Result<(), IcedError> {
    if wide {
        a.mov(dword_ptr(rsp + at), cw)?;
        a.mov(dword_ptr(rsp + at + 4), sw)?;
        a.mov(dword_ptr(rsp + at + 8), tw)?;
        a.mov(dword_ptr(rsp + at + 12), ip)?;
        for offset in [16, 20, 24] {
            a.mov(dword_ptr(rsp + at + offset), 0i32)?;
        }
    } else {
        a.mov(word_ptr(rsp + at), cw)?;
        a.mov(word_ptr(rsp + at + 2), sw)?;
        a.mov(word_ptr(rsp + at + 4), tw)?;
        a.mov(word_ptr(rsp + at + 6), ip)?;
        a.mov(dword_ptr(rsp + at + 8), 0i32)?;
        a.mov(word_ptr(rsp + at + 12), 0i32)?;
    }
    Ok(())
}

/// Blank the fields of an environment image at `at` that two engines cannot
/// agree on, **keeping the instruction pointer**, which the cases below plant
/// as a constant and therefore can compare.
///
/// The 32-bit image's casualties are the reserved upper halves at +2, +6 and
/// +10 and the selector and data-pointer fields from +16; the 16-bit image's
/// are the selector and data-pointer fields from +8. It has no reserved halves
/// at all, which is one more way the two layouts are not the same layout.
fn erase_env_but_keep_fip(a: &mut CodeAssembler, at: i32, wide: bool) -> Result<(), IcedError> {
    if wide {
        for offset in [2, 6, 10] {
            a.mov(word_ptr(rsp + at + offset), 0i32)?;
        }
        for offset in [16, 20, 24] {
            a.mov(dword_ptr(rsp + at + offset), 0i32)?;
        }
    } else {
        a.mov(dword_ptr(rsp + at + 8), 0i32)?;
        a.mov(word_ptr(rsp + at + 12), 0i32)?;
    }
    Ok(())
}

/// Blank an environment image's address fields *and* its FIP — for the images
/// no case planted, whose FIP is each engine's own code address.
pub(crate) fn erase_env_and_fip(
    a: &mut CodeAssembler,
    at: i32,
    wide: bool,
) -> Result<(), IcedError> {
    erase_env_but_keep_fip(a, at, wide)?;
    if wide {
        a.mov(dword_ptr(rsp + at + 12), 0i32)
    } else {
        a.mov(word_ptr(rsp + at + 6), 0i32)
    }
}

/// A control word that survives this host's `FLDCW` unchanged, so a case may
/// compare the one it loaded. It is not the default, so a handler that ignored
/// the field would be caught.
///
/// Deliberately canonical: these cases isolate the environment layout.
pub(crate) const CW_LOADABLE: i32 = 0x0F7F;

/// A status word a case may plant: TOP in bits 11-13 and C3/C1 set, with the
/// exception-summary bit 7 and the busy bit 15 clear.
///
/// ES and B are derived on load rather than copied from the supplied image.
const fn planted_status(top: i32) -> i32 {
    0x4200 | (top << 11)
}

/// Push all eight registers, alternating the two generated operands, so an
/// `FNSAVE` image has no slot whose contents came from whatever the host's FPU
/// held before the stub ran.
///
/// `pub(crate)` because `xsave.rs` builds state component 0 the same way and
/// for the same reason: one filler, so the two rosters cannot drift into
/// filling the stack differently and blaming the difference on the
/// instruction under test.
pub(crate) fn fill_the_stack(a: &mut CodeAssembler) -> Result<(), IcedError> {
    for i in 0..8 {
        let src = if i % 2 == 0 { X87_SRC_A } else { X87_SRC_B };
        a.fld(qword_ptr(rsp + src))?;
    }
    Ok(())
}

#[test]
fn load_environment_leaves_the_stack_registers_alone() {
    let mut cases = Vec::new();
    for (name, wide, code, ip) in [
        ("m28byte", true, Code::Fldenv_m28byte, 0xDEAD_BEEFu32 as i32),
        ("m14byte", false, Code::Fldenv_m14byte, 0xBEEF),
    ] {
        cases.push(Case::x87(
            format!("fldenv {name}; fnstenv; fstp"),
            64,
            seq(move |a| {
                // Two live registers, at physical 7 and 6.
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                // An environment naming TOP 7 and marking physical 0-6
                // empty. Nothing in it describes a register value.
                plant_environment(a, X87_ENV, wide, CW_LOADABLE, planted_status(7), 0x3FFF, ip)?;
                sized(a, code, X87_ENV)?;
                // The environment, echoed straight back out: control,
                // status and instruction-pointer fields exactly as planted,
                // and the tag word re-derived from registers FLDENV must not
                // have touched.
                a.fnstenv(ptr(rsp + X87_ENV2))?;
                // And the proof that it did not touch them. ST(0) is now
                // physical 7, which still holds the *first* operand — a
                // value no field of the planted image mentions, so an
                // FLDENV that loaded registers from the image, or zeroed
                // them, or behaved like FRSTOR, writes something else here.
                a.fstp(qword_ptr(rsp + X87_DST))?;
                erase_env_but_keep_fip(a, X87_ENV2, true)
            }),
        ));
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn save_writes_the_whole_state_and_reinitialises() {
    let mut cases = Vec::new();
    for (name, wide, code) in [
        ("m108byte", true, Code::Fnsave_m108byte),
        ("m94byte", false, Code::Fnsave_m94byte),
    ] {
        cases.push(Case::x87(
            format!("fnsave {name}; fnstenv"),
            64,
            seq(move |a| {
                // All eight registers, because FNINIT does not clear them: on
                // the host the six a two-deep stack leaves alone hold whatever
                // the test process last put there, and FNSAVE writes those out
                // too. Filling every slot is what makes all eighty bytes
                // comparable rather than six-eighths of them.
                fill_the_stack(a)?;
                // A control word that is not the one the re-initialisation
                // installs, so the two are distinguishable afterwards.
                use_rounding(a, CW_UP)?;
                sized(a, code, X87_SAVE)?;
                // FNSAVE initialises the FPU exactly as FNINIT does, and this
                // is the half a test reading only the saved image cannot see.
                // The tag word here is 0xFFFF and the control word 0x037F if it
                // happened, and the 0x0000-or-0xAAAA and 0x0B7F the save
                // recorded if it did not.
                a.fnstenv(ptr(rsp + X87_ENV2))?;
                erase_env_and_fip(a, X87_SAVE, wide)?;
                erase_env_and_fip(a, X87_ENV2, true)
            }),
        ));
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn restore_reads_back_what_save_wrote() {
    let mut cases = Vec::new();
    for (name, wide, save, restore) in [
        (
            "m108byte",
            true,
            Code::Fnsave_m108byte,
            Code::Frstor_m108byte,
        ),
        ("m94byte", false, Code::Fnsave_m94byte, Code::Frstor_m94byte),
    ] {
        // The round trip. The second image has to match the first byte for
        // byte, and both have to match the hardware's — which is what stops the
        // pair from agreeing with each other about a layout they both got
        // wrong.
        cases.push(Case::x87(
            format!("fnsave {name}; frstor; fnsave"),
            64,
            seq(move |a| {
                fill_the_stack(a)?;
                use_rounding(a, CW_UP)?;
                sized(a, save, X87_SAVE)?;
                sized(a, restore, X87_SAVE)?;
                sized(a, save, X87_SAVE2)?;
                erase_env_and_fip(a, X87_SAVE, wide)?;
                erase_env_and_fip(a, X87_SAVE2, wide)
            }),
        ));

        // And a hand-built environment over that image, which pins the field
        // offsets FRSTOR reads from independently of the ones FNSAVE writes to.
        // TOP is planted as 3, so ST(0) is physical 3 and the value that comes
        // out is the image's *slot 0* — at `len + 0`, which is 28 in one layout
        // and 14 in the other.
        cases.push(Case::x87(
            format!("frstor {name} with a planted environment"),
            64,
            seq(move |a| {
                fill_the_stack(a)?;
                sized(a, save, X87_SAVE)?;
                plant_environment(
                    a,
                    X87_SAVE,
                    wide,
                    CW_LOADABLE,
                    planted_status(3),
                    0x0000,
                    0x4321,
                )?;
                sized(a, restore, X87_SAVE)?;
                a.fnstenv(ptr(rsp + X87_ENV2))?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))?;
                erase_env_but_keep_fip(a, X87_ENV2, true)
            }),
        ));
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// Packed BCD: FBSTP and FBLD.
//
// Eighteen decimal digits, two per byte, least significant byte first, and a
// whole byte of sign above them. Four things separate a correct implementation
// from a plausible one, and a roster of ordinary positive values meets none of
// them:
//
// * **The sign is its own byte, so negative zero exists.** `-0.4` stores the
//   same nine digit bytes as `+0.4` and a different tenth.
// * **The value is rounded to an integer by the control word's RC field**, not
//   truncated. Under round-down `-2.5` stores 3 and under round-to-nearest it
//   stores 2.
// * **A value that does not fit eighteen digits stores the *indefinite*** —
//   `00 00 00 00 00 00 00 C0 FF FF`, read low byte first — and raises IE. It
//   does not saturate to eighteen nines and it does not wrap. The boundary is
//   exact and it is narrow: `999,999,999,999,999,872` is the largest integral
//   `f64` below `1e18` and stores as eighteen digits; the next `f64` up *is*
//   `1e18` and takes the indefinite.
// * **FBLD does not validate its digits.** `FBSTP` cannot write a nibble above
//   9, but `FBLD` will read one, and the hardware simply sums
//   `nibble[i] * 10^i` — a low byte of `0xFF` loads 165. The cases below feed
//   it raw generated bytes, so nibbles above 9 arrive constantly.
//
// The generated float operands cover the first three without help: the
// edge-biased draws reach both zeros, the halves, the denormals (which round to
// a zero whose sign is the operand's), the huge values, the infinities and the
// NaNs. The pinned cases below name the four separations anyway, so none of them
// depends on a draw being re-found.
//
// # What FBLD used to have to be held short of
//
// Eighteen digits reach 1.67e18, which the hardware's 64-bit significand holds
// exactly and an `f64`'s 53 bits do not. So `fbld; fbstp` — a round trip that
// never leaves the register — was exact on the host and lossy here for any value
// above 2^53, and the round-trip cases masked their source down to fourteen
// digits to stay inside what an `f64` could carry.
//
// **The mask is gone.** The register holds every eighteen-digit value exactly,
// so the round trip runs at full width against arbitrary drawn nibbles. That is
// four digits of input this suite was not previously allowed to feed, and it is
// the second thing the 80-bit register file bought here after `FLD m80fp`.
// ---------------------------------------------------------------------------

/// Plant an `f64` bit pattern at `at` and load it, for the pinned cases whose
/// whole point is a specific value rather than a drawn one.
fn plant_and_load(a: &mut CodeAssembler, at: i32, bits: u64) -> Result<(), IcedError> {
    a.mov(dword_ptr(rsp + at), bits as u32 as i32)?;
    a.mov(dword_ptr(rsp + at + 4), (bits >> 32) as u32 as i32)?;
    a.fld(qword_ptr(rsp + at))
}

/// `fld <bits>; fbstp` — one named value, stored as packed decimal.
fn bcd_store_case(name: &'static str, bits: u64) -> Case {
    Case::x87(
        name,
        64,
        seq(move |a| {
            plant_and_load(a, X87_DST2, bits)?;
            a.fbstp(tbyte_ptr(rsp + X87_BCD))
        }),
    )
}

#[test]
fn packed_decimal_stores() {
    let mut cases = vec![
        // The drawn operands, which is where the infinities, the NaNs, the
        // values past 1e18 and both signed zeros come from.
        Case::x87(
            "fld m64fp; fbstp m80bcd",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fbstp(tbyte_ptr(rsp + X87_BCD))
            }),
        ),
        // Integer sources, so the digit packing is exercised over the whole
        // 32-bit range rather than only over the magnitudes an IEEE draw
        // happens to land on.
        Case::x87(
            "fild m32int; fbstp m80bcd",
            64,
            seq(|a| {
                a.fild(dword_ptr(rsp + X87_SRC_A))?;
                a.fbstp(tbyte_ptr(rsp + X87_BCD))
            }),
        )
        .integer_sources(),
        // Two stores, which is the only thing that proves the pop: the second
        // has to find the *other* operand on top.
        Case::x87(
            "fld m64fp x2; fbstp m80bcd x2",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fbstp(tbyte_ptr(rsp + X87_BCD))?;
                a.fbstp(tbyte_ptr(rsp + X87_BCD2))
            }),
        ),
        // The four separations, by name, so none of them waits on a draw.
        //
        // A negative value: same nine digit bytes as its positive twin, sign
        // byte 0x80 instead of 0x00.
        bcd_store_case("fbstp -12345", 0xc0c8_1c80_0000_0000),
        // Negative zero, which only a sign *byte* can represent — every digit
        // byte is zero and the tenth is not.
        bcd_store_case("fbstp -0.0", 0x8000_0000_0000_0000),
        bcd_store_case("fbstp +0.0", 0x0000_0000_0000_0000),
        // A full eighteen digits: 123,456,789,012,345,680, whose top digit byte
        // is 0x12, so every one of the nine digit bytes carries a nonzero digit
        // and an implementation that stopped short writes a zero where the
        // hardware writes a digit.
        bcd_store_case("fbstp 18 digits", 0x437b_69b4_ba63_0f35),
        bcd_store_case("fbstp -18 digits", 0xc37b_69b4_ba63_0f35),
        // The boundary, both sides. The first is the largest integral f64 below
        // 1e18 and stores eighteen digits; the second is the next f64 up and
        // takes the indefinite with IE. A `<=` test against
        // `999_999_999_999_999_999f64` — which rounds to exactly 1e18 — passes
        // the first and wrongly passes the second too.
        bcd_store_case("fbstp 999999999999999872", 0x43ab_c16d_674e_c7ff),
        bcd_store_case("fbstp 1e18 overflows", 0x43ab_c16d_674e_c800),
        bcd_store_case("fbstp -1e18 overflows", 0xc3ab_c16d_674e_c800),
        bcd_store_case("fbstp +inf overflows", 0x7ff0_0000_0000_0000),
        bcd_store_case("fbstp qnan overflows", 0x7ff8_0000_0000_0000),
        // Both are data instructions rather than control ones, so both move
        // FIP — the claim `updates_fpu_instruction_pointer` in `engine.rs`
        // makes about them, held the way the `FNOP` and `WAIT` entries are.
        fip_case("fbstp updates FIP", |a| a.fbstp(tbyte_ptr(rsp + X87_BCD))),
        fip_case("fbld updates FIP", |a| a.fbld(tbyte_ptr(rsp + X87_SRC_A))),
    ];

    // And the rounding, which is the third trap: FBSTP rounds by RC, so a
    // handler that truncated agrees with the hardware on every integer and on
    // every tie that rounds to even, and disagrees on -2.5 under round-down and
    // on 0.5 under round-up.
    for (mode, cw) in [
        ("rc=nearest", CW_NEAREST),
        ("rc=down", CW_DOWN),
        ("rc=up", CW_UP),
        ("rc=zero", CW_TRUNCATE),
    ] {
        cases.push(Case::x87(
            format!("fld m64fp; fbstp m80bcd {mode}"),
            64,
            seq(move |a| {
                use_rounding(a, cw)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fbstp(tbyte_ptr(rsp + X87_BCD))
            }),
        ));
        for (name, bits) in [
            ("+2.5", 0x4004_0000_0000_0000u64),
            ("-2.5", 0xc004_0000_0000_0000),
            ("+0.5", 0x3fe0_0000_0000_0000),
            ("-0.5", 0xbfe0_0000_0000_0000),
            ("+1.7", 0x3ffb_3333_3333_3333),
            ("-1.7", 0xbffb_3333_3333_3333),
        ] {
            cases.push(Case::x87(
                format!("fbstp {name} {mode}"),
                64,
                seq(move |a| {
                    use_rounding(a, cw)?;
                    plant_and_load(a, X87_DST2, bits)?;
                    a.fbstp(tbyte_ptr(rsp + X87_BCD))
                }),
            ));
        }
    }

    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// Zero the two highest digit bytes of the packed decimal at `at`, leaving
/// fourteen digits — at most 1.67e14.
///
/// **Kept, and no longer needed for its original reason.** It existed because an
/// `f64` register could not hold eighteen digits, so a full-width `fbld; fbstp`
/// round trip was lossy on this engine and exact on the host; the register holds
/// them all now and the round-trip cases run unmasked. What it still buys is a
/// second shape of input beside the arbitrary one — a value whose top four digit
/// nibbles are known to be zero — which is worth one case rather than none.
fn mask_to_fourteen_digits(a: &mut CodeAssembler, at: i32) -> Result<(), IcedError> {
    a.mov(word_ptr(rsp + at + 7), 0i32)
}

#[test]
fn packed_decimal_loads() {
    let cases = vec![
        // The full eighteen digits, taken straight out of the drawn bytes —
        // nibbles above 9 included, which is the case an implementation that
        // "decoded BCD properly" gets wrong. The result leaves through an
        // m64fp store, where the host rounds its exact 80-bit integer to a
        // double once and this engine rounds its exact `u64` to a double once,
        // so the two agree on the whole range.
        Case::x87(
            "fbld m80bcd; fstp m64fp",
            64,
            seq(|a| {
                a.fbld(tbyte_ptr(rsp + X87_SRC_A))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        // The round trip back out to packed decimal, which is what proves the
        // *renormalisation*: a source nibble of 0xF has to come back as the two
        // digits 1 and 5. **All eighteen digits**, arbitrary nibbles, no mask —
        // the register holds every value the format can express, so the round
        // trip is exact on both engines and the comparison is the bytes.
        Case::x87(
            "fbld m80bcd; fbstp m80bcd",
            64,
            seq(|a| {
                a.fbld(tbyte_ptr(rsp + X87_SRC_A))?;
                a.fbstp(tbyte_ptr(rsp + X87_BCD))
            }),
        ),
        // And the same round trip over a source whose top four digits are zero,
        // which is a different population rather than a weaker one: it is where
        // the renormalisation carry has room to run all the way up.
        Case::x87(
            "fbld m80bcd; fbstp m80bcd (fourteen digits)",
            64,
            seq(|a| {
                mask_to_fourteen_digits(a, X87_SRC_A)?;
                a.fbld(tbyte_ptr(rsp + X87_SRC_A))?;
                a.fbstp(tbyte_ptr(rsp + X87_BCD))
            }),
        ),
        // Two loads and two stores: FBLD pushes, so the second store has to
        // find the first operand underneath.
        Case::x87(
            "fbld m80bcd x2; fstp m64fp x2",
            64,
            seq(|a| {
                a.fbld(tbyte_ptr(rsp + X87_SRC_A))?;
                a.fbld(tbyte_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))
            }),
        ),
        // Negative zero, from the other direction: all-zero digits with the
        // sign bit set is `-0.0`, and an implementation that computed
        // `magnitude * sign` or negated only nonzero values loses it.
        Case::x87(
            "fbld -0; fstp m64fp",
            64,
            seq(|a| {
                a.mov(dword_ptr(rsp + X87_BCD), 0i32)?;
                a.mov(dword_ptr(rsp + X87_BCD + 4), 0i32)?;
                a.mov(word_ptr(rsp + X87_BCD + 8), 0x8000u32 as i32)?;
                a.fbld(tbyte_ptr(rsp + X87_BCD))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
        // Only bit 7 of the sign byte is consulted: 0x7F is positive and 0xFF
        // is negative, and both come back through FBSTP as 0x00 or 0x80.
        Case::x87(
            "fbld sign byte 0x7F; fbstp",
            64,
            seq(|a| {
                a.mov(dword_ptr(rsp + X87_BCD), 0x0000_0042i32)?;
                a.mov(dword_ptr(rsp + X87_BCD + 4), 0i32)?;
                a.mov(word_ptr(rsp + X87_BCD + 8), 0x7F00u32 as i32)?;
                a.fbld(tbyte_ptr(rsp + X87_BCD))?;
                a.fbstp(tbyte_ptr(rsp + X87_BCD2))
            }),
        ),
        Case::x87(
            "fbld sign byte 0xFF; fbstp",
            64,
            seq(|a| {
                a.mov(dword_ptr(rsp + X87_BCD), 0x0000_0042i32)?;
                a.mov(dword_ptr(rsp + X87_BCD + 4), 0i32)?;
                a.mov(word_ptr(rsp + X87_BCD + 8), 0xFF00u32 as i32)?;
                a.fbld(tbyte_ptr(rsp + X87_BCD))?;
                a.fbstp(tbyte_ptr(rsp + X87_BCD2))
            }),
        ),
        // Nibbles above 9, by name rather than by draw: 0xFF in the low byte is
        // 165, and 0x0A is 10.
        Case::x87(
            "fbld 0xFF digits; fbstp",
            64,
            seq(|a| {
                a.mov(dword_ptr(rsp + X87_BCD), 0x0000_00FFi32)?;
                a.mov(dword_ptr(rsp + X87_BCD + 4), 0i32)?;
                a.mov(word_ptr(rsp + X87_BCD + 8), 0i32)?;
                a.fbld(tbyte_ptr(rsp + X87_BCD))?;
                a.fbstp(tbyte_ptr(rsp + X87_BCD2))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The 287-era leftovers, which were a decision before they were an
// implementation.
//
// `FNENI` (DB E0), `FNDISI` (DB E1) and `FNSETPM` (DB E4) were the 287's
// interrupt-enable, interrupt-disable and set-protected-mode instructions.
// Every processor since the 387 is documented as executing them as no-ops, and
// the question this file has to answer is not what the documentation says but
// what *this* host does — so each of them runs here inside a sequence that
// exposes the entire architectural state afterwards: the control, status and
// tag words through `FNSTENV`, both live register values through `FSTP`, and
// the FPU instruction pointer through the same GetEIP shape the `FNSTENV`
// section uses.
//
// They passed, which is what makes "no-op" an implementation rather than a
// guess. Two details of that are worth naming because they are the ones a guess
// would get wrong:
//
// * `FNDISI` on a 287 *sets* control-word bit 7 and `FNENI` clears it. On this
//   host neither moves the control word — and bit 7 is not implemented at all
//   there: `FLDCW` of `0x03FF` reports `0x037F` back.
// * None of the three updates FIP. That puts them in the SDM's control subset
//   with `FNSTENV` and `FLDCW` rather than with `FNOP`, and
//   `updates_fpu_instruction_pointer` in `engine.rs` says so — a claim the
//   `fip_case`s below hold in the same way the `FNOP` and `WAIT` ones do.
//
// `FNSETPM` is reachable: it is not privileged, and running it in long mode
// does nothing at all. So none of the five is refused; all five are implemented
// and gated here.
//
// `FFREEP` (DF C0+i) and `FSTPNCE` (DD D8+i) are undocumented aliases that do
// something rather than nothing, and the sequences pin what: `FFREEP` frees
// `ST(i)` and *then* pops — measured, a three-deep stack at TOP 5 comes out at
// TOP 6 with both physical 5 and physical 6 tagged empty and their values
// untouched — and `FSTPNCE` stores `ST(0)` into `ST(i)` and pops, which is
// `FSTP ST(i)`. Despite its historical name, FSTPNCE on our AMD PE32 host checks for
// pending invalid before storing (see the fixed numeric SEH witness).
// ---------------------------------------------------------------------------

/// `fld A; fld B; fldcw <not the default>; <op>; fnstenv; fstp; fstp` — the
/// whole visible state after one instruction that should not have changed any
/// of it.
fn untouched_state_case(
    name: &'static str,
    op: fn(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    Case::x87(
        name,
        64,
        seq(move |a| {
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fld(qword_ptr(rsp + X87_SRC_B))?;
            use_rounding(a, CW_UP)?;
            op(a)?;
            a.fnstenv(ptr(rsp + X87_ENV))?;
            a.fstp(qword_ptr(rsp + X87_DST))?;
            a.fstp(qword_ptr(rsp + X87_DST2))?;
            erase_env_and_fip(a, X87_ENV, true)
        }),
    )
}

#[test]
fn obsolete_287_control_instructions() {
    let cases = vec![
        untouched_state_case("fneni", |a| a.fneni()),
        untouched_state_case("fndisi", |a| a.fndisi()),
        untouched_state_case("fnsetpm", |a| a.fnsetpm()),
        // And the other half of the claim: none of them moves FIP, which is
        // what keeps them off `updates_fpu_instruction_pointer`.
        fip_case("fneni leaves FIP alone", |a| a.fneni()),
        fip_case("fndisi leaves FIP alone", |a| a.fndisi()),
        fip_case("fnsetpm leaves FIP alone", |a| a.fnsetpm()),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

#[test]
fn undocumented_free_and_store_aliases() {
    let cases = vec![
        // FFREEP. ST(0) after the pop must be a register the free did not
        // empty, or the FSTP below would read an empty one — a stack underflow
        // this engine deliberately does not model.
        Case::x87(
            "ffreep st(0)",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.ffreep(st0)?;
                a.fnstenv(ptr(rsp + X87_ENV))?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                erase_env_and_fip(a, X87_ENV, true)
            }),
        ),
        // ST(2) with three live registers: the free lands on physical 7 and the
        // pop on physical 5, two tags away from each other, so an
        // implementation that freed the wrong one or popped without freeing
        // moves the tag word.
        Case::x87(
            "ffreep st(2)",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.ffreep(st2)?;
                a.fnstenv(ptr(rsp + X87_ENV))?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                erase_env_and_fip(a, X87_ENV, true)
            }),
        ),
        // FSTPNCE. ST(2) receives ST(0), and the second store below reads it
        // back, so the write is checked as well as the pop.
        Case::x87(
            "fstpnce st(2)",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fstpnce(st2)?;
                a.fnstenv(ptr(rsp + X87_ENV))?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                a.fstp(qword_ptr(rsp + X87_DST2))?;
                erase_env_and_fip(a, X87_ENV, true)
            }),
        ),
        Case::x87(
            "fstpnce st(0)",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fld(qword_ptr(rsp + X87_SRC_B))?;
                a.fstpnce(st0)?;
                a.fnstenv(ptr(rsp + X87_ENV))?;
                a.fstp(qword_ptr(rsp + X87_DST))?;
                erase_env_and_fip(a, X87_ENV, true)
            }),
        ),
        // Both are data instructions, so both move FIP — the opposite claim
        // from the three above, and made the same way.
        fip_case("ffreep updates FIP", |a| a.ffreep(st1)),
        fip_case("fstpnce updates FIP", |a| a.fstpnce(st0)),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// The last thirty. What the final CODE64 gap wave found still open in this
// file, and closed here rather than in `final_forms.rs`, because every one of
// them is an argument about x87 state and this is the file that carries those
// arguments.
//
// Six memory-arithmetic rows at the width their sibling did not use; the four
// `DC C0`/`C8`/`F0`/`F8` forms that write ST(i) instead of ST(0); seven
// undocumented aliases; the two `FCOMP` memory widths; `FST m32fp`; `FILD
// m64int`; the 16-bit `FNSTENV` image; `FDECSTP`, `FINCSTP`, `FNCLEX` and
// `FNINIT`; and `FXSAVE`/`FXRSTOR` at both widths.
//
// Four of those were on this file's "Not covered, and why" list, and this is
// where each stopped being true -- see the entries, which have been corrected
// rather than left standing.
// ---------------------------------------------------------------------------

/// Where an `FXSAVE` image goes: 512 bytes, sixteen-byte aligned, clear of
/// every other slot this file uses and clear of the stack pointer above it.
const X87_FX: i32 = -0x500;

/// A second one, for the save-restore-save round trip.
const X87_FX2: i32 = X87_FX + 0x200;

/// The memory-operand arithmetic at the width its sibling did not use.
///
/// `arithmetic_against_memory` above runs `FADD`, `FSUB`, `FSUBR`, `FDIV` and
/// `FDIVR` against an `m64fp` and `FMUL` against an `m32fp`; these are the
/// other six halves of that pair. They are not the same instruction twice: the
/// `m32fp` forms are opcode `D8` and the `m64fp` forms `DC`, they convert a
/// different memory format on the way in, and a handler that read four bytes
/// where it should read eight would pass every case above.
///
/// The precision-control preamble is the same one the rest of this section
/// uses. It is no longer load-bearing — both engines compute at whatever width
/// the PC field names — and it is kept so these rows stay comparable with the
/// `m64fp` ones they exist to be contrasted against.
#[test]
fn arithmetic_against_memory_at_the_other_width() {
    let cases = vec![
        narrow_memory_arith("fadd m32fp", |a| a.fadd(dword_ptr(rsp + X87_SRC_B))),
        narrow_memory_arith("fsub m32fp", |a| a.fsub(dword_ptr(rsp + X87_SRC_B))),
        narrow_memory_arith("fsubr m32fp", |a| a.fsubr(dword_ptr(rsp + X87_SRC_B))),
        narrow_memory_arith("fdiv m32fp", |a| a.fdiv(dword_ptr(rsp + X87_SRC_B))),
        narrow_memory_arith("fdivr m32fp", |a| a.fdivr(dword_ptr(rsp + X87_SRC_B))),
        Case::x87(
            "fmul m64fp",
            64,
            seq(|a| {
                use_double_precision(a)?;
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fmul(qword_ptr(rsp + X87_SRC_B))?;
                a.fstp(qword_ptr(rsp + X87_DST))
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `fld m32fp; <op> m32fp; fstp m32fp` -- the shape every `m32fp` row above
/// shares, with the operand and result both single precision.
fn narrow_memory_arith(
    name: &str,
    encode: impl Fn(&mut CodeAssembler) -> Result<(), IcedError> + 'static,
) -> Case {
    Case::x87(
        name.to_string(),
        32,
        seq(move |a| {
            use_double_precision(a)?;
            a.fld(dword_ptr(rsp + X87_SRC_A))?;
            encode(a)?;
            a.fstp(dword_ptr(rsp + X87_DST))
        }),
    )
}

/// The `DC C0+i` family: the forms whose **destination is ST(i)** rather than
/// ST(0).
///
/// `FADD ST(1), ST(0)` and `FADD ST(0), ST(1)` are different encodings and
/// different instructions -- the first writes the register the second reads --
/// and for `FDIV` and `FDIVR` they are not even the same arithmetic, because
/// swapping the destination swaps the operand order too. `FSUB`/`FSUBR` in this
/// direction are already covered above; these are the other four.
///
/// The shape is `arith_case`'s, with the extra `fstp st(0)` that pops the
/// now-stale ST(0) so the result in ST(1) becomes ST(0) and reaches the store.
///
/// **`DC F0` is `FDIVR ST(i), ST(0)` and `DC F8` is `FDIV ST(i), ST(0)`** --
/// the reversed pair, which is the corner of this family most likely to be
/// wrong and the reason both are here rather than one standing for both.
#[test]
fn arithmetic_into_a_register_other_than_st0() {
    let cases = vec![
        arith_case("fadd st(1), st(0)", |a| {
            a.fadd_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("fmul st(1), st(0)", |a| {
            a.fmul_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("fdiv st(1), st(0)", |a| {
            a.fdiv_2(st1, st0)?;
            a.fstp(st0)
        }),
        arith_case("fdivr st(1), st(0)", |a| {
            a.fdivr_2(st1, st0)?;
            a.fstp(st0)
        }),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The seven undocumented aliases: a second (and third) encoding of `FCOM`,
/// `FCOMP`, `FSTP` and `FXCH`.
///
/// They are real encodings that real obfuscators emit precisely because a naive
/// disassembler does not know them, and every one of them is a `Code` variant
/// of its own that remu64 dispatches. `code_asm` will never emit any of them --
/// asked for `FXCH ST(1)` it produces `D9 C9` -- so each is assembled as raw
/// bytes, and the census's decode of the blob is what says which encoding ran.
///
/// The `i` in each is 1 rather than 0, so the operand field is not the default
/// and an implementation that ignored it addresses the wrong register.
#[test]
fn the_undocumented_compare_store_and_exchange_aliases() {
    let cases = vec![
        // The compare aliases, read through the status word exactly as
        // `compares_through_the_status_word` reads the documented ones.
        alias_compare("fcom st(0), st(1) (DC D1)", &[0xDC, 0xD1]),
        alias_compare("fcomp st(0), st(1) (DC D9)", &[0xDC, 0xD9]),
        alias_compare("fcomp st(0), st(1) (DE D1)", &[0xDE, 0xD1]),
        // The two FSTP aliases. Both store ST(0) into ST(1) and pop, so what
        // reaches the store afterwards is the value that was ST(0) -- and the
        // environment says the pop happened.
        alias_store("fstp st(1) (DF D1)", &[0xDF, 0xD1]),
        alias_store("fstp st(1) (DF D9)", &[0xDF, 0xD9]),
        // The two FXCH aliases, checked the way `fscale_and_fxch` checks the
        // documented one: the store after the swap must come back as B.
        alias_exchange("fxch st(1) (DD C9)", &[0xDD, 0xC9]),
        alias_exchange("fxch st(1) (DF C9)", &[0xDF, 0xC9]),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `fld B; fld A; <alias>; fnstsw ax` -- the compare aliases, read out of the
/// status word.
fn alias_compare(name: &str, bytes: &'static [u8]) -> Case {
    Case::x87(
        name.to_string(),
        64,
        seq(move |a| {
            load_pair(a)?;
            a.db(bytes)?;
            a.fnstsw(ax)
        }),
    )
}

/// `fld B; fld A; <alias>; fnstenv; fstp` -- the `FSTP ST(i)` aliases. The
/// environment carries the tag word and TOP, which is where the pop is
/// visible; the store is what says which value survived.
fn alias_store(name: &str, bytes: &'static [u8]) -> Case {
    Case::x87(
        name.to_string(),
        64,
        seq(move |a| {
            load_pair(a)?;
            a.db(bytes)?;
            a.fnstenv(ptr(rsp + X87_ENV))?;
            a.fstp(qword_ptr(rsp + X87_DST))?;
            erase_env_and_fip(a, X87_ENV, true)
        }),
    )
}

/// `fld B; fld A; <alias>; fstp` -- the `FXCH` aliases. ST(0) is A and ST(1) is
/// B going in, so the store must come back as B or the exchange did not happen.
fn alias_exchange(name: &str, bytes: &'static [u8]) -> Case {
    Case::x87(
        name.to_string(),
        64,
        seq(move |a| {
            load_pair(a)?;
            a.db(bytes)?;
            a.fstp(qword_ptr(rsp + X87_DST))
        }),
    )
}

/// `FCOMP` against memory at both widths, and `FST m32fp`.
///
/// `compares_through_the_status_word` runs `FCOM` against an `m32fp` and an
/// `m64fp` and `FCOMP` against a register; these are the two memory widths of
/// the popping form, whose TOP after the compare is what separates it from
/// `FCOM`.
///
/// `FST m32fp` is the non-popping single-precision store -- `FSTP m32fp` is
/// covered above and they differ only in whether the stack moves, which the
/// environment is what reports.
#[test]
fn the_remaining_compare_and_store_widths() {
    let cases = vec![
        Case::x87(
            "fcomp m64fp; fnstsw ax",
            64,
            seq(|a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fcomp(qword_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fcomp m32fp; fnstsw ax",
            32,
            seq(|a| {
                a.fld(dword_ptr(rsp + X87_SRC_A))?;
                a.fcomp(dword_ptr(rsp + X87_SRC_B))?;
                a.fnstsw(ax)
            }),
        ),
        Case::x87(
            "fst m32fp; fnstenv",
            32,
            seq(|a| {
                a.fld(dword_ptr(rsp + X87_SRC_A))?;
                a.fst(dword_ptr(rsp + X87_DST))?;
                a.fnstenv(ptr(rsp + X87_ENV))?;
                a.fstp(dword_ptr(rsp + X87_DST2))?;
                erase_env_and_fip(a, X87_ENV, true)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `FILD m64int`, under the one constraint that makes it comparable.
///
/// This file's preamble records why it was not covered: a 64-bit integer
/// reaches past `2^53` and the hardware's 64-bit significand holds every one of
/// those exactly where this engine's `f64` does not. That is the same root
/// cause as `FBLD` above `2^53`, and it is answered the same way -- by masking
/// the source inside the sequence rather than by widening the comparison.
///
/// `shl rax, 12; sar rax, 12` keeps the low **52 bits sign-extended**, so the
/// integer is drawn (RAX comes from the scratch page, which is fresh noise
/// every iteration), both signs are reached, and every value is exactly
/// representable in an `f64`. What that removes is the range above `2^52`,
/// where the two engines are *known* to disagree for the reason above; it
/// removes nothing else, and in particular the round trip through `FISTP`
/// still has to get the sign, the zero and the whole 52-bit magnitude right.
///
/// The shifts write the flags, which are the shifts' own and not x87's, so
/// there is nothing to compare in them.
#[test]
fn the_wide_integer_load() {
    let cases = vec![
        Case::x87(
            "fild m64int; fistp m64int",
            64,
            seq(|a| {
                a.mov(rax, qword_ptr(rsp + X87_SRC_A))?;
                a.shl(rax, 12u32)?;
                a.sar(rax, 12u32)?;
                a.mov(qword_ptr(rsp + X87_DST2), rax)?;
                a.fild(qword_ptr(rsp + X87_DST2))?;
                a.fistp(qword_ptr(rsp + X87_DST))
            }),
        )
        .defined(0),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// The 16-bit `FNSTENV` image.
///
/// This file's preamble said the only reason it was still uncovered is that no
/// case here stored one -- `code_asm` picks the image size from the assembler's
/// bitness, so `a.fnstenv(..)` in 64-bit mode is always the 28-byte form. That
/// is a gap rather than an impossibility, and [`sized`] is how the encoder is
/// asked for the narrow form by name, exactly as the `FLDENV m14byte`,
/// `FNSAVE m94byte` and `FRSTOR m94byte` cases already do.
///
/// Three loads leave TOP at 5 and three tags non-empty, so none of the three
/// state words is at its reset value and a handler that wrote the wide layout's
/// four-byte spacing into a two-byte one lands on the wrong offsets for all of
/// them.
#[test]
fn store_environment_at_the_narrow_image_size() {
    let cases = vec![Case::x87(
        "fld m64fp x3; fnstenv m14byte",
        64,
        seq(|a| {
            for _ in 0..3 {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
            }
            sized(a, Code::Fnstenv_m14byte, X87_ENV)?;
            erase_env_and_fip(a, X87_ENV, false)
        }),
    )];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// Three exception flags to plant in a status word: IE (bit 0), ZE (bit 2) and
/// PE (bit 5).
///
/// Deliberately **not** ES (bit 7) or B (bit 15): the hardware derives those
/// from the flags and the masks rather than loading them, and `FLDENV` of an
/// all-ones status word reports `0x7F7F` back -- which is where remu64, storing
/// the word as given, would disagree for a reason this case is not about. The
/// control word the same sequence plants masks all six exceptions, so ES stays
/// clear on both sides with the three flags set.
const PLANTED_EXCEPTIONS: i32 = 0x0025;

/// A tag word marking **every** register empty, for the one case here that
/// plants a tag word without first putting known values in the registers.
///
/// It is `0xFFFF` rather than the `0x3FFF` the `FLDENV` cases above use, and
/// the difference was found by running this file's new rosters at 100,000
/// draws: `0x3FFF` tags physical register 7 *valid*, and the hardware does not
/// store the tag it was given — it recomputes each non-empty tag from what the
/// register actually holds, so the stored tag for register 7 is `valid`,
/// `zero` or `special` according to leftover host FPU state that no part of
/// this harness sets. remu64 recomputes it too, from its own `st_regs[7]`,
/// which is zero. The two therefore disagree about one byte, on an input that
/// says nothing about `FNCLEX`.
///
/// The `FLDENV`/`FRSTOR` cases above are not exposed to it because they fill
/// the stack first, so every physical register holds a value both engines were
/// handed. This case does not, because its subject is the *status* word; an
/// all-empty tag word is what takes the register file out of the comparison
/// without taking anything the case is about out with it.
///
/// Worth knowing beyond this line: the divergence is not visible at the
/// default draw count. It appeared at iteration 0 of a 100,000-draw run and
/// not at iteration 0 of a 256-draw one, because what differs is host FPU
/// state left behind by whichever case libtest happened to run before this one.
const TAGS_ALL_EMPTY: i32 = 0xFFFF;

/// `FDECSTP`, `FINCSTP`, `FNCLEX` and `FNINIT` -- the four control instructions
/// this file's preamble listed as uncovered because they "touch control, status
/// or tag state rather than producing a comparable `ST` value".
///
/// That was true of the *shape* of a case, not of the instructions. The state
/// they touch is exactly what `FNSTENV` reports, and this file has been storing
/// environments and comparing them byte for byte since task 16. So each of the
/// four is a sequence that puts the FPU somewhere non-default, runs the
/// instruction, and stores the environment.
///
/// * **`FDECSTP` and `FINCSTP`** move TOP without retagging anything, so what
///   separates them is the TOP field of the status word moving *down* against
///   *up* while the tag word stays put. Three loads leave TOP at 5, so both
///   directions land on a live register and neither wraps.
/// * **`FNCLEX`** clears the six exception flags, the stack-fault flag, the
///   exception summary and the busy bit, and leaves the condition codes and
///   TOP alone. So the sequence plants a status word with three exception flags
///   set through `FLDENV` and then clears them; the difference between a
///   working `FNCLEX` and a no-op is those three bits, and the difference
///   between one that clears too much and one that does not is the C3/C1 and
///   TOP bits that must survive. The planted word keeps ES and B clear for the
///   reason [`planted_status`] gives.
/// * **`FNINIT`** resets all three words at once, which is only visible if
///   they were not at their reset values first -- hence the full stack in front
///   of it. Its reset is *also* reached through `FNSAVE`, whose case reads the
///   reinitialised state back; this is the direct one.
#[test]
fn the_stack_and_status_control_instructions() {
    let cases = vec![
        Case::x87(
            "fld x3; fdecstp; fnstenv",
            64,
            seq(|a| {
                for _ in 0..3 {
                    a.fld(qword_ptr(rsp + X87_SRC_A))?;
                }
                a.fdecstp()?;
                a.fnstenv(ptr(rsp + X87_ENV))?;
                erase_env_and_fip(a, X87_ENV, true)
            }),
        ),
        Case::x87(
            "fld x3; fincstp; fnstenv",
            64,
            seq(|a| {
                for _ in 0..3 {
                    a.fld(qword_ptr(rsp + X87_SRC_A))?;
                }
                a.fincstp()?;
                a.fnstenv(ptr(rsp + X87_ENV))?;
                erase_env_and_fip(a, X87_ENV, true)
            }),
        ),
        Case::x87(
            "fldenv with exceptions; fnclex; fnstenv",
            64,
            seq(|a| {
                plant_environment(
                    a,
                    X87_ENV,
                    true,
                    CW_LOADABLE,
                    planted_status(7) | PLANTED_EXCEPTIONS,
                    TAGS_ALL_EMPTY,
                    0,
                )?;
                a.fldenv(ptr(rsp + X87_ENV))?;
                a.fnclex()?;
                a.fnstenv(ptr(rsp + X87_ENV2))?;
                erase_env_and_fip(a, X87_ENV2, true)
            }),
        )
        .defined(0),
        Case::x87(
            "fill the stack; fninit; fnstenv",
            64,
            seq(|a| {
                fill_the_stack(a)?;
                a.fninit()?;
                a.fnstenv(ptr(rsp + X87_ENV))?;
                erase_env_and_fip(a, X87_ENV, true)
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `FXSAVE` and `FXRSTOR`, at both widths, through the round trip that makes
/// the image comparable.
///
/// This file's preamble listed both as uncovered, on the grounds that the
/// 512-byte image is "the same 'no FPU state crosses the oracle boundary'
/// problem the module preamble already explains". That is the right diagnosis
/// of the wrong shape of case: nothing has to cross the boundary, because the
/// sequence *builds* the state it saves -- eight loads from the drawn pair,
/// exactly as `FNSAVE`'s cases do -- and then compares the image the two
/// engines wrote, byte for byte, through the scratch-page comparison every case
/// gets.
///
/// The round trip is `fill; fxsave; erase; fninit; fxrstor; fxsave; erase`, so
/// one blob pins three things: what `FXSAVE` writes, that `FXRSTOR` reads back
/// what `FXSAVE` wrote, and that `FNINIT` in between really did wipe the state
/// the restore then had to reinstate. The two images are compared against the
/// hardware's *and* against each other, since both are in the same page.
///
/// # What is erased, and why each is not a comparison being dodged
///
/// * **FIP[31:0], at +8, and nothing else of FOP/FIP/FDP.** remu64 tracks
///   neither an opcode nor a data pointer and says so at `execute_fxsave`; the
///   host writes the address of the last x87 instruction it executed, which is
///   its own code address and cannot mean anything in remu64's.
///
///   The erasure used to be wider — FOP at +6 and all four dwords of FIP/FDP
///   at +8..24 — on the premise that "the host tracks both". Bisected, that
///   premise was half wrong: **this host does not write FOP or FDP here
///   either**, consistent with `FDP_EXCPTN_ONLY`, so four fields were being
///   erased for nothing. The measurement, on this machine:
///
///   1. erase nothing → red, `mem: 321 byte(s) differ over [0x7a0, 0xa9f]`, so
///      the region is genuinely compared;
///   2. erase only `416..512`, keeping FOP/FIP/FDP → red, and **8 bytes**
///      differ across the two images — offset +8 in each, FIP[31:0], and
///      nothing else;
///   3. erase +8 and the tail → green at 100,000 draws.
///
///   FOP, +12, FDP and FDS are compared now, which is four fields of coverage
///   the wide erasure was throwing away — and that is a mutation rather than a
///   claim: `execute_fxsave` made to write `0x1234` into FOP at +6 leaves this
///   case **green under the old erasure** and turns it **red under this one**,
///   `mem : 4 byte(s) differ ... first at 0x706: hardware=0x00 remu64=0x34`, in
///   both the 32- and 64-bit rows. `FNSTENV`'s cases erase their own fields for
///   their own reasons; this list is no longer derived from them.
/// * **Bytes 416..512.** The SDM calls 416..464 reserved and 464..512
///   "available for software use", and a processor is not obliged to write
///   either. This host leaves them as it found them and remu64 writes zeros, so
///   the difference there is the noise the scratch page arrived with rather
///   than anything about the instruction.
///
/// Everything else stays: FCW, FSW with TOP in it, the abridged tag byte,
/// MXCSR, MXCSR_MASK, all eight 80-bit register slots and all sixteen XMM
/// registers. **MXCSR_MASK is at +28 and is compared**, which is what makes
/// this case agree with `tests/mxcsr_mask_test.rs` rather than restate it: that
/// test establishes each CPU's exact mask, including a host-only MisAlignSse
/// bit when present. Each saved word is checked against its own CPU here.
#[test]
fn the_legacy_save_area() {
    let cases = vec![
        Case::x87(
            "fxsave; fninit; fxrstor; fxsave",
            64,
            seq(|a| {
                fill_the_stack(a)?;
                a.fxsave(ptr(rsp + X87_FX))?;
                erase_incomparable_fxsave_fields(a, X87_FX)?;
                a.fninit()?;
                a.fxrstor(ptr(rsp + X87_FX))?;
                a.fxsave(ptr(rsp + X87_FX2))?;
                erase_incomparable_fxsave_fields(a, X87_FX2)
            }),
        )
        .with_saved_mask(X87_FX)
        .with_saved_mask(X87_FX2),
        Case::x87(
            "fxsave64; fninit; fxrstor64; fxsave64",
            64,
            seq(|a| {
                fill_the_stack(a)?;
                a.fxsave64(ptr(rsp + X87_FX))?;
                erase_incomparable_fxsave_fields(a, X87_FX)?;
                a.fninit()?;
                a.fxrstor64(ptr(rsp + X87_FX))?;
                a.fxsave64(ptr(rsp + X87_FX2))?;
                erase_incomparable_fxsave_fields(a, X87_FX2)
            }),
        )
        .with_saved_mask(X87_FX)
        .with_saved_mask(X87_FX2),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// Blank the fields of an `FXSAVE` image at `at` that two engines cannot agree
/// on. See [`the_legacy_save_area`] for which and why. MOV writes no flags.
fn erase_incomparable_fxsave_fields(a: &mut CodeAssembler, at: i32) -> Result<(), IcedError> {
    // FIP[31:0], the one field of FOP/FIP/FDP that the two engines measurably
    // disagree about. See the bisection in `the_legacy_save_area`.
    a.mov(dword_ptr(rsp + at + 8), 0i32)?;
    // The reserved and software-available tail.
    for offset in (416..512).step_by(4) {
        a.mov(dword_ptr(rsp + at + offset), 0i32)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Unmasked arithmetic exceptions, and C1 after the instruction that follows a
// rounding store.
//
// An unmasked invalid-operation, zero-divide or denormal-operand exception is
// a pre-computation exception (Intel SDM Vol. 1 §8.5.1-§8.5.3, §8.6): the
// destination and TOP stay as they were, the flag is set together with ES and
// B, and #MF is taken at the *next waiting* x87 instruction. That makes the
// state between the two observable on the host without a fault, provided
// nothing after the faulting instruction waits. So these sequences touch only
// no-wait instructions once the exception is raised: `FNSTSW AX` reads the
// status word with ES and B in it, and `FNSAVE` writes the whole state,
// register file included, and then reinitialises the FPU, which is what clears
// the pending exception before the stub returns to the test process.
//
// The operands are fixed (one, zero, a signalling NaN, an integer zero) rather
// than drawn. A drawn pair would make most results inexact, and PE and the
// round-up meaning of C1 after arithmetic are not modelled.
// ---------------------------------------------------------------------------

/// Sixteen bytes for the fixed operands, clear of every other slot this file
/// uses.
const X87_FIXED: i32 = X87_BCD2 + 0x10;

/// A signalling binary64 NaN: all-ones exponent, quiet bit clear, payload 1.
const SNAN_F64: i64 = 0x7FF0_0000_0000_0001;

/// `FCW` with ZM (bit 2) clear and the other five exceptions masked.
const CW_UNMASK_ZE: i32 = 0x037B;
/// `FCW` with IM (bit 0) clear and the other five exceptions masked.
const CW_UNMASK_IE: i32 = 0x037E;
/// `FCW` with DM (bit 1) clear and the other five exceptions masked.
const CW_UNMASK_DE: i32 = 0x037D;

/// The smallest positive binary64 subnormal. Zero plus it is exact, so the
/// masked twin of the denormal row has no PE to disagree about.
const DENORMAL_F64: i64 = 0x0000_0000_0000_0001;

/// Six drawn values, so `FNSAVE`'s register image holds nothing the host left
/// behind; then the flags those loads may have raised are cleared **before**
/// the control word unmasks anything. Otherwise a sticky IE from a drawn
/// signalling NaN would become pending at the `FLDCW` and fault the next
/// instruction on the host.
fn six_drawn_then(a: &mut CodeAssembler, control: i32) -> Result<(), IcedError> {
    for i in 0..6 {
        let src = if i % 2 == 0 { X87_SRC_A } else { X87_SRC_B };
        a.fld(qword_ptr(rsp + src))?;
    }
    a.fnclex()?;
    load_control_word(a, control)
}

/// `setup` pushes the two operands that complete an eight-deep stack, `op` is
/// the instruction under test, and everything after it is no-wait.
fn unmasked_case(
    name: &'static str,
    control: i32,
    setup: fn(&mut CodeAssembler) -> Result<(), IcedError>,
    op: fn(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    Case::x87(
        name,
        64,
        seq(move |a| {
            six_drawn_then(a, control)?;
            setup(a)?;
            op(a)?;
            a.fnstsw(ax)?;
            a.fnsave(ptr(rsp + X87_SAVE))?;
            erase_env_and_fip(a, X87_SAVE, true)
        }),
    )
}

fn one_over_zero(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fld1()?;
    a.fldz()
}

fn zero_over_one(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fldz()?;
    a.fld1()
}

fn zero_over_zero(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fldz()?;
    a.fldz()
}

fn ones_and_a_signalling_nan(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(rax, SNAN_F64)?;
    a.mov(qword_ptr(rsp + X87_FIXED), rax)?;
    a.fld1()?;
    a.fld1()
}

fn zeros_and_a_denormal(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(rax, DENORMAL_F64)?;
    a.mov(qword_ptr(rsp + X87_FIXED), rax)?;
    a.fldz()?;
    a.fldz()
}

/// One over negative zero, with C1 set to 1 by `FXAM` reporting that sign, so
/// the unmasked row shows what a suppressed instruction does to an incoming
/// C1.
fn one_over_negative_zero_with_c1_set(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.fld1()?;
    a.fldz()?;
    a.fchs()?;
    a.fxam()
}

fn ones_and_an_integer_zero(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.mov(dword_ptr(rsp + X87_FIXED), 0i32)?;
    a.fld1()?;
    a.fld1()
}

/// Each unmasked case beside the same sequence with every exception masked,
/// so the pair pins both halves: the masked one writes, pops and leaves ES
/// clear; the unmasked one does none of that and sets ES and B.
#[test]
fn unmasked_arithmetic_exceptions_leave_the_stack_and_set_the_summary() {
    let cases = vec![
        unmasked_case(
            "unmasked ZE: fdivp st(1),st; fnstsw ax; fnsave",
            CW_UNMASK_ZE,
            one_over_zero,
            |a| a.fdivp(st1, st0),
        ),
        unmasked_case(
            "masked ZE: fdivp st(1),st; fnstsw ax; fnsave",
            CW_DEFAULT_PRECISION,
            one_over_zero,
            |a| a.fdivp(st1, st0),
        ),
        unmasked_case(
            "unmasked ZE: fdivr st,st(1); fnstsw ax; fnsave",
            CW_UNMASK_ZE,
            zero_over_one,
            |a| a.fdivr_2(st0, st1),
        ),
        unmasked_case(
            "unmasked IE: fdivp st(1),st 0/0; fnstsw ax; fnsave",
            CW_UNMASK_IE,
            zero_over_zero,
            |a| a.fdivp(st1, st0),
        ),
        unmasked_case(
            "masked IE: fdivp st(1),st 0/0; fnstsw ax; fnsave",
            CW_DEFAULT_PRECISION,
            zero_over_zero,
            |a| a.fdivp(st1, st0),
        ),
        // Zero times zero is exact and raises nothing: with IM clear it must
        // still write and leave ES clear.
        unmasked_case(
            "unmasked IM, no exception: fmul st,st(1); fnstsw ax; fnsave",
            CW_UNMASK_IE,
            zero_over_zero,
            |a| a.fmul_2(st0, st1),
        ),
        // The memory operand's IE is raised by its conversion, before the
        // arithmetic sees the value; it must still suppress the write.
        unmasked_case(
            "unmasked IE: fadd m64fp sNaN; fnstsw ax; fnsave",
            CW_UNMASK_IE,
            ones_and_a_signalling_nan,
            |a| a.fadd(qword_ptr(rsp + X87_FIXED)),
        ),
        unmasked_case(
            "masked IE: fadd m64fp sNaN; fnstsw ax; fnsave",
            CW_DEFAULT_PRECISION,
            ones_and_a_signalling_nan,
            |a| a.fadd(qword_ptr(rsp + X87_FIXED)),
        ),
        unmasked_case(
            "unmasked ZE: fidiv m32int 0; fnstsw ax; fnsave",
            CW_UNMASK_ZE,
            ones_and_an_integer_zero,
            |a| a.fidiv(dword_ptr(rsp + X87_FIXED)),
        ),
        unmasked_case(
            "unmasked ZE with C1 preset: fdivp st(1),st 1/-0; fnstsw ax; fnsave",
            CW_UNMASK_ZE,
            one_over_negative_zero_with_c1_set,
            |a| a.fdivp(st1, st0),
        ),
        unmasked_case(
            "unmasked DE: fadd m64fp denormal; fnstsw ax; fnsave",
            CW_UNMASK_DE,
            zeros_and_a_denormal,
            |a| a.fadd(qword_ptr(rsp + X87_FIXED)),
        ),
        unmasked_case(
            "masked DE: fadd m64fp denormal; fnstsw ax; fnsave",
            CW_DEFAULT_PRECISION,
            zeros_and_a_denormal,
            |a| a.fadd(qword_ptr(rsp + X87_FIXED)),
        ),
        unmasked_case(
            "masked ZE: fidiv m32int 0; fnstsw ax; fnsave",
            CW_DEFAULT_PRECISION,
            ones_and_an_integer_zero,
            |a| a.fidiv(dword_ptr(rsp + X87_FIXED)),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `1.5` as binary64. Under round-to-nearest-even it stores as the integer 2,
/// an inexact conversion that rounded **up**, so `FISTP` leaves C1 set.
const ONE_AND_A_HALF_F64: i64 = 0x3FF8_0000_0000_0000;

/// The status bits every row of [`c1_after_a_rounding_store`] defines:
/// everything but C0, C2 and C3, which the SDM leaves undefined for most of
/// them. C1 is bit 9 and stays in.
const SW_BUT_C0_C2_C3: i32 = 0xBAFF;
/// The overflow and underflow flags, for the one row that masks them out.
const SW_OE: i32 = 0x0008;
/// See [`SW_OE`].
const SW_UE: i32 = 0x0010;

/// `fld A; fld1; fld1; fld 1.5; fistp m16int` (C1 = 1, PE set, ST(0) and ST(1)
/// both one so exact two-operand rows need no further load), then `op`, then
/// the status word with the undefined condition codes masked off.
fn c1_case(name: &'static str, op: fn(&mut CodeAssembler) -> Result<(), IcedError>) -> Case {
    c1_case_masked(name, SW_BUT_C0_C2_C3, op)
}

/// [`c1_case`] with the status bits compared given explicitly.
fn c1_case_masked(
    name: &'static str,
    compared: i32,
    op: fn(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    Case::x87(
        name,
        64,
        seq(move |a| {
            a.mov(rax, ONE_AND_A_HALF_F64)?;
            a.mov(qword_ptr(rsp + X87_FIXED), rax)?;
            a.mov(qword_ptr(rsp + X87_BCD), 0i32)?;
            a.mov(word_ptr(rsp + X87_BCD + 8), 0i32)?;
            a.fld(qword_ptr(rsp + X87_SRC_A))?;
            a.fld1()?;
            a.fld1()?;
            a.fld(qword_ptr(rsp + X87_FIXED))?;
            a.fistp(word_ptr(rsp + X87_DST))?;
            op(a)?;
            a.fnstsw(ax)?;
            a.and(ax, compared)
        }),
    )
}

/// C1 after the instruction that follows a rounding integer store.
///
/// Each row is an instruction whose "FPU Flags Affected" entry in SDM Vol. 2
/// fixes C1 without reference to an inexact result: the loads (`FLD`, `FILD`,
/// `FBLD`, the constants) set it only on stack overflow and clear it
/// otherwise; `FXCH`, `FABS` and `FCHS` clear it; `FST`/`FSTP` and
/// `FADD`/`FIADD` report round-up in it, which for the exact operations here
/// is 0. A stale C1 = 1 carried over from the store is what each row catches.
///
/// Not here, deliberately: `FCMOVcc`, whose entry defines C1 only on stack
/// underflow; every inexact arithmetic result, where C1 is the round-up
/// indicator this engine does not compute; and `FCOMI`, whose entry says "Set
/// to 0" but which the AMD reference host was measured leaving at 1 here, as
/// the recorded-silicon FCOMI tests in `tests/x87_test.rs` also pin. That
/// conflict is open, and the engine keeps the measured behaviour for now.
#[test]
fn c1_after_a_rounding_store() {
    let cases = vec![
        c1_case("fistp rounds up; fld m64fp", |a| {
            a.fld(qword_ptr(rsp + X87_SRC_A))
        }),
        c1_case("fistp rounds up; fld m32fp", |a| {
            a.fld(dword_ptr(rsp + X87_SRC_B))
        }),
        c1_case("fistp rounds up; fld m80fp", |a| {
            a.fld(tword_ptr(rsp + X87_SRC_A))
        }),
        c1_case("fistp rounds up; fld st(0)", |a| a.fld(st0)),
        c1_case("fistp rounds up; fild m16int", |a| {
            a.fild(word_ptr(rsp + X87_SRC_A))
        }),
        c1_case("fistp rounds up; fild m32int", |a| {
            a.fild(dword_ptr(rsp + X87_SRC_A))
        }),
        c1_case("fistp rounds up; fild m64int", |a| {
            a.fild(qword_ptr(rsp + X87_SRC_A))
        }),
        c1_case("fistp rounds up; fbld m80bcd", |a| {
            a.fbld(tword_ptr(rsp + X87_BCD))
        }),
        c1_case("fistp rounds up; fld1", |a| a.fld1()),
        c1_case("fistp rounds up; fxch st(1)", |a| a.fxch(st0, st1)),
        c1_case("fistp rounds up; fabs", |a| a.fabs()),
        c1_case("fistp rounds up; fchs", |a| a.fchs()),
        c1_case("fistp rounds up; fst m64fp", |a| {
            a.fst(qword_ptr(rsp + X87_DST2))
        }),
        c1_case("fistp rounds up; fstp m80fp", |a| {
            a.fstp(tword_ptr(rsp + X87_DST2))
        }),
        c1_case("fistp rounds up; fstp st(1)", |a| a.fstp(st1)),
        c1_case("fistp rounds up; faddp 1+1", |a| a.faddp(st1, st0)),
        c1_case("fistp rounds up; fiadd m16int 0", |a| {
            a.fiadd(word_ptr(rsp + X87_BCD))
        }),
        // A drawn binary64 narrowed to binary32: C1 is the round-up indicator
        // and is computed, so this row compares it against the host's on
        // values that round both ways. OE and UE are masked out of the
        // comparison because this store does not model them; PE is already
        // sticky from the FISTP in front.
        c1_case_masked(
            "fistp rounds up; fld m64fp; fst m32fp",
            SW_BUT_C0_C2_C3 & !(SW_OE | SW_UE),
            |a| {
                a.fld(qword_ptr(rsp + X87_SRC_A))?;
                a.fst(dword_ptr(rsp + X87_DST2))
            },
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}
