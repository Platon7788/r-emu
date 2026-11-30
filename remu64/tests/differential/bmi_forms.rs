//! **BMI1 and BMI2** — the 26 `CODE64` and 13 `CODE32` integer encodings that
//! dispatch in remu64 and had never been compared against hardware.
//!
//! `ANDN`, `BEXTR`, `BLSI`, `BLSMSK`, `BLSR`, `BZHI`, `MULX`, `PDEP`, `PEXT`,
//! `RORX`, `SARX`, `SHLX`, `SHRX`, at both operand widths in 64-bit mode and at
//! the one width 32-bit mode has. They are not exotic: an optimising compiler
//! emits `ANDN`, `BLSR`, `SHLX` and `MULX` in ordinary code, and the
//! `bcryptprimitives.dll` class of binary leans on `MULX`, `PDEP` and `PEXT`
//! hard.
//!
//! # Why a separate file, and what its subject is
//!
//! The same argument `alu_forms.rs` and `shift_cond_forms.rs` make. There are
//! hand-written tests for most of these mnemonics in `remu64/tests/` — one file
//! per instruction, each a table of constants and expected answers — and they
//! are exactly the shape the ADC carry-out story in `main.rs` warns about: the
//! expected column was written by reading the implementation. Two of them
//! **agreed with a bug**, and the oracle is what told them apart (see
//! "What the silicon said" below). Nothing in this file is a second opinion on
//! a constant; every row is the hardware's answer to a drawn input.
//!
//! Every entry carries the `Code` variant it claims and
//! [`the_bmi_roster_covers_the_encodings_it_claims`] decodes the bytes back and
//! checks it, because a roster whose subject is *which encoding ran* is
//! worthless if nobody checks which encoding ran. It matters more here than
//! usual: `a.bextr(ebx, eax, ecx)` is `VEX_Bextr_r32_rm32_r32` and
//! `a.bextr(ebx, eax, 0x0810u32)` is `Bextr_r32_rm32_imm32`, an entirely
//! different (AMD TBM) instruction from one spelling.
//!
//! # The eight properties, and where each is pinned
//!
//! 1. **`SARX`, `SHLX`, `SHRX`, `RORX` and `MULX` write no flags at all.** That
//!    is their whole reason for existing — they are the flag-free counterparts
//!    of `SAR`/`SHL`/`SHR`/`ROR`/`MUL`, so a compiler can schedule them inside a
//!    region where flags are live. A case that does not have all six flags set
//!    to something *distinctive* on the way in cannot tell "wrote nothing" from
//!    "wrote the same thing", so every row for those five declares [`ALL`] six
//!    defined and none of them narrows the mask. `gen_state` draws CF, PF, AF,
//!    ZF, SF and OF at random into every input state and hands the same six to
//!    both engines, so the six are seeded distinctively on essentially every
//!    draw and the comparison then asserts they survived — the same mechanism
//!    that turned five of seven ADX cases red when `execute_adx` was made to
//!    write ZF/SF/PF (see the header of `cases.rs`).
//!
//!    [`flags_survive_the_flag_free_forms`] makes that stronger than "on
//!    essentially every draw". Each of its rows pops an RFLAGS image with
//!    **all six set at once** and then runs the instruction. A flag set derived
//!    from a result can never have ZF and SF both set — a zero result has SF
//!    clear and a negative one has ZF clear — so a handler that wrote flags at
//!    all is caught on *every* draw rather than on 63 in 64 of them.
//!
//! 2. **`SARX`/`SHLX`/`SHRX` still mask the count** — five bits for a 32-bit
//!    operand, six for a 64-bit one — even though it comes from a general
//!    register instead of CL. The solo rows draw the count, and `gen_value`'s
//!    edge table carries 0x1F, 0x20, 0x3F, 0x40 and 0xFF, so counts above both
//!    masks appear; [`the_flag_free_shifts_mask_their_count`]'s sequences pin it
//!    on every draw with [`COUNT_ABOVE_MASK`] = 37, which is a shift by 5 at 32
//!    bits and by 37 at 64. One immediate separates all three wrong answers: no
//!    mask, `0x1F` everywhere, `0x3F` everywhere. `RORX` takes the same
//!    immediate for the same reason.
//!
//! 3. **`BEXTR`'s control operand packs two fields:** start in bits 7:0, length
//!    in bits 15:8, everything above bit 15 ignored. A length of 0 yields 0; a
//!    start at or beyond the operand width yields 0; a start plus a length past
//!    the width stops at the width. That is a two-dimensional space and a
//!    roster of small control values exercises one corner of it, so
//!    [`bextr_packs_a_start_and_a_length`] draws the two fields
//!    *independently* — `and ecx, 0x3F3F` masks a drawn register into a start
//!    and a length that vary separately — and adds fixed controls for each named
//!    corner.
//!
//! 4. **`BZHI`'s index is bits 7:0 of its source, and an index at or beyond the
//!    operand size leaves the value unchanged _and sets CF_.** That CF is the
//!    entire difference between "clamped" and "saturated" and a roster of small
//!    indices never sets it. [`bzhi_clamps_and_says_so_in_cf`] pins both
//!    directions with fixed indices, and one row uses `0x1010` — low byte 16,
//!    whole register 4112 — so an implementation that read the index from more
//!    than the low byte answers "beyond the width" where the architecture
//!    answers "keep sixteen bits".
//!
//! 5. **`PDEP` and `PEXT` are pure bit shuffles** and are the two most likely to
//!    be subtly wrong. `PEXT` gathers the source bits the mask selects into the
//!    low end of the result; `PDEP` scatters the low bits of the source into the
//!    mask's set positions; both leave the rest of the result zero. **A mask of
//!    all ones makes both the identity and a mask of zero makes both produce
//!    zero**, and neither separates a correct implementation from several wrong
//!    ones — including from each other. So [`pdep_and_pext_shuffle_bits`] uses
//!    [`SPARSE_MASK_64`] and [`SPARSE_MASK_32`], which are sparse and
//!    irregular: thirteen and seven set bits, at no regular spacing.
//!
//! 6. **`BLSI`, `BLSMSK` and `BLSR` differ only in what they make of the lowest
//!    set bit** — isolate it, mask up to and including it, reset it — so a case
//!    that runs one proves nothing about the other two, and all three are here.
//!    **A source of zero is the defined corner for all three** and their CF and
//!    ZF disagree about it in three different ways, so
//!    [`the_lowest_set_bit_forms`] runs it explicitly through `xor ecx, ecx`
//!    rather than waiting for `gen_value` to draw it.
//!
//! 7. **`ANDN` is `~src1 & src2` and it is not commutative**: the inversion is
//!    on the *first* source. The operands are RAX and RCX, which `gen_state`
//!    draws independently, so a handler that swapped them computes a different
//!    number on essentially every draw.
//!
//! 8. **`MULX` writes two destinations**, its source is `RDX`/`EDX`
//!    implicitly, and **if the two explicit destinations name one register only
//!    the high half is written**. That is an architectural rule rather than an
//!    edge case — the SDM writes the low half first and the high half second —
//!    so [`mulx_writes_two_destinations`] carries a row for it at each width.
//!
//! # What the silicon said
//!
//! Four divergences, all of them in remu64 and all of them agreed with by a
//! hand-written test that had been passing for years. They are fixed in this
//! branch and the fixes are what the rows above now stand behind:
//!
//! - `BLSMSK`'s CF is set when the source is **zero**; remu64 set it when the
//!   source was non-zero. `blsmsk_test.rs` asserted the inverted rule.
//! - `BLSMSK`'s ZF is **always cleared**; remu64 set it for a zero source.
//! - `BLSR`'s CF is set when the source is **zero**; remu64 set it when the
//!   source was non-zero. `blsr_test.rs` asserted the inverted rule.
//! - `BZHI` sets CF when the index is at or beyond the operand width; remu64
//!   cleared CF unconditionally. `bzhi_test.rs` asserted "CF should be cleared".
//!
//! `BLSI` is the odd one out of the three lowest-set-bit forms and remu64 had it
//! right: its CF is set when the source is **non**-zero.
//!
//! # Naming
//!
//! No case name in this file appears anywhere else in this directory —
//! [`no_two_cases_in_this_file_share_a_name`] checks the file against itself,
//! and the cross-file half holds by construction because every name here starts
//! with a BMI mnemonic and no other roster in this directory runs one. That is
//! not decoration: `seed_for` derives a case's entire RNG stream from its name,
//! so two cases sharing a name draw the identical inputs and the second buys
//! nothing. Three waves on this branch have found such a collision, one of them
//! four-way.
//!
//! The 32-bit rows spell a **concrete** register (`andn ebx,eax,ecx`) where the
//! 64-bit rows spell the register *class* (`andn r32,r32,r32`), which is the
//! convention `shift_cond32.rs` and `stack32.rs` already use for the same
//! reason.

#![cfg(test)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions};

use crate::mode32::host_supports_mode32;
use crate::stack32::verify_codes32;
use crate::state::RCX_INDEX;
use crate::{
    AF, CF, Case, Harness, OF, PF, SEL_COUNT_ZERO, SF, SelectorReach, X87_SRC_A, ZF, asm, asm32,
};

/// The flags `ANDN`, `BLSI`, `BLSMSK`, `BLSR` and `BZHI` define: SF and ZF from
/// the result, CF per the instruction's own rule, OF cleared. AF and PF are
/// architecturally undefined for all five and stay out of the comparison.
const RESULT_FLAGS: u64 = CF | ZF | SF | OF;

/// `BEXTR` defines fewer: ZF from the result, CF and OF cleared. AF, SF **and
/// PF** are undefined — SF is the one that differs from [`RESULT_FLAGS`], and
/// leaving it in would compare a bit the architecture does not pin.
const BEXTR_FLAGS: u64 = CF | ZF | OF;

/// Every flag the harness knows about, which is what a flag-free instruction
/// must leave alone. See property 1 in the module header: this mask is the
/// property, and narrowing it would delete it.
const ALL: u64 = CF | PF | AF | ZF | SF | OF;

/// A shift or rotate count above the five-bit mask and below the six-bit one.
///
/// `37 & 0x1F` is 5 and `37 & 0x3F` is 37, so one immediate is a shift by 5 on a
/// 32-bit operand and by 37 on a 64-bit one. Borrowed deliberately from
/// `shift_cond_forms.rs`, which uses the same number against the legacy shifts:
/// the masking rule is the one property `SHLX` shares with `SHL`.
const COUNT_ABOVE_MASK: i32 = 37;

/// An RFLAGS image with **all six arithmetic flags set at once**, plus bit 1
/// (reserved-and-always-one) and IF, and with TF clear — a trap flag popped
/// inside the oracle's stub would single-step the host process rather than
/// produce a comparison. The same constant, for the same reason,
/// `transfers.rs` calls `IMAGE_ALL_SET`.
///
/// `0x8D5` is CF|PF|AF|ZF|SF|OF and `0x202` is the base. Both engines are handed
/// the identical eight bytes on the stack, so the push and the pop are part of
/// the comparison rather than a side channel.
const FLAGS_ALL_SET: i32 = 0x202 | 0x8D5;

/// A 64-bit `PDEP`/`PEXT` mask that is **sparse and irregular**: thirteen set
/// bits, no regular spacing, and neither of the two masks that make the two
/// instructions indistinguishable. See property 5.
const SPARSE_MASK_64: u64 = 0x0034_0091_2800_4C05;

/// Its 32-bit counterpart — the low half of the same constant, seven set bits.
const SPARSE_MASK_32: u32 = 0x2800_4C05;

/// A `BEXTR` control whose start is inside the width and whose **length is
/// zero**: start 8, length 0. The architecture's answer is 0 whatever the
/// source holds.
const BEXTR_LENGTH_ZERO: u32 = 0x0008;

/// A `BEXTR` control whose **start is beyond a 64-bit operand**: start 70,
/// length 16. Also 0, by a different rule.
const BEXTR_START_PAST_64: u32 = 0x1046;

/// A `BEXTR` control whose start plus length overruns a 64-bit operand: start
/// 56, length 32, so eight bits are available and eight bits come out.
const BEXTR_OVERRUN_64: u32 = 0x2038;

/// The same for a 32-bit operand: start 24, length 32, eight bits available.
const BEXTR_OVERRUN_32: u32 = 0x2018;

/// A `BEXTR` control with rubbish above bit 15: start 16, length 8, and
/// `0xFFFF` where the architecture looks at nothing.
const BEXTR_HIGH_BITS_IGNORED: u32 = 0xFFFF_0810;

/// Masks a drawn control register into a 64-bit-operand start and length that
/// vary **independently** — each in 0..=63, so start + length reaches past 64 on
/// most draws and the length is 0 on one draw in 64.
const BEXTR_FIELDS_64: u32 = 0x3F3F;

/// The same for a 32-bit operand: each field in 0..=31.
const BEXTR_FIELDS_32: u32 = 0x1F1F;

// ---------------------------------------------------------------------------
// Host capability.
//
// The oracle runs the instruction on the host. Without the feature the JITted
// stub takes #UD and the test process goes with it, so these gates are not an
// optimisation. Same shape as `cases.rs`'s ADX gate and `avx.rs`'s AVX one,
// and two variables rather than one because BMI1 and BMI2 are two CPUID bits:
// a host with one and not the other would otherwise be reported as missing
// something it has.
// ---------------------------------------------------------------------------

/// How many BMI cases skipped for lack of the host feature. A skip that leaves
/// no trace is a run that verified nothing and said so nowhere.
static BMI_SKIPPED: AtomicUsize = AtomicUsize::new(0);

/// Whether this host can execute BMI1 — `ANDN`, `BEXTR`, `BLSI`, `BLSMSK`,
/// `BLSR`.
fn host_has_bmi1() -> bool {
    bmi_check(
        std::arch::is_x86_feature_detected!("bmi1"),
        std::env::var("REMU64_REQUIRE_BMI1").as_deref() == Ok("1"),
        "BMI1",
        "REMU64_REQUIRE_BMI1",
    )
}

/// Whether this host can execute BMI2 — `BZHI`, `MULX`, `PDEP`, `PEXT`, `RORX`,
/// `SARX`, `SHLX`, `SHRX`.
fn host_has_bmi2() -> bool {
    bmi_check(
        std::arch::is_x86_feature_detected!("bmi2"),
        std::env::var("REMU64_REQUIRE_BMI2").as_deref() == Ok("1"),
        "BMI2",
        "REMU64_REQUIRE_BMI2",
    )
}

/// The decision behind both, taking its inputs as arguments so the strict-mode
/// panic path can be exercised on a host that *has* the feature — there is
/// otherwise no way to prove that path works. Mirrors `cases.rs`'s `adx_check`.
fn bmi_check(present: bool, strict: bool, feature: &str, var: &str) -> bool {
    if present {
        return true;
    }
    BMI_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{var}=1 but this host reports no {feature} support: the {feature} \
             comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!("skipping: this host has no {feature}, so those cases cannot run");
    false
}

#[cfg(test)]
mod bmi_check_tests {
    use super::*;

    /// The path a host without the feature would take with the opt-in set.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = BMI_SKIPPED.load(Ordering::Relaxed);
        let result =
            std::panic::catch_unwind(|| bmi_check(false, true, "BMI2", "REMU64_REQUIRE_BMI2"));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            BMI_SKIPPED.load(Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no feature, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!bmi_check(false, false, "BMI1", "REMU64_REQUIRE_BMI1"));
    }

    /// The opt-in must never fire when the feature is actually present.
    #[test]
    fn strict_mode_is_silent_when_the_feature_is_there() {
        assert!(bmi_check(true, true, "BMI1", "REMU64_REQUIRE_BMI1"));
    }
}

// ---------------------------------------------------------------------------
// The 64-bit roster.
// ---------------------------------------------------------------------------

/// One roster entry: a name, the bytes, the encoding it claims to be, the flags
/// the SDM defines for it, and — for a row whose behaviour is chosen by an
/// operand it is **handed** — which classes of that operand its draws have to
/// have reached.
struct Form {
    name: &'static str,
    bytes: Vec<u8>,
    code: Code,
    flags: u64,
    selector: Option<SelectorReach>,
}

fn form(name: &'static str, bytes: Vec<u8>, code: Code, flags: u64) -> Form {
    Form {
        name,
        bytes,
        code,
        flags,
        selector: None,
    }
}

/// The same row, plus the input classes its drawn selector has to land in.
///
/// Only the rows whose selecting operand is **drawn** carry one. A row that
/// plants a fixed control with `mov ecx, K` before the subject lands in the
/// same class on every draw, so a tally over it would restate the constant
/// rather than measure the run — those rows are the roster's way of pinning a
/// corner by construction, and the module header's properties 3 and 4 are what
/// they are for.
fn selecting(
    name: &'static str,
    bytes: Vec<u8>,
    code: Code,
    flags: u64,
    selector: SelectorReach,
) -> Form {
    Form {
        name,
        bytes,
        code,
        flags,
        selector: Some(selector),
    }
}

/// A drawn count for `SARX`/`SHLX`/`SHRX` over a `width`-bit operand.
///
/// One class survives, and the two that do not are subtracted here because the
/// rule behind each of them is a rule about **flags**, and these instructions
/// write none — that is the whole reason they exist (property 1):
///
/// * **a masked count of zero** is a class because the SDM says a legacy
///   shift's flags are *unaffected* there. `SHLX` affects no flags at any
///   count, so a zero count is not a separate rule for it, it is the same
///   shift by nothing; demanding it would be demanding an input whose rule the
///   row does not compare.
/// * **a count at or past the operand width** is a class because the SDM stops
///   defining a legacy shift's CF there. Again there is no CF to stop defining
///   — and [`SelectorReach::drawn_count`] does not grant it here anyway, since
///   these two operand widths are the ones the count mask cannot reach.
///
/// What is left is the masking rule itself, which these instructions do share
/// with `SHL`: the count comes from a general register rather than CL, and the
/// architecture still masks it. That is property 2, and it is what the tally
/// now measures instead of the header asserting it.
fn drawn_shiftx_count(width: u64) -> SelectorReach {
    let mut reach = SelectorReach::drawn_count(width, RCX_INDEX, operand_mask(width));
    reach.classes &= !SEL_COUNT_ZERO;
    reach
}

/// A drawn `BEXTR` control over a `width`-bit operand, read out of RCX.
///
/// `reads` is what is left of that register by the time `BEXTR` sees it: the
/// whole operand for the solo rows, and `BEXTR_FIELDS_64` / `BEXTR_FIELDS_32`
/// for the two rows whose blob masks it into a start and a length that vary
/// independently. [`SelectorReach::bextr_control`] turns that into the classes
/// those bits can still reach, and says which it subtracts and why.
fn drawn_bextr_control(width: u64, reads: u64) -> SelectorReach {
    SelectorReach::bextr_control(width, RCX_INDEX, reads)
}

/// The bits of a general register a `width`-bit operand actually reads.
fn operand_mask(width: u64) -> u64 {
    if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn run(forms: Vec<Form>) {
    let cases = forms
        .into_iter()
        .map(|f| {
            let case = Case::new(f.name, f.bytes).defined(f.flags);
            match f.selector {
                Some(reach) => case.selector(reach),
                None => case,
            }
        })
        .collect();
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

// ---------------------------------------------------------------------------
// 1. ANDN — the inversion is on the first source.
// ---------------------------------------------------------------------------

/// `ANDN r, a, b` is `~a & b`, which is **not** commutative.
///
/// The two sources are RAX and RCX, which `gen_state` draws independently, so
/// `~rax & rcx` and `~rcx & rax` differ on essentially every draw and a handler
/// that read the pair the other way round cannot hide. Reusing one register for
/// both, or relating them, would destroy exactly that.
///
/// The 32-bit row additionally pins the write-back rule: EBX is a subregister of
/// a full-width drawn RBX, and a 32-bit destination must clear bits 63:32.
#[test]
fn andn_inverts_only_its_first_source() {
    if !host_has_bmi1() {
        return;
    }
    run(andn_forms());
}

/// The roster [`andn_inverts_only_its_first_source`] runs. Split out so the
/// whole-file assertions can see what it claims.
fn andn_forms() -> Vec<Form> {
    vec![
        form(
            "andn r32,r32,r32",
            asm(|a| a.andn(ebx, eax, ecx)),
            Code::VEX_Andn_r32_r32_rm32,
            RESULT_FLAGS,
        ),
        form(
            "andn r64,r64,r64",
            asm(|a| a.andn(rbx, rax, rcx)),
            Code::VEX_Andn_r64_r64_rm64,
            RESULT_FLAGS,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 2. BEXTR — one operand, two fields, and four corners.
// ---------------------------------------------------------------------------

/// The control operand's start is bits 7:0 and its length is bits 15:8, and the
/// two vary independently.
///
/// The first two rows draw the whole control: `gen_value` hands it edge values
/// and noise alike, so most draws have a start beyond the width or a length of
/// zero and a minority extract something. The next two mask it — `and ecx,
/// 0x3F3F` for a 64-bit operand, `0x1F1F` for a 32-bit one — so both fields are
/// *drawn* and both land inside the interesting range on every draw, with a
/// length of zero on one draw in 64 and a start plus length past the width on
/// most.
///
/// The rest are the named corners, fixed rather than drawn because waiting for a
/// draw to land on them is how a corner goes untested:
///
/// - **length 0** — [`BEXTR_LENGTH_ZERO`], the named case for that trap.
/// - **start at or beyond the width** — [`BEXTR_START_PAST_64`].
/// - **start plus length beyond the width** — [`BEXTR_OVERRUN_64`] and
///   [`BEXTR_OVERRUN_32`], where some but not all of the requested bits exist.
/// - **the control above bit 15 is ignored** — [`BEXTR_HIGH_BITS_IGNORED`],
///   whose top sixteen bits are all ones and must change nothing.
///
/// SF is **not** in the comparison: `BEXTR` leaves it undefined along with AF
/// and PF, and only ZF, CF and OF are pinned. See [`BEXTR_FLAGS`].
#[test]
fn bextr_packs_a_start_and_a_length() {
    if !host_has_bmi1() {
        return;
    }
    run(bextr_forms());
}

/// The roster [`bextr_packs_a_start_and_a_length`] runs. Split out so the
/// whole-file assertions can see what it claims.
fn bextr_forms() -> Vec<Form> {
    vec![
        selecting(
            "bextr r32,r32,r32",
            asm(|a| a.bextr(ebx, eax, ecx)),
            Code::VEX_Bextr_r32_rm32_r32,
            BEXTR_FLAGS,
            drawn_bextr_control(32, operand_mask(32)),
        ),
        selecting(
            "bextr r64,r64,r64",
            asm(|a| a.bextr(rbx, rax, rcx)),
            Code::VEX_Bextr_r64_rm64_r64,
            BEXTR_FLAGS,
            drawn_bextr_control(64, operand_mask(64)),
        ),
        selecting(
            "bextr r64 start and length drawn independently",
            asm(|a| {
                a.and(ecx, BEXTR_FIELDS_64)?;
                a.bextr(rbx, rax, rcx)
            }),
            Code::VEX_Bextr_r64_rm64_r64,
            BEXTR_FLAGS,
            drawn_bextr_control(64, u64::from(BEXTR_FIELDS_64)),
        ),
        selecting(
            "bextr r32 start and length drawn independently",
            asm(|a| {
                a.and(ecx, BEXTR_FIELDS_32)?;
                a.bextr(ebx, eax, ecx)
            }),
            Code::VEX_Bextr_r32_rm32_r32,
            BEXTR_FLAGS,
            drawn_bextr_control(32, u64::from(BEXTR_FIELDS_32)),
        ),
        form(
            "bextr r64 length of zero",
            asm(|a| {
                a.mov(ecx, BEXTR_LENGTH_ZERO)?;
                a.bextr(rbx, rax, rcx)
            }),
            Code::VEX_Bextr_r64_rm64_r64,
            BEXTR_FLAGS,
        ),
        form(
            "bextr r32 length of zero",
            asm(|a| {
                a.mov(ecx, BEXTR_LENGTH_ZERO)?;
                a.bextr(ebx, eax, ecx)
            }),
            Code::VEX_Bextr_r32_rm32_r32,
            BEXTR_FLAGS,
        ),
        form(
            "bextr r64 start beyond the width",
            asm(|a| {
                a.mov(ecx, BEXTR_START_PAST_64)?;
                a.bextr(rbx, rax, rcx)
            }),
            Code::VEX_Bextr_r64_rm64_r64,
            BEXTR_FLAGS,
        ),
        form(
            "bextr r64 start plus length beyond the width",
            asm(|a| {
                a.mov(ecx, BEXTR_OVERRUN_64)?;
                a.bextr(rbx, rax, rcx)
            }),
            Code::VEX_Bextr_r64_rm64_r64,
            BEXTR_FLAGS,
        ),
        form(
            "bextr r32 start plus length beyond the width",
            asm(|a| {
                a.mov(ecx, BEXTR_OVERRUN_32)?;
                a.bextr(ebx, eax, ecx)
            }),
            Code::VEX_Bextr_r32_rm32_r32,
            BEXTR_FLAGS,
        ),
        form(
            "bextr r64 ignores the control above bit 15",
            asm(|a| {
                a.mov(ecx, BEXTR_HIGH_BITS_IGNORED)?;
                a.bextr(rbx, rax, rcx)
            }),
            Code::VEX_Bextr_r64_rm64_r64,
            BEXTR_FLAGS,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 3. BLSI, BLSMSK, BLSR — three answers to the same question.
// ---------------------------------------------------------------------------

/// The three lowest-set-bit forms: isolate it, mask up to and including it,
/// reset it.
///
/// They share an input and differ in one arithmetic expression each, so a case
/// that runs one says nothing about the other two — and their **flags** differ
/// in three directions rather than one. `BLSI` sets CF when the source is
/// non-zero; `BLSMSK` and `BLSR` set it when the source is **zero**; and
/// `BLSMSK`'s ZF is cleared unconditionally where the other two derive it from
/// the result. remu64 had two of those three backwards and a hand-written test
/// agreed with each — see "What the silicon said" in the module header.
///
/// The last three rows drive the source to zero on **every** draw with `xor
/// ecx, ecx`, because zero is the defined corner all three disagree about and
/// waiting for `gen_value` to draw it would leave the corner tested on a
/// fraction of the run. The declared flags for those rows are the instruction's
/// own — `XOR` writes CF, PF, ZF, SF and OF, all of which the following
/// instruction then overwrites, and leaves AF undefined, which is out of
/// [`RESULT_FLAGS`] anyway.
#[test]
fn the_lowest_set_bit_forms() {
    if !host_has_bmi1() {
        return;
    }
    run(lowest_set_bit_forms());
}

/// The roster [`the_lowest_set_bit_forms`] runs. Split out so the whole-file
/// assertions can see what it claims.
fn lowest_set_bit_forms() -> Vec<Form> {
    vec![
        form(
            "blsi r32,r32",
            asm(|a| a.blsi(ebx, eax)),
            Code::VEX_Blsi_r32_rm32,
            RESULT_FLAGS,
        ),
        form(
            "blsi r64,r64",
            asm(|a| a.blsi(rbx, rax)),
            Code::VEX_Blsi_r64_rm64,
            RESULT_FLAGS,
        ),
        form(
            "blsmsk r32,r32",
            asm(|a| a.blsmsk(ebx, eax)),
            Code::VEX_Blsmsk_r32_rm32,
            RESULT_FLAGS,
        ),
        form(
            "blsmsk r64,r64",
            asm(|a| a.blsmsk(rbx, rax)),
            Code::VEX_Blsmsk_r64_rm64,
            RESULT_FLAGS,
        ),
        form(
            "blsr r32,r32",
            asm(|a| a.blsr(ebx, eax)),
            Code::VEX_Blsr_r32_rm32,
            RESULT_FLAGS,
        ),
        form(
            "blsr r64,r64",
            asm(|a| a.blsr(rbx, rax)),
            Code::VEX_Blsr_r64_rm64,
            RESULT_FLAGS,
        ),
        form(
            "blsi r64 of zero",
            asm(|a| {
                a.xor(ecx, ecx)?;
                a.blsi(rbx, rcx)
            }),
            Code::VEX_Blsi_r64_rm64,
            RESULT_FLAGS,
        ),
        form(
            "blsmsk r64 of zero",
            asm(|a| {
                a.xor(ecx, ecx)?;
                a.blsmsk(rbx, rcx)
            }),
            Code::VEX_Blsmsk_r64_rm64,
            RESULT_FLAGS,
        ),
        form(
            "blsr r64 of zero",
            asm(|a| {
                a.xor(ecx, ecx)?;
                a.blsr(rbx, rcx)
            }),
            Code::VEX_Blsr_r64_rm64,
            RESULT_FLAGS,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 4. BZHI — the clamp, and the CF that says it happened.
// ---------------------------------------------------------------------------

/// An index at or beyond the operand size leaves the value **unchanged** and
/// **sets CF**.
///
/// The value half of that is easy to get right by accident; the CF half is the
/// whole difference between "clamped" and "saturated", and a roster of small
/// indices never sets it. remu64 cleared CF unconditionally and a hand-written
/// test asserted that it should — see the module header.
///
/// Four fixed indices, because a drawn one reaches each corner only sometimes:
///
/// - **64 against a 64-bit operand** and **32 against a 32-bit one** — at the
///   width, so unchanged and CF set. These are the named cases for the trap.
/// - **40 against a 64-bit operand** — inside the width, so bits 63:40 are
///   cleared and CF is not set; the control that says the row above is about the
///   index and not about `BZHI` in general.
/// - **`0x1010`** — low byte 16, whole register 4112. An implementation that
///   read the index from more than bits 7:0 answers "beyond the width" where the
///   architecture answers "keep sixteen bits", and the two differ in the
///   destination *and* in CF.
/// - **0** — every bit cleared, the other end of the range.
#[test]
fn bzhi_clamps_and_says_so_in_cf() {
    if !host_has_bmi2() {
        return;
    }
    run(bzhi_forms());
}

/// The roster [`bzhi_clamps_and_says_so_in_cf`] runs. Split out so the
/// whole-file assertions can see what it claims.
fn bzhi_forms() -> Vec<Form> {
    vec![
        selecting(
            "bzhi r32,r32,r32",
            asm(|a| a.bzhi(ebx, eax, ecx)),
            Code::VEX_Bzhi_r32_rm32_r32,
            RESULT_FLAGS,
            SelectorReach::bzhi_index(32, RCX_INDEX, operand_mask(32)),
        ),
        selecting(
            "bzhi r64,r64,r64",
            asm(|a| a.bzhi(rbx, rax, rcx)),
            Code::VEX_Bzhi_r64_rm64_r64,
            RESULT_FLAGS,
            SelectorReach::bzhi_index(64, RCX_INDEX, operand_mask(64)),
        ),
        form(
            "bzhi r64 index beyond the width",
            asm(|a| {
                a.mov(ecx, 64u32)?;
                a.bzhi(rbx, rax, rcx)
            }),
            Code::VEX_Bzhi_r64_rm64_r64,
            RESULT_FLAGS,
        ),
        form(
            "bzhi r32 index beyond the width",
            asm(|a| {
                a.mov(ecx, 32u32)?;
                a.bzhi(ebx, eax, ecx)
            }),
            Code::VEX_Bzhi_r32_rm32_r32,
            RESULT_FLAGS,
        ),
        form(
            "bzhi r64 index inside the width",
            asm(|a| {
                a.mov(ecx, 40u32)?;
                a.bzhi(rbx, rax, rcx)
            }),
            Code::VEX_Bzhi_r64_rm64_r64,
            RESULT_FLAGS,
        ),
        form(
            "bzhi r64 index is only the low byte",
            asm(|a| {
                a.mov(ecx, 0x1010u32)?;
                a.bzhi(rbx, rax, rcx)
            }),
            Code::VEX_Bzhi_r64_rm64_r64,
            RESULT_FLAGS,
        ),
        form(
            "bzhi r64 index of zero",
            asm(|a| {
                a.mov(ecx, 0u32)?;
                a.bzhi(rbx, rax, rcx)
            }),
            Code::VEX_Bzhi_r64_rm64_r64,
            RESULT_FLAGS,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 5. PDEP and PEXT — the two bit shuffles, against sparse masks.
// ---------------------------------------------------------------------------

/// `PEXT` gathers the mask's selected source bits into the low end of the
/// result; `PDEP` scatters the low bits of the source into the mask's set
/// positions; both zero everything else.
///
/// The first four rows draw the mask, which is right for breadth — `gen_value`
/// produces 0, all-ones, the alternating patterns and `rng & rng`, which is
/// genuinely sparse — but the two masks it draws most eagerly are exactly the
/// two that prove nothing: with an all-ones mask both instructions are the
/// identity, and with a zero mask both produce zero. Neither separates a correct
/// implementation from a wrong one, and neither separates `PDEP` from `PEXT`.
///
/// So the last four rows fix [`SPARSE_MASK_64`] and [`SPARSE_MASK_32`] —
/// thirteen and seven set bits at irregular spacing. Against those the two
/// instructions produce different answers from the same operands, which is what
/// makes swapping them visible, and a single misplaced bit position is a
/// register divergence rather than a coincidence.
///
/// Both write **no flags**, so every row declares [`ALL`] six and the comparison
/// checks preservation against the six `gen_state` drew.
#[test]
fn pdep_and_pext_shuffle_bits() {
    if !host_has_bmi2() {
        return;
    }
    run(shuffle_forms());
}

/// The roster [`pdep_and_pext_shuffle_bits`] runs. Split out so the whole-file
/// assertions can see what it claims.
fn shuffle_forms() -> Vec<Form> {
    vec![
        form(
            "pdep r32,r32,r32",
            asm(|a| a.pdep(ebx, eax, ecx)),
            Code::VEX_Pdep_r32_r32_rm32,
            ALL,
        ),
        form(
            "pdep r64,r64,r64",
            asm(|a| a.pdep(rbx, rax, rcx)),
            Code::VEX_Pdep_r64_r64_rm64,
            ALL,
        ),
        form(
            "pext r32,r32,r32",
            asm(|a| a.pext(ebx, eax, ecx)),
            Code::VEX_Pext_r32_r32_rm32,
            ALL,
        ),
        form(
            "pext r64,r64,r64",
            asm(|a| a.pext(rbx, rax, rcx)),
            Code::VEX_Pext_r64_r64_rm64,
            ALL,
        ),
        form(
            "pdep r64 sparse mask",
            asm(|a| {
                a.mov(rcx, SPARSE_MASK_64)?;
                a.pdep(rbx, rax, rcx)
            }),
            Code::VEX_Pdep_r64_r64_rm64,
            ALL,
        ),
        form(
            "pext r64 sparse mask",
            asm(|a| {
                a.mov(rcx, SPARSE_MASK_64)?;
                a.pext(rbx, rax, rcx)
            }),
            Code::VEX_Pext_r64_r64_rm64,
            ALL,
        ),
        form(
            "pdep r32 sparse mask",
            asm(|a| {
                a.mov(ecx, SPARSE_MASK_32)?;
                a.pdep(ebx, eax, ecx)
            }),
            Code::VEX_Pdep_r32_r32_rm32,
            ALL,
        ),
        form(
            "pext r32 sparse mask",
            asm(|a| {
                a.mov(ecx, SPARSE_MASK_32)?;
                a.pext(ebx, eax, ecx)
            }),
            Code::VEX_Pext_r32_r32_rm32,
            ALL,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 6. MULX — two destinations, an implicit source, and one aliasing rule.
// ---------------------------------------------------------------------------

/// `MULX hi, lo, src` multiplies `RDX`/`EDX` — which appears in no operand — by
/// `src`, and writes the high half to the first explicit operand and the low
/// half to the second.
///
/// Three things are under test and each has its own row:
///
/// - the implicit `RDX` source, which is drawn like every other register, so a
///   handler that multiplied the wrong pair diverges immediately;
/// - the split, where `hi` and `lo` are distinct registers;
/// - **the aliasing rule**: when both explicit destinations name one register,
///   only the high half survives, because the SDM writes the low half first and
///   the high half second. That is architecture, not an edge case, and the row
///   for it is `mulx r64 into one register` (and its 32-bit twin).
///
/// `MULX` writes **no flags**, so every row declares [`ALL`] six.
#[test]
fn mulx_writes_two_destinations() {
    if !host_has_bmi2() {
        return;
    }
    run(mulx_forms());
}

/// The roster [`mulx_writes_two_destinations`] runs. Split out so the
/// whole-file assertions can see what it claims.
fn mulx_forms() -> Vec<Form> {
    vec![
        form(
            "mulx r32,r32,r32",
            asm(|a| a.mulx(ebx, ecx, esi)),
            Code::VEX_Mulx_r32_r32_rm32,
            ALL,
        ),
        form(
            "mulx r64,r64,r64",
            asm(|a| a.mulx(rbx, rcx, rsi)),
            Code::VEX_Mulx_r64_r64_rm64,
            ALL,
        ),
        form(
            "mulx r32 into one register",
            asm(|a| a.mulx(ebx, ebx, esi)),
            Code::VEX_Mulx_r32_r32_rm32,
            ALL,
        ),
        form(
            "mulx r64 into one register",
            asm(|a| a.mulx(rbx, rbx, rsi)),
            Code::VEX_Mulx_r64_r64_rm64,
            ALL,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 7. SARX, SHLX, SHRX, RORX — the flag-free shifts, and the count they mask.
// ---------------------------------------------------------------------------

/// The count is taken from a general register rather than CL, and it is still
/// masked — to five bits for a 32-bit operand and six for a 64-bit one.
///
/// The first six rows draw the count into RCX. That is worth having: `gen_value`
/// biases toward 0x1F, 0x20, 0x3F, 0x40 and 0xFF, so both mask boundaries and a
/// count of zero appear, and a count of zero is where a flag-writing
/// implementation is *most* nearly right and still wrong. The `RORX` rows take
/// [`COUNT_ABOVE_MASK`] as an immediate, which the assembler cannot shorten.
///
/// The six sequence rows pin the mask on **every** draw with the same 37: a
/// 32-bit operand must be shifted by 5 and a 64-bit one by 37, so no mask, a
/// `0x1F` mask everywhere and a `0x3F` mask everywhere are three visibly
/// different answers from one immediate. That is the one property these
/// instructions share with the legacy shifts, so a mutation that unmasked the
/// count reddens `shift_cond_forms.rs` and `shift_cond32.rs` too.
///
/// All four write **no flags**, so every row declares [`ALL`] six. See property
/// 1 in the module header, and [`flags_survive_the_flag_free_forms`] for the
/// case that makes the incoming flags a fixed adversarial pattern rather than a
/// drawn one.
#[test]
fn the_flag_free_shifts_mask_their_count() {
    if !host_has_bmi2() {
        return;
    }
    run(flag_free_shift_forms());
}

/// The roster [`the_flag_free_shifts_mask_their_count`] runs. Split out so the
/// whole-file assertions can see what it claims.
fn flag_free_shift_forms() -> Vec<Form> {
    vec![
        selecting(
            "sarx r32,r32,r32",
            asm(|a| a.sarx(ebx, eax, ecx)),
            Code::VEX_Sarx_r32_rm32_r32,
            ALL,
            drawn_shiftx_count(32),
        ),
        selecting(
            "sarx r64,r64,r64",
            asm(|a| a.sarx(rbx, rax, rcx)),
            Code::VEX_Sarx_r64_rm64_r64,
            ALL,
            drawn_shiftx_count(64),
        ),
        selecting(
            "shlx r32,r32,r32",
            asm(|a| a.shlx(ebx, eax, ecx)),
            Code::VEX_Shlx_r32_rm32_r32,
            ALL,
            drawn_shiftx_count(32),
        ),
        selecting(
            "shlx r64,r64,r64",
            asm(|a| a.shlx(rbx, rax, rcx)),
            Code::VEX_Shlx_r64_rm64_r64,
            ALL,
            drawn_shiftx_count(64),
        ),
        selecting(
            "shrx r32,r32,r32",
            asm(|a| a.shrx(ebx, eax, ecx)),
            Code::VEX_Shrx_r32_rm32_r32,
            ALL,
            drawn_shiftx_count(32),
        ),
        selecting(
            "shrx r64,r64,r64",
            asm(|a| a.shrx(rbx, rax, rcx)),
            Code::VEX_Shrx_r64_rm64_r64,
            ALL,
            drawn_shiftx_count(64),
        ),
        form(
            "rorx r32,r32,37",
            asm(|a| a.rorx(ebx, eax, COUNT_ABOVE_MASK)),
            Code::VEX_Rorx_r32_rm32_imm8,
            ALL,
        ),
        form(
            "rorx r64,r64,37",
            asm(|a| a.rorx(rbx, rax, COUNT_ABOVE_MASK)),
            Code::VEX_Rorx_r64_rm64_imm8,
            ALL,
        ),
        form(
            "sarx r32 count above the mask",
            asm(|a| {
                a.mov(ecx, COUNT_ABOVE_MASK as u32)?;
                a.sarx(ebx, eax, ecx)
            }),
            Code::VEX_Sarx_r32_rm32_r32,
            ALL,
        ),
        form(
            "sarx r64 count above the mask",
            asm(|a| {
                a.mov(ecx, COUNT_ABOVE_MASK as u32)?;
                a.sarx(rbx, rax, rcx)
            }),
            Code::VEX_Sarx_r64_rm64_r64,
            ALL,
        ),
        form(
            "shlx r32 count above the mask",
            asm(|a| {
                a.mov(ecx, COUNT_ABOVE_MASK as u32)?;
                a.shlx(ebx, eax, ecx)
            }),
            Code::VEX_Shlx_r32_rm32_r32,
            ALL,
        ),
        form(
            "shlx r64 count above the mask",
            asm(|a| {
                a.mov(ecx, COUNT_ABOVE_MASK as u32)?;
                a.shlx(rbx, rax, rcx)
            }),
            Code::VEX_Shlx_r64_rm64_r64,
            ALL,
        ),
        form(
            "shrx r32 count above the mask",
            asm(|a| {
                a.mov(ecx, COUNT_ABOVE_MASK as u32)?;
                a.shrx(ebx, eax, ecx)
            }),
            Code::VEX_Shrx_r32_rm32_r32,
            ALL,
        ),
        form(
            "shrx r64 count above the mask",
            asm(|a| {
                a.mov(ecx, COUNT_ABOVE_MASK as u32)?;
                a.shrx(rbx, rax, rcx)
            }),
            Code::VEX_Shrx_r64_rm64_r64,
            ALL,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 8. The trap: a flag-free instruction inside a region where every flag is set.
// ---------------------------------------------------------------------------

/// Every row here pops an RFLAGS image with **all six arithmetic flags set** and
/// then runs one of the five instructions that must write none of them.
///
/// This is the sharper form of property 1. The drawn flags `gen_state` supplies
/// are already distinctive, and a handler that wrote flags would have to
/// reproduce six random bits to survive them — which it fails to do within a few
/// draws. But "within a few draws" is a probabilistic claim, and this is not:
/// **no flag set derived from a result can have ZF and SF both set**, because a
/// zero result has SF clear and a negative one has ZF clear. So an
/// implementation that wrote flags at all is caught on the *first* draw, every
/// run, whatever the operands were.
///
/// `push`/`popfq` rather than a register move because RFLAGS has no other
/// writable path. Both engines are handed the same stack bytes and the harness
/// compares the whole scratch page, so the two-instruction preamble is inside
/// the comparison rather than beside it; RSP comes back where it started.
///
/// One row per flag-free mnemonic — `SHLX`, `SHRX`, `SARX`, `RORX`, `MULX`,
/// `PDEP`, `PEXT` — because they are seven separate handlers and each writes its
/// own flags or does not.
#[test]
fn flags_survive_the_flag_free_forms() {
    if !host_has_bmi2() {
        return;
    }
    run(flag_seeded_forms());
}

/// The roster [`flags_survive_the_flag_free_forms`] runs. Split out so the
/// whole-file assertions can see what it claims.
fn flag_seeded_forms() -> Vec<Form> {
    vec![
        form(
            "popfq all set; shlx r64 (flags must survive)",
            asm(|a| {
                a.push(FLAGS_ALL_SET)?;
                a.popfq()?;
                a.shlx(rbx, rax, rcx)
            }),
            Code::VEX_Shlx_r64_rm64_r64,
            ALL,
        ),
        form(
            "popfq all set; shrx r64 (flags must survive)",
            asm(|a| {
                a.push(FLAGS_ALL_SET)?;
                a.popfq()?;
                a.shrx(rbx, rax, rcx)
            }),
            Code::VEX_Shrx_r64_rm64_r64,
            ALL,
        ),
        form(
            "popfq all set; sarx r64 (flags must survive)",
            asm(|a| {
                a.push(FLAGS_ALL_SET)?;
                a.popfq()?;
                a.sarx(rbx, rax, rcx)
            }),
            Code::VEX_Sarx_r64_rm64_r64,
            ALL,
        ),
        form(
            "popfq all set; rorx r64 (flags must survive)",
            asm(|a| {
                a.push(FLAGS_ALL_SET)?;
                a.popfq()?;
                a.rorx(rbx, rax, COUNT_ABOVE_MASK)
            }),
            Code::VEX_Rorx_r64_rm64_imm8,
            ALL,
        ),
        form(
            "popfq all set; mulx r64 (flags must survive)",
            asm(|a| {
                a.push(FLAGS_ALL_SET)?;
                a.popfq()?;
                a.mulx(rbx, rcx, rsi)
            }),
            Code::VEX_Mulx_r64_r64_rm64,
            ALL,
        ),
        form(
            "popfq all set; pdep r64 (flags must survive)",
            asm(|a| {
                a.push(FLAGS_ALL_SET)?;
                a.popfq()?;
                a.pdep(rbx, rax, rcx)
            }),
            Code::VEX_Pdep_r64_r64_rm64,
            ALL,
        ),
        form(
            "popfq all set; pext r64 (flags must survive)",
            asm(|a| {
                a.push(FLAGS_ALL_SET)?;
                a.popfq()?;
                a.pext(rbx, rax, rcx)
            }),
            Code::VEX_Pext_r64_r64_rm64,
            ALL,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 9. Memory operands, in each of the three positions BMI puts one.
// ---------------------------------------------------------------------------

/// The same encodings with the `r/m` operand in memory rather than in a
/// register.
///
/// The census keys on `Code` and every row here shares one with a register form
/// above, so these close nothing new — they are here because the `r/m` operand
/// sits in a **different operand position** in each of the three BMI operand
/// shapes, and the address computation is reached through a VEX prefix that no
/// other GPR-width case in this directory exercises:
///
/// - operand 1 for `BEXTR`, `BZHI`, `SARX` and `RORX` (`dest, r/m, control`);
/// - operand 2 for `ANDN`, `PDEP` and `MULX` (`dest, src, r/m`);
/// - operand 1 for `BLSI`, whose form has only two operands.
///
/// The source is the shared scratch window, which the harness refills with fresh
/// RNG output every iteration and hands to both engines, exactly as
/// `alu_forms.rs`'s direction-bit rows do.
#[test]
fn memory_sources_in_every_operand_position() {
    if !host_has_bmi1() || !host_has_bmi2() {
        return;
    }
    run(memory_source_forms());
}

/// The roster [`memory_sources_in_every_operand_position`] runs. Split out so
/// the whole-file assertions can see what it claims.
fn memory_source_forms() -> Vec<Form> {
    vec![
        form(
            "andn r64,r64,m64",
            asm(|a| a.andn(rbx, rax, qword_ptr(rsp + X87_SRC_A))),
            Code::VEX_Andn_r64_r64_rm64,
            RESULT_FLAGS,
        ),
        selecting(
            "bextr r64,m64,r64",
            asm(|a| a.bextr(rbx, qword_ptr(rsp + X87_SRC_A), rcx)),
            Code::VEX_Bextr_r64_rm64_r64,
            BEXTR_FLAGS,
            drawn_bextr_control(64, operand_mask(64)),
        ),
        form(
            "blsi r64,m64",
            asm(|a| a.blsi(rbx, qword_ptr(rsp + X87_SRC_A))),
            Code::VEX_Blsi_r64_rm64,
            RESULT_FLAGS,
        ),
        selecting(
            "bzhi r64,m64,r64",
            asm(|a| a.bzhi(rbx, qword_ptr(rsp + X87_SRC_A), rcx)),
            Code::VEX_Bzhi_r64_rm64_r64,
            RESULT_FLAGS,
            SelectorReach::bzhi_index(64, RCX_INDEX, operand_mask(64)),
        ),
        form(
            "mulx r64,r64,m64",
            asm(|a| a.mulx(rbx, rcx, qword_ptr(rsp + X87_SRC_A))),
            Code::VEX_Mulx_r64_r64_rm64,
            ALL,
        ),
        form(
            "pdep r64,r64,m64",
            asm(|a| a.pdep(rbx, rax, qword_ptr(rsp + X87_SRC_A))),
            Code::VEX_Pdep_r64_r64_rm64,
            ALL,
        ),
        selecting(
            "sarx r64,m64,r64",
            asm(|a| a.sarx(rbx, qword_ptr(rsp + X87_SRC_A), rcx)),
            Code::VEX_Sarx_r64_rm64_r64,
            ALL,
            drawn_shiftx_count(64),
        ),
        form(
            "rorx r64,m64,37",
            asm(|a| a.rorx(rbx, qword_ptr(rsp + X87_SRC_A), COUNT_ABOVE_MASK)),
            Code::VEX_Rorx_r64_rm64_imm8,
            ALL,
        ),
    ]
}

// ---------------------------------------------------------------------------
// 10. The CODE32 twins.
// ---------------------------------------------------------------------------

/// A 32-bit roster under construction: the cases, the distinct encodings they
/// claim, and their names.
///
/// The `Code` is checked at construction rather than by a separate test —
/// [`verify_codes32`] decodes the assembled bytes back **at bitness 32** and
/// panics unless they are exactly the encodings the row names. That is
/// `stack32.rs`'s and `shift_cond32.rs`'s design, and it matters more in a
/// 32-bit roster than in a 64-bit one: the same mnemonic can encode differently
/// at the two bitnesses and the same bytes can decode as different instructions,
/// so a Mode32 case built without that check is the one way this design fails
/// silently.
#[derive(Default)]
struct Roster32 {
    cases: Vec<Case>,
    codes: BTreeSet<Code>,
    names: Vec<String>,
}

impl Roster32 {
    /// One single-instruction row.
    fn one(
        &mut self,
        name: &str,
        code: Code,
        flags: u64,
        f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) {
        self.push(name, code, flags, None, f);
    }

    /// One row whose behaviour is chosen by an operand it is handed, and which
    /// therefore declares the classes of that operand its draws have to reach.
    ///
    /// Built in this roster as well as in the 64-bit ones because the tally
    /// accumulates in both of the harness's draw loops: a Mode32 row that
    /// quietly carried no coverage requirement is the defect `Case::cl_max`
    /// refuses loudly.
    fn one_selecting(
        &mut self,
        name: &str,
        code: Code,
        flags: u64,
        selector: SelectorReach,
        f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) {
        self.push(name, code, flags, Some(selector), f);
    }

    fn push(
        &mut self,
        name: &str,
        code: Code,
        flags: u64,
        selector: Option<SelectorReach>,
        f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    ) {
        let bytes = asm32(f);
        verify_codes32(&bytes, name, &[code]);
        self.codes.insert(code);
        self.names.push(name.to_string());
        let case = Case::mode32(name, bytes).defined(flags);
        self.cases.push(match selector {
            Some(reach) => case.selector(reach),
            None => case,
        });
    }
}

/// The thirteen `CODE32` rows: the 32-bit twin of every BMI mnemonic.
///
/// Thirteen and not twenty-six, because 32-bit mode has no 64-bit operand and
/// the gap list says so — checked against the list rather than assumed.
///
/// # What this buys, and what it does not
///
/// Not the arithmetic and not the flags: the handlers do not branch on
/// `EngineMode`, they take their operand size from the decoded instruction, and
/// the 64-bit rosters above run every one of them against the silicon.
/// `shift_cond32.rs` makes that argument at length and it is the same argument
/// here. What is *not* shared is the decode — remu64 decodes at bitness 32
/// through a different iced table — and the dispatch, which is reached with
/// eight GPRs out of a state `narrow_to_mode32` builds. A VEX prefix at bitness
/// 32 is also where the `C4`/`C5` bytes stop being ambiguous with `LES`/`LDS`,
/// and nothing in this directory had ever decoded one in that mode.
///
/// Every row's destination is `EBX`, drawn full width and compared full width.
#[test]
fn bmi_at_bitness_32() {
    if !host_supports_mode32() || !host_has_bmi1() || !host_has_bmi2() {
        return;
    }
    let r = mode32_roster();
    let mut h = Harness::new();
    h.run_all(r.cases);
    h.finish();
}

/// The roster [`bmi_at_bitness_32`] runs. Split out so the whole-file
/// assertions can see what it claims — and building it is itself an assertion,
/// because `Roster32::one` verifies every row's encoding as it goes.
fn mode32_roster() -> Roster32 {
    let mut r = Roster32::default();

    r.one(
        "andn ebx,eax,ecx",
        Code::VEX_Andn_r32_r32_rm32,
        RESULT_FLAGS,
        |a| a.andn(ebx, eax, ecx),
    );
    r.one_selecting(
        "bextr ebx,eax,ecx",
        Code::VEX_Bextr_r32_rm32_r32,
        BEXTR_FLAGS,
        drawn_bextr_control(32, operand_mask(32)),
        |a| a.bextr(ebx, eax, ecx),
    );
    r.one("blsi ebx,eax", Code::VEX_Blsi_r32_rm32, RESULT_FLAGS, |a| {
        a.blsi(ebx, eax)
    });
    r.one(
        "blsmsk ebx,eax",
        Code::VEX_Blsmsk_r32_rm32,
        RESULT_FLAGS,
        |a| a.blsmsk(ebx, eax),
    );
    r.one("blsr ebx,eax", Code::VEX_Blsr_r32_rm32, RESULT_FLAGS, |a| {
        a.blsr(ebx, eax)
    });
    r.one_selecting(
        "bzhi ebx,eax,ecx",
        Code::VEX_Bzhi_r32_rm32_r32,
        RESULT_FLAGS,
        SelectorReach::bzhi_index(32, RCX_INDEX, operand_mask(32)),
        |a| a.bzhi(ebx, eax, ecx),
    );
    r.one("mulx ebx,ecx,esi", Code::VEX_Mulx_r32_r32_rm32, ALL, |a| {
        a.mulx(ebx, ecx, esi)
    });
    r.one("pdep ebx,eax,ecx", Code::VEX_Pdep_r32_r32_rm32, ALL, |a| {
        a.pdep(ebx, eax, ecx)
    });
    r.one("pext ebx,eax,ecx", Code::VEX_Pext_r32_r32_rm32, ALL, |a| {
        a.pext(ebx, eax, ecx)
    });
    r.one("rorx ebx,eax,37", Code::VEX_Rorx_r32_rm32_imm8, ALL, |a| {
        a.rorx(ebx, eax, COUNT_ABOVE_MASK)
    });
    r.one_selecting(
        "sarx ebx,eax,ecx",
        Code::VEX_Sarx_r32_rm32_r32,
        ALL,
        drawn_shiftx_count(32),
        |a| a.sarx(ebx, eax, ecx),
    );
    r.one_selecting(
        "shlx ebx,eax,ecx",
        Code::VEX_Shlx_r32_rm32_r32,
        ALL,
        drawn_shiftx_count(32),
        |a| a.shlx(ebx, eax, ecx),
    );
    r.one_selecting(
        "shrx ebx,eax,ecx",
        Code::VEX_Shrx_r32_rm32_r32,
        ALL,
        drawn_shiftx_count(32),
        |a| a.shrx(ebx, eax, ecx),
    );

    r
}

// ---------------------------------------------------------------------------
// The assertions that make the rest of this file mean anything.
// ---------------------------------------------------------------------------

/// Every 64-bit case above assembles to the encoding it names, and the bytes
/// decode with nothing left over.
///
/// The check is on the **last** instruction of the blob rather than the first,
/// because many of the cases are a short sequence whose subject is its final
/// instruction. Requiring the whole blob to decode is what stops a claim from
/// being satisfied by a prefix of it.
///
/// It matters more in this file than in most. `a.bextr(ebx, eax, ecx)` is
/// `VEX_Bextr_r32_rm32_r32` and `a.bextr(ebx, eax, 0x0810u32)` is
/// `Bextr_r32_rm32_imm32` — AMD's TBM instruction, a different encoding and a
/// different feature bit — from one spelling with a different argument type. A
/// roster that reached for the immediate form by accident would run an
/// instruction this host may not even have, and nothing but this test would say
/// so.
///
/// Every mismatch is collected rather than the first one panicking: when this
/// fails it usually fails for a whole group at once.
#[test]
fn the_bmi_roster_covers_the_encodings_it_claims() {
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
        "\n{} BMI case(s) do not assemble to the encoding they name:\n{}\n",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The 26 `CODE64` rows this batch is defined by, and no fewer.
///
/// The number is asserted rather than described: the batch is the `CODE64` half
/// of a census gap list — every BMI1 and BMI2 row in it — and a roster that
/// quietly lost one would leave that row uncovered while every test here still
/// passed. The census's covered floor is the real ratchet, but it catches a loss
/// as a number nobody can attribute; this catches it by name.
///
/// **26 exactly, with no "already covered" additions.** Unlike `alu_forms.rs`
/// and `shift_cond_forms.rs`, this file adds no row the census already called
/// covered: nothing else in this directory runs a BMI encoding at all, in a
/// sequence or otherwise, which is why all 26 were gaps in the first place.
#[test]
fn the_roster_claims_twenty_six_distinct_code64_encodings() {
    let claimed: BTreeSet<Code> = every_form().into_iter().map(|f| f.code).collect();
    assert_eq!(
        claimed.len(),
        26,
        "this file is the census's 26-row CODE64 BMI gap batch; it now claims \
         {} distinct encodings",
        claimed.len()
    );
}

/// The 13 `CODE32` rows, likewise.
///
/// It runs on every host, gate or no gate: the rows are *built* without
/// executing anything, so a machine that cannot enter compatibility mode still
/// checks that the roster is the size it says and that every row assembles, at
/// bitness 32, to the encoding it names.
#[test]
fn the_roster_claims_thirteen_distinct_code32_encodings() {
    let claimed = mode32_roster().codes;
    assert_eq!(
        claimed.len(),
        13,
        "this file is the census's 13-row CODE32 BMI gap batch; it now claims \
         {} distinct encodings",
        claimed.len()
    );
}

/// No two cases in this file share a name, across both bitnesses.
///
/// `seed_for` derives a case's entire RNG stream from its name, so two cases
/// with one name draw the *identical* input sequence: the second buys nothing,
/// and a divergence line cannot say which of the two produced it. Not
/// hypothetical and not rare — `avx.rs` carried `vmpsadbw ymm 0x38` under one
/// name in **four** separate tests, and `packed.rs` had `pminud` twice. Both
/// were found by the waves that tripped over them, which is what makes this
/// worth asserting rather than intending.
///
/// The cross-file half holds by construction: every name here begins with a BMI
/// mnemonic or with `popfq all set;`, and no other roster in this directory runs
/// a BMI instruction. The 32-bit names additionally spell concrete registers
/// where the 64-bit ones spell register classes, which is the convention
/// `shift_cond32.rs` uses against `shift_cond_forms.rs`.
#[test]
fn no_two_cases_in_this_file_share_a_name() {
    let mut seen = BTreeSet::new();
    let mut repeated = Vec::new();
    for name in every_form()
        .into_iter()
        .map(|f| f.name.to_string())
        .chain(mode32_roster().names)
    {
        if !seen.insert(name.clone()) {
            repeated.push(name);
        }
    }
    assert!(
        repeated.is_empty(),
        "these case names appear more than once, so they share an RNG stream: {repeated:?}"
    );
}

/// The union of every 64-bit roster in this file, for the assertions above.
///
/// Kept as a function rather than a shared constant because each roster is built
/// by running the assembler, and a `const` cannot.
fn every_form() -> Vec<Form> {
    let mut all = Vec::new();
    all.extend(andn_forms());
    all.extend(bextr_forms());
    all.extend(lowest_set_bit_forms());
    all.extend(bzhi_forms());
    all.extend(shuffle_forms());
    all.extend(mulx_forms());
    all.extend(flag_free_shift_forms());
    all.extend(flag_seeded_forms());
    all.extend(memory_source_forms());
    all
}

/// Data-only bridge: the actual roster and selector tally must generate the
/// inputs pinned by the fixed Win32 client. No native stub or engine is created.
/// This checks the draw schedule, not the result of executing an instruction.
#[test]
fn fixed_win32_capture_inputs_match_the_original_bmi_roster() {
    use crate::state::{Rng, gen_state};
    use crate::{
        DEFAULT_ITERS, DEFAULT_SEED, STACK_HI, STACK_LO, SelectorTally, apply_pins,
        narrow_to_mode32, seed_for,
    };
    for (seed, expected) in [
        (DEFAULT_SEED, 0xc92c1a97808fedb0u64),
        (12345, 0x79b41c869a2149bbu64),
    ] {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        let mut vector_hash = 0xcbf2_9ce4_8422_2325u64;
        let forms = mode32_roster();
        assert_eq!(forms.cases.len(), 13);
        let mut selecting = 0;
        for (id, case) in forms.cases.into_iter().enumerate() {
            assert_eq!(case.mxcsr, crate::state::MXCSR_DEFAULT);
            assert!(
                crate::mxcsr_sticky::compares(&case),
                "{} must compare MXCSR sticky bits",
                case.name
            );
            let mut rng = Rng::new(seed_for(seed, &case.name));
            let mut tally = case.selector.map(|reach| SelectorTally {
                name: case.name.clone(),
                reach,
                draws: 0,
                seen: 0,
            });
            for draw in 0..DEFAULT_ITERS {
                // No form uses a pointer; the client relocates the stack.
                let mut state =
                    narrow_to_mode32(&gen_state(&mut rng, 0x7c00, case.lanes, case.kind, false));
                apply_pins(&case, &mut state);
                if let Some(t) = &mut tally {
                    t.observe(&state);
                }
                for byte in (id as u32)
                    .to_le_bytes()
                    .into_iter()
                    .chain((draw as u32).to_le_bytes())
                    .chain(state.xmm[..8].iter().flat_map(|v| v.to_le_bytes()))
                    .chain(state.mxcsr.to_le_bytes())
                {
                    vector_hash =
                        (vector_hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
                }
                let words = [id as u32, draw as u32]
                    .into_iter()
                    .chain(state.gpr[..8].iter().map(|&v| v as u32))
                    .chain([state.rflags as u32]);
                for byte in words.flat_map(u32::to_le_bytes) {
                    hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
                }
                for _ in 0..(STACK_HI - STACK_LO).div_ceil(8) {
                    rng.next_u64();
                }
            }
            if let Some(t) = tally {
                selecting += 1;
                assert!(t.unmet().is_empty(), "{}: {:?}", case.name, t.unmet());
            }
        }
        assert_eq!(
            vector_hash,
            if seed == DEFAULT_SEED {
                0x73e0d76566071abb
            } else {
                0x5133cb5d64a0d6cf
            },
            "XMM/MXCSR input drift"
        );
        assert_eq!(selecting, 5);
        // Non-cryptographic drift check, not authentication. Both constants
        // come from reading the independent client input tuples in LE order.
        assert_eq!(hash, expected, "BMI32 input drift at seed {seed:#x}");
    }
}
