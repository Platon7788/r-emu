//! The encodings whose whole answer is a refusal — compared against the
//! hardware's refusal, which until now took the test process with it.
//!
//! # The sentence this file falsifies
//!
//! `oracle.rs`'s header, `main.rs`'s "Not covered, and why" and the census's
//! `faults inside the stub` exemption all said the same thing: *the stub is
//! executed in-process, so an exception it raises kills the test process
//! instead of failing a case.* Seven `CODE64` rows sat behind that sentence.
//!
//! It was true of the harness and it was never true of the machine. `veh.rs`
//! installs a vectored exception handler that runs before the process dies, on
//! the faulting thread, names the exception and resumes at the stub's recovery
//! pad. So the hardware's refusal is now a value, and this file is the roster
//! that puts it beside remu64's.
//!
//! # What a case here compares, and what it deliberately does not
//!
//! Both engines refuse, and **that pair is the whole comparison**: the host
//! raised an exception at the byte the case's blob puts its subject at, and
//! remu64 returned an `Err`. There are no registers to compare, because a stub
//! that faulted never reached its capture — `Harness::run_case` reads the fault
//! before it reads anything else for exactly that reason, and
//! `fault_divergence` is a separate function from `compare` because the two
//! are handed different evidence.
//!
//! What that comparison is *not* is a claim that the two engines agree about
//! the exception's number, the fault's class or the state at the fault. remu64
//! does not deliver exceptions; it stops and says why. So the comparison is
//! coarse, and saying so is part of it being honest: this is the difference
//! between "remu64 executes an encoding no processor executes" — which is what
//! it catches — and "remu64 raises the same vector Windows reports", which is
//! not a claim either engine makes.
//!
//! # Why every subject faults architecturally rather than usually
//!
//! `DivPlan` shapes a divisor so `#DE` **cannot** happen; these cases shape
//! their input so the fault **must**. Same rule, opposite sign, and the reason
//! is the same one: a subject that faults on most draws and not all of them
//! turns the remaining draws into two engines quietly agreeing about nothing,
//! which is the strongest-looking and emptiest green in the suite.
//!
//! `IRET` is where this bites. Its `#GP` depends on the frame it pops, and the
//! frame is the harness's drawn stack noise — a random selector is very
//! nearly always an invalid one, and "very nearly always" is not a property.
//! So each `IRET` case plants a **null CS** in the slot its width reads, which
//! the SDM makes an unconditional `#GP(0)`; the drawn bytes stay drawn
//! everywhere else in the frame.
//!
//! **And the harness cannot check that the planting is what did it**, which is
//! worth stating rather than leaving for a reader to discover. A case that
//! planted the null selector into the *wrong* slot would still fault, at the
//! same byte, with the same exception code, because the drawn selector it left
//! in place is invalid too — so neither `fault_divergence` nor `FaultTally`
//! can tell the two apart. What the planting buys is not detection, it is the
//! difference between a case that must fault and a case that merely does; the
//! offsets below are checked against the SDM's operand-size rule and nothing
//! else, and that is the whole of the evidence for them.
//!
//! # The four rows this covers, and the three it leaves
//!
//! Covered here, and removed from `oracle.rs`'s `FAULTS_INSIDE_THE_STUB`:
//! `UD2` and the three `IRET` widths (`IRETW`, `IRETD`, `IRETQ`). Each refuses
//! on both sides — `#UD` and `#GP` on silicon, `InvalidOpcode` and
//! `FaultsInUserMode` in remu64. Since hardening wave 3, `CLI`/`STI` at CPL 3
//! as well — see `the_interrupt_flag_instructions`.
//!
//! **`INT3`, `INT imm8` and `SYSCALL` stay exempt, and their reason changes
//! completely.** The net catches all three — measured: `int3` arrives as
//! `0x80000003`, `int 0x40` as `0xC0000005`, and `SYSCALL` does not fault at
//! all because it is a legal user-mode instruction that enters the kernel. The
//! obstacle was never the harness; it is that **remu64 delegates interrupts to
//! a hook and continues**. `execute_int`, `execute_int3` and `execute_syscall`
//! call `HookManager::on_interrupt` and return `Ok`, which is a deliberate
//! design — it is how a minidump trace emulates a syscall — and the
//! differential harness installs no hook. A case would therefore be red on
//! every draw for a design decision, and would be silenced by whoever hit it
//! next. That is the `RDTSC` argument, and `oracle.rs`'s exemption now makes
//! it in those words rather than in the harness's.
//!
//! # The defect this closed
//!
//! `XRSTOR` `#GP`s on an image whose MXCSR word sets a bit `MXCSR_MASK` calls
//! unimplemented, and remu64 masked the word and returned `Ok`. The divergence
//! was recorded open by P1.15, which found it the hard way — its first oracle
//! run died with an access violation, and the access violation *was* the
//! `#GP`. [`the_xrstor_reserved_mxcsr_word`] is that crash turned into a case:
//! the blob builds a well-formed standard-format header in the scratch page,
//! poisons the one word at +24, and asks for component 1. The engine fix is in
//! `system.rs`'s `xrstor_mxcsr`; the hand-written fallback, which is what would
//! hold on a host this roster skips, is `tests/xsave_state_test.rs`'s
//! `xrstor_refuses_an_image_whose_mxcsr_sets_a_reserved_bit`.
//!
//! # What it costs
//!
//! ~4 microseconds per draw that actually faults, against ~9 nanoseconds for a
//! call that does not — Windows' exception dispatch, measured before any of
//! this was written. At `DEFAULT_ITERS` that is about a millisecond per case,
//! so these rosters are run at the same iteration count as every other and
//! need no exception; at `REMU64_DIFF_ITERS=200000` they cost about a second
//! each, which is the number to remember before adding a hundred of them.

use iced_x86::code_asm::*;

use crate::avx::host_has_avx;
use crate::oracle::{STACK_HI, STACK_LO, STACK_OFF};
use crate::{Case, Harness, X87_SRC_A, asm};

/// The scratch-page slot the `XRSTOR` case builds its image in: 576 bytes of
/// standard-format area, 64-byte aligned as the instruction requires.
///
/// `-0x800` from the entry RSP is `oracle::STACK_LO`, the bottom of the
/// compared window, and the data page is page-aligned so the sum is 64-byte
/// aligned too.
///
/// The area runs to `-0x5C0` and so spans `X87_SRC_A` and `X87_SRC_B`, which is
/// harmless and worth saying rather than leaving for someone to trip over: a
/// case owns the whole window for its own draws, and those two slots are
/// planted only for a case that declared `Case::from_memory`, which this one
/// has not. `xsave.rs`'s `XS_NOISE` starts at the same offset for the same
/// reason.
const XR_AREA: i32 = -0x800;

/// The poisoned word: bit 16 is the first one `MXCSR_MASK` (measured
/// `0x0000_FFFF` on this host by `tests/mxcsr_mask_test.rs`) calls
/// unimplemented, over an otherwise ordinary default MXCSR. Distinct from the
/// `0x1F80` the harness installs and from `xsave.rs`'s three planted values,
/// so a report naming it cannot be confused with any of them.
const XR_RESERVED_MXCSR: i32 = 0x0001_1F80;

fn run(cases: Vec<Case>) {
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `UD2`: the one encoding whose entire specification is that it is not one.
///
/// The cleanest case in the file, and the reason it is first: no frame to
/// plant, no state to shape, no input on which it does anything else. The host
/// answers `ILLEGAL_INSTRUCTION`, remu64 answers `InvalidOpcode`, and before
/// `veh.rs` the first of those two was a crash.
/// `CLFLUSH` and `CLFLUSHOPT` of a line no page backs: the SDM subjects both
/// to the faults of a byte load, so the host raises an access violation at the
/// flush and remu64 must refuse it too. Address 0x10 is in the null page,
/// which Windows never maps and the harness never maps. Until 2026-12-10
/// remu64 flushed nothing and checked nothing, and ran on.
#[test]
fn the_cache_line_flush_of_an_unmapped_line() {
    run(vec![
        Case::new("clflush [0x10]", asm(|a| a.clflush(byte_ptr(0x10u64)))).faulting(),
        Case::new(
            "clflushopt [0x10]",
            asm(|a| a.clflushopt(byte_ptr(0x10u64))),
        )
        .faulting(),
    ]);
}

#[test]
fn the_undefined_opcode() {
    run(vec![Case::new("ud2", asm(|a| a.ud2())).faulting()]);
}

/// The three `IRET` widths, each over a frame with a **null CS** planted in
/// the slot that width reads.
///
/// remu64 refuses all three unconditionally — `execute_iret` returns
/// `FaultsInUserMode` whatever the stack holds, on the argument that reaching
/// one in a user-mode trace means an exception frame the engine never built.
/// This is what says the hardware refuses them too, rather than leaving that
/// half of the claim unmeasured.
///
/// The CS slot moves with the operand size and nothing else does: `IRETQ`
/// pops eight-byte slots so CS is at `+8`, `IRETD` four-byte slots so CS is at
/// `+4`, and the 16-bit `IRET` two-byte slots so CS is at `+2`. Getting that
/// offset wrong would leave the drawn noise in the selector, which is invalid
/// too — so the case would stay green and no check in this harness would say
/// otherwise. See this file's header: these three numbers rest on the SDM,
/// not on a measurement.
///
/// The selector is planted by [`Case::zeroing`] rather than by a `mov` in
/// front of the `IRET`, so each case's blob is the instruction and nothing
/// else. That is not tidiness: a preamble would make these three **sequence-
/// only** rows in the census — coverage of scaffolding rather than of a case's
/// own subject — for the sake of a store that is part of the input, not part
/// of what is being tested.
#[test]
fn the_interrupt_returns() {
    run(vec![
        Case::new("iretq (null CS in the frame)", asm(|a| a.iretq()))
            .zeroing(8, 8)
            .faulting(),
        Case::new("iretd (null CS in the frame)", asm(|a| a.iretd()))
            .zeroing(4, 4)
            .faulting(),
        Case::new("iret (16-bit, null CS in the frame)", asm(|a| a.iret()))
            .zeroing(2, 2)
            .faulting(),
    ]);
}

/// `CLI` and `STI`: IOPL-gated, and the whole of user mode is above IOPL.
///
/// At CPL 3 with IOPL 0 -- every user-mode process -- both raise `#GP(0)`,
/// which Windows reports as `STATUS_PRIVILEGED_INSTRUCTION` and the host's
/// fault net catches. remu64 has to refuse too, and before these rows it
/// flipped `IF` instead: `execute_cli` and `execute_sti` were the only two
/// privileged handlers that ran as if the guest were ring 0, while `IN`/`OUT`
/// faulted and `POPF` kept `IF` at the same privilege. A guest whose `cli`
/// succeeded would then read back an `IF` no `POPF` could change, which is a
/// machine that exists nowhere. `x86_legacy_opcodes_test.rs` pins the `Err`
/// variant and the untouched flag by hand; this is the half that says silicon
/// refuses too.
#[test]
fn the_interrupt_flag_instructions() {
    run(vec![
        // CLI/STI are IOPL-gated: at CPL 3 with IOPL 0 -- every user-mode process --
        // both raise #GP(0). The host's fault net catches STATUS_PRIVILEGED_INSTRUCTION;
        // remu64 has to refuse too, and before this row it flipped IF instead.
        Case::new("cli at CPL 3", asm(|a| a.cli())).faulting(),
        Case::new("sti at CPL 3", asm(|a| a.sti())).faulting(),
    ]);
}

/// `XRSTOR64` over an image whose MXCSR word sets a reserved bit: the open
/// defect this task was given, closed against the hardware that raises it.
///
/// The blob builds the image rather than trusting the page: eight stores zero
/// the 64 header bytes — `XSTATE_BV`, `XCOMP_BV` and the 48 reserved ones, all
/// three of which `XRSTOR` refuses independently, so leaving any of them as
/// drawn noise would fault for the wrong reason and the case would pass while
/// testing something else entirely. Then the one word at +24 is poisoned and
/// component 1 is requested.
///
/// `XSTATE_BV[1]` stays **clear** on purpose. In a standard-format image MXCSR
/// is loaded from +24 whenever `RFBM[1]` or `RFBM[2]` is set and regardless of
/// `XSTATE_BV[1]` — that rule is `system.rs`'s `MXCSR_IS_ASKED_FOR`, measured
/// by `xsave.rs` — so this case reaches the load through the arm where the
/// component itself is being *initialised*, which is the harder of the two
/// arms and the one a plausible wrong handler skips. The defect the case was
/// written for is the masking — `& MXCSR_MASK` where the SDM says `#GP` — but
/// a handler that regressed `MXCSR_IS_ASKED_FOR` back to reading MXCSR only
/// alongside component 1 would fail here as well, for free, because both
/// regressions end with remu64 completing an encoding the hardware refused.
#[test]
fn the_xrstor_reserved_mxcsr_word() {
    run(vec![
        Case::new(
            "xrstor64 over an image whose MXCSR sets a reserved bit",
            asm(|a| {
                a.xor(eax, eax)?;
                for slot in (512..576).step_by(8) {
                    a.mov(qword_ptr(rsp + (XR_AREA + slot)), rax)?;
                }
                a.mov(dword_ptr(rsp + (XR_AREA + 24)), XR_RESERVED_MXCSR)?;
                a.mov(eax, 2u32)?;
                a.xor(edx, edx)?;
                a.xrstor64(ptr(rsp + XR_AREA))
            }),
        )
        .faulting(),
    ]);
}

// ---------------------------------------------------------------------------
// The alignment `#GP`, and the rule that was established by execution.
// ---------------------------------------------------------------------------

/// Eight bytes past a sixteen-byte boundary: `X87_SRC_A + 8`, so
/// `data_base + 0x508`.
///
/// **Eight, and not one, and that is the whole point of the number.** An odd
/// address is refused by any alignment check at all, including a wrong one
/// that made the requirement 2, 4 or 8; an address at `+8` is refused by a
/// check that requires 16 and accepted by every weaker one. So a mutation that
/// writes `& 7` where the family needs `& 15` shows up here as remu64
/// completing an encoding the hardware refused — the finding — rather than as
/// a green run.
///
/// The whole 16 bytes from here are inside the compared stack window, which
/// [`the_misaligned_slots_are_misaligned_by_the_right_amount`] checks rather
/// than leaving to arithmetic in a doc comment.
const MIS_16: i32 = X87_SRC_A + 8;

/// Sixteen bytes past a thirty-two-byte boundary: `X87_SRC_A + 16`, so
/// `data_base + 0x510` — **16-byte aligned and not 32-byte aligned**.
///
/// This is the address that separates the two widths, and it is the only one
/// in the suite that can. A VEX.256 form must refuse it; a VEX.128 form must
/// *accept* it, which is what `final_forms.rs`'s and `vex_vector_forms.rs`'s
/// `A`-form rows now say from the other side. A check that skipped the 256-bit
/// width — or applied 16 to it — is green everywhere else and red here.
const MIS_32: i32 = X87_SRC_A + 16;

/// Thirty-two bytes past a sixty-four-byte boundary: `X87_SRC_A + 32`, so
/// `data_base + 0x520` — **32-byte aligned and not 64-byte aligned**.
///
/// The XSAVE family's own separator. `XSAVE`, `XSAVEC` and `XRSTOR` require 64
/// and every vector form in this file requires at most 32, so this is the one
/// address at which the two rules disagree: a check that gave the state-save
/// family the 32 its widest neighbour uses is green at [`MIS_16`] and
/// [`MIS_32`] and red only here.
const MIS_64: i32 = X87_SRC_A + 32;

/// The rule this file measured, before any of it was implemented, and the
/// three answers it would have been easy to assume and be wrong about.
///
/// A standalone probe assembled each encoding at displacements 0, 1, 4, 8, 16
/// and 32 from a 64-byte-aligned page and ran it under the same kind of
/// vectored handler `veh.rs` installs. What came back:
///
/// ```text
///   movaps/movapd/movdqa m128       fault at 1, 4, 8      not at 0, 16, 32
///   movntps/movntpd/movntdq m128    fault at 1, 4, 8      not at 0, 16, 32
///   movntdqa xmm, m128              fault at 1, 4, 8      not at 0, 16, 32
///   movups/movupd/movdqu/lddqu      fault nowhere
///   movnti m32/m64, r               fault nowhere
///   VEX.128 vmova* / vmovnt*        fault at 1, 4, 8      not at 0, 16, 32
///   VEX.128 vmovu* / vlddqu         fault nowhere
///   VEX.256 vmova* / vmovnt*        fault at 1, 4, 8, 16  not at 0, 32
///   VEX.256 vmovu*                  fault nowhere
///   EVEX.128/256 unmasked vmova*    as the VEX form of the same width
///   EVEX vmova*/vmovdqa32 {k1}      fault only when the opmask is NON-ZERO
///   EVEX vmovdqu32 {k1}             fault nowhere
/// ```
///
/// Three of those lines are the ones worth having run rather than read:
///
/// * **`MOVNTDQA` is a load and it faults.** Grouping the non-temporal family
///   as "stores that carry a hint" and giving the load a pass would be wrong.
/// * **`MOVNTI` does not fault at either width**, so the non-temporal family
///   does not have one rule. It is the member whose source is a GPR, and
///   `execute_movnti` routes it through the ordinary operand path, which is
///   what makes remu64 right about it for free.
/// * **An EVEX aligned move with an all-zero opmask does not fault at any
///   misalignment**, and one with any element enabled faults on the *whole*
///   operand's alignment — `k1 = 0x5` on a `ymm` destination, which enables
///   only elements inside the low 16 bytes, still refuses a 16-byte-aligned
///   address. So masking suppresses the check entirely or not at all; it does
///   not narrow it. Nothing in remu64 has to model that, because
///   `engine/evex.rs`'s guard refuses every masked encoding before a handler
///   sees it — but a wave that lifts the guard will need the rule, and this is
///   where it is written down.
///
/// The `#GP` reaches user mode as `0xC0000005`, like every other one in this
/// file; `FaultTally` is what pins that each case below produced exactly one
/// `(code, offset)` pair across all of its draws.
#[test]
fn the_misaligned_slots_are_misaligned_by_the_right_amount() {
    let at16 = (STACK_OFF as i64 + MIS_16 as i64) as u64;
    assert_eq!(
        at16 % 16,
        8,
        "MIS_16 is at {at16:#x}, which a check requiring only 8 bytes would \
         accept — so these cases would be green with the wrong constant \
         compiled in"
    );
    let at32 = (STACK_OFF as i64 + MIS_32 as i64) as u64;
    assert_eq!(
        at32 % 16,
        0,
        "MIS_32 at {at32:#x} must be legal at 128 bits"
    );
    assert_ne!(
        at32 % 32,
        0,
        "MIS_32 at {at32:#x} must be illegal at 256 bits, or the width half of \
         the rule is untested"
    );
    let at64 = (STACK_OFF as i64 + MIS_64 as i64) as u64;
    assert_eq!(
        at64 % 32,
        0,
        "MIS_64 at {at64:#x} must be legal at every vector width, or the XSAVE \
         rows below would be green with 32 compiled in where the family needs \
         64"
    );
    assert_ne!(
        at64 % 64,
        0,
        "MIS_64 at {at64:#x} must be illegal to the XSAVE family, which is the \
         only thing those rows measure"
    );
    // Every slot, at the widest access any case below makes through it.
    for (what, at, width) in [
        ("MIS_16", at16, 16u64),
        ("MIS_32", at32, 32),
        ("MIS_64", at64, 32),
    ] {
        assert!(
            at >= STACK_LO as u64 && at + width <= STACK_HI as u64,
            "{what} addresses [{at:#x}, {:#x}), which is not inside the \
             compared window [{STACK_LO:#x}, {STACK_HI:#x})",
            at + width
        );
    }
}

/// The legacy 128-bit aligned moves and the whole non-temporal family, each at
/// an address eight bytes past a sixteen-byte boundary.
///
/// # Which case pins which direction
///
/// These ten pin the **positive** direction only: remu64 must refuse what the
/// hardware refuses. On their own they are satisfied by an engine that refuses
/// *everything*, which would be a worse defect than the one they close — a
/// guest that ran correctly before would halt on a legal `MOVUPS` with an
/// error indistinguishable from a real fault. The negative direction is pinned
/// elsewhere on purpose, by rows that were already there and by two sets that
/// were not:
///
/// | direction | what pins it |
/// | --- | --- |
/// | the `A` and `NT` forms **refuse** a misaligned operand | this roster and [`the_vex_aligned_moves_refuse_a_misaligned_operand`] |
/// | every **other** legacy form with a 128-bit operand refuses one | [`the_type_2_forms_beyond_the_move_family_refuse_a_misaligned_operand`] |
/// | the **VEX twin** of one of those accepts one | [`the_type_4_forms_accept_a_misaligned_operand`] |
/// | the `U` forms **accept** one | `final_forms.rs`'s `MEM_UNALIGNED` rows and `vex_vector_forms.rs`'s `UNALIGNED_SRC`/`UNALIGNED_DST` rows |
/// | the `A` forms **accept** a merely 16-byte-aligned one | `final_forms.rs`'s `MEM_HALF` rows and `vex_vector_forms.rs`'s `MIN_ALIGNED_*` rows — new, because every aligned slot in this suite was 32-byte aligned and an over-strict 32-byte check would have sailed through all of them |
/// | `MOVNTI` accepts any address | `packed.rs`'s two `movnti` rows |
/// | a register-to-register `A` form is legal at any register value | `avx.rs`'s and `final_forms.rs`'s register rows |
///
/// `MOVNTDQA` is here as a **load**, which is the line of the measurement most
/// worth not having guessed.
#[test]
fn the_aligned_packed_moves_refuse_a_misaligned_operand() {
    run(vec![
        Case::new(
            "movaps xmm,m128 misaligned",
            asm(|a| a.movaps(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "movaps m128,xmm misaligned",
            asm(|a| a.movaps(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "movapd xmm,m128 misaligned",
            asm(|a| a.movapd(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "movapd m128,xmm misaligned",
            asm(|a| a.movapd(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "movdqa xmm,m128 misaligned",
            asm(|a| a.movdqa(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "movdqa m128,xmm misaligned",
            asm(|a| a.movdqa(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "movntps m128,xmm misaligned",
            asm(|a| a.movntps(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "movntpd m128,xmm misaligned",
            asm(|a| a.movntpd(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "movntdq m128,xmm misaligned",
            asm(|a| a.movntdq(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "movntdqa xmm,m128 misaligned",
            asm(|a| a.movntdqa(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
    ]);
}

/// The VEX.128 forms at the same address, and the VEX.256 forms at one that is
/// legal for VEX.128 and not for VEX.256.
///
/// One test rather than two, because the pairing is the point: every 256-bit
/// row here addresses `MIS_32`, which its 128-bit twin above accepts. A check
/// that used 16 bytes for both widths, or skipped the wider one, leaves the
/// first half green and the second half red — and the report names the case,
/// so the reader is told which width was got wrong rather than that "the
/// alignment cases failed".
///
/// Gated on AVX for the ordinary reason `avx.rs` gives: a VEX encoding on a
/// host without it raises `#UD`, which the net would catch and report at the
/// right byte with the wrong exception code — a manufactured divergence rather
/// than a missing feature. The gate is counted, and `REMU64_REQUIRE_AVX=1`,
/// which `cargo xtask gate` sets, turns the skip into a failure. That is the
/// **zero-cap** on this roster's "could not measure" bucket; the **floor** on
/// what it did measure is [`the_alignment_roster_has_not_shrunk`], and a
/// mechanism with only one of the two is the shape that ships a population
/// that entirely skipped and stays green.
#[test]
fn the_vex_aligned_moves_refuse_a_misaligned_operand() {
    if !host_has_avx() {
        return;
    }
    run(vex_alignment_cases());
}

/// The VEX rows, built separately so [`the_alignment_roster_has_not_shrunk`]
/// can count them on a host that cannot run them.
fn vex_alignment_cases() -> Vec<Case> {
    vec![
        // --- VEX.128: 16 bytes, exactly as the legacy forms above.
        Case::new(
            "vmovaps xmm,m128 misaligned",
            asm(|a| a.vmovaps(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "vmovaps m128,xmm misaligned",
            asm(|a| a.vmovaps(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "vmovapd xmm,m128 misaligned",
            asm(|a| a.vmovapd(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "vmovapd m128,xmm misaligned",
            asm(|a| a.vmovapd(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "vmovdqa xmm,m128 misaligned",
            asm(|a| a.vmovdqa(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "vmovdqa m128,xmm misaligned",
            asm(|a| a.vmovdqa(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "vmovntps m128,xmm misaligned",
            asm(|a| a.vmovntps(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "vmovntpd m128,xmm misaligned",
            asm(|a| a.vmovntpd(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "vmovntdq m128,xmm misaligned",
            asm(|a| a.vmovntdq(xmmword_ptr(rsp + MIS_16), xmm0)),
        )
        .faulting(),
        Case::new(
            "vmovntdqa xmm,m128 misaligned",
            asm(|a| a.vmovntdqa(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        // --- VEX.256: 32 bytes, at an address every row above accepts.
        Case::new(
            "vmovaps ymm,m256 16-byte aligned",
            asm(|a| a.vmovaps(ymm0, ymmword_ptr(rsp + MIS_32))),
        )
        .faulting(),
        Case::new(
            "vmovaps m256,ymm 16-byte aligned",
            asm(|a| a.vmovaps(ymmword_ptr(rsp + MIS_32), ymm0)),
        )
        .faulting(),
        Case::new(
            "vmovapd ymm,m256 16-byte aligned",
            asm(|a| a.vmovapd(ymm0, ymmword_ptr(rsp + MIS_32))),
        )
        .faulting(),
        Case::new(
            "vmovapd m256,ymm 16-byte aligned",
            asm(|a| a.vmovapd(ymmword_ptr(rsp + MIS_32), ymm0)),
        )
        .faulting(),
        Case::new(
            "vmovdqa ymm,m256 16-byte aligned",
            asm(|a| a.vmovdqa(ymm0, ymmword_ptr(rsp + MIS_32))),
        )
        .faulting(),
        Case::new(
            "vmovdqa m256,ymm 16-byte aligned",
            asm(|a| a.vmovdqa(ymmword_ptr(rsp + MIS_32), ymm0)),
        )
        .faulting(),
        Case::new(
            "vmovntps m256,ymm 16-byte aligned",
            asm(|a| a.vmovntps(ymmword_ptr(rsp + MIS_32), ymm0)),
        )
        .faulting(),
        Case::new(
            "vmovntpd m256,ymm 16-byte aligned",
            asm(|a| a.vmovntpd(ymmword_ptr(rsp + MIS_32), ymm0)),
        )
        .faulting(),
        Case::new(
            "vmovntdq m256,ymm 16-byte aligned",
            asm(|a| a.vmovntdq(ymmword_ptr(rsp + MIS_32), ymm0)),
        )
        .faulting(),
        Case::new(
            "vmovntdqa ymm,m256 16-byte aligned",
            asm(|a| a.vmovntdqa(ymm0, ymmword_ptr(rsp + MIS_32))),
        )
        .faulting(),
    ]
}

/// The rest of exception type 2: the 163 legacy encodings that are **not** in
/// the move family and refuse a misaligned operand exactly as it does, plus
/// the four `FXSAVE`/`FXRSTOR` forms and the six `XSAVE` ones, represented
/// here by one row per handler file.
///
/// # Why representatives, and where the population is covered instead
///
/// The move family is eleven mnemonics and can be enumerated in a roster. The
/// rest of type 2 is 163 legacy encodings and ten state-save ones, and the
/// type-4 forms they must *not* be confused with are another 807 — a roster of
/// that size is neither writable nor readable, and a roster of
/// *representatives* cannot say which of the 980 it left out. So the population is covered by execution in
/// `tests/alignment_rule.rs`, which asks the host and remu64 the same question
/// for all 1,026 encodings at five displacements and compares the two answers
/// as an equality.
///
/// These rows are what the *differential harness* carries, and they earn their
/// place by being a different measurement rather than a smaller one: they run
/// inside a stub, over drawn state, with the fault compared through the same
/// [`veh`](crate::veh) net every other case here uses. One per handler file,
/// because the check they exercise is a single choke point
/// (`calculate_memory_address`) and the thing that could bypass it is a family
/// whose handler computes an address some other way.
///
/// `XSAVE` and `XRSTOR` address [`MIS_64`] rather than [`MIS_16`], because 64
/// is their requirement and an address that is merely misaligned would be
/// refused by a wrong constant too. They are the only rows here with a
/// preamble: `EDX:EAX` is the request mask, and zeroing it leaves the
/// alignment as the one thing that can still refuse the instruction — the same
/// shaping the `IRET` rows do with a null CS, for the same reason.
#[test]
fn the_type_2_forms_beyond_the_move_family_refuse_a_misaligned_operand() {
    run(vec![
        // sse_arithmetic.rs
        Case::new(
            "addps xmm,m128 misaligned",
            asm(|a| a.addps(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "divpd xmm,m128 misaligned",
            asm(|a| a.divpd(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "sqrtps xmm,m128 misaligned",
            asm(|a| a.sqrtps(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "haddps xmm,m128 misaligned",
            asm(|a| a.haddps(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        // sse_logical.rs
        Case::new(
            "andnps xmm,m128 misaligned",
            asm(|a| a.andnps(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "orpd xmm,m128 misaligned",
            asm(|a| a.orpd(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        // packed_integer.rs
        Case::new(
            "paddb xmm,m128 misaligned",
            asm(|a| a.paddb(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "pmuludq xmm,m128 misaligned",
            asm(|a| a.pmuludq(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "psadbw xmm,m128 misaligned",
            asm(|a| a.psadbw(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        // packed_shuffle.rs
        Case::new(
            "pshufd xmm,m128,imm8 misaligned",
            asm(|a| a.pshufd(xmm0, xmmword_ptr(rsp + MIS_16), 0x1Bu32)),
        )
        .faulting(),
        Case::new(
            "punpcklbw xmm,m128 misaligned",
            asm(|a| a.punpcklbw(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "palignr xmm,m128,imm8 misaligned",
            asm(|a| a.palignr(xmm0, xmmword_ptr(rsp + MIS_16), 3u32)),
        )
        .faulting(),
        // packed_misc.rs
        Case::new(
            "ptest xmm,m128 misaligned",
            asm(|a| a.ptest(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "pmaxud xmm,m128 misaligned",
            asm(|a| a.pmaxud(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "mpsadbw xmm,m128,imm8 misaligned",
            asm(|a| a.mpsadbw(xmm0, xmmword_ptr(rsp + MIS_16), 0x38u32)),
        )
        .faulting(),
        // sse_conversion.rs / packed_conversion.rs
        Case::new(
            "cvtps2dq xmm,m128 misaligned",
            asm(|a| a.cvtps2dq(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "cvtpd2ps xmm,m128 misaligned",
            asm(|a| a.cvtpd2ps(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .faulting(),
        // comparison.rs
        Case::new(
            "cmpps xmm,m128,imm8 misaligned",
            asm(|a| a.cmpps(xmm0, xmmword_ptr(rsp + MIS_16), 0u32)),
        )
        .faulting(),
        // x87.rs — a 512-byte region, and 16 is still the requirement.
        Case::new(
            "fxsave m512byte misaligned",
            asm(|a| a.fxsave(ptr(rsp + MIS_16))),
        )
        .faulting(),
        Case::new(
            "fxrstor m512byte misaligned",
            asm(|a| a.fxrstor(ptr(rsp + MIS_16))),
        )
        .faulting(),
        // system.rs — 64, at an address every vector rule above accepts.
        Case::new(
            "xsave (32-byte aligned, RFBM 0)",
            asm(|a| {
                a.xor(eax, eax)?;
                a.xor(edx, edx)?;
                a.xsave(ptr(rsp + MIS_64))
            }),
        )
        .faulting(),
        Case::new(
            "xrstor (32-byte aligned, RFBM 0)",
            asm(|a| {
                a.xor(eax, eax)?;
                a.xor(edx, edx)?;
                a.xrstor(ptr(rsp + MIS_64))
            }),
        )
        .faulting(),
    ]);
}

/// The other direction, and the one an over-eager check breaks: encodings that
/// take a 128- or 256-bit memory operand and **do not** fault on a misaligned
/// one.
///
/// # Why these carry more weight than the faulting rows
///
/// A `#GP` remu64 fails to raise is a wrong answer that looks right. A `#GP` it
/// raises where the hardware does not is worse: it is indistinguishable from a
/// real fault, and it halts a guest that was working. The rows above are
/// satisfied by an engine that refuses *everything*; these are what say it does
/// not.
///
/// Every row here addresses [`MIS_16`], which is misaligned at 16 **and** at
/// 32, so the 256-bit rows are refused by a wrong check at either width.
///
/// The legacy rows are the interesting half. `MASKMOVDQU` writes through a
/// 16-byte operand and does not fault; `PCMPISTRI` and `PCMPISTRM` take an
/// explicit `m128` and do not either. All three sit inside the same 16-byte
/// legacy population as `PADDB`, so a rule that said "legacy plus 128 bits
/// means aligned" would be wrong about exactly them — which is why
/// `Engine::required_operand_alignment` carries a list rather than a rule about
/// names, and why the list was measured.
///
/// `MASKMOVDQU`'s destination is `DS:[RDI]`, so its row is the one with a
/// preamble; the `lea` is scaffolding and the case is a sequence, which the
/// census counts as such.
#[test]
fn the_type_4_forms_accept_a_misaligned_operand() {
    run(vec![
        Case::new(
            "pcmpistri xmm,m128,imm8 misaligned",
            asm(|a| a.pcmpistri(xmm0, xmmword_ptr(rsp + MIS_16), 0u32)),
        ),
        Case::new(
            "pcmpistrm xmm,m128,imm8 misaligned",
            asm(|a| a.pcmpistrm(xmm0, xmmword_ptr(rsp + MIS_16), 0u32)),
        ),
        Case::new(
            "maskmovdqu xmm,xmm through a misaligned DS:[RDI]",
            asm(|a| {
                a.lea(rdi, qword_ptr(rsp + MIS_16))?;
                a.maskmovdqu(xmm0, xmm1)
            }),
        ),
    ]);
}

/// The same direction at the VEX encodings, which is where the split lives.
///
/// `ADDPS xmm, m128` refuses a misaligned operand and `VADDPS xmm, xmm, m128`
/// does not. The two rosters above and this one are the same address, the same
/// harness and the opposite answer, which is the whole of what type 2 and type
/// 4 mean here — and an implementation that routed "reads a 128-bit memory
/// operand" through one check would leave both faulting rosters green and
/// every row of this one red.
///
/// Gated on AVX for the reason [`the_vex_aligned_moves_refuse_a_misaligned_operand`]
/// gives; the rows are built by [`vex_unaligned_cases`] so the floor can count
/// them on a host that cannot run them. Every row is AVX1, so no second gate is
/// needed — a 256-bit *integer* row would want AVX2 and there is deliberately
/// none here.
#[test]
fn the_type_4_forms_accept_a_misaligned_operand_at_vex() {
    if !host_has_avx() {
        return;
    }
    run(vex_unaligned_cases());
}

/// The VEX rows of the negative direction, built separately so
/// [`the_alignment_roster_has_not_shrunk`] can count them anywhere.
///
/// Every row is `.wide()`, and task 101 is why. These are the rows that *do not*
/// fault, so unlike their siblings in `vex_alignment_cases` they produce a
/// result, and the result of a VEX instruction includes what it did to bits
/// 255:128 — zeroed them, for the six 128-bit rows, and filled them, for the
/// four 256-bit ones. Without `.wide()` the harness seeded that half with zero
/// on both sides and never read remu64's back, so the six 128-bit rows could
/// not tell `try_write_xmm` from `try_write_xmm_legacy`, and the four 256-bit
/// rows were comparing half of a 256-bit answer. Both are free here: the test
/// is already behind `host_has_avx`, which is the only thing the wide stub's own
/// `VMOVUPS`/YMM transfer needs. See `upper_half.rs`.
fn vex_unaligned_cases() -> Vec<Case> {
    vec![
        // --- VEX.128, at an address their legacy twins refuse.
        Case::new(
            "vaddps xmm,xmm,m128 misaligned",
            asm(|a| a.vaddps(xmm0, xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .wide(),
        Case::new(
            "vpand xmm,xmm,m128 misaligned",
            asm(|a| a.vpand(xmm0, xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .wide(),
        Case::new(
            "vpshufd xmm,m128,imm8 misaligned",
            asm(|a| a.vpshufd(xmm0, xmmword_ptr(rsp + MIS_16), 0x1Bu32)),
        )
        .wide(),
        Case::new(
            "vptest xmm,m128 misaligned",
            asm(|a| a.vptest(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .wide(),
        Case::new(
            "vpalignr xmm,xmm,m128,imm8 misaligned",
            asm(|a| a.vpalignr(xmm0, xmm0, xmmword_ptr(rsp + MIS_16), 3u32)),
        )
        .wide(),
        Case::new(
            "vcvtps2dq xmm,m128 misaligned",
            asm(|a| a.vcvtps2dq(xmm0, xmmword_ptr(rsp + MIS_16))),
        )
        .wide(),
        // --- VEX.256, at an address that is misaligned at both widths.
        Case::new(
            "vaddps ymm,ymm,m256 misaligned",
            asm(|a| a.vaddps(ymm0, ymm0, ymmword_ptr(rsp + MIS_16))),
        )
        .wide(),
        Case::new(
            "vandps ymm,ymm,m256 misaligned",
            asm(|a| a.vandps(ymm0, ymm0, ymmword_ptr(rsp + MIS_16))),
        )
        .wide(),
        Case::new(
            "vshufps ymm,ymm,m256,imm8 misaligned",
            asm(|a| a.vshufps(ymm0, ymm0, ymmword_ptr(rsp + MIS_16), 0x1Bu32)),
        )
        .wide(),
        Case::new(
            "vcvtdq2ps ymm,m256 misaligned",
            asm(|a| a.vcvtdq2ps(ymm0, ymmword_ptr(rsp + MIS_16))),
        )
        .wide(),
    ]
}

/// The floor: how many alignment cases this roster carries, and what each
/// width contributes.
///
/// The second of the two ratchets, and the half that is easy to leave out. The
/// AVX gate is a *zero-cap* on the "could not measure" bucket. But a zero-cap
/// alone is satisfied by a roster that measures nothing at all, which is
/// exactly the shape a wave on this branch shipped: a 364-row population that
/// fell entirely into a skip class, green because its floor was 0. So the
/// count is asserted here, and asserted **per width**, because the widths are
/// what a wrong edit collapses — deleting the 256-bit rows leaves a roster
/// that still reads as "the alignment rule is covered" and can no longer tell
/// 16 from 32.
///
/// It runs on every host, gate or no gate: `vex_alignment_cases` builds the
/// rows without executing them, so a machine that skips the VEX test still
/// fails if somebody deletes half of it.
#[test]
fn the_alignment_roster_has_not_shrunk() {
    let vex = vex_alignment_cases();
    let (m256, m128): (Vec<_>, Vec<_>) = vex.iter().partition(|c| c.name.contains("ymm"));
    assert_eq!(m128.len(), 10, "the VEX.128 rows");
    assert_eq!(
        m256.len(),
        10,
        "the VEX.256 rows — the only ones that can tell a 32-byte requirement \
         from a 16-byte one"
    );
    assert!(
        vex.iter().all(|c| c.faults),
        "every row in this roster is a refusal on both engines, or it is not \
         part of this roster"
    );

    // The negative direction's own floor. It is a separate number and not
    // "the rest" on purpose: a change that made the check fire on everything
    // leaves every count above satisfied and empties exactly this one.
    let unaligned = vex_unaligned_cases();
    let (u256, u128): (Vec<_>, Vec<_>) = unaligned.iter().partition(|c| c.name.contains("ymm"));
    assert_eq!(u128.len(), 6, "the VEX.128 rows that must not fault");
    assert_eq!(u256.len(), 4, "the VEX.256 rows that must not fault");
    assert!(
        unaligned.iter().all(|c| !c.faults),
        "a row in the negative roster is marked faulting, which makes it a \
         member of the other one and leaves this direction untested"
    );
}
