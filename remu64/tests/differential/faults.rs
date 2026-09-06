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
//! `FaultsInUserMode` in remu64.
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

use crate::{Case, Harness, asm};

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
