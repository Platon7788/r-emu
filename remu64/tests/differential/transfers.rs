//! Control transfers: CALL, RET, and the indirect jumps, against the hardware.
//!
//! # Why this needs its own shape
//!
//! `branches.rs` compares which *way* a conditional jump went, and deliberately
//! stopped there: "CALL/RET need the harness to reason about return addresses
//! that differ between the two engines by construction". They do. The oracle
//! runs its stub on an RWX page VirtualAlloc picked, remu64 runs the same bytes
//! at `CODE_BASE`, so the value CALL pushes is a different number in each engine
//! even when both are perfectly correct. Comparing it directly reports a
//! divergence every single iteration.
//!
//! That is worth solving rather than routing around, because register-indirect
//! transfer is not a corner of the instruction set here — VMProtect's vtAdvanced
//! dispatch *is* a computed indirect jump, and its handler bodies are entered
//! and left by CALL/RET. Everything this session improved in the tracer runs
//! through these instructions.
//!
//! # Making an absolute address comparable
//!
//! Every sequence opens by capturing its own load address and turning it into a
//! subtrahend:
//!
//! ```text
//! anchor:
//!     lea   r13, [anchor]     ; RIP-relative: the engine's own code base
//!     not   r13               ; r13 = ~anchor
//!     mov   r12, rsp          ; entry stack pointer (identical in both engines)
//! ```
//!
//! Thereafter `lea r14, [r14 + r13]` computes `x - anchor - 1`, which is the
//! same number in both engines whenever `x` is an address in the sequence. That
//! is the whole trick, and it is built out of LEA and NOT specifically because
//! neither writes a flag: a SUB here would overwrite the flags the comparison is
//! also checking, and "CALL must not disturb the flags" is one of the properties
//! worth testing. R13 holds an engine-specific value, so every sequence zeroes it
//! before it ends, along with the R9-R11 scratch.
//!
//! The same normalisation is applied to *memory*: after a CALL returns, the
//! sequence overwrites the now-dead return-address slot with the normalised
//! value, so the byte-for-byte stack comparison covers the slot too. That is what
//! checks *where* the return address landed. If remu64 pushed at the wrong
//! address, the correct slot still matches (both wrote the normalised value
//! there) but the wrong one does not — it holds a return address in remu64 and
//! the harness's random fill in the hardware.
//!
//! # What each case actually pins
//!
//! - **RSP** is the same absolute value in both engines, so it is compared
//!   directly and unmasked. That is the stack-pointer delta check: a CALL that
//!   pushed the wrong width, or a `RET imm16` that released the wrong number of
//!   bytes, shows up here.
//! - **R14 (and R9, for the nested case)** carry the normalised return address,
//!   so a CALL that pushed the address of the *call* rather than the address
//!   after it — the classic off-by-one-instruction — is a register divergence.
//! - **The scratch stack** is compared byte for byte, which covers placement.
//! - **R15** is the witness: it says the callee body ran at all.
//! - **The flags** are compared in full for the pure-transfer cases, because
//!   none of CALL/RET/JMP/PUSH/POP/MOV/LEA/NOT writes one. A transfer that
//!   quietly updated ZF would be caught here and nowhere else.
//!
//! # Coverage, precisely
//!
//! Covered: near `CALL rel32`; `CALL r64`; `CALL qword [mem]`; `RET`;
//! `RET imm16` at three immediates including zero; near `JMP r64`;
//! `JMP qword [mem]`, including the scaled-index jump-table form; the
//! `PUSH target; RET` return-into-address idiom; the `CALL next; next: POP`
//! GetPC idiom; and a two-deep nest of calls. The indirect forms appear twice —
//! once with a fixed target, and once with the target *selected by the generated
//! input*, so the two arms are distinguishable and the harness's branch tally
//! demands both were reached.
//!
//! And the flag stack moves: `PUSHFQ`/`PUSHFW`, `POPFQ`/`POPFW`, the
//! `pushfq ... popfq` save/restore idiom, and POPF against an image the
//! sequence builds rather than one PUSHF wrote. See the section below for why
//! they live here.
//!
//! Not covered here, and why:
//!
//! - **Far CALL/JMP/RET.** They load CS, and the oracle's stub cannot change
//!   its own code segment and survive. `far_branch_test.rs` covers them
//!   hand-written.
//! - **The 0x66 operand-size forms of near CALL/RET in 64-bit mode.** Whether
//!   the prefix is honoured is a documented vendor divergence (AMD ignores it
//!   for near CALL/RET; Intel does not), so the hardware here is one vendor's
//!   answer rather than the architecture's, and holding remu64 to it would bake
//!   this machine's choice into the emulator. Same reasoning as the fast-string
//!   register writeback in `main.rs`.
//! - **A return address that does not point into the sequence.** The hardware
//!   would execute whatever is there and take the test process with it.
//! - **Stack-segment or canonical-address faults**, for the same reason.

#![cfg(test)]

use iced_x86::code_asm::*;

use crate::{BRANCH_NOT_TAKEN, BRANCH_TAKEN, CF, Case, Harness, OF, PF, SF, ZF};

/// Flags TEST and AND define. AF is left out: the SDM leaves it undefined for
/// the logic family.
const NO_AF: u64 = CF | PF | ZF | SF | OF;

/// Offset from the entry RSP of the slot a single CALL pushes into.
const RET_SLOT: i32 = -8;
/// And the slot a call one level deeper pushes into.
const INNER_RET_SLOT: i32 = -16;
/// Base of the two-entry indirect-target table, relative to the entry RSP. Far
/// enough below the return-address slots that a call cannot walk into it.
const TABLE: i32 = -0x40;

/// Assemble one transfer sequence: the anchor preamble described in the module
/// header, then `body`, then the scratch cleanup.
///
/// `body` receives the `end` label; every path through it must reach that label,
/// which is what lets the harness stop remu64 at a fixed address rather than an
/// instruction count.
fn sequence(body: impl FnOnce(&mut CodeAssembler, CodeLabel) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    let mut anchor = a.create_label();
    let mut end = a.create_label();

    a.set_label(&mut anchor).expect("bind anchor label");
    a.lea(r13, qword_ptr(anchor)).expect("encode anchor lea");
    a.not(r13).expect("encode anchor complement");
    a.mov(r12, rsp).expect("encode entry stack pointer save");

    body(&mut a, end).expect("encode transfer sequence body");

    a.set_label(&mut end).expect("bind end label");
    // R13 holds ~anchor and R9-R11 hold raw target addresses, all of which are
    // the engine's own load address in disguise. Drop them rather than compare
    // them; the normalised values in R14 (and R9's normalised twin) are what
    // carry the information. MOV writes no flags, so this does not disturb the
    // flag comparison.
    a.mov(r13, 0i64).expect("encode anchor cleanup");
    a.mov(r10, 0i64).expect("encode r10 cleanup");
    a.mov(r11, 0i64).expect("encode r11 cleanup");
    a.zero_bytes().expect("terminate at end label");

    a.assemble(0).expect("assemble transfer sequence")
}

/// Emit the body of a callee that records the return address it was reached
/// with, normalised, and marks itself as having run.
fn callee_records(a: &mut CodeAssembler, witness: u64) -> Result<(), IcedError> {
    a.mov(r15, witness)?;
    a.mov(r14, qword_ptr(rsp))?;
    a.lea(r14, qword_ptr(r14 + r13))
}

/// A single-armed transfer case: the transfer always happens, so its witness is
/// architecturally pinned and the harness must not demand it vary.
fn fixed(name: &str, insn: Vec<u8>) -> Case {
    Case::new(name.to_string(), insn).branch().constant()
}

// ---------------------------------------------------------------------------
// Direct near CALL and the RET family. These are the stack-mechanics cases:
// nothing about them depends on the generated input, which is why they are
// declared constant, and what they pin is the pushed value, the slot it lands
// in, and the stack pointer that comes back.
// ---------------------------------------------------------------------------

/// `call rel32` into a callee that returns with `ret` or `ret imm16`.
fn call_then_ret(release: Option<u32>) -> Vec<u8> {
    sequence(|a, end| {
        let mut callee = a.create_label();
        a.call(callee)?;
        // The return address is dead now; replace it with its normalised twin so
        // the stack comparison covers the slot CALL wrote.
        a.mov(qword_ptr(r12 + RET_SLOT), r14)?;
        a.jmp(end)?;

        a.set_label(&mut callee)?;
        callee_records(a, BRANCH_TAKEN)?;
        match release {
            Some(bytes) => a.ret_1(bytes),
            None => a.ret(),
        }
    })
}

#[test]
fn direct_call_and_ret() {
    let mut cases = vec![fixed("call rel32 + ret", call_then_ret(None))];
    // Zero is included deliberately: `ret 0` is a different encoding from `ret`
    // and an implementation that ignores the immediate looks identical on it.
    for bytes in [0u32, 8, 0x10, 0x100] {
        cases.push(fixed(
            &format!("call rel32 + ret {bytes:#x}"),
            call_then_ret(Some(bytes)),
        ));
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `ret` reached without a matching CALL: the return address is planted in
/// memory and RSP pointed at it, which isolates RET's pop from CALL's push.
fn planted_ret(release: Option<u32>) -> Vec<u8> {
    sequence(|a, end| {
        let mut target = a.create_label();
        a.lea(r10, qword_ptr(target))?;
        a.mov(qword_ptr(r12 + RET_SLOT), r10)?;
        a.lea(rsp, qword_ptr(r12 + RET_SLOT))?;
        match release {
            Some(bytes) => a.ret_1(bytes)?,
            None => a.ret()?,
        }

        a.set_label(&mut target)?;
        a.mov(r15, BRANCH_TAKEN)?;
        // The planted address is the engine's own, so it cannot stay in the
        // compared window.
        a.mov(qword_ptr(r12 + RET_SLOT), 0i32)?;
        a.jmp(end)
    })
}

#[test]
fn ret_from_a_planted_frame() {
    let mut cases = vec![fixed("ret (planted frame)", planted_ret(None))];
    for bytes in [0u32, 8, 0x20] {
        cases.push(fixed(
            &format!("ret {bytes:#x} (planted frame)"),
            planted_ret(Some(bytes)),
        ));
    }
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// Two levels of call. The inner return address lands one slot below the outer
/// one, so a push that used the wrong width or wrote the wrong slot shows up as
/// two disagreeing stack words rather than one.
#[test]
fn nested_calls_keep_the_stack_straight() {
    let insn = sequence(|a, end| {
        let mut outer = a.create_label();
        let mut inner = a.create_label();

        a.call(outer)?;
        a.mov(qword_ptr(r12 + RET_SLOT), r14)?;
        a.mov(qword_ptr(r12 + INNER_RET_SLOT), r9)?;
        a.jmp(end)?;

        a.set_label(&mut outer)?;
        a.mov(r14, qword_ptr(rsp))?;
        a.lea(r14, qword_ptr(r14 + r13))?;
        a.call(inner)?;
        a.ret()?;

        a.set_label(&mut inner)?;
        a.mov(r15, BRANCH_TAKEN)?;
        a.mov(r9, qword_ptr(rsp))?;
        a.lea(r9, qword_ptr(r9 + r13))?;
        a.ret()
    });
    let mut h = Harness::new();
    h.run_all(vec![fixed("call; call; ret; ret", insn)]);
    h.finish();
}

// ---------------------------------------------------------------------------
// The idioms. Both of these appear in packed and virtualised code as a matter
// of course, and both are exactly where a CALL/RET model that is "close enough"
// for compiler output stops being close enough.
// ---------------------------------------------------------------------------

/// `push target; ret` — returning into an address that no CALL ever pushed.
#[test]
fn push_then_ret_returns_into_the_pushed_address() {
    let insn = sequence(|a, end| {
        let mut target = a.create_label();
        a.lea(r10, qword_ptr(target))?;
        a.push(r10)?;
        a.ret()?;

        a.set_label(&mut target)?;
        a.mov(r15, BRANCH_TAKEN)?;
        a.mov(qword_ptr(r12 + RET_SLOT), 0i32)?;
        a.jmp(end)
    });
    let mut h = Harness::new();
    h.run_all(vec![fixed("push r64; ret", insn)]);
    h.finish();
}

/// `call next; next: pop` — the GetPC idiom, which reads the value CALL pushed
/// through the stack rather than through RET.
#[test]
fn call_next_pop_recovers_the_program_counter() {
    let insn = sequence(|a, _end| {
        let mut next = a.create_label();
        a.call(next)?;
        a.set_label(&mut next)?;
        a.pop(r10)?;
        a.lea(r14, qword_ptr(r10 + r13))?;
        a.mov(r15, BRANCH_TAKEN)?;
        a.mov(qword_ptr(r12 + RET_SLOT), r14)
    });
    let mut h = Harness::new();
    h.run_all(vec![fixed("call next; pop r64", insn)]);
    h.finish();
}

// ---------------------------------------------------------------------------
// Indirect transfers with a fixed target. The target address is materialised by
// a RIP-relative LEA, so it is the engine's own — which is precisely the case
// that could not be tested before.
// ---------------------------------------------------------------------------

#[test]
fn indirect_call_through_a_register() {
    let insn = sequence(|a, end| {
        let mut callee = a.create_label();
        a.lea(r10, qword_ptr(callee))?;
        a.call(r10)?;
        a.mov(qword_ptr(r12 + RET_SLOT), r14)?;
        a.jmp(end)?;

        a.set_label(&mut callee)?;
        callee_records(a, BRANCH_TAKEN)?;
        a.ret()
    });
    let mut h = Harness::new();
    h.run_all(vec![fixed("call r64", insn)]);
    h.finish();
}

#[test]
fn indirect_call_through_memory() {
    let insn = sequence(|a, end| {
        let mut callee = a.create_label();
        a.lea(r10, qword_ptr(callee))?;
        a.mov(qword_ptr(r12 + TABLE), r10)?;
        a.call(qword_ptr(r12 + TABLE))?;
        a.mov(qword_ptr(r12 + RET_SLOT), r14)?;
        a.mov(qword_ptr(r12 + TABLE), 0i32)?;
        a.jmp(end)?;

        a.set_label(&mut callee)?;
        callee_records(a, BRANCH_TAKEN)?;
        a.ret()
    });
    let mut h = Harness::new();
    h.run_all(vec![fixed("call qword [mem]", insn)]);
    h.finish();
}

/// `call qword ptr [rsp + disp]`: the target slot is addressed through the
/// stack pointer the CALL itself is about to move. The SDM evaluates the
/// operand before the push (the return address is pushed *after* the target
/// is fetched), so the slot is read at the entry RSP; an engine that pushes
/// first reads one slot lower. The case plants a decoy target there — a
/// landing that marks `BRANCH_NOT_TAKEN` — so the two orders diverge in the
/// witness rather than in a fault. Found by wave 5 task 2's oracle stubs,
/// which had to use RIP-relative slots to get past it (2026-09-18).
#[test]
fn indirect_call_through_memory_addressed_by_rsp() {
    let insn = sequence(|a, end| {
        let mut callee = a.create_label();
        let mut decoy = a.create_label();
        a.lea(r10, qword_ptr(callee))?;
        a.lea(r11, qword_ptr(decoy))?;
        a.mov(qword_ptr(r12 + TABLE), r10)?;
        a.mov(qword_ptr(r12 + TABLE - 8), r11)?;
        a.call(qword_ptr(rsp + TABLE))?;
        a.mov(qword_ptr(r12 + RET_SLOT), r14)?;
        a.mov(qword_ptr(r12 + TABLE), 0i32)?;
        a.mov(qword_ptr(r12 + TABLE - 8), 0i32)?;
        a.jmp(end)?;

        a.set_label(&mut callee)?;
        callee_records(a, BRANCH_TAKEN)?;
        a.ret()?;

        // Reached only through the slot below the intended one: the return
        // address it was called with is discarded, the witness says so.
        a.set_label(&mut decoy)?;
        a.mov(r15, BRANCH_NOT_TAKEN)?;
        a.mov(r14, 0i64)?;
        a.add(rsp, 8)?;
        a.mov(qword_ptr(r12 + RET_SLOT), 0i32)?;
        a.mov(qword_ptr(r12 + TABLE), 0i32)?;
        a.mov(qword_ptr(r12 + TABLE - 8), 0i32)?;
        a.jmp(end)
    });
    let mut h = Harness::new();
    h.run_all(vec![fixed("call qword [rsp+disp]", insn)]);
    h.finish();
}

#[test]
fn indirect_jump_through_a_register() {
    let insn = sequence(|a, end| {
        let mut target = a.create_label();
        a.lea(r10, qword_ptr(target))?;
        a.jmp(r10)?;
        // Only reached if the jump did not happen, which is the failure this
        // case exists to name.
        a.mov(r15, BRANCH_NOT_TAKEN)?;
        a.jmp(end)?;

        a.set_label(&mut target)?;
        a.mov(r15, BRANCH_TAKEN)?;
        a.jmp(end)
    });
    let mut h = Harness::new();
    h.run_all(vec![fixed("jmp r64", insn)]);
    h.finish();
}

#[test]
fn indirect_jump_through_memory() {
    let insn = sequence(|a, end| {
        let mut target = a.create_label();
        a.lea(r10, qword_ptr(target))?;
        a.mov(qword_ptr(r12 + TABLE), r10)?;
        a.jmp(qword_ptr(r12 + TABLE))?;
        a.mov(r15, BRANCH_NOT_TAKEN)?;
        a.jmp(end)?;

        a.set_label(&mut target)?;
        a.mov(r15, BRANCH_TAKEN)?;
        a.mov(qword_ptr(r12 + TABLE), 0i32)?;
        a.jmp(end)
    });
    let mut h = Harness::new();
    h.run_all(vec![fixed("jmp qword [mem]", insn)]);
    h.finish();
}

// ---------------------------------------------------------------------------
// Dispatch: the same indirect transfers, but with the target chosen by the
// generated input. This is the shape VMProtect's vtAdvanced handler dispatch
// actually has, and it is the only one of these cases whose two arms the
// harness's branch tally can demand were both reached — a fixed-target indirect
// jump agrees with the hardware whatever the emulator does with the *selection*.
// ---------------------------------------------------------------------------

/// Select between two labels on bit 0 of BL, leaving the chosen address in R10.
///
/// BL comes from the generated state, so both arms are reached over a run; the
/// branch tally checks that rather than assuming it.
fn select_on_input(
    a: &mut CodeAssembler,
    arm0: CodeLabel,
    arm1: CodeLabel,
) -> Result<(), IcedError> {
    a.lea(r10, qword_ptr(arm0))?;
    a.lea(r11, qword_ptr(arm1))?;
    a.test(bl, 1i32)?;
    a.cmovne(r10, r11)
}

#[test]
fn dispatch_by_indirect_jump() {
    let insn = sequence(|a, end| {
        let mut arm0 = a.create_label();
        let mut arm1 = a.create_label();
        select_on_input(a, arm0, arm1)?;
        a.jmp(r10)?;

        a.set_label(&mut arm0)?;
        a.mov(r15, BRANCH_NOT_TAKEN)?;
        a.jmp(end)?;

        a.set_label(&mut arm1)?;
        a.mov(r15, BRANCH_TAKEN)?;
        a.jmp(end)
    });
    let mut h = Harness::new();
    h.run_all(vec![
        Case::new("jmp r64 (input-selected)", insn)
            .defined(NO_AF)
            .branch(),
    ]);
    h.finish();
}

#[test]
fn dispatch_by_indirect_call() {
    let insn = sequence(|a, end| {
        let mut arm0 = a.create_label();
        let mut arm1 = a.create_label();
        select_on_input(a, arm0, arm1)?;
        a.call(r10)?;
        a.mov(qword_ptr(r12 + RET_SLOT), r14)?;
        a.jmp(end)?;

        a.set_label(&mut arm0)?;
        callee_records(a, BRANCH_NOT_TAKEN)?;
        a.ret()?;

        a.set_label(&mut arm1)?;
        callee_records(a, BRANCH_TAKEN)?;
        a.ret()
    });
    let mut h = Harness::new();
    h.run_all(vec![
        Case::new("call r64 (input-selected)", insn)
            .defined(NO_AF)
            .branch(),
    ]);
    h.finish();
}

/// A real two-entry jump table: the target comes out of memory at a
/// scaled-index address, which is a different address-generation path from the
/// plain `[reg + disp]` the fixed-target memory cases use.
#[test]
fn dispatch_through_a_jump_table() {
    let insn = sequence(|a, end| {
        let mut arm0 = a.create_label();
        let mut arm1 = a.create_label();

        a.lea(r10, qword_ptr(arm0))?;
        a.lea(r11, qword_ptr(arm1))?;
        a.mov(qword_ptr(r12 + TABLE), r10)?;
        a.mov(qword_ptr(r12 + TABLE + 8), r11)?;
        a.movzx(r9d, bl)?;
        a.and(r9d, 1i32)?;
        a.jmp(qword_ptr(r12 + r9 * 8 + TABLE))?;

        a.set_label(&mut arm0)?;
        a.mov(r15, BRANCH_NOT_TAKEN)?;
        a.jmp(end)?;

        a.set_label(&mut arm1)?;
        a.mov(r15, BRANCH_TAKEN)?;
        a.jmp(end)
    });
    // The table slots hold engine-specific addresses, so they are cleared on the
    // way out — after both arms have converged, since either could have been
    // the one that read them.
    let insn = with_table_cleanup(insn);
    let mut h = Harness::new();
    h.run_all(vec![
        Case::new("jmp qword [table + idx*8]", insn)
            .defined(NO_AF)
            .branch(),
    ]);
    h.finish();
}

// ---------------------------------------------------------------------------
// The flag stack moves.
//
// PUSHF/POPF are here rather than with the arithmetic because what they do is
// stack traffic: they are the only instructions whose *operand* is the flags
// and whose destination is memory, so they need a stack comparison to say
// anything, and the harness for that lives in this file. They are also the
// VMProtect flag save/restore idiom — a handler brackets its work in
// `pushfq ... popfq` so the VM's own arithmetic does not disturb the guest's
// flags — which puts them on the same hot path as everything else here.
//
// Both widths appear. The 64-bit form is the one where a width mask written as
// `(1 << (width * 8)) - 1` becomes a shift by 64: a debug build panics and a
// release build silently computes a zero mask, so PUSHFQ pushed 0 and POPFQ
// could only ever set flags, never clear them. The 16-bit forms were correct
// throughout and are run alongside as the contrast that localises it.
// ---------------------------------------------------------------------------

/// `pushfw` / `popfw`. iced's assembler has no encoder for the 16-bit forms in
/// 64-bit mode, so they are the two bytes they are.
const PUSHFW: [u8; 2] = [0x66, 0x9C];
const POPFW: [u8; 2] = [0x66, 0x9D];

/// An RFLAGS image safe to hand to POPF: IF set and bit 1 set, as every
/// generated state carries, and TF clear — a trap flag popped inside the
/// oracle's stub would single-step the host process rather than produce a
/// comparison.
const IMAGE_BASE: i32 = 0x202;
/// The same, with every flag the comparison looks at turned on.
const IMAGE_ALL_SET: i32 = IMAGE_BASE | 0x8D5;

#[test]
fn flag_stack_moves() {
    let cases = vec![
        // The image PUSHFQ writes is the live RFLAGS, and the stack comparison
        // is what reads it: a pushed zero looks like a perfectly ordinary
        // eight bytes to everything except a byte-for-byte check.
        Case::new("pushfq", sequence(|a, _| a.pushfq())),
        Case::new("pushfw", sequence(|a, _| a.db(&PUSHFW))),
        // Round trip with nothing in between: RSP comes back and the flags are
        // untouched.
        Case::new(
            "pushfq; popfq",
            sequence(|a, _| {
                a.pushfq()?;
                a.popfq()
            }),
        ),
        // The idiom. ADD clobbers all six flags in between, so POPFQ has to put
        // back the ones it set *and clear the ones it set that were not set
        // before* — which is exactly the half a mask of zero cannot do.
        Case::new(
            "pushfq; add r64,r64; popfq",
            sequence(|a, _| {
                a.pushfq()?;
                a.add(rax, rbx)?;
                a.popfq()
            }),
        ),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// POPF against an image the sequence *builds*, rather than one PUSHF wrote.
///
/// This is the sharper of the two shapes. The save/restore case above only
/// separates a correct POPFQ from one that cannot clear when the clobber in
/// between happens to set a flag the input had clear; here the answer is pinned
/// on every single draw, because the image is a constant and the incoming flags
/// are random. An all-clear image must come out all clear whatever went in, and
/// an all-set image all set.
#[test]
fn pop_flags_installs_the_image_it_popped() {
    let build = |image: i32, wide: bool| {
        sequence(move |a, _| {
            if wide {
                a.mov(qword_ptr(r12 + RET_SLOT), image)?;
                a.lea(rsp, qword_ptr(r12 + RET_SLOT))?;
                a.popfq()
            } else {
                a.mov(word_ptr(r12 - 2), image)?;
                a.lea(rsp, qword_ptr(r12 - 2))?;
                a.db(&POPFW)
            }
        })
    };
    let cases = vec![
        Case::new("popfq (all clear)", build(IMAGE_BASE, true)),
        Case::new("popfq (all set)", build(IMAGE_ALL_SET, true)),
        Case::new("popfw (all clear)", build(IMAGE_BASE, false)),
        Case::new("popfw (all set)", build(IMAGE_ALL_SET, false)),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// `IF` clear and `IOPL` 3 in the image, bit 1 set, nothing else — the bits
/// a user-mode `POPF` must **not** install. See [`IMAGE_BASE`] for why `TF`
/// is never in an image; `AC` and `NT` are left out for the same kind of
/// reason (alignment checking under a `CR0.AM` this OS sets, and a
/// task-switch request).
const IMAGE_PRIVILEGED: i32 = 0x3002;

/// `POPF` at CPL 3 against an image that asks for `IF` clear and `IOPL` 3,
/// followed by `PUSHF` so the stack comparison reads what was installed.
///
/// The SDM's `POPF` pseudocode for `CPL > 0`, in 64-bit mode as in
/// protected mode: `IOPL`, `VIP`, `VIF` and `VM` are unchanged, `IF` is
/// unchanged when `CPL > IOPL`, and the 32- and 64-bit pops clear `RF` (the
/// 16-bit pop's image stops below it). The `RF` clear is invisible here —
/// `PUSHF` stores it as 0 on both engines, so no image in this suite carries
/// bit 16; `tests/popf_rf_clear_test.rs` is the hand-written pin for that
/// half of the rule. Every image above carries `IF` set
/// and `IOPL` zero — the values a user thread runs with — so the two cases
/// above could not ask the question, and `mode32_blind.rs` found the handler
/// installing both bits when it first did. The 64-bit forms run the same
/// image here because the handler is one function in every mode.
#[test]
fn pop_flags_at_cpl3_leaves_if_and_iopl_alone() {
    let build = |wide: bool| {
        sequence(move |a, _| {
            if wide {
                a.mov(qword_ptr(r12 + RET_SLOT), IMAGE_PRIVILEGED)?;
                a.lea(rsp, qword_ptr(r12 + RET_SLOT))?;
                a.popfq()?;
            } else {
                a.mov(word_ptr(r12 - 2), IMAGE_PRIVILEGED)?;
                a.lea(rsp, qword_ptr(r12 - 2))?;
                a.db(&POPFW)?;
            }
            a.pushfq()
        })
    };
    let cases = vec![
        Case::new("popfq (IF clear, IOPL 3); pushfq", build(true)),
        Case::new("popfw (IF clear, IOPL 3); pushfq", build(false)),
    ];
    let mut h = Harness::new();
    h.run_all(cases);
    h.finish();
}

/// Append the table-slot cleanup to an already-assembled sequence.
///
/// The table entries are engine-specific addresses sitting in the compared
/// stack window, and both arms of a dispatch have to clear them, so the cleanup
/// belongs after the arms converge — which is past the `end` label `sequence`
/// binds. Rather than complicate `sequence` with an optional tail, the two
/// instructions are assembled separately and appended; they are position
/// independent, so appending is exact.
fn with_table_cleanup(mut insn: Vec<u8>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    a.mov(qword_ptr(r12 + TABLE), 0i32)
        .expect("encode table slot 0 cleanup");
    a.mov(qword_ptr(r12 + TABLE + 8), 0i32)
        .expect("encode table slot 1 cleanup");
    insn.extend_from_slice(&a.assemble(0).expect("assemble table cleanup"));
    insn
}
