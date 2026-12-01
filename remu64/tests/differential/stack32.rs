//! The 32-bit stack: four-byte slots, and the two instructions long mode
//! deleted.
//!
//! # Why these are not "the 64-bit stack cases again, one mode down"
//!
//! `transfers.rs` already runs CALL, RET, PUSH and the flag moves against the
//! silicon at 64 bits, and the handlers behind them are shared. Re-running a
//! shared handler in a second mode buys an hour of machine time and a coverage
//! number that means less than it says. What is here instead is the part that
//! is *not* shared:
//!
//! - **The slot is four bytes.** In 64-bit mode there is no encoding that
//!   pushes a 32-bit register at all: `Push_r32`, `Pop_r32`, `Pushfd`,
//!   `Popfd`, `Leaved`, `Enterd_imm16_imm8` and the `Pushd_imm8`/`Pushd_imm32`
//!   forms are `Code` variants a 64-bit decoder never produces. Every one of
//!   them shows `Executes` in `CODE32` in `tests/isa_surface.expected`, which
//!   is to say remu64 has a handler for each and nothing has ever compared one
//!   against hardware in the mode it belongs to.
//! - **`POPFW`'s slot is two bytes**, which is the same fact one width down.
//!   Unlike the rows above it *does* have a 64-bit encoding, so the census
//!   reached its `CODE32` row through that twin — but only as scaffolding
//!   inside somebody else's blob, which is not coverage the twin rule will
//!   compose with. It is here rather than in a roster of its own because what
//!   separates it from `POPFD` is exactly this file's subject: two bytes off the
//!   stack instead of four, and the upper sixteen bits of EFLAGS left alone.
//! - **`PUSHA`/`POPA` do not exist above this mode at all.** `Pushad`,
//!   `Popad`, `Pushaw` and `Popaw` are invalid in 64-bit mode, so before the
//!   compatibility-mode excursion existed they were *structurally* impossible
//!   to check against silicon. `main.rs`'s gap list named them as reachable and
//!   simply not done; this file is what closes that line.
//!
//! # The trap each case is shaped around
//!
//! **The stack pointer, not the datum.** A handler that moves the stack
//! pointer by eight and writes four bytes leaves the pushed value exactly where
//! a reader looking only at the datum would find it — the pushed dword is
//! correct, the stack pointer is wrong by a constant, and nothing that reads
//! back what it just pushed can tell. So the comparison that matters here is on
//! ESP after the instruction, which `compare` makes for every case (all eight
//! GPRs, masked to 32 bits, and ESP is one of them). `push esp` and `pop esp`
//! are the sharpest of them, because there the datum and the pointer are the
//! *same register* and the SDM pins them differently: `PUSH ESP` stores the
//! value from before the decrement, and `POP ESP` keeps the popped value rather
//! than the incremented one.
//!
//! Which is the *slot* size and not the wrap width, and the two come apart
//! here. `Engine::stack_width()` — the `EngineMode::Mode32 => 4` that reads
//! like the thing this file is named after — does not choose the slot at all;
//! `stack_operand_size` does, from iced's `stack_pointer_increment`, which is a
//! property of the decoded encoding. All `stack_width` does is mask the stack
//! pointer, and **this oracle cannot observe that mask**: it was measured, by
//! changing that arm to 8 and running the whole suite, which stayed green. The
//! excursion pins ESP to the middle of a scratch page, so no draw brings it
//! within 4 GiB of a wrap, and a case that could reach one would be pushing to
//! an unmapped address rather than producing a comparison. So what these cases
//! pin is the slot; the wrap width stays unproven, and no case here should be
//! read as covering it.
//!
//! **`PUSHA` stores the original ESP, and `POPA` throws the popped one away.**
//! Both leave seven of the eight registers correct, so a case that walked the
//! registers and stopped at the first mismatch would report an ESP that
//! "happens" to differ and read as noise. `pushad` catches its half in the
//! *stack window*, where the slot holding ESP is compared byte for byte against
//! the hardware's — `sp` written where `original_sp` was meant moves that one
//! dword by a constant 32 on every draw. `popad` catches its half in ESP
//! itself: the value the hardware discards is a drawn dword from the scratch
//! page, so an implementation that kept it lands ESP on a random address
//! instead of `entry + 32`.
//!
//! One thing measured while checking that, and worth writing down because it
//! is a claim about the *engine* rather than about these cases: dropping only
//! `execute_popad`'s `if reg != Register::RSP` guard changes nothing
//! observable, because the unconditional `write_reg(RSP, sp)` after the loop
//! overwrites whatever the guard let through. The guard is redundant as the
//! function is written today, and no test can catch its removal. What `popad`
//! here does catch is the *behaviour* — POPA ending on the popped ESP — which
//! needs that trailing write to be wrong as well.
//!
//! # What is deliberately not here
//!
//! - **`Leavew` and `Enterw_imm16_imm8`** — the `66`-prefixed 16-bit frame
//!   forms. They are on the candidate list and they do not belong, but **the
//!   reason this note used to give was wrong, and it was wrong in the way P1.15
//!   exists to catch**. It read: "remu64 picks the slot width from the `Code`
//!   variant (`enter_leave_width`), not from the engine mode. The only thing
//!   that differs between the modes for those two encodings is the width the
//!   stack pointer *wraps* at." That is a description of the implementation
//!   offered as a reason not to test it, and the implementation was wrong:
//!   `LEAVE`'s `(E/R)SP <- (E/R)BP` transfer follows the **stack-address**
//!   size, so it differs between the modes by more than a wrap, and remu64 was
//!   using the operand size for it. See `execute_leave` and
//!   `tests/enter_leave_operand_size_test.rs`.
//!
//!   The *conclusion* survives on its own footing: this oracle points EBP at a
//!   fixed offset from the entry ESP inside one 64 KiB-aligned scratch region,
//!   so a 16-bit and a 32-bit copy land on the same address on every draw, and
//!   the input that separates them faults inside the stub. A case here would
//!   run the same code through the same values and agree for free.
//!   `Pushaw`/`Popaw` are here
//!   precisely because they are *not* in that position — they have no 64-bit
//!   encoding at all, and their 2-byte slots reach a register-write path
//!   (`write_reg_sized` below four bytes) that preserves the upper half of each
//!   destination.
//! - **`POP` into a memory operand, and `PUSH r/m32`.** They reach the same
//!   two helpers through the ordinary operand path; what would be new is the
//!   address computation, which `decode.rs` already covers in this mode.
//!
//! Nested 32-bit ENTER is covered separately below: the old level-zero-only
//! description predated the ancestor-copy implementation.

#![cfg(test)]

use iced_x86::code_asm::*;
use iced_x86::{Code, Decoder, DecoderOptions};

use crate::{Case, asm32};

/// Check that a blob is exactly the 32-bit instructions its case names.
///
/// `bcd::verify32` does this for a single instruction and by mnemonic; these
/// cases need both more and less. More, because the claim is about a specific
/// **encoding** and not a mnemonic — `Push_r32` and `Push_r64` are both
/// `Mnemonic::Push`, and a blob from the 64-bit assembler that decoded as the
/// wrong one would run on both engines and be agreed about. Less, because a
/// couple of these are short sequences rather than one instruction.
///
/// `counters32.rs` shares it for the same reason.
pub(crate) fn verify_codes32(bytes: &[u8], name: &str, expected: &[Code]) {
    let mut decoder = Decoder::with_ip(32, bytes, 0, DecoderOptions::NONE);
    let mut seen = Vec::new();
    let mut covered = 0usize;
    while decoder.can_decode() {
        let insn = decoder.decode();
        covered += insn.len();
        seen.push(insn.code());
    }
    assert_eq!(
        covered,
        bytes.len(),
        "{name}: {} of {} bytes decode as whole 32-bit instructions",
        covered,
        bytes.len()
    );
    assert_eq!(
        seen, expected,
        "{name}: these bytes are not the encodings the case names when read as \
         32-bit code"
    );
}

/// One single-instruction case: assemble at bitness 32, pin the encoding, build
/// the case.
fn one(
    name: &str,
    code: Code,
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    let bytes = asm32(f);
    verify_codes32(&bytes, name, &[code]);
    Case::mode32(name, bytes)
}

/// A short sequence, for the two cases that need their input shaped or built
/// before the instruction under test runs.
fn sequence(
    name: &str,
    codes: &[Code],
    f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
) -> Case {
    let bytes = asm32(f);
    verify_codes32(&bytes, name, codes);
    Case::mode32(name, bytes)
}

/// The eight registers the one-byte `PUSH r32`/`POP r32` forms name, in opcode
/// order — which is `GPR_REGS` order, so the roster covers every encoding of
/// the form rather than a sample of it.
const GPR32: [(AsmRegister32, &str); 8] = [
    (eax, "eax"),
    (ecx, "ecx"),
    (edx, "edx"),
    (ebx, "ebx"),
    (esp, "esp"),
    (ebp, "ebp"),
    (esi, "esi"),
    (edi, "edi"),
];

/// An EFLAGS image safe to hand to POPFD, borrowed from `transfers.rs`: bit 1
/// set because it is reserved-and-always-one, IF set because that is what a
/// user-mode thread runs with, and **TF clear** — a trap flag popped inside the
/// excursion would single-step the host process rather than produce a
/// comparison.
const IMAGE_BASE: i32 = 0x202;
/// The same with every flag the comparison looks at turned on, DF included: the
/// image POPFD has to be able to *set* where the incoming flags had them clear.
const IMAGE_ALL_SET: i32 = IMAGE_BASE | 0x8D5 | 0x400;

/// `PUSH r32`, `POP r32`, `PUSH imm`, `PUSHFD`, `POPFD` — every encoding whose
/// slot is four bytes because the mode says so.
///
/// The pushed datum is a drawn register and the scratch stack is drawn noise,
/// so a handler that wrote its four bytes at the wrong address writes them over
/// different noise than the right one; and the stack window is compared byte
/// for byte, so "wrote the right value in the wrong place" is a divergence and
/// not a pass.
#[test]
fn the_stack_slot_is_four_bytes() {
    let mut cases = Vec::new();
    for (reg, name) in GPR32 {
        cases.push(one(&format!("push {name}"), Code::Push_r32, |a| {
            a.push(reg)
        }));
    }
    for (reg, name) in GPR32 {
        cases.push(one(&format!("pop {name}"), Code::Pop_r32, |a| a.pop(reg)));
    }

    cases.push(one("push imm8", Code::Pushd_imm8, |a| a.push(0x42i32)));
    cases.push(one("push imm32", Code::Pushd_imm32, |a| {
        a.push(0x1234_5678i32)
    }));
    cases.push(one("pushfd", Code::Pushfd, |a| a.pushfd()));

    // POPFD against an image the sequence builds rather than the scratch page's
    // noise, for two independent reasons. The safety one: a drawn dword sets TF
    // one time in two, and a trap flag inside the excursion ends the test
    // process. The sharper one, which is `transfers.rs`'s argument for the same
    // shape at 64 bits: with a constant image and drawn incoming flags the
    // answer is pinned on every draw, so an implementation that can only ever
    // set flags and never clear them fails on the all-clear image and one that
    // does the reverse fails on the all-set one.
    for (label, image) in [("clear", IMAGE_BASE), ("set", IMAGE_ALL_SET)] {
        cases.push(sequence(
            &format!("popfd (all {label})"),
            &[Code::Mov_rm32_imm32, Code::Popfd],
            move |a| {
                a.mov(dword_ptr(esp), image)?;
                a.popfd()
            },
        ));
    }

    // And `POPFW`, the `66`-prefixed form, which is a `CODE32` row the census
    // reached only through its 64-bit twin's scaffolding coverage. It belongs
    // beside `POPFD` and not in a roster of its own, because the two differ in
    // exactly one thing and it is this file's subject: **the slot is two bytes,
    // not four**. ESP moves by two, and the upper sixteen bits of EFLAGS are
    // left alone rather than loaded — so an implementation that routed the
    // 16-bit form through the 32-bit handler passes on the value it popped and
    // fails on the stack pointer, which the comparison holds for every GPR.
    //
    // Both images are the ones above and stay under 16 bits, TF clear for the
    // same safety reason; the `mov` is the `66`-prefixed store, so the whole
    // blob is 16-bit-operand code. `POPFW` itself is raw bytes because
    // `code_asm` has no width-selecting spelling of it — at bitness 32 `popf`
    // is the `POPFD` form, which is the row directly above — and
    // [`verify_codes32`] is what says which encoding the two bytes are.
    for (label, image) in [("clear", IMAGE_BASE), ("set", IMAGE_ALL_SET)] {
        assert!(
            image & !0xFFFF == 0,
            "popfw's image has to fit in the two bytes it pops"
        );
        cases.push(sequence(
            &format!("popfw (all {label})"),
            &[Code::Mov_rm16_imm16, Code::Popfw],
            move |a| {
                a.mov(word_ptr(esp), image)?;
                a.db(&[0x66, 0x9D])
            },
        ));
    }

    crate::run_fixed_group(crate::FixedGroup::StackSlots, cases);
}

/// `LEAVE` and `ENTER`, whose slots are four bytes for the same reason and
/// whose frame register is EBP rather than RBP.
#[test]
fn frame_setup_and_teardown_move_esp_by_four() {
    let cases = vec![
        // LEAVE reads through EBP, and a drawn EBP names an address neither
        // engine has mapped — on the hardware side that is an access violation
        // inside the excursion, which takes the process down rather than
        // failing a test. So EBP is *derived* from the drawn one rather than
        // replaced by a constant: the low bits of the draw choose a dword-
        // aligned slot within 60 bytes of the entry ESP, which is inside the
        // scratch window both engines map and compare. The input is still
        // drawn, so LEAVE reads a different frame on every iteration.
        sequence(
            "leave",
            &[Code::And_rm32_imm8, Code::Add_rm32_r32, Code::Leaved],
            |a| {
                a.and(ebp, 0x3C)?;
                a.add(ebp, esp)?;
                a.leave()
            },
        ),
        // ENTER at nesting level 0 reads no memory, so its EBP needs no
        // shaping: it pushes the drawn one and overwrites it.
        one("enter 0, 0", Code::Enterd_imm16_imm8, |a| a.enter(0, 0)),
        one("enter 0x100, 0", Code::Enterd_imm16_imm8, |a| {
            a.enter(0x100, 0)
        }),
    ];

    crate::run_fixed_group(crate::FixedGroup::StackFrame, cases);
}

/// `PUSHA`/`POPA`, in both operand sizes.
///
/// These four are the only instructions in this directory that no 64-bit oracle
/// could have run at all. What each is shaped around:
///
/// - **`pushad` stores the ESP from before the sequence started**, not the one
///   the previous seven pushes left. The difference is a constant 32 in one
///   dword of the stack window, which the byte-for-byte stack comparison
///   catches on every single draw.
/// - **`popad` discards the ESP it pops** and ends up past the whole block
///   regardless. The dword in that slot is drawn noise, so an implementation
///   that loaded it lands ESP on a random address instead of `entry + 32` —
///   caught in ESP, which is compared like any other register.
/// - **`pushaw`/`popaw` use two-byte slots**, and POPAW therefore has to leave
///   the upper half of each destination register alone. That is a distinct
///   path in remu64 (`write_reg_sized` below four bytes) and the drawn upper
///   halves are what make a mistake in it visible.
#[test]
fn pusha_and_popa() {
    let cases = vec![
        one("pushad", Code::Pushad, |a| a.pushad()),
        one("popad", Code::Popad, |a| a.popad()),
        one("pushaw", Code::Pushaw, |a| a.pusha()),
        one("popaw", Code::Popaw, |a| a.popa()),
    ];

    crate::run_fixed_group(crate::FixedGroup::StackAll, cases);
}

/// Keep source frames independent of the destination area. At level 31,
/// the earliest read is still above entry ESP; all pushed bytes stay below.
/// Each draw supplies new contents, not a precomputed expected frame.
#[test]
fn nested_enter_reads_ancestor_frames() {
    let mut cases = Vec::new();
    for level in [1, 3, 31, 32, 33, 255] {
        cases.push(sequence(
            &format!("enter 48, {level}"),
            &[Code::Lea_r32_m, Code::Enterd_imm16_imm8],
            move |a| {
                a.lea(ebp, ptr(esp + 0x100))?;
                a.enter(48, level)
            },
        ));
    }
    crate::run_fixed_group(crate::FixedGroup::StackNested, cases);
}
