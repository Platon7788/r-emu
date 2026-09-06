//! ENTER/LEAVE's `66h` operand-size override, hand-verified.
//!
//! Unlike near CALL/RET in 64-bit mode — where iced decodes a `66h`-prefixed
//! encoding to the *same* `Code` variant as the unprefixed form, matching the
//! documented Intel/AMD vendor divergence `tests/differential/transfers.rs`
//! deliberately declines to pin — ENTER and LEAVE decode to a genuinely
//! distinct `Code` variant under `66h` in every mode, including 64-bit
//! (`Enterw_imm16_imm8`/`Leavew` vs. `Enterq_imm16_imm8`/`Leaveq`). That is a
//! real, unambiguous bug: the old implementation derived the frame-pointer
//! width purely from `EngineMode`, so it never noticed the prefix at all.
//!
//! **And the prefix does not govern the same thing in both instructions**,
//! which is the correction this file carries. `ENTER`'s frame-pointer push and
//! store are operand-sized, so `66h` makes them 2 bytes and BP. `LEAVE`'s
//! `(E/R)SP <- (E/R)BP` transfer is **stack-address**-sized and the `66h`
//! prefix does not touch it; only its pop is operand-sized. This file asserted
//! one width for both for as long as it existed, and `execute_leave` did the
//! same, so the test and the implementation agreed with each other and with
//! neither the manual nor the machine. P1.15 settled it by executing `66 C9`
//! on the host; the LEAVE test below carries the measurement.
//!
//! There *is* a differential case for `leavew` (`final_forms.rs`) and it
//! structurally cannot separate the two rules: the harness points RBP at a
//! fixed offset from the entry RSP inside a single 64 KiB-aligned region, so a
//! 16-bit and a 64-bit copy give the same answer on every draw, and the input
//! that separates them sends one behaviour to an address the other never
//! touches — an access violation inside the JIT stub. That is the same wall the
//! oracle's "faults inside the stub" exemption names, and it is why this pair
//! is hand-written. The tests below are shaped so the wrong answer is a *value*
//! rather than a fault, which the oracle could not have arranged.

use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _};

const CODE_BASE: u64 = 0x1000;
const STACK_BASE: u64 = 0x7000;
/// Two more pages, **deliberately in different 64 KiB blocks from each other
/// and from the stack**, so that "copied the whole register" and "copied the
/// low 16 bits" name two different mapped addresses rather than one. Without
/// that separation the LEAVE test below cannot fail, which is exactly the
/// position the differential oracle's `leavew` case is in.
const FRAME_BASE: u64 = 0x2_0000;
const DECOY_BASE: u64 = 0x1_0000;

fn new_engine() -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine
        .memory
        .map(STACK_BASE, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(FRAME_BASE, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(DECOY_BASE, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
}

/// `66h enter 0x10, 0` must push only BP (2 bytes), decrementing RSP by 2 and
/// setting BP — not RBP wholesale — to the post-push RSP, then reserve 0x10
/// more bytes. RBP's poisoned upper 48 bits must survive untouched: only the
/// old, buggy behaviour (always RBP, always an 8-byte push) would clear them.
#[test]
fn enter_with_operand_size_prefix_uses_a_2_byte_bp_slot() {
    let mut engine = new_engine();
    engine.reg_write(Register::RSP, 0x7800);
    engine.reg_write(Register::RBP, 0xFFFF_FFFF_FFFF_9999);

    // 66 c8 10 00 00  =  enterw 0x0010, 0
    let code = [0x66, 0xC8, 0x10, 0x00, 0x00];
    engine.memory.write(CODE_BASE, &code).unwrap();

    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap();

    // RSP: pushed BP (2 bytes) then reserved 0x10 bytes of locals.
    assert_eq!(
        engine.reg_read(Register::RSP),
        0x7800 - 2 - 0x10,
        "a 16-bit ENTER must push a 2-byte slot, not 8"
    );

    // The saved BP slot on the stack — right below the original RSP — must be
    // exactly 2 bytes: the old BP's low 16 bits, 0x9999.
    let mut saved = [0u8; 2];
    engine.memory.read(0x7800 - 2, &mut saved).unwrap();
    assert_eq!(
        u16::from_le_bytes(saved),
        0x9999,
        "the saved BP slot must hold the old BP's low 16 bits"
    );

    // New BP: only the low 16 bits are (0x7800 - 2) = 0x77FE; the upper 48
    // bits of RBP must be exactly as poisoned, not zeroed or replaced.
    assert_eq!(
        engine.reg_read(Register::RBP),
        0xFFFF_FFFF_FFFF_0000 | 0x77FE,
        "ENTER's 16-bit form must set BP only, preserving RBP's upper bits"
    );
}

/// The LEAVE half, and it is **not** the same rule — which is what this test
/// used to get wrong, in the same direction the implementation did.
///
/// `LEAVE` has two widths, not one:
///
/// ```text
/// IF StackAddressSize = 32 THEN ESP <- EBP;
///   ELSE IF StackAddressSize = 64 THEN RSP <- RBP;
///   ELSE (* 16 *) SP <- BP; FI;
/// IF OperandSize = 32 THEN EBP <- Pop();
///   ELSE IF OperandSize = 64 THEN RBP <- Pop();
///   ELSE (* 16 *) BP <- Pop(); FI;
/// ```
///
/// The transfer follows the **stack-address size**, which in 64-bit mode is 64
/// whatever prefix is on the instruction; only the pop follows the `66h`
/// operand size. So `66 C9` here copies the *whole* of RBP into RSP and then
/// pops two bytes into BP.
///
/// **This was settled by executing `66 C9` on the host**, not by reading the
/// pseudocode a second time: RBP was pointed at a heap frame, RSP's low 16 bits
/// were poisoned so that a 16-bit `SP <- BP` and a 64-bit `RSP <- RBP` name
/// different addresses, and the machine answered
///
/// ```text
/// frame_ptr = 0x00000255c987c890
/// rsp_after = 0x00000255c987c892   <- frame_ptr + 2: the full-width copy
/// rbp_after = 0x00000255c987abcd   <- BP only: the 2-byte pop
/// ```
///
/// The 16-bit copy would have left the real stack's upper 48 bits in RSP.
///
/// The differential oracle *has* a `leavew` case and cannot reach this: it
/// points RBP at a fixed offset from the entry RSP inside one 64 KiB-aligned
/// data region, so the two rules agree on every draw. See
/// `tests/differential/final_forms.rs`, which now says so beside the case.
#[test]
fn leave_copies_the_whole_frame_pointer_and_pops_only_two_bytes() {
    let mut engine = new_engine();
    // The real frame, at 0x2_07FE. RBP's upper bits are not poison: the
    // transfer must copy them, so they have to name mapped memory.
    let frame = FRAME_BASE + 0x7FE;
    engine.reg_write(Register::RBP, frame);
    // RSP sits in a *different* 64 KiB block, and that block is mapped too —
    // so a 16-bit `SP <- BP` would not fault, it would quietly read the wrong
    // frame. The wrong answer has to be a value, not an error, or this test
    // would pass for the wrong reason the day the decoy page went away.
    engine.reg_write(Register::RSP, DECOY_BASE + 0x7111);
    engine
        .memory
        .write(frame, &0xABCDu16.to_le_bytes())
        .unwrap();
    engine
        .memory
        .write(DECOY_BASE + 0x7FE, &0x1234u16.to_le_bytes())
        .unwrap();

    // 66 c9  =  leavew
    let code = [0x66, 0xC9];
    engine.memory.write(CODE_BASE, &code).unwrap();

    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap();

    assert_eq!(
        engine.reg_read(Register::RBP),
        (frame & !0xFFFF) | 0xABCD,
        "LEAVE's pop is the operand-sized half: BP only, RBP's upper bits kept. \
         0x1234 in the low half would mean the transfer took only 16 bits and \
         the pop read the decoy page"
    );
    assert_eq!(
        engine.reg_read(Register::RSP),
        FRAME_BASE + 0x800,
        "RSP <- RBP at the full stack-address size, then +2 for the pop; a \
         16-bit SP <- BP would have left RSP in the decoy block"
    );
}
