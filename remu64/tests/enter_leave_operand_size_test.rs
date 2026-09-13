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

/// The 64 KiB block a *64-bit* frame-pointer walk would land in, for the
/// 32-bit ENTER test below: `RBP`'s upper 32 bits are poisoned with this, so a
/// walk through `RBP` reads here and a walk through `EBP` reads
/// [`REAL_FRAME`]. Mapped on purpose — see that test.
const WIDE_DECOY_BASE: u64 = 0x1_0000_0000;
/// The enclosing frame the 32-bit display walk must reach.
const REAL_FRAME: u64 = FRAME_BASE + 0x100;

/// The same memory map at 32-bit bitness, plus the page a 64-bit walk would
/// reach, so that "walked EBP" and "walked RBP" name two mapped addresses.
fn new_engine_32() -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode32);
    for base in [CODE_BASE, STACK_BASE, FRAME_BASE, DECOY_BASE] {
        engine.memory.map(base, 0x1000, Permission::ALL).unwrap();
    }
    engine
        .memory
        .map(
            WIDE_DECOY_BASE + FRAME_BASE,
            0x1000,
            Permission::READ | Permission::WRITE,
        )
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

/// `ENTER`'s **display walk** steps the frame pointer through the register of
/// the operand-selected width, and in 32-bit mode that has to be `EBP` rather
/// than `RBP`.
///
/// This is the one call site in `write_stack_reg`'s **frame-pointer** three whose
/// argument is not
/// already masked to the width: the other two pass a value the caller has
/// already reduced (`frame_temp` through `mask_to_width`, the popped slot
/// through `read_memory_sized`), so for those two a 32-bit write and a 64-bit
/// write of the same number are the same number. Inside the display loop the
/// input is the *live* frame-pointer register, read whole, decremented whole,
/// and written back — and the very next statement reads it as an address. So
/// picking `RBP` there instead of `EBP` makes a 32-bit ENTER walk a 64-bit
/// pointer and read the enclosing frame at the wrong address.
///
/// Found by the `control_flow.rs` mutation sweep on 2026-09-13: deleting
/// `(Register::RBP, 4) => Register::EBP` from `write_stack_reg` (then still called
/// `write_frame_reg`) survived the
/// whole suite, because every ENTER/LEAVE test in this workspace was 64-bit
/// and every *other* caller of that arm is width-insensitive by construction.
///
/// **The function grew callers on 2026-09-13 (task 113, 4B.7) and was renamed for
/// it**: it is now the engine's single writer of `(E/R)SP` as well as `(E/R)BP`,
/// because every stack handler but `LEAVE`'s first half had been writing the
/// 64-bit `RSP` with a value masked to `stack_width()` and so zeroing
/// `ESP[31:16]` in `Mode16`. The three call sites this paragraph counts are
/// still the three frame-pointer ones; the stack-pointer callers pass a value
/// that is already masked, which is the same width-insensitivity the sentence
/// above describes.
///
/// The wrong answer is a mapped **value** rather than a fault, on the same
/// argument the LEAVE test below makes: [`WIDE_DECOY_BASE`] is mapped and holds
/// a different sentinel, so a test that stopped distinguishing the two would go
/// red on the value instead of passing because an unmapped read happened to
/// error. A nesting level of 2 is the smallest that enters the loop at all —
/// it runs `level - 1` times.
#[test]
fn a_32_bit_enter_walks_the_display_through_ebp_not_rbp() {
    let mut engine = new_engine_32();

    // The enclosing frame the display walk must reach, and the sentinel it
    // must copy out of it.
    engine
        .memory
        .write(REAL_FRAME, &0x1234_5678u32.to_le_bytes())
        .unwrap();
    // The address a 64-bit walk would reach instead: mapped, so the failure is
    // a wrong number and not an error.
    engine
        .memory
        .write(WIDE_DECOY_BASE + REAL_FRAME, &0xDEAD_BEEFu32.to_le_bytes())
        .unwrap();

    engine.reg_write(Register::RSP, 0x7800);
    // Low 32 bits point one slot above the enclosing frame — the walk
    // decrements by the 4-byte slot before reading. The upper 32 bits are
    // poison: in 32-bit mode they are not architecturally visible, and an
    // `EBP` write is what keeps them from becoming visible.
    engine.reg_write(Register::RBP, WIDE_DECOY_BASE | (REAL_FRAME + 4));

    // c8 10 00 02  =  enter 0x0010, 2   (32-bit operand size in Mode32)
    let code = [0xC8, 0x10, 0x00, 0x02];
    engine.memory.write(CODE_BASE, &code).unwrap();
    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap();

    // Stack after `enter 0x10, 2`, slot = 4:
    //   0x77FC  saved EBP        (frame_temp = 0x7800 - 4)
    //   0x77F8  the display entry copied out of the enclosing frame
    //   0x77F4  frame_temp itself
    //   0x77E4  final ESP, after 0x10 bytes of locals
    let mut entry = [0u8; 4];
    engine.memory.read(0x77F8, &mut entry).unwrap();
    assert_eq!(
        u32::from_le_bytes(entry),
        0x1234_5678,
        "the display walk must step EBP, so it reads the enclosing frame at the 32-bit address; stepping RBP reads the poisoned 64-bit one"
    );
    assert_eq!(
        engine.reg_read(Register::RBP),
        0x77FC,
        "a 32-bit ENTER leaves EBP as the new frame pointer, zero-extended"
    );
    assert_eq!(
        engine.reg_read(Register::RSP),
        0x77E4,
        "three 4-byte slots below 0x7800, then 0x10 bytes of locals"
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
