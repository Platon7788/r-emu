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
//! A hand-verified unit test is used rather than a differential one for the
//! same practical reason `loop_test.rs` gives for LOOP/LOOPE/LOOPNE: nothing
//! in `tests/differential` runs the generic register harness with a
//! `66h`-prefixed stack-frame instruction, and building that plumbing would
//! touch shared infrastructure far out of proportion to this one bug.

use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _};

const CODE_BASE: u64 = 0x1000;
const STACK_BASE: u64 = 0x7000;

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

/// The LEAVE half of the same rule: `66h leave` must copy BP into SP (not
/// RBP into RSP) and pop only 2 bytes back into BP, leaving RBP's upper 48
/// bits exactly as they were. RSP starts unpoisoned here — the LEAVE-in-
/// 64-bit-mode-with-66h combination genuinely does address memory with the
/// *full* RSP after only its low 16 bits were updated (there is no 64-bit-mode
/// analogue of a 16-bit stack segment to wrap it), so poisoning RSP's upper
/// bits here would just point the implicit pop at a different, correct-but-
/// confusing address rather than demonstrating anything about this bug; RBP's
/// poison alone already exercises the width-preserving write this bug is
/// about.
#[test]
fn leave_with_operand_size_prefix_uses_a_2_byte_bp_slot() {
    let mut engine = new_engine();
    // RBP's low 16 bits point at a 2-byte slot holding the value LEAVE must
    // pop back into BP; the upper 48 bits are poison that must survive.
    engine.reg_write(Register::RBP, 0xFFFF_FFFF_FFFF_0000 | 0x77FE);
    engine.reg_write(Register::RSP, 0x1111); // must be overwritten by BP, not RBP
    engine
        .memory
        .write(0x77FE, &0xABCDu16.to_le_bytes())
        .unwrap();

    // 66 c9  =  leavew
    let code = [0x66, 0xC9];
    engine.memory.write(CODE_BASE, &code).unwrap();

    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap();

    assert_eq!(
        engine.reg_read(Register::RBP),
        0xFFFF_FFFF_FFFF_0000 | 0xABCD,
        "LEAVE's 16-bit form must pop into BP only, preserving RBP's upper bits"
    );
    // RSP = old BP (0x77FE) + 2 (the pop). RSP started unpoisoned, so this is
    // an exact value, not just a low-16-bits check.
    assert_eq!(
        engine.reg_read(Register::RSP),
        0x7800,
        "LEAVE's 16-bit form must set SP to BP, then pop must advance it by 2"
    );
}
