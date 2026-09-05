//! What `EngineMode::Mode16` actually does — including the part it gets wrong.
//!
//! [`EngineMode::Mode16`]'s doc comment makes three claims about behaviour, and
//! until this file existed nothing checked any of them: all three could be
//! changed at once and `cargo test --workspace` stayed green. Two of the three
//! are ordinary correctness claims. The third is a **pinned limitation**, and it
//! is the reason this file is worth reading before it is worth editing.
//!
//! * A push/pop slot is 2 bytes, and SP wraps within 16 bits.
//! * Code is decoded at 16-bit bitness, and a computed address is truncated to
//!   16 bits.
//! * **There is no real-mode segmentation.** Loading a segment register writes
//!   its selector and not its base, and no base is added to a reference that
//!   carries no explicit segment prefix — so `DS:[BX]` is `BX`, where hardware
//!   would read `DS * 16 + BX`. No error is raised. That is the one absence in
//!   `lib.rs`'s "what this emulator does not model" that fails *silently*, which
//!   is why `EngineMode::Mode16` carries the loudest warning of the three.
//!
//! # This file deliberately asserts a wrong answer
//!
//! `ds_base_is_not_added_which_is_the_documented_limitation` pins the value a
//! real 8086 would not produce. It is here so the limitation cannot stop being
//! documented by quietly stopping being true — a doc nothing executes decays —
//! and so that the day someone builds real-mode segmentation (plan items P5.5
//! and X5), the suite tells them exactly which assertion to delete rather than
//! leaving them to guess whether anything depended on the old behaviour.
//!
//! **If that test fails because segmentation was implemented, delete it and say
//! so in the commit.** If it fails for any other reason, something silently
//! changed how `Mode16` resolves addresses.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;

/// A Mode16 engine with a flat, fully mapped low megabyte-ish and one page up at
/// `0x10000` — the address a *non*-truncated computation would reach.
fn mode16() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode16);
    engine.memory.map(0x0000, 0x2000, Permission::ALL).unwrap();
    // The top of the 16-bit address space, where a wrapped SP lands.
    engine
        .memory
        .map(0xF000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(0x10000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(0x12000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8], count: usize) {
    engine.memory.write(CODE, code).unwrap();
    engine
        .emu_start(CODE, 0, 0, count)
        .expect("Mode16 run returned an error");
}

/// `push ax` moves SP by 2 and writes exactly two bytes.
///
/// This pins the *slot*, which — despite what `EngineMode`'s doc used to say —
/// does not come from `Engine::stack_width` at all. It comes from
/// `stack_operand_size`, i.e. iced's `Instruction::stack_pointer_increment`,
/// which is `-2` here only because these bytes were decoded at 16-bit bitness.
/// Change the decoder's `Mode16 => 16` arm and this fails; change
/// `stack_width`'s `Mode16 => 2` and it does not (see the next test for the arm
/// that one really controls).
#[test]
fn a_push_slot_is_two_bytes() {
    let mut e = mode16();
    // Sentinels above and below where the pushed word must land.
    e.memory.write(0x07F8, &[0xCC; 16]).unwrap();
    e.reg_write(Register::RSP, 0x0800);

    // mov ax, 0xBEEF ; push ax
    run(&mut e, &[0xB8, 0xEF, 0xBE, 0x50], 2);

    assert_eq!(
        e.reg_read(Register::RSP),
        0x07FE,
        "a Mode16 push must move SP by 2"
    );
    let mut window = [0u8; 4];
    e.memory.read(0x07FE, &mut window).unwrap();
    assert_eq!(
        window,
        [0xEF, 0xBE, 0xCC, 0xCC],
        "a Mode16 push must write exactly two bytes, leaving the sentinels above it"
    );
}

/// SP wraps at 16 bits, and *this* is what `Engine::stack_width`'s `Mode16 => 2`
/// decides.
///
/// `stack_width` names the width the stack pointer is masked to before and
/// after every push, pop, call and return — not the size of the slot. The two
/// are separable and this is the program that separates them: pushing a word
/// with `SP = 0` must leave `SP = 0xFFFE` and store the word at `0xFFFE`.
/// Widen the arm to 4 and SP becomes `0xFFFF_FFFE` instead, which is not a
/// 16-bit stack pointer and not even mapped here.
#[test]
fn sp_wraps_at_sixteen_bits() {
    let mut e = mode16();
    e.reg_write(Register::RSP, 0x0000);

    // mov ax, 0xBEEF ; push ax
    run(&mut e, &[0xB8, 0xEF, 0xBE, 0x50], 2);

    assert_eq!(
        e.reg_read(Register::RSP),
        0xFFFE,
        "SP must wrap within 16 bits; a wider value means stack_width is not 2"
    );
    let mut word = [0u8; 2];
    e.memory.read(0xFFFE, &mut word).unwrap();
    assert_eq!(word, [0xEF, 0xBE], "the word must land at the wrapped SP");
}

/// A computed address is truncated to 16 bits.
///
/// `0xFFF0 + 0x25` is `0x10015`, which is mapped and holds a different byte, so
/// this distinguishes "truncated" from "the high page happened to read the
/// same". It pins the decoder bitness too: decode these bytes at 32 bits and
/// nothing about the resulting instruction stream resembles this program.
#[test]
fn a_computed_address_is_truncated_to_sixteen_bits() {
    let mut e = mode16();
    e.memory.write(0x0015, &[0x5A]).unwrap();
    e.memory.write(0x10015, &[0x77]).unwrap();

    // mov bx, 0xFFF0 ; mov cl, [bx+0x25]
    run(&mut e, &[0xBB, 0xF0, 0xFF, 0x8A, 0x4F, 0x25], 2);

    assert_eq!(
        e.reg_read(Register::RCX) & 0xFF,
        0x5A,
        "0xFFF0 + 0x25 must wrap to 0x0015, not reach 0x10015"
    );
}

/// **This test pins a limitation, not a correct result.**
///
/// The program is the one `EngineMode::Mode16` and `lib.rs` both document. On
/// hardware `mov cl, [bx]` after `mov ds, ax` reads `DS * 16 + BX` = `0x12350`.
/// Here it reads `BX` = `0x0010`, `Ok(())` is returned, and nothing is raised —
/// a plausible wrong answer, which is the whole reason `Mode16` is warned about
/// rather than merely listed.
///
/// See this file's header before changing it.
#[test]
fn ds_base_is_not_added_which_is_the_documented_limitation() {
    let mut e = mode16();
    e.memory.write(0x0010, &[0xAA]).unwrap();
    e.memory.write(0x12350, &[0xBB]).unwrap();

    // mov ax, 0x1234 ; mov ds, ax ; mov bx, 0x10 ; mov cl, [bx]
    e.memory
        .write(
            CODE,
            &[0xB8, 0x34, 0x12, 0x8E, 0xD8, 0xBB, 0x10, 0x00, 0x8A, 0x0F],
        )
        .unwrap();
    let outcome = e.emu_start(CODE, 0, 0, 4);

    // No error: this is the silent half of "what this emulator does not model".
    assert!(
        outcome.is_ok(),
        "the documented failure is silent; an error here means it stopped being silent: {outcome:?}"
    );
    assert_eq!(
        e.reg_read(Register::RCX) & 0xFF,
        0xAA,
        "DS:[BX] resolves to BX; 0xBB would mean a real-mode base was added"
    );
    assert_eq!(
        e.cpu.segments.ds.selector, 0x1234,
        "loading DS must write the selector"
    );
    assert_eq!(
        e.cpu.segments.ds.base, 0,
        "loading DS must not derive a base from the selector"
    );
}
