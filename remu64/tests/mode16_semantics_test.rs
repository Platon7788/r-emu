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

// ------------------------------------- the upper half of ESP, at a 16-bit SP
//
// `dual-architecture.md`'s 4B.7, and the row's premise was right: measured
// before the fix, a `Mode16` engine with `RSP = 0xDEAD_BEEF_1234_1000` came out
// of a single `push ax` with `RSP = 0x0FFE`. Every stack handler read the
// pointer, masked it to `Engine::stack_width()` — 2 here — and then wrote the
// result back through `Register::RSP`, which is the **64-bit** name, so the
// masked value replaced the whole register.
//
// The architecture says otherwise, and says it in the instruction's own
// pseudocode rather than in prose. Intel SDM Vol. 2B, `PUSH`:
//
//     IF StackAddrSize = 64 THEN ... RSP <- RSP - 8
//     ELSE IF StackAddrSize = 32 THEN ... ESP <- ESP - 4
//     ELSE (* StackAddrSize = 16 *) ... SP <- SP - 2
//
// The register named at a 16-bit stack address size is `SP`, and a write to
// `SP` leaves the rest of the register alone. `POP`, `CALL`, `RET`, `ENTER`,
// `LEAVE`, `PUSHA`/`POPA` and `PUSHF`/`POPF` all carry the same three-way
// split.
//
// **`LEAVE`'s first half was already right**, and that is what made the row
// writable: it wrote `(E/R)SP` through `write_stack_reg` (then called
// `write_frame_reg`), which picks `SP`/`ESP`/`RSP` by width. The fix is to
// route the other ten sites through the same function.
//
// # Why there is no hardware measurement here, and it is not for want of asking
//
// The stack address size comes from `SS`'s B flag, and there is **no prefix for
// it** — `66h` is operand size and `67h` is address size, and neither reaches
// `SS.B`. So a 16-bit stack address size needs a descriptor with B = 0, and
// stage 4A's exhaustive scan of all 512 RPL=3 GDT selectors on this platform
// found zero user-reachable 16-bit segments. `differential/mode32.rs`'s
// excursion runs on `0x23`, which is B = 1, and therefore measures
// `StackAddrSize = 32` and cannot be made to measure 16. This section is read
// off the pseudocode above and says so.

/// A stack pointer whose upper 48 bits are recognisable, so that "preserved"
/// and "replaced" are different answers rather than both being zero.
const SEEDED_RSP: u64 = 0xDEAD_BEEF_1234_1000;
/// What must survive every instruction below.
const ITS_UPPER_BITS: u64 = 0xDEAD_BEEF_1234;

fn seeded_mode16() -> Engine<remu64::OwnedMemory> {
    let mut e = mode16();
    e.reg_write(Register::RSP, SEEDED_RSP);
    // ENTER/LEAVE read BP; keep its low word inside the mapped window.
    e.reg_write(Register::RBP, 0x1000);
    e
}

/// The row's own defect, on the simplest instruction that has it.
#[test]
fn a_mode16_push_moves_sp_and_leaves_the_rest_of_esp_alone() {
    let mut e = seeded_mode16();

    run(&mut e, &[0x50], 1); // push ax

    assert_eq!(
        e.reg_read(Register::RSP),
        (ITS_UPPER_BITS << 16) | 0x0FFE,
        "SP moves by two; ESP[31:16] is not the stack pointer at this address size"
    );
}

/// **Every** stack handler, not only the one the row named.
///
/// Written as a table for the reason task 111's `memory.rs` fix records: the
/// same expression had been copied to enough places that fixing the reported
/// one would not have been a fix. There were eleven writers of the stack
/// pointer; ten were wrong and `LEAVE`'s first half was right. A twelfth added
/// tomorrow is caught here only if it is added to this list too — which is why
/// the engine now has a single function that writes this register, and why that
/// function's doc comment is where the argument lives.
#[test]
fn every_stack_handler_preserves_the_upper_half_not_only_push() {
    // Each entry runs exactly one instruction from the seeded state. The
    // resulting SP differs per instruction and is not what this case is about;
    // the upper 48 bits are.
    let program: &[(&[u8], &str)] = &[
        (&[0x50], "push ax"),
        (&[0x58], "pop ax"),
        (&[0x60], "pusha"),
        (&[0x61], "popa"),
        (&[0x9C], "pushf"),
        (&[0x9D], "popf"),
        (&[0xE8, 0x00, 0x00], "call rel16"),
        (&[0xC3], "ret"),
        (&[0xCB], "retf"),
        (&[0xC8, 0x00, 0x00, 0x00], "enter 0, 0"),
        (&[0xC9], "leave"),
    ];

    for (bytes, name) in program {
        let mut e = seeded_mode16();
        if *name == "retf" {
            // RETF pops IP from SP and CS from SP+2. Put the current CS
            // there, so the far return stays in this code segment: a far
            // transfer to a selector the engine's code-segment model does not
            // name is refused as `FarTransferChangesCodeWidth` before it
            // moves SP, and this case is about how SP moves.
            let cs = e.cpu.segments.cs.selector;
            e.memory
                .write(SEEDED_RSP as u16 as u64 + 2, &cs.to_le_bytes())
                .unwrap();
        }
        run(&mut e, bytes, 1);

        assert_eq!(
            e.reg_read(Register::RSP) >> 16,
            ITS_UPPER_BITS,
            "{name} replaced the whole stack pointer instead of writing SP"
        );
    }
}

/// `PUSHF`/`POPF` were the other half of the same defect, in the other
/// direction: they consulted `stack_width()` **nowhere**, so the pointer never
/// wrapped at all.
///
/// With `SP = 0`, `pushf` must leave `SP = 0xFFFE` — the same answer
/// `sp_wraps_at_sixteen_bits` above pins for `push ax`. Before the fix it left
/// `SP = 0xFFFF_FFFF_FFFF_FFFE`, which is not a stack pointer in any mode this
/// engine has, and the store went with it.
#[test]
fn pushf_wraps_sp_at_sixteen_bits_like_every_other_push() {
    let mut e = mode16();
    e.reg_write(Register::RSP, 0x0000);

    run(&mut e, &[0x9C], 1); // pushf

    assert_eq!(
        e.reg_read(Register::RSP),
        0xFFFE,
        "PUSHF wraps the stack pointer exactly as PUSH does"
    );
    let mut word = [0u8; 2];
    e.memory.read(0xFFFE, &mut word).unwrap();
    assert_ne!(word, [0x00, 0x00], "and the flags image landed there");
}

/// The guard against over-correcting: `Mode32` must still **zero-extend**.
///
/// At a 32-bit stack address size the SDM's pseudocode names `ESP`, and a write
/// through a 32-bit register name zeroes the upper half of the 64-bit backing
/// register — which is also exactly what masking to four bytes and writing
/// `RSP` used to do. A fix that preserved the upper bits in every mode would
/// pass every case above and break this one.
#[test]
fn a_mode32_push_still_zero_extends_the_stack_pointer() {
    let mut e = Engine::new(EngineMode::Mode32);
    e.memory.map(0x0000, 0x2000, Permission::ALL).unwrap();
    e.reg_write(Register::RSP, 0xDEAD_BEEF_0000_1000);

    e.memory.write(CODE, &[0x50]).unwrap(); // push eax
    e.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(
        e.reg_read(Register::RSP),
        0x0FFC,
        "ESP is the stack pointer at this address size, and a 32-bit write zero-extends"
    );
}
