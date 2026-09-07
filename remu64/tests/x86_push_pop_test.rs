//! Regression tests for `execute_push` / `execute_pop` operand-width and
//! encoding coverage, with a focus on 32-bit mode.
//!
//! Reference semantics (Intel SDM Vol. 2 "PUSH"/"POP"): the amount SP moves is
//! the *operand size*, which in 32-bit mode is 4 for `68 id` (`push imm32`),
//! `6A ib` (`push imm8`, sign-extended to 32) and the segment-register forms,
//! and 2 when a `66h` prefix selects a 16-bit operand.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const STACK_TOP: u64 = 0x7800;
/// RFLAGS bit 1, which the architecture hardwires to 1 — it reads as set on
/// every real CPU and no instruction can clear it. `Flags::RESERVED1` in
/// `cpu.rs` is the same bit; it is spelled out here so this file's assertions
/// do not depend on the name the engine happens to give it.
const RESERVED1: u64 = 1 << 1;

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP);
    engine
}

/// Run `code` for one instruction and return (delta ESP moved, value at new SP).
fn push_once(mode: EngineMode, code: &[u8], read_len: usize) -> (u64, u64) {
    let mut engine = engine(mode);
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let sp = engine.reg_read(Register::RSP);
    let mut buf = [0u8; 8];
    engine.memory.read(sp, &mut buf[..read_len]).unwrap();
    (STACK_TOP - sp, u64::from_le_bytes(buf))
}

#[test]
fn push_imm8_is_supported_in_32bit_mode() {
    // 6A 10 -> push imm8, sign-extended to the 32-bit operand size.
    let (delta, value) = push_once(EngineMode::Mode32, &[0x6A, 0x10], 4);
    assert_eq!(
        delta, 4,
        "push imm8 must move ESP by the 32-bit operand size"
    );
    assert_eq!(value, 0x10);
}

#[test]
fn push_imm8_sign_extends_in_32bit_mode() {
    // 6A FF -> push -1, sign-extended to 0xFFFFFFFF.
    let (delta, value) = push_once(EngineMode::Mode32, &[0x6A, 0xFF], 4);
    assert_eq!(delta, 4);
    assert_eq!(value, 0xFFFF_FFFF);
}

#[test]
fn push_imm32_moves_esp_by_four_in_32bit_mode() {
    // 68 78 56 34 12 -> push 0x12345678. This is `Code::Pushd_imm32`, the
    // 32-bit-mode encoding; the 64-bit one is `Code::Pushq_imm32`.
    let (delta, value) = push_once(EngineMode::Mode32, &[0x68, 0x78, 0x56, 0x34, 0x12], 4);
    assert_eq!(delta, 4, "push imm32 in Mode32 must move ESP by 4, not 8");
    assert_eq!(value, 0x1234_5678);
}

#[test]
fn push_imm32_still_moves_rsp_by_eight_in_64bit_mode() {
    let (delta, value) = push_once(EngineMode::Mode64, &[0x68, 0x78, 0x56, 0x34, 0x12], 8);
    assert_eq!(delta, 8);
    assert_eq!(value, 0x1234_5678);
}

#[test]
fn push_imm8_sign_extends_to_64_bits_in_64bit_mode() {
    let (delta, value) = push_once(EngineMode::Mode64, &[0x6A, 0xFF], 8);
    assert_eq!(delta, 8);
    assert_eq!(value, u64::MAX);
}

#[test]
fn push_imm16_moves_esp_by_two() {
    // 66 68 34 12 -> push word 0x1234
    let (delta, value) = push_once(EngineMode::Mode32, &[0x66, 0x68, 0x34, 0x12], 2);
    assert_eq!(delta, 2);
    assert_eq!(value, 0x1234);
}

#[test]
fn push_imm8_with_operand_size_prefix_moves_esp_by_two() {
    // 66 6A 10 -> push word, imm8 sign-extended to 16 bits
    let (delta, value) = push_once(EngineMode::Mode32, &[0x66, 0x6A, 0x10], 2);
    assert_eq!(delta, 2);
    assert_eq!(value, 0x10);
}

#[test]
fn push_segment_registers_is_supported_in_32bit_mode() {
    // 1E = push ds, 06 = push es, 0E = push cs, 16 = push ss, 0F A0 = push fs.
    for code in [
        &[0x1E][..],
        &[0x06][..],
        &[0x0E][..],
        &[0x16][..],
        &[0x0F, 0xA0][..],
    ] {
        let mut engine = engine(EngineMode::Mode32);
        engine.memory.write(CODE, code).unwrap();
        engine
            .emu_start(CODE, 0, 0, 1)
            .unwrap_or_else(|e| panic!("segment push {code:02X?} failed: {e}"));
        assert_eq!(
            STACK_TOP - engine.reg_read(Register::RSP),
            4,
            "segment push {code:02X?} must move ESP by the 32-bit operand size"
        );
    }
}

#[test]
fn pop_segment_registers_is_supported_in_32bit_mode() {
    // 1F = pop ds, 07 = pop es, 17 = pop ss, 0F A1 = pop fs.
    for code in [&[0x1F][..], &[0x07][..], &[0x17][..], &[0x0F, 0xA1][..]] {
        let mut engine = engine(EngineMode::Mode32);
        engine.reg_write(Register::RSP, 0x7000);
        engine
            .memory
            .write(0x7000, &0x0000_002Bu32.to_le_bytes())
            .unwrap();
        engine.memory.write(CODE, code).unwrap();
        engine
            .emu_start(CODE, 0, 0, 1)
            .unwrap_or_else(|e| panic!("segment pop {code:02X?} failed: {e}"));
        assert_eq!(
            engine.reg_read(Register::RSP),
            0x7004,
            "segment pop {code:02X?} must move ESP by the 32-bit operand size"
        );
    }
}

#[test]
fn push_wraps_esp_within_32_bits() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0xFFFF_F000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0);
    engine.memory.write(CODE, &[0x50]).unwrap(); // push eax
    engine.reg_write(Register::RAX, 0xAABB_CCDD);
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(
        engine.reg_read(Register::RSP),
        0xFFFF_FFFC,
        "ESP must wrap within 32 bits, not borrow into the upper half of RSP"
    );
    let mut buf = [0u8; 4];
    engine.memory.read(0xFFFF_FFFC, &mut buf).unwrap();
    assert_eq!(u32::from_le_bytes(buf), 0xAABB_CCDD);
}

#[test]
fn pop_wraps_esp_within_32_bits() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0xFFFF_F000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0xFFFF_FFFC);
    engine
        .memory
        .write(0xFFFF_FFFC, &0x1122_3344u32.to_le_bytes())
        .unwrap();
    engine.memory.write(CODE, &[0x58]).unwrap(); // pop eax
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(engine.reg_read(Register::RAX), 0x1122_3344);
    assert_eq!(
        engine.reg_read(Register::RSP),
        0,
        "ESP must wrap within 32 bits on pop"
    );
}

#[test]
fn push_then_pop_round_trips_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    // push 0x12345678 ; push 0x10 ; pop eax ; pop ecx
    engine
        .memory
        .write(
            CODE,
            &[0x68, 0x78, 0x56, 0x34, 0x12, 0x6A, 0x10, 0x58, 0x59],
        )
        .unwrap();
    engine.emu_start(CODE, 0, 0, 4).unwrap();

    assert_eq!(engine.reg_read(Register::EAX), 0x10);
    assert_eq!(engine.reg_read(Register::ECX), 0x1234_5678);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP,
        "two pushes and two pops must leave ESP where it started"
    );
}

/// `PUSHFQ` pushes the live RFLAGS, and `POPFQ` installs exactly the image it
/// popped — including *clearing* the flags that image leaves clear.
///
/// Both were broken by the same expression, `(1u64 << (width * 8)) - 1`, which
/// for the 64-bit forms is a shift by 64: a debug build panics and a release
/// build gets `1 << 64 == 1` from the hardware's six-bit shift-count mask, so
/// the mask came out zero. PUSHFQ then wrote zero instead of the flags, and
/// POPFQ's "keep the bits above this width" term kept *every* current bit, so
/// the result was `current | popped` and no flag could ever be cleared.
///
/// Only the 64-bit forms were affected — a narrower form shifts by less than 64
/// — which is why two widths are tested side by side here. The narrow one is
/// **`PUSHFW`**, not `PUSHFD`: in 64-bit mode `PUSHF`/`POPF` default to a
/// 64-bit operand size and a 32-bit form is not encodable at all, so `66 9C`
/// is `PUSHFW` and pushes two bytes. This comment and the label in the table
/// below both said "the 32-bit form" until P1.15; the width assertion was
/// right, the name was not, and a reader could have gone looking for a 32-bit
/// path that does not exist here.
///
/// Reported from an x64 VMProtect trace, where handlers bracket their work in
/// `pushfq ... popfq` to keep the guest's flags intact.
#[test]
fn pushfq_pushes_the_live_flags_and_popfq_can_clear_them() {
    const ZF: u64 = 1 << 6;
    const CF: u64 = 1 << 0;
    // Bit 1 is hardwired to 1 and IF is what any user-mode thread runs with.
    const BASE: u64 = 0x202;

    // PUSHFQ must write the flags, not zero. The 16-bit form is the control.
    for (name, code, width) in [
        ("pushfq", vec![0x9Cu8], 8usize),
        ("pushfw", vec![0x66, 0x9C], 2),
    ] {
        let mut e = engine(EngineMode::Mode64);
        e.reg_write(Register::RFLAGS, BASE | ZF | CF);
        e.memory.write(CODE, &code).unwrap();
        e.emu_start(CODE, 0, 0, 1).unwrap();

        let sp = e.reg_read(Register::RSP);
        assert_eq!(STACK_TOP - sp, width as u64, "{name} moved RSP by {width}");
        let mut buf = [0u8; 8];
        e.memory.read(sp, &mut buf[..width]).unwrap();
        assert_eq!(
            u64::from_le_bytes(buf) & (ZF | CF),
            ZF | CF,
            "{name} did not push the live flags"
        );
    }

    // POPFQ must be able to clear. Start with ZF and CF set, pop an image with
    // both clear, and require them clear afterwards.
    let mut e = engine(EngineMode::Mode64);
    e.reg_write(Register::RFLAGS, BASE | ZF | CF);
    e.memory.write(STACK_TOP - 8, &BASE.to_le_bytes()).unwrap();
    e.reg_write(Register::RSP, STACK_TOP - 8);
    e.memory.write(CODE, &[0x9D]).unwrap();
    e.emu_start(CODE, 0, 0, 1).unwrap();

    let flags = e.flags_read().bits();
    assert_eq!(flags & ZF, 0, "popfq could not clear ZF");
    assert_eq!(flags & CF, 0, "popfq could not clear CF");
    assert_eq!(
        flags & RESERVED1,
        RESERVED1,
        "popfq cleared the hardwired bit 1"
    );
    assert_eq!(
        e.reg_read(Register::RSP),
        STACK_TOP,
        "popfq must release its eight bytes"
    );

    // And must still be able to set.
    let mut e = engine(EngineMode::Mode64);
    e.reg_write(Register::RFLAGS, BASE);
    e.memory
        .write(STACK_TOP - 8, &(BASE | ZF | CF).to_le_bytes())
        .unwrap();
    e.reg_write(Register::RSP, STACK_TOP - 8);
    e.memory.write(CODE, &[0x9D]).unwrap();
    e.emu_start(CODE, 0, 0, 1).unwrap();
    assert_eq!(e.flags_read().bits() & (ZF | CF), ZF | CF);
    assert_eq!(
        e.flags_read().bits() & RESERVED1,
        RESERVED1,
        "popfq cleared the hardwired bit 1"
    );
}

/// **RFLAGS bit 1 is hardwired to 1**, and `POPF*` must produce it set whatever
/// the popped image says — which is a rule with *two* halves, because the image
/// can have the bit clear or set and the handler must answer 1 either way.
///
/// Found by mutation testing, and it is worth recording why it was invisible.
/// `execute_popfq` ends `... | Flags::RESERVED1`; replacing that `|` with `^`
/// survived the whole suite. The two operators agree on the half the line's own
/// comment defends — a popped image with bit 1 *clear*, where `0 | 1` and
/// `0 ^ 1` are both 1 — and disagree on the other, where `^` **clears** a bit
/// the architecture never lets be 0. Every existing `POPF` test used an image
/// with bit 1 already set (`0x202`, and `stack32.rs`'s `IMAGE_ALL_SET`), so the
/// input reached the line every time and nothing looked at the answer.
///
/// Both halves are pinned here, at all three widths, so neither operator nor
/// either direction can go unobserved again.
#[test]
fn popf_produces_the_hardwired_bit_one_whatever_the_image_says() {
    // POPFQ (0x9D), POPFD is the same opcode at 32 bits, POPFW takes 0x66.
    for (name, code, width) in [
        ("popfq", vec![0x9Du8], 8usize),
        ("popfw", vec![0x66, 0x9D], 2),
    ] {
        for (half, image) in [
            ("image with bit 1 clear", 0x0u64),
            ("image with bit 1 set", RESERVED1),
            ("image with every bit set", u64::MAX),
        ] {
            let mut e = engine(EngineMode::Mode64);
            // Start with bit 1 clear so a handler that merely preserves what it
            // had cannot pass by accident.
            e.reg_write(Register::RFLAGS, 0);
            e.memory.write(STACK_TOP - 8, &image.to_le_bytes()).unwrap();
            e.reg_write(Register::RSP, STACK_TOP - 8);
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, 0, 0, 1).unwrap();

            assert_eq!(
                e.flags_read().bits() & RESERVED1,
                RESERVED1,
                "{name} with an {half} left RFLAGS.1 clear; the architecture \
                 hardwires it to 1 (width {width})"
            );
        }
    }
}
