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

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP).unwrap();
    engine
}

/// Run `code` for one instruction and return (delta ESP moved, value at new SP).
fn push_once(mode: EngineMode, code: &[u8], read_len: usize) -> (u64, u64) {
    let mut engine = engine(mode);
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let sp = engine.reg_read(Register::RSP).unwrap();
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
            STACK_TOP - engine.reg_read(Register::RSP).unwrap(),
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
        engine.reg_write(Register::RSP, 0x7000).unwrap();
        engine
            .memory
            .write(0x7000, &0x0000_002Bu32.to_le_bytes())
            .unwrap();
        engine.memory.write(CODE, code).unwrap();
        engine
            .emu_start(CODE, 0, 0, 1)
            .unwrap_or_else(|e| panic!("segment pop {code:02X?} failed: {e}"));
        assert_eq!(
            engine.reg_read(Register::RSP).unwrap(),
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
    engine.reg_write(Register::RSP, 0).unwrap();
    engine.memory.write(CODE, &[0x50]).unwrap(); // push eax
    engine.reg_write(Register::RAX, 0xAABB_CCDD).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(
        engine.reg_read(Register::RSP).unwrap(),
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
    engine.reg_write(Register::RSP, 0xFFFF_FFFC).unwrap();
    engine
        .memory
        .write(0xFFFF_FFFC, &0x1122_3344u32.to_le_bytes())
        .unwrap();
    engine.memory.write(CODE, &[0x58]).unwrap(); // pop eax
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(engine.reg_read(Register::RAX).unwrap(), 0x1122_3344);
    assert_eq!(
        engine.reg_read(Register::RSP).unwrap(),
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

    assert_eq!(engine.reg_read(Register::EAX).unwrap(), 0x10);
    assert_eq!(engine.reg_read(Register::ECX).unwrap(), 0x1234_5678);
    assert_eq!(
        engine.reg_read(Register::RSP).unwrap(),
        STACK_TOP,
        "two pushes and two pops must leave ESP where it started"
    );
}
