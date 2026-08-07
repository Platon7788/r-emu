use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

#[test]
fn test_x86_call_rel32_pushes_return_address_and_jumps() {
    let mut engine = Engine::new(EngineMode::Mode32);

    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();

    engine.reg_write(Register::ESP, 0x7800);

    // 0x1000: call 0x100A         (E8 rel32, next_ip = 0x1005, rel32 = 5)
    // 0x1005: nop * 5             (skipped over by the call)
    // 0x100A: mov eax, 0x1234
    let code = vec![
        0xE8, 0x05, 0x00, 0x00, 0x00, // call 0x100A
        0x90, 0x90, 0x90, 0x90, 0x90, // nop * 5
        0xB8, 0x34, 0x12, 0x00, 0x00, // mov eax, 0x1234
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // call must have jumped straight to 0x100A (over the nops) and executed the mov there
    assert_eq!(engine.reg_read(Register::EAX), 0x1234);

    // ESP must be decremented by 4 (32-bit push), not 8
    assert_eq!(engine.reg_read(Register::ESP), 0x7800 - 4);

    // the pushed return address must be the 32-bit next_ip (0x1005), not a 64-bit value
    let mut buf = [0u8; 4];
    engine.memory.read(0x7800 - 4, &mut buf).unwrap();
    assert_eq!(u32::from_le_bytes(buf), 0x1005);
}

#[test]
fn test_x86_ret_pops_return_address_and_adjusts_esp() {
    let mut engine = Engine::new(EngineMode::Mode32);

    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();

    engine.reg_write(Register::ESP, 0x7800);

    // Simulate a return address already pushed on the stack
    engine
        .memory
        .write(0x7800, &0xDEAD1234u32.to_le_bytes())
        .unwrap();

    let code = vec![0xC3]; // ret
    engine.memory.write(0x1000, &code).unwrap();

    // stop as soon as RIP reaches the popped target, before trying to decode there
    engine.emu_start(0x1000, 0xDEAD1234, 0, 0).unwrap();

    // ESP must be incremented by 4 (32-bit pop), not 8
    assert_eq!(engine.reg_read(Register::ESP), 0x7800 + 4);

    // RIP (the emulator's sole IP register) must land on the popped 32-bit address
    assert_eq!(engine.reg_read(Register::RIP), 0xDEAD1234);
}

/// A `66h` operand-size override switches near CALL's default 32-bit operand
/// size to 16-bit in 32-bit mode (iced decodes it into a distinct
/// `Call_rel16`, not `Call_rel32_32` with a prefix byte along for the ride),
/// so the pushed return address must be 2 bytes and ESP must move by 2, not
/// 4. This used to be derived purely from `EngineMode` (always 4 bytes in
/// 32-bit mode), ignoring the prefix entirely.
#[test]
fn test_x86_call_rel16_with_operand_size_prefix_pushes_2_byte_slot() {
    let mut engine = Engine::new(EngineMode::Mode32);

    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();

    engine.reg_write(Register::ESP, 0x7800);

    // 0x1000: 66 call 0x1009      (66 E8 rel16, next_ip = 0x1004, rel16 = 5)
    // 0x1004: nop * 5             (skipped over by the call)
    // 0x1009: mov eax, 0x1234
    let code = vec![
        0x66, 0xE8, 0x05, 0x00, // 66 call 0x1009
        0x90, 0x90, 0x90, 0x90, 0x90, // nop * 5
        0xB8, 0x34, 0x12, 0x00, 0x00, // mov eax, 0x1234
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // call must have jumped straight to 0x1009 (over the nops) and executed the mov there
    assert_eq!(engine.reg_read(Register::EAX), 0x1234);

    // ESP must be decremented by 2 (16-bit push under 66h), not 4
    assert_eq!(engine.reg_read(Register::ESP), 0x7800 - 2);

    // the pushed return address must be the 16-bit next_ip (0x1004) in a 2-byte slot
    let mut buf = [0u8; 2];
    engine.memory.read(0x7800 - 2, &mut buf).unwrap();
    assert_eq!(u16::from_le_bytes(buf), 0x1004);
}

/// The RET half of the same rule: `66h` switches near RET's operand size to
/// 16-bit in 32-bit mode (`Retnw`, not `Retnd`), so it must pop only 2 bytes
/// and move ESP by 2. The sentinel high half must not be consumed at all —
/// a RET that (as before this fix) always popped 4 bytes would read it into
/// RIP and land somewhere far from the intended target.
#[test]
fn test_x86_ret_with_operand_size_prefix_pops_2_byte_slot() {
    let mut engine = Engine::new(EngineMode::Mode32);

    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();

    engine.reg_write(Register::ESP, 0x7800);

    // High half (0xDEAD) is a sentinel that a correct 66h RET must not touch.
    engine
        .memory
        .write(0x7800, &0xDEAD1234u32.to_le_bytes())
        .unwrap();

    let code = vec![0x66, 0xC3]; // 66 ret
    engine.memory.write(0x1000, &code).unwrap();

    engine.emu_start(0x1000, 0x1234, 0, 0).unwrap();

    // ESP must be incremented by 2 (16-bit pop under 66h), not 4
    assert_eq!(engine.reg_read(Register::ESP), 0x7800 + 2);
    assert_eq!(engine.reg_read(Register::RIP), 0x1234);
}
