use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

#[test]
fn test_x86_call_rel32_pushes_return_address_and_jumps() {
    let mut engine = Engine::new(EngineMode::Mode32);

    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();

    engine.reg_write(Register::ESP, 0x7800).unwrap();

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
    assert_eq!(engine.reg_read(Register::EAX).unwrap(), 0x1234);

    // ESP must be decremented by 4 (32-bit push), not 8
    assert_eq!(engine.reg_read(Register::ESP).unwrap(), 0x7800 - 4);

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

    engine.reg_write(Register::ESP, 0x7800).unwrap();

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
    assert_eq!(engine.reg_read(Register::ESP).unwrap(), 0x7800 + 4);

    // RIP (the emulator's sole IP register) must land on the popped 32-bit address
    assert_eq!(engine.reg_read(Register::RIP).unwrap(), 0xDEAD1234);
}
