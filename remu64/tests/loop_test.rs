use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

#[test]
fn test_loop_basic() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine
        .memory
        .map(
            0x1000,
            0x1000,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();

    // LOOP instruction test
    // mov rcx, 5
    // xor rax, rax    ; Clear RAX
    // loop_start:
    // inc rax         ; Increment RAX
    // loop loop_start ; Decrement RCX and jump if not zero
    // nop             ; Landing point
    let code = vec![
        0x48, 0xC7, 0xC1, 0x05, 0x00, 0x00, 0x00, // mov rcx, 5
        0x48, 0x31, 0xC0, // xor rax, rax
        0x48, 0xFF, 0xC0, // inc rax
        0xE2, 0xFB, // loop -5 (back to inc rax)
        0x90, // nop
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // After 5 iterations, RAX should be 5 and RCX should be 0
    assert_eq!(engine.reg_read(Register::RAX), 5);
    assert_eq!(engine.reg_read(Register::RCX), 0);
}

#[test]
fn test_loope_condition_met() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine
        .memory
        .map(
            0x1000,
            0x1000,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();

    // LOOPE test - loop while ZF is set
    // mov rcx, 3
    // xor rax, rax    ; Clear RAX and set ZF
    // mov rbx, 2      ; Value to compare against
    // loop_start:
    // inc rax         ; Increment RAX
    // cmp rax, rbx    ; Compare RAX with RBX
    // loope loop_start; Loop while equal (ZF=1)
    // nop
    let code = vec![
        0x48, 0xC7, 0xC1, 0x03, 0x00, 0x00, 0x00, // mov rcx, 3
        0x48, 0x31, 0xC0, // xor rax, rax (sets ZF)
        0x48, 0xC7, 0xC3, 0x02, 0x00, 0x00, 0x00, // mov rbx, 2
        0x48, 0xFF, 0xC0, // inc rax
        0x48, 0x39, 0xD8, // cmp rax, rbx
        0xE1, 0xF8, // loope -8 (back to inc rax)
        0x90, // nop
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // After the loop, check the results
    let rax = engine.reg_read(Register::RAX);
    let rcx = engine.reg_read(Register::RCX);

    // Loop execution:
    // 1. RAX=0, RCX=3, ZF=1 (from XOR)
    // 2. INC RAX (RAX=1), CMP 1,2 (ZF=0), LOOPE: RCX=2, ZF=0 so exit loop
    // Final: RAX=1, RCX=2
    assert_eq!(rax, 1);
    assert_eq!(rcx, 2);
}

#[test]
fn test_loopne_condition_met() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine
        .memory
        .map(
            0x1000,
            0x1000,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();

    // LOOPNE test - loop while ZF is not set
    // mov rcx, 5
    // xor rax, rax    ; Clear RAX
    // mov rbx, 3      ; Value to compare against
    // loop_start:
    // inc rax         ; Increment RAX
    // cmp rax, rbx    ; Compare RAX with RBX
    // loopne loop_start; Loop while not equal (ZF=0)
    // nop
    let code = vec![
        0x48, 0xC7, 0xC1, 0x05, 0x00, 0x00, 0x00, // mov rcx, 5
        0x48, 0x31, 0xC0, // xor rax, rax
        0x48, 0xC7, 0xC3, 0x03, 0x00, 0x00, 0x00, // mov rbx, 3
        0x48, 0xFF, 0xC0, // inc rax
        0x48, 0x39, 0xD8, // cmp rax, rbx
        0xE0, 0xF8, // loopne -8 (back to inc rax)
        0x90, // nop
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Should stop when RAX == 3 (ZF=1), so RAX should be 3
    assert_eq!(engine.reg_read(Register::RAX), 3);
    assert_eq!(engine.reg_read(Register::RCX), 2); // 5 - 3 = 2 iterations left
}

#[test]
fn test_loop_zero_count() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine
        .memory
        .map(
            0x1000,
            0x1000,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();

    // Test with RCX = 1 (should execute once)
    // mov rcx, 1
    // mov rax, 10     ; Set RAX to 10
    // loop_start:
    // inc rax         ; This should execute once
    // loop loop_start
    // nop
    let code = vec![
        0x48, 0xC7, 0xC1, 0x01, 0x00, 0x00, 0x00, // mov rcx, 1
        0x48, 0xC7, 0xC0, 0x0A, 0x00, 0x00, 0x00, // mov rax, 10
        0x48, 0xFF, 0xC0, // inc rax
        0xE2, 0xFB, // loop -5
        0x90, // nop
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // RAX should be 11 (incremented once) and RCX should be 0
    assert_eq!(engine.reg_read(Register::RAX), 11);
    assert_eq!(engine.reg_read(Register::RCX), 0);
}

#[test]
fn test_loope_early_exit() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine
        .memory
        .map(
            0x1000,
            0x1000,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();

    // Test LOOPE early exit when counter reaches zero
    // mov rcx, 2      ; Only 2 iterations
    // mov rax, 0
    // loop_start:
    // inc rax
    // xor rbx, rbx    ; Clear RBX and set ZF=1
    // loope loop_start
    // nop
    let code = vec![
        0x48, 0xC7, 0xC1, 0x02, 0x00, 0x00, 0x00, // mov rcx, 2
        0x48, 0xC7, 0xC0, 0x00, 0x00, 0x00, 0x00, // mov rax, 0
        0x48, 0xFF, 0xC0, // inc rax
        0x48, 0x31, 0xDB, // xor rbx, rbx (sets ZF)
        0xE1, 0xF9, // loope -7 (back to inc rax)
        0x90, // nop
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Should have done 2 iterations
    assert_eq!(engine.reg_read(Register::RAX), 2);
    assert_eq!(engine.reg_read(Register::RCX), 0);
}

/// A `67h` address-size override on LOOP in 64-bit mode switches the counter
/// from RCX to ECX — the decrement and the zero test only look at the low 32
/// bits, and the result zero-extends back into RCX, exactly like any other
/// 32-bit register write. This used to be derived purely from `EngineMode`
/// (always RCX in 64-bit mode), so the prefix byte was decoded but never
/// consulted.
///
/// RCX's upper 32 bits are poisoned so the two behaviours diverge after a
/// single step: the correct ECX-only decrement of 1 hits zero and falls
/// through, while the old mode-only behaviour decrements all 64 bits, stays
/// nonzero (`0xFFFF_FFFF_0000_0001 - 1 = 0xFFFF_FFFF_0000_0000`) and wrongly
/// takes the branch. Running exactly one instruction (rather than looping to
/// completion) keeps this fast and deterministic regardless of which way the
/// bug would have gone.
#[test]
fn test_loop_address_size_prefix_selects_ecx_not_rcx() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(
            0x1000,
            0x1000,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();

    // 67 loop $+1  ; rel8 = 1: target is the byte right after the fallthrough nop.
    let code = [0x67, 0xE2, 0x01, 0x90, 0x90];
    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RCX, 0xFFFF_FFFF_0000_0001);

    engine.emu_start(0x1000, 0, 0, 1).unwrap();

    assert_eq!(
        engine.reg_read(Register::RIP),
        0x1003,
        "ECX (1 -> 0) must be zero, so the branch must NOT be taken"
    );
    assert_eq!(
        engine.reg_read(Register::RCX),
        0,
        "the decremented ECX must zero-extend into RCX, clearing the poisoned upper half"
    );
}

/// The same address-size selection, threaded through LOOPE's and LOOPNE's own
/// call sites rather than LOOP's — each dispatches to the shared decrement
/// helper independently, so a regression could in principle hit only one of
/// the three.
#[test]
fn test_loope_loopne_address_size_prefix_selects_ecx_not_rcx() {
    for (opcode, zf) in [(0xE1u8, true), (0xE0u8, false)] {
        let mut engine = Engine::new(EngineMode::Mode64);
        engine
            .memory
            .map(
                0x1000,
                0x1000,
                Permission::READ | Permission::WRITE | Permission::EXEC,
            )
            .unwrap();

        let code = [0x67, opcode, 0x01, 0x90, 0x90];
        engine.memory.write(0x1000, &code).unwrap();
        engine.reg_write(Register::RCX, 0xFFFF_FFFF_0000_0001);
        engine.cpu.rflags.set(Flags::ZF, zf);

        engine.emu_start(0x1000, 0, 0, 1).unwrap();

        assert_eq!(
            engine.reg_read(Register::RIP),
            0x1003,
            "opcode {opcode:#x}: ECX (1 -> 0) must be zero, so the branch must NOT be taken \
             regardless of ZF"
        );
        assert_eq!(
            engine.reg_read(Register::RCX),
            0,
            "opcode {opcode:#x}: the decremented ECX must zero-extend into RCX"
        );
    }
}
