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

/// **A count of one, not a count of zero** — the name said zero for as long as
/// this test existed and the body has always said `mov rcx, 1` in its own
/// comment. The genuine zero-count corner is
/// [`loop_with_a_zero_count_wraps_instead_of_falling_through`] below; it cannot
/// share this shape, because the architectural answer there is an unbounded
/// loop.
#[test]
fn test_loop_with_a_count_of_one_runs_the_body_once() {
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

/// The corner the test above was named for and never reached: **`LOOP` with the
/// counter already zero**.
///
/// The SDM's order is decrement *then* test — `Count <- Count - 1; IF Count != 0
/// … THEN branch` — so a zero count wraps to `0xFFFF_FFFF_FFFF_FFFF` and the
/// branch is **taken**, not skipped. An implementation that tested before
/// decrementing, or that special-cased zero to fall through, is the plausible
/// wrong answer, and it is invisible to any test that starts from a positive
/// count.
///
/// The architectural consequence is 2^64 iterations, so this steps exactly
/// twice — the `mov` and one `LOOP` — and reads the two facts that separate the
/// rules: where RIP went, and what RCX holds.
#[test]
fn loop_with_a_zero_count_wraps_instead_of_falling_through() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(
            0x1000,
            0x1000,
            Permission::READ | Permission::WRITE | Permission::EXEC,
        )
        .unwrap();

    // 0x1000: 48 c7 c1 00 00 00 00   mov rcx, 0
    // 0x1007: e2 fe                  loop 0x1007   (rel8 = -2, onto itself)
    let code = vec![
        0x48, 0xC7, 0xC1, 0x00, 0x00, 0x00, 0x00, //
        0xE2, 0xFE, //
    ];
    engine.memory.write(0x1000, &code).unwrap();
    // LOOP writes no flags at all — the SDM's "Flags Affected: None" — and the
    // wrap above is exactly where an implementation that reached for a
    // subtraction helper would leave CF, ZF and SF behind. Nothing else in this
    // file asserted that, so a seeded CF rides along.
    engine.cpu.rflags.insert(Flags::CF);
    let before = engine.flags_read().bits();
    engine.emu_start(0x1000, 0, 0, 2).unwrap();

    assert_eq!(
        engine.reg_read(Register::RCX),
        u64::MAX,
        "LOOP decrements before it tests, so a zero count wraps"
    );
    assert_eq!(
        engine.reg_read(Register::RIP),
        0x1007,
        "and the wrapped count is nonzero, so the branch is taken"
    );
    assert_eq!(
        engine.flags_read().bits(),
        before,
        "LOOP writes no flags, and a wrapping decrement is where one would leak"
    );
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
        // `inc rax` (3) + `xor rbx, rbx` (3) + this instruction (2) is 8 bytes
        // back, not 7. It was -7 until P1.15 counted the layout out: the branch
        // landed one byte inside `48 FF C0` and the second iteration executed
        // `FF C0` = `inc eax` instead. Both assertions below still held —
        // `inc eax` on 1 gives 2 with the same zero extension — so the test
        // passed while silently testing a different instruction.
        0xE1, 0xF8, // loope -8 (back to inc rax)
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
