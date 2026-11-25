use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

#[test]
fn test_movaps() {
    let mut engine = Engine::new(EngineMode::Mode64);

    let code = [
        0x0F, 0x28, 0xC1, // movaps xmm0, xmm1
    ];

    let base = 0x1000;
    engine
        .memory
        .map(base, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    engine.memory.write_code(base, &code).unwrap();

    // Set XMM1 to a test value
    let test_value = 0x0123456789ABCDEF0123456789ABCDEFu128;
    engine.xmm_write(Register::XMM1, test_value);

    engine.reg_write(Register::RIP, base);
    engine
        .emu_start(base, base + code.len() as u64, 0, 0)
        .unwrap();

    // Check that XMM0 now contains the value from XMM1
    assert_eq!(engine.xmm_read(Register::XMM0), test_value);
}

#[test]
fn test_xorps() {
    let mut engine = Engine::new(EngineMode::Mode64);

    let code = [
        0x0F, 0x57, 0xC0, // xorps xmm0, xmm0 (zero XMM0)
    ];

    let base = 0x1000;
    engine
        .memory
        .map(base, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    engine.memory.write_code(base, &code).unwrap();

    // Set XMM0 to a non-zero value
    engine.xmm_write(Register::XMM0, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFu128);

    engine.reg_write(Register::RIP, base);
    engine
        .emu_start(base, base + code.len() as u64, 0, 0)
        .unwrap();

    // Check that XMM0 is now zero
    assert_eq!(engine.xmm_read(Register::XMM0), 0);
}

#[test]
fn test_addps() {
    let mut engine = Engine::new(EngineMode::Mode64);

    let code = [
        0x0F, 0x58, 0xC1, // addps xmm0, xmm1
    ];

    let base = 0x1000;
    engine
        .memory
        .map(base, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    engine.memory.write_code(base, &code).unwrap();

    // Set up test values (4 floats in each XMM register)
    // XMM0 = [1.0, 2.0, 3.0, 4.0]
    // XMM1 = [5.0, 6.0, 7.0, 8.0]
    let mut state = engine.context_save();

    let mut xmm0_val = 0u128;
    xmm0_val |= 1.0f32.to_bits() as u128;
    xmm0_val |= (2.0f32.to_bits() as u128) << 32;
    xmm0_val |= (3.0f32.to_bits() as u128) << 64;
    xmm0_val |= (4.0f32.to_bits() as u128) << 96;
    state.ymm_regs[0][0] = xmm0_val;
    state.ymm_regs[0][1] = 0;

    let mut xmm1_val = 0u128;
    xmm1_val |= 5.0f32.to_bits() as u128;
    xmm1_val |= (6.0f32.to_bits() as u128) << 32;
    xmm1_val |= (7.0f32.to_bits() as u128) << 64;
    xmm1_val |= (8.0f32.to_bits() as u128) << 96;
    state.ymm_regs[1][0] = xmm1_val;
    state.ymm_regs[1][1] = 0;

    engine.context_restore(&state);

    engine.reg_write(Register::RIP, base);
    engine
        .emu_start(base, base + code.len() as u64, 0, 0)
        .unwrap();

    // Check results: XMM0 should now contain [6.0, 8.0, 10.0, 12.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(f32::from_bits((result & 0xFFFFFFFF) as u32), 6.0);
    assert_eq!(f32::from_bits(((result >> 32) & 0xFFFFFFFF) as u32), 8.0);
    assert_eq!(f32::from_bits(((result >> 64) & 0xFFFFFFFF) as u32), 10.0);
    assert_eq!(f32::from_bits(((result >> 96) & 0xFFFFFFFF) as u32), 12.0);
}

#[test]
fn test_subps() {
    let mut engine = Engine::new(EngineMode::Mode64);

    let code = [
        0x0F, 0x5C, 0xC1, // subps xmm0, xmm1
    ];

    let base = 0x1000;
    engine
        .memory
        .map(base, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    engine.memory.write_code(base, &code).unwrap();

    // Set up test values
    // XMM0 = [10.0, 20.0, 30.0, 40.0]
    // XMM1 = [5.0, 10.0, 15.0, 20.0]
    let mut state = engine.context_save();

    let mut xmm0_val = 0u128;
    xmm0_val |= 10.0f32.to_bits() as u128;
    xmm0_val |= (20.0f32.to_bits() as u128) << 32;
    xmm0_val |= (30.0f32.to_bits() as u128) << 64;
    xmm0_val |= (40.0f32.to_bits() as u128) << 96;
    state.ymm_regs[0][0] = xmm0_val;
    state.ymm_regs[0][1] = 0;

    let mut xmm1_val = 0u128;
    xmm1_val |= 5.0f32.to_bits() as u128;
    xmm1_val |= (10.0f32.to_bits() as u128) << 32;
    xmm1_val |= (15.0f32.to_bits() as u128) << 64;
    xmm1_val |= (20.0f32.to_bits() as u128) << 96;
    state.ymm_regs[1][0] = xmm1_val;
    state.ymm_regs[1][1] = 0;

    engine.context_restore(&state);

    engine.reg_write(Register::RIP, base);
    engine
        .emu_start(base, base + code.len() as u64, 0, 0)
        .unwrap();

    // Check results: XMM0 should now contain [5.0, 10.0, 15.0, 20.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(f32::from_bits((result & 0xFFFFFFFF) as u32), 5.0);
    assert_eq!(f32::from_bits(((result >> 32) & 0xFFFFFFFF) as u32), 10.0);
    assert_eq!(f32::from_bits(((result >> 64) & 0xFFFFFFFF) as u32), 15.0);
    assert_eq!(f32::from_bits(((result >> 96) & 0xFFFFFFFF) as u32), 20.0);
}

#[test]
fn test_mulps() {
    let mut engine = Engine::new(EngineMode::Mode64);

    let code = [
        0x0F, 0x59, 0xC1, // mulps xmm0, xmm1
    ];

    let base = 0x1000;
    engine
        .memory
        .map(base, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    engine.memory.write_code(base, &code).unwrap();

    // Set up test values
    // XMM0 = [2.0, 3.0, 4.0, 5.0]
    // XMM1 = [3.0, 4.0, 5.0, 6.0]
    let mut state = engine.context_save();

    let mut xmm0_val = 0u128;
    xmm0_val |= 2.0f32.to_bits() as u128;
    xmm0_val |= (3.0f32.to_bits() as u128) << 32;
    xmm0_val |= (4.0f32.to_bits() as u128) << 64;
    xmm0_val |= (5.0f32.to_bits() as u128) << 96;
    state.ymm_regs[0][0] = xmm0_val;
    state.ymm_regs[0][1] = 0;

    let mut xmm1_val = 0u128;
    xmm1_val |= 3.0f32.to_bits() as u128;
    xmm1_val |= (4.0f32.to_bits() as u128) << 32;
    xmm1_val |= (5.0f32.to_bits() as u128) << 64;
    xmm1_val |= (6.0f32.to_bits() as u128) << 96;
    state.ymm_regs[1][0] = xmm1_val;
    state.ymm_regs[1][1] = 0;

    engine.context_restore(&state);

    engine.reg_write(Register::RIP, base);
    engine
        .emu_start(base, base + code.len() as u64, 0, 0)
        .unwrap();

    // Check results: XMM0 should now contain [6.0, 12.0, 20.0, 30.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(f32::from_bits((result & 0xFFFFFFFF) as u32), 6.0);
    assert_eq!(f32::from_bits(((result >> 32) & 0xFFFFFFFF) as u32), 12.0);
    assert_eq!(f32::from_bits(((result >> 64) & 0xFFFFFFFF) as u32), 20.0);
    assert_eq!(f32::from_bits(((result >> 96) & 0xFFFFFFFF) as u32), 30.0);
}

#[test]
fn test_divps() {
    let mut engine = Engine::new(EngineMode::Mode64);

    let code = [
        0x0F, 0x5E, 0xC1, // divps xmm0, xmm1
    ];

    let base = 0x1000;
    engine
        .memory
        .map(base, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    engine.memory.write_code(base, &code).unwrap();

    // Set up test values
    // XMM0 = [10.0, 20.0, 30.0, 40.0]
    // XMM1 = [2.0, 4.0, 5.0, 8.0]
    let mut state = engine.context_save();

    let mut xmm0_val = 0u128;
    xmm0_val |= 10.0f32.to_bits() as u128;
    xmm0_val |= (20.0f32.to_bits() as u128) << 32;
    xmm0_val |= (30.0f32.to_bits() as u128) << 64;
    xmm0_val |= (40.0f32.to_bits() as u128) << 96;
    state.ymm_regs[0][0] = xmm0_val;
    state.ymm_regs[0][1] = 0;

    let mut xmm1_val = 0u128;
    xmm1_val |= 2.0f32.to_bits() as u128;
    xmm1_val |= (4.0f32.to_bits() as u128) << 32;
    xmm1_val |= (5.0f32.to_bits() as u128) << 64;
    xmm1_val |= (8.0f32.to_bits() as u128) << 96;
    state.ymm_regs[1][0] = xmm1_val;
    state.ymm_regs[1][1] = 0;

    engine.context_restore(&state);

    engine.reg_write(Register::RIP, base);
    engine
        .emu_start(base, base + code.len() as u64, 0, 0)
        .unwrap();

    // Check results: XMM0 should now contain [5.0, 5.0, 6.0, 5.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(f32::from_bits((result & 0xFFFFFFFF) as u32), 5.0);
    assert_eq!(f32::from_bits(((result >> 32) & 0xFFFFFFFF) as u32), 5.0);
    assert_eq!(f32::from_bits(((result >> 64) & 0xFFFFFFFF) as u32), 6.0);
    assert_eq!(f32::from_bits(((result >> 96) & 0xFFFFFFFF) as u32), 5.0);
}

#[test]
fn test_andps() {
    let mut engine = Engine::new(EngineMode::Mode64);

    let code = [
        0x0F, 0x54, 0xC1, // andps xmm0, xmm1
    ];

    let base = 0x1000;
    engine
        .memory
        .map(base, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    engine.memory.write_code(base, &code).unwrap();

    // Set up test values for bitwise operations
    engine.xmm_write(Register::XMM0, 0xFFFFFFFF00000000FFFFFFFF00000000u128);
    engine.xmm_write(Register::XMM1, 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAu128);

    engine.reg_write(Register::RIP, base);
    engine
        .emu_start(base, base + code.len() as u64, 0, 0)
        .unwrap();

    // Check result
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(result, 0xAAAAAAAA00000000AAAAAAAA00000000u128);
}

#[test]
fn test_orps() {
    let mut engine = Engine::new(EngineMode::Mode64);

    let code = [
        0x0F, 0x56, 0xC1, // orps xmm0, xmm1
    ];

    let base = 0x1000;
    engine
        .memory
        .map(base, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    engine.memory.write_code(base, &code).unwrap();

    // Set up test values for bitwise operations
    engine.xmm_write(Register::XMM0, 0xFF00FF00FF00FF00FF00FF00FF00FF00u128);
    engine.xmm_write(Register::XMM1, 0x00FF00FF00FF00FF00FF00FF00FF00FFu128);

    engine.reg_write(Register::RIP, base);
    engine
        .emu_start(base, base + code.len() as u64, 0, 0)
        .unwrap();

    // Check result
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(result, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFu128);
}

mod repeated_calls {
    use super::*;
    use remu64::{CowMemory, CpuState, EmulatorError, OwnedMemory};

    type TestEngine = Engine<CowMemory<OwnedMemory>>;
    const PC: u64 = 0x1000;
    const OUT: u64 = 0x3000;
    const MISSING: u64 = 0x9000;
    const MARK: u64 = 0x55aa;

    fn ready() -> TestEngine {
        let mut base = OwnedMemory::new();
        base.map(PC, 0x1000, Permission::READ | Permission::EXEC)
            .unwrap();
        base.map(OUT, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();
        base.write_u64(OUT, MARK).unwrap();
        base.write_code(
            PC,
            &[
                0xc5, 0xfb, 0x5e, 0xc1, // vdivsd xmm0,xmm0,xmm1; clears high YMM
                0xf2, 0x0f, 0x11, 0x07, // movsd [rdi],xmm0
            ],
        )
        .unwrap();
        let mut e = Engine::new_memory(EngineMode::Mode64, CowMemory::new(base));
        e.cpu.rip = PC;
        e.cpu.mxcsr = 0x1f84;
        e.reg_write(Register::RDI, OUT);
        e.ymm_write(
            Register::YMM0,
            [u128::from(1.0f64.to_bits()) | (0x1234u128 << 64), u128::MAX],
        );
        e.xmm_write(Register::XMM1, u128::from(3.0f64.to_bits()));
        e
    }

    fn numeric(e: &mut TestEngine, up: bool, fail: bool) -> Result<u64, EmulatorError> {
        e.cpu.mxcsr = 0x1f84 | if up { 0x4000 } else { 0 };
        e.emu_start(PC, PC + 8, 0, 2)?;
        let expected = 0x3fd5_5555_5555_5555 + u64::from(up);
        assert_eq!(
            e.ymm_read(Register::YMM0),
            [u128::from(expected) | (0x1234u128 << 64), 0]
        );
        assert_eq!(e.cpu.mxcsr, if up { 0x5fa4 } else { 0x1fa4 });
        assert_eq!(e.cpu.rip, PC + 8);
        assert_eq!(e.memory.read_u64(OUT)?, expected);
        if fail {
            e.emu_start(MISSING, MISSING + 1, 0, 1)?;
        }
        Ok(expected)
    }

    fn restored(e: &TestEngine, before: &CpuState) {
        let changes = remu64::trace::diff(before, &e.context_save());
        assert!(
            changes.is_empty(),
            "unexpected architectural changes: {changes:?}"
        );
    }

    #[test]
    fn manual_restore_changes_cpu_but_keeps_completed_stores() {
        let mut e = ready();
        let before = e.context_save();
        assert!(matches!(
            numeric(&mut e, true, true),
            Err(EmulatorError::UnmappedMemory {
                address: MISSING,
                ..
            })
        ));
        assert_ne!(e.cpu.rip, before.rip);
        e.context_restore(&before);
        restored(&e, &before);
        assert_eq!(e.memory.read_u64(OUT).unwrap(), 0x3fd5_5555_5555_5556);
        assert_eq!(
            numeric(&mut e, false, false).unwrap(),
            0x3fd5_5555_5555_5555
        );
        e.context_restore(&before);
        restored(&e, &before);
        e.memory.reset_to_base();
        assert_eq!(e.memory.read_u64(OUT).unwrap(), MARK);
    }

    #[test]
    fn scoped_cpu_context_restores_on_success_error_and_unwind() {
        let mut e = ready();
        let before = e.context_save();
        let err = e
            .with_saved_cpu_context(|inner| numeric(inner, true, true))
            .unwrap_err();
        assert!(matches!(
            err,
            EmulatorError::UnmappedMemory {
                address: MISSING,
                ..
            }
        ));
        restored(&e, &before);
        assert_eq!(e.memory.read_u64(OUT).unwrap(), 0x3fd5_5555_5555_5556);

        let result = e
            .with_saved_cpu_context(|outer| {
                outer.cpu.tsc = 0x4567;
                let inside = outer.context_save();
                let value = outer.with_saved_cpu_context(|inner| numeric(inner, false, false))?;
                restored(outer, &inside);
                Ok::<_, EmulatorError>(value)
            })
            .unwrap();
        assert_eq!(result, 0x3fd5_5555_5555_5555);
        restored(&e, &before);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            e.with_saved_cpu_context(|inner| {
                numeric(inner, true, false).unwrap();
                panic!("host callback aborted");
            })
        }))
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"host callback aborted"));
        restored(&e, &before);
        assert_eq!(e.memory.read_u64(OUT).unwrap(), 0x3fd5_5555_5555_5556);
        e.memory.reset_to_base();
        assert_eq!(e.memory.read_u64(OUT).unwrap(), MARK);
    }
}

#[path = "common/forked_calls.rs"]
mod forked_calls;
