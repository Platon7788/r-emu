use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait};

#[test]
fn test_vsqrtps_xmm_register() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Initialize XMM1 with test values
    // 4.0, 9.0, 16.0, 25.0
    let test_data: u128 = (4.0f32.to_bits() as u128)
        | ((9.0f32.to_bits() as u128) << 32)
        | ((16.0f32.to_bits() as u128) << 64)
        | ((25.0f32.to_bits() as u128) << 96);

    engine.xmm_write(Register::XMM1, test_data);

    // VSQRTPS XMM0, XMM1
    let code = vec![
        0xC5, 0xF8, 0x51, 0xC1, // vsqrtps xmm0, xmm1
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check the result in XMM0
    let result = engine.xmm_read(Register::XMM0);

    // Extract and verify the results - should be 2.0, 3.0, 4.0, 5.0
    let result0 = f32::from_bits((result & 0xFFFFFFFF) as u32);
    let result1 = f32::from_bits(((result >> 32) & 0xFFFFFFFF) as u32);
    let result2 = f32::from_bits(((result >> 64) & 0xFFFFFFFF) as u32);
    let result3 = f32::from_bits(((result >> 96) & 0xFFFFFFFF) as u32);

    assert_eq!(result0, 2.0);
    assert_eq!(result1, 3.0);
    assert_eq!(result2, 4.0);
    assert_eq!(result3, 5.0);
}

#[test]
fn test_vsqrtps_ymm_register() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Initialize YMM1 with test values
    // Lower 128 bits: 4.0, 9.0, 16.0, 25.0
    // Upper 128 bits: 36.0, 49.0, 64.0, 81.0
    let lower_data: u128 = (4.0f32.to_bits() as u128)
        | ((9.0f32.to_bits() as u128) << 32)
        | ((16.0f32.to_bits() as u128) << 64)
        | ((25.0f32.to_bits() as u128) << 96);

    let upper_data: u128 = (36.0f32.to_bits() as u128)
        | ((49.0f32.to_bits() as u128) << 32)
        | ((64.0f32.to_bits() as u128) << 64)
        | ((81.0f32.to_bits() as u128) << 96);

    engine.ymm_write(Register::YMM1, [lower_data, upper_data]);

    // VSQRTPS YMM0, YMM1
    let code = vec![
        0xC5, 0xFC, 0x51, 0xC1, // vsqrtps ymm0, ymm1
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check the result in YMM0
    let result = engine.ymm_read(Register::YMM0);

    // Lower 128 bits should be 2.0, 3.0, 4.0, 5.0
    let lower_result0 = f32::from_bits((result[0] & 0xFFFFFFFF) as u32);
    let lower_result1 = f32::from_bits(((result[0] >> 32) & 0xFFFFFFFF) as u32);
    let lower_result2 = f32::from_bits(((result[0] >> 64) & 0xFFFFFFFF) as u32);
    let lower_result3 = f32::from_bits(((result[0] >> 96) & 0xFFFFFFFF) as u32);

    assert_eq!(lower_result0, 2.0);
    assert_eq!(lower_result1, 3.0);
    assert_eq!(lower_result2, 4.0);
    assert_eq!(lower_result3, 5.0);

    // Upper 128 bits should be 6.0, 7.0, 8.0, 9.0
    let upper_result0 = f32::from_bits((result[1] & 0xFFFFFFFF) as u32);
    let upper_result1 = f32::from_bits(((result[1] >> 32) & 0xFFFFFFFF) as u32);
    let upper_result2 = f32::from_bits(((result[1] >> 64) & 0xFFFFFFFF) as u32);
    let upper_result3 = f32::from_bits(((result[1] >> 96) & 0xFFFFFFFF) as u32);

    assert_eq!(upper_result0, 6.0);
    assert_eq!(upper_result1, 7.0);
    assert_eq!(upper_result2, 8.0);
    assert_eq!(upper_result3, 9.0);
}

#[test]
fn test_vsqrtpd_xmm_register() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Initialize XMM1 with test values
    // 4.0, 9.0
    let test_data: u128 = (4.0f64.to_bits() as u128) | ((9.0f64.to_bits() as u128) << 64);

    engine.xmm_write(Register::XMM1, test_data);

    // VSQRTPD XMM0, XMM1
    let code = vec![
        0xC5, 0xF9, 0x51, 0xC1, // vsqrtpd xmm0, xmm1
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check the result in XMM0
    let result = engine.xmm_read(Register::XMM0);

    // Extract and verify the results - should be 2.0, 3.0
    let result0 = f64::from_bits((result & 0xFFFFFFFFFFFFFFFF) as u64);
    let result1 = f64::from_bits((result >> 64) as u64);

    assert_eq!(result0, 2.0);
    assert_eq!(result1, 3.0);
}

#[test]
fn test_vsqrtpd_ymm_register() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Initialize YMM1 with test values
    // Lower 128 bits: 4.0, 9.0
    // Upper 128 bits: 16.0, 25.0
    let lower_data: u128 = (4.0f64.to_bits() as u128) | ((9.0f64.to_bits() as u128) << 64);

    let upper_data: u128 = (16.0f64.to_bits() as u128) | ((25.0f64.to_bits() as u128) << 64);

    engine.ymm_write(Register::YMM1, [lower_data, upper_data]);

    // VSQRTPD YMM0, YMM1
    let code = vec![
        0xC5, 0xFD, 0x51, 0xC1, // vsqrtpd ymm0, ymm1
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check the result in YMM0
    let result = engine.ymm_read(Register::YMM0);

    // Lower 128 bits should be 2.0, 3.0
    let lower_result0 = f64::from_bits((result[0] & 0xFFFFFFFFFFFFFFFF) as u64);
    let lower_result1 = f64::from_bits((result[0] >> 64) as u64);

    assert_eq!(lower_result0, 2.0);
    assert_eq!(lower_result1, 3.0);

    // Upper 128 bits should be 4.0, 5.0
    let upper_result0 = f64::from_bits((result[1] & 0xFFFFFFFFFFFFFFFF) as u64);
    let upper_result1 = f64::from_bits((result[1] >> 64) as u64);

    assert_eq!(upper_result0, 4.0);
    assert_eq!(upper_result1, 5.0);
}

#[test]
fn test_vsqrtps_memory() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.memory.map(0x2000, 0x1000, Permission::ALL).unwrap();

    // Store test data in memory
    let test_values = [4.0f32, 9.0f32, 16.0f32, 25.0f32];
    let memory_addr = 0x2000;

    for (i, &value) in test_values.iter().enumerate() {
        let bytes = value.to_bits().to_le_bytes();
        for (j, &byte) in bytes.iter().enumerate() {
            engine
                .memory
                .write(memory_addr + (i * 4) as u64 + j as u64, &[byte])
                .unwrap();
        }
    }

    // VSQRTPS XMM0, [memory]
    let code = vec![
        0xC5, 0xF8, 0x51, 0x04, 0x25, // vsqrtps xmm0, [memory]
        0x00, 0x20, 0x00, 0x00, // address 0x2000
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check the result in XMM0
    let result = engine.xmm_read(Register::XMM0);

    let result0 = f32::from_bits((result & 0xFFFFFFFF) as u32);
    let result1 = f32::from_bits(((result >> 32) & 0xFFFFFFFF) as u32);
    let result2 = f32::from_bits(((result >> 64) & 0xFFFFFFFF) as u32);
    let result3 = f32::from_bits(((result >> 96) & 0xFFFFFFFF) as u32);

    assert_eq!(result0, 2.0);
    assert_eq!(result1, 3.0);
    assert_eq!(result2, 4.0);
    assert_eq!(result3, 5.0);
}

#[test]
fn test_vsqrtpd_memory() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.memory.map(0x2000, 0x1000, Permission::ALL).unwrap();

    // Store test data in memory
    let test_values = [4.0f64, 9.0f64];
    let memory_addr = 0x2000;

    for (i, &value) in test_values.iter().enumerate() {
        let bytes = value.to_bits().to_le_bytes();
        for (j, &byte) in bytes.iter().enumerate() {
            engine
                .memory
                .write(memory_addr + (i * 8) as u64 + j as u64, &[byte])
                .unwrap();
        }
    }

    // VSQRTPD XMM0, [memory]
    let code = vec![
        0xC5, 0xF9, 0x51, 0x04, 0x25, // vsqrtpd xmm0, [memory]
        0x00, 0x20, 0x00, 0x00, // address 0x2000
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check the result in XMM0
    let result = engine.xmm_read(Register::XMM0);

    let result0 = f64::from_bits((result & 0xFFFFFFFFFFFFFFFF) as u64);
    let result1 = f64::from_bits((result >> 64) as u64);

    assert_eq!(result0, 2.0);
    assert_eq!(result1, 3.0);
}

#[test]
fn test_vsqrtps_negative() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Initialize XMM1 with negative values - should produce NaN
    let test_data: u128 = ((-1.0f32).to_bits() as u128)
        | (((-4.0f32).to_bits() as u128) << 32)
        | (((-9.0f32).to_bits() as u128) << 64)
        | (((-16.0f32).to_bits() as u128) << 96);

    engine.xmm_write(Register::XMM1, test_data);

    // VSQRTPS XMM0, XMM1
    let code = vec![
        0xC5, 0xF8, 0x51, 0xC1, // vsqrtps xmm0, xmm1
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check the result in XMM0 - all should be NaN
    let result = engine.xmm_read(Register::XMM0);

    let result0 = f32::from_bits((result & 0xFFFFFFFF) as u32);
    let result1 = f32::from_bits(((result >> 32) & 0xFFFFFFFF) as u32);
    let result2 = f32::from_bits(((result >> 64) & 0xFFFFFFFF) as u32);
    let result3 = f32::from_bits(((result >> 96) & 0xFFFFFFFF) as u32);

    assert!(result0.is_nan());
    assert!(result1.is_nan());
    assert!(result2.is_nan());
    assert!(result3.is_nan());
}

#[test]
fn test_vsqrtpd_special_values() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Initialize XMM1 with special values: 0.0 and infinity
    let test_data: u128 = (0.0f64.to_bits() as u128) | ((f64::INFINITY.to_bits() as u128) << 64);

    engine.xmm_write(Register::XMM1, test_data);

    // VSQRTPD XMM0, XMM1
    let code = vec![
        0xC5, 0xF9, 0x51, 0xC1, // vsqrtpd xmm0, xmm1
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check the result in XMM0
    let result = engine.xmm_read(Register::XMM0);

    let result0 = f64::from_bits((result & 0xFFFFFFFFFFFFFFFF) as u64);
    let result1 = f64::from_bits((result >> 64) as u64);

    // sqrt(0.0) = 0.0, sqrt(inf) = inf
    assert_eq!(result0, 0.0);
    assert!(result1.is_infinite() && result1.is_sign_positive());
}

/// sqrt(MAX) is below the next power of two by just over half a result ulp.
/// No mode overflows. The following exact sqrt must retain the precision flag.
#[test]
fn sqrt_boundary_max_finite_and_sticky_precision() {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    for (bytes, largest, exact_four, exact_two, below, above) in [
        (
            [0xf3, 0x0f, 0x51, 0xc1],
            0x7f7f_ffffu64,
            0x4080_0000,
            0x4000_0000u64,
            0x5f7f_ffffu64,
            0x5f80_0000u64,
        ),
        (
            [0xf2, 0x0f, 0x51, 0xc1],
            0x7fef_ffff_ffff_ffff,
            0x4010_0000_0000_0000,
            0x4000_0000_0000_0000,
            0x5fef_ffff_ffff_ffff,
            0x5ff0_0000_0000_0000,
        ),
    ] {
        e.memory.write_code(0x1000, &bytes).unwrap();
        for rc in 0..4 {
            let initial = 0x1f80 | (rc << 13) | 4; // an unrelated sticky ZE
            e.cpu.mxcsr = initial;
            e.xmm_write(Register::XMM0, 0);
            for (bits, expected) in [
                (largest, if rc == 2 { above } else { below }),
                (exact_four, exact_two),
            ] {
                e.xmm_write(Register::XMM1, u128::from(bits));
                e.emu_start(0x1000, 0, 0, 1).unwrap();
                assert_eq!(
                    (e.xmm_read(Register::XMM0), e.cpu.mxcsr),
                    (u128::from(expected), initial | 0x20),
                    "src={bits:x}, rc={rc}"
                );
            }
        }
    }
}

/// A residual at this magnitude can underflow even though the input is normal.
/// These three adjacent binary64 inputs straddle two different rounding
/// midpoints. The reference bits come from integer square root: compare four
/// times the scaled radicand with the square of twice the lower root plus one.
#[test]
fn vsqrtpd_tiny_normal_rounds_each_lane_in_the_guest_mode() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    // vsqrtpd ymm0, ymm1
    engine
        .memory
        .write_code(0x1000, &[0xc5, 0xfd, 0x51, 0xc1])
        .unwrap();
    let x = 0x0027_48ba_5bb7_14e6u64;
    let r = 0x200b_4bdd_eb87_20e1u64;
    let pack = |a: u64, b: u64| u128::from(a) | (u128::from(b) << 64);
    let src = [pack(x - 1, x), pack(x + 1, 4f64.to_bits())];
    engine.ymm_write(Register::YMM1, src);
    for (rc, roots) in [
        (0, [r, r, r + 1]),
        (1, [r - 1, r, r]),
        (2, [r, r + 1, r + 1]),
        (3, [r - 1, r, r]),
    ] {
        let initial = 0x1f84 | (rc << 13); // keep an unrelated sticky ZE
        engine.cpu.mxcsr = initial;
        engine.ymm_write(Register::YMM0, [u128::MAX; 2]);
        engine.emu_start(0x1000, 0, 0, 1).unwrap();
        assert_eq!(
            engine.ymm_read(Register::YMM0),
            [pack(roots[0], roots[1]), pack(roots[2], 2f64.to_bits())],
            "rc={rc}"
        );
        assert_eq!(engine.cpu.mxcsr, initial | 0x20, "rc={rc}");
        assert_eq!(engine.ymm_read(Register::YMM1), src);
    }
}
