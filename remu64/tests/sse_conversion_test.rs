use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

#[test]
fn test_cvtps2pd() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code and stack
    engine.memory.map(0x1000, 0x2000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x10000, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();

    // Test CVTPS2PD - Convert packed single to packed double
    // Input: Two single-precision floats: 1.5f32 and 2.25f32
    let float1: f32 = 1.5;
    let float2: f32 = 2.25;

    // Store floats in XMM0
    let xmm0_value = (float1.to_bits() as u128) | ((float2.to_bits() as u128) << 32);
    engine.xmm_write(Register::XMM0, xmm0_value);

    // CVTPS2PD xmm1, xmm0
    let code = vec![0x0F, 0x5A, 0xC8]; // cvtps2pd xmm1, xmm0
    engine.memory.write(0x1000, &code).unwrap();

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result
    let result = engine.xmm_read(Register::XMM1);
    let double1 = f64::from_bits(result as u64);
    let double2 = f64::from_bits((result >> 64) as u64);

    assert_eq!(double1, 1.5);
    assert_eq!(double2, 2.25);
}

#[test]
fn test_cvtpd2ps() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x2000, Permission::ALL).unwrap();

    // Test CVTPD2PS - Convert packed double to packed single
    // Input: Two double-precision floats: 3.75 and 4.5
    let double1: f64 = 3.75;
    let double2: f64 = 4.5;

    // Store doubles in XMM0
    let xmm0_value = (double1.to_bits() as u128) | ((double2.to_bits() as u128) << 64);
    engine.xmm_write(Register::XMM0, xmm0_value);

    // CVTPD2PS xmm1, xmm0
    let code = vec![0x66, 0x0F, 0x5A, 0xC8]; // cvtpd2ps xmm1, xmm0
    engine.memory.write(0x1000, &code).unwrap();

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result - two floats in lower 64 bits
    let result = engine.xmm_read(Register::XMM1);
    let float1 = f32::from_bits(result as u32);
    let float2 = f32::from_bits((result >> 32) as u32);

    assert_eq!(float1, 3.75);
    assert_eq!(float2, 4.5);
    // Upper 64 bits should be zero
    assert_eq!((result >> 64), 0);
}

#[test]
fn test_cvtss2sd() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x2000, Permission::ALL).unwrap();

    // Test CVTSS2SD - Convert scalar single to scalar double
    let float_val: f32 = 6.25;

    // Store float in XMM0
    let xmm0_value = float_val.to_bits() as u128;
    engine.xmm_write(Register::XMM0, xmm0_value);

    // CVTSS2SD xmm1, xmm0
    let code = vec![0xF3, 0x0F, 0x5A, 0xC8]; // cvtss2sd xmm1, xmm0
    engine.memory.write(0x1000, &code).unwrap();

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result
    let result = engine.xmm_read(Register::XMM1);
    let double_val = f64::from_bits(result as u64);

    assert_eq!(double_val, 6.25);
}

#[test]
fn test_cvtsd2ss() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x2000, Permission::ALL).unwrap();

    // Test CVTSD2SS - Convert scalar double to scalar single
    let double_val: f64 = 7.125;

    // Store double in XMM0
    let xmm0_value = double_val.to_bits() as u128;
    engine.xmm_write(Register::XMM0, xmm0_value);

    // CVTSD2SS xmm1, xmm0
    let code = vec![0xF2, 0x0F, 0x5A, 0xC8]; // cvtsd2ss xmm1, xmm0
    engine.memory.write(0x1000, &code).unwrap();

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result
    let result = engine.xmm_read(Register::XMM1);
    let float_val = f32::from_bits(result as u32);

    assert_eq!(float_val, 7.125);
}

#[test]
fn test_cvtps2dq() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x2000, Permission::ALL).unwrap();

    // Test CVTPS2DQ - Convert packed single to packed signed doubleword integers (with rounding)
    let floats = [1.7f32, -2.3f32, 3.5f32, -4.8f32];

    // Store floats in XMM0
    let xmm0_value = (floats[0].to_bits() as u128)
        | ((floats[1].to_bits() as u128) << 32)
        | ((floats[2].to_bits() as u128) << 64)
        | ((floats[3].to_bits() as u128) << 96);
    engine.xmm_write(Register::XMM0, xmm0_value);

    // CVTPS2DQ xmm1, xmm0
    let code = vec![0x66, 0x0F, 0x5B, 0xC8]; // cvtps2dq xmm1, xmm0
    engine.memory.write(0x1000, &code).unwrap();

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result - should be rounded to nearest
    let result = engine.xmm_read(Register::XMM1);
    assert_eq!(result as u32 as i32, 2); // 1.7 rounds to 2
    assert_eq!((result >> 32) as u32 as i32, -2); // -2.3 rounds to -2
    assert_eq!((result >> 64) as u32 as i32, 4); // 3.5 rounds to 4
    assert_eq!((result >> 96) as u32 as i32, -5); // -4.8 rounds to -5
}

#[test]
fn test_cvttps2dq() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x2000, Permission::ALL).unwrap();

    // Test CVTTPS2DQ - Convert packed single to packed signed doubleword integers (with truncation)
    let floats = [1.7f32, -2.3f32, 3.5f32, -4.8f32];

    // Store floats in XMM0
    let xmm0_value = (floats[0].to_bits() as u128)
        | ((floats[1].to_bits() as u128) << 32)
        | ((floats[2].to_bits() as u128) << 64)
        | ((floats[3].to_bits() as u128) << 96);
    engine.xmm_write(Register::XMM0, xmm0_value);

    // CVTTPS2DQ xmm1, xmm0
    let code = vec![0xF3, 0x0F, 0x5B, 0xC8]; // cvttps2dq xmm1, xmm0
    engine.memory.write(0x1000, &code).unwrap();

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result - should be truncated
    let result = engine.xmm_read(Register::XMM1);
    assert_eq!(result as u32 as i32, 1); // 1.7 truncates to 1
    assert_eq!((result >> 32) as u32 as i32, -2); // -2.3 truncates to -2
    assert_eq!((result >> 64) as u32 as i32, 3); // 3.5 truncates to 3
    assert_eq!((result >> 96) as u32 as i32, -4); // -4.8 truncates to -4
}

#[test]
fn test_cvtdq2ps() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x2000, Permission::ALL).unwrap();

    // Test CVTDQ2PS - Convert packed signed doubleword integers to packed single
    let ints = [5i32, -10i32, 15i32, -20i32];

    // Store ints in XMM0
    let xmm0_value = (ints[0] as u32 as u128)
        | ((ints[1] as u32 as u128) << 32)
        | ((ints[2] as u32 as u128) << 64)
        | ((ints[3] as u32 as u128) << 96);
    engine.xmm_write(Register::XMM0, xmm0_value);

    // CVTDQ2PS xmm1, xmm0
    let code = vec![0x0F, 0x5B, 0xC8]; // cvtdq2ps xmm1, xmm0
    engine.memory.write(0x1000, &code).unwrap();

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result
    let result = engine.xmm_read(Register::XMM1);
    assert_eq!(f32::from_bits(result as u32), 5.0);
    assert_eq!(f32::from_bits((result >> 32) as u32), -10.0);
    assert_eq!(f32::from_bits((result >> 64) as u32), 15.0);
    assert_eq!(f32::from_bits((result >> 96) as u32), -20.0);
}

#[test]
fn test_cvtsi2ss() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x2000, Permission::ALL).unwrap();

    // Test CVTSI2SS - Convert signed integer to scalar single
    engine.reg_write(Register::RAX, 42);

    // CVTSI2SS xmm0, rax
    let code = vec![0xF3, 0x48, 0x0F, 0x2A, 0xC0]; // cvtsi2ss xmm0, rax
    engine.memory.write(0x1000, &code).unwrap();

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result
    let result = engine.xmm_read(Register::XMM0);
    let float_val = f32::from_bits(result as u32);
    assert_eq!(float_val, 42.0);
}

#[test]
fn test_cvtss2si() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x2000, Permission::ALL).unwrap();

    // Test CVTSS2SI - Convert scalar single to signed integer (with rounding)
    let float_val: f32 = 42.7;
    engine.xmm_write(Register::XMM0, float_val.to_bits() as u128);

    // CVTSS2SI rax, xmm0
    let code = vec![0xF3, 0x48, 0x0F, 0x2D, 0xC0]; // cvtss2si rax, xmm0
    engine.memory.write(0x1000, &code).unwrap();

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result - should be rounded
    assert_eq!(engine.reg_read(Register::RAX) as i64, 43);
}

#[test]
fn test_cvttss2si() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x2000, Permission::ALL).unwrap();

    // Test CVTTSS2SI - Convert scalar single to signed integer (with truncation)
    let float_val: f32 = 42.7;
    engine.xmm_write(Register::XMM0, float_val.to_bits() as u128);

    // CVTTSS2SI rax, xmm0
    let code = vec![0xF3, 0x48, 0x0F, 0x2C, 0xC0]; // cvttss2si rax, xmm0
    engine.memory.write(0x1000, &code).unwrap();

    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result - should be truncated
    assert_eq!(engine.reg_read(Register::RAX) as i64, 42);
}

/// `CVTSI2SS`/`CVTSI2SD` with a 32-bit source register convert EAX as a signed
/// doubleword, not RAX and not an unsigned one.
///
/// The existing test above uses `cvtsi2ss xmm0, rax` with the value 42, where
/// the register width and the sign both happen not to matter. They matter as
/// soon as the upper half of RAX is nonzero — the whole register is a different
/// number — or the doubleword is negative, where reading it unextended turns
/// every negative input into a large positive float. The memory form already
/// sign extended from the encoded width; the register form did not.
///
/// Found by the differential oracle against the host CPU.
#[test]
fn cvtsi2ss_and_cvtsi2sd_sign_extend_a_32bit_source() {
    // Upper half deliberately nonzero and unrelated to the low half.
    for (rax, expect) in [
        (0xDEAD_BEEF_0000_002Au64, 42.0f64),
        (0x1234_5678_FFFF_FFFF, -1.0),
        (0x0000_0000_8000_0000, -2147483648.0),
        // Largest positive doubleword that a *single*-precision significand can
        // still hold exactly, so one expectation serves both instructions.
        (0xFFFF_FFFF_7FFF_FF00, 2147483392.0),
    ] {
        // F3 0F 2A C0        cvtsi2ss xmm0, eax
        // F2 0F 2A C0        cvtsi2sd xmm0, eax
        for (name, code, read) in [
            (
                "cvtsi2ss",
                vec![0xF3u8, 0x0F, 0x2A, 0xC0],
                (|v: u128| f32::from_bits(v as u32) as f64) as fn(u128) -> f64,
            ),
            (
                "cvtsi2sd",
                vec![0xF2, 0x0F, 0x2A, 0xC0],
                (|v: u128| f64::from_bits(v as u64)) as fn(u128) -> f64,
            ),
        ] {
            let mut engine = Engine::new(EngineMode::Mode64);
            engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
            engine.reg_write(Register::RAX, rax);
            engine.memory.write(0x1000, &code).unwrap();
            engine
                .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
                .unwrap();

            assert_eq!(
                read(engine.xmm_read(Register::XMM0)),
                expect,
                "{name} xmm0, eax with rax={rax:#x}"
            );
        }
    }
}

/// A float-to-integer conversion that cannot represent its result returns the
/// *integer indefinite value*, and rounds halfway cases to even.
///
/// Intel SDM Vol. 1 §4.9.2: an out-of-range conversion signals the invalid
/// operation exception, and with it masked returns the most negative integer of
/// the destination width — 0x8000_0000 for a doubleword, 0x8000_..._0000 for a
/// quadword. NaN and the infinities take the same path. Rust's float-to-integer
/// cast saturates to the destination *maximum* instead, so remu64 answered
/// 0x7FFF_FFFF where the hardware answers 0x8000_0000: a plausible number in
/// place of an unmistakable one, which is worse than a wrong answer because
/// code that range-checks its input cannot see it.
///
/// The rounding half is the same shape of mistake: `f64::round` rounds ties
/// away from zero, and every one of these instructions rounds to nearest with
/// ties to even.
///
/// Both found by the differential oracle against the host CPU.
#[test]
fn float_to_integer_conversions_produce_the_integer_indefinite_value() {
    const INDEFINITE_32: u64 = 0x8000_0000;
    const INDEFINITE_64: u64 = 0x8000_0000_0000_0000;

    // (source double, expected 32-bit destination, expected 64-bit destination)
    let cases: [(f64, u64, u64); 8] = [
        (f64::NAN, INDEFINITE_32, INDEFINITE_64),
        (f64::INFINITY, INDEFINITE_32, INDEFINITE_64),
        (f64::NEG_INFINITY, INDEFINITE_32, INDEFINITE_64),
        // Just past the top of a doubleword, comfortably inside a quadword.
        (2147483648.0, INDEFINITE_32, 2147483648),
        (-2147483649.0, INDEFINITE_32, (-2147483649i64) as u64),
        // Exactly 2^63: the first value a quadword cannot hold either.
        (9223372036854775808.0, INDEFINITE_32, INDEFINITE_64),
        // Ties round to even, not away from zero.
        (2.5, 2, 2),
        (3.5, 4, 4),
    ];

    for (value, expect32, expect64) in cases {
        for (name, code, wide) in [
            // F2 0F 2D C1        cvtsd2si eax, xmm1
            ("cvtsd2si r32", vec![0xF2u8, 0x0F, 0x2D, 0xC1], false),
            // F2 48 0F 2D C1     cvtsd2si rax, xmm1
            ("cvtsd2si r64", vec![0xF2, 0x48, 0x0F, 0x2D, 0xC1], true),
        ] {
            let mut engine = Engine::new(EngineMode::Mode64);
            engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
            engine.xmm_write(Register::XMM1, value.to_bits() as u128);
            engine.memory.write(0x1000, &code).unwrap();
            engine
                .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
                .unwrap();

            assert_eq!(
                engine.reg_read(Register::RAX),
                if wide { expect64 } else { expect32 },
                "{name} of {value}"
            );
        }
    }

    // And the packed form, whose destination is always a doubleword. CVTPS2DQ
    // rounds; CVTTPS2DQ truncates, so 2.5 goes to 2 either way but -2.5 does
    // not, which is what separates the two here.
    let lanes = [f32::NAN, 3.5e10, 2.5, -2.5];
    let packed = lanes.iter().enumerate().fold(0u128, |acc, (i, f)| {
        acc | ((f.to_bits() as u128) << (i * 32))
    });

    for (name, code, expect) in [
        // 66 0F 5B C1        cvtps2dq xmm0, xmm1
        (
            "cvtps2dq",
            vec![0x66u8, 0x0F, 0x5B, 0xC1],
            [
                INDEFINITE_32 as u32,
                INDEFINITE_32 as u32,
                2,
                (-2i32) as u32,
            ],
        ),
        // F3 0F 5B C1        cvttps2dq xmm0, xmm1
        (
            "cvttps2dq",
            vec![0xF3, 0x0F, 0x5B, 0xC1],
            [
                INDEFINITE_32 as u32,
                INDEFINITE_32 as u32,
                2,
                (-2i32) as u32,
            ],
        ),
    ] {
        let mut engine = Engine::new(EngineMode::Mode64);
        engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
        engine.xmm_write(Register::XMM1, packed);
        engine.memory.write(0x1000, &code).unwrap();
        engine
            .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
            .unwrap();

        let result = engine.xmm_read(Register::XMM0);
        for (i, want) in expect.iter().enumerate() {
            assert_eq!(
                ((result >> (i * 32)) & 0xFFFF_FFFF) as u32,
                *want,
                "{name} lane {i} of {lanes:?}"
            );
        }
    }
}

#[path = "common/cvt_boundaries.rs"]
mod cvt_boundaries;
