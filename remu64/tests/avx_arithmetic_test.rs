use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait};

#[test]
fn test_vaddps_xmm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Initialize XMM registers with test values
    // XMM1 = [1.0, 2.0, 3.0, 4.0] (packed single-precision)
    let xmm1_data: u128 = (1.0_f32.to_bits() as u128)
        | ((2.0_f32.to_bits() as u128) << 32)
        | ((3.0_f32.to_bits() as u128) << 64)
        | ((4.0_f32.to_bits() as u128) << 96);

    // XMM2 = [5.0, 6.0, 7.0, 8.0]
    let xmm2_data: u128 = (5.0_f32.to_bits() as u128)
        | ((6.0_f32.to_bits() as u128) << 32)
        | ((7.0_f32.to_bits() as u128) << 64)
        | ((8.0_f32.to_bits() as u128) << 96);

    engine.xmm_write(Register::XMM1, xmm1_data);
    engine.xmm_write(Register::XMM2, xmm2_data);

    // vaddps xmm0, xmm1, xmm2
    // C5 F0 58 C2
    let code = vec![0xC5, 0xF0, 0x58, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: XMM0 = [6.0, 8.0, 10.0, 12.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFF, 6.0_f32.to_bits() as u128);
    assert_eq!((result >> 32) & 0xFFFFFFFF, 8.0_f32.to_bits() as u128);
    assert_eq!((result >> 64) & 0xFFFFFFFF, 10.0_f32.to_bits() as u128);
    assert_eq!((result >> 96) & 0xFFFFFFFF, 12.0_f32.to_bits() as u128);
}

#[test]
fn test_vsubps_xmm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM1 = [10.0, 20.0, 30.0, 40.0]
    let xmm1_data: u128 = (10.0_f32.to_bits() as u128)
        | ((20.0_f32.to_bits() as u128) << 32)
        | ((30.0_f32.to_bits() as u128) << 64)
        | ((40.0_f32.to_bits() as u128) << 96);

    // XMM2 = [1.0, 2.0, 3.0, 4.0]
    let xmm2_data: u128 = (1.0_f32.to_bits() as u128)
        | ((2.0_f32.to_bits() as u128) << 32)
        | ((3.0_f32.to_bits() as u128) << 64)
        | ((4.0_f32.to_bits() as u128) << 96);

    engine.xmm_write(Register::XMM1, xmm1_data);
    engine.xmm_write(Register::XMM2, xmm2_data);

    // vsubps xmm0, xmm1, xmm2
    // C5 F0 5C C2
    let code = vec![0xC5, 0xF0, 0x5C, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: XMM0 = [9.0, 18.0, 27.0, 36.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFF, 9.0_f32.to_bits() as u128);
    assert_eq!((result >> 32) & 0xFFFFFFFF, 18.0_f32.to_bits() as u128);
    assert_eq!((result >> 64) & 0xFFFFFFFF, 27.0_f32.to_bits() as u128);
    assert_eq!((result >> 96) & 0xFFFFFFFF, 36.0_f32.to_bits() as u128);
}

#[test]
fn test_vmulps_xmm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM1 = [2.0, 3.0, 4.0, 5.0]
    let xmm1_data: u128 = (2.0_f32.to_bits() as u128)
        | ((3.0_f32.to_bits() as u128) << 32)
        | ((4.0_f32.to_bits() as u128) << 64)
        | ((5.0_f32.to_bits() as u128) << 96);

    // XMM2 = [3.0, 2.0, 1.5, 2.0]
    let xmm2_data: u128 = (3.0_f32.to_bits() as u128)
        | ((2.0_f32.to_bits() as u128) << 32)
        | ((1.5_f32.to_bits() as u128) << 64)
        | ((2.0_f32.to_bits() as u128) << 96);

    engine.xmm_write(Register::XMM1, xmm1_data);
    engine.xmm_write(Register::XMM2, xmm2_data);

    // vmulps xmm0, xmm1, xmm2
    // C5 F0 59 C2
    let code = vec![0xC5, 0xF0, 0x59, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: XMM0 = [6.0, 6.0, 6.0, 10.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFF, 6.0_f32.to_bits() as u128);
    assert_eq!((result >> 32) & 0xFFFFFFFF, 6.0_f32.to_bits() as u128);
    assert_eq!((result >> 64) & 0xFFFFFFFF, 6.0_f32.to_bits() as u128);
    assert_eq!((result >> 96) & 0xFFFFFFFF, 10.0_f32.to_bits() as u128);
}

#[test]
fn test_vdivps_xmm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM1 = [12.0, 8.0, 6.0, 15.0]
    let xmm1_data: u128 = (12.0_f32.to_bits() as u128)
        | ((8.0_f32.to_bits() as u128) << 32)
        | ((6.0_f32.to_bits() as u128) << 64)
        | ((15.0_f32.to_bits() as u128) << 96);

    // XMM2 = [3.0, 2.0, 3.0, 5.0]
    let xmm2_data: u128 = (3.0_f32.to_bits() as u128)
        | ((2.0_f32.to_bits() as u128) << 32)
        | ((3.0_f32.to_bits() as u128) << 64)
        | ((5.0_f32.to_bits() as u128) << 96);

    engine.xmm_write(Register::XMM1, xmm1_data);
    engine.xmm_write(Register::XMM2, xmm2_data);

    // vdivps xmm0, xmm1, xmm2
    // C5 F0 5E C2
    let code = vec![0xC5, 0xF0, 0x5E, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: XMM0 = [4.0, 4.0, 2.0, 3.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFF, 4.0_f32.to_bits() as u128);
    assert_eq!((result >> 32) & 0xFFFFFFFF, 4.0_f32.to_bits() as u128);
    assert_eq!((result >> 64) & 0xFFFFFFFF, 2.0_f32.to_bits() as u128);
    assert_eq!((result >> 96) & 0xFFFFFFFF, 3.0_f32.to_bits() as u128);
}

#[test]
fn test_vaddpd_xmm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM1 = [1.5, 2.5] (packed double-precision)
    let xmm1_data: u128 = (1.5_f64.to_bits() as u128) | ((2.5_f64.to_bits() as u128) << 64);

    // XMM2 = [3.5, 4.5]
    let xmm2_data: u128 = (3.5_f64.to_bits() as u128) | ((4.5_f64.to_bits() as u128) << 64);

    engine.xmm_write(Register::XMM1, xmm1_data);
    engine.xmm_write(Register::XMM2, xmm2_data);

    // vaddpd xmm0, xmm1, xmm2
    // C5 F1 58 C2
    let code = vec![0xC5, 0xF1, 0x58, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: XMM0 = [5.0, 7.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFFFFFFFFFF, 5.0_f64.to_bits() as u128);
    assert_eq!(
        (result >> 64) & 0xFFFFFFFFFFFFFFFF,
        7.0_f64.to_bits() as u128
    );
}

#[test]
fn test_vsubpd_xmm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM1 = [10.5, 20.5]
    let xmm1_data: u128 = (10.5_f64.to_bits() as u128) | ((20.5_f64.to_bits() as u128) << 64);

    // XMM2 = [0.5, 5.5]
    let xmm2_data: u128 = (0.5_f64.to_bits() as u128) | ((5.5_f64.to_bits() as u128) << 64);

    engine.xmm_write(Register::XMM1, xmm1_data);
    engine.xmm_write(Register::XMM2, xmm2_data);

    // vsubpd xmm0, xmm1, xmm2
    // C5 F1 5C C2
    let code = vec![0xC5, 0xF1, 0x5C, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: XMM0 = [10.0, 15.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFFFFFFFFFF, 10.0_f64.to_bits() as u128);
    assert_eq!(
        (result >> 64) & 0xFFFFFFFFFFFFFFFF,
        15.0_f64.to_bits() as u128
    );
}

#[test]
fn test_vaddps_ymm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // YMM1 = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]
    let ymm1_low: u128 = (1.0_f32.to_bits() as u128)
        | ((2.0_f32.to_bits() as u128) << 32)
        | ((3.0_f32.to_bits() as u128) << 64)
        | ((4.0_f32.to_bits() as u128) << 96);

    let ymm1_high: u128 = (5.0_f32.to_bits() as u128)
        | ((6.0_f32.to_bits() as u128) << 32)
        | ((7.0_f32.to_bits() as u128) << 64)
        | ((8.0_f32.to_bits() as u128) << 96);

    // YMM2 = [2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0, 2.0]
    let ymm2_low: u128 = (2.0_f32.to_bits() as u128)
        | ((2.0_f32.to_bits() as u128) << 32)
        | ((2.0_f32.to_bits() as u128) << 64)
        | ((2.0_f32.to_bits() as u128) << 96);

    let ymm2_high = ymm2_low;

    engine.ymm_write(Register::YMM1, [ymm1_low, ymm1_high]);
    engine.ymm_write(Register::YMM2, [ymm2_low, ymm2_high]);

    // vaddps ymm0, ymm1, ymm2
    // C5 F4 58 C2
    let code = vec![0xC5, 0xF4, 0x58, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: YMM0 = [3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]
    let result = engine.ymm_read(Register::YMM0);
    assert_eq!(result[0] & 0xFFFFFFFF, 3.0_f32.to_bits() as u128);
    assert_eq!((result[0] >> 32) & 0xFFFFFFFF, 4.0_f32.to_bits() as u128);
    assert_eq!((result[0] >> 64) & 0xFFFFFFFF, 5.0_f32.to_bits() as u128);
    assert_eq!((result[0] >> 96) & 0xFFFFFFFF, 6.0_f32.to_bits() as u128);
    assert_eq!(result[1] & 0xFFFFFFFF, 7.0_f32.to_bits() as u128);
    assert_eq!((result[1] >> 32) & 0xFFFFFFFF, 8.0_f32.to_bits() as u128);
    assert_eq!((result[1] >> 64) & 0xFFFFFFFF, 9.0_f32.to_bits() as u128);
    assert_eq!((result[1] >> 96) & 0xFFFFFFFF, 10.0_f32.to_bits() as u128);
}

#[test]
fn test_vmulpd_xmm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM1 = [3.0, 4.0] (packed double-precision)
    let xmm1_data: u128 = (3.0_f64.to_bits() as u128) | ((4.0_f64.to_bits() as u128) << 64);

    // XMM2 = [2.0, 5.0]
    let xmm2_data: u128 = (2.0_f64.to_bits() as u128) | ((5.0_f64.to_bits() as u128) << 64);

    engine.xmm_write(Register::XMM1, xmm1_data);
    engine.xmm_write(Register::XMM2, xmm2_data);

    // vmulpd xmm0, xmm1, xmm2
    // C5 F1 59 C2
    let code = vec![0xC5, 0xF1, 0x59, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: XMM0 = [6.0, 20.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFFFFFFFFFF, 6.0_f64.to_bits() as u128);
    assert_eq!(
        (result >> 64) & 0xFFFFFFFFFFFFFFFF,
        20.0_f64.to_bits() as u128
    );
}

#[test]
fn test_vdivpd_xmm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM1 = [20.0, 15.0] (packed double-precision)
    let xmm1_data: u128 = (20.0_f64.to_bits() as u128) | ((15.0_f64.to_bits() as u128) << 64);

    // XMM2 = [4.0, 3.0]
    let xmm2_data: u128 = (4.0_f64.to_bits() as u128) | ((3.0_f64.to_bits() as u128) << 64);

    engine.xmm_write(Register::XMM1, xmm1_data);
    engine.xmm_write(Register::XMM2, xmm2_data);

    // vdivpd xmm0, xmm1, xmm2
    // C5 F1 5E C2
    let code = vec![0xC5, 0xF1, 0x5E, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: XMM0 = [5.0, 5.0]
    let result = engine.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFFFFFFFFFF, 5.0_f64.to_bits() as u128);
    assert_eq!(
        (result >> 64) & 0xFFFFFFFFFFFFFFFF,
        5.0_f64.to_bits() as u128
    );
}

#[test]
fn test_vmulpd_ymm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // YMM1 = [1.5, 2.5, 3.5, 4.5]
    let ymm1_low: u128 = (1.5_f64.to_bits() as u128) | ((2.5_f64.to_bits() as u128) << 64);
    let ymm1_high: u128 = (3.5_f64.to_bits() as u128) | ((4.5_f64.to_bits() as u128) << 64);

    // YMM2 = [2.0, 3.0, 4.0, 2.0]
    let ymm2_low: u128 = (2.0_f64.to_bits() as u128) | ((3.0_f64.to_bits() as u128) << 64);
    let ymm2_high: u128 = (4.0_f64.to_bits() as u128) | ((2.0_f64.to_bits() as u128) << 64);

    engine.ymm_write(Register::YMM1, [ymm1_low, ymm1_high]);
    engine.ymm_write(Register::YMM2, [ymm2_low, ymm2_high]);

    // vmulpd ymm0, ymm1, ymm2
    // C5 F5 59 C2
    let code = vec![0xC5, 0xF5, 0x59, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: YMM0 = [3.0, 7.5, 14.0, 9.0]
    let result = engine.ymm_read(Register::YMM0);
    assert_eq!(result[0] & 0xFFFFFFFFFFFFFFFF, 3.0_f64.to_bits() as u128);
    assert_eq!(
        (result[0] >> 64) & 0xFFFFFFFFFFFFFFFF,
        7.5_f64.to_bits() as u128
    );
    assert_eq!(result[1] & 0xFFFFFFFFFFFFFFFF, 14.0_f64.to_bits() as u128);
    assert_eq!(
        (result[1] >> 64) & 0xFFFFFFFFFFFFFFFF,
        9.0_f64.to_bits() as u128
    );
}

#[test]
fn test_vdivpd_ymm() {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // YMM1 = [15.0, 21.0, 14.0, 18.0]
    let ymm1_low: u128 = (15.0_f64.to_bits() as u128) | ((21.0_f64.to_bits() as u128) << 64);
    let ymm1_high: u128 = (14.0_f64.to_bits() as u128) | ((18.0_f64.to_bits() as u128) << 64);

    // YMM2 = [3.0, 7.0, 2.0, 6.0]
    let ymm2_low: u128 = (3.0_f64.to_bits() as u128) | ((7.0_f64.to_bits() as u128) << 64);
    let ymm2_high: u128 = (2.0_f64.to_bits() as u128) | ((6.0_f64.to_bits() as u128) << 64);

    engine.ymm_write(Register::YMM1, [ymm1_low, ymm1_high]);
    engine.ymm_write(Register::YMM2, [ymm2_low, ymm2_high]);

    // vdivpd ymm0, ymm1, ymm2
    // C5 F5 5E C2
    let code = vec![0xC5, 0xF5, 0x5E, 0xC2];

    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Expected: YMM0 = [5.0, 3.0, 7.0, 3.0]
    let result = engine.ymm_read(Register::YMM0);
    assert_eq!(result[0] & 0xFFFFFFFFFFFFFFFF, 5.0_f64.to_bits() as u128);
    assert_eq!(
        (result[0] >> 64) & 0xFFFFFFFFFFFFFFFF,
        3.0_f64.to_bits() as u128
    );
    assert_eq!(result[1] & 0xFFFFFFFFFFFFFFFF, 7.0_f64.to_bits() as u128);
    assert_eq!(
        (result[1] >> 64) & 0xFFFFFFFFFFFFFFFF,
        3.0_f64.to_bits() as u128
    );
}

/// Which NaN comes out of a two-source floating-point operation is
/// architecture, not host behaviour.
///
/// Intel SDM Vol. 1 Table 4-7: if either source is a NaN the result is that
/// NaN, quieted if it was signalling, and *source 1* wins when both are. If
/// neither is a NaN and the operation is invalid, the result is the QNaN
/// indefinite — 0xFFC0_0000 at single precision, sign bit set.
///
/// remu64 used to get this by writing `a + b` in Rust and letting the host
/// answer, which looks exact on an x86 host because it compiles to the very
/// instruction being emulated. It is not exact: `fadd` is commutative, LLVM may
/// emit the operands in either order, and ADDSS takes its NaN from whichever
/// one landed in the destination. The differential oracle caught VADDPS,
/// VMULPS, VADDPD and VMULPD returning source 2's NaN while the SSE forms of
/// the same operations returned source 1's, purely because the two compiled
/// differently — so the SSE forms were right by luck, not by construction.
#[test]
fn two_source_arithmetic_propagates_the_first_source_nan() {
    const QNAN_A: u32 = 0x7FC0_1234;
    const QNAN_B: u32 = 0xFFC0_5678;
    const SNAN_A: u32 = 0x7F80_0001;
    const INDEFINITE: u32 = 0xFFC0_0000;

    // (src1 lane, src2 lane, expected lane)
    let lanes: [(u32, u32, u32); 4] = [
        // Both NaN: source 1 wins.
        (QNAN_A, QNAN_B, QNAN_A),
        // Source 1 signalling, source 2 quiet: source 1 still wins, quieted.
        (SNAN_A, QNAN_B, SNAN_A | 0x0040_0000),
        // Only source 2 is a NaN.
        (0x3F80_0000, QNAN_B, QNAN_B),
        // Neither is a NaN, but +inf + -inf is invalid.
        (0x7F80_0000, 0xFF80_0000, INDEFINITE),
    ];

    let pack = |pick: fn(&(u32, u32, u32)) -> u32| {
        lanes
            .iter()
            .enumerate()
            .fold(0u128, |acc, (i, l)| acc | ((pick(l) as u128) << (i * 32)))
    };
    let (src1, src2, expect) = (pack(|l| l.0), pack(|l| l.1), pack(|l| l.2));

    for (name, code) in [
        // C5 E8 58 C1       vaddps xmm0, xmm2, xmm1
        ("vaddps", vec![0xC5u8, 0xE8, 0x58, 0xC1]),
        // 0F 58 C1          addps xmm0, xmm1   (source 1 is the destination)
        ("addps", vec![0x0F, 0x58, 0xC1]),
    ] {
        let mut engine = Engine::new(EngineMode::Mode64);
        engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
        // XMM0 doubles as source 1 for the two-operand SSE form.
        engine.xmm_write(Register::XMM0, src1);
        engine.xmm_write(Register::XMM2, src1);
        engine.xmm_write(Register::XMM1, src2);
        engine.memory.write(0x1000, &code).unwrap();
        engine
            .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
            .unwrap();

        let result = engine.xmm_read(Register::XMM0);
        for (i, lane) in lanes.iter().enumerate() {
            assert_eq!(
                ((result >> (i * 32)) & 0xFFFF_FFFF) as u32,
                ((expect >> (i * 32)) & 0xFFFF_FFFF) as u32,
                "{name} lane {i}: {:#010x} + {:#010x}",
                lane.0,
                lane.1
            );
        }
    }
}
