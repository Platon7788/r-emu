use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

#[test]
fn test_addsd() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test ADDSD - Add Scalar Double-Precision Floating-Point Value
    let code = vec![
        // Initialize XMM0 with test value
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // Initialize XMM1 with value to add
        0x66, 0x0F, 0x6F, 0x0D, 0x20, 0x00, 0x00, 0x00, // movdqa xmm1, [rip + 0x20]
        // ADDSD xmm0, xmm1
        0xF2, 0x0F, 0x58, 0xC1, // addsd xmm0, xmm1
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x24, 0x00, 0x00, 0x00, // movdqa [rip + 0x24], xmm0
        // Four bytes of padding, never executed: the code ends at 0x1C and
        // MOVDQA raises #GP(0) on an operand that is not 16-byte aligned, so
        // the three 16-byte slots below start at 0x20 rather than at 0x1C.
        0x00, 0x00, 0x00, 0x00, // Data at offset 0x20: XMM0 initial value
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x40, // 4.0 (double)
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x12, 0x34, // Upper 64 bits (preserved)
        // Data at offset 0x30: XMM1 value to add
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x40, // 3.0 (double)
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // Upper 64 bits (ignored)
        // Space for result at offset 0x40
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    match engine.emu_start(0x1000, 0x1000 + 0x1C, 0, 0) {
        Ok(_) => {}
        Err(e) => panic!("Execution failed: {:?}", e),
    }

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1040, &mut result).unwrap();

    // Expected: 4.0 + 3.0 = 7.0
    let result_double = f64::from_bits(u64::from_le_bytes([
        result[0], result[1], result[2], result[3], result[4], result[5], result[6], result[7],
    ]));
    assert_eq!(result_double, 7.0);

    // Check that upper 64 bits are preserved
    assert_eq!(result[8], 0xAA);
    assert_eq!(result[9], 0xBB);
    assert_eq!(result[10], 0xCC);
    assert_eq!(result[11], 0xDD);
    assert_eq!(result[12], 0xEE);
    assert_eq!(result[13], 0xFF);
    assert_eq!(result[14], 0x12);
    assert_eq!(result[15], 0x34);
}

#[test]
fn test_subsd() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test SUBSD - Subtract Scalar Double-Precision Floating-Point Value
    let code = vec![
        // Initialize XMM0 with test value
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // Initialize XMM1 with value to subtract
        0x66, 0x0F, 0x6F, 0x0D, 0x20, 0x00, 0x00, 0x00, // movdqa xmm1, [rip + 0x20]
        // SUBSD xmm0, xmm1
        0xF2, 0x0F, 0x5C, 0xC1, // subsd xmm0, xmm1
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x24, 0x00, 0x00, 0x00, // movdqa [rip + 0x24], xmm0
        // Four bytes of padding, never executed: the code ends at 0x1C and
        // MOVDQA raises #GP(0) on an operand that is not 16-byte aligned, so
        // the three 16-byte slots below start at 0x20 rather than at 0x1C.
        0x00, 0x00, 0x00, 0x00, // Data at offset 0x20: XMM0 initial value
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x40, // 8.0 (double)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Upper 64 bits
        // Data at offset 0x30: XMM1 value to subtract
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x40, // 3.0 (double)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Upper 64 bits
        // Space for result at offset 0x40
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    match engine.emu_start(0x1000, 0x1000 + 0x1C, 0, 0) {
        Ok(_) => {}
        Err(e) => panic!("Execution failed: {:?}", e),
    }

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1040, &mut result).unwrap();

    // Expected: 8.0 - 3.0 = 5.0
    let result_double = f64::from_bits(u64::from_le_bytes([
        result[0], result[1], result[2], result[3], result[4], result[5], result[6], result[7],
    ]));
    assert_eq!(result_double, 5.0);
}

#[test]
fn test_mulsd() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test MULSD - Multiply Scalar Double-Precision Floating-Point Value
    let code = vec![
        // Initialize XMM0 with test value
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // Initialize XMM1 with multiplier
        0x66, 0x0F, 0x6F, 0x0D, 0x20, 0x00, 0x00, 0x00, // movdqa xmm1, [rip + 0x20]
        // MULSD xmm0, xmm1
        0xF2, 0x0F, 0x59, 0xC1, // mulsd xmm0, xmm1
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x24, 0x00, 0x00, 0x00, // movdqa [rip + 0x24], xmm0
        // Four bytes of padding, never executed: the code ends at 0x1C and
        // MOVDQA raises #GP(0) on an operand that is not 16-byte aligned, so
        // the three 16-byte slots below start at 0x20 rather than at 0x1C.
        0x00, 0x00, 0x00, 0x00, // Data at offset 0x20: XMM0 initial value
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x40, // 5.0 (double)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Upper 64 bits
        // Data at offset 0x30: XMM1 multiplier
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, // 2.0 (double)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Upper 64 bits
        // Space for result at offset 0x40
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    match engine.emu_start(0x1000, 0x1000 + 0x1C, 0, 0) {
        Ok(_) => {}
        Err(e) => panic!("Execution failed: {:?}", e),
    }

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1040, &mut result).unwrap();

    // Expected: 5.0 * 2.0 = 10.0
    let result_double = f64::from_bits(u64::from_le_bytes([
        result[0], result[1], result[2], result[3], result[4], result[5], result[6], result[7],
    ]));
    assert_eq!(result_double, 10.0);
}

#[test]
fn test_divsd() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test DIVSD - Divide Scalar Double-Precision Floating-Point Value
    let code = vec![
        // Initialize XMM0 with test value
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // Initialize XMM1 with divisor
        0x66, 0x0F, 0x6F, 0x0D, 0x20, 0x00, 0x00, 0x00, // movdqa xmm1, [rip + 0x20]
        // DIVSD xmm0, xmm1
        0xF2, 0x0F, 0x5E, 0xC1, // divsd xmm0, xmm1
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x24, 0x00, 0x00, 0x00, // movdqa [rip + 0x24], xmm0
        // Four bytes of padding, never executed: the code ends at 0x1C and
        // MOVDQA raises #GP(0) on an operand that is not 16-byte aligned, so
        // the three 16-byte slots below start at 0x20 rather than at 0x1C.
        0x00, 0x00, 0x00, 0x00, // Data at offset 0x20: XMM0 initial value
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x40, // 12.0 (double)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Upper 64 bits
        // Data at offset 0x30: XMM1 divisor
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x40, // 3.0 (double)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Upper 64 bits
        // Space for result at offset 0x40
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    match engine.emu_start(0x1000, 0x1000 + 0x1C, 0, 0) {
        Ok(_) => {}
        Err(e) => panic!("Execution failed: {:?}", e),
    }

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1040, &mut result).unwrap();

    // Expected: 12.0 / 3.0 = 4.0
    let result_double = f64::from_bits(u64::from_le_bytes([
        result[0], result[1], result[2], result[3], result[4], result[5], result[6], result[7],
    ]));
    assert_eq!(result_double, 4.0);
}

#[test]
fn test_addss() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test ADDSS - Add Scalar Single-Precision Floating-Point Value
    let code = vec![
        // Initialize XMM0 with test value
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // Initialize XMM1 with value to add
        0x66, 0x0F, 0x6F, 0x0D, 0x20, 0x00, 0x00, 0x00, // movdqa xmm1, [rip + 0x20]
        // ADDSS xmm0, xmm1
        0xF3, 0x0F, 0x58, 0xC1, // addss xmm0, xmm1
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x24, 0x00, 0x00, 0x00, // movdqa [rip + 0x24], xmm0
        // Four bytes of padding, never executed: the code ends at 0x1C and
        // MOVDQA raises #GP(0) on an operand that is not 16-byte aligned, so
        // the three 16-byte slots below start at 0x20 rather than at 0x1C.
        0x00, 0x00, 0x00, 0x00, // Data at offset 0x20: XMM0 initial value
        0x00, 0x00, 0x80, 0x40, // 4.0 (float)
        0xAA, 0xBB, 0xCC, 0xDD, // Preserved 32-95 bits
        0xEE, 0xFF, 0x12, 0x34, // Preserved
        0x56, 0x78, 0x9A, 0xBC, // Preserved
        // Data at offset 0x30: XMM1 value to add
        0x00, 0x00, 0x40, 0x40, // 3.0 (float)
        0x11, 0x22, 0x33, 0x44, // Ignored
        0x55, 0x66, 0x77, 0x88, // Ignored
        0x99, 0xAA, 0xBB, 0xCC, // Ignored
        // Space for result at offset 0x40
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    match engine.emu_start(0x1000, 0x1000 + 0x1C, 0, 0) {
        Ok(_) => {}
        Err(e) => panic!("Execution failed: {:?}", e),
    }

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1040, &mut result).unwrap();

    // Expected: 4.0 + 3.0 = 7.0
    let result_float = f32::from_bits(u32::from_le_bytes([
        result[0], result[1], result[2], result[3],
    ]));
    assert_eq!(result_float, 7.0);

    // Check that upper bits are preserved
    assert_eq!(result[4], 0xAA);
    assert_eq!(result[5], 0xBB);
    assert_eq!(result[6], 0xCC);
    assert_eq!(result[7], 0xDD);
}

#[test]
fn test_movss_memory_to_xmm() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test MOVSS - Move Scalar Single-Precision Floating-Point Value from memory to XMM
    let code = vec![
        // MOVSS XMM0, [rip + 0x00] - move from memory address using RIP-relative addressing
        0xF3, 0x0F, 0x10, 0x05, 0x00, 0x00, 0x00, 0x00, // movss xmm0, [rip + 0x00]
        // Float value to load (3.14159 as f32)
        0xD0, 0x0F, 0x49, 0x40, // 3.14159 (float32 little-endian)
    ];

    // Set XMM0 with some initial value to test zeroing behavior
    engine.xmm_write(Register::XMM0, 0xFFFFFFFFFFFFFFFF_AAAAAAAAAAAAAAAA);

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instruction
    match engine.emu_start(0x1000, 0x1008, 0, 0) {
        Ok(_) => {}
        Err(e) => panic!("Execution failed: {:?}", e),
    }

    // Check result directly from XMM register
    let result = engine.xmm_read(Register::XMM0);

    // Expected: lower 32 bits should contain 3.14159, upper 96 bits should be zero
    let result_float = f32::from_bits((result & 0xFFFFFFFF) as u32);
    assert!(
        (result_float - std::f32::consts::PI).abs() < 0.0001,
        "Expected 3.14159, got {}",
        result_float
    );

    // Check that upper 96 bits are zeroed (this is the key behavior of MOVSS from memory)
    let upper_96 = result >> 32;
    assert_eq!(
        upper_96, 0,
        "Upper 96 bits should be zeroed, but got {:024X}",
        upper_96
    );
}

#[test]
fn test_movss_xmm_to_xmm() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test MOVSS - Move Scalar Single-Precision between XMM registers
    let code = vec![
        // MOVSS xmm1, xmm0 - move lower 32 bits from xmm0 to xmm1, preserve upper bits of xmm1
        0xF3, 0x0F, 0x10, 0xC8, // movss xmm1, xmm0
    ];

    // Set up XMM0 with 10.0f32 in lower 32 bits + some upper bits
    let float_bits = 10.0f32.to_bits() as u128;
    let xmm0_value =
        float_bits | (0x1122334455667788u64 as u128) << 32 | (0x99AABBCCDDEEFFu64 as u128) << 96;
    engine.xmm_write(Register::XMM0, xmm0_value);

    // Set up XMM1 with different values to test upper bit preservation
    let xmm1_value = 0xAAAABBBBCCCCDDDD_EEEEFFFF12345678_u128;
    engine.xmm_write(Register::XMM1, xmm1_value);

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instruction
    match engine.emu_start(0x1000, 0x1004, 0, 0) {
        Ok(_) => {}
        Err(e) => panic!("Execution failed: {:?}", e),
    }

    // Check result
    let result = engine.xmm_read(Register::XMM1);

    // Expected: lower 32 bits should be 10.0 from XMM0
    let result_float = f32::from_bits((result & 0xFFFFFFFF) as u32);
    assert_eq!(result_float, 10.0);

    // Check that upper 96 bits of XMM1 are preserved (not zeroed like memory-to-register)
    let upper_96 = result >> 32;
    let expected_upper_96 = xmm1_value >> 32; // Should preserve original upper bits
    assert_eq!(
        upper_96, expected_upper_96,
        "Upper 96 bits should be preserved"
    );
}

#[test]
fn test_movss_simple() {
    use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Simple MOVSS xmm0, xmm1 test
    let code = vec![
        0xF3, 0x0F, 0x10, 0xC1, // movss xmm0, xmm1
    ];

    // Set XMM1 with a known value (10.0f32 in lower 32 bits)
    let float_bits = 10.0f32.to_bits() as u128;
    engine.xmm_write(
        Register::XMM1,
        (0xDEADBEEF_CAFEBABE_12345678u128 << 32) | float_bits,
    );

    // Set XMM0 with different value to check preservation
    engine.xmm_write(Register::XMM0, 0xAAAAAAAA_BBBBBBBB_CCCCCCCC_DDDDDDDD);

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    match engine.emu_start(0x1000, 0x1004, 0, 0) {
        Ok(_) => {
            let result = engine.xmm_read(Register::XMM0);
            let lower_32 = (result & 0xFFFFFFFF) as u32;
            let float_result = f32::from_bits(lower_32);

            assert_eq!(float_result, 10.0);

            // Check upper bits preserved
            let upper_96 = result >> 32;
            let expected_upper = 0xAAAAAAAA_BBBBBBBB_CCCCCCCC;
            assert_eq!(
                upper_96, expected_upper,
                "Upper 96 bits should be preserved"
            );
        }
        Err(e) => panic!("Execution failed: {:?}", e),
    }
}

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2")
))]
#[path = "common/host_status.rs"]
mod host_status;
#[cfg(target_arch = "x86_64")]
use host_status::with_host_status;

/// The guest uses nearest-even; pre-existing caller exception flags survive.
#[cfg(target_arch = "x86_64")]
#[test]
pub(crate) fn nearest_scalar_mul_div_preserve_caller_status() {
    let mut observed = Vec::new();
    for (opcode, left) in [(0x59, 0x3f800001), (0x5e, 0x3f800000)] {
        let mut e = Engine::new(EngineMode::Mode64);
        e.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
        e.memory.write(0x1000, &[0xf3, 0x0f, opcode, 0xc1]).unwrap();
        e.xmm_write(Register::XMM0, left);
        e.xmm_write(Register::XMM1, 0x3f800001);
        e.cpu.mxcsr = 0x1f80;
        let (ran, after) = with_host_status(4, || e.emu_start(0x1000, 0x1004, 0, 1));
        ran.unwrap();
        assert_eq!(after, 0x1f84);
        observed.push((e.xmm_read(Register::XMM0), e.cpu.mxcsr));
    }
    assert_eq!(observed, [(0x3f800002, 0x1fa0), (0x3f7ffffe, 0x1fa0)]);
}

/// DAZ belongs to the guest, including lanes which produce an infinity, a
/// signed zero or the indefinite NaN. Computing these lanes must not set
/// exception flags on the embedding thread.
#[cfg(target_arch = "x86_64")]
#[test]
pub(crate) fn exceptional_mul_div_use_guest_denormal_controls_only() {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    e.memory
        .write(0x1000, &[0xf3, 0x0f, 0x59, 0xc1, 0xf3, 0x0f, 0x5e, 0xc1])
        .unwrap();
    const INF: u32 = 0x7f800000;
    const SIGN: u32 = 1 << 31;
    const INVALID: u32 = 0xffc00000;
    let cases = [
        // opcode address, left, right, expected (bits, flags) with DAZ off/on.
        (0x1000, SIGN | 1, INF, [(SIGN | INF, 2), (INVALID, 1)]),
        (0x1004, SIGN | 1, SIGN, [(INF, 4), (INVALID, 1)]),
        (0x1004, 1, SIGN | INF, [(SIGN, 2), (SIGN, 0)]),
        (0x1004, INF, SIGN, [(SIGN | INF, 0); 2]),
        (0x1000, 0x7fc00123, 0x7f800456, [(0x7fc00123, 1); 2]),
    ];
    for host in [0, 1, 4, 0x10, 0x20, 0x3f] {
        for (ip, a, b, expected) in cases {
            for (daz, (value, flags)) in expected.into_iter().enumerate() {
                let guest = 0x1f90 | ((daz as u32) << 6); // UE already sticky
                e.cpu.mxcsr = guest;
                e.xmm_write(Register::XMM0, u128::from(a));
                e.xmm_write(Register::XMM1, u128::from(b));
                let (ran, after) = with_host_status(host, || e.emu_start(ip, ip + 4, 0, 1));
                ran.unwrap();
                assert_eq!(
                    (e.xmm_read(Register::XMM0), e.cpu.mxcsr),
                    (u128::from(value), guest | flags),
                    "ip={ip:x} host={host:x} guest={guest:x}"
                );
                assert_eq!(after, 0x1f80 | host, "guest instruction changed host MXCSR");
            }
        }
    }
}

/// MIN/MAX choose the second source on ties or NaNs, but a nonzero subnormal
/// is not tied with zero unless the *guest* enables DAZ.
#[cfg(target_arch = "x86_64")]
#[test]
pub(crate) fn min_max_order_subnormals_using_guest_daz_only() {
    const SIGN: u32 = 1 << 31;
    const MIN: u64 = 0x1000;
    const MAX: u64 = MIN + 4;
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(MIN, 0x1000, Permission::ALL).unwrap();
    e.memory
        .write(MIN, &[0xf3, 0x0f, 0x5d, 0xc1, 0xf3, 0x0f, 0x5f, 0xc1])
        .unwrap();
    // (instruction, inputs, expected (result, raised status) without/with guest DAZ)
    let rows = [
        (MIN, SIGN | 1, SIGN, [(SIGN | 1, 2), (SIGN, 0)]),
        (MAX, 1, 0, [(1, 2), (0, 0)]),
        (MAX, SIGN | 1, SIGN | 2, [(SIGN | 1, 2), (SIGN, 0)]),
        (MIN, 2, 1, [(1, 2), (0, 0)]),
        (MAX, 0, SIGN, [(SIGN, 0); 2]),
        (MIN, SIGN, 0, [(0, 0); 2]),
        (MIN, 0x7fc00001, 0x7f800002, [(0x7f800002, 1); 2]),
        (MAX, 0x7f800002, 0x3f800000, [(0x3f800000, 1); 2]),
    ];
    for host in [0, 1, 4, 0x10, 0x20, 0x3f] {
        for (ip, a, b, expected) in rows {
            for (daz, (value, flags)) in expected.into_iter().enumerate() {
                let guest = 0x1f90 | ((daz as u32) << 6);
                let upper = 0x1234_abcd_u128 << 96;
                e.cpu.mxcsr = guest;
                e.xmm_write(Register::XMM0, upper | u128::from(a));
                e.xmm_write(Register::XMM1, u128::from(b));
                let (ran, after) = with_host_status(host, || e.emu_start(ip, ip + 4, 0, 1));
                ran.unwrap();
                assert_eq!(
                    (e.xmm_read(Register::XMM0), e.cpu.mxcsr),
                    (upper | u128::from(value), guest | flags),
                    "ip={ip:x} host={host:x} guest={guest:x}"
                );
                assert_eq!(after, host | 0x1f80);
            }
        }
    }
}

/// The same subnormal controls both a mask and a subsequent branch. Guest
/// DAZ may change both answers; the caller's sticky flags must change neither.
#[cfg(target_arch = "x86_64")]
#[test]
pub(crate) fn compare_masks_and_conditions_follow_guest_daz_only() {
    let mut e = Engine::new(EngineMode::Mode64);
    const START: u64 = 0x1000;
    let code = [
        0xf3, 0x0f, 0xc2, 0xd1, 1, // cmpltss xmm2, xmm1
        0x0f, 0x2f, 0xc1, // comiss xmm0, xmm1
        0x0f, 0x92, 0xc0, // setb al
        0x0f, 0x94, 0xc1, // sete cl
    ];
    e.memory.map(START, 0x1000, Permission::ALL).unwrap();
    e.memory.write(START, &code).unwrap();
    for host in [0, 1, 4, 0x10, 0x20, 0x3f] {
        for (guest, mask, below, equal, status) in
            [(0x1f80, u32::MAX, 1, 0, 2), (0x1fc0, 0, 0, 1, 0)]
        {
            e.xmm_write(Register::XMM0, 0);
            e.xmm_write(Register::XMM1, 1); // smallest positive subnormal
            e.xmm_write(Register::XMM2, 0);
            e.cpu.mxcsr = guest;
            let (ran, after) =
                with_host_status(host, || e.emu_start(START, START + code.len() as u64, 0, 4));
            ran.unwrap();
            assert_eq!(
                (
                    e.xmm_read(Register::XMM2),
                    e.reg_read(Register::RAX) & 255,
                    e.reg_read(Register::RCX) & 255,
                    e.cpu.mxcsr
                ),
                (u128::from(mask), below, equal, guest | status),
                "host={host:x} guest={guest:x}"
            );
            assert_eq!(after, host | 0x1f80, "host MXCSR changed");
        }
    }
}

/// Check the guest result under its own rounding and DAZ controls. Inexact
/// guest roots must not dirty the caller's exception status.
#[cfg(target_arch = "x86_64")]
#[test]
pub(crate) fn scalar_square_root_preserves_caller_status() {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    e.memory.write(0x1000, &[0xf3, 0x0f, 0x51, 0xc1]).unwrap();
    let upper = 0xfedc_ba98_7654_3210_u128 << 64;
    // (guest input, controls, expected low bits, raised status)
    let rows: [(u32, u32, u32, u32); 8] = [
        (1, 0, 0x1a3504f3, 0x22),               // positive subnormal, nearest
        (1, 0x40, 0, 0),                        // guest DAZ
        (0x40000000, 0x4000, 0x3fb504f4, 0x20), // sqrt(2), round up
        (0x40000000, 0x2000, 0x3fb504f3, 0x20), // sqrt(2), round down
        (0x80000001, 0, 0xffc00000, 1),         // invalid, not DE
        (0x80000001, 0x40, 0x80000000, 0),      // DAZ preserves sign
        (0x7f800123, 0, 0x7fc00123, 1),         // quiet with payload preserved
        (0x40800000, 0, 0x40000000, 0),         // sqrt(4) exact
    ];
    for host in [0, 1, 4, 0x10, 0x20, 0x3f] {
        for (src, ctrl, expected, status) in rows {
            let guest = 0x1f90 | ctrl; // existing sticky UE survives
            e.cpu.mxcsr = guest;
            e.xmm_write(Register::XMM0, upper);
            e.xmm_write(Register::XMM1, u128::from(src));
            let (ran, after) = with_host_status(host, || e.emu_start(0x1000, 0x1004, 0, 1));
            ran.unwrap();
            assert_eq!(
                (e.xmm_read(Register::XMM0), e.cpu.mxcsr, after),
                (upper | u128::from(expected), guest | status, host | 0x1f80),
                "sqrt src={src:x} guest={guest:x} host={host:x}"
            );
        }
    }
}

/// Both conversion directions must honor the guest MXCSR without setting
/// status flags on the embedding thread.
#[cfg(target_arch = "x86_64")]
#[test]
pub(crate) fn float_format_conversions_use_only_guest_controls() {
    const W: u64 = 0x1000;
    const N: u64 = W + 4;
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(W, 0x1000, Permission::ALL).unwrap();
    e.memory
        .write(W, &[0xf3, 0x0f, 0x5a, 0xc1, 0xf2, 0x0f, 0x5a, 0xc1])
        .unwrap();
    // (instruction, input bits, guest controls, result bits, raised status)
    let rows: [(u64, u64, u32, u64, u32); 9] = [
        (W, 1, 0, 0x36a0000000000000, 2), // exact even with host DAZ
        (W, 0x80000001, 0x40, 0x8000000000000000, 0), // DAZ retains the sign
        (W, 0xff800001, 0, 0xfff8000020000000, 1), // preserve NaN sign and payload
        (N, 0x3ff0000010000000, 0, 0x3f800000, 0x20), // half-ulp tie -> even
        (N, 0x3ff0000010000000, 0x4000, 0x3f800001, 0x20),
        (N, 0x36a0000000000000, 0, 1, 0), // exact subnormal result
        (N, 0x36a0000000000000, 0x8000, 0, 0x30), // FTZ flushes this lane
        (N, 0xfff0000000000001, 0, 0xffc00000, 1), // discarded low NaN payload
        (N, 0x8000000000000000, 0, 0x80000000, 0),
    ];
    let old = 0x2222_3333_4444_5555_abcd_abcd_eeee_ffffu128;
    for host in [0, 1, 4, 0x10, 0x20, 0x3f] {
        for (ip, src, ctrl, result, status) in rows {
            let guest = 0x1f84 | ctrl; // unrelated sticky ZE is preserved
            e.cpu.mxcsr = guest;
            e.xmm_write(Register::XMM0, old);
            e.xmm_write(Register::XMM1, u128::from(src));
            let (ran, after) = with_host_status(host, || e.emu_start(ip, ip + 4, 0, 1));
            ran.unwrap();
            let preserve = if ip == W {
                !u128::from(u64::MAX)
            } else {
                !u128::from(u32::MAX)
            };
            assert_eq!(
                (e.xmm_read(Register::XMM0), e.cpu.mxcsr, after),
                (
                    (old & preserve) | u128::from(result),
                    guest | status,
                    0x1f80 | host
                ),
                "ip={ip:x} src={src:x} host={host:x} guest={guest:x}"
            );
        }
    }
}

/// Arithmetic estimates raise no guest exceptions and must not signal into
/// the embedding thread. Test default controls; vary only the host status.
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2")
))]
#[test]
fn reciprocal_estimates_leave_both_fp_status_words_alone() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut engine = Engine::new(mode);
        let ip = 0x1000;
        engine.memory.map(ip, 4096, Permission::ALL).unwrap();
        for (opcode, sqrt) in [(0x53, false), (0x52, true)] {
            engine
                .memory
                .write_code(ip, &[0xf3, 0x0f, opcode, 0xc1])
                .unwrap();
            // 3.0, minimum subnormal and a signalling NaN separately expose
            // host precision, denormal-operand and invalid flags.
            for (input, rcp, rsqrt) in [
                (0x4040_0000u32, 0x3eaa_aaabu32, 0x3f13_cd3au32),
                (1, 0x7f80_0000, 0x7f80_0000),
                (0x7f80_0123, 0x7fc0_0123, 0x7fc0_0123),
                (0xff80_0000, 0x8000_0000, 0xffc0_0000),
                (0x7f7f_ffff, 0, 0x1f80_0001),
            ] {
                for host in [0, 4, 0x3f] {
                    engine.xmm_write(Register::XMM1, u128::from(input));
                    engine.cpu.mxcsr = 0xff84;
                    let (ran, after) =
                        host_status::with_host_status(host, || engine.emu_start(ip, ip + 4, 0, 1));
                    ran.unwrap();
                    assert_eq!(
                        engine.xmm_read(Register::XMM0) as u32,
                        if sqrt { rsqrt } else { rcp }
                    );
                    assert_eq!(engine.cpu.mxcsr, 0xff84);
                    assert_eq!(
                        after,
                        0x1f80 | host,
                        "{mode:?} opcode={opcode:x} input={input:x}"
                    );
                }
            }
        }
    }
}

/// ROUND must update guest MXCSR and never set exception bits in the caller.
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2")
))]
#[test]
fn round_integral_isolates_the_embedding_thread() {
    let ip = 0x1000;
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(ip, 4096, Permission::ALL).unwrap();
    // (single input/result, double input/result, imm8, guest controls, raised flags)
    type Case = (u32, u32, u64, u64, u8, u32, u32);
    let cases: &[Case] = &[
        (
            0x40200000,
            0x40000000,
            0x4004000000000000,
            0x4000000000000000,
            0,
            0,
            32,
        ), // 2.5 -> 2
        (
            0x40600000,
            0x40800000,
            0x400c000000000000,
            0x4010000000000000,
            8,
            0,
            0,
        ), // 3.5 -> 4, suppress PE
        (
            0xbf000000,
            0x80000000,
            0xbfe0000000000000,
            0x8000000000000000,
            0,
            0,
            32,
        ), // -0.5 -> -0
        (1, 0x3f800000, 1, 0x3ff0000000000000, 4, 0x4000, 32), // guest RC up
        (
            0x80000001,
            0xbf800000,
            0x8000000000000001,
            0xbff0000000000000,
            1,
            0,
            32,
        ),
        (
            0x80000001,
            0x80000000,
            0x8000000000000001,
            0x8000000000000000,
            1,
            0x40,
            0,
        ), // guest DAZ
        (
            0xff800123,
            0xffc00123,
            0xfff0000000000123,
            0xfff8000000000123,
            11,
            0,
            1,
        ),
        (
            0x7f800000,
            0x7f800000,
            0x7ff0000000000000,
            0x7ff0000000000000,
            3,
            0,
            0,
        ),
    ];
    for double in [false, true] {
        let opcode = if double { 0x0b } else { 0x0a };
        for &(s, sr, d, dr, imm, ctl, flags) in cases {
            e.memory
                .write_code(ip, &[0x66, 0x0f, 0x3a, opcode, 0xc1, imm])
                .unwrap();
            let input = if double { d } else { u64::from(s) };
            let want = if double { dr } else { u64::from(sr) };
            e.xmm_write(Register::XMM1, u128::from(input));
            e.cpu.mxcsr = 0x1f84 | ctl;
            let (ran, after) = host_status::with_host_status(4, || e.emu_start(ip, ip + 6, 0, 1));
            ran.unwrap();
            assert_eq!(e.xmm_read(Register::XMM0), u128::from(want));
            assert_eq!(e.cpu.mxcsr, 0x1f84 | ctl | flags);
            assert_eq!(after, 0x1f84, "input={input:x} double={double} imm={imm}");
        }
    }
}

/// Identical signed-minimum results can mean success, inexact, or invalid.
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2")
))]
#[test]
fn float_to_signed_int_keeps_precision_and_invalid_in_guest_only() {
    let ip = 0x1000;
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(ip, 4096, Permission::ALL).unwrap();
    let min32 = 1u64 << 31;
    let min64 = 1u64 << 63;
    // Operand prefix, wide destination, truncate, bits, guest controls, result, exceptions.
    let cases = [
        (0xf3, false, false, 1u64, 0x4000, 1, 32), // smallest f32, up
        (0xf3, false, false, 1, 0x4040, 0, 0),     // same input, DAZ
        (0xf3, true, true, 0xff800001, 0, min64, 1), // signalling NaN, i64 indefinite
        (
            0xf2,
            false,
            false,
            (-2147483648.0f64).to_bits(),
            0,
            min32,
            0,
        ),
        (
            0xf2,
            false,
            false,
            (-2147483648.5f64).to_bits(),
            0,
            min32,
            32,
        ),
        (
            0xf2,
            false,
            false,
            (-2147483648.5f64).to_bits(),
            0x2000,
            min32,
            1,
        ),
        (
            0xf2,
            false,
            true,
            (-2147483648.5f64).to_bits(),
            0x2000,
            min32,
            32,
        ),
        (0xf2, true, false, 0xc3e0000000000000, 0, min64, 0),
        (0xf2, true, false, 0x43e0000000000000, 0, min64, 1),
        (0xf2, true, false, 0x43dfffffffffffff, 0, min64 - 1024, 0),
    ];
    for (prefix, wide, truncate, bits, ctrl, result, flags) in cases {
        let mut code = vec![prefix];
        if wide {
            code.push(0x48);
        }
        code.extend([0x0f, if truncate { 0x2c } else { 0x2d }, 0xc1]);
        e.memory.write_code(ip, &code).unwrap();
        for sticky in [0, 4] {
            e.cpu.mxcsr = 0x1f84 | ctrl;
            e.reg_write(Register::RAX, u64::MAX);
            e.xmm_write(Register::XMM1, u128::from(bits));
            let (ran, after) = host_status::with_host_status(sticky, || {
                e.emu_start(ip, ip + code.len() as u64, 0, 1)
            });
            ran.unwrap();
            assert_eq!(
                (e.reg_read(Register::RAX), e.cpu.mxcsr),
                (result, 0x1f84 | ctrl | flags)
            );
            assert_eq!(after, 0x1f80 | sticky, "input={bits:x} width64={wide}");
        }
    }
}

/// The register source may need rounding even when every exception is masked.
/// Only the guest accumulates precision; preexisting caller flags must survive.
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2")
))]
#[test]
fn signed_integer_to_float_keeps_precision_in_guest_only() {
    let ip = 0x1000;
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(ip, 4096, Permission::ALL).unwrap();
    // (operand width, destination precision, input, guest RC, expected encoding, raised flags)
    let cases: &[(bool, bool, i64, u32, u64, u32)] = &[
        (false, false, 16_777_217, 0, 0x4b800000, 32),
        (false, false, 16_777_217, 2, 0x4b800001, 32),
        (false, false, -16_777_217, 1, 0xcb800001, 32),
        (false, false, 16_777_219, 0, 0x4b800002, 32),
        (true, true, (1 << 53) + 1, 0, 0x4340000000000000, 32),
        (true, true, (1 << 53) + 1, 2, 0x4340000000000001, 32),
        (true, true, i64::MAX, 3, 0x43dfffffffffffff, 32),
        (true, false, i64::MAX, 0, 0x5f000000, 32),
        (true, false, i64::MIN, 1, 0xdf000000, 0),
        (true, true, i64::MIN, 2, 0xc3e0000000000000, 0),
        (false, true, -1, 0, 0xbff0000000000000, 0),
        (true, true, 0, 1, 0, 0),
    ];
    for &(wide, double, input, rc, result, status) in cases {
        let mut code = vec![if double { 0xf2 } else { 0xf3 }];
        if wide {
            code.push(0x48)
        }
        code.extend([0x0f, 0x2a, 0xc1]);
        e.memory.write_code(ip, &code).unwrap();
        for sticky in [0, 4] {
            e.cpu.mxcsr = 0x1f84 | (rc << 13);
            e.reg_write(Register::RCX, input as u64);
            e.xmm_write(Register::XMM0, u128::MAX);
            let (ran, after) = host_status::with_host_status(sticky, || {
                e.emu_start(ip, ip + code.len() as u64, 0, 1)
            });
            ran.unwrap();
            let upper = if double {
                !u128::from(u64::MAX)
            } else {
                !u128::from(u32::MAX)
            };
            assert_eq!(
                (e.xmm_read(Register::XMM0), e.cpu.mxcsr),
                (upper | u128::from(result), 0x1f84 | (rc << 13) | status)
            );
            assert_eq!(
                after,
                0x1f80 | sticky,
                "input={input} wide={wide} double={double} rc={rc}"
            );
        }
    }
}
