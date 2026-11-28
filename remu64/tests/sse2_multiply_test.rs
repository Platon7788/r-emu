use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

#[test]
fn test_pmullw() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PMULLW - Multiply packed signed words and store low result
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // Initialize XMM1 with multipliers
        0x66, 0x0F, 0x6F, 0x0D, 0x20, 0x00, 0x00, 0x00, // movdqa xmm1, [rip + 0x20]
        // PMULLW xmm0, xmm1
        0x66, 0x0F, 0xD5, 0xC1, // pmullw xmm0, xmm1
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x24, 0x00, 0x00, 0x00, // movdqa [rip + 0x24], xmm0
        // Four bytes of padding, never executed: the code ends at 0x1C and
        // MOVDQA raises #GP(0) on an operand that is not 16-byte aligned, so
        // the three 16-byte slots below start at 0x20 rather than at 0x1C.
        0x00, 0x00, 0x00, 0x00,
        // Data at offset 0x1020 (0x1C from start): XMM0 initial value (8 signed words)
        0x02, 0x00, 0x04, 0x00, 0x08, 0x00, 0x10, 0x00, // 2, 4, 8, 16
        0xFF, 0xFF, 0xFE, 0xFF, 0x00, 0x80, 0x00, 0x40, // -1, -2, -32768, 16384
        // Data at offset 0x1030 (0x2C from start): XMM1 multipliers
        0x03, 0x00, 0x05, 0x00, 0x07, 0x00, 0x09, 0x00, // 3, 5, 7, 9
        0x02, 0x00, 0x04, 0x00, 0x02, 0x00, 0x02, 0x00, // 2, 4, 2, 2
        // Space for result at offset 0x1040 (0x3C from start)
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

    // Expected: low 16 bits of each multiplication
    assert_eq!(u16::from_le_bytes([result[0], result[1]]), 6); // 2 * 3 = 6
    assert_eq!(u16::from_le_bytes([result[2], result[3]]), 20); // 4 * 5 = 20
    assert_eq!(u16::from_le_bytes([result[4], result[5]]), 56); // 8 * 7 = 56
    assert_eq!(u16::from_le_bytes([result[6], result[7]]), 144); // 16 * 9 = 144
    assert_eq!(u16::from_le_bytes([result[8], result[9]]), 0xFFFE); // -1 * 2 = -2
    assert_eq!(u16::from_le_bytes([result[10], result[11]]), 0xFFF8); // -2 * 4 = -8
    assert_eq!(u16::from_le_bytes([result[12], result[13]]), 0); // -32768 * 2 = -65536 (overflow, low 16 bits = 0)
    assert_eq!(u16::from_le_bytes([result[14], result[15]]), 0x8000); // 16384 * 2 = 32768
}

#[test]
fn test_pmulhw() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PMULHW - Multiply packed signed words and store high result
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // Initialize XMM1 with multipliers
        0x66, 0x0F, 0x6F, 0x0D, 0x20, 0x00, 0x00, 0x00, // movdqa xmm1, [rip + 0x20]
        // PMULHW xmm0, xmm1
        0x66, 0x0F, 0xE5, 0xC1, // pmulhw xmm0, xmm1
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x24, 0x00, 0x00, 0x00, // movdqa [rip + 0x24], xmm0
        // Four bytes of padding, never executed: the code ends at 0x1C and
        // MOVDQA raises #GP(0) on an operand that is not 16-byte aligned, so
        // the three 16-byte slots below start at 0x20 rather than at 0x1C.
        0x00, 0x00, 0x00, 0x00,
        // Data at offset 0x1020: XMM0 initial value (8 signed words)
        0x00, 0x10, 0x00, 0x20, 0x00, 0x40, 0xFF, 0x7F, // 0x1000, 0x2000, 0x4000, 0x7FFF
        0x00, 0x80, 0xFF, 0xFF, 0x00, 0xC0, 0x00, 0x60, // -32768, -1, -16384, 0x6000
        // Data at offset 0x1030: XMM1 multipliers
        0x00, 0x10, 0x00, 0x08, 0x00, 0x04, 0x02, 0x00, // 0x1000, 0x800, 0x400, 2
        0x02, 0x00, 0x00, 0x10, 0x04, 0x00, 0x00, 0x02, // 2, 0x1000, 4, 0x200
        // Space for result at offset 0x1040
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

    // Expected: high 16 bits of each multiplication
    assert_eq!(u16::from_le_bytes([result[0], result[1]]), 0x0100); // (0x1000 * 0x1000) >> 16
    assert_eq!(u16::from_le_bytes([result[2], result[3]]), 0x0100); // (0x2000 * 0x0800) >> 16
    assert_eq!(u16::from_le_bytes([result[4], result[5]]), 0x0100); // (0x4000 * 0x0400) >> 16
    assert_eq!(u16::from_le_bytes([result[6], result[7]]), 0); // (0x7FFF * 2) >> 16 = 0
    assert_eq!(u16::from_le_bytes([result[8], result[9]]), 0xFFFF); // (-32768 * 2) >> 16 = -1
    assert_eq!(u16::from_le_bytes([result[10], result[11]]), 0xFFFF); // (-1 * 0x1000) >> 16
    assert_eq!(u16::from_le_bytes([result[12], result[13]]), 0xFFFF); // (-16384 * 4) >> 16 = -1
    assert_eq!(u16::from_le_bytes([result[14], result[15]]), 0x00C0); // (0x6000 * 0x200) >> 16
}

#[test]
fn test_pmulhuw() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PMULHUW - Multiply packed unsigned words and store high result
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // Initialize XMM1 with multipliers
        0x66, 0x0F, 0x6F, 0x0D, 0x20, 0x00, 0x00, 0x00, // movdqa xmm1, [rip + 0x20]
        // PMULHUW xmm0, xmm1
        0x66, 0x0F, 0xE4, 0xC1, // pmulhuw xmm0, xmm1
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x24, 0x00, 0x00, 0x00, // movdqa [rip + 0x24], xmm0
        // Four bytes of padding, never executed: the code ends at 0x1C and
        // MOVDQA raises #GP(0) on an operand that is not 16-byte aligned, so
        // the three 16-byte slots below start at 0x20 rather than at 0x1C.
        0x00, 0x00, 0x00, 0x00,
        // Data at offset 0x1020: XMM0 initial value (8 unsigned words)
        0x00, 0x10, 0x00, 0x20, 0x00, 0x40, 0xFF, 0xFF, // 0x1000, 0x2000, 0x4000, 0xFFFF
        0x00, 0x80, 0xFF, 0xFF, 0x00, 0xC0, 0x00, 0x60, // 0x8000, 0xFFFF, 0xC000, 0x6000
        // Data at offset 0x1030: XMM1 multipliers
        0x00, 0x10, 0x00, 0x08, 0x00, 0x04, 0x02, 0x00, // 0x1000, 0x800, 0x400, 2
        0x02, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x02, // 2, 1, 4, 0x200
        // Space for result at offset 0x1040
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

    // Expected: high 16 bits of unsigned multiplication
    assert_eq!(u16::from_le_bytes([result[0], result[1]]), 0x0100); // (0x1000 * 0x1000) >> 16
    assert_eq!(u16::from_le_bytes([result[2], result[3]]), 0x0100); // (0x2000 * 0x0800) >> 16
    assert_eq!(u16::from_le_bytes([result[4], result[5]]), 0x0100); // (0x4000 * 0x0400) >> 16
    assert_eq!(u16::from_le_bytes([result[6], result[7]]), 1); // (0xFFFF * 2) >> 16 = 1
    assert_eq!(u16::from_le_bytes([result[8], result[9]]), 1); // (0x8000 * 2) >> 16 = 1
    assert_eq!(u16::from_le_bytes([result[10], result[11]]), 0); // (0xFFFF * 1) >> 16 = 0
    assert_eq!(u16::from_le_bytes([result[12], result[13]]), 3); // (0xC000 * 4) >> 16 = 3
    assert_eq!(u16::from_le_bytes([result[14], result[15]]), 0xC0); // (0x6000 * 0x200) >> 16
}

#[test]
fn test_pmuludq() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PMULUDQ - Multiply packed unsigned doubleword integers
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // Initialize XMM1 with multipliers
        0x66, 0x0F, 0x6F, 0x0D, 0x20, 0x00, 0x00, 0x00, // movdqa xmm1, [rip + 0x20]
        // PMULUDQ xmm0, xmm1
        0x66, 0x0F, 0xF4, 0xC1, // pmuludq xmm0, xmm1
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x24, 0x00, 0x00, 0x00, // movdqa [rip + 0x24], xmm0
        // Four bytes of padding, never executed: the code ends at 0x1C and
        // MOVDQA raises #GP(0) on an operand that is not 16-byte aligned, so
        // the three 16-byte slots below start at 0x20 rather than at 0x1C.
        0x00, 0x00, 0x00, 0x00,
        // Data at offset 0x1020: XMM0 initial value (low dwords of each qword)
        0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00,
        0x00, // 0x10000000 (low dword), ignored (high dword)
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00,
        0x00, // 0xFFFFFFFF (low dword), ignored (high dword)
        // Data at offset 0x1030: XMM1 multipliers (low dwords of each qword)
        0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x00, // 0x02000000 (low dword), ignored (high dword)
        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, // 0x00010000 (low dword), ignored (high dword)
        // Space for result at offset 0x1040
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

    // Expected: 64-bit products of low dwords
    assert_eq!(
        u64::from_le_bytes([
            result[0], result[1], result[2], result[3], result[4], result[5], result[6], result[7]
        ]),
        0x20000000000000
    ); // 0x10000000 * 0x02000000
    assert_eq!(
        u64::from_le_bytes([
            result[8], result[9], result[10], result[11], result[12], result[13], result[14],
            result[15]
        ]),
        0xFFFFFFFF0000
    ); // 0xFFFFFFFF * 0x00010000
}

#[test]
fn test_pmullw_memory_operand() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PMULLW with memory operand
    let code = vec![
        // Initialize XMM0 with test values (loads from 0x1008 + 0x18 = 0x1020)
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // PMULLW xmm0, [rip + 0x20] - multiply with memory operand (loads from 0x1010 + 0x20 = 0x1030)
        0x66, 0x0F, 0xD5, 0x05, 0x20, 0x00, 0x00, 0x00, // pmullw xmm0, [rip + 0x20]
        // Move result to memory for checking (stores to 0x1018 + 0x28 = 0x1040)
        0x66, 0x0F, 0x7F, 0x05, 0x28, 0x00, 0x00, 0x00, // movdqa [rip + 0x28], xmm0
        // Eight bytes of padding, never executed: the code ends at 0x18 and
        // MOVDQA raises #GP(0) on an operand that is not 16-byte aligned, so
        // the three 16-byte slots below start at 0x1020 rather than at 0x1018.
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Data at 0x1020: XMM0 initial value
        0x0A, 0x00, 0x14, 0x00, 0x1E, 0x00, 0x28, 0x00, // 10, 20, 30, 40
        0x32, 0x00, 0x3C, 0x00, 0x46, 0x00, 0x50, 0x00, // 50, 60, 70, 80
        // Data at 0x1030: Memory operand (multipliers)
        0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, // 2, 3, 4, 5
        0x06, 0x00, 0x07, 0x00, 0x08, 0x00, 0x09, 0x00, // 6, 7, 8, 9
        // Result space at 0x1040
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions (3 instructions * 8 bytes = 0x18)
    match engine.emu_start(0x1000, 0x1000 + 0x18, 0, 0) {
        Ok(_) => {}
        Err(e) => panic!("Execution failed: {:?}", e),
    }

    // Check result
    // The final movdqa stores to [rip + 0x28]
    // When executed at 0x1010, the next RIP is 0x1018
    // So it stores to 0x1018 + 0x20 = 0x1038
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1040, &mut result).unwrap();

    // Expected results
    assert_eq!(u16::from_le_bytes([result[0], result[1]]), 20); // 10 * 2 = 20
    assert_eq!(u16::from_le_bytes([result[2], result[3]]), 60); // 20 * 3 = 60
    assert_eq!(u16::from_le_bytes([result[4], result[5]]), 120); // 30 * 4 = 120
    assert_eq!(u16::from_le_bytes([result[6], result[7]]), 200); // 40 * 5 = 200
    assert_eq!(u16::from_le_bytes([result[8], result[9]]), 300); // 50 * 6 = 300
    assert_eq!(u16::from_le_bytes([result[10], result[11]]), 420); // 60 * 7 = 420
    assert_eq!(u16::from_le_bytes([result[12], result[13]]), 560); // 70 * 8 = 560
    assert_eq!(u16::from_le_bytes([result[14], result[15]]), 720); // 80 * 9 = 720
}

#[test]
fn rounded_word_mix_resumes_with_the_architectural_upper_half() {
    use Register::{RFLAGS, RIP, YMM0, YMM1, YMM2, YMM3};
    use remu64::{RunStop, hooks::NoHooks};

    // Put the same eight inputs in reverse order in the upper half. A
    // duplicated low-half result must not pass for a 256-bit calculation.
    fn halves(words: [i16; 8]) -> [u128; 2] {
        let pack = |v: [i16; 8]| {
            v.iter()
                .enumerate()
                .fold(0, |bits, (i, w)| bits | (u128::from(*w as u16) << (16 * i)))
        };
        let mut reversed = words;
        reversed.reverse();
        [pack(words), pack(reversed)]
    }

    let a = halves([i16::MIN, 32767, 16384, -16384, 1, -1, 24576, -24576]);
    let b = halves([i16::MIN, 32767, 1, 1, 16383, 16385, 24576, 24576]);
    let bias = halves([-1, 2, 32767, i16::MIN, 17, -1, 20000, -20000]);
    // PMULHRSW returns the low word of the rounded result: MIN * MIN
    // wraps, and +0.5 / -0.5 round to 1 / 0. PADDSW then saturates.
    let product = halves([i16::MIN, 32766, 1, 0, 0, -1, 18432, -18432]);
    let mixed = halves([i16::MIN, 32767, 32767, i16::MIN, 17, -2, 32767, i16::MIN]);
    let sentinel = 0x112233445566778899aabbccddeeff00;
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for (code, dst, mid_hi, end_hi) in [
            // Legacy xmm0 *= xmm1, then xmm0 += xmm3: preserve YMM0 high.
            (
                [0x66, 0x0f, 0x38, 0x0b, 0xc1, 0x66, 0x0f, 0xed, 0xc3],
                [a[0], sentinel],
                sentinel,
                sentinel,
            ),
            // VEX xmm0 = xmm2 * xmm1, then xmm0 += xmm3: zero YMM0 high.
            (
                [0xc4, 0xe2, 0x69, 0x0b, 0xc1, 0xc5, 0xf9, 0xed, 0xc3],
                [0, sentinel],
                0,
                0,
            ),
            // VEX.256 operates on both halves independently.
            (
                [0xc4, 0xe2, 0x6d, 0x0b, 0xc1, 0xc5, 0xfd, 0xed, 0xc3],
                [0, sentinel],
                product[1],
                mixed[1],
            ),
        ] {
            let mut e = Engine::new(mode);
            let base = 0x1000;
            let end = base + code.len() as u64;
            e.memory
                .map(base, 4096, Permission::READ | Permission::EXEC)
                .unwrap();
            e.memory.write_code(base, &code).unwrap();
            e.ymm_write(YMM0, dst);
            e.ymm_write(YMM1, b);
            e.ymm_write(YMM2, a);
            e.ymm_write(YMM3, bias);
            e.reg_write(RFLAGS, 0x8d7);
            let flags = e.reg_read(RFLAGS);
            e.cpu.mxcsr = 0x1fb5;

            let stop = e
                .emu_start_with_reason(base, end, 0, 1, &mut NoHooks)
                .unwrap();
            assert_eq!(stop, RunStop::InstructionLimit);
            let ip = e.reg_read(RIP);
            assert_eq!(ip, base + 5);
            assert_eq!(e.ymm_read(YMM0), [product[0], mid_hi]);
            assert_eq!((e.reg_read(RFLAGS), e.cpu.mxcsr), (flags, 0x1fb5));

            let stop = e
                .emu_start_with_reason(ip, end, 0, 2, &mut NoHooks)
                .unwrap();
            assert_eq!((stop, e.reg_read(RIP)), (RunStop::Until, end));
            assert_eq!(e.ymm_read(YMM0), [mixed[0], end_hi]);
            assert_eq!((e.reg_read(RFLAGS), e.cpu.mxcsr), (flags, 0x1fb5));
            assert_eq!(
                (e.ymm_read(YMM1), e.ymm_read(YMM2), e.ymm_read(YMM3)),
                (b, a, bias)
            );
        }
    }
}
