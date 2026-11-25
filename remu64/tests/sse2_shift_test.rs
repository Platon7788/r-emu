use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

#[test]
fn test_psllw() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PSLLW - Packed shift left logical words
    let code = vec![
        // Initialize XMM0 with test values (at 0x1000, next RIP is 0x1008, +0x18 = 0x1020)
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // PSLLW xmm0, 4
        0x66, 0x0F, 0x71, 0xF0, 0x04, // psllw xmm0, 4
        // Move result to memory for checking (at 0x100D, next RIP is 0x1015, +0x1B = 0x1030)
        0x66, 0x0F, 0x7F, 0x05, 0x1B, 0x00, 0x00, 0x00, // movdqa [rip + 0x1B], xmm0
        // Padding to the next 16-byte boundary: MOVDQA #GP(0)s on an operand
        // that is not 16-byte aligned, and the byte just past this code is
        // not one. Eleven bytes, never executed - the code ends at 0x15.
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, // Data at offset 0x1020: XMM0 initial value (8 words)
        0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66, 0x77, 0x77, 0x88,
        0x88, // Space for result at offset 0x1030
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    assert!(engine.emu_start(0x1000, 0x1000 + 0x15, 0, 0).is_ok());

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1030, &mut result).unwrap();

    // Expected: each word shifted left by 4
    assert_eq!(u16::from_le_bytes([result[0], result[1]]), 0x1110); // 0x1111 << 4
    assert_eq!(u16::from_le_bytes([result[2], result[3]]), 0x2220); // 0x2222 << 4
    assert_eq!(u16::from_le_bytes([result[4], result[5]]), 0x3330); // 0x3333 << 4
    assert_eq!(u16::from_le_bytes([result[6], result[7]]), 0x4440); // 0x4444 << 4
    assert_eq!(u16::from_le_bytes([result[8], result[9]]), 0x5550); // 0x5555 << 4
    assert_eq!(u16::from_le_bytes([result[10], result[11]]), 0x6660); // 0x6666 << 4
    assert_eq!(u16::from_le_bytes([result[12], result[13]]), 0x7770); // 0x7777 << 4
    assert_eq!(u16::from_le_bytes([result[14], result[15]]), 0x8880); // 0x8888 << 4
}

#[test]
fn test_pslld() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PSLLD - Packed shift left logical doublewords
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // PSLLD xmm0, 8
        0x66, 0x0F, 0x72, 0xF0, 0x08, // pslld xmm0, 8
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x1B, 0x00, 0x00, 0x00, // movdqa [rip + 0x1B], xmm0
        // Padding to the next 16-byte boundary: MOVDQA #GP(0)s on an operand
        // that is not 16-byte aligned, and the byte just past this code is
        // not one. Eleven bytes, never executed - the code ends at 0x15.
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, // Data at offset 0x1020: XMM0 initial value (4 dwords)
        0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x33, 0x33, 0x33, 0x33, 0x44, 0x44, 0x44,
        0x44, // Space for result at offset 0x1030
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    assert!(engine.emu_start(0x1000, 0x1000 + 0x15, 0, 0).is_ok());

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1030, &mut result).unwrap();

    // Expected: each dword shifted left by 8
    assert_eq!(
        u32::from_le_bytes([result[0], result[1], result[2], result[3]]),
        0x11111100
    );
    assert_eq!(
        u32::from_le_bytes([result[4], result[5], result[6], result[7]]),
        0x22222200
    );
    assert_eq!(
        u32::from_le_bytes([result[8], result[9], result[10], result[11]]),
        0x33333300
    );
    assert_eq!(
        u32::from_le_bytes([result[12], result[13], result[14], result[15]]),
        0x44444400
    );
}

#[test]
fn test_psllq() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PSLLQ - Packed shift left logical quadwords
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // PSLLQ xmm0, 16
        0x66, 0x0F, 0x73, 0xF0, 0x10, // psllq xmm0, 16
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x1B, 0x00, 0x00, 0x00, // movdqa [rip + 0x1B], xmm0
        // Padding to the next 16-byte boundary: MOVDQA #GP(0)s on an operand
        // that is not 16-byte aligned, and the byte just past this code is
        // not one. Eleven bytes, never executed - the code ends at 0x15.
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, // Data at offset 0x1020: XMM0 initial value (2 qwords)
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
        0x22, // Space for result at offset 0x1030
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    assert!(engine.emu_start(0x1000, 0x1000 + 0x15, 0, 0).is_ok());

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1030, &mut result).unwrap();

    // Expected: each qword shifted left by 16
    assert_eq!(
        u64::from_le_bytes([
            result[0], result[1], result[2], result[3], result[4], result[5], result[6], result[7]
        ]),
        0x1111111111110000
    );
    assert_eq!(
        u64::from_le_bytes([
            result[8], result[9], result[10], result[11], result[12], result[13], result[14],
            result[15]
        ]),
        0x2222222222220000
    );
}

#[test]
fn test_psrlw() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PSRLW - Packed shift right logical words
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // PSRLW xmm0, 4
        0x66, 0x0F, 0x71, 0xD0, 0x04, // psrlw xmm0, 4
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x1B, 0x00, 0x00, 0x00, // movdqa [rip + 0x1B], xmm0
        // Padding to the next 16-byte boundary: MOVDQA #GP(0)s on an operand
        // that is not 16-byte aligned, and the byte just past this code is
        // not one. Eleven bytes, never executed - the code ends at 0x15.
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, // Data at offset 0x1020: XMM0 initial value (8 words)
        0x10, 0x11, 0x20, 0x22, 0x40, 0x44, 0x80, 0x88, 0x10, 0xF0, 0x20, 0xE0, 0x40, 0xC0, 0x80,
        0x80, // Space for result at offset 0x1030
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    assert!(engine.emu_start(0x1000, 0x1000 + 0x15, 0, 0).is_ok());

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1030, &mut result).unwrap();

    // Expected: each word shifted right by 4
    assert_eq!(u16::from_le_bytes([result[0], result[1]]), 0x0111); // 0x1110 >> 4
    assert_eq!(u16::from_le_bytes([result[2], result[3]]), 0x0222); // 0x2220 >> 4
    assert_eq!(u16::from_le_bytes([result[4], result[5]]), 0x0444); // 0x4440 >> 4
    assert_eq!(u16::from_le_bytes([result[6], result[7]]), 0x0888); // 0x8880 >> 4
    assert_eq!(u16::from_le_bytes([result[8], result[9]]), 0x0F01); // 0xF010 >> 4
    assert_eq!(u16::from_le_bytes([result[10], result[11]]), 0x0E02); // 0xE020 >> 4
    assert_eq!(u16::from_le_bytes([result[12], result[13]]), 0x0C04); // 0xC040 >> 4
    assert_eq!(u16::from_le_bytes([result[14], result[15]]), 0x0808); // 0x8080 >> 4
}

#[test]
fn test_psrld() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PSRLD - Packed shift right logical doublewords
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // PSRLD xmm0, 8
        0x66, 0x0F, 0x72, 0xD0, 0x08, // psrld xmm0, 8
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x1B, 0x00, 0x00, 0x00, // movdqa [rip + 0x1B], xmm0
        // Padding to the next 16-byte boundary: MOVDQA #GP(0)s on an operand
        // that is not 16-byte aligned, and the byte just past this code is
        // not one. Eleven bytes, never executed - the code ends at 0x15.
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, // Data at offset 0x1020: XMM0 initial value (4 dwords)
        0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x44, 0x44, 0x44, 0x44, 0x88, 0x88, 0x88,
        0x88, // Space for result at offset 0x1030
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    assert!(engine.emu_start(0x1000, 0x1000 + 0x15, 0, 0).is_ok());

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1030, &mut result).unwrap();

    // Expected: each dword shifted right by 8
    assert_eq!(
        u32::from_le_bytes([result[0], result[1], result[2], result[3]]),
        0x00111111
    );
    assert_eq!(
        u32::from_le_bytes([result[4], result[5], result[6], result[7]]),
        0x00222222
    );
    assert_eq!(
        u32::from_le_bytes([result[8], result[9], result[10], result[11]]),
        0x00444444
    );
    assert_eq!(
        u32::from_le_bytes([result[12], result[13], result[14], result[15]]),
        0x00888888
    );
}

#[test]
fn test_psrlq() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PSRLQ - Packed shift right logical quadwords
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // PSRLQ xmm0, 16
        0x66, 0x0F, 0x73, 0xD0, 0x10, // psrlq xmm0, 16
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x1B, 0x00, 0x00, 0x00, // movdqa [rip + 0x1B], xmm0
        // Padding to the next 16-byte boundary: MOVDQA #GP(0)s on an operand
        // that is not 16-byte aligned, and the byte just past this code is
        // not one. Eleven bytes, never executed - the code ends at 0x15.
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, // Data at offset 0x1020: XMM0 initial value (2 qwords)
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88,
        0x88, // Space for result at offset 0x1030
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    assert!(engine.emu_start(0x1000, 0x1000 + 0x15, 0, 0).is_ok());

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1030, &mut result).unwrap();

    // Expected: each qword shifted right by 16
    assert_eq!(
        u64::from_le_bytes([
            result[0], result[1], result[2], result[3], result[4], result[5], result[6], result[7]
        ]),
        0x0000111111111111
    );
    assert_eq!(
        u64::from_le_bytes([
            result[8], result[9], result[10], result[11], result[12], result[13], result[14],
            result[15]
        ]),
        0x0000888888888888
    );
}

#[test]
fn test_psraw() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PSRAW - Packed shift right arithmetic words
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // PSRAW xmm0, 4
        0x66, 0x0F, 0x71, 0xE0, 0x04, // psraw xmm0, 4
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x1B, 0x00, 0x00, 0x00, // movdqa [rip + 0x1B], xmm0
        // Padding to the next 16-byte boundary: MOVDQA #GP(0)s on an operand
        // that is not 16-byte aligned, and the byte just past this code is
        // not one. Eleven bytes, never executed - the code ends at 0x15.
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        // Data at offset 0x1020: XMM0 initial value (8 words, some negative)
        0x10, 0x11, 0x20, 0x22, 0x40, 0x44, 0x00, 0x80, // Last is -32768
        0x10, 0xF0, 0x20, 0xE0, 0x40, 0xC0, 0xFF, 0xFF, // Last two are negative
        // Space for result at offset 0x1030
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    assert!(engine.emu_start(0x1000, 0x1000 + 0x15, 0, 0).is_ok());

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1030, &mut result).unwrap();

    // Expected: each word arithmetic shifted right by 4
    assert_eq!(u16::from_le_bytes([result[0], result[1]]), 0x0111); // 0x1110 >> 4
    assert_eq!(u16::from_le_bytes([result[2], result[3]]), 0x0222); // 0x2220 >> 4
    assert_eq!(u16::from_le_bytes([result[4], result[5]]), 0x0444); // 0x4440 >> 4
    assert_eq!(u16::from_le_bytes([result[6], result[7]]), 0xF800); // 0x8000 >> 4 (sign extended)
    assert_eq!(u16::from_le_bytes([result[8], result[9]]), 0xFF01); // 0xF010 >> 4 (sign extended)
    assert_eq!(u16::from_le_bytes([result[10], result[11]]), 0xFE02); // 0xE020 >> 4 (sign extended)
    assert_eq!(u16::from_le_bytes([result[12], result[13]]), 0xFC04); // 0xC040 >> 4 (sign extended)
    assert_eq!(u16::from_le_bytes([result[14], result[15]]), 0xFFFF); // 0xFFFF >> 4 (all 1s)
}

#[test]
fn test_psrad() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test PSRAD - Packed shift right arithmetic doublewords
    let code = vec![
        // Initialize XMM0 with test values
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // PSRAD xmm0, 8
        0x66, 0x0F, 0x72, 0xE0, 0x08, // psrad xmm0, 8
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x1B, 0x00, 0x00, 0x00, // movdqa [rip + 0x1B], xmm0
        // Padding to the next 16-byte boundary: MOVDQA #GP(0)s on an operand
        // that is not 16-byte aligned, and the byte just past this code is
        // not one. Eleven bytes, never executed - the code ends at 0x15.
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        // Data at offset 0x1020: XMM0 initial value (4 dwords, some negative)
        0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x00, 0x00, 0x00, 0x80, // -2147483648
        0xFF, 0xFF, 0xFF, 0xFF, // -1
        // Space for result at offset 0x1030
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    assert!(engine.emu_start(0x1000, 0x1000 + 0x15, 0, 0).is_ok());

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1030, &mut result).unwrap();

    // Expected: each dword arithmetic shifted right by 8
    assert_eq!(
        u32::from_le_bytes([result[0], result[1], result[2], result[3]]),
        0x00111111
    );
    assert_eq!(
        u32::from_le_bytes([result[4], result[5], result[6], result[7]]),
        0x00222222
    );
    assert_eq!(
        u32::from_le_bytes([result[8], result[9], result[10], result[11]]),
        0xFF800000
    ); // Sign extended
    assert_eq!(
        u32::from_le_bytes([result[12], result[13], result[14], result[15]]),
        0xFFFFFFFF
    ); // All 1s
}

#[test]
fn test_shift_overflow() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test shift overflow - shift by amount >= element size
    let code = vec![
        // Initialize XMM0 with all 1s
        0x66, 0x0F, 0x6F, 0x05, 0x18, 0x00, 0x00, 0x00, // movdqa xmm0, [rip + 0x18]
        // PSLLW xmm0, 16 (shift by 16, all bits should be shifted out)
        0x66, 0x0F, 0x71, 0xF0, 0x10, // psllw xmm0, 16
        // Move result to memory for checking
        0x66, 0x0F, 0x7F, 0x05, 0x1B, 0x00, 0x00, 0x00, // movdqa [rip + 0x1B], xmm0
        // Padding to the next 16-byte boundary: MOVDQA #GP(0)s on an operand
        // that is not 16-byte aligned, and the byte just past this code is
        // not one. Eleven bytes, never executed - the code ends at 0x15.
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, // Data at offset 0x1020: XMM0 initial value (all 1s)
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, // Space for result at offset 0x1030
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    engine.memory.write(0x1000, &code).unwrap();
    engine.reg_write(Register::RIP, 0x1000);

    // Execute instructions
    assert!(engine.emu_start(0x1000, 0x1000 + 0x15, 0, 0).is_ok());

    // Check result
    let mut result = vec![0u8; 16];
    engine.memory.read(0x1030, &mut result).unwrap();

    // Expected: all zeros (all bits shifted out)
    for item in result.iter().take(16) {
        assert_eq!(*item, 0);
    }
}

// ---------------------------------------------------------------------------
// Out-of-range counts, taken from a register or from memory rather than from an
// immediate.
//
// The tests above all use the imm8 forms, and the imm8 forms were right. The
// register and memory forms truncated the count to its low byte before deciding
// whether it was in range, so a count of 261 shifted by 5 and a count of 2^32
// shifted by 0 — leaving the destination untouched — where the architecture
// clears it. Both are silent: they produce a plausible vector and carry on.
//
// Intel SDM Vol. 2B, PSLLW/PSLLD/PSLLQ and PSRLW/PSRLD/PSRLQ:
//
//     COUNT <- COUNT_SOURCE[63:0];
//     IF (COUNT > 15) THEN DEST[127:0] <- 0 ...
//
// and PSRAW/PSRAD, which saturate the count instead of the result:
//
//     COUNT <- COUNT_SOURCE[63:0];
//     IF (COUNT > 15) THEN COUNT <- 16; FI;
//     DEST[15:0] <- SignExtend(DEST[15:0] >> COUNT);
//
// so an out-of-range arithmetic shift fills each lane with that lane's sign
// rather than with zero. The two rules differing is what makes PSRA* worth
// asserting separately rather than lumping it in with "the result is zero".
// ---------------------------------------------------------------------------

/// Words 0x8001 (negative) and 0x7FFE (positive) alternating, so that a
/// sign-filled result is distinguishable both from zero and from the input.
const SHIFT_PATTERN: u128 = 0x80017FFE_80017FFE_80017FFE_80017FFE;

fn run_shift(code: &[u8], dst: u128, count: u128) -> u128 {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(0x1000, code).unwrap();
    engine.xmm_write(Register::XMM0, dst);
    engine.xmm_write(Register::XMM1, count);
    engine.reg_write(Register::RIP, 0x1000);
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();
    engine.xmm_read(Register::XMM0)
}

#[test]
fn test_packed_shift_register_count_out_of_range() {
    // 261 = 0x105. Out of range for every lane width here, and its low byte is
    // 5, so an implementation that truncates the count shifts by 5 rather than
    // doing nothing — a wrong answer that is not obviously wrong.
    let count = 261u128;

    // 66 0F F1 /r PSLLW, F2 PSLLD, F3 PSLLQ, D1 PSRLW, D2 PSRLD, D3 PSRLQ,
    // E1 PSRAW, E2 PSRAD; ModRM C1 = xmm0, xmm1.
    let zeroing: [(&str, [u8; 4]); 6] = [
        ("psllw", [0x66, 0x0F, 0xF1, 0xC1]),
        ("pslld", [0x66, 0x0F, 0xF2, 0xC1]),
        ("psllq", [0x66, 0x0F, 0xF3, 0xC1]),
        ("psrlw", [0x66, 0x0F, 0xD1, 0xC1]),
        ("psrld", [0x66, 0x0F, 0xD2, 0xC1]),
        ("psrlq", [0x66, 0x0F, 0xD3, 0xC1]),
    ];
    for (name, code) in zeroing {
        assert_eq!(
            run_shift(&code, SHIFT_PATTERN, count),
            0,
            "{name} by {count} must clear the destination, not shift by {}",
            count & 0xFF
        );
    }

    // PSRAW: each word becomes its own sign. Words alternate 0x7FFE (positive,
    // so 0x0000) and 0x8001 (negative, so 0xFFFF), low word first.
    assert_eq!(
        run_shift(&[0x66, 0x0F, 0xE1, 0xC1], SHIFT_PATTERN, count),
        0xFFFF0000_FFFF0000_FFFF0000_FFFF0000,
        "psraw by {count} must fill each word with that word's sign"
    );

    // PSRAD: every doubleword is 0x80017FFE, which is negative, so all ones.
    assert_eq!(
        run_shift(&[0x66, 0x0F, 0xE2, 0xC1], SHIFT_PATTERN, count),
        u128::MAX,
        "psrad by {count} must fill each doubleword with that doubleword's sign"
    );
}

#[test]
fn test_packed_shift_count_is_the_whole_low_quadword() {
    // A count whose low 16 bits are zero but which is enormous. Truncating to
    // 16 bits — or to 8 — turns this into a shift by zero, which returns the
    // destination unchanged; the architecture clears it.
    assert_eq!(
        run_shift(&[0x66, 0x0F, 0xF1, 0xC1], SHIFT_PATTERN, 1u128 << 32),
        0,
        "a count of 2^32 is out of range, not a shift by zero"
    );

    // The count is COUNT_SOURCE[63:0]: the upper quadword takes no part, so
    // this is a shift by 4 however large the rest of the register is.
    let count = ((u64::MAX as u128) << 64) | 4;
    assert_eq!(
        run_shift(&[0x66, 0x0F, 0xF1, 0xC1], SHIFT_PATTERN, count),
        0x0010FFE0_0010FFE0_0010FFE0_0010FFE0,
        "only the low quadword of the count operand is the count"
    );
}

#[test]
fn test_packed_shift_memory_count_out_of_range() {
    // The memory form reads the count the same way and got it wrong the same
    // way. PSLLW xmm0, [rax], with the count sitting at 0x2000.
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.memory.map(0x2000, 0x1000, Permission::ALL).unwrap();

    let code = [0x66, 0x0F, 0xF1, 0x00]; // psllw xmm0, xmmword ptr [rax]
    engine.memory.write(0x1000, &code).unwrap();
    engine.memory.write(0x2000, &261u128.to_le_bytes()).unwrap();
    engine.xmm_write(Register::XMM0, SHIFT_PATTERN);
    engine.reg_write(Register::RAX, 0x2000);
    engine.reg_write(Register::RIP, 0x1000);
    engine.emu_start(0x1000, 0x1000 + 4, 0, 0).unwrap();

    assert_eq!(
        engine.xmm_read(Register::XMM0),
        0,
        "psllw by a memory count of 261 must clear the destination"
    );
}

#[path = "common/packed_logical_shift.rs"]
mod packed_logical_shift;
