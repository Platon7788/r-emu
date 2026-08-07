use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

#[test]
fn test_cmpps_equal() {
    let mut emu = Engine::new(EngineMode::Mode64);

    // Map memory for code
    emu.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Initialize XMM registers with test values
    // XMM0 = [1.0, 2.0, 3.0, 4.0]
    // XMM1 = [1.0, 5.0, 3.0, 6.0]
    let xmm0_val: u128 = (1.0_f32.to_bits() as u128)
        | ((2.0_f32.to_bits() as u128) << 32)
        | ((3.0_f32.to_bits() as u128) << 64)
        | ((4.0_f32.to_bits() as u128) << 96);

    let xmm1_val: u128 = (1.0_f32.to_bits() as u128)
        | ((5.0_f32.to_bits() as u128) << 32)
        | ((3.0_f32.to_bits() as u128) << 64)
        | ((6.0_f32.to_bits() as u128) << 96);

    emu.xmm_write(Register::XMM0, xmm0_val);
    emu.xmm_write(Register::XMM1, xmm1_val);

    // CMPPS XMM0, XMM1, 0 (equal comparison)
    // 0F C2 C1 00
    let code = vec![0x0F, 0xC2, 0xC1, 0x00];

    emu.memory.write(0x1000, &code).unwrap();
    emu.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result - should be [0xFFFFFFFF, 0, 0xFFFFFFFF, 0]
    let result = emu.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFF, 0xFFFFFFFF); // First element equal
    assert_eq!((result >> 32) & 0xFFFFFFFF, 0); // Second element not equal
    assert_eq!((result >> 64) & 0xFFFFFFFF, 0xFFFFFFFF); // Third element equal
    assert_eq!((result >> 96) & 0xFFFFFFFF, 0); // Fourth element not equal
}

#[test]
fn test_cmpps_less_than() {
    let mut emu = Engine::new(EngineMode::Mode64);

    emu.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM0 = [1.0, 6.0, 2.0, 4.0]
    // XMM1 = [2.0, 5.0, 3.0, 3.0]
    let xmm0_val: u128 = (1.0_f32.to_bits() as u128)
        | ((6.0_f32.to_bits() as u128) << 32)
        | ((2.0_f32.to_bits() as u128) << 64)
        | ((4.0_f32.to_bits() as u128) << 96);

    let xmm1_val: u128 = (2.0_f32.to_bits() as u128)
        | ((5.0_f32.to_bits() as u128) << 32)
        | ((3.0_f32.to_bits() as u128) << 64)
        | ((3.0_f32.to_bits() as u128) << 96);

    emu.xmm_write(Register::XMM0, xmm0_val);
    emu.xmm_write(Register::XMM1, xmm1_val);

    // CMPPS XMM0, XMM1, 1 (less than comparison)
    let code = vec![0x0F, 0xC2, 0xC1, 0x01];

    emu.memory.write(0x1000, &code).unwrap();
    emu.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result - should be [0xFFFFFFFF, 0, 0xFFFFFFFF, 0]
    let result = emu.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFF, 0xFFFFFFFF); // 1.0 < 2.0
    assert_eq!((result >> 32) & 0xFFFFFFFF, 0); // 6.0 not < 5.0
    assert_eq!((result >> 64) & 0xFFFFFFFF, 0xFFFFFFFF); // 2.0 < 3.0
    assert_eq!((result >> 96) & 0xFFFFFFFF, 0); // 4.0 not < 3.0
}

#[test]
fn test_cmpss_equal() {
    let mut emu = Engine::new(EngineMode::Mode64);

    emu.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM0 = [3.0, keep, keep, keep]
    // XMM1 = [3.0, x, x, x]
    let xmm0_val: u128 = (3.0_f32.to_bits() as u128)
        | ((99.0_f32.to_bits() as u128) << 32)
        | ((88.0_f32.to_bits() as u128) << 64)
        | ((77.0_f32.to_bits() as u128) << 96);

    let xmm1_val: u128 = 3.0_f32.to_bits() as u128;

    emu.xmm_write(Register::XMM0, xmm0_val);
    emu.xmm_write(Register::XMM1, xmm1_val);

    // CMPSS XMM0, XMM1, 0 (equal comparison)
    // F3 0F C2 C1 00
    let code = vec![0xF3, 0x0F, 0xC2, 0xC1, 0x00];

    emu.memory.write(0x1000, &code).unwrap();
    emu.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result - only lowest 32 bits should be affected
    let result = emu.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFF, 0xFFFFFFFF); // Equal, so all 1s
    // Upper bits should remain unchanged
    assert_eq!((result >> 32) & 0xFFFFFFFF, 99.0_f32.to_bits() as u128);
    assert_eq!((result >> 64) & 0xFFFFFFFF, 88.0_f32.to_bits() as u128);
    assert_eq!((result >> 96) & 0xFFFFFFFF, 77.0_f32.to_bits() as u128);
}

#[test]
fn test_comiss_equal() {
    let mut emu = Engine::new(EngineMode::Mode64);

    emu.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM0 = [5.0, ...]
    // XMM1 = [5.0, ...]
    let xmm0_val: u128 = 5.0_f32.to_bits() as u128;
    let xmm1_val: u128 = 5.0_f32.to_bits() as u128;

    emu.xmm_write(Register::XMM0, xmm0_val);
    emu.xmm_write(Register::XMM1, xmm1_val);

    // COMISS XMM0, XMM1
    // 0F 2F C1
    let code = vec![0x0F, 0x2F, 0xC1];

    emu.memory.write(0x1000, &code).unwrap();
    emu.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check EFLAGS for equal result
    let flags = emu.flags_read();
    assert!(flags.contains(remu64::Flags::ZF)); // Zero flag set for equal
    assert!(!flags.contains(remu64::Flags::CF)); // Carry flag clear
    assert!(!flags.contains(remu64::Flags::PF)); // Parity flag clear
}

#[test]
fn test_comiss_less_than() {
    let mut emu = Engine::new(EngineMode::Mode64);

    emu.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM0 = [3.0, ...]
    // XMM1 = [7.0, ...]
    let xmm0_val: u128 = 3.0_f32.to_bits() as u128;
    let xmm1_val: u128 = 7.0_f32.to_bits() as u128;

    emu.xmm_write(Register::XMM0, xmm0_val);
    emu.xmm_write(Register::XMM1, xmm1_val);

    // COMISS XMM0, XMM1
    let code = vec![0x0F, 0x2F, 0xC1];

    emu.memory.write(0x1000, &code).unwrap();
    emu.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check EFLAGS for less than result
    let flags = emu.flags_read();
    assert!(!flags.contains(remu64::Flags::ZF)); // Zero flag clear
    assert!(flags.contains(remu64::Flags::CF)); // Carry flag set for less than
    assert!(!flags.contains(remu64::Flags::PF)); // Parity flag clear
}

#[test]
fn test_comiss_greater_than() {
    let mut emu = Engine::new(EngineMode::Mode64);

    emu.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM0 = [9.0, ...]
    // XMM1 = [2.0, ...]
    let xmm0_val: u128 = 9.0_f32.to_bits() as u128;
    let xmm1_val: u128 = 2.0_f32.to_bits() as u128;

    emu.xmm_write(Register::XMM0, xmm0_val);
    emu.xmm_write(Register::XMM1, xmm1_val);

    // COMISS XMM0, XMM1
    let code = vec![0x0F, 0x2F, 0xC1];

    emu.memory.write(0x1000, &code).unwrap();
    emu.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check EFLAGS for greater than result
    let flags = emu.flags_read();
    assert!(!flags.contains(remu64::Flags::ZF)); // Zero flag clear
    assert!(!flags.contains(remu64::Flags::CF)); // Carry flag clear for greater than
    assert!(!flags.contains(remu64::Flags::PF)); // Parity flag clear
}

#[test]
fn test_ucomiss_nan() {
    let mut emu = Engine::new(EngineMode::Mode64);

    emu.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM0 = [NaN, ...]
    // XMM1 = [5.0, ...]
    let xmm0_val: u128 = f32::NAN.to_bits() as u128;
    let xmm1_val: u128 = 5.0_f32.to_bits() as u128;

    emu.xmm_write(Register::XMM0, xmm0_val);
    emu.xmm_write(Register::XMM1, xmm1_val);

    // UCOMISS XMM0, XMM1
    // 0F 2E C1
    let code = vec![0x0F, 0x2E, 0xC1];

    emu.memory.write(0x1000, &code).unwrap();
    emu.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check EFLAGS for unordered result (NaN)
    let flags = emu.flags_read();
    assert!(flags.contains(remu64::Flags::ZF)); // Zero flag set for unordered
    assert!(flags.contains(remu64::Flags::CF)); // Carry flag set for unordered
    assert!(flags.contains(remu64::Flags::PF)); // Parity flag set for unordered
}

#[test]
fn test_cmpps_unordered() {
    let mut emu = Engine::new(EngineMode::Mode64);

    emu.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // XMM0 = [NaN, 2.0, NaN, 4.0]
    // XMM1 = [1.0, NaN, 3.0, 4.0]
    let xmm0_val: u128 = (f32::NAN.to_bits() as u128)
        | ((2.0_f32.to_bits() as u128) << 32)
        | ((f32::NAN.to_bits() as u128) << 64)
        | ((4.0_f32.to_bits() as u128) << 96);

    let xmm1_val: u128 = (1.0_f32.to_bits() as u128)
        | ((f32::NAN.to_bits() as u128) << 32)
        | ((3.0_f32.to_bits() as u128) << 64)
        | ((4.0_f32.to_bits() as u128) << 96);

    emu.xmm_write(Register::XMM0, xmm0_val);
    emu.xmm_write(Register::XMM1, xmm1_val);

    // CMPPS XMM0, XMM1, 3 (unordered comparison)
    let code = vec![0x0F, 0xC2, 0xC1, 0x03];

    emu.memory.write(0x1000, &code).unwrap();
    emu.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Check result - NaN comparisons should return true for unordered
    let result = emu.xmm_read(Register::XMM0);
    assert_eq!(result & 0xFFFFFFFF, 0xFFFFFFFF); // NaN vs anything is unordered
    assert_eq!((result >> 32) & 0xFFFFFFFF, 0xFFFFFFFF); // anything vs NaN is unordered
    assert_eq!((result >> 64) & 0xFFFFFFFF, 0xFFFFFFFF); // NaN vs anything is unordered
    assert_eq!((result >> 96) & 0xFFFFFFFF, 0); // 4.0 vs 4.0 is ordered
}

/// COMISS and UCOMISS *clear* OF, SF and AF; they do not leave them alone.
///
/// Intel SDM Vol. 2, COMISS: "OF, SF, AF are cleared to 0". Preserving them
/// instead is invisible to any test that only looks at ZF/PF/CF — every
/// existing case above does — and it survives into the next conditional jump,
/// so a `comiss; js` reads the sign of whatever integer arithmetic ran before
/// the compare. Found by the differential oracle, which compares all six.
#[test]
fn comiss_clears_the_flags_it_does_not_compute() {
    for (name, opcode) in [("comiss", 0x2Fu8), ("ucomiss", 0x2Eu8)] {
        for (lhs, rhs) in [(5.0f32, 5.0f32), (3.0, 7.0), (7.0, 3.0), (f32::NAN, 1.0)] {
            let mut emu = Engine::new(EngineMode::Mode64);
            emu.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
            emu.xmm_write(Register::XMM0, lhs.to_bits() as u128);
            emu.xmm_write(Register::XMM1, rhs.to_bits() as u128);

            // Every flag the instruction is defined to clear starts out set, so
            // "cleared" and "never touched" are distinguishable.
            emu.reg_write(
                Register::RFLAGS,
                (remu64::Flags::OF | remu64::Flags::SF | remu64::Flags::AF).bits(),
            );

            let code = vec![0x0F, opcode, 0xC1];
            emu.memory.write(0x1000, &code).unwrap();
            emu.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
                .unwrap();

            let flags = emu.flags_read();
            for (bit, bit_name) in [
                (remu64::Flags::OF, "OF"),
                (remu64::Flags::SF, "SF"),
                (remu64::Flags::AF, "AF"),
            ] {
                assert!(
                    !flags.contains(bit),
                    "{name} {lhs} vs {rhs} left {bit_name} set"
                );
            }
        }
    }
}

/// `CMPSD xmm1, xmm2/m64, imm8` is the SSE2 scalar-double compare, not the
/// string compare that shares its mnemonic.
///
/// iced reports both under `Mnemonic::Cmpsd`, and a dispatch keyed on the
/// mnemonic alone runs the wrong one: the string form walks RSI and RDI, so the
/// SSE instruction read memory it was never given, wrote the arithmetic flags,
/// advanced two registers it does not name, and left the destination alone.
/// `MOVSD` has the same collision and was already discriminated; this one was
/// missed. Found by the differential oracle, where it showed up as remu64
/// refusing to execute at all — the walked pointers landed outside the mapped
/// page.
#[test]
fn cmpsd_is_the_scalar_double_compare_not_the_string_one() {
    // Deliberately unmapped: if the string form runs, this is what it reads.
    const NOWHERE: u64 = 0xDEAD_0000;

    for (lhs, rhs, imm, expect) in [
        (1.0f64, 1.0f64, 0u8, true),  // EQ
        (1.0, 2.0, 0, false),         // EQ
        (1.0, 2.0, 1, true),          // LT
        (2.0, 1.0, 1, false),         // LT
        (f64::NAN, 1.0, 3, true),     // UNORD
        (1.0, 1.0, 3, false),         // UNORD
        (f64::NAN, 1.0, 4, true),     // NEQ is true on unordered
        (f64::NAN, 1.0, 7, false),    // ORD
    ] {
        let mut emu = Engine::new(EngineMode::Mode64);
        emu.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

        // A distinctive upper half, which a scalar operation must preserve.
        let upper = 0xA5A5_5A5A_A5A5_5A5Au128 << 64;
        emu.xmm_write(Register::XMM0, upper | lhs.to_bits() as u128);
        emu.xmm_write(Register::XMM1, upper | rhs.to_bits() as u128);
        emu.reg_write(Register::RSI, NOWHERE);
        emu.reg_write(Register::RDI, NOWHERE);

        // F2 0F C2 C1 imm8
        let code = vec![0xF2, 0x0F, 0xC2, 0xC1, imm];
        emu.memory.write(0x1000, &code).unwrap();
        emu.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
            .unwrap();

        let result = emu.xmm_read(Register::XMM0);
        assert_eq!(
            result as u64,
            if expect { u64::MAX } else { 0 },
            "cmpsd {lhs} vs {rhs} predicate {imm}"
        );
        assert_eq!(result >> 64, upper >> 64, "cmpsd disturbed the upper half");
        assert_eq!(emu.reg_read(Register::RSI), NOWHERE, "cmpsd walked RSI");
        assert_eq!(emu.reg_read(Register::RDI), NOWHERE, "cmpsd walked RDI");
    }
}
