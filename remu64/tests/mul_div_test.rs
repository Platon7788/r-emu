use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

#[test]
fn test_mul_instruction() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test basic multiplication
    engine.reg_write(Register::RAX, 0x10);
    engine.reg_write(Register::RBX, 0x20);
    engine.reg_write(Register::RDX, 0);

    // MUL RBX (48 F7 E3)
    let code = vec![0x48, 0xF7, 0xE3];
    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Result should be 0x10 * 0x20 = 0x200
    assert_eq!(engine.reg_read(Register::RAX), 0x200);
    assert_eq!(engine.reg_read(Register::RDX), 0); // No overflow

    // Test multiplication with overflow
    engine.reg_write(Register::RAX, 0xFFFFFFFFFFFFFFFF);
    engine.reg_write(Register::RBX, 0x02);
    engine.reg_write(Register::RIP, 0x1000);
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Result should overflow into RDX
    assert_eq!(engine.reg_read(Register::RAX), 0xFFFFFFFFFFFFFFFE);
    assert_eq!(engine.reg_read(Register::RDX), 0x01);
}

#[test]
fn test_div_instruction() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test basic division
    engine.reg_write(Register::RAX, 0x200);
    engine.reg_write(Register::RDX, 0);
    engine.reg_write(Register::RBX, 0x10);

    // DIV RBX (48 F7 F3)
    let code = vec![0x48, 0xF7, 0xF3];
    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Quotient should be 0x200 / 0x10 = 0x20
    assert_eq!(engine.reg_read(Register::RAX), 0x20);
    // Remainder should be 0
    assert_eq!(engine.reg_read(Register::RDX), 0);

    // Test division with remainder
    engine.reg_write(Register::RAX, 0x203);
    engine.reg_write(Register::RDX, 0);
    engine.reg_write(Register::RBX, 0x10);
    engine.reg_write(Register::RIP, 0x1000);
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    assert_eq!(engine.reg_read(Register::RAX), 0x20); // Quotient
    assert_eq!(engine.reg_read(Register::RDX), 0x03); // Remainder
}

#[test]
fn test_imul_instruction() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test signed multiplication with negative numbers
    engine.reg_write(Register::RAX, (-10i64) as u64);
    engine.reg_write(Register::RBX, 5);
    engine.reg_write(Register::RDX, 0);

    // IMUL RBX (48 F7 EB)
    let code = vec![0x48, 0xF7, 0xEB];
    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Result should be -10 * 5 = -50
    assert_eq!(engine.reg_read(Register::RAX) as i64, -50);
    // RDX should contain sign extension (all 1s for negative)
    assert_eq!(engine.reg_read(Register::RDX), 0xFFFFFFFFFFFFFFFF);
}

#[test]
fn test_idiv_instruction() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    // Test signed division with negative dividend
    engine.reg_write(Register::RAX, (-50i64) as u64);
    engine.reg_write(Register::RDX, 0xFFFFFFFFFFFFFFFF); // Sign extension
    engine.reg_write(Register::RBX, 5);

    // IDIV RBX (48 F7 FB)
    let code = vec![0x48, 0xF7, 0xFB];
    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();

    // Quotient should be -50 / 5 = -10
    assert_eq!(engine.reg_read(Register::RAX) as i64, -10);
    // Remainder should be 0
    assert_eq!(engine.reg_read(Register::RDX), 0);
}

#[test]
#[should_panic(expected = "DivisionByZero")]
fn test_div_by_zero() {
    let mut engine = Engine::new(EngineMode::Mode64);

    // Map memory for code
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

    engine.reg_write(Register::RAX, 0x100);
    engine.reg_write(Register::RDX, 0);
    engine.reg_write(Register::RBX, 0); // Divisor is zero

    // DIV RBX - should cause division by zero
    let code = vec![0x48, 0xF7, 0xF3];
    engine.memory.write(0x1000, &code).unwrap();
    engine
        .emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)
        .unwrap();
}

// ---------------------------------------------------------------------------
// The divide **overflow** #DE, and the boundary it sits on.
//
// `DIV` and `IDIV` raise #DE for two different reasons: a zero divisor, which
// `test_div_by_zero` above covers, and a quotient that does not fit in the
// destination, which until these tests nothing covered at all. The differential
// oracle cannot cover the second one and says so: `DivPlan` deliberately
// reshapes every drawn dividend so that #DE is *architecturally impossible*,
// because a #DE inside the JIT stub would take the test process down with it.
//
// So the overflow branch was reachable in the engine and unreachable in the
// suite. Measured rather than argued: a mutation run of `arithmetic.rs` turned
// `quotient < quotient_min || quotient > quotient_max` into `... && ...` —
// which is unsatisfiable, so `IDIV` could never signal overflow at all — and
// the entire suite stayed green.
//
// Each direction is pinned together with the value one step inside it, because
// the mutation that matters here is one comparison sliding by one: a test that
// only proves "too big faults" is equally happy with `>` and `>=`, and it is
// `>=` that would fault on the largest quotient that legitimately fits.
// ---------------------------------------------------------------------------

/// `DIV r/m8` = `F6 /6` with r/m = BL; `IDIV r/m8` = `F6 /7` with r/m = BL.
const DIV_BL: [u8; 2] = [0xF6, 0xF3];
const IDIV_BL: [u8; 2] = [0xF6, 0xFB];

/// Run one 8-bit divide with the given AX and BL and hand back the outcome.
///
/// The 8-bit form is used throughout because its destination range — `0..=0xFF`
/// unsigned, `-128..=127` signed — is small enough to name both boundaries as
/// literals, and the range check under test is the same expression at all four
/// widths.
fn divide8(code: &[u8], ax: u64, bl: u64) -> Result<(u64, u64), remu64::EmulatorError> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    engine.reg_write(Register::RAX, ax);
    engine.reg_write(Register::RBX, bl);
    engine.memory.write(0x1000, code).unwrap();
    engine.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0)?;
    Ok((engine.reg_read(Register::AL), engine.reg_read(Register::AH)))
}

#[test]
fn div_quotient_that_does_not_fit_is_a_divide_error() {
    // 0xFF00 / 1 = 0xFF00, and AL holds eight bits.
    let err = divide8(&DIV_BL, 0xFF00, 1).expect_err("quotient 0xFF00 does not fit in AL");
    assert!(
        matches!(err, remu64::EmulatorError::DivisionByZero),
        "a DIV whose quotient overflows the destination raises #DE, which this \
         engine spells DivisionByZero; got {err:?}"
    );
}

#[test]
fn div_quotient_of_exactly_the_largest_that_fits_does_not_fault() {
    // The other side of the same comparison, and the half a "too big faults"
    // test cannot see: 0xFF is the largest quotient AL can hold, so `>` must
    // let it through where `>=` would reject it.
    let (quotient, remainder) = divide8(&DIV_BL, 0x00FF, 1).expect("0xFF fits in AL exactly");
    assert_eq!(quotient, 0xFF);
    assert_eq!(remainder, 0);
}

#[test]
fn idiv_quotient_above_the_destination_range_is_a_divide_error() {
    // 0x7F00 = 32512, divided by 1, against an AL that stops at 127.
    let err = divide8(&IDIV_BL, 0x7F00, 1).expect_err("quotient 32512 does not fit in AL");
    assert!(
        matches!(err, remu64::EmulatorError::DivisionByZero),
        "an IDIV whose quotient is above i8::MAX raises #DE; got {err:?}"
    );
}

#[test]
fn idiv_quotient_below_the_destination_range_is_a_divide_error() {
    // The *other arm* of the same `||`, which is why it is a separate test:
    // 0x8000 is -32768, divided by 1, against an AL that stops at -128.
    let err = divide8(&IDIV_BL, 0x8000, 1).expect_err("quotient -32768 does not fit in AL");
    assert!(
        matches!(err, remu64::EmulatorError::DivisionByZero),
        "an IDIV whose quotient is below i8::MIN raises #DE; got {err:?}"
    );
}

#[test]
fn idiv_quotients_on_both_ends_of_the_destination_range_do_not_fault() {
    // 127 and -128 are the extreme quotients that *do* fit, so these are what
    // separate `<`/`>` from `<=`/`>=`.
    let (quotient, remainder) = divide8(&IDIV_BL, 0x007F, 1).expect("127 fits in AL exactly");
    assert_eq!(quotient as i8, 127);
    assert_eq!(remainder, 0);

    // 0xFF80 is -128; -128 / 1 = -128, which is exactly i8::MIN.
    let (quotient, remainder) = divide8(&IDIV_BL, 0xFF80, 1).expect("-128 fits in AL exactly");
    assert_eq!(quotient as i8, -128);
    assert_eq!(remainder, 0);
}

#[test]
fn word_divides_preserve_upper_registers_in_both_guest_modes() {
    use Register::{EAX, EBX, EDX, RAX, RBX, RDX};

    for (mode, a, h, divisor, visible) in [
        (EngineMode::Mode32, EAX, EDX, EBX, u64::from(u32::MAX)),
        (EngineMode::Mode64, RAX, RDX, RBX, u64::MAX),
    ] {
        let mut engine = Engine::new(mode);
        let ip = 0x1000;
        engine.memory.map(ip, 0x1000, Permission::ALL).unwrap();
        // DIV BX; IDIV BX. Run each on its own double-word dividend.
        engine
            .memory
            .write(ip, &[0x66, 0xf7, 0xf3, 0x66, 0xf7, 0xfb])
            .unwrap();
        let a_high = 0x2288_aabb_4433_0000 & visible;
        let h_high = 0x1177_eedd_6688_0000 & visible;
        let b_in = 0x1133_7755_99aa_0007 & visible;
        for (offset, dividend, quotient, remainder) in [
            // 229377 = 32768 * 7 + 1.
            (0, 0x0003_8001_u32, 0x8000, 1),
            // -229382 = -32768 * 7 - 6; remainder has the dividend's sign.
            (3, 0xfffc_7ffa_u32, 0x8000, 0xfffa),
        ] {
            engine.reg_write(a, a_high | u64::from(dividend as u16));
            engine.reg_write(h, h_high | u64::from(dividend >> 16));
            engine.reg_write(divisor, b_in);
            engine
                .emu_start(ip + offset, ip + offset + 3, 0, 0)
                .unwrap();
            assert_eq!(
                (
                    engine.reg_read(a),
                    engine.reg_read(h),
                    engine.reg_read(divisor)
                ),
                (a_high | quotient, h_high | remainder, b_in)
            );
        }
    }
}
