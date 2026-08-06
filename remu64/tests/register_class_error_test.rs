//! The `try_` register accessors report a wrong-class access instead of
//! panicking.
//!
//! The plain accessors stay infallible: nearly every caller names the
//! register in source and cannot get the class wrong. Where the register
//! comes from a decoded operand it is data, so a mismatch has to be
//! reportable — an unwinding panic there tears down whatever is driving the
//! emulator, which is why consumers wrap runs in `catch_unwind`.

use remu64::{EmulatorError, Engine, EngineMode, OwnedMemory, Register};

fn engine() -> Engine<OwnedMemory> {
    Engine::new(EngineMode::Mode64)
}

#[test]
fn try_reg_read_rejects_a_vector_register() {
    assert!(matches!(
        engine().try_reg_read(Register::XMM0),
        Err(EmulatorError::InvalidRegister(_))
    ));
    assert!(matches!(
        engine().try_reg_read(Register::YMM3),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn try_reg_write_rejects_a_vector_register() {
    assert!(matches!(
        engine().try_reg_write(Register::XMM0, 1),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn try_xmm_accessors_reject_another_register_file() {
    assert!(matches!(
        engine().try_xmm_read(Register::RAX),
        Err(EmulatorError::InvalidRegister(_))
    ));
    assert!(matches!(
        engine().try_xmm_read(Register::YMM0),
        Err(EmulatorError::InvalidRegister(_))
    ));
    assert!(matches!(
        engine().try_xmm_write(Register::RAX, 1),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn try_ymm_accessors_reject_another_register_file() {
    assert!(matches!(
        engine().try_ymm_read(Register::XMM0),
        Err(EmulatorError::InvalidRegister(_))
    ));
    assert!(matches!(
        engine().try_ymm_write(Register::XMM0, [1, 2]),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn the_error_names_the_register_that_was_asked_for() {
    let Err(err) = engine().try_reg_read(Register::XMM7) else {
        panic!("expected an error");
    };
    assert!(
        err.to_string().contains("XMM7"),
        "error should name the offending register, got: {}",
        err
    );
}

#[test]
fn the_try_accessors_agree_with_the_infallible_ones() {
    let mut engine = engine();

    engine.try_reg_write(Register::RAX, 0x1234).unwrap();
    assert_eq!(engine.reg_read(Register::RAX), 0x1234);
    assert_eq!(engine.try_reg_read(Register::RAX).unwrap(), 0x1234);

    engine.try_xmm_write(Register::XMM1, 0xdead_beef).unwrap();
    assert_eq!(engine.xmm_read(Register::XMM1), 0xdead_beef);

    engine.try_ymm_write(Register::YMM2, [1, 2]).unwrap();
    assert_eq!(engine.ymm_read(Register::YMM2), [1, 2]);
}

/// The infallible accessors keep their documented panic — that contract is
/// what lets the ~438 statically-named call sites stay free of `?`.
#[test]
#[should_panic(expected = "XMM0")]
fn reg_read_still_panics_on_a_vector_register() {
    engine().reg_read(Register::XMM0);
}

#[test]
#[should_panic(expected = "RAX")]
fn xmm_read_still_panics_on_a_general_purpose_register() {
    engine().xmm_read(Register::RAX);
}
