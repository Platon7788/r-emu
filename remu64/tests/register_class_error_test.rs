//! Asking a register accessor for the wrong register class is an error, not
//! a panic.
//!
//! The register a caller (or a decoded instruction) names is data, so a
//! mismatch has to be reportable. An unwinding panic here would tear down
//! whatever is driving the emulator, which is why consumers previously had
//! to wrap every run in `catch_unwind`.

use remu64::{EmulatorError, Engine, EngineMode, OwnedMemory, Register};

fn engine() -> Engine<OwnedMemory> {
    Engine::new(EngineMode::Mode64)
}

#[test]
fn reg_read_rejects_an_xmm_register() {
    assert!(matches!(
        engine().reg_read(Register::XMM0),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn reg_read_rejects_a_ymm_register() {
    assert!(matches!(
        engine().reg_read(Register::YMM3),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn reg_write_rejects_an_xmm_register() {
    assert!(matches!(
        engine().reg_write(Register::XMM0, 1),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn xmm_read_rejects_a_general_purpose_register() {
    assert!(matches!(
        engine().xmm_read(Register::RAX),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn xmm_read_rejects_a_ymm_register() {
    assert!(matches!(
        engine().xmm_read(Register::YMM0),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn xmm_write_rejects_a_general_purpose_register() {
    assert!(matches!(
        engine().xmm_write(Register::RAX, 1),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn ymm_read_rejects_an_xmm_register() {
    assert!(matches!(
        engine().ymm_read(Register::XMM0),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn ymm_write_rejects_an_xmm_register() {
    assert!(matches!(
        engine().ymm_write(Register::XMM0, [1, 2]),
        Err(EmulatorError::InvalidRegister(_))
    ));
}

#[test]
fn the_error_names_the_register_that_was_asked_for() {
    let Err(err) = engine().reg_read(Register::XMM7) else {
        panic!("expected an error");
    };
    assert!(
        err.to_string().contains("XMM7"),
        "error should name the offending register, got: {}",
        err
    );
}

/// The accessors still work for the class they are meant for — the error
/// path must not have cost us the happy path.
#[test]
fn the_matching_register_class_still_reads_back() {
    let mut engine = engine();
    engine.reg_write(Register::RAX, 0x1234).unwrap();
    assert_eq!(engine.reg_read(Register::RAX).unwrap(), 0x1234);

    engine.xmm_write(Register::XMM1, 0xdead_beef).unwrap();
    assert_eq!(engine.xmm_read(Register::XMM1).unwrap(), 0xdead_beef);

    engine.ymm_write(Register::YMM2, [1, 2]).unwrap();
    assert_eq!(engine.ymm_read(Register::YMM2).unwrap(), [1, 2]);
}
