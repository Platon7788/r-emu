//! Real interpreter failures keep both the legacy display and a typed cause.
#![forbid(unsafe_code)]

#[path = "typed_engine_cause_regression/downstream.rs"]
mod downstream;

use rdex::ExecutionController;
use remu64::hooks::NoHooks;
use remu64::memory::MemoryTrait as _;
use remu64::{AccessKind, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register};

const CODE: u64 = 0x1000;
const UNMAPPED: u64 = 0x300000;
const INITIAL_RAX: u64 = 0x55;

fn engine(code: &[u8]) -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, code).unwrap();
    engine.reg_write(Register::RAX, INITIAL_RAX);
    engine
}

#[test]
fn controller_unsupported_instruction_keeps_legacy_display_and_typed_cause() {
    let code = [0x0f, 0x0e]; // FEMMS: AMD 3DNow!, refused by name since MMX computes.
    let mut engine = engine(&code);
    let error = ExecutionController::execute_with_hooks_outcome(
        &mut engine,
        CODE,
        CODE + code.len() as u64,
        &mut NoHooks,
    )
    .expect_err("FEMMS must fail in the interpreter");

    assert_eq!(
        error.to_string(),
        "Emulation error: Unsupported instruction: Femms"
    );
    assert_eq!(engine.reg_read(Register::RAX), INITIAL_RAX);
    assert_eq!(engine.reg_read(Register::RIP), CODE + code.len() as u64);
    match error
        .downcast_ref::<EmulatorError>()
        .expect("the controller must retain the typed unsupported-instruction cause")
    {
        EmulatorError::UnsupportedInstruction(name) => assert_eq!(name, "Femms"),
        other => panic!("wrong typed interpreter error: {other:?}"),
    }
}

#[test]
fn controller_unmapped_read_keeps_legacy_display_and_typed_cause() {
    let code = [0x48, 0x8b, 0x03]; // MOV RAX, qword ptr [RBX].
    let mut engine = engine(&code);
    engine.reg_write(Register::RBX, UNMAPPED);
    let error = ExecutionController::execute_with_hooks_outcome(
        &mut engine,
        CODE,
        CODE + code.len() as u64,
        &mut NoHooks,
    )
    .expect_err("the guest's eight-byte read must fault on unmapped memory");

    assert_eq!(
        error.to_string(),
        "Attempted a 8-byte read of an unmapped page at 0x300000"
    );
    assert_eq!(engine.reg_read(Register::RAX), INITIAL_RAX);
    // A refused access leaves RIP on its instruction.
    assert_eq!(engine.reg_read(Register::RIP), CODE);
    match error
        .downcast_ref::<EmulatorError>()
        .expect("the controller must retain the typed unmapped-memory cause")
    {
        EmulatorError::UnmappedMemory {
            address,
            size,
            kind,
        } => assert_eq!((*address, *size, *kind), (UNMAPPED, 8, AccessKind::Read)),
        other => panic!("wrong typed interpreter error: {other:?}"),
    }
}
