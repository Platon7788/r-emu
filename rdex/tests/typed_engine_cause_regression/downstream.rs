//! Shared with the independent rdex-only consumer test. The PE builder is test data,
//! not an engine API; none of its instructions execute on the host.
#[path = "../pe_fixture/mod.rs"]
mod pe_fixture;

use pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::{
    AccessKind, EmulatorError, ExecutionController, ExecutionHooks, FunctionExecutor, PeProcess,
    tracer::InstructionTracer,
};

fn run_one(code: &[u8]) -> Result<(), EmulatorError> {
    let bytes = Fixture::x64().section(Section::text(code.to_vec())).build();
    let pe = PeProcess::from_bytes("controller-fixture", &bytes).unwrap();
    let mut executor = FunctionExecutor::new(&pe).unwrap();
    let mut tracer = InstructionTracer::new(false);
    // Bare controller: no zero filling and no Windows exception dispatch.
    let mut hooks = ExecutionHooks::new(&pe, &mut tracer, None);
    let start = pe.base() + u64::from(TEXT_RVA);
    ExecutionController::execute_with_hooks(
        &mut executor.vm_context.engine,
        start,
        start + code.len() as u64,
        &mut hooks,
    )
    .map_err(|err| err.downcast().expect("expected a typed interpreter cause"))
}

#[test]
fn downstream_identifies_unsupported_instruction() {
    assert!(matches!(
        run_one(&[0x0f, 0x77]), // EMMS
        Err(EmulatorError::UnsupportedInstruction(name)) if name == "Emms"
    ));
}

#[test]
fn downstream_identifies_unmapped_read() {
    // MOV RAX, moffs64: read one qword from the fixed unmapped address.
    let mut code = vec![0x48, 0xa1];
    code.extend(0x30_0000_u64.to_le_bytes());
    assert!(matches!(
        run_one(&code),
        Err(EmulatorError::UnmappedMemory {
            address: 0x30_0000,
            size: 8,
            kind: AccessKind::Read,
        })
    ));
}

#[test]
fn downstream_does_not_classify_success_as_a_fault() {
    run_one(&[0x90]).expect("NOP reaches the end address");
}
