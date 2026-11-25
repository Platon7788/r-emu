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

// The shim supplies the refusal; this tests forwarding, not resource metering.
#[test]
fn executor_preserves_budget_resource_after_recovery() {
    use rdex::{BudgetResource, winapi::ShimAbi};

    // MOV EAX, 42; RET, an independent known-good call on the same executor.
    let bytes = Fixture::x64()
        .section(Section::text(vec![0xb8, 42, 0, 0, 0, 0xc3]))
        .build();
    let pe = PeProcess::from_bytes("budget-forwarding", &bytes).unwrap();
    let mut executor = FunctionExecutor::new(&pe).unwrap();
    executor.enable_tracing(false);
    executor.install_windows_environment().unwrap();
    for resource in [
        BudgetResource::Instructions,
        BudgetResource::WallTime,
        BudgetResource::Calls,
        BudgetResource::HostMemory,
    ] {
        let entry = executor
            .environment
            .as_mut()
            .unwrap()
            .register("SyntheticLimit", ShimAbi::X64Only, move |_| {
                Err(EmulatorError::BudgetExhausted {
                    resource,
                    limit: 11,
                    spent: 12,
                })
            })
            .unwrap();
        let refusal = executor.execute_function(entry, vec![]).unwrap_err();
        executor.reset_call_stack();
        executor
            .execute_function(pe.base() + u64::from(TEXT_RVA), vec![])
            .unwrap();
        assert_eq!(executor.get_return_value(), 42);
        assert!(matches!(
            refusal.downcast_ref::<EmulatorError>(),
            Some(EmulatorError::BudgetExhausted { resource: found, limit: 11, spent: 12 })
            if *found == resource
        ));
        executor.reset_call_stack();
    }
}

#[test]
fn executor_distinguishes_guest_exception_after_recovery() {
    use rdex::winapi::UnhandledException;

    // MOV RAX, moffs64 (an unmapped qword); then a separate MOV EAX, 42; RET.
    let mut code = vec![0x48, 0xa1];
    code.extend(0x30_0000_u64.to_le_bytes());
    let recovery = code.len() as u64;
    code.extend([0xb8, 42, 0, 0, 0, 0xc3]);
    let pe = PeProcess::from_bytes(
        "guest-fault",
        &Fixture::x64().section(Section::text(code)).build(),
    )
    .unwrap();
    let mut executor = FunctionExecutor::new(&pe).unwrap();
    executor.enable_tracing(false);
    executor.install_windows_environment().unwrap();
    let start = pe.base() + u64::from(TEXT_RVA);
    let fault = executor.execute_function(start, vec![]).unwrap_err();
    executor.reset_call_stack();
    executor.execute_function(start + recovery, vec![]).unwrap();
    assert_eq!(executor.get_return_value(), 42);
    let record = &fault.downcast_ref::<UnhandledException>().unwrap().record;
    assert_eq!(record.code, 0xc0000005);
    assert_eq!(record.address, start);
    assert_eq!(record.information, [0, 0x30_0000]);
}

#[path = "trace_output.rs"]
mod trace_output;

#[test]
fn published_unknown_layout_is_exhaustively_constructible_and_matchable() {
    use rdex::dump_heap::HeapRefusalReason;
    let reason = HeapRefusalReason::UnknownLayout {
        major: 10,
        minor: 0,
        build: 22621,
        ntdll_timestamp: Some(17),
    };
    let HeapRefusalReason::UnknownLayout {
        major,
        minor,
        build,
        ntdll_timestamp,
    } = reason
    else {
        panic!("wrong diagnostic kind")
    };
    assert_eq!(
        (major, minor, build, ntdll_timestamp),
        (10, 0, 22621, Some(17))
    );
    assert_eq!(reason.code(), "PE0140");
}
