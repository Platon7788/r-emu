//! Shared with the independent rdex-only consumer test. The PE builder is test data,
//! not an engine API; none of its instructions execute on the host.
#[path = "aggregate_readback.rs"]
mod aggregate_readback;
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
    ExecutionController::execute_with_hooks_outcome(
        &mut executor.vm_context.engine,
        start,
        start + code.len() as u64,
        &mut hooks,
    )
    .map(|outcome| {
        outcome
            .require_return()
            .expect("a clean run reaches its end")
    })
    .map_err(|err| err.downcast().expect("expected a typed interpreter cause"))
}

#[test]
fn downstream_identifies_unsupported_instruction() {
    assert!(matches!(
        run_one(&[0x0f, 0x0e]), // FEMMS (3DNow!), refused
        Err(EmulatorError::UnsupportedInstruction(name)) if name == "Femms"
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

    // MOV EAX, 42; RET, an independent known-good call on an intact worker.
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
        let terminal = resource == BudgetResource::HostMemory;
        assert_eq!(executor.requires_discard(), terminal);
        if terminal {
            let rejected = executor
                .execute_function(pe.base() + u64::from(TEXT_RVA), vec![])
                .unwrap_err();
            assert!(matches!(
                rejected.downcast_ref::<EmulatorError>(),
                Some(EmulatorError::InvalidArgument(_))
            ));
            executor = FunctionExecutor::new(&pe).unwrap();
            executor.enable_tracing(false);
        }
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
        ntdll_size_of_image: Some(0),
    };
    let HeapRefusalReason::UnknownLayout {
        major,
        minor,
        build,
        ntdll_timestamp,
        ntdll_size_of_image,
    } = reason
    else {
        panic!("wrong diagnostic kind")
    };
    assert_eq!(
        (major, minor, build, ntdll_timestamp, ntdll_size_of_image),
        (10, 0, 22621, Some(17), Some(0))
    );
    assert_eq!(reason.code(), "PE0140");
}

#[test]
fn published_exception_frame_is_constructible_and_exhaustively_matchable() {
    use rdex::winapi::{Dispatch, ExceptionRecord, Frame, UnhandledException};
    let frame = Frame {
        pc: 11,
        rsp: 12,
        establisher_frame: 13,
        establisher_read: Some(0),
        function_entry: Some(14),
        handler: None,
        disposition: None,
        registration: None,
    };
    let record = ExceptionRecord::new(1, 0, 11);
    let Dispatch::Unhandled(record, frames) = Dispatch::Unhandled(record, vec![frame]) else {
        unreachable!()
    };
    let report = UnhandledException {
        record,
        frames,
        depth: 0,
        ending: String::new(),
        engine_error: None,
    };
    let Frame {
        pc,
        rsp,
        establisher_frame,
        establisher_read,
        function_entry,
        handler,
        disposition,
        registration,
    } = &report.frames[0];
    assert_eq!(
        (
            *pc,
            *rsp,
            *establisher_frame,
            *establisher_read,
            *function_entry,
            *handler,
            *disposition,
            *registration
        ),
        (11, 12, 13, Some(0), Some(14), None, None, None)
    );
}

mod frame_reporting {
    use super::pe_fixture;
    use rdex::tracer::InstructionTracer;
    use rdex::winapi::{DetailedDispatch, Dispatch, ExceptionRecord, context};
    use rdex::{
        CallingConvention, ExecutionController, ExecutionHooks, FunctionExecutor, PeProcess,
        ReturnKind,
    };
    fn image() -> PeProcess {
        let bytes = pe_fixture::Fixture::x64()
            .section(pe_fixture::Section::text(vec![0xcc, 0xc3]))
            .build();
        PeProcess::from_bytes("report-boundary.dll", &bytes).unwrap()
    }
    fn prepare(pe: &PeProcess) -> FunctionExecutor<'_> {
        let mut e = FunctionExecutor::new(pe).unwrap();
        e.install_windows_environment().unwrap();
        let sentinel = e.vm_context.layout.return_sentinel();
        CallingConvention::setup_fastcall(
            &mut e.vm_context,
            vec![],
            sentinel,
            ReturnKind::InRegister,
        )
        .unwrap();
        e
    }
    #[test]
    fn both_plain_hook_readers_take_the_same_report_exactly_once() {
        let pe = image();
        let start = pe.base() + u64::from(pe_fixture::TEXT_RVA);
        for detailed in [true, false] {
            let mut e = prepare(&pe);
            let end = e.vm_context.layout.return_sentinel();
            let mut tracer = InstructionTracer::new(false);
            let mut hooks = ExecutionHooks::new(&pe, &mut tracer, None)
                .with_environment(e.environment.as_mut().unwrap());
            assert!(
                ExecutionController::execute_with_hooks_outcome(
                    &mut e.vm_context.engine,
                    start,
                    end,
                    &mut hooks
                )
                .is_err()
            );
            let env = e.windows_environment().unwrap();
            if detailed {
                let seen = env.take_unhandled_exception_detailed().unwrap();
                assert_eq!(seen.exception().record.code, 0x80000003);
                assert_eq!(seen.frames().len(), seen.exception().frames.len());
                assert!(seen.frames().all(|frame| frame.establisher_read.is_none()));
            } else {
                assert_eq!(
                    env.take_unhandled_exception().unwrap().record.code,
                    0x80000003
                );
            }
            assert!(
                env.take_unhandled_exception().is_none()
                    && env.take_unhandled_exception_detailed().is_none()
            );
        }
    }
    #[test]
    fn direct_detailed_and_legacy_dispatch_agree_on_an_authored_leaf() {
        let pe = image();
        let start = pe.base() + u64::from(pe_fixture::TEXT_RVA);
        let run = |detailed: bool| {
            let mut e = prepare(&pe);
            let mut ctx = context::capture(&e.vm_context.engine).unwrap();
            ctx.rip = start;
            let mut tracer = InstructionTracer::new(false);
            let mut rest = ExecutionHooks::new(&pe, &mut tracer, None);
            let env = e.environment.as_mut().unwrap();
            let record = ExceptionRecord::new(0x80000003, 0, start);
            if detailed {
                let result = env
                    .dispatch_exception_detailed(&mut e.vm_context.engine, &mut rest, record, ctx)
                    .unwrap();
                let DetailedDispatch::Unhandled(walk) = &result else {
                    panic!("unexpected handled walk")
                };
                assert!(walk.frames().next().is_some());
                assert!(walk.frames().all(|f| f.establisher_read.is_none()));
                result.into_legacy()
            } else {
                env.dispatch_exception(&mut e.vm_context.engine, &mut rest, record, ctx)
                    .unwrap()
            }
        };
        let legacy = run(false);
        assert!(matches!(&legacy,Dispatch::Unhandled(rec,_) if rec.code==0x80000003));
        assert_eq!(legacy, run(true));
    }
}
