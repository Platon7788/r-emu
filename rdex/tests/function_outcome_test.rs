#![forbid(unsafe_code)]
// An external crate exercises an ordinary arithmetic return and an opt-in
// clean stop on separately authored guest memory through the public API.
mod pe_fixture;

use pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::{
    Abi, FunctionCallOutcome, FunctionExecutor, FunctionStoppedEarly, PeProcess, ReturnKind,
};
use remu64::Register;

const REFUSED: u64 = 0x28_0000;
const STOP_AT: u64 = 0x20;
const SCALAR: u64 = 0x40;
const HIDDEN: ReturnKind = ReturnKind::ViaHiddenPointer { size: 12 };

fn process(bits: u8) -> PeProcess {
    let (f, mut code) = if bits == 32 {
        (
            Fixture::x86(),
            vec![0x8b, 0x44, 0x24, 4, 0xc6, 0x00, 42, 0xc3],
        )
    } else {
        (Fixture::x64(), vec![0xc6, 0x01, 42, 0xc3])
    };
    code.resize(STOP_AT as usize, 0x90);
    // mov edx, REFUSED ; mov eax,[edx/rdx] ; ret.
    code.push(0xba);
    code.extend_from_slice(&(REFUSED as u32).to_le_bytes());
    code.extend_from_slice(&[0x8b, 0x02, 0xc3]);
    code.resize(SCALAR as usize, 0x90);
    code.extend_from_slice(&[0xb8, 42, 0, 0, 0, 0xc3]);
    PeProcess::from_bytes("call-outcome.bin", &f.section(Section::text(code)).build()).unwrap()
}

fn opted_in(e: &mut FunctionExecutor<'_>) {
    e.enable_tracing(false);
    // The page belongs in the capture by policy, but was intentionally not
    // provided by this test fixture. It must not be synthesized.
    e.enable_zero_fill([(REFUSED + 0x800, REFUSED + 0x900)]);
    e.zero_fill.set_stop_on_declined(true);
}

#[test]
fn fixed_and_variadic_win64_entry_points_never_treat_a_stop_as_a_return() {
    let mut silently_succeeded = Vec::new();
    for with_environment in [false, true] {
        let pe = process(64);
        let ip = pe.base() + u64::from(TEXT_RVA);
        let mut e = FunctionExecutor::new(&pe).unwrap();
        opted_in(&mut e);
        if with_environment {
            e.install_windows_environment().unwrap();
        }
        for kind in ["scalar", "aggregate", "variadic"] {
            e.reset_call_stack();
            let result = match kind {
                "scalar" => e.execute_function(ip + STOP_AT, vec![]),
                "aggregate" => e.execute_function_with_return(ip + STOP_AT, vec![], HIDDEN),
                _ => e.execute_win64_variadic_function(ip + STOP_AT, vec![], vec![], HIDDEN),
            };
            assert_eq!(e.declined_pages().last(), Some(&REFUSED));
            assert_ne!(
                e.vm_context.engine.reg_read(Register::RIP),
                e.vm_context.layout.return_sentinel()
            );
            if result.is_ok() || e.return_slot().is_some() {
                silently_succeeded.push((with_environment, kind));
            }
            if let Err(error) = result {
                assert_eq!(
                    error
                        .downcast_ref::<FunctionStoppedEarly>()
                        .map(|stop| stop.rip),
                    Some(e.vm_context.engine.reg_read(Register::RIP))
                );
            }
        }
    }
    assert!(
        silently_succeeded.is_empty(),
        "false completion: {silently_succeeded:?}"
    );
}

#[test]
fn typed_win64_stops_do_not_expose_a_stale_or_partial_hidden_result() {
    for with_environment in [false, true] {
        let pe = process(64);
        let ip = pe.base() + u64::from(TEXT_RVA);
        let mut e = FunctionExecutor::new(&pe).unwrap();
        opted_in(&mut e);
        if with_environment {
            e.install_windows_environment().unwrap();
        }
        let done = e
            .execute_function_with_return_outcome(ip, vec![], HIDDEN)
            .unwrap();
        assert_eq!(done, FunctionCallOutcome::ReachedReturnAddress(()));
        assert_eq!(e.read_return_struct().unwrap()[0], 42);
        e.reset_call_stack();
        let stopped = e
            .execute_function_with_return_outcome(ip + STOP_AT, vec![], HIDDEN)
            .unwrap();
        let rip = e.vm_context.engine.reg_read(Register::RIP);
        assert!(rip >= ip + STOP_AT && rip < ip + SCALAR);
        assert_eq!(stopped, FunctionCallOutcome::StoppedEarly { rip });
        assert!(e.return_slot().is_none());
        assert!(e.read_return_struct().is_err());
        assert_eq!(e.declined_pages(), &[REFUSED]);
        e.reset_call_stack();
        let stopped = e
            .execute_win64_variadic_function_with_outcome(ip + STOP_AT, vec![], vec![], HIDDEN)
            .unwrap();
        assert_eq!(stopped, FunctionCallOutcome::StoppedEarly { rip });
        assert!(e.return_slot().is_none());
        e.reset_call_stack();
        let done = e
            .execute_win64_variadic_function_with_outcome(ip, vec![], vec![], HIDDEN)
            .unwrap();
        assert_eq!(done, FunctionCallOutcome::ReachedReturnAddress(()));
        assert_eq!(e.read_return_struct().unwrap()[0], 42);
    }
}

#[test]
fn typed_win32_preserves_completion_and_does_not_apply_esp_checks_to_stops() {
    for with_environment in [false, true] {
        let pe = process(32);
        let ip = pe.base() + u64::from(TEXT_RVA);
        let mut e = FunctionExecutor::new(&pe).unwrap();
        opted_in(&mut e);
        if with_environment {
            e.install_windows_environment().unwrap();
        }
        let done = e
            .execute_win32_function_with_outcome(ip, Abi::Cdecl32, vec![], HIDDEN)
            .unwrap();
        assert!(matches!(done, FunctionCallOutcome::ReachedReturnAddress(_)));
        assert_eq!(e.read_return_struct().unwrap()[0], 42);
        e.reset_call_stack();
        let stopped = e
            .execute_win32_function_with_outcome(ip + STOP_AT, Abi::Cdecl32, vec![], HIDDEN)
            .unwrap();
        let rip = e.vm_context.engine.reg_read(Register::RIP);
        assert_eq!(stopped, FunctionCallOutcome::StoppedEarly { rip });
        assert!(e.return_slot().is_none());
        assert_eq!(e.declined_pages(), &[REFUSED]);
        e.reset_call_stack();
        let incomplete = e
            .execute_win32_function(ip + STOP_AT, Abi::Cdecl32, vec![], HIDDEN)
            .unwrap_err();
        assert_eq!(
            incomplete
                .downcast_ref::<FunctionStoppedEarly>()
                .map(|stop| stop.rip),
            Some(rip),
            "an unfinished call is not a stack mismatch: {incomplete:#}",
        );
        assert!(e.return_slot().is_none());
        e.reset_call_stack();
        let incomplete = e.execute_function(ip + STOP_AT, vec![]).unwrap_err();
        assert_eq!(
            incomplete
                .downcast_ref::<FunctionStoppedEarly>()
                .map(|stop| stop.rip),
            Some(rip),
        );
        e.reset_call_stack();
        let done = e
            .execute_function_with_return_outcome(ip + SCALAR, vec![], ReturnKind::InRegister)
            .unwrap();
        assert_eq!(done, FunctionCallOutcome::ReachedReturnAddress(()));
        assert_eq!(e.vm_context.engine.reg_read(Register::EAX), 42);
    }
}

#[test]
fn require_return_only_releases_the_completed_value() {
    let value = FunctionCallOutcome::ReachedReturnAddress(42)
        .require_return()
        .unwrap();
    assert_eq!(value, 42);
    let early = FunctionCallOutcome::<u64>::StoppedEarly { rip: 0x4422 }
        .require_return()
        .unwrap_err();
    assert_eq!(early.rip, 0x4422);
}

#[test]
fn without_the_opt_in_a_guest_fault_is_still_an_error() {
    for bits in [32, 64] {
        let pe = process(bits);
        let ip = pe.base() + u64::from(TEXT_RVA);
        let mut e = FunctionExecutor::new(&pe).unwrap();
        e.enable_tracing(false);
        let error = e
            .execute_function_with_return_outcome(ip + STOP_AT, vec![], ReturnKind::InRegister)
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<rdex::EmulatorError>(),
            Some(rdex::EmulatorError::UnmappedMemory {
                address: REFUSED,
                ..
            })
        ));
        assert!(e.return_slot().is_none());
    }
}

/// The Win64 return registers are tied to completion by type, as the Win32
/// frame's are: a completed call carries them, a clean stop carries only its
/// RIP, and a run the instruction budget ends is an error, not a return.
#[test]
fn win64_return_registers_arrive_only_with_completion() {
    use rdex::{Budget, Win64ScalarRegisters};
    for with_environment in [false, true] {
        let pe = process(64);
        let ip = pe.base() + u64::from(TEXT_RVA);
        let mut e = FunctionExecutor::new(&pe).unwrap();
        opted_in(&mut e);
        if with_environment {
            e.install_windows_environment().unwrap();
        }
        let returned = |outcome: FunctionCallOutcome<Win64ScalarRegisters>| match outcome {
            FunctionCallOutcome::ReachedReturnAddress(registers) => registers,
            other => panic!("the scalar callee returns: {other:?}"),
        };

        let fixed = returned(
            e.execute_win64_function_with_registers(ip + SCALAR, vec![], ReturnKind::InRegister)
                .unwrap(),
        );
        assert_eq!(fixed.rax as u32, 42);
        assert_eq!(fixed, e.win64_scalar_registers().unwrap());
        e.reset_call_stack();
        let variadic = returned(
            e.execute_win64_variadic_function_with_registers(
                ip + SCALAR,
                vec![],
                vec![],
                ReturnKind::InRegister,
            )
            .unwrap(),
        );
        assert_eq!(variadic.rax as u32, 42);

        // A hook stop (the zero-page filler declining a page) is not a return.
        for variadic in [false, true] {
            e.reset_call_stack();
            let stopped = if variadic {
                e.execute_win64_variadic_function_with_registers(
                    ip + STOP_AT,
                    vec![],
                    vec![],
                    ReturnKind::InRegister,
                )
            } else {
                e.execute_win64_function_with_registers(
                    ip + STOP_AT,
                    vec![],
                    ReturnKind::InRegister,
                )
            }
            .unwrap();
            let rip = e.vm_context.engine.reg_read(Register::RIP);
            assert_eq!(stopped, FunctionCallOutcome::StoppedEarly { rip });
            assert!(stopped.require_return().is_err());
        }

        // An instruction budget that ends the call first is an error.
        e.reset_call_stack();
        let spent = e.budget_spent().unwrap().instructions;
        e.set_budget(Budget {
            instructions: Some(spent + 1),
            ..Default::default()
        })
        .unwrap();
        let error = e
            .execute_win64_function_with_registers(ip + SCALAR, vec![], ReturnKind::InRegister)
            .expect_err("a call its budget ends must not complete");
        assert!(
            matches!(
                error.downcast_ref::<rdex::EmulatorError>(),
                Some(rdex::EmulatorError::BudgetExhausted { .. })
            ),
            "{error:#}"
        );
    }

    // The controller's own typed entry point: the same stop is a stop there.
    for (start, reached) in [(STOP_AT, false), (SCALAR, true)] {
        use rdex::{CallingConvention, ExecutionController, ExecutionHooks};
        let pe = process(64);
        let ip = pe.base() + u64::from(TEXT_RVA);
        let mut e = FunctionExecutor::new(&pe).unwrap();
        opted_in(&mut e);
        let sentinel = e.vm_context.layout.return_sentinel();
        CallingConvention::setup_fastcall(
            &mut e.vm_context,
            vec![],
            sentinel,
            ReturnKind::InRegister,
        )
        .unwrap();
        let mut tracer = rdex::tracer::InstructionTracer::new(false);
        let mut hooks =
            ExecutionHooks::new(&pe, &mut tracer, None).with_zero_fill(&mut e.zero_fill);
        let outcome = ExecutionController::execute_guest_with_outcome(
            &mut e.vm_context.engine,
            ip + start,
            sentinel,
            &mut hooks,
        )
        .unwrap();
        let rip = e.vm_context.engine.reg_read(Register::RIP);
        if reached {
            assert_eq!(outcome, FunctionCallOutcome::ReachedReturnAddress(()));
            assert_eq!(rip, sentinel);
        } else {
            assert_eq!(outcome, FunctionCallOutcome::StoppedEarly { rip });
            assert_ne!(rip, sentinel);
        }
    }

    // The Win64 entry point refuses a 32-bit guest before touching it.
    let pe = process(32);
    let ip = pe.base() + u64::from(TEXT_RVA);
    let mut e = FunctionExecutor::new(&pe).unwrap();
    assert!(
        e.execute_win64_function_with_registers(ip + SCALAR, vec![], ReturnKind::InRegister)
            .is_err()
    );
}
