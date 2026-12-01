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
