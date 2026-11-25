//! Public consumer: an installation refusal is not an address collision.
use rdex::{Budget, BudgetResource, EmulatorError, FunctionExecutor};
mod pe_fixture;
use pe_fixture::{Fixture, Section, TEXT_RVA};
use rdex::PeProcess;

fn image(x86: bool) -> PeProcess {
    let fixture = if x86 { Fixture::x86() } else { Fixture::x64() };
    let bytes = fixture
        .section(Section::text(vec![0xb8, 42, 0, 0, 0, 0xc3]))
        .build();
    PeProcess::from_bytes("install-budget.exe", &bytes).unwrap()
}

fn check(x86: bool, stage: u8) {
    let image = image(x86);
    let scalar = image.base() + u64::from(TEXT_RVA);
    let mut exec = FunctionExecutor::new(&image).unwrap();
    let layout = exec.vm_context.layout;
    let before = exec.budget_spent().unwrap();
    let allowance = match stage {
        0 => 0,
        1 => layout.trampolines().size,
        2 => layout.trampolines().size + layout.heap().size,
        _ => unreachable!(),
    };
    let limit = before.host_bytes + allowance;
    exec.set_budget(Budget {
        host_bytes: Some(limit),
        ..Default::default()
    })
    .unwrap();
    let error = exec
        .install_windows_environment()
        .err()
        .expect("expected host-byte refusal");
    let after = exec.budget_spent().unwrap();
    assert_eq!(after.instructions, before.instructions);
    assert_eq!(after.host_bytes, limit);
    assert!(
        matches!(error.downcast_ref::<EmulatorError>(),
        Some(EmulatorError::BudgetExhausted {resource: BudgetResource::HostMemory, limit: cap, spent})
        if (*cap, *spent) == (limit, limit)),
        "x86={x86} stage={stage}: {error:#}"
    );
    assert!(!exec.requires_discard());
    exec.clear_budget().unwrap();
    let env = exec.install_windows_environment().unwrap();
    assert!(env.is_installed());
    assert_eq!(env.layout().heap(), layout.heap());
    assert_eq!(env.layout().trampolines(), layout.trampolines());
    let ready = exec.budget_spent().unwrap();
    assert!(exec.install_windows_environment().unwrap().is_installed());
    assert_eq!(exec.budget_spent().unwrap(), ready);
    exec.execute_function(scalar, vec![]).unwrap();
    assert_eq!(exec.get_return_value(), 42);
}

#[test]
fn trampoline_refusal_keeps_the_host_byte_cause() {
    for x86 in [true, false] {
        check(x86, 0);
    }
}
#[test]
fn heap_refusal_keeps_the_host_byte_cause() {
    for x86 in [true, false] {
        check(x86, 1);
    }
}
#[test]
fn peb_republish_refusal_keeps_the_host_byte_cause() {
    for x86 in [true, false] {
        check(x86, 2);
    }
}
