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

/// Retrying repairs the existing environment; raising the limit alone does not.
#[test]
fn incomplete_install_does_not_run_a_guest_or_bind_an_empty_import_table() {
    use rdex::{IncompleteEnvironmentInstall, ReturnKind, win32_call::Abi};
    use remu64::Register;
    for x86 in [true, false] {
        let image = image(x86);
        let scalar = image.base() + u64::from(TEXT_RVA);
        for stage in 0..3 {
            let mut exec = FunctionExecutor::new(&image).unwrap();
            let layout = exec.vm_context.layout;
            let cap = exec.budget_spent().unwrap().host_bytes
                + match stage {
                    0 => 0,
                    1 => layout.trampolines().size,
                    _ => layout.trampolines().size + layout.heap().size,
                };
            exec.set_budget(Budget {
                host_bytes: Some(cap),
                ..Default::default()
            })
            .unwrap();
            let err = exec.install_windows_environment().err().unwrap();
            assert!(matches!(
                err.downcast_ref::<EmulatorError>(),
                Some(EmulatorError::BudgetExhausted {
                    resource: BudgetResource::HostMemory,
                    ..
                })
            ));
            assert!(!exec.environment.as_ref().unwrap().is_installed());
            assert!(exec.windows_environment().is_none());

            exec.clear_budget().unwrap();
            let registers = |e: &FunctionExecutor<'_>| {
                [Register::RIP, Register::RSP, Register::RAX]
                    .map(|r| e.vm_context.engine.reg_read(r))
            };
            let before = (registers(&exec), exec.budget_spent().unwrap());
            let declined = |result: anyhow::Result<()>| {
                let error = result.expect_err("an incomplete environment is not ready");
                assert!(error.is::<IncompleteEnvironmentInstall>(), "{error:#}");
            };
            declined(exec.execute_function(scalar, vec![]));
            if x86 {
                declined(
                    exec.execute_win32_function(
                        scalar,
                        Abi::Cdecl32,
                        vec![],
                        ReturnKind::InRegister,
                    )
                    .map(|_| ()),
                );
            } else {
                declined(exec.execute_win64_variadic_function(
                    scalar,
                    vec![],
                    vec![],
                    ReturnKind::InRegister,
                ));
            }
            declined(exec.heap_alloc(8).map(|_| ()));
            declined(exec.heap_free(0));
            declined(exec.bind_pe_imports(image.image()).map(|_| ()));
            declined(exec.bind_pe_delay_imports(image.image()).map(|_| ()));
            assert_eq!((registers(&exec), exec.budget_spent().unwrap()), before);

            assert!(exec.install_windows_environment().unwrap().is_installed());
            assert!(exec.windows_environment().unwrap().is_installed());
            let block = exec.heap_alloc(8).unwrap();
            exec.heap_free(block).unwrap();
            exec.execute_function(scalar, vec![]).unwrap();
            assert_eq!(exec.get_return_value(), 42);
            exec.bind_pe_imports(image.image()).unwrap();
            exec.bind_pe_delay_imports(image.image()).unwrap();
        }
    }
}

#[test]
fn no_environment_and_an_unattempted_custom_configuration_are_not_failed_installs() {
    for x86 in [true, false] {
        let image = image(x86);
        let scalar = image.base() + u64::from(TEXT_RVA);
        let mut exec = FunctionExecutor::new(&image).unwrap();
        assert!(exec.windows_environment().is_none());
        exec.execute_function(scalar, vec![]).unwrap();
        assert_eq!(exec.get_return_value(), 42);

        let custom = rdex::winapi::WindowsEnvironment::from_process(&image)
            .unwrap()
            .with_trampoline_slots(65536)
            .unwrap();
        let configured_band = custom.layout().trampolines();
        exec.environment = Some(custom);
        assert!(!exec.windows_environment().unwrap().is_installed());
        let installed = exec.install_windows_environment().unwrap();
        assert_eq!(installed.layout().trampolines(), configured_band);
        exec.execute_function(scalar, vec![]).unwrap();
        assert_eq!(exec.get_return_value(), 42);
    }
}
