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

#[test]
fn same_live_layout_preserves_heap_blocks_and_named_services() {
    let mut lost = vec![];
    for x86 in [true, false] {
        let image = image(x86);
        for case in 0..3 {
            let mut exec = FunctionExecutor::new(&image).unwrap();
            exec.install_windows_environment().unwrap();
            let block = exec.heap_alloc(27).unwrap();
            let env = exec.environment.take().unwrap();
            let heap = env.layout().heap();
            let band = env.layout().trampolines();
            let slots = env.state().trampolines.capacity();
            let size = env.state().heap.block_size(block).unwrap();
            let service = env
                .state()
                .trampolines
                .address_of("GetProcessHeap")
                .unwrap();
            let env = match case {
                0 => env.with_heap_region(heap.base, heap.size),
                1 => env.with_trampoline_base(band.base),
                _ => env.with_trampoline_slots(slots),
            }
            .unwrap();
            exec.environment = Some(env);
            let env = exec.install_windows_environment().unwrap();
            if env.state().heap.block_size(block) != Some(size)
                || env.state().trampolines.address_of("GetProcessHeap") != Some(service)
            {
                lost.push((x86, case));
            }
        }
    }
    assert!(lost.is_empty(), "ready but lost live state: {lost:?}");
}

#[test]
fn moving_a_live_band_is_refused_even_when_only_that_component_was_installed() {
    use rdex::winapi::WindowsEnvironment;
    for x86 in [true, false] {
        let image = image(x86);
        for ready in [true, false] {
            for case in 0..3 {
                let mut exec = FunctionExecutor::new(&image).unwrap();
                let mut env = WindowsEnvironment::from_process(&image).unwrap();
                let layout = *env.layout();
                let slots = env.state().trampolines.capacity() + 1;
                // All requests are valid for a fresh environment; the refusal must be about live state.
                layout
                    .with_heap_region(0x5200_0000, layout.heap().size)
                    .unwrap();
                layout.with_trampoline_base(0x5300_0000).unwrap();
                layout.with_trampoline_slots(slots).unwrap();
                if ready {
                    env.install(&mut exec.vm_context.engine).unwrap();
                } else if case == 0 {
                    env.state_mut()
                        .heap
                        .install(&mut exec.vm_context.engine)
                        .unwrap();
                } else {
                    env.state_mut()
                        .trampolines
                        .install(&mut exec.vm_context.engine)
                        .unwrap();
                }
                let err = match case {
                    0 => env.with_heap_region(0x5200_0000, layout.heap().size),
                    1 => env.with_trampoline_base(0x5300_0000),
                    _ => env.with_trampoline_slots(slots),
                }
                .err()
                .expect("cannot move a mapped band with a configuration builder");
                assert!(
                    matches!(err, EmulatorError::InvalidArgument(ref msg) if msg.contains("installed") && msg.contains(if case == 0 {layout.heap().name} else {layout.trampolines().name})),
                    "{err}"
                );
            }
        }
    }
}

#[test]
fn partial_install_keeps_rounded_trampolines_and_can_still_move_the_unmapped_heap() {
    for x86 in [true, false] {
        let image = image(x86);
        let mut exec = FunctionExecutor::new(&image).unwrap();
        let limit =
            exec.budget_spent().unwrap().host_bytes + exec.vm_context.layout.trampolines().size;
        exec.set_budget(Budget {
            host_bytes: Some(limit),
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            exec.install_windows_environment()
                .err()
                .unwrap()
                .downcast_ref::<EmulatorError>(),
            Some(EmulatorError::BudgetExhausted {
                resource: BudgetResource::HostMemory,
                ..
            })
        ));
        exec.clear_budget().unwrap();
        let mut env = exec.environment.take().unwrap();
        assert!(!env.is_installed() && env.state().trampolines.is_installed());
        let addr = env
            .state_mut()
            .trampolines
            .reserve("partial-install-service", None)
            .unwrap();
        let slots = env.state().trampolines.capacity();
        let size = env.layout().heap().size;
        let env = env
            .with_trampoline_slots(slots - 1)
            .unwrap()
            .with_heap_region(0x5200_0000, size)
            .unwrap();
        assert_eq!(env.layout().trampoline_slots(), slots - 1);
        assert_eq!(env.state().trampolines.capacity(), slots);
        exec.environment = Some(env);
        let env = exec.install_windows_environment().unwrap();
        assert_eq!(
            env.state()
                .trampolines
                .address_of("partial-install-service"),
            Some(addr)
        );
        assert_eq!(env.state().heap.handle(), 0x5200_0000);
        exec.execute_function(image.base() + u64::from(TEXT_RVA), vec![])
            .unwrap();
        assert_eq!(exec.get_return_value(), 42);
    }
}

#[test]
fn configuring_one_dimension_preserves_an_unmapped_custom_tables_other_dimension() {
    use rdex::winapi::{Trampolines, WindowsEnvironment};
    for x86 in [true, false] {
        let image = image(x86);
        for move_base in [true, false] {
            let mut env = WindowsEnvironment::from_process(&image).unwrap();
            let custom = Trampolines::with_slots(0x5300_0000, 1000);
            let custom_capacity = custom.capacity();
            let custom_bytes = custom.region_size() as u64;
            env.state_mut().trampolines = custom;
            let env = if move_base {
                let env = env.with_trampoline_base(0x5400_0000).unwrap();
                assert_eq!(env.state().trampolines.capacity(), custom_capacity);
                assert_eq!(env.layout().trampolines().size, custom_bytes);
                env
            } else {
                let env = env.with_trampoline_slots(65536).unwrap();
                assert_eq!(env.state().trampolines.base(), 0x5300_0000);
                assert_eq!(env.layout().trampolines().base, 0x5300_0000);
                env
            };
            assert_eq!(
                env.state().trampolines.base(),
                env.layout().trampolines().base
            );
            assert_eq!(
                env.state().trampolines.region_size() as u64,
                env.layout().trampolines().size
            );
        }
    }
}

#[test]
fn a_builder_cannot_adopt_a_directly_mapped_band_on_behalf_of_install() {
    use rdex::winapi::{Trampolines, WindowsEnvironment};
    for x86 in [true, false] {
        let image = image(x86);
        for finish_first in [false, true] {
            let mut exec = FunctionExecutor::new(&image).unwrap();
            let mut env = WindowsEnvironment::from_process(&image).unwrap();
            let slots = env.layout().trampoline_slots();
            let actual = 0x5300_0000;
            env.state_mut().trampolines = Trampolines::with_slots(actual, slots);
            env.state_mut()
                .trampolines
                .install(&mut exec.vm_context.engine)
                .unwrap();
            let address = env
                .state_mut()
                .trampolines
                .reserve("before-adoption", None)
                .unwrap();
            assert_ne!(env.layout().trampolines().base, actual);
            if finish_first {
                env.install(&mut exec.vm_context.engine).unwrap();
                let env = env.with_trampoline_base(actual).unwrap();
                assert_eq!(env.layout().trampolines().base, actual);
                assert_eq!(
                    env.state().trampolines.address_of("before-adoption"),
                    Some(address)
                );
            } else {
                assert!(matches!(
                    env.with_trampoline_base(actual),
                    Err(EmulatorError::InvalidArgument(_))
                ));
            }
        }
    }
}
