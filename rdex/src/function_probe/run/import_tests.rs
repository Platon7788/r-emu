//! Synthetic imports: observable caller behavior and captured-loader witnesses.
use super::*;
use crate::execution_controller::{ExecutionController, GuestCallFailed};
use crate::pe_process::PeProcess;
use crate::process_trait::{ModuleHit, ModuleInfo};

#[path = "../../../tests/pe_fixture/mod.rs"]
mod fixture;
use fixture::{Exported, Fixture, ImportBlob, Library, Section, Wanted};

fn base(wide: bool) -> u64 {
    if wide {
        fixture::PREFERRED_BASE_64
    } else {
        fixture::PREFERRED_BASE_32
    }
}
fn pe(wide: bool) -> Fixture {
    if wide { Fixture::x64() } else { Fixture::x86() }
}
fn imports(wide: bool, names: &[&'static str]) -> ImportBlob {
    fixture::build_import_blob(
        0x2000,
        if wide { 8 } else { 4 },
        &[Library::new(
            "kernel32.dll",
            &names.iter().map(|n| Wanted::Name(n)).collect::<Vec<_>>(),
        )],
    )
}
fn call(code: &mut Vec<u8>, wide: bool, slot: u32, tail: bool) -> u64 {
    let at = 0x1000 + code.len() as u32;
    code.extend_from_slice(&[0xff, if tail { 0x25 } else { 0x15 }]);
    let operand = if wide {
        slot.wrapping_sub(at + 6)
    } else {
        base(false) as u32 + slot
    };
    code.extend_from_slice(&operand.to_le_bytes());
    base(wide) + u64::from(at)
}
fn file(wide: bool, blob: &ImportBlob, code: Vec<u8>) -> PeProcess {
    PeProcess::from_bytes(
        "probe-imports.dll",
        &pe(wide).section(Section::text(code)).imports(blob).build(),
    )
    .unwrap()
}
fn input(p: &PeProcess) -> ProbeInput<'static> {
    ProbeInput::new(
        p.image().base() + 0x1000,
        if p.image().is_64_bit() {
            ProbeAbi::Win64
        } else {
            ProbeAbi::Cdecl
        },
    )
}

#[test]
fn t_i1_i1b_i2_named_stop_and_tail_site() {
    for wide in [false, true] {
        for tail in [false, true] {
            let blob = fixture::build_import_blob(
                0x2000,
                if wide { 8 } else { 4 },
                &[
                    Library::new("first.dll", &[Wanted::Name("MissingModel")]),
                    Library::new("second.dll", &[Wanted::Name("MissingModel")]),
                ],
            );
            let mut code = Vec::new();
            let site = call(&mut code, wide, blob.slot_of("MissingModel"), tail);
            code.push(0xc3);
            let p = file(wide, &blob, code);
            let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
            let report = probe_function(&mut env, &input(&p)).unwrap();
            assert_eq!(
                report.ending,
                ProbeEnding::StoppedAtUnmodelledImport {
                    libraries: vec!["first.dll".into(), "second.dll".into()],
                    name: "MissingModel".into(),
                    call_site: site,
                    by_dispatcher: false
                }
            );
            assert_eq!(report.calls.len(), 1);
            assert_eq!(report.calls[0].return_address, (!tail).then_some(site + 6));
            assert_eq!(
                report.calls[0].iat_va,
                Some(base(wide) + u64::from(blob.slot_of("MissingModel")))
            );
            assert_eq!(report.calls[0].modelled, CallModel::Unmodelled);
            assert!(report.findings.entries.iter().any(|f| f.code == "PE0336" && f.severity == crate::diagnostics::Severity::Note));
            assert!(env.state.win_state().run_records.assist.is_none());
        }
    }
}

#[test]
fn execute_guest_keeps_its_message_and_exposes_the_typed_cause() {
    use std::error::Error;
    let blob = imports(true, &["MissingModel"]);
    let mut code = Vec::new();
    call(&mut code, true, blob.slot_of("MissingModel"), false);
    code.push(0xc3);
    let p = file(true, &blob, code);
    let mut executor = FunctionExecutor::new(&p).unwrap();
    executor.install_windows_environment().unwrap();
    executor.bind_pe_imports(p.image()).unwrap();
    let engine = &mut executor.vm_context.engine;
    let start_sp = engine.reg_read(Register::RSP);
    // CALL itself pushes eight bytes before the trampoline.
    let expected_sp = start_sp - 8;
    let mut tracer = InstructionTracer::new(false);
    let mut hooks = ExecutionHooks::new(&p, &mut tracer, None);
    hooks.environment = executor.environment.as_mut();
    let error =
        ExecutionController::execute_guest_with_outcome(engine, base(true) + 0x1000, 0, &mut hooks)
            .unwrap_err();
    assert_eq!(
        error.to_string(),
        format!(
            "Emulation error: Hook error: unimplemented Windows API `MissingModel` called at {expected_sp:#x}: the import was declared so the guest could resolve it, but this environment has no handler for it"
        )
    );
    let typed = error.downcast_ref::<GuestCallFailed>().unwrap();
    assert_eq!(typed.no_model().name, "MissingModel");
    assert_eq!(typed.no_model().libraries, ["kernel32.dll"]);
    assert!(
        typed
            .source()
            .unwrap()
            .downcast_ref::<crate::winapi::NoModel>()
            .is_some()
    );
}

#[test]
fn t_i4_i5_i6_i8_i9_poison_tail_repetition_and_uncapped_provenance() {
    for wide in [false, true] {
        for tail in [false, true] {
            let blob = imports(wide, &["GetProcessHeap"]);
            let mut code = Vec::new();
            if !tail {
                call(&mut code, wide, blob.slot_of("GetProcessHeap"), false);
                call(&mut code, wide, blob.slot_of("GetProcessHeap"), false);
                if wide {
                    code.push(0x48);
                }
                code.extend_from_slice(&[0x89, 0xc3, 0xc3]);
            } else {
                call(&mut code, wide, blob.slot_of("GetProcessHeap"), true);
            }
            let p = file(wide, &blob, code);
            let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
            let report = probe_function(
                &mut env,
                &input(&p).with_limits(ProbeLimits {
                    max_calls_recorded: 1,
                    ..ProbeLimits::default()
                }),
            )
            .unwrap();
            assert_eq!(report.ending, ProbeEnding::Returned);
            let index = if tail { 0 } else { 1 };
            assert_eq!(report.calls.len(), 1);
            assert_eq!(report.calls_truncated, index);
            assert_eq!(
                report
                    .findings
                    .entries
                    .iter()
                    .any(|f| f.code == "PE0341"
                        && f.severity == crate::diagnostics::Severity::Degraded),
                index != 0
            );
            assert_eq!(report.calls[0].modelled, CallModel::Shim);
            assert_eq!(
                report.reg_provenance.gpr[0],
                Provenance::ShimReturn { call: index }
            );
            if !tail {
                assert_eq!(
                    report.reg_provenance.gpr[3],
                    Provenance::ShimReturn { call: index }
                );
            }
            for n in if wide {
                vec![1, 2, 8, 9, 10, 11]
            } else {
                vec![1, 2]
            } {
                assert_eq!(
                    report.regs_after.gpr[n],
                    gpr_poison(!wide, report.poison_base, index, n as u8)
                );
                assert_eq!(
                    report.reg_provenance.gpr[n],
                    Provenance::Poisoned { call: index }
                );
            }
            for n in 0..if wide { 6 } else { 8 } {
                assert_eq!(report.regs_after.xmm[n], xmm_poison(index, n as u8));
                assert_eq!(
                    report.reg_provenance.xmm[n],
                    Provenance::Poisoned { call: index }
                );
            }
            // The assist is removed and the next probe starts with its own ordinal.
            assert_eq!(
                probe_function(&mut env, &input(&p)).unwrap().calls[0].index,
                0
            );
        }
    }
}

#[test]
fn t_i3_shim_calls_have_order_and_real_heap_effects() {
    for wide in [false, true] {
        let blob = imports(wide, &["GetProcessHeap", "HeapAlloc"]);
        let mut code = Vec::new();
        call(&mut code, wide, blob.slot_of("GetProcessHeap"), false);
        if wide {
            code.extend_from_slice(&[0x48, 0x89, 0xc1, 0x31, 0xd2, 0x41, 0xb8, 0x40, 0, 0, 0]);
        } else {
            code.extend_from_slice(&[0x6a, 0x40, 0x6a, 0, 0x50]);
        }
        call(&mut code, wide, blob.slot_of("HeapAlloc"), false);
        code.push(0xc3);
        let p = file(wide, &blob, code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let report = probe_function(&mut env, &input(&p)).unwrap();
        assert_eq!(report.ending, ProbeEnding::Returned);
        assert_eq!(
            report
                .calls
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            ["GetProcessHeap", "HeapAlloc"]
        );
        assert!(report.calls.iter().all(|c| c.modelled == CallModel::Shim));
        let address = report.regs_after.gpr[0];
        assert_ne!(address, 0);
        env.state
            .engine()
            .memory
            .read(address + 63, &mut [0])
            .unwrap();
    }
}

#[test]
fn t_n1_i10_plain_callers_keep_volatiles_and_get_the_wide_return() {
    let blob = imports(false, &["GetTickCount64"]);
    let mut code = Vec::new();
    call(&mut code, false, blob.slot_of("GetTickCount64"), true);
    let p = file(false, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    // Both halves exceed the provenance floor, independently of its rule.
    let ticks = 0x1_2345_0001_2345u64;
    env.state.engine().cpu.tsc = ticks * 10_000;
    env.state.retake_snapshot();
    let report = probe_function(&mut env, &input(&p)).unwrap();
    assert_eq!(report.ending, ProbeEnding::Returned);
    assert_eq!(report.regs_after.gpr[0], ticks & 0xffff_ffff);
    assert_eq!(report.regs_after.gpr[2], ticks >> 32);
    assert_eq!(
        report.reg_provenance.gpr[2],
        Provenance::ShimReturn { call: 0 }
    );
    env.state.restore();
    let engine = &mut env.state.executor.vm_context.engine;
    engine.cpu.tsc = ticks * 10_000;
    engine.reg_write(Register::ECX, 0x12345678);
    let sp = engine.reg_read(Register::RSP);
    engine.memory.write_u32(sp, 0x1234).unwrap();
    let mut tracer = InstructionTracer::new(false);
    let mut hooks = ExecutionHooks::new(&p, &mut tracer, None);
    hooks.environment = env.state.executor.environment.as_mut();
    ExecutionController::execute_guest_with_outcome(
        engine,
        base(false) + 0x1000,
        0x1234,
        &mut hooks,
    )
    .unwrap()
    .require_return()
    .unwrap();
    assert_eq!(engine.reg_read(Register::EAX), ticks & 0xffff_ffff);
    assert_eq!(engine.reg_read(Register::EDX), ticks >> 32);
    assert_eq!(engine.reg_read(Register::ECX), 0x12345678);
}

#[test]
fn t_i11_small_answers_are_logged_without_attributing_the_functions_boolean() {
    use crate::winapi::object::CreateOutcome;
    let blob = imports(true, &["CloseHandle"]);
    let mut code = Vec::new();
    call(&mut code, true, blob.slot_of("CloseHandle"), false);
    code.extend_from_slice(&[0x48, 0x89, 0xc3, 0xc3]);
    let p = file(true, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let CreateOutcome::Created(handle) = env
        .state
        .win_state()
        .objects
        .create_event(true, false, None)
    else {
        panic!("event")
    };
    env.state.retake_snapshot();
    let report =
        probe_function(&mut env, &input(&p).with_args(vec![ProbeArg::Int(handle)])).unwrap();
    assert_eq!(report.ending, ProbeEnding::Returned);
    assert_eq!(report.calls[0].returned, Some(1));
    assert_eq!(report.regs_after.gpr[3], 1);
    assert_eq!(report.reg_provenance.gpr[3], Provenance::Run);
}

struct Dump {
    primary: PeProcess,
    modules: Vec<ModuleInfo>,
    memory: VmMemory,
    appendix: Option<(u32, Vec<u8>)>,
}
impl Dump {
    fn new(primary: PeProcess, dependencies: Vec<PeProcess>) -> Self {
        let mut memory = CowMemory::new(primary.create_memory().unwrap());
        let mut modules = primary.list_modules();
        for dependency in dependencies {
            let image = dependency.image();
            let mut bytes = vec![0; image.image().len()];
            image.image().copy_into(0, &mut bytes);
            memory
                .map(
                    image.base(),
                    bytes.len(),
                    Permission::READ | Permission::WRITE | Permission::EXEC,
                )
                .unwrap();
            memory.write(image.base(), &bytes).unwrap();
            modules.extend(dependency.list_modules());
        }
        Self {
            primary,
            modules,
            memory: Arc::new(memory),
            appendix: None,
        }
    }
    fn patch(&mut self, va: u64, bytes: &[u8]) {
        let mut memory = CowMemory::new(self.memory.clone());
        memory.write_code(va, bytes).unwrap();
        self.memory = Arc::new(memory);
    }
    fn target(&mut self, slot: u32, value: u64) {
        let width = if self.primary.image().is_64_bit() {
            8
        } else {
            4
        };
        self.patch(
            self.primary.image().base() + u64::from(slot),
            &value.to_le_bytes()[..width],
        );
    }
}
impl ProcessTrait for Dump {
    fn get_module_by_name(&self, name: &str) -> Option<ModuleInfo> {
        self.modules
            .iter()
            .find(|m| {
                super::super::bindings::library_key(&m.name)
                    == super::super::bindings::library_key(name)
            })
            .cloned()
    }
    fn get_module_base_address(&self, name: &str) -> Option<u64> {
        self.get_module_by_name(name).map(|m| m.base_address)
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        self.modules.clone()
    }
    fn find_module_for_address(&self, address: u64) -> Option<ModuleHit> {
        self.modules
            .iter()
            .find(|m| address >= m.base_address && address - m.base_address < m.size)
            .map(|m| ModuleHit {
                name: m.name.clone(),
                base: m.base_address,
                offset: address - m.base_address,
            })
    }
    fn create_memory(&self) -> anyhow::Result<VmMemory> {
        Ok(self.memory.clone())
    }
    fn get_teb_address(&self) -> anyhow::Result<u64> {
        self.primary.get_teb_address()
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        self.primary.get_architecture()
    }
    fn import_directory_appendix(&self, module_base: u64) -> Option<(u32, &[u8])> {
        (module_base == self.primary.image().base())
            .then_some(self.appendix.as_ref())
            .flatten()
            .map(|(rva, bytes)| (*rva, bytes.as_slice()))
    }
}

fn dependency(
    wide: bool,
    name: &'static str,
    address: u64,
    entries: &[(Option<&'static str>, Exported)],
) -> PeProcess {
    let exports = fixture::build_export_blob(0x3000, name, 1, entries);
    PeProcess::from_bytes(
        name,
        &pe(wide)
            .image_base(address)
            .section(Section::text(vec![0xc3; 0x800]))
            .exports(&exports)
            .build(),
    )
    .unwrap()
}

#[test]
fn t_q1_captured_targets_and_unnamed_stops_ignore_unchecked_policy() {
    for wide in [false, true] {
        let blob = imports(wide, &["GetProcessHeap", "Outside", "Inside", "Redirect"]);
        let mut code = Vec::new();
        let site = call(&mut code, wide, blob.slot_of("Outside"), false);
        code.push(0xc3);
        let p = file(wide, &blob, code);
        let dependency = dependency(
            wide,
            "kernel32.dll",
            0x6000_0000,
            &[
                (Some("GetProcessHeap"), Exported::Rva(0x1000)),
                (Some("Redirect"), Exported::Rva(0x1100)),
            ],
        );
        let mut dump = Dump::new(p, vec![dependency]);
        dump.target(blob.slot_of("GetProcessHeap"), 0x6000_1000);
        dump.target(blob.slot_of("Outside"), 0xdead0000);
        dump.target(blob.slot_of("Inside"), 0x6000_1200);
        dump.target(blob.slot_of("Redirect"), 0x6000_1100);
        dump.patch(0x6000_1100, &[0xeb, 0x10]);
        let mut env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
        assert!(matches!(
            env.slots()[0].binding,
            SlotBinding::Named {
                by: ProbeNameSource::LoaderExport { stub_hops: 0, .. },
                ..
            }
        ));
        for (name, reason) in [
            ("Outside", UnboundReason::OutsideModules),
            ("Inside", UnboundReason::NotAnExport),
            ("Redirect", UnboundReason::ExportRedirected),
        ] {
            let slot = env
                .slots()
                .iter()
                .find(|s| s.iat_va == base(wide) + u64::from(blob.slot_of(name)))
                .unwrap();
            assert_eq!(slot.binding, SlotBinding::Unnamed { reason });
        }
        let report = probe_function(
            &mut env,
            &input(&dump.primary).with_unmodelled(UnmodelledPolicy::ContinueUnchecked),
        )
        .unwrap();
        assert_eq!(
            report.ending,
            ProbeEnding::StoppedAtUnboundSlot {
                iat_va: base(wide) + u64::from(blob.slot_of("Outside")),
                original_target: 0xdead0000,
                reason: UnboundReason::OutsideModules,
                call_site: site
            }
        );
        assert!(
            report
                .findings
                .entries
                .iter()
                .any(|f| f.code == "PE0347" && f.severity == crate::diagnostics::Severity::Note)
        );
    }
}

#[test]
fn t_q2_q5_forwarders_loader_precedence_and_agreement_fallback() {
    for (loader_name, forward, expected_under, agreement) in [
        (
            "RtlAllocateHeap",
            "ntdll.RtlAllocateHeap",
            Some("ntdll!RtlAllocateHeap"),
            NameAgreement::Agree,
        ),
        (
            "PrivateHeapAlloc",
            "ntdll.PrivateHeapAlloc",
            Some("kernel32!HeapAlloc"),
            NameAgreement::Agree,
        ),
        (
            "PrivateHeapAlloc",
            "ntdll.Other",
            None,
            NameAgreement::Disagree,
        ),
    ] {
        let blob = imports(true, &["HeapAlloc"]);
        let mut code = Vec::new();
        let site = call(&mut code, true, blob.slot_of("HeapAlloc"), false);
        code.push(0xc3);
        let p = file(true, &blob, code);
        let kernel = dependency(
            true,
            "kernel32.dll",
            0x6000_0000,
            &[(Some("HeapAlloc"), Exported::Forward(forward))],
        );
        let native = dependency(
            true,
            "ntdll.dll",
            0x6100_0000,
            &[(Some(loader_name), Exported::Rva(0x1000))],
        );
        let mut dump = Dump::new(p, vec![kernel, native]);
        dump.target(blob.slot_of("HeapAlloc"), 0x6100_1000);
        let mut env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
        let slot = &env.slots()[0];
        assert_eq!(slot.agreement, Some(agreement));
        let SlotBinding::Named { bound_as, .. } = &slot.binding else {
            panic!("named")
        };
        assert_eq!(bound_as.loader_name, format!("ntdll!{loader_name}"));
        assert_eq!(bound_as.shim_found_under.as_deref(), expected_under);
        assert_eq!(
            slot.imported_as.as_ref().unwrap().trampoline_name(),
            "HeapAlloc"
        );
        if agreement == NameAgreement::Disagree {
            let report = probe_function(&mut env, &input(&dump.primary)).unwrap();
            assert_eq!(
                report.ending,
                ProbeEnding::StoppedAtUnmodelledImport {
                    libraries: vec!["ntdll.dll".into()],
                    name: loader_name.into(),
                    call_site: site,
                    by_dispatcher: false,
                }
            );
            assert_eq!(report.calls[0].libraries, ["ntdll.dll"]);
        }
    }
}

#[test]
fn t_q3_own_iat_stubs_follow_at_most_four_hops() {
    for wide in [false, true] {
        for hops in [1usize, 4, 5] {
            let blob = imports(wide, &["GetProcessHeap"]);
            let p = file(wide, &blob, vec![0xc3]);
            let mut deps = Vec::new();
            for n in 0..hops {
                let own = imports(wide, &["GetProcessHeap"]);
                let mut code = Vec::new();
                // x86 fixture call() uses the primary's base; encode this module's stub separately.
                code.extend_from_slice(&[0xff, 0x25]);
                code.extend_from_slice(
                    &(if wide {
                        own.slot_of("GetProcessHeap") - 0x1006
                    } else {
                        0x6000_0000 + n as u32 * 0x10000 + own.slot_of("GetProcessHeap")
                    })
                    .to_le_bytes(),
                );
                let exports = fixture::build_export_blob(
                    0x3000,
                    "kernel32.dll",
                    1,
                    &[(Some("GetProcessHeap"), Exported::Rva(0x1000))],
                );
                deps.push(
                    PeProcess::from_bytes(
                        if n == 0 { "kernel32.dll" } else { "hop.dll" },
                        &pe(wide)
                            .image_base(0x6000_0000 + n as u64 * 0x10000)
                            .imports(&own)
                            .section(Section::text(code))
                            .exports(&exports)
                            .build(),
                    )
                    .unwrap(),
                );
            }
            deps.push(dependency(
                wide,
                "ntdll.dll",
                0x6100_0000,
                &[(Some("GetProcessHeap"), Exported::Rva(0x1000))],
            ));
            let mut dump = Dump::new(p, deps);
            dump.target(blob.slot_of("GetProcessHeap"), 0x6000_1000);
            for n in 0..hops {
                let own = imports(wide, &["GetProcessHeap"]);
                let to = if n + 1 == hops {
                    0x6100_1000u64
                } else {
                    0x6000_1000 + (n + 1) as u64 * 0x10000
                };
                dump.patch(
                    0x6000_0000 + n as u64 * 0x10000 + u64::from(own.slot_of("GetProcessHeap")),
                    &to.to_le_bytes()[..if wide { 8 } else { 4 }],
                );
            }
            let env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
            if hops <= 4 {
                assert!(
                    matches!(env.slots()[0].binding, SlotBinding::Named {by: ProbeNameSource::LoaderExport {stub_hops, ..}, ..} if stub_hops == hops as u8)
                );
                assert_eq!(env.slots()[0].agreement, Some(NameAgreement::Agree));
            } else {
                assert_eq!(
                    env.slots()[0].binding,
                    SlotBinding::Unnamed {
                        reason: UnboundReason::ExportRedirected
                    }
                );
            }
        }
    }
}

#[test]
fn t_q4_unresolved_delay_thunk_uses_the_directory() {
    for wide in [false, true] {
        let blob = fixture::build_delay_import_blob(
            0x2000,
            if wide { 8 } else { 4 },
            &[Library::new(
                "kernel32.dll",
                &[Wanted::Name("GetProcessHeap")],
            )],
        );
        let slot = base(wide) + u64::from(blob.slot_of("GetProcessHeap"));
        let mut thunk = if wide {
            let mut bytes = vec![0x48, 0x8d, 0x05];
            bytes.extend_from_slice(&((slot - (base(wide) + 0x1087)) as i32).to_le_bytes());
            bytes
        } else {
            let mut bytes = vec![0xb8];
            bytes.extend_from_slice(&(slot as u32).to_le_bytes());
            bytes
        };
        let next = 0x1080 + thunk.len() as u32 + 5;
        thunk.push(0xe9);
        thunk.extend_from_slice(&(0x10c0u32 - next).to_le_bytes());
        let mut code = vec![0xc3; 0x100];
        code[0x80..0x80 + thunk.len()].copy_from_slice(&thunk);
        let p = PeProcess::from_bytes(
            "delay.dll",
            &pe(wide)
                .section(Section::text(code))
                .delay_imports(&blob)
                .build(),
        )
        .unwrap();
        let mut dump = Dump::new(p, vec![]);
        dump.target(blob.slot_of("GetProcessHeap"), base(wide) + 0x1080);
        let env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
        assert!(env.slots()[0].delay_unresolved);
        assert!(matches!(
            env.slots()[0].binding,
            SlotBinding::Named {
                by: ProbeNameSource::ImportDirectory,
                ..
            }
        ));
        // An ordinary executable address is not an unresolved delay thunk.
        drop(env);
        dump.target(blob.slot_of("GetProcessHeap"), base(wide) + 0x1000);
        let env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
        assert!(!env.slots()[0].delay_unresolved);
        assert!(matches!(
            env.slots()[0].binding,
            SlotBinding::Unnamed { .. }
        ));
    }
}

#[test]
fn t_q6_witness_from_memory_appendix_or_file_and_no_lookup_table() {
    for wide in [false, true] {
        for appendix in [false, true] {
            let blob = imports(wide, &["GetProcessHeap"]);
            let p = file(wide, &blob, vec![0xc3]);
            let on_disk = ProbeEnvironment::new(&p, p.image()).unwrap();
            assert_eq!(on_disk.slots()[0].original_target, None);
            assert_eq!(on_disk.slots()[0].agreement, None);
            let dependency = dependency(
                wide,
                "kernel32.dll",
                0x6000_0000,
                &[(Some("GetProcessHeap"), Exported::Rva(0x1000))],
            );
            let mut dump = Dump::new(p, vec![dependency]);
            dump.target(blob.slot_of("GetProcessHeap"), 0x6000_1000);
            if appendix {
                let rebuilt = fixture::build_import_blob(
                    0x6000,
                    if wide { 8 } else { 4 },
                    &[Library::new(
                        "kernel32.dll",
                        &[Wanted::Name("GetProcessHeap")],
                    )],
                );
                let mut bytes = rebuilt.bytes.clone();
                // Producer metadata names the original FirstThunk, not a new guest IAT.
                bytes[16..20].copy_from_slice(&blob.iat_rva.to_le_bytes());
                dump.appendix = Some((0x6000, bytes));
                let headers =
                    crate::pe_image::mapped_headers(dump.memory.as_ref(), base(wide)).unwrap();
                let slot = base(wide) + u64::from(headers.directory_slot_rva(1).unwrap());
                dump.patch(slot, &0x6000u32.to_le_bytes());
            }
            let env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
            let slot = &env.slots()[0];
            assert_eq!(slot.agreement, Some(NameAgreement::Agree));
            assert_eq!(
                slot.imported_as.as_ref().unwrap().trampoline_name(),
                "GetProcessHeap"
            );
            if appendix {
                assert!(
                    !env.state
                        .executor
                        .vm_context
                        .engine
                        .memory
                        .is_mapped(base(wide) + 0x6000)
                );
            }
            // With OriginalFirstThunk absent there is no invented witness, but the slot survives.
            let descriptor = if appendix { 0x6000 } else { 0x2000 };
            if appendix {
                dump.appendix.as_mut().unwrap().1[..4].fill(0);
            } else {
                dump.patch(base(wide) + descriptor, &[0, 0, 0, 0]);
            }
            let env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
            assert_eq!(env.slots().len(), 1);
            assert!(env.slots()[0].imported_as.is_none());
            assert!(matches!(
                env.slots()[0].binding,
                SlotBinding::Named {
                    by: ProbeNameSource::LoaderExport { .. },
                    ..
                }
            ));
        }
    }
}

fn handler_process(code: Vec<u8>, blob: &ImportBlob, handler: u32, image_base: u64) -> PeProcess {
    let mut data = vec![0; 0x108];
    data[..12].copy_from_slice(&crate::function_map::test_image::pdata(&[(
        0x1000, 0x1080, 0x4100,
    )]));
    data[0x100..0x104].copy_from_slice(&[9, 0, 0, 0]);
    data[0x104..0x108].copy_from_slice(&handler.to_le_bytes());
    PeProcess::from_bytes(
        "handler.dll",
        &Fixture::x64()
            .image_base(image_base)
            .section(Section::text(code))
            .imports(blob)
            .section(Section::new(".pdata", 0x4000, 0xc000_0040, data))
            .directory(3, 0x4000, 12)
            .build(),
    )
    .unwrap()
}

#[test]
fn t_c6_c10_dispatcher_depth_and_call_site_are_separate_questions() {
    for direct in [false, true] {
        for policy in [UnmodelledPolicy::Stop, UnmodelledPolicy::ContinueUnchecked] {
            let blob = imports(true, &["MissingHandler"]);
            let mut code = vec![0x90; 0x200];
            code[..5].copy_from_slice(&[0x31, 0xc9, 0xf7, 0xf1, 0xc3]);
            let mut handler = vec![0x48, 0x83, 0xec, 0x28];
            let handler_call_rva = 0x1104;
            handler.extend_from_slice(&[0xff, 0x15]);
            handler.extend_from_slice(
                &(blob.slot_of("MissingHandler") - (handler_call_rva + 6)).to_le_bytes(),
            );
            handler.extend_from_slice(&[0x48, 0x83, 0xc4, 0x28, 0xc3]);
            code[0x100..0x100 + handler.len()].copy_from_slice(&handler);
            // Place the image near the trampoline band so a language-handler RVA
            // can name the import trampoline itself, without an in-image stub.
            let image_base = crate::address_space::DEFAULT_TRAMPOLINE_BASE - 0x10_0000;
            let p = handler_process(code, &blob, 0x1100, image_base);
            let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
            if direct {
                let address = env
                    .state
                    .win_state()
                    .trampolines
                    .address_of("MissingHandler")
                    .unwrap();
                let rva = u32::try_from(address - image_base).unwrap();
                env.state
                    .engine()
                    .memory
                    .write_code(image_base + 0x4104, &rva.to_le_bytes())
                    .unwrap();
                env.state.retake_snapshot();
            }
            assert_ne!(
                crate::winapi::exceptions::nested_sentinel(1),
                env.state.executor.vm_context.layout.return_sentinel()
            );
            let report = probe_function(&mut env, &input(&p).with_unmodelled(policy)).unwrap();
            assert_eq!(
                report.ending,
                ProbeEnding::StoppedAtUnmodelledImport {
                    libraries: vec!["kernel32.dll".into()],
                    name: "MissingHandler".into(),
                    call_site: image_base
                        + if direct {
                            0x1002
                        } else {
                            u64::from(handler_call_rva)
                        },
                    by_dispatcher: true,
                }
            );
            assert!(report.findings.entries.iter().any(|f| f.code == "PE0336" && f.severity == crate::diagnostics::Severity::Note));
            assert_eq!(report.reg_provenance.gpr, vec![Provenance::Run; 16]);
            assert!(env.state.win_state().run_records.assist.is_none());
        }
    }
}

#[test]
fn t_i7_a_resuming_raise_exception_restores_guest_registers_without_poison() {
    let blob = imports(true, &["RaiseException"]);
    let mut code = vec![0x90; 0x200];
    // A leaf language handler returns ContinueExecution (zero). It runs with
    // the dispatcher's registers; none of them may leak into the saved context.
    code[0x100..0x103].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    let mut body = vec![
        0xb9, 0x11, 0, 0, 0xe0, 0x31, 0xd2, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9,
    ];
    call(&mut body, true, blob.slot_of("RaiseException"), false);
    // Copy a volatile restored by the shim to RAX, while leaving RBX alone.
    body.extend_from_slice(&[0x48, 0x89, 0xc8, 0xc3]);
    code[..body.len()].copy_from_slice(&body);
    let p = handler_process(code, &blob, 0x1100, base(true));
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let report = probe_function(&mut env, &input(&p)).unwrap();
    assert_eq!(report.ending, ProbeEnding::Returned);
    assert_eq!(report.regs_after.gpr[0], 0xe0000011);
    assert_eq!(report.regs_after.gpr[3], report.regs_entry.gpr[3]);
    assert_eq!(report.reg_provenance.gpr[0], Provenance::Run);
    assert_eq!(report.reg_provenance.gpr[3], Provenance::Run);
    assert_eq!(report.calls.len(), 1);
    assert!(report.calls[0].resumed);
    assert_eq!(report.calls[0].returned, None);
}

#[test]
fn export_aliases_at_one_address_follow_name_table_order_and_agree() {
    let blob = imports(true, &["HeapAlloc"]);
    let p = file(true, &blob, vec![0xc3]);
    let dependency = dependency(
        true,
        "ntdll.dll",
        0x6000_0000,
        &[
            (Some("HeapAlloc"), Exported::Rva(0x1000)),
            (Some("A_PrivateAlias"), Exported::Rva(0x1000)),
        ],
    );
    let mut dump = Dump::new(p, vec![dependency]);
    dump.target(blob.slot_of("HeapAlloc"), 0x6000_1000);
    // Keep the EAT in ordinal order but put A_PrivateAlias first in the
    // name-pointer/ordinal tables, independently of the fixture builder.
    let pointers = dump.memory.read_u64(0x6000_3030).unwrap();
    dump.patch(0x6000_3030, &pointers.rotate_left(32).to_le_bytes());
    dump.patch(0x6000_3038, &[1, 0, 0, 0]);

    let env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
    let slot = &env.slots()[0];
    assert_eq!(slot.agreement, Some(NameAgreement::Agree));
    let SlotBinding::Named { bound_as, .. } = &slot.binding else {
        panic!("named")
    };
    assert_eq!(bound_as.loader_name, "ntdll!A_PrivateAlias");
    assert_eq!(
        bound_as.shim_found_under.as_deref(),
        Some("kernel32!HeapAlloc")
    );
}

#[test]
fn provenance_floor_boundaries_and_wrapped_markers_do_not_invent_sources() {
    use crate::winapi::ShimAbi;
    for wide in [false, true] {
        let blob = imports(wide, &["GetProcessHeap"]);
        let mut code = Vec::new();
        call(&mut code, wide, blob.slot_of("GetProcessHeap"), true);
        let p = file(wide, &blob, code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let negative_floor = if wide { u64::MAX - 0xffff } else { 0xffff0000 };
        for (answer, modelled) in [
            (0xffff, false),
            (0x10000, true),
            (negative_floor, true),
            (negative_floor + 1, false),
        ] {
            env.state
                .executor
                .environment
                .as_mut()
                .unwrap()
                .register("GetProcessHeap", ShimAbi::stdcall(0), move |_| Ok(answer))
                .unwrap();
            let report = probe_function(&mut env, &input(&p)).unwrap();
            assert_eq!(
                report.reg_provenance.gpr[0],
                if modelled {
                    Provenance::ShimReturn { call: 0 }
                } else {
                    Provenance::Run
                }
            );
        }
    }
    let mut assist = TrampolineAssist::new(true, 0x1000000, BTreeMap::new());
    for _ in 0..4097 {
        assist.begin(0, false, None, true);
    }
    assist.log[0].poisoned_gpr = 2;
    let value = u128::from(0x9115_0001u64);
    assert_eq!(
        provenance(&assist, value, false),
        Provenance::Poisoned { call: 0 }
    );
    assist.log[4096].poisoned_gpr = 2;
    assert_eq!(
        provenance(&assist, value, false),
        Provenance::Poisoned { call: 4096 }
    );
    assert_eq!(provenance(&assist, value + 1, false), Provenance::Run);
    assert_eq!(
        provenance(&assist, 0x9015_0000_0000_1000u128, true),
        Provenance::Run
    );
}

#[test]
fn an_uncapped_stop_site_and_cancel_cleanup_survive_an_empty_public_log() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let blob = imports(true, &["GetProcessHeap", "MissingModel"]);
    let mut code = Vec::new();
    for _ in 0..128 {
        call(&mut code, true, blob.slot_of("GetProcessHeap"), false);
    }
    let stop_site = call(&mut code, true, blob.slot_of("MissingModel"), false);
    code.push(0xc3);
    let p = file(true, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let input = input(&p).with_limits(ProbeLimits {
        max_calls_recorded: 0,
        ..ProbeLimits::default()
    });
    let polls = Arc::new(AtomicUsize::new(0));
    let options = ProbeOptions::new()
        .with_cancel(Arc::new(move || polls.fetch_add(1, Ordering::Relaxed) > 0));
    assert_eq!(
        probe_function_with(&mut env, &input, &options),
        Err(ProbeRefusal::Cancelled)
    );
    assert!(env.state.win_state().run_records.assist.is_none());
    let report = probe_function(&mut env, &input).unwrap();
    assert!(report.calls.is_empty());
    assert_eq!(report.calls_truncated, 129);
    assert!(
        matches!(report.ending, ProbeEnding::StoppedAtUnmodelledImport {call_site, ..} if call_site == stop_site)
    );
    assert_eq!(
        report.reg_provenance.gpr[0],
        Provenance::ShimReturn { call: 127 }
    );
}

#[test]
fn an_own_iat_stub_can_cross_a_captured_page_boundary() {
    for wide in [false, true] {
        let blob = imports(wide, &["GetProcessHeap"]);
        let p = file(wide, &blob, vec![0xc3]);
        let own = fixture::build_import_blob(
            0x2400,
            if wide { 8 } else { 4 },
            &[Library::new(
                "ntdll.dll",
                &[Wanted::Name("RtlAllocateHeap")],
            )],
        );
        let mut stub = vec![0xff, 0x25];
        let operand = if wide {
            own.slot_of("RtlAllocateHeap") - 0x2003
        } else {
            0x6000_0000 + own.slot_of("RtlAllocateHeap")
        };
        stub.extend_from_slice(&operand.to_le_bytes());
        let mut text = vec![0x90; 0x1000];
        text[0xffd..].copy_from_slice(&stub[..3]);
        let mut rdata = vec![0; 0x400];
        rdata[..3].copy_from_slice(&stub[3..]);
        rdata.extend_from_slice(&own.bytes);
        let exports = fixture::build_export_blob(
            0x3000,
            "kernel32.dll",
            1,
            &[(Some("GetProcessHeap"), Exported::Rva(0x1ffd))],
        );
        let kernel = PeProcess::from_bytes(
            "kernel32.dll",
            &pe(wide)
                .image_base(0x6000_0000)
                .section(Section::text(text))
                .section(Section::rdata(rdata))
                .directory(1, own.directory_rva, own.directory_size)
                .exports(&exports)
                .build(),
        )
        .unwrap();
        let native = dependency(
            wide,
            "ntdll.dll",
            0x6100_0000,
            &[(Some("RtlAllocateHeap"), Exported::Rva(0x1000))],
        );
        let mut dump = Dump::new(p, vec![kernel, native]);
        dump.target(blob.slot_of("GetProcessHeap"), 0x6000_1ffd);
        dump.patch(
            0x6000_0000 + u64::from(own.slot_of("RtlAllocateHeap")),
            &0x6100_1000u64.to_le_bytes()[..if wide { 8 } else { 4 }],
        );
        let env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
        let SlotBinding::Named {
            bound_as,
            by: ProbeNameSource::LoaderExport { stub_hops, .. },
        } = &env.slots()[0].binding
        else {
            panic!("loader export")
        };
        assert_eq!(*stub_hops, 1);
        assert_eq!(bound_as.loader_name, "ntdll!RtlAllocateHeap");
        assert_eq!(env.slots()[0].agreement, Some(NameAgreement::Agree));
    }
}

mod fix_tests;

mod s3_tests;

mod s3fix_tests;

mod s4_tests;

mod s5_tests;
