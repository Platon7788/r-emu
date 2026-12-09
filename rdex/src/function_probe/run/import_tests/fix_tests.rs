//! S2 review: metadata leniency, failed stores and nested error context.
use super::*;

#[test]
fn a_repaired_store_is_counted_once_after_success() {
    let mut code = vec![0x48, 0xb8];
    code.extend_from_slice(&0x10000u64.to_le_bytes());
    code.extend_from_slice(&[0xc7, 0, 0x44, 0x33, 0x22, 0x11, 0xc3]);
    let p = file(true, &imports(true, &[]), code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let layout = env.state.executor.vm_context.layout;
    let engine = env.state.engine();
    let sp = layout.stack().end() - 0x100;
    engine.reg_write(Register::RSP, sp);
    engine.memory.write_u64(sp, 0x1234).unwrap();
    let mut tracer = InstructionTracer::new(false);
    let mut filler = crate::zero_fill::ZeroPageFiller::new().enabled(true);
    let mut inner = ExecutionHooks::new(&p as &dyn ProcessTrait, &mut tracer, None);
    inner.zero_fill = Some(&mut filler);
    let checkpoint = Checkpoint::new(None);
    let bound_iat = BTreeSet::new();
    let mut hooks = ProbeHooks {
        inner,
        limits: ProbeLimits::default(),
        steps: 0,
        stop: None,
        stride: checkpoint.stride(CANCEL_STRIDE),
        work: Work::new(1 << 20, 1 << 20, None),
        regions: Regions {
            arena: (0, 0),
            stack: (layout.stack().base, layout.stack().end()),
            entry_sp: sp,
            image: (base(true), base(true) + 0x5000),
            heap: (0, 0),
            teb: (0, 0),
            peb: None,
        },
        writes: Vec::new(),
        write_index: BTreeMap::new(),
        last_write: None,
        writes_truncated: 0,
        pending_write: None,
        pending_bytes: Default::default(),
        args: Vec::new(),
        watch: None,
        hits: Vec::new(),
        next_hit: 0,
        calls_truncated: 0,
        api_steps: 0,
        first_calls: BTreeMap::new(),
        last_hit_site: 0,
        last_instruction: None,
        width: AddressWidth::Bits64,
        foreign_code: None,
        earlier: None,
        until: None,
        trampoline_band: (0, 0),
        bound_iat: &bound_iat,
    };
    engine
        .emu_start_with_hooks(base(true) + 0x1000, 0x1234, 0, 0, &mut hooks)
        .unwrap();
    hooks.complete_write();
    assert_eq!(engine.memory.read_u32(0x10000).unwrap(), 0x11223344);
    assert_eq!(hooks.work.bytes.get(), 4);
    assert_eq!(hooks.writes.len(), 1);
    assert_eq!(
        (hooks.writes[0].start, hooks.writes[0].end),
        (0x10000, 0x10004)
    );
}

#[test]
fn unreadable_dependency_does_not_refuse_other_probes() {
    for wide in [false, true] {
        let blob = imports(wide, &["GetProcessHeap", "Bad"]);
        let mut code = Vec::new();
        call(&mut code, wide, blob.slot_of("GetProcessHeap"), false);
        code.push(0xc3);
        code.resize(0x40, 0x90);
        call(&mut code, wide, blob.slot_of("Bad"), false);
        code.push(0xc3);
        let primary = file(wide, &blob, code);
        let good = dependency(
            wide,
            "kernel32.dll",
            0x6000_0000,
            &[(Some("GetProcessHeap"), Exported::Rva(0x1000))],
        );
        let mut dump = Dump::new(primary, vec![good]);
        let mut bad = dump.modules[1].clone();
        bad.name = "missing.dll".into();
        bad.base_address = 0x6200_0000;
        dump.modules.push(bad);
        dump.target(blob.slot_of("GetProcessHeap"), 0x6000_1000);
        dump.target(blob.slot_of("Bad"), 0x6200_1000);
        let mut env = ProbeEnvironment::new(&dump, dump.primary.image()).unwrap();
        assert_eq!(
            env.slots()[1].binding,
            SlotBinding::Unnamed {
                reason: UnboundReason::Unreadable
            }
        );
        let report = probe_function(&mut env, &input(&dump.primary)).unwrap();
        assert_eq!(report.ending, ProbeEnding::Returned);
        assert!(!report.findings.entries.iter().any(|f| f.code == "PE0348"));
        assert!(
            env.build_findings()
                .entries
                .iter()
                .any(|f| f.code == "PE0348" && f.subject.contains("missing.dll"))
        );
        let mut bad_input = input(&dump.primary);
        bad_input.entry_va += 0x40;
        let bad_report = probe_function(&mut env, &bad_input).unwrap();
        assert!(
            bad_report
                .findings
                .entries
                .iter()
                .any(|f| f.code == "PE0348")
        );
        assert!(matches!(
            bad_report.ending,
            ProbeEnding::StoppedAtUnboundSlot {
                reason: UnboundReason::Unreadable,
                ..
            }
        ));
        // Only foreign metadata is optional: corrupt the probed import read.
        let headers = crate::pe_image::mapped_headers(dump.memory.as_ref(), base(wide)).unwrap();
        dump.patch(
            base(wide) + u64::from(headers.directory_slot_rva(1).unwrap()),
            &0x9000u32.to_le_bytes(),
        );
        assert!(ProbeEnvironment::new(&dump, dump.primary.image()).is_err());
    }
}

fn resumed_store(read_only: bool) {
    let blob = imports(true, &[]);
    let mut code = vec![0x90; 0x200];
    code[..2].copy_from_slice(&[0x48, 0xb8]);
    // mov dword [rax], 11223344h; mov byte [rdx], 5Ah; ret.
    code[10..20].copy_from_slice(&[0xc7, 0, 0x44, 0x33, 0x22, 0x11, 0xc6, 2, 0x5a, 0xc3]);
    let mut handler = vec![0x48, 0xb8];
    handler.extend_from_slice(&(base(true) + 0x1010).to_le_bytes());
    handler.extend_from_slice(&[0x49, 0x89, 0x80, 0xf8, 0, 0, 0, 0x31, 0xc0, 0xc3]);
    code[0x100..0x100 + handler.len()].copy_from_slice(&handler);
    let p = handler_process(code, &blob, 0x1100, base(true));
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let fault = if read_only {
        base(true) + 0x2f00
    } else {
        env.state.arena_base + PAGE
    };
    env.state
        .engine()
        .memory
        .write_code(base(true) + 0x1002, &fault.to_le_bytes())
        .unwrap();
    env.state.retake_snapshot();
    let report = probe_function(
        &mut env,
        &input(&p).with_args(vec![ProbeArg::Int(0), ProbeArg::Sentinel]),
    )
    .unwrap();
    assert_eq!(report.ending, ProbeEnding::Returned);
    assert!(
        !report
            .writes
            .iter()
            .any(|w| w.start <= fault && fault < w.end),
        "faulting store was reported: {:?}",
        report.writes
    );
    let later = report.regs_entry.gpr[2];
    assert!(
        report
            .writes
            .iter()
            .any(|w| w.start == later && w.end == later + 1)
    );
    assert_eq!(env.state.engine().memory.read_u8(later).unwrap(), 0x5a);
}

#[test]
fn resumed_failed_guard_store_has_no_phantom_write() {
    resumed_store(false);
}

#[test]
fn resumed_failed_readonly_store_has_no_phantom_write() {
    resumed_store(true);
}

#[test]
fn a_function_pointer_global_is_not_a_bound_iat_slot() {
    for wide in [false, true] {
        let blob = imports(wide, &["GetProcessHeap"]);
        let mut code = Vec::new();
        call(&mut code, wide, 0x2f00, false);
        code.push(0xc3);
        let p = file(wide, &blob, code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let trampoline = env
            .state
            .win_state()
            .trampolines
            .address_of("GetProcessHeap")
            .unwrap();
        env.state
            .engine()
            .memory
            .write_code(
                base(wide) + 0x2f00,
                &trampoline.to_le_bytes()[..if wide { 8 } else { 4 }],
            )
            .unwrap();
        env.state.retake_snapshot();
        let report = probe_function(&mut env, &input(&p)).unwrap();
        assert_eq!(report.ending, ProbeEnding::Returned);
        assert_eq!(report.calls[0].iat_va, None);
    }
}

#[test]
fn a_faulting_memory_instruction_is_not_a_call_through_its_operand() {
    let blob = imports(true, &["MissingHandler"]);
    let mut code = vec![0x90; 0x200];
    code[..2].copy_from_slice(&[0xfe, 0x05]); // inc byte [rip + IAT] faults on read-only data.
    code[2..6].copy_from_slice(&(blob.slot_of("MissingHandler") - 0x1006).to_le_bytes());
    let image_base = crate::address_space::DEFAULT_TRAMPOLINE_BASE - 0x10_0000;
    let p = handler_process(code, &blob, 0x1100, image_base);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let trampoline = env
        .state
        .win_state()
        .trampolines
        .address_of("MissingHandler")
        .unwrap();
    env.state
        .engine()
        .memory
        .write_code(
            image_base + 0x4104,
            &u32::try_from(trampoline - image_base)
                .unwrap()
                .to_le_bytes(),
        )
        .unwrap();
    env.state.retake_snapshot();
    let report = probe_function(&mut env, &input(&p)).unwrap();
    assert!(matches!(
        report.ending,
        ProbeEnding::StoppedAtUnmodelledImport {
            by_dispatcher: true,
            ..
        }
    ));
    assert_eq!(report.calls[0].iat_va, None);
}

#[test]
fn nested_filter_error_keeps_the_outer_message_and_typed_cause() {
    use std::error::Error;
    let blob = imports(true, &["__C_specific_handler", "MissingModel"]);
    let mut code = vec![0x90; 0x300];
    code[..5].copy_from_slice(&[0x31, 0xc9, 0xf7, 0xf1, 0xc3]);
    code[0x100..0x102].copy_from_slice(&[0xff, 0x25]);
    code[0x102..0x106]
        .copy_from_slice(&(blob.slot_of("__C_specific_handler") - 0x1106).to_le_bytes());
    code[0x200..0x206].copy_from_slice(&[0x48, 0x83, 0xec, 0x28, 0xff, 0x15]);
    code[0x206..0x20a].copy_from_slice(&(blob.slot_of("MissingModel") - 0x120a).to_le_bytes());
    code[0x20a..0x20f].copy_from_slice(&[0x48, 0x83, 0xc4, 0x28, 0xc3]);
    let p = handler_process(code, &blob, 0x1100, base(true));
    let mut executor = FunctionExecutor::new(&p).unwrap();
    executor.install_windows_environment().unwrap();
    executor.bind_pe_imports(p.image()).unwrap();
    let engine = &mut executor.vm_context.engine;
    let table: Vec<_> = [1u32, 0x1000, 0x1004, 0x1200, 0x1040]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    engine
        .memory
        .write_code(base(true) + 0x4108, &table)
        .unwrap();
    let mut tracer = InstructionTracer::new(false);
    let mut hooks = ExecutionHooks::new(&p, &mut tracer, None);
    hooks.environment = executor.environment.as_mut();
    let error =
        ExecutionController::execute_guest_with_outcome(engine, base(true) + 0x1000, 0, &mut hooks)
            .unwrap_err();
    let typed = error.downcast_ref::<GuestCallFailed>().unwrap();
    assert_eq!(typed.no_model().name, "MissingModel");
    assert!(
        typed
            .source()
            .unwrap()
            .downcast_ref::<crate::winapi::NoModel>()
            .is_some()
    );
    let handler = base(true) + 0x1100;
    let fault = base(true) + 0x1002;
    let filter = base(true) + 0x1200;
    assert_eq!(
        error.to_string(),
        format!(
            "Emulation error: Hook error: the language handler at {handler:#x} of the frame at pc {fault:#x} (guest-call depth 1) failed: Hook error: the __except filter at {filter:#x} (scope 0) (guest-call depth 2) failed: Hook error: {}",
            typed.no_model()
        )
    );
}
