//! S3: real guest faults, REP work/cancel bounds and completed-write evidence.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn finding(report: &ProbeReport, code: &str, severity: crate::diagnostics::Severity) {
    assert!(
        report
            .findings
            .entries
            .iter()
            .any(|f| f.code == code && f.severity == severity),
        "missing {code}: {:?}",
        report.findings
    );
}

#[test]
fn t_u1_u2_e1_e2_faults_keep_their_kind_and_site() {
    for wide in [false, true] {
        let b = base(wide);
        let mut load = if wide { vec![0x48, 0xa1] } else { vec![0xa1] };
        load.extend_from_slice(&0x10u64.to_le_bytes()[..if wide { 8 } else { 4 }]);
        load.push(0xc3);
        let mut store = vec![0xb8];
        // Use a zero-extended pointer on both architectures (x64 base needs MOVABS).
        if wide {
            store = vec![0x48, 0xb8];
        }
        store.extend_from_slice(&(b + 0x2f00).to_le_bytes()[..if wide { 8 } else { 4 }]);
        let store_at = b + 0x1000 + store.len() as u64;
        store.extend_from_slice(&[0xc6, 0, 1, 0xc3]);
        for (code, ending) in [
            (
                load,
                ProbeEnding::UnmappedAccess {
                    address: 0x10,
                    at: b + 0x1000,
                    kind: AccessKind::Read,
                },
            ),
            (
                store,
                ProbeEnding::GuestException {
                    code: STATUS_ACCESS_VIOLATION,
                    at: store_at,
                    depth: 0,
                },
            ),
            (
                vec![0x31, 0xc9, 0xf7, 0xf1, 0xc3],
                ProbeEnding::GuestException {
                    code: 0xc0000094,
                    at: b + 0x1002,
                    depth: 0,
                },
            ),
            (
                vec![0xcc, 0xc3],
                ProbeEnding::GuestException {
                    code: 0x80000003,
                    at: b + 0x1000,
                    depth: 0,
                },
            ),
        ] {
            let p = file(wide, &imports(wide, &[]), code);
            let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
            let report = probe_function(&mut env, &input(&p)).unwrap();
            assert_eq!(report.ending, ending);
            assert_eq!(report.bytes_written, 0);
            assert!(report.writes.is_empty());
            assert_eq!(report.sp_after_minus_entry, None);
        }
    }
}

fn rep_process(wide: bool, opcode: &[u8]) -> PeProcess {
    let mut code = opcode.to_vec();
    code.push(0xc3);
    file(wide, &imports(wide, &[]), code)
}

fn prepare_rep(env: &mut ProbeEnvironment<'_>, p: &PeProcess, value: u8) -> ProbeInput<'static> {
    for address in [0x10000, 0x30000] {
        let engine = env.state.engine();
        engine
            .memory
            .map(address, 0x10000, Permission::READ | Permission::WRITE)
            .unwrap();
        engine.memory.write(address, &vec![value; 0x10000]).unwrap();
    }
    env.state.retake_snapshot();
    let mut input = input(p).with_limits(ProbeLimits {
        max_accesses: 4096,
        max_bytes_written: 8192,
        ..ProbeLimits::default()
    });
    input.sentinels.kind = SentinelKind::Plain;
    for (register, value) in &mut input.sentinels.plain_gpr {
        *value = match *register {
            0 => 0,
            1 => u64::MAX,
            6 => 0x30000,
            7 => 0x10000,
            _ => *value,
        };
    }
    input
}

#[test]
fn t_s3_rep_stosb_obeys_the_byte_bound_inside_one_instruction() {
    for wide in [false, true] {
        let p = rep_process(wide, &[0xf3, 0xaa]);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let mut input = prepare_rep(&mut env, &p, 1);
        input.limits.max_bytes_written = 1024;
        let report = probe_function(&mut env, &input).unwrap();
        assert_eq!(
            report.ending,
            ProbeEnding::WorkLimit {
                bound: WorkBound::BytesWritten,
                count: 1025,
                at: base(wide) + 0x1000
            }
        );
        assert_eq!(report.steps, 1);
        assert_eq!(report.bytes_written, 1024);
        assert_eq!(report.accesses, 1025);
        assert_eq!(report.writes.len(), 1);
        assert_eq!(
            (report.writes[0].start, report.writes[0].end),
            (0x10000, 0x10400)
        );
        assert_eq!(env.state.engine().memory.read_u8(0x103ff).unwrap(), 0);
        assert_eq!(env.state.engine().memory.read_u8(0x10400).unwrap(), 1);
        finding(&report, "PE0344", crate::diagnostics::Severity::Degraded);
    }
}

#[test]
fn t_s4_s5_read_only_rep_forms_obey_the_access_bound() {
    for wide in [false, true] {
        for opcode in [[0xf2, 0xae], [0xf3, 0xa6], [0xf3, 0xad]] {
            let p = rep_process(wide, &opcode);
            let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
            let input = prepare_rep(&mut env, &p, 1);
            let report = probe_function(&mut env, &input).unwrap();
            assert_eq!(
                report.ending,
                ProbeEnding::WorkLimit {
                    bound: WorkBound::Accesses,
                    count: 4097,
                    at: base(wide) + 0x1000
                }
            );
            assert_eq!(report.steps, 1);
            assert_eq!(report.accesses, 4097);
            assert_eq!(report.bytes_written, 0);
            assert!(report.writes.is_empty());
            assert_eq!(env.state.engine().memory.read_u8(0x10000).unwrap(), 1);
            finding(&report, "PE0344", crate::diagnostics::Severity::Degraded);
        }
    }
}

#[test]
fn writes_and_reads_share_the_access_budget_and_fetches_do_not_count() {
    for wide in [false, true] {
        let p = rep_process(wide, &[0xf3, 0xaa]);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let mut input = prepare_rep(&mut env, &p, 1);
        input.limits.max_accesses = 100;
        let r = probe_function(&mut env, &input).unwrap();
        assert_eq!(
            r.ending,
            ProbeEnding::WorkLimit {
                bound: WorkBound::Accesses,
                count: 101,
                at: base(wide) + 0x1000
            }
        );
        assert_eq!(r.bytes_written, 100);
        // NOPs fetch and execute but consume no data access. RET reads once.
        let p = file(wide, &imports(wide, &[]), vec![0x90, 0x90, 0xc3]);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let r = probe_function(
            &mut env,
            &super::input(&p).with_limits(ProbeLimits {
                max_accesses: 1,
                ..ProbeLimits::default()
            }),
        )
        .unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        assert_eq!(r.accesses, 1);
    }
}

fn second_ask() -> (ProbeOptions, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    (
        ProbeOptions::new()
            .with_cancel(Arc::new(move || seen.fetch_add(1, Ordering::Relaxed) != 0)),
        count,
    )
}

#[test]
fn t_k4_k7_cancel_interrupts_write_and_read_only_rep() {
    for wide in [false, true] {
        for write in [false, true] {
            let p = rep_process(wide, if write { &[0xf3, 0xaa] } else { &[0xf2, 0xae] });
            let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
            let mut input = prepare_rep(&mut env, &p, 1);
            input.limits.max_accesses = 10000;
            let (options, asks) = second_ask();
            assert_eq!(
                probe_function_with(&mut env, &input, &options),
                Err(ProbeRefusal::Cancelled)
            );
            assert_eq!(asks.load(Ordering::Relaxed), 2);
            assert!(env.state.win_state().run_records.assist.is_none());
            let engine = env.state.engine();
            assert_eq!(engine.reg_read(Register::RDI), 0x10000 + 4095);
            let mut bytes = vec![0; 4097];
            engine.memory.read(0x10000, &mut bytes).unwrap();
            assert_eq!(&bytes[..4095], &vec![if write { 0 } else { 1 }; 4095]);
            assert_eq!(&bytes[4095..], &[1, 1]);
        }
    }
}

fn filter_environment_code(filter: &[u8]) -> (PeProcess, Vec<u8>) {
    let blob = imports(true, &["__C_specific_handler"]);
    let mut code = vec![0x90; 0x300];
    code[..5].copy_from_slice(&[0x31, 0xc9, 0xf7, 0xf1, 0xc3]);
    code[0x100..0x102].copy_from_slice(&[0xff, 0x25]);
    code[0x102..0x106]
        .copy_from_slice(&(blob.slot_of("__C_specific_handler") - 0x1106).to_le_bytes());
    code[0x200..0x200 + filter.len()].copy_from_slice(filter);
    let p = handler_process(code, &blob, 0x1100, base(true));
    let table = [1u32, 0x1000, 0x1004, 0x1200, 0x1040]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    (p, table)
}

fn install_filter(env: &mut ProbeEnvironment<'_>, table: &[u8]) {
    env.state
        .engine()
        .memory
        .write_code(base(true) + 0x4108, table)
        .unwrap();
    env.state.retake_snapshot();
}

#[test]
fn t_s2_k3_nested_filter_stop_and_cancel_beat_outer_hook_errors() {
    let (p, table) = filter_environment_code(&[0xeb, 0xfe]);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    install_filter(&mut env, &table);
    let input = input(&p).with_limits(ProbeLimits {
        max_steps: 100,
        ..ProbeLimits::default()
    });
    let r = probe_function(&mut env, &input).unwrap();
    assert_eq!(r.ending, ProbeEnding::StepLimit { steps: 100 });
    assert!(r.calls.iter().any(|c| c.modelled == CallModel::Dispatcher));
    finding(&r, "PE0337", crate::diagnostics::Severity::Degraded);
    let (options, asks) = second_ask();
    assert_eq!(
        probe_function_with(&mut env, &input, &options),
        Err(ProbeRefusal::Cancelled)
    );
    assert_eq!(asks.load(Ordering::Relaxed), 2);
}

fn peb_read(wide: bool) -> Vec<u8> {
    if wide {
        vec![
            0x65, 0x48, 0x8b, 4, 0x25, 0x60, 0, 0, 0, 0x48, 0x8b, 0x40, 0x20, 0xc3,
        ]
    } else {
        vec![0x64, 0xa1, 0x30, 0, 0, 0, 0x8b, 0x40, 0x10, 0xc3]
    }
}

#[test]
fn t_p1_peb_refusal_keeps_the_field_and_instruction_including_nested_calls() {
    for wide in [false, true] {
        let p = file(wide, &imports(wide, &[]), peb_read(wide));
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let r = probe_function(&mut env, &input(&p)).unwrap();
        assert_eq!(
            r.ending,
            ProbeEnding::EnvironmentRefused {
                at: base(wide) + 0x1000 + if wide { 9 } else { 6 },
                what: EnvironmentRefusal::PebField {
                    field: "PEB.ProcessParameters".into()
                },
            }
        );
        finding(&r, "PE0345", crate::diagnostics::Severity::Note);
    }
    let (p, table) = filter_environment_code(&peb_read(true));
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    install_filter(&mut env, &table);
    let r = probe_function(&mut env, &input(&p)).unwrap();
    assert_eq!(
        r.ending,
        ProbeEnding::EnvironmentRefused {
            at: base(true) + 0x1209,
            what: EnvironmentRefusal::PebField {
                field: "PEB.ProcessParameters".into()
            },
        }
    );
}

#[test]
fn fatal_and_unbound_syscall_records_survive_nested_runs() {
    for wide in [false, true] {
        for nested in [false, true].into_iter().filter(|nested| wide || !nested) {
            // A 32-bit guest has no system-call instruction: `SYSCALL` is
            // `#UD` there and `INT 0x80` an access violation, as on the host
            // (`int_vector_host_oracle.rs`). Its system calls go through
            // `Wow64Transition`, so only the fatal half runs at x86.
            for fatal in [false, true].into_iter().filter(|fatal| wide || *fatal) {
                let code = if fatal {
                    vec![0xb9, 2, 0, 0, 0, 0xcd, 0x29, 0xc3]
                } else {
                    vec![0xb8, 0xad, 0xde, 0, 0, 0x0f, 0x05, 0xc3]
                };
                let (p, table) = if nested {
                    filter_environment_code(&code)
                } else {
                    (file(wide, &imports(wide, &[]), code), vec![])
                };
                let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
                if nested {
                    install_filter(&mut env, &table);
                }
                let r = probe_function(&mut env, &input(&p)).unwrap();
                let site = base(wide) + if nested { 0x1205 } else { 0x1005 };
                assert_eq!(
                    r.ending,
                    if fatal {
                        ProbeEnding::FastFail { code: 2, at: site }
                    } else {
                        ProbeEnding::EnvironmentRefused {
                            at: site,
                            what: EnvironmentRefusal::UnboundSyscall { number: 0xdead },
                        }
                    }
                );
            }
        }
    }
}

#[test]
fn native_syscall_uses_the_instruction_site() {
    let p = file(
        true,
        &imports(true, &[]),
        vec![0xb8, 0xad, 0xde, 0, 0, 0x0f, 0x05, 0xc3],
    );
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    assert_eq!(
        probe_function(&mut env, &input(&p)).unwrap().ending,
        ProbeEnding::EnvironmentRefused {
            at: base(true) + 0x1005,
            what: EnvironmentRefusal::UnboundSyscall { number: 0xdead },
        }
    );
}

#[test]
fn t_w1_coalesces_adjacency_but_not_a_gap_for_scratch_and_image() {
    for wide in [false, true] {
        for image in [false, true] {
            for gap in [false, true] {
                let mut code = if wide {
                    vec![]
                } else {
                    vec![0x8b, 0x4c, 0x24, 4]
                };
                // Out of order, including a bridge from two ranges into one.
                for offset in if gap { vec![5, 0] } else { vec![8, 0, 4] } {
                    code.extend_from_slice(&[0xc7, 0x41, offset, 1, 0, 0, 0]);
                }
                code.push(0xc3);
                let p = PeProcess::from_bytes(
                    "writes.dll",
                    &pe(wide)
                        .section(Section::text(code))
                        .section(Section::new(".data", 0x3000, 0xc0000040, vec![0; 64]))
                        .build(),
                )
                .unwrap();
                let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
                let input = input(&p).with_args(vec![if image {
                    ProbeArg::Int(base(wide) + 0x3000)
                } else {
                    ProbeArg::Sentinel
                }]);
                let r = probe_function(&mut env, &input).unwrap();
                assert_eq!(r.ending, ProbeEnding::Returned);
                assert_eq!(r.writes.len(), if gap { 2 } else { 1 });
                let start = if image {
                    base(wide) + 0x3000
                } else {
                    env.state.arena_base + 80 * 0x2000 + 0x800
                };
                let ranges: Vec<_> = r.writes.iter().map(|w| (w.start, w.end)).collect();
                assert_eq!(
                    ranges,
                    if gap {
                        vec![(start, start + 4), (start + 5, start + 9)]
                    } else {
                        vec![(start, start + 12)]
                    }
                );
                for w in &r.writes {
                    assert_eq!(
                        w.region,
                        if image {
                            WriteRegion::Image {
                                rva: (w.start - base(wide)) as u32,
                            }
                        } else {
                            WriteRegion::Scratch { slot: 80 }
                        }
                    );
                }
                if !gap {
                    assert_eq!(r.writes[0].first_step, if wide { 1 } else { 2 });
                }
            }
        }
    }
}

#[test]
fn t_w2_stack_boundary_and_a_crossing_store_are_classified_per_region() {
    for wide in [false, true] {
        // Write the same byte at SP, then below SP. Keep the return value intact.
        let p = file(
            wide,
            &imports(wide, &[]),
            vec![
                0x8a, 4, 0x24, 0x88, 4, 0x24, 0xc6, 0x44, 0x24, 0xff, 1, 0xc3,
            ],
        );
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let r = probe_function(&mut env, &input(&p)).unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        let sp = r.regs_entry.gpr[4];
        assert!(
            r.writes
                .iter()
                .any(|w| w.start == sp && w.region == WriteRegion::ArgumentArea)
        );
        assert!(
            r.writes
                .iter()
                .any(|w| w.start == sp - 1 && w.region == WriteRegion::OwnFrame)
        );
        // A two-byte store straddling SP must still preserve that distinction.
        let p = file(
            wide,
            &imports(wide, &[]),
            vec![
                0x66, 0x8b, 0x44, 0x24, 0xff, 0x66, 0x89, 0x44, 0x24, 0xff, 0xc3,
            ],
        );
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let r = probe_function(&mut env, &input(&p)).unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        assert_eq!(r.writes.len(), 2);
        assert_eq!(r.bytes_written, 2);
    }
}

#[test]
fn t_w3_shim_teb_writes_are_not_guest_instruction_writes() {
    for wide in [false, true] {
        let blob = imports(wide, &["SetLastError", "GetLastError"]);
        let mut code = if wide {
            vec![0xb9, 0x34, 0x12, 0, 0]
        } else {
            vec![0x68, 0x34, 0x12, 0, 0]
        };
        call(&mut code, wide, blob.slot_of("SetLastError"), false);
        call(&mut code, wide, blob.slot_of("GetLastError"), false);
        code.push(0xc3);
        let p = file(wide, &blob, code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let r = probe_function(&mut env, &input(&p)).unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        assert_eq!(r.regs_after.gpr[0], 0x1234);
        assert!(r.writes.iter().all(|w| w.region == WriteRegion::OwnFrame));
    }
}

#[test]
fn t_w4_log_cap_counts_omissions_but_keeps_full_byte_and_access_counts() {
    for wide in [false, true] {
        let mut code = if wide {
            vec![]
        } else {
            vec![0x8b, 0x4c, 0x24, 4]
        };
        for offset in [0, 8, 16, 24, 32, 1] {
            code.extend_from_slice(&[0xc6, 0x41, offset, 1]);
        }
        code.push(0xc3);
        let p = file(wide, &imports(wide, &[]), code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let r = probe_function(
            &mut env,
            &input(&p)
                .with_args(vec![ProbeArg::Sentinel])
                .with_limits(ProbeLimits {
                    max_writes_recorded: 2,
                    ..ProbeLimits::default()
                }),
        )
        .unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        assert_eq!(r.writes.len(), 2);
        assert_eq!(r.writes_truncated, 3);
        assert_eq!(r.bytes_written, 6);
        assert_eq!(r.accesses, if wide { 7 } else { 8 });
        finding(&r, "PE0340", crate::diagnostics::Severity::Degraded);
        assert!(r.findings.entries.iter().any(|f| f.code == "PE0340"
            && f.message
                == "3 additional completed guest writes were omitted from the public log"));
    }
}

#[test]
fn nested_rep_byte_stop_keeps_its_typed_ending() {
    let mut code = vec![0x48, 0xbf];
    code.extend_from_slice(&0x10000u64.to_le_bytes());
    code.extend_from_slice(&[0xb9, 0, 0, 0, 0x40, 0xf3, 0xaa, 0xc3]);
    let (p, table) = filter_environment_code(&code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    install_filter(&mut env, &table);
    let mut input = prepare_rep(&mut env, &p, 1);
    input.limits.max_bytes_written = 1024;
    let r = probe_function(&mut env, &input).unwrap();
    assert!(matches!(r.ending, ProbeEnding::WorkLimit {
        bound: WorkBound::BytesWritten, count: 1025, at,
    } if at == base(true) + 0x120f));
    assert_eq!(r.bytes_written, 1024);
    assert_eq!(env.state.engine().memory.read_u8(0x10400).unwrap(), 1);
}

#[test]
fn zero_memory_budgets_and_zero_write_log_cap_remain_distinct() {
    let p = file(true, &imports(true, &[]), vec![0xc6, 1, 0x5a, 0xc3]);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let base_input = input(&p).with_args(vec![ProbeArg::Sentinel]);
    for bound in [WorkBound::BytesWritten, WorkBound::Accesses] {
        let mut input = base_input.clone();
        match bound {
            WorkBound::BytesWritten => input.limits.max_bytes_written = 0,
            WorkBound::Accesses => input.limits.max_accesses = 0,
        }
        let r = probe_function(&mut env, &input).unwrap();
        assert_eq!(
            r.ending,
            ProbeEnding::WorkLimit {
                bound,
                count: 1,
                at: base(true) + 0x1000
            }
        );
        assert_eq!(r.bytes_written, 0);
        assert_eq!(r.accesses, 1);
        assert!(r.writes.is_empty());
        assert_eq!(
            env.state
                .engine()
                .memory
                .read_u8(r.regs_entry.gpr[1])
                .unwrap(),
            0
        );
    }
    let mut input = base_input;
    input.limits.max_writes_recorded = 0;
    let r = probe_function(&mut env, &input).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    assert_eq!(r.bytes_written, 1);
    assert_eq!(r.writes_truncated, 1);
    assert!(r.writes.is_empty());
    finding(&r, "PE0340", crate::diagnostics::Severity::Degraded);
}

#[test]
fn unrelated_hook_error_is_engine_stopped_even_if_it_mentions_known_stops() {
    for wide in [false, true] {
        let blob = imports(wide, &["GetProcessHeap"]);
        let mut code = vec![];
        call(&mut code, wide, blob.slot_of("GetProcessHeap"), true);
        let p = file(wide, &blob, code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        env.state
            .executor
            .environment
            .as_mut()
            .unwrap()
            .register("GetProcessHeap", crate::winapi::ShimAbi::stdcall(0), |_| {
                Err(remu64::EmulatorError::HookError(
                    "PEB.ProcessParameters; INT 0x29; unhandled Windows syscall 0xdead".into(),
                ))
            })
            .unwrap();
        env.state.retake_snapshot();
        let r = probe_function(&mut env, &input(&p)).unwrap();
        assert!(matches!(
            r.ending,
            ProbeEnding::EngineStopped {
                reason: EngineStopReason {
                    kind: EngineStopKind::Hook,
                    ..
                },
                ..
            }
        ));
        finding(&r, "PE0343", crate::diagnostics::Severity::Degraded);
    }
}

#[test]
fn owned_run_clears_fatal_and_syscall_records_without_snapshot_restore() {
    for fatal in [false, true] {
        let code = if fatal {
            vec![0xb9, 2, 0, 0, 0, 0xcd, 0x29, 0xc3]
        } else {
            vec![0xb8, 0xad, 0xde, 0, 0, 0x0f, 0x05, 0xc3]
        };
        let p = file(true, &imports(true, &[]), code);
        let mut executor = FunctionExecutor::new(&p).unwrap();
        executor.install_windows_environment().unwrap();
        let engine = &mut executor.vm_context.engine;
        let mut tracer = InstructionTracer::new(false);
        let mut hooks = ExecutionHooks::new(&p, &mut tracer, None);
        hooks.environment = executor.environment.as_mut();
        assert!(
            ExecutionController::execute_guest_with_outcome(
                engine,
                base(true) + 0x1000,
                0,
                &mut hooks
            )
            .is_err()
        );
        let records = &hooks.environment.as_ref().unwrap().state().run_records;
        assert_eq!(records.fatal.is_some(), fatal);
        assert_eq!(records.unbound_syscall.is_some(), !fatal);
        engine
            .memory
            .write_code(base(true) + 0x1000, &[0x90])
            .unwrap();
        ExecutionController::execute_guest_with_outcome(
            engine,
            base(true) + 0x1000,
            base(true) + 0x1001,
            &mut hooks,
        )
        .unwrap()
        .require_return()
        .unwrap();
        let records = &hooks.environment.as_ref().unwrap().state().run_records;
        assert!(records.fatal.is_none());
        assert!(records.unbound_syscall.is_none());
    }
}

#[test]
fn high_syscall_identifier_is_refused_without_truncating_or_lookup() {
    let mut code = vec![0x48, 0xb8];
    code.extend_from_slice(&0x1_0000_0055u64.to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05, 0xc3]);
    let p = file(true, &imports(true, &[]), code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    env.state
        .executor
        .environment
        .as_mut()
        .unwrap()
        .bind_syscall(0x1_0000_0055, "GetProcessHeap")
        .unwrap();
    let r = probe_function(&mut env, &input(&p)).unwrap();
    assert_eq!(
        r.ending,
        ProbeEnding::EnvironmentRefused {
            at: base(true) + 0x100a,
            what: EnvironmentRefusal::InvalidSyscallNumber {
                number: 0x1_0000_0055
            }
        }
    );
}

#[test]
fn shim_refusals_are_typed_at_source_and_reset_between_runs() {
    use crate::winapi::ShimRefusalReason;
    for wide in [false, true] {
        for (api, args, reason) in [
            (
                "HeapAlloc",
                vec![ProbeArg::Int(0x1234), ProbeArg::Int(0), ProbeArg::Int(16)],
                ShimRefusalReason::UnknownHeapHandle,
            ),
            (
                "HeapSize",
                vec![ProbeArg::Int(0x1234), ProbeArg::Int(0), ProbeArg::Int(16)],
                ShimRefusalReason::UnknownHeapHandle,
            ),
            (
                "DuplicateHandle",
                vec![ProbeArg::Int(0); 7],
                ShimRefusalReason::ForeignProcess,
            ),
            (
                "CloseHandle",
                vec![ProbeArg::Int(0x1234)],
                ShimRefusalReason::UnknownObjectHandle,
            ),
            (
                "LocalFree",
                vec![ProbeArg::Sentinel],
                ShimRefusalReason::NotALiveBlock,
            ),
            (
                "free",
                vec![ProbeArg::Sentinel],
                ShimRefusalReason::NotALiveBlock,
            ),
            (
                "CoTaskMemRealloc",
                vec![ProbeArg::Sentinel, ProbeArg::Int(16)],
                ShimRefusalReason::NotALiveBlock,
            ),
            (
                "LoadLibraryA",
                vec![ProbeArg::Sentinel],
                ShimRefusalReason::ModuleNotInProcess,
            ),
        ] {
            let blob = imports(wide, &[api]);
            let mut code = vec![];
            let at = call(&mut code, wide, blob.slot_of(api), true);
            let p = file(wide, &blob, code);
            let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
            let i = input(&p).with_args(args);
            let r = probe_function(&mut env, &i).unwrap();
            assert_eq!(
                r.ending,
                ProbeEnding::ShimRefused {
                    at,
                    api: api.into(),
                    reason
                }
            );
            finding(&r, "PE0349", crate::diagnostics::Severity::Note);
            assert_eq!(r, probe_function(&mut env, &i).unwrap());
        }
    }
}

#[test]
fn nested_unhandled_and_unsupported_keep_their_typed_causes() {
    let (p, table) = filter_environment_code(&[0x31, 0xc0, 0x89, 0x00, 0xc3]);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    install_filter(&mut env, &table);
    // The image's frame is searchable again; this filter declines the nested
    // AV so its ultimate unhandled ending retains the unmapped access kind.
    let code = [
        0x48, 0x8b, 0x01, 0x81, 0x38, 0x05, 0, 0, 0xc0, 0x74, 5, 0x31, 0xc0, 0x89, 0x00, 0xc3,
        0x31, 0xc0, 0xc3,
    ];
    env.state
        .engine()
        .memory
        .write_code(base(true) + 0x1200, &code)
        .unwrap();
    env.state.retake_snapshot();
    let r = probe_function(&mut env, &input(&p)).unwrap();
    assert!(
        matches!(
            r.ending,
            ProbeEnding::UnmappedAccess {
                address: 0,
                kind: AccessKind::Write,
                ..
            }
        ),
        "{:?}",
        r.ending
    );
    assert!(!r.findings.entries.iter().any(|f| f.code == "PE0343"));
    assert_eq!(r.handler_runs.len() as u64, r.guest_handler_dispatches);
    assert!(r.handler_runs.iter().all(|h| h.registration.is_some()));
    let (p, table) = filter_environment_code(&[0x62, 0xf1, 0x74, 0x09, 0x58, 0xc2, 0xc3]);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    install_filter(&mut env, &table);
    let r = probe_function(&mut env, &input(&p)).unwrap();
    assert!(
        matches!(r.ending,ProbeEnding::UnsupportedInstruction {at,..} if at==base(true)+0x1200)
    );
    // Masked EVEX is a decoded encoding the engine explicitly does not model.
    for wide in [false, true] {
        let p = file(
            wide,
            &imports(wide, &[]),
            vec![0x62, 0xf1, 0x74, 0x09, 0x58, 0xc2, 0xc3],
        );
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let r = probe_function(&mut env, &input(&p)).unwrap();
        assert!(
            matches!(r.ending, ProbeEnding::UnsupportedInstruction { at, .. } if at == base(wide) + 0x1000),
            "{:?}",
            r.ending
        );
    }
}

#[test]
fn far_transfer_refusal_is_an_unsupported_instruction_not_a_fourth_channel() {
    for wide in [false, true] {
        let mut code = if wide { vec![0x48, 0xb8] } else { vec![0xb8] };
        code.extend_from_slice(&(base(wide) + 0x2f00).to_le_bytes()[..if wide { 8 } else { 4 }]);
        let at = base(wide) + 0x1000 + code.len() as u64;
        code.extend_from_slice(&[0xff, 0x28]);
        let p = file(wide, &imports(wide, &[]), code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        env.state
            .engine()
            .memory
            .write_code(base(wide) + 0x2f00, &[0, 0x10, 0, 0, 0x77, 0x77])
            .unwrap();
        env.state.retake_snapshot();
        let r = probe_function(&mut env, &input(&p)).unwrap();
        assert!(
            matches!(r.ending,ProbeEnding::UnsupportedInstruction {at:a,kind:crate::winapi::UnsupportedInstructionKind::CodeWidthChange,..} if a==at),
            "{:?}",
            r.ending
        );
    }
}

#[test]
fn absent_get_module_handles_return_null_inside_probes() {
    for wide in [false, true] {
        for (api, mode) in [
            ("GetModuleHandleW", 0),
            ("GetModuleHandleExW", 1),
            ("GetModuleHandleExW", 2),
        ] {
            let blob = imports(wide, &[api]);
            let mut code = vec![];
            call(&mut code, wide, blob.slot_of(api), true);
            let p = file(wide, &blob, code);
            let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
            let name = base(wide) + 0x2f00;
            let out = env.state.arena_base + 82 * 0x2000 + 0x800;
            let bytes: Vec<u8> = "absent.dll"
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            env.state.engine().memory.write_code(name, &bytes).unwrap();
            env.state
                .engine()
                .memory
                .write_code(out, &[0xff; 8])
                .unwrap();
            let (teb, layout) = {
                let state = env.state.win_state();
                (state.teb, state.teb_layout)
            };
            crate::winapi::last_error::set(env.state.engine(), &layout, teb, 999).unwrap();
            env.state.retake_snapshot();
            let args = match mode {
                0 => vec![ProbeArg::Int(name)],
                1 => vec![ProbeArg::Int(0), ProbeArg::Int(name), ProbeArg::Int(out)],
                _ => vec![ProbeArg::Int(4), ProbeArg::Int(0x12345), ProbeArg::Int(out)],
            };
            let r = probe_function(&mut env, &input(&p).with_args(args)).unwrap();
            assert_eq!(
                r.ending,
                ProbeEnding::Returned,
                "wide={wide}, api={api}, mode={mode}"
            );
            assert_eq!(r.regs_after.gpr[0], 0);
            assert_eq!(
                crate::winapi::last_error::get(env.state.engine(), &layout, teb).unwrap(),
                126
            );
            if mode != 0 {
                let value = if wide {
                    env.state.engine().memory.read_u64(out).unwrap()
                } else {
                    u64::from(env.state.engine().memory.read_u32(out).unwrap())
                };
                assert_eq!(
                    value, 0,
                    "GetModuleHandleEx must clear the nonzero output HMODULE"
                );
            }
        }
    }
}

#[test]
fn an_always_faulting_x64_filter_stops_at_the_guest_call_depth_bound() {
    let (p, table) = filter_environment_code(&[0x31, 0xc0, 0xf7, 0xf0]);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    install_filter(&mut env, &table);
    let report = probe_function(&mut env, &input(&p)).unwrap();
    match report.ending {
        ProbeEnding::EngineStopped { reason, .. } => {
            assert_eq!(reason.kind, EngineStopKind::Hook);
            assert!(
                reason.message.contains("guest calls are nested 16 deep"),
                "{}",
                reason.message
            );
        }
        other => panic!("depth bound must refuse the recursion: {other:?}"),
    }
    assert!(
        env.state
            .win_state()
            .run_records
            .handler_registration
            .is_none()
    );
    assert!(env.state.win_state().run_records.handler_role.is_none());
}

#[test]
fn source_error_ids_survive_wrapping_and_do_not_match_equal_messages() {
    use crate::winapi::probe_assist::{RunRecords, source_error_id, source_error_message};
    let mut records = RunRecords::default();
    let (first, id) = records.tag_error(remu64::EmulatorError::HookError("same message".into()));
    let (second, other) =
        records.tag_error(remu64::EmulatorError::HookError("same message".into()));
    assert_ne!(id, other);
    assert_eq!(source_error_message(&first), source_error_message(&second));
    assert_ne!(source_error_id(&first), source_error_id(&second));
    assert_eq!(source_error_id(&id.wrap("new diagnostic text")), Some(id));
    assert_eq!(
        source_error_id(&remu64::EmulatorError::HookError("same message".into())),
        None
    );
}

#[test]
fn a_nonprobe_model_refusal_has_no_invented_zero_call_site() {
    let blob = imports(true, &["GetModuleHandleW"]);
    let name = base(true) + 0x2f00;
    let mut code = vec![0x48, 0xb9];
    code.extend_from_slice(&name.to_le_bytes());
    call(&mut code, true, blob.slot_of("GetModuleHandleW"), true);
    let process = file(true, &blob, code);
    let mut executor = FunctionExecutor::new(&process).unwrap();
    executor.install_windows_environment().unwrap();
    executor.bind_pe_imports(process.image()).unwrap();
    let bytes: Vec<u8> = "api-ms-win-unknown-contract-l1-1-0.dll"
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    executor
        .vm_context
        .engine
        .memory
        .write_code(name, &bytes)
        .unwrap();
    assert!(
        executor
            .execute_function(process.image().base() + 0x1000, vec![])
            .is_err()
    );
    let refusal = executor
        .windows_environment()
        .unwrap()
        .state()
        .run_records
        .shim_refusal
        .as_ref()
        .unwrap();
    assert_eq!(refusal.at, None);
}

#[test]
fn returned_wins_over_caught_refusal_and_success_clears_it() {
    for wide in [false, true] {
        let blob = imports(wide, &["GetProcessHeap"]);
        let mut code = vec![];
        call(&mut code, wide, blob.slot_of("GetProcessHeap"), true);
        let p = file(wide, &blob, code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        env.state
            .executor
            .environment
            .as_mut()
            .unwrap()
            .register(
                "GetProcessHeap",
                crate::winapi::ShimAbi::stdcall(0),
                |call| {
                    let _caught = call.refuse(
                        crate::winapi::ShimRefusalReason::UnknownHeapHandle,
                        "caught",
                    );
                    Ok(7)
                },
            )
            .unwrap();
        env.state.retake_snapshot();
        let r = probe_function(&mut env, &input(&p)).unwrap();
        assert_eq!(r.ending, ProbeEnding::Returned);
        assert!(
            env.state
                .executor
                .environment
                .as_ref()
                .unwrap()
                .state()
                .run_records
                .shim_refusal
                .is_none()
        );
    }
}
#[test]
fn handler_trace_cap_retains_dispatch_count() {
    let (p, table) = filter_environment_code(&[0x31, 0xc0, 0xc3]);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    install_filter(&mut env, &table);
    let mut i = input(&p);
    i.limits.max_calls_recorded = 0;
    let r = probe_function(&mut env, &i).unwrap();
    assert!(r.handler_runs.is_empty());
    assert!(r.handler_runs_truncated > 0);
    assert_eq!(r.handler_runs_truncated, r.guest_handler_dispatches);
}

#[test]
fn refusal_site_through_bound_syscall_and_operand_kind_are_typed() {
    let p = file(
        true,
        &imports(true, &[]),
        vec![0xb8, 0x55, 0, 0, 0, 0x0f, 0x05, 0xc3],
    );
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    let environment = env.state.executor.environment.as_mut().unwrap();
    environment.bind_syscall(0x55, "HeapAlloc").unwrap();
    env.state.retake_snapshot();
    let r = probe_function(&mut env, &input(&p)).unwrap();
    assert!(
        matches!(r.ending,ProbeEnding::ShimRefused{at,..} if at==base(true)+0x1005),
        "{:?}",
        r.ending
    );
    let blob = imports(true, &["GetProcessHeap"]);
    let mut code = vec![];
    call(&mut code, true, blob.slot_of("GetProcessHeap"), true);
    let p = file(true, &blob, code);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    env.state
        .executor
        .environment
        .as_mut()
        .unwrap()
        .register("GetProcessHeap", crate::winapi::ShimAbi::stdcall(0), |_| {
            Err(remu64::EmulatorError::UnsupportedOperandType)
        })
        .unwrap();
    env.state.retake_snapshot();
    let r = probe_function(&mut env, &input(&p)).unwrap();
    assert!(matches!(
        r.ending,
        ProbeEnding::UnsupportedInstruction {
            kind: crate::winapi::UnsupportedInstructionKind::NotImplemented,
            ..
        }
    ));
}
#[test]
fn guest_handler_catches_fault_after_refusal_and_returns() {
    let (p, mut table) = filter_environment_code(&[0xb8, 1, 0, 0, 0, 0xc3]);
    let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
    env.state
        .executor
        .environment
        .as_mut()
        .unwrap()
        .bind_syscall(0x55, "GetProcessHeap")
        .unwrap();
    let code = vec![0xb8, 0x55, 0, 0, 0, 0x0f, 0x05, 0xc3];
    env.state
        .engine()
        .memory
        .write_code(base(true) + 0x1000, &code)
        .unwrap();
    env.state
        .engine()
        .memory
        .write_code(base(true) + 0x1040, &[0xb8, 7, 0, 0, 0, 0xc3])
        .unwrap();
    table[8..12].copy_from_slice(&0x1020u32.to_le_bytes());
    install_filter(&mut env, &table);
    env.state
        .executor
        .environment
        .as_mut()
        .unwrap()
        .register(
            "GetProcessHeap",
            crate::winapi::ShimAbi::stdcall(0),
            |call| {
                let _refusal = call.refuse(
                    crate::winapi::ShimRefusalReason::UnknownHeapHandle,
                    "caught by guest filter",
                );
                Err(remu64::EmulatorError::UnmappedMemory {
                    address: 0,
                    size: 4,
                    kind: AccessKind::Write,
                })
            },
        )
        .unwrap();
    env.state.retake_snapshot();
    let r = probe_function(&mut env, &input(&p)).unwrap();
    assert_eq!(r.ending, ProbeEnding::Returned);
    assert_eq!(r.regs_after.gpr[0], 7);
}

#[test]
fn unresolved_api_set_name_is_not_reported_as_an_absent_literal_module() {
    for wide in [false, true] {
        let blob = imports(wide, &["GetModuleHandleW"]);
        let mut code = vec![];
        call(&mut code, wide, blob.slot_of("GetModuleHandleW"), true);
        let p = file(wide, &blob, code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        let name: Vec<u8> = "api-ms-win-unknown-contract-l1-1-0.dll"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        env.state
            .engine()
            .memory
            .write_code(base(wide) + 0x2f00, &name)
            .unwrap();
        env.state.retake_snapshot();
        let r = probe_function(
            &mut env,
            &input(&p).with_args(vec![ProbeArg::Int(base(wide) + 0x2f00)]),
        )
        .unwrap();
        assert!(matches!(
            r.ending,
            ProbeEnding::ShimRefused {
                reason: crate::winapi::ShimRefusalReason::UnresolvedModuleName,
                ..
            }
        ));
    }
}

#[test]
fn stale_source_records_cannot_replace_returned_or_an_unrelated_engine_error() {
    for unrelated in [false, true] {
        let blob = imports(true, &["GetProcessHeap"]);
        let mut code = vec![];
        call(&mut code, true, blob.slot_of("GetProcessHeap"), true);
        let p = file(true, &blob, code);
        let mut env = ProbeEnvironment::new(&p, p.image()).unwrap();
        env.state
            .executor
            .environment
            .as_mut()
            .unwrap()
            .register(
                "GetProcessHeap",
                crate::winapi::ShimAbi::stdcall(0),
                move |call| {
                    let _caught = call.refuse(
                        crate::winapi::ShimRefusalReason::UnknownHeapHandle,
                        "earlier caught refusal",
                    );
                    let records = &mut call.state_mut().run_records;
                    records.unsupported = Some((
                        None,
                        "earlier instruction".into(),
                        crate::winapi::UnsupportedInstructionKind::NotImplemented,
                    ));
                    records.unsupported_error =
                        crate::winapi::probe_assist::source_error_id(&_caught);
                    if unrelated {
                        Err(remu64::EmulatorError::HookError(
                            "later unrelated error".into(),
                        ))
                    } else {
                        Ok(7)
                    }
                },
            )
            .unwrap();
        env.state.retake_snapshot();
        let r = probe_function(&mut env, &input(&p)).unwrap();
        if unrelated {
            assert!(
                matches!(
                    r.ending,
                    ProbeEnding::EngineStopped {
                        reason: EngineStopReason {
                            kind: EngineStopKind::Hook,
                            ..
                        },
                        ..
                    }
                ),
                "{:?}",
                r.ending
            );
        } else {
            assert_eq!(r.ending, ProbeEnding::Returned);
        }
    }
}
