//! Synthetic PE functions: frame layout, restoration, stops and cancellation.

use super::*;
use crate::function_map::test_image::{self, CODE, RDATA};
use crate::pe_process::PeProcess;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) fn process(wide: bool, code: &[u8]) -> PeProcess {
    let file = test_image::build_file(
        wide,
        &[
            (".text", 0x1000, CODE, code.to_vec()),
            (".rdata", 0x2000, RDATA, vec![0; 16]),
        ],
        &[],
        0x1000,
    );
    PeProcess::from_bytes("probe-fixture.dll", &file).expect("synthetic process loads")
}

fn input(process: &PeProcess) -> ProbeInput<'static> {
    ProbeInput::new(
        process.image().base() + 0x1000,
        if process.image().is_64_bit() {
            ProbeAbi::Win64
        } else {
            ProbeAbi::Cdecl
        },
    )
}

/// The guest picks RSP, so the report's arithmetic on it must hold for every
/// value: this function returns with RSP at 1 << 63.
#[test]
fn a_function_returning_with_an_extreme_stack_pointer_is_reported() {
    let mut code = vec![0x48, 0x8b, 0x0c, 0x24]; // mov rcx, [rsp]
    code.extend([0x48, 0xb8]); // mov rax, imm64
    code.extend((1u64 << 63).to_le_bytes());
    code.extend([0x48, 0x89, 0xc4]); // mov rsp, rax
    code.extend([0xff, 0xe1]); // jmp rcx
    let process = process(true, &code);
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let report = probe_function(&mut env, &input(&process)).unwrap();
    assert_eq!(report.ending, ProbeEnding::Returned);
    assert!(report.callee_pop().is_some());
}

#[test]
fn t_r0_sentinel_literals_and_guarded_scratch_slots() {
    let defaults = ProbeSentinels::default();
    assert_eq!(defaults.kind, SentinelKind::ScratchPointers);
    assert_eq!(defaults.stack_words, 8);
    assert_eq!(defaults.plain_gpr[0], (0, 0x5EED_0000_5EED_0000));
    assert_eq!(defaults.plain_gpr[3], (3, 0x5EED_0000_5EED_0300));
    assert_eq!(defaults.xmm.len(), 16);
    assert_eq!(defaults.xmm[0].1, 0x5EED_0000_5EED_1000_5EED_0000_5EED_1000);
    for wide in [false, true] {
        let process = process(wide, &[0xC3]);
        let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
        let base = env.state.arena_base;
        let report = probe_function(&mut env, &input(&process)).unwrap();
        let mut values = BTreeSet::new();
        for (i, value) in report.regs_entry.gpr.iter().enumerate() {
            if i == 4 {
                continue;
            }
            assert_eq!(*value, base + i as u64 * 0x2000 + 0x800);
            assert!(values.insert(*value));
        }
        for i in 0..112u64 {
            assert!(env.state.engine().memory.is_mapped(base + i * 0x2000));
            assert!(
                !env.state
                    .engine()
                    .memory
                    .is_mapped(base + i * 0x2000 + 0x1000)
            );
        }
        assert_eq!(report.stack_entry[0], base + 16 * 0x2000 + 0x800);
    }
}

/// The gate's runtime canary: keep this name stable.
#[test]
fn t_r1_returns_its_first_argument() {
    for wide in [false, true] {
        let code: &[u8] = if wide {
            &[0x48, 0x89, 0xC8, 0xC3]
        } else {
            &[0x8B, 0x44, 0x24, 4, 0xC3]
        };
        let process = process(wide, code);
        let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
        for kind in [SentinelKind::Plain, SentinelKind::ScratchPointers] {
            let mut input = input(&process).with_args(vec![ProbeArg::Int(0x1234)]);
            input.sentinels.kind = kind;
            let report = probe_function(&mut env, &input).unwrap();
            assert_eq!(report.ending, ProbeEnding::Returned);
            assert_eq!(report.regs_after.gpr[0], 0x1234);
            if kind == SentinelKind::Plain {
                assert_eq!(
                    report.regs_after.gpr[3],
                    if wide {
                        0x5EED_0000_5EED_0300
                    } else {
                        0x5EED_0300
                    } + report.sentinel_base
                );
            }
            for i in 1..report.regs_after.gpr.len() {
                if i != 4 {
                    assert_eq!(
                        report.regs_after.gpr[i], report.regs_entry.gpr[i],
                        "register {i}"
                    );
                }
            }
            assert_eq!(report.callee_pop(), Some(0));
            assert!(
                report
                    .reg_provenance
                    .gpr
                    .iter()
                    .all(|p| *p == Provenance::Run)
            );
            assert_eq!(report, probe_function(&mut env, &input).unwrap());
        }
    }
}

#[test]
fn t_r2_stdcall_pops_twelve_bytes() {
    let process = process(false, &[0xC2, 12, 0]);
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let input = ProbeInput::new(process.image().base() + 0x1000, ProbeAbi::Stdcall)
        .with_args(vec![ProbeArg::Int(1), ProbeArg::Int(2), ProbeArg::Int(3)]);
    let report = probe_function(&mut env, &input).unwrap();
    assert_eq!(report.ending, ProbeEnding::Returned);
    assert_eq!(report.sp_after_minus_entry, Some(16));
    assert_eq!(report.callee_pop(), Some(12));
}

#[test]
fn t_r3_push_pop_preserves_register_and_records_own_frame() {
    for wide in [false, true] {
        let code: &[u8] = &[0x53, 0xBB, 1, 0, 0, 0, 0x5B, 0xC3];
        let process = process(wide, code);
        let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
        let report = probe_function(&mut env, &input(&process)).unwrap();
        assert_eq!(report.ending, ProbeEnding::Returned);
        assert_eq!(report.regs_after.gpr[3], report.regs_entry.gpr[3]);
        assert_eq!(report.writes.len(), 1);
        assert_eq!(report.writes[0].region, WriteRegion::OwnFrame);
    }
}

#[test]
fn t_r4_scratch_is_zeroed_restored_and_guarded() {
    for wide in [false, true] {
        // mov ecx,[esp+4] (x86); mov eax,[ecx+8]; inc eax; mov [ecx+8],eax; ret.
        // Read the cell changed by the previous run, so retaining the arena
        // across snapshot restore changes the next answer from one to two.
        let mut code = if wide {
            Vec::new()
        } else {
            vec![0x8B, 0x4C, 0x24, 4]
        };
        code.extend_from_slice(&[0x8B, 0x41, 8, 0xFF, 0xC0, 0x89, 0x41, 8, 0xC3]);
        let guard_offset = code.len() as u64;
        if !wide {
            code.extend_from_slice(&[0x8B, 0x4C, 0x24, 4]);
        }
        code.extend_from_slice(&[0xC7, 0x81, 0x00, 0x09, 0, 0, 1, 0, 0, 0, 0xC3]);
        let process = process(wide, &code);
        let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
        let mut input = input(&process).with_args(vec![ProbeArg::Sentinel]);
        let first = probe_function(&mut env, &input).unwrap();
        assert_eq!(first.ending, ProbeEnding::Returned);
        assert_eq!(first.regs_after.gpr[0], 1);
        assert_eq!(first.writes[0].region, WriteRegion::Scratch { slot: 80 });
        assert_eq!(first, probe_function(&mut env, &input).unwrap());
        input.entry_va += guard_offset;
        let report = probe_function(&mut env, &input).unwrap();
        assert!(
            matches!(report.ending, ProbeEnding::UnmappedAccess { kind: AccessKind::Write, address, .. }
            if address == env.state.arena_base + 80 * 0x2000 + 0x1100),
            "{:?}",
            report.ending
        );
        assert!(
            report.writes.is_empty(),
            "the guard-page store did not complete"
        );
        assert_eq!(report.bytes_written, 0);
    }
}

#[test]
fn t_s1_counts_exactly_the_instructions_before_the_stop() {
    for wide in [false, true] {
        for (code, limit, returned) in [
            (&[0xEB, 0xFE][..], 100, false),
            (&[0x90, 0x90, 0xC3][..], 3, true),
            (&[0x90, 0x90, 0xC3][..], 2, false),
        ] {
            let process = process(wide, code);
            let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
            let mut input = input(&process);
            input.limits.max_steps = limit;
            let report = probe_function(&mut env, &input).unwrap();
            assert_eq!(report.steps, limit);
            if !returned {
                assert!(
                    report
                        .findings
                        .iter()
                        .any(|finding| finding.code == "PE0337")
                );
            }
            assert_eq!(
                report.ending,
                if returned {
                    ProbeEnding::Returned
                } else {
                    ProbeEnding::StepLimit { steps: limit }
                }
            );
        }
    }
}

#[test]
fn t_x_refuses_the_wrong_abi_noncode_and_excessive_limits() {
    for wide in [false, true] {
        let process = process(wide, &[0xC3]);
        let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
        let mut bad = input(&process);
        bad.entry_va = process.image().base() + 0x2000;
        assert!(matches!(
            probe_function(&mut env, &bad),
            Err(ProbeRefusal::EntryNotExecutable { .. })
        ));
        bad = input(&process);
        bad.abi = if wide {
            ProbeAbi::Cdecl
        } else {
            ProbeAbi::Win64
        };
        assert!(matches!(
            probe_function(&mut env, &bad),
            Err(ProbeRefusal::AbiNotForWidth { .. })
        ));
        for limit in 0..6 {
            let mut bad = input(&process);
            match limit {
                0 => bad.limits.max_steps = PROBE_MAX_STEPS_CEILING + 1,
                1 => bad.limits.max_bytes_written = PROBE_MAX_BYTES_WRITTEN_CEILING + 1,
                2 => bad.limits.max_accesses = PROBE_MAX_ACCESSES_CEILING + 1,
                3 => bad.limits.max_writes_recorded = PROBE_MAX_WRITES_RECORDED_CEILING + 1,
                4 => bad.limits.max_calls_recorded = PROBE_MAX_CALLS_RECORDED_CEILING + 1,
                _ => bad.sentinels.stack_words = PROBE_MAX_STACK_WORDS + 1,
            }
            assert!(matches!(
                probe_function(&mut env, &bad),
                Err(ProbeRefusal::LimitAboveCeiling { limit: name, .. })
                    if name == [ProbeLimitName::MaxSteps, ProbeLimitName::MaxBytesWritten,
                        ProbeLimitName::MaxAccesses, ProbeLimitName::MaxWritesRecorded,
                        ProbeLimitName::MaxCallsRecorded, ProbeLimitName::StackWords][limit]
            ));
        }
        let mut ceiling = input(&process);
        ceiling.limits = ProbeLimits {
            max_steps: PROBE_MAX_STEPS_CEILING,
            max_bytes_written: PROBE_MAX_BYTES_WRITTEN_CEILING,
            max_accesses: PROBE_MAX_ACCESSES_CEILING,
            max_writes_recorded: PROBE_MAX_WRITES_RECORDED_CEILING,
            max_calls_recorded: PROBE_MAX_CALLS_RECORDED_CEILING,
        };
        ceiling.sentinels.stack_words = PROBE_MAX_STACK_WORDS;
        assert_eq!(
            probe_function(&mut env, &ceiling).unwrap().ending,
            ProbeEnding::Returned
        );
        let mut bad = input(&process);
        bad.args = vec![ProbeArg::Sentinel; 33];
        assert!(matches!(
            probe_function(&mut env, &bad),
            Err(ProbeRefusal::TooManyArguments { .. })
        ));
    }
}

#[test]
fn t_k_cancel_is_sticky_and_never_returns_a_partial_report() {
    for wide in [false, true] {
        let process = process(wide, &[0xEB, 0xFE]);
        let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
        for threshold in [0, 3] {
            let asks = Arc::new(AtomicUsize::new(0));
            let count = asks.clone();
            let options = ProbeOptions::new().with_cancel(Arc::new(move || {
                count.fetch_add(1, Ordering::Relaxed) == threshold
            }));
            assert!(matches!(
                probe_function_with(&mut env, &input(&process), &options),
                Err(ProbeRefusal::Cancelled)
            ));
        }
    }
}

#[test]
fn t_k_no_cancel_never_cancel_and_a_cancel_after_the_last_ask_agree() {
    let process = process(true, &[0xC3]);
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let input = input(&process);
    let plain = probe_function(&mut env, &input).unwrap();
    let never = ProbeOptions::new().with_cancel(Arc::new(|| false));
    assert_eq!(
        plain,
        probe_function_with(&mut env, &input, &never).unwrap()
    );
    let asks = Arc::new(AtomicUsize::new(0));
    let count = asks.clone();
    let late = ProbeOptions::new()
        .with_cancel(Arc::new(move || count.fetch_add(1, Ordering::Relaxed) > 0));
    assert_eq!(plain, probe_function_with(&mut env, &input, &late).unwrap());
    assert_eq!(asks.load(Ordering::Relaxed), 1);
}

#[test]
fn t_d2_restores_tsc_and_cow_writes_between_distinct_probes() {
    // rdtsc; ret. B writes RAX to its scratch page, mutates flags and consumes TSC.
    let process = process(
        true,
        &[0x0F, 0x31, 0xC3, 0x48, 0x89, 0x01, 0xF9, 0x0F, 0x31, 0xC3],
    );
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let a = input(&process);
    let first = probe_function(&mut env, &a).unwrap();
    let mut b = a.clone();
    b.entry_va += 3;
    assert_eq!(
        probe_function(&mut env, &b).unwrap().ending,
        ProbeEnding::Returned
    );
    assert_eq!(first, probe_function(&mut env, &a).unwrap());
}

#[test]
fn t_d2_heapalloc_and_rdtsc_repeat_after_an_intervening_allocation() {
    let process = process(true, &[0xCC; 256]);
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let heap = env.state.win_state().heap.handle();
    let alloc = env
        .state
        .win_state()
        .trampolines
        .address_of("HeapAlloc")
        .unwrap();
    let body = |size: u32| {
        let mut code = vec![0x48, 0x83, 0xEC, 0x28, 0x48, 0xB9];
        code.extend_from_slice(&heap.to_le_bytes());
        code.extend_from_slice(&[0x31, 0xD2, 0x41, 0xB8]);
        code.extend_from_slice(&size.to_le_bytes());
        code.extend_from_slice(&[0x49, 0xBB]);
        code.extend_from_slice(&alloc.to_le_bytes());
        code.extend_from_slice(&[
            0x41, 0xFF, 0xD3, 0x48, 0x89, 0xC3, 0x0F, 0x31, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ]);
        code
    };
    let a = input(&process);
    let mut b = a.clone();
    b.entry_va += 128;
    env.state
        .engine()
        .memory
        .write_code(a.entry_va, &body(32))
        .unwrap();
    env.state
        .engine()
        .memory
        .write_code(b.entry_va, &body(64))
        .unwrap();
    env.state.retake_snapshot();
    let first = probe_function(&mut env, &a).unwrap();
    assert_eq!(first.ending, ProbeEnding::Returned);
    assert_ne!(first.regs_after.gpr[3], 0);
    assert_eq!(
        env.state
            .win_state()
            .heap
            .block_size(first.regs_after.gpr[3]),
        Some(32)
    );
    assert_eq!(
        probe_function(&mut env, &b).unwrap().ending,
        ProbeEnding::Returned
    );
    assert_eq!(first, probe_function(&mut env, &a).unwrap());
}

#[test]
fn t_d3_drops_unwind_entries_created_after_the_snapshot() {
    use crate::winapi::unwind::UnwindTable;
    let process = process(true, &[0xC3]);
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let original = UnwindTable {
        directory_rva: 0x2000,
        entries: Vec::new(),
    };
    env.state
        .win_state()
        .unwind_tables
        .insert(0x10000, original.clone());
    env.state.retake_snapshot();
    env.state
        .win_state()
        .unwind_tables
        .insert(0x20000, original.clone());
    env.state.restore();
    assert_eq!(env.state.win_state().unwind_tables.len(), 1);
    assert_eq!(
        env.state.win_state().unwind_tables.get(&0x10000),
        Some(&original)
    );
}

#[test]
fn t_d3_a_guest_write_to_pdata_cannot_change_the_next_probes_dispatch() {
    let base = 0x1_4000_0000u64;
    let mut code = vec![0xCC; 0x200];
    // A: mov dword [rip+disp32], 0 (the unwind RVA); jmp B.
    code[..2].copy_from_slice(&[0xC7, 0x05]);
    code[2..6].copy_from_slice(&(0x2008i32 - 0x100A).to_le_bytes());
    code[6..10].fill(0);
    code[10..12].copy_from_slice(&[0xEB, 0x34]);
    // B: xor ecx,ecx; div ecx; ret.
    code[0x40..0x45].copy_from_slice(&[0x31, 0xC9, 0xF7, 0xF1, 0xC3]);
    // Language handler: advance the saved context past div and continue.
    let mut handler = vec![0x48, 0xB8];
    handler.extend_from_slice(&(base + 0x1044).to_le_bytes());
    handler.extend_from_slice(&[0x49, 0x89, 0x80, 0xF8, 0, 0, 0, 0x31, 0xC0, 0xC3]);
    code[0x100..0x100 + handler.len()].copy_from_slice(&handler);
    let mut data = vec![0; 0x200];
    data[..12].copy_from_slice(&test_image::pdata(&[(0x1000, 0x1080, 0x2100)]));
    data[0x100..0x108].copy_from_slice(&[9, 0, 0, 0, 0, 0x11, 0, 0]);
    let file = test_image::build_file(
        true,
        &[
            (".text", 0x1000, CODE, code),
            (".pdata", 0x2000, 0xC000_0040, data),
        ],
        &[(3, 0x2000, 12)],
        0x1000,
    );
    let process = PeProcess::from_bytes("writable-pdata.dll", &file).unwrap();
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let a = input(&process);
    let mut b = a.clone();
    b.entry_va += 0x40;
    let expected = probe_function(&mut env, &b).unwrap();
    assert_eq!(expected.ending, ProbeEnding::Returned);
    let changed = probe_function(&mut env, &a).unwrap();
    assert_ne!(changed.ending, ProbeEnding::Returned);
    assert_eq!(probe_function(&mut env, &b).unwrap(), expected);
}

#[test]
fn t_d4_restores_closed_handles_and_allocator_state() {
    use crate::winapi::object::{CreateOutcome, HandleStatus};
    let process = process(true, &[0xC3]);
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let CreateOutcome::Created(handle) = env
        .state
        .win_state()
        .objects
        .create_event(true, false, None)
    else {
        panic!("event creation failed");
    };
    let close = env
        .state
        .win_state()
        .trampolines
        .address_of("CloseHandle")
        .unwrap();
    let mut code = vec![0x48, 0x83, 0xEC, 0x28, 0x48, 0xB8];
    code.extend_from_slice(&close.to_le_bytes());
    code.extend_from_slice(&[0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
    let a = input(&process).with_args(vec![ProbeArg::Int(handle)]);
    env.state
        .engine()
        .memory
        .write_code(a.entry_va, &code)
        .unwrap();
    env.state
        .engine()
        .memory
        .write_code(a.entry_va + 128, &[0xC3])
        .unwrap();
    env.state.retake_snapshot();
    assert_eq!(
        probe_function(&mut env, &a).unwrap().ending,
        ProbeEnding::Returned
    );
    assert_eq!(
        env.state.win_state().objects.status(handle),
        HandleStatus::Closed
    );
    let after_close = env
        .state
        .win_state()
        .objects
        .create_event(true, false, None);
    let mut b = input(&process);
    b.entry_va += 128;
    assert_eq!(
        probe_function(&mut env, &b).unwrap().ending,
        ProbeEnding::Returned
    );
    assert!(matches!(
        env.state.win_state().objects.status(handle),
        HandleStatus::Live { .. }
    ));
    assert_eq!(
        after_close,
        env.state
            .win_state()
            .objects
            .create_event(true, false, None)
    );
}

#[test]
fn failed_stores_do_not_claim_writes_or_overflow_the_recorder() {
    for address in [0x1_4000_2000u64, u64::MAX] {
        let mut code = vec![0x48, 0xB8];
        code.extend_from_slice(&address.to_le_bytes());
        code.extend_from_slice(&[0xC7, 0, 1, 0, 0, 0, 0xC3]);
        let process = process(true, &code);
        let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
        let report = probe_function(&mut env, &input(&process)).unwrap();
        assert_ne!(report.ending, ProbeEnding::Returned);
        assert!(report.writes.is_empty(), "{:?}", report.writes);
        assert_eq!(report.bytes_written, 0);
    }
}

#[test]
fn a_faulting_rep_keeps_only_its_completed_elements() {
    // mov rdi,rcx; mov ecx, 801h; rep stosb; ret. ScratchPointers starts
    // halfway through a page; the last element lands in its guard page.
    let process = process(
        true,
        &[0x48, 0x89, 0xCF, 0xB9, 1, 8, 0, 0, 0xF3, 0xAA, 0xC3],
    );
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let report = probe_function(
        &mut env,
        &input(&process).with_args(vec![ProbeArg::Sentinel]),
    )
    .unwrap();
    assert!(matches!(
        report.ending,
        ProbeEnding::UnmappedAccess {
            kind: AccessKind::Write,
            ..
        }
    ));
    assert_eq!(report.bytes_written, 0x800);
    assert_eq!(report.writes.len(), 1);
    assert_eq!(report.writes[0].end - report.writes[0].start, 0x800);
}

#[test]
fn a_width_sized_default_sentinel_receives_the_safety_offset() {
    let mut file =
        test_image::build_file(false, &[(".text", 0x1000, CODE, vec![0xC3])], &[], 0x1000);
    file[0x58 + 28..0x58 + 32].copy_from_slice(&0x5EEC_F000u32.to_le_bytes());
    let process = PeProcess::from_bytes("sentinel-overlap.dll", &file).unwrap();
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let mut input = input(&process);
    input.sentinels.kind = SentinelKind::Plain;
    input.sentinels.plain_gpr = vec![(3, 0x5EED_0300)];
    let report = probe_function(&mut env, &input).unwrap();
    assert_eq!(report.sentinel_base, 0x0100_0000);
    assert_eq!(report.regs_entry.gpr[3], 0x5FED_0300);
}

#[test]
fn a_bad_probe_frame_does_not_refuse_the_reusable_environment() {
    let process = process(false, &[0xC3]);
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let bad = ProbeInput::new(process.image().base() + 0x1000, ProbeAbi::Thiscall)
        .with_args(vec![ProbeArg::Int64Pair(1)]);
    assert!(matches!(
        probe_function(&mut env, &bad),
        Err(ProbeRefusal::FrameSetup { .. })
    ));
    assert_eq!(
        probe_function(&mut env, &input(&process)).unwrap().ending,
        ProbeEnding::Returned
    );
}

#[test]
fn t_p2_poison_range_moves_clear_of_a_mapped_page() {
    let mut file =
        test_image::build_file(false, &[(".text", 0x1000, CODE, vec![0xC3])], &[], 0x1000);
    // Put the image's executable page over the default x86 poison range.
    file[0x58 + 28..0x58 + 32].copy_from_slice(&0x9014_F000u32.to_le_bytes());
    let process = PeProcess::from_bytes("poison-overlap.dll", &file).unwrap();
    let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
    let report = probe_function(&mut env, &input(&process)).unwrap();
    assert_eq!(report.poison_base, 0x0100_0000);
    for page in 0..16 {
        assert!(
            !env.state
                .engine()
                .memory
                .is_mapped(0x9115_0000 + page * 0x1000)
        );
    }
}

#[test]
fn cached_disk_digest_tracks_effective_nt_path_and_option_changes() {
    let mut cache = None;
    let on = crate::disk_image::DiskImageOptions::searching();
    let first = DiskCache::get(&mut cache, Some(&on), Some("one".into()));
    assert_eq!(
        first,
        DiskCache::get(&mut cache, Some(&on), Some("one".into()))
    );
    assert_ne!(
        first,
        DiskCache::get(&mut cache, Some(&on), Some("two".into()))
    );
    let off = on.nt_symbol_path(false);
    assert_eq!(
        DiskCache::get(&mut cache, Some(&off), Some("one".into())),
        DiskCache::get(&mut cache, Some(&off), Some("two".into()))
    );
}

#[test]
fn the_probe_door_releases_the_callers_cancel_callback_after_return_stop_or_cancel() {
    for wide in [false, true] {
        for (code, cancel) in [
            (&[0xc3][..], false),
            (&[0xeb, 0xfe], false),
            (&[0xeb, 0xfe], true),
        ] {
            let process = process(wide, code);
            let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
            let marker = Arc::new(());
            let weak = Arc::downgrade(&marker);
            let count = AtomicUsize::new(0);
            let options = ProbeOptions::new().with_cancel(Arc::new(move || {
                let _keep = &marker;
                cancel && count.fetch_add(1, Ordering::Relaxed) >= 3
            }));
            let result = probe_function_with(&mut env, &input(&process), &options);
            assert_eq!(matches!(result, Err(ProbeRefusal::Cancelled)), cancel);
            if code == [0xc3] {
                assert_eq!(result.unwrap().ending, ProbeEnding::Returned);
            }
            drop(options);
            assert_eq!(
                env.state.pop_catalog.is_some(),
                !wide,
                "the x86 path must exercise the reusable catalog"
            );
            assert!(
                weak.upgrade().is_none(),
                "the environment retained the caller's closure"
            );
        }
    }
}

#[test]
fn a_panicking_cancel_callback_is_released_by_the_probe_guard() {
    for wide in [false, true] {
        let process = process(wide, &[0xeb, 0xfe]);
        let mut env = ProbeEnvironment::new(&process, process.image()).unwrap();
        let marker = Arc::new(());
        let weak = Arc::downgrade(&marker);
        let count = AtomicUsize::new(0);
        let options = ProbeOptions::new().with_cancel(Arc::new(move || {
            let _keep = &marker;
            assert!(
                count.fetch_add(1, Ordering::Relaxed) < 3,
                "callback panic after installation"
            );
            false
        }));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            probe_function_with(&mut env, &input(&process), &options)
        }));
        assert!(result.is_err());
        drop(options);
        assert!(
            weak.upgrade().is_none(),
            "wide={wide}: panic retained the caller's callback"
        );
    }
}
