// Both the workspace and the independently locked consumer compile this case.
#[path = "rep_trace_support.rs"]
mod rep_trace_support;

#[test]
fn rep_trace_separates_pause_fault_and_resume_at_the_same_rip() {
    rep_trace_support::check_rep_restart();
}

mod retirement {
    use super::rep_trace_support::{CODE, DATA, STACK, engine_with};
    use remu64::{
        Engine, Flags, HookAction, HookManager, OwnedMemory, Permission, Register, Result,
        memory::MemoryTrait as _,
    };

    #[derive(Default)]
    struct RepMeter {
        limit: Option<usize>,
        attempts: usize,
        // (instruction address, remaining count, destination, comparison result)
        retired: Vec<(u64, u64, u64, bool)>,
    }

    impl HookManager<OwnedMemory> for RepMeter {
        fn on_rep_iteration(&mut self, _: &Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            self.attempts += 1;
            Ok(if self.limit == Some(self.retired.len()) {
                HookAction::Stop
            } else {
                HookAction::Continue
            })
        }

        fn on_rep_retired(&mut self, e: &Engine<OwnedMemory>, ip: u64) {
            self.retired.push((
                ip,
                e.reg_read(Register::RCX),
                e.reg_read(Register::RDI),
                e.cpu.rflags.contains(Flags::ZF),
            ));
        }

        fn on_pre_code(&mut self, _: &mut Engine<OwnedMemory>, ip: u64) -> Result<HookAction> {
            Ok(if ip == CODE {
                HookAction::Continue
            } else {
                HookAction::Stop
            })
        }
    }

    #[test]
    fn rep_retirement_counts_only_committed_elements_across_fault_pause_and_raw_resume() {
        let mut e = engine_with(&[0xf3, 0xaa]); // REP STOSB
        let next = STACK + 0x1000;
        e.reg_write(Register::RDI, next - 1);
        e.reg_write(Register::RCX, 3);
        e.reg_write(Register::AL, 42);
        let mut m = RepMeter::default();
        let err = e.emu_start_with_hooks(CODE, 0, 0, 1, &mut m).unwrap_err();
        assert!(matches!(err, remu64::EmulatorError::UnmappedMemory {
        address, kind: remu64::AccessKind::Write, ..
    } if address == next));
        assert_eq!((m.attempts, m.retired.len()), (2, 1));
        assert_eq!(e.reg_read(Register::RIP), CODE);
        e.memory.map(next, 4096, Permission::ALL).unwrap();
        m.limit = Some(2);
        e.emu_resume_with_hooks(&mut m).unwrap();
        assert_eq!((m.attempts, m.retired.len()), (4, 2));
        assert_eq!(e.reg_read(Register::RIP), CODE);
        let mut bytes = [0; 3];
        e.memory.read(next - 1, &mut bytes).unwrap();
        assert_eq!(bytes, [42, 42, 0]);
        m.limit = Some(3);
        e.emu_resume_with_hooks(&mut m).unwrap();
        assert_eq!((m.attempts, e.reg_read(Register::RIP)), (5, CODE + 2));
        let positions: Vec<_> = m
            .retired
            .iter()
            .map(|&(ip, rcx, di, _)| (ip, rcx, di))
            .collect();
        assert_eq!(
            positions,
            [(CODE, 2, next), (CODE, 1, next + 1), (CODE, 0, next + 2)]
        );
    }

    #[test]
    fn rep_retirement_observes_the_terminating_comparison_for_each_width_and_prefix() {
        for op in [0xa6, 0xae] {
            // CMPS, SCAS
            for (width, size_prefix) in [(1, None), (2, Some(0x66)), (4, None), (8, Some(0x48))] {
                for prefix in [0xf2, 0xf3] {
                    let mut code = vec![prefix];
                    code.extend(size_prefix);
                    code.push(if width == 1 { op } else { op + 1 });
                    let mut e = engine_with(&code);
                    e.reg_write(Register::RSI, STACK);
                    e.reg_write(Register::RCX, 3);
                    // Both comparison sources are zero. End on element two.
                    let equal_first = prefix == 0xf3;
                    e.memory.write(DATA, &[u8::from(!equal_first)]).unwrap();
                    e.memory
                        .write(DATA + width, &[u8::from(equal_first)])
                        .unwrap();
                    let mut m = RepMeter::default();
                    e.emu_start_with_hooks(CODE, 0, 0, 1, &mut m).unwrap();
                    assert_eq!(
                        m.retired,
                        [
                            (CODE, 2, DATA + width, equal_first),
                            (CODE, 1, DATA + 2 * width, !equal_first),
                        ],
                        "op={op:x} width={width} prefix={prefix:x}"
                    );
                }
            }
        }
    }

    #[test]
    fn rep_retirement_excludes_zero_count_and_nonrepeated_string_operations() {
        for op in [0xa4, 0xaa, 0xac, 0xa6, 0xae] {
            for code in [vec![0xf3, op], vec![op]] {
                let mut e = engine_with(&code);
                e.reg_write(Register::RSI, STACK);
                e.reg_write(Register::RCX, 0);
                let mut m = RepMeter::default();
                e.emu_start_with_hooks(CODE, 0, 0, 1, &mut m).unwrap();
                assert_eq!((m.attempts, m.retired.len()), (0, 0));
            }
        }
    }

    #[test]
    fn rep_retirement_reports_all_commits_in_unconditional_families() {
        for opcode in [0xa4, 0xaa, 0xac] {
            let mut e = engine_with(&[0xf3, opcode]); // MOVSB, STOSB, LODSB
            e.reg_write(Register::RSI, STACK);
            e.reg_write(Register::RCX, 2);
            let mut m = RepMeter::default();
            e.emu_start_with_hooks(CODE, 0, 0, 1, &mut m).unwrap();
            let positions: Vec<_> = m.retired.iter().map(|&(ip, rcx, _, _)| (ip, rcx)).collect();
            assert_eq!(positions, [(CODE, 1), (CODE, 0)]);
        }
    }
}

/// A completed hardware copy of length k is a memory witness for a longer
/// copy paused after k elements, provided both start with the same disjoint
/// arrays and direction. The matching Win32 program is fixtures/rep_i686.c.
/// It observes only bytes; RIP, count and cursors below are separate API checks.
#[test]
fn paused_mode32_rep_memory_matches_each_i686_prefix() {
    use remu64::{
        Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission, Register, RunStop,
        memory::MemoryTrait as _,
    };

    const IP: u64 = 0x1000;
    const SRC: u64 = 0x3000;
    const DST: u64 = 0x5000;
    const COUNT: usize = 12;
    struct Slice {
        remaining: usize,
        end: u64,
    }
    impl HookManager<OwnedMemory> for Slice {
        fn on_rep_iteration(
            &mut self,
            _: &Engine<OwnedMemory>,
            _: u64,
        ) -> remu64::Result<HookAction> {
            if self.remaining == 0 {
                return Ok(HookAction::Stop);
            }
            self.remaining -= 1;
            Ok(HookAction::Continue)
        }
        // Raw resume does not inherit the address stop from the first call.
        fn on_pre_code(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            ip: u64,
        ) -> remu64::Result<HookAction> {
            Ok(if ip == self.end {
                HookAction::Stop
            } else {
                HookAction::Continue
            })
        }
    }

    for salt in [0u32, 1, 127, 128, 255] {
        for (width, copy, op) in [
            (1usize, true, &[0xf3, 0xa4][..]),
            (1, false, &[0xf3, 0xaa]),
            (2, true, &[0x66, 0xf3, 0xa5]),
            (2, false, &[0x66, 0xf3, 0xab]),
            (4, true, &[0xf3, 0xa5]),
            (4, false, &[0xf3, 0xab]),
        ] {
            let mut e = Engine::new(EngineMode::Mode32);
            e.memory
                .map(IP, 4096, Permission::READ | Permission::EXEC)
                .unwrap();
            for base in [SRC, DST] {
                e.memory
                    .map(base, 4096, Permission::READ | Permission::WRITE)
                    .unwrap();
            }
            let end = IP + op.len() as u64;
            e.memory.write_code(IP, op).unwrap();
            e.memory.write_code(end, &[0x90]).unwrap(); // terminal instruction, never executed
            let src: Vec<u8> = (0..16 * width as u32)
                .map(|i| (37 * i + salt) as u8)
                .collect();
            let mut expected: Vec<u8> = (0..16 * width as u32)
                .map(|i| (11 * i + 3 * salt + 7) as u8)
                .collect();
            let fill = (0x89ab_cdef ^ (salt * 0x0101_0101)).to_le_bytes();
            e.memory.write(SRC, &src).unwrap();
            e.memory.write(DST, &expected).unwrap();
            let source_start = SRC + (2 * width) as u64;
            let dest_start = DST + width as u64;
            e.reg_write(Register::RSI, source_start);
            e.reg_write(Register::RDI, dest_start);
            e.reg_write(Register::RAX, u64::from(u32::from_le_bytes(fill)));
            e.reg_write(Register::RCX, COUNT as u64);

            let mut slice = Slice { remaining: 0, end };
            assert_eq!(
                e.emu_start_with_reason(IP, end, 0, 1, &mut slice).unwrap(),
                RunStop::Stopped
            );
            let mut actual_src = vec![0; src.len()];
            let mut actual_dst = vec![0; expected.len()];
            for done in 0..=COUNT {
                if done != 0 {
                    slice.remaining = 1;
                    e.emu_resume_with_hooks(&mut slice).unwrap();
                    let src_offset = (done + 1) * width;
                    let element = if copy {
                        &src[src_offset..src_offset + width]
                    } else {
                        &fill[..width]
                    };
                    expected[done * width..(done + 1) * width].copy_from_slice(element);
                }
                let advance = (done * width) as u64;
                assert_eq!(
                    [Register::RIP, Register::RCX, Register::RSI, Register::RDI]
                        .map(|reg| e.reg_read(reg)),
                    [
                        if done == COUNT { end } else { IP },
                        (COUNT - done) as u64,
                        if copy {
                            source_start + advance
                        } else {
                            source_start
                        },
                        dest_start + advance
                    ],
                    "width={width} copy={copy} salt={salt} prefix={done}"
                );
                e.memory.read(SRC, &mut actual_src).unwrap();
                e.memory.read(DST, &mut actual_dst).unwrap();
                assert_eq!(
                    actual_src, src,
                    "source: width={width} copy={copy} salt={salt} prefix={done}"
                );
                assert_eq!(
                    actual_dst, expected,
                    "destination: width={width} copy={copy} salt={salt} prefix={done}"
                );
            }
        }
    }
}

/// Public replay contract. The Intel rule is the default. An observed last
/// comparison is an explicit source-snapshot choice, not a host-vendor test.
#[test]
fn rep_read_fault_flags_select_only_the_error_state_not_the_resumed_result() {
    use remu64::{
        AccessKind, EmulatorError, Engine, EngineMode, OwnedMemory, Permission, Register,
        RepReadFaultFlags, memory::MemoryTrait as _,
    };
    const IP: u64 = 0x1000;
    const SRC: u64 = 0x1800;
    const PAGE: u64 = 4096;
    const DATA: u64 = 0x4000;
    const ENTRY_STATUS: u64 = 0x891;
    #[derive(Clone, Copy, Debug)]
    struct Form {
        mode: EngineMode,
        op: u8,
        prefix: u8,
        width: u64,
        back: bool,
    }

    fn check(form: Form, policy: RepReadFaultFlags, good: u64, denied: bool) {
        let Form {
            mode,
            op,
            prefix,
            width,
            back,
        } = form;
        let mut code = vec![prefix];
        match width {
            2 => code.push(0x66),
            8 => code.push(0x48),
            _ => (),
        }
        code.push(if width == 1 { op } else { op + 1 });
        let end = IP + code.len() as u64;
        let mut e: Engine<OwnedMemory> = Engine::new_memory(mode, OwnedMemory::new());
        assert_eq!(
            e.rep_read_fault_flags(),
            RepReadFaultFlags::InstructionEntry
        );
        e = e.with_rep_read_fault_flags(policy);
        assert_eq!(e.rep_read_fault_flags(), policy);
        e.memory.map(IP, PAGE as usize, Permission::ALL).unwrap();
        e.memory.write_code(IP, &code).unwrap();
        e.memory.map(DATA, PAGE as usize, Permission::ALL).unwrap();
        let next_page = if back { DATA - PAGE } else { DATA + PAGE };
        let edge = if back { DATA - width } else { next_page };
        let start = if back {
            edge + good * width
        } else {
            edge - good * width
        };
        let advance = |addr: u64, n: u64| {
            if back {
                addr - n * width
            } else {
                addr + n * width
            }
        };
        // For F3 use 0-0 (ZF|PF); for F2 use 0-1 (CF|PF|AF|SF).
        let different = u8::from(prefix == 0xf2);
        for i in 0..good {
            e.memory.write(advance(start, i), &[different]).unwrap();
        }
        if denied {
            e.memory
                .map(next_page, PAGE as usize, Permission::WRITE)
                .unwrap();
        }
        let control = 0x202 | if back { 0x400 } else { 0 };
        e.reg_write(Register::RFLAGS, control | ENTRY_STATUS);
        e.reg_write(Register::RCX, good + 2);
        e.reg_write(Register::RSI, SRC);
        e.reg_write(Register::RDI, start);
        let err = e.emu_start(IP, end, 0, 1).unwrap_err();
        match err {
            EmulatorError::PermissionDenied {
                address,
                kind: AccessKind::Read,
                ..
            } if denied && address == edge => (),
            EmulatorError::UnmappedMemory {
                address,
                kind: AccessKind::Read,
                ..
            } if !denied && address == edge => (),
            err => panic!("{form:?} at {edge:#x}: {err:?}"),
        }
        let last = if different == 0 { 0x44 } else { 0x95 };
        let expected = if good != 0 && policy == RepReadFaultFlags::LastComparison {
            last
        } else {
            ENTRY_STATUS
        };
        let state = |e: &Engine<OwnedMemory>| {
            (
                e.reg_read(Register::RIP),
                e.reg_read(Register::RCX),
                e.reg_read(Register::RDI),
                e.reg_read(Register::RSI),
                e.reg_read(Register::RFLAGS),
            )
        };
        let expected_source_index = |n| if op == 0xa6 { advance(SRC, n) } else { SRC };
        assert_eq!(
            state(&e),
            (IP, 2, edge, expected_source_index(good), control | expected),
            "{form:?} {policy:?} good={good} denied={denied}"
        );
        if denied {
            e.memory
                .protect(next_page, PAGE as usize, Permission::ALL)
                .unwrap();
        } else {
            e.memory
                .map(next_page, PAGE as usize, Permission::ALL)
                .unwrap();
        }
        // Reverse equality at the first repaired operand. Exactly one element retires.
        e.memory.write(edge, &[1 - different]).unwrap();
        e.emu_start(e.reg_read(Register::RIP), end, 0, 1).unwrap();
        let terminating = if different == 0 { 0x95 } else { 0x44 };
        assert_eq!(
            state(&e),
            (
                end,
                1,
                advance(edge, 1),
                expected_source_index(good + 1),
                control | terminating
            ),
            "{form:?} after repair"
        );
    }
    for (mode, widths) in [
        (EngineMode::Mode32, &[1, 2, 4][..]),
        (EngineMode::Mode64, &[1, 2, 4, 8][..]),
    ] {
        for &width in widths {
            for (op, prefix) in [(0xae, 0xf3), (0xae, 0xf2), (0xa6, 0xf3), (0xa6, 0xf2)] {
                for back in [false, true] {
                    let form = Form {
                        mode,
                        op,
                        prefix,
                        width,
                        back,
                    };
                    for policy in [
                        RepReadFaultFlags::InstructionEntry,
                        RepReadFaultFlags::LastComparison,
                    ] {
                        for (good, denied) in [(0, false), (0, true), (4, false), (4, true)] {
                            check(form, policy, good, denied);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn rep_read_fault_profile_does_not_change_cooperative_stop_or_quota() {
    use remu64::{
        BudgetResource, EmulatorError, Engine, HookAction, HookManager, OwnedMemory, Register,
        RepReadFaultFlags,
    };
    use rep_trace_support::{CODE, DATA, engine_with};
    struct StopAfterOne;
    impl HookManager<OwnedMemory> for StopAfterOne {
        fn on_rep_iteration(
            &mut self,
            e: &Engine<OwnedMemory>,
            _: u64,
        ) -> remu64::Result<HookAction> {
            Ok(if e.reg_read(Register::RCX) == 2 {
                HookAction::Stop
            } else {
                HookAction::Continue
            })
        }
    }
    for policy in [
        RepReadFaultFlags::InstructionEntry,
        RepReadFaultFlags::LastComparison,
    ] {
        for quota in [true, false] {
            let mut e = engine_with(&[0xf3, 0xae]).with_rep_read_fault_flags(policy);
            e.reg_write(Register::RCX, 3);
            e.reg_write(Register::RFLAGS, 0xa93);
            if quota {
                e.set_instruction_budget(Some(1)).unwrap();
                assert!(matches!(
                    e.emu_start(CODE, CODE + 2, 0, 1),
                    Err(EmulatorError::BudgetExhausted {
                        resource: BudgetResource::Instructions,
                        limit: 1,
                        spent: 1
                    })
                ));
            } else {
                e.emu_start_with_hooks(CODE, CODE + 2, 0, 1, &mut StopAfterOne)
                    .unwrap();
                assert!(e.stop_requested());
            }
            assert_eq!(
                e.reg_read(Register::RFLAGS) & 0x8d5,
                if quota { 0x44 } else { 0x891 }
            );
            assert_eq!(
                (
                    e.reg_read(Register::RIP),
                    e.reg_read(Register::RCX),
                    e.reg_read(Register::RDI)
                ),
                (CODE, 2, DATA + 1)
            );
        }
    }
}
