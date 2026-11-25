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
