use remu64::{
    AccessKind, BudgetResource, EmulatorError, Engine, EngineMode, Flags, HookAction, HookManager,
    OwnedMemory, Permission, Register, Result, hooks::NoHooks, memory::MemoryTrait as _,
};

const IP: u64 = 0x1000;
const CHILD: u64 = 0x1100;
const DATA: u64 = 0x1800;
fn guest(bytes: &[u8]) -> Engine<OwnedMemory> {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(IP, 4096, Permission::ALL).unwrap();
    e.memory.write_code(IP, bytes).unwrap();
    e.reg_write(Register::RDI, DATA);
    e.reg_write(Register::RSI, DATA);
    e
}
fn exhausted<T: std::fmt::Debug>(r: Result<T>, limit: u64) {
    assert!(
        matches!(r,Err(EmulatorError::BudgetExhausted{resource:BudgetResource::Instructions,limit:l,spent:s}) if l==limit && s==limit),
        "{r:?}"
    );
}
#[test]
fn zero_and_scalar_limit_precede_fetch_and_survive_restart() {
    let mut e = guest(&[0x90]);
    e.memory.write_code(0x1ffd, &[0x83, 0xc0, 1]).unwrap();
    e.set_instruction_budget(Some(0)).unwrap();
    assert!(e.emu_start(0x2000, 0x2000, 0, 0).is_ok());
    exhausted(e.emu_start(0x2000, 0, 0, 0), 0);
    e.set_instruction_budget(Some(1)).unwrap();
    exhausted(e.emu_start(0x1ffd, 0, 0, 0), 1);
    assert_eq!(
        (e.reg_read(Register::RIP), e.reg_read(Register::RAX)),
        (0x2000, 1)
    );
    exhausted(e.emu_resume_with_hooks(&mut NoHooks), 1);
    assert_eq!(e.instruction_budget(), Some((1, 1)));
    e.set_instruction_budget(None).unwrap();
    assert!(e.instruction_budget().is_none());
    assert!(matches!(
        e.emu_resume_with_hooks(&mut NoHooks),
        Err(EmulatorError::UnmappedMemory {
            kind: AccessKind::Fetch,
            ..
        })
    ));
}
#[test]
fn rep_stops_before_the_next_effect_and_resumes_only_the_suffix() {
    let mut e = guest(&[0xf3, 0xaa]);
    e.reg_write(Register::RCX, 3);
    e.reg_write(Register::AL, 42);
    e.set_instruction_budget(Some(2)).unwrap();
    exhausted(e.emu_start(IP, 0, 0, 1), 2);
    let mut bytes = [0; 3];
    e.memory.read(DATA, &mut bytes).unwrap();
    assert_eq!(bytes, [42, 42, 0]);
    assert_eq!(
        (
            e.reg_read(Register::RIP),
            e.reg_read(Register::RDI),
            e.reg_read(Register::RCX)
        ),
        (IP, DATA + 2, 1)
    );
    exhausted(e.emu_resume_with_hooks(&mut NoHooks), 2);
    e.memory.write(DATA, &[7]).unwrap();
    e.set_instruction_budget(Some(1)).unwrap();
    e.emu_start(IP, IP + 2, 0, 0).unwrap();
    e.memory.read(DATA, &mut bytes).unwrap();
    assert_eq!(bytes, [7, 42, 42]);
    assert_eq!(e.instruction_budget(), Some((1, 1)));
}

#[test]
fn backward_overlap_observes_each_committed_store() {
    use remu64::RunStop;

    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for grant in [None, Some(1usize), Some(3), Some(8)] {
            let mut e = Engine::new(mode);
            e.memory.map(IP, 4096, Permission::ALL).unwrap();
            e.memory.write_code(IP, &[0xfd, 0xf3, 0xa4, 0xfc]).unwrap(); // STD; REP MOVSB; CLD
            let mut expected = [0xa5; 24]; // includes guards on both sides
            expected[8..16].copy_from_slice(b"ABCDEFGH");
            e.memory.write(DATA, &expected).unwrap();
            e.reg_write(Register::RSI, DATA + 15);
            e.reg_write(Register::RDI, DATA + 13);
            e.reg_write(Register::RCX, 8);
            e.emu_start(IP, IP + 1, 0, 1).unwrap();
            let mut done = 0;
            while done < 8 {
                e.set_instruction_budget(grant.map(|n| n as u64)).unwrap();
                let run = |e: &mut Engine<OwnedMemory>| {
                    e.emu_start_with_reason(IP + 1, IP + 3, 0, 1, &mut NoHooks)
                };
                let step = grant.unwrap_or(8).min(8 - done);
                // MOVSB reads live memory, not a snapshot of the initial source.
                for i in done..done + step {
                    expected[13 - i] = expected[15 - i];
                }
                done += step;
                let result = run(&mut e);
                let verify = |e: &Engine<OwnedMemory>| {
                    let mut actual = [0; 24];
                    e.memory.read(DATA, &mut actual).unwrap();
                    assert_eq!(actual, expected, "{mode:?} {grant:?} after {done}");
                    assert_eq!(e.reg_read(Register::RSI), DATA + 15 - done as u64);
                    assert_eq!(e.reg_read(Register::RDI), DATA + 13 - done as u64);
                    assert_eq!(e.reg_read(Register::RCX), 8 - done as u64);
                    assert_eq!(
                        e.reg_read(Register::RIP),
                        if done == 8 { IP + 3 } else { IP + 1 }
                    );
                    assert!(e.cpu.rflags.contains(Flags::DF));
                    assert_eq!(
                        e.instruction_budget(),
                        grant.map(|n| (n as u64, step as u64))
                    );
                };
                if done == 8 {
                    assert_eq!(result.unwrap(), RunStop::Until);
                    verify(&e);
                } else {
                    exhausted(result, step as u64);
                    verify(&e);
                    exhausted(run(&mut e), step as u64); // no new allowance: no second store
                    verify(&e);
                }
            }
            assert_eq!(&expected[6..16], b"GHGHGHGHGH");
            e.set_instruction_budget(None).unwrap();
            e.emu_start(IP + 3, IP + 4, 0, 1).unwrap();
            assert!(!e.cpu.rflags.contains(Flags::DF));
        }
    }
}

#[test]
fn repeated_zero_and_faulting_elements_do_not_retire() {
    for op in [0xa4, 0xaa, 0xac, 0xa6, 0xae] {
        let mut e = guest(&[0xf3, op]);
        e.set_instruction_budget(Some(3)).unwrap();
        e.emu_start(IP, IP + 2, 0, 0).unwrap();
        assert_eq!(e.instruction_budget(), Some((3, 0)));
        e.reg_write(Register::RCX, 3);
        e.reg_write(Register::RDI, 0x1fff);
        e.reg_write(Register::RSI, 0x1fff);
        assert!(matches!(
            e.emu_start(IP, 0, 0, 1),
            Err(EmulatorError::UnmappedMemory { .. })
        ));
        assert_eq!(e.instruction_budget(), Some((3, 1)));
        assert_eq!(e.reg_read(Register::RCX), 2);
    }
}
#[test]
fn conditional_budget_preserves_completed_flags_unlike_a_memory_fault() {
    let mut e = guest(&[0xf3, 0xae]);
    e.reg_write(Register::RCX, 3);
    e.cpu.rflags.remove(Flags::ZF);
    e.set_instruction_budget(Some(1)).unwrap();
    exhausted(e.emu_start(IP, 0, 0, 1), 1);
    assert!(e.cpu.rflags.contains(Flags::ZF));
    assert_eq!(e.reg_read(Register::RCX), 2);
    e.reg_write(Register::RDI, 0x1fff);
    e.cpu.rflags.remove(Flags::ZF);
    e.set_instruction_budget(Some(3)).unwrap();
    assert!(matches!(
        e.emu_start(IP, 0, 0, 1),
        Err(EmulatorError::UnmappedMemory { .. })
    ));
    assert!(!e.cpu.rflags.contains(Flags::ZF));
}
struct Nested {
    at: u8,
    calls: u32,
}
impl Nested {
    fn child(&mut self, e: &mut Engine<OwnedMemory>) -> Result<()> {
        self.calls += 1;
        assert!(e.set_instruction_budget(None).is_err());
        e.emu_start(CHILD, CHILD + 2, 0, 0)
    }
}
impl HookManager<OwnedMemory> for Nested {
    fn on_pre_code(&mut self, e: &mut Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
        if self.at == 0 {
            self.child(e)?;
        }
        Ok(HookAction::Continue)
    }
    fn on_code(&mut self, e: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<HookAction> {
        if self.at == 1 {
            self.child(e)?;
        }
        Ok(HookAction::Continue)
    }
    fn on_fetch(&mut self, e: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<()> {
        if self.at == 2 {
            self.child(e)?;
        }
        Ok(())
    }
}
#[test]
fn nested_unhooked_rep_shares_the_ledger_and_outer_instruction_is_not_run() {
    for at in 0..3 {
        let mut e = guest(&[0x83, 0xc0, 1]);
        e.memory.write_code(CHILD, &[0xf3, 0xac]).unwrap();
        e.reg_write(Register::RCX, 2);
        e.set_instruction_budget(Some(2)).unwrap();
        let mut n = Nested { at, calls: 0 };
        exhausted(e.emu_start_with_hooks(IP, 0, 0, 1, &mut n), 2);
        assert_eq!(n.calls, 1);
        assert_eq!(
            (
                e.reg_read(Register::RIP),
                e.reg_read(Register::RSI),
                e.reg_read(Register::RAX)
            ),
            (IP, DATA + 2, 0)
        );
        assert_eq!(e.instruction_budget(), Some((2, 2)));
    }
}
#[test]
fn committed_interrupt_is_charged_once_and_allows_nested_execution() {
    struct Handler;
    impl HookManager<OwnedMemory> for Handler {
        fn on_interrupt(&mut self, e: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<()> {
            assert_eq!(e.instruction_budget(), Some((2, 1)));
            e.emu_start(CHILD, CHILD + 1, 0, 0)
        }
    }
    let mut e = guest(&[0xcc]);
    e.memory.write_code(CHILD, &[0x90]).unwrap();
    e.set_instruction_budget(Some(2)).unwrap();
    e.emu_start_with_hooks(IP, 0, 0, 1, &mut Handler).unwrap();
    assert_eq!(e.instruction_budget(), Some((2, 2)));
}
#[test]
fn unfinished_element_refuses_reentry_before_it_changes_guest_state() {
    struct Inside;
    impl HookManager<OwnedMemory> for Inside {
        fn on_mem_read(&mut self, e: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<()> {
            let rip = e.reg_read(Register::RIP);
            assert!(matches!(
                e.emu_start(CHILD, 0, 0, 1),
                Err(EmulatorError::InvalidArgument(_))
            ));
            assert!(matches!(
                e.emu_resume_with_hooks(&mut NoHooks),
                Err(EmulatorError::InvalidArgument(_))
            ));
            assert_eq!(e.reg_read(Register::RIP), rip);
            Ok(())
        }
    }
    let mut e = guest(&[0xf3, 0xac]);
    e.set_instruction_budget(Some(1)).unwrap();
    e.reg_write(Register::RCX, 1);
    e.emu_start_with_hooks(IP, IP + 2, 0, 0, &mut Inside)
        .unwrap();
    assert_eq!(e.instruction_budget(), Some((1, 1)));
}
#[test]
fn panic_does_not_leave_a_stale_active_frame() {
    struct Panic;
    impl HookManager<OwnedMemory> for Panic {
        fn on_mem_read(&mut self, _: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<()> {
            panic!("host callback")
        }
    }
    let mut e = guest(&[0xac]);
    e.set_instruction_budget(Some(1)).unwrap();
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        e.emu_start_with_hooks(IP, 0, 0, 1, &mut Panic)
    }));
    assert!(stopped.is_err());
    assert_eq!(e.instruction_budget(), Some((1, 0)));
    e.emu_start(IP, 0, 0, 1).unwrap();
    assert_eq!(e.instruction_budget(), Some((1, 1)));
}

#[test]
fn restore_cannot_refill_and_clone_inherits_an_independent_balance() {
    use remu64::CowMemory;
    use std::sync::Arc;
    let mut base: OwnedMemory = OwnedMemory::default();
    base.map(IP, 4096, Permission::ALL).unwrap();
    base.write_code(IP, &[0x90, 0x90]).unwrap();
    let mut e = Engine::new_memory(EngineMode::Mode64, CowMemory::new(Arc::new(base)));
    let saved = e.context_save();
    e.set_instruction_budget(Some(2)).unwrap();
    e.emu_start(IP, 0, 0, 1).unwrap();
    let mut child = e.clone();
    e.context_restore(&saved);
    assert_eq!(e.instruction_budget(), Some((2, 1)));
    child.emu_start(IP, 0, 0, 1).unwrap();
    exhausted(child.emu_start(IP, 0, 0, 1), 2);
    assert_eq!(e.instruction_budget(), Some((2, 1)));
}
#[test]
fn checked_profile_cannot_bypass_the_balance_and_no_code_hook_runs_after_exhaustion() {
    struct Unexpected;
    impl HookManager<OwnedMemory> for Unexpected {
        fn on_pre_code(&mut self, _: &mut Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            panic!("past budget boundary")
        }
    }
    let mut e = guest(&[0x90]);
    e.set_instruction_budget(Some(1)).unwrap();
    e.emu_start_checked_mxcsr(IP, 0, 0, 1, &mut NoHooks)
        .unwrap();
    exhausted(e.emu_resume_with_hooks(&mut Unexpected), 1);
    assert!(matches!(
        e.emu_start_checked_mxcsr(IP, 0, 0, 1, &mut Unexpected),
        Err(remu64::MaskedSimdRunError::Emulation(
            EmulatorError::BudgetExhausted {
                resource: BudgetResource::Instructions,
                limit: 1,
                spent: 1
            }
        ))
    ));
}
#[test]
fn hook_skips_and_handled_invalid_do_not_retire() {
    struct Synthetic;
    impl HookManager<OwnedMemory> for Synthetic {
        fn on_code(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            ip: u64,
            _: usize,
        ) -> Result<HookAction> {
            Ok(if ip == IP {
                HookAction::Skip
            } else {
                HookAction::Continue
            })
        }
        fn on_invalid(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            _: u64,
            _: usize,
        ) -> Result<remu64::FaultOutcome> {
            Ok(remu64::FaultOutcome::Handled)
        }
    }
    let mut e = guest(&[0x90, 0x0f, 0x0b, 0x90]);
    e.set_instruction_budget(Some(1)).unwrap();
    e.emu_start_with_hooks(IP, IP + 4, 0, 0, &mut Synthetic)
        .unwrap();
    assert_eq!(e.instruction_budget(), Some((1, 1)));
    assert_eq!(e.reg_read(Register::RIP), IP + 4);
}

#[test]
fn a_repaired_fetch_rechecks_the_outer_allowance_before_retrying() {
    struct Repair;
    impl HookManager<OwnedMemory> for Repair {
        fn on_mem_fault(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            kind: AccessKind,
            address: u64,
            _: usize,
        ) -> Result<remu64::FaultOutcome> {
            assert_eq!((kind, address), (AccessKind::Fetch, 0x3000));
            e.emu_start(CHILD, CHILD + 1, 0, 0)?;
            e.memory.map(0x3000, 4096, Permission::ALL)?;
            e.memory.write_code(0x3000, &[0x83, 0xc0, 1])?;
            Ok(remu64::FaultOutcome::Handled)
        }
        fn on_fetch(&mut self, _: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<()> {
            panic!("must not fetch outer bytes after nested exhaustion")
        }
    }
    let mut e = guest(&[0x90]);
    e.memory.write_code(CHILD, &[0x90]).unwrap();
    e.set_instruction_budget(Some(1)).unwrap();
    exhausted(e.emu_start_with_hooks(0x3000, 0, 0, 1, &mut Repair), 1);
    assert_eq!(
        (e.reg_read(Register::RIP), e.reg_read(Register::RAX)),
        (0x3000, 0)
    );
}

#[test]
fn exhausted_child_on_the_continuation_page_restores_the_instruction_start() {
    use remu64::FaultOutcome;
    const NEXT: u64 = IP + 4096;
    const START: u64 = NEXT - 1;
    struct Child {
        at_protection: bool,
        calls: usize,
    }
    impl Child {
        fn retire_child(&mut self, e: &mut Engine<OwnedMemory>) -> Result<()> {
            self.calls += 1;
            e.emu_start(CHILD, CHILD + 1, 0, 1)?;
            assert_eq!(e.reg_read(Register::RIP), CHILD + 1);
            Ok(())
        }
    }
    impl HookManager<OwnedMemory> for Child {
        fn on_fetch(&mut self, e: &mut Engine<OwnedMemory>, address: u64, _: usize) -> Result<()> {
            if address == NEXT && !self.at_protection {
                self.retire_child(e)?;
            }
            Ok(())
        }
        fn on_prot_fault(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            kind: AccessKind,
            address: u64,
            _: usize,
        ) -> Result<FaultOutcome> {
            assert!(self.at_protection && kind == AccessKind::Fetch && address == NEXT);
            e.memory.protect(NEXT, 4096, Permission::ALL)?;
            self.retire_child(e)?;
            Ok(FaultOutcome::Handled)
        }
    }
    for at_protection in [false, true] {
        let mut e = guest(&[0x90]);
        e.memory.map(NEXT, 4096, Permission::ALL).unwrap();
        e.memory.write_code(CHILD, &[0x90]).unwrap();
        // The ADD crosses the page. Only the child's NOP may retire before exhaustion.
        e.memory.write_code(START, &[0x83]).unwrap();
        e.memory.write_code(NEXT, &[0xc0, 1]).unwrap();
        if at_protection {
            e.memory
                .protect(NEXT, 4096, Permission::READ | Permission::WRITE)
                .unwrap();
        }
        e.set_instruction_budget(Some(1)).unwrap();
        let mut hooks = Child {
            at_protection,
            calls: 0,
        };
        exhausted(
            e.emu_start_with_hooks(START, START + 3, 0, 1, &mut hooks),
            1,
        );
        assert_eq!(
            (
                hooks.calls,
                e.reg_read(Register::RIP),
                e.reg_read(Register::RAX)
            ),
            (1, START, 0)
        );
        assert_eq!(e.budget_spent().unwrap().instructions, 1);
        e.set_instruction_budget(Some(1)).unwrap();
        e.emu_start(e.reg_read(Register::RIP), START + 3, 0, 1)
            .unwrap();
        assert_eq!(
            (e.reg_read(Register::RIP), e.reg_read(Register::RAX)),
            (START + 3, 1)
        );
    }
}

/// A hook that handled undecodable bytes owns RIP. Spending the last of the
/// allowance in a nested run must not send the guest back to those bytes.
#[test]
fn exhaustion_inside_a_handled_invalid_keeps_the_hooks_rip() {
    const TARGET: u64 = IP + 0x20;
    struct Redirect {
        calls: u32,
    }
    impl HookManager<OwnedMemory> for Redirect {
        fn on_invalid(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            address: u64,
            _: usize,
        ) -> Result<remu64::FaultOutcome> {
            assert_eq!(address, IP);
            self.calls += 1;
            e.emu_start(CHILD, CHILD + 1, 0, 0)?;
            e.reg_write(Register::RIP, TARGET);
            Ok(remu64::FaultOutcome::Handled)
        }
    }
    // 06 is PUSH ES, which 64-bit mode does not decode.
    let mut e = guest(&[0x06]);
    e.memory.write_code(CHILD, &[0x90]).unwrap();
    e.memory.write_code(TARGET, &[0x90]).unwrap();
    e.set_instruction_budget(Some(1)).unwrap();
    let mut hook = Redirect { calls: 0 };
    exhausted(e.emu_start_with_hooks(IP, 0, 0, 0, &mut hook), 1);
    assert_eq!((e.reg_read(Register::RIP), hook.calls), (TARGET, 1));

    e.set_instruction_budget(Some(1)).unwrap();
    e.emu_start_with_hooks(e.reg_read(Register::RIP), TARGET + 1, 0, 0, &mut hook)
        .unwrap();
    assert_eq!((e.reg_read(Register::RIP), hook.calls), (TARGET + 1, 1));
}
