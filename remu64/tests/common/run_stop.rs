//! External-consumer contract for bounded starts. All guest inputs are finite.
use remu64::hooks::NoHooks;
use remu64::memory::MemoryTrait as _;
use remu64::{
    Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission, Register, Result, RunStop,
};

const IP: u64 = 0x1000;

fn engine(code: &[u8]) -> Engine<OwnedMemory> {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(IP, 4096, Permission::ALL).unwrap();
    e.memory.write_code(IP, code).unwrap();
    e
}

#[test]
fn address_and_count_can_stop_at_identical_cpu_state() {
    let mut e = engine(&[0x90, 0x90]);
    for (until, expected) in [
        (IP + 2, RunStop::InstructionLimit),
        (IP + 1, RunStop::Until),
    ] {
        assert_eq!(
            e.emu_start_with_reason(IP, until, 0, 1, &mut NoHooks)
                .unwrap(),
            expected
        );
        assert_eq!(e.reg_read(Register::RIP), IP + 1);
        // Preserve the original source-level contract.
        let legacy: Result<()> = e.emu_start(IP, until, 0, 1);
        assert!(legacy.is_ok());
        assert_eq!(e.reg_read(Register::RIP), IP + 1);
    }
}

#[test]
fn hooks_and_errors_do_not_inherit_a_previous_limit() {
    struct Stop;
    impl HookManager<OwnedMemory> for Stop {
        fn on_code(&mut self, _: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<HookAction> {
            Ok(HookAction::Stop)
        }
    }
    let mut e = engine(&[0x90, 0x90]);
    assert_eq!(
        e.emu_start_with_reason(IP, IP + 2, 0, 1, &mut NoHooks)
            .unwrap(),
        RunStop::InstructionLimit
    );
    assert_eq!(
        e.emu_start_with_reason(IP + 1, 0, 0, 1, &mut Stop).unwrap(),
        RunStop::Stopped
    );
    assert_eq!(e.reg_read(Register::RIP), IP + 1);
    assert!(matches!(
        e.emu_start_with_reason(IP + 4096, 0, 0, 1, &mut NoHooks),
        Err(remu64::EmulatorError::UnmappedMemory { .. })
    ));
    assert_eq!(
        e.emu_start_with_reason(IP, IP, 0, 0, &mut Stop).unwrap(),
        RunStop::Until
    );
}

#[test]
fn cooperative_timeout_is_not_a_hook_stop() {
    // If the host deschedules the thread before first dispatch, expiry there
    // is equally valid. No elapsed-time assertion, speed sample or busy loop.
    struct Wait;
    impl HookManager<OwnedMemory> for Wait {
        fn on_pre_code(&mut self, _: &mut Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            std::thread::sleep(std::time::Duration::from_millis(2));
            Ok(HookAction::Continue)
        }
    }
    let mut e = engine(&[0x90, 0x90]);
    assert_eq!(
        e.emu_start_with_reason(IP, IP + 2, 1, 1, &mut Wait)
            .unwrap(),
        RunStop::Timeout
    );
}

#[test]
fn a_hook_paused_rep_is_not_reported_as_count_exhaustion() {
    struct Pause;
    impl HookManager<OwnedMemory> for Pause {
        fn on_rep_iteration(&mut self, _: &Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            Ok(HookAction::Stop)
        }
    }
    let mut e = engine(&[0xf3, 0xaa]); // REP STOSB, two bytes inside this page
    e.reg_write(Register::RDI, IP + 32);
    e.reg_write(Register::RCX, 2);
    assert_eq!(
        e.emu_start_with_reason(IP, 0, 0, 1, &mut Pause).unwrap(),
        RunStop::Stopped
    );
    assert_eq!(
        (e.reg_read(Register::RIP), e.reg_read(Register::RCX)),
        (IP, 2)
    );
    assert_eq!(
        e.emu_start_with_reason(IP, 0, 0, 1, &mut NoHooks).unwrap(),
        RunStop::InstructionLimit
    );
    assert_eq!(
        (e.reg_read(Register::RIP), e.reg_read(Register::RCX)),
        (IP + 2, 0)
    );
}

#[test]
fn work_done_by_a_hook_exhausts_the_last_slot() {
    use remu64::FaultOutcome;
    struct Handle;
    impl HookManager<OwnedMemory> for Handle {
        fn on_code(&mut self, _: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<HookAction> {
            Ok(HookAction::Skip)
        }
        fn on_invalid(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            _: u64,
            _: usize,
        ) -> Result<FaultOutcome> {
            Ok(FaultOutcome::Handled)
        }
    }
    for (code, width) in [(&[0x90, 0x90][..], 1), (&[0xff, 0xff, 0x90][..], 2)] {
        let mut e = engine(code);
        assert_eq!(
            e.emu_start_with_reason(IP, IP + code.len() as u64, 0, 1, &mut Handle)
                .unwrap(),
            RunStop::InstructionLimit
        );
        assert_eq!(e.reg_read(Register::RIP), IP + width);
    }
}

struct PlainControl;
impl HookManager<OwnedMemory> for PlainControl {}
const END_IP: u64 = 0x1ffe;
const DATA: u64 = 0x5ffe;
fn edge_engine(mode: EngineMode, code: &[u8]) -> Engine<OwnedMemory> {
    let mut e = Engine::new(mode);
    e.memory
        .map(0x1000, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(0x5000, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    e.memory.write_code(END_IP, code).unwrap();
    e
}
fn rep_at_end_of_mapping<H: HookManager<OwnedMemory>>(mode: EngineMode, h: &mut H) {
    for n in [0u64, 1, 2, 3, 7] {
        let mut e = edge_engine(mode, &[0xf3, 0xaa]); // REP STOSB at end of executable mapping
        e.reg_write(Register::RAX, 0x5a);
        e.reg_write(Register::RDI, DATA);
        e.reg_write(Register::RCX, n);
        let got = e.emu_start_with_reason(END_IP, 0, 0, 1, h);
        assert!(!e.stop_requested());
        let prefix = n.min(2);
        assert_eq!(e.budget_spent().unwrap().instructions, prefix);
        assert_eq!(e.reg_read(Register::RDI), DATA + prefix);
        assert_eq!(e.reg_read(Register::RCX), n - prefix);
        let mut early = [0; 2];
        e.memory.read(DATA, &mut early).unwrap();
        assert_eq!(
            early,
            [if n > 0 { 0x5a } else { 0 }, if n > 1 { 0x5a } else { 0 }]
        );
        if n > 2 {
            assert!(
                matches!(
                    got,
                    Err(remu64::EmulatorError::UnmappedMemory {
                        address: 0x6000,
                        size: 1,
                        kind: remu64::AccessKind::Write
                    })
                ),
                "{got:?}"
            );
            assert_eq!(e.reg_read(Register::RIP), END_IP);
            e.memory
                .map(0x6000, 4096, Permission::READ | Permission::WRITE)
                .unwrap();
            e.memory.write(DATA, &[0x11, 0x22]).unwrap(); // detects erroneous replay of committed stores
            assert_eq!(
                e.emu_start_with_reason(END_IP, 0, 0, 1, h).unwrap(),
                RunStop::InstructionLimit
            );
            assert!(!e.stop_requested());
            e.memory.read(DATA, &mut early).unwrap();
            assert_eq!(early, [0x11, 0x22]);
            let mut tail = [0; 6];
            e.memory.read(0x6000, &mut tail).unwrap();
            for (i, &v) in tail.iter().enumerate() {
                assert_eq!(v, if (i as u64) < n - 2 { 0x5a } else { 0 });
            }
        } else {
            assert_eq!(got.unwrap(), RunStop::InstructionLimit);
        }
        assert_eq!(e.reg_read(Register::RIP), 0x2000);
        assert_eq!(e.reg_read(Register::RCX), 0);
        assert_eq!(e.reg_read(Register::RDI), DATA + n);
        assert_eq!(e.budget_spent().unwrap().instructions, n);
        let next = e.emu_start_with_reason(0x2000, 0, 0, 1, h);
        assert!(
            matches!(
                next,
                Err(remu64::EmulatorError::UnmappedMemory {
                    address: 0x2000,
                    kind: remu64::AccessKind::Fetch,
                    ..
                })
            ),
            "{next:?}"
        );
        assert_eq!(e.budget_spent().unwrap().instructions, n);
        assert!(!e.stop_requested());
    }
}
impl HookManager<super::ObservedMemory> for PlainControl {}

fn invalid_at_end_of_mapping<H: HookManager<super::ObservedMemory>>(mode: EngineMode, h: &mut H) {
    // The successor is mapped. A stray discarded fetch would otherwise leave
    // the same fault and registers; observe the backing, not just the error.
    for slots in [1, 2, usize::MAX] {
        let mut mem = super::ObservedMemory::default();
        for page in [0x1000, 0x2000] {
            mem.map(page, 4096, Permission::READ | Permission::EXEC)
                .unwrap();
        }
        mem.inner
            .write_code(END_IP - 1, &[0x90, 0x0f, 0x0b, 0x90])
            .unwrap();
        let mut e = Engine::new_memory(mode, mem);
        let got = e.emu_start_with_reason(END_IP - 1, 0, 0, slots, h);
        if slots == 1 {
            assert_eq!(got.unwrap(), RunStop::InstructionLimit);
        } else {
            assert!(
                matches!(got, Err(remu64::EmulatorError::InvalidOpcode)),
                "{got:?}"
            );
        }
        assert!(!e.stop_requested());
        assert_eq!(e.reg_read(Register::RIP), END_IP);
        assert_eq!(e.budget_spent().unwrap().instructions, 1); // only NOP retired
        {
            let reads = e.memory.read_ranges.borrow();
            assert!(reads.iter().any(|&(a, _)| a == END_IP - 1));
            assert_eq!(reads.iter().any(|&(a, _)| a == END_IP), slots != 1);
            assert!(reads.iter().all(|&(a, n)| a + n as u64 <= 0x2000));
            let perms = e.memory.permission_queries.borrow();
            assert!(!perms.is_empty() && perms.iter().all(|&a| a < 0x2000));
        }

        // Positive control: an explicit start on the successor must appear in both ledgers.
        e.memory.read_ranges.borrow_mut().clear();
        e.memory.permission_queries.borrow_mut().clear();
        assert_eq!(
            e.emu_start_with_reason(0x2000, 0, 0, 1, h).unwrap(),
            RunStop::InstructionLimit
        );
        assert!(
            e.memory
                .read_ranges
                .borrow()
                .iter()
                .any(|&(a, n)| a == 0x2000 && n > 0)
        );
        assert!(e.memory.permission_queries.borrow().contains(&0x2000));
        assert!(!e.stop_requested());
        assert_eq!(e.budget_spent().unwrap().instructions, 2);
    }
}

#[test]
fn counted_rep_finishes_one_slot_or_resumes_only_the_unwritten_suffix() {
    for mode in [EngineMode::Mode16, EngineMode::Mode32, EngineMode::Mode64] {
        rep_at_end_of_mapping(mode, &mut NoHooks);
        rep_at_end_of_mapping(mode, &mut PlainControl);
    }
}

#[test]
fn a_last_slot_ud2_faults_without_retiring_or_fetching_the_next_page() {
    for mode in [EngineMode::Mode16, EngineMode::Mode32, EngineMode::Mode64] {
        invalid_at_end_of_mapping(mode, &mut NoHooks);
        invalid_at_end_of_mapping(mode, &mut PlainControl);
    }
}
