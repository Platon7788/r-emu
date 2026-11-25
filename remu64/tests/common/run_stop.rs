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
