//! A fault restarts at its instruction. A trap resumes after it. These cases
//! must not be conflated by a downstream exception dispatcher.
use remu64::memory::MemoryTrait as _;
use remu64::{
    EmulatorError, Engine, EngineMode, FaultOutcome, HookManager, OwnedMemory, Permission, Register,
};
const PC: u64 = 0x10000;
const SP: u64 = 0x20c00;
fn engine(bytes: &[u8]) -> Engine<OwnedMemory> {
    let mut e: Engine<OwnedMemory> = Engine::new(EngineMode::Mode32);
    e.memory
        .map(PC, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    e.memory
        .map(SP & !4095, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    e.memory.write_code(PC, bytes).unwrap();
    e.reg_write(Register::RSP, SP);
    e.reg_write(Register::RFLAGS, 0xa02);
    e
}
#[test]
fn an_unhandled_ud2_can_be_patched_and_retried_from_reported_pc() {
    let mut e = engine(&[0x0f, 0x0b, 0x90]);
    assert!(matches!(
        e.emu_start(PC, PC + 3, 0, 1),
        Err(EmulatorError::InvalidOpcode)
    ));
    let restart = e.reg_read(Register::RIP);
    assert_eq!(restart, PC);
    e.memory.write_code(restart, &[0x40, 0x90]).unwrap(); // INC EAX; NOP in Mode32
    e.emu_start(restart, PC + 3, 0, 2).unwrap();
    assert_eq!(e.reg_read(Register::RAX), 1);
    assert_eq!(e.reg_read(Register::RIP), PC + 2);
}
#[test]
fn denied_interrupt_returns_do_not_consume_the_null_cs_frame_or_the_opcode() {
    for b in [&[0xcf][..], &[0x66, 0xcf]] {
        let mut e = engine(b);
        let before = e.reg_read(Register::CS);
        let page = [0u8; 4096];
        let r = e.emu_start(PC, PC + b.len() as u64, 0, 1);
        assert!(matches!(r, Err(EmulatorError::FaultsInUserMode(_))));
        assert_eq!(
            (
                e.reg_read(Register::RIP),
                e.reg_read(Register::RSP),
                e.reg_read(Register::CS)
            ),
            (PC, SP, before),
            "{b:x?}"
        );
        let mut after = [1; 4096];
        e.memory.read(SP & !4095, &mut after).unwrap();
        assert_eq!(after, page);
    }
}
struct Hook {
    answer: FaultOutcome,
    entry: Option<u64>,
    redirect: bool,
}
impl HookManager<OwnedMemory> for Hook {
    fn on_invalid(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        assert_eq!((address, size), (PC, 2));
        self.entry = Some(e.reg_read(Register::RIP));
        if self.redirect {
            e.reg_write(Register::RIP, PC + 5);
        }
        Ok(self.answer)
    }
}
#[test]
fn ud2_hook_keeps_advanced_entry_and_handled_redirect_but_declines_at_fault_site() {
    for (answer, redirect, want) in [
        (FaultOutcome::Declined, false, PC),
        (FaultOutcome::Stop, false, PC),
        (FaultOutcome::Handled, false, PC + 2),
        (FaultOutcome::Handled, true, PC + 5),
    ] {
        let mut e = engine(&[0x0f, 0x0b, 0x90, 0x90, 0x90, 0x90]);
        let mut h = Hook {
            answer,
            entry: None,
            redirect,
        };
        let r = e.emu_start_with_hooks(PC, PC + 6, 0, 1, &mut h);
        assert_eq!(h.entry, Some(PC + 2));
        if answer == FaultOutcome::Declined {
            assert!(matches!(r, Err(EmulatorError::InvalidOpcode)));
        } else {
            r.unwrap();
        }
        assert_eq!(e.reg_read(Register::RIP), want);
    }
}
