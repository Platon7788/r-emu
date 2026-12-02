//! Public stop semantics, using only two arithmetic instructions in private RAM.
use remu64::memory::MemoryTrait;
use remu64::{
    Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission, Register, Result, RunStop,
};

const OUTER: u64 = 0x1000;
const CHILD: u64 = 0x1040;
const WIDTH: u64 = 2;

fn fixture(mode: EngineMode) -> Engine<OwnedMemory> {
    let mut e = Engine::new(mode);
    e.memory.map(OUTER, 0x1000, Permission::ALL).unwrap();
    e.memory.write_code(OUTER, &[0xff, 0xc0]).unwrap(); // INC EAX
    e.memory.write_code(CHILD, &[0xff, 0xc1]).unwrap(); // INC ECX
    e.set_instruction_budget(Some(8)).unwrap();
    e
}

struct ChooseRedirect(bool);
impl HookManager<OwnedMemory> for ChooseRedirect {
    fn on_code(&mut self, e: &mut Engine<OwnedMemory>, ip: u64, n: usize) -> Result<HookAction> {
        assert_eq!((ip, n), (OUTER, 2));
        e.reg_write(Register::RIP, CHILD);
        if self.0 {
            Ok(HookAction::Stop)
        } else {
            e.emu_stop();
            Ok(HookAction::Continue)
        }
    }
}

#[test]
fn on_code_redirect_requires_an_immediate_stop_action() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for action in [false, true] {
            let mut e = fixture(mode);
            assert_eq!(
                e.emu_start_with_reason(OUTER, OUTER + WIDTH, 0, 0, &mut ChooseRedirect(action))
                    .unwrap(),
                RunStop::Stopped
            );
            let expected = if action {
                (CHILD, 0)
            } else {
                (OUTER + WIDTH, 1)
            };
            assert_eq!(
                (e.reg_read(Register::RIP), e.reg_read(Register::EAX)),
                expected
            );
            assert_eq!(e.instruction_budget(), Some((8, expected.1)));
        }
    }
}

struct ChildHook(bool);
impl HookManager<OwnedMemory> for ChildHook {
    fn on_pre_code(&mut self, e: &mut Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
        if self.0 {
            e.emu_stop();
        }
        Ok(HookAction::Continue)
    }
}

struct EnterChild {
    stop_parent_first: bool,
    stop_child: bool,
    observed_child: Option<RunStop>,
}

impl HookManager<OwnedMemory> for EnterChild {
    fn on_pre_code(&mut self, e: &mut Engine<OwnedMemory>, ip: u64) -> Result<HookAction> {
        assert_eq!(ip, OUTER);
        if self.stop_parent_first {
            e.emu_stop();
        }
        self.observed_child = Some(e.emu_start_with_reason(
            CHILD,
            CHILD + WIDTH,
            0,
            0,
            &mut ChildHook(self.stop_child),
        )?);
        // The API intentionally shares CPU state across nested runs. Restore
        // the intended parent PC to isolate the stop flag from a PC change.
        e.reg_write(Register::RIP, ip);
        Ok(HookAction::Continue)
    }
}

fn parent_remains_stopped(mode: EngineMode) {
    let mut e = fixture(mode);
    let mut h = EnterChild {
        stop_parent_first: true,
        stop_child: false,
        observed_child: None,
    };
    let end = e
        .emu_start_with_reason(OUTER, OUTER + WIDTH, 0, 0, &mut h)
        .unwrap();
    assert_eq!(h.observed_child, Some(RunStop::Until));
    assert_eq!(
        end,
        RunStop::Stopped,
        "a successful child erased the parent stop"
    );
    assert_eq!(e.reg_read(Register::RIP), OUTER);
    assert_eq!(
        (e.reg_read(Register::EAX), e.reg_read(Register::ECX)),
        (0, 1)
    );
    assert_eq!(e.instruction_budget(), Some((8, 1)));
}

fn child_stop_stays_with_child(mode: EngineMode) {
    let mut e = fixture(mode);
    let mut h = EnterChild {
        stop_parent_first: false,
        stop_child: true,
        observed_child: None,
    };
    let end = e
        .emu_start_with_reason(OUTER, OUTER + WIDTH, 0, 0, &mut h)
        .unwrap();
    assert_eq!(h.observed_child, Some(RunStop::Stopped));
    assert_eq!(end, RunStop::Until, "a stopped child canceled its caller");
    assert_eq!(e.reg_read(Register::RIP), OUTER + WIDTH);
    assert_eq!(
        (e.reg_read(Register::EAX), e.reg_read(Register::ECX)),
        (1, 0)
    );
    assert_eq!(e.instruction_budget(), Some((8, 1)));
}

#[test]
fn mode32_parent_stop_survives_nested_start() {
    parent_remains_stopped(EngineMode::Mode32);
}
#[test]
fn mode64_parent_stop_survives_nested_start() {
    parent_remains_stopped(EngineMode::Mode64);
}
#[test]
fn mode32_child_stop_does_not_cancel_its_parent() {
    child_stop_stays_with_child(EngineMode::Mode32);
}
#[test]
fn mode64_child_stop_does_not_cancel_its_parent() {
    child_stop_stays_with_child(EngineMode::Mode64);
}
