use remu64::{
    BudgetResource, EmulatorError, Engine, EngineMode, HookAction, HookManager, OwnedMemory,
    Permission, Register, Result, hooks::NoHooks, memory::MemoryTrait as _,
};
use std::time::Duration;
const PC: u64 = 0x1000;
fn engine() -> Engine<OwnedMemory> {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(PC, 4096, Permission::ALL).unwrap();
    e.memory.write_code(PC, &[0x83, 0xc0, 1]).unwrap();
    e
}
fn wall<T: std::fmt::Debug>(r: Result<T>) {
    assert!(
        matches!(
            r,
            Err(EmulatorError::BudgetExhausted {
                resource: BudgetResource::WallTime,
                limit: 0,
                ..
            })
        ),
        "{r:?}"
    );
}
#[test]
fn zero_wall_allowance_refuses_before_callbacks_fetch_and_guest_effects() {
    struct Unexpected;
    impl HookManager<OwnedMemory> for Unexpected {
        fn on_pre_code(&mut self, _: &mut Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            panic!("expired budget invoked guest hook")
        }
    }
    let mut e = engine();
    assert_eq!(e.wall_time_budget(), None);
    e.set_wall_time_budget(Some(Duration::ZERO)).unwrap();
    wall(e.emu_start_with_hooks(PC, 0, 0, 1, &mut Unexpected));
    assert_eq!(e.reg_read(Register::RAX), 0);
    e.reg_write(Register::RIP, PC + 4096);
    wall(e.emu_resume_with_hooks(&mut Unexpected));
    assert!(matches!(
        e.emu_start_checked_mxcsr(PC, 0, 0, 1, &mut Unexpected),
        Err(remu64::MaskedSimdRunError::Emulation(
            EmulatorError::BudgetExhausted {
                resource: BudgetResource::WallTime,
                ..
            }
        ))
    ));
}
#[test]
fn refreshing_wall_epoch_never_refills_the_other_resources() {
    let mut e = engine();
    e.set_instruction_budget(Some(1)).unwrap();
    e.set_call_budget(Some(1)).unwrap();
    e.charge_call().unwrap();
    e.set_wall_time_budget(Some(Duration::MAX)).unwrap();
    e.emu_start(PC, 0, 0, 1).unwrap();
    assert_eq!(e.reg_read(Register::RAX), 1);
    let (limit, _) = e.wall_time_budget().unwrap();
    assert_eq!(limit, Duration::MAX);
    e.set_wall_time_budget(None).unwrap();
    assert_eq!(e.wall_time_budget(), None);
    assert_eq!(e.instruction_budget(), Some((1, 1)));
    assert_eq!(e.call_budget(), Some((1, 1)));
    assert!(matches!(
        e.emu_resume_with_hooks(&mut NoHooks),
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::Instructions,
            ..
        })
    ));
}
#[test]
fn a_wall_epoch_cannot_be_replaced_in_an_active_hook() {
    struct Active;
    impl HookManager<OwnedMemory> for Active {
        fn on_code(&mut self, e: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<HookAction> {
            assert!(matches!(
                e.set_wall_time_budget(None),
                Err(EmulatorError::InvalidArgument(_))
            ));
            Ok(HookAction::Continue)
        }
    }
    let mut e = engine();
    e.set_wall_time_budget(Some(Duration::from_secs(3600)))
        .unwrap();
    e.emu_start_with_hooks(PC, 0, 0, 1, &mut Active).unwrap();
    assert_eq!(e.reg_read(Register::RAX), 1);
}
