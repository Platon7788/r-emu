//! A caller owns the definition of a host service; the engine owns its allowance.
use remu64::{
    BudgetResource, CowMemory, EmulatorError, Engine, EngineMode, HookManager, OwnedMemory,
    Permission, Register, Result, hooks::NoHooks, memory::MemoryTrait as _,
};
const PC: u64 = 0x1000;
fn base() -> OwnedMemory {
    let mut mem = OwnedMemory::default();
    mem.map(PC, 4096, Permission::ALL).unwrap();
    mem.write_code(PC, &[0xcc, 0x90]).unwrap();
    mem.write_code(PC + 16, &[0xcc]).unwrap();
    mem
}
fn denied<T: std::fmt::Debug>(result: Result<T>, limit: u64) {
    assert!(
        matches!(result,Err(EmulatorError::BudgetExhausted{resource:BudgetResource::Calls,limit:l,spent:s}) if (l,s)==(limit,limit)),
        "{result:?}"
    );
}
#[test]
fn limits_are_independent_and_zero_is_not_unlimited() {
    let mut e = Engine::new_memory(EngineMode::Mode64, base());
    e.charge_call().unwrap();
    assert_eq!(e.call_budget(), None);
    e.set_call_budget(Some(0)).unwrap();
    e.set_instruction_budget(Some(1)).unwrap();
    e.emu_start(PC + 1, 0, 0, 1).unwrap();
    denied(e.charge_call(), 0);
    e.set_call_budget(Some(1)).unwrap();
    e.charge_call().unwrap();
    assert!(matches!(
        e.emu_start(PC + 1, 0, 0, 1),
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::Instructions,
            limit: 1,
            spent: 1
        })
    ));
    e.set_instruction_budget(None).unwrap();
    denied(e.charge_call(), 1);
    e.set_call_budget(None).unwrap();
    e.charge_call().unwrap();
    assert_eq!(e.call_budget(), None);
}
#[test]
fn fork_copies_the_spent_balance_and_cpu_restore_cannot_refill_it() {
    let mut e = Engine::new_memory(
        EngineMode::Mode64,
        CowMemory::new(std::sync::Arc::new(base())),
    );
    e.set_call_budget(Some(2)).unwrap();
    let cpu = e.context_save();
    e.charge_call().unwrap();
    let mut child = e.clone();
    child.charge_call().unwrap();
    denied(child.charge_call(), 2);
    e.context_restore(&cpu);
    assert_eq!(e.call_budget(), Some((2, 1)));
    e.charge_call().unwrap();
    denied(e.charge_call(), 2);
}
struct Service {
    effects: u64,
    nest: bool,
}
impl HookManager<OwnedMemory> for Service {
    fn on_interrupt(&mut self, e: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<()> {
        assert!(matches!(
            e.set_call_budget(None),
            Err(EmulatorError::InvalidArgument(_))
        ));
        e.charge_call()?;
        self.effects += 1;
        if std::mem::take(&mut self.nest) {
            e.emu_start_with_hooks(PC + 16, 0, 0, 1, self)?;
        }
        Ok(())
    }
}
#[test]
fn nested_services_share_one_allowance_across_starts_and_raw_resume() {
    for instructions in [None, Some(10)] {
        let mut e = Engine::new_memory(EngineMode::Mode64, base());
        let mut service = Service {
            effects: 0,
            nest: true,
        };
        e.set_instruction_budget(instructions).unwrap();
        e.set_call_budget(Some(1)).unwrap();
        denied(e.emu_start_with_hooks(PC, 0, 0, 1, &mut service), 1);
        assert_eq!(service.effects, 1);
        assert_eq!(e.call_budget(), Some((1, 1)));
        e.reg_write(Register::RIP, PC);
        denied(e.emu_resume_with_hooks(&mut service), 1);
        assert_eq!(service.effects, 1);
        // An ordinary trap not serviced by the embedder consumes no call.
        e.emu_start_with_hooks(PC, PC + 1, 0, 0, &mut NoHooks)
            .unwrap();
        assert_eq!(e.call_budget(), Some((1, 1)));
    }
}
#[test]
fn admitted_service_remains_spent_after_its_handler_returns_an_error() {
    struct Broken;
    impl HookManager<OwnedMemory> for Broken {
        fn on_interrupt(&mut self, e: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<()> {
            e.charge_call()?;
            Err(EmulatorError::HookError("synthetic service error".into()))
        }
    }
    let mut e = Engine::new_memory(EngineMode::Mode64, base());
    e.set_call_budget(Some(1)).unwrap();
    assert!(matches!(
        e.emu_start_with_hooks(PC, 0, 0, 1, &mut Broken),
        Err(EmulatorError::HookError(_))
    ));
    denied(e.emu_start_with_hooks(PC, 0, 0, 1, &mut Broken), 1);
}
