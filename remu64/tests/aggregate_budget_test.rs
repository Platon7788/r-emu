use remu64::{
    Budget, BudgetResource, CowMemory, EmulatorError, Engine, EngineMode, HookManager, OwnedMemory,
    Permission, Register, Result,
    hooks::NoHooks,
    memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait},
};
use std::{sync::Arc, time::Duration};
const IP: u64 = 0x1000;
const DATA: u64 = 0x2000;
type M = OwnedMemory<64>;
fn mem() -> M {
    let mut m = M::new();
    m.map(IP, 64, Permission::ALL).unwrap();
    m.map(DATA, 64, Permission::ALL).unwrap();
    m.write(IP, &[0x90, 0xf3, 0xaa, 0x90, 0x88, 0x07]).unwrap();
    m
}
fn owned() -> Engine<M, 64> {
    Engine::new_memory(EngineMode::Mode64, mem())
}
fn limits() -> Budget {
    Budget {
        instructions: Some(4),
        calls: Some(2),
        wall_time: Some(Duration::from_secs(120)),
        host_bytes: Some(256),
    }
}
#[test]
fn replace_and_clear_preserve_measured_work_and_refusals_change_nothing() {
    let mut e = owned();
    assert_eq!(e.budget(), Budget::default());
    assert_eq!(e.budget_spent().unwrap().host_bytes, 128);
    e.charge_call().unwrap();
    e.emu_start(IP, IP + 1, 0, 1).unwrap();
    let s = e.budget_spent().unwrap();
    assert_eq!((s.instructions, s.calls), (1, 1));
    let b = limits();
    e.set_budget(b).unwrap();
    assert_eq!(s, e.budget_spent().unwrap());
    for bad in [
        Budget {
            instructions: Some(0),
            ..b
        },
        Budget {
            calls: Some(0),
            ..b
        },
        Budget {
            instructions: Some(9),
            calls: Some(8),
            host_bytes: Some(127),
            ..b
        },
    ] {
        assert!(e.set_budget(bad).is_err());
        assert_eq!(e.budget(), b);
        assert_eq!(e.budget_spent().unwrap(), s);
    }
    e.set_budget(Budget {
        instructions: Some(8),
        ..b
    })
    .unwrap();
    assert_eq!(e.instruction_budget(), Some((8, 1)));
    e.clear_budget().unwrap();
    assert_eq!(e.budget(), Budget::default());
    assert_eq!(e.budget_spent().unwrap(), s);
    e.charge_call().unwrap();
    e.emu_start(IP, IP + 1, 0, 1).unwrap();
    let s = e.budget_spent().unwrap();
    assert_eq!((s.instructions, s.calls), (2, 2));
}
#[test]
fn repeated_work_resumes_against_absolute_ceilings() {
    let mut e = owned();
    e.set_budget(Budget {
        instructions: Some(2),
        ..limits()
    })
    .unwrap();
    e.reg_write(Register::RDI, DATA);
    e.reg_write(Register::RCX, 3);
    assert!(matches!(
        e.emu_start(IP + 1, 0, 0, 1),
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::Instructions,
            spent: 2,
            ..
        })
    ));
    e.set_budget(Budget {
        instructions: Some(3),
        ..e.budget()
    })
    .unwrap();
    assert!(matches!(
        e.emu_resume_with_hooks(&mut NoHooks),
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::Instructions,
            spent: 3,
            ..
        })
    ));
    assert_eq!(e.reg_read(Register::RCX), 0);
    assert_eq!(e.reg_read(Register::RDI), DATA + 3);
    assert_eq!(e.budget_spent().unwrap().instructions, 3);
}
#[test]
fn individual_setters_still_start_only_their_own_epochs() {
    let mut e = owned();
    e.set_budget(limits()).unwrap();
    e.charge_call().unwrap();
    e.emu_start(IP, IP + 1, 0, 1).unwrap();
    e.set_instruction_budget(None).unwrap();
    let s = e.budget_spent().unwrap();
    assert_eq!((s.instructions, s.calls), (0, 1));
    assert_eq!(e.instruction_budget(), None);
    e.set_call_budget(Some(0)).unwrap();
    assert_eq!(e.call_budget(), Some((0, 0)));
    assert!(e.charge_call().is_err());
    e.set_wall_time_budget(None).unwrap();
    assert_eq!(e.budget_spent().unwrap().wall_time, Duration::ZERO);
    assert_eq!(e.budget().host_bytes, Some(256));
}
#[test]
fn shared_cow_refuses_atomic_clear_without_changing_cpu_or_service_limits() {
    let mut e = Engine::new_memory(EngineMode::Mode64, CowMemory::<_, 64>::new(Arc::new(mem())));
    e.set_budget(limits()).unwrap();
    e.memory.write_u8(DATA, 5).unwrap();
    e.emu_start(IP, IP + 1, 0, 1).unwrap();
    e.charge_call().unwrap();
    let s = e.budget_spent().unwrap();
    let mut child = e.clone();
    assert!(e.clear_budget().is_err());
    assert_eq!(e.budget(), limits());
    assert_eq!(e.budget_spent().unwrap(), s);
    assert_eq!(child.budget_spent().unwrap(), s);
    child
        .set_budget(Budget {
            calls: Some(1),
            ..limits()
        })
        .unwrap();
    assert!(child.charge_call().is_err());
    assert_eq!(e.call_budget(), Some((2, 1)));
    drop(child);
    e.clear_budget().unwrap();
    assert_eq!(e.budget_spent().unwrap(), s);
}
struct Missing(M);
impl MemoryTrait<64> for Missing {
    fn find_region(&self, a: u64) -> Option<MemoryRegionRef<'_>> {
        self.0.find_region(a)
    }
    fn find_region_mut(&mut self, a: u64) -> Option<MemoryRegionMut<'_>> {
        self.0.find_region_mut(a)
    }
    fn permissions(&self, a: u64) -> Result<Permission> {
        self.0.permissions(a)
    }
    fn map(&mut self, a: u64, n: usize, p: Permission) -> Result<()> {
        self.0.map(a, n, p)
    }
    fn unmap(&mut self, a: u64, n: usize) -> Result<()> {
        self.0.unmap(a, n)
    }
    fn protect(&mut self, a: u64, n: usize, p: Permission) -> Result<()> {
        self.0.protect(a, n, p)
    }
}
#[test]
fn foreign_backing_is_not_reported_as_zero_bytes() {
    let mut e = Engine::new_memory(EngineMode::Mode64, Missing(mem()));
    let b = Budget {
        host_bytes: None,
        ..limits()
    };
    e.set_budget(b).unwrap();
    e.charge_call().unwrap();
    assert!(e.budget_spent().is_err());
    assert!(
        e.set_budget(Budget {
            calls: Some(7),
            host_bytes: Some(1000),
            ..b
        })
        .is_err()
    );
    assert_eq!(e.budget(), b);
    assert_eq!(e.call_budget(), Some((2, 1)));
}
#[test]
fn unbounded_memory_callback_can_reenter_and_both_instructions_are_counted() {
    struct Nested;
    impl HookManager<M, 64> for Nested {
        fn on_mem_write(&mut self, e: &mut Engine<M, 64>, _: u64, _: &[u8]) -> Result<()> {
            let ip = e.reg_read(Register::RIP);
            assert!(e.clear_budget().is_err());
            assert_eq!(e.budget_spent()?.instructions, 0);
            e.charge_call()?;
            e.emu_start(IP, IP + 1, 0, 1)?;
            e.reg_write(Register::RIP, ip);
            Ok(())
        }
    }
    let mut e = owned();
    e.reg_write(Register::RDI, DATA);
    e.emu_start_with_hooks(IP + 4, IP + 6, 0, 1, &mut Nested)
        .unwrap();
    let s = e.budget_spent().unwrap();
    assert_eq!((s.instructions, s.calls), (2, 1));
}
