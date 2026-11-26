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
    check_rep_resume(EngineMode::Mode64, Register::RDI, Register::RCX);
}

#[test]
fn repeated_work_resumes_against_absolute_ceilings_mode32() {
    check_rep_resume(EngineMode::Mode32, Register::EDI, Register::ECX);
}

#[test]
fn repeated_work_resumes_against_absolute_ceilings_mode16() {
    check_rep_resume(EngineMode::Mode16, Register::DI, Register::CX);
}

fn check_rep_resume(mode: EngineMode, destination: Register, count: Register) {
    let mut e = Engine::new_memory(mode, mem());
    let policy = Budget {
        instructions: Some(2),
        ..limits()
    };
    e.set_budget(policy).unwrap();
    e.reg_write(destination, DATA);
    e.reg_write(count, 3);
    e.reg_write(Register::AL, 42);
    e.memory.write(DATA, &[0xcc; 4]).unwrap();

    let state = |e: &Engine<M, 64>| {
        let mut bytes = [0; 4];
        e.memory.read(DATA, &mut bytes).unwrap();
        (
            e.reg_read(Register::RIP),
            e.reg_read(destination),
            e.reg_read(count),
            bytes,
            e.budget_spent().unwrap().instructions,
        )
    };
    let exhausted = |result, ceiling| {
        assert!(
            matches!(result, Err(EmulatorError::BudgetExhausted {
                resource: BudgetResource::Instructions, limit, spent,
            }) if (limit, spent) == (ceiling, ceiling)),
            "{mode:?}: {result:?}"
        );
    };
    exhausted(e.emu_start(IP + 1, 0, 0, 1), 2);
    let stopped = (IP + 1, DATA + 2, 1, [42, 42, 0xcc, 0xcc], 2);
    assert_eq!(state(&e), stopped);
    exhausted(e.emu_resume_with_hooks(&mut NoHooks), 2);
    assert_eq!(state(&e), stopped);

    // A consumer can edit the completed prefix between runs. Resuming may
    // write the third byte, but must not replay the first two or touch the guard.
    e.memory.write(DATA, &[7, 8]).unwrap();
    e.set_budget(Budget {
        instructions: Some(3),
        ..policy
    })
    .unwrap();
    exhausted(e.emu_resume_with_hooks(&mut NoHooks), 3);
    assert_eq!(state(&e), (IP + 3, DATA + 3, 0, [7, 8, 42, 0xcc], 3));
}
#[test]
fn rep_budget_wraps_at_the_overridden_address_width_mode32() {
    // addr16 updates DI/CX without clobbering the high halves of EDI/ECX.
    check_wrapped_rep(EngineMode::Mode32, 0xffff, 0xabcd_0000, 0x1234_0000);
}

#[test]
fn rep_budget_wraps_at_the_overridden_address_width_mode64() {
    // addr32 writes EDI/ECX, zero-extending their results.
    check_wrapped_rep(
        EngineMode::Mode64,
        0xffff_ffff,
        0xaabb_ccdd_0000_0000,
        0x1234_5678_0000_0000,
    );
}

fn check_wrapped_rep(mode: EngineMode, mask: u64, di_high: u64, cx_high: u64) {
    for backwards in [false, true] {
        let mut e = Engine::new_memory(mode, M::new());
        // Three small, disjoint guest pages, not a 4-GiB host allocation.
        for page in [IP, 0, mask & !63] {
            e.memory.map(page, 64, Permission::ALL).unwrap();
        }
        e.memory.write_code(IP, &[0x67, 0xf3, 0xaa]).unwrap();
        e.memory.write(0, &[0xcc; 2]).unwrap();
        e.memory.write(mask - 1, &[0xcc; 2]).unwrap();
        let (first, second, next) = if backwards {
            (0, mask, mask - 1)
        } else {
            (mask, 0, 1)
        };
        let (di_keep, cx_keep) = if mode == EngineMode::Mode32 {
            (di_high, cx_high)
        } else {
            (0, 0)
        };
        e.cpu.rflags.set(remu64::Flags::DF, backwards);
        e.reg_write(Register::RDI, di_high | first);
        e.reg_write(Register::RCX, cx_high | 2);
        e.reg_write(Register::AL, 42);
        let policy = Budget {
            instructions: Some(1),
            ..Budget::default()
        };
        e.set_budget(policy).unwrap();

        let state = |e: &Engine<M, 64>| {
            let mut bytes = [0; 4];
            for (byte, addr) in bytes.iter_mut().zip([first, second, 1, mask - 1]) {
                e.memory.read(addr, std::slice::from_mut(byte)).unwrap();
            }
            (
                e.reg_read(Register::RIP),
                e.reg_read(Register::RDI),
                e.reg_read(Register::RCX),
                bytes,
            )
        };
        let exhausted = |result, n| {
            assert!(
                matches!(result, Err(EmulatorError::BudgetExhausted {resource: BudgetResource::Instructions, limit, spent}) if (limit,spent)==(n,n)),
                "{mode:?}, backwards={backwards}: {result:?}"
            )
        };
        exhausted(e.emu_start(IP, 0, 0, 0), 1);
        let stopped = (IP, di_keep | second, cx_keep | 1, [42, 0xcc, 0xcc, 0xcc]);
        assert_eq!(state(&e), stopped);
        exhausted(e.emu_resume_with_hooks(&mut NoHooks), 1);
        assert_eq!(state(&e), stopped);
        e.memory.write(first, &[7]).unwrap();
        e.set_budget(Budget {
            instructions: Some(2),
            ..policy
        })
        .unwrap();
        exhausted(e.emu_resume_with_hooks(&mut NoHooks), 2);
        assert_eq!(
            state(&e),
            (IP + 3, di_keep | next, cx_keep, [7, 42, 0xcc, 0xcc])
        );
    }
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
