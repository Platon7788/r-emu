use remu64::{
    BudgetResource, CowMemory, EmulatorError, Engine, EngineMode, HookAction, HookManager,
    OwnedMemory, Permission, Register, Result, hooks::NoHooks, memory::MemoryTrait,
};
use std::sync::Arc;
type Base = Arc<dyn MemoryTrait<64> + Send + Sync>;
type C = CowMemory<Base, 64>;
type E = Engine<C, 64>;
const IP: u64 = 0x1000;
const A: u64 = 0x2000;
fn guest(code: &[u8], cap: u64) -> E {
    let mut b = OwnedMemory::<64>::new();
    b.map(IP, 64, Permission::ALL).unwrap();
    b.write(IP, code).unwrap();
    b.map(A, 3 * 64, Permission::ALL).unwrap();
    let m: C = CowMemory::new(Arc::new(b));
    let mut e = Engine::new_memory(EngineMode::Mode64, m);
    e.set_host_byte_limit(Some(cap)).unwrap();
    e.reg_write(Register::RSP, A + 72);
    e.reg_write(Register::RBP, 85);
    e
}
fn host<T: std::fmt::Debug>(r: Result<T>) {
    assert!(
        matches!(
            r,
            Err(EmulatorError::BudgetExhausted {
                resource: BudgetResource::HostMemory,
                ..
            })
        ),
        "{r:?}"
    );
}
#[test]
fn precise_cross_page_mov_retries_without_a_manual_ip_rewind() {
    let mut e = guest(&[0x48, 0x89, 0x07], 127);
    e.reg_write(Register::RDI, A + 63);
    e.reg_write(Register::RAX, 0x201);
    host(e.emu_start(IP, IP + 3, 0, 1));
    assert_eq!(e.reg_read(Register::RIP), IP);
    assert_eq!(e.memory.host_byte_usage(), Some(0));
    assert_eq!(e.memory.read_u64(A + 63).unwrap(), 0);
    e.set_host_byte_limit(Some(128)).unwrap();
    e.emu_start_with_reason(e.reg_read(Register::RIP), IP + 3, 0, 1, &mut NoHooks)
        .unwrap();
    assert_eq!(e.memory.read_u64(A + 63).unwrap(), 0x201);
}
#[test]
fn enter_restores_first_store_registers_tickets_and_retirement() {
    let mut e = guest(&[0xc8, 0, 0, 1], 64);
    e.set_instruction_budget(Some(3)).unwrap();
    host(e.emu_start(IP, IP + 4, 0, 1));
    assert_eq!(e.memory.read_u64(A + 64).unwrap(), 0);
    assert_eq!(e.memory.host_byte_usage(), Some(0));
    assert_eq!(
        (
            e.reg_read(Register::RIP),
            e.reg_read(Register::RSP),
            e.reg_read(Register::RBP)
        ),
        (IP, A + 72, 85)
    );
    assert_eq!(e.instruction_budget(), Some((3, 0)));
    e.set_host_byte_limit(Some(128)).unwrap();
    e.emu_start(e.reg_read(Register::RIP), IP + 4, 0, 1)
        .unwrap();
    assert_eq!(e.memory.read_u64(A + 56).unwrap(), A + 64);
    assert_eq!(e.instruction_budget(), Some((3, 1)));
}
#[test]
fn private_and_shared_preimages_survive_late_refusal() {
    for shared in [false, true] {
        let mut e = guest(&[0xc8, 0, 0, 1], if shared { 128 } else { 64 });
        e.memory.write_u64(A + 64, 0x4433).unwrap();
        let sibling = shared.then(|| e.memory.clone());
        let p = e.memory.find_region(A + 64).unwrap().data.as_ptr();
        host(e.emu_start(IP, IP + 4, 0, 1));
        assert_eq!(e.memory.host_byte_usage(), Some(64));
        assert_eq!(e.memory.find_region(A + 64).unwrap().data.as_ptr(), p);
        assert_eq!(e.memory.read_u64(A + 64).unwrap(), 0x4433);
        assert_eq!(e.reg_read(Register::RIP), IP);
        if let Some(s) = sibling {
            assert_eq!(s.read_u64(A + 64).unwrap(), 0x4433);
        }
    }
}
#[test]
fn at_capacity_private_stack_stores_succeed_without_payload_copies() {
    let mut e = guest(&[0xc8, 0, 0, 1], 128);
    e.memory.write_u8(A, 1).unwrap();
    e.memory.write_u8(A + 64, 2).unwrap();
    e.emu_start(IP, IP + 4, 0, 1).unwrap();
    assert_eq!(e.memory.host_byte_usage(), Some(128));
    assert_eq!(e.memory.read_u64(A + 64).unwrap(), 85);
    assert_eq!(e.memory.read_u64(A + 56).unwrap(), A + 64);
}
#[test]
fn rep_keeps_only_committed_elements_and_the_budget_counts_them_once() {
    let mut e = guest(&[0xf3, 0xaa], 64);
    e.set_instruction_budget(Some(5)).unwrap();
    e.reg_write(Register::RDI, A + 63);
    e.reg_write(Register::RCX, 2);
    e.reg_write(Register::AL, 7);
    host(e.emu_start(IP, IP + 2, 0, 1));
    assert_eq!(
        (
            e.reg_read(Register::RIP),
            e.reg_read(Register::RCX),
            e.reg_read(Register::RDI)
        ),
        (IP, 1, A + 64)
    );
    assert_eq!(e.memory.read_u8(A + 63).unwrap(), 7);
    assert_eq!(e.memory.read_u8(A + 64).unwrap(), 0);
    assert_eq!(e.instruction_budget(), Some((5, 1)));
    e.set_host_byte_limit(Some(128)).unwrap();
    e.emu_start(IP, IP + 2, 0, 1).unwrap();
    assert_eq!(e.instruction_budget(), Some((5, 2)));
    assert_eq!(e.memory.read_u8(A + 64).unwrap(), 7);
}
#[test]
fn externally_observed_store_refusal_is_terminal_for_that_worker_only() {
    struct Writes(Vec<u64>);
    impl HookManager<C, 64> for Writes {
        fn on_mem_write(&mut self, _: &mut E, at: u64, _: &[u8]) -> Result<()> {
            self.0.push(at);
            Ok(())
        }
    }
    let mut saved = guest(&[0xc8, 0, 0, 1], 64);
    let mut w = saved.clone();
    let mut h = Writes(vec![]);
    host(w.emu_start_with_hooks(IP, IP + 4, 0, 1, &mut h));
    assert_eq!(h.0, [A + 64, A + 56]);
    assert!(matches!(
        w.emu_resume_with_hooks(&mut NoHooks),
        Err(EmulatorError::InvalidArgument(_))
    ));
    assert!(matches!(
        w.emu_start(IP, IP + 4, 0, 1),
        Err(EmulatorError::InvalidArgument(_))
    ));
    drop(w);
    saved.set_host_byte_limit(Some(128)).unwrap();
    saved.emu_start(IP, IP + 4, 0, 1).unwrap();
}

#[test]
fn late_pushad_refusal_restores_every_private_preimage() {
    let mut b = OwnedMemory::<64>::new();
    b.map(IP, 64, Permission::ALL).unwrap();
    b.write(IP, &[0x60]).unwrap();
    b.map(A, 128, Permission::ALL).unwrap();
    let mem = C::new(Arc::new(b));
    let mut e = Engine::new_memory(EngineMode::Mode32, mem);
    e.set_host_byte_limit(Some(64)).unwrap();
    e.memory.write(A + 64, &[0xac; 64]).unwrap();
    e.reg_write(Register::ESP, A + 80);
    e.reg_write(Register::EAX, 0x11223344);
    e.reg_write(Register::EBX, 7);
    host(e.emu_start(IP, IP + 1, 0, 1));
    let mut v = [0; 64];
    e.memory.read(A + 64, &mut v).unwrap();
    assert_eq!(v, [0xac; 64]);
    assert_eq!(e.reg_read(Register::ESP), A + 80);
    assert_eq!(e.reg_read(Register::RIP), IP);
    assert_eq!(e.memory.host_byte_usage(), Some(64));
}
#[test]
fn materializing_one_page_does_not_force_copy_of_an_unrelated_private_page() {
    let mut e = guest(&[0xc8, 0, 0, 1], 128);
    e.memory.write_u8(A, 41).unwrap();
    e.emu_start(IP, IP + 4, 0, 1).unwrap();
    assert_eq!(e.memory.read_u64(A + 56).unwrap(), A + 64);
    assert_eq!(e.memory.host_byte_usage(), Some(128));
}
#[test]
fn a_refused_pop_restores_the_cpu_then_raw_resume_executes_the_same_instruction() {
    let mut e = guest(&[0x8f, 0x07], 64);
    e.memory.write_u64(A + 64, 0x7788).unwrap();
    e.reg_write(Register::RSP, A + 64);
    e.reg_write(Register::RDI, A);
    e.set_instruction_budget(Some(1)).unwrap();
    host(e.emu_start(IP, IP + 2, 0, 1));
    assert_eq!(e.reg_read(Register::RSP), A + 64);
    assert_eq!(e.reg_read(Register::RIP), IP);
    e.set_host_byte_limit(Some(128)).unwrap();
    assert!(matches!(
        e.emu_resume_with_hooks(&mut NoHooks),
        Err(EmulatorError::BudgetExhausted {
            resource: BudgetResource::Instructions,
            ..
        })
    ));
    assert_eq!(e.memory.read_u64(A).unwrap(), 0x7788);
    assert_eq!(e.reg_read(Register::RSP), A + 72);
}
#[test]
fn built_in_mxcsr_admission_preserves_plain_cow_recovery() {
    let mut e = guest(&[0xc8, 0, 0, 1], 64);
    assert!(matches!(
        e.emu_start_checked_mxcsr(IP, IP + 4, 0, 1, &mut NoHooks),
        Err(remu64::MaskedSimdRunError::Emulation(
            EmulatorError::BudgetExhausted {
                resource: BudgetResource::HostMemory,
                ..
            }
        ))
    ));
    assert_eq!(e.reg_read(Register::RIP), IP);
    assert_eq!(e.memory.host_byte_usage(), Some(0));
    e.set_host_byte_limit(Some(128)).unwrap();
    e.emu_start_checked_mxcsr(IP, IP + 4, 0, 1, &mut NoHooks)
        .unwrap();
}

#[test]
fn nested_opaque_refusal_cannot_be_converted_to_a_clean_outer_stop() {
    struct Inner;
    impl HookManager<C, 64> for Inner {}
    struct Outer;
    impl HookManager<C, 64> for Outer {
        fn on_code(&mut self, e: &mut E, _: u64, _: usize) -> Result<remu64::HookAction> {
            host(e.emu_start_with_hooks(IP, IP + 4, 0, 1, &mut Inner));
            Err(EmulatorError::EmulationStopped)
        }
    }
    let mut e = guest(&[0xc8, 0, 0, 1], 64);
    assert!(matches!(
        e.emu_start_with_hooks(IP, IP + 4, 0, 1, &mut Outer),
        Err(EmulatorError::InvalidArgument(_))
    ));
    assert!(matches!(
        e.emu_start(IP, IP + 4, 0, 1),
        Err(EmulatorError::InvalidArgument(_))
    ));
}

struct OpaqueInner;
impl HookManager<C, 64> for OpaqueInner {}

struct SwallowsRefusal {
    stop: bool,
    seen: Vec<u64>,
    interrupts: u32,
}
impl SwallowsRefusal {
    fn refuse(&self, engine: &mut E) {
        host(engine.emu_start_with_hooks(IP + 1, IP + 5, 0, 1, &mut OpaqueInner));
        assert!(engine.requires_discard());
    }
}
impl HookManager<C, 64> for SwallowsRefusal {
    fn on_pre_code(&mut self, _: &mut E, at: u64) -> Result<HookAction> {
        self.seen.push(at);
        // Keep even the deliberately broken control finite.
        Ok(if self.seen.len() == 1 {
            HookAction::Continue
        } else {
            HookAction::Stop
        })
    }
    fn on_code(&mut self, engine: &mut E, _: u64, _: usize) -> Result<HookAction> {
        if self.stop {
            self.refuse(engine);
            Ok(HookAction::Stop)
        } else {
            Ok(HookAction::Continue)
        }
    }
    fn on_interrupt(&mut self, engine: &mut E, vector: u64, size: usize) -> Result<()> {
        assert_eq!((vector, size), (3, 1));
        self.interrupts += 1;
        self.refuse(engine);
        Ok(())
    }
}
fn check_swallowed_refusal(stop: bool) {
    let mut engine = guest(&[0xcc, 0xc8, 0, 0, 1], 64);
    engine.reg_write(Register::RIP, IP);
    let mut outer = SwallowsRefusal {
        stop,
        seen: vec![],
        interrupts: 0,
    };
    let result = engine.emu_resume_with_hooks(&mut outer);
    assert_eq!(
        outer.seen,
        [IP],
        "discarded worker started a second outer instruction"
    );
    assert_eq!(outer.interrupts, u32::from(!stop));
    assert!(
        matches!(result, Err(EmulatorError::InvalidArgument(_))),
        "{result:?}"
    );
    assert!(engine.requires_discard());
}
#[test]
fn raw_outer_stop_cannot_swallow_a_nested_discard() {
    check_swallowed_refusal(true);
}
#[test]
fn raw_outer_success_cannot_swallow_a_nested_discard() {
    check_swallowed_refusal(false);
}
