use remu64::{
    AccessKind, BudgetResource, CowMemory, EmulatorError, Engine, EngineMode, FaultOutcome,
    HookManager, OwnedMemory, Permission, Register, Result, memory::MemoryTrait,
};
type Mem = CowMemory<OwnedMemory<64>, 64>;
#[derive(Default)]
struct Repair(usize);
impl HookManager<Mem, 64> for Repair {
    fn on_prot_fault(
        &mut self,
        e: &mut Engine<Mem, 64>,
        kind: AccessKind,
        addr: u64,
        n: usize,
    ) -> Result<FaultOutcome> {
        assert_eq!((kind, addr, n), (AccessKind::Write, 0x2011, 4));
        assert_eq!(self.0, 0);
        self.0 += 1;
        e.memory.unmap(0x4000, 64)?;
        e.memory
            .protect(0x2000, 64, Permission::READ | Permission::WRITE)?;
        Ok(FaultOutcome::Handled)
    }
}
fn main() {
    let mut good = 0;
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut base = OwnedMemory::<64>::new();
        base.map(0x1000, 64, Permission::ALL).unwrap();
        base.write(0x1000, &[0x89, 0x11]).unwrap();
        base.map(0x2000, 64, Permission::READ).unwrap();
        base.map(0x3000, 64, Permission::ALL).unwrap();
        let mut e = Engine::new_memory(mode, Mem::new(base));
        e.set_host_byte_limit(Some(64)).unwrap();
        e.memory.map(0x4000, 64, Permission::ALL).unwrap();
        let mut hook = Repair::default();
        e.reg_write(Register::EDX, 0x12345678);
        e.reg_write(Register::ECX, 0x2011);
        let first = e.emu_start_with_hooks(0x1000, 0x1002, 0, 1, &mut hook);
        let data = e.memory.read_u32(0x2011).unwrap();
        let calls = hook.0;
        e.reg_write(Register::ECX, 0x3011);
        let second = e.emu_start_with_hooks(0x1000, 0x1002, 0, 1, &mut hook);
        let host = matches!(
            second,
            Err(EmulatorError::BudgetExhausted {
                resource: BudgetResource::HostMemory,
                limit: 64,
                spent: 64
            })
        );
        println!(
            "{mode:?}: first={first:?} calls={calls} value={data:#010x} second={second:?} actual_quota_refused={host} second_calls={}",
            hook.0 - calls
        );
        if first.is_ok()
            && calls == 1
            && data == 0x12345678
            && host
            && hook.0 == 1
            && e.memory.read_u32(0x3011).unwrap() == 0
        {
            good += 1;
        }
    }
    println!("valid={good}/2");
    if good != 2 {
        std::process::exit(1)
    }
}
