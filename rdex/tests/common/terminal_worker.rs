//! A terminal Windows guest worker must refuse entry before preparing a frame.
use rdex::address_space::AddressSpaceLayout;
use rdex::process_trait::{ProcessArchitecture, VmMemory};
use rdex::{GuestEngine, WindowsEnvironment};
use remu64::memory::MemoryTrait as _;
use remu64::{
    BudgetResource, CowMemory, EmulatorError, Engine, EngineMode, HookAction, HookManager,
    OwnedMemory, Permission, Register, Result,
};
use std::sync::Arc;

const CODE: u64 = 0x1000;
const FUNCTION: u64 = CODE + 0x40;
const DATA: u64 = 0x7000;
const STACK: u64 = 0x8000;
const SP: u64 = STACK + 0x800;

#[derive(Default)]
struct Count(usize);
impl HookManager<CowMemory<VmMemory>> for Count {
    fn on_pre_code(&mut self, _: &mut GuestEngine, _: u64) -> Result<HookAction> {
        self.0 += 1;
        Ok(HookAction::Continue)
    }
}

fn assert_no_entry_mutation(arch: ProcessArchitecture, mode: EngineMode) {
    let mut base = OwnedMemory::<4096>::new();
    base.map(CODE, 4096, Permission::ALL).unwrap();
    base.write_code(CODE, &[0x89, 0x03]).unwrap(); // MOV [R/EBX], EAX
    base.write_code(FUNCTION, &[0xc3]).unwrap(); // RET, never dispatched on a terminal worker
    let rw = Permission::READ | Permission::WRITE;
    base.map(DATA, 4096, rw).unwrap();
    base.map(STACK, 4096, rw).unwrap();
    let base: VmMemory = Arc::new(base);
    let mut e = Engine::new_memory(mode, CowMemory::new(base));
    let mut hooks = Count::default();
    e.reg_write(Register::RAX, 9);
    e.reg_write(Register::RBX, DATA);
    e.reg_write(Register::RSP, SP);
    e.set_host_byte_limit(Some(0)).unwrap();
    let refused = e
        .emu_start_with_hooks(CODE, CODE + 2, 0, 1, &mut hooks)
        .unwrap_err();
    assert!(matches!(
        refused,
        EmulatorError::BudgetExhausted {
            resource: BudgetResource::HostMemory,
            limit: 0,
            spent: 0,
        }
    ));
    assert_eq!(hooks.0, 1);
    assert!(e.requires_discard());
    assert_eq!(e.memory.read_u32(DATA).unwrap(), 0);

    e.set_host_byte_limit(None).unwrap(); // enough quota now; unusable worker remains terminal
    let mut env =
        WindowsEnvironment::for_layout(0, &AddressSpaceLayout::for_architecture(arch).unwrap());
    let registers = [
        Register::RIP,
        Register::RSP,
        Register::RAX,
        Register::RBX,
        Register::RCX,
        Register::RDX,
    ];
    let regs_before = registers.map(|r| e.reg_read(r));
    let stack_start = SP - 64;
    let mut stack_before = [0; 64];
    e.memory.read(stack_start, &mut stack_before).unwrap();
    let result = env.call_guest(
        &mut e,
        &mut hooks,
        FUNCTION,
        &[0x1122, 0x3344],
        "terminal worker witness",
        None,
    );
    let mut stack_after = [0; 64];
    e.memory.read(stack_start, &mut stack_after).unwrap();
    let stack_intact = stack_before == stack_after;
    let registers_intact = regs_before == registers.map(|r| e.reg_read(r));
    let correct_error = matches!(&result, Err(EmulatorError::InvalidArgument(why)) if why.contains("discard this worker"));
    assert!(
        stack_intact && registers_intact && correct_error,
        "terminal entry must leave stack and registers untouched: stack_intact={stack_intact}, registers_intact={registers_intact}, result={result:?}"
    );
    assert_eq!(hooks.0, 1);
    assert_eq!(env.state().exceptions.depth(), 0);
    assert!(e.requires_discard());
}

#[test]
fn terminal_win32_refuses_before_mutating_its_frame() {
    assert_no_entry_mutation(ProcessArchitecture::X86, EngineMode::Mode32);
}

#[test]
fn terminal_win64_refuses_before_mutating_its_frame() {
    assert_no_entry_mutation(ProcessArchitecture::X64, EngineMode::Mode64);
}
