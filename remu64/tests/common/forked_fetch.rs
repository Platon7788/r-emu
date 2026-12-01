//! Fetch permission, instruction length and reset are local to each COW fork.
use remu64::{
    AccessKind, CowMemory, EmulatorError, Engine, EngineMode, HookAction, HookManager, OwnedMemory,
    Permission, Register, Result, memory::MemoryTrait as _,
};
use std::sync::Arc;

type Memory = CowMemory<Arc<OwnedMemory>>;
type Machine = Engine<Memory>;

#[derive(Default)]
struct Skip(Option<(u64, usize)>);
impl HookManager<Memory> for Skip {
    fn on_code(&mut self, _: &mut Machine, ip: u64, size: usize) -> Result<HookAction> {
        assert!(self.0.replace((ip, size)).is_none(), "extra code callback");
        Ok(HookAction::Skip)
    }
}

fn skipped(e: &mut Machine, ip: u64, len: usize, next: u64) {
    let before = e.reg_read(Register::RAX);
    let mut hook = Skip::default();
    e.emu_start_with_hooks(ip, 0, 0, 1, &mut hook).unwrap();
    assert_eq!(hook.0, Some((ip, len)));
    assert_eq!(e.cpu.rip, next);
    assert_eq!(e.reg_read(Register::RAX), before);
}

fn denied(e: &mut Machine, ip: u64, tail: u64) {
    let before = e.reg_read(Register::RAX);
    let mut hook = Skip::default();
    let err = e.emu_start_with_hooks(ip, 0, 0, 1, &mut hook).unwrap_err();
    assert!(
        matches!(err, EmulatorError::PermissionDenied { address, kind: AccessKind::Fetch, .. } if address == tail),
        "{err:?}"
    );
    assert_eq!(hook.0, None);
    assert_eq!(e.cpu.rip, ip);
    assert_eq!(e.reg_read(Register::RAX), before);
}

fn check(mode: EngineMode, ip: u64, tail: u64, metered: bool) {
    let mut base = OwnedMemory::new();
    base.map(ip & !4095, 4096, Permission::ALL).unwrap();
    base.map(tail, 4096, Permission::ALL).unwrap();
    base.write_code(ip, &[0xb0]).unwrap(); // mov al, imm8; immediate on the other page
    base.write_code(tail, &[0x72]).unwrap();
    let base = Arc::new(base);
    let mut parent = Engine::new_memory(mode, CowMemory::new(Arc::clone(&base)));
    if metered {
        parent.set_host_byte_limit(Some(32 * 4096)).unwrap();
    }
    parent.reg_write(Register::RAX, 0x51);
    skipped(&mut parent, ip, 2, tail + 1);
    parent.memory.write(ip, &[0x90]).unwrap(); // one-byte NOP
    parent.memory.write(tail, &[0x5a]).unwrap();
    skipped(&mut parent, ip, 1, tail);

    let mut child = parent.clone();
    let mut sibling = parent.clone();
    child.memory.write(ip, &[0xb0]).unwrap();
    skipped(&mut child, ip, 2, tail + 1); // warm the longer decode before removing EXEC
    child.memory.protect(tail, 4096, Permission::READ).unwrap();
    denied(&mut child, ip, tail);
    let mut grandchild = child.clone();

    child.memory.reset_to_base();
    assert_eq!(
        child.cpu.rip, ip,
        "resetting memory must not advance the CPU"
    );
    skipped(&mut child, ip, 2, tail + 1);
    child.emu_start(ip, 0, 0, 1).unwrap();
    assert_eq!(
        child.reg_read(Register::RAX),
        0x72,
        "reset returns to base, not fork point"
    );
    assert_eq!(child.cpu.rip, tail + 1);

    // Independent inherited overlays: parent still sees NOP, sibling can use
    // the fork-point immediate, grandchild still cannot fetch its second byte.
    skipped(&mut parent, ip, 1, tail);
    skipped(&mut sibling, ip, 1, tail);
    sibling.memory.write(ip, &[0xb0]).unwrap();
    sibling.emu_start(ip, 0, 0, 1).unwrap();
    assert_eq!(sibling.reg_read(Register::RAX), 0x5a);
    assert_eq!(sibling.cpu.rip, tail + 1);
    skipped(&mut parent, ip, 1, tail);
    denied(&mut grandchild, ip, tail);
    assert_eq!(
        grandchild.memory.permissions(tail).unwrap().bits(),
        Permission::READ.bits()
    );
    assert_eq!(base.read_u8(tail).unwrap(), 0x72);
    assert_eq!(
        base.permissions(tail).unwrap().bits(),
        Permission::ALL.bits()
    );
}

#[test]
fn forked_fetch_length_permission_and_reset_follow_each_view() {
    for metered in [false, true] {
        check(EngineMode::Mode16, 0xffff, 0, metered);
        check(EngineMode::Mode32, 0xffff_ffff, 0, metered);
        check(EngineMode::Mode64, 0x1_0000_0fff, 0x1_0000_1000, metered);
    }
}
