//! A faulting access leaves the guest as it found it, and reaches the fault
//! hook, on every backing.
//!
//! Two defects from the independent review of task 1.2 (2026-12-10):
//!
//! - `ENTER` with a nesting level of 2 or more walked RBP down before the
//!   display copy's read and push, either of which can fault. A fault restored
//!   RIP and nothing else, so a repair-and-resume re-ran the ENTER from a
//!   frame pointer one slot lower and built a wrong display.
//! - `CowMemory` refused an access whose last byte is `u64::MAX` (an end of
//!   2^64, which a `u64` cannot hold) as `InvalidArgument`. The engine offers
//!   that to no fault hook and does not restart it, so a dereference of `-1`
//!   stopped with RIP past the instruction on the backing rdex runs guests on,
//!   while `OwnedMemory` raised a clean unmapped fault.
//!
//! The third, masked stores checking rights by page over sub-page permission
//! runs, is held in `cow_subpage_permissions_test.rs` beside its fixture.

use iced_x86::code_asm::{CodeAssembler, byte_ptr, qword_ptr, rax};
use remu64::hooks::HookManager;
use remu64::memory::MemoryTrait;
use remu64::{
    AccessKind, CowMemory, EmulatorError, Engine, EngineMode, FaultOutcome, OwnedMemory,
    Permission, Register,
};

const CODE: u64 = 0x1000;
const STACK: u64 = 0x1_0000;
const STACK_TOP: u64 = STACK + 0x800;
/// Nothing is mapped on this page: the enclosing frame's display lives here.
const MISSING_FRAME: u64 = 0x5_0000;

fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), iced_x86::IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    a.assemble(CODE).unwrap()
}

/// Records each fault hook offer and declines it.
#[derive(Default)]
struct Spy {
    mem_faults: Vec<(AccessKind, u64, usize)>,
}

impl<M: MemoryTrait> HookManager<M> for Spy {
    fn on_mem_fault(
        &mut self,
        _: &mut Engine<M>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.mem_faults.push((kind, address, size));
        Ok(FaultOutcome::Declined)
    }
}

#[test]
fn a_faulting_enter_display_copy_leaves_rbp_and_rsp_as_they_were() {
    let code = assemble(|a| a.enter(0u32, 2u32));
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(STACK, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.memory.write(CODE, &code).unwrap();
    engine.reg_write(Register::RSP, STACK_TOP);
    let frame = MISSING_FRAME + 0x10;
    engine.reg_write(Register::RBP, frame);

    let result = engine.emu_start(CODE, 0, 0, 1);

    assert!(
        matches!(
            result,
            Err(EmulatorError::UnmappedMemory {
                kind: AccessKind::Read,
                address,
                ..
            }) if address == frame - 8
        ),
        "the display copy reads the enclosing frame's slot below RBP: {result:?}"
    );
    assert_eq!(engine.reg_read(Register::RIP), CODE, "the ENTER restarts");
    assert_eq!(
        engine.reg_read(Register::RBP),
        frame,
        "a fault in the display copy must leave RBP as the ENTER found it"
    );
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP);
}

/// One access whose last byte is `u64::MAX`, on `memory`, through `code`.
fn at_the_top<M: MemoryTrait>(
    memory: M,
    code: &[u8],
    rax_value: u64,
) -> (Spy, Engine<M>, remu64::Result<()>) {
    let mut engine = Engine::new_memory(EngineMode::Mode64, memory);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write(CODE, code).unwrap();
    engine.reg_write(Register::RAX, rax_value);
    let mut spy = Spy::default();
    let result = engine.emu_start_with_hooks(CODE, 0, 0, 1, &mut spy);
    (spy, engine, result)
}

fn top_access_is_an_unmapped_fault(code: &[u8], rax_value: u64, kind: AccessKind, size: usize) {
    let (owned_spy, owned, owned_result) = at_the_top(OwnedMemory::new(), code, rax_value);
    let (cow_spy, cow, cow_result) =
        at_the_top(CowMemory::new(OwnedMemory::new()), code, rax_value);
    let expected = vec![(kind, rax_value, size)];
    assert_eq!(owned_spy.mem_faults, expected, "OwnedMemory, the reference");
    assert_eq!(
        cow_spy.mem_faults, expected,
        "CowMemory must offer the same fault: {cow_result:?}"
    );
    for (name, result, rip) in [
        ("OwnedMemory", &owned_result, owned.reg_read(Register::RIP)),
        ("CowMemory", &cow_result, cow.reg_read(Register::RIP)),
    ] {
        assert!(
            matches!(
                result,
                Err(EmulatorError::UnmappedMemory { kind: k, address, size: s })
                    if *k == kind && *address == rax_value && *s == size
            ),
            "{name}: {result:?}"
        );
        assert_eq!(rip, CODE, "{name}: the faulting instruction restarts");
    }
}

#[test]
fn a_byte_read_of_the_top_address_is_an_unmapped_fault_on_cow_memory() {
    let code = assemble(|a| a.mov(iced_x86::code_asm::al, byte_ptr(rax)));
    top_access_is_an_unmapped_fault(&code, u64::MAX, AccessKind::Read, 1);
}

#[test]
fn a_qword_read_ending_on_the_top_byte_is_an_unmapped_fault_on_cow_memory() {
    let code = assemble(|a| a.mov(rax, qword_ptr(rax)));
    top_access_is_an_unmapped_fault(&code, u64::MAX - 7, AccessKind::Read, 8);
}

#[test]
fn a_byte_write_of_the_top_address_is_an_unmapped_fault_on_cow_memory() {
    let code = assemble(|a| a.mov(byte_ptr(rax), iced_x86::code_asm::al));
    top_access_is_an_unmapped_fault(&code, u64::MAX, AccessKind::Write, 1);
}

#[test]
fn a_qword_write_ending_on_the_top_byte_is_an_unmapped_fault_on_cow_memory() {
    let code = assemble(|a| a.mov(qword_ptr(rax), rax));
    top_access_is_an_unmapped_fault(&code, u64::MAX - 7, AccessKind::Write, 8);
}
