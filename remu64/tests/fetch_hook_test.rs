//! Regression tests: instruction fetches must be reported through their own
//! hook, not mixed into the data-access hooks.
//!
//! The engine reads instruction bytes through the same memory path as data, so
//! `on_mem_read`/`on_mem_post_read` used to receive a 16-byte code fetch for
//! every executed instruction. A consumer tracking real data accesses (a VM
//! stack pointer, say) cannot filter those out by address, because protected
//! code legitimately reads its own text section as data.

use remu64::hooks::{FaultOutcome, HookAction, HookManager};
use remu64::{
    AccessKind, Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _,
};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x7000;

#[derive(Default)]
struct Spy {
    fetches: Vec<(u64, usize)>,
    reads: Vec<(u64, usize)>,
    post_reads: Vec<(u64, usize)>,
    writes: Vec<(u64, usize)>,
    faults: Vec<u64>,
}

impl HookManager<OwnedMemory> for Spy {
    fn on_fetch(&mut self, _e: &mut Engine<OwnedMemory>, a: u64, s: usize) -> remu64::Result<()> {
        self.fetches.push((a, s));
        Ok(())
    }
    fn on_mem_read(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        a: u64,
        s: usize,
    ) -> remu64::Result<()> {
        self.reads.push((a, s));
        Ok(())
    }
    fn on_mem_post_read(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        a: u64,
        d: &[u8],
    ) -> remu64::Result<()> {
        self.post_reads.push((a, d.len()));
        Ok(())
    }
    fn on_mem_write(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        a: u64,
        d: &[u8],
    ) -> remu64::Result<()> {
        self.writes.push((a, d.len()));
        Ok(())
    }
    fn on_mem_fault(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        _k: AccessKind,
        a: u64,
        _s: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.faults.push(a);
        Ok(FaultOutcome::Declined)
    }
}

fn engine() -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, DATA + 0x800);
    engine
}

#[test]
fn instruction_fetches_do_not_reach_the_data_read_hooks() {
    let mut engine = engine();
    // mov rax, [0x7000] — exactly one real data read.
    engine
        .memory
        .write(CODE, &[0x48, 0x8B, 0x04, 0x25, 0x00, 0x70, 0x00, 0x00])
        .unwrap();
    let mut spy = Spy::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut spy)
        .unwrap();

    assert_eq!(
        spy.reads,
        vec![(DATA, 8)],
        "only the real data read should reach on_mem_read"
    );
    assert_eq!(
        spy.post_reads,
        vec![(DATA, 8)],
        "only the real data read should reach on_mem_post_read"
    );
    assert!(
        !spy.fetches.is_empty(),
        "the instruction fetch must still be reported, via on_fetch"
    );
    assert!(
        spy.fetches
            .iter()
            .all(|(a, _)| (CODE..CODE + 0x1000).contains(a)),
        "on_fetch addresses must be in the code region: {:x?}",
        spy.fetches
    );
}

#[test]
fn a_pure_register_instruction_produces_no_data_reads() {
    let mut engine = engine();
    engine
        .memory
        .write(CODE, &[0x48, 0xC7, 0xC0, 0x01, 0x00, 0x00, 0x00])
        .unwrap(); // mov rax, 1
    let mut spy = Spy::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut spy)
        .unwrap();

    assert!(spy.reads.is_empty(), "got spurious reads: {:x?}", spy.reads);
    assert!(spy.post_reads.is_empty());
    assert!(!spy.fetches.is_empty());
}

#[test]
fn stack_accesses_still_reach_the_data_hooks() {
    let mut engine = engine();
    engine.memory.write(CODE, &[0x50, 0x58]).unwrap(); // push rax ; pop rax
    let mut spy = Spy::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 2, &mut spy)
        .unwrap();

    assert_eq!(spy.writes, vec![(DATA + 0x800 - 8, 8)], "push must be seen");
    assert_eq!(spy.reads, vec![(DATA + 0x800 - 8, 8)], "pop must be seen");
}

#[test]
fn on_fetch_reports_the_address_being_decoded() {
    let mut engine = engine();
    // Two one-byte NOPs so each fetch has a distinct address.
    engine.memory.write(CODE, &[0x90, 0x90]).unwrap();
    let mut spy = Spy::default();
    engine
        .emu_start_with_hooks(CODE, 0, 0, 2, &mut spy)
        .unwrap();

    let addrs: Vec<u64> = spy.fetches.iter().map(|(a, _)| *a).collect();
    assert!(
        addrs.contains(&CODE),
        "first fetch at {CODE:#x}: {addrs:x?}"
    );
    assert!(
        addrs.contains(&(CODE + 1)),
        "second fetch at {:#x}: {addrs:x?}",
        CODE + 1
    );
}

#[test]
fn a_fetch_from_unmapped_memory_still_routes_to_the_fault_hook() {
    let mut engine = engine();
    let mut spy = Spy::default();
    let result = engine.emu_start_with_hooks(0x40_0000, 0, 0, 1, &mut spy);

    assert!(
        result.is_err(),
        "unhandled fetch fault must surface as an error"
    );
    assert!(
        spy.faults.contains(&0x40_0000),
        "on_mem_fault must still see fetch faults: {:x?}",
        spy.faults
    );
}

#[test]
fn a_handled_fetch_fault_lets_execution_continue() {
    struct Mapper {
        fetches: usize,
    }
    impl HookManager<OwnedMemory> for Mapper {
        fn on_fetch(
            &mut self,
            _e: &mut Engine<OwnedMemory>,
            _a: u64,
            _s: usize,
        ) -> remu64::Result<()> {
            self.fetches += 1;
            Ok(())
        }
        fn on_mem_fault(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            _k: AccessKind,
            a: u64,
            _s: usize,
        ) -> remu64::Result<FaultOutcome> {
            let page = a & !0xFFF;
            e.memory.map(page, 0x1000, Permission::ALL).unwrap();
            // mov rax, 7
            e.memory
                .write(page, &[0x48, 0xC7, 0xC0, 0x07, 0x00, 0x00, 0x00])
                .unwrap();
            Ok(FaultOutcome::Handled)
        }
    }

    let mut engine = engine();
    let mut hooks = Mapper { fetches: 0 };
    engine
        .emu_start_with_hooks(0x40_0000, 0, 0, 1, &mut hooks)
        .unwrap();

    assert_eq!(engine.reg_read(Register::RAX), 7);
    assert!(hooks.fetches > 0);
}

#[test]
fn hook_action_skip_and_stop_still_work_with_the_fetch_hook() {
    struct SkipFirst(bool);
    impl HookManager<OwnedMemory> for SkipFirst {
        fn on_code(
            &mut self,
            _e: &mut Engine<OwnedMemory>,
            _a: u64,
            _s: usize,
        ) -> remu64::Result<HookAction> {
            if !self.0 {
                self.0 = true;
                return Ok(HookAction::Skip);
            }
            Ok(HookAction::Continue)
        }
    }

    let mut engine = engine();
    engine
        .memory
        .write(
            CODE,
            &[
                0x48, 0xC7, 0xC0, 0x09, 0x00, 0x00, 0x00, // mov rax, 9 (skipped)
                0x48, 0xFF, 0xC0, // inc rax
            ],
        )
        .unwrap();
    let mut hooks = SkipFirst(false);
    engine
        .emu_start_with_hooks(CODE, 0, 0, 2, &mut hooks)
        .unwrap();
    assert_eq!(engine.reg_read(Register::RAX), 1);
}
