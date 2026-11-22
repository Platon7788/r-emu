//! Portable AU-04 regression candidates. Intended for remu64's integration-test suite.

use std::cell::RefCell;

use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait};
use remu64::{
    AccessKind, Engine, EngineMode, FaultOutcome, HookAction, HookManager, OwnedMemory, Permission,
    Register, Result,
};

const PAGE: u64 = 0x1000;
const FIRST_UNMAPPED: u64 = PAGE + 0x1000;

#[derive(Default)]
struct ObservedMemory {
    inner: OwnedMemory,
    permission_queries: RefCell<Vec<u64>>,
}

impl MemoryTrait for ObservedMemory {
    fn find_region(&self, address: u64) -> Option<MemoryRegionRef<'_>> {
        self.inner.find_region(address)
    }

    fn find_region_mut(&mut self, address: u64) -> Option<MemoryRegionMut<'_>> {
        self.inner.find_region_mut(address)
    }

    fn permissions(&self, address: u64) -> Result<Permission> {
        self.permission_queries.borrow_mut().push(address);
        self.inner.permissions(address)
    }

    fn map(&mut self, address: u64, size: usize, permissions: Permission) -> Result<()> {
        self.inner.map(address, size, permissions)
    }

    fn unmap(&mut self, address: u64, size: usize) -> Result<()> {
        self.inner.unmap(address, size)
    }

    fn protect(&mut self, address: u64, size: usize, permissions: Permission) -> Result<()> {
        self.inner.protect(address, size, permissions)
    }
}

fn engine() -> Engine<ObservedMemory> {
    let mut memory = ObservedMemory::default();
    memory.map(PAGE, 0x1000, Permission::ALL).unwrap();
    Engine::new_memory(EngineMode::Mode64, memory)
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    PreCode(u64),
    Fetch(u64, usize),
    Code(u64, usize),
    MemoryFault(AccessKind, u64, usize),
    ProtectionFault(AccessKind, u64, usize),
    Invalid(u64, usize),
}

#[derive(Default)]
struct Spy {
    events: Vec<Event>,
    stop_at: Option<u64>,
    redirect_and_stop_at: Option<(u64, u64)>,
    handle_invalid: bool,
}

impl HookManager<ObservedMemory> for Spy {
    fn on_pre_code(
        &mut self,
        engine: &mut Engine<ObservedMemory>,
        address: u64,
    ) -> Result<HookAction> {
        self.events.push(Event::PreCode(address));
        if self.events.len() > 16 || self.stop_at == Some(address) {
            return Ok(HookAction::Stop);
        }
        if let Some((source, target)) = self.redirect_and_stop_at
            && address == source
        {
            engine.reg_write(Register::RIP, target);
            engine.emu_stop();
        }
        Ok(HookAction::Continue)
    }

    fn on_fetch(
        &mut self,
        _: &mut Engine<ObservedMemory>,
        address: u64,
        size: usize,
    ) -> Result<()> {
        self.events.push(Event::Fetch(address, size));
        Ok(())
    }

    fn on_code(
        &mut self,
        _: &mut Engine<ObservedMemory>,
        address: u64,
        size: usize,
    ) -> Result<HookAction> {
        self.events.push(Event::Code(address, size));
        Ok(HookAction::Continue)
    }

    fn on_mem_fault(
        &mut self,
        _: &mut Engine<ObservedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> Result<FaultOutcome> {
        self.events.push(Event::MemoryFault(kind, address, size));
        Ok(FaultOutcome::Declined)
    }

    fn on_prot_fault(
        &mut self,
        _: &mut Engine<ObservedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> Result<FaultOutcome> {
        self.events
            .push(Event::ProtectionFault(kind, address, size));
        Ok(FaultOutcome::Declined)
    }

    fn on_invalid(
        &mut self,
        _: &mut Engine<ObservedMemory>,
        address: u64,
        size: usize,
    ) -> Result<FaultOutcome> {
        self.events.push(Event::Invalid(address, size));
        Ok(if self.handle_invalid {
            FaultOutcome::Handled
        } else {
            FaultOutcome::Declined
        })
    }
}

#[test]
fn count_stops_before_pre_code_and_fetch_at_the_next_unmapped_address() {
    let mut engine = engine();
    let nop = FIRST_UNMAPPED - 1;
    engine.memory.write_code(nop, &[0x90]).unwrap();
    let mut spy = Spy::default();

    let result = engine.emu_start_with_hooks(nop, 0, 0, 1, &mut spy);

    assert!(result.is_ok(), "{result:?}; hooks: {:?}", spy.events);
    assert_eq!(engine.reg_read(Register::RIP), FIRST_UNMAPPED);
    assert!(!engine.stop_requested());
    assert_eq!(
        spy.events,
        [
            Event::PreCode(nop),
            Event::Fetch(nop, 1),
            Event::Code(nop, 1)
        ]
    );
    assert!(
        !engine
            .memory
            .permission_queries
            .borrow()
            .contains(&FIRST_UNMAPPED),
        "the next address must not be checked for execute permission"
    );
}

#[test]
fn pre_code_emu_stop_beats_the_unmapped_entry_and_preserves_the_resume_target() {
    for start in [true, false] {
        let mut engine = engine();
        engine.memory.write_code(PAGE, &[0x90]).unwrap();
        let mut stopper = Spy {
            redirect_and_stop_at: Some((FIRST_UNMAPPED, PAGE)),
            ..Spy::default()
        };

        let result = if start {
            engine.emu_start_with_hooks(FIRST_UNMAPPED, 0, 0, 0, &mut stopper)
        } else {
            engine.reg_write(Register::RIP, FIRST_UNMAPPED);
            engine.emu_resume_with_hooks(&mut stopper)
        };

        assert!(result.is_ok(), "{result:?}; hooks: {:?}", stopper.events);
        assert_eq!(stopper.events, [Event::PreCode(FIRST_UNMAPPED)]);
        assert!(engine.memory.permission_queries.borrow().is_empty());
        assert!(engine.stop_requested());
        assert_eq!(engine.reg_read(Register::RIP), PAGE);

        let mut resumer = Spy {
            stop_at: Some(PAGE + 1),
            ..Spy::default()
        };
        engine.emu_resume_with_hooks(&mut resumer).unwrap();

        assert_eq!(
            resumer.events,
            [
                Event::PreCode(PAGE),
                Event::Fetch(PAGE, 16),
                Event::Code(PAGE, 1),
                Event::PreCode(PAGE + 1),
            ]
        );
        assert!(!engine.stop_requested());
        assert_eq!(engine.reg_read(Register::RIP), PAGE + 1);
    }
}

#[test]
fn a_handled_decode_invalid_consumes_one_legacy_count_slot() {
    let mut engine = engine();
    // The existing hook_control_test pins FF FF as exactly two undecodable
    // bytes. Two such entries and an independent address-stop bound the test.
    engine
        .memory
        .write_code(PAGE, &[0xff, 0xff, 0xff, 0xff])
        .unwrap();
    let mut spy = Spy {
        handle_invalid: true,
        ..Spy::default()
    };

    engine
        .emu_start_with_hooks(PAGE, PAGE + 4, 0, 1, &mut spy)
        .unwrap();

    assert_eq!(
        spy.events,
        [
            Event::PreCode(PAGE),
            Event::Fetch(PAGE, 16),
            Event::Invalid(PAGE, 2)
        ]
    );
    assert_eq!(engine.reg_read(Register::RIP), PAGE + 2);
    assert!(!engine.stop_requested());
}

#[test]
fn a_handled_execute_invalid_does_not_consume_a_second_legacy_count_slot() {
    let mut engine = engine();
    // UD2 decodes successfully; execution invokes on_invalid. The NOPs
    // separate zero, one, and two following dispatches. The until address
    // and Spy's event fuse are independent of count.
    engine
        .memory
        .write_code(PAGE, &[0x0f, 0x0b, 0x90, 0x90])
        .unwrap();
    let mut spy = Spy {
        handle_invalid: true,
        ..Spy::default()
    };

    engine
        .emu_start_with_hooks(PAGE, PAGE + 4, 0, 2, &mut spy)
        .unwrap();

    assert_eq!(engine.reg_read(Register::RIP), PAGE + 3);
    assert!(!engine.stop_requested());
    // Retain fetch order and address, but not the decoder's lookahead size.
    let events: Vec<_> = spy
        .events
        .into_iter()
        .map(|event| match event {
            Event::Fetch(address, _) => Event::Fetch(address, 0),
            other => other,
        })
        .collect();
    assert_eq!(
        events,
        [
            Event::PreCode(PAGE),
            Event::Fetch(PAGE, 0),
            Event::Code(PAGE, 2),
            Event::Invalid(PAGE, 2),
            Event::PreCode(PAGE + 2),
            Event::Fetch(PAGE + 2, 0),
            Event::Code(PAGE + 2, 1),
        ]
    );
}
