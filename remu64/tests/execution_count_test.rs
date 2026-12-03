//! Portable AU-04 regression candidates. Intended for remu64's integration-test suite.

use std::cell::RefCell;

use remu64::memory::{MemoryRegionMut, MemoryRegionRef, MemoryTrait};
use remu64::{
    AccessKind, EmulatorError, Engine, EngineMode, FaultOutcome, HookAction, HookManager,
    OwnedMemory, Permission, Register, Result, RunStop,
};

const PAGE: u64 = 0x1000;
const FIRST_UNMAPPED: u64 = PAGE + 0x1000;

#[derive(Default)]
struct ObservedMemory {
    inner: OwnedMemory,
    permission_queries: RefCell<Vec<u64>>,
    read_ranges: RefCell<Vec<(u64, usize)>>,
    deny_read_at: Option<u64>,
    deny_execute_at: Option<u64>,
    provide_fused_window: bool,
    fused_reads: RefCell<Vec<(u64, usize)>>,
}

impl MemoryTrait for ObservedMemory {
    fn find_region(&self, address: u64) -> Option<MemoryRegionRef<'_>> {
        // A backing with finer permission granularity cannot lend a whole
        // region whose rights would disagree with its point query.
        if self.deny_execute_at.is_some() {
            None
        } else {
            self.inner.find_region(address)
        }
    }

    fn find_region_mut(&mut self, address: u64) -> Option<MemoryRegionMut<'_>> {
        self.inner.find_region_mut(address)
    }

    fn read(&self, address: u64, buf: &mut [u8]) -> Result<()> {
        self.read_ranges.borrow_mut().push((address, buf.len()));
        if self.deny_read_at == Some(address) {
            return Err(EmulatorError::PermissionDenied {
                address,
                size: buf.len(),
                kind: AccessKind::Read,
            });
        }
        self.inner.read(address, buf)
    }

    fn try_read_execute_window(&self, address: u64, buf: &mut [u8]) -> bool {
        if !self.provide_fused_window
            || self.deny_read_at == Some(address)
            || self.deny_execute_at.is_some()
            || !self.inner.try_read_execute_window(address, buf)
        {
            return false;
        }
        self.fused_reads.borrow_mut().push((address, buf.len()));
        true
    }

    fn host_byte_usage(&self) -> Option<u64> {
        self.inner.host_byte_usage()
    }

    fn permissions(&self, address: u64) -> Result<Permission> {
        self.permission_queries.borrow_mut().push(address);
        let permissions = self.inner.permissions(address)?;
        Ok(if self.deny_execute_at == Some(address) {
            permissions - Permission::EXEC
        } else {
            permissions
        })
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

#[test]
fn stopped_fetch_does_not_read_the_current_external_window() {
    struct StopFetch(Option<u64>);

    impl HookManager<ObservedMemory> for StopFetch {
        fn on_fetch(
            &mut self,
            engine: &mut Engine<ObservedMemory>,
            _address: u64,
            _size: usize,
        ) -> Result<()> {
            if let Some(target) = self.0 {
                engine.reg_write(Register::RIP, target);
            }
            engine.emu_stop();
            Ok(())
        }
    }

    for redirect in [None, Some(PAGE + 0x80)] {
        let mut e = engine();
        let resume = redirect.unwrap_or(PAGE);
        e.memory.write(resume, &[0xb8, 42, 0, 0, 0]).unwrap(); // MOV EAX, 42
        e.memory.deny_read_at = Some(PAGE);
        let result = e.emu_start_with_reason(PAGE, 0, 0, 1, &mut StopFetch(redirect));
        assert!(matches!(result, Ok(RunStop::Stopped)), "{result:?}");
        assert!(e.memory.read_ranges.borrow().is_empty());
        assert_eq!(e.reg_read(Register::RIP), resume);
        assert_eq!(e.reg_read(Register::RAX), 0);
        assert_eq!(e.budget_spent().unwrap().instructions, 0);

        e.memory.deny_read_at = None;
        e.emu_start(resume, resume + 5, 0, 1).unwrap();
        assert_eq!(e.reg_read(Register::RIP), resume + 5);
        assert_eq!(e.reg_read(Register::RAX), 42);
    }
}

#[test]
fn subpage_external_permissions_hold_for_cold_cached_and_invalid_decodes() {
    let mut e = engine();
    let ip = PAGE + 0x40;
    let mov_eax = [0xb8, 42, 0, 0, 0];
    e.memory.write(ip, &mov_eax).unwrap();
    let reject = |e: &mut Engine<ObservedMemory>, at| {
        e.memory.deny_execute_at = Some(at);
        e.memory.permission_queries.borrow_mut().clear();
        let instructions = e.budget_spent().unwrap().instructions;
        let result = e.emu_start(ip, 0, 0, 1);
        assert!(
            matches!(result, Err(EmulatorError::PermissionDenied {
                address, size: 1, kind: AccessKind::Fetch
            }) if address == at),
            "{result:?}"
        );
        assert!(e.memory.permission_queries.borrow().contains(&at));
        assert_eq!(e.reg_read(Register::RIP), ip);
        assert_eq!(e.budget_spent().unwrap().instructions, instructions);
    };

    reject(&mut e, ip + 2); // Cold decoder.
    // Permission for lookahead is not permission to execute those bytes.
    e.memory.deny_execute_at = Some(ip + mov_eax.len() as u64);
    e.emu_start(ip, 0, 0, 1).unwrap();
    assert_eq!(e.reg_read(Register::RAX), 42);
    e.reg_write(Register::RAX, 0);
    reject(&mut e, ip + 2); // Same bytes and IP, now in the decode cache.
    assert_eq!(e.reg_read(Register::RAX), 0);

    e.memory.deny_execute_at = None;
    e.memory.write(ip, &[0xff, 0xff]).unwrap();
    assert!(matches!(
        e.emu_start(ip, 0, 0, 1),
        Err(EmulatorError::InvalidInstruction(address)) if address == ip
    ));
    reject(&mut e, ip + 1); // Decode-time invalid still consumes these bytes.
}

#[test]
fn one_homogeneous_fetch_needs_no_duplicate_point_query() {
    let mut e = engine();
    let ip = PAGE + 0x40;
    e.memory.write(ip, &[0xb8, 42, 0, 0, 0]).unwrap();
    // The safe shortcut is needed on both a cold decoder and a cache hit.
    for _ in 0..2 {
        e.reg_write(Register::RAX, 0);
        e.memory.permission_queries.borrow_mut().clear();
        e.memory.read_ranges.borrow_mut().clear();
        e.emu_start(ip, 0, 0, 1).unwrap();
        assert_eq!(e.reg_read(Register::RAX), 42);
        assert_eq!(*e.memory.read_ranges.borrow(), [(ip, 16)]);
        assert_eq!(
            *e.memory.permission_queries.borrow(),
            [ip],
            "the initial point check and the post-fetch span prove the instruction"
        );
    }
}

#[test]
fn continuation_fetch_hook_can_revoke_the_already_fetched_first_page() {
    struct RevokeOnContinuation;

    impl HookManager<ObservedMemory> for RevokeOnContinuation {
        fn on_fetch(
            &mut self,
            engine: &mut Engine<ObservedMemory>,
            address: u64,
            _: usize,
        ) -> Result<()> {
            if address == FIRST_UNMAPPED {
                engine
                    .memory
                    .protect(PAGE, 0x1000, Permission::READ | Permission::WRITE)?;
            }
            Ok(())
        }
    }

    for warmed in [false, true] {
        let mut e = engine();
        e.memory
            .map(FIRST_UNMAPPED, 0x1000, Permission::ALL)
            .unwrap();
        let ip = FIRST_UNMAPPED - 2;
        e.memory.write(ip, &[0xb8, 42, 0, 0, 0]).unwrap();
        if warmed {
            e.emu_start(ip, 0, 0, 1).unwrap();
        }
        let spent = e.budget_spent().unwrap().instructions;
        e.reg_write(Register::RAX, 0);
        e.memory.read_ranges.borrow_mut().clear();
        let result = e.emu_start_with_hooks(ip, 0, 0, 1, &mut RevokeOnContinuation);
        assert!(
            matches!(
                result,
                Err(EmulatorError::PermissionDenied {
                    address, size: 1, kind: AccessKind::Fetch
                }) if address == ip
            ),
            "cache warmed={warmed}: {result:?}"
        );
        assert_eq!(
            *e.memory.read_ranges.borrow(),
            [(ip, 2), (FIRST_UNMAPPED, 16)]
        );
        assert_eq!(e.reg_read(Register::RAX), 0);
        assert_eq!(e.reg_read(Register::RIP), ip);
        assert_eq!(e.budget_spent().unwrap().instructions, spent);
    }
}

#[test]
fn engine_uses_one_fused_read_only_when_the_backing_proves_the_window() {
    let mut e = engine();
    let ip = PAGE + 0x40;
    e.memory.write(ip, &[0xb8, 42, 0, 0, 0]).unwrap();
    e.memory.provide_fused_window = true;
    // The cold decoder and cache hit both consult current authority.
    for _ in 0..2 {
        e.reg_write(Register::RAX, 0);
        e.memory.fused_reads.borrow_mut().clear();
        e.memory.read_ranges.borrow_mut().clear();
        e.emu_start(ip, 0, 0, 1).unwrap();
        assert_eq!(e.reg_read(Register::RAX), 42);
        assert_eq!(*e.memory.fused_reads.borrow(), [(ip, 16)]);
        assert!(e.memory.read_ranges.borrow().is_empty());
    }
    // A denied ordinary read retains the same fault kind, address, size
    // and lack of retired work. It cannot inherit the earlier proof.
    e.memory.deny_read_at = Some(ip);
    e.memory.fused_reads.borrow_mut().clear();
    let before = e.budget_spent().unwrap().instructions;
    let result = e.emu_start(ip, 0, 0, 1);
    assert!(
        matches!(result, Err(EmulatorError::PermissionDenied {
        address, size: 16, kind: AccessKind::Fetch
    }) if address == ip),
        "{result:?}"
    );
    assert!(e.memory.fused_reads.borrow().is_empty());
    assert_eq!(*e.memory.read_ranges.borrow(), [(ip, 16)]);
    assert_eq!(e.budget_spent().unwrap().instructions, before);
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
    skip_at: Option<u64>,
    repair_read_at: Option<u64>,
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
        Ok(if self.skip_at == Some(address) {
            HookAction::Skip
        } else {
            HookAction::Continue
        })
    }

    fn on_mem_fault(
        &mut self,
        engine: &mut Engine<ObservedMemory>,
        kind: AccessKind,
        address: u64,
        size: usize,
    ) -> Result<FaultOutcome> {
        self.events.push(Event::MemoryFault(kind, address, size));
        if kind == AccessKind::Read && self.repair_read_at == Some(address) {
            self.repair_read_at = None;
            engine.memory.map(address, 0x1000, Permission::ALL)?;
            engine.memory.write(address, &0x1234u64.to_le_bytes())?;
            return Ok(FaultOutcome::Handled);
        }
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

#[test]
fn embedding_count_skip_spends_the_last_slot_without_fetching_the_next_page() {
    let mut e = engine();
    let ip = FIRST_UNMAPPED - 2;
    e.memory.write_code(ip, &[0xff, 0xc0]).unwrap(); // inc eax
    e.reg_write(Register::RAX, 17);
    let mut spy = Spy {
        skip_at: Some(ip),
        ..Spy::default()
    };

    e.emu_start_with_hooks(ip, 0, 0, 1, &mut spy).unwrap();

    assert_eq!(e.reg_read(Register::RAX), 17);
    assert_eq!(e.reg_read(Register::RIP), FIRST_UNMAPPED);
    assert_eq!(
        spy.events,
        [Event::PreCode(ip), Event::Fetch(ip, 2), Event::Code(ip, 2)]
    );
    assert!(
        !e.memory
            .permission_queries
            .borrow()
            .contains(&FIRST_UNMAPPED)
    );
}

#[test]
fn embedding_count_does_not_mask_a_last_slot_fault_or_redispatch_a_repair() {
    const DATA: u64 = 0x3000;
    for (count, repair) in [(0, false), (1, false), (1, true)] {
        let mut e = engine();
        let ip = FIRST_UNMAPPED - 3;
        e.memory.write_code(ip, &[0x48, 0x8b, 0x03]).unwrap(); // mov rax,[rbx]
        e.reg_write(Register::RBX, DATA);
        let mut spy = Spy {
            repair_read_at: repair.then_some(DATA),
            ..Spy::default()
        };
        let result = e.emu_start_with_hooks(ip, 0, 0, count, &mut spy);
        if repair {
            result.unwrap();
            assert_eq!(e.reg_read(Register::RAX), 0x1234);
        } else {
            assert!(
                matches!(
                    result,
                    Err(remu64::EmulatorError::UnmappedMemory {
                        address: DATA,
                        size: 8,
                        kind: AccessKind::Read
                    })
                ),
                "{result:?}"
            );
            assert_eq!(e.reg_read(Register::RAX), 0);
        }
        assert_eq!(
            e.reg_read(Register::RIP),
            if repair { FIRST_UNMAPPED } else { ip }
        );
        assert_eq!(
            spy.events,
            [
                Event::PreCode(ip),
                Event::Fetch(ip, 3),
                Event::Code(ip, 3),
                Event::MemoryFault(AccessKind::Read, DATA, 8)
            ]
        );
    }
}

#[test]
fn embedding_count_rep_allowance_belongs_to_the_caller_across_starts() {
    // Charge admission to an element, not retirement. A fault after this
    // callback would still spend this caller-owned allowance.
    struct Allowance {
        left: usize,
        writes: Vec<u64>,
    }
    impl HookManager<ObservedMemory> for Allowance {
        fn on_rep_iteration(&mut self, _: &Engine<ObservedMemory>, _: u64) -> Result<HookAction> {
            Ok(if let Some(left) = self.left.checked_sub(1) {
                self.left = left;
                HookAction::Continue
            } else {
                HookAction::Stop
            })
        }
        fn on_mem_write(
            &mut self,
            _: &mut Engine<ObservedMemory>,
            addr: u64,
            _: &[u8],
        ) -> Result<()> {
            self.writes.push(addr);
            Ok(())
        }
    }

    let mut e = engine();
    let ip = FIRST_UNMAPPED - 2;
    e.memory.write_code(ip, &[0xf3, 0xaa]).unwrap(); // rep stosb
    e.reg_write(Register::RIP, ip);
    e.reg_write(Register::RDI, PAGE);
    e.reg_write(Register::RCX, 3);
    e.reg_write(Register::AL, 0x5a);
    let mut meter = Allowance {
        left: 2,
        writes: Vec::new(),
    };
    for (grant, completed) in [(0, 2u64), (0, 2), (1, 3)] {
        meter.left += grant;
        let resume = e.reg_read(Register::RIP);
        e.emu_start_with_hooks(resume, 0, 0, 1, &mut meter).unwrap();
        assert_eq!(meter.left, 0);
        assert_eq!(e.reg_read(Register::RCX), 3 - completed);
        assert_eq!(e.reg_read(Register::RDI), PAGE + completed);
        assert_eq!(e.stop_requested(), completed < 3);
        assert_eq!(
            e.reg_read(Register::RIP),
            if completed < 3 { ip } else { FIRST_UNMAPPED }
        );
        assert_eq!(meter.writes, (PAGE..PAGE + completed).collect::<Vec<_>>());
        let mut bytes = [0; 4];
        e.memory.read(PAGE, &mut bytes).unwrap();
        assert_eq!(
            bytes,
            if completed == 2 {
                [0x5a, 0x5a, 0, 0]
            } else {
                [0x5a, 0x5a, 0x5a, 0]
            }
        );
        assert!(
            !e.memory
                .permission_queries
                .borrow()
                .contains(&FIRST_UNMAPPED)
        );
    }
}

#[test]
fn embedding_count_bounded_restart_and_raw_resume_have_different_limits() {
    let mut e = engine();
    e.memory.write_code(PAGE, &[0x90; 4]).unwrap();
    let mut spy = Spy {
        stop_at: Some(PAGE + 4),
        ..Spy::default()
    };
    for i in 0..2 {
        e.emu_start_with_hooks(PAGE + i, 0, 0, 1, &mut spy).unwrap();
        assert_eq!(e.reg_read(Register::RIP), PAGE + i + 1);
    }
    e.emu_resume_with_hooks(&mut spy).unwrap();
    assert_eq!(e.reg_read(Register::RIP), PAGE + 4);
    let dispatched: Vec<_> = spy
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Code(ip, _) => Some(*ip),
            _ => None,
        })
        .collect();
    assert_eq!(dispatched, [PAGE, PAGE + 1, PAGE + 2, PAGE + 3]);
    assert_eq!(spy.events.last(), Some(&Event::PreCode(PAGE + 4)));
}

#[test]
fn embedding_count_one_slot_can_load_three_rep_elements() {
    let mut e = engine();
    let ip = FIRST_UNMAPPED - 2;
    e.memory.write_code(ip, &[0xf3, 0xac]).unwrap(); // rep lodsb
    e.memory.write(PAGE, &[0x7f, 0x80, 0xaa]).unwrap();
    e.reg_write(Register::RSI, PAGE);
    e.reg_write(Register::RCX, 3);
    let mut spy = Spy::default();
    e.emu_start_with_hooks(ip, 0, 0, 1, &mut spy).unwrap();
    assert_eq!(e.reg_read(Register::RCX), 0);
    assert_eq!(e.reg_read(Register::RSI), PAGE + 3);
    assert_eq!(e.reg_read(Register::AL), 0xaa);
    assert_eq!(e.reg_read(Register::RIP), FIRST_UNMAPPED);
    assert_eq!(
        spy.events,
        [Event::PreCode(ip), Event::Fetch(ip, 2), Event::Code(ip, 2)]
    );
    assert!(
        !e.memory
            .permission_queries
            .borrow()
            .contains(&FIRST_UNMAPPED)
    );
}

#[test]
fn embedding_count_repaired_rep_restarts_only_the_faulting_suffix() {
    let mut e = engine();
    const DATA: u64 = 0x3000;
    const NEXT: u64 = DATA + 0x1000;
    e.memory.map(DATA, 0x1000, Permission::ALL).unwrap();
    let ip = FIRST_UNMAPPED - 2;
    e.memory.write_code(ip, &[0xf3, 0xaa]).unwrap(); // rep stosb
    e.reg_write(Register::RDI, NEXT - 2);
    e.reg_write(Register::RCX, 4);
    e.reg_write(Register::AL, 0x5a);
    let result = e.emu_start(ip, 0, 0, 1);
    assert!(
        matches!(
            result,
            Err(remu64::EmulatorError::UnmappedMemory {
                address: NEXT,
                size: 1,
                kind: AccessKind::Write
            })
        ),
        "{result:?}"
    );
    assert_eq!(e.reg_read(Register::RIP), ip);
    assert_eq!(e.reg_read(Register::RCX), 2);
    assert_eq!(e.reg_read(Register::RDI), NEXT);
    let mut prefix = [0; 2];
    e.memory.read(NEXT - 2, &mut prefix).unwrap();
    assert_eq!(prefix, [0x5a; 2]);

    // Mark the committed prefix to make a replay observable.
    e.memory.write(NEXT - 2, &[1, 2]).unwrap();
    e.memory.map(NEXT, 0x1000, Permission::ALL).unwrap();
    e.emu_start(e.reg_read(Register::RIP), 0, 0, 1).unwrap();
    assert_eq!(e.reg_read(Register::RIP), FIRST_UNMAPPED);
    assert_eq!(e.reg_read(Register::RDI), NEXT + 2);
    assert_eq!(e.reg_read(Register::RCX), 0);
    let mut bytes = [0; 5];
    e.memory.read(NEXT - 2, &mut bytes).unwrap();
    assert_eq!(bytes, [1, 2, 0x5a, 0x5a, 0]);
}

#[path = "common/run_stop.rs"]
mod run_stop;

#[path = "common/mxcsr_profile.rs"]
mod mxcsr_profile;

#[test]
fn checked_profile_distinguishes_refusal_from_engine_failure() {
    use remu64::{EmulatorError, MaskedSimdRunError, hooks::NoHooks};
    use std::error::Error;
    let mut e = engine();
    e.cpu.mxcsr = 0x1f00;
    assert_eq!(e.cpu.unmasked_simd_exceptions(), 1);
    let err = e
        .emu_start_checked_mxcsr(FIRST_UNMAPPED, 0, 0, 1, &mut NoHooks)
        .unwrap_err();
    assert!(matches!(
        err,
        MaskedSimdRunError::Unmasked {
            rip: FIRST_UNMAPPED,
            mxcsr: 0x1f00
        }
    ));
    assert!(err.source().is_none());
    assert!(e.memory.permission_queries.borrow().is_empty());
    e.cpu.mxcsr = 0xffff;
    assert_eq!(e.cpu.unmasked_simd_exceptions(), 0);
    let err = e
        .emu_start_checked_mxcsr(FIRST_UNMAPPED, 0, 0, 1, &mut NoHooks)
        .unwrap_err();
    assert!(matches!(
        err,
        MaskedSimdRunError::Emulation(EmulatorError::UnmappedMemory { .. })
    ));
    assert!(err.source().unwrap().is::<EmulatorError>());
}
