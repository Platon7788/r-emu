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

// ---------------------------------------------------------------------------
// How many fetch-fault offers one instruction generates
//
// `check_executable` is called twice per instruction — once from `step`, before
// anything is fetched, and once per fetched chunk from the decode loop — so a
// consumer that *counts* fault offers rather than just handling them needs to
// know what to expect. The tests below pin those counts.
//
// These numbers are the **current contract**, not a desired one: they record
// what the engine does today so that a change to the fetch path has to be
// deliberate. They are not an argument that this is the right number.
//
// Stage 3A did measure whether the `step`-level call could go, by deleting it
// and running the suite. It could not, and notably *not* because the counts
// here move — they do not. Three `mem_fault_test` cases fail because every
// fetch fault's reported size grows from the honest single-byte probe to the
// decoder's 16-byte lookahead; `on_fetch` starts firing for addresses not yet
// cleared to execute (pinned below); and a page mapped `WRITE`-only starts
// offering two protection faults where it offered one. That last one is
// specifically the `WRITE`-only shape — an `EXEC`-without-`READ` page offers
// one either way, and `check_executable`'s doc comment carries both
// measurements so the two are not conflated again.
// ---------------------------------------------------------------------------

/// Two adjacent pages, mapped `READ | WRITE` — readable, so a fetch of their
/// bytes succeeds, but not executable, so the executability check is the only
/// thing that can fault on them.
const NO_EXEC: u64 = 0x2000;
const NO_EXEC_TAIL: u64 = 0x3000;

/// `mov rax, 7` — seven bytes, so placing it at `NO_EXEC_TAIL - 2` puts two
/// bytes on one page and five on the next.
const MOV_RAX_7: [u8; 7] = [0x48, 0xC7, 0xC0, 0x07, 0x00, 0x00, 0x00];

/// Counts every fetch fault offered, and optionally repairs it.
///
/// Repairing means granting the whole page `Permission::ALL`, which is what a
/// real consumer's repair looks like: it persists, so a second check of the
/// same page cannot fault again. That is exactly what makes the counts below
/// measure *distinct* offers rather than retries.
/// What happened, in the order it happened, so an assertion can be about
/// sequence rather than only about counts.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    Fetch(u64),
    ProtFault(u64),
}

#[derive(Default)]
struct FetchFaultCounter {
    mem_faults: Vec<(u64, usize)>,
    prot_faults: Vec<(u64, usize)>,
    fetches: Vec<(u64, usize)>,
    order: Vec<Event>,
    repair: bool,
}

impl FetchFaultCounter {
    fn repairing() -> Self {
        Self {
            repair: true,
            ..Self::default()
        }
    }

    fn outcome(&self, engine: &mut Engine<OwnedMemory>, addr: u64) -> FaultOutcome {
        if !self.repair {
            return FaultOutcome::Declined;
        }
        let page = addr & !0xFFF;
        if engine.memory.is_mapped(page) {
            engine
                .memory
                .protect(page, 0x1000, Permission::ALL)
                .unwrap();
        } else {
            engine.memory.map(page, 0x1000, Permission::ALL).unwrap();
        }
        FaultOutcome::Handled
    }
}

impl HookManager<OwnedMemory> for FetchFaultCounter {
    /// Recorded in the same list as the faults, so the *order* of the two is
    /// what the assertion sees. That order is the whole reason the duplicated
    /// `check_executable` call is kept, and nothing else pins it.
    fn on_fetch(&mut self, _e: &mut Engine<OwnedMemory>, a: u64, s: usize) -> remu64::Result<()> {
        self.fetches.push((a, s));
        self.order.push(Event::Fetch(a));
        Ok(())
    }

    fn on_mem_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        k: AccessKind,
        a: u64,
        s: usize,
    ) -> remu64::Result<FaultOutcome> {
        if k != AccessKind::Fetch {
            return Ok(FaultOutcome::Declined);
        }
        self.mem_faults.push((a, s));
        Ok(self.outcome(e, a))
    }

    fn on_prot_fault(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        k: AccessKind,
        a: u64,
        s: usize,
    ) -> remu64::Result<FaultOutcome> {
        if k != AccessKind::Fetch {
            return Ok(FaultOutcome::Declined);
        }
        self.prot_faults.push((a, s));
        self.order.push(Event::ProtFault(a));
        Ok(self.outcome(e, a))
    }
}

fn counting_engine() -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(NO_EXEC, 0x2000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
}

/// Shape 1: a single non-executable page, with a hook that declines.
///
/// Current contract: **one** offer, `on_prot_fault`, size 1, at the
/// instruction's own address. The run ends there, so the decode loop's own
/// check never runs.
#[test]
fn a_non_exec_page_offers_exactly_one_fetch_fault() {
    let mut engine = counting_engine();
    engine.memory.write(NO_EXEC, &MOV_RAX_7).unwrap();

    let mut hooks = FetchFaultCounter::default();
    let result = engine.emu_start_with_hooks(NO_EXEC, 0, 0, 1, &mut hooks);

    assert!(result.is_err(), "a declined fetch fault must end the run");
    assert_eq!(hooks.prot_faults, vec![(NO_EXEC, 1)]);
    assert!(hooks.mem_faults.is_empty(), "the page is mapped");
}

/// Shape 2: one instruction straddling two non-executable pages, with a hook
/// that repairs every offer.
///
/// Current contract: **two** offers, one per page — the second is the decode
/// loop's re-check of the continuation page, and it is load-bearing. Both are
/// `on_prot_fault` with size 1, and the instruction then runs.
#[test]
fn a_straddling_instruction_offers_one_fetch_fault_per_non_exec_page() {
    let straddle = NO_EXEC_TAIL - 2;
    let mut engine = counting_engine();
    engine.memory.write(straddle, &MOV_RAX_7).unwrap();

    let mut hooks = FetchFaultCounter::repairing();
    engine
        .emu_start_with_hooks(straddle, 0, 0, 1, &mut hooks)
        .expect("both repairs should let the instruction run");

    assert_eq!(hooks.prot_faults, vec![(straddle, 1), (NO_EXEC_TAIL, 1)]);
    assert!(hooks.mem_faults.is_empty());
    assert_eq!(engine.reg_read(Register::RAX), 7, "the instruction ran");
}

/// Shape 3: a hook that repairs on the first offer, on a single page.
///
/// Current contract: a *successful* repair still costs exactly **one** offer.
/// The duplicated `check_executable` does not double the count, because the
/// repair persists and the second call finds the page already executable —
/// which is why the doubling is a cost in calls, not in offers.
#[test]
fn a_repair_on_the_first_offer_costs_only_that_one_offer() {
    let mut engine = counting_engine();
    engine.memory.write(NO_EXEC, &MOV_RAX_7).unwrap();

    let mut hooks = FetchFaultCounter::repairing();
    engine
        .emu_start_with_hooks(NO_EXEC, 0, 0, 1, &mut hooks)
        .expect("the repaired page should be executable");

    assert_eq!(hooks.prot_faults, vec![(NO_EXEC, 1)]);
    assert!(hooks.mem_faults.is_empty());
    assert_eq!(engine.reg_read(Register::RAX), 7);
}

/// A page's executability is decided **before** any of its bytes are fetched.
///
/// This is the ordering the `step`-level `check_executable` call exists to
/// produce, and it is the load-bearing half of why that call was kept when
/// Stage 3A measured deleting it. Without the call the same events arrive in
/// the opposite order — `on_fetch` first, for an address the engine has not yet
/// agreed to execute — while the *counts* stay identical, so a count-only test
/// cannot see the difference. Hence an assertion about sequence.
#[test]
fn executability_is_decided_before_the_first_byte_is_fetched() {
    let mut engine = counting_engine();
    engine.memory.write(NO_EXEC, &MOV_RAX_7).unwrap();

    let mut hooks = FetchFaultCounter::repairing();
    engine
        .emu_start_with_hooks(NO_EXEC, 0, 0, 1, &mut hooks)
        .expect("the repaired page should be executable");

    assert_eq!(
        hooks.order.first(),
        Some(&Event::ProtFault(NO_EXEC)),
        "the executability fault must come before any fetch of the page: a hook must not be shown bytes from a page the engine has not yet agreed to execute"
    );
    assert!(
        hooks.order.iter().any(|e| matches!(e, Event::Fetch(_))),
        "the instruction did run, so its bytes were fetched -- an ordering assertion whose second event never happens would pass vacuously"
    );
}

/// Entry preflight succeeded, but this very fetch can still revoke execute.
#[test]
fn revoking_execute_in_the_fetch_hook_prevents_retirement() {
    struct Revoke;
    impl HookManager<OwnedMemory> for Revoke {
        fn on_fetch(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            a: u64,
            _: usize,
        ) -> remu64::Result<()> {
            assert_eq!(a, CODE);
            e.memory.protect(CODE, 4096, Permission::READ)
        }
    }
    let mut e = engine();
    e.memory.write(CODE, &[0x48, 0xff, 0xc0]).unwrap();
    e.reg_write(Register::RAX, 41);
    let err = e
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut Revoke)
        .unwrap_err();
    assert!(matches!(
        err,
        remu64::EmulatorError::PermissionDenied {
            address: CODE,
            size: 1,
            kind: AccessKind::Fetch
        }
    ));
    assert_eq!(e.reg_read(Register::RAX), 41);
    assert_eq!(e.reg_read(Register::RIP), CODE);
}
