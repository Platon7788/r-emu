use crate::{
    BudgetResource, CowMemory, EmulatorError, Engine, EngineMode, Flags, HookAction, HookManager,
    OwnedMemory, Permission, Register, error::Result, memory::MemoryTrait as _,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
const PC: u64 = 0x1000;
const DATA: u64 = 0x1800;
const CHILD: u64 = 0x1010;

// Test-only monotonic clock. No sleeps, host timing assumptions or production clock injection.
pub(super) struct ManualClock {
    origin: Instant,
    nanos: AtomicU64,
    reads: AtomicU64,
}
impl ManualClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            origin: Instant::now(),
            nanos: 0.into(),
            reads: 0.into(),
        })
    }
    pub(super) fn now(&self) -> Instant {
        self.reads.fetch_add(1, Relaxed);
        self.origin + Duration::from_nanos(self.nanos.load(Relaxed))
    }
    fn advance(&self, n: u64) {
        self.nanos.fetch_add(n, Relaxed);
    }
}
fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
fn base(code: &[u8]) -> OwnedMemory {
    let mut m = OwnedMemory::default();
    m.map(PC, 4096, Permission::ALL).unwrap();
    m.write_code(PC, code).unwrap();
    m.write_code(CHILD, &[0x90]).unwrap();
    m
}
fn guest(code: &[u8], limit: Duration) -> (Engine<OwnedMemory>, Arc<ManualClock>) {
    let mut e = Engine::new_memory(EngineMode::Mode64, base(code));
    e.set_wall_time_budget(Some(limit)).unwrap();
    let clock = ManualClock::new();
    e.wall.clock = Some(clock.clone());
    (e, clock)
}
fn expired<T: std::fmt::Debug>(r: Result<T>, limit: u64, spent: u64) {
    assert!(
        matches!(r,Err(EmulatorError::BudgetExhausted{resource:BudgetResource::WallTime,limit:l,spent:s}) if (l,s)==(limit,spent)),
        "{r:?}"
    );
}
struct Delay<'a>(&'a ManualClock, u64);
impl HookManager<OwnedMemory> for Delay<'_> {
    fn on_code(&mut self, _: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<HookAction> {
        self.0.advance(self.1);
        Ok(HookAction::Continue)
    }
}
#[test]
fn nested_time_is_counted_once_and_idle_time_is_excluded() {
    struct Outer<'a>(&'a ManualClock);
    impl HookManager<OwnedMemory> for Outer<'_> {
        fn on_pre_code(&mut self, e: &mut Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            self.0.advance(3_000_000);
            e.emu_start_with_hooks(CHILD, 0, 0, 1, &mut Delay(self.0, 4_000_000))?;
            assert_eq!(e.wall_time_budget(), Some((ms(10), ms(7))));
            self.0.advance(2_000_000);
            Ok(HookAction::Continue)
        }
    }
    let (mut e, clock) = guest(&[0x83, 0xc0, 1], ms(10));
    e.emu_start_with_hooks(PC, 0, 0, 1, &mut Outer(&clock))
        .unwrap();
    assert_eq!(e.reg_read(Register::RAX), 1);
    clock.advance(500_000_000);
    assert_eq!(e.wall_time_budget(), Some((ms(10), ms(9))));
    e.reg_write(Register::RIP, PC);
    expired(
        e.emu_resume_with_hooks(&mut Delay(&clock, 1_000_000)),
        10,
        10,
    );
    assert_eq!(
        (e.reg_read(Register::RIP), e.reg_read(Register::RAX)),
        (PC, 1)
    );
}
#[test]
fn expired_rep_callback_cannot_admit_the_next_element() {
    struct Rep<'a>(&'a ManualClock, usize);
    impl HookManager<OwnedMemory> for Rep<'_> {
        fn on_rep_iteration(&mut self, _: &Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            self.1 += 1;
            self.0
                .advance(if self.1 == 1 { 1_000_000 } else { 4_000_000 });
            Ok(HookAction::Continue)
        }
    }
    for op in [0xaa, 0xae] {
        let (mut e, clock) = guest(&[0xf3, op], ms(4));
        e.reg_write(Register::AL, 42);
        e.reg_write(Register::RCX, 3);
        e.reg_write(Register::RDI, DATA);
        if op == 0xae {
            e.memory.write(DATA, &[42, 42, 42]).unwrap();
        }
        e.cpu.rflags.remove(Flags::ZF);
        expired(
            e.emu_start_with_hooks(PC, 0, 0, 1, &mut Rep(&clock, 0)),
            4,
            5,
        );
        assert_eq!(
            (
                e.reg_read(Register::RIP),
                e.reg_read(Register::RDI),
                e.reg_read(Register::RCX)
            ),
            (PC, DATA + 1, 2)
        );
        if op == 0xaa {
            let mut out = [0; 3];
            e.memory.read(DATA, &mut out).unwrap();
            assert_eq!(out, [42, 0, 0]);
        } else {
            assert!(e.cpu.rflags.contains(Flags::ZF));
        }
        e.set_wall_time_budget(None).unwrap();
        e.emu_start(PC, PC + 2, 0, 0).unwrap();
        assert_eq!(e.reg_read(Register::RCX), 0);
    }
}
#[test]
fn late_stop_and_committed_memory_callback_do_not_report_success() {
    struct Stop<'a>(&'a ManualClock);
    impl HookManager<OwnedMemory> for Stop<'_> {
        fn on_pre_code(&mut self, _: &mut Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            self.0.advance(6_000_000);
            Ok(HookAction::Stop)
        }
    }
    let (mut e, c) = guest(&[0x90], ms(4));
    expired(e.emu_start_with_hooks(PC, 0, 0, 1, &mut Stop(&c)), 4, 6);
    assert_eq!(e.reg_read(Register::RIP), PC);
    struct Read<'a>(&'a ManualClock);
    impl HookManager<OwnedMemory> for Read<'_> {
        fn on_mem_read(&mut self, _: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<()> {
            self.0.advance(7_000_000);
            Ok(())
        }
    }
    let (mut e, c) = guest(&[0xac], ms(4));
    e.memory.write(DATA, &[42]).unwrap();
    e.reg_write(Register::RSI, DATA);
    expired(
        e.emu_start_with_hooks(PC, PC + 1, 0, 0, &mut Read(&c)),
        4,
        7,
    );
    assert_eq!(
        (
            e.reg_read(Register::RAX),
            e.reg_read(Register::RSI),
            e.reg_read(Register::RIP)
        ),
        (42, DATA + 1, PC + 1)
    );
}
#[test]
fn errors_and_unwinding_pause_the_clock_without_masking_the_cause() {
    struct Fail<'a>(&'a ManualClock, bool);
    impl HookManager<OwnedMemory> for Fail<'_> {
        fn on_pre_code(&mut self, _: &mut Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            self.0.advance(5_000_000);
            if self.1 {
                panic!("synthetic hook panic")
            }
            Err(EmulatorError::HookError(
                "synthetic callback failure".into(),
            ))
        }
    }
    for panic in [false, true] {
        let (mut e, c) = guest(&[0x90], ms(4));
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            e.emu_start_with_hooks(PC, 0, 0, 1, &mut Fail(&c, panic))
        }));
        if panic {
            assert!(r.is_err());
        } else {
            assert!(matches!(r, Ok(Err(EmulatorError::HookError(_)))));
        }
        c.advance(100_000_000);
        assert_eq!(e.wall_time_budget(), Some((ms(4), ms(5))));
        expired(e.emu_start(PC, 0, 0, 1), 4, 5);
        e.set_wall_time_budget(None).unwrap();
        let reads = c.reads.load(Relaxed);
        e.emu_start(PC, 0, 0, 1).unwrap();
        assert_eq!(c.reads.load(Relaxed), reads);
    }
}
#[test]
fn submillisecond_limits_are_compared_before_converting_the_error() {
    let (mut e, c) = guest(&[0x90], Duration::from_nanos(700));
    e.emu_start_with_hooks(PC, 0, 0, 1, &mut Delay(&c, 699))
        .unwrap();
    expired(e.emu_start_with_hooks(PC, 0, 0, 1, &mut Delay(&c, 1)), 0, 0);
    assert_eq!(
        e.wall_time_budget(),
        Some((Duration::from_nanos(700), Duration::from_nanos(700)))
    );
    assert_eq!(super::millis(Duration::MAX), u64::MAX);
}
#[test]
fn fork_made_inside_a_run_starts_paused_with_elapsed_balance() {
    type Memory = CowMemory<Arc<OwnedMemory>>;
    struct Fork<'a>(&'a ManualClock, Option<Engine<Memory>>);
    impl HookManager<Memory> for Fork<'_> {
        fn on_code(&mut self, e: &mut Engine<Memory>, _: u64, _: usize) -> Result<HookAction> {
            self.0.advance(2_000_000);
            self.1 = Some(e.clone());
            self.0.advance(1_000_000);
            Ok(HookAction::Continue)
        }
    }
    let c = ManualClock::new();
    let mut e = Engine::new_memory(EngineMode::Mode64, CowMemory::new(Arc::new(base(&[0x90]))));
    e.set_wall_time_budget(Some(ms(5))).unwrap();
    e.wall.clock = Some(c.clone());
    let cpu = e.context_save();
    let mut hook = Fork(&c, None);
    e.emu_start_with_hooks(PC, 0, 0, 1, &mut hook).unwrap();
    let mut fork = hook.1.unwrap();
    c.advance(100_000_000);
    e.context_restore(&cpu);
    assert_eq!(e.wall_time_budget(), Some((ms(5), ms(3))));
    assert_eq!(fork.wall_time_budget(), Some((ms(5), ms(2))));
    fork.set_wall_time_budget(None).unwrap();
    assert_eq!(e.wall_time_budget(), Some((ms(5), ms(3))));
}

#[test]
fn unlimited_time_samples_outer_boundaries_not_rep_elements() {
    let c = ManualClock::new();
    let mut e = Engine::new_memory(EngineMode::Mode64, base(&[0xf3, 0xaa]));
    e.wall.clock = Some(c.clone());
    e.reg_write(Register::RCX, 1000);
    e.reg_write(Register::RDI, DATA);
    e.emu_start(PC, PC + 2, 0, 1).unwrap();
    assert_eq!(e.budget_spent().unwrap().instructions, 1000);
    assert_eq!(c.reads.load(Relaxed), 2);
}
#[test]
fn live_unbounded_snapshot_counts_nested_time_once_and_replacement_uses_full_precision() {
    struct Observe(Arc<ManualClock>);
    impl HookManager<OwnedMemory> for Observe {
        fn on_code(&mut self, e: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<HookAction> {
            self.0.advance(3);
            e.emu_start_with_hooks(CHILD, CHILD + 1, 0, 1, &mut Delay(&self.0, 4))?;
            assert_eq!(self.0.reads.load(Relaxed), 1);
            let s = e.budget_spent()?;
            assert_eq!(s.instructions, 1);
            assert_eq!(s.wall_time, Duration::from_nanos(7));
            self.0.advance(2);
            Ok(HookAction::Continue)
        }
    }
    let c = ManualClock::new();
    let mut e = Engine::new_memory(EngineMode::Mode64, base(&[0x90]));
    e.wall.clock = Some(c.clone());
    e.emu_start_with_hooks(PC, PC + 1, 0, 1, &mut Observe(c.clone()))
        .unwrap();
    c.advance(10_000);
    let s = e.budget_spent().unwrap();
    assert_eq!(s.wall_time, Duration::from_nanos(9));
    assert_eq!(s.instructions, 2);
    assert_eq!(c.reads.load(Relaxed), 3);
    let mut b = e.budget();
    b.wall_time = Some(Duration::from_nanos(8));
    b.calls = Some(3);
    assert!(e.set_budget(b).is_err());
    assert_eq!(e.budget(), crate::Budget::default());
    b.wall_time = Some(Duration::from_nanos(9));
    e.set_budget(b).unwrap();
    expired(e.emu_start(PC, PC + 1, 0, 1), 0, 0);
    assert_eq!(e.budget_spent().unwrap().instructions, 2);
}

/// Task V.2: with a deadline armed, a hooked step reads the clock once,
/// before dispatch, and not before each of its hooks. Eight steps read it 8
/// times, plus twice at entry (the start of the run, and the check that an
/// allowance already spent refuses before any hook) and once before the
/// successful return: 11. Before V.2 the same run read it 34 times, four a step (before the user's
/// `on_pre_code`, before fetch, after `on_fetch`, before dispatch).
#[test]
fn a_hooked_step_reads_the_clock_once_before_dispatch() {
    let (mut e, c) = guest(&[0x90; 8], ms(10));
    let before = c.reads.load(Relaxed);
    e.emu_start_with_hooks(PC, PC + 8, 0, 0, &mut Delay(&c, 0))
        .unwrap();
    assert_eq!(e.reg_read(Register::RIP), PC + 8);
    assert_eq!(c.reads.load(Relaxed) - before, 11);
}

/// Task V.2: the three boundaries that stopped reading the clock. A deadline
/// that passes in `on_pre_code` or `on_fetch` (both answering Continue) is
/// still caught before the instruction runs: the stop is at its boundary,
/// with nothing executed. One that passes in a memory hook lets the
/// instruction that made the access finish, and the next one does not run.
#[test]
fn a_deadline_passed_in_any_hook_before_dispatch_stops_before_the_instruction() {
    struct PreCode<'a>(&'a ManualClock);
    impl HookManager<OwnedMemory> for PreCode<'_> {
        fn on_pre_code(&mut self, _: &mut Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            self.0.advance(6_000_000);
            Ok(HookAction::Continue)
        }
    }
    struct Fetch<'a>(&'a ManualClock);
    impl HookManager<OwnedMemory> for Fetch<'_> {
        fn on_fetch(&mut self, _: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<()> {
            self.0.advance(6_000_000);
            Ok(())
        }
    }
    // add eax, 1
    let (mut e, c) = guest(&[0x83, 0xc0, 1], ms(4));
    expired(e.emu_start_with_hooks(PC, 0, 0, 0, &mut PreCode(&c)), 4, 6);
    assert_eq!(
        (e.reg_read(Register::RIP), e.reg_read(Register::RAX)),
        (PC, 0)
    );
    let (mut e, c) = guest(&[0x83, 0xc0, 1], ms(4));
    expired(e.emu_start_with_hooks(PC, 0, 0, 0, &mut Fetch(&c)), 4, 6);
    assert_eq!(
        (e.reg_read(Register::RIP), e.reg_read(Register::RAX)),
        (PC, 0)
    );

    struct Read<'a>(&'a ManualClock);
    impl HookManager<OwnedMemory> for Read<'_> {
        fn on_mem_read(&mut self, _: &mut Engine<OwnedMemory>, _: u64, _: usize) -> Result<()> {
            self.0.advance(7_000_000);
            Ok(())
        }
    }
    // lodsb; add eax, 1
    let (mut e, c) = guest(&[0xac, 0x83, 0xc0, 1], ms(4));
    e.memory.write(DATA, &[42]).unwrap();
    e.reg_write(Register::RSI, DATA);
    expired(e.emu_start_with_hooks(PC, 0, 0, 0, &mut Read(&c)), 4, 7);
    assert_eq!(
        (e.reg_read(Register::RIP), e.reg_read(Register::RAX)),
        (PC + 1, 42)
    );
}

/// Task V.2: when the deadline passes in `on_pre_code` and the fetch then
/// faults, the fault is the answer. The clock is next read before dispatch,
/// which this step never reaches, and a guest error is not hidden by a
/// deadline.
#[test]
fn a_fetch_fault_after_a_passed_deadline_is_reported_as_the_fault() {
    struct PreCode<'a>(&'a ManualClock);
    impl HookManager<OwnedMemory> for PreCode<'_> {
        fn on_pre_code(&mut self, _: &mut Engine<OwnedMemory>, _: u64) -> Result<HookAction> {
            self.0.advance(6_000_000);
            Ok(HookAction::Continue)
        }
    }
    let (mut e, c) = guest(&[0x90], ms(4));
    let r = e.emu_start_with_hooks(0x9000_0000, 0, 0, 0, &mut PreCode(&c));
    assert!(
        matches!(r, Err(EmulatorError::UnmappedMemory { .. })),
        "{r:?}"
    );
}
