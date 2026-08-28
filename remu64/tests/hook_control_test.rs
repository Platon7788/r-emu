//! Every hook can steer emulation, not just the two that return a
//! `HookAction`.
//!
//! Before this, `on_mem_read`/`on_mem_write`/`on_fetch`/`on_interrupt` returned
//! `Result<()>` and the only way out of a run was to return `Err` — a lie,
//! because the run had not failed. `Engine::emu_stop` gives all of them a
//! truthful halt, and a RIP write gives all of them a redirect. Separately,
//! `on_invalid` was declared but never called, so an instruction remu64 cannot
//! execute was unconditionally fatal even when the consumer was willing to
//! emulate it itself.

use remu64::hooks::HookManager;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x7000;

/// Bound on runs that are supposed to end via the stop flag, so a regression
/// fails the assertions instead of spinning forever.
const RUNAWAY_GUARD: usize = 16;

fn engine() -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, DATA + 0x800);
    engine.reg_write(Register::RDI, DATA);
    engine
}

fn write_code(engine: &mut Engine<OwnedMemory>, address: u64, bytes: &[u8]) {
    engine.memory.write(address, bytes).unwrap();
}

/// `mov rdx, 0x1111` — the "this instruction must not have run" marker. Chosen
/// over RCX because `SYSCALL` clobbers RCX with the return address.
const MOV_RDX_1111: [u8; 7] = [0x48, 0xC7, 0xC2, 0x11, 0x11, 0x00, 0x00];
/// `mov rdx, 0x2222` — the redirect target's marker.
const MOV_RDX_2222: [u8; 7] = [0x48, 0xC7, 0xC2, 0x22, 0x22, 0x00, 0x00];

// ---------------------------------------------------------------------------
// emu_stop from the hooks that had no way to stop
// ---------------------------------------------------------------------------

#[derive(Default)]
struct StopOnRead {
    reads: usize,
}

impl HookManager<OwnedMemory> for StopOnRead {
    fn on_mem_read(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        _a: u64,
        _s: usize,
    ) -> remu64::Result<()> {
        self.reads += 1;
        e.emu_stop();
        Ok(())
    }
}

#[test]
fn emu_stop_from_on_mem_read_finishes_the_current_instruction_then_stops() {
    let mut e = engine();
    // 0x1000: mov rax, [rdi]   (reads DATA)
    // 0x1003: mov rdx, 0x1111  (must not run)
    write_code(&mut e, CODE, &[0x48, 0x8B, 0x07]);
    write_code(&mut e, CODE + 3, &MOV_RDX_1111);
    e.memory.write(DATA, &0xCAFE_F00Du64.to_le_bytes()).unwrap();

    let mut hooks = StopOnRead::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop is not an error");

    assert_eq!(hooks.reads, 1, "only the one data read should have fired");
    // The reading instruction completed...
    assert_eq!(e.reg_read(Register::RAX), 0xCAFE_F00D);
    // ...and the run stopped before the next one.
    assert_eq!(e.reg_read(Register::RIP), CODE + 3);
    assert_eq!(e.reg_read(Register::RDX), 0);
}

#[derive(Default)]
struct StopOnWrite {
    writes: usize,
}

impl HookManager<OwnedMemory> for StopOnWrite {
    fn on_mem_write(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        _a: u64,
        _d: &[u8],
    ) -> remu64::Result<()> {
        self.writes += 1;
        e.emu_stop();
        Ok(())
    }
}

#[test]
fn emu_stop_from_on_mem_write_finishes_the_current_instruction_then_stops() {
    let mut e = engine();
    // 0x1000: mov [rdi], rax
    // 0x1003: mov rdx, 0x1111  (must not run)
    write_code(&mut e, CODE, &[0x48, 0x89, 0x07]);
    write_code(&mut e, CODE + 3, &MOV_RDX_1111);
    e.reg_write(Register::RAX, 0xFEED_FACE);

    let mut hooks = StopOnWrite::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop is not an error");

    assert_eq!(hooks.writes, 1);
    // The store landed — the instruction was not torn in half.
    let mut got = [0u8; 8];
    e.memory.read(DATA, &mut got).unwrap();
    assert_eq!(u64::from_le_bytes(got), 0xFEED_FACE);
    assert_eq!(e.reg_read(Register::RIP), CODE + 3);
    assert_eq!(e.reg_read(Register::RDX), 0);
}

#[derive(Default)]
struct StopOnInterrupt {
    seen: Vec<u64>,
}

impl HookManager<OwnedMemory> for StopOnInterrupt {
    fn on_interrupt(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        intno: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        self.seen.push(intno);
        e.emu_stop();
        Ok(())
    }
}

#[test]
fn emu_stop_from_on_interrupt_stops_after_an_int_0x80() {
    let mut e = engine();
    // 0x1000: int 0x80
    // 0x1002: mov rdx, 0x1111  (must not run)
    write_code(&mut e, CODE, &[0xCD, 0x80]);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);

    let mut hooks = StopOnInterrupt::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop is not an error");

    assert_eq!(hooks.seen, vec![0x80]);
    assert_eq!(e.reg_read(Register::RIP), CODE + 2);
    assert_eq!(e.reg_read(Register::RDX), 0);
}

#[test]
fn emu_stop_from_on_interrupt_stops_after_a_syscall() {
    let mut e = engine();
    // 0x1000: syscall
    // 0x1002: mov rdx, 0x1111  (must not run)
    write_code(&mut e, CODE, &[0x0F, 0x05]);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);

    let mut hooks = StopOnInterrupt::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop is not an error");

    // SYSCALL is reported to the interrupt hook as 0x80 for Linux compatibility.
    assert_eq!(hooks.seen, vec![0x80]);
    // SYSCALL still completed its architectural effect before the stop.
    assert_eq!(e.reg_read(Register::RCX), CODE + 2);
    assert_eq!(e.reg_read(Register::RIP), CODE + 2);
    assert_eq!(e.reg_read(Register::RDX), 0);
}

#[derive(Default)]
struct StopOnFetch {
    fetches: usize,
}

impl HookManager<OwnedMemory> for StopOnFetch {
    fn on_fetch(&mut self, e: &mut Engine<OwnedMemory>, _a: u64, _s: usize) -> remu64::Result<()> {
        self.fetches += 1;
        e.emu_stop();
        Ok(())
    }
}

#[test]
fn emu_stop_from_on_fetch_prevents_the_very_first_instruction_from_executing() {
    let mut e = engine();
    // 0x1000: mov rdx, 0x1111  (must not run — the fetch of it stops the run)
    write_code(&mut e, CODE, &MOV_RDX_1111);

    let mut hooks = StopOnFetch::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop is not an error");

    assert_eq!(hooks.fetches, 1, "the run must stop after the first fetch");
    // A fetch has no guest-visible effect, so nothing executed and RIP still
    // points at the instruction that did not run.
    assert_eq!(e.reg_read(Register::RIP), CODE);
    assert_eq!(e.reg_read(Register::RDX), 0);
}

// ---------------------------------------------------------------------------
// The stop flag does not survive into the next run
// ---------------------------------------------------------------------------

#[derive(Default)]
struct StopOnReadWhenArmed {
    armed: bool,
}

impl HookManager<OwnedMemory> for StopOnReadWhenArmed {
    fn on_mem_read(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        _a: u64,
        _s: usize,
    ) -> remu64::Result<()> {
        if self.armed {
            e.emu_stop();
        }
        Ok(())
    }
}

#[test]
fn a_stop_in_one_run_does_not_leak_into_the_next_emu_start() {
    let mut e = engine();
    // 0x1000: mov rax, [rdi]
    // 0x1003: mov rdx, 0x1111
    // 0x100a: (end)
    write_code(&mut e, CODE, &[0x48, 0x8B, 0x07]);
    write_code(&mut e, CODE + 3, &MOV_RDX_1111);
    let end = CODE + 10;

    let mut hooks = StopOnReadWhenArmed { armed: true };
    e.emu_start_with_hooks(CODE, end, 0, RUNAWAY_GUARD, &mut hooks)
        .unwrap();
    assert_eq!(e.reg_read(Register::RIP), CODE + 3);
    assert_eq!(e.reg_read(Register::RDX), 0);
    assert!(
        e.stop_requested(),
        "the flag stays set after the run it ended"
    );

    // Same engine, same hooks object, stop disarmed: the leftover flag must not
    // abort the second run before its first instruction.
    hooks.armed = false;
    e.reg_write(Register::RDX, 0);
    e.emu_start_with_hooks(CODE, end, 0, RUNAWAY_GUARD, &mut hooks)
        .unwrap();
    assert!(!e.stop_requested());
    assert_eq!(e.reg_read(Register::RDX), 0x1111);
    assert_eq!(e.reg_read(Register::RIP), end);
}

// ---------------------------------------------------------------------------
// on_invalid
// ---------------------------------------------------------------------------

/// `rdrand rax` (48 0F C7 F0) — decodes cleanly, and remu64 has no handler for
/// it, so `execute_instruction` reports `UnsupportedInstruction`. Standing in
/// for any instruction the consumer would rather emulate itself.
const RDRAND_RAX: [u8; 4] = [0x48, 0x0F, 0xC7, 0xF0];

struct HandleInvalid {
    handled: Vec<(u64, usize)>,
    claim: bool,
}

impl HookManager<OwnedMemory> for HandleInvalid {
    fn on_invalid(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
    ) -> remu64::Result<bool> {
        self.handled.push((address, size));
        if self.claim {
            // Fake what the instruction would have done.
            e.reg_write(Register::RAX, 0xDEAD_BEEF);
        }
        Ok(self.claim)
    }
}

#[test]
fn on_invalid_returning_true_resumes_after_the_unexecutable_instruction() {
    let mut e = engine();
    // 0x1000: rdrand rax        (unsupported — the hook emulates it)
    // 0x1004: mov rbx, rax      (proves the run continued)
    // 0x1007: (end)
    write_code(&mut e, CODE, &RDRAND_RAX);
    write_code(&mut e, CODE + 4, &[0x48, 0x89, 0xC3]);
    let end = CODE + 7;

    let mut hooks = HandleInvalid {
        handled: Vec::new(),
        claim: true,
    };
    e.emu_start_with_hooks(CODE, end, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a handled invalid instruction is not an error");

    assert_eq!(hooks.handled, vec![(CODE, RDRAND_RAX.len())]);
    assert_eq!(e.reg_read(Register::RAX), 0xDEAD_BEEF);
    assert_eq!(e.reg_read(Register::RBX), 0xDEAD_BEEF);
    assert_eq!(e.reg_read(Register::RIP), end);
}

#[test]
fn on_invalid_returning_false_still_yields_the_original_unsupported_error() {
    let mut e = engine();
    write_code(&mut e, CODE, &RDRAND_RAX);
    write_code(&mut e, CODE + 4, &[0x48, 0x89, 0xC3]);

    let mut hooks = HandleInvalid {
        handled: Vec::new(),
        claim: false,
    };
    match e.emu_start_with_hooks(CODE, CODE + 7, 0, RUNAWAY_GUARD, &mut hooks) {
        Err(remu64::EmulatorError::UnsupportedInstruction(what)) => {
            assert!(what.contains("Rdrand"), "reported {what:?}");
        }
        other => panic!("expected UnsupportedInstruction, got {other:?}"),
    }
    assert_eq!(hooks.handled, vec![(CODE, RDRAND_RAX.len())]);
    // The hook declined, so RBX never got written.
    assert_eq!(e.reg_read(Register::RBX), 0);
}

#[test]
fn on_invalid_is_not_called_when_nothing_is_invalid() {
    let mut e = engine();
    write_code(&mut e, CODE, &MOV_RDX_1111);

    let mut hooks = HandleInvalid {
        handled: Vec::new(),
        claim: true,
    };
    e.emu_start_with_hooks(CODE, CODE + 7, 0, RUNAWAY_GUARD, &mut hooks)
        .unwrap();

    assert!(hooks.handled.is_empty());
    assert_eq!(e.reg_read(Register::RDX), 0x1111);
}

// ---------------------------------------------------------------------------
// Redirecting RIP from a hook that runs during instruction execution
// ---------------------------------------------------------------------------

struct RedirectInterrupt {
    target: u64,
}

impl HookManager<OwnedMemory> for RedirectInterrupt {
    fn on_interrupt(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        _intno: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        e.reg_write(Register::RIP, self.target);
        Ok(())
    }
}

#[test]
fn on_interrupt_writing_rip_redirects_the_run_away_from_the_next_instruction() {
    let mut e = engine();
    let target = CODE + 0x100;
    // 0x1000: syscall
    // 0x1002: mov rdx, 0x1111  (must not run — we redirect past it)
    // 0x1100: mov rdx, 0x2222  (the redirect target)
    // 0x1107: (end)
    write_code(&mut e, CODE, &[0x0F, 0x05]);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);
    write_code(&mut e, target, &MOV_RDX_2222);
    let end = target + 7;

    let mut hooks = RedirectInterrupt { target };
    e.emu_start_with_hooks(CODE, end, 0, RUNAWAY_GUARD, &mut hooks)
        .unwrap();

    // The redirect wins: step advanced RIP past SYSCALL before executing it,
    // and SYSCALL is not a control transfer, so it never overwrote the hook's
    // write.
    assert_eq!(e.reg_read(Register::RDX), 0x2222);
    assert_eq!(e.reg_read(Register::RIP), end);
}
