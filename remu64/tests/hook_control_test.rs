//! Every hook can steer emulation, not just the code hooks returning a
//! `HookAction`.
//!
//! Before this, `on_mem_read`/`on_mem_write`/`on_fetch`/`on_interrupt` returned
//! `Result<()>` and the only way out of a run was to return `Err` — a lie,
//! because the run had not failed. `Engine::emu_stop` gives all of them a
//! truthful halt, and a RIP write gives all of them a redirect. Separately,
//! `on_invalid` was declared but never called, so an instruction remu64 cannot
//! execute was unconditionally fatal even when the consumer was willing to
//! emulate it itself.

#[path = "common/stop_scope.rs"]
mod stop_scope;

use remu64::hooks::{FaultOutcome, HookAction, HookManager};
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
    // `on_mem_write` fires *before* the store reaches memory, so this is the
    // test that actually earns the "not torn in half" claim: the store landed
    // even though the hook asked to stop from inside it.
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
    answer: FaultOutcome,
}

impl HandleInvalid {
    fn answering(answer: FaultOutcome) -> Self {
        Self {
            handled: Vec::new(),
            answer,
        }
    }
}

impl HookManager<OwnedMemory> for HandleInvalid {
    fn on_invalid(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        address: u64,
        size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.handled.push((address, size));
        if self.answer == FaultOutcome::Handled {
            // Fake what the instruction would have done.
            e.reg_write(Register::RAX, 0xDEAD_BEEF);
        }
        Ok(self.answer)
    }
}

#[test]
fn on_invalid_answering_handled_resumes_after_the_unexecutable_instruction() {
    let mut e = engine();
    // 0x1000: rdrand rax        (unsupported — the hook emulates it)
    // 0x1004: mov rbx, rax      (proves the run continued)
    // 0x1007: (end)
    write_code(&mut e, CODE, &RDRAND_RAX);
    write_code(&mut e, CODE + 4, &[0x48, 0x89, 0xC3]);
    let end = CODE + 7;

    let mut hooks = HandleInvalid::answering(FaultOutcome::Handled);
    e.emu_start_with_hooks(CODE, end, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a handled invalid instruction is not an error");

    assert_eq!(hooks.handled, vec![(CODE, RDRAND_RAX.len())]);
    assert_eq!(e.reg_read(Register::RAX), 0xDEAD_BEEF);
    assert_eq!(e.reg_read(Register::RBX), 0xDEAD_BEEF);
    assert_eq!(e.reg_read(Register::RIP), end);
}

#[test]
fn on_invalid_answering_declined_still_yields_the_original_unsupported_error() {
    let mut e = engine();
    write_code(&mut e, CODE, &RDRAND_RAX);
    write_code(&mut e, CODE + 4, &[0x48, 0x89, 0xC3]);

    let mut hooks = HandleInvalid::answering(FaultOutcome::Declined);
    match e.emu_start_with_hooks(CODE, CODE + 7, 0, RUNAWAY_GUARD, &mut hooks) {
        Err(remu64::EmulatorError::UnsupportedInstruction(what)) => {
            assert!(what.contains("Rdrand"), "reported {what:?}");
        }
        other => panic!("expected UnsupportedInstruction, got {other:?}"),
    }
    assert_eq!(hooks.handled, vec![(CODE, RDRAND_RAX.len())]);
    // Execute-time decline leaves RIP past the instruction. Not an `on_invalid`
    // decision: RIP is past the instruction there because `execute_instruction`
    // requires it, and the instruction may have applied part of its effect
    // already, so there is nothing coherent to restore to.
    assert_eq!(e.reg_read(Register::RIP), CODE + RDRAND_RAX.len() as u64);
}

/// The third answer at the **execute-time** arm: decline, and end the run
/// cleanly with the `UnsupportedInstruction` discarded.
///
/// RIP stays past the instruction, exactly as it does for a decline — the
/// instruction may already have applied part of its effect, so there is nothing
/// coherent to restore to, and `Stop` changes only what the run returns.
#[test]
fn on_invalid_answering_stop_ends_the_run_cleanly_at_the_execute_time_arm() {
    let mut e = engine();
    // 0x1000: rdrand rax        (unsupported — the hook refuses it)
    // 0x1004: mov rbx, rax      (must not run)
    write_code(&mut e, CODE, &RDRAND_RAX);
    write_code(&mut e, CODE + 4, &[0x48, 0x89, 0xC3]);

    let mut hooks = HandleInvalid::answering(FaultOutcome::Stop);
    e.emu_start_with_hooks(CODE, CODE + 7, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop from a declining on_invalid is not an error");

    assert_eq!(hooks.handled, vec![(CODE, RDRAND_RAX.len())]);
    assert!(e.stop_requested());
    // The hook refused, so it never wrote RAX, and the next instruction never
    // ran to copy it.
    assert_eq!(e.reg_read(Register::RAX), 0);
    assert_eq!(e.reg_read(Register::RBX), 0);
    assert_eq!(e.reg_read(Register::RIP), CODE + RDRAND_RAX.len() as u64);
}

#[test]
fn on_invalid_is_not_called_when_nothing_is_invalid() {
    let mut e = engine();
    write_code(&mut e, CODE, &MOV_RDX_1111);

    let mut hooks = HandleInvalid::answering(FaultOutcome::Handled);
    e.emu_start_with_hooks(CODE, CODE + 7, 0, RUNAWAY_GUARD, &mut hooks)
        .unwrap();

    assert!(hooks.handled.is_empty());
    assert_eq!(e.reg_read(Register::RDX), 0x1111);
}

// ---------------------------------------------------------------------------
// The internal stop sentinel, raised by hand
// ---------------------------------------------------------------------------

/// `EmulatorError::EmulationStopped` is the engine's internal "unwind out of
/// this instruction and end the run cleanly" signal. It is documented as
/// absorbed rather than reported, which makes it part of the contract even
/// though no hook has to know it exists.
#[derive(Default)]
struct RaiseTheSentinel {
    reads: usize,
}

impl HookManager<OwnedMemory> for RaiseTheSentinel {
    fn on_mem_read(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        _a: u64,
        _s: usize,
    ) -> remu64::Result<()> {
        self.reads += 1;
        Err(remu64::EmulatorError::EmulationStopped)
    }
}

#[test]
fn a_hand_raised_stop_sentinel_ends_the_run_cleanly_instead_of_being_reported() {
    let mut e = engine();
    // 0x1000: mov rax, [rdi]   (the hook raises the sentinel on this read)
    // 0x1003: mov rdx, 0x1111  (must not run)
    write_code(&mut e, CODE, &[0x48, 0x8B, 0x07]);
    write_code(&mut e, CODE + 3, &MOV_RDX_1111);
    e.memory.write(DATA, &0xCAFE_F00Du64.to_le_bytes()).unwrap();

    let mut hooks = RaiseTheSentinel::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("the sentinel is absorbed, never reported");

    assert_eq!(hooks.reads, 1);
    assert!(e.stop_requested(), "the funnel sets the flag on its behalf");
    // Unlike `emu_stop()` from the same hook, the sentinel aborts the access:
    // the load never happened, so RAX is untouched.
    assert_eq!(e.reg_read(Register::RAX), 0);
    assert_eq!(e.reg_read(Register::RDX), 0);
}

/// The sentinel is **not** interchangeable with `FaultOutcome::Stop`, and this
/// is the site that proves it.
///
/// Raised from `on_invalid` at decode time, it unwinds through the `?` at the
/// call site before `step` reaches the arm that would have restored RIP, so RIP
/// is left *past* the undecodable bytes where `Stop` puts it back *on* them. A
/// consumer that halted here, patched the bytes and resumed would skip the
/// bytes it just fixed. Both `HookManager` and `EmulatorError::EmulationStopped`
/// say so; this keeps them honest.
struct SentinelFromInvalid;

impl HookManager<OwnedMemory> for SentinelFromInvalid {
    fn on_invalid(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        Err(remu64::EmulatorError::EmulationStopped)
    }
}

#[test]
fn the_sentinel_skips_the_decode_time_rip_restore_that_stop_performs() {
    let mut e = engine();
    write_code(&mut e, CODE, &UNDECODABLE);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);

    let mut hooks = SentinelFromInvalid;
    e.emu_start_with_hooks(CODE, CODE + 9, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("the sentinel still ends the run cleanly");

    assert!(e.stop_requested());
    assert_eq!(e.reg_read(Register::RDX), 0, "the run never got past them");
    // The difference from `FaultOutcome::Stop`, which asserts `CODE` here.
    assert_eq!(
        e.reg_read(Register::RIP),
        CODE + UNDECODABLE.len() as u64,
        "the sentinel unwinds before the restore; use the outcome to get it"
    );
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

// ---------------------------------------------------------------------------
// on_invalid on the decode-time arm: bytes that are not any instruction
// ---------------------------------------------------------------------------

/// `FF FF` — the `FF` group has no `/7`, so iced reports
/// `DecoderError::InvalidInstruction` having consumed exactly these two bytes.
/// That non-zero length is what lets `on_invalid` step over them; without it
/// the run could only die here.
const UNDECODABLE: [u8; 2] = [0xFF, 0xFF];

#[test]
fn on_invalid_answering_handled_resumes_after_the_undecodable_bytes() {
    let mut e = engine();
    // 0x1000: FF FF            (not an instruction)
    // 0x1002: mov rdx, 0x1111  (proves the run continued)
    // 0x1009: (end)
    write_code(&mut e, CODE, &UNDECODABLE);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);
    let end = CODE + 9;

    let mut hooks = HandleInvalid::answering(FaultOutcome::Handled);
    e.emu_start_with_hooks(CODE, end, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a handled undecodable sequence is not an error");

    // The hook is told how many bytes the decoder consumed, and RIP has already
    // been advanced by exactly that much.
    assert_eq!(hooks.handled, vec![(CODE, UNDECODABLE.len())]);
    assert_eq!(e.reg_read(Register::RAX), 0xDEAD_BEEF);
    assert_eq!(e.reg_read(Register::RDX), 0x1111);
    assert_eq!(e.reg_read(Register::RIP), end);
}

#[test]
fn on_invalid_answering_declined_still_yields_the_original_invalid_instruction_error() {
    let mut e = engine();
    write_code(&mut e, CODE, &UNDECODABLE);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);

    let mut hooks = HandleInvalid::answering(FaultOutcome::Declined);
    match e.emu_start_with_hooks(CODE, CODE + 9, 0, RUNAWAY_GUARD, &mut hooks) {
        Err(remu64::EmulatorError::InvalidInstruction(at)) => assert_eq!(at, CODE),
        other => panic!("expected InvalidInstruction, got {other:?}"),
    }
    assert_eq!(hooks.handled, vec![(CODE, UNDECODABLE.len())]);
    // The hook declined, so the run never reached the following instruction.
    assert_eq!(e.reg_read(Register::RDX), 0);
    // Nothing executed, so RIP is put back on the faulting bytes — the address
    // the error names. A consumer that patches them and resumes must re-run
    // them, not skip them. Deliberately the opposite of the execute-time
    // decline above; see `HookManager::on_invalid`.
    assert_eq!(e.reg_read(Register::RIP), CODE);
}

/// The third answer at the **decode-time** arm: decline, end the run cleanly,
/// and — because nothing executed — put RIP back on the undecodable bytes.
///
/// That restore is what makes `Stop` a decline rather than a skip: a consumer
/// that halts here, patches the bytes and resumes re-runs them instead of
/// stepping over them.
#[test]
fn on_invalid_answering_stop_ends_the_run_cleanly_with_rip_back_on_the_bad_bytes() {
    let mut e = engine();
    write_code(&mut e, CODE, &UNDECODABLE);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);

    let mut hooks = HandleInvalid::answering(FaultOutcome::Stop);
    e.emu_start_with_hooks(CODE, CODE + 9, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop from a declining on_invalid is not an error");

    assert_eq!(hooks.handled, vec![(CODE, UNDECODABLE.len())]);
    assert!(e.stop_requested());
    assert_eq!(e.reg_read(Register::RDX), 0, "the run never got past them");
    assert_eq!(e.reg_read(Register::RIP), CODE);
}

#[test]
fn on_invalid_also_receives_the_invalid_opcode_raised_by_ud2() {
    let mut e = engine();
    // 0x1000: ud2              (decodes fine; executing it raises InvalidOpcode)
    // 0x1002: mov rdx, 0x1111
    // 0x1009: (end)
    write_code(&mut e, CODE, &[0x0F, 0x0B]);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);
    let end = CODE + 9;

    let mut hooks = HandleInvalid::answering(FaultOutcome::Handled);
    e.emu_start_with_hooks(CODE, end, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a handled UD2 is not an error");

    assert_eq!(hooks.handled, vec![(CODE, 2)]);
    assert_eq!(e.reg_read(Register::RDX), 0x1111);
    assert_eq!(e.reg_read(Register::RIP), end);
}

// ---------------------------------------------------------------------------
// A stop during a fetch must not be overtaken by the rest of the decode loop
// ---------------------------------------------------------------------------

#[test]
fn emu_stop_from_on_fetch_beats_the_unmapped_page_a_straddling_instruction_needs() {
    let mut e = engine();
    // The code page is 0x1000..0x2000 and 0x2000 is unmapped. A 3-byte
    // instruction at 0x1FFE straddles the boundary: the first fetch is clamped
    // to the 2 bytes left on the page, the decoder then wants more, and the
    // second fetch would hit unmapped memory. A stop from the first fetch has
    // to win, or the consumer's clean stop turns into UnmappedMemory(0x2000).
    // Only the two bytes that fit on the mapped page can be written; the third
    // byte of `mov rax, [rdi]` (48 8B 07) would live at 0x2000, which is
    // exactly the memory the second fetch must never go looking for.
    let straddle = 0x2000 - 2;
    write_code(&mut e, straddle, &[0x48, 0x8B]);

    let mut hooks = StopOnFetch::default();
    e.emu_start_with_hooks(straddle, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop during a fetch must not surface as an unmapped-memory error");

    assert_eq!(hooks.fetches, 1, "the second fetch must never be attempted");
    assert_eq!(e.reg_read(Register::RIP), straddle);
    assert_eq!(e.reg_read(Register::RAX), 0);
}

// ---------------------------------------------------------------------------
// emu_resume_with_hooks clears the flag too
// ---------------------------------------------------------------------------

/// A stand-in for `until` on the low-level resume path, which has no bounds of
/// its own.
struct StopAt {
    at: u64,
}

impl HookManager<OwnedMemory> for StopAt {
    fn on_pre_code(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        address: u64,
    ) -> remu64::Result<HookAction> {
        Ok(if address == self.at {
            HookAction::Stop
        } else {
            HookAction::Continue
        })
    }
}

#[test]
fn a_stop_in_one_run_does_not_leak_into_a_following_emu_resume() {
    let mut e = engine();
    // 0x1000: mov rax, [rdi]   (the hook stops on this read)
    // 0x1003: mov rdx, 0x1111  (only the resumed run gets here)
    write_code(&mut e, CODE, &[0x48, 0x8B, 0x07]);
    write_code(&mut e, CODE + 3, &MOV_RDX_1111);
    let end = CODE + 10;

    let mut stopper = StopOnRead::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut stopper)
        .unwrap();
    assert!(e.stop_requested());
    assert_eq!(e.reg_read(Register::RIP), CODE + 3);

    // Without the clear on entry, this would see the leftover flag at the top
    // of its first step and return immediately having done nothing.
    let mut resumer = StopAt { at: end };
    e.emu_resume_with_hooks(&mut resumer).unwrap();

    assert!(!e.stop_requested());
    assert_eq!(e.reg_read(Register::RDX), 0x1111);
    assert_eq!(e.reg_read(Register::RIP), end);
}

// ---------------------------------------------------------------------------
// `emu_start`'s wall-clock timeout
// ---------------------------------------------------------------------------

/// `inc rax; jmp $-5` — a loop that makes visible progress and never ends on
/// its own. The progress is the point: a run that stopped *before* the first
/// instruction and a run that stopped *at the timeout* both end `Ok(())` with
/// RIP on the loop, and only RAX tells them apart.
const INC_RAX_FOREVER: [u8; 5] = [0x48, 0xFF, 0xC0, 0xEB, 0xFB];

/// A non-zero `timeout` ends a run that nothing else would end — and not before.
///
/// This is the only place in the workspace that passes a non-zero `timeout` to
/// `emu_start`. Every other call site — 458 of them — passes `0`, which is the
/// "no timeout" sentinel, so the whole feature was dead as far as the suite was
/// concerned: a mutation run found that `elapsed() > timeout` could be `<` or
/// `==`, and `if timeout > 0` could be `if timeout < 0`, with nothing failing.
///
/// `count` and `until` are deliberately left at their "no bound" values so the
/// timeout is the *only* thing that can stop this, which is what makes the
/// assertion about the timeout rather than about the other two. That does mean
/// a regression that never fires the timeout hangs the suite instead of failing
/// it — the same trade the two "lies about handling it" tests in
/// `mem_fault_test.rs` make, and for the same reason: a bound that could
/// substitute for the one under test would let the test pass without it.
///
/// The `>= ` direction is deliberately *not* claimed: `elapsed() >= timeout`
/// and `elapsed() > timeout` differ only if the clock lands on exactly that
/// nanosecond, so no test can tell them apart and none should pretend to.
///
/// **"Not before" is judged on the clock the engine uses, not on RAX alone**
/// (task GATEFLAKE-A fix round 1, M2). The engine takes its start time, then
/// checks the timeout before the first instruction. A host that holds this
/// thread off for more than the 1 ms between the two stops a correct run
/// with RAX at zero, which "RAX > 0" read as a check that fires early. So:
///
/// - The call must take at least the timeout on the wall clock, measured
///   from before it. The engine's start time is later than that instant, and
///   a correct engine stops only once the timeout has passed since its start,
///   so no load can make this red; a check that fires early returns in
///   microseconds on any host that lets this thread run.
/// - RAX > 0 is required unless the call took the timeout **and** ran
///   nothing: then the host held the thread past the whole timeout before
///   the first instruction, which is starvation (the controller's R8
///   ruling). It is printed by name, and it is neither a pass of "the loop
///   ran" nor a failure of the engine.
#[test]
fn a_nonzero_timeout_ends_a_run_that_would_otherwise_never_finish() {
    let mut e = engine();
    write_code(&mut e, CODE, &INC_RAX_FOREVER);
    e.reg_write(Register::RAX, 0);

    // Microseconds. Small enough to keep the suite quick, long enough that a
    // great many iterations fit inside it.
    const TIMEOUT_US: u64 = 1_000;
    let timeout = std::time::Duration::from_micros(TIMEOUT_US);
    let before = std::time::Instant::now();
    e.emu_start(CODE, 0, TIMEOUT_US, 0)
        .expect("a timeout ends the run cleanly; it is not a failure");
    let took = before.elapsed();

    assert!(
        took >= timeout,
        "the run returned after {took:?}, before its {timeout:?} timeout: the check fired early"
    );
    let ran = e.reg_read(Register::RAX);
    if ran == 0 {
        // `took >= timeout` held above, so the whole timeout passed before
        // the first instruction's check: the host held this thread off.
        // Written past libtest's capture, which would swallow it from a
        // passing test.
        let _ = std::io::Write::write_all(
            &mut std::io::stderr().lock(),
            format!(
                "HOST STARVATION: a_nonzero_timeout_ends_a_run_that_would_otherwise_never_finish: the host held the thread past the whole {timeout:?} timeout before the first instruction (the call took {took:?}), so the loop ran no iteration; this run says nothing about the engine either way\n"
            )
            .as_bytes(),
        );
    }
    // Either instruction of the loop, depending on which one the check landed
    // in front of — but never anywhere else, because the loop has no exit.
    let rip = e.reg_read(Register::RIP);
    assert!(
        rip == CODE || rip == CODE + 3,
        "the loop never leaves its own two instructions, so nothing but the timeout can have ended the run — RIP was {rip:#x}"
    );
}

// Cooperative REP checkpoints and deadline/restart regressions.
mod rep_checkpoint_regressions {
    use remu64::hooks::{HookAction, HookManager};
    use remu64::memory::MemoryTrait;
    use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};

    const RC_CODE: u64 = 0x1000;
    const RC_SOURCE: u64 = 0x4000;
    const RC_DEST: u64 = 0x6000;
    const RC_COUNT: u64 = 8;

    fn rc_engine(code: &[u8], equal: bool) -> Engine<OwnedMemory> {
        let mut e = Engine::new(EngineMode::Mode64);
        for address in [RC_CODE, RC_SOURCE, RC_DEST] {
            e.memory.map(address, 0x1000, Permission::ALL).unwrap();
        }
        e.memory.write(RC_CODE, code).unwrap();
        e.memory.write(RC_SOURCE, &[0x2b; 64]).unwrap();
        e.memory
            .write(RC_DEST, &[if equal { 0x2b } else { 0x9d }; 64])
            .unwrap();
        e.reg_write(Register::RAX, 0x2b2b_2b2b_2b2b_2b2b);
        e.reg_write(Register::RCX, RC_COUNT);
        e.reg_write(Register::RSI, RC_SOURCE);
        e.reg_write(Register::RDI, RC_DEST);
        e.reg_write(Register::RIP, RC_CODE);
        e
    }

    fn rc_view(e: &Engine<OwnedMemory>) -> (Vec<u64>, Vec<u8>, Vec<u8>) {
        let mut regs = [
            Register::RAX,
            Register::RCX,
            Register::RSI,
            Register::RDI,
            Register::RIP,
        ]
        .map(|reg| e.reg_read(reg))
        .to_vec();
        regs.push(e.cpu.rflags.bits());
        let mut source = vec![0; 64];
        let mut dest = vec![0; 64];
        e.memory.read(RC_SOURCE, &mut source).unwrap();
        e.memory.read(RC_DEST, &mut dest).unwrap();
        (regs, source, dest)
    }

    #[derive(Default)]
    struct RcExpireInsideCode {
        entered: bool,
    }

    impl HookManager<OwnedMemory> for RcExpireInsideCode {
        fn on_code(
            &mut self,
            _: &mut Engine<OwnedMemory>,
            _: u64,
            _: usize,
        ) -> remu64::Result<HookAction> {
            self.entered = true;
            std::thread::sleep(std::time::Duration::from_millis(175));
            Ok(HookAction::Continue)
        }
    }

    #[test]
    fn timeout_checkpoint_preserves_rep_state_and_resumes() {
        let mut inflight = 0;
        for repeat in [0xf3, 0xf2] {
            for opcode in [0xa4, 0xaa, 0xac, 0xae, 0xa6] {
                for width in [1, 2, 4, 8] {
                    let mut code = vec![repeat];
                    match width {
                        2 => code.push(0x66),
                        8 => code.push(0x48),
                        _ => {}
                    }
                    code.push(opcode + u8::from(width != 1));
                    let equal = repeat == 0xf3;
                    let mut e = rc_engine(&code, equal);
                    let mut reference = rc_engine(&code, equal);
                    let untouched = rc_view(&e);
                    let mut hook = RcExpireInsideCode::default();
                    e.emu_start_with_hooks(
                        RC_CODE,
                        RC_CODE + code.len() as u64,
                        150_000,
                        1,
                        &mut hook,
                    )
                    .expect("a deadline is a clean stop");
                    inflight += usize::from(hook.entered);
                    assert_eq!(
                        e.reg_read(Register::RIP),
                        RC_CODE,
                        "timeout must leave unfinished REP on its instruction; code={code:02x?}"
                    );
                    assert_eq!(
                        e.reg_read(Register::RCX),
                        RC_COUNT,
                        "expired timeout must not run the remaining repeat"
                    );
                    assert_eq!(
                        rc_view(&e),
                        untouched,
                        "no element was admitted after the deadline"
                    );
                    e.emu_start(RC_CODE, RC_CODE + code.len() as u64, 0, 1)
                        .unwrap();
                    reference
                        .emu_start(RC_CODE, RC_CODE + code.len() as u64, 0, 1)
                        .unwrap();
                    assert_eq!(
                        rc_view(&e),
                        rc_view(&reference),
                        "resuming must equal an uninterrupted run; code={code:02x?}"
                    );
                }
            }
        }
        assert!(
            inflight > 0,
            "HOST STARVATION: no run admitted the instruction before its timeout; no in-flight deadline claim is established"
        );
    }

    #[derive(Default)]
    struct RcLegacyStop {
        writes: usize,
    }

    impl HookManager<OwnedMemory> for RcLegacyStop {
        fn on_mem_write(
            &mut self,
            e: &mut Engine<OwnedMemory>,
            _: u64,
            _: &[u8],
        ) -> remu64::Result<()> {
            self.writes += 1;
            if self.writes == 1 {
                e.emu_stop();
            }
            Ok(())
        }
    }

    #[test]
    fn legacy_emu_stop_keeps_whole_rep_instruction() {
        let mut e = rc_engine(&[0xf3, 0xaa], false);
        let mut hook = RcLegacyStop::default();
        e.emu_start_with_hooks(RC_CODE, 0, 0, 1, &mut hook).unwrap();
        assert_eq!(
            hook.writes, RC_COUNT as usize,
            "legacy emu_stop remains instruction-boundary, not a new per-element stop"
        );
        assert_eq!(e.reg_read(Register::RCX), 0);
        assert_eq!(e.reg_read(Register::RIP), RC_CODE + 2);
        assert!(e.stop_requested());
    }

    #[test]
    fn zero_timeout_does_not_pause_repeats() {
        let code = [0xf3, 0xaa];
        let mut e = rc_engine(&code, false);
        let mut hook = RcExpireInsideCode::default();
        e.emu_start_with_hooks(RC_CODE, RC_CODE + 2, 0, 1, &mut hook)
            .unwrap();
        assert!(hook.entered);
        assert_eq!(e.reg_read(Register::RCX), 0);
        assert_eq!(e.reg_read(Register::RIP), RC_CODE + 2);
    }

    #[derive(Clone, Copy, Debug)]
    struct RcCase {
        mode: EngineMode,
        address_override: bool,
        width: usize,
        repeat: u8,
        opcode: u8,
        backwards: bool,
    }

    fn rc_case_engine(case: RcCase) -> (Engine<OwnedMemory>, Vec<u8>) {
        let mut code = vec![case.repeat];
        if case.address_override {
            code.push(0x67);
        }
        if (case.width == 2 && case.mode != EngineMode::Mode16)
            || (case.width == 4 && case.mode == EngineMode::Mode16)
        {
            code.push(0x66);
        }
        if case.width == 8 {
            code.push(0x48);
        }
        code.push(case.opcode + u8::from(case.width != 1));
        let equal = matches!(case.opcode, 0xae | 0xa6) && case.repeat == 0xf3;
        let mut e = Engine::new(case.mode);
        for address in [RC_CODE, RC_SOURCE, RC_DEST] {
            e.memory.map(address, 0x1000, Permission::ALL).unwrap();
        }
        e.memory.write(RC_CODE, &code).unwrap();
        e.memory.write(RC_SOURCE, &[0x2b; 64]).unwrap();
        e.memory
            .write(RC_DEST, &[if equal { 0x2b } else { 0x9d }; 64])
            .unwrap();
        let offset = if case.backwards {
            (RC_COUNT - 1) * case.width as u64
        } else {
            0
        };
        e.reg_write(Register::RIP, RC_CODE);
        e.reg_write(
            Register::RAX,
            if case.opcode == 0xac {
                0x9a9a_9a9a_9a9a_9a9a
            } else {
                0x2b2b_2b2b_2b2b_2b2b
            },
        );
        e.reg_write(Register::RCX, RC_COUNT);
        e.reg_write(Register::RSI, RC_SOURCE + offset);
        e.reg_write(Register::RDI, RC_DEST + offset);
        e.cpu.rflags.insert(remu64::Flags::CF | remu64::Flags::OF);
        if case.backwards {
            e.cpu.rflags.insert(remu64::Flags::DF);
        }
        (e, code)
    }

    struct RcCheckpointHooks {
        stop_after: usize,
        until: u64,
        checkpoints: usize,
        codes: usize,
        reads: usize,
        writes: usize,
    }

    fn rc_checkpoints(stop_after: usize, until: u64) -> RcCheckpointHooks {
        RcCheckpointHooks {
            stop_after,
            until,
            checkpoints: 0,
            codes: 0,
            reads: 0,
            writes: 0,
        }
    }

    impl<M: MemoryTrait> HookManager<M> for RcCheckpointHooks {
        fn on_pre_code(&mut self, _: &mut Engine<M>, address: u64) -> remu64::Result<HookAction> {
            Ok(if address == self.until {
                HookAction::Stop
            } else {
                HookAction::Continue
            })
        }
        fn on_code(&mut self, _: &mut Engine<M>, _: u64, _: usize) -> remu64::Result<HookAction> {
            self.codes += 1;
            Ok(HookAction::Continue)
        }
        fn on_rep_iteration(&mut self, _: &Engine<M>, address: u64) -> remu64::Result<HookAction> {
            assert_eq!(address, RC_CODE);
            self.checkpoints += 1;
            Ok(if self.checkpoints > self.stop_after {
                HookAction::Stop
            } else {
                HookAction::Continue
            })
        }
        fn on_mem_read(&mut self, _: &mut Engine<M>, _: u64, _: usize) -> remu64::Result<()> {
            self.reads += 1;
            Ok(())
        }
        fn on_mem_write(&mut self, _: &mut Engine<M>, _: u64, _: &[u8]) -> remu64::Result<()> {
            self.writes += 1;
            Ok(())
        }
    }

    #[test]
    fn cooperative_checkpoint_matrix_preserves_partial_state_and_exact_resume() {
        let mut rows = 0;
        for mode in [EngineMode::Mode16, EngineMode::Mode32, EngineMode::Mode64] {
            for address_override in [false, true] {
                for width in [1, 2, 4, 8] {
                    if width == 8 && mode != EngineMode::Mode64 {
                        continue;
                    }
                    for repeat in [0xf3, 0xf2] {
                        for opcode in [0xa4, 0xaa, 0xac, 0xae, 0xa6] {
                            for backwards in [false, true] {
                                let case = RcCase {
                                    mode,
                                    address_override,
                                    width,
                                    repeat,
                                    opcode,
                                    backwards,
                                };
                                let (mut e, code) = rc_case_engine(case);
                                let (mut reference, _) = rc_case_engine(case);
                                let entry_flags = e.cpu.rflags.bits();
                                let mut hooks = rc_checkpoints(3, RC_CODE + code.len() as u64);
                                e.emu_start_with_hooks(RC_CODE, hooks.until, 0, 1, &mut hooks)
                                    .unwrap();
                                assert_eq!(hooks.checkpoints, 4, "{case:?}");
                                assert_eq!(hooks.codes, 1, "{case:?}");
                                assert_eq!(e.reg_read(Register::RIP), RC_CODE, "{case:?}");
                                assert_eq!(e.reg_read(Register::RCX), RC_COUNT - 3, "{case:?}");
                                assert_eq!(e.cpu.rflags.bits(), entry_flags, "{case:?}");
                                assert!(e.stop_requested(), "{case:?}");
                                let reads = match opcode {
                                    0xaa => 0,
                                    0xa6 => 6,
                                    _ => 3,
                                };
                                let writes = if matches!(opcode, 0xa4 | 0xaa) { 3 } else { 0 };
                                assert_eq!(
                                    (hooks.reads, hooks.writes),
                                    (reads, writes),
                                    "{case:?}"
                                );
                                if writes != 0 {
                                    let mut bytes = vec![0; RC_COUNT as usize * width];
                                    e.memory.read(RC_DEST, &mut bytes).unwrap();
                                    for i in 0..RC_COUNT as usize {
                                        let written = if backwards {
                                            i >= RC_COUNT as usize - 3
                                        } else {
                                            i < 3
                                        };
                                        assert!(
                                            bytes[i * width..(i + 1) * width]
                                                .iter()
                                                .all(|b| *b == if written { 0x2b } else { 0x9d }),
                                            "{case:?}, element{i}"
                                        );
                                    }
                                }
                                let mut resume = rc_checkpoints(usize::MAX, hooks.until);
                                e.emu_resume_with_hooks(&mut resume).unwrap();
                                reference.emu_start(RC_CODE, hooks.until, 0, 1).unwrap();
                                assert_eq!(rc_view(&e), rc_view(&reference), "{case:?}");
                                assert!(!e.stop_requested(), "{case:?}");
                                rows += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(rows, 400);
    }

    #[test]
    fn checkpoint_does_not_add_instruction_slots_or_run_for_nonrep() {
        let mut e = rc_engine(&[0xf3, 0xa4, 0x90], false);
        let mut hooks = rc_checkpoints(usize::MAX, RC_CODE + 3);
        e.emu_start_with_hooks(RC_CODE, RC_CODE + 3, 0, 2, &mut hooks)
            .unwrap();
        assert_eq!((hooks.checkpoints, hooks.codes), (8, 2));
        assert_eq!(e.reg_read(Register::RIP), RC_CODE + 3);
        let mut e = rc_engine(&[0xa4], false);
        let mut hooks = rc_checkpoints(0, RC_CODE + 1);
        e.emu_start_with_hooks(RC_CODE, RC_CODE + 1, 0, 1, &mut hooks)
            .unwrap();
        assert_eq!(
            (hooks.checkpoints, hooks.codes, hooks.reads, hooks.writes),
            (0, 1, 1, 1)
        );
        assert_eq!(e.reg_read(Register::RCX), RC_COUNT);
    }

    #[test]
    fn zero_count_skips_checkpoint_but_keeps_address32_entry_normalization() {
        let mut e = rc_engine(&[0xf3, 0x67, 0xa4], false);
        e.reg_write(Register::RCX, 0xaaaa_bbbb_0000_0000);
        e.reg_write(Register::RSI, 0x1111_2222_0000_4000);
        e.reg_write(Register::RDI, 0x3333_4444_0000_6000);
        let mut hooks = rc_checkpoints(0, RC_CODE + 3);
        e.emu_start_with_hooks(RC_CODE, RC_CODE + 3, 0, 1, &mut hooks)
            .unwrap();
        assert_eq!((hooks.checkpoints, hooks.reads, hooks.writes), (0, 0, 0));
        assert_eq!(
            (
                e.reg_read(Register::RCX),
                e.reg_read(Register::RSI),
                e.reg_read(Register::RDI)
            ),
            (0, RC_SOURCE, RC_DEST)
        );
        assert_eq!(e.reg_read(Register::RIP), RC_CODE + 3);
    }

    #[test]
    fn conditional_completion_does_not_invent_a_pause_at_the_next_element() {
        for (repeat, equal) in [(0xf2, true), (0xf3, false)] {
            for opcode in [0xae, 0xa6] {
                let mut e = rc_engine(&[repeat, opcode], equal);
                let mut hooks = rc_checkpoints(1, RC_CODE + 2);
                e.emu_start_with_hooks(RC_CODE, RC_CODE + 2, 0, 1, &mut hooks)
                    .unwrap();
                assert_eq!(hooks.checkpoints, 1);
                assert_eq!(e.reg_read(Register::RCX), RC_COUNT - 1);
                assert_eq!(e.reg_read(Register::RIP), RC_CODE + 2);
                assert!(!e.stop_requested());
            }
        }
    }

    struct RcInvalidCheckpoint {
        error: bool,
    }
    impl HookManager<OwnedMemory> for RcInvalidCheckpoint {
        fn on_rep_iteration(
            &mut self,
            _: &Engine<OwnedMemory>,
            _: u64,
        ) -> remu64::Result<HookAction> {
            if self.error {
                Err(remu64::EmulatorError::InvalidArgument(
                    "checkpoint refusal".into(),
                ))
            } else {
                Ok(HookAction::Skip)
            }
        }
    }

    #[test]
    fn invalid_skip_and_callback_error_do_not_drop_repeat_work() {
        for error in [false, true] {
            let mut e = rc_engine(&[0xf3, 0xa4], false);
            let unchanged = rc_view(&e);
            let err = e
                .emu_start_with_hooks(
                    RC_CODE,
                    RC_CODE + 2,
                    0,
                    1,
                    &mut RcInvalidCheckpoint { error },
                )
                .unwrap_err();
            match err {
                remu64::EmulatorError::InvalidArgument(message) => {
                    assert!(message.contains(if error {
                        "checkpoint refusal"
                    } else {
                        "on_rep_iteration"
                    }))
                }
                other => panic!("callback failure was replaced: {other:?}"),
            }
            assert_eq!(rc_view(&e), unchanged);
            assert!(!e.stop_requested());
        }
    }

    #[test]
    fn paused_rep_can_fault_be_repaired_and_resume_without_replaying_elements() {
        let mut e = rc_engine(&[0xf3, 0xa4], false);
        e.reg_write(Register::RDI, RC_DEST + 0xffc);
        let mut hooks = rc_checkpoints(3, RC_CODE + 2);
        e.emu_start_with_hooks(RC_CODE, RC_CODE + 2, 0, 1, &mut hooks)
            .unwrap();
        let err = e.emu_start(RC_CODE, RC_CODE + 2, 0, 1).unwrap_err();
        assert!(matches!(
            err,
            remu64::EmulatorError::UnmappedMemory {
                address: 0x7000,
                ..
            }
        ));
        assert_eq!(
            (
                e.reg_read(Register::RIP),
                e.reg_read(Register::RCX),
                e.reg_read(Register::RSI),
                e.reg_read(Register::RDI)
            ),
            (RC_CODE, 4, RC_SOURCE + 4, RC_DEST + 0x1000)
        );
        e.memory
            .map(RC_DEST + 0x1000, 0x1000, Permission::ALL)
            .unwrap();
        e.emu_start(RC_CODE, RC_CODE + 2, 0, 1).unwrap();
        assert_eq!(
            (
                e.reg_read(Register::RCX),
                e.reg_read(Register::RSI),
                e.reg_read(Register::RDI)
            ),
            (0, RC_SOURCE + 8, RC_DEST + 0x1004)
        );
        let mut bytes = [0; 8];
        e.memory.read(RC_DEST + 0xffc, &mut bytes).unwrap();
        assert_eq!(bytes, [0x2b; 8]);
    }

    #[test]
    fn paused_rep_forks_resume_independently_across_a_page_fault() {
        use remu64::{CowMemory, EmulatorError};
        use std::sync::Arc;

        const DST: u64 = RC_DEST + 0xffe;
        const NEXT_PAGE: u64 = DST + 2;
        const END: u64 = RC_CODE + 2;
        let seed = rc_engine(&[0xf3, 0xa4], false);
        let mut memory = seed.memory;
        memory.write(RC_SOURCE, &[1, 2, 3, 4]).unwrap();
        let snapshot = Arc::new(memory);
        let mut first = Engine::new_memory(EngineMode::Mode64, CowMemory::new(snapshot.clone()));
        first.reg_write(Register::RSI, RC_SOURCE);
        first.reg_write(Register::RDI, DST);
        first.reg_write(Register::RCX, 4);
        let state = |e: &Engine<CowMemory<Arc<OwnedMemory>>>| {
            [Register::RIP, Register::RCX, Register::RSI, Register::RDI].map(|reg| e.reg_read(reg))
        };
        let mut pause = rc_checkpoints(1, END);
        first
            .emu_start_with_hooks(RC_CODE, END, 0, 1, &mut pause)
            .unwrap();
        assert_eq!((pause.reads, pause.writes), (1, 1));
        assert_eq!(state(&first), [RC_CODE, 3, RC_SOURCE + 1, DST + 1]);
        let mut second = first.clone();

        // Poison byte zero in both children: replaying the committed prefix
        // after either the pause or the fault would now produce different bytes.
        for (child, payload) in [(&mut first, [99, 2, 3, 4]), (&mut second, [88, 5, 6, 7])] {
            child.memory.write(RC_SOURCE, &payload).unwrap();
            let ip = child.reg_read(Register::RIP);
            assert!(matches!(
                child.emu_start(ip, END, 0, 1),
                Err(EmulatorError::UnmappedMemory {
                    address: NEXT_PAGE,
                    ..
                })
            ));
            assert_eq!(state(child), [RC_CODE, 2, RC_SOURCE + 2, NEXT_PAGE]);
            let mut prefix = [0; 2];
            child.memory.read(DST, &mut prefix).unwrap();
            assert_eq!(prefix, [1, payload[1]]);
        }

        let finish = |child: &mut Engine<CowMemory<Arc<OwnedMemory>>>, expected| {
            child
                .memory
                .map(NEXT_PAGE, 0x1000, Permission::READ | Permission::WRITE)
                .unwrap();
            child.memory.write(RC_SOURCE + 1, &[0xee]).unwrap();
            child
                .emu_start(child.reg_read(Register::RIP), END, 0, 1)
                .unwrap();
            assert_eq!(state(child), [END, 0, RC_SOURCE + 4, DST + 4]);
            let mut result = [0; 4];
            child.memory.read(DST, &mut result).unwrap();
            assert_eq!(result, expected);
        };
        finish(&mut first, [1u8, 2, 3, 4]);
        assert_eq!(state(&second), [RC_CODE, 2, RC_SOURCE + 2, NEXT_PAGE]);
        assert!(!second.memory.is_mapped(NEXT_PAGE));
        finish(&mut second, [1u8, 5, 6, 7]);
        let mut first_result = [0; 4];
        first.memory.read(DST, &mut first_result).unwrap();
        assert_eq!(first_result, [1, 2, 3, 4]);
        let mut original = [0xff; 2];
        snapshot.read(DST, &mut original).unwrap();
        assert_eq!(original, [0, 0]);
        assert!(!snapshot.is_mapped(NEXT_PAGE));
        let mut original_source = [0; 4];
        snapshot.read(RC_SOURCE, &mut original_source).unwrap();
        assert_eq!(original_source, [1, 2, 3, 4]);
    }

    struct RcSlowCheckpoint {
        calls: usize,
    }
    impl HookManager<OwnedMemory> for RcSlowCheckpoint {
        fn on_rep_iteration(
            &mut self,
            _: &Engine<OwnedMemory>,
            _: u64,
        ) -> remu64::Result<HookAction> {
            self.calls += 1;
            std::thread::sleep(std::time::Duration::from_millis(175));
            Ok(HookAction::Continue)
        }
    }

    #[test]
    fn checkpoint_can_pause_before_any_element_without_a_memory_access() {
        let mut e = rc_engine(&[0xf3, 0xa4], false);
        let unchanged = rc_view(&e);
        let mut hooks = rc_checkpoints(0, RC_CODE + 2);
        e.emu_start_with_hooks(RC_CODE, RC_CODE + 2, 0, 1, &mut hooks)
            .unwrap();
        assert_eq!(
            (hooks.checkpoints, hooks.codes, hooks.reads, hooks.writes),
            (1, 1, 0, 0)
        );
        assert_eq!(rc_view(&e), unchanged);
        assert!(e.stop_requested());
    }

    #[test]
    fn zero_timeout_allows_slow_checkpoint_callbacks_to_complete_the_repeat() {
        let mut e = rc_engine(&[0xf3, 0xa4], false);
        let mut hooks = RcSlowCheckpoint { calls: 0 };
        e.emu_start_with_hooks(RC_CODE, RC_CODE + 2, 0, 1, &mut hooks)
            .unwrap();
        assert_eq!(hooks.calls, RC_COUNT as usize);
        assert_eq!(
            (e.reg_read(Register::RCX), e.reg_read(Register::RIP)),
            (0, RC_CODE + 2)
        );
    }

    #[test]
    fn deadline_is_rechecked_after_the_checkpoint_callback_returns() {
        let mut entered = false;
        for _ in 0..3 {
            let mut e = rc_engine(&[0xf3, 0xa4], false);
            let unchanged = rc_view(&e);
            let mut hooks = RcSlowCheckpoint { calls: 0 };
            e.emu_start_with_hooks(RC_CODE, RC_CODE + 2, 150_000, 1, &mut hooks)
                .unwrap();
            assert_eq!(rc_view(&e), unchanged);
            if hooks.calls == 1 {
                entered = true;
                break;
            }
        }
        assert!(
            entered,
            "HOST STARVATION prevented all checkpoint callbacks"
        );
    }

    #[test]
    fn cancellation_token_can_stop_a_rep_from_another_rust_thread() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
            mpsc,
        };
        struct CancelHooks {
            token: Arc<AtomicBool>,
            writes: usize,
            request: mpsc::Sender<()>,
            ack: mpsc::Receiver<()>,
        }
        impl HookManager<OwnedMemory> for CancelHooks {
            fn on_rep_iteration(
                &mut self,
                _: &Engine<OwnedMemory>,
                _: u64,
            ) -> remu64::Result<HookAction> {
                Ok(if self.token.load(Ordering::Acquire) {
                    HookAction::Stop
                } else {
                    HookAction::Continue
                })
            }
            fn on_mem_write(
                &mut self,
                _: &mut Engine<OwnedMemory>,
                _: u64,
                _: &[u8],
            ) -> remu64::Result<()> {
                self.writes += 1;
                if self.writes == 3 {
                    self.request.send(()).unwrap();
                    self.ack
                        .recv_timeout(std::time::Duration::from_secs(10))
                        .expect("cancel worker must acknowledge");
                }
                Ok(())
            }
        }
        let token = Arc::new(AtomicBool::new(false));
        let remote = token.clone();
        let (request, receive) = mpsc::channel();
        let (acknowledge, ack) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            receive.recv_timeout(std::time::Duration::from_secs(10))?;
            remote.store(true, Ordering::Release);
            acknowledge.send(()).unwrap();
            Ok::<(), mpsc::RecvTimeoutError>(())
        });
        let mut e = rc_engine(&[0xf3, 0xaa], false);
        let mut hooks = CancelHooks {
            token,
            writes: 0,
            request,
            ack,
        };
        let result = e.emu_start_with_hooks(RC_CODE, RC_CODE + 2, 0, 1, &mut hooks);
        worker.join().unwrap().unwrap();
        result.unwrap();
        assert_eq!(
            (
                hooks.writes,
                e.reg_read(Register::RCX),
                e.reg_read(Register::RIP)
            ),
            (3, RC_COUNT - 3, RC_CODE)
        );
        hooks.token.store(false, Ordering::Release);
        e.emu_start_with_hooks(RC_CODE, RC_CODE + 2, 0, 1, &mut hooks)
            .unwrap();
        assert_eq!(
            (
                hooks.writes,
                e.reg_read(Register::RCX),
                e.reg_read(Register::RIP)
            ),
            (8, 0, RC_CODE + 2)
        );
    }
}
