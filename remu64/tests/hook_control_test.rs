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
