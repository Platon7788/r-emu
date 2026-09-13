//! Port I/O hooks: `on_port_in`/`on_port_out` let a consumer model a device or
//! a VM-detection port instead of the engine unconditionally raising
//! `FaultsInUserMode` for `IN`/`OUT`.
//!
//! Real analysed code legitimately probes ports even though every one of them
//! #GPs on real hardware in user mode (CPL 3 vs. IOPL 0) — VM detection via
//! the VMware backdoor port `0x5658` is the common case. A hook that declines
//! (or the `NoHooks` default) must reproduce the exact fault this engine
//! already reported before these hooks existed; `user_mode_fault_test.rs`
//! already covers the no-hook case, and the tests here re-check it with an
//! installed-but-declining hook so the two paths (no hook at all vs. a hook
//! that says "not handled") are both proven to land on the same error.
//!
//! `INS*`/`OUTS*` (the string forms) are deliberately **not** routed to
//! either hook — they also move a memory operand and adjust RSI/RDI/RCX on
//! every iteration, a separate piece of work — so they keep faulting
//! unconditionally even with a hook installed that would answer every port.

use remu64::hooks::{FaultOutcome, HookManager, PortInOutcome};
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x7000;

/// Bound on runs that are supposed to end via the stop flag, so a regression
/// fails the assertions instead of spinning forever.
const RUNAWAY_GUARD: usize = 8;

/// The VMware backdoor port — used here purely as a realistic 16-bit port
/// value for the DX-addressed forms, which the imm8 forms cannot express.
const VM_PORT: u16 = 0x5658;
/// What the DX-addressed tests actually load into RDX: [`VM_PORT`] in DX with
/// every bit above it set to something else.
///
/// **What this documents, and what it does not pin.** The port operand of the
/// DX forms is DX — 16 bits, nothing wider — and the poisoned upper bits say
/// so far better than a bare `VM_PORT` with 48 zeroes above it, which reads
/// like the width simply never came up.
///
/// It is not a test of the width, and no test at this level can be one.
/// `execute_port_io` does `read_operand(inst, port_idx)? as u16`, and iced
/// hard-wires the operand of `In_AX_DX` and friends to `DX`, so an
/// implementation that read EDX or the whole of RDX would still be truncated
/// to `0x5658` on the way out. The two guarantees are the unconditional
/// `as u16` and iced's operand table; both are upstream of anything a hook can
/// observe, which is why the honest thing here is a comment rather than an
/// assertion that would pass either way.
const POISONED_RDX: u64 = 0xDEAD_BEEF_1234_0000 | VM_PORT as u64;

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

fn write_code(engine: &mut Engine<OwnedMemory>, address: u64, bytes: &[u8]) {
    engine.memory.write(address, bytes).unwrap();
}

/// `mov rdx, 0x1111` — the "this instruction must not have run" marker.
const MOV_RDX_1111: [u8; 7] = [0x48, 0xC7, 0xC2, 0x11, 0x11, 0x00, 0x00];

#[track_caller]
fn assert_user_mode_fault(result: remu64::Result<()>, what: &str) {
    match result {
        Err(remu64::EmulatorError::FaultsInUserMode(detail)) => {
            assert!(
                detail.to_lowercase().contains(what),
                "{what}: reported {detail:?}, which does not name it"
            );
        }
        other => panic!("{what}: expected a user-mode fault, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// IN: a hook that answers the port
// ---------------------------------------------------------------------------

/// Answers every `on_port_in` with a fixed value and records what it was
/// asked for.
#[derive(Default)]
struct FixedPortIn {
    calls: Vec<(u16, usize)>,
    value: u64,
}

impl HookManager<OwnedMemory> for FixedPortIn {
    fn on_port_in(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        port: u16,
        size: usize,
    ) -> remu64::Result<PortInOutcome> {
        self.calls.push((port, size));
        Ok(PortInOutcome::Value(self.value))
    }
}

#[test]
fn in_al_imm8_takes_the_low_byte_the_hook_returned() {
    let mut e = engine();
    // E4 60        in al, 0x60
    write_code(&mut e, CODE, &[0xE4, 0x60]);
    e.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);

    let mut hooks = FixedPortIn {
        value: 0x1234_56AB,
        ..Default::default()
    };
    e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks).unwrap();

    assert_eq!(hooks.calls, vec![(0x60, 1)]);
    // Only AL changed; the rest of RAX (including the rest of EAX) is untouched.
    assert_eq!(e.reg_read(Register::RAX), 0xFFFF_FFFF_FFFF_FFAB);
}

#[test]
fn in_ax_dx_reads_the_port_from_dx_and_masks_to_the_low_word() {
    let mut e = engine();
    // 66 ED        in ax, dx
    write_code(&mut e, CODE, &[0x66, 0xED]);
    e.reg_write(Register::RDX, POISONED_RDX);
    e.reg_write(Register::RAX, 0xFEDC_BA98_7654_3210);

    let mut hooks = FixedPortIn {
        value: 0x0BAD_1234,
        ..Default::default()
    };
    e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks).unwrap();

    assert_eq!(hooks.calls, vec![(VM_PORT, 2)]);
    // Only AX changed; the top 48 bits of RAX survive, matching the 16-bit
    // partial-register rule used everywhere else in this engine.
    assert_eq!(e.reg_read(Register::RAX), 0xFEDC_BA98_7654_1234);
}

#[test]
fn in_eax_dx_zero_extends_the_truncated_value_into_rax() {
    let mut e = engine();
    // ED           in eax, dx
    write_code(&mut e, CODE, &[0xED]);
    e.reg_write(Register::RDX, POISONED_RDX);
    e.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);

    let mut hooks = FixedPortIn {
        value: 0x1122_3344_CAFE_BABE,
        ..Default::default()
    };
    e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks).unwrap();

    assert_eq!(hooks.calls, vec![(VM_PORT, 4)]);
    // A 4-byte write to EAX zero-extends into RAX, wiping the old upper half.
    assert_eq!(e.reg_read(Register::RAX), 0x0000_0000_CAFE_BABE);
}

// ---------------------------------------------------------------------------
// OUT: a hook that observes the port, size, and value
// ---------------------------------------------------------------------------

struct RecordingPortOut {
    calls: Vec<(u16, usize, u64)>,
    answer: FaultOutcome,
}

impl RecordingPortOut {
    fn answering(answer: FaultOutcome) -> Self {
        Self {
            calls: Vec::new(),
            answer,
        }
    }
}

impl HookManager<OwnedMemory> for RecordingPortOut {
    fn on_port_out(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        port: u16,
        size: usize,
        value: u64,
    ) -> remu64::Result<FaultOutcome> {
        self.calls.push((port, size, value));
        Ok(self.answer)
    }
}

#[test]
fn out_imm8_al_reports_the_port_size_and_masked_value() {
    let mut e = engine();
    // E6 60        out 0x60, al
    write_code(&mut e, CODE, &[0xE6, 0x60]);
    e.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFAB);

    let mut hooks = RecordingPortOut::answering(FaultOutcome::Handled);
    e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks).unwrap();

    assert_eq!(hooks.calls, vec![(0x60, 1, 0xAB)]);
}

#[test]
fn out_dx_eax_reports_the_port_from_dx_and_the_32_bit_value() {
    let mut e = engine();
    // EF           out dx, eax
    write_code(&mut e, CODE, &[0xEF]);
    e.reg_write(Register::RDX, POISONED_RDX);
    e.reg_write(Register::RAX, 0x1122_3344_CAFE_BABE);

    let mut hooks = RecordingPortOut::answering(FaultOutcome::Handled);
    e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks).unwrap();

    assert_eq!(hooks.calls, vec![(VM_PORT, 4, 0xCAFE_BABE)]);
}

/// The 16-bit OUT forms — and the reason they have a test of their own.
///
/// `execute_port_io`'s width table has six arms, one per (direction, size)
/// pair, and until 2026-09-13 five of them were exercised here and the sixth
/// was not: the IN side had `in ax, dx` and the OUT side jumped from `al` to
/// `eax`. A mutation sweep of `control_flow.rs` found it mechanically —
/// deleting `Code::Out_imm8_AX | Code::Out_DX_AX => (2, false)` left the whole
/// suite green, because with that arm gone `66 EF` falls through the wildcard
/// and raises the IOPL fault instead of reaching the hook at all. A 16-bit OUT
/// would have silently stopped being routable to a device model, which is the
/// single thing this hook exists for.
///
/// Both spellings are asserted because both live in the deleted arm: the
/// DX-addressed form, which is the only one that can name a port above 0xFF,
/// and the immediate form, which is what a `66h`-prefixed `out 0x60, ax`
/// decodes to. The value is poisoned above 16 bits in each, so "masked to the
/// operand size" is an assertion rather than a coincidence.
#[test]
fn out_ax_reports_a_two_byte_operand_from_both_the_dx_and_the_immediate_form() {
    // 66 EF        out dx, ax
    let mut e = engine();
    write_code(&mut e, CODE, &[0x66, 0xEF]);
    e.reg_write(Register::RDX, POISONED_RDX);
    e.reg_write(Register::RAX, 0x1122_3344_CAFE_BABE);

    let mut hooks = RecordingPortOut::answering(FaultOutcome::Handled);
    e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks).unwrap();
    assert_eq!(
        hooks.calls,
        vec![(VM_PORT, 2, 0xBABE)],
        "`out dx, ax` must reach the hook with a 2-byte operand, not fault"
    );

    // 66 E7 60     out 0x60, ax
    let mut e = engine();
    write_code(&mut e, CODE, &[0x66, 0xE7, 0x60]);
    e.reg_write(Register::RAX, 0x1122_3344_CAFE_BABE);

    let mut hooks = RecordingPortOut::answering(FaultOutcome::Handled);
    e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks).unwrap();
    assert_eq!(
        hooks.calls,
        vec![(0x60, 2, 0xBABE)],
        "`out imm8, ax` must reach the hook with a 2-byte operand, not fault"
    );
}

// ---------------------------------------------------------------------------
// Declining (or no) hook still faults, unchanged
// ---------------------------------------------------------------------------

#[test]
fn no_hooks_still_faults_on_every_register_and_immediate_form() {
    // Regression guard for the pre-existing behaviour that
    // `user_mode_fault_test.rs` covers: with no hook installed at all, port
    // I/O still raises exactly the fault it always did.
    for (code, what) in [
        (&[0xE4, 0x60][..], "in"),  // in al, 0x60
        (&[0x66, 0xED][..], "in"),  // in ax, dx
        (&[0xED][..], "in"),        // in eax, dx
        (&[0xE6, 0x60][..], "out"), // out 0x60, al
        (&[0xEF][..], "out"),       // out dx, eax
    ] {
        let mut e = engine();
        write_code(&mut e, CODE, code);
        assert_user_mode_fault(e.emu_start(CODE, 0, 0, 1), what);
    }
}

#[derive(Default)]
struct DecliningHooks;

impl HookManager<OwnedMemory> for DecliningHooks {
    fn on_port_in(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        _port: u16,
        _size: usize,
    ) -> remu64::Result<PortInOutcome> {
        Ok(PortInOutcome::Declined)
    }

    fn on_port_out(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        _port: u16,
        _size: usize,
        _value: u64,
    ) -> remu64::Result<FaultOutcome> {
        Ok(FaultOutcome::Declined)
    }
}

#[test]
fn a_hook_that_declines_faults_exactly_like_no_hook_at_all() {
    let mut e = engine();
    write_code(&mut e, CODE, &[0xE4, 0x60]); // in al, 0x60
    let mut hooks = DecliningHooks;
    assert_user_mode_fault(e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks), "in");

    let mut e = engine();
    write_code(&mut e, CODE, &[0xE6, 0x60]); // out 0x60, al
    let mut hooks = DecliningHooks;
    assert_user_mode_fault(e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks), "out");
}

/// A hook willing to answer *every* port still does not save `INS*`/`OUTS*`:
/// the string forms are not routed to either hook and keep faulting.
#[derive(Default)]
struct AnswersEverything;

impl HookManager<OwnedMemory> for AnswersEverything {
    fn on_port_in(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        _port: u16,
        _size: usize,
    ) -> remu64::Result<PortInOutcome> {
        Ok(PortInOutcome::Value(0))
    }

    fn on_port_out(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        _port: u16,
        _size: usize,
        _value: u64,
    ) -> remu64::Result<FaultOutcome> {
        Ok(FaultOutcome::Handled)
    }
}

#[test]
fn ins_and_outs_still_fault_even_with_a_hook_that_answers_every_port() {
    let mut e = engine();
    write_code(&mut e, CODE, &[0x6C]); // insb
    let mut hooks = AnswersEverything;
    assert_user_mode_fault(e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks), "insb");

    let mut e = engine();
    write_code(&mut e, CODE, &[0x6E]); // outsb
    let mut hooks = AnswersEverything;
    assert_user_mode_fault(e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks), "outsb");
}

// ---------------------------------------------------------------------------
// emu_stop from a port hook composes with Task 1's stop/redirect contract
// ---------------------------------------------------------------------------

/// Answers `on_port_in` and asks the run to stop from inside the hook.
#[derive(Default)]
struct StopOnPortIn {
    calls: usize,
}

impl HookManager<OwnedMemory> for StopOnPortIn {
    fn on_port_in(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        _port: u16,
        _size: usize,
    ) -> remu64::Result<PortInOutcome> {
        self.calls += 1;
        e.emu_stop();
        Ok(PortInOutcome::Value(0xAB))
    }
}

#[test]
fn emu_stop_from_on_port_in_finishes_the_current_instruction_then_stops() {
    let mut e = engine();
    // 0x1000: in al, 0x60      (2 bytes)
    // 0x1002: mov rdx, 0x1111  (must not run)
    write_code(&mut e, CODE, &[0xE4, 0x60]);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);

    let mut hooks = StopOnPortIn::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop is not an error");

    assert_eq!(hooks.calls, 1);
    // The IN completed: AL took the hook's value...
    assert_eq!(e.reg_read(Register::RAX) & 0xFF, 0xAB);
    // ...and the run stopped before the next instruction.
    assert_eq!(e.reg_read(Register::RIP), CODE + 2);
    assert_eq!(e.reg_read(Register::RDX), 0);
}

/// Answers `on_port_out` and asks the run to stop from inside the hook.
#[derive(Default)]
struct StopOnPortOut {
    calls: usize,
}

impl HookManager<OwnedMemory> for StopOnPortOut {
    fn on_port_out(
        &mut self,
        e: &mut Engine<OwnedMemory>,
        _port: u16,
        _size: usize,
        _value: u64,
    ) -> remu64::Result<FaultOutcome> {
        self.calls += 1;
        e.emu_stop();
        Ok(FaultOutcome::Handled)
    }
}

#[test]
fn emu_stop_from_on_port_out_finishes_the_current_instruction_then_stops() {
    let mut e = engine();
    // 0x1000: out 0x60, al     (2 bytes)
    // 0x1002: mov rdx, 0x1111  (must not run)
    write_code(&mut e, CODE, &[0xE6, 0x60]);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);
    e.reg_write(Register::RAX, 0xAB);

    let mut hooks = StopOnPortOut::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop is not an error");

    assert_eq!(hooks.calls, 1);
    assert_eq!(e.reg_read(Register::RIP), CODE + 2);
    assert_eq!(e.reg_read(Register::RDX), 0);
}

// ---------------------------------------------------------------------------
// The third outcome: decline *and* end the run cleanly
// ---------------------------------------------------------------------------

/// Declines every port and asks for a clean halt rather than the `#GP`.
///
/// The distinction this pins is the one `Ok(None)`/`Ok(false)` could not make:
/// "I do not model this port, and the run should fail" versus "I do not model
/// this port, but stop rather than report it". A consumer probing for VM
/// detection wants the second when it has already recorded which ports were
/// asked for.
#[derive(Default)]
struct StopInsteadOfFaulting {
    ports: Vec<u16>,
}

impl HookManager<OwnedMemory> for StopInsteadOfFaulting {
    fn on_port_in(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        port: u16,
        _size: usize,
    ) -> remu64::Result<PortInOutcome> {
        self.ports.push(port);
        Ok(PortInOutcome::Stop)
    }

    fn on_port_out(
        &mut self,
        _e: &mut Engine<OwnedMemory>,
        port: u16,
        _size: usize,
        _value: u64,
    ) -> remu64::Result<FaultOutcome> {
        self.ports.push(port);
        Ok(FaultOutcome::Stop)
    }
}

#[test]
fn on_port_in_answering_stop_ends_the_run_cleanly_instead_of_faulting() {
    let mut e = engine();
    // 0x1000: in al, 0x60      (2 bytes — the hook refuses it)
    // 0x1002: mov rdx, 0x1111  (must not run)
    write_code(&mut e, CODE, &[0xE4, 0x60]);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);
    e.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);

    let mut hooks = StopInsteadOfFaulting::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop from a declining port hook is not an error");

    assert_eq!(hooks.ports, vec![0x60]);
    assert!(e.stop_requested());
    // The `IN` did not complete, so the accumulator is untouched — the hook
    // refused to answer, and nothing invented a value for it.
    assert_eq!(e.reg_read(Register::RAX), 0xFFFF_FFFF_FFFF_FFFF);
    assert_eq!(e.reg_read(Register::RDX), 0);
}

#[test]
fn on_port_out_answering_stop_ends_the_run_cleanly_instead_of_faulting() {
    let mut e = engine();
    // 0x1000: out 0x60, al     (2 bytes — the hook refuses it)
    // 0x1002: mov rdx, 0x1111  (must not run)
    write_code(&mut e, CODE, &[0xE6, 0x60]);
    write_code(&mut e, CODE + 2, &MOV_RDX_1111);
    e.reg_write(Register::RAX, 0xAB);

    let mut hooks = StopInsteadOfFaulting::default();
    e.emu_start_with_hooks(CODE, 0, 0, RUNAWAY_GUARD, &mut hooks)
        .expect("a stop from a declining port hook is not an error");

    assert_eq!(hooks.ports, vec![0x60]);
    assert!(e.stop_requested());
    assert_eq!(e.reg_read(Register::RDX), 0);
}

#[test]
fn a_declining_port_hook_still_faults_and_does_not_look_like_a_stop() {
    // The counterweight: `Declined` must not have gone soft now that `Stop`
    // exists next to it. Same shape as the two tests above, one answer
    // different, and the run must still die on the `#GP`.
    let mut e = engine();
    write_code(&mut e, CODE, &[0xE4, 0x60]); // in al, 0x60
    let mut hooks = DecliningHooks;
    assert_user_mode_fault(e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks), "in");
    assert!(!e.stop_requested());

    let mut e = engine();
    write_code(&mut e, CODE, &[0xE6, 0x60]); // out 0x60, al
    let mut hooks = DecliningHooks;
    assert_user_mode_fault(e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks), "out");
    assert!(!e.stop_requested());
}
