//! Instructions that raise an exception on real hardware in user mode.
//!
//! These report `EmulatorError::FaultsInUserMode` rather than
//! `UnsupportedInstruction`, and the difference is the point: "remu64 has not
//! implemented this" and "the guest ran something that would have faulted" are
//! different findings for whoever is reading a trace.
//!
//! The motivating case is a VMProtect x86 gate whose trace reached `out 7Ah,
//! al`. Port I/O #GPs at IOPL 0, so a real run cannot have executed it — which
//! means the trace was on a branch a correctly-initialised run would never
//! take, and the bug was upstream. Implementing these as no-ops to keep the
//! trace moving would have hidden exactly that, and the trace would have run on
//! through garbage looking like progress.
//!
//! Reference semantics:
//!
//! * Intel SDM Vol. 2 "IN"/"OUT"/"INS"/"OUTS": #GP(0) if CPL is greater than
//!   IOPL. User mode is CPL 3 with IOPL 0 on any ordinary process.
//! * Intel SDM Vol. 2 "INTO": traps to the overflow vector *if OF is set*, and
//!   does nothing whatsoever if it is clear. The instruction does not exist in
//!   64-bit mode.
//! * Intel SDM Vol. 2 "IRET": returning from an interrupt handler that this
//!   engine never built a frame for.
//!
//! These cannot be covered by the differential oracle: every one of them would
//! fault inside its JIT stub and take the test process down rather than produce
//! a comparison — the same reason DIV by zero is excluded there.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const STACK_TOP: u64 = 0x7800;

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP);
    engine
}

fn run_one(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) -> remu64::Result<()> {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1)
}

#[track_caller]
fn assert_user_mode_fault(code: &[u8], what: &str) {
    let mut e = engine(EngineMode::Mode32);
    match run_one(&mut e, code) {
        Err(remu64::EmulatorError::FaultsInUserMode(detail)) => {
            assert!(
                detail.to_lowercase().contains(what),
                "{what}: reported {detail:?}, which does not name it"
            );
        }
        other => panic!("{what}: expected a user-mode fault, got {other:?}"),
    }
}

#[test]
fn port_io_reports_a_privilege_fault() {
    // E6 7A        out 7Ah, al
    assert_user_mode_fault(&[0xE6, 0x7A], "out");
    // E4 7A        in al, 7Ah
    assert_user_mode_fault(&[0xE4, 0x7A], "in");
    // EE           out dx, al
    assert_user_mode_fault(&[0xEE], "out");
    // 6C           insb
    assert_user_mode_fault(&[0x6C], "insb");
    // 6E           outsb
    assert_user_mode_fault(&[0x6E], "outsb");
}

#[test]
fn iret_reports_a_fault_outside_a_handler() {
    // CF           iretd (in 32-bit mode)
    assert_user_mode_fault(&[0xCF], "iret");
}

/// INTO is the one that is *not* an unconditional fault. With OF clear it does
/// nothing and execution continues, so reporting a fault there would be as
/// wrong as reporting none when OF is set.
#[test]
fn into_only_traps_when_the_overflow_flag_is_set() {
    // OF clear: falls through, changes nothing, and advances past the byte.
    let mut e = engine(EngineMode::Mode32);
    e.reg_write(Register::RFLAGS, 0x202);
    e.reg_write(Register::RAX, 0x1234_5678);
    run_one(&mut e, &[0xCE]).expect("into with OF clear must not fault");
    assert_eq!(
        e.reg_read(Register::RIP),
        CODE + 1,
        "into must still advance past its own byte"
    );
    assert_eq!(
        e.reg_read(Register::RAX),
        0x1234_5678,
        "into with OF clear must change nothing"
    );
    assert_eq!(
        e.reg_read(Register::RSP),
        STACK_TOP,
        "into with OF clear must not touch the stack"
    );

    // OF set: traps.
    let mut e = engine(EngineMode::Mode32);
    e.reg_write(Register::RFLAGS, 0x202 | (1 << 11));
    match run_one(&mut e, &[0xCE]) {
        Err(remu64::EmulatorError::FaultsInUserMode(detail)) => {
            assert!(detail.contains("INTO"), "reported {detail:?}");
        }
        other => panic!("into with OF set must trap, got {other:?}"),
    }
}

/// The distinction this variant exists to draw: an instruction remu64 simply
/// has not implemented must still report `UnsupportedInstruction`, or the new
/// variant would mean nothing.
///
/// **It used to probe `0F 3A 0F C1 04` and call it "palignr — SSSE3, not in
/// remu64's roster".** `PALIGNR` has been in the roster for a long time:
/// `isa_surface.expected` records `Palignr_xmm_xmmm128_imm8`, both VEX forms
/// and the 128/256-bit EVEX forms as `Executes`. Those bytes carry no `66h`, so
/// they are the **MM** encoding, and what refused them was the MM operand —
/// which `mmx_refusal_test.rs` already sweeps in both operand shapes at both
/// bitnesses, and whose header names this very assertion as the one incidental
/// MMX row it caught. So the test measured MMX refusal twice and the contrast
/// it is named for not at all.
///
/// It now probes a row `isa_surface.expected` calls `NoArm` — a genuinely
/// undispatched, ordinary, user-mode 32-bit instruction — and **asserts the
/// decode** rather than describing it, so the day `BOUND` gains an arm this
/// fails at the `Code` check with a name to grep for instead of quietly
/// measuring something else.
#[test]
fn an_unimplemented_instruction_is_still_reported_as_unsupported() {
    use iced_x86::{Code, Decoder, DecoderOptions};

    // 62 4D 00     bound ecx, qword ptr [ebp+0]  -- Bound_r32_m3232.
    // EBP is used as the base so the ModRM byte cannot be mistaken for a
    // register form, which is what would turn `62` into an EVEX prefix.
    let bytes = [0x62u8, 0x4D, 0x00];
    let mut decoder = Decoder::with_ip(32, &bytes, CODE, DecoderOptions::NONE);
    let decoded = decoder.decode();
    assert_eq!(
        decoded.code(),
        Code::Bound_r32_m3232,
        "the probe must be the instruction this test claims it is"
    );
    assert_eq!(decoded.len(), bytes.len(), "and nothing else after it");

    let mut e = engine(EngineMode::Mode32);
    // Point the frame register at mapped memory, so a refusal cannot be an
    // unmapped-memory error wearing a disguise.
    e.reg_write(Register::RBP, 0x7000);
    match run_one(&mut e, &bytes) {
        Err(remu64::EmulatorError::UnsupportedInstruction(_)) => {}
        other => panic!("expected UnsupportedInstruction, got {other:?}"),
    }
}

/// The `on_invalid` hook exists so a consumer can emulate an instruction remu64
/// cannot execute. `FaultsInUserMode` is deliberately *not* offered to it: the
/// finding is about the guest, not about remu64's coverage, and letting a hook
/// wave it through would put the trace back on the branch a real run never took
/// — the exact failure this variant was introduced to make visible.
#[test]
fn a_user_mode_fault_is_never_offered_to_the_on_invalid_hook() {
    use remu64::hooks::{FaultOutcome, HookManager};

    #[derive(Default)]
    struct GreedyInvalid {
        calls: usize,
    }

    impl HookManager<remu64::OwnedMemory> for GreedyInvalid {
        fn on_invalid(
            &mut self,
            _e: &mut Engine<remu64::OwnedMemory>,
            _address: u64,
            _size: usize,
        ) -> remu64::Result<FaultOutcome> {
            self.calls += 1;
            // Claims everything it is shown — so if the hook is reached at all,
            // the run continues and the assertions below fail loudly.
            Ok(FaultOutcome::Handled)
        }
    }

    // out 7Ah, al — #GP(0) at IOPL 0.
    let mut e = engine(EngineMode::Mode32);
    e.memory.write(CODE, &[0xE6, 0x7A]).unwrap();

    let mut hooks = GreedyInvalid::default();
    match e.emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks) {
        Err(remu64::EmulatorError::FaultsInUserMode(_)) => {}
        other => panic!("expected a user-mode fault to stay fatal, got {other:?}"),
    }
    assert_eq!(hooks.calls, 0, "on_invalid must not see a user-mode fault");
}
