//! `SYSCALL` exists in 64-bit mode and nowhere else, and `CPUID` says so.
//!
//! Before task 113 `execute_syscall` wrote `RCX` and `R11`, called
//! `on_interrupt`, and returned `Ok(())` — **in every mode**. `RCX` and `R11`
//! do not exist at bitness 32 or 16, so a guest that met `0F 05` there got two
//! writes to registers it cannot name and a run that carried on as though a
//! system call had happened. Not a refusal, not a fault: a wrong answer that
//! looked like a right one, which is the failure this project ranks worst.
//!
//! Three things are pinned here and they are separable, so they are separate
//! cases:
//!
//! 1. **It refuses outside 64-bit mode**, and the registers are untouched when
//!    it does — an ordering bug that faulted *after* writing `RCX` would pass a
//!    check that only looked at the `Result`.
//! 2. **The refusal is `FaultsInUserMode`**, which `step` deliberately does not
//!    offer to `on_invalid`. That is the argued half of the decision rather than
//!    the mechanical half, so it gets a case that would still pass if the
//!    variant were `UnsupportedInstruction` — except for the one assertion that
//!    would not.
//! 3. **`CPUID` stopped advertising it** outside 64-bit mode, which is what the
//!    SDM's own footnote on this leaf says hardware does.
//!
//! **Not hardware-checked, and it cannot be.** `differential/mode32.rs`'s
//! compatibility-mode excursion could assemble `0F 05` at bitness 32, but the
//! thing under test is a `#UD`, and a faulting instruction has no way back out
//! of that stub — the same exclusion the 64-bit oracle has always carried. The
//! rule is SDM Vol. 2B's SYSCALL entry (`#UD` unless `IA32_EFER.LMA` and `CS.L`
//! both say 64-bit mode) and the leaf-`0x80000001` footnote, cited where the
//! code is.

use remu64::{
    EmulatorError, Engine, EngineMode, FaultOutcome, HookManager, OwnedMemory, Permission,
    Register, memory::MemoryTrait as _,
};

const CODE: u64 = 0x1000;
/// `syscall`.
const SYSCALL: [u8; 2] = [0x0F, 0x05];
/// `cpuid`.
const CPUID: [u8; 2] = [0x0F, 0xA2];

/// Sentinels written into `RCX` and `R11` before the run, so that "the handler
/// wrote them" and "the handler left them alone" are distinguishable.
const RCX_SENTINEL: u64 = 0xC1C1_C1C1_C1C1_C1C1;
const R11_SENTINEL: u64 = 0x1111_1111_1111_1111;

/// Counts what the engine asked of a hook, and answers `on_invalid` with
/// `Handled` so that an error routed through it would be swallowed.
#[derive(Default)]
struct Watcher {
    interrupts: usize,
    invalids: usize,
}

impl HookManager<OwnedMemory, 0x1000> for Watcher {
    fn on_interrupt(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        _intno: u64,
        _size: usize,
    ) -> remu64::Result<()> {
        self.interrupts += 1;
        Ok(())
    }

    fn on_invalid(
        &mut self,
        _engine: &mut Engine<OwnedMemory>,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<FaultOutcome> {
        self.invalids += 1;
        Ok(FaultOutcome::Handled)
    }
}

fn engine_at(mode: EngineMode, code: &[u8]) -> Engine<OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.memory.write_code(CODE, code).unwrap();
    engine.cpu.write_reg(Register::RCX, RCX_SENTINEL);
    engine.cpu.write_reg(Register::R11, R11_SENTINEL);
    engine
}

/// The row's own defect: `0F 05` at bitness 32 executed and returned `Ok`.
///
/// Both halves matter. The `Err` is the refusal; the two unchanged registers
/// are the evidence that the refusal happens *before* the writes rather than
/// after them, and a handler that faulted on its way out would pass a check
/// that only read the `Result`.
#[test]
fn mode32_syscall_faults_rather_than_writing_registers_that_do_not_exist() {
    let mut engine = engine_at(EngineMode::Mode32, &SYSCALL);
    let mut hooks = Watcher::default();

    let err = engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .expect_err("SYSCALL at bitness 32 must not return Ok");

    match &err {
        EmulatorError::FaultsInUserMode(what) => {
            assert!(
                what.contains("#UD"),
                "the refusal must name the exception the hardware raises, got {what:?}"
            );
        }
        other => panic!("expected FaultsInUserMode, got {other:?}"),
    }

    assert_eq!(
        engine.reg_read(Register::RCX),
        RCX_SENTINEL,
        "RCX does not exist in Mode32 and must not have been written"
    );
    assert_eq!(
        engine.reg_read(Register::R11),
        R11_SENTINEL,
        "R11 does not exist in Mode32 and must not have been written"
    );
    assert_eq!(
        hooks.interrupts, 0,
        "a refused SYSCALL must not reach the interrupt hook"
    );
}

/// The same at bitness 16, where the registers are even further from existing.
#[test]
fn mode16_syscall_faults_as_well() {
    let mut engine = engine_at(EngineMode::Mode16, &SYSCALL);
    let mut hooks = Watcher::default();

    let err = engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .expect_err("SYSCALL at bitness 16 must not return Ok");

    assert!(matches!(err, EmulatorError::FaultsInUserMode(_)), "{err:?}");
    assert_eq!(engine.reg_read(Register::RCX), RCX_SENTINEL);
    assert_eq!(hooks.interrupts, 0);
}

/// The guard against over-correcting: 64-bit mode is where `SYSCALL` belongs
/// and it must still work there, registers and hook and all.
#[test]
fn mode64_syscall_still_saves_rcx_and_r11_and_reaches_the_hook() {
    let mut engine = engine_at(EngineMode::Mode64, &SYSCALL);
    let rflags = engine.cpu.rflags.bits();
    let mut hooks = Watcher::default();

    engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .expect("SYSCALL in Mode64 must still run");

    assert_eq!(
        engine.reg_read(Register::RCX),
        CODE + SYSCALL.len() as u64,
        "RCX holds the return address"
    );
    assert_eq!(engine.reg_read(Register::R11), rflags, "R11 holds RFLAGS");
    assert_eq!(hooks.interrupts, 1);
}

/// The argued half: **which** error the refusal is.
///
/// `step` offers `UnsupportedInstruction`, `InvalidInstruction` and
/// `InvalidOpcode` to `on_invalid`, and `FaultsInUserMode` deliberately not —
/// the first three mean "remu64 has not implemented this" and invite a consumer
/// to emulate it, the fourth means "the guest would fault here". `Watcher`
/// answers `on_invalid` with `Handled`, which swallows any of the first three
/// and lets the run continue. So if this handler had chosen
/// `UnsupportedInstruction` — the obvious alternative, and the one three hundred
/// other sites in the engine use — this run would return `Ok(())` and a 32-bit
/// guest would once again walk past a `SYSCALL` as though it had worked.
///
/// **That is the whole argument for the variant, executed rather than asserted.**
#[test]
fn the_refusal_is_not_something_the_invalid_instruction_hook_can_swallow() {
    let mut engine = engine_at(EngineMode::Mode32, &SYSCALL);
    let mut hooks = Watcher::default();

    let err = engine
        .emu_start_with_hooks(CODE, 0, 0, 1, &mut hooks)
        .expect_err("a hook answering Handled must not be able to absorb a #UD");

    assert!(matches!(err, EmulatorError::FaultsInUserMode(_)), "{err:?}");
    assert_eq!(
        hooks.invalids, 0,
        "FaultsInUserMode must not be offered to on_invalid at all"
    );
}

/// Bit 11 of `CPUID.80000001H:EDX` follows the mode, because the SDM's footnote
/// on that leaf says hardware's does: SYSCALL/SYSRET are supported only in
/// 64-bit mode and the flag is enumerated as 0 outside it.
///
/// This is the same rule 4B.1 applied to the SEP bit, and it is the half of
/// this row that a *detecting* guest meets first. A 32-bit program that probes
/// for SYSCALL and finds it now takes the `int 2Eh` path it would take on real
/// silicon, instead of taking a fast path into a `#UD`.
#[test]
fn cpuid_advertises_syscall_only_in_sixty_four_bit_mode() {
    for (mode, expected) in [
        (EngineMode::Mode64, true),
        (EngineMode::Mode32, false),
        (EngineMode::Mode16, false),
    ] {
        let mut engine = engine_at(mode, &CPUID);
        engine.cpu.write_reg(Register::RAX, 0x8000_0001);

        engine.emu_start(CODE, 0, 0, 1).unwrap();

        let edx = engine.reg_read(Register::RDX) & 0xFFFF_FFFF;
        assert_eq!(
            edx & (1 << 11) != 0,
            expected,
            "{mode:?}: CPUID.80000001H:EDX = {edx:#010x}"
        );
        // Everything else in the word is a property of the processor and must
        // not have moved with the mode.
        assert_eq!(
            edx & !(1 << 11),
            0x2C10_0000,
            "{mode:?}: only bit 11 may depend on the mode"
        );
    }
}
