//! The system under test: run one instruction through remu64 from the same
//! input state the oracle is given.

use remu64::memory::MemoryTrait as _;
use remu64::{Engine, EngineMode, OwnedMemory, Permission, Register};

use super::oracle::{STACK_HI, STACK_LO};
use super::state::{GPR_REGS, X86State};

/// Low memory, which VirtualAlloc never hands out, so it cannot collide with
/// the oracle's data page even though both live in the same address space.
pub const CODE_BASE: u64 = 0x1_0000;

pub fn run(
    insn: &[u8],
    state: &X86State,
    data_base: u64,
    stack: &[u8],
) -> remu64::Result<(X86State, Vec<u8>)> {
    assert!(
        !(CODE_BASE..CODE_BASE + 0x1000).contains(&data_base),
        "oracle data page collided with the emulated code page"
    );

    let mut engine: Engine<OwnedMemory> = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE_BASE, 0x1000, Permission::ALL)?;
    engine
        .memory
        .map(data_base, 0x1000, Permission::READ | Permission::WRITE)?;
    engine.memory.write(CODE_BASE, insn)?;
    engine.memory.write(data_base + STACK_LO as u64, stack)?;

    for (i, reg) in GPR_REGS.iter().enumerate() {
        engine.reg_write(*reg, state.gpr[i])?;
    }
    engine.reg_write(Register::RFLAGS, state.rflags)?;

    engine.emu_start(CODE_BASE, 0, 0, 1)?;

    let mut out = X86State::zeroed();
    for (i, reg) in GPR_REGS.iter().enumerate() {
        out.gpr[i] = engine.reg_read(*reg)?;
    }
    out.rflags = engine.flags_read().bits();

    let mut stack_out = vec![0u8; STACK_HI - STACK_LO];
    engine
        .memory
        .read(data_base + STACK_LO as u64, &mut stack_out)?;

    Ok((out, stack_out))
}
