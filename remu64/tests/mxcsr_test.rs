//! LDMXCSR / STMXCSR round-trip and MXCSR state.
//!
//! LDMXCSR is emitted unconditionally by the MSVC CRT floating-point init
//! (`_controlfp`/`_setfp`), so an emulator that does not implement it faults
//! before `main`. These tests pin that it loads the SSE control/status
//! register into live CPU state, that STMXCSR reads that same live state back
//! (not a hardcoded constant), and that the reserved upper bits are dropped.
//!
//! Encodings (Intel SDM Vol. 2):
//! * `LDMXCSR m32` = `0F AE /2`; `0F AE 17` is `ldmxcsr [rdi]`.
//! * `STMXCSR m32` = `0F AE /3`; `0F AE 1E` is `stmxcsr [rsi]`.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const IN: u64 = 0x6000;
const OUT: u64 = 0x6100;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x6000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RDI, IN);
    engine.reg_write(Register::RSI, OUT);
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8], count: usize) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, count).unwrap();
}

/// `ldmxcsr [rdi]` then `stmxcsr [rsi]`.
const LDMXCSR_RDI: [u8; 3] = [0x0F, 0xAE, 0x17];
const STMXCSR_RSI: [u8; 3] = [0x0F, 0xAE, 0x1E];

#[test]
fn a_fresh_engine_reports_the_default_mxcsr() {
    // 0x1F80: all exceptions masked, round-to-nearest, FTZ/DAZ off.
    assert_eq!(engine().cpu.mxcsr, 0x1F80);
}

#[test]
fn stmxcsr_stores_the_live_mxcsr_not_a_constant() {
    let mut engine = engine();
    engine.cpu.mxcsr = 0x0000_5F80;
    run(&mut engine, &STMXCSR_RSI, 1);
    assert_eq!(engine.memory.read_u32(OUT).unwrap(), 0x0000_5F80);
}

#[test]
fn ldmxcsr_loads_into_live_state_and_stmxcsr_reads_it_back() {
    let mut engine = engine();
    // Round-toward-zero (RC = 11, bits 13-14) with all masks set.
    engine.memory.write_u32(IN, 0x0000_7F80).unwrap();

    let mut code = Vec::new();
    code.extend_from_slice(&LDMXCSR_RDI);
    code.extend_from_slice(&STMXCSR_RSI);
    run(&mut engine, &code, 2);

    assert_eq!(engine.cpu.mxcsr, 0x0000_7F80);
    assert_eq!(engine.memory.read_u32(OUT).unwrap(), 0x0000_7F80);
}

#[test]
fn ldmxcsr_drops_the_reserved_upper_bits() {
    let mut engine = engine();
    // Bit 16 is reserved; a real CPU #GPs, but a functional emulator masks it.
    engine.memory.write_u32(IN, 0x0001_5F80).unwrap();
    run(&mut engine, &LDMXCSR_RDI, 1);
    assert_eq!(engine.cpu.mxcsr, 0x0000_5F80);
}
