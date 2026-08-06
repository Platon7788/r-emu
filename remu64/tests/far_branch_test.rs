//! Regression tests for far (segment:offset) control transfers:
//! `jmp far`, `call far` and `retf`, in both the direct `ptr16:32` and the
//! indirect `m16:32` forms.
//!
//! Motivation: a real VMProtect-protected sample decoded
//! `jmp far 2C44E888h,0058h` inside a VM handler, and the engine hard-failed
//! with "Unsupported operand kind: FarBranch32" because `execute_jmp` fed the
//! operand through `read_operand`, which only knows Near/Immediate/Memory.
//!
//! Reference semantics (Intel SDM Vol. 2, "JMP", "CALL", "RET"):
//!
//! * `JMP ptr16:32`  -> CS <- selector; EIP <- offset. No flags, no stack.
//! * `CALL ptr16:32` -> push CS, push next-EIP, then CS <- selector,
//!   EIP <- offset. Each push is one *operand-size* slot, so in 32-bit mode
//!   the far call moves ESP by 8 and the CS selector is zero-extended into
//!   its 4-byte slot.
//! * `RETF`          -> pop EIP, then pop CS (so CS sits at the *higher*
//!   address), then add the optional imm16 to ESP. Stack slots are again
//!   operand-sized, and the imm16 release is on top of the two popped slots.
//! * Indirect `m16:32` loads the offset from the low bytes of the operand and
//!   the selector from the two bytes immediately above it.
//!
//! Flat-memory simplification (deliberate, asserted below): this emulator has
//! no GDT/LDT, and `step()` fetches straight from RIP without adding
//! `CS.base` — RIP *is* the linear address everywhere else in the engine. So a
//! far transfer records the new selector in `CS.selector` and sets RIP to the
//! raw offset; `CS.base` is neither consulted nor reloaded from a descriptor.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const TARGET: u64 = 0x1100;
const STACK_TOP: u64 = 0x7800;
const DATA: u64 = 0x6000;

/// Selector the tests transfer *to*. Arbitrary, but distinct from the
/// `CpuState::new` default (0x10) so a no-op would be visible.
const NEW_SEL: u16 = 0x0058;

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP).unwrap();
    engine
}

fn run_one(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();
}

// ---------------------------------------------------------------- jmp far

#[test]
fn jmp_far_direct_sets_eip_and_cs_in_32bit_mode() {
    // EA 00 11 00 00 58 00 -> jmp far 0058h:00001100h  (ptr16:32)
    let mut engine = engine(EngineMode::Mode32);
    run_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x58, 0x00]);

    assert_eq!(
        engine.reg_read(Register::RIP).unwrap(),
        TARGET,
        "jmp far must set EIP to the ptr16:32 offset"
    );
    assert_eq!(
        engine.cpu.segments.cs.selector, NEW_SEL,
        "jmp far must load the new CS selector"
    );
}

#[test]
fn jmp_far_direct_does_not_touch_the_stack_or_flags() {
    let mut engine = engine(EngineMode::Mode32);
    let flags_before = engine.flags_read();
    run_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x58, 0x00]);

    assert_eq!(
        engine.reg_read(Register::RSP).unwrap(),
        STACK_TOP,
        "jmp far is not a call: ESP must be unchanged"
    );
    assert_eq!(
        engine.flags_read().bits(),
        flags_before.bits(),
        "jmp far writes no flags"
    );
}

#[test]
fn jmp_far_ignores_cs_base_under_the_flat_model() {
    // Documents the deliberate simplification: no descriptor is loaded, so a
    // non-zero CS.base is *not* added to the offset. If segmentation is ever
    // implemented, this test is the one that should be revisited.
    let mut engine = engine(EngineMode::Mode32);
    engine.cpu.segments.cs.base = 0x4000;
    run_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x58, 0x00]);

    assert_eq!(
        engine.reg_read(Register::RIP).unwrap(),
        TARGET,
        "RIP is the linear address in this engine; CS.base must not be added"
    );
}

#[test]
fn jmp_far_indirect_reads_offset_then_selector_from_memory() {
    // FF 28 -> jmp far dword ptr [eax]  (Jmp_m1632)
    // [eax] = 4-byte offset, [eax+4] = 2-byte selector.
    let mut engine = engine(EngineMode::Mode32);
    engine.reg_write(Register::RAX, DATA).unwrap();
    engine.memory.write_u32(DATA, TARGET as u32).unwrap();
    engine.memory.write_u16(DATA + 4, NEW_SEL).unwrap();

    run_one(&mut engine, &[0xFF, 0x28]);

    assert_eq!(engine.reg_read(Register::RIP).unwrap(), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(engine.reg_read(Register::RSP).unwrap(), STACK_TOP);
}

// --------------------------------------------------------------- call far

#[test]
fn call_far_direct_pushes_cs_then_return_offset_in_32bit_mode() {
    // 9A 00 11 00 00 58 00 -> call far 0058h:00001100h, 7 bytes long.
    let mut engine = engine(EngineMode::Mode32);
    let old_cs = engine.cpu.segments.cs.selector;
    run_one(&mut engine, &[0x9A, 0x00, 0x11, 0x00, 0x00, 0x58, 0x00]);

    let sp = engine.reg_read(Register::RSP).unwrap();
    assert_eq!(
        STACK_TOP - sp,
        8,
        "a 32-bit far call pushes two 4-byte slots (CS, then EIP)"
    );
    assert_eq!(
        engine.memory.read_u32(sp).unwrap() as u64,
        CODE + 7,
        "the return offset is the address after the 7-byte call"
    );
    assert_eq!(
        engine.memory.read_u32(sp + 4).unwrap(),
        old_cs as u32,
        "CS is pushed first, so it ends up at the higher address, zero-extended"
    );
    assert_eq!(engine.reg_read(Register::RIP).unwrap(), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}

#[test]
fn call_far_indirect_reads_offset_then_selector_from_memory() {
    // FF 18 -> call far dword ptr [eax]  (Call_m1632)
    let mut engine = engine(EngineMode::Mode32);
    engine.reg_write(Register::RAX, DATA).unwrap();
    engine.memory.write_u32(DATA, TARGET as u32).unwrap();
    engine.memory.write_u16(DATA + 4, NEW_SEL).unwrap();
    let old_cs = engine.cpu.segments.cs.selector;

    run_one(&mut engine, &[0xFF, 0x18]);

    let sp = engine.reg_read(Register::RSP).unwrap();
    assert_eq!(STACK_TOP - sp, 8);
    assert_eq!(engine.memory.read_u32(sp).unwrap() as u64, CODE + 2);
    assert_eq!(engine.memory.read_u32(sp + 4).unwrap(), old_cs as u32);
    assert_eq!(engine.reg_read(Register::RIP).unwrap(), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}

// ------------------------------------------------------------------- retf

/// Lay out a far return frame at `STACK_TOP - 8`: EIP low, CS high.
fn with_retf_frame(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = engine(mode);
    let sp = STACK_TOP - 8;
    engine.memory.write_u32(sp, TARGET as u32).unwrap();
    engine.memory.write_u32(sp + 4, NEW_SEL as u32).unwrap();
    engine.reg_write(Register::RSP, sp).unwrap();
    engine
}

#[test]
fn retf_pops_eip_then_cs_in_32bit_mode() {
    // CB -> retf
    let mut engine = with_retf_frame(EngineMode::Mode32);
    run_one(&mut engine, &[0xCB]);

    assert_eq!(
        engine.reg_read(Register::RIP).unwrap(),
        TARGET,
        "EIP is popped from the lower slot"
    );
    assert_eq!(
        engine.cpu.segments.cs.selector, NEW_SEL,
        "CS is popped from the higher slot"
    );
    assert_eq!(
        engine.reg_read(Register::RSP).unwrap(),
        STACK_TOP,
        "retf releases both 4-byte slots in 32-bit mode"
    );
}

#[test]
fn retf_imm16_releases_the_extra_bytes_on_top_of_both_slots() {
    // CA 10 00 -> retf 0x10
    let mut engine = with_retf_frame(EngineMode::Mode32);
    run_one(&mut engine, &[0xCA, 0x10, 0x00]);

    assert_eq!(engine.reg_read(Register::RIP).unwrap(), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP).unwrap(),
        STACK_TOP + 0x10,
        "retf imm16 releases 2 slots + imm16"
    );
}

#[test]
fn retf_does_not_disturb_flags() {
    let mut engine = with_retf_frame(EngineMode::Mode32);
    let flags_before = engine.flags_read();
    run_one(&mut engine, &[0xCB]);
    assert_eq!(engine.flags_read().bits(), flags_before.bits());
    assert!(
        !engine.flags_read().contains(Flags::CF),
        "sanity: baseline flags carry no CF"
    );
}

#[test]
fn call_far_then_retf_round_trips() {
    // call far 0058h:00001100h, and at the target a bare retf. Two
    // instructions: the pair must land back at CODE+7 with CS and ESP restored.
    let mut engine = engine(EngineMode::Mode32);
    let old_cs = engine.cpu.segments.cs.selector;
    engine
        .memory
        .write(CODE, &[0x9A, 0x00, 0x11, 0x00, 0x00, 0x58, 0x00])
        .unwrap();
    engine.memory.write(TARGET, &[0xCB]).unwrap();
    engine.emu_start(CODE, 0, 0, 2).unwrap();

    assert_eq!(
        engine.reg_read(Register::RIP).unwrap(),
        CODE + 7,
        "retf must return to the instruction after the far call"
    );
    assert_eq!(
        engine.cpu.segments.cs.selector, old_cs,
        "retf must restore the caller's CS"
    );
    assert_eq!(engine.reg_read(Register::RSP).unwrap(), STACK_TOP);
}

// ------------------------------------------------------- 16-bit operand size

#[test]
fn retf_with_operand_size_prefix_uses_two_byte_slots() {
    // 66 CB -> retfw in 32-bit mode: 2-byte slots, so EIP and CS come from
    // 16-bit halves and ESP moves by 4, not 8.
    let mut engine = engine(EngineMode::Mode32);
    let sp = STACK_TOP - 4;
    engine.memory.write_u16(sp, TARGET as u16).unwrap();
    engine.memory.write_u16(sp + 2, NEW_SEL).unwrap();
    engine.reg_write(Register::RSP, sp).unwrap();

    run_one(&mut engine, &[0x66, 0xCB]);

    assert_eq!(engine.reg_read(Register::RIP).unwrap(), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP).unwrap(),
        STACK_TOP,
        "retfw releases two 2-byte slots"
    );
}

#[test]
fn jmp_far_ptr1616_takes_a_16bit_offset() {
    // 66 EA 00 11 58 00 -> jmp far 0058h:1100h (ptr16:16) in 32-bit mode.
    let mut engine = engine(EngineMode::Mode32);
    run_one(&mut engine, &[0x66, 0xEA, 0x00, 0x11, 0x58, 0x00]);

    assert_eq!(engine.reg_read(Register::RIP).unwrap(), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}

// ------------------------------------------------------------- 64-bit mode

#[test]
fn retf_in_64bit_mode_defaults_to_32bit_slots() {
    // In 64-bit mode the default operand size of RETF is still 32-bit
    // (Intel SDM Vol. 2 "RET": far returns are not promoted by default), so a
    // bare CB pops two 4-byte slots.
    let mut engine = with_retf_frame(EngineMode::Mode64);
    run_one(&mut engine, &[0xCB]);

    assert_eq!(engine.reg_read(Register::RIP).unwrap(), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(engine.reg_read(Register::RSP).unwrap(), STACK_TOP);
}

#[test]
fn retf_rex_w_in_64bit_mode_uses_eight_byte_slots() {
    // 48 CB -> retfq: REX.W promotes the far return to 64-bit slots.
    let mut engine = engine(EngineMode::Mode64);
    let sp = STACK_TOP - 16;
    engine.memory.write_u64(sp, TARGET).unwrap();
    engine.memory.write_u64(sp + 8, NEW_SEL as u64).unwrap();
    engine.reg_write(Register::RSP, sp).unwrap();

    run_one(&mut engine, &[0x48, 0xCB]);

    assert_eq!(engine.reg_read(Register::RIP).unwrap(), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP).unwrap(),
        STACK_TOP,
        "retfq releases two 8-byte slots"
    );
}

#[test]
fn jmp_far_indirect_m1664_in_64bit_mode() {
    // 48 FF 28 -> rex.w jmp far qword ptr [rax] (Jmp_m1664):
    // 8-byte offset followed by the 2-byte selector.
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, DATA).unwrap();
    engine.memory.write_u64(DATA, TARGET).unwrap();
    engine.memory.write_u16(DATA + 8, NEW_SEL).unwrap();

    run_one(&mut engine, &[0x48, 0xFF, 0x28]);

    assert_eq!(engine.reg_read(Register::RIP).unwrap(), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}
