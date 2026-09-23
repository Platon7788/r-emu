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

use remu64::{
    EmulatorError, Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _,
};

const CODE: u64 = 0x1000;
const TARGET: u64 = 0x1100;
const STACK_TOP: u64 = 0x7800;
const DATA: u64 = 0x6000;

/// Selector the tests transfer *to*. Arbitrary, but distinct from the
/// `CpuState::new` default (0x10) so a no-op would be visible.
const NEW_SEL: u16 = 0x0058;

/// `CpuState::new`'s CS selector.
const DEFAULT_CS: u16 = 0x0010;

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    // Every transfer in the semantics tests below is a *same-width* one: the
    // fixture's code-segment model names both the selector they go to and the
    // `CpuState::new` default they come back to at the engine's own width.
    // Without these two lines each of them is a far transfer to a selector
    // nothing names, which the engine refuses rather than guesses at — see
    // "a far transfer that would change the code width" at the end of this
    // file.
    engine.set_code_segment_width(NEW_SEL, mode);
    engine.set_code_segment_width(DEFAULT_CS, mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP);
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
        engine.reg_read(Register::RIP),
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
        engine.reg_read(Register::RSP),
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
        engine.reg_read(Register::RIP),
        TARGET,
        "RIP is the linear address in this engine; CS.base must not be added"
    );
}

#[test]
fn jmp_far_indirect_reads_offset_then_selector_from_memory() {
    // FF 28 -> jmp far dword ptr [eax]  (Jmp_m1632)
    // [eax] = 4-byte offset, [eax+4] = 2-byte selector.
    let mut engine = engine(EngineMode::Mode32);
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u32(DATA, TARGET as u32).unwrap();
    engine.memory.write_u16(DATA + 4, NEW_SEL).unwrap();

    run_one(&mut engine, &[0xFF, 0x28]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP);
}

// --------------------------------------------------------------- call far

#[test]
fn call_far_direct_pushes_cs_then_return_offset_in_32bit_mode() {
    // 9A 00 11 00 00 58 00 -> call far 0058h:00001100h, 7 bytes long.
    let mut engine = engine(EngineMode::Mode32);
    let old_cs = engine.cpu.segments.cs.selector;
    run_one(&mut engine, &[0x9A, 0x00, 0x11, 0x00, 0x00, 0x58, 0x00]);

    let sp = engine.reg_read(Register::RSP);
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
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}

#[test]
fn call_far_indirect_reads_offset_then_selector_from_memory() {
    // FF 18 -> call far dword ptr [eax]  (Call_m1632)
    let mut engine = engine(EngineMode::Mode32);
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u32(DATA, TARGET as u32).unwrap();
    engine.memory.write_u16(DATA + 4, NEW_SEL).unwrap();
    let old_cs = engine.cpu.segments.cs.selector;

    run_one(&mut engine, &[0xFF, 0x18]);

    let sp = engine.reg_read(Register::RSP);
    assert_eq!(STACK_TOP - sp, 8);
    assert_eq!(engine.memory.read_u32(sp).unwrap() as u64, CODE + 2);
    assert_eq!(engine.memory.read_u32(sp + 4).unwrap(), old_cs as u32);
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}

// ------------------------------------------------------------------- retf

/// Lay out a far return frame at `STACK_TOP - 8`: EIP low, CS high.
fn with_retf_frame(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = engine(mode);
    let sp = STACK_TOP - 8;
    engine.memory.write_u32(sp, TARGET as u32).unwrap();
    engine.memory.write_u32(sp + 4, NEW_SEL as u32).unwrap();
    engine.reg_write(Register::RSP, sp);
    engine
}

#[test]
fn retf_pops_eip_then_cs_in_32bit_mode() {
    // CB -> retf
    let mut engine = with_retf_frame(EngineMode::Mode32);
    run_one(&mut engine, &[0xCB]);

    assert_eq!(
        engine.reg_read(Register::RIP),
        TARGET,
        "EIP is popped from the lower slot"
    );
    assert_eq!(
        engine.cpu.segments.cs.selector, NEW_SEL,
        "CS is popped from the higher slot"
    );
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP,
        "retf releases both 4-byte slots in 32-bit mode"
    );
}

#[test]
fn retf_imm16_releases_the_extra_bytes_on_top_of_both_slots() {
    // CA 10 00 -> retf 0x10
    let mut engine = with_retf_frame(EngineMode::Mode32);
    run_one(&mut engine, &[0xCA, 0x10, 0x00]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP),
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
        engine.reg_read(Register::RIP),
        CODE + 7,
        "retf must return to the instruction after the far call"
    );
    assert_eq!(
        engine.cpu.segments.cs.selector, old_cs,
        "retf must restore the caller's CS"
    );
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP);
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
    engine.reg_write(Register::RSP, sp);

    run_one(&mut engine, &[0x66, 0xCB]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP,
        "retfw releases two 2-byte slots"
    );
}

#[test]
fn call_far_ptr1616_pushes_two_two_byte_slots() {
    // 66 9A 00 11 58 00 -> call far 0058h:1100h (ptr16:16) in 32-bit mode,
    // 6 bytes long. The direct 16-bit far call is the `CODE32` row of the far
    // exemption that P1.15 found no test in the crate had ever executed; its
    // 32-bit sibling two tests up is the one that had.
    let mut engine = engine(EngineMode::Mode32);
    let old_cs = engine.cpu.segments.cs.selector;

    run_one(&mut engine, &[0x66, 0x9A, 0x00, 0x11, 0x58, 0x00]);

    let sp = engine.reg_read(Register::RSP);
    assert_eq!(STACK_TOP - sp, 4, "two 2-byte slots");
    assert_eq!(
        engine.memory.read_u16(sp).unwrap() as u64,
        (CODE + 6) & 0xFFFF,
        "IP is pushed: the return offset masked to the operand size"
    );
    assert_eq!(engine.memory.read_u16(sp + 2).unwrap(), old_cs);
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}

#[test]
fn jmp_far_ptr1616_takes_a_16bit_offset() {
    // 66 EA 00 11 58 00 -> jmp far 0058h:1100h (ptr16:16) in 32-bit mode.
    let mut engine = engine(EngineMode::Mode32);
    run_one(&mut engine, &[0x66, 0xEA, 0x00, 0x11, 0x58, 0x00]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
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

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP);
}

#[test]
fn retf_rex_w_in_64bit_mode_uses_eight_byte_slots() {
    // 48 CB -> retfq: REX.W promotes the far return to 64-bit slots.
    let mut engine = engine(EngineMode::Mode64);
    let sp = STACK_TOP - 16;
    engine.memory.write_u64(sp, TARGET).unwrap();
    engine.memory.write_u64(sp + 8, NEW_SEL as u64).unwrap();
    engine.reg_write(Register::RSP, sp);

    run_one(&mut engine, &[0x48, 0xCB]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP,
        "retfq releases two 8-byte slots"
    );
}

#[test]
fn jmp_far_indirect_m1664_in_64bit_mode() {
    // 48 FF 28 -> rex.w jmp far qword ptr [rax] (Jmp_m1664):
    // 8-byte offset followed by the 2-byte selector.
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u64(DATA, TARGET).unwrap();
    engine.memory.write_u16(DATA + 8, NEW_SEL).unwrap();

    run_one(&mut engine, &[0x48, 0xFF, 0x28]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}

// -------------------------------------------- the widths nothing was checking
//
// P1.15 measured which of the twelve rows of the `far transfers` exemption any
// hand-written test in this crate executes, and found three: `Jmp_m1664`,
// `Retfd` and `Retfq`. The nine tests below are the other nine rows. Every
// expected value is taken from the SDM's own Operation section rather than
// from `execute_call_far`/`execute_retf`, which is the point of them: the
// exemption says this oracle can never check these rows, so a test written by
// reading the handler would be unfalsifiable by construction.
//
// The rules used, all Intel SDM Vol. 2 ("CALL", "JMP", "RET"):
//
// * A far CALL pushes CS and then the return offset, **one operand-sized slot
//   each** — 2 bytes under `66h`, 4 by default in 64-bit mode, 8 under REX.W —
//   so CS ends at the higher address, zero-padded to the slot's width.
// * An indirect far operand is `m16:n`: the offset occupies the low `n/8`
//   bytes and the selector the two bytes immediately above them.
// * A far JMP at a 16-bit operand size masks the offset
//   (`tempEIP := tempEIP AND 0000FFFFH`) and touches no stack.
// * `RETF imm16` pops the offset, then the selector from the slot above it,
//   then releases `imm16` **on top of both slots**.
//
// A far return's operand size is the opcode's rather than the mode's — in
// 64-bit mode a bare `CB` is still 4-byte slots, `66h` makes them 2 and REX.W
// makes them 8 — which is why all four widths appear here at one bitness.

#[test]
fn call_far_indirect_in_64bit_mode_pushes_two_four_byte_slots() {
    // FF 18 -> call far dword ptr [rax] (Call_m1632). A far call's default
    // operand size in 64-bit mode is 32, not 64.
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u32(DATA, TARGET as u32).unwrap();
    engine.memory.write_u16(DATA + 4, NEW_SEL).unwrap();
    let old_cs = engine.cpu.segments.cs.selector;

    run_one(&mut engine, &[0xFF, 0x18]);

    let sp = engine.reg_read(Register::RSP);
    assert_eq!(STACK_TOP - sp, 8, "two 4-byte slots");
    assert_eq!(
        engine.memory.read_u32(sp).unwrap() as u64,
        CODE + 2,
        "the return offset is the address after the 2-byte call"
    );
    assert_eq!(
        engine.memory.read_u32(sp + 4).unwrap(),
        old_cs as u32,
        "CS is pushed first and lands at the higher address, zero-padded"
    );
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}

#[test]
fn call_far_rex_w_in_64bit_mode_pushes_two_eight_byte_slots() {
    // 48 FF 18 -> rex.w call far qword ptr [rax] (Call_m1664): m16:64, so the
    // offset is 8 bytes and the selector sits at +8.
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u64(DATA, TARGET).unwrap();
    engine.memory.write_u16(DATA + 8, NEW_SEL).unwrap();
    let old_cs = engine.cpu.segments.cs.selector;

    run_one(&mut engine, &[0x48, 0xFF, 0x18]);

    let sp = engine.reg_read(Register::RSP);
    assert_eq!(STACK_TOP - sp, 16, "two 8-byte slots");
    assert_eq!(
        engine.memory.read_u64(sp).unwrap(),
        CODE + 3,
        "RIP is pushed, not EIP"
    );
    assert_eq!(
        engine.memory.read_u64(sp + 8).unwrap(),
        old_cs as u64,
        "CS is padded with 48 high-order bits"
    );
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}

#[test]
fn call_far_with_operand_size_prefix_pushes_two_two_byte_slots() {
    // 66 FF 18 -> call far word ptr [rax] (Call_m1616): m16:16, so the offset
    // is 2 bytes and the selector sits at +2.
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u16(DATA, TARGET as u16).unwrap();
    engine.memory.write_u16(DATA + 2, NEW_SEL).unwrap();
    let old_cs = engine.cpu.segments.cs.selector;

    run_one(&mut engine, &[0x66, 0xFF, 0x18]);

    let sp = engine.reg_read(Register::RSP);
    assert_eq!(STACK_TOP - sp, 4, "two 2-byte slots");
    assert_eq!(
        engine.memory.read_u16(sp).unwrap() as u64,
        (CODE + 3) & 0xFFFF,
        "IP is pushed: the return offset masked to the operand size"
    );
    assert_eq!(engine.memory.read_u16(sp + 2).unwrap(), old_cs);
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
}

#[test]
fn jmp_far_indirect_in_64bit_mode_takes_a_32bit_offset() {
    // FF 28 -> jmp far dword ptr [rax] (Jmp_m1632).
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u32(DATA, TARGET as u32).unwrap();
    engine.memory.write_u16(DATA + 4, NEW_SEL).unwrap();

    run_one(&mut engine, &[0xFF, 0x28]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP,
        "jmp far is not a call: RSP must be unchanged"
    );
}

#[test]
fn jmp_far_with_operand_size_prefix_masks_the_offset_to_16_bits() {
    // 66 FF 28 -> jmp far word ptr [rax] (Jmp_m1616). The SDM masks tempEIP to
    // 0000FFFFh at a 16-bit operand size, so the bytes above the two the offset
    // occupies belong to the selector and to nothing else — this frame writes
    // 0xFFFFFFFF first, so a handler that read four bytes of offset would land
    // at 0xFFFF1100 rather than at TARGET.
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u32(DATA, 0xFFFF_FFFF).unwrap();
    engine.memory.write_u16(DATA, TARGET as u16).unwrap();
    engine.memory.write_u16(DATA + 2, NEW_SEL).unwrap();

    run_one(&mut engine, &[0x66, 0xFF, 0x28]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP);
}

#[test]
fn retfw_in_64bit_mode_uses_two_byte_slots() {
    // 66 CB -> retfw in 64-bit mode. The far return's width comes from the
    // opcode, so 66h narrows it to 2-byte slots even here.
    let mut engine = engine(EngineMode::Mode64);
    let sp = STACK_TOP - 4;
    engine.memory.write_u16(sp, TARGET as u16).unwrap();
    engine.memory.write_u16(sp + 2, NEW_SEL).unwrap();
    engine.reg_write(Register::RSP, sp);

    run_one(&mut engine, &[0x66, 0xCB]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP,
        "retfw releases two 2-byte slots"
    );
}

#[test]
fn retfd_imm16_in_64bit_mode_releases_the_immediate_above_two_four_byte_slots() {
    // CA 10 00 -> retf 10h in 64-bit mode (Retfd_imm16): 4-byte slots.
    let mut engine = with_retf_frame(EngineMode::Mode64);

    run_one(&mut engine, &[0xCA, 0x10, 0x00]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP + 0x10,
        "two 4-byte slots, then the imm16 on top of both"
    );
}

#[test]
fn retfq_imm16_releases_the_immediate_above_two_eight_byte_slots() {
    // 48 CA 10 00 -> rex.w retf 10h (Retfq_imm16): 8-byte slots.
    let mut engine = engine(EngineMode::Mode64);
    let sp = STACK_TOP - 16;
    engine.memory.write_u64(sp, TARGET).unwrap();
    engine.memory.write_u64(sp + 8, NEW_SEL as u64).unwrap();
    engine.reg_write(Register::RSP, sp);

    run_one(&mut engine, &[0x48, 0xCA, 0x10, 0x00]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP + 0x10,
        "two 8-byte slots, then the imm16 on top of both"
    );
}

#[test]
fn retfw_imm16_in_64bit_mode_releases_the_immediate_above_two_two_byte_slots() {
    // 66 CA 10 00 -> retfw 10h (Retfw_imm16): 2-byte slots.
    let mut engine = engine(EngineMode::Mode64);
    let sp = STACK_TOP - 4;
    engine.memory.write_u16(sp, TARGET as u16).unwrap();
    engine.memory.write_u16(sp + 2, NEW_SEL).unwrap();
    engine.reg_write(Register::RSP, sp);

    run_one(&mut engine, &[0x66, 0xCA, 0x10, 0x00]);

    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, NEW_SEL);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP + 0x10,
        "two 2-byte slots, then the imm16 on top of both"
    );
}

// ------------------------------- a far transfer that would change the code width
//
// Everything above records the new selector and jumps. That is right only while
// the code width stays what it was: this engine's mode is fixed when it is
// built, so a far transfer into a code segment of another width would go on
// decoding the target in the old one — a silently wrong answer. On Windows the
// case is real: under WOW64 selector 0x23 is 32-bit compatibility mode and 0x33
// is 64-bit mode, and `jmp 0x33:…` ("Heaven's Gate") is how 32-bit code reaches
// 64-bit code.
//
// Which selector means which width is the OS's knowledge, not the CPU's, and
// the engine has no GDT to read it from. So the embedder tells it
// (`Engine::set_code_segment_width`), and a far transfer to a selector other
// than the current CS is refused as `FarTransferChangesCodeWidth` unless that
// model names it at the engine's own width. Switching the width is step 2 and
// is not implemented; this is the refusal that stops the wrong answer.

/// The WOW64 selectors, as rdex's WOW64 layer registers them.
const WOW64_CS32: u16 = 0x23;
const WOW64_CS64: u16 = 0x33;

/// An engine in `mode`, running on the WOW64 selector of that width, with the
/// WOW64 model registered. No other selector is named.
fn wow64(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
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
    engine.reg_write(Register::RSP, STACK_TOP);
    engine.set_code_segment_width(WOW64_CS32, EngineMode::Mode32);
    engine.set_code_segment_width(WOW64_CS64, EngineMode::Mode64);
    engine.cpu.segments.cs.selector = match mode {
        EngineMode::Mode32 => WOW64_CS32,
        EngineMode::Mode64 => WOW64_CS64,
        EngineMode::Mode16 => unreachable!("WOW64 has no 16-bit code segment"),
    };
    engine
}

/// Run one instruction and hand back what the run returned.
fn try_one(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) -> remu64::Result<()> {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1)
}

/// The refusal's fields, or a panic that says what came back instead.
struct Refusal {
    address: u64,
    instruction: String,
    from_selector: u16,
    to_selector: u16,
    target: u64,
    from_width: EngineMode,
    to_width: Option<EngineMode>,
    message: String,
}

fn refusal(result: remu64::Result<()>, what: &str) -> Refusal {
    match result {
        Err(ref err @ EmulatorError::FarTransferChangesCodeWidth(ref detail)) => Refusal {
            address: detail.address,
            instruction: detail.instruction.clone(),
            from_selector: detail.from_selector,
            to_selector: detail.to_selector,
            target: detail.target,
            from_width: detail.from_width,
            to_width: detail.to_width,
            message: err.to_string(),
        },
        other => panic!(
            "{what}: expected the named refusal FarTransferChangesCodeWidth, got {other:?} — the transfer ran on in the old mode"
        ),
    }
}

#[test]
fn a_32_bit_guest_jumping_to_the_64_bit_selector_is_refused_not_run_as_32_bit_code() {
    // EA 00 11 00 00 33 00 -> jmp far 0033h:00001100h (ptr16:32)
    let mut engine = wow64(EngineMode::Mode32);
    let r = refusal(
        try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x33, 0x00]),
        "jmp 0x33:target from 32-bit code",
    );

    assert_eq!(
        r.address, CODE,
        "the refusal names the instruction's address"
    );
    assert_eq!(r.instruction, "Jmp_ptr1632");
    assert_eq!((r.from_selector, r.to_selector), (WOW64_CS32, WOW64_CS64));
    assert_eq!(r.target, TARGET);
    assert_eq!(r.from_width, EngineMode::Mode32);
    assert_eq!(r.to_width, Some(EngineMode::Mode64));
    assert_eq!(
        engine.cpu.segments.cs.selector, WOW64_CS32,
        "a refused transfer loads no selector"
    );
    assert_eq!(engine.mode(), EngineMode::Mode32);
}

#[test]
fn a_64_bit_guest_returning_far_to_the_32_bit_selector_is_refused() {
    // 48 CB -> retfq, frame [TARGET][0x23]: the 64-bit half of Heaven's Gate
    // going back.
    let mut engine = wow64(EngineMode::Mode64);
    let sp = STACK_TOP - 16;
    engine.memory.write_u64(sp, TARGET).unwrap();
    engine.memory.write_u64(sp + 8, WOW64_CS32 as u64).unwrap();
    engine.reg_write(Register::RSP, sp);

    let r = refusal(
        try_one(&mut engine, &[0x48, 0xCB]),
        "retfq to 0x23 from 64-bit code",
    );

    assert_eq!(r.instruction, "Retfq");
    assert_eq!((r.from_selector, r.to_selector), (WOW64_CS64, WOW64_CS32));
    assert_eq!(r.target, TARGET);
    assert_eq!(r.from_width, EngineMode::Mode64);
    assert_eq!(r.to_width, Some(EngineMode::Mode32));
    assert_eq!(engine.cpu.segments.cs.selector, WOW64_CS64);
    assert_eq!(
        engine.reg_read(Register::RSP),
        sp,
        "a refused far return pops nothing"
    );
}

#[test]
fn every_far_return_width_is_refused_across_the_gate() {
    // Every RETF encoding, at both bitnesses, each popping a frame whose
    // selector is the other WOW64 width. The slot width is the opcode's
    // (2, 4 or 8 bytes), so each frame is laid out at its own width.
    let cases: &[(EngineMode, &[u8], &str, usize)] = &[
        (EngineMode::Mode64, &[0x66, 0xCB], "Retfw", 2),
        (EngineMode::Mode64, &[0xCB], "Retfd", 4),
        (EngineMode::Mode64, &[0x48, 0xCB], "Retfq", 8),
        (
            EngineMode::Mode64,
            &[0x66, 0xCA, 0x10, 0x00],
            "Retfw_imm16",
            2,
        ),
        (EngineMode::Mode64, &[0xCA, 0x10, 0x00], "Retfd_imm16", 4),
        (
            EngineMode::Mode64,
            &[0x48, 0xCA, 0x10, 0x00],
            "Retfq_imm16",
            8,
        ),
        (EngineMode::Mode32, &[0x66, 0xCB], "Retfw", 2),
        (EngineMode::Mode32, &[0xCB], "Retfd", 4),
        (
            EngineMode::Mode32,
            &[0x66, 0xCA, 0x10, 0x00],
            "Retfw_imm16",
            2,
        ),
        (EngineMode::Mode32, &[0xCA, 0x10, 0x00], "Retfd_imm16", 4),
    ];
    for &(mode, bytes, name, slot) in cases {
        let mut engine = wow64(mode);
        let (from, to) = match mode {
            EngineMode::Mode64 => (WOW64_CS64, WOW64_CS32),
            _ => (WOW64_CS32, WOW64_CS64),
        };
        let sp = STACK_TOP - 2 * slot as u64;
        let mut frame = vec![0u8; 2 * slot];
        frame[..2].copy_from_slice(&(TARGET as u16).to_le_bytes());
        frame[slot..slot + 2].copy_from_slice(&to.to_le_bytes());
        engine.memory.write(sp, &frame).unwrap();
        engine.reg_write(Register::RSP, sp);

        let r = refusal(try_one(&mut engine, bytes), &format!("{name} in {mode:?}"));
        assert_eq!(r.instruction, name, "{mode:?}");
        assert_eq!(
            (r.from_selector, r.to_selector),
            (from, to),
            "{name} {mode:?}"
        );
        assert_eq!(engine.reg_read(Register::RSP), sp, "{name} {mode:?} popped");
        assert_eq!(engine.cpu.segments.cs.selector, from, "{name} {mode:?}");
    }
}

#[test]
fn far_call_and_every_indirect_far_jump_are_refused_across_the_gate() {
    // (mode, bytes, Code name, offset width of the m16:n operand or 0 for a
    // direct ptr16:n form). Direct forms carry 0x33 / 0x1100 in the bytes.
    let cases: &[(EngineMode, &[u8], &str, usize)] = &[
        (
            EngineMode::Mode32,
            &[0x9A, 0x00, 0x11, 0x00, 0x00, 0x33, 0x00],
            "Call_ptr1632",
            0,
        ),
        (
            EngineMode::Mode32,
            &[0x66, 0x9A, 0x00, 0x11, 0x33, 0x00],
            "Call_ptr1616",
            0,
        ),
        (
            EngineMode::Mode32,
            &[0x66, 0xEA, 0x00, 0x11, 0x33, 0x00],
            "Jmp_ptr1616",
            0,
        ),
        (EngineMode::Mode32, &[0xFF, 0x28], "Jmp_m1632", 4),
        (EngineMode::Mode32, &[0xFF, 0x18], "Call_m1632", 4),
        (EngineMode::Mode32, &[0x66, 0xFF, 0x28], "Jmp_m1616", 2),
        (EngineMode::Mode32, &[0x66, 0xFF, 0x18], "Call_m1616", 2),
        (EngineMode::Mode64, &[0x48, 0xFF, 0x28], "Jmp_m1664", 8),
        (EngineMode::Mode64, &[0x48, 0xFF, 0x18], "Call_m1664", 8),
        (EngineMode::Mode64, &[0xFF, 0x28], "Jmp_m1632", 4),
        (EngineMode::Mode64, &[0xFF, 0x18], "Call_m1632", 4),
        (EngineMode::Mode64, &[0x66, 0xFF, 0x28], "Jmp_m1616", 2),
        (EngineMode::Mode64, &[0x66, 0xFF, 0x18], "Call_m1616", 2),
    ];
    for &(mode, bytes, name, width) in cases {
        let mut engine = wow64(mode);
        let (from, to) = match mode {
            EngineMode::Mode64 => (WOW64_CS64, WOW64_CS32),
            _ => (WOW64_CS32, WOW64_CS64),
        };
        if width != 0 {
            engine.reg_write(Register::RAX, DATA);
            let mut operand = vec![0u8; width + 2];
            operand[..2].copy_from_slice(&(TARGET as u16).to_le_bytes());
            operand[width..].copy_from_slice(&to.to_le_bytes());
            engine.memory.write(DATA, &operand).unwrap();
        }
        let before = engine.memory.read_u64(STACK_TOP - 8).unwrap();

        let r = refusal(try_one(&mut engine, bytes), &format!("{name} in {mode:?}"));
        assert_eq!(r.instruction, name, "{mode:?}");
        assert_eq!(
            (r.from_selector, r.to_selector),
            (from, to),
            "{name} {mode:?}"
        );
        assert_eq!(r.target, TARGET, "{name} {mode:?}");
        assert_eq!(
            engine.reg_read(Register::RSP),
            STACK_TOP,
            "{name} {mode:?}: a refused far call pushes nothing"
        );
        assert_eq!(
            engine.memory.read_u64(STACK_TOP - 8).unwrap(),
            before,
            "{name} {mode:?}: and writes nothing below the stack pointer"
        );
        assert_eq!(engine.cpu.segments.cs.selector, from, "{name} {mode:?}");
    }
}

#[test]
fn a_same_width_far_transfer_still_runs_with_the_selector_unchanged() {
    // jmp far 0023h:00001100h from CS 0x23 in 32-bit code: nothing changes but
    // EIP. And in 64-bit code a retfq to 0x33 from 0x33.
    let mut engine = wow64(EngineMode::Mode32);
    try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x23, 0x00])
        .expect("a far jump to the current CS is a same-width transfer");
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, WOW64_CS32);

    let mut engine = wow64(EngineMode::Mode64);
    let sp = STACK_TOP - 16;
    engine.memory.write_u64(sp, TARGET).unwrap();
    engine.memory.write_u64(sp + 8, WOW64_CS64 as u64).unwrap();
    engine.reg_write(Register::RSP, sp);
    try_one(&mut engine, &[0x48, 0xCB]).expect("retfq to the current CS");
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP);
}

#[test]
fn an_unchanged_selector_runs_even_when_the_model_names_nothing() {
    // The default model is empty. A far transfer to the CS the engine is
    // already on cannot change the width, so it needs no model: this is the
    // shape a same-segment far call/return pair in ordinary code has.
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP);
    // call far 0010h:00001100h, and at the target a bare retf.
    engine
        .memory
        .write(CODE, &[0x9A, 0x00, 0x11, 0x00, 0x00, 0x10, 0x00])
        .unwrap();
    engine.memory.write(TARGET, &[0xCB]).unwrap();
    engine
        .emu_start(CODE, 0, 0, 2)
        .expect("a far call and return within CS 0x10 need no model");
    assert_eq!(engine.reg_read(Register::RIP), CODE + 7);
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP);
    assert_eq!(engine.cpu.segments.cs.selector, DEFAULT_CS);
}

#[test]
fn a_different_selector_the_model_says_is_the_same_width_still_runs() {
    // 0x1B is named at 32 bits beside the WOW64 pair: jmp 0x1B:target from
    // 0x23 changes the selector and not the width, so it runs and records it.
    let mut engine = wow64(EngineMode::Mode32);
    engine.set_code_segment_width(0x1B, EngineMode::Mode32);
    try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x1B, 0x00])
        .expect("a same-width selector change runs");
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, 0x1B);

    // And 64-bit code going far to another selector named at 64 bits.
    let mut engine = wow64(EngineMode::Mode64);
    engine.set_code_segment_width(0x2B, EngineMode::Mode64);
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u64(DATA, TARGET).unwrap();
    engine.memory.write_u16(DATA + 8, 0x2B).unwrap();
    try_one(&mut engine, &[0x48, 0xFF, 0x28]).expect("jmp far m16:64 to 0x2B");
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, 0x2B);
}

#[test]
fn a_selector_the_model_does_not_name_is_refused_as_unknown_not_guessed() {
    // The default model is empty and CS is the `CpuState::new` 0x10: a far
    // jump to 0x58 cannot be shown to keep the width, so it is refused, and
    // the refusal says the width is unknown rather than inventing one.
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    let r = refusal(
        try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x58, 0x00]),
        "jmp 0x58:target with an empty model",
    );
    assert_eq!((r.from_selector, r.to_selector), (DEFAULT_CS, NEW_SEL));
    assert_eq!(r.to_width, None);
    assert_eq!(r.from_width, EngineMode::Mode32);
    assert!(
        r.message.contains("does not name"),
        "the unknown-width message says the model is silent: {}",
        r.message
    );
    assert_eq!(engine.cpu.segments.cs.selector, DEFAULT_CS);
}

#[test]
fn the_refusal_names_both_selectors_the_widths_the_instruction_and_where() {
    let mut engine = wow64(EngineMode::Mode32);
    let message = refusal(
        try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x33, 0x00]),
        "jmp 0x33:target",
    )
    .message;
    for needle in [
        "Jmp_ptr1632",
        "0x1000",
        "0x0023",
        "0x0033",
        "0x1100",
        "32-bit",
        "64-bit",
        "not implemented",
    ] {
        assert!(
            message.contains(needle),
            "{needle:?} missing from: {message}"
        );
    }
}

#[test]
fn iret_is_refused_before_it_can_load_cs() {
    // IRET/IRETD/IRETQ never reach a selector in this engine: each is a #GP
    // outside an interrupt handler. Pinned so a later IRET implementation has
    // to pass through the same code-width check as RETF.
    for (mode, bytes) in [
        (EngineMode::Mode64, &[0x48u8, 0xCF][..]),
        (EngineMode::Mode64, &[0xCF][..]),
        (EngineMode::Mode32, &[0xCF][..]),
        (EngineMode::Mode32, &[0x66, 0xCF][..]),
        (EngineMode::Mode64, &[0x66, 0xCF][..]),
    ] {
        let mut engine = wow64(mode);
        let before = engine.cpu.segments.cs.selector;
        let result = try_one(&mut engine, bytes);
        assert!(
            matches!(result, Err(EmulatorError::FaultsInUserMode(_))),
            "{bytes:02x?} in {mode:?}: {result:?}"
        );
        assert_eq!(engine.cpu.segments.cs.selector, before);
    }
}

// ---------------------------------------------- fix round 1: RPL, misuse, re-naming
//
// SDM Vol. 2, JMP/CALL (protected mode, non-conforming code segment): a far
// JMP or CALL is allowed with RPL <= CPL and then loads `CS(RPL) <- CPL`, so
// at CPL 3 `jmp 0x20:x` lands on CS 0x23. The descriptor is the selector with
// its RPL bits cleared, and that is what the code-segment model is keyed by.
// RET (far): an RPL below CPL is #GP; an RPL above CPL is a return to an
// outer privilege level, which also pops SS:ESP — not modelled here, so it is
// refused by name; an RPL equal to CPL loads the popped selector as it is.
// Mode16 is the flat 16-bit mode, not protected mode: no RPL, exact matching.

#[test]
fn a_far_jump_to_the_rpl0_alias_of_the_current_cs_runs_and_loads_cpl() {
    // EA … 20 00 -> jmp far 0020h:00001100h from CS 0x23 (CPL 3).
    let mut engine = wow64(EngineMode::Mode32);
    try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x20, 0x00])
        .expect("jmp 0x20:… from 0x23 is the same descriptor at RPL 0 <= CPL 3");
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(
        engine.cpu.segments.cs.selector, WOW64_CS32,
        "CS(RPL) <- CPL: the selector loads as 0x23, not 0x20"
    );

    // And the far CALL form pushes the old CS and lands on 0x23 too.
    let mut engine = wow64(EngineMode::Mode32);
    try_one(&mut engine, &[0x9A, 0x00, 0x11, 0x00, 0x00, 0x20, 0x00]).expect("call 0x20:…");
    assert_eq!(engine.cpu.segments.cs.selector, WOW64_CS32);
    let sp = engine.reg_read(Register::RSP);
    assert_eq!(engine.memory.read_u32(sp + 4).unwrap(), WOW64_CS32 as u32);
}

#[test]
fn an_rpl0_selector_the_embedder_names_loads_with_rpl_equal_to_cpl() {
    // The embedder names 0x18 (RPL 0) as 32-bit code. From CPL 3 a far jump
    // to it loads 0x1B: storing 0x18 would silently drop the CPL to 0.
    let mut engine = wow64(EngineMode::Mode32);
    engine.set_code_segment_width(0x18, EngineMode::Mode32);
    try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x18, 0x00]).expect("jmp 0x18:…");
    assert_eq!(engine.reg_read(Register::RIP), TARGET);
    assert_eq!(engine.cpu.segments.cs.selector, 0x1B);

    // Named with its RPL bits set, it is still the same descriptor.
    let mut engine = wow64(EngineMode::Mode64);
    engine.set_code_segment_width(0x2B, EngineMode::Mode64);
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u64(DATA, TARGET).unwrap();
    engine.memory.write_u16(DATA + 8, 0x28).unwrap();
    try_one(&mut engine, &[0x48, 0xFF, 0x28]).expect("jmp far m16:64 to 0x28");
    assert_eq!(engine.cpu.segments.cs.selector, 0x2B);
}

#[test]
fn a_far_return_to_a_more_privileged_rpl_is_the_architectural_fault() {
    // retf popping 0x20 at CPL 3: RPL 0 < CPL 3 is #GP on hardware.
    for (mode, bytes, slot) in [
        (EngineMode::Mode32, &[0xCBu8][..], 4usize),
        (EngineMode::Mode64, &[0x48, 0xCB][..], 8),
    ] {
        let mut engine = wow64(mode);
        let before = engine.cpu.segments.cs.selector;
        let inner = before & !3;
        let sp = STACK_TOP - 2 * slot as u64;
        let mut frame = vec![0u8; 2 * slot];
        frame[..2].copy_from_slice(&(TARGET as u16).to_le_bytes());
        frame[slot..slot + 2].copy_from_slice(&inner.to_le_bytes());
        engine.memory.write(sp, &frame).unwrap();
        engine.reg_write(Register::RSP, sp);

        let result = try_one(&mut engine, bytes);
        match &result {
            Err(EmulatorError::FaultsInUserMode(what)) => {
                assert!(what.contains("#GP"), "{mode:?}: {what}")
            }
            other => panic!("{mode:?}: retf to RPL 0 at CPL 3 must #GP, got {other:?}"),
        }
        assert_eq!(
            engine.reg_read(Register::RSP),
            sp,
            "{mode:?}: nothing popped"
        );
        assert_eq!(engine.cpu.segments.cs.selector, before, "{mode:?}");
    }
}

#[test]
fn a_far_return_to_an_outer_privilege_level_is_refused_by_name() {
    // CS 0x20 (CPL 0), retf popping 0x23 (RPL 3): an inter-privilege return,
    // which would also pop SS:ESP. Not modelled, so refused by name.
    for (mode, bytes, slot, inner) in [
        (EngineMode::Mode32, &[0xCBu8][..], 4usize, 0x20u16),
        (EngineMode::Mode64, &[0x48, 0xCB][..], 8, 0x30),
    ] {
        let mut engine = wow64(mode);
        engine.cpu.segments.cs.selector = inner;
        let outer = inner | 3;
        let sp = STACK_TOP - 2 * slot as u64;
        let mut frame = vec![0u8; 2 * slot];
        frame[..2].copy_from_slice(&(TARGET as u16).to_le_bytes());
        frame[slot..slot + 2].copy_from_slice(&outer.to_le_bytes());
        engine.memory.write(sp, &frame).unwrap();
        engine.reg_write(Register::RSP, sp);

        let result = try_one(&mut engine, bytes);
        match &result {
            Err(err @ EmulatorError::FarReturnToOuterPrivilege(detail)) => {
                assert_eq!(
                    (detail.from_selector, detail.to_selector),
                    (inner, outer),
                    "{mode:?}"
                );
                assert_eq!(detail.target, TARGET, "{mode:?}");
                let message = err.to_string();
                assert!(message.contains("privilege"), "{message}");
            }
            other => panic!("{mode:?}: retf to an outer level must be refused, got {other:?}"),
        }
        assert_eq!(
            engine.reg_read(Register::RSP),
            sp,
            "{mode:?}: nothing popped"
        );
        assert_eq!(engine.cpu.segments.cs.selector, inner, "{mode:?}");
    }
}

#[test]
fn mode16_matches_selectors_exactly_because_it_has_no_rpl() {
    // In the flat Mode16 0x13 is not "0x10 at RPL 3": it is another segment,
    // and the model names neither, so the transfer is refused.
    let mut engine = Engine::new(EngineMode::Mode16);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    // EA 00 11 13 00 -> jmp far 0013h:1100h
    let r = refusal(
        try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x13, 0x00]),
        "Mode16 jmp 0x13:… from 0x10",
    );
    assert_eq!((r.from_selector, r.to_selector), (DEFAULT_CS, 0x13));
    assert_eq!(r.to_width, None);
}

#[test]
fn a_mode16_refusal_names_the_segment_base_as_the_hazard() {
    // The flat Mode16 applies no segment base, so an inter-segment transfer
    // is wrong for that reason before any question of width.
    let mut engine = Engine::new(EngineMode::Mode16);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    let message = refusal(
        try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0xF0]),
        "Mode16 jmp 0xF000:…",
    )
    .message;
    assert!(message.contains("segment base"), "{message}");
    assert!(message.contains("16-bit"), "{message}");
}

#[test]
fn a_same_selector_transfer_is_refused_when_the_model_names_cs_at_another_width() {
    // Embedder misuse: a Mode64 engine left on CS 0x23, which its own model
    // names as 32-bit code. `jmp 0x23:…` keeps the selector, but running it as
    // 64-bit code would be the silently wrong answer this check exists for.
    let mut engine = wow64(EngineMode::Mode64);
    engine.cpu.segments.cs.selector = WOW64_CS32;
    engine.reg_write(Register::RAX, DATA);
    engine.memory.write_u64(DATA, TARGET).unwrap();
    engine.memory.write_u16(DATA + 8, WOW64_CS32).unwrap();
    let r = refusal(
        try_one(&mut engine, &[0x48, 0xFF, 0x28]),
        "jmp 0x23:… on a Mode64 engine sitting on CS 0x23",
    );
    assert_eq!((r.from_selector, r.to_selector), (WOW64_CS32, WOW64_CS32));
    assert_eq!(r.from_width, EngineMode::Mode64);
    assert_eq!(r.to_width, Some(EngineMode::Mode32));
}

#[test]
fn naming_a_selector_again_replaces_its_width() {
    let mut engine = wow64(EngineMode::Mode32);
    assert_eq!(engine.code_segment_width(0x33), Some(EngineMode::Mode64));
    assert_eq!(engine.code_segment_width(0x23), Some(EngineMode::Mode32));
    assert_eq!(engine.code_segment_width(0x43), None, "nothing named 0x43");

    engine.set_code_segment_width(0x33, EngineMode::Mode32);
    assert_eq!(
        engine.code_segment_width(0x33),
        Some(EngineMode::Mode32),
        "the second naming replaces the first"
    );
    try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x33, 0x00])
        .expect("0x33 is now named 32-bit, so the jump from 0x23 is same-width");
    assert_eq!(engine.cpu.segments.cs.selector, 0x33);
}

/// The words a refused far transfer says, pinned.
///
/// The variant's *fields* are pinned all over this file, and
/// `docs/VECTRE-HANDOFF.md` §1.5 tells a consumer what the refusal is and what
/// to do about it — but nothing held the sentence itself. Changing
/// `Far transfer refused:` to `Far transfer denied:` in `error.rs`'s `Display`
/// left both this file and `isa_surface` green, although that sentence is the
/// whole of what a consumer who only prints the error ever sees, and it is
/// what a bug report will quote back.
///
/// So: the prefix, and each of the three tails the `match` on `to_width` can
/// produce, in the three shapes that reach them. Phrases rather than whole
/// sentences, so that rewording the explanation is free and changing what the
/// refusal *is called* is not.
#[test]
fn the_sentence_a_refused_far_transfer_prints_is_the_one_the_handoff_describes() {
    // 1. A real width switch: the model names the target at another width.
    let mut engine = wow64(EngineMode::Mode32);
    let named = refusal(
        try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x33, 0x00]),
        "jmp 0x33:target from 32-bit code",
    );

    // 2. A selector nobody named, from a mode that has an RPL.
    let mut engine = wow64(EngineMode::Mode32);
    let unnamed = refusal(
        try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x00, 0x00, 0x43, 0x00]),
        "jmp 0x43:target, a selector the model does not name",
    );

    // 3. The Mode16 tail, which is a different refusal for a different reason:
    //    the width is not in doubt, the segment base is.
    let mut engine = Engine::new(EngineMode::Mode16);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    let mode16 = refusal(
        try_one(&mut engine, &[0xEA, 0x00, 0x11, 0x13, 0x00]),
        "Mode16 jmp 0x13:… from 0x10",
    );

    for (what, r) in [
        ("a named other width", &named),
        ("an unnamed selector", &unnamed),
        ("Mode16", &mode16),
    ] {
        assert!(
            r.message.starts_with("Far transfer refused: "),
            "{what}: the refusal introduces itself by that name, which is what a consumer printing the error sees and what a bug report quotes: {}",
            r.message
        );
        assert!(
            r.message.contains("goes from CS "),
            "{what}: and says where it was going from: {}",
            r.message
        );
    }

    assert!(
        named
            .message
            .contains("switching the code width is not implemented"),
        "the named-other-width tail says the thing that is not implemented, not merely that something was refused: {}",
        named.message
    );
    assert!(
        unnamed
            .message
            .contains("a selector the code-segment model does not name"),
        "the unnamed tail says which model is silent: {}",
        unnamed.message
    );
    assert!(
        unnamed.message.contains("Engine::set_code_segment_width"),
        "and names the call that fixes it, which is the one actionable thing in the sentence: {}",
        unnamed.message
    );
    assert!(
        mode16
            .message
            .contains("Mode16 is flat and applies no segment base"),
        "the Mode16 tail is about the base rather than the width: {}",
        mode16.message
    );
    assert!(
        mode16.message.contains("Engine::set_code_segment_width"),
        "and it too names the way out: {}",
        mode16.message
    );
}
