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
