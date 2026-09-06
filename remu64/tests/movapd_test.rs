//! Hand tests for `MOVAPD`/`MOVUPD`/`VMOVAPD`/`VMOVUPD` — Task 7 of Stage 2.
//!
//! Before this task remu64 dispatched none of the four: `MOVAPS`/`MOVUPS`/
//! `MOVDQA`/`MOVDQU` and their VEX forms were all present, but the packed-
//! *double* moves fell through to `UnsupportedInstruction`. Each is a pure bit
//! move — MOVAPD/MOVUPD are dispatched onto the existing `execute_movaps`/
//! `execute_movups` handlers, and VMOVAPD/VMOVUPD onto `execute_vmovaps`/
//! `execute_vmovups` — because the packed-single and packed-double move
//! mnemonics differ only in a domain tag real hardware uses to avoid an SSE
//! bypass-forwarding penalty when crossing float/int execution domains; this
//! engine does not model execution timing, so the aliasing is exact rather
//! than an approximation. See the dispatch site in `src/engine.rs` for the
//! full comment.
//!
//! This file proves the bit-move behaviour directly. The differential oracle
//! (`tests/differential/floats.rs` and `avx.rs`) separately validates the four
//! mnemonics against the host CPU, per the project convention that an
//! instruction is done when the oracle covers it. `legacy_sse_wide.rs` names
//! none of them; what it covers is the *shared* write path — that a legacy
//! 128-bit move leaves YMM's upper half alone — through its pre-existing
//! `MOVAPS` case, which is the handler MOVAPD is dispatched onto.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    e.memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    e
}

/// Assemble `build`'s instruction(s) to raw bytes positioned at CODE.
fn asm(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    a.assemble(CODE).unwrap()
}

fn run(e: &mut Engine<remu64::OwnedMemory>, code: &[u8]) {
    e.memory.write(CODE, code).unwrap();
    e.reg_write(Register::RIP, CODE);
    e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
}

// A recognisable, asymmetric 128-bit pattern so a byte-swap or lane-swap bug
// would not accidentally read back correct.
const PATTERN_128: u128 = 0x0123_4567_89AB_CDEF_1122_3344_5566_7788u128;
const PATTERN_128_B: u128 = 0xFEDC_BA98_7654_3210_8877_6655_4433_2211u128;

// ===========================================================================
// MOVAPD — legacy SSE, dispatched onto execute_movaps
// ===========================================================================

#[test]
fn movapd_reg_to_reg() {
    let mut e = engine();
    e.xmm_write(Register::XMM1, PATTERN_128);
    // A legacy-SSE write must preserve bits 255:128 of the destination YMM
    // (try_write_xmm_legacy), unlike a VEX.128 write — poison it to prove that.
    e.ymm_write(Register::YMM0, [0u128, PATTERN_128_B]);

    let code = asm(|a| a.movapd(xmm0, xmm1));
    run(&mut e, &code);

    assert_eq!(e.xmm_read(Register::XMM0), PATTERN_128);
    assert_eq!(
        e.ymm_read(Register::YMM0)[1],
        PATTERN_128_B,
        "legacy MOVAPD must not touch the upper 128 bits of YMM0"
    );
}

#[test]
fn movapd_load_from_memory() {
    let mut e = engine();
    e.memory.write(DATA, &PATTERN_128.to_le_bytes()).unwrap();
    e.reg_write(Register::RAX, DATA);

    let code = asm(|a| a.movapd(xmm0, xmmword_ptr(rax)));
    run(&mut e, &code);

    assert_eq!(e.xmm_read(Register::XMM0), PATTERN_128);
}

#[test]
fn movapd_store_to_memory() {
    let mut e = engine();
    e.xmm_write(Register::XMM0, PATTERN_128);
    e.reg_write(Register::RAX, DATA);

    let code = asm(|a| a.movapd(xmmword_ptr(rax), xmm0));
    run(&mut e, &code);

    let mut got = [0u8; 16];
    e.memory.read(DATA, &mut got).unwrap();
    assert_eq!(u128::from_le_bytes(got), PATTERN_128);
}

// ===========================================================================
// MOVUPD — legacy SSE, dispatched onto execute_movups
// ===========================================================================

#[test]
fn movupd_reg_to_reg() {
    let mut e = engine();
    e.xmm_write(Register::XMM1, PATTERN_128_B);

    let code = asm(|a| a.movupd(xmm0, xmm1));
    run(&mut e, &code);

    assert_eq!(e.xmm_read(Register::XMM0), PATTERN_128_B);
}

#[test]
fn movupd_load_from_memory() {
    let mut e = engine();
    // Deliberately unaligned offset — MOVUPD has no alignment requirement, and
    // it must keep not having one now that `execute_movaps` does: the check in
    // `sse_move_128` is a parameter, and this is one of the rows that says
    // MOVUPD was passed `false`. The rest of that argument — and the aligned
    // forms' `#GP` — is `tests/user_mode_fault_test.rs`'s
    // `the_aligned_packed_moves_require_their_operand_to_be_aligned`, with the
    // oracle's half in `tests/differential/faults.rs`.
    let addr = DATA + 1;
    e.memory.write(addr, &PATTERN_128.to_le_bytes()).unwrap();
    e.reg_write(Register::RAX, addr);

    let code = asm(|a| a.movupd(xmm0, xmmword_ptr(rax)));
    run(&mut e, &code);

    assert_eq!(e.xmm_read(Register::XMM0), PATTERN_128);
}

#[test]
fn movupd_store_to_memory() {
    let mut e = engine();
    e.xmm_write(Register::XMM0, PATTERN_128_B);
    let addr = DATA + 1;
    e.reg_write(Register::RAX, addr);

    let code = asm(|a| a.movupd(xmmword_ptr(rax), xmm0));
    run(&mut e, &code);

    let mut got = [0u8; 16];
    e.memory.read(addr, &mut got).unwrap();
    assert_eq!(u128::from_le_bytes(got), PATTERN_128_B);
}

// ===========================================================================
// VMOVAPD — VEX, dispatched onto execute_vmovaps
// ===========================================================================

#[test]
fn vmovapd_xmm_reg_to_reg_zeroes_upper() {
    let mut e = engine();
    e.xmm_write(Register::XMM1, PATTERN_128);
    // Poison YMM0's upper half and YMM1's upper half: VEX.128 must zero the
    // destination's upper 128 bits regardless of what the source held there.
    e.ymm_write(Register::YMM0, [0u128, PATTERN_128_B]);
    e.ymm_write(Register::YMM1, [PATTERN_128, PATTERN_128_B]);

    let code = asm(|a| a.vmovapd(xmm0, xmm1));
    run(&mut e, &code);

    let dst = e.ymm_read(Register::YMM0);
    assert_eq!(dst[0], PATTERN_128, "low 128 bits must move");
    assert_eq!(
        dst[1], 0,
        "VEX.128 VMOVAPD must zero the upper 128 bits of the destination YMM"
    );
}

#[test]
fn vmovapd_ymm_reg_to_reg_moves_all_256() {
    let mut e = engine();
    e.ymm_write(Register::YMM1, [PATTERN_128, PATTERN_128_B]);

    let code = asm(|a| a.vmovapd(ymm0, ymm1));
    run(&mut e, &code);

    assert_eq!(e.ymm_read(Register::YMM0), [PATTERN_128, PATTERN_128_B]);
}

#[test]
fn vmovapd_xmm_load_from_memory_zeroes_upper() {
    let mut e = engine();
    e.memory.write(DATA, &PATTERN_128.to_le_bytes()).unwrap();
    e.reg_write(Register::RAX, DATA);
    e.ymm_write(Register::YMM0, [0u128, PATTERN_128_B]); // poison upper half

    let code = asm(|a| a.vmovapd(xmm0, xmmword_ptr(rax)));
    run(&mut e, &code);

    let dst = e.ymm_read(Register::YMM0);
    assert_eq!(dst[0], PATTERN_128);
    assert_eq!(dst[1], 0, "a VEX.128 load must zero the upper 128 bits too");
}

#[test]
fn vmovapd_ymm_load_from_memory() {
    let mut e = engine();
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&PATTERN_128.to_le_bytes());
    bytes[16..].copy_from_slice(&PATTERN_128_B.to_le_bytes());
    e.memory.write(DATA, &bytes).unwrap();
    e.reg_write(Register::RAX, DATA);

    let code = asm(|a| a.vmovapd(ymm0, ymmword_ptr(rax)));
    run(&mut e, &code);

    assert_eq!(e.ymm_read(Register::YMM0), [PATTERN_128, PATTERN_128_B]);
}

#[test]
fn vmovapd_xmm_store_to_memory() {
    let mut e = engine();
    e.xmm_write(Register::XMM0, PATTERN_128);
    e.reg_write(Register::RAX, DATA);

    let code = asm(|a| a.vmovapd(xmmword_ptr(rax), xmm0));
    run(&mut e, &code);

    let mut got = [0u8; 16];
    e.memory.read(DATA, &mut got).unwrap();
    assert_eq!(u128::from_le_bytes(got), PATTERN_128);
}

#[test]
fn vmovapd_ymm_store_to_memory() {
    let mut e = engine();
    e.ymm_write(Register::YMM0, [PATTERN_128, PATTERN_128_B]);
    e.reg_write(Register::RAX, DATA);

    let code = asm(|a| a.vmovapd(ymmword_ptr(rax), ymm0));
    run(&mut e, &code);

    let mut got = [0u8; 32];
    e.memory.read(DATA, &mut got).unwrap();
    assert_eq!(
        u128::from_le_bytes(got[..16].try_into().unwrap()),
        PATTERN_128
    );
    assert_eq!(
        u128::from_le_bytes(got[16..].try_into().unwrap()),
        PATTERN_128_B
    );
}

// ===========================================================================
// VMOVUPD — VEX, dispatched onto execute_vmovups
// ===========================================================================

#[test]
fn vmovupd_xmm_reg_to_reg_zeroes_upper() {
    let mut e = engine();
    e.xmm_write(Register::XMM1, PATTERN_128_B);
    e.ymm_write(Register::YMM0, [0u128, PATTERN_128]); // poison upper half

    let code = asm(|a| a.vmovupd(xmm0, xmm1));
    run(&mut e, &code);

    let dst = e.ymm_read(Register::YMM0);
    assert_eq!(dst[0], PATTERN_128_B);
    assert_eq!(
        dst[1], 0,
        "VEX.128 VMOVUPD must zero the upper 128 bits of the destination YMM"
    );
}

#[test]
fn vmovupd_ymm_reg_to_reg_moves_all_256() {
    let mut e = engine();
    e.ymm_write(Register::YMM1, [PATTERN_128_B, PATTERN_128]);

    let code = asm(|a| a.vmovupd(ymm0, ymm1));
    run(&mut e, &code);

    assert_eq!(e.ymm_read(Register::YMM0), [PATTERN_128_B, PATTERN_128]);
}

#[test]
fn vmovupd_xmm_load_from_memory_unaligned() {
    let mut e = engine();
    // No alignment requirement at all for MOVUPD/VMOVUPD; use an odd offset.
    let addr = DATA + 3;
    e.memory.write(addr, &PATTERN_128.to_le_bytes()).unwrap();
    e.reg_write(Register::RAX, addr);

    let code = asm(|a| a.vmovupd(xmm0, xmmword_ptr(rax)));
    run(&mut e, &code);

    let dst = e.ymm_read(Register::YMM0);
    assert_eq!(dst[0], PATTERN_128);
    assert_eq!(dst[1], 0, "VEX.128 load must zero the upper 128 bits");
}

#[test]
fn vmovupd_ymm_load_from_memory_unaligned() {
    let mut e = engine();
    let addr = DATA + 3;
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&PATTERN_128_B.to_le_bytes());
    bytes[16..].copy_from_slice(&PATTERN_128.to_le_bytes());
    e.memory.write(addr, &bytes).unwrap();
    e.reg_write(Register::RAX, addr);

    let code = asm(|a| a.vmovupd(ymm0, ymmword_ptr(rax)));
    run(&mut e, &code);

    assert_eq!(e.ymm_read(Register::YMM0), [PATTERN_128_B, PATTERN_128]);
}

#[test]
fn vmovupd_xmm_store_to_memory() {
    let mut e = engine();
    e.xmm_write(Register::XMM0, PATTERN_128_B);
    let addr = DATA + 5;
    e.reg_write(Register::RAX, addr);

    let code = asm(|a| a.vmovupd(xmmword_ptr(rax), xmm0));
    run(&mut e, &code);

    let mut got = [0u8; 16];
    e.memory.read(addr, &mut got).unwrap();
    assert_eq!(u128::from_le_bytes(got), PATTERN_128_B);
}

#[test]
fn vmovupd_ymm_store_to_memory() {
    let mut e = engine();
    e.ymm_write(Register::YMM0, [PATTERN_128, PATTERN_128_B]);
    let addr = DATA + 5;
    e.reg_write(Register::RAX, addr);

    let code = asm(|a| a.vmovupd(ymmword_ptr(rax), ymm0));
    run(&mut e, &code);

    let mut got = [0u8; 32];
    e.memory.read(addr, &mut got).unwrap();
    assert_eq!(
        u128::from_le_bytes(got[..16].try_into().unwrap()),
        PATTERN_128
    );
    assert_eq!(
        u128::from_le_bytes(got[16..].try_into().unwrap()),
        PATTERN_128_B
    );
}
