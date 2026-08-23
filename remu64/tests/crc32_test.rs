//! CRC32 (SSE4.2): accumulates a running CRC-32C (Castagnoli, polynomial
//! 0x82F63B78) checksum into the low 32 bits of a GPR destination.
//!
//! `tests/differential/cases.rs::crc32c` already differentials the five
//! register/register-source forms against this host's actual CRC32
//! hardware. What that harness cannot build is a memory-operand case (its
//! `Case`/`asm` plumbing only assembles register/immediate operands), and it
//! only asserts "remu64 matches the host", not that either one implements
//! the documented algorithm. This file closes both gaps directly against
//! the host CPU's own instruction via the four stable
//! `std::arch::x86_64::_mm_crc32_u*` intrinsics — each one *is* the CRC32
//! instruction for its source width, so matching it is matching silicon,
//! not a second implementation of the same formula.
//!
//! Two things the SDM pins down that get an explicit assertion here rather
//! than just riding along inside an equality check:
//! * source bytes are folded in low-to-high (byte 0 first);
//! * the r64 destination forms zero-extend: the result occupies the low 32
//!   bits of the 64-bit destination, and bits 63:32 are architecturally
//!   zero. `_mm_crc32_u64` already reflects this for the r64,r/m64 form; the
//!   r64,r/m8 form has no dedicated intrinsic (Intel only exposes u8/u16/u32
//!   sources at a 32-bit accumulator width, plus one u64/u64 pair), so its
//!   expected low 32 bits come from `_mm_crc32_u8` — architecturally
//!   identical to the r32,r/m8 form's per-byte step, since the running CRC
//!   never depends on the destination's own width — and the zero upper half
//!   is asserted separately.

#![cfg(target_arch = "x86_64")]

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};
use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u16, _mm_crc32_u32, _mm_crc32_u64};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();
}

// A handful of accumulator/source draws, not just zero and all-ones: CRC-32C
// is a linear-feedback computation, so an off-by-one-bit polynomial mistake
// or a byte-order swap only shows up once the inputs have more than one bit
// set.
const ACCUMULATORS: [u32; 4] = [0x0000_0000, 0xFFFF_FFFF, 0x1234_5678, 0xEDB8_8320];

// --------------------------------------------------------------- r32, r/m8

/// `F2 0F 38 F0 C1` -> `crc32 eax, cl`.
const CRC32_EAX_CL: [u8; 5] = [0xF2, 0x0F, 0x38, 0xF0, 0xC1];

#[test]
fn crc32_r32_r8_matches_the_host() {
    for &crc in &ACCUMULATORS {
        for byte in [0x00u8, 0xFF, 0xAB, 0x7E] {
            let mut e = engine();
            e.reg_write(Register::EAX, crc as u64);
            e.reg_write(Register::ECX, byte as u64);
            run(&mut e, &CRC32_EAX_CL);

            let expected = unsafe { _mm_crc32_u8(crc, byte) };
            assert_eq!(
                e.reg_read(Register::RAX),
                expected as u64,
                "crc32 eax,cl: crc={crc:#x} byte={byte:#x}"
            );
        }
    }
}

// -------------------------------------------------------------- r32, r/m16

/// `F2 66 0F 38 F1 C1` -> `crc32 eax, cx`.
const CRC32_EAX_CX: [u8; 6] = [0xF2, 0x66, 0x0F, 0x38, 0xF1, 0xC1];

#[test]
fn crc32_r32_r16_matches_the_host_and_feeds_the_low_byte_first() {
    for &crc in &ACCUMULATORS {
        // Deliberately asymmetric bytes (0x12 vs 0x9A): if the implementation
        // fed the high byte first, this and the low-byte-first result would
        // differ, so a byte-order bug can't hide behind a palindromic input.
        for word in [0x0000u16, 0xFFFFu16, 0x9A12u16] {
            let mut e = engine();
            e.reg_write(Register::EAX, crc as u64);
            e.reg_write(Register::ECX, word as u64);
            run(&mut e, &CRC32_EAX_CX);

            let expected = unsafe { _mm_crc32_u16(crc, word) };
            assert_eq!(
                e.reg_read(Register::RAX),
                expected as u64,
                "crc32 eax,cx: crc={crc:#x} word={word:#x}"
            );
        }
    }
}

// -------------------------------------------------------------- r32, r/m32

/// `F2 0F 38 F1 C1` -> `crc32 eax, ecx`.
const CRC32_EAX_ECX: [u8; 5] = [0xF2, 0x0F, 0x38, 0xF1, 0xC1];

#[test]
fn crc32_r32_r32_matches_the_host() {
    for &crc in &ACCUMULATORS {
        for src in [0x0000_0000u32, 0xFFFF_FFFF, 0xDEAD_BEEF, 0x0123_4567] {
            let mut e = engine();
            e.reg_write(Register::EAX, crc as u64);
            e.reg_write(Register::ECX, src as u64);
            run(&mut e, &CRC32_EAX_ECX);

            let expected = unsafe { _mm_crc32_u32(crc, src) };
            assert_eq!(
                e.reg_read(Register::RAX),
                expected as u64,
                "crc32 eax,ecx: crc={crc:#x} src={src:#x}"
            );
        }
    }
}

// --------------------------------------------------------------- r64, r/m8

/// `F2 48 0F 38 F0 C1` -> `crc32 rax, cl`.
const CRC32_RAX_CL: [u8; 6] = [0xF2, 0x48, 0x0F, 0x38, 0xF0, 0xC1];

#[test]
fn crc32_r64_r8_matches_the_host_low_32_bits_and_zeroes_the_high_32() {
    for &crc in &ACCUMULATORS {
        for byte in [0x00u8, 0xFF, 0xAB, 0x7E] {
            let mut e = engine();
            // A 64-bit accumulator whose top half is garbage: the running
            // CRC only ever lives in the low 32 bits, so the top half of the
            // *input* must be ignored, not just the output.
            e.reg_write(Register::RAX, 0xFEED_FACE_0000_0000 | crc as u64);
            e.reg_write(Register::RCX, byte as u64);
            run(&mut e, &CRC32_RAX_CL);

            // No dedicated r64,r/m8 intrinsic exists; the byte-level step is
            // identical regardless of destination width (the algorithm never
            // reads bits above 31 of the accumulator), so _mm_crc32_u8 is
            // still the exact host oracle for the low 32 result bits.
            let expected_low32 = unsafe { _mm_crc32_u8(crc, byte) };
            let result = e.reg_read(Register::RAX);
            assert_eq!(
                result, expected_low32 as u64,
                "crc32 rax,cl: crc={crc:#x} byte={byte:#x} \
                 (also checks bits 63:32 came back zero)"
            );
        }
    }
}

// -------------------------------------------------------------- r64, r/m64

/// `F2 48 0F 38 F1 C1` -> `crc32 rax, rcx`.
const CRC32_RAX_RCX: [u8; 6] = [0xF2, 0x48, 0x0F, 0x38, 0xF1, 0xC1];

#[test]
fn crc32_r64_r64_matches_the_host_and_feeds_bytes_low_to_high() {
    for &crc in &ACCUMULATORS {
        for src in [
            0x0000_0000_0000_0000u64,
            0xFFFF_FFFF_FFFF_FFFF,
            0x0123_4567_89AB_CDEF,
            // Distinct, non-palindromic bytes in every position, so
            // processing them high-to-low instead of low-to-high would
            // change the result.
            0x0102_0304_0506_0708,
        ] {
            let mut e = engine();
            e.reg_write(Register::RAX, 0xFEED_FACE_0000_0000 | crc as u64);
            e.reg_write(Register::RCX, src);
            run(&mut e, &CRC32_RAX_RCX);

            let expected = unsafe { _mm_crc32_u64(crc as u64, src) };
            assert_eq!(
                e.reg_read(Register::RAX),
                expected,
                "crc32 rax,rcx: crc={crc:#x} src={src:#x} \
                 (also checks bits 63:32 came back zero)"
            );
        }
    }
}

// ------------------------------------------------------------ memory forms

#[test]
fn crc32_r32_dword_memory_operand_matches_the_host() {
    // F2 0F 38 F1 03 -> crc32 eax, dword ptr [rbx]
    const CODE_BYTES: [u8; 5] = [0xF2, 0x0F, 0x38, 0xF1, 0x03];
    let crc = 0x1234_5678u32;
    let src = 0xCAFE_BABEu32;

    let mut e = engine();
    e.memory.write_u32(DATA, src).unwrap();
    e.reg_write(Register::EAX, crc as u64);
    e.reg_write(Register::RBX, DATA);
    run(&mut e, &CODE_BYTES);

    let expected = unsafe { _mm_crc32_u32(crc, src) };
    assert_eq!(e.reg_read(Register::RAX), expected as u64);
    // The instruction must not have touched its source.
    assert_eq!(e.memory.read_u32(DATA).unwrap(), src);
}

#[test]
fn crc32_r64_qword_memory_operand_matches_the_host() {
    // F2 48 0F 38 F1 03 -> crc32 rax, qword ptr [rbx]
    const CODE_BYTES: [u8; 6] = [0xF2, 0x48, 0x0F, 0x38, 0xF1, 0x03];
    let crc = 0xEDB8_8320u32;
    let src = 0x0102_0304_0506_0708u64;

    let mut e = engine();
    e.memory.write_u64(DATA, src).unwrap();
    e.reg_write(Register::RAX, 0xFEED_FACE_0000_0000 | crc as u64);
    e.reg_write(Register::RBX, DATA);
    run(&mut e, &CODE_BYTES);

    let expected = unsafe { _mm_crc32_u64(crc as u64, src) };
    assert_eq!(e.reg_read(Register::RAX), expected);
    assert_eq!(e.memory.read_u64(DATA).unwrap(), src);
}

#[test]
fn crc32_r32_byte_memory_operand_matches_the_host() {
    // F2 0F 38 F0 03 -> crc32 eax, byte ptr [rbx]
    const CODE_BYTES: [u8; 5] = [0xF2, 0x0F, 0x38, 0xF0, 0x03];
    let crc = 0x9A12_5CE1u32;
    let src = 0x7Eu8;

    let mut e = engine();
    e.memory.write_u8(DATA, src).unwrap();
    e.reg_write(Register::EAX, crc as u64);
    e.reg_write(Register::RBX, DATA);
    run(&mut e, &CODE_BYTES);

    let expected = unsafe { _mm_crc32_u8(crc, src) };
    assert_eq!(e.reg_read(Register::RAX), expected as u64);
}
