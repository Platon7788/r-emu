//! Regression tests for `pshufb` (SSSE3), the packed byte shuffle.
//!
//! Reference semantics (Intel SDM Vol. 2, PSHUFB): for each destination byte
//! `i` in 0..15, let `b` be byte `i` of the source (the shuffle control). If
//! `b`'s top bit (0x80) is set the destination byte is cleared to zero;
//! otherwise it is replaced by byte `b & 0x0F` of the destination's *original*
//! contents. The source supplies indices, not data, and only the low four bits
//! of each control byte select — bits 4..6 are ignored, only bit 7 matters.
//!
//! These hand-written cases sit alongside the differential oracle in
//! `tests/differential/packed.rs`, which fuzzes `pshufb xmm0, xmm1` against the
//! host CPU; here the point is a handful of pinned, SDM-derived vectors that
//! name the index-selection, the high-bit zeroing, the "bits 4..6 ignored"
//! detail, and a memory-operand control.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE, 0x1000, Permission::READ | Permission::EXEC)
        .unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) {
    engine.memory.write_code(CODE, code).unwrap();
    engine
        .emu_start(CODE, CODE + code.len() as u64, 0, 0)
        .unwrap();
}

// The destination used throughout: byte `i` holds the value `i`, so a result
// byte is its own selecting index and a wrong pick is immediately legible.
const DST_IDENTITY: u128 = 0x0F0E0D0C0B0A09080706050403020100;

#[test]
fn pshufb_selects_zeroes_and_ignores_the_middle_control_bits() {
    let mut engine = engine();

    // PSHUFB XMM0, XMM1  ->  66 0F 38 00 C1
    let code = [0x66, 0x0F, 0x38, 0x00, 0xC1];

    // Control byte per destination position (byte 0 is the least significant):
    //   i0  0x00 -> dst[0]  = 0x00
    //   i1  0x0F -> dst[15] = 0x0F
    //   i2  0x80 -> zero (top bit set)
    //   i3  0x07 -> dst[7]  = 0x07
    //   i4  0x1F -> dst[15] = 0x0F  (top bit clear; bits 4..6 ignored)
    //   i5  0x10 -> dst[0]  = 0x00  (top bit clear; bits 4..6 ignored)
    //   i6  0xFF -> zero
    //   i7  0x08 -> dst[8]  = 0x08
    //   i8  0x01 -> dst[1]  = 0x01
    //   i9  0x02 -> dst[2]  = 0x02
    //   i10 0x83 -> zero (top bit set, even with a nonzero low nibble)
    //   i11 0x0E -> dst[14] = 0x0E
    //   i12 0x00 -> dst[0]  = 0x00
    //   i13 0x88 -> zero
    //   i14 0x05 -> dst[5]  = 0x05
    //   i15 0x0A -> dst[10] = 0x0A
    let control = 0x0A0588000E83020108FF101F07800F00u128;

    engine.xmm_write(Register::XMM0, DST_IDENTITY);
    engine.xmm_write(Register::XMM1, control);
    run(&mut engine, &code);

    // Result bytes, low to high:
    //   00 0F 00 07 0F 00 00 08 01 02 00 0E 00 00 05 0A
    let expected = 0x0A0500000E0002010800000F07000F00u128;
    assert_eq!(engine.xmm_read(Register::XMM0), expected);
}

#[test]
fn pshufb_high_bit_control_zeroes_every_lane() {
    let mut engine = engine();

    // PSHUFB XMM0, XMM1  ->  66 0F 38 00 C1
    let code = [0x66, 0x0F, 0x38, 0x00, 0xC1];

    // Every control byte has its top bit set, so the whole destination is
    // cleared regardless of what it held.
    engine.xmm_write(Register::XMM0, 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00);
    engine.xmm_write(Register::XMM1, u128::MAX);
    run(&mut engine, &code);

    assert_eq!(engine.xmm_read(Register::XMM0), 0);
}

#[test]
fn pshufb_reads_its_control_from_memory() {
    let mut engine = engine();

    // PSHUFB XMM0, [RAX]  ->  66 0F 38 00 00
    let code = [0x66, 0x0F, 0x38, 0x00, 0x00];

    // Control byte `i` selects source index `15 - i`, reversing the register.
    // With the identity destination the result is the byte-reversed vector.
    let control = 0x000102030405060708090A0B0C0D0E0Fu128;
    engine.memory.write(DATA, &control.to_le_bytes()).unwrap();

    engine.xmm_write(Register::XMM0, DST_IDENTITY);
    engine.reg_write(Register::RAX, DATA);
    run(&mut engine, &code);

    assert_eq!(
        engine.xmm_read(Register::XMM0),
        0x000102030405060708090A0B0C0D0E0F
    );
}
