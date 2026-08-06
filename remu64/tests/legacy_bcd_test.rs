//! Regression tests for the 32-bit-only legacy opcodes: `arpl`, the
//! undocumented `salc`, and the BCD adjust family `aaa`/`aas`/`daa`/`das`/
//! `aam`/`aad`.
//!
//! These matter for VMProtect-style code less as arithmetic than as
//! obfuscation filler and anti-disassembly bait, and `arpl` (opcode 63h, which
//! is MOVSXD only in 64-bit mode) turned up in a real guard.dll trace.
//!
//! Every expected value below is computed from the Intel SDM Vol. 2 pseudocode
//! for the instruction, not from observed output. The two places that
//! pseudocode is easy to get wrong, and which have dedicated tests here:
//!
//! * AAA adjusts with `AX <- AX + 106H`, not `AL <- AL + 6; AH <- AH + 1`.
//!   The difference shows only when `AL + 6` itself carries out of the byte,
//!   which then bumps AH twice.
//! * DAS's second conditional has *no* ELSE branch, unlike DAA's. So a CF
//!   raised by the low-nibble adjust survives when the high-nibble adjust does
//!   not run; mirroring DAA there would wrongly clear it.
//!
//! Flags Intel documents as *undefined* for a given instruction are
//! deliberately not asserted, and the implementation leaves them untouched
//! rather than inventing values.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0x7800).unwrap();
    engine
}

/// Run `code` for `count` instructions with EAX preloaded.
fn with_eax(eax: u64, code: &[u8], count: usize) -> Engine<remu64::OwnedMemory> {
    let mut engine = engine();
    engine.reg_write(Register::RAX, eax).unwrap();
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, count).unwrap();
    engine
}

// ------------------------------------------------------------------- arpl

#[test]
fn arpl_raises_the_destination_rpl_and_sets_zf() {
    // 63 C8 -> arpl ax, cx. DEST RPL 0 < SRC RPL 3, so DEST[RPL] <- 3, ZF <- 1.
    let mut engine = engine();
    engine.reg_write(Register::RAX, 0x1234_0008).unwrap();
    engine.reg_write(Register::RCX, 0x0000_0003).unwrap();
    engine.memory.write(CODE, &[0x63, 0xC8]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(
        engine.reg_read(Register::RAX).unwrap(),
        0x1234_000B,
        "only the two RPL bits change; the rest of EAX is untouched"
    );
    assert!(engine.flags_read().contains(Flags::ZF));
}

#[test]
fn arpl_leaves_the_destination_alone_and_clears_zf_when_rpl_is_already_high() {
    // DEST RPL 3 >= SRC RPL 1 -> no write, ZF <- 0.
    let mut engine = engine();
    engine.reg_write(Register::RAX, 0x1234_0003).unwrap();
    engine.reg_write(Register::RCX, 0x0000_0001).unwrap();
    engine.memory.write(CODE, &[0x63, 0xC8]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(engine.reg_read(Register::RAX).unwrap(), 0x1234_0003);
    assert!(!engine.flags_read().contains(Flags::ZF));
}

#[test]
fn arpl_does_not_disturb_carry() {
    // F9 stc; 63 C8 arpl ax, cx -> ARPL writes ZF only.
    let mut engine = engine();
    engine.reg_write(Register::RAX, 0x0008).unwrap();
    engine.reg_write(Register::RCX, 0x0003).unwrap();
    engine.memory.write(CODE, &[0xF9, 0x63, 0xC8]).unwrap();
    engine.emu_start(CODE, 0, 0, 2).unwrap();

    assert!(engine.flags_read().contains(Flags::CF));
}

// ------------------------------------------------------------------- salc

#[test]
fn salc_fills_al_with_ones_when_carry_is_set() {
    // F9 stc; D6 salc -> AL <- FFh
    let engine = with_eax(0x1234_5678, &[0xF9, 0xD6], 2);
    assert_eq!(engine.reg_read(Register::RAX).unwrap(), 0x1234_56FF);
}

#[test]
fn salc_clears_al_when_carry_is_clear() {
    // F8 clc; D6 salc -> AL <- 00h
    let engine = with_eax(0x1234_5678, &[0xF8, 0xD6], 2);
    assert_eq!(engine.reg_read(Register::RAX).unwrap(), 0x1234_5600);
}

#[test]
fn salc_writes_no_flags() {
    let engine = with_eax(0x0000_0000, &[0xF9, 0xD6], 2);
    assert!(
        engine.flags_read().contains(Flags::CF),
        "salc must leave CF, the flag it reads, untouched"
    );
    assert!(
        !engine.flags_read().contains(Flags::ZF),
        "salc must not set ZF from the AL it wrote"
    );
}

// -------------------------------------------------------------------- aaa

#[test]
fn aaa_adjusts_when_the_low_nibble_exceeds_nine() {
    // 37 -> aaa with AX = 000Fh: 0Fh + 106h = 115h, then AL &= 0Fh.
    let engine = with_eax(0x0000_000F, &[0x37], 1);
    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x0105);
    assert!(engine.flags_read().contains(Flags::CF));
    assert!(engine.flags_read().contains(Flags::AF));
}

#[test]
fn aaa_carry_out_of_al_bumps_ah_twice() {
    // AX = 00FFh: 0FFh + 106h = 205h -> AL = 05h, AH = 02h. Implementing the
    // adjust as `AL += 6; AH += 1` instead would leave AH = 01h.
    let engine = with_eax(0x0000_00FF, &[0x37], 1);
    assert_eq!(
        engine.reg_read(Register::AX).unwrap(),
        0x0205,
        "AH must absorb both the +1 and the carry out of AL + 6"
    );
}

#[test]
fn aaa_does_not_adjust_a_valid_bcd_digit() {
    let engine = with_eax(0x0000_0005, &[0x37], 1);
    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x0005);
    assert!(!engine.flags_read().contains(Flags::CF));
    assert!(!engine.flags_read().contains(Flags::AF));
}

#[test]
fn aaa_adjusts_on_af_even_with_a_valid_low_nibble() {
    // AF = 1 forces the adjust: AX = 0002h + 106h = 0108h.
    let mut engine = engine();
    engine.reg_write(Register::RAX, 0x0000_0002).unwrap();
    engine.cpu.rflags.insert(Flags::AF);
    engine.memory.write(CODE, &[0x37]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x0108);
}

#[test]
fn aaa_preserves_the_upper_half_of_eax() {
    let engine = with_eax(0xDEAD_000F, &[0x37], 1);
    assert_eq!(engine.reg_read(Register::RAX).unwrap(), 0xDEAD_0105);
}

// -------------------------------------------------------------------- aas

#[test]
fn aas_adjusts_and_borrows_into_ah() {
    // 3F -> aas with AX = 0200h and AF = 1: AX - 6 = 01FAh, then AH -= 1,
    // giving 00FAh; AL &= 0Fh -> 0Ah.
    let mut engine = engine();
    engine.reg_write(Register::RAX, 0x0000_0200).unwrap();
    engine.cpu.rflags.insert(Flags::AF);
    engine.memory.write(CODE, &[0x3F]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x000A);
    assert!(engine.flags_read().contains(Flags::CF));
    assert!(engine.flags_read().contains(Flags::AF));
}

#[test]
fn aas_does_not_adjust_a_valid_bcd_digit() {
    let engine = with_eax(0x0000_0305, &[0x3F], 1);
    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x0305);
    assert!(!engine.flags_read().contains(Flags::CF));
    assert!(!engine.flags_read().contains(Flags::AF));
}

// -------------------------------------------------------------------- daa

#[test]
fn daa_adjusts_the_low_nibble_only() {
    // 27 -> daa with AL = 2Fh, CF = AF = 0: 2Fh + 6 = 35h, no carry out, and
    // old AL (2Fh) is not above 99h, so CF ends clear.
    let engine = with_eax(0x0000_002F, &[0xF8, 0x27], 2);
    assert_eq!(engine.reg_read(Register::AL).unwrap(), 0x35);
    assert!(!engine.flags_read().contains(Flags::CF));
    assert!(engine.flags_read().contains(Flags::AF));
    assert!(
        engine.flags_read().contains(Flags::PF),
        "35h has four set bits, so PF is set from the result"
    );
}

#[test]
fn daa_adjusts_both_nibbles_and_wraps_to_zero() {
    // AL = 9Ah: +6 -> A0h (AF = 1), then old AL > 99h -> +60h -> 100h, so
    // AL = 00h with CF = 1.
    let engine = with_eax(0x0000_009A, &[0xF8, 0x27], 2);
    assert_eq!(engine.reg_read(Register::AL).unwrap(), 0x00);
    assert!(engine.flags_read().contains(Flags::CF));
    assert!(engine.flags_read().contains(Flags::AF));
    assert!(
        engine.flags_read().contains(Flags::ZF),
        "SF/ZF/PF are defined for DAA and taken from the result"
    );
}

#[test]
fn daa_honours_an_incoming_carry() {
    // F9 stc; 27 daa with AL = 00h: the low nibble needs no adjust, but the
    // incoming CF alone triggers the +60h.
    let engine = with_eax(0x0000_0000, &[0xF9, 0x27], 2);
    assert_eq!(engine.reg_read(Register::AL).unwrap(), 0x60);
    assert!(engine.flags_read().contains(Flags::CF));
    assert!(!engine.flags_read().contains(Flags::AF));
}

// -------------------------------------------------------------------- das

#[test]
fn das_adjusts_the_low_nibble_only() {
    // 2F -> das with AL = 2Fh: 2Fh - 6 = 29h, no borrow, old AL below 9Ah and
    // no incoming carry, so CF ends clear.
    let engine = with_eax(0x0000_002F, &[0xF8, 0x2F], 2);
    assert_eq!(engine.reg_read(Register::AL).unwrap(), 0x29);
    assert!(!engine.flags_read().contains(Flags::CF));
    assert!(engine.flags_read().contains(Flags::AF));
}

#[test]
fn das_keeps_a_carry_raised_by_the_low_nibble_adjust() {
    // The DAS-specific case: AL = 05h with AF = 1 and CF = 0.
    //   CF <- 0; low-nibble branch runs because AF = 1: 05h - 6 borrows to
    //   FFh, so CF <- 1. The high-nibble branch does NOT run (old AL = 05h is
    //   below 9Ah, no incoming carry) and, unlike DAA, has no ELSE to clear
    //   CF again. So CF must survive as 1.
    let mut engine = engine();
    engine.reg_write(Register::RAX, 0x0000_0005).unwrap();
    engine.cpu.rflags.insert(Flags::AF);
    engine.cpu.rflags.remove(Flags::CF);
    engine.memory.write(CODE, &[0x2F]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(engine.reg_read(Register::AL).unwrap(), 0xFF);
    assert!(
        engine.flags_read().contains(Flags::CF),
        "DAS has no ELSE on its second conditional, so the borrow's CF stands"
    );
    assert!(engine.flags_read().contains(Flags::AF));
}

#[test]
fn das_honours_an_incoming_carry() {
    // F9 stc; 2F das with AL = 00h: only the high-nibble branch runs.
    let engine = with_eax(0x0000_0000, &[0xF9, 0x2F], 2);
    assert_eq!(engine.reg_read(Register::AL).unwrap(), 0xA0);
    assert!(engine.flags_read().contains(Flags::CF));
    assert!(!engine.flags_read().contains(Flags::AF));
}

// -------------------------------------------------------------- aam / aad

#[test]
fn aam_splits_al_into_quotient_and_remainder() {
    // D4 0A -> aam 10 with AL = 1Dh (29): AH = 2, AL = 9.
    let engine = with_eax(0x0000_001D, &[0xD4, 0x0A], 1);
    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x0209);
    assert!(!engine.flags_read().contains(Flags::ZF));
    assert!(!engine.flags_read().contains(Flags::SF));
}

#[test]
fn aam_takes_its_base_from_the_immediate_not_a_hardcoded_ten() {
    // D4 10 -> aam 16 with AL = FFh: AH = 0Fh, AL = 0Fh.
    let engine = with_eax(0x0000_00FF, &[0xD4, 0x10], 1);
    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x0F0F);
}

#[test]
fn aam_with_a_zero_base_raises_a_divide_error_instead_of_panicking() {
    // D4 00 -> aam 0 divides by zero, which is #DE on hardware.
    let mut engine = engine();
    engine.reg_write(Register::RAX, 0x0000_0005).unwrap();
    engine.memory.write(CODE, &[0xD4, 0x00]).unwrap();

    assert!(
        engine.emu_start(CODE, 0, 0, 1).is_err(),
        "aam 0 must surface an error, not divide by zero in the host"
    );
}

#[test]
fn aad_folds_ah_into_al_and_clears_ah() {
    // D5 0A -> aad 10 with AX = 0507h: AL = 7 + 5*10 = 57 = 39h, AH = 0.
    let engine = with_eax(0x0000_0507, &[0xD5, 0x0A], 1);
    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x0039);
}

#[test]
fn aad_takes_its_base_from_the_immediate_and_sets_sign_from_the_result() {
    // D5 10 -> aad 16 with AX = 0A0Bh: AL = 0Bh + 0Ah*10h = ABh, AH = 0.
    let engine = with_eax(0x0000_0A0B, &[0xD5, 0x10], 1);
    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x00AB);
    assert!(
        engine.flags_read().contains(Flags::SF),
        "SF/ZF/PF are defined for AAD and taken from the resulting AL"
    );
}

#[test]
fn aad_truncates_the_product_to_a_byte() {
    // AX = FFFFh, base 10: FFh + FFh*10 = 2805 = AF5h, truncated to F5h.
    let engine = with_eax(0x0000_FFFF, &[0xD5, 0x0A], 1);
    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x00F5);
}

#[test]
fn arpl_memory_form_writes_back_only_two_bytes() {
    // 63 0D 00 60 00 00 -> arpl word ptr [6000h], cx
    let mut engine = engine();
    engine
        .memory
        .map(0x6000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.memory.write_u32(0x6000, 0xAAAA_0008).unwrap();
    engine.reg_write(Register::RCX, 0x0000_0003).unwrap();
    engine
        .memory
        .write(CODE, &[0x63, 0x0D, 0x00, 0x60, 0x00, 0x00])
        .unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(
        engine.memory.read_u32(0x6000).unwrap(),
        0xAAAA_000B,
        "the word above the destination must not be touched"
    );
    assert!(engine.flags_read().contains(Flags::ZF));
}
