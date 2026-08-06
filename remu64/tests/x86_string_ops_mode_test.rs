//! Regression tests: REP string operations must use the counter and pointer
//! registers selected by the instruction's *address size*, not always the full
//! 64-bit RCX/RSI/RDI.
//!
//! Reference semantics (Intel SDM Vol. 2, "REP/REPE/REPNE"): the repeat count
//! is CX, ECX or RCX depending on the address-size attribute, and the string
//! pointers are SI/DI, ESI/EDI or RSI/RDI accordingly, wrapping within that
//! width.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const SRC: u64 = 0x7000;
const DST: u64 = 0x8000;

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(SRC, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(DST, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
}

#[test]
fn rep_movsb_uses_ecx_not_rcx_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap(); // rep movsb
    // ECX = 4, with garbage above bit 31 that must be ignored entirely.
    engine
        .reg_write(Register::RCX, 0x0000_0001_0000_0004)
        .unwrap();
    engine.reg_write(Register::RSI, SRC).unwrap();
    engine.reg_write(Register::RDI, DST).unwrap();
    engine.memory.write(SRC, &[1, 2, 3, 4, 0xAA]).unwrap();

    engine
        .emu_start(CODE, 0, 0, 1)
        .expect("rep movsb must copy exactly ECX bytes");

    let mut buf = [0u8; 5];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf[..4], &[1, 2, 3, 4]);
    assert_eq!(buf[4], 0, "must not have copied a fifth byte");
    assert_eq!(
        engine.reg_read(Register::EDI).unwrap(),
        (DST + 4) as u32 as u64
    );
    assert_eq!(
        engine.reg_read(Register::ESI).unwrap(),
        (SRC + 4) as u32 as u64
    );
    assert_eq!(engine.reg_read(Register::ECX).unwrap(), 0);
}

#[test]
fn rep_movsb_uses_full_rcx_in_64bit_mode() {
    let mut engine = engine(EngineMode::Mode64);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap();
    engine.reg_write(Register::RCX, 4).unwrap();
    engine.reg_write(Register::RSI, SRC).unwrap();
    engine.reg_write(Register::RDI, DST).unwrap();
    engine.memory.write(SRC, &[1, 2, 3, 4]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 4];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf, &[1, 2, 3, 4]);
    assert_eq!(engine.reg_read(Register::RDI).unwrap(), DST + 4);
}

#[test]
fn rep_stosb_uses_ecx_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF3, 0xAA]).unwrap(); // rep stosb
    engine
        .reg_write(Register::RCX, 0x0000_0002_0000_0003)
        .unwrap();
    engine.reg_write(Register::RAX, 0x5A).unwrap();
    engine.reg_write(Register::RDI, DST).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 4];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf, &[0x5A, 0x5A, 0x5A, 0x00]);
    assert_eq!(engine.reg_read(Register::ECX).unwrap(), 0);
}

#[test]
fn rep_movsd_advances_by_four_and_honours_ecx() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF3, 0xA5]).unwrap(); // rep movsd
    engine
        .reg_write(Register::RCX, 0x0000_0009_0000_0002)
        .unwrap();
    engine.reg_write(Register::RSI, SRC).unwrap();
    engine.reg_write(Register::RDI, DST).unwrap();
    engine
        .memory
        .write(SRC, &[0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0xFF])
        .unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 9];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf[..8], &[0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44]);
    assert_eq!(buf[8], 0, "only two dwords should have been copied");
    assert_eq!(
        engine.reg_read(Register::EDI).unwrap(),
        (DST + 8) as u32 as u64
    );
}

#[test]
fn repne_scasb_uses_ecx_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF2, 0xAE]).unwrap(); // repne scasb
    engine
        .reg_write(Register::RCX, 0x0000_0007_0000_0010)
        .unwrap();
    engine.reg_write(Register::RAX, 0x00).unwrap(); // scan for NUL
    engine.reg_write(Register::RDI, DST).unwrap();
    engine.memory.write(DST, b"abc\0").unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    // Stops just past the NUL at DST+3.
    assert_eq!(
        engine.reg_read(Register::EDI).unwrap(),
        (DST + 4) as u32 as u64
    );
    assert!(engine.flags_read().contains(Flags::ZF));
    assert_eq!(
        engine.reg_read(Register::ECX).unwrap(),
        0x10 - 4,
        "ECX must be decremented once per compared byte"
    );
}

#[test]
fn repe_cmpsb_uses_ecx_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF3, 0xA6]).unwrap(); // repe cmpsb
    engine
        .reg_write(Register::RCX, 0x0000_0003_0000_0008)
        .unwrap();
    engine.reg_write(Register::RSI, SRC).unwrap();
    engine.reg_write(Register::RDI, DST).unwrap();
    engine.memory.write(SRC, b"abcXefgh").unwrap();
    engine.memory.write(DST, b"abcYefgh").unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    // Mismatch at index 3 stops the repeat after 4 comparisons.
    assert_eq!(engine.reg_read(Register::ECX).unwrap(), 8 - 4);
    assert!(!engine.flags_read().contains(Flags::ZF));
}

#[test]
fn rep_movsb_wraps_edi_within_32_bits() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(SRC, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(0xFFFF_F000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(0, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();

    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap(); // rep movsb
    engine.reg_write(Register::RCX, 2).unwrap();
    engine.reg_write(Register::RSI, SRC).unwrap();
    engine.reg_write(Register::RDI, 0xFFFF_FFFF).unwrap();
    engine.memory.write(SRC, &[0xAB, 0xCD]).unwrap();

    engine
        .emu_start(CODE, 0, 0, 1)
        .expect("EDI must wrap to 0 rather than stepping outside the 32-bit space");

    let mut last = [0u8; 1];
    engine.memory.read(0xFFFF_FFFF, &mut last).unwrap();
    assert_eq!(last[0], 0xAB);
    let mut first = [0u8; 1];
    engine.memory.read(0, &mut first).unwrap();
    assert_eq!(first[0], 0xCD, "second byte must land at address 0");
    assert_eq!(engine.reg_read(Register::EDI).unwrap(), 1);
}

#[test]
fn rep_with_zero_ecx_is_a_no_op_even_with_garbage_in_the_upper_half() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xF3, 0xA4]).unwrap();
    engine
        .reg_write(Register::RCX, 0x0000_0005_0000_0000)
        .unwrap(); // ECX == 0
    engine.reg_write(Register::RSI, SRC).unwrap();
    engine.reg_write(Register::RDI, DST).unwrap();
    engine.memory.write(SRC, &[0x99]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 1];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(buf[0], 0, "ECX == 0 must copy nothing");
    assert_eq!(engine.reg_read(Register::EDI).unwrap(), DST);
}

#[test]
fn std_makes_rep_movsb_walk_backwards_in_32bit_mode() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xFD, 0xF3, 0xA4]).unwrap(); // std ; rep movsb
    engine
        .reg_write(Register::RCX, 0x0000_0004_0000_0003)
        .unwrap();
    engine.reg_write(Register::RSI, SRC + 2).unwrap();
    engine.reg_write(Register::RDI, DST + 2).unwrap();
    engine.memory.write(SRC, &[1, 2, 3]).unwrap();
    engine.emu_start(CODE, 0, 0, 2).unwrap();

    let mut buf = [0u8; 3];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf, &[1, 2, 3]);
    assert_eq!(
        engine.reg_read(Register::EDI).unwrap(),
        (DST - 1) as u32 as u64
    );
}

#[test]
fn non_repeated_string_op_still_advances_once() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0xA4]).unwrap(); // movsb, no prefix
    engine.reg_write(Register::RCX, 0xFFFF_FFFF).unwrap(); // must be ignored
    engine.reg_write(Register::RSI, SRC).unwrap();
    engine.reg_write(Register::RDI, DST).unwrap();
    engine.memory.write(SRC, &[0x77, 0x88]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 2];
    engine.memory.read(DST, &mut buf).unwrap();
    assert_eq!(&buf, &[0x77, 0x00]);
    assert_eq!(
        engine.reg_read(Register::ECX).unwrap(),
        0xFFFF_FFFF,
        "ECX untouched"
    );
}
