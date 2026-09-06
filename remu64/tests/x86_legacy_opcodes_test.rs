//! Regression tests for opcodes that 32-bit VMProtect code reaches but that
//! the dispatch table did not implement: PUSHAD/POPAD, LAHF/SAHF,
//! JCXZ/JECXZ/JRCXZ and CLI/STI.
//!
//! Reference semantics are Intel SDM Vol. 2 under each mnemonic.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const STACK_TOP: u64 = 0x7800;

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP);
    engine
}

// ---------------------------------------------------------------- PUSHAD/POPAD

/// PUSHAD pushes EAX, ECX, EDX, EBX, the *original* ESP, EBP, ESI, EDI,
/// in that order, moving ESP down by 32.
#[test]
fn pushad_pushes_all_eight_registers_in_order() {
    let mut engine = engine(EngineMode::Mode32);
    for (reg, val) in [
        (Register::RAX, 0x1111_1111u64),
        (Register::RCX, 0x2222_2222),
        (Register::RDX, 0x3333_3333),
        (Register::RBX, 0x4444_4444),
        (Register::RBP, 0x6666_6666),
        (Register::RSI, 0x7777_7777),
        (Register::RDI, 0x8888_8888),
    ] {
        engine.reg_write(reg, val);
    }
    engine.memory.write(CODE, &[0x60]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP - 32);

    let mut buf = [0u8; 32];
    engine.memory.read(STACK_TOP - 32, &mut buf).unwrap();
    let word = |i: usize| u32::from_le_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap());

    // Lowest address holds the last value pushed (EDI); highest holds EAX.
    assert_eq!(word(0), 0x8888_8888, "EDI");
    assert_eq!(word(1), 0x7777_7777, "ESI");
    assert_eq!(word(2), 0x6666_6666, "EBP");
    assert_eq!(word(3), STACK_TOP as u32, "original ESP");
    assert_eq!(word(4), 0x4444_4444, "EBX");
    assert_eq!(word(5), 0x3333_3333, "EDX");
    assert_eq!(word(6), 0x2222_2222, "ECX");
    assert_eq!(word(7), 0x1111_1111, "EAX");
}

/// POPAD restores everything except ESP, whose stack slot is discarded.
#[test]
fn popad_restores_all_registers_and_discards_the_saved_esp() {
    let mut engine = engine(EngineMode::Mode32);
    for (reg, val) in [
        (Register::RAX, 0x1111_1111u64),
        (Register::RCX, 0x2222_2222),
        (Register::RDX, 0x3333_3333),
        (Register::RBX, 0x4444_4444),
        (Register::RBP, 0x6666_6666),
        (Register::RSI, 0x7777_7777),
        (Register::RDI, 0x8888_8888),
    ] {
        engine.reg_write(reg, val);
    }
    // pushad ; clobber every register ; popad
    engine
        .memory
        .write(
            CODE,
            &[
                0x60, // pushad
                0x31, 0xC0, // xor eax, eax
                0x31, 0xC9, // xor ecx, ecx
                0x31, 0xD2, // xor edx, edx
                0x31, 0xDB, // xor ebx, ebx
                0x31, 0xED, // xor ebp, ebp
                0x31, 0xF6, // xor esi, esi
                0x31, 0xFF, // xor edi, edi
                0x61, // popad
            ],
        )
        .unwrap();
    engine.emu_start(CODE, 0, 0, 9).unwrap();

    assert_eq!(engine.reg_read(Register::EAX), 0x1111_1111);
    assert_eq!(engine.reg_read(Register::ECX), 0x2222_2222);
    assert_eq!(engine.reg_read(Register::EDX), 0x3333_3333);
    assert_eq!(engine.reg_read(Register::EBX), 0x4444_4444);
    assert_eq!(engine.reg_read(Register::EBP), 0x6666_6666);
    assert_eq!(engine.reg_read(Register::ESI), 0x7777_7777);
    assert_eq!(engine.reg_read(Register::EDI), 0x8888_8888);
    assert_eq!(
        engine.reg_read(Register::RSP),
        STACK_TOP,
        "POPAD must net out to the pre-PUSHAD ESP"
    );
}

/// The 16-bit forms move SP by 16 instead of 32.
#[test]
fn pusha_with_operand_size_prefix_moves_sp_by_sixteen() {
    let mut engine = engine(EngineMode::Mode32);
    engine.memory.write(CODE, &[0x66, 0x60]).unwrap(); // pushaw
    engine.emu_start(CODE, 0, 0, 1).unwrap();
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP - 16);
}

// ---------------------------------------------------------------- LAHF/SAHF

/// LAHF loads AH with SF:ZF:0:AF:0:PF:1:CF — note bit 1 reads back as 1.
#[test]
fn lahf_loads_the_low_flag_byte_into_ah() {
    let mut engine = engine(EngineMode::Mode32);
    // stc (CF=1) ; lahf
    engine.memory.write(CODE, &[0xF9, 0x9F]).unwrap();
    engine.reg_write(Register::RAX, 0);
    engine.emu_start(CODE, 0, 0, 2).unwrap();

    let ah = engine.reg_read(Register::AH);
    assert_eq!(ah & 0x01, 0x01, "CF must appear in AH bit 0");
    assert_eq!(ah & 0x02, 0x02, "AH bit 1 is reserved and always reads 1");
}

#[test]
fn lahf_reflects_zf_and_sf() {
    let mut engine = engine(EngineMode::Mode32);
    // xor eax, eax  -> ZF=1, SF=0, PF=1, CF=0 ; then lahf
    engine.memory.write(CODE, &[0x31, 0xC0, 0x9F]).unwrap();
    engine.emu_start(CODE, 0, 0, 2).unwrap();

    let ah = engine.reg_read(Register::AH);
    assert_eq!(ah & 0x40, 0x40, "ZF -> AH bit 6");
    assert_eq!(ah & 0x80, 0x00, "SF -> AH bit 7");
    assert_eq!(ah & 0x04, 0x04, "PF -> AH bit 2");
    assert_eq!(ah & 0x01, 0x00, "CF -> AH bit 0");
}

/// SAHF writes SF, ZF, AF, PF and CF from AH and leaves everything else alone.
#[test]
fn sahf_restores_flags_from_ah() {
    let mut engine = engine(EngineMode::Mode32);
    // mov ah, 0xD7 (SF|ZF|AF|PF|CF plus reserved bit) ; sahf
    engine.memory.write(CODE, &[0xB4, 0xD7, 0x9E]).unwrap();
    engine.emu_start(CODE, 0, 0, 2).unwrap();

    let flags = engine.flags_read();
    assert!(flags.contains(Flags::SF));
    assert!(flags.contains(Flags::ZF));
    assert!(flags.contains(Flags::AF));
    assert!(flags.contains(Flags::PF));
    assert!(flags.contains(Flags::CF));
}

#[test]
fn sahf_clears_flags_absent_from_ah_but_preserves_of() {
    let mut engine = engine(EngineMode::Mode32);
    engine.reg_write(Register::RAX, 0x0000_0000);
    // Set OF via an overflowing add, then SAHF with AH = 0.
    // mov al, 0x7F ; add al, 1  -> OF=1 ; mov ah, 0 ; sahf
    engine
        .memory
        .write(CODE, &[0xB0, 0x7F, 0x04, 0x01, 0xB4, 0x00, 0x9E])
        .unwrap();
    engine.emu_start(CODE, 0, 0, 4).unwrap();

    let flags = engine.flags_read();
    assert!(!flags.contains(Flags::SF));
    assert!(!flags.contains(Flags::ZF));
    assert!(!flags.contains(Flags::CF));
    assert!(
        flags.contains(Flags::OF),
        "SAHF must not touch OF (it lives above the low byte)"
    );
}

#[test]
fn lahf_sahf_round_trip_preserves_the_low_flag_byte() {
    let mut engine = engine(EngineMode::Mode32);
    // stc ; lahf ; clc ; sahf  -> CF back to 1
    engine
        .memory
        .write(CODE, &[0xF9, 0x9F, 0xF8, 0x9E])
        .unwrap();
    engine.emu_start(CODE, 0, 0, 4).unwrap();
    assert!(engine.flags_read().contains(Flags::CF));
}

// ---------------------------------------------------------------- JCXZ family

#[test]
fn jecxz_jumps_when_ecx_is_zero() {
    let mut engine = engine(EngineMode::Mode32);
    // The byte vector below is shared by the three tests that follow, and this
    // is the only place it is decoded. It read `e3 02 … 0x1004` until P1.15
    // counted it out; the bytes were right and the comment was wrong, and
    // 0x1004 lands in the middle of the first `mov`.
    //
    //   0x1000: e3 05              jecxz 0x1007   (rel8 = +5 from next_ip 0x1002)
    //   0x1002: b8 01 00 00 00     mov eax, 1     (skipped when taken)
    //   0x1007: b8 02 00 00 00     mov eax, 2
    engine
        .memory
        .write(
            CODE,
            &[
                0xE3, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xB8, 0x02, 0x00, 0x00, 0x00,
            ],
        )
        .unwrap();
    engine.reg_write(Register::RCX, 0);
    engine.emu_start(CODE, 0, 0, 2).unwrap();
    assert_eq!(
        engine.reg_read(Register::EAX),
        2,
        "jecxz should have jumped"
    );
}

#[test]
fn jecxz_falls_through_when_ecx_is_nonzero() {
    let mut engine = engine(EngineMode::Mode32);
    engine
        .memory
        .write(
            CODE,
            &[
                0xE3, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xB8, 0x02, 0x00, 0x00, 0x00,
            ],
        )
        .unwrap();
    engine.reg_write(Register::RCX, 1);
    engine.emu_start(CODE, 0, 0, 2).unwrap();
    assert_eq!(
        engine.reg_read(Register::EAX),
        1,
        "jecxz should have fallen through"
    );
}

/// In 32-bit mode JECXZ tests ECX, so a value that is only nonzero above bit 31
/// must still count as zero.
#[test]
fn jecxz_ignores_bits_above_ecx() {
    let mut engine = engine(EngineMode::Mode32);
    engine
        .memory
        .write(
            CODE,
            &[
                0xE3, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xB8, 0x02, 0x00, 0x00, 0x00,
            ],
        )
        .unwrap();
    engine.reg_write(Register::RCX, 0x0000_0001_0000_0000);
    engine.emu_start(CODE, 0, 0, 2).unwrap();
    assert_eq!(engine.reg_read(Register::EAX), 2, "only ECX is consulted");
}

#[test]
fn jrcxz_tests_the_full_rcx_in_64bit_mode() {
    let mut engine = engine(EngineMode::Mode64);
    engine
        .memory
        .write(
            CODE,
            &[
                0xE3, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xB8, 0x02, 0x00, 0x00, 0x00,
            ],
        )
        .unwrap();
    engine.reg_write(Register::RCX, 0x0000_0001_0000_0000);
    engine.emu_start(CODE, 0, 0, 2).unwrap();
    assert_eq!(
        engine.reg_read(Register::EAX),
        1,
        "jrcxz consults all 64 bits, so this must fall through"
    );
}

// ---------------------------------------------------------------- CLI/STI

/// **IF has to be cleared first or this test cannot fail.** A fresh engine
/// starts at EFLAGS `0x202` — `auxiliary_flag_test.rs` pins that — and `0x200`
/// *is* IF, so the original version of this test asserted a bit that was
/// already set before `STI` ran. A `STI` handler that did nothing at all passed
/// it. The `CLI` first is what makes the assertion mean something.
#[test]
fn sti_sets_the_interrupt_flag() {
    let mut e = engine(EngineMode::Mode32);
    e.memory.write(CODE, &[0xFA, 0xFB]).unwrap(); // cli ; sti
    e.emu_start(CODE, 0, 0, 1).unwrap();
    assert!(
        !e.flags_read().contains(Flags::IF),
        "sanity: the cli must have cleared IF, or the sti below proves nothing"
    );
    e.emu_start(CODE + 1, 0, 0, 1).unwrap();
    assert!(e.flags_read().contains(Flags::IF));
}

#[test]
fn cli_clears_the_interrupt_flag() {
    let mut e = engine(EngineMode::Mode32);
    e.memory.write(CODE, &[0xFB, 0xFA]).unwrap(); // sti ; cli
    e.emu_start(CODE, 0, 0, 2).unwrap();
    assert!(!e.flags_read().contains(Flags::IF));
}

#[test]
fn cli_and_sti_leave_the_arithmetic_flags_alone() {
    let mut engine = engine(EngineMode::Mode32);
    // stc ; cli ; sti
    engine.memory.write(CODE, &[0xF9, 0xFA, 0xFB]).unwrap();
    engine.emu_start(CODE, 0, 0, 3).unwrap();
    assert!(engine.flags_read().contains(Flags::CF));
}
