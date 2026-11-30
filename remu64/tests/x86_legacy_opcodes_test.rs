//! Regression tests for opcodes that 32-bit VMProtect code reaches but that
//! the dispatch table did not implement: PUSHAD/POPAD, LAHF/SAHF,
//! JCXZ/JECXZ/JRCXZ and CLI/STI — the last of which is implemented as the
//! `#GP(0)` it is at CPL 3, not as a flag flip.
//!
//! Reference semantics are Intel SDM Vol. 2 under each mnemonic.

use remu64::{
    EmulatorError, Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _,
};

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
//
// These three tests are the **inverse** of the ones they replaced. Until
// hardening wave 3 they asserted that `cli` and `sti` moved `IF`, which is
// what the handlers did — and what nothing else in the engine did: `IN`/`OUT`
// fault at CPL 3, and `POPF` keeps `IF` there. On silicon at CPL 3 with IOPL 0
// both raise `#GP(0)` (Windows: `STATUS_PRIVILEGED_INSTRUCTION`), and the
// differential oracle measured that at both bitnesses
// (`differential/faults.rs::the_interrupt_flag_instructions`,
// `differential/mode32_blind.rs::cli_and_sti_fault_at_cpl3_in_the_mode`).
// What these pin by hand is the half the oracle does not compare: the `Err`
// variant is `FaultsInUserMode` naming the mnemonic, and `IF` is exactly
// where the fault found it.

/// The `Err` a refused `cli`/`sti` returns, and the assertion that `IF` is
/// untouched by it — from the `Flags::RESERVED1 | Flags::IF` a fresh
/// `CpuState` starts with (`cpu.rs`), so an "untouched" `IF` is a *set* one.
/// A handler that faulted **after** flipping the bit would pass the first
/// half and fail the second.
#[track_caller]
fn assert_refused_leaving_if_set(result: remu64::Result<()>, flags: Flags, mnemonic: &str) {
    match result {
        Err(EmulatorError::FaultsInUserMode(what)) => assert!(
            what.starts_with(mnemonic),
            "{mnemonic}: the refusal must name the instruction, got {what:?}"
        ),
        other => panic!("{mnemonic}: expected FaultsInUserMode, got {other:?}"),
    }
    assert!(
        flags.contains(Flags::IF),
        "{mnemonic}: IF must be exactly where the fault found it (set), flags are {flags:?}"
    );
}

/// `sti` at CPL 3 is `#GP(0)`, and `IF` stays set — not because `sti` set
/// it, but because nothing was allowed to touch it. The `cli` in front is the
/// same test's other subject: it faults too, so the `sti` is started on its
/// own byte rather than reached through it.
#[test]
fn sti_at_cpl3_is_a_general_protection_fault_and_leaves_if_set() {
    let mut e = engine(EngineMode::Mode32);
    e.memory.write(CODE, &[0xFA, 0xFB]).unwrap(); // cli ; sti
    let cli = e.emu_start(CODE, 0, 0, 1);
    assert_refused_leaving_if_set(cli, e.flags_read(), "Cli");
    let sti = e.emu_start(CODE + 1, 0, 0, 1);
    assert_refused_leaving_if_set(sti, e.flags_read(), "Sti");
}

/// `sti ; cli`: the run stops on the `sti`, so the `cli` behind it never
/// executes and `IF` is still the fresh engine's set bit. The `cli` is then
/// run on its own byte so this test refuses it as well.
#[test]
fn cli_at_cpl3_is_a_general_protection_fault_and_leaves_if_set() {
    let mut e = engine(EngineMode::Mode32);
    e.memory.write(CODE, &[0xFB, 0xFA]).unwrap(); // sti ; cli
    let sti = e.emu_start(CODE, 0, 0, 2);
    assert_refused_leaving_if_set(sti, e.flags_read(), "Sti");
    assert_eq!(
        e.reg_read(Register::RIP),
        CODE + 1,
        "the run must have stopped past the sti and before the cli: remu64 leaves RIP past a refused instruction (engine.rs advances it before the handler runs; the on_invalid arm says why), so this is an engine convention, not the fault RIP silicon reports"
    );
    let cli = e.emu_start(CODE + 1, 0, 0, 1);
    assert_refused_leaving_if_set(cli, e.flags_read(), "Cli");
}

/// `stc ; cli ; sti`: the fault lands on the `cli`, so `CF` is set by the
/// `stc` that ran before it and `IF` is still set because nothing after the
/// `stc` was allowed to run. The arithmetic flag the old test asserted is
/// still asserted; what changed is that it now arrives with a refusal.
#[test]
fn the_fault_lands_on_cli_after_stc_so_cf_is_set_and_if_still_set() {
    let mut engine = engine(EngineMode::Mode32);
    // stc ; cli ; sti
    engine.memory.write(CODE, &[0xF9, 0xFA, 0xFB]).unwrap();
    let result = engine.emu_start(CODE, 0, 0, 3);
    let flags = engine.flags_read();
    assert_refused_leaving_if_set(result, flags, "Cli");
    assert!(
        flags.contains(Flags::CF),
        "the stc before the cli ran: {flags:?}"
    );
    assert_eq!(
        engine.reg_read(Register::RIP),
        CODE + 2,
        "the run must have stopped past the cli and before the sti: remu64 leaves RIP past a refused instruction (engine.rs advances it before the handler runs; the on_invalid arm says why), so this is an engine convention, not the fault RIP silicon reports"
    );
}

/// Independent Win32 witness for the short, operand-size-16 register encodings.
/// Only AX is covered here; this does not replace the all-register differential.
#[cfg(all(windows, target_arch = "x86"))]
#[test]
fn win32_inc_dec_ax_matches_silicon_and_word_model() {
    const MASK: u32 = 0x8d5; // CF, PF, AF, ZF, SF, OF.
    fn hardware(mut eax: u32, cf: u32, dec: bool) -> (u32, u32) {
        let flags: u32;
        macro_rules! fixed {
            ($instruction:literal) => {{
                // SAFETY: fixed AX-only arithmetic, balanced capture of EFLAGS;
                // no runtime-supplied host instruction, address, or memory operand.
                unsafe {
                    core::arch::asm!(
                        "bt {cin:e}, 0", $instruction, "pushfd", "pop {flags:e}",
                        inout("eax") eax,
                        cin = in(reg) cf,
                        flags = lateout(reg) flags,
                    );
                }
            }};
        }
        if dec {
            fixed!(".byte 0x66, 0x48");
        } else {
            fixed!(".byte 0x66, 0x40");
        }
        (eax, flags & MASK)
    }
    fn model(eax: u32, cf: u32, dec: bool) -> (u32, u32) {
        let a = eax as u16;
        let b = if dec {
            a.wrapping_sub(1)
        } else {
            a.wrapping_add(1)
        };
        let flags = cf
            | (u32::from((b as u8).count_ones().is_multiple_of(2)) << 2)
            | (u32::from(a & 15 == if dec { 0 } else { 15 }) << 4)
            | (u32::from(b == 0) << 6)
            | (u32::from(b >> 15) << 7)
            | (u32::from(a == if dec { 0x8000 } else { 0x7fff }) << 11);
        ((eax & 0xffff0000) | u32::from(b), flags)
    }

    let mut e: Engine<remu64::OwnedMemory> = Engine::new(EngineMode::Mode32);
    let ip = 0x1000;
    e.memory
        .map(ip, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    let mut checked = 0;
    let mut flags_set = 0;
    let mut flags_clear = 0;
    for dec in [false, true] {
        e.memory
            .write_code(ip, &[0x66, if dec { 0x48 } else { 0x40 }])
            .unwrap();
        for cf in 0..=1 {
            for a in 0..=u16::MAX {
                let full = u32::from(a.wrapping_mul(40503).wrapping_add(17)) << 16 | u32::from(a);
                let expect = model(full, cf, dec);
                let silicon = hardware(full, cf, dec);
                assert_eq!(
                    silicon, expect,
                    "model vs i686: dec={dec}, input={full:08x}, cf={cf}"
                );
                e.reg_write(Register::EAX, u64::from(full));
                // Invert every result flag that the operation defines; only CF is an input.
                e.reg_write(
                    Register::RFLAGS,
                    u64::from(0x202 | cf | ((!expect.1) & (MASK & !1))),
                );
                e.emu_start(ip, ip + 2, 0, 1).unwrap();
                assert_eq!(
                    (
                        e.reg_read(Register::EAX) as u32,
                        (e.reg_read(Register::RFLAGS) as u32) & MASK
                    ),
                    silicon,
                    "Remu vs i686: dec={dec}, input={full:08x}, cf={cf}"
                );
                assert_eq!(e.reg_read(Register::RIP), ip + 2);
                flags_set |= silicon.1;
                flags_clear |= !silicon.1 & MASK;
                checked += 1;
            }
        }
    }
    assert_eq!((checked, flags_set, flags_clear), (262144, MASK, MASK));
    println!(
        "Windows/i686; INC AX + DEC AX; 65536 words x 2 carry inputs x 2 operations = {checked} comparisons; silicon = independent model = Remu64; flag coverage set/clear={flags_set:#x}/{flags_clear:#x}; full EAX and guest EIP checked"
    );
}
