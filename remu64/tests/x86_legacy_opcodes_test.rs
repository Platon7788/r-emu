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

// The host only executes branches assembled into this Win32 test, never guest bytes.
// The guest additionally exercises displacements that wrap its 32-bit IP.
#[cfg(all(windows, target_arch = "x86"))]
#[test]
fn win32_jcc_predicates_match_fixed_branches() {
    const STATUS_BITS: [u32; 6] = [1, 4, 0x10, 0x40, 0x80, 0x800]; // CF, PF, AF, ZF, SF, OF
    const STATUS_MASK: u32 = 0x8d5;

    fn model(condition: u8, flags: u32) -> bool {
        let [cf, pf, _, zf, sf, of] = STATUS_BITS.map(|mask| flags & mask != 0);
        let positive = match condition / 2 {
            0 => of,
            1 => cf,
            2 => zf,
            3 => cf || zf,
            4 => sf,
            5 => pf,
            6 => sf != of,
            7 => zf || sf != of,
            _ => unreachable!(),
        };
        positive != (condition & 1 != 0)
    }

    fn silicon(condition: u8, near: bool, flags: u32) -> bool {
        // ADD chooses OF; SAHF installs the other five arithmetic flags from AH.
        // Capture EFLAGS on either side. Neither MOV nor the join changes flags.
        let seed = ((flags & 0xff) << 8) | if flags & 0x800 != 0 { 0x7f } else { 0 };
        let (arm, before, after): (u32, u32, u32);
        macro_rules! branch {
            ($cc:literal, $opcode:literal, $displacement:literal, $pad:literal) => {{
                // SAFETY: all branch labels are local, displacements are resolved
                // by the assembler, and stack pushes/pops are balanced. No
                // pointer input, calls, or writes to privileged flag bits.
                unsafe {
                    core::arch::asm!(
                        "add al, 1", "sahf", "pushfd", "pop ecx",
                        $opcode, $displacement,
                        "mov eax, 0", "jmp 3f", $pad,
                        "2:", "mov eax, 1",
                        "3:", "pushfd", "pop edx",
                        cc = const $cc,
                        inout("eax") seed => arm,
                        out("ecx") before, out("edx") after,
                    );
                }
            }};
        }
        macro_rules! fixed {
            ($cc:literal) => {{
                if near {
                    branch!(
                        $cc,
                        ".byte 0x0f, 0x80 + {cc}",
                        ".long 2f - . - 4",
                        ".fill 128, 1, 0x90"
                    );
                } else {
                    branch!($cc, ".byte 0x70 + {cc}", ".byte 2f - . - 1", "");
                }
            }};
        }
        match condition {
            0 => fixed!(0),
            1 => fixed!(1),
            2 => fixed!(2),
            3 => fixed!(3),
            4 => fixed!(4),
            5 => fixed!(5),
            6 => fixed!(6),
            7 => fixed!(7),
            8 => fixed!(8),
            9 => fixed!(9),
            10 => fixed!(10),
            11 => fixed!(11),
            12 => fixed!(12),
            13 => fixed!(13),
            14 => fixed!(14),
            15 => fixed!(15),
            _ => unreachable!(),
        }
        assert_eq!(before & STATUS_MASK, flags, "invalid hardware input");
        assert_eq!(before, after, "Jcc changed host flags");
        assert!(arm <= 1);
        arm == 1
    }

    let mut e = Engine::new(EngineMode::Mode32);
    let ips = [0x1100_u32, 0xffff_f100];
    for ip in ips {
        e.memory
            .map(
                u64::from(ip & !0xfff),
                4096,
                Permission::READ | Permission::EXEC,
            )
            .unwrap();
    }
    let regs = std::array::from_fn(|i| 0x1357_0100 + i as u64);
    e.cpu.regs = regs;
    let mut guest_rows = 0;
    let mut hardware_rows = 0;
    for cc in 0..16 {
        for near in [false, true] {
            let mut directions = [false; 2];
            for seed in 0..64 {
                let flags = STATUS_BITS
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| seed & (1 << i) != 0)
                    .fold(0, |word, (_, mask)| word | mask);
                let taken = silicon(cc, near, flags);
                assert_eq!(
                    taken,
                    model(cc, flags),
                    "predicate {cc:x}, flags {flags:#x}, near={near}"
                );
                directions[usize::from(taken)] = true;
                hardware_rows += 1;
                let displacements = if near {
                    [-0x12345_i32, 0x23456]
                } else {
                    [-117, 103]
                };
                for delta in displacements {
                    let mut bytes = [0u8; 6];
                    let code = if near {
                        bytes[..2].copy_from_slice(&[0x0f, 0x80 | cc]);
                        bytes[2..].copy_from_slice(&delta.to_le_bytes());
                        &bytes[..]
                    } else {
                        bytes[..2]
                            .copy_from_slice(&[0x70 | cc, i8::try_from(delta).unwrap() as u8]);
                        &bytes[..2]
                    };
                    for ip in ips {
                        let start = u64::from(ip);
                        e.memory.write_code(start, code).unwrap();
                        let entry = u64::from(0x202 | flags);
                        e.reg_write(Register::RFLAGS, entry);
                        // One retired branch, no fetch at the destination.
                        e.emu_start(start, 0, 0, 1).unwrap();
                        let next = ip.wrapping_add(code.len() as u32);
                        let expect = if taken {
                            next.wrapping_add_signed(delta)
                        } else {
                            next
                        };
                        assert_eq!(
                            e.reg_read(Register::RIP),
                            u64::from(expect),
                            "cc={cc:x} flags={flags:#x} near={near} ip={ip:#x} displacement={delta}"
                        );
                        assert_eq!(e.reg_read(Register::RFLAGS), entry);
                        assert_eq!(e.cpu.regs, regs);
                        guest_rows += 1;
                    }
                }
            }
            assert_eq!(
                directions,
                [true, true],
                "incomplete directions for cc={cc:x}, near={near}"
            );
        }
    }
    assert_eq!((hardware_rows, guest_rows), (2048, 8192));
    println!(
        "Win32 Jcc: {hardware_rows} native predicate checks, {guest_rows} guest IP/flags/GPR checks"
    );
}

// Independent Win32 witnesses: the OS loads the test executable; the host only
// executes the fixed register-only instructions below, never the guest buffer.
#[cfg(all(windows, target_arch = "x86"))]
#[test]
fn win32_conditional_writes_preserve_unselected_bits() {
    const STATUS: u32 = 0x8d5;
    // Native instruction and its guest encoding are specified independently.
    fn native(cc: u8, form: usize, flags: u32, dst: u32, src: u32) -> (u32, u32) {
        let seed = ((flags & 0xff) << 8) | if flags & 0x800 != 0 { 127 } else { 0 };
        let (after, out_flags): (u32, u32);
        macro_rules! fixed {
            ($op:expr) => {{
                // SAFETY: no memory operands; the balanced push/pop accesses only our stack.
                unsafe {
                    core::arch::asm!("add al, 1", "sahf", $op, "pushfd", "pop eax",
                        inout("eax") seed => out_flags, inout("edx") dst => after, in("ecx") src);
                }
            }};
        }
        macro_rules! select {
            ($($i:literal => $suffix:literal),+) => {
                match (cc, form) {
                    $(
                        ($i, 0) => fixed!(concat!("set", $suffix, " dl")),
                        ($i, 1) => fixed!(concat!("set", $suffix, " dh")),
                        ($i, 2) => fixed!(concat!("cmov", $suffix, " dx, cx")),
                        ($i, 3) => fixed!(concat!("cmov", $suffix, " edx, ecx")),
                    )+
                    _ => unreachable!(),
                }
            };
        }
        select!(0=>"o",1=>"no",2=>"b",3=>"ae",4=>"e",5=>"ne",6=>"be",7=>"a",
                8=>"s",9=>"ns",10=>"p",11=>"np",12=>"l",13=>"ge",14=>"le",15=>"g");
        (after, out_flags & STATUS)
    }
    let mut e = engine(EngineMode::Mode32);
    let emit = std::env::var_os("REMU64_PRINT_COND32_ROWS").is_some_and(|s| s == "1");
    let mut n = 0;
    for cc in 0..16u8 {
        for form in 0..4 {
            let bytes = match form {
                0 => vec![0x0f, 0x90 + cc, 0xc2],
                1 => vec![0x0f, 0x90 + cc, 0xc6],
                2 => vec![0x66, 0x0f, 0x40 + cc, 0xd1],
                _ => vec![0x0f, 0x40 + cc, 0xd1],
            };
            e.memory.write_code(CODE, &bytes).unwrap();
            let mut outcomes = [false; 2];
            for bits in 0..64 {
                let [cf, pf, af, zf, sf, of] = [0, 1, 2, 3, 4, 5].map(|i| bits & (1 << i) != 0);
                let flags = [(cf, 1), (pf, 4), (af, 16), (zf, 64), (sf, 128), (of, 2048)]
                    .into_iter()
                    .filter_map(|(on, mask)| on.then_some(mask))
                    .sum::<u32>();
                let take = [
                    of,
                    !of,
                    cf,
                    !cf,
                    zf,
                    !zf,
                    cf || zf,
                    !cf && !zf,
                    sf,
                    !sf,
                    pf,
                    !pf,
                    sf != of,
                    sf == of,
                    zf || sf != of,
                    !zf && sf == of,
                ][usize::from(cc)];
                outcomes[usize::from(take)] = true;
                for (sample, (dst, src)) in [(0xcafe_abcd, 0x1357_2468), (0x8021_7fa5, 0x72ba_fe39)]
                    .into_iter()
                    .enumerate()
                {
                    let expected = match form {
                        0 => (dst & !0xff) | u32::from(take),
                        1 => (dst & !0xff00) | (u32::from(take) << 8),
                        2 if take => (dst & 0xffff0000) | (src & 0xffff),
                        3 if take => src,
                        _ => dst,
                    };
                    let (silicon, host_flags) = native(cc, form, flags, dst, src);
                    assert_eq!(
                        (silicon, host_flags),
                        (expected, flags),
                        "native cc={cc} form={form} flags={flags:#x}"
                    );
                    let initial: [u64; 16] = std::array::from_fn(|i| 0xa5b6_c000 + i as u64);
                    e.cpu.regs = initial;
                    e.reg_write(Register::ECX, u64::from(src));
                    e.reg_write(Register::EDX, u64::from(dst));
                    e.reg_write(Register::RFLAGS, u64::from(0x202 | flags));
                    let mut want = e.cpu.regs;
                    want[2] = u64::from(silicon);
                    e.emu_start(CODE, 0, 0, 1).unwrap();
                    let ip = e.reg_read(Register::RIP);
                    let ef = e.reg_read(Register::RFLAGS);
                    assert_eq!(ip, CODE + bytes.len() as u64);
                    assert_eq!(ef, u64::from(0x202 | flags));
                    assert_eq!(
                        e.cpu.regs, want,
                        "Remu cc={cc} form={form} flags={flags:#x} sample={sample}"
                    );
                    if emit {
                        println!(
                            "COND32 {cc} {form} {bits} {sample} {ip} {ef} {:?} {silicon} {host_flags}",
                            &e.cpu.regs[..8]
                        );
                    }
                    n += 1;
                }
            }
            assert_eq!(outcomes, [true, true]);
        }
    }
    assert_eq!(n, 8192);
    println!("Win32 SETcc and CMOVcc: {n} full destination and defined-flags comparisons");
}

/// The eight nonfaulting forms in differential/bcd.rs, run by a normal Win32
/// executable. No generated code is executed by the host. Check every AX and
/// both values of each input flag, including states no valid BCD digit has.
#[cfg(all(windows, target_arch = "x86"))]
#[test]
fn win32_bcd_adjusts_match_silicon() {
    fn native(form: usize, initial: u32, af_cf: u32) -> (u32, u32) {
        let result: u32;
        let flags: u32;
        macro_rules! observe {
            ($op:literal) => {
                // SAFETY: only constant, nonfaulting register arithmetic. SAHF
                // sets AF and CF from AH; MOV restores EAX without touching
                // them. PUSHFD/POP is balanced. No host addresses are inputs.
                unsafe {
                    core::arch::asm!(
                        "sahf", "mov eax, ecx", $op, "pushfd", "pop edx",
                        inout("eax") (af_cf << 8) => result,
                        in("ecx") initial, lateout("edx") flags,
                    );
                }
            };
        }
        match form {
            0 => observe!("aaa"),
            1 => observe!("aas"),
            2 => observe!("daa"),
            3 => observe!("das"),
            4 => observe!("aam 10"),
            5 => observe!("aam 7"),
            6 => observe!("aad 10"),
            7 => observe!("aad 7"),
            _ => unreachable!(),
        }
        (result, flags)
    }
    // Per-instruction defined status bits, not all the bits one CPU returns.
    let forms: [(&str, &[u8], u32); 8] = [
        ("aaa", &[0x37], 0x11),
        ("aas", &[0x3f], 0x11),
        ("daa", &[0x27], 0xd5),
        ("das", &[0x2f], 0xd5),
        ("aam 10", &[0xd4, 10], 0xc4),
        ("aam 7", &[0xd4, 7], 0xc4),
        ("aad 10", &[0xd5, 10], 0xc4),
        ("aad 7", &[0xd5, 7], 0xc4),
    ];
    let mut e = engine(EngineMode::Mode32);
    let print_rows = std::env::var_os("REMU64_PRINT_BCD32_ROWS").is_some();
    let mut checked = 0;
    for (form, (name, code, mask)) in forms.into_iter().enumerate() {
        e.memory.write_code(CODE, code).unwrap();
        for incoming in [0, 1, 0x10, 0x11] {
            for ax in 0..=u16::MAX {
                let initial = (u32::from(ax.rotate_left(7) ^ 0xa55a) << 16) | u32::from(ax);
                let (result, flags) = native(form, initial, incoming);
                e.reg_write(Register::EAX, u64::from(initial));
                e.reg_write(Register::RFLAGS, u64::from(0x202 | incoming));
                e.emu_start(CODE, CODE + code.len() as u64, 0, 1).unwrap();
                assert_eq!(
                    (
                        e.reg_read(Register::EAX) as u32,
                        e.reg_read(Register::RFLAGS) as u32 & mask,
                        e.cpu.rip
                    ),
                    (result, flags & mask, CODE + code.len() as u64),
                    "{name}: eax={initial:08x} input CF/AF={incoming:02x}"
                );
                // A reproducible peer subset: each AL, AH and input flag value occurs.
                if print_rows && (ax >> 8) as u8 == (ax as u8).wrapping_mul(37).wrapping_add(11) {
                    println!(
                        "BCD32 {form} {incoming} {initial} {result} {} {}",
                        flags & mask,
                        e.cpu.rip
                    );
                }
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 2_097_152);
    println!("{checked} Win32 BCD comparisons: full EAX, defined flags, guest EIP");
}

// The fixed hardware suites must replay the same stream as the differential.
#[cfg(all(windows, target_arch = "x86"))]
#[path = "common/draw_config.rs"]
mod draw_config;
#[cfg(all(windows, target_arch = "x86"))]
#[allow(dead_code)]
#[path = "differential/state.rs"]
mod draw_state;

#[cfg(all(windows, target_arch = "x86"))]
#[path = "common/bmi32.rs"]
mod bmi32;

#[cfg(all(windows, target_arch = "x86"))]
#[path = "common/x87_register_witness.rs"]
mod x87_register_witness;

/// Check CL and the architecturally defined flags independently of another
/// decoder. Include both carry inputs and immediates that separate signed,
/// unsigned and nibble overflow. Logical instructions leave AF undefined.
#[test]
fn group1_82_byte_results_and_flags_match_widened_math() {
    fn model(op: u8, x: u8, y: u8, cf: bool) -> (u8, u64, u64) {
        let logical = matches!(op, 1 | 4 | 6);
        let subtract = matches!(op, 3 | 5 | 7);
        let carry = i16::from(cf && matches!(op, 2 | 3));
        let calculate = |a: i16, b: i16| {
            if subtract {
                a - b - carry
            } else {
                a + b + carry
            }
        };
        let wide = calculate(i16::from(x), i16::from(y));
        let signed = calculate(i16::from(x as i8), i16::from(y as i8));
        let nibble = calculate(i16::from(x & 15), i16::from(y & 15));
        let result = match op {
            1 => x | y,
            4 => x & y,
            6 => x ^ y,
            _ => wide as u8,
        };
        let mut flags = Flags::empty();
        flags.set(Flags::SF, result >= 128);
        flags.set(Flags::ZF, result == 0);
        flags.set(Flags::PF, result.count_ones().is_multiple_of(2));
        if !logical {
            flags.set(Flags::CF, !(0..=255).contains(&wide));
            flags.set(Flags::OF, !(-128..=127).contains(&signed));
            flags.set(Flags::AF, !(0..=15).contains(&nibble));
        }
        let mut mask = Flags::CF | Flags::OF | Flags::ZF | Flags::SF | Flags::PF;
        mask.set(Flags::AF, !logical);
        (if op == 7 { x } else { result }, flags.bits(), mask.bits())
    }

    let mut e = engine(EngineMode::Mode32);
    let mut rows = 0;
    for op in 0..8 {
        for imm in [0x00, 0x01, 0x0f, 0x5a, 0x7f, 0x80, 0xff] {
            e.memory
                .write_code(CODE, &[0x82, 0xc1 | op << 3, imm])
                .unwrap();
            for x in 0..=255u8 {
                for cf in [false, true] {
                    let mut before =
                        Flags::DF | Flags::SF | Flags::ZF | Flags::PF | Flags::AF | Flags::OF;
                    before.set(Flags::CF, cf);
                    let keep = 0xa5bc_de00;
                    e.reg_write(Register::ECX, keep | u64::from(x));
                    e.reg_write(Register::RFLAGS, before.bits());
                    e.emu_start(CODE, CODE + 3, 0, 1).unwrap();
                    let (cl, flags, mask) = model(op, x, imm, cf);
                    assert_eq!(
                        (
                            e.reg_read(Register::ECX),
                            e.flags_read().bits() & (mask | Flags::DF.bits()),
                            e.reg_read(Register::RIP)
                        ),
                        (keep | u64::from(cl), flags | Flags::DF.bits(), CODE + 3),
                        "82 /{op}, CL={x:#04x} imm={imm:#04x} CF={cf}"
                    );
                    rows += 1;
                }
            }
        }
    }
    assert_eq!(rows, 28_672);
}

// Compare the public single-step result with a scalar truth table, including
// flag combinations no single CMP can produce. Each encoding has its own PC.
#[test]
fn mode32_condition_codes_match_every_flag_combination() {
    const SRC: u64 = 0xa123_b456;
    const DST: u64 = 0x54cd_897e;
    let mut e = engine(EngineMode::Mode32);
    for cc in 0..16u8 {
        for (form, code) in [
            vec![0x70 + cc, 7],
            vec![0x0f, 0x80 + cc, 7, 0, 0, 0],
            vec![0x66, 0x0f, 0x40 + cc, 0xd8],
            vec![0x0f, 0x40 + cc, 0xd8],
            vec![0x0f, 0x90 + cc, 0xc3],
        ]
        .into_iter()
        .enumerate()
        {
            let pc = CODE + (u64::from(cc) * 5 + form as u64) * 16;
            e.memory.write(pc, &code).unwrap();
            for bits in 0..32u8 {
                let [cf, pf, zf, sf, of] = [1, 2, 4, 8, 16].map(|mask| bits & mask != 0);
                let bases = [of, cf, zf, cf || zf, sf, pf, sf != of, zf || sf != of];
                let take = bases[usize::from(cc / 2)] ^ (cc & 1 != 0);
                let flags = 0x612 // also preserve AF, DF and IF
                    | u64::from(cf)
                    | (u64::from(pf) << 2)
                    | (u64::from(zf) << 6)
                    | (u64::from(sf) << 7)
                    | (u64::from(of) << 11);
                e.reg_write(Register::RFLAGS, flags);
                e.reg_write(Register::RAX, SRC);
                e.reg_write(Register::RBX, DST);
                e.emu_start(pc, 0, 0, 1).unwrap();
                let dst = match form {
                    2 if take => (DST & !0xffff) | (SRC & 0xffff),
                    3 if take => SRC,
                    4 => (DST & !0xff) | u64::from(take),
                    _ => DST,
                };
                let next = pc + code.len() as u64 + if form < 2 && take { 7 } else { 0 };
                assert_eq!(
                    [
                        Register::RIP,
                        Register::RBX,
                        Register::RAX,
                        Register::RFLAGS
                    ]
                    .map(|r| e.reg_read(r)),
                    [next, dst, SRC, flags],
                    "condition {cc:#x}, form {form}, flags {flags:#x}"
                );
            }
        }
    }
}
