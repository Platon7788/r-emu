//! Regression tests for the bugs the differential oracle (`tests/differential`)
//! found against the host CPU.
//!
//! Each expectation here is derived by hand from the Intel SDM rather than
//! copied from what the hardware happened to return, so these stand on their
//! own as a statement of intent — the differential harness proves the *same*
//! facts by a completely different route.
//!
//! The unifying theme of the first two groups is a rule that is easy to state
//! and easy to forget: in 64-bit mode, **any write to a 32-bit register zeroes
//! bits 63:32**, and several instructions perform that write even when they
//! appear to do nothing at all.

use iced_x86::code_asm::*;
use remu64::memory::MemoryTrait as _;
use remu64::{Engine, EngineMode, Flags, OwnedMemory, Permission, Register};

const CODE: u64 = 0x1000;

fn asm(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    f(&mut a).unwrap();
    a.assemble(CODE).unwrap()
}

/// Run one instruction with the given starting registers and flags.
fn run(
    code: &[u8],
    flags: Flags,
    setup: impl FnOnce(&mut Engine<OwnedMemory>),
) -> Engine<OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    setup(&mut engine);
    engine.reg_write(Register::RFLAGS, flags.bits());
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();
    engine
}

// ---------------------------------------------------------------------------
// CMOVcc with a 32-bit operand size
//
// SDM Vol. 2 "CMOVcc": the destination is a register, and in 64-bit mode a
// 32-bit operand size zeroes the upper 32 bits of that register. That happens
// on the *instruction*, not on the move, so it applies equally when the
// condition is false and no data is transferred. Implementing "condition
// false" as "do nothing" leaves the old upper half in place.
// ---------------------------------------------------------------------------

#[test]
fn cmov32_zero_extends_when_condition_is_false() {
    // cmovbe eax, ebx with CF=0, ZF=0 -> below-or-equal is false, no move.
    // RAX must still be truncated to its low 32 bits.
    let engine = run(&asm(|a| a.cmovbe(eax, ebx)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0xAAAA_AAAA_AAAA_AAAA);
        e.reg_write(Register::RBX, 0x1111_1111_1111_1111);
    });
    assert_eq!(
        engine.reg_read(Register::RAX),
        0x0000_0000_AAAA_AAAA,
        "a 32-bit CMOV zeroes bits 63:32 even when the condition is false"
    );
}

#[test]
fn cmov32_zero_extends_when_condition_is_true() {
    // Same instruction, CF=1 -> below-or-equal holds, EBX moves into EAX and
    // the upper half is zeroed by the same rule.
    let engine = run(&asm(|a| a.cmovbe(eax, ebx)), Flags::CF, |e| {
        e.reg_write(Register::RAX, 0xAAAA_AAAA_AAAA_AAAA);
        e.reg_write(Register::RBX, 0x1111_1111_2222_2222);
    });
    assert_eq!(engine.reg_read(Register::RAX), 0x0000_0000_2222_2222);
}

#[test]
fn cmov64_leaves_destination_untouched_when_condition_is_false() {
    // The zero-extension rule is specific to a 32-bit operand size; the 64-bit
    // form really must change nothing.
    let engine = run(&asm(|a| a.cmove(rax, rbx)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0xAAAA_AAAA_AAAA_AAAA);
        e.reg_write(Register::RBX, 0x1111_1111_1111_1111);
    });
    assert_eq!(engine.reg_read(Register::RAX), 0xAAAA_AAAA_AAAA_AAAA);
}

#[test]
fn cmov16_preserves_upper_bits_when_condition_is_false() {
    // Nor does it apply to 16-bit destinations, which never clear the rest of
    // the register.
    let engine = run(&asm(|a| a.cmove(ax, bx)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0xAAAA_AAAA_AAAA_AAAA);
        e.reg_write(Register::RBX, 0x1111_1111_1111_1111);
    });
    assert_eq!(engine.reg_read(Register::RAX), 0xAAAA_AAAA_AAAA_AAAA);
}

// ---------------------------------------------------------------------------
// Shifts and rotates with a masked count of zero
//
// SDM: "If the count is 0, the flags are not affected." It does not say the
// destination is not written — the operation is still `DEST <- DEST op 0`, and
// for a 32-bit destination that write is what clears bits 63:32. Treating a
// zero count as an early exit conflates "no flag change" with "no write".
// ---------------------------------------------------------------------------

#[test]
fn shl32_by_zero_zero_extends_but_leaves_flags_alone() {
    // shl eax, cl with CL = 0.
    let engine = run(&asm(|a| a.shl(eax, cl)), Flags::CF | Flags::ZF, |e| {
        e.reg_write(Register::RAX, 0x7802_B642_A3DA_3A9E);
        e.reg_write(Register::RCX, 0);
    });
    assert_eq!(engine.reg_read(Register::RAX), 0x0000_0000_A3DA_3A9E);
    assert!(
        engine.flags_read().contains(Flags::CF | Flags::ZF),
        "a zero-count shift must not disturb the flags"
    );
}

#[test]
fn shl32_by_count_that_masks_to_zero_still_zero_extends() {
    // CL = 0x20. The 32-bit count mask is 0x1F, so the effective count is 0 —
    // but the instruction still executed and still wrote EAX.
    let engine = run(&asm(|a| a.shl(eax, cl)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);
        e.reg_write(Register::RCX, 0x20);
    });
    assert_eq!(engine.reg_read(Register::RAX), 0x0000_0000_FFFF_FFFF);
}

#[test]
fn shrd32_by_count_that_masks_to_zero_still_zero_extends() {
    // SHLD/SHRD mask their count the same way; 0x40 & 0x1F == 0.
    let engine = run(&asm(|a| a.shrd(eax, ebx, cl)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0x5555_5555_5555_5555);
        e.reg_write(Register::RBX, 0xFFFF_FFFF_FFFF_FFFE);
        e.reg_write(Register::RCX, 0x40);
    });
    assert_eq!(engine.reg_read(Register::RAX), 0x0000_0000_5555_5555);
}

#[test]
fn ror32_by_zero_zero_extends() {
    let engine = run(&asm(|a| a.ror(eax, cl)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);
        e.reg_write(Register::RCX, 0x8000);
    });
    assert_eq!(engine.reg_read(Register::RAX), 0x0000_0000_FFFF_FFFF);
}

// ---------------------------------------------------------------------------
// Counts that reach or exceed the operand width
//
// The count mask is 5 bits for byte, word and dword operands, so a byte shift
// can legitimately be asked to shift by 31. The architecture defines the
// result (everything is gone); only CF and OF become undefined.
// ---------------------------------------------------------------------------

#[test]
fn shl8_by_count_above_operand_width_yields_zero() {
    let engine = run(&asm(|a| a.shl(al, cl)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);
        e.reg_write(Register::RCX, 31);
    });
    assert_eq!(
        engine.reg_read(Register::RAX) & 0xFF,
        0,
        "every bit of an 8-bit operand is shifted out by a count of 31"
    );
}

#[test]
fn shr16_by_count_above_operand_width_yields_zero() {
    let engine = run(&asm(|a| a.shr(ax, cl)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);
        e.reg_write(Register::RCX, 31);
    });
    assert_eq!(engine.reg_read(Register::RAX) & 0xFFFF, 0);
}

#[test]
fn sar8_by_count_above_operand_width_yields_the_sign_extension() {
    // An arithmetic right shift saturates at the sign, it does not clear.
    let engine = run(&asm(|a| a.sar(al, cl)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0x80); // AL = 0x80, negative
        e.reg_write(Register::RCX, 31);
    });
    assert_eq!(engine.reg_read(Register::RAX) & 0xFF, 0xFF);
}

#[test]
fn rol16_by_the_operand_width_is_the_identity_but_still_writes_cf() {
    // CL = 16 survives the 0x1F mask, so this is *not* a zero-count case: the
    // rotate happens, lands back where it started, and CF takes bit 0 of the
    // result. Bailing out on `count % width == 0` would skip that CF update.
    let engine = run(&asm(|a| a.rol(ax, cl)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0x0000_0000_0000_8001);
        e.reg_write(Register::RCX, 16);
    });
    assert_eq!(engine.reg_read(Register::RAX) & 0xFFFF, 0x8001);
    assert!(
        engine.flags_read().contains(Flags::CF),
        "ROL sets CF from bit 0 of the result even when the rotation is a no-op"
    );
}

#[test]
fn rcl8_masks_its_count_to_five_bits_not_six() {
    // CL = 0x20. RCL's mask is 0x1F for a byte operand, giving a count of 0 —
    // nothing happens. Masking with 0x3F instead would leave a count of 32,
    // which modulo the 9-bit rotate-through-carry width is a real 5-bit
    // rotation of both the value and CF.
    let engine = run(&asm(|a| a.rcl(al, cl)), Flags::empty(), |e| {
        e.reg_write(Register::RAX, 0x0000_0000_0000_0081);
        e.reg_write(Register::RCX, 0x20);
    });
    assert_eq!(engine.reg_read(Register::RAX) & 0xFF, 0x81);
    assert!(!engine.flags_read().contains(Flags::CF));
}

// ---------------------------------------------------------------------------
// LODSD
//
// SDM Vol. 2 "LODS/LODSB/LODSW/LODSD/LODSQ": the destination of LODSD is EAX,
// and a 32-bit destination is a 32-bit write, so the load clears bits 63:32 of
// RAX like every other one in this file.
//
// The trap is that the rest of the family is *not* a 32-bit write. LODSB writes
// AL and LODSW writes AX, both of which merge into the register they name, and
// LODSQ writes the whole of RAX. Only the doubleword form truncates, so the
// tests below pin the family in both directions: an implementation that merges
// everything and one that truncates everything are equally wrong.
// ---------------------------------------------------------------------------

const DATA: u64 = 0x2000;

/// One LODS form over a known source buffer, with RAX pre-loaded so that any
/// bits the instruction is supposed to leave alone are visibly there afterwards.
fn run_lods(code: &[u8], count: u64) -> Engine<OwnedMemory> {
    run(code, Flags::empty(), |e| {
        e.memory.map(DATA, 0x1000, Permission::ALL).unwrap();
        e.memory
            .write(DATA, &0x8877_6655_4433_2211u64.to_le_bytes())
            .unwrap();
        e.reg_write(Register::RSI, DATA);
        e.reg_write(Register::RCX, count);
        e.reg_write(Register::RAX, 0xAAAA_AAAA_AAAA_AAAA);
    })
}

#[test]
fn lodsd_zero_extends_eax() {
    let engine = run_lods(&asm(|a| a.db(&[0xAD])), 0);
    assert_eq!(
        engine.reg_read(Register::RAX),
        0x0000_0000_4433_2211,
        "LODSD writes EAX, so bits 63:32 are cleared, not preserved"
    );
    assert_eq!(engine.reg_read(Register::RSI), DATA + 4);
}

#[test]
fn rep_lodsd_zero_extends_eax_on_its_last_load() {
    // Two iterations: the second load is the one whose value survives, and the
    // truncation has to happen on it rather than only on the first.
    let engine = run_lods(&asm(|a| a.db(&[0xF3, 0xAD])), 2);
    assert_eq!(
        engine.reg_read(Register::RAX),
        0x0000_0000_8877_6655,
        "the surviving load is the second dword, still zero-extended"
    );
    assert_eq!(engine.reg_read(Register::RCX), 0);
    assert_eq!(engine.reg_read(Register::RSI), DATA + 8);
}

#[test]
fn lodsb_and_lodsw_merge_into_rax() {
    let engine = run_lods(&asm(|a| a.db(&[0xAC])), 0);
    assert_eq!(
        engine.reg_read(Register::RAX),
        0xAAAA_AAAA_AAAA_AA11,
        "LODSB writes AL, which merges — the rest of RAX is untouched"
    );

    let engine = run_lods(&asm(|a| a.db(&[0x66, 0xAD])), 0);
    assert_eq!(
        engine.reg_read(Register::RAX),
        0xAAAA_AAAA_AAAA_2211,
        "LODSW writes AX, which merges"
    );
}

#[test]
fn lodsq_replaces_the_whole_of_rax() {
    let engine = run_lods(&asm(|a| a.db(&[0x48, 0xAD])), 0);
    assert_eq!(engine.reg_read(Register::RAX), 0x8877_6655_4433_2211);
}

// ---------------------------------------------------------------------------
// TZCNT operand width
// ---------------------------------------------------------------------------

#[test]
fn tzcnt32_counts_within_the_operand_not_the_whole_register() {
    // EBX is zero but RBX is not. TZCNT's operand is EBX, so the answer is the
    // operand width, 32 — counting over all 64 bits would report 63.
    let engine = run(&asm(|a| a.tzcnt(eax, ebx)), Flags::empty(), |e| {
        e.reg_write(Register::RBX, 0x8000_0000_0000_0000);
    });
    assert_eq!(engine.reg_read(Register::RAX), 32);
    assert!(
        engine.flags_read().contains(Flags::CF),
        "CF reports a zero source"
    );
    assert!(
        !engine.flags_read().contains(Flags::ZF),
        "the count is 32, so the result is not zero and ZF is clear"
    );
}
