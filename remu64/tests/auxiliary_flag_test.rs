//! Regression tests for the auxiliary-carry flag (AF) and for EFLAGS' reserved
//! bit / initial state.
//!
//! AF was previously never computed — only ever `.remove()`d — so it carried
//! stale values in from unrelated earlier instructions. That matters because
//! VMProtect's PUSHFD/POPFD handlers capture and restore the real EFLAGS as a
//! VM value, so a wrong AF is observable in devirtualized output.
//!
//! Reference semantics (Intel SDM Vol. 1 §3.4.3.1): AF is the carry out of, or
//! borrow into, bit 3 — i.e. `AF = (DEST ^ SRC ^ RESULT) bit 4`. The same
//! expression covers ADD/SUB/ADC/SBB/INC/DEC/CMP/NEG, because RESULT already
//! includes any incoming carry.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;

fn run(code: &[u8], steps: usize, setup: impl FnOnce(&mut Engine<remu64::OwnedMemory>)) -> Flags {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0x7800);
    setup(&mut engine);
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, steps).unwrap();
    engine.flags_read()
}

#[test]
fn add_sets_af_on_carry_out_of_bit_three() {
    // add al, 1 with al = 0x0F -> 0x10. 0x0F ^ 0x01 ^ 0x10 = 0x1E, bit 4 set.
    assert!(run(&[0x04, 0x01], 1, |e| e.reg_write(Register::RAX, 0x0F)).contains(Flags::AF));
}

#[test]
fn add_clears_af_without_carry_out_of_bit_three() {
    // add al, 1 with al = 0x0E -> 0x0F. 0x0E ^ 0x01 ^ 0x0F = 0x00.
    assert!(!run(&[0x04, 0x01], 1, |e| e.reg_write(Register::RAX, 0x0E)).contains(Flags::AF));
}

#[test]
fn add_af_is_independent_of_operand_width() {
    // add eax, 1 with eax = 0x0000_000F -> AF is still about bit 3.
    assert!(run(&[0x83, 0xC0, 0x01], 1, |e| e.reg_write(Register::RAX, 0x0F)).contains(Flags::AF));
    assert!(!run(&[0x83, 0xC0, 0x01], 1, |e| e.reg_write(Register::RAX, 0x1E)).contains(Flags::AF));
}

#[test]
fn sub_sets_af_on_borrow_into_bit_three() {
    // sub al, 1 with al = 0x10 -> 0x0F. 0x10 ^ 0x01 ^ 0x0F = 0x1E.
    assert!(run(&[0x2C, 0x01], 1, |e| e.reg_write(Register::RAX, 0x10)).contains(Flags::AF));
}

#[test]
fn sub_clears_af_without_borrow() {
    // sub al, 1 with al = 0x11 -> 0x10. 0x11 ^ 0x01 ^ 0x10 = 0x00.
    assert!(!run(&[0x2C, 0x01], 1, |e| e.reg_write(Register::RAX, 0x11)).contains(Flags::AF));
}

#[test]
fn cmp_sets_af_like_sub() {
    // cmp al, 1 with al = 0x10
    assert!(run(&[0x3C, 0x01], 1, |e| e.reg_write(Register::RAX, 0x10)).contains(Flags::AF));
}

#[test]
fn inc_and_dec_set_af() {
    // inc al with al = 0x0F
    assert!(run(&[0xFE, 0xC0], 1, |e| e.reg_write(Register::RAX, 0x0F)).contains(Flags::AF));
    // dec al with al = 0x10
    assert!(run(&[0xFE, 0xC8], 1, |e| e.reg_write(Register::RAX, 0x10)).contains(Flags::AF));
    // inc al with al = 0x01 -> 0x02, no aux carry
    assert!(!run(&[0xFE, 0xC0], 1, |e| e.reg_write(Register::RAX, 0x01)).contains(Flags::AF));
}

#[test]
fn adc_includes_the_incoming_carry_in_af() {
    // stc ; adc al, 0 with al = 0x0F -> 0x10, so AF must be set even though
    // the source operand alone would not have carried out of bit 3.
    assert!(run(&[0xF9, 0x14, 0x00], 2, |e| e.reg_write(Register::RAX, 0x0F)).contains(Flags::AF));
}

#[test]
fn sbb_includes_the_incoming_borrow_in_af() {
    // stc ; sbb al, 0 with al = 0x10 -> 0x0F, AF set.
    assert!(run(&[0xF9, 0x1C, 0x00], 2, |e| e.reg_write(Register::RAX, 0x10)).contains(Flags::AF));
}

#[test]
fn neg_sets_af_like_sub_from_zero() {
    // neg al with al = 1 -> 0xFF; 0 ^ 0x01 ^ 0xFF = 0xFE, bit 4 set.
    assert!(run(&[0xF6, 0xD8], 1, |e| e.reg_write(Register::RAX, 0x01)).contains(Flags::AF));
    // neg al with al = 0 -> 0, no borrow at all.
    assert!(!run(&[0xF6, 0xD8], 1, |e| e.reg_write(Register::RAX, 0x00)).contains(Flags::AF));
}

#[test]
fn af_does_not_carry_over_between_instructions() {
    // add al,1 (al=0x0F) sets AF; the following add (0x10+1) must clear it.
    let flags = run(&[0x04, 0x01, 0x04, 0x01], 2, |e| {
        e.reg_write(Register::RAX, 0x0F)
    });
    assert!(
        !flags.contains(Flags::AF),
        "AF must be recomputed per instruction, not left stale"
    );
}

/// **The one assertion in this file about a flag the SDM does not define.**
///
/// `AND`/`OR`/`XOR`/`TEST` clear CF and OF and set SF, ZF and PF from the
/// result; *"the state of the AF flag is undefined"*. So this pins a choice
/// rather than a rule, and the choice was checked against the machine rather
/// than assumed — P1.15 ran all three on this host with AF seeded to 1 first,
/// which is the only shape that distinguishes "cleared" from "left alone":
///
/// ```text
/// and  (AF seeded 1): CF=0 PF=1 AF=0 ZF=0 SF=0 OF=0
/// or   (AF seeded 1): CF=0 PF=1 AF=0 ZF=0 SF=1 OF=0
/// test (AF seeded 1): CF=0 PF=1 AF=0 ZF=0 SF=0 OF=0
/// ```
///
/// remu64 agrees with the silicon, and the differential oracle is right to say
/// nothing (`alu_forms.rs` leaves AF out of `defined` for this family). If a
/// future change makes this fail, that is a decision about an undefined flag to
/// be argued, not a regression to be reverted.
#[test]
fn logical_ops_clear_af() {
    // add al,1 with al=0x0F sets AF; the AND that follows must clear it.
    let flags = run(&[0x04, 0x01, 0x24, 0xFF], 2, |e| {
        e.reg_write(Register::RAX, 0x0F)
    });
    assert!(!flags.contains(Flags::AF));
}

// ------------------------------------------------------------- EFLAGS state

#[test]
fn fresh_engine_starts_with_the_architectural_default_eflags() {
    let engine = Engine::new(EngineMode::Mode32);
    assert_eq!(
        engine.flags_read().bits(),
        0x202,
        "a thread starts with the reserved bit 1 and IF set"
    );
}

#[test]
fn pushfd_reports_the_reserved_bit_as_set() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0x7800);
    engine.memory.write(CODE, &[0x9C]).unwrap(); // pushfd
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let mut buf = [0u8; 4];
    engine
        .memory
        .read(engine.reg_read(Register::RSP), &mut buf)
        .unwrap();
    let value = u32::from_le_bytes(buf);
    assert_eq!(value & 0x2, 0x2, "EFLAGS bit 1 is hardwired to 1");
}

#[test]
fn popfd_cannot_clear_the_reserved_bit() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0x7800);
    // Stack holds an EFLAGS image with bit 1 clear; POPFD must still read 1.
    engine
        .memory
        .write(0x7800, &0x0000_0000u32.to_le_bytes())
        .unwrap();
    engine.memory.write(CODE, &[0x9D]).unwrap(); // popfd
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(engine.flags_read().bits() & 0x2, 0x2);
}

#[test]
fn popfd_still_restores_the_status_flags() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0x7800);
    // CF | PF | ZF | SF set.
    engine
        .memory
        .write(0x7800, &0x0000_00C5u32.to_le_bytes())
        .unwrap();
    engine.memory.write(CODE, &[0x9D]).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    let flags = engine.flags_read();
    assert!(flags.contains(Flags::CF));
    assert!(flags.contains(Flags::PF));
    assert!(flags.contains(Flags::ZF));
    assert!(flags.contains(Flags::SF));
}

/// Independent reference for the five flags owned by INC/DEC. Exercise every
/// byte and the carry, sign and wrap boundaries of all three wider operands.
#[test]
fn inc_dec_register_result_and_flags_across_widths() {
    const OWNED: u64 = 0x08d4; // OF, SF, ZF, AF, PF
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    for bits in [8u32, 16, 32, 64] {
        let modulus = 1i128 << bits;
        let sign = modulus / 2;
        let mask = (modulus - 1) as u64;
        let values = if bits == 8 {
            (0..=255).collect::<Vec<u64>>()
        } else {
            [
                0,
                1,
                15,
                16,
                255,
                256,
                sign - 1,
                sign,
                sign + 1,
                modulus - 2,
                modulus - 1,
            ]
            .map(|x| x as u64)
            .to_vec()
        };
        for delta in [-1i128, 1] {
            let reg = if delta == 1 { 0xc0 } else { 0xc8 };
            let code: &[u8] = match bits {
                8 => &[0xfe, reg],
                16 => &[0x66, 0xff, reg],
                32 => &[0xff, reg],
                64 => &[0x48, 0xff, reg],
                _ => unreachable!(),
            };
            e.memory.write(CODE, code).unwrap();
            for &v in &values {
                let raw = i128::from(v);
                let signed = if raw >= sign { raw - modulus } else { raw };
                let next = (raw + delta).rem_euclid(modulus) as u64;
                let dst = (0xa55a_c33c_f00f_beefu64 & !mask) | v;
                let whole = if bits < 32 { dst & !mask | next } else { next };
                let aux = if delta == 1 {
                    v % 16 == 15
                } else {
                    v % 16 == 0
                };
                // Toggle on each one, instead of using the engine's population count.
                let parity = (0..8).fold(true, |even, b| even ^ ((next >> b) & 1 != 0));
                let mut flags = 0;
                for (bit, on) in [
                    (0x800, !(-sign..sign).contains(&(signed + delta))),
                    (0x80, i128::from(next) >= sign),
                    (0x40, next == 0),
                    (0x10, aux),
                    (4, parity),
                ] {
                    if on {
                        flags |= bit;
                    }
                }
                for carry in [0, 1] {
                    for old in [0, OWNED] {
                        e.reg_write(Register::RAX, dst);
                        e.reg_write(Register::RFLAGS, 0x602 | carry | old);
                        let entry = e.reg_read(Register::RFLAGS);
                        e.emu_start(CODE, CODE + code.len() as u64, 0, 1).unwrap();
                        assert_eq!(
                            (
                                e.reg_read(Register::RAX),
                                e.reg_read(Register::RFLAGS),
                                e.reg_read(Register::RIP)
                            ),
                            (whole, (entry & !OWNED) | flags, CODE + code.len() as u64),
                            "bits={bits} delta={delta} operand={v:#x} entry={entry:#x}"
                        );
                    }
                }
            }
        }
    }
}
