//! Regression tests for the x87 instructions whose effect is on the FPU's
//! control/status/tag state or its memory image, rather than a comparable
//! `ST` value — see `tests/differential/x87.rs`'s module doc for why
//! `FNCLEX` is hand-written here instead of run through the oracle. The other
//! five that sentence used to name -- `FNINIT`, `FDECSTP`, `FINCSTP`, `FFREE`
//! and `FXSAVE` -- have since been covered there as well, and that module doc
//! now says so in the past tense; this file is a second opinion on them rather
//! than the only one.
//!
//! Also covers the two changes that only show up through `FpuState` directly
//! rather than through a value on the stack: `FIST`/`FISTP` now round by the
//! control word's RC field (bits 10-11) instead of being pinned to
//! nearest-ties-to-even, and `FXSAVE`'s image is checked both byte-for-byte
//! at the offsets `FXRSTOR` reads and by round-tripping through it.
//!
//! Reference semantics:
//!
//! * Intel SDM Vol. 2 "FINIT/FNINIT": resets FCW to 0x037F, FSW to 0, the tag
//!   word to 0xFFFF (every register empty) and TOP to 0.
//! * Intel SDM Vol. 2 "FCLEX/FNCLEX": `FPUStatusWord[0:7] <- 0` *and*
//!   `FPUStatusWord[15] <- 0` — the six exception flags, the exception-summary
//!   flag, the stack-fault flag **and the busy bit B**, which is nine bits and
//!   not eight. This entry said "bits 0-7" while the test below asserted the
//!   busy bit as well; the busy bit is the half that was once wrong in the
//!   engine, so leaving it out of the reference sentence is how it got there.
//!   TOP and the condition codes are left alone.
//! * Intel SDM Vol. 2 "FINCSTP/FDECSTP": step TOP by one, mod 8, "does not
//!   affect the tag for the previous top-of-stack register" or the value in
//!   any register — no data movement at all, only the pointer.
//! * Intel SDM Vol. 2 "FFREE": sets the tag for `ST(i)` to empty (11) without
//!   changing the register's contents.
//! * Intel SDM Vol. 2 "FXSAVE"/"FXRSTOR": the 512-byte legacy image, with FCW
//!   at +0, FSW at +2, the abridged (one bit per *physical* register) tag
//!   word at +4, MXCSR at +24, the eight `ST(i)` slots (in top-relative
//!   order) at +32 with a 16-byte stride, and XMM0-XMM15 at +160.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, 0x1_0000);
    engine
}

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    f(&mut a).expect("assemble");
    a.assemble(CODE).expect("encode")
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8], count: usize) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, count).unwrap();
}

// ------------------------------------------------------------------ fninit

#[test]
fn fninit_resets_control_status_tag_and_top() {
    let mut engine = engine();
    // Dirty every piece of state fninit is responsible for resetting first,
    // so a handler that only clears some of them still fails. The control word
    // was *not* dirtied until P1.15: a fresh engine already reports 0x037F, so
    // the FCW assertion below could not fail and a handler that never touched
    // the control word passed it.
    engine.cpu.fpu.control_word = 0x0F7F;
    engine.cpu.fpu.status_word = 0xFFFF;
    let code = assemble(|a| {
        a.fld1()?; // pushes: TOP moves off 0, a tag becomes non-empty.
        a.fninit()
    });
    run(&mut engine, &code, 2);

    assert_eq!(engine.cpu.fpu.control_word, 0x037F);
    assert_eq!(engine.cpu.fpu.status_word, 0);
    assert_eq!(engine.cpu.fpu.tag_word, 0xFFFF);
    assert_eq!(engine.cpu.fpu.top, 0);
}

// ------------------------------------------------------------------ fnclex

#[test]
fn fnclex_clears_only_the_exception_bits() {
    let mut engine = engine();
    // Every status-word bit set, including ones fnclex must leave alone
    // (TOP, the condition codes): only bits 0-7 may come back clear.
    engine.cpu.fpu.status_word = 0xFFFF;
    let code = assemble(|a| a.fnclex());
    run(&mut engine, &code, 1);

    assert_eq!(
        engine.cpu.fpu.status_word, 0x7F00,
        "fnclex clears bits 0-7 **and bit 15**, the busy bit, and nothing else. This assertion said 0xFF00 and agreed with an engine that left bit 15 alone; the SDM's operation is `FPUStatusWord[0:7] <- 0` *and* `FPUStatusWord[15] <- 0`. Neither the test nor the implementation's doc comment mentioned the busy bit, so the three of them were consistent with each other and wrong together."
    );
}

// ------------------------------------------------------- fdecstp / fincstp

#[test]
fn fdecstp_and_fincstp_step_top_without_retagging() {
    let mut engine = engine();
    run(&mut engine, &assemble(|a| a.fld1()), 1); // TOP: 0 -> 7
    let tag_before = engine.cpu.fpu.tag_word;

    run(&mut engine, &assemble(|a| a.fdecstp()), 1);
    assert_eq!(engine.cpu.fpu.top, 6, "fdecstp steps TOP back by one");
    assert_eq!(
        engine.cpu.fpu.tag_word, tag_before,
        "fdecstp must not touch any tag"
    );

    run(&mut engine, &assemble(|a| a.fincstp()), 1);
    assert_eq!(engine.cpu.fpu.top, 7);
    run(&mut engine, &assemble(|a| a.fincstp()), 1);
    assert_eq!(engine.cpu.fpu.top, 0, "fincstp wraps mod 8, 7 -> 0");
    assert_eq!(
        engine.cpu.fpu.tag_word, tag_before,
        "fincstp must not touch any tag either"
    );
}

// ------------------------------------------------------------------- ffree

#[test]
fn ffree_marks_the_register_empty_without_changing_its_value() {
    let mut engine = engine();
    engine.memory.write(DATA, &2.0f64.to_le_bytes()).unwrap();
    engine.reg_write(Register::RAX, DATA);
    let code = assemble(|a| {
        a.fld1()?; // ST0 = 1.0, TOP = 7
        a.fld(qword_ptr(rax))?; // ST0 = 2.0, ST1 = 1.0, TOP = 6
        a.ffree(st1)
    });
    run(&mut engine, &code, 3);

    assert_eq!(
        engine.cpu.fpu.read_st_f64(1),
        1.0,
        "ffree must not change the register's value"
    );
    // TOP is 6 after the two pushes, so ST(1) is physical register 7. Written
    // out rather than fetched from `st_index`: computing the expected index
    // with the implementation's own ST->physical mapping makes a systematically
    // wrong mapping invisible here, which is the one thing this assertion is
    // for.
    assert_eq!(
        engine.cpu.fpu.top, 6,
        "two pushes from TOP=0 leave TOP at 6"
    );
    assert_eq!(
        (engine.cpu.fpu.tag_word >> (7 * 2)) & 0b11,
        0b11,
        "ffree must mark physical register 7 -- ST(1) at TOP=6 -- empty"
    );
}

// -------------------------------------------------------- fist rounding

#[test]
fn fist_rounds_by_the_control_words_rc_field() {
    // Each pair's value is chosen so that particular RC disagrees with
    // round-to-nearest — a decoder that ignored RC (or read the wrong bits)
    // would produce the nearest-ties-even answer for every one of these.
    let cases: [(u16, f64, i32); 8] = [
        (0b00, 2.5, 2),   // nearest, ties to even
        (0b00, -2.5, -2), // nearest, ties to even
        (0b01, 2.7, 2),   // toward -infinity
        (0b01, -2.3, -3), // toward -infinity
        (0b10, 2.3, 3),   // toward +infinity
        (0b10, -2.7, -2), // toward +infinity
        (0b11, 2.9, 2),   // toward zero
        (0b11, -2.9, -2), // toward zero
    ];
    for (rc, value, expected) in cases {
        let mut engine = engine();
        // All exceptions masked (bits 0-5), RC in bits 10-11, everything
        // else at its power-up default.
        engine.cpu.fpu.control_word = 0x003F | (rc << 10);
        engine.memory.write(DATA, &value.to_le_bytes()).unwrap();
        engine.reg_write(Register::RAX, DATA);
        let code = assemble(|a| {
            a.fld(qword_ptr(rax))?;
            a.fistp(dword_ptr(rax + 8i32))
        });
        run(&mut engine, &code, 2);

        let stored = engine.memory.read_u32(DATA + 8).unwrap() as i32;
        assert_eq!(
            stored, expected,
            "rc={rc:02b} value={value}: expected {expected}, got {stored}"
        );
    }
}

// ---------------------------------------------------------------- fxsave

/// FXSAVE lays out ST(0) as 80-bit extended at offset 32, in the register
/// stack's `ST(i)` order rather than physical-register order, and its
/// abridged tag byte at offset 4 is one bit per *physical* register.
#[test]
fn fxsave_stores_st0_as_80_bit_extended_with_the_abridged_tag_word() {
    let mut engine = engine();
    engine.memory.write(DATA, &1.5f64.to_le_bytes()).unwrap();
    engine.reg_write(Register::RAX, DATA); // fld source
    engine.reg_write(Register::RBX, DATA + 0x200); // fxsave image
    let code = assemble(|a| {
        a.fld(qword_ptr(rax))?; // TOP: 0 -> 7, physical register 7 holds 1.5
        a.fxsave(ptr(rbx))
    });
    run(&mut engine, &code, 2);

    // 1.5 as 80-bit extended: significand 0xC000_0000_0000_0000 (the
    // explicit integer bit plus 0.5), biased exponent 0x3FFF — the same
    // pattern `x87_test.rs`'s FSTP m80fp case pins.
    let mut st0_bytes = [0u8; 10];
    engine
        .memory
        .read(DATA + 0x200 + 32, &mut st0_bytes)
        .unwrap();
    assert_eq!(
        st0_bytes,
        [0, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0x3F],
        "ST(0) must be widened to 80-bit extended at offset 32"
    );

    let ftw = engine.memory.read_u8(DATA + 0x200 + 4).unwrap();
    assert_eq!(
        ftw, 0x80,
        "one fld leaves TOP=7, so only physical register 7 is non-empty"
    );
}

/// The MXCSR and XMM state FXRSTOR actually reads back — a genuine
/// save/clobber/restore round trip, through the same 512-byte image the
/// previous test pins the ST(0)/FTW offsets of.
#[test]
fn fxsave_fxrstor_round_trips_mxcsr_and_xmm() {
    let mut engine = engine();
    engine.cpu.mxcsr = 0x5A5A;
    engine.xmm_write(Register::XMM0, 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00);
    engine.xmm_write(Register::XMM15, 0xFEDC_BA98_7654_3210_0123_4567_89AB_CDEF);
    engine.reg_write(Register::RAX, DATA);

    run(&mut engine, &assemble(|a| a.fxsave(ptr(rax))), 1);

    // Clobber the live state so the restore is proven to have moved data,
    // not to have found it already there.
    engine.cpu.mxcsr = 0;
    engine.xmm_write(Register::XMM0, 0);
    engine.xmm_write(Register::XMM15, 0);

    run(&mut engine, &assemble(|a| a.fxrstor(ptr(rax))), 1);

    assert_eq!(engine.cpu.mxcsr, 0x5A5A);
    assert_eq!(
        engine.xmm_read(Register::XMM0),
        0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00
    );
    assert_eq!(
        engine.xmm_read(Register::XMM15),
        0xFEDC_BA98_7654_3210_0123_4567_89AB_CDEF
    );
}

/// The x87 half of the round trip, which `FXRSTOR` used to drop on the floor:
/// it restored MXCSR and the XMM registers and left the FPU exactly as it
/// found it, so `FXSAVE` followed by `FXRSTOR` silently lost the whole
/// register stack.
///
/// Everything is clobbered to a *different* value before the restore, so a
/// handler that skips a field fails rather than finding the right answer
/// already in place. TOP is set to a third value again, because it travels
/// inside the status word rather than in a field of its own and is the piece
/// most easily lost.
#[test]
fn fxsave_fxrstor_round_trips_the_x87_stack_control_and_tag_words() {
    let mut engine = engine();
    engine.reg_write(Register::RAX, DATA);
    engine.reg_write(Register::RBX, DATA + 0x200);

    // Three pushes: TOP lands on 5, physical registers 5, 6 and 7 hold
    // ST(0), ST(1) and ST(2), and the other five stay empty.
    for (i, value) in [1.5f64, -0.0, f64::INFINITY].iter().enumerate() {
        engine
            .memory
            .write(DATA + i as u64 * 8, &value.to_le_bytes())
            .unwrap();
    }
    let code = assemble(|a| {
        a.fld(qword_ptr(rax + 16i32))?; // -> ST(2) after the next two
        a.fld(qword_ptr(rax + 8i32))?;
        a.fld(qword_ptr(rax))?;
        a.fxsave(ptr(rbx))
    });
    run(&mut engine, &code, 4);

    let saved_tag = engine.cpu.fpu.tag_word;
    assert_eq!(engine.cpu.fpu.top, 5, "three pushes must leave TOP at 5");

    // Clobber every field the image carries, each to something the restore
    // cannot arrive at by accident.
    engine.cpu.fpu.st_regs = [remu64::F80::from_bytes([0xDE; 10]); 8];
    engine.cpu.fpu.top = 2;
    engine.cpu.fpu.control_word = 0x0000;
    engine.cpu.fpu.status_word = 0x00FF;
    engine.cpu.fpu.tag_word = 0x0000;

    run(&mut engine, &assemble(|a| a.fxrstor(ptr(rbx))), 1);

    assert_eq!(
        engine.cpu.fpu.top, 5,
        "TOP must come back out of FSW[13:11]"
    );
    assert_eq!(engine.cpu.fpu.control_word, 0x037F, "FCW is at offset 0");
    assert_eq!(
        engine.cpu.fpu.status_word & 0x3800,
        0,
        "TOP is held in `fpu.top`, not in FSW[13:11], so the restore must split it out of the stored word rather than leave it there. This is a claim about this engine's representation and not about the architecture, where FSW[13:11] *is* TOP -- see `fnstsw_reports_the_top_a_restore_installed` below for the guest-visible half, which is the one the SDM fixes."
    );
    assert_eq!(engine.cpu.fpu.read_st_f64(0), 1.5);
    assert!(
        engine.cpu.fpu.read_st_f64(1) == 0.0 && engine.cpu.fpu.read_st_f64(1).is_sign_negative(),
        "ST(1) must come back as -0.0, sign and all"
    );
    assert_eq!(engine.cpu.fpu.read_st_f64(2), f64::INFINITY);
    assert_eq!(
        engine.cpu.fpu.tag_word, saved_tag,
        "the abridged byte says only empty/not-empty; the two-bit tags are rebuilt from the values, which must reproduce the saved word"
    );
}

/// **The guest-visible half of the restore's TOP handling**, and the reason it
/// needs its own test.
///
/// This engine keeps TOP in `FpuState::top` rather than in FSW bits 13:11, so
/// the round-trip test above can only assert the *split* — an internal fact.
/// Architecturally FSW[13:11] **is** TOP, `FXRSTOR` loads FSW from offset +2 of
/// the image, and `FNSTSW AX` hands the whole word back. So a guest that
/// restores a context and then reads the status word must see the restored TOP
/// in those three bits, and nothing else in the tree checks that: the
/// differential oracle's legacy-save-area sequence fills all eight registers,
/// which leaves TOP at 0 and makes a lost TOP indistinguishable from a kept
/// one, and every other x87 case here reaches TOP through pushes rather than
/// through a restore.
///
/// The image is hand-built so the value is not one this engine could arrive at
/// by accident: TOP = 5 with a nonzero condition-code field beside it, into an
/// engine whose TOP is 2 before the restore.
#[test]
fn fnstsw_reports_the_top_a_restore_installed() {
    let mut engine = engine();
    engine.reg_write(Register::RBX, DATA + 0x200);

    // FCW default; FSW = TOP(5) << 11 | C0 | C3, i.e. 0x2800 | 0x4001.
    const RESTORED_FSW: u16 = (5 << 11) | 0x4000 | 0x0001;
    let mut image = [0u8; 512];
    image[0..2].copy_from_slice(&0x037Fu16.to_le_bytes());
    image[2..4].copy_from_slice(&RESTORED_FSW.to_le_bytes());
    image[4] = 0b0000_0000; // every register empty
    engine.memory.write(DATA + 0x200, &image).unwrap();

    engine.cpu.fpu.top = 2;
    engine.reg_write(Register::RAX, 0xFFFF_FFFF_FFFF_FFFF);

    // fxrstor [rbx] ; fnstsw ax
    let code = assemble(|a| {
        a.fxrstor(ptr(rbx))?;
        a.fnstsw(ax)
    });
    run(&mut engine, &code, 2);

    let sw = engine.reg_read(Register::AX) as u16;
    assert_eq!(
        (sw >> 11) & 0b111,
        5,
        "FSW[13:11] is TOP, and FXRSTOR loaded 5 into it; FNSTSW must report it"
    );
    assert_eq!(
        sw & 0x4001,
        0x4001,
        "and the condition codes beside it must survive the same trip"
    );
}

/// FXRSTOR64 is the encoding 64-bit code actually emits, and it was the one
/// with no dispatch arm while plain FXRSTOR had one. It differs only in the
/// width of the FIP/FDP fields this engine models neither of, so it must
/// restore exactly what FXRSTOR restores from the same image.
#[test]
fn fxrstor64_restores_the_same_image_as_fxrstor() {
    let mut engine = engine();
    engine.cpu.mxcsr = 0x1F80;
    engine.reg_write(Register::RAX, DATA);
    engine.reg_write(Register::RBX, DATA + 0x200);
    engine.memory.write(DATA, &2.5f64.to_le_bytes()).unwrap();
    engine.xmm_write(Register::XMM3, 0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100);

    let code = assemble(|a| {
        a.fld(qword_ptr(rax))?;
        a.fxsave64(ptr(rbx))
    });
    run(&mut engine, &code, 2);

    engine.cpu.fpu = Default::default();
    engine.cpu.mxcsr = 0;
    engine.xmm_write(Register::XMM3, 0);

    run(&mut engine, &assemble(|a| a.fxrstor64(ptr(rbx))), 1);

    assert_eq!(engine.cpu.fpu.top, 7);
    assert_eq!(engine.cpu.fpu.read_st_f64(0), 2.5);
    assert_eq!(engine.cpu.mxcsr, 0x1F80);
    assert_eq!(
        engine.xmm_read(Register::XMM3),
        0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100
    );
}

/// An image whose abridged tag byte says a register is empty must leave that
/// register tagged empty, whatever value sits in its slot. Without this the
/// restore would report eight live registers for every image, since
/// `write_st` derives a tag from the value it stores and no value is
/// "empty".
#[test]
fn fxrstor_marks_registers_the_abridged_tag_calls_empty() {
    let mut engine = engine();
    engine.reg_write(Register::RBX, DATA + 0x200);

    // A hand-built image: default FCW, TOP = 0, and an abridged tag byte
    // claiming only physical register 0 is live. Every ST slot is left zero,
    // which `tag_for` would otherwise call "zero" (01) rather than empty.
    let mut image = [0u8; 512];
    image[0..2].copy_from_slice(&0x037Fu16.to_le_bytes());
    image[2..4].copy_from_slice(&0u16.to_le_bytes());
    image[4] = 0b0000_0001;
    engine.memory.write(DATA + 0x200, &image).unwrap();

    run(&mut engine, &assemble(|a| a.fxrstor(ptr(rbx))), 1);

    assert_eq!(
        engine.cpu.fpu.tag_word, 0xFFFD,
        "register 0 tags 01 (zero) from its value; 1-7 must tag 11 (empty)"
    );
}

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2")
))]
#[path = "common/x87_div_status.rs"]
mod div_status;

// Sticky does not mean "last exception". Make DE first by loading a binary32
// subnormal, then cause ZE on a reverse divide of that subnormal by zero.
// Neither this division nor a later exact division is allowed to erase DE.
#[test]
fn zero_divide_preserves_an_older_denormal_until_fnclex() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e: Engine<remu64::OwnedMemory> = Engine::new(mode);
        e.memory.map(CODE, 4096, Permission::ALL).unwrap();
        e.memory
            .map(DATA, 4096, Permission::READ | Permission::WRITE)
            .unwrap();
        e.reg_write(Register::RAX, DATA);
        e.memory.write(DATA, &1u32.to_le_bytes()).unwrap();
        let code = [
            0xdb, 0xe3, 0xd9, 0x00, 0xdd, 0xd8, // FNINIT; FLD m32; FSTP ST(0)
            0xd9, 0xee, 0xd8, 0x38, // FLDZ; FDIVR m32 (mem / ST0)
            0xd9, 0xe8, 0xd9, 0xe8, 0xde, 0xf9, // 1 / 1, pop
            0xdb, 0xe2, // FNCLEX
        ];
        e.memory.write_code(CODE, &code).unwrap();
        let mut start = CODE;
        for (end, bits) in [(6, 2), (10, 6), (16, 6), (18, 0)] {
            e.emu_start(start, CODE + end, 0, 8).unwrap();
            assert_eq!(e.cpu.fpu.status_word & 7, bits, "{mode:?} at byte {end}");
            start = CODE + end;
        }
    }
}
