//! Regression tests for the x87 FPU subset: `fld`, `fst`/`fstp`, `fld1`,
//! `fldz`, `fldcw`, `fnstcw`, `fnstsw` and `fnstenv`.
//!
//! Motivation: the engine had `FpuState` and a lone `fnstcw` but no way to get
//! a value *into* the FPU stack, and no FPU instruction pointer at all — so
//! the `fnstenv`-based `GetEIP` idiom every packer generation uses could not
//! be emulated.
//!
//! Reference semantics:
//!
//! * Intel SDM Vol. 2 "FLD"/"FST/FSTP": FLD pushes (TOP decrements, wrapping
//!   mod 8), FSTP stores then pops (TOP increments). `FLD ST(i)` reads its
//!   source *before* the push, so `fld st(1)` copies what was ST(1) at the
//!   time the instruction started.
//! * Intel SDM Vol. 1 8.1.8: every x87 instruction records its own address in
//!   FIP *except* the control subset (FNINIT, FNCLEX, FNSTSW, FNSTCW,
//!   FNSTENV, FNSAVE, FLDCW, FLDENV, FRSTOR). This exception is what makes
//!   `fldz; fnstenv [esp-0Ch]; pop eax` return the address of the `fldz`.
//! * Intel SDM Vol. 2 "FSTENV": the 32-bit protected-mode image is 28 bytes
//!   with CW/SW/TW at +0/+4/+8 and the FIP offset at +0Ch; the 16-bit image is
//!   14 bytes with CW/SW/TW at +0/+2/+4 and the FIP offset at +6. FSTENV also
//!   masks all floating-point exceptions once the image is written.
//! * Intel SDM Vol. 2 "FSTSW": the stored status word carries TOP in bits
//!   11-13.
//!
//! Precision note: `FpuState` holds the architectural 80-bit extended format
//! (`remu64::F80`). Most assertions here read the stack back through
//! `read_st_f64`, which narrows to a double — a convenience, and sound for these
//! cases because their values are exactly representable at both widths. The
//! *eighty-bit* fidelity of the register file is checked where it can be checked
//! against silicon rather than against a literal: `eighty_bit_memory_operands`
//! and `constants_match_the_rom` in `tests/differential/x87.rs`.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;
const STACK_TOP: u64 = 0x7800;

fn engine() -> Engine<remu64::OwnedMemory> {
    engine_at(EngineMode::Mode32)
}

fn engine_at(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine
        .memory
        .map(0x7000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK_TOP);
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8], count: usize) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, count).unwrap();
}

// ------------------------------------------------------------------- fld

#[test]
fn fld_m32fp_pushes_the_single_precision_value() {
    // D9 05 00 60 00 00 -> fld dword ptr [6000h]
    let mut engine = engine();
    engine.memory.write(DATA, &1.5f32.to_le_bytes()).unwrap();
    let top_before = engine.cpu.fpu.top;

    run(&mut engine, &[0xD9, 0x05, 0x00, 0x60, 0x00, 0x00], 1);

    assert_eq!(engine.cpu.fpu.read_st_f64(0), 1.5);
    assert_eq!(
        engine.cpu.fpu.top,
        (top_before + 7) & 7,
        "fld must decrement TOP (wrapping mod 8)"
    );
}

#[test]
fn fld_m64fp_pushes_the_double_precision_value() {
    // DD 05 00 60 00 00 -> fld qword ptr [6000h]
    let mut engine = engine();
    engine
        .memory
        .write(DATA, &(-1234.5f64).to_le_bytes())
        .unwrap();

    run(&mut engine, &[0xDD, 0x05, 0x00, 0x60, 0x00, 0x00], 1);

    assert_eq!(engine.cpu.fpu.read_st_f64(0), -1234.5);
}

#[test]
fn fld_m80fp_decodes_the_extended_precision_format() {
    // DB 2D 00 60 00 00 -> fld tbyte ptr [6000h]
    // 1.5 as 80-bit extended: significand 0xC000_0000_0000_0000 (the explicit
    // integer bit plus 0.5), biased exponent 0x3FFF.
    let mut engine = engine();
    engine
        .memory
        .write(DATA, &[0, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0x3F])
        .unwrap();

    run(&mut engine, &[0xDB, 0x2D, 0x00, 0x60, 0x00, 0x00], 1);

    assert_eq!(engine.cpu.fpu.read_st_f64(0), 1.5);
}

#[test]
fn fld_m80fp_handles_a_large_exponent_without_overflowing() {
    // 2^600 is far outside the range a naive `2f64.powi(exp - 16446)` scaling
    // can express, but is perfectly representable as f64.
    let mut engine = engine();
    let mut bytes = [0u8; 10];
    bytes[7] = 0x80; // significand = 1.0 * 2^63
    let biased = (16383i32 + 600) as u16;
    bytes[8..10].copy_from_slice(&biased.to_le_bytes());
    engine.memory.write(DATA, &bytes).unwrap();

    run(&mut engine, &[0xDB, 0x2D, 0x00, 0x60, 0x00, 0x00], 1);

    assert_eq!(engine.cpu.fpu.read_st_f64(0), 2f64.powi(600));
}

#[test]
fn fld_sti_reads_the_source_before_pushing() {
    // fld1 (D9 E8); fld qword [6000h] (2.0); fld st(1) (D9 C1)
    // After the first two: ST0 = 2.0, ST1 = 1.0. `fld st(1)` must copy the
    // *pre-push* ST(1) = 1.0, not re-read after TOP moved.
    let mut engine = engine();
    engine.memory.write(DATA, &2.0f64.to_le_bytes()).unwrap();
    let mut code = vec![0xD9, 0xE8];
    code.extend_from_slice(&[0xDD, 0x05, 0x00, 0x60, 0x00, 0x00]);
    code.extend_from_slice(&[0xD9, 0xC1]);

    run(&mut engine, &code, 3);

    assert_eq!(
        engine.cpu.fpu.read_st_f64(0),
        1.0,
        "fld st(1) copies old ST(1)"
    );
    assert_eq!(engine.cpu.fpu.read_st_f64(1), 2.0);
    assert_eq!(engine.cpu.fpu.read_st_f64(2), 1.0);
}

#[test]
fn fldz_and_fld1_push_the_constants() {
    // D9 EE -> fldz ; D9 E8 -> fld1
    let mut engine = engine();
    run(&mut engine, &[0xD9, 0xEE, 0xD9, 0xE8], 2);

    assert_eq!(engine.cpu.fpu.read_st_f64(0), 1.0);
    assert_eq!(engine.cpu.fpu.read_st_f64(1), 0.0);
    assert_eq!(engine.cpu.fpu.top, 6, "two pushes from TOP=0 wrap to 6");
}

// ------------------------------------------------------------- fst / fstp

#[test]
fn fstp_m64fp_stores_and_pops() {
    // fld1 (D9 E8); fstp qword ptr [6000h] (DD 1D ...)
    let mut engine = engine();
    let mut code = vec![0xD9, 0xE8];
    code.extend_from_slice(&[0xDD, 0x1D, 0x00, 0x60, 0x00, 0x00]);

    run(&mut engine, &code, 2);

    assert_eq!(f64::from_bits(engine.memory.read_u64(DATA).unwrap()), 1.0);
    assert_eq!(engine.cpu.fpu.top, 0, "fld1 then fstp returns TOP to 0");
}

#[test]
fn fst_m64fp_stores_without_popping() {
    // fld1 (D9 E8); fst qword ptr [6000h] (DD 15 ...)
    let mut engine = engine();
    let mut code = vec![0xD9, 0xE8];
    code.extend_from_slice(&[0xDD, 0x15, 0x00, 0x60, 0x00, 0x00]);

    run(&mut engine, &code, 2);

    assert_eq!(f64::from_bits(engine.memory.read_u64(DATA).unwrap()), 1.0);
    assert_eq!(engine.cpu.fpu.top, 7, "fst must not pop");
    assert_eq!(engine.cpu.fpu.read_st_f64(0), 1.0);
}

#[test]
fn fstp_m32fp_rounds_to_single_precision() {
    // fld qword [6000h] with 1.0/3.0, then fstp dword ptr [6008h].
    let mut engine = engine();
    let value = 1.0f64 / 3.0;
    engine.memory.write(DATA, &value.to_le_bytes()).unwrap();
    let mut code = vec![0xDD, 0x05, 0x00, 0x60, 0x00, 0x00];
    // D9 1D 08 60 00 00 -> fstp dword ptr [6008h]
    code.extend_from_slice(&[0xD9, 0x1D, 0x08, 0x60, 0x00, 0x00]);

    run(&mut engine, &code, 2);

    let stored = f32::from_bits(engine.memory.read_u32(DATA + 8).unwrap());
    assert_eq!(stored, value as f32);
}

#[test]
fn fstp_m80fp_encodes_the_extended_precision_format() {
    // fld qword [6000h] with -2.5, then fstp tbyte ptr [6008h] (DB 3D ...).
    // -2.5 = -1.25 * 2^1, so significand 0xA000_0000_0000_0000 and biased
    // exponent 16384 with the sign bit set -> 0xC000.
    let mut engine = engine();
    engine.memory.write(DATA, &(-2.5f64).to_le_bytes()).unwrap();
    let mut code = vec![0xDD, 0x05, 0x00, 0x60, 0x00, 0x00];
    code.extend_from_slice(&[0xDB, 0x3D, 0x08, 0x60, 0x00, 0x00]);

    run(&mut engine, &code, 2);

    let mut out = [0u8; 10];
    engine.memory.read(DATA + 8, &mut out).unwrap();
    assert_eq!(out, [0, 0, 0, 0, 0, 0, 0, 0xA0, 0x00, 0xC0]);
}

#[test]
fn fstp_sti_copies_then_pops() {
    // fld1; fld qword [6000h] (2.0); fstp st(1) (DD D9)
    // ST(1) <- ST(0) = 2.0, then pop, so the new ST(0) is that same 2.0.
    let mut engine = engine();
    engine.memory.write(DATA, &2.0f64.to_le_bytes()).unwrap();
    let mut code = vec![0xD9, 0xE8];
    code.extend_from_slice(&[0xDD, 0x05, 0x00, 0x60, 0x00, 0x00]);
    code.extend_from_slice(&[0xDD, 0xD9]);

    run(&mut engine, &code, 3);

    assert_eq!(engine.cpu.fpu.read_st_f64(0), 2.0);
    assert_eq!(
        engine.cpu.fpu.top, 7,
        "two pushes and one pop leave TOP at 7"
    );
}

// ------------------------------------------------------- control / status

#[test]
fn fnstcw_stores_the_live_control_word_not_a_constant() {
    // Regression: fnstcw hardcoded 0x037F, so a control word installed by
    // fldcw was invisible. fldcw [6000h] (D9 2D ..); fnstcw [6008h] (D9 3D ..)
    let mut engine = engine();
    engine.memory.write_u16(DATA, 0x0E7F).unwrap();
    let mut code = vec![0xD9, 0x2D, 0x00, 0x60, 0x00, 0x00];
    code.extend_from_slice(&[0xD9, 0x3D, 0x08, 0x60, 0x00, 0x00]);

    run(&mut engine, &code, 2);

    assert_eq!(
        engine.cpu.fpu.control_word, 0x0E7F,
        "fldcw must take effect"
    );
    assert_eq!(
        engine.memory.read_u16(DATA + 8).unwrap(),
        0x0E7F,
        "fnstcw must report the control word fldcw installed"
    );
}

#[test]
fn fnstsw_ax_reports_top_in_bits_11_to_13() {
    // fldz (D9 EE) leaves TOP = 7; DF E0 -> fnstsw ax.
    let mut engine = engine();
    engine.reg_write(Register::RAX, 0x1234_FFFF);

    run(&mut engine, &[0xD9, 0xEE, 0xDF, 0xE0], 2);

    assert_eq!(
        engine.reg_read(Register::RAX) & 0xFFFF,
        7 << 11,
        "TOP=7 must appear in status-word bits 11-13"
    );
    assert_eq!(
        engine.reg_read(Register::RAX) >> 16,
        0x1234,
        "fnstsw ax writes only AX, leaving the high half of EAX alone"
    );
}

#[test]
fn fnstsw_m2byte_stores_the_status_word_to_memory() {
    // fldz; DD 3D 00 60 00 00 -> fnstsw word ptr [6000h]
    let mut engine = engine();
    let mut code = vec![0xD9, 0xEE];
    code.extend_from_slice(&[0xDD, 0x3D, 0x00, 0x60, 0x00, 0x00]);

    run(&mut engine, &code, 2);

    assert_eq!(engine.memory.read_u16(DATA).unwrap(), 7 << 11);
}

// ---------------------------------------------------------------- fnstenv

#[test]
fn fnstenv_m28byte_lays_out_the_32bit_protected_mode_image() {
    // fldz (D9 EE) at CODE, then D9 35 00 60 00 00 -> fnstenv [6000h]
    let mut engine = engine();
    let mut code = vec![0xD9, 0xEE];
    code.extend_from_slice(&[0xD9, 0x35, 0x00, 0x60, 0x00, 0x00]);

    run(&mut engine, &code, 2);

    assert_eq!(
        engine.memory.read_u16(DATA).unwrap(),
        0x037F,
        "control word at +0"
    );
    assert_eq!(
        engine.memory.read_u16(DATA + 4).unwrap(),
        7 << 11,
        "status word (with TOP) at +4"
    );
    // Tag word at +8. fldz filled the physical register at index 7, so its
    // tag (bits 15:14) leaves 11 (empty) and becomes 01 (zero) — FLDZ pushes
    // a zero, which is a distinct tag from 00 (valid) per Intel SDM Vol. 1
    // Table 8-1. Every other register stays empty.
    assert_eq!(
        engine.memory.read_u16(DATA + 8).unwrap(),
        0x7FFF,
        "tag word at +8: register 7 tagged zero, the rest empty"
    );
    assert_eq!(
        engine.memory.read_u32(DATA + 0x0C).unwrap() as u64,
        CODE,
        "FIP offset at +0Ch is the address of the fldz, not of the fnstenv"
    );
}

#[test]
fn fnstenv_masks_all_floating_point_exceptions_afterwards() {
    // Intel SDM "FSTENV": the instruction masks every FP exception once the
    // environment image has been written.
    let mut engine = engine();
    engine.cpu.fpu.control_word = 0x0000;
    run(&mut engine, &[0xD9, 0x35, 0x00, 0x60, 0x00, 0x00], 1);

    assert_eq!(
        engine.cpu.fpu.control_word & 0x3F,
        0x3F,
        "all six exception mask bits must be set after fnstenv"
    );
    assert_eq!(
        engine.memory.read_u16(DATA).unwrap(),
        0x0000,
        "the image records the control word as it was *before* masking"
    );
}

#[test]
fn fnstenv_m14byte_lays_out_the_16bit_image() {
    // 66 D9 35 00 60 00 00 -> fnstenv [6000h] with a 16-bit operand size:
    // CW/SW/TW at +0/+2/+4 and the FIP offset at +6.
    let mut engine = engine();
    let mut code = vec![0xD9, 0xEE];
    code.extend_from_slice(&[0x66, 0xD9, 0x35, 0x00, 0x60, 0x00, 0x00]);

    run(&mut engine, &code, 2);

    assert_eq!(engine.memory.read_u16(DATA).unwrap(), 0x037F);
    assert_eq!(engine.memory.read_u16(DATA + 2).unwrap(), 7 << 11);
    assert_eq!(
        engine.memory.read_u16(DATA + 6).unwrap() as u64,
        CODE,
        "the 14-byte image keeps only the low 16 bits of FIP, at +6"
    );
}

#[test]
fn fnstenv_get_eip_idiom_returns_the_address_of_the_fpu_instruction() {
    // The packer idiom, verbatim:
    //   fldz                  ; D9 EE
    //   fnstenv [esp-0Ch]     ; D9 74 24 F4
    //   pop eax               ; 58
    // fnstenv writes the FIP offset at image+0Ch = (esp-0Ch)+0Ch = esp, so the
    // pop lands exactly on it. The answer must be the address of the fldz:
    // fnstenv is a control instruction and does not update FIP with its own.
    let mut engine = engine();
    let mut code = vec![0xD9, 0xEE];
    code.extend_from_slice(&[0xD9, 0x74, 0x24, 0xF4]);
    code.push(0x58);

    run(&mut engine, &code, 3);

    assert_eq!(
        engine.reg_read(Register::EAX),
        CODE,
        "GetEIP must yield the address of the fldz"
    );
    assert_eq!(engine.reg_read(Register::RSP), STACK_TOP + 4);
}

#[test]
fn fxsave_and_fxrstor_carry_the_fpu_instruction_pointer() {
    let mut engine = engine();
    // fldz; fxsave [DATA]; fninit; fxrstor [DATA]; fnstenv [DATA+0x200]
    let code = [
        0xD9, 0xEE, 0x0F, 0xAE, 0x05, 0x00, 0x60, 0x00, 0x00, 0xDB, 0xE3, 0x0F, 0xAE, 0x0D, 0x00,
        0x60, 0x00, 0x00, 0xD9, 0x35, 0x00, 0x62, 0x00, 0x00,
    ];
    run(&mut engine, &code, 5);
    for at in [DATA + 8, DATA + 0x200 + 12] {
        let mut pointer = [0; 4];
        engine.memory.read(at, &mut pointer).unwrap();
        assert_eq!(u64::from(u32::from_le_bytes(pointer)), CODE, "at {at:#x}");
    }
}

#[test]
fn control_instructions_do_not_clobber_the_fpu_instruction_pointer() {
    // fldz at CODE sets FIP. The control instructions that follow must leave
    // it pointing at the fldz.
    let mut engine = engine();
    let mut code = vec![0xD9, 0xEE]; // fldz
    code.extend_from_slice(&[0xD9, 0x3D, 0x00, 0x60, 0x00, 0x00]); // fnstcw
    code.extend_from_slice(&[0xDF, 0xE0]); // fnstsw ax
    code.extend_from_slice(&[0xD9, 0x2D, 0x00, 0x60, 0x00, 0x00]); // fldcw

    run(&mut engine, &code, 4);

    assert_eq!(engine.cpu.fpu.last_instruction_pointer, CODE);
}

#[test]
fn arithmetic_x87_instructions_do_update_the_fpu_instruction_pointer() {
    // fldz at CODE, then fld1 two bytes later: FIP must move to the fld1.
    let mut engine = engine();
    run(&mut engine, &[0xD9, 0xEE, 0xD9, 0xE8], 2);

    assert_eq!(engine.cpu.fpu.last_instruction_pointer, CODE + 2);
}

/// `FLD m32fp`/`m64fp` converts a signalling NaN to a quiet one, and records
/// the invalid-operation exception that conversion is the masked response to.
///
/// Intel SDM Vol. 2, FLD: the memory forms raise #IA on a signalling NaN, and
/// the masked response is to push the QNaN version. So a load followed by a
/// store does *not* give back the bits it was handed — remu64 gave them back
/// unchanged, because `f64::from_bits` is a bit-exact copy.
///
/// Found by the differential oracle against the host CPU.
#[test]
fn fld_quiets_a_signalling_nan_and_flags_the_invalid_operation() {
    // Signalling: exponent all ones, significand nonzero, quiet bit clear.
    const SNAN64: u64 = 0x7FF7_FFFF_FFFF_FFFF;
    const QNAN64: u64 = 0x7FFF_FFFF_FFFF_FFFF;
    const SNAN32: u32 = 0x7FBF_FFFF;
    const QNAN32: u32 = 0x7FFF_FFFF;

    // DD 05 <abs32>  fld qword [DATA]     DD 1D <abs32>  fstp qword [DATA+16]
    let mut e = engine();
    e.memory.write(DATA, &SNAN64.to_le_bytes()).unwrap();
    run(
        &mut e,
        &[
            0xDD, 0x05, 0x00, 0x60, 0x00, 0x00, 0xDD, 0x1D, 0x10, 0x60, 0x00, 0x00,
        ],
        2,
    );
    let mut stored = [0u8; 8];
    e.memory.read(DATA + 0x10, &mut stored).unwrap();
    assert_eq!(
        u64::from_le_bytes(stored),
        QNAN64,
        "double SNaN not quieted"
    );
    assert_eq!(
        e.cpu.fpu.status_word & 0x0001,
        0x0001,
        "invalid-operation flag not set"
    );

    // D9 05 <abs32>  fld dword [DATA]     D9 1D <abs32>  fstp dword [DATA+16]
    let mut e = engine();
    e.memory.write(DATA, &SNAN32.to_le_bytes()).unwrap();
    run(
        &mut e,
        &[
            0xD9, 0x05, 0x00, 0x60, 0x00, 0x00, 0xD9, 0x1D, 0x10, 0x60, 0x00, 0x00,
        ],
        2,
    );
    let mut stored = [0u8; 4];
    e.memory.read(DATA + 0x10, &mut stored).unwrap();
    assert_eq!(
        u32::from_le_bytes(stored),
        QNAN32,
        "single SNaN not quieted"
    );
    assert_eq!(e.cpu.fpu.status_word & 0x0001, 0x0001);
}

/// A denormal memory operand raises the denormal-operand exception, whose
/// masked response changes no value but does set a status-word bit that
/// hand-written floating-point code reads through `FNSTSW`.
///
/// Found by the differential oracle: the hardware's status word had bit 1 set
/// after `fld qword` of a subnormal double and remu64's did not.
#[test]
fn fld_flags_a_denormal_operand() {
    for (value, expect, what) in [
        (1u64, 0x0002u16, "smallest subnormal"),
        (1.5f64.to_bits(), 0, "an ordinary normal"),
    ] {
        let mut e = engine();
        e.memory.write(DATA, &value.to_le_bytes()).unwrap();
        run(&mut e, &[0xDD, 0x05, 0x00, 0x60, 0x00, 0x00], 1);
        assert_eq!(
            e.cpu.fpu.status_word & 0x0002,
            expect,
            "denormal-operand flag wrong for {what}"
        );
    }
}

/// A subnormal *double* is a perfectly normal *extended* value once it is on
/// the FPU stack, so its tag is 00 (valid), not 10 (special).
///
/// The tag word describes the 80-bit register, and extended precision's
/// exponent range is vastly wider than double's — every finite nonzero double
/// is normal there. Classifying from the `f64` this engine stores instead makes
/// a loaded denormal read back as special. Found by the differential oracle,
/// which compares the tag word through `FNSTENV`.
#[test]
fn a_subnormal_double_tags_as_valid_on_the_stack() {
    for (value, tag, what) in [
        (1u64, 0b00u16, "subnormal"),
        (1.5f64.to_bits(), 0b00, "normal"),
        (0, 0b01, "zero"),
        (f64::INFINITY.to_bits(), 0b10, "infinity"),
        (f64::NAN.to_bits(), 0b10, "NaN"),
    ] {
        let mut e = engine();
        e.memory.write(DATA, &value.to_le_bytes()).unwrap();
        run(&mut e, &[0xDD, 0x05, 0x00, 0x60, 0x00, 0x00], 1);
        // One push leaves TOP at 7, so the value is in physical slot 7.
        assert_eq!(
            (e.cpu.fpu.tag_word >> 14) & 0b11,
            tag,
            "{what} tagged wrongly"
        );
    }
}

// ------------------------------------------------- integer conversions

/// `FIST`/`FISTP` round to nearest with ties to even, and return the *integer
/// indefinite* rather than a saturated value when the result does not fit.
///
/// At 16 bits that indefinite is `0x8000`, which is why the destination width
/// has to reach the conversion rather than being applied afterwards to a
/// 32-bit answer — truncating a 32-bit indefinite into a word gives `0x0000`,
/// a plausible zero in place of an unmistakable marker.
#[test]
fn fist_rounds_to_even_and_stores_the_integer_indefinite() {
    // (value on the stack, expected m16int, expected m32int)
    let cases: [(f64, u16, u32); 8] = [
        (2.5, 2, 2),
        (3.5, 4, 4),
        (-2.5, (-2i16) as u16, (-2i32) as u32),
        (1.4, 1, 1),
        // Past a word but inside a doubleword: only the narrow store overflows.
        (40000.0, 0x8000, 40000),
        (f64::NAN, 0x8000, 0x8000_0000),
        (f64::INFINITY, 0x8000, 0x8000_0000),
        (-3e9, 0x8000, 0x8000_0000),
    ];

    for (value, expect16, expect32) in cases {
        let mut e = engine();
        e.memory
            .write(DATA, &value.to_bits().to_le_bytes())
            .unwrap();
        // DD 05 <abs32>   fld qword [DATA]
        // DF 15 <abs32>   fist word  [DATA+16]
        // DB 15 <abs32>   fist dword [DATA+32]
        run(
            &mut e,
            &[
                0xDD, 0x05, 0x00, 0x60, 0x00, 0x00, 0xDF, 0x15, 0x10, 0x60, 0x00, 0x00, 0xDB, 0x15,
                0x20, 0x60, 0x00, 0x00,
            ],
            3,
        );

        let mut word = [0u8; 2];
        e.memory.read(DATA + 0x10, &mut word).unwrap();
        assert_eq!(u16::from_le_bytes(word), expect16, "fist m16int of {value}");

        let mut dword = [0u8; 4];
        e.memory.read(DATA + 0x20, &mut dword).unwrap();
        assert_eq!(
            u32::from_le_bytes(dword),
            expect32,
            "fist m32int of {value}"
        );
    }
}

/// `FILD` sign-extends from the encoded width.
#[test]
fn fild_sign_extends_its_source() {
    for (bytes, expect) in [
        (vec![0xFFu8, 0xFF], -1.0f64),
        (vec![0x00, 0x80], -32768.0),
        (vec![0xFF, 0x7F], 32767.0),
    ] {
        let mut e = engine();
        e.memory.write(DATA, &bytes).unwrap();
        // DF 05 <abs32>   fild word [DATA]
        run(&mut e, &[0xDF, 0x05, 0x00, 0x60, 0x00, 0x00], 1);
        assert_eq!(e.cpu.fpu.read_st_f64(0), expect, "fild m16int of {bytes:?}");
    }
}

// ------------------------------------------------- compares

/// `FCOM` reports through C3/C2/C0, and an instruction that signals the
/// invalid-operation exception does *not* also signal the denormal-operand one.
///
/// That precedence (Intel SDM Vol. 1 §8.5) is what the differential oracle
/// caught: comparing a NaN against a denormal, remu64 set both IE and DE where
/// the hardware sets IE alone.
#[test]
fn fcom_condition_codes_and_exception_precedence() {
    const C0: u16 = 1 << 8;
    const C2: u16 = 1 << 10;
    const C3: u16 = 1 << 14;
    const IE: u16 = 1;
    const DE: u16 = 2;

    let denormal = f64::from_bits(1);
    for (top, source, codes) in [
        (3.0f64, 1.0f64, 0),           // greater
        (1.0, 3.0, C0),                // less
        (2.0, 2.0, C3),                // equal
        (f64::NAN, 1.0, C0 | C2 | C3), // unordered
    ] {
        let mut e = engine();
        e.memory.write(DATA, &top.to_bits().to_le_bytes()).unwrap();
        e.memory
            .write(DATA + 0x10, &source.to_bits().to_le_bytes())
            .unwrap();
        // DD 05 <abs32>   fld  qword [DATA]
        // DC 15 <abs32>   fcom qword [DATA+16]
        run(
            &mut e,
            &[
                0xDD, 0x05, 0x00, 0x60, 0x00, 0x00, 0xDC, 0x15, 0x10, 0x60, 0x00, 0x00,
            ],
            2,
        );
        assert_eq!(
            e.cpu.fpu.status_word & (C0 | C2 | C3),
            codes,
            "fcom {top} vs {source}"
        );
    }

    // A denormal source with an ordinary ST(0): DE, no IE.
    let mut e = engine();
    e.memory
        .write(DATA, &1.0f64.to_bits().to_le_bytes())
        .unwrap();
    e.memory
        .write(DATA + 0x10, &denormal.to_bits().to_le_bytes())
        .unwrap();
    run(
        &mut e,
        &[
            0xDD, 0x05, 0x00, 0x60, 0x00, 0x00, 0xDC, 0x15, 0x10, 0x60, 0x00, 0x00,
        ],
        2,
    );
    assert_eq!(
        e.cpu.fpu.status_word & (IE | DE),
        DE,
        "denormal alone is DE"
    );

    // The same denormal against a NaN: the invalid operation outranks it.
    let mut e = engine();
    e.memory
        .write(DATA, &f64::NAN.to_bits().to_le_bytes())
        .unwrap();
    e.memory
        .write(DATA + 0x10, &denormal.to_bits().to_le_bytes())
        .unwrap();
    run(
        &mut e,
        &[
            0xDD, 0x05, 0x00, 0x60, 0x00, 0x00, 0xDC, 0x15, 0x10, 0x60, 0x00, 0x00,
        ],
        2,
    );
    assert_eq!(
        e.cpu.fpu.status_word & (IE | DE),
        IE,
        "invalid operation must suppress the denormal flag"
    );
}

// ------------------------------------------------- arithmetic

/// `FSUBR`/`FDIVR` swap their operands; `FSUB`/`FDIV` do not. The two are the
/// most confusable pair in the instruction set, so both directions are pinned
/// against values whose difference is not symmetric.
#[test]
fn reversed_arithmetic_swaps_its_operands() {
    // fld qword [DATA] (10.0); fld qword [DATA+16] (3.0) is ST(0)
    // then the operation against ST(1) = 10.0
    let prologue: [u8; 12] = [
        0xDD, 0x05, 0x00, 0x60, 0x00, 0x00, // fld qword [6000h]  -> ST(0)=10, later ST(1)
        0xDD, 0x05, 0x10, 0x60, 0x00, 0x00, // fld qword [6010h]  -> ST(0)=3
    ];
    for (name, modrm, expect) in [
        ("fsub st(0), st(1)", 0xE1u8, 3.0 - 10.0),
        ("fsubr st(0), st(1)", 0xE9, 10.0 - 3.0),
        ("fdiv st(0), st(1)", 0xF1, 3.0 / 10.0),
        ("fdivr st(0), st(1)", 0xF9, 10.0 / 3.0),
    ] {
        let mut e = engine();
        e.memory
            .write(DATA, &10.0f64.to_bits().to_le_bytes())
            .unwrap();
        e.memory
            .write(DATA + 0x10, &3.0f64.to_bits().to_le_bytes())
            .unwrap();
        let mut code = prologue.to_vec();
        code.extend_from_slice(&[0xD8, modrm]);
        run(&mut e, &code, 3);
        assert_eq!(e.cpu.fpu.read_st_f64(0), expect, "{name}");
    }
}

/// When both operands are NaNs, x87 propagates the one with the **larger
/// significand** — not source 1, which is what SSE does.
///
/// And when the significands are equal, which is what a NaN and its negation
/// look like, the hardware returns the positive one. Neither rule is something
/// the manual states in a form you could implement from; both were measured by
/// the differential oracle.
#[test]
fn x87_nan_propagation_takes_the_larger_significand() {
    const BIG: u64 = 0x7FFF_FFFF_FFFF_FFFF; // quiet, maximal payload
    const SMALL: u64 = 0x7FF8_0000_0000_0001; // quiet, minimal payload

    // (ST(0) after its FLD, memory operand, expected result)
    let cases: [(u64, u64, u64); 4] = [
        (BIG, SMALL, BIG),
        (SMALL, BIG, BIG),
        // Same payload, opposite signs: the positive one wins either way round.
        (BIG, BIG | (1 << 63), BIG),
        (BIG | (1 << 63), BIG, BIG),
    ];

    for (top, source, expect) in cases {
        let mut e = engine();
        e.memory.write(DATA, &top.to_le_bytes()).unwrap();
        e.memory.write(DATA + 0x10, &source.to_le_bytes()).unwrap();
        // DD 05 <abs32>   fld  qword [DATA]
        // DC 05 <abs32>   fadd qword [DATA+16]
        run(
            &mut e,
            &[
                0xDD, 0x05, 0x00, 0x60, 0x00, 0x00, 0xDC, 0x05, 0x10, 0x60, 0x00, 0x00,
            ],
            2,
        );
        assert_eq!(
            e.cpu.fpu.read_st_f64(0).to_bits(),
            expect,
            "fadd of {top:#018x} and {source:#018x}"
        );
    }
}

/// An invalid operation on operands that are not themselves NaNs produces the
/// QNaN indefinite, sign bit set — not whatever the host's arithmetic returned.
#[test]
fn invalid_operations_produce_the_qnan_indefinite() {
    const INDEFINITE: u64 = 0xFFF8_0000_0000_0000;
    for (top, source) in [
        (f64::INFINITY, f64::INFINITY), // inf - inf via fsub
        (0.0f64, f64::INFINITY),        // 0 * inf via fmul
    ] {
        // fsub first, then fmul, each from a fresh engine.
        for (opcode, applicable) in [
            (0x25u8, top.is_infinite() && source.is_infinite()),
            (0x0D, top == 0.0),
        ] {
            if !applicable {
                continue;
            }
            let mut e = engine();
            e.memory.write(DATA, &top.to_bits().to_le_bytes()).unwrap();
            e.memory
                .write(DATA + 0x10, &source.to_bits().to_le_bytes())
                .unwrap();
            run(
                &mut e,
                &[
                    0xDD, 0x05, 0x00, 0x60, 0x00, 0x00, 0xDC, opcode, 0x10, 0x60, 0x00, 0x00,
                ],
                2,
            );
            assert_eq!(
                e.cpu.fpu.read_st_f64(0).to_bits(),
                INDEFINITE,
                "invalid operation on {top} and {source}"
            );
        }
    }
}

const COMPARE_INPUTS: [(u64, u16); 10] = [
    (0, 0),
    (0, 0x8000),
    (1 << 63, 0x3fff),
    (1 << 63, 0xbfff),
    (1 << 63, 0x7fff),
    (1 << 63, 0xffff),
    (0xc000_0000_0000_0031, 0x7fff),
    (0xa000_0000_0000_0021, 0x7fff),
    (0xc000_0000_0000_0041, 0xffff),
    (0xa000_0000_0000_0051, 0xffff),
];
fn bytes80((sig, exp): (u64, u16)) -> [u8; 10] {
    let mut bytes = [0; 10];
    bytes[..8].copy_from_slice(&sig.to_le_bytes());
    bytes[8..].copy_from_slice(&exp.to_le_bytes());
    bytes
}

/// A measured AMD x86 profile, not a claim about every x87 implementation.
/// In particular the saved C1 after FCOMI is intentionally not discarded.
#[test]
fn mode32_compare_flags_status_and_stack_match_recorded_amd_pe32() {
    const ROWS: &str = include_str!("fixtures/x87_compare32/amd-pe32.txt");
    let mut e = engine();
    let mut rows = ROWS.lines();
    for (form, opcode) in [[0xdb, 0xf1], [0xdf, 0xf1], [0xdb, 0xe9], [0xdf, 0xe9]]
        .iter()
        .enumerate()
    {
        let pc = CODE + form as u64 * 64;
        let mut code = vec![
            0xdb, 0xe3, // FNINIT
            0xdb, 0x2d, 0x10, 0x60, 0, 0, // FLD m80 B
            0xdb, 0x2d, 0, 0x60, 0, 0, // FLD m80 A
            0xd9, 0xe5, // FXAM (C1 = sign of A)
            0xdf, 0xe0, 0x89, 0xc2, // FNSTSW AX; MOV EDX,EAX
        ];
        code.extend(opcode);
        code.extend([0xdf, 0xe0, 0xdb, 0x3d, 0x20, 0x60, 0, 0]); // FNSTSW AX; FSTP m80 output
        e.memory.write(pc, &code).unwrap();
        for (a, &lhs) in COMPARE_INPUTS.iter().enumerate() {
            for (b, &rhs) in COMPARE_INPUTS.iter().enumerate() {
                let row = rows.next().expect("missing native row");
                let fields: Vec<_> = row.split_ascii_whitespace().collect();
                assert_eq!(fields.len(), 7);
                assert_eq!(
                    [0, 1, 2].map(|i: usize| fields[i].parse::<usize>().unwrap()),
                    [form, a, b]
                );
                let raw = |i: usize| u64::from_str_radix(fields[i], 16).unwrap();
                e.memory.write(DATA, &bytes80(lhs)).unwrap();
                e.memory.write(DATA + 16, &bytes80(rhs)).unwrap();
                e.memory.write(DATA + 32, &[0x5a; 10]).unwrap();
                e.reg_write(Register::RFLAGS, 0xa93); // ADD 7fh,1; STC in the native witness
                e.emu_start(pc, pc + code.len() as u64, 0, 0).unwrap();
                assert_eq!(
                    [
                        e.reg_read(Register::RDX) & 0xffff,
                        e.reg_read(Register::RAX) & 0xffff,
                        e.reg_read(Register::RFLAGS) & 0x8d5,
                        e.reg_read(Register::RIP)
                    ],
                    [raw(3), raw(4), raw(5), pc + code.len() as u64],
                    "{row}"
                );
                let mut next = [0; 10];
                e.memory.read(DATA + 32, &mut next).unwrap();
                assert_eq!(fields[6].len(), 20);
                let stored: [u8; 10] = std::array::from_fn(|i| {
                    u8::from_str_radix(&fields[6][2 * i..2 * i + 2], 16).unwrap()
                });
                assert_eq!(next, stored, "{row}");
            }
        }
    }
    assert!(rows.next().is_none(), "unexpected native rows");
}

/// Freed physical slots still contain valid, unequal numbers. Reading the
/// bits rather than their logical tags therefore gives a plausible, wrong
/// ordered answer. Include a freed *unrelated* slot and every TOP rotation.
#[test]
fn fcomi_empty_tags_match_masked_hardware_in_both_guest_modes() {
    const ROWS: &str = include_str!("fixtures/x87_compare32/empty-amd-pe32.txt");
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut rows = ROWS.lines();
        let mut failures = Vec::new();
        for (form, op) in [[0xdb, 0xf3], [0xdf, 0xf3], [0xdb, 0xeb], [0xdf, 0xeb]]
            .iter()
            .enumerate()
        {
            for top in 0..8 {
                for empty in 0..8 {
                    let row = rows.next().expect("missing empty-tag row");
                    let cols: Vec<_> = row.split_ascii_whitespace().collect();
                    assert_eq!(cols.len(), 7);
                    assert_eq!(
                        [0, 1, 2].map(|i: usize| cols[i].parse::<usize>().unwrap()),
                        [form, top, empty]
                    );
                    let raw = |i: usize| u64::from_str_radix(cols[i], 16).unwrap();
                    let mut e = engine_at(mode);
                    e.reg_write(Register::RSI, DATA);
                    let mut code = vec![0xdb, 0xe3]; // FNINIT: all exceptions masked
                    for _ in 0..8 {
                        code.extend([0xd9, 0xe8]);
                    } // all tag slots valid, +1
                    for _ in 0..top {
                        code.extend([0xd9, 0xf7]);
                    }
                    code.extend([0xd9, 0xe0]); // negate ST(0), keep stale bits if freed
                    for (bit, slot) in [(1, 0), (2, 3), (4, 1)] {
                        if empty & bit != 0 {
                            code.extend([0xdd, 0xc0 + slot]);
                        }
                    }
                    code.extend([0xd9, 0xe5, 0xdf, 0xe0, 0x89, 0xc2]); // FXAM; save before in DX
                    code.extend(op); // compare with ST(3)
                    code.extend([0xdf, 0xe0, 0xd9, 0x36]); // status to AX; FNSTENV
                    e.memory.write(CODE, &code).unwrap();
                    e.reg_write(Register::RFLAGS, 0xa93);
                    e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
                    assert_eq!(
                        e.reg_read(Register::RDX) & 0xffff,
                        raw(3),
                        "precondition: {row}"
                    );
                    let mut tags = [0; 2];
                    e.memory.read(DATA + 8, &mut tags).unwrap();
                    let actual = [
                        e.reg_read(Register::RAX) & 0xffff,
                        e.reg_read(Register::RFLAGS) & 0x8d5,
                        u64::from(u16::from_le_bytes(tags)),
                    ];
                    if actual != [raw(4), raw(5), raw(6)] {
                        failures.push((row, actual));
                    }
                }
            }
        }
        assert!(rows.next().is_none());
        assert!(
            failures.is_empty(),
            "{mode:?}: {} mismatches; first: {:?}",
            failures.len(),
            failures.first()
        );
    }
}

#[test]
fn unmasked_fcomi_empty_operand_is_pending_without_popping_or_setting_flags() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for opcode in [[0xdb, 0xf3], [0xdf, 0xf3], [0xdb, 0xeb], [0xdf, 0xeb]] {
            let mut e = engine_at(mode);
            e.reg_write(Register::RSI, DATA);
            e.memory.write(DATA, &0x037eu16.to_le_bytes()).unwrap(); // IM=0
            run(&mut e, &[0xd9, 0xe8, 0xd9, 0x2e], 2); // FLD1; FLDCW m16
            e.reg_write(Register::RFLAGS, 0xad7);
            let fpu = &e.cpu.fpu;
            let saved = (fpu.control_word, fpu.status_word_with_top(), fpu.tag_word);
            e.memory.write(CODE + 32, &opcode).unwrap();
            e.emu_start(CODE + 32, CODE + 34, 0, 1).unwrap();
            let fpu = &e.cpu.fpu;
            assert_eq!(
                (fpu.control_word, fpu.status_word_with_top(), fpu.tag_word),
                (saved.0, saved.1 | 0x80c1, saved.2) // B, ES, SF, IE
            );
            assert_eq!(e.reg_read(Register::RFLAGS), 0xad7);
        }
    }
}

/// IM=0 does not disable *valid* compares. On the rows where the native witness
/// reported a pending invalid exception, the status word matches it, nothing is
/// popped, and EFLAGS stay as they were: the SDM sets them only when the
/// exception is masked.
#[test]
fn unmasked_fcomi_holds_back_only_native_pending_invalid() {
    const ROWS: &str = include_str!("fixtures/x87_compare32/unmasked-amd-pe32.txt");
    let setup = [
        0xdb, 0xe3, 0xdb, 0x6e, 16, 0xdb, 0x2e, 0xd9, 0xe5, 0xd9, 0x6e, 48,
    ];
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e = engine_at(mode);
        e.reg_write(Register::RSI, DATA);
        e.memory.write(CODE, &setup).unwrap();
        e.memory.write(DATA + 48, &0x037eu16.to_le_bytes()).unwrap();
        let mut rows = ROWS.lines();
        let (mut pending, mut completed, mut wrong) = (0, 0, 0);
        for (form, opcode) in [[0xdb, 0xf1], [0xdf, 0xf1], [0xdb, 0xe9], [0xdf, 0xe9]]
            .iter()
            .enumerate()
        {
            let pc = CODE + 32 + form as u64 * 8;
            e.memory.write(pc, opcode).unwrap();
            for (a, &lhs) in COMPARE_INPUTS.iter().enumerate() {
                for (b, &rhs) in COMPARE_INPUTS.iter().enumerate() {
                    let row = rows.next().expect("missing IM=0 row");
                    let fields: Vec<_> = row.split_ascii_whitespace().collect();
                    assert_eq!(fields.len(), 7);
                    assert_eq!(
                        [0, 1, 2].map(|i: usize| fields[i].parse::<usize>().unwrap()),
                        [form, a, b]
                    );
                    let raw = |i: usize| u16::from_str_radix(fields[i], 16).unwrap();
                    e.memory.write(DATA, &bytes80(lhs)).unwrap();
                    e.memory.write(DATA + 16, &bytes80(rhs)).unwrap();
                    e.emu_start(CODE, CODE + setup.len() as u64, 0, 0).unwrap();
                    e.reg_write(Register::RFLAGS, 0xa93);
                    let snapshot = |e: &Engine<remu64::OwnedMemory>| {
                        (
                            e.cpu.fpu.control_word,
                            e.cpu.fpu.status_word_with_top(),
                            e.cpu.fpu.tag_word,
                        )
                    };
                    let before = snapshot(&e);
                    assert_eq!((before.0, before.1), (0x037e, raw(3)), "setup: {row}");
                    let result = e.emu_start(pc, pc + 2, 0, 1);
                    if raw(4) & 0x80 != 0 {
                        pending += 1;
                        if result.is_err()
                            || snapshot(&e) != (0x037e, raw(4), before.2)
                            || e.reg_read(Register::RFLAGS) != 0xa93
                        {
                            wrong += 1;
                        }
                    } else {
                        completed += 1;
                        result.unwrap();
                        assert_eq!(snapshot(&e), (0x037e, raw(4), raw(6)), "{row}");
                        assert_eq!(
                            e.reg_read(Register::RFLAGS) & 0x8d5,
                            u64::from(raw(5)),
                            "{row}"
                        );
                    }
                }
            }
        }
        assert!(rows.next().is_none());
        assert_eq!((pending, completed), (200, 200));
        assert_eq!(
            wrong, 0,
            "{mode:?}: {wrong} unmasked invalid rows incorrectly completed or changed state"
        );
    }
}

/// FCMOV checks *both* logical tags even when its predicate is false.
/// Compare the states to a native PE32 receipt, a pending exception included.
#[test]
fn fcmov_both_predicate_paths_match_native_and_pending_underflow() {
    const ROWS: &str = include_str!("fixtures/x87_fcmov32/amd-pe32.txt");
    let ops = [
        [0xda, 0xc3],
        [0xdb, 0xc3],
        [0xda, 0xcb],
        [0xdb, 0xcb],
        [0xda, 0xd3],
        [0xdb, 0xd3],
        [0xda, 0xdb],
        [0xdb, 0xdb],
    ];
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e = engine_at(mode);
        e.reg_write(Register::RSI, DATA);
        e.memory
            .write(DATA, &[1, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f])
            .unwrap(); // 1 + 2^-63
        e.memory
            .write(DATA + 32, &[2, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f])
            .unwrap(); // 1 + 2^-62
        let mut rows = ROWS.lines();
        let mut counts = [0usize; 3];
        let mut wrong = [0usize; 3];
        let mut first = None;
        for (form, op) in ops.iter().enumerate() {
            e.memory.write(CODE + 128, op).unwrap();
            for bits in 0..8 {
                let flags = (bits & 1) | ((bits & 2) << 1) | ((bits & 4) << 4);
                for top in 0..8 {
                    for mask in 0..4 {
                        let mut setup = vec![0xdb, 0xe3]; // FNINIT
                        for _ in 0..8 {
                            setup.extend([0xdb, 0x2e]);
                        } // FLD m80
                        for _ in 0..top {
                            setup.extend([0xd9, 0xf7]);
                        } // FINCSTP
                        setup.extend([0xdd, 0xd8, 0xdb, 0x6e, 32]); // FSTP ST(0); FLD distinct m80
                        setup.extend([0xd9, 0xe0]); // FCHS
                        if mask & 1 != 0 {
                            setup.extend([0xdd, 0xc0]);
                        }
                        if mask & 2 != 0 {
                            setup.extend([0xdd, 0xc3]);
                        }
                        setup.extend([0xd9, 0xe5, 0xd9, 0x6e, 16]); // FXAM; FLDCW
                        e.memory.write(CODE, &setup).unwrap();
                        for im in 0..2 {
                            let row = rows.next().expect("missing native FCMOV row");
                            let fields: Vec<_> = row.split_ascii_whitespace().collect();
                            assert_eq!(fields.len(), 10);
                            assert_eq!(
                                [0, 1, 2, 3, 4].map(|i: usize| fields[i].parse::<usize>().unwrap()),
                                [form, bits, top, mask, im]
                            );
                            let hex = |i: usize| u16::from_str_radix(fields[i], 16).unwrap();
                            let cw = 0x037eu16 | im as u16;
                            e.memory.write(DATA + 16, &cw.to_le_bytes()).unwrap();
                            e.emu_start(CODE, CODE + setup.len() as u64, 0, 0).unwrap();
                            let incoming = 0x202 | flags as u64;
                            e.reg_write(Register::RFLAGS, incoming);
                            let state = |e: &Engine<remu64::OwnedMemory>| {
                                let f = &e.cpu.fpu;
                                (
                                    f.control_word,
                                    f.status_word_with_top(),
                                    f.tag_word,
                                    f.read_st(0).to_bytes(),
                                    f.read_st(3).to_bytes(),
                                )
                            };
                            let before = state(&e);
                            assert_eq!((before.0, before.1), (cw, hex(5)), "setup: {row}");
                            let r = e.emu_start(CODE + 128, CODE + 130, 0, 1);
                            let after = state(&e);
                            let pending = hex(6) & 0x80 != 0;
                            let bucket = if pending {
                                2
                            } else if hex(6) & 0x40 != 0 {
                                1
                            } else {
                                0
                            };
                            counts[bucket] += 1;
                            let raw = fields[9];
                            assert_eq!(raw.len(), 20);
                            let dest = std::array::from_fn(|i| {
                                u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).unwrap()
                            });
                            let correct =
                                r.is_ok() && after == (cw, hex(6), hex(8), dest, before.4);
                            if !correct
                                || e.reg_read(Register::RFLAGS) != incoming
                                || u64::from(hex(7)) != incoming & 0x8d5
                            {
                                first.get_or_insert(row);
                                wrong[bucket] += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(rows.next().is_none());
        assert_eq!(counts, [1024, 1536, 1536]);
        assert_eq!(
            wrong,
            [0, 0, 0],
            "{mode:?}: mismatches [valid, masked underflow, pending underflow]; first {first:?}"
        );
    }
}

/// Native no-wait capture includes the precise destination, status and
/// tag word even when the next waiting instruction must report #MF.
#[test]
fn integer_store_status_matches_silicon_including_pending_exception() {
    const ROWS: &str = include_str!("fixtures/x87_int_store32/amd-pe32.txt");
    let ops = [
        [0xdf, 0x16],
        [0xdb, 0x16],
        [0xdf, 0x1e],
        [0xdb, 0x1e],
        [0xdf, 0x3e],
        [0xdf, 0x0e],
        [0xdb, 0x0e],
        [0xdd, 0x0e],
    ];
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut e = engine_at(mode);
        e.reg_write(Register::RSI, DATA + 32); // destination
        e.memory.write(CODE + 16, &[0x9b]).unwrap();
        let mut rows = ROWS.lines();
        let mut wrong = [0usize; 3];
        let mut first = [None; 3];
        let mut counts = [0usize; 3];
        for (form, op) in ops.iter().enumerate() {
            e.memory.write(CODE, op).unwrap();
            for rc in 0..4 {
                for profile in 0..4 {
                    for index in 0..26 {
                        let row = rows.next().expect("missing native integer-store row");
                        let v: Vec<_> = row.split_ascii_whitespace().collect();
                        assert_eq!(v.len(), 10);
                        assert_eq!(
                            [0, 1, 2, 3].map(|i: usize| v[i].parse::<usize>().unwrap()),
                            [form, rc, profile, index]
                        );
                        let h = |i: usize| u16::from_str_radix(v[i], 16).unwrap();
                        let sig = u64::from_str_radix(v[4], 16).unwrap();
                        let val = remu64::F80 {
                            significand: sig,
                            sign_exponent: h(5),
                        };
                        let cw = (0x037f | (rc as u16) << 10)
                            & match profile {
                                1 => !1,
                                2 => !0x20,
                                _ => 0xffff,
                            };
                        // Seed precisely the observed input to the *store*. The
                        // witness uses FLD/FXAM; neither is the operation being tested.
                        let f = &mut e.cpu.fpu;
                        *f = Default::default();
                        f.push(val);
                        if index == 25 {
                            f.tag_word |= 3 << 14;
                        }
                        f.control_word = cw;
                        f.status_word = h(6) & !0x3800;
                        assert_eq!(f.status_word_with_top(), h(6));
                        let pre_value = f.read_st(0);
                        e.memory.write(DATA + 32, &[0xa5; 8]).unwrap();
                        e.reg_write(Register::RFLAGS, 0xad7);
                        let result = e.emu_start(CODE, CODE + 2, 0, 1);
                        let f = &e.cpu.fpu;
                        let mut written = [0; 8];
                        e.memory.read(DATA + 32, &mut written).unwrap();
                        let pending = h(7) & 0x80 != 0;
                        let bucket = if !pending {
                            0
                        } else if h(7) & 1 != 0 {
                            1
                        } else {
                            2
                        };
                        let expected = u64::from_str_radix(v[9], 16).unwrap().to_be_bytes();
                        let ok = result.is_ok()
                            && written == expected
                            && (f.status_word_with_top(), f.tag_word) == (h(7), h(8))
                            && (bucket != 1 || pre_value.to_bytes() == f.read_st(0).to_bytes())
                            && f.control_word == cw
                            && e.reg_read(Register::RFLAGS) == 0xad7;
                        let wait = e.emu_start(CODE + 16, CODE + 17, 0, 1);
                        let wait_ok = if pending {
                            matches!(wait,Err(remu64::EmulatorError::FaultsInUserMode(ref why)) if why.contains("#MF"))
                                && e.reg_read(Register::RIP) == CODE + 16
                        } else {
                            wait.is_ok()
                        };
                        counts[bucket] += 1;
                        if !ok || !wait_ok {
                            wrong[bucket] += 1;
                            first[bucket].get_or_insert(row);
                        }
                    }
                }
            }
        }
        assert!(rows.next().is_none());
        assert_eq!(counts, [2632, 278, 418]);
        assert_eq!(
            wrong,
            [0, 0, 0],
            "{mode:?}: completed/IM pending/PM pending; counts={counts:?}; first={first:?}"
        );
    }
}

#[test]
fn integer_store_commits_status_and_pop_only_after_destination_accepts_write() {
    // Invalid conversion, inexact tie that rounds away, and an exact negative
    // integer with incoming C1 set. Retrying after a permission repair must
    // be equivalent to one successful store, not a second conversion or pop.
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        for (opcode, width, pop, truncate) in [
            ([0xdf, 0x16], 2, false, false),
            ([0xdb, 0x16], 4, false, false),
            ([0xdf, 0x1e], 2, true, false),
            ([0xdb, 0x1e], 4, true, false),
            ([0xdf, 0x3e], 8, true, false),
            ([0xdf, 0x0e], 2, true, true),
            ([0xdb, 0x0e], 4, true, true),
            ([0xdd, 0x0e], 8, true, true),
        ] {
            for num in [f64::INFINITY, 1.5, -1.0] {
                let mut e = engine_at(mode);
                e.cpu.fpu.push(remu64::F80::from_f64(num));
                e.cpu.fpu.status_word |= 1 << 9;
                e.memory.write(CODE, &opcode).unwrap();
                e.memory.write(DATA, &[0x5a; 8]).unwrap();
                e.memory.protect(DATA, 0x1000, Permission::READ).unwrap();
                e.reg_write(Register::RSI, DATA);
                let before = (
                    e.cpu.fpu.status_word_with_top(),
                    e.cpu.fpu.tag_word,
                    e.cpu.fpu.read_st(0),
                );
                assert!(
                    matches!(e.emu_start(CODE,CODE+2,0,1),Err(remu64::EmulatorError::PermissionDenied{address: DATA,size,kind:remu64::AccessKind::Write}) if size==width)
                );
                assert_eq!(
                    (
                        e.cpu.fpu.status_word_with_top(),
                        e.cpu.fpu.tag_word,
                        e.cpu.fpu.read_st(0)
                    ),
                    before
                );
                let mut out = [0; 8];
                e.memory.read(DATA, &mut out).unwrap();
                assert_eq!(out, [0x5a; 8]);
                e.memory
                    .protect(DATA, 0x1000, Permission::READ | Permission::WRITE)
                    .unwrap();
                e.emu_start(CODE, CODE + 2, 0, 1).unwrap();
                let (val, sw) = if num.is_infinite() {
                    (-1i64 << ((width * 8) - 1), 1)
                } else if num < 0.0 {
                    (-1, 0)
                } else if truncate {
                    (1, 0x20)
                } else {
                    (2, 0x220)
                };
                let mut expected = [0x5a; 8];
                expected[..width].copy_from_slice(&val.to_le_bytes()[..width]);
                e.memory.read(DATA, &mut out).unwrap();
                assert_eq!(out, expected);
                assert_eq!(
                    e.cpu.fpu.status_word_with_top(),
                    sw | if pop { 0 } else { 7 << 11 }
                );
                assert_eq!(
                    e.cpu.fpu.tag_word,
                    if pop {
                        0xffff
                    } else if num.is_infinite() {
                        0xbfff
                    } else {
                        0x3fff
                    }
                );
            }
        }
    }
}

/// Narrow floating-point and packed-BCD stores may also signal invalid.
/// A destination fault must not leak IE (nor pop). Compare the repaired
/// instruction to the same instruction run once with a writable destination.
#[test]
fn float_and_bcd_store_do_not_commit_invalid_before_a_failed_write() {
    for mode in [EngineMode::Mode32, EngineMode::Mode64] {
        let mut wrong = Vec::new();
        for (opcode, width, pop, converts) in [
            ([0xd9, 0x16], 4, false, true),
            ([0xdd, 0x16], 8, false, true),
            ([0xd9, 0x1e], 4, true, true),
            ([0xdd, 0x1e], 8, true, true),
            ([0xdb, 0x3e], 10, true, false),
            ([0xdf, 0x36], 10, true, true),
        ] {
            for value in [
                remu64::F80::from_f64(2.0),
                remu64::F80 {
                    significand: 0x8000000000000031,
                    sign_exponent: 0x7fff,
                },
            ] {
                let mut reference = None;
                for protected in [false, true] {
                    let mut e = engine_at(mode);
                    e.cpu.fpu.push(value);
                    e.reg_write(Register::RSI, DATA);
                    e.memory.write(CODE, &opcode).unwrap();
                    e.memory.write(DATA, &[0x5a; 16]).unwrap();
                    let read_state = |e: &Engine<remu64::OwnedMemory>| {
                        (
                            e.cpu.fpu.status_word_with_top(),
                            e.cpu.fpu.tag_word,
                            e.cpu.fpu.read_st(0),
                        )
                    };
                    if protected {
                        e.memory.protect(DATA, 0x1000, Permission::READ).unwrap();
                        let before = read_state(&e);
                        assert!(
                            matches!(e.emu_start(CODE,CODE+2,0,1),Err(remu64::EmulatorError::PermissionDenied{address: DATA,size,kind:remu64::AccessKind::Write}) if size==width)
                        );
                        if read_state(&e) != before {
                            wrong.push((opcode, width));
                        }
                        let mut buf = [0; 16];
                        e.memory.read(DATA, &mut buf).unwrap();
                        assert_eq!(buf, [0x5a; 16]);
                        e.memory
                            .protect(DATA, 0x1000, Permission::READ | Permission::WRITE)
                            .unwrap();
                    }
                    e.emu_start(CODE, CODE + 2, 0, 1).unwrap();
                    let mut buf = [0; 16];
                    e.memory.read(DATA, &mut buf).unwrap();
                    assert_eq!(&buf[width..], &[0x5a; 16][width..]);
                    assert_eq!(
                        e.cpu.fpu.status_word_with_top() & 0x3801,
                        (if pop { 0 } else { 7 << 11 })
                            | u16::from(converts && value.is_signalling())
                    );
                    if protected {
                        assert_eq!(reference, Some((read_state(&e), buf)));
                    } else {
                        reference = Some((read_state(&e), buf));
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{mode:?}: {} stores leaked invalid on destination fault: {wrong:?}",
            wrong.len()
        );
    }
}

// ------------------------------------------------- unmasked arithmetic, C1

/// An unmasked IE or ZE in the arithmetic family is a pre-computation
/// exception (SDM Vol. 1 §8.5.1, §8.5.3): no write, no pop, the flag plus ES
/// and B, and #MF at the next waiting instruction. The differential case
/// `unmasked_arithmetic_exceptions_leave_the_stack_and_set_the_summary` holds
/// the same rows against the host; this one also takes the #MF at the `FWAIT`.
#[test]
fn unmasked_arithmetic_exception_suppresses_write_and_pop() {
    // (what, control word, operand pushes, instruction, ST values afterwards,
    // status word read by FNSTSW AX)
    type Row = (
        &'static str,
        u16,
        &'static [u8],
        &'static [u8],
        &'static [f64],
        u16,
    );
    let rows: [Row; 6] = [
        // fld1; fldz; fdivp st(1),st
        (
            "fdivp 1/0",
            0x037B,
            &[0xD9, 0xE8, 0xD9, 0xEE],
            &[0xDE, 0xF9],
            &[0.0, 1.0],
            0xB084,
        ),
        // fldz; fldz; fdivp st(1),st
        (
            "fdivp 0/0",
            0x037E,
            &[0xD9, 0xEE, 0xD9, 0xEE],
            &[0xDE, 0xF9],
            &[0.0, 0.0],
            0xB081,
        ),
        // fld1; fldz; fdiv st,st(1) is 0/1 and raises nothing; fdivr is 1/0
        (
            "fdivr st,st(1)",
            0x037B,
            &[0xD9, 0xE8, 0xD9, 0xEE],
            &[0xD8, 0xF9],
            &[0.0, 1.0],
            0xB084,
        ),
        // fld1; fidiv dword [rsi+16] (zero)
        (
            "fidiv m32int 0",
            0x037B,
            &[0xD9, 0xE8],
            &[0xDA, 0x76, 0x10],
            &[1.0],
            0xB884,
        ),
        // fld1; fadd qword [rsi+24] (signalling NaN)
        (
            "fadd m64fp sNaN",
            0x037E,
            &[0xD9, 0xE8],
            &[0xDC, 0x46, 0x18],
            &[1.0],
            0xB881,
        ),
        // fldz; fadd qword [rsi+32] (the smallest binary64 subnormal)
        (
            "fadd m64fp denormal",
            0x037D,
            &[0xD9, 0xEE],
            &[0xDC, 0x46, 0x20],
            &[0.0],
            0xB882,
        ),
    ];
    for (what, cw, pushes, op, stack, status) in rows {
        let mut e = engine_at(EngineMode::Mode64);
        e.reg_write(Register::RSI, DATA);
        e.memory.write(DATA, &cw.to_le_bytes()).unwrap();
        e.memory.write(DATA + 16, &0u32.to_le_bytes()).unwrap();
        e.memory
            .write(DATA + 24, &0x7FF0_0000_0000_0001u64.to_le_bytes())
            .unwrap();
        e.memory.write(DATA + 32, &1u64.to_le_bytes()).unwrap();
        // fninit; fldcw [rsi]; pushes; op; fnstsw ax; fwait; mov byte [rsi+64],1
        let mut code = vec![0xDB, 0xE3, 0xD9, 0x2E];
        code.extend_from_slice(pushes);
        code.extend_from_slice(op);
        code.extend_from_slice(&[0xDF, 0xE0]);
        let wait = CODE + code.len() as u64;
        code.extend_from_slice(&[0x9B, 0xC6, 0x46, 0x40, 0x01]);
        let end = CODE + code.len() as u64;
        e.memory.write(CODE, &code).unwrap();

        let stop = e.emu_start(CODE, end, 0, 0);
        assert!(
            matches!(stop, Err(remu64::EmulatorError::FaultsInUserMode(ref why)) if why.contains("#MF")),
            "{what}: expected #MF at the FWAIT, got {stop:?}"
        );
        assert_eq!(
            e.reg_read(Register::RIP),
            wait,
            "{what}: #MF names the FWAIT"
        );
        assert_eq!(e.memory.read_u8(DATA + 64).unwrap(), 0, "{what}");
        assert_eq!(e.reg_read(Register::AX) as u16, status, "{what}: FNSTSW AX");
        let fpu = &e.cpu.fpu;
        assert_eq!(fpu.top as usize, 8 - stack.len(), "{what}: TOP moved");
        for (i, value) in stack.iter().enumerate() {
            assert_eq!(fpu.read_st_f64(i as u8), *value, "{what}: ST({i})");
        }
    }
}

/// C1 reports the round-up of the last rounding instruction, but the SDM
/// defines it for each instruction separately, and the loads, FXCH, FABS,
/// FCHS and an exact FADD all leave it 0. After `FISTP` rounds 1.5 up to 2,
/// none of them may carry the stale 1 forward.
#[test]
fn c1_does_not_survive_the_next_instruction_that_defines_it() {
    let rows: [(&str, &[u8]); 7] = [
        ("fld m64fp", &[0xDD, 0x46, 0x08]),
        ("fild m16int", &[0xDF, 0x46, 0x10]),
        ("fld st(0)", &[0xD9, 0xC0]),
        ("fxch st(1)", &[0xD9, 0xC9]),
        ("fabs", &[0xD9, 0xE1]),
        ("fchs", &[0xD9, 0xE0]),
        ("faddp 1+1", &[0xDE, 0xC1]),
    ];
    for (what, op) in rows {
        let mut e = engine_at(EngineMode::Mode64);
        e.reg_write(Register::RSI, DATA);
        e.memory.write(DATA + 8, &1.5f64.to_le_bytes()).unwrap();
        // fninit; fld1; fld1; fld qword [rsi+8]; fistp word [rsi+16]; fnstsw ax
        let prefix = [
            0xDB, 0xE3, 0xD9, 0xE8, 0xD9, 0xE8, 0xDD, 0x46, 0x08, 0xDF, 0x5E, 0x10, 0xDF, 0xE0,
        ];
        e.memory.write(CODE, &prefix).unwrap();
        e.emu_start(CODE, CODE + prefix.len() as u64, 0, 0).unwrap();
        assert_eq!(e.reg_read(Register::AX) & 0x0200, 0x0200, "{what}: setup");
        // op; fnstsw ax
        let mut code = op.to_vec();
        code.extend_from_slice(&[0xDF, 0xE0]);
        e.memory.write(CODE + 0x100, &code).unwrap();
        e.emu_start(CODE + 0x100, CODE + 0x100 + code.len() as u64, 0, 0)
            .unwrap();
        assert_eq!(e.reg_read(Register::AX) & 0x0200, 0, "{what}: C1 is stale");
    }
}
