//! Regression tests for `XSAVEC64` / `XRSTOR64`, the two members of the XSAVE
//! family this engine dispatches at all.
//!
//! The x87 component used to be fabricated in both directions: `XSAVEC64`
//! wrote a constant `0x037F` control word, a zero status word, a tag byte
//! claiming every register empty, and *never wrote `ST0`-`ST7` at all*, while
//! `XRSTOR64` read none of it back. A guest that saved and restored around a
//! call lost its whole FPU stack and got no error — the same defect P1.3
//! found in `FXRSTOR`, one layer up.
//!
//! Reference semantics (Intel SDM Vol. 1 ch. 13, Vol. 2 "XSAVEC"/"XRSTOR"):
//!
//! * The **legacy region** — the first 512 bytes — has the same layout in the
//!   standard and the compacted form; compaction only rearranges the extended
//!   region at offset 576 and beyond. So components 0 and 1 sit at the same
//!   offsets `FXSAVE` uses: FCW/FSW/abridged FTW at +0/+2/+4, FOP/FIP/FDP at
//!   +6..+24, MXCSR and MXCSR_MASK at +24/+28, the eight `ST(i)` slots at +32
//!   (16-byte stride, 80-bit extended in the low ten bytes) and XMM0-XMM15 at
//!   +160.
//! * **The components are separately requestable** through EDX:EAX. Component
//!   0 owns bytes 0-23 and 32-159; component 1 owns bytes 24-31 and 160-415.
//!   Saving one must not write the other's bytes, and restoring one must not
//!   disturb the other's registers.
//! * **`XRSTOR` initializes rather than skips.** For a component whose RFBM
//!   bit is set but whose XSTATE_BV bit is clear, the component is loaded with
//!   its *initial configuration* — for x87 that is FCW `0x037F`, FSW 0, tag
//!   word `0xFFFF`, TOP 0 and zeroed registers; for SSE, MXCSR `0x1F80` and
//!   zeroed XMM registers. Leaving the old state in place is not the same
//!   thing.
//!
//! Every value seeded below is one the fabricating code could not have
//! produced: a control word that is not `0x037F`, a status word that is not
//! zero, a stack that is not empty, and register values that are not zero.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;
/// The save area itself, comfortably inside the mapped data page.
const AREA: u64 = DATA + 0x200;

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

fn read_area(engine: &Engine<remu64::OwnedMemory>, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    engine.memory.read(AREA, &mut buf).unwrap();
    buf
}

/// Push three distinguishable values, then dirty the control and status words
/// to values `FNINIT` would never leave behind. Returns the saved tag word.
fn seed_distinctive_fpu_state(engine: &mut Engine<remu64::OwnedMemory>) -> u16 {
    for (i, value) in [3.25f64, -7.5, 1.0e100].iter().enumerate() {
        engine
            .memory
            .write(DATA + i as u64 * 8, &value.to_le_bytes())
            .unwrap();
    }
    engine.reg_write(Register::RCX, DATA);
    let code = assemble(|a| {
        a.fld(qword_ptr(rcx + 16i32))?; // ends up ST(2)
        a.fld(qword_ptr(rcx + 8i32))?; // ends up ST(1)
        a.fld(qword_ptr(rcx)) // ends up ST(0)
    });
    run(engine, &code, 3);

    engine.cpu.fpu.control_word = 0x0F7F; // not the 0x037F default
    engine.cpu.fpu.status_word = 0x4501; // C3, C0 and IE set; not zero
    engine.cpu.fpu.tag_word
}

fn clobber_fpu_state(engine: &mut Engine<remu64::OwnedMemory>) {
    engine.cpu.fpu.st_regs = [f64::from_bits(0xDEAD_BEEF_DEAD_BEEF); 8];
    engine.cpu.fpu.top = 2;
    engine.cpu.fpu.control_word = 0x0000;
    engine.cpu.fpu.status_word = 0x00FF;
    engine.cpu.fpu.tag_word = 0x0000;
}

/// A compiler emits `mov eax, mask; xor edx, edx` ahead of an XSAVE; the mask
/// is placed directly here, since the instruction only reads EDX:EAX.
fn request(engine: &mut Engine<remu64::OwnedMemory>, mask: u64) {
    engine.reg_write(Register::RAX, mask & 0xFFFF_FFFF);
    engine.reg_write(Register::RDX, mask >> 32);
    engine.reg_write(Register::RSI, AREA);
}

// ------------------------------------------------------------ the round trip

/// The whole point: save the live x87 state, destroy it, restore it, and get
/// it back. Against the fabricating implementation this fails on the very
/// first field, because `XSAVEC64` wrote a constant `0x037F` and `XRSTOR64`
/// read nothing at all.
#[test]
fn xsavec64_xrstor64_round_trips_the_live_x87_state() {
    let mut engine = engine();
    let saved_tag = seed_distinctive_fpu_state(&mut engine);
    assert_eq!(engine.cpu.fpu.top, 5, "three pushes must leave TOP at 5");

    request(&mut engine, 1); // component 0 only
    run(&mut engine, &assemble(|a| a.xsavec64(ptr(rsi))), 1);

    clobber_fpu_state(&mut engine);

    request(&mut engine, 1);
    run(&mut engine, &assemble(|a| a.xrstor64(ptr(rsi))), 1);

    assert_eq!(
        engine.cpu.fpu.control_word, 0x0F7F,
        "FCW must be the live one at the time of the save, not a constant"
    );
    assert_eq!(
        engine.cpu.fpu.status_word, 0x4501,
        "FSW must survive, with TOP split back out of bits 11-13"
    );
    assert_eq!(engine.cpu.fpu.top, 5, "TOP travels inside FSW[13:11]");
    assert_eq!(engine.cpu.fpu.read_st(0), 3.25);
    assert_eq!(engine.cpu.fpu.read_st(1), -7.5);
    assert_eq!(engine.cpu.fpu.read_st(2), 1.0e100);
    assert_eq!(
        engine.cpu.fpu.tag_word, saved_tag,
        "the abridged tag byte says only empty/not-empty; the two-bit tags are \
         rebuilt from the values and must reproduce the saved word"
    );
}

/// The x87 bytes `XSAVEC64` writes must be, byte for byte, the ones `FXSAVE`
/// writes — they are one layout, and two implementations of one layout drift.
#[test]
fn xsavec64_writes_the_same_x87_bytes_fxsave_does() {
    let mut engine = engine();
    seed_distinctive_fpu_state(&mut engine);

    request(&mut engine, 1);
    run(&mut engine, &assemble(|a| a.xsavec64(ptr(rsi))), 1);
    let xsavec_image = read_area(&engine, 512);

    engine.reg_write(Register::RSI, AREA);
    run(&mut engine, &assemble(|a| a.fxsave64(ptr(rsi))), 1);
    let fxsave_image = read_area(&engine, 512);

    assert_eq!(
        xsavec_image[0..24],
        fxsave_image[0..24],
        "FCW/FSW/FTW/FOP/FIP/FDP must match FXSAVE's"
    );
    assert_eq!(
        xsavec_image[32..160],
        fxsave_image[32..160],
        "the eight ST slots must match FXSAVE's"
    );
}

// -------------------------------------------------- the component mask holds

/// Saving component 0 must not write component 1's bytes: MXCSR and
/// MXCSR_MASK at +24, and XMM0-XMM15 at +160. A naive "just call fxsave"
/// violates exactly this.
#[test]
fn xsavec64_component_zero_leaves_the_sse_fields_untouched() {
    let mut engine = engine();
    seed_distinctive_fpu_state(&mut engine);
    engine.memory.write(AREA + 24, &[0xA5; 8]).unwrap();
    engine.memory.write(AREA + 160, &[0xA5; 256]).unwrap();

    request(&mut engine, 1);
    run(&mut engine, &assemble(|a| a.xsavec64(ptr(rsi))), 1);

    let image = read_area(&engine, 416);
    assert_eq!(
        image[24..32],
        [0xA5; 8],
        "MXCSR area belongs to component 1"
    );
    assert_eq!(
        image[160..416],
        [0xA5; 256],
        "the XMM area belongs to component 1"
    );
    assert_ne!(&image[0..2], &[0xA5, 0xA5], "component 0 was still saved");
}

/// And the converse: saving component 1 must not write component 0's bytes.
#[test]
fn xsavec64_component_one_leaves_the_x87_fields_untouched() {
    let mut engine = engine();
    seed_distinctive_fpu_state(&mut engine);
    engine.memory.write(AREA, &[0xA5; 24]).unwrap();
    engine.memory.write(AREA + 32, &[0xA5; 128]).unwrap();
    engine.xmm_write(Register::XMM2, 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00);

    request(&mut engine, 2);
    run(&mut engine, &assemble(|a| a.xsavec64(ptr(rsi))), 1);

    let image = read_area(&engine, 416);
    assert_eq!(
        image[0..24],
        [0xA5; 24],
        "FCW/FSW/FTW belong to component 0"
    );
    assert_eq!(
        image[32..160],
        [0xA5; 128],
        "the ST slots belong to component 0"
    );
    assert_eq!(
        u128::from_le_bytes(image[192..208].try_into().unwrap()),
        0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00,
        "component 1 was still saved"
    );
}

/// Restoring component 1 must not touch the FPU.
#[test]
fn xrstor64_component_one_leaves_the_x87_registers_alone() {
    let mut engine = engine();
    seed_distinctive_fpu_state(&mut engine);

    request(&mut engine, 3); // save both components
    run(&mut engine, &assemble(|a| a.xsavec64(ptr(rsi))), 1);

    clobber_fpu_state(&mut engine);
    request(&mut engine, 2); // restore SSE only
    run(&mut engine, &assemble(|a| a.xrstor64(ptr(rsi))), 1);

    assert_eq!(
        engine.cpu.fpu.control_word, 0x0000,
        "an SSE-only restore must leave FCW as the guest left it"
    );
    assert_eq!(engine.cpu.fpu.top, 2, "and TOP");
    assert_eq!(
        engine.cpu.fpu.read_st(0).to_bits(),
        0xDEAD_BEEF_DEAD_BEEF,
        "and the register stack"
    );
}

/// Restoring component 0 must not touch MXCSR or the XMM registers.
#[test]
fn xrstor64_component_zero_leaves_the_sse_registers_alone() {
    let mut engine = engine();
    seed_distinctive_fpu_state(&mut engine);
    engine.cpu.mxcsr = 0x1F80;
    engine.xmm_write(Register::XMM5, 0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100);

    request(&mut engine, 3);
    run(&mut engine, &assemble(|a| a.xsavec64(ptr(rsi))), 1);

    clobber_fpu_state(&mut engine);
    engine.cpu.mxcsr = 0x0000;
    engine.xmm_write(Register::XMM5, 0);

    request(&mut engine, 1); // restore x87 only
    run(&mut engine, &assemble(|a| a.xrstor64(ptr(rsi))), 1);

    assert_eq!(engine.cpu.fpu.control_word, 0x0F7F, "x87 did come back");
    assert_eq!(
        engine.cpu.mxcsr, 0x0000,
        "an x87-only restore must leave MXCSR as the guest left it"
    );
    assert_eq!(
        engine.xmm_read(Register::XMM5),
        0,
        "and the XMM registers with it"
    );
}

// ------------------------------------------- XSTATE_BV clear means initialize

/// A component whose RFBM bit is set but whose XSTATE_BV bit is clear is
/// loaded with its *initial configuration*, not left alone. Real hardware
/// produces such images routinely: `XSAVEC` clears the XSTATE_BV bit of any
/// component that is in its initial state, so an image saved from a program
/// that had not used the FPU carries a clear bit 0.
#[test]
fn xrstor64_initializes_a_component_whose_xstate_bv_bit_is_clear() {
    let mut engine = engine();
    seed_distinctive_fpu_state(&mut engine);
    engine.cpu.mxcsr = 0x9F80;
    engine.xmm_write(Register::XMM1, u128::MAX);

    // A header claiming neither component is present, over a legacy region
    // full of values that must not be loaded.
    engine.memory.write(AREA, &[0x5A; 512]).unwrap();
    engine
        .memory
        .write(AREA + 512, &0u64.to_le_bytes())
        .unwrap();
    engine
        .memory
        .write(AREA + 520, &(1u64 << 63).to_le_bytes())
        .unwrap();

    request(&mut engine, 3);
    run(&mut engine, &assemble(|a| a.xrstor64(ptr(rsi))), 1);

    assert_eq!(engine.cpu.fpu.control_word, 0x037F, "x87 initial FCW");
    assert_eq!(engine.cpu.fpu.status_word, 0);
    assert_eq!(engine.cpu.fpu.tag_word, 0xFFFF, "every register empty");
    assert_eq!(engine.cpu.fpu.top, 0);
    assert_eq!(engine.cpu.fpu.st_regs, [0.0; 8]);
    assert_eq!(engine.cpu.mxcsr, 0x1F80, "SSE initial MXCSR");
    assert_eq!(engine.xmm_read(Register::XMM1), 0);
}
