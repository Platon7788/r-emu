//! Regression tests for the XSAVE family: `XSAVE`/`XSAVE64`,
//! `XSAVEC`/`XSAVEC64` and `XRSTOR`/`XRSTOR64`.
//!
//! Its *shape* — where each component sits, how big the area is, and which
//! header bytes each instruction writes — is measured against this host in
//! `tests/xsave_area_test.rs`. This file is about what the components mean.
//!
//! # Component 2, and the difference between omitted and dropped
//!
//! `YMM_Hi128` used to be **dropped rather than refused**: a request for it
//! returned `Ok` with `XSTATE_BV = 0x3`, a header that says the component was
//! in its initial configuration. A guest that saved around a call, did AVX
//! work and restored got its YMM upper halves silently zeroed *and* a header
//! saying that was correct — the worst class of answer this project
//! recognises, a plausible wrong one in place of a loud refusal.
//!
//! The tests below have to separate three outcomes that a careless assertion
//! cannot tell apart:
//!
//! * the component was **saved** — bytes written, `XSTATE_BV` bit set;
//! * the component was **omitted because it was initial** — no bytes, bit
//!   clear, which a restore then turns back into the initial configuration;
//! * the component was **dropped** — no bytes, bit clear, and the register
//!   contents lost.
//!
//! The second and third produce an identical image, so no test over the bytes
//! alone can distinguish them. What distinguishes them here is that remu64
//! never takes the second path: it reports `XINUSE` as all-ones, so every
//! requested component is written and every requested bit is set, *including
//! when the state is exactly the initial configuration*. That is what
//! [`xsave_sets_component_twos_bit_even_when_the_upper_halves_are_zero`] pins,
//! and it is why a clear bit in an image remu64 produced can only mean "you
//! did not ask for it".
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
//! * **Component 2 is the extended region's first and only tenant here**: 256
//!   bytes at offset 576 holding bits 255:128 of YMM0-YMM15, sixteen bytes
//!   each. Its low halves are component 1's, 416 bytes earlier — one register
//!   file, split across two separately requestable components, which is why
//!   `XRSTOR`'s component 1 uses the *legacy* XMM write.
//! * **The components are separately requestable** through EDX:EAX. Component
//!   0 owns bytes 0-23 and 32-159; component 1 owns 160-415; component 2 owns
//!   576-831. Saving one must not write another's bytes, and restoring one
//!   must not disturb another's registers.
//! * **MXCSR and MXCSR_MASK, bytes 24-31, belong to no component**, and this
//!   entry gave them to component 1 until P1.15 — a sentence the file's own
//!   `component_two_and_the_legacy_region_do_not_write_over_each_other`
//!   contradicts, since that test is the one that measured a component-2
//!   request writing those eight bytes. The rules are three, one per
//!   instruction: `XSAVE` writes them when `RFBM[1] = 1` **or** `RFBM[2] = 1`;
//!   `XSAVEC` writes them only for component 1; and `XRSTOR` of a
//!   *standard-format* image loads MXCSR from +24 whenever either vector
//!   component is requested, regardless of `XSTATE_BV[1]`, while `XRSTOR` of a
//!   *compacted* image does follow `XSTATE_BV[1]`.
//! * **`XRSTOR` initializes rather than skips.** For a component whose RFBM
//!   bit is set but whose XSTATE_BV bit is clear, the component is loaded with
//!   its *initial configuration* — for x87 that is FCW `0x037F`, FSW 0, tag
//!   word `0xFFFF`, TOP 0 and zeroed registers; for SSE, zeroed XMM registers;
//!   for `YMM_Hi128`, bits 255:128 of every YMM register zeroed with the low
//!   halves untouched. Leaving the old state in place is not the same thing.
//!   **MXCSR is the exception, and this entry used to fold it in.** `0x1F80` is
//!   the initial value only for a *compacted* image whose `XSTATE_BV[1]` is
//!   clear; from a *standard-format* image MXCSR is loaded from offset +24
//!   whichever way `XSTATE_BV[1]` sits, because MXCSR is not component 1's.
//!   `xrstor64_initializes_a_component_whose_xstate_bv_bit_is_clear` builds a
//!   compacted header on purpose, so its `0x1F80` is right; the standard-format
//!   MXCSR path is not asserted in this file.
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

/// The pattern [`clobber_fpu_state`] writes into every ST slot: something a
/// restore cannot arrive at by accident, and — since the register file is the
/// 80-bit format — ten bytes of it rather than eight.
///
/// It used to be `f64::from_bits(0xDEAD_BEEF_DEAD_BEEF)`, and the assertion that
/// read it back compared `f64` bits. Both had to move together: this value's
/// exponent is far outside what a double can hold, so narrowing it gives an
/// infinity and says nothing at all about which ten bytes survived.
const CLOBBER: remu64::F80 = remu64::F80 {
    significand: 0xDEAD_BEEF_DEAD_BEEF,
    sign_exponent: 0xDEAD,
};

fn clobber_fpu_state(engine: &mut Engine<remu64::OwnedMemory>) {
    engine.cpu.fpu.st_regs = [CLOBBER; 8];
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
    assert_eq!(engine.cpu.fpu.read_st_f64(0), 3.25);
    assert_eq!(engine.cpu.fpu.read_st_f64(1), -7.5);
    assert_eq!(engine.cpu.fpu.read_st_f64(2), 1.0e100);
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
        engine.cpu.fpu.read_st(0),
        CLOBBER,
        "and the register stack, all eighty bits of it"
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
    assert_eq!(engine.cpu.fpu.st_regs, [remu64::F80::ZERO; 8]);
    assert_eq!(engine.cpu.mxcsr, 0x1F80, "SSE initial MXCSR");
    assert_eq!(engine.xmm_read(Register::XMM1), 0);
}

// ------------------------------------------------ component 2: YMM_Hi128

/// Sixteen distinguishable upper halves — one per YMM register, so a handler
/// that writes the right bytes to the wrong slot is caught as surely as one
/// that writes nothing.
const YMM_REGS: [Register; 16] = [
    Register::YMM0,
    Register::YMM1,
    Register::YMM2,
    Register::YMM3,
    Register::YMM4,
    Register::YMM5,
    Register::YMM6,
    Register::YMM7,
    Register::YMM8,
    Register::YMM9,
    Register::YMM10,
    Register::YMM11,
    Register::YMM12,
    Register::YMM13,
    Register::YMM14,
    Register::YMM15,
];

/// The value seeded into YMM`i`: distinct per register in both halves, and in
/// no way derivable from the register number by an off-by-one that a
/// wrong-offset save would produce (`0x11` apart, not `1`).
fn seeded_ymm(i: usize) -> [u128; 2] {
    let low = 0x1000_0000_0000_0000_0000_0000_0000_0000u128 + (i as u128 * 0x11);
    let high = 0xC0FF_EE00_0000_0000_0000_0000_0000_0000u128 + (i as u128 * 0x11);
    [low, high]
}

fn seed_distinctive_ymm_state(engine: &mut Engine<remu64::OwnedMemory>) {
    for (i, reg) in YMM_REGS.into_iter().enumerate() {
        engine.ymm_write(reg, seeded_ymm(i));
    }
}

fn clobber_ymm_state(engine: &mut Engine<remu64::OwnedMemory>) {
    for reg in YMM_REGS {
        engine.ymm_write(reg, [u128::MAX, u128::MAX]);
    }
}

/// Where component 2 begins in both formats. Written as a literal rather than
/// imported, for the same reason `mxcsr_mask_test.rs` writes `MXCSR_MASK` out:
/// importing it would make the assertion agree with whatever `src/` said.
/// `tests/xsave_area_test.rs` is where the number is checked against silicon.
const YMM_HI128_AT: u64 = 576;

/// **The defect this item exists for.** Save the live YMM state, destroy it,
/// restore it, and get it back.
///
/// Against the implementation that dropped component 2 this fails twice over:
/// the upper halves come back as whatever the clobber left, and the header
/// claimed they were initial while it happened.
#[test]
fn xsave_xrstor_round_trips_the_ymm_upper_halves() {
    let mut engine = engine();
    seed_distinctive_ymm_state(&mut engine);

    request(&mut engine, 7);
    run(&mut engine, &assemble(|a| a.xsave64(ptr(rsi))), 1);

    clobber_ymm_state(&mut engine);

    request(&mut engine, 7);
    run(&mut engine, &assemble(|a| a.xrstor64(ptr(rsi))), 1);

    for (i, reg) in YMM_REGS.into_iter().enumerate() {
        assert_eq!(
            engine.ymm_read(reg),
            seeded_ymm(i),
            "YMM{i} did not survive the round trip"
        );
    }
}

/// The bytes go where the layout says, in register order, at a 16-byte stride
/// from offset 576 — not at some other offset that happens to round-trip
/// because the save and the restore agree with each other.
///
/// A save and a restore that share a wrong offset are indistinguishable from a
/// correct pair by any round-trip test. This is the assertion that separates
/// them, and it is why the offset above is a literal.
#[test]
fn component_two_is_written_at_576_in_register_order() {
    let mut engine = engine();
    seed_distinctive_ymm_state(&mut engine);

    request(&mut engine, 4); // component 2 alone
    run(&mut engine, &assemble(|a| a.xsave64(ptr(rsi))), 1);

    let image = read_area(&engine, 832);
    for i in 0..16usize {
        let at = YMM_HI128_AT as usize + i * 16;
        assert_eq!(
            u128::from_le_bytes(image[at..at + 16].try_into().unwrap()),
            seeded_ymm(i)[1],
            "YMM{i}'s upper half belongs at offset {at}"
        );
    }
}

/// A request for component 2 alone must not write the legacy region **except
/// for MXCSR and MXCSR_MASK**, and a request for components 0 and 1 must not
/// write the extended one — the same component-mask rule the x87/SSE pair
/// above is held to, across the header this time.
///
/// # The exception, which used to be an assertion that it did not exist
///
/// This test read `image[0..512] == [0xA5; 512]` — "component 2 must not
/// touch the legacy region" — and the hardware disagrees. MXCSR is not a
/// state component: it decides how both SSE and AVX results are rounded, and
/// `XSAVE` writes it and MXCSR_MASK if `RFBM[1] = 1` **or** `RFBM[2] = 1`. So
/// eight bytes of the legacy region belong to a component-2 request after all,
/// and the assertion here is now those eight bytes rather than their absence.
///
/// It was not corrected by reading the handler. `differential/xsave.rs`'s
/// `xsave64 rfbm=4` case ran this exact request on silicon, over a planted
/// `0x1FA0` at +24, and reported the hardware overwriting it; the handler was
/// wrong and is fixed. What this test adds beyond that case is the **contrast
/// with `XSAVEC`**, checked below on the same image: the compacted form treats
/// MXCSR as part of component 1's footprint and leaves those same eight bytes
/// alone for the same request mask. Two rules, one assertion each, side by
/// side — which is the thing a round trip cannot show.
#[test]
fn component_two_and_the_legacy_region_do_not_write_over_each_other() {
    let mut only_two = engine();
    seed_distinctive_fpu_state(&mut only_two);
    seed_distinctive_ymm_state(&mut only_two);
    only_two.cpu.mxcsr = 0x1FA0;
    only_two.memory.write(AREA, &[0xA5; 832]).unwrap();

    request(&mut only_two, 4);
    run(&mut only_two, &assemble(|a| a.xsave64(ptr(rsi))), 1);
    let image = read_area(&only_two, 832);
    assert_eq!(
        image[0..24],
        [0xA5; 24],
        "component 2 must not touch component 0's half of the legacy region"
    );
    assert_eq!(
        &image[24..32],
        // MXCSR, then the MXCSR_MASK `mxcsr_mask_test.rs` establishes.
        &[0xA0, 0x1F, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00],
        "but MXCSR is not a state component: XSAVE writes it and its mask for \
         a request naming component 1 or component 2"
    );
    assert_eq!(
        image[32..512],
        [0xA5; 480],
        "and nothing else of the legacy region"
    );
    assert_ne!(image[576..592], [0xA5; 16], "component 2 was saved");

    // The compacted form's answer to the same request, which is the opposite
    // one: there MXCSR travels with component 1 and component 1 was not asked
    // for. See `differential/xsave.rs`'s `xsavec64 rfbm=4`.
    let mut compacted = engine();
    seed_distinctive_fpu_state(&mut compacted);
    seed_distinctive_ymm_state(&mut compacted);
    compacted.cpu.mxcsr = 0x1FA0;
    compacted.memory.write(AREA, &[0xA5; 832]).unwrap();

    request(&mut compacted, 4);
    run(&mut compacted, &assemble(|a| a.xsavec64(ptr(rsi))), 1);
    let image = read_area(&compacted, 832);
    assert_eq!(
        image[0..512],
        [0xA5; 512],
        "XSAVEC of component 2 alone touches no part of the legacy region, \
         MXCSR included"
    );
    assert_ne!(image[576..592], [0xA5; 16], "component 2 was still saved");

    let mut fresh = engine();
    seed_distinctive_fpu_state(&mut fresh);
    seed_distinctive_ymm_state(&mut fresh);
    fresh.memory.write(AREA, &[0xA5; 832]).unwrap();

    request(&mut fresh, 3);
    run(&mut fresh, &assemble(|a| a.xsave64(ptr(rsi))), 1);
    let image = read_area(&fresh, 832);
    assert_eq!(
        image[576..832],
        [0xA5; 256],
        "components 0 and 1 must not touch the extended region"
    );
    assert_ne!(&image[0..2], &[0xA5, 0xA5], "but they were saved");
}

/// **Omitted-because-initial versus dropped.** remu64 reports `XINUSE` as
/// all-ones, so a requested component is written and its bit is set even when
/// its state is exactly the initial configuration.
///
/// The two outcomes produce the same image on hardware, so this is not a claim
/// about the architecture — it is a claim about *this* engine, and it is what
/// makes a clear bit in a remu64-produced header mean one thing only: "you did
/// not ask for it." Against the dropping implementation, bit 2 was clear here
/// while YMM state existed and was lost.
#[test]
fn xsave_sets_component_twos_bit_even_when_the_upper_halves_are_zero() {
    let mut engine = engine();
    for reg in YMM_REGS {
        engine.ymm_write(reg, [u128::MAX, 0]); // low half live, upper initial
    }
    engine.memory.write(AREA, &[0xA5; 832]).unwrap();

    request(&mut engine, 7);
    run(&mut engine, &assemble(|a| a.xsavec64(ptr(rsi))), 1);

    let image = read_area(&engine, 832);
    let xstate_bv = u64::from_le_bytes(image[512..520].try_into().unwrap());
    assert_eq!(
        xstate_bv & 4,
        4,
        "component 2 was requested, so its bit is set whatever the register contents"
    );
    assert_eq!(
        image[576..832],
        [0u8; 256],
        "and the bytes were written — all zero, because that is what the registers held"
    );
}

/// **The header must report exactly the components that were written — no
/// more.** A bit set over bytes nobody wrote is the original defect with its
/// sign flipped: the guest is told to trust 256 bytes of whatever the buffer
/// held.
///
/// This test exists because the mutation that sets bit 2 unconditionally in
/// `execute_xsave` **survived** the suite as first written. Every test then
/// asked for all three components, so `RFBM | 4` and `RFBM` were the same
/// number everywhere and the lie had nowhere to show. The case that catches it
/// is the one nothing else did: a request that *excludes* a component, with the
/// header read back.
#[test]
fn xsave_reports_exactly_the_components_it_wrote_and_no_more() {
    let mut without_two = engine();
    seed_distinctive_fpu_state(&mut without_two);
    seed_distinctive_ymm_state(&mut without_two);
    without_two.memory.write(AREA, &[0u8; 832]).unwrap();

    request(&mut without_two, 3); // components 0 and 1; not 2
    run(&mut without_two, &assemble(|a| a.xsave64(ptr(rsi))), 1);

    let image = read_area(&without_two, 832);
    let xstate_bv = u64::from_le_bytes(image[512..520].try_into().unwrap());
    assert_eq!(
        xstate_bv, 3,
        "component 2 was not requested and not written, so its bit must be clear — a set bit \
         here tells the guest to trust bytes nobody wrote"
    );
    assert_eq!(
        image[576..832],
        [0u8; 256],
        "and the bytes really were not written"
    );

    // The same for a request of component 2 alone: bits 0 and 1 stay clear.
    let mut only_two = engine();
    seed_distinctive_fpu_state(&mut only_two);
    seed_distinctive_ymm_state(&mut only_two);
    only_two.memory.write(AREA, &[0u8; 832]).unwrap();

    request(&mut only_two, 4);
    run(&mut only_two, &assemble(|a| a.xsavec64(ptr(rsi))), 1);

    let image = read_area(&only_two, 832);
    assert_eq!(
        u64::from_le_bytes(image[512..520].try_into().unwrap()),
        4,
        "XSAVEC's XSTATE_BV is the request mask, and the request was component 2 alone"
    );
    assert_eq!(
        u64::from_le_bytes(image[520..528].try_into().unwrap()),
        (1u64 << 63) | 4,
        "and XCOMP_BV names the same single component"
    );
}

/// The mirror rule, and the one that is invisible until a guest depends on it:
/// a component requested with its `XSTATE_BV` bit clear is loaded with its
/// **initial configuration**, not left alone.
///
/// The low halves must survive, because they are component 1's.
#[test]
fn xrstor_initializes_component_two_when_its_xstate_bv_bit_is_clear() {
    let mut engine = engine();
    seed_distinctive_ymm_state(&mut engine);

    // Save components 0 and 1 only, so the header's bit 2 is clear over an
    // extended region full of values that must not be loaded.
    engine
        .memory
        .write(AREA + YMM_HI128_AT, &[0x5A; 256])
        .unwrap();
    request(&mut engine, 3);
    run(&mut engine, &assemble(|a| a.xsavec64(ptr(rsi))), 1);

    // Now ask for all three back.
    request(&mut engine, 7);
    run(&mut engine, &assemble(|a| a.xrstor64(ptr(rsi))), 1);

    for (i, reg) in YMM_REGS.into_iter().enumerate() {
        let value = engine.ymm_read(reg);
        assert_eq!(
            value[1], 0,
            "YMM{i}'s upper half must be initialized, not left as it was and not loaded from \
             the 0x5A bytes the image happened to contain"
        );
        assert_eq!(
            value[0],
            seeded_ymm(i)[0],
            "YMM{i}'s low half is component 1's and it was restored, not zeroed"
        );
    }
}

/// A restore of component 1 alone leaves the upper halves exactly as the guest
/// left them — the legacy XMM write, the same rule `FXRSTOR` follows.
#[test]
fn xrstor_component_one_alone_preserves_the_ymm_upper_halves() {
    let mut engine = engine();
    seed_distinctive_ymm_state(&mut engine);

    request(&mut engine, 7);
    run(&mut engine, &assemble(|a| a.xsave64(ptr(rsi))), 1);

    clobber_ymm_state(&mut engine);

    request(&mut engine, 2); // SSE only
    run(&mut engine, &assemble(|a| a.xrstor64(ptr(rsi))), 1);

    for (i, reg) in YMM_REGS.into_iter().enumerate() {
        let value = engine.ymm_read(reg);
        assert_eq!(value[0], seeded_ymm(i)[0], "YMM{i}'s low half came back");
        assert_eq!(
            value[1],
            u128::MAX,
            "YMM{i}'s upper half is component 2's and was not requested"
        );
    }
}

// ------------------------------------------------------- the loud refusals

fn run_expecting_error(
    engine: &mut Engine<remu64::OwnedMemory>,
    code: &[u8],
) -> remu64::EmulatorError {
    engine.memory.write(CODE, code).unwrap();
    engine
        .emu_start(CODE, 0, 0, 1)
        .expect_err("this image must be refused, not half-applied")
}

/// An image whose `XSTATE_BV` names a component this engine does not hold — an
/// AVX-512 image, say — is **refused**, not half-applied.
///
/// This is the other half of the bargain the file makes. Components 0, 1 and 2
/// are implemented because remu64 holds that state and gets it right; anything
/// else in a header is bytes whose meaning the engine does not know, and
/// restoring the three it recognises out of an image that describes eight
/// would be the same plausible-wrong-answer defect one layer along.
#[test]
fn xrstor_refuses_an_image_naming_a_component_this_engine_does_not_hold() {
    let mut engine = engine();
    engine
        .memory
        .write(AREA + 512, &0x0000_0000_0000_00E7u64.to_le_bytes())
        .unwrap();
    request(&mut engine, 7);
    let err = run_expecting_error(&mut engine, &assemble(|a| a.xrstor64(ptr(rsi))));
    let text = err.to_string();
    assert!(
        text.contains("XSTATE_BV") && text.contains("XCR0"),
        "the refusal must name what it refused and why, not just fail: {text}"
    );
}

/// A standard-format image (`XCOMP_BV` bit 63 clear) whose `XCOMP_BV` is not
/// zero is malformed, and so is one whose 48 reserved header bytes are not.
///
/// Both are reachable rather than theoretical: neither `XSAVE` nor `XSAVEC`
/// writes those bytes, so an image built in a buffer that was never zeroed
/// carries whatever was there — and that is precisely why silicon `#GP`s on it
/// instead of guessing.
#[test]
fn xrstor_refuses_a_malformed_header() {
    let mut stray_xcomp_bv = engine();
    stray_xcomp_bv
        .memory
        .write(AREA + 520, &1u64.to_le_bytes())
        .unwrap();
    request(&mut stray_xcomp_bv, 7);
    let err = run_expecting_error(&mut stray_xcomp_bv, &assemble(|a| a.xrstor64(ptr(rsi))));
    assert!(
        err.to_string().contains("XCOMP_BV"),
        "a non-zero XCOMP_BV in a standard-format image must be named: {err}"
    );

    let mut fresh = engine();
    fresh.memory.write(AREA + 528, &[0x01; 48]).unwrap();
    request(&mut fresh, 7);
    let err = run_expecting_error(&mut fresh, &assemble(|a| a.xrstor64(ptr(rsi))));
    assert!(
        err.to_string().contains("reserved"),
        "a non-zero reserved field must be named: {err}"
    );
}

/// An image whose MXCSR word sets a bit `MXCSR_MASK` reports as unimplemented
/// is **refused**, at both formats and from either request bit.
///
/// This is the SDM's `#GP(0)` *"if attempting to write any reserved bits of
/// MXCSR with 1"*, and it is the one refusal in this file that was found by
/// hardware rather than by reading: P1.15's first differential run of the
/// XSAVE roster died with an access violation because its stub restored an
/// image whose +24 was still scratch-page noise, and the access violation
/// *was* this `#GP`. remu64 masked the word instead and returned `Ok`, so the
/// two engines disagreed about the one thing the crash had already proved.
///
/// Four arms, because the handler has four ways in and masking in any one of
/// them would be the same defect: standard format reached through `RFBM[1]`
/// and through `RFBM[2]` (MXCSR is not component 1's — it moves when either
/// vector component is asked for), and the compacted format, which reaches
/// the load only when the image actually carries component 1. The fifth path,
/// a compacted image *without* component 1, must still be `Ok`: it installs
/// the initial configuration and never reads the bytes at all, so a handler
/// that refused there would be faulting on an image it never looked at.
///
/// `LDMXCSR` and `FXRSTOR` deliberately still mask — see
/// `tests/mxcsr_test.rs` — so this is not a general rule about MXCSR loads in
/// this engine, and stating it as one would be wrong.
#[test]
fn xrstor_refuses_an_image_whose_mxcsr_sets_a_reserved_bit() {
    // Bit 16 is the first reserved one; `mxcsr_mask_test.rs` measured this
    // host's MXCSR_MASK as 0x0000_FFFF and pins the constant to it.
    const RESERVED_BIT_SET: u32 = 0x0001_1F80;

    for (what, mask, prepare) in [
        (
            "standard format, RFBM[1]",
            2u64,
            None::<fn(&mut Engine<remu64::OwnedMemory>)>,
        ),
        ("standard format, RFBM[2]", 4, None),
        (
            "compacted format carrying component 1",
            2,
            Some(
                (|engine: &mut Engine<remu64::OwnedMemory>| {
                    engine
                        .memory
                        .write(AREA + 512, &0x0000_0000_0000_0002u64.to_le_bytes())
                        .unwrap();
                    engine
                        .memory
                        .write(AREA + 520, &0x8000_0000_0000_0002u64.to_le_bytes())
                        .unwrap();
                }) as fn(&mut Engine<remu64::OwnedMemory>),
            ),
        ),
    ] {
        let mut engine = engine();
        engine
            .memory
            .write(AREA + 24, &RESERVED_BIT_SET.to_le_bytes())
            .unwrap();
        if let Some(prepare) = prepare {
            prepare(&mut engine);
        }
        request(&mut engine, mask);
        let err = run_expecting_error(&mut engine, &assemble(|a| a.xrstor64(ptr(rsi))));
        let text = err.to_string();
        assert!(
            text.contains("MXCSR") && text.contains("0x00011f80"),
            "{what}: the refusal must name the word it refused: {text}"
        );
        assert_eq!(
            engine.cpu.mxcsr, 0x0000_1F80,
            "{what}: a refused restore must not have installed the masked word"
        );
    }

    // The path that must *not* fault: a compacted image that does not carry
    // component 1 never reads +24, so the poisoned word is irrelevant to it.
    let mut engine = engine();
    engine
        .memory
        .write(AREA + 24, &RESERVED_BIT_SET.to_le_bytes())
        .unwrap();
    engine
        .memory
        .write(AREA + 520, &0x8000_0000_0000_0000u64.to_le_bytes())
        .unwrap();
    request(&mut engine, 2);
    run(&mut engine, &assemble(|a| a.xrstor64(ptr(rsi))), 1);
    assert_eq!(
        engine.cpu.mxcsr, 0x0000_1F80,
        "a compacted image without component 1 installs the initial \
         configuration and never looks at the image's MXCSR"
    );
}

// ------------------------------------------- the standard and compacted pair

/// `XSAVE` and `XSAVEC` differ in the header and agree everywhere else at this
/// XCR0 — the components are at the same offsets, so an image from either can
/// be restored by the same `XRSTOR`.
///
/// Conflating the two formats is the likeliest way to introduce a new silent
/// wrong answer while fixing an old one, so the claim is asserted rather than
/// assumed: the 832 bytes match outside the 16-byte header window the two
/// instructions genuinely disagree about.
#[test]
fn xsave_and_xsavec_agree_outside_the_header_bitmaps() {
    let mut engine = engine();
    seed_distinctive_fpu_state(&mut engine);
    seed_distinctive_ymm_state(&mut engine);

    request(&mut engine, 7);
    run(&mut engine, &assemble(|a| a.xsave64(ptr(rsi))), 1);
    let standard = read_area(&engine, 832);

    engine.memory.write(AREA, &[0u8; 832]).unwrap();
    request(&mut engine, 7);
    run(&mut engine, &assemble(|a| a.xsavec64(ptr(rsi))), 1);
    let compacted = read_area(&engine, 832);

    assert_eq!(standard[0..512], compacted[0..512], "the legacy region");
    assert_eq!(
        standard[576..832],
        compacted[576..832],
        "component 2, at the same offset in both formats because it is the first extended \
         component and XCR0 has none below it"
    );
    assert_eq!(
        u64::from_le_bytes(standard[512..520].try_into().unwrap()),
        u64::from_le_bytes(compacted[512..520].try_into().unwrap()),
        "and XSTATE_BV agrees too, over a header that started zeroed"
    );
    assert_eq!(
        u64::from_le_bytes(compacted[520..528].try_into().unwrap()),
        (1u64 << 63) | 7,
        "only XCOMP_BV differs: XSAVE leaves it alone, XSAVEC marks the format"
    );
}

/// The 32-bit-addressing encodings dispatch to the same handlers. `XSAVE64`
/// differs from `XSAVE` only in the width of the legacy region's FIP/FDP
/// fields, which this engine writes as zero either way.
#[test]
fn the_non_rex_w_encodings_produce_the_same_image() {
    let mut engine = engine();
    seed_distinctive_fpu_state(&mut engine);
    seed_distinctive_ymm_state(&mut engine);

    request(&mut engine, 7);
    run(&mut engine, &assemble(|a| a.xsave64(ptr(rsi))), 1);
    let wide = read_area(&engine, 832);

    engine.memory.write(AREA, &[0u8; 832]).unwrap();
    request(&mut engine, 7);
    run(&mut engine, &assemble(|a| a.xsave(ptr(rsi))), 1);
    let narrow = read_area(&engine, 832);

    assert_eq!(wide, narrow);

    clobber_ymm_state(&mut engine);
    request(&mut engine, 7);
    run(&mut engine, &assemble(|a| a.xrstor(ptr(rsi))), 1);
    for (i, reg) in YMM_REGS.into_iter().enumerate() {
        assert_eq!(
            engine.ymm_read(reg),
            seeded_ymm(i),
            "XRSTOR restores what XSAVE wrote, YMM{i}"
        );
    }
}
