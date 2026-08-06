//! Regression tests for ADC's carry-*out*.
//!
//! `adc_sbb_test.rs` covers ADC/SBB results but never asserts CF after an ADC,
//! which let a carry-out bug survive: folding the incoming carry into the
//! source operand (`src + carry`) wraps to 0 when `src` is all-ones for the
//! operand width, losing the carry entirely.
//!
//! Reference semantics (Intel SDM Vol. 2 "ADC"): `DEST <- DEST + SRC + CF`,
//! evaluated at operand width + 1 bits. CF is the bit that falls off the top;
//! OF is signed overflow of the same sum. Concretely, for any width, with
//! `SRC` all-ones and `CF = 1`, the sum is `DEST + 2^n`, so the result equals
//! `DEST` and CF is *always* set.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const STACK: u64 = 0x7000;

fn engine(mode: EngineMode) -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(mode);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(STACK, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSP, STACK + 0x800).unwrap();
    engine
}

/// `stc` then the given instruction, so CF is 1 going in.
fn with_carry_set(
    mode: EngineMode,
    code: &[u8],
    setup: impl FnOnce(&mut Engine<remu64::OwnedMemory>),
) -> Engine<remu64::OwnedMemory> {
    let mut engine = engine(mode);
    setup(&mut engine);
    let mut bytes = vec![0xF9]; // stc
    bytes.extend_from_slice(code);
    engine.memory.write(CODE, &bytes).unwrap();
    engine.emu_start(CODE, 0, 0, 2).unwrap();
    engine
}

#[test]
fn adc_32bit_all_ones_source_sets_carry_out() {
    // stc; adc eax, 0xFFFFFFFF  with eax = 0
    //   0 + 0xFFFFFFFF + 1 = 0x1_0000_0000 -> EAX = 0, CF = 1, ZF = 1
    let engine = with_carry_set(EngineMode::Mode32, &[0x15, 0xFF, 0xFF, 0xFF, 0xFF], |e| {
        e.reg_write(Register::RAX, 0).unwrap()
    });
    assert_eq!(engine.reg_read(Register::EAX).unwrap(), 0);
    assert!(
        engine.flags_read().contains(Flags::CF),
        "adc eax,0xFFFFFFFF with CF=1 must always carry out"
    );
    assert!(engine.flags_read().contains(Flags::ZF));
}

#[test]
fn adc_32bit_all_ones_source_carries_with_nonzero_dest() {
    // stc; adc eax, 0xFFFFFFFF  with eax = 1 -> 0x1_0000_0001 -> EAX = 1, CF = 1
    let engine = with_carry_set(EngineMode::Mode32, &[0x15, 0xFF, 0xFF, 0xFF, 0xFF], |e| {
        e.reg_write(Register::RAX, 1).unwrap()
    });
    assert_eq!(engine.reg_read(Register::EAX).unwrap(), 1);
    assert!(engine.flags_read().contains(Flags::CF));
    assert!(!engine.flags_read().contains(Flags::ZF));
}

#[test]
fn adc_64bit_all_ones_source_sets_carry_out() {
    // stc; adc rax, -1  with rax = 0 -> RAX = 0, CF = 1
    let engine = with_carry_set(EngineMode::Mode64, &[0x48, 0x83, 0xD0, 0xFF], |e| {
        e.reg_write(Register::RAX, 0).unwrap()
    });
    assert_eq!(engine.reg_read(Register::RAX).unwrap(), 0);
    assert!(engine.flags_read().contains(Flags::CF));
}

#[test]
fn adc_8bit_all_ones_source_sets_carry_out() {
    // stc; adc al, 0xFF  with al = 0xFF -> 0x1FF -> AL = 0xFF, CF = 1
    let engine = with_carry_set(EngineMode::Mode32, &[0x14, 0xFF], |e| {
        e.reg_write(Register::RAX, 0xFF).unwrap()
    });
    assert_eq!(engine.reg_read(Register::AL).unwrap(), 0xFF);
    assert!(engine.flags_read().contains(Flags::CF));
}

#[test]
fn adc_16bit_all_ones_source_sets_carry_out() {
    // stc; adc ax, 0xFFFF  with ax = 0x1234 -> AX = 0x1234, CF = 1
    let engine = with_carry_set(EngineMode::Mode32, &[0x66, 0x15, 0xFF, 0xFF], |e| {
        e.reg_write(Register::RAX, 0x1234).unwrap()
    });
    assert_eq!(engine.reg_read(Register::AX).unwrap(), 0x1234);
    assert!(engine.flags_read().contains(Flags::CF));
}

#[test]
fn adc_with_memory_destination_sets_carry_out() {
    // The shape that appears in the real VMProtect sample:
    //   adc [rsp+rdi*2-0x1FE7FF6], dil
    // reduced to `adc byte [rsp], dil` with dil = 0xFF and [rsp] = 0.
    //   0 + 0xFF + 1 = 0x100 -> byte = 0, CF = 1
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RDI, 0xFF).unwrap();
    engine.memory.write(STACK + 0x800, &[0x00]).unwrap();
    engine
        .memory
        .write(CODE, &[0xF9, 0x40, 0x10, 0x3C, 0x24])
        .unwrap(); // stc; adc [rsp], dil
    engine.emu_start(CODE, 0, 0, 2).unwrap();

    let mut buf = [0u8; 1];
    engine.memory.read(STACK + 0x800, &mut buf).unwrap();
    assert_eq!(buf[0], 0x00);
    assert!(
        engine.flags_read().contains(Flags::CF),
        "adc with a memory destination must carry out like the register form"
    );
    assert!(engine.flags_read().contains(Flags::ZF));
}

#[test]
fn adc_without_incoming_carry_still_computes_carry_out() {
    // clc; adc eax, 1  with eax = 0xFFFFFFFF -> EAX = 0, CF = 1
    let mut engine = engine(EngineMode::Mode32);
    engine.reg_write(Register::RAX, 0xFFFF_FFFF).unwrap();
    engine
        .memory
        .write(CODE, &[0xF8, 0x83, 0xD0, 0x01])
        .unwrap(); // clc; adc eax, 1
    engine.emu_start(CODE, 0, 0, 2).unwrap();

    assert_eq!(engine.reg_read(Register::EAX).unwrap(), 0);
    assert!(engine.flags_read().contains(Flags::CF));
}

#[test]
fn adc_does_not_carry_when_sum_fits() {
    // stc; adc eax, 1  with eax = 5 -> EAX = 7, CF = 0
    let engine = with_carry_set(EngineMode::Mode32, &[0x83, 0xD0, 0x01], |e| {
        e.reg_write(Register::RAX, 5).unwrap()
    });
    assert_eq!(engine.reg_read(Register::EAX).unwrap(), 7);
    assert!(!engine.flags_read().contains(Flags::CF));
}

#[test]
fn adc_overflow_flag_uses_the_full_sum() {
    // stc; adc eax, 0x7FFFFFFF  with eax = 0
    //   0 + 0x7FFFFFFF + 1 = 0x80000000: signed overflow (positive + positive
    //   yielding a negative result), so OF = 1, SF = 1, CF = 0.
    let engine = with_carry_set(EngineMode::Mode32, &[0x15, 0xFF, 0xFF, 0xFF, 0x7F], |e| {
        e.reg_write(Register::RAX, 0).unwrap()
    });
    assert_eq!(engine.reg_read(Register::EAX).unwrap(), 0x8000_0000);
    assert!(
        engine.flags_read().contains(Flags::OF),
        "the incoming carry must participate in the overflow computation"
    );
    assert!(engine.flags_read().contains(Flags::SF));
    assert!(!engine.flags_read().contains(Flags::CF));
}

#[test]
fn adc_chain_propagates_carry_across_three_limbs() {
    // 192-bit increment of (0xFFFF.., 0xFFFF.., 0) + 1, which only works if
    // each ADC's carry-*out* is right, not just its result.
    //   add rax, 1  -> RAX = 0, CF = 1
    //   adc rbx, 0  -> RBX = 0, CF = 1   <-- carry-out of an all-ones+carry add
    //   adc rcx, 0  -> RCX = 1
    let mut engine = engine(EngineMode::Mode64);
    engine.reg_write(Register::RAX, u64::MAX).unwrap();
    engine.reg_write(Register::RBX, u64::MAX).unwrap();
    engine.reg_write(Register::RCX, 0).unwrap();
    engine
        .memory
        .write(
            CODE,
            &[
                0x48, 0x83, 0xC0, 0x01, // add rax, 1
                0x48, 0x83, 0xD3, 0x00, // adc rbx, 0
                0x48, 0x83, 0xD1, 0x00, // adc rcx, 0
            ],
        )
        .unwrap();
    engine.emu_start(CODE, 0, 0, 3).unwrap();

    assert_eq!(engine.reg_read(Register::RAX).unwrap(), 0);
    assert_eq!(engine.reg_read(Register::RBX).unwrap(), 0);
    assert_eq!(
        engine.reg_read(Register::RCX).unwrap(),
        1,
        "carry must propagate through the middle limb"
    );
}
