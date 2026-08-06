//! Regression tests: a shift or rotate whose masked count is zero must not
//! touch any flag.
//!
//! Reference semantics (Intel SDM Vol. 2, "SAL/SAR/SHL/SHR"): "If the count is
//! 0, the flags are not affected." VMProtect emits zero-count shifts as junk
//! between real operations precisely because they are architecturally inert,
//! so clobbering CF there flips a later branch.

use remu64::{Engine, EngineMode, Flags, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;

/// `stc` (CF=1, ZF=0) then `code`; returns the resulting flags.
fn flags_after(code: &[u8], steps: usize, rax: u64, rcx: u64) -> Flags {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.reg_write(Register::RAX, rax).unwrap();
    engine.reg_write(Register::RCX, rcx).unwrap();
    let mut bytes = vec![0xF9]; // stc
    bytes.extend_from_slice(code);
    engine.memory.write(CODE, &bytes).unwrap();
    engine.emu_start(CODE, 0, 0, steps + 1).unwrap();
    engine.flags_read()
}

#[test]
fn shl_by_zero_leaves_flags_untouched() {
    let flags = flags_after(&[0xC1, 0xE0, 0x00], 1, 0, 0); // shl eax, 0
    assert!(flags.contains(Flags::CF), "CF must survive shl eax, 0");
    assert!(!flags.contains(Flags::ZF), "ZF must not be recomputed");
}

#[test]
fn shr_by_zero_leaves_flags_untouched() {
    let flags = flags_after(&[0xC1, 0xE8, 0x00], 1, 0, 0); // shr eax, 0
    assert!(flags.contains(Flags::CF));
    assert!(!flags.contains(Flags::ZF));
}

#[test]
fn sar_by_zero_leaves_flags_untouched() {
    let flags = flags_after(&[0xC1, 0xF8, 0x00], 1, 0, 0); // sar eax, 0
    assert!(flags.contains(Flags::CF));
    assert!(!flags.contains(Flags::ZF));
}

#[test]
fn shift_by_a_count_that_masks_to_zero_leaves_flags_untouched() {
    // shl eax, cl with cl = 32: 32 & 0x1F == 0, so this is a no-op shift.
    let flags = flags_after(&[0xD3, 0xE0], 1, 0, 32);
    assert!(
        flags.contains(Flags::CF),
        "a count of 32 masks to 0 and must not affect flags"
    );
}

#[test]
fn shift_by_zero_still_leaves_the_value_alone() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine.reg_write(Register::RAX, 0x1234_5678).unwrap();
    engine.memory.write(CODE, &[0xC1, 0xE0, 0x00]).unwrap(); // shl eax, 0
    engine.emu_start(CODE, 0, 0, 1).unwrap();
    assert_eq!(engine.reg_read(Register::EAX).unwrap(), 0x1234_5678);
}

#[test]
fn a_nonzero_shift_still_updates_flags() {
    // Guard against "fixed" by making shifts never touch flags at all.
    let flags = flags_after(&[0xC1, 0xE0, 0x01], 1, 0, 0); // shl eax, 1 with eax = 0
    assert!(!flags.contains(Flags::CF), "shl eax,1 of 0 must clear CF");
    assert!(flags.contains(Flags::ZF), "result 0 must set ZF");
}
