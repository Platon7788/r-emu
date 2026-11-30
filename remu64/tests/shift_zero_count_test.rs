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
    engine.reg_write(Register::RAX, rax);
    engine.reg_write(Register::RCX, rcx);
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
    engine.reg_write(Register::RAX, 0x1234_5678);
    engine.memory.write(CODE, &[0xC1, 0xE0, 0x00]).unwrap(); // shl eax, 0
    engine.emu_start(CODE, 0, 0, 1).unwrap();
    assert_eq!(engine.reg_read(Register::EAX), 0x1234_5678);
}

#[test]
fn a_nonzero_shift_still_updates_flags() {
    // Guard against "fixed" by making shifts never touch flags at all.
    let flags = flags_after(&[0xC1, 0xE0, 0x01], 1, 0, 0); // shl eax, 1 with eax = 0
    assert!(!flags.contains(Flags::CF), "shl eax,1 of 0 must clear CF");
    assert!(flags.contains(Flags::ZF), "result 0 must set ZF");
}

/// A single direct instruction, no flag-producing preamble. In particular
/// 16-bit SHLD/SHRD need no count clamp for these eight raw CL values.
#[test]
fn mode32_zero_masked_cl_preserves_full_status_and_operands() {
    let mut encodings = Vec::new();
    for ext in 0..8 {
        let reg = 0xc2 | (ext << 3);
        encodings.extend([vec![0xd2, reg], vec![0x66, 0xd3, reg], vec![0xd3, reg]]);
    }
    for op in [0xa5, 0xad] {
        encodings.extend([vec![0x66, 0x0f, op, 0xf2], vec![0x0f, op, 0xf2]]);
    }

    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    let dst = 0x8123_d456;
    let src = 0x5abc_6789;
    for (index, code) in encodings.iter().enumerate() {
        let pc = CODE + index as u64 * 8;
        engine.memory.write(pc, code).unwrap();
        for cl in (0..256).step_by(32) {
            let count = 0xabcd_6700 | cl;
            for pattern in 0u8..128 {
                let flags = [0, 2, 4, 6, 7, 10, 11]
                    .iter()
                    .enumerate()
                    .fold(0x202u64, |v, (input, bit)| {
                        v | (u64::from((pattern >> input) & 1) << bit)
                    });
                engine.reg_write(Register::RFLAGS, flags);
                engine.reg_write(Register::RDX, dst);
                engine.reg_write(Register::RSI, src);
                engine.reg_write(Register::RCX, count);
                engine.emu_start(pc, 0, 0, 1).unwrap();
                assert_eq!(
                    [
                        Register::RFLAGS,
                        Register::RDX,
                        Register::RSI,
                        Register::RCX,
                        Register::RIP
                    ]
                    .map(|r| engine.reg_read(r)),
                    [flags, dst, src, count, pc + code.len() as u64],
                    "code {code:02x?}, CL={cl:#x}, RFLAGS={flags:#x}"
                );
            }
        }
    }
}

#[test]
fn mode32_word_double_shift_at_width_copies_source_and_last_bit() {
    let mut engine = Engine::new(EngineMode::Mode32);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    // CF/PF/ZF/SF and preserved DF/IF/bit 1. Do not prescribe AF or OF.
    let mask = 0x6c7;
    for (form, code) in [
        vec![0x66, 0x0f, 0xa5, 0xf2],     // shld dx,si,cl
        vec![0x66, 0x0f, 0xa4, 0xf2, 16], // shld dx,si,16
        vec![0x66, 0x0f, 0xad, 0xf2],     // shrd dx,si,cl
        vec![0x66, 0x0f, 0xac, 0xf2, 16], // shrd dx,si,16
    ]
    .iter()
    .enumerate()
    {
        let pc = CODE + form as u64 * 8;
        engine.memory.write(pc, code).unwrap();
        for count in (16..256).step_by(32) {
            for dst in [0x1234_8000, 0x1234_0001, 0x1234_8001, 0x1234_0000] {
                for src in [0x89ab_0000u64, 0x89ab_a580, 0x89ab_7fff, 0x89ab_ff55] {
                    for incoming in [0x202u64, 0xed7] {
                        engine.reg_write(Register::RFLAGS, incoming);
                        engine.reg_write(Register::RCX, count);
                        engine.reg_write(Register::RSI, src);
                        engine.reg_write(Register::RDX, dst);
                        engine.emu_start(pc, 0, 0, 1).unwrap();
                        let result = src & 0xffff;
                        let carry = if form < 2 { dst & 1 } else { (dst >> 15) & 1 };
                        let sign = (result >> 15) << 7;
                        let parity = u64::from((result as u8).count_ones().is_multiple_of(2)) << 2;
                        let flags = (incoming & 0x602)
                            | carry
                            | sign
                            | parity
                            | (u64::from(result == 0) << 6);
                        assert_eq!(
                            [
                                engine.reg_read(Register::RDX),
                                engine.reg_read(Register::RSI),
                                engine.reg_read(Register::RFLAGS) & mask,
                                engine.reg_read(Register::RCX),
                                engine.reg_read(Register::RIP)
                            ],
                            [
                                (dst & !0xffff) | result,
                                src,
                                flags,
                                count,
                                pc + code.len() as u64
                            ],
                            "form {form}, CL={count:#x}, dst={dst:#x}, src={src:#x}"
                        );
                    }
                }
            }
        }
    }
}
