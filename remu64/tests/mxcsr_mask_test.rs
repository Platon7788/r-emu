//! MXCSR_MASK: the value this engine reports, measured against the processor
//! it is running on.
//!
//! # Why this file exists
//!
//! MXCSR_MASK sits at offset 28 of the 512-byte legacy save image and names
//! the bits of MXCSR the processor implements — the bits `LDMXCSR` will accept
//! rather than `#GP` on. `FXSAVE` writes it there and so does `XSAVEC64`'s
//! component-1 save: **one field, one offset, one layout, two writers.**
//!
//! They disagreed. `FXSAVE` wrote `0xFFFF_FFFF` and `XSAVEC64` wrote
//! `0x0000_FFFF`, and nothing in the tree compared them, so a guest that saved
//! its SSE state one way and read the field back got a different answer from
//! the guest that saved it the other. That is the same shape as the x87 half
//! of this image, which also had two implementations until they diverged.
//!
//! # How the disagreement was settled
//!
//! Not by argument. This project's second rule is that the reference sits
//! outside the implementation, so [`host_mxcsr_mask`] executes a real
//! `FXSAVE64` on the processor running this test and reads the four bytes back
//! — the same "ask the silicon" the differential oracle is built on, in its
//! smallest possible form. `FXSAVE` needs no state set up and no comparison
//! harness: it reports a constant of the processor.
//!
//! On the machine this was written on it reported `0x0000_FFFF` — every one of
//! the sixteen defined bits (the six exception flags, DAZ, the six exception
//! masks, RC and FTZ) implemented, and the reserved upper half zero. So
//! `XSAVEC64` was right and `FXSAVE` was wrong, and the upper half `FXSAVE`
//! was setting is reserved-zero in the layout regardless.
//!
//! Both writers now read one `MXCSR_MASK` constant, and so does every path
//! that *loads* MXCSR — `LDMXCSR`, `FXRSTOR` and `XRSTOR64` — which is what
//! makes the reported value a fact about the engine rather than a decoration.
//!
//! # What this file can and cannot claim
//!
//! It cannot claim `0x0000_FFFF` is universal: the SDM is explicit that the
//! field is processor-dependent, and an early P6-era part reports `0x0000_FFBF`
//! (no DAZ). What it claims is narrower and checkable: the constant this engine
//! compiles in is the value *this* host reports, both writers emit it, and it
//! is exactly the set of bits the engine will let a guest load. If a future
//! host disagrees, [`what_the_engine_reports_is_what_this_host_reports`] says so
//! out loud instead of the emulator quietly reporting a foreign CPU's mask.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;
/// The save area, comfortably inside the mapped data page and 64-byte aligned
/// as `XSAVEC64` requires.
const AREA: u64 = DATA + 0x200;

/// The value both writers must emit, written out as a literal rather than
/// imported from the engine.
///
/// Importing the constant would make every assertion below a tautology: the
/// test would agree with whatever `src/` said, which is precisely the failure
/// this file exists to close. The literal is what makes a change to the
/// constant show up as a red test rather than as a silently-updated
/// expectation.
const MEASURED_MXCSR_MASK: u32 = 0x0000_FFFF;

// ---------------------------------------------------------------------------
// The measurement.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
#[path = "common/mxcsr_mask.rs"]
mod mxcsr_mask;
#[cfg(target_arch = "x86_64")]
use mxcsr_mask::host_mxcsr_mask;

/// What the emulator's `FXSAVE` reports is what this processor's `FXSAVE`
/// reports — the same instruction, the same field, run twice.
///
/// This is the whole point of the file, and it is deliberately end to end
/// rather than a comparison against the literal above: it reads the value out
/// of the emulator the way a guest would, so nothing about it can be satisfied
/// by the test and the engine sharing a constant.
///
/// It is allowed to fail on a processor that genuinely reports something else
/// — that failure is a finding, not a flake, and the answer is to re-measure
/// and say so rather than to loosen the assertion.
#[cfg(target_arch = "x86_64")]
#[test]
fn what_the_engine_reports_is_what_this_host_reports() {
    let host = host_mxcsr_mask();
    let mut engine = engine();
    let emulated = saved_mxcsr_mask(&mut engine, &assemble(|a| a.fxsave64(ptr(rsi))));
    assert_eq!(
        emulated, host,
        "this host's FXSAVE reports MXCSR_MASK = {host:#010x} and remu64's reports \
         {emulated:#010x}. One of them has to change, and the processor is not the \
         one that can."
    );
}

/// The upper half of the field is reserved, so the old `0xFFFF_FFFF` could not
/// have been right on any processor.
///
/// Stated separately from the equality above because it is the part that does
/// not depend on which machine this runs on: a processor may implement fewer
/// bits than `0x0000_FFFF`, never more.
#[cfg(target_arch = "x86_64")]
fn host_mask_upper_half_is_zero() -> bool {
    host_mxcsr_mask() & 0xFFFF_0000 == 0
}

#[cfg(target_arch = "x86_64")]
#[test]
fn no_processor_reports_bits_in_the_reserved_upper_half() {
    assert!(
        host_mask_upper_half_is_zero(),
        "MXCSR's upper 16 bits are reserved; a mask claiming them is the bug \
         FXSAVE used to ship"
    );
}

// ---------------------------------------------------------------------------
// What the engine writes, in both places that write it.
// ---------------------------------------------------------------------------

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(DATA, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RSI, AREA);
    engine
}

fn assemble(f: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("assembler init");
    f(&mut a).expect("assemble");
    a.assemble(CODE).expect("encode")
}

/// Run `code` and return the four bytes at offset 28 of the save area.
fn saved_mxcsr_mask(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) -> u32 {
    // A pattern neither writer could produce, so "the field was written" is
    // distinguishable from "the field was left alone".
    engine.memory.write(AREA + 28, &[0xA5; 4]).unwrap();
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();
    engine.memory.read_u32(AREA + 28).unwrap()
}

/// `FXSAVE64` reports the measured mask — it used to report `0xFFFF_FFFF`.
#[test]
fn fxsave_reports_the_measured_mxcsr_mask() {
    let mut engine = engine();
    let code = assemble(|a| a.fxsave64(ptr(rsi)));
    assert_eq!(saved_mxcsr_mask(&mut engine, &code), MEASURED_MXCSR_MASK);
}

/// `XSAVEC64`'s component-1 save reports the same value, from the same
/// constant. It always held the right one; what it lacked was anything tying
/// it to the other writer.
#[test]
fn xsavec64_reports_the_measured_mxcsr_mask() {
    let mut engine = engine();
    // Component 1 (SSE) only: MXCSR and MXCSR_MASK belong to it, not to the
    // x87 component.
    engine.reg_write(Register::RAX, 2);
    engine.reg_write(Register::RDX, 0);
    let code = assemble(|a| a.xsavec64(ptr(rsi)));
    assert_eq!(saved_mxcsr_mask(&mut engine, &code), MEASURED_MXCSR_MASK);
}

/// The two writers agree with each other, which is the property that was false
/// before and is not implied by either test above passing on its own.
#[test]
fn both_writers_of_the_field_agree() {
    let mut fx = engine();
    let fxsave = saved_mxcsr_mask(&mut fx, &assemble(|a| a.fxsave64(ptr(rsi))));

    let mut xc = engine();
    xc.reg_write(Register::RAX, 2);
    xc.reg_write(Register::RDX, 0);
    let xsavec = saved_mxcsr_mask(&mut xc, &assemble(|a| a.xsavec64(ptr(rsi))));

    assert_eq!(
        fxsave, xsavec,
        "FXSAVE and XSAVEC64 write the same four bytes of the same layout and \
         must not disagree about them"
    );
}

/// The reported mask is the mask actually enforced.
///
/// A processor that reports a bit as unimplemented `#GP`s when `LDMXCSR` is
/// asked to set it; this engine drops the bit instead. Either way the bits a
/// guest can end up with are exactly the reported mask, and this pins the tie
/// between the two — a constant that said one thing while the load path did
/// another would be a report the engine does not honour.
#[test]
fn the_reported_mask_is_the_set_of_bits_a_guest_can_load() {
    let mut engine = engine();
    engine.memory.write_u32(DATA, 0xFFFF_FFFF).unwrap();
    engine.reg_write(Register::RDI, DATA);
    let code = assemble(|a| a.ldmxcsr(dword_ptr(rdi)));
    engine.memory.write(CODE, &code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();

    assert_eq!(
        engine.cpu.mxcsr, MEASURED_MXCSR_MASK,
        "asking for every bit must leave exactly the implemented ones"
    );
}

// Unlike the host oracle, this also runs on hosts without SSE4.1 or DAZ.
// Set DAZ through an actual guest LDMXCSR; neither half of the YMM result
// may see a stale control word, even when precision reporting is suppressed.
#[test]
fn guest_daz_controls_both_halves_of_vroundpd() {
    let pos = 1u64;
    let neg = 0x800f_ffff_ffff_ffffu64;
    let neg_zero = 1u64 << 63;
    let pair = |lo, hi| u128::from(lo) | (u128::from(hi) << 64);
    for daz in [false, true] {
        for suppress in [false, true] {
            let mut e = engine();
            let control = 0x1f80 | 1 | if daz { 1 << 6 } else { 0 }; // keep IE set
            e.memory.write_u32(AREA, control).unwrap();
            e.ymm_write(Register::YMM1, [pair(pos, neg), pair(neg, pos)]);
            let code = assemble(|a| {
                a.ldmxcsr(dword_ptr(rsi))?;
                a.vroundpd(ymm0, ymm1, if suppress { 10 } else { 2 }) // towards +infinity
            });
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
            let rounded_pos = if daz { 0 } else { 1.0f64.to_bits() };
            assert_eq!(
                e.ymm_read(Register::YMM0),
                [pair(rounded_pos, neg_zero), pair(neg_zero, rounded_pos),]
            );
            assert_eq!(
                e.cpu.mxcsr,
                control | if daz || suppress { 0 } else { 0x20 }
            );
        }
    }
}

// Mixed classes in both 128-bit halves: DAZ changes the second-operand
// tie-break as well as the denormal exception. Neither requires host SIMD.
#[test]
fn guest_daz_controls_wide_min_max_selection_and_flags() {
    let pair = |lo: u64, hi: u64| u128::from(lo) | (u128::from(hi) << 64);
    let minus_zero = 1u64 << 63;
    let tiny = minus_zero | 1;
    let qnan = 0x7ff8_0000_0000_1234;
    let snan = 0x7ff0_0000_0000_5678;
    for daz in [false, true] {
        for maximum in [false, true] {
            let mut e = engine();
            let csr = 0x1fa0 | if daz { 1 << 6 } else { 0 }; // PE already set
            e.memory.write_u32(AREA, csr).unwrap();
            e.ymm_write(
                Register::YMM1,
                [pair(tiny, 0), pair(qnan, (-1.0f64).to_bits())],
            );
            e.ymm_write(Register::YMM2, [pair(0, tiny), pair(1, snan)]);
            let code = assemble(|a| {
                a.ldmxcsr(dword_ptr(rsi))?;
                if maximum {
                    a.vmaxpd(ymm0, ymm1, ymm2)
                } else {
                    a.vminpd(ymm0, ymm1, ymm2)
                }
            });
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
            let low = if daz {
                pair(0, minus_zero)
            } else if maximum {
                pair(0, 0)
            } else {
                pair(tiny, tiny)
            };
            assert_eq!(
                e.ymm_read(Register::YMM0),
                [low, pair(u64::from(!daz), snan)]
            );
            assert_eq!(e.cpu.mxcsr, csr | if daz { 1 } else { 3 });
        }
    }
}

// Observe the comparison from guest code: SETcc reads the same flags Jcc uses.
#[test]
fn guest_daz_controls_comisd_condition_codes() {
    for (mode, equal, below, raised) in [(0, 0, 1, 2), (0x40, 1, 0, 0)] {
        let mut e = engine();
        let csr = 0x1fa0 | mode; // PE already set
        e.memory.write_u32(AREA, csr).unwrap();
        e.memory.write_u64(AREA + 8, 0).unwrap();
        e.xmm_write(Register::XMM0, u128::from(0x8000_0000_0000_0001u64));
        let code = assemble(|a| {
            a.ldmxcsr(dword_ptr(rsi))?;
            a.comisd(xmm0, qword_ptr(rsi + 8))?;
            a.sete(al)?;
            a.setb(cl)?;
            a.setp(dl)
        });
        e.memory.write(CODE, &code).unwrap();
        e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
        assert_eq!(
            (
                e.reg_read(Register::RAX),
                e.reg_read(Register::RCX),
                e.reg_read(Register::RDX),
                e.cpu.mxcsr
            ),
            (equal, below, 0, csr | raised),
            "COMISD mode={csr:#x}"
        );
    }
}

// CMPSD must compare only the low lane; the high lane is a payload, not an input.
#[test]
fn guest_daz_changes_predicate_mask_not_scalar_merge() {
    let upper = u128::from(0x7ff0_0000_0000_0042u64) << 64;
    let tiny = 0x8000_0000_0000_0001u64;
    for daz in [false, true] {
        let mut e = engine();
        let mode = 0x1fa0 | if daz { 1 << 6 } else { 0 };
        e.memory.write_u32(AREA, mode).unwrap();
        e.memory.write_u64(AREA + 8, tiny).unwrap();
        e.ymm_write(Register::YMM0, [upper, u128::MAX]);
        let code = assemble(|a| {
            a.ldmxcsr(dword_ptr(rsi))?;
            a.cmpsd_3(xmm0, qword_ptr(rsi + 8), 0u32)
        });
        e.memory.write(CODE, &code).unwrap();
        e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
        let mask = if daz { u128::from(u64::MAX) } else { 0 };
        assert_eq!(
            (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
            ([upper | mask, u128::MAX], mode | if daz { 0 } else { 2 }),
            "CMPSD DAZ={daz}"
        );
    }
}

/// SQRTSD reads one lane from memory. An inactive signaling NaN must survive
/// bit-for-bit and cannot raise IE; a negative subnormal roots to -0 under DAZ.
#[test]
fn sqrt_daz_preserves_zero_sign_and_inactive_lanes() {
    const SIGN: u64 = 1 << 63;
    let merge = u128::from(0x7ff0_0000_0000_0042u64) << 64;
    let code = assemble(|a| {
        a.ldmxcsr(dword_ptr(rsi))?;
        a.sqrtsd(xmm0, qword_ptr(rsi + 8))
    });
    for (src, gradual, raised) in [
        (SIGN | 1, 0xfff8_0000_0000_0000, 1),
        (1, 486u64 << 52, 2), // sqrt(2^-1074) = 2^-537, exactly
    ] {
        for daz in [false, true] {
            let mut e = engine();
            let mode = 0x1fa0 | if daz { 1 << 6 } else { 0 }; // PE already set
            e.memory.write_u32(AREA, mode).unwrap();
            e.memory.write_u64(AREA + 8, src).unwrap();
            e.ymm_write(Register::YMM0, [merge | 123, u128::MAX]);
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
            let low = if daz { src & SIGN } else { gradual };
            assert_eq!(
                (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                (
                    [merge | u128::from(low), u128::MAX],
                    mode | if daz { 0 } else { raised }
                ),
                "SQRTSD src={src:#x} DAZ={daz}"
            );
        }
    }
}

// Input normalization is not output flushing: two *normal* adjacent numbers
// can still leave the minimum subnormal difference while DAZ is enabled.
#[test]
fn addsub_daz_only_normalizes_inputs() {
    const SIGN: u64 = 1 << 63;
    const NORMAL: u64 = 1 << 52;
    let merge = u128::from(0x7ff0_0000_0000_0123u64) << 64;
    for daz in [false, true] {
        let mode = 0x1fa0 | if daz { 0x40 } else { 0 };
        for (subtract, x, y, low, extra) in [
            (
                false,
                SIGN,
                SIGN | 1,
                if daz { SIGN } else { SIGN | 1 },
                if daz { 0 } else { 2 },
            ),
            (true, NORMAL + 1, NORMAL, 1, 0),
        ] {
            let mut e = engine();
            e.memory.write_u32(AREA, mode).unwrap();
            e.memory.write_u64(AREA + 8, y).unwrap();
            e.ymm_write(Register::YMM0, [merge | u128::from(x), u128::MAX]);
            let code = assemble(|a| {
                a.ldmxcsr(dword_ptr(rsi))?;
                if subtract {
                    a.subsd(xmm0, qword_ptr(rsi + 8))
                } else {
                    a.addsd(xmm0, qword_ptr(rsi + 8))
                }
            });
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
            assert_eq!(
                (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                ([merge | u128::from(low), u128::MAX], mode | extra),
                "ADDSD/SUBSD subtract={subtract} DAZ={daz}"
            );
        }
    }
}

// With masked exceptions and FTZ clear, classify operands *after* applying DAZ.
// A normal-input product or quotient can still leave an exact subnormal.
#[test]
fn mul_div_daz_changes_exception_class_not_gradual_output() {
    const SIGN: u64 = 1 << 63;
    const INF: u64 = 0x7ff0_0000_0000_0000;
    const INDEFINITE: u64 = 0xfff8_0000_0000_0000;
    const MIN_NORMAL: u64 = 1 << 52;
    let merge = u128::from(0x7ff0_0000_0000_0123u64) << 64;
    for (divide, x, y, gradual, daz_result) in [
        (false, SIGN | 1, INF, (SIGN | INF, 2), (INDEFINITE, 1)),
        (
            true,
            MIN_NORMAL,
            SIGN | 1,
            ((-(1i64 << 52) as f64).to_bits(), 2),
            (SIGN | INF, 4),
        ),
        (true, 1, 1, (1.0f64.to_bits(), 2), (INDEFINITE, 1)),
        (
            false,
            MIN_NORMAL,
            0.5f64.to_bits(),
            (MIN_NORMAL / 2, 0),
            (MIN_NORMAL / 2, 0),
        ),
        (
            true,
            MIN_NORMAL,
            2.0f64.to_bits(),
            (MIN_NORMAL / 2, 0),
            (MIN_NORMAL / 2, 0),
        ),
    ] {
        for daz in [false, true] {
            let mut e = engine();
            let mode = 0x1fa0 | if daz { 0x40 } else { 0 }; // PE already set
            e.memory.write_u32(AREA, mode).unwrap();
            e.memory.write_u64(AREA + 8, y).unwrap();
            e.ymm_write(Register::YMM0, [merge | u128::from(x), u128::MAX]);
            let code = assemble(|a| {
                a.ldmxcsr(dword_ptr(rsi))?;
                if divide {
                    a.divsd(xmm0, qword_ptr(rsi + 8))
                } else {
                    a.mulsd(xmm0, qword_ptr(rsi + 8))
                }
            });
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
            let (bits, flags) = if daz { daz_result } else { gradual };
            assert_eq!(
                (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                ([merge | u128::from(bits), u128::MAX], mode | flags),
                "MULSD/DIVSD divide={divide} x={x:#x} y={y:#x} DAZ={daz}"
            );
        }
    }
}

// Guest memory source and a dirty destination make signed zero, scalar merge
// and preservation of YMM[255:128] observable without a native SIMD oracle.
#[test]
fn float_width_daz_preserves_sign_and_gradual_output() {
    const SIGN: u64 = 1 << 63;
    const MIN_F32_AS_F64: u64 = (1023 - 149) << 52;
    let dest = 0x7ff0_0000_0000_1234_fedc_ba98_7654_3210u128;
    for daz in [false, true] {
        let mode = 0x3f84 | if daz { 0x40 } else { 0 }; // round down, ZE preset, FTZ clear
        for (widen, src, expected, flags) in [
            (
                true,
                0x8000_0001,
                SIGN | if daz { 0 } else { MIN_F32_AS_F64 },
                if daz { 0 } else { 2 },
            ),
            (
                false,
                SIGN | 1,
                if daz { 0x8000_0000 } else { 0x8000_0001 },
                if daz { 0 } else { 0x32 },
            ),
            (false, MIN_F32_AS_F64, 1, 0),
        ] {
            let mut e = engine();
            e.memory.write_u32(AREA, mode).unwrap();
            e.memory.write_u64(AREA + 8, src).unwrap();
            e.ymm_write(Register::YMM0, [dest, u128::MAX]);
            let code = assemble(|a| {
                a.ldmxcsr(dword_ptr(rsi))?;
                if widen {
                    a.cvtss2sd(xmm0, dword_ptr(rsi + 8))
                } else {
                    a.cvtsd2ss(xmm0, qword_ptr(rsi + 8))
                }
            });
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
            let keep = u128::MAX << if widen { 64 } else { 32 };
            assert_eq!(
                (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                (
                    [(dest & keep) | u128::from(expected), u128::MAX],
                    mode | flags
                ),
                "CVT width widen={widen} src={src:#x} DAZ={daz}"
            );
        }
    }
}

// Rounding toward -infinity distinguishes the value; truncation distinguishes
// the inexact flag even when both integer results are zero.
#[test]
fn float_to_int_daz_precedes_rounding_and_truncation() {
    for daz in [false, true] {
        for truncate in [false, true] {
            let mode = 0x3f84 | if daz { 0x40 } else { 0 }; // round down, ZE preset
            let mut e = engine();
            e.reg_write(Register::RAX, u64::MAX);
            e.memory.write_u32(AREA, mode).unwrap();
            e.memory.write_u32(AREA + 8, 0x8000_0001).unwrap();
            let code = assemble(|a| {
                a.ldmxcsr(dword_ptr(rsi))?;
                if truncate {
                    a.cvttss2si(eax, dword_ptr(rsi + 8))
                } else {
                    a.cvtss2si(eax, dword_ptr(rsi + 8))
                }
            });
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
            let expected = if daz || truncate {
                0
            } else {
                u64::from(u32::MAX)
            };
            assert_eq!(
                (e.reg_read(Register::RAX), e.cpu.mxcsr),
                (expected, mode | if daz { 0 } else { 0x20 }),
                "CVTSS2SI DAZ={daz} truncate={truncate}"
            );
        }
    }
}

// The 213 form multiplies the first two operands and adds the memory operand.
// Its scalar merge comes from the old destination, not a normalized source.
#[test]
fn fma_daz_normalizes_multiplicands_and_addend() {
    const SIGN: u64 = 1 << 63;
    const TINY: u64 = SIGN | 1;
    const INF: u64 = 0x7ff0_0000_0000_0000;
    const INDEFINITE: u64 = 0xfff8_0000_0000_0000;
    let merge = u128::from(0x7ff0_0000_0000_1234u64) << 64;
    let code = assemble(|a| {
        a.ldmxcsr(dword_ptr(rsi))?;
        a.vfmadd213sd(xmm0, xmm1, qword_ptr(rsi + 8))
    });
    for (a, b, c, gradual, normalized) in [
        (TINY, INF, 0, (SIGN | INF, 2), (INDEFINITE, 1)),
        (INF, TINY, 0, (SIGN | INF, 2), (INDEFINITE, 1)),
        (SIGN, 1.0f64.to_bits(), TINY, (TINY, 2), (SIGN, 0)),
    ] {
        for daz in [false, true] {
            let mut e = engine();
            let mode = 0x1fa0 | if daz { 0x40 } else { 0 };
            e.memory.write_u32(AREA, mode).unwrap();
            e.memory.write_u64(AREA + 8, c).unwrap();
            e.ymm_write(Register::YMM0, [merge | u128::from(a), u128::MAX]);
            e.xmm_write(Register::XMM1, u128::from(b));
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
            let (bits, raised) = if daz { normalized } else { gradual };
            assert_eq!(
                (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                ([merge | u128::from(bits), 0], mode | raised),
                "FMA213 DAZ={daz} a={a:#x} b={b:#x} c={c:#x}"
            );
        }
    }
}

// Both pairs have normal inputs. Only the first lane underflows; the second
// must not be flushed because of a previous lane or a pre-existing sticky UE.
#[test]
fn masked_ftz_flushes_tiny_results_per_lane() {
    const NORMAL: u64 = 1 << 52;
    const SIGN: u64 = 1 << 63;
    let pair = |lo: u64, hi: u64| u128::from(lo) | (u128::from(hi) << 64);
    for divide in [false, true] {
        for ftz in [false, true] {
            for prior in [0, 0x14] {
                let mode = 0x1f80 | prior | if ftz { 0x8000 } else { 0 };
                let mut e = engine();
                e.memory.write_u32(AREA, mode).unwrap();
                let factor: f64 = if divide { 2.0 } else { 0.5 };
                e.memory.write_u64(AREA + 16, factor.to_bits()).unwrap();
                e.memory.write_u64(AREA + 24, 1.0f64.to_bits()).unwrap();
                e.ymm_write(Register::YMM0, [pair(SIGN | NORMAL, NORMAL), u128::MAX]);
                let code = assemble(|a| {
                    a.ldmxcsr(dword_ptr(rsi))?;
                    if divide {
                        a.divpd(xmm0, xmmword_ptr(rsi + 16))
                    } else {
                        a.mulpd(xmm0, xmmword_ptr(rsi + 16))
                    }
                });
                e.memory.write(CODE, &code).unwrap();
                e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
                let low = SIGN | if ftz { 0 } else { NORMAL / 2 };
                assert_eq!(
                    (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                    (
                        [pair(low, NORMAL), u128::MAX],
                        mode | if ftz { 0x30 } else { 0 }
                    ),
                    "masked FTZ={ftz} divide={divide} prior={prior:#x}"
                );
            }
        }
    }
}

// Adjacent normal magnitudes cancel to exactly one negative subnormal.
// In the other lane the magnitudes cancel completely: only RC sets its sign.
#[test]
fn masked_ftz_after_add_sub_cancellation() {
    const N: u64 = 1 << 52;
    const S: u64 = 1 << 63;
    let pair = |lo: u64, hi: u64| u128::from(lo) | (u128::from(hi) << 64);
    for sub in [false, true] {
        let code = assemble(|a| {
            a.ldmxcsr(dword_ptr(rsi))?;
            if sub {
                a.subpd(xmm0, xmmword_ptr(rsi + 16))
            } else {
                a.addpd(xmm0, xmmword_ptr(rsi + 16))
            }
        });
        for rc in 0..4 {
            for ftz in [false, true] {
                let mode = 0x1f84 | (rc << 13) | if ftz { 0x8000 } else { 0 };
                let mut e = engine();
                e.memory.write_u32(AREA, mode).unwrap();
                let sign = if sub { 0 } else { S };
                e.memory.write_u64(AREA + 16, sign | (N + 1)).unwrap();
                e.memory.write_u64(AREA + 24, sign | N).unwrap();
                e.ymm_write(Register::YMM0, [pair(N, N), u128::MAX]);
                e.memory.write(CODE, &code).unwrap();
                e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
                let tiny = if ftz { S } else { S | 1 };
                let zero = if rc == 1 { S } else { 0 };
                assert_eq!(
                    (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                    (
                        [pair(tiny, zero), u128::MAX],
                        mode | if ftz { 0x30 } else { 0 }
                    ),
                    "add/sub FTZ={ftz} sub={sub} rc={rc}"
                );
            }
        }
    }
}

#[test]
fn masked_ftz_applies_only_to_the_fused_result() {
    const N: u64 = 1 << 52;
    const SIGN: u64 = 1 << 63;
    let code = assemble(|a| {
        a.ldmxcsr(dword_ptr(rsi))?;
        a.vfmadd213pd(xmm0, xmm1, xmmword_ptr(rsi + 16))
    });
    let pack = |lo: u64, hi: u64| u128::from(lo) | (u128::from(hi) << 64);
    for ftz in [false, true] {
        for daz in [false, true] {
            let mut e = engine();
            let mode = 0x1f84 | if ftz { 0x8000 } else { 0 } | if daz { 0x40 } else { 0 };
            e.memory.write_u32(AREA, mode).unwrap();
            e.memory.write_u64(AREA + 16, 0).unwrap();
            e.memory.write_u64(AREA + 24, N).unwrap();
            e.ymm_write(Register::YMM0, [pack(SIGN | N, N), u128::MAX]);
            e.xmm_write(Register::XMM1, pack(0.5f64.to_bits(), 0.5f64.to_bits()));
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
            // The second lane's product is subnormal, but its fused sum is
            // exactly 1.5 * MIN_NORMAL. Flushing the product would lose half.
            let tiny = SIGN | if ftz { 0 } else { N / 2 };
            assert_eq!(
                (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                (
                    [pack(tiny, N + N / 2), 0],
                    mode | if ftz { 0x30 } else { 0 }
                ),
                "fused FTZ={ftz} DAZ={daz}"
            );
        }
    }
}

#[test]
fn masked_ftz_narrows_only_tiny_lanes() {
    let tiny = -f64::from(f32::from_bits(1));
    let normal = f64::from(f32::MIN_POSITIVE);
    let code = assemble(|a| {
        a.ldmxcsr(dword_ptr(rsi))?;
        a.vcvtpd2ps(xmm0, xmmword_ptr(rsi + 16))
    });
    for ftz in [false, true] {
        for prior in [0, 0x14] {
            let mut e = engine();
            let mode = 0x1f80 | prior | if ftz { 0x8000 } else { 0 };
            e.memory.write_u32(AREA, mode).unwrap();
            e.memory.write_u64(AREA + 16, tiny.to_bits()).unwrap();
            e.memory.write_u64(AREA + 24, normal.to_bits()).unwrap();
            e.ymm_write(Register::YMM0, [u128::MAX; 2]);
            e.memory.write(CODE, &code).unwrap();
            e.emu_start(CODE, CODE + code.len() as u64, 0, 0).unwrap();
            let low = if ftz { 0x8000_0000u32 } else { 0x8000_0001 };
            let bits = u128::from(low) | (u128::from(f32::MIN_POSITIVE.to_bits()) << 32);
            assert_eq!(
                (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                ([bits, 0], mode | if ftz { 0x30 } else { 0 }),
                "narrow FTZ={ftz} prior={prior:#x}"
            );
        }
    }
}
