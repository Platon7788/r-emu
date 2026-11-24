//! LDMXCSR / STMXCSR round-trip and MXCSR state.
//!
//! LDMXCSR is emitted unconditionally by the MSVC CRT floating-point init
//! (`_controlfp`/`_setfp`), so an emulator that does not implement it faults
//! before `main`. These tests pin that it loads the SSE control/status
//! register into live CPU state, that STMXCSR reads that same live state back
//! (not a hardcoded constant), and that the reserved upper bits are dropped.
//!
//! Encodings (Intel SDM Vol. 2):
//! * `LDMXCSR m32` = `0F AE /2`; `0F AE 17` is `ldmxcsr [rdi]`.
//! * `STMXCSR m32` = `0F AE /3`; `0F AE 1E` is `stmxcsr [rsi]`.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const IN: u64 = 0x6000;
const OUT: u64 = 0x6100;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(0x6000, 0x1000, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.reg_write(Register::RDI, IN);
    engine.reg_write(Register::RSI, OUT);
    engine
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8], count: usize) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, count).unwrap();
}

/// `ldmxcsr [rdi]` then `stmxcsr [rsi]`.
const LDMXCSR_RDI: [u8; 3] = [0x0F, 0xAE, 0x17];
const STMXCSR_RSI: [u8; 3] = [0x0F, 0xAE, 0x1E];

#[test]
fn a_fresh_engine_reports_the_default_mxcsr() {
    // 0x1F80: all exceptions masked, round-to-nearest, FTZ/DAZ off.
    assert_eq!(engine().cpu.mxcsr, 0x1F80);
}

#[test]
fn stmxcsr_stores_the_live_mxcsr_not_a_constant() {
    let mut engine = engine();
    engine.cpu.mxcsr = 0x0000_5F80;
    run(&mut engine, &STMXCSR_RSI, 1);
    assert_eq!(engine.memory.read_u32(OUT).unwrap(), 0x0000_5F80);
}

#[test]
fn ldmxcsr_loads_into_live_state_and_stmxcsr_reads_it_back() {
    let mut engine = engine();
    // Round-toward-zero (RC = 11, bits 13-14) with all masks set.
    engine.memory.write_u32(IN, 0x0000_7F80).unwrap();

    let mut code = Vec::new();
    code.extend_from_slice(&LDMXCSR_RDI);
    code.extend_from_slice(&STMXCSR_RSI);
    run(&mut engine, &code, 2);

    assert_eq!(engine.cpu.mxcsr, 0x0000_7F80);
    assert_eq!(engine.memory.read_u32(OUT).unwrap(), 0x0000_7F80);
}

#[test]
fn ldmxcsr_drops_the_reserved_upper_bits() {
    let mut engine = engine();
    // Bit 16 is reserved; a real CPU #GPs, but a functional emulator masks it.
    engine.memory.write_u32(IN, 0x0001_5F80).unwrap();
    run(&mut engine, &LDMXCSR_RDI, 1);
    assert_eq!(engine.cpu.mxcsr, 0x0000_5F80);
}

#[test]
fn scalar_add_obeys_guest_rounding_and_keeps_unwritten_lanes() {
    // Expected low lane and newly raised sticky bits in RC order: nearest,
    // down, up, toward zero. Values are binary32 encodings, not host sums.
    const P: u32 = 0x3f80_0000;
    const N: u32 = 0xbf80_0000;
    const HALF_ULP: u32 = 0x3380_0000;
    const MAX: u32 = 0x7f7f_ffff;
    const INF: u32 = 0x7f80_0000;
    let rows = [
        (P, HALF_ULP, [P, P, P + 1, P], [32; 4]),
        (N, HALF_ULP | (1 << 31), [N, N + 1, N, N], [32; 4]),
        (P, N, [0, 1 << 31, 0, 0], [0; 4]),
        (1 << 31, 1 << 31, [1 << 31; 4], [0; 4]),
        // A tiny positive addend to MAX overflows only when rounding up.
        (MAX, 1, [MAX, MAX, INF, MAX], [34, 34, 42, 34]),
        (MAX, MAX, [INF, MAX, INF, MAX], [40; 4]),
        // Exact cancellation across the normal/subnormal boundary.
        (0x0080_0000, 0x807f_ffff, [1; 4], [2; 4]),
        // Borrow below a power of two, with an exponent gap > 128.
        (P, 0x8000_0001, [P, P - 1, P, P - 1], [34; 4]),
    ];
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    e.memory.write(0x1000, &[0xf3, 0x0f, 0x58, 0xc1]).unwrap(); // addss xmm0,xmm1
    let upper = 0xa55a_a55a_1357_2468_89ab_cdef_0000_0000_u128;
    for (a, b, results, flags) in rows {
        for rc in 0..4 {
            let csr = 0x1f81 | (rc as u32) << 13; // preserve a prior invalid flag
            e.cpu.mxcsr = csr;
            e.ymm_write(Register::YMM0, [upper | a as u128, !upper]);
            e.xmm_write(Register::XMM1, b as u128);
            e.emu_start(0x1000, 0, 0, 1).unwrap();
            assert_eq!(
                (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                ([upper | results[rc] as u128, !upper], csr | flags[rc]),
                "a={a:08x} b={b:08x} rc={rc}"
            );
        }
    }
}

#[test]
fn scalar_products_round_on_the_subnormal_grid_and_report_tininess() {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    for (bytes, mant, bias, sign) in [
        (0xf3, 23, 127_u64, 1_u64 << 31),
        (0xf2, 52, 1023, 1_u64 << 63),
    ] {
        let one = bias << mant;
        let half = one - (1 << mant);
        let min = 1 << mant;
        let inf = sign - min;
        let max = inf - 1;
        // Positive finite encodings and RC order nearest, down, up, zero.
        // (1+ulp)^2 lies strictly between 1+2ulp and 1+3ulp.
        let rows = [
            (
                one + 1,
                one + 1,
                [one + 2, one + 2, one + 3, one + 2],
                [32; 4],
            ),
            (
                sign | (one + 1),
                one + 1,
                [
                    sign | (one + 2),
                    sign | (one + 3),
                    sign | (one + 2),
                    sign | (one + 2),
                ],
                [32; 4],
            ),
            (min, half, [min / 2; 4], [0; 4]),
            (1, half, [0, 0, 1, 0], [50; 4]),
            (sign | 1, half, [sign, sign | 1, sign, sign], [50; 4]),
            (min, min, [0, 0, 1, 0], [48; 4]),
            // Half a subnormal step below MIN_NORMAL: tiny at full precision
            // even when final rounding on the subnormal grid produces min.
            (min, one - 1, [min, min - 1, min, min - 1], [48; 4]),
            // Much closer to MIN_NORMAL: only inward rounding is tiny.
            (
                min + 1,
                one - 2,
                [min, min - 1, min, min - 1],
                [32, 48, 32, 48],
            ),
            (max, one + min, [inf, max, inf, max], [40; 4]),
            (sign, one, [sign; 4], [0; 4]),
            (1, sign, [sign; 4], [2; 4]),
        ];
        // Separate addresses: this checks MULSS and MULSD rather than
        // relying on the code cache noticing an edited prefix.
        let pc = if mant == 23 { 0x1000 } else { 0x1010 };
        e.memory.write(pc, &[bytes, 0x0f, 0x59, 0xc1]).unwrap();
        let mask = u128::from(sign) * 2 - 1;
        let upper = 0xa55a_a55a_1357_2468_89ab_cdef_1234_5678_u128 & !mask;
        for (a, b, want, flags) in rows {
            for rc in 0..4 {
                let initial = 0x1f81 | (rc as u32) << 13;
                e.cpu.mxcsr = initial;
                e.ymm_write(Register::YMM0, [upper | u128::from(a), !upper]);
                e.xmm_write(Register::XMM1, u128::from(b));
                e.emu_start(pc, 0, 0, 1).unwrap();
                assert_eq!(
                    (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                    ([upper | u128::from(want[rc]), !upper], initial | flags[rc]),
                    "mul mant={mant} a={a:x} b={b:x} rc={rc}"
                );
            }
        }
    }
}

#[test]
fn scalar_division_obeys_mxcsr_for_recurring_tiny_and_exceptional_results() {
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    for (prefix, fraction, bias, sign, third_lo, third_nearest) in [
        (0xf3, 23, 127_u64, 1_u64 << 31, 0x3eaa_aaaa, 0x3eaa_aaab),
        (
            0xf2,
            52,
            1023,
            1_u64 << 63,
            0x3fd5_5555_5555_5555,
            0x3fd5_5555_5555_5555,
        ),
    ] {
        let min = 1 << fraction;
        let one = bias << fraction;
        let two = one + min;
        let three = two + (min >> 1);
        let inf = sign - min;
        let qnan = inf | (min >> 1);
        let hi = third_lo + 1;
        let rows = [
            // Adjacent encodings of 1/3. Nearest selects a different side
            // at the two precisions; directed rounding follows the sign.
            (one, three, [third_nearest, third_lo, hi, third_lo], [32; 4]),
            (
                sign | one,
                three,
                [
                    sign | third_nearest,
                    sign | hi,
                    sign | third_lo,
                    sign | third_lo,
                ],
                [32; 4],
            ),
            (min, two, [min / 2; 4], [0; 4]),
            (1, two, [0, 0, 1, 0], [50; 4]),
            (sign | 1, two, [sign, sign | 1, sign, sign], [50; 4]),
            (min, inf - 1, [0, 0, 1, 0], [48; 4]),
            // Half a subnormal step below MIN_NORMAL is tiny before final
            // packing, including in modes that return a normal result.
            (2 * min - 1, two, [min, min - 1, min, min - 1], [48; 4]),
            (1, 1, [one; 4], [2; 4]),
            (inf - 1, 1, [inf, inf - 1, inf, inf - 1], [42; 4]),
            (1, sign, [sign | inf; 4], [4; 4]), // denormal / -0: ZE, not DE | ZE
            (0, 0, [sign | qnan; 4], [1; 4]),
            (inf, inf, [sign | qnan; 4], [1; 4]),
            (inf, sign, [sign | inf; 4], [0; 4]),
            (0, sign | 1, [sign; 4], [2; 4]),
            (qnan | 42, 1, [qnan | 42; 4], [0; 4]),
            (inf | 42, 1, [qnan | 42; 4], [1; 4]),
        ];
        let pc = if prefix == 0xf3 { 0x1000 } else { 0x1010 };
        e.memory.write(pc, &[prefix, 0x0f, 0x5e, 0xc1]).unwrap();
        let upper = 0xa55a_a55a_1357_2468_89ab_cdef_1234_5678_u128 & !(u128::from(sign) * 2 - 1);
        for (a, b, want, flags) in rows {
            for rc in 0..4 {
                for prior in [0, 0x3f] {
                    let initial = 0x1f80 | (rc as u32) << 13 | prior;
                    e.cpu.mxcsr = initial;
                    e.ymm_write(Register::YMM0, [upper | u128::from(a), !upper]);
                    e.xmm_write(Register::XMM1, u128::from(b));
                    e.emu_start(pc, 0, 0, 1).unwrap();
                    assert_eq!(
                        (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                        ([upper | u128::from(want[rc]), !upper], initial | flags[rc]),
                        "div fraction={fraction} a={a:x} b={b:x} rc={rc}"
                    );
                }
            }
        }
    }
}

#[test]
fn narrowing_sets_flags_for_the_same_rounding_mode_as_the_value() {
    let max = f32::MAX.to_bits();
    let min = f32::MIN_POSITIVE.to_bits();
    let inf = f32::INFINITY.to_bits();
    let max64 = f64::from(f32::MAX).to_bits();
    let min64 = f64::from(f32::MIN_POSITIVE).to_bits();
    let two128 = 1151_u64 << 52;
    // Positive magnitude: expected output and new flags by nearest/down/up/zero.
    // For negative inputs, downward and upward exchange roles.
    let rows = [
        (max64 + 1, [max, max, inf, max], [32, 32, 40, 32]),
        (two128 - 1, [inf, max, inf, max], [40, 32, 40, 32]),
        (two128, [inf, max, inf, max], [40; 4]),
        (max64, [max; 4], [0; 4]),
        (min64 - 1, [min, min - 1, min, min - 1], [32, 48, 32, 48]),
        // Half a subnormal step below MIN_NORMAL: tiny at full precision
        // even when the final rounded f32 is normal.
        (min64 - (1 << 29), [min, min - 1, min, min - 1], [48; 4]),
        (f64::from(f32::from_bits(1)).to_bits(), [1; 4], [0; 4]),
        (1, [0, 0, 1, 0], [50; 4]), // f64 denormal operand, tiny and inexact
        (0, [0; 4], [0; 4]),
        (f64::INFINITY.to_bits(), [inf; 4], [0; 4]),
    ];
    let mut e = Engine::new(EngineMode::Mode64);
    e.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
    e.memory.write(0x1000, &[0xf2, 0x0f, 0x5a, 0xc1]).unwrap(); // cvtsd2ss xmm0,xmm1
    let upper = 0x1234_5678_9abc_def0_a55a_a55a_0000_0000u128;
    for (src, bits, flags) in rows {
        for negative in [false, true] {
            for rc in 0..4usize {
                let dir = if negative { [0, 2, 1, 3][rc] } else { rc };
                for prior in [0, 4] {
                    let initial = 0x1f80 | ((rc as u32) << 13) | prior;
                    e.cpu.mxcsr = initial;
                    e.ymm_write(Register::YMM0, [upper, !upper]);
                    e.xmm_write(Register::XMM1, u128::from(src | u64::from(negative) << 63));
                    e.emu_start(0x1000, 0, 0, 1).unwrap();
                    let want = bits[dir] | u32::from(negative) << 31;
                    assert_eq!(
                        (e.ymm_read(Register::YMM0), e.cpu.mxcsr),
                        ([upper | u128::from(want), !upper], initial | flags[dir]),
                        "narrow src={src:x} negative={negative} rc={rc}"
                    );
                }
            }
        }
    }
}
