//! Public engine regression for the packed memory forms of VFMADD.
//! Covers input width, single rounding and precision flags with bit-exact references.
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const IP: u64 = 0x1000;
const DATA: u64 = 0x3000;

fn bytes(lanes: [i32; 8], double: bool) -> [u8; 32] {
    let mut result = [0; 32];
    if double {
        for (slot, lane) in result.as_chunks_mut::<8>().0.iter_mut().zip(lanes) {
            slot.copy_from_slice(&f64::from(lane).to_le_bytes());
        }
    } else {
        for (slot, lane) in result.as_chunks_mut::<4>().0.iter_mut().zip(lanes) {
            slot.copy_from_slice(&(lane as f32).to_le_bytes());
        }
    }
    result
}

fn halves(bytes: [u8; 32]) -> [u128; 2] {
    [
        u128::from_le_bytes(bytes[..16].try_into().unwrap()),
        u128::from_le_bytes(bytes[16..].try_into().unwrap()),
    ]
}

fn run(order: u16, double: bool, high_delta: i32) -> [u128; 2] {
    let dst = [2, -3, 5, -7, 11, -13, 17, -19];
    let src = [23, 29, -31, 37, 41, -43, 47, 53];
    let mut mem = [59, -61, 67, 71, -73, 79, 83, -89];
    let half = if double { 2 } else { 4 };
    for lane in &mut mem[half..2 * half] {
        *lane += high_delta;
    }

    let expected = std::array::from_fn(|i| match order {
        132 => dst[i] * mem[i] + src[i],
        213 => src[i] * dst[i] + mem[i],
        231 => src[i] * mem[i] + dst[i],
        _ => unreachable!(),
    });
    check(
        order,
        double,
        true,
        [bytes(dst, double), bytes(src, double), bytes(mem, double)],
        bytes(expected, double),
        (0x1f80, 0x1f80),
    )
}

fn check(
    order: u16,
    double: bool,
    wide: bool,
    operands: [[u8; 32]; 3],
    expected: [u8; 32],
    mxcsr: (u32, u32),
) -> [u128; 2] {
    let [dst, src, mem] = operands;
    // Packed VFMADD, with [RAX] supplying the last source in every order.
    let opcode = match order {
        132 => 0x98,
        213 => 0xa8,
        231 => 0xb8,
        _ => unreachable!(),
    };
    let code = [
        0xc4,
        0xe2,
        0x71 | (if double { 0x80 } else { 0 }) | (if wide { 4 } else { 0 }),
        opcode,
        0,
    ];
    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(IP, 4096, Permission::READ | Permission::EXEC)
        .unwrap();
    engine
        .memory
        .map(DATA, 4096, Permission::READ | Permission::WRITE)
        .unwrap();
    engine.memory.write_code(IP, &code).unwrap();

    // Deliberately unaligned, wholly inside one mapped page. Check both the
    // operand and the sentinels, not just the destination register.
    let mut slab = [0x5a; 64];
    slab[3..35].copy_from_slice(&mem);
    engine.memory.write(DATA, &slab).unwrap();
    engine.reg_write(Register::RAX, DATA + 3);
    engine.ymm_write(Register::YMM0, halves(dst));
    engine.ymm_write(Register::YMM1, halves(src));
    engine.cpu.mxcsr = mxcsr.0;
    let end = IP + code.len() as u64;
    engine.emu_start(IP, end, 0, 1).unwrap();

    let result = engine.ymm_read(Register::YMM0);
    assert_eq!(
        result,
        halves(expected),
        "order={order}, double={double}, wide={wide}, mxcsr={mxcsr:?}"
    );
    assert_eq!(
        engine.cpu.mxcsr, mxcsr.1,
        "order={order}, double={double}, wide={wide}"
    );
    assert_eq!(engine.reg_read(Register::RIP), end);
    assert_eq!(engine.reg_read(Register::RAX), DATA + 3);
    assert_eq!(engine.ymm_read(Register::YMM1), halves(src));
    let mut after = [0; 64];
    engine.memory.read(DATA, &mut after).unwrap();
    assert_eq!(after, slab);
    result
}

#[test]
fn m256_changes_only_the_lanes_it_supplies() {
    for double in [false, true] {
        for order in [132, 213, 231] {
            let original = run(order, double, 0);
            let changed = run(order, double, 7);
            assert_eq!(original[0], changed[0]);
            assert_ne!(original[1], changed[1]);
        }
    }
}

/// u = 2^-p is the distance from 1 to its successor. All inputs and exact
/// outcomes here are normal. Build IEEE bit patterns with integers so the
/// reference cannot accidentally use host FMA or the host rounding mode.
fn finite_case(order: u16, double: bool, wide: bool, rc: u32, halfway: bool) {
    let (p, bias, width) = if double {
        (52, 1023_u64, 8)
    } else {
        (23, 127, 4)
    };
    let one = bias << p;
    let sign = 1_u64 << (8 * width - 1);
    let mut vectors = [[0_u8; 32]; 4]; // Multiplicands, addend, expected result.
    for lane in 0..32 / width {
        let neg = lane % 2 != 0;
        let s = if neg { sign } else { 0 };
        let a = s | (one + 1);
        let (b, c, answer) = if halfway {
            // ±((1+u)*1 + u/2): nearest-even picks 1+2u, not 1+u.
            let upper = rc == 0 || (rc == 1 && neg) || (rc == 2 && !neg);
            (
                one,
                s | ((bias - p - 1) << p),
                s | (one + 1 + u64::from(upper)),
            )
        } else {
            // ±((1+u)*(1-u)-1) = ∓u² exactly. Rounding the product to
            // nearest first would erase the residual and spuriously set PE.
            (
                one - 2,
                (s ^ sign) | one,
                (s ^ sign) | ((bias - 2 * p) << p),
            )
        };
        for (v, value) in vectors.iter_mut().zip([a, b, c, answer]) {
            v[lane * width..(lane + 1) * width].copy_from_slice(&value.to_le_bytes()[..width]);
        }
    }
    let [a, b, c, mut expected] = vectors;
    if !wide {
        expected[16..].fill(0);
    } // VEX.128 clears the upper half.
    let operands = match order {
        132 => [a, c, b],
        213 => [b, a, c],
        231 => [c, a, b],
        _ => unreachable!(),
    };
    let initial = 0x1f80 | (rc << 13) | 0x11; // Two pre-existing sticky flags.
    let final_mxcsr = if halfway { initial | 0x20 } else { initial };
    check(
        order,
        double,
        wide,
        operands,
        expected,
        (initial, final_mxcsr),
    );
}

#[test]
fn packed_fma_memory_preserves_the_single_rounding_residual() {
    finite_matrix(false);
}

#[test]
fn packed_fma_memory_rounds_halfway_lanes_and_sets_precision() {
    finite_matrix(true);
}

fn finite_matrix(halfway: bool) {
    for double in [false, true] {
        for wide in [false, true] {
            for order in [132, 213, 231] {
                for rc in 0..4 {
                    finite_case(order, double, wide, rc, halfway);
                }
            }
        }
    }
}

/// Verify the integer halfway expectations while the embedding thread uses
/// a different rounding direction. Restores this thread's state on unwind.
#[cfg(target_arch = "x86_64")]
#[test]
#[allow(deprecated)]
fn fused_memory_results_are_independent_of_host_rounding() {
    use std::arch::x86_64::{_mm_getcsr, _mm_setcsr};

    struct Restore(u32);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: this value was read from MXCSR on this thread.
            unsafe { _mm_setcsr(self.0) };
        }
    }
    // SAFETY: SSE is baseline on x86-64; all exceptions stay masked.
    let _restore = Restore(unsafe { _mm_getcsr() });
    for host_rc in 0..4 {
        unsafe { _mm_setcsr(0x1f80 | (host_rc << 13)) };
        finite_matrix(true);
        finite_matrix(false);
    }
}
