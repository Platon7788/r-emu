//! DPPS / DPPD (SSE4.1 dot product) on finite inputs.
//!
//! These live outside the differential oracle on purpose: on a NaN operand the
//! result is implementation-defined (real Intel silicon does not push the add
//! tree's Temp4 through its NaN network the way the SDM pseudocode says), so no
//! portable implementation matches a given host bit-for-bit on NaN payloads.
//! On FINITE inputs the operation is exact and unambiguous, which is what these
//! tests pin: the imm8 high nibble selects which products enter the fixed add
//! tree, the low nibble broadcasts the scalar sum into the selected result
//! lanes. Integer-valued operands keep every product and sum exact, so the
//! expected values below are equally the hardware's answer.
//!
//! The VEX forms are here for the same reason and are checked for the two
//! things that make them different instructions rather than a prefix:
//! `VDPPS ymm` applies the **same imm8 to each 128-bit lane independently** —
//! it is not an eight-element dot product — and `VDPPS xmm` **zeroes bits
//! 255:128** of the destination where `DPPS` leaves them alone.
//!
//! Encodings: `dpps  xmm0, xmm1, imm8`       = 66 0F 3A 40 C1 ib;
//!            `dppd  xmm0, xmm1, imm8`       = 66 0F 3A 41 C1 ib;
//!            `vdpps xmm0, xmm1, xmm2, imm8` = C4 E3 71 40 C2 ib;
//!            `vdpps ymm0, ymm1, ymm2, imm8` = C4 E3 75 40 C2 ib;
//!            `vdppd xmm0, xmm1, xmm2, imm8` = C4 E3 71 41 C2 ib.

use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
}

fn pack_ps(lanes: [f32; 4]) -> u128 {
    let mut v = 0u128;
    for (i, f) in lanes.iter().enumerate() {
        v |= (f.to_bits() as u128) << (i * 32);
    }
    v
}

fn unpack_ps(v: u128) -> [f32; 4] {
    std::array::from_fn(|i| f32::from_bits((v >> (i * 32)) as u32))
}

fn pack_pd(lanes: [f64; 2]) -> u128 {
    (lanes[0].to_bits() as u128) | ((lanes[1].to_bits() as u128) << 64)
}

fn unpack_pd(v: u128) -> [f64; 2] {
    [f64::from_bits(v as u64), f64::from_bits((v >> 64) as u64)]
}

fn run_dpps(dst: [f32; 4], src: [f32; 4], imm: u8) -> [f32; 4] {
    let mut e = engine();
    e.xmm_write(Register::XMM0, pack_ps(dst));
    e.xmm_write(Register::XMM1, pack_ps(src));
    let code = [0x66, 0x0F, 0x3A, 0x40, 0xC1, imm];
    e.memory.write(CODE, &code).unwrap();
    e.emu_start(CODE, 0, 0, 1).unwrap();
    unpack_ps(e.xmm_read(Register::XMM0))
}

fn run_dppd(dst: [f64; 2], src: [f64; 2], imm: u8) -> [f64; 2] {
    let mut e = engine();
    e.xmm_write(Register::XMM0, pack_pd(dst));
    e.xmm_write(Register::XMM1, pack_pd(src));
    let code = [0x66, 0x0F, 0x3A, 0x41, 0xC1, imm];
    e.memory.write(CODE, &code).unwrap();
    e.emu_start(CODE, 0, 0, 1).unwrap();
    unpack_pd(e.xmm_read(Register::XMM0))
}

#[test]
fn dpps_all_in_all_out_broadcasts_the_sum() {
    // products [5, 12, 21, 32], sum 70, every output lane selected.
    assert_eq!(
        run_dpps([1.0, 2.0, 3.0, 4.0], [5.0, 6.0, 7.0, 8.0], 0xFF),
        [70.0, 70.0, 70.0, 70.0]
    );
}

#[test]
fn dpps_output_mask_selects_lanes() {
    // Same sum 70, but only lane 0 selected; the rest are +0.0.
    assert_eq!(
        run_dpps([1.0, 2.0, 3.0, 4.0], [5.0, 6.0, 7.0, 8.0], 0xF1),
        [70.0, 0.0, 0.0, 0.0]
    );
}

#[test]
fn dpps_input_mask_excludes_products() {
    // imm8[7:4] = 0x3 keeps only products 0 and 1 (5 + 12 = 17); out lane 0.
    assert_eq!(
        run_dpps([1.0, 2.0, 3.0, 4.0], [5.0, 6.0, 7.0, 8.0], 0x31),
        [17.0, 0.0, 0.0, 0.0]
    );
    // imm8[7:4] = 0x5 keeps products 0 and 2 (5 + 21 = 26); out lanes 0 and 2.
    assert_eq!(
        run_dpps([1.0, 2.0, 3.0, 4.0], [5.0, 6.0, 7.0, 8.0], 0x55),
        [26.0, 0.0, 26.0, 0.0]
    );
}

#[test]
fn dppd_all_in_all_out() {
    // products [10, 21], sum 31, both output lanes selected.
    assert_eq!(run_dppd([2.0, 3.0], [5.0, 7.0], 0x33), [31.0, 31.0]);
}

#[test]
fn dppd_masks() {
    // Both products in, only lane 0 out.
    assert_eq!(run_dppd([2.0, 3.0], [5.0, 7.0], 0x31), [31.0, 0.0]);
    // Only product 0 in (10), broadcast to both lanes.
    assert_eq!(run_dppd([2.0, 3.0], [5.0, 7.0], 0x13), [10.0, 10.0]);
}

// ---------------------------------------------------------------------------
// The VEX forms.
// ---------------------------------------------------------------------------

fn run_vdpps(src1: [f32; 4], src2: [f32; 4], imm: u8) -> ([f32; 4], u128) {
    let mut e = engine();
    e.xmm_write(Register::XMM1, pack_ps(src1));
    e.xmm_write(Register::XMM2, pack_ps(src2));
    // Seed the destination's upper half so "zeroed" is distinguishable from
    // "left alone" — the whole reason this returns it.
    e.ymm_write(
        Register::YMM0,
        [0, 0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEF],
    );
    let code = [0xC4, 0xE3, 0x71, 0x40, 0xC2, imm];
    e.memory.write(CODE, &code).unwrap();
    e.emu_start(CODE, 0, 0, 1).unwrap();
    let ymm = e.ymm_read(Register::YMM0);
    (unpack_ps(ymm[0]), ymm[1])
}

fn run_vdpps_ymm(src1: [f32; 8], src2: [f32; 8], imm: u8) -> [f32; 8] {
    let mut e = engine();
    let pack = |v: [f32; 8]| {
        [
            pack_ps([v[0], v[1], v[2], v[3]]),
            pack_ps([v[4], v[5], v[6], v[7]]),
        ]
    };
    e.ymm_write(Register::YMM1, pack(src1));
    e.ymm_write(Register::YMM2, pack(src2));
    let code = [0xC4, 0xE3, 0x75, 0x40, 0xC2, imm];
    e.memory.write(CODE, &code).unwrap();
    e.emu_start(CODE, 0, 0, 1).unwrap();
    let ymm = e.ymm_read(Register::YMM0);
    let lo = unpack_ps(ymm[0]);
    let hi = unpack_ps(ymm[1]);
    [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1], hi[2], hi[3]]
}

fn run_vdppd(src1: [f64; 2], src2: [f64; 2], imm: u8) -> [f64; 2] {
    let mut e = engine();
    e.xmm_write(Register::XMM1, pack_pd(src1));
    e.xmm_write(Register::XMM2, pack_pd(src2));
    let code = [0xC4, 0xE3, 0x71, 0x41, 0xC2, imm];
    e.memory.write(CODE, &code).unwrap();
    e.emu_start(CODE, 0, 0, 1).unwrap();
    unpack_pd(e.xmm_read(Register::XMM0))
}

/// The VEX.128 form computes what `DPPS` computes — but out of source 1 and
/// source 2 rather than out of the destination, and it zeroes bits 255:128.
///
/// The destination is seeded non-zero before the run, so an implementation that
/// wrote through the legacy path would leave `0xDEAD_BEEF…` standing there.
#[test]
fn vdpps_computes_the_same_product_and_zeroes_the_upper_half() {
    let (lanes, upper) = run_vdpps([1.0, 2.0, 3.0, 4.0], [5.0, 6.0, 7.0, 8.0], 0xFF);
    assert_eq!(lanes, [70.0, 70.0, 70.0, 70.0]);
    assert_eq!(
        upper, 0,
        "VEX.128 must zero bits 255:128 of the destination"
    );

    let (lanes, _) = run_vdpps([1.0, 2.0, 3.0, 4.0], [5.0, 6.0, 7.0, 8.0], 0x31);
    assert_eq!(lanes, [17.0, 0.0, 0.0, 0.0]);
}

/// **`VDPPS ymm` is two independent 128-bit dot products, not one over eight
/// elements.** Each lane's sum is formed from that lane's four products only,
/// and the same imm8 selects in both.
///
/// The two halves are given different operands precisely so the two readings
/// disagree: an eight-element dot product would answer 70 + 30 = 100 in every
/// selected lane, and the per-lane one answers 70 below and 30 above.
#[test]
fn vdpps_ymm_is_per_lane_not_a_single_eight_element_product() {
    assert_eq!(
        run_vdpps_ymm(
            [1.0, 2.0, 3.0, 4.0, 1.0, 2.0, 3.0, 4.0],
            [5.0, 6.0, 7.0, 8.0, 1.0, 2.0, 3.0, 4.0],
            0xFF,
        ),
        // products below: [5, 12, 21, 32] -> 70; above: [1, 4, 9, 16] -> 30.
        [70.0, 70.0, 70.0, 70.0, 30.0, 30.0, 30.0, 30.0]
    );
    // The output mask applies within each lane too.
    assert_eq!(
        run_vdpps_ymm(
            [1.0, 2.0, 3.0, 4.0, 1.0, 2.0, 3.0, 4.0],
            [5.0, 6.0, 7.0, 8.0, 1.0, 2.0, 3.0, 4.0],
            0xF5,
        ),
        [70.0, 0.0, 70.0, 0.0, 30.0, 0.0, 30.0, 0.0]
    );
}

/// `VDPPD` has no 256-bit form; the 128-bit one is `DPPD` out of two named
/// sources.
#[test]
fn vdppd_computes_the_same_product() {
    assert_eq!(run_vdppd([2.0, 3.0], [5.0, 7.0], 0x33), [31.0, 31.0]);
    assert_eq!(run_vdppd([2.0, 3.0], [5.0, 7.0], 0x13), [10.0, 10.0]);
}

#[test]
fn dot_masks_select_work_not_flags() {
    // The selected finite product is tiny and exact, then FTZ flushes it.
    // Masking all outputs must not suppress that arithmetic or its flags.
    for imm in [0x10, 0x11, 0x01] {
        let mut e = engine();
        e.cpu.mxcsr = 0x9f84;
        e.xmm_write(Register::XMM0, pack_pd([f64::MIN_POSITIVE, 0.0]));
        e.xmm_write(Register::XMM1, pack_pd([0.5, f64::INFINITY]));
        let code = [0x66, 0x0f, 0x3a, 0x41, 0xc1, imm];
        e.memory.write(CODE, &code).unwrap();
        e.emu_start(CODE, 0, 0, 1).unwrap();
        assert_eq!(
            (e.xmm_read(Register::XMM0), e.cpu.mxcsr),
            (0, if imm & 0x10 == 0 { 0x9f84 } else { 0x9fb4 }),
            "dot input/output mask {imm:#x}"
        );
    }
}

/// A cancelling sum in the low half and subnormal operands in the high half.
/// The four rows are result bits from native VDPPS with DAZ and FTZ off.
/// Only the first element in each half is written; status combines both halves.
#[test]
fn vdpps_ymm_rounds_each_half_and_accumulates_both_halves_status() {
    let mut e = engine();
    e.memory
        .write(CODE, &[0xc4, 0xe3, 0x75, 0x40, 0xc2, 0xf1])
        .unwrap();
    e.ymm_write(
        Register::YMM1,
        [
            0x3380_0000_bf80_0000_3380_0000_3f80_0001,
            0x8080_0000_807f_ffff_0080_0000_0000_0001,
        ],
    );
    e.ymm_write(
        Register::YMM2,
        [
            0x3f80_0000_3f80_0000_3f80_0000_3f80_0001,
            0x3f00_0000_3f00_0000_3f00_0000_3f80_0000,
        ],
    );
    for (rc, low, high) in [
        (0, 0x34a0_0000, 0x803f_ffff),
        (1, 0x34a0_0000, 0x803f_ffff),
        (2, 0x3510_0000, 0x803f_fffe),
        (3, 0x34a0_0000, 0x803f_fffe),
    ] {
        let initial = 0x1f84 | (rc << 13); // unrelated sticky ZE already set
        e.cpu.mxcsr = initial;
        e.ymm_write(Register::YMM0, [u128::MAX; 2]);
        e.emu_start(CODE, 0, 0, 1).unwrap();
        assert_eq!(e.ymm_read(Register::YMM0), [low, high], "rc={rc}");
        assert_eq!(e.cpu.mxcsr, initial | 0x32, "rc={rc}"); // DE | UE | PE
    }
}
