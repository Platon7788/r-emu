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
//! Encodings: `dpps xmm0, xmm1, imm8` = 66 0F 3A 40 C1 ib;
//!            `dppd xmm0, xmm1, imm8` = 66 0F 3A 41 C1 ib.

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
