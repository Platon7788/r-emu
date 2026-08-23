//! Hand tests for the AVX2 masked load/store (VMASKMOV*/VPMASKMOV*) and gather
//! (VPGATHER*/VGATHER*) families, validated element-for-element against the host
//! CPU's own AVX2 units via `std::arch::x86_64` intrinsics.
//!
//! These instructions are a poor fit for the differential oracle: gather takes
//! its per-element addresses from a *vector* index register through VSIB memory
//! addressing, so the addresses it touches are arbitrary rather than the single
//! contiguous operand the oracle knows how to map. Instead each test builds a
//! known table in a DATA page, feeds the SAME table, indices and mask to both
//! the emulator and a host intrinsic, and asserts the two results are identical
//! — plus the AVX2-specific side effects the SDM mandates: gather zeroes the
//! whole mask register on completion, a masked load zeroes its masked-off
//! destination lanes, and a masked store leaves masked-off memory untouched.
//!
//! The whole file is gated on the host actually having AVX2 (`is_x86_feature_
//! detected!("avx2")`); on a host without it every test early-returns.

#![cfg(target_arch = "x86_64")]

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x6000;
const DATA_LEN: u64 = 0x1000;

fn engine() -> Engine<remu64::OwnedMemory> {
    let mut engine = Engine::new(EngineMode::Mode64);
    engine.memory.map(CODE, 0x1000, Permission::ALL).unwrap();
    engine
        .memory
        .map(
            DATA,
            DATA_LEN as usize,
            Permission::READ | Permission::WRITE,
        )
        .unwrap();
    engine
}

/// Assemble `build`'s single instruction to raw bytes, positioned at CODE.
fn asm(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    a.assemble(CODE).unwrap()
}

fn run(engine: &mut Engine<remu64::OwnedMemory>, code: &[u8]) {
    engine.memory.write(CODE, code).unwrap();
    engine.emu_start(CODE, 0, 0, 1).unwrap();
}

fn bytes_to_u128x2(b: &[u8; 32]) -> [u128; 2] {
    [
        u128::from_le_bytes(b[0..16].try_into().unwrap()),
        u128::from_le_bytes(b[16..32].try_into().unwrap()),
    ]
}

fn ymm_bytes(engine: &Engine<remu64::OwnedMemory>, reg: Register) -> [u8; 32] {
    let v = engine.ymm_read(reg);
    let mut b = [0u8; 32];
    b[0..16].copy_from_slice(&v[0].to_le_bytes());
    b[16..32].copy_from_slice(&v[1].to_le_bytes());
    b
}

fn xmm_bytes(engine: &Engine<remu64::OwnedMemory>, reg: Register) -> [u8; 16] {
    engine.xmm_read(reg).to_le_bytes()
}

// ---- host helpers (only called under the avx2 guard) ----------------------

use std::arch::x86_64::*;

unsafe fn m256i_bytes(v: __m256i) -> [u8; 32] {
    let mut b = [0u8; 32];
    unsafe { _mm256_storeu_si256(b.as_mut_ptr() as *mut __m256i, v) };
    b
}

unsafe fn m128i_bytes(v: __m128i) -> [u8; 16] {
    let mut b = [0u8; 16];
    unsafe { _mm_storeu_si128(b.as_mut_ptr() as *mut __m128i, v) };
    b
}

/// An i32 table `1000, 1007, 1014, ...` and its little-endian byte image, so
/// the same bytes go into DATA and back a host `*const i32`.
fn i32_table(len: usize) -> (Vec<i32>, Vec<u8>) {
    let t: Vec<i32> = (0..len as i32).map(|i| 1000 + i * 7).collect();
    let mut bytes = Vec::with_capacity(len * 4);
    for v in &t {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    (t, bytes)
}

fn i64_table(len: usize) -> (Vec<i64>, Vec<u8>) {
    let t: Vec<i64> = (0..len as i64)
        .map(|i| 0x5000_0000_0000 + i * 0x111)
        .collect();
    let mut bytes = Vec::with_capacity(len * 8);
    for v in &t {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    (t, bytes)
}

// ===========================================================================
// Gather — integer, every index/element-size combo
// ===========================================================================

#[test]
fn vpgatherdd_ymm_matches_host_and_zeroes_mask() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i32_table(64);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        let idx = _mm256_setr_epi32(63, 0, 40, 7, 31, 1, 12, 55);
        let idx_bytes = m256i_bytes(idx);
        e.ymm_write(Register::YMM1, bytes_to_u128x2(&idx_bytes));
        e.ymm_write(Register::YMM2, [u128::MAX, u128::MAX]); // full mask
        e.reg_write(Register::RAX, DATA);

        let code = asm(|a| a.vpgatherdd_3(ymm0, dword_ptr(rax + ymm1 * 4u32), ymm2));
        run(&mut e, &code);

        let host = m256i_bytes(_mm256_i32gather_epi32::<4>(
            table.as_ptr() as *const i32,
            idx,
        ));
        assert_eq!(ymm_bytes(&e, Register::YMM0), host, "gathered data");
        assert_eq!(
            e.ymm_read(Register::YMM2),
            [0u128, 0u128],
            "the whole mask register must be zeroed on completion"
        );
    }
}

#[test]
fn vpgatherdd_xmm_matches_host() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i32_table(64);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        let idx = _mm_setr_epi32(17, 3, 40, 9);
        e.xmm_write(Register::XMM1, u128::from_le_bytes(m128i_bytes(idx)));
        e.xmm_write(Register::XMM2, u128::MAX);
        e.reg_write(Register::RAX, DATA);

        let code = asm(|a| a.vpgatherdd_3(xmm0, dword_ptr(rax + xmm1 * 4u32), xmm2));
        run(&mut e, &code);

        let host = m128i_bytes(_mm_i32gather_epi32::<4>(table.as_ptr() as *const i32, idx));
        assert_eq!(xmm_bytes(&e, Register::XMM0), host);
        assert_eq!(e.xmm_read(Register::XMM2), 0, "mask zeroed");
    }
}

#[test]
fn vpgatherqd_xmm_two_elements_upper_zeroed() {
    // qword indices, dword elements, xmm index -> only 2 active elements, the
    // destination's upper 64 bits are zeroed.
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i32_table(64);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        let idx = _mm_set_epi64x(50, 5); // lane0 = 5, lane1 = 50
        e.xmm_write(Register::XMM1, u128::from_le_bytes(m128i_bytes(idx)));
        e.xmm_write(Register::XMM2, u128::MAX);
        // Poison dst so the "upper is zeroed" assertion is meaningful.
        e.xmm_write(Register::XMM0, u128::MAX);
        e.reg_write(Register::RAX, DATA);

        let code = asm(|a| a.vpgatherqd_3(xmm0, dword_ptr(rax + xmm1 * 4u32), xmm2));
        run(&mut e, &code);

        let host = m128i_bytes(_mm_i64gather_epi32::<4>(table.as_ptr() as *const i32, idx));
        assert_eq!(xmm_bytes(&e, Register::XMM0), host);
        // Host intrinsic already zeroes the upper 2 dwords; double-check.
        assert_eq!(&host[8..16], &[0u8; 8]);
    }
}

#[test]
fn vpgatherqd_ymm_index_four_elements_xmm_dst() {
    // qword indices in a ymm, dword elements in an xmm dst -> 4 active elements.
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i32_table(64);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        let idx = _mm256_setr_epi64x(5, 50, 12, 33);
        e.ymm_write(Register::YMM1, bytes_to_u128x2(&m256i_bytes(idx)));
        e.xmm_write(Register::XMM2, u128::MAX);
        e.reg_write(Register::RAX, DATA);

        let code = asm(|a| a.vpgatherqd_3(xmm0, dword_ptr(rax + ymm1 * 4u32), xmm2));
        run(&mut e, &code);

        let host = m128i_bytes(_mm256_i64gather_epi32::<4>(
            table.as_ptr() as *const i32,
            idx,
        ));
        assert_eq!(xmm_bytes(&e, Register::XMM0), host);
    }
}

#[test]
fn vpgatherdq_xmm_two_elements() {
    // dword indices (only low 2 dwords used), qword elements, xmm dst.
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i64_table(64);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        let idx = _mm_setr_epi32(9, 40, 0, 0);
        e.xmm_write(Register::XMM1, u128::from_le_bytes(m128i_bytes(idx)));
        e.xmm_write(Register::XMM2, u128::MAX);
        e.reg_write(Register::RAX, DATA);

        let code = asm(|a| a.vpgatherdq_3(xmm0, qword_ptr(rax + xmm1 * 8u32), xmm2));
        run(&mut e, &code);

        let host = m128i_bytes(_mm_i32gather_epi64::<8>(table.as_ptr() as *const i64, idx));
        assert_eq!(xmm_bytes(&e, Register::XMM0), host);
    }
}

#[test]
fn vpgatherdq_ymm_four_elements_xmm_index() {
    // dword indices (xmm, 4 dwords), qword elements, ymm dst -> 4 active.
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i64_table(64);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        let idx = _mm_setr_epi32(9, 40, 1, 63);
        e.xmm_write(Register::XMM1, u128::from_le_bytes(m128i_bytes(idx)));
        e.ymm_write(Register::YMM2, [u128::MAX, u128::MAX]);
        e.reg_write(Register::RAX, DATA);

        let code = asm(|a| a.vpgatherdq_3(ymm0, qword_ptr(rax + xmm1 * 8u32), ymm2));
        run(&mut e, &code);

        let host = m256i_bytes(_mm256_i32gather_epi64::<8>(
            table.as_ptr() as *const i64,
            idx,
        ));
        assert_eq!(ymm_bytes(&e, Register::YMM0), host);
        assert_eq!(e.ymm_read(Register::YMM2), [0u128, 0u128], "mask zeroed");
    }
}

#[test]
fn vpgatherqq_xmm_two_elements() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i64_table(64);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        let idx = _mm_set_epi64x(40, 9);
        e.xmm_write(Register::XMM1, u128::from_le_bytes(m128i_bytes(idx)));
        e.xmm_write(Register::XMM2, u128::MAX);
        e.reg_write(Register::RAX, DATA);

        let code = asm(|a| a.vpgatherqq_3(xmm0, qword_ptr(rax + xmm1 * 8u32), xmm2));
        run(&mut e, &code);

        let host = m128i_bytes(_mm_i64gather_epi64::<8>(table.as_ptr() as *const i64, idx));
        assert_eq!(xmm_bytes(&e, Register::XMM0), host);
    }
}

#[test]
fn vpgatherqq_ymm_four_elements() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i64_table(64);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        let idx = _mm256_setr_epi64x(9, 40, 1, 63);
        e.ymm_write(Register::YMM1, bytes_to_u128x2(&m256i_bytes(idx)));
        e.ymm_write(Register::YMM2, [u128::MAX, u128::MAX]);
        e.reg_write(Register::RAX, DATA);

        let code = asm(|a| a.vpgatherqq_3(ymm0, qword_ptr(rax + ymm1 * 8u32), ymm2));
        run(&mut e, &code);

        let host = m256i_bytes(_mm256_i64gather_epi64::<8>(
            table.as_ptr() as *const i64,
            idx,
        ));
        assert_eq!(ymm_bytes(&e, Register::YMM0), host);
    }
}

// ===========================================================================
// Gather — float form is bit-identical to the integer one
// ===========================================================================

#[test]
fn vgatherdps_ymm_matches_host() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        // A float table; its bytes go into DATA and back a host *const f32.
        let t: Vec<f32> = (0..64).map(|i| i as f32 * 1.5 + 0.25).collect();
        let mut table = Vec::new();
        for v in &t {
            table.extend_from_slice(&v.to_le_bytes());
        }
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        let idx = _mm256_setr_epi32(63, 0, 40, 7, 31, 1, 12, 55);
        e.ymm_write(Register::YMM1, bytes_to_u128x2(&m256i_bytes(idx)));
        e.ymm_write(Register::YMM2, [u128::MAX, u128::MAX]);
        e.reg_write(Register::RAX, DATA);

        let code = asm(|a| a.vgatherdps_3(ymm0, dword_ptr(rax + ymm1 * 4u32), ymm2));
        run(&mut e, &code);

        let host_v = _mm256_i32gather_ps::<4>(table.as_ptr() as *const f32, idx);
        let mut host = [0u8; 32];
        _mm256_storeu_ps(host.as_mut_ptr() as *mut f32, host_v);
        assert_eq!(ymm_bytes(&e, Register::YMM0), host);
    }
}

// ===========================================================================
// Gather — partial mask (masked-off lanes keep their prior value) + neg index
// ===========================================================================

#[test]
fn vpgatherdd_partial_mask_keeps_src_lanes() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i32_table(64);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        let idx = _mm256_setr_epi32(63, 0, 40, 7, 31, 1, 12, 55);
        // Alternating mask: lanes 0,2,4,6 masked in; 1,3,5,7 masked out.
        let mask = _mm256_setr_epi32(i32::MIN, 0, i32::MIN, 0, i32::MIN, 0, i32::MIN, 0);
        // A recognisable prior destination value that masked-off lanes keep.
        let src = _mm256_set1_epi32(0x0BAD_F00Du32 as i32);

        e.ymm_write(Register::YMM1, bytes_to_u128x2(&m256i_bytes(idx)));
        e.ymm_write(Register::YMM2, bytes_to_u128x2(&m256i_bytes(mask)));
        e.ymm_write(Register::YMM0, bytes_to_u128x2(&m256i_bytes(src)));
        e.reg_write(Register::RAX, DATA);

        let code = asm(|a| a.vpgatherdd_3(ymm0, dword_ptr(rax + ymm1 * 4u32), ymm2));
        run(&mut e, &code);

        let host = m256i_bytes(_mm256_mask_i32gather_epi32::<4>(
            src,
            table.as_ptr() as *const i32,
            idx,
            mask,
        ));
        assert_eq!(ymm_bytes(&e, Register::YMM0), host, "masked gather result");
        assert_eq!(
            e.ymm_read(Register::YMM2),
            [0u128, 0u128],
            "entire mask zeroed even for masked-off lanes"
        );
    }
}

#[test]
fn vpgatherdd_sign_extends_negative_indices() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i32_table(64);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();

        // Base points into the middle of the table; some indices are negative,
        // exercising the sign-extension of a 32-bit index to the address.
        let mid = 32usize;
        let idx = _mm256_setr_epi32(-32, -1, -16, 5, 31, -8, 10, -20);
        e.ymm_write(Register::YMM1, bytes_to_u128x2(&m256i_bytes(idx)));
        e.ymm_write(Register::YMM2, [u128::MAX, u128::MAX]);
        e.reg_write(Register::RAX, DATA + (mid as u64) * 4);

        let code = asm(|a| a.vpgatherdd_3(ymm0, dword_ptr(rax + ymm1 * 4u32), ymm2));
        run(&mut e, &code);

        let host = m256i_bytes(_mm256_i32gather_epi32::<4>(
            (table.as_ptr() as *const i32).add(mid),
            idx,
        ));
        assert_eq!(ymm_bytes(&e, Register::YMM0), host);
    }
}

// ===========================================================================
// Masked load — masked-off destination lanes become 0
// ===========================================================================

#[test]
fn vpmaskmovd_load_128_and_256() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i32_table(16);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();
        e.reg_write(Register::RAX, DATA);

        // 256-bit
        let mask = _mm256_setr_epi32(i32::MIN, 0, i32::MIN, i32::MIN, 0, i32::MIN, 0, i32::MIN);
        e.ymm_write(Register::YMM1, bytes_to_u128x2(&m256i_bytes(mask)));
        e.ymm_write(Register::YMM0, [u128::MAX, u128::MAX]); // poison dst
        let code = asm(|a| a.vpmaskmovd(ymm0, ymm1, ymmword_ptr(rax)));
        run(&mut e, &code);
        let host = m256i_bytes(_mm256_maskload_epi32(table.as_ptr() as *const i32, mask));
        assert_eq!(ymm_bytes(&e, Register::YMM0), host, "vpmaskmovd load ymm");

        // 128-bit
        let mask128 = _mm_setr_epi32(0, i32::MIN, i32::MIN, 0);
        e.xmm_write(Register::XMM1, u128::from_le_bytes(m128i_bytes(mask128)));
        e.xmm_write(Register::XMM3, u128::MAX);
        let code = asm(|a| a.vpmaskmovd(xmm3, xmm1, xmmword_ptr(rax)));
        run(&mut e, &code);
        let host = m128i_bytes(_mm_maskload_epi32(table.as_ptr() as *const i32, mask128));
        assert_eq!(xmm_bytes(&e, Register::XMM3), host, "vpmaskmovd load xmm");
    }
}

#[test]
fn vpmaskmovq_load_128_and_256() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let (_t, table) = i64_table(16);
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();
        e.reg_write(Register::RAX, DATA);

        let mask = _mm256_set_epi64x(i64::MIN, 0, 0, i64::MIN); // lanes: 0->in,1->out,2->out,3->in
        e.ymm_write(Register::YMM1, bytes_to_u128x2(&m256i_bytes(mask)));
        e.ymm_write(Register::YMM0, [u128::MAX, u128::MAX]);
        let code = asm(|a| a.vpmaskmovq(ymm0, ymm1, ymmword_ptr(rax)));
        run(&mut e, &code);
        let host = m256i_bytes(_mm256_maskload_epi64(table.as_ptr() as *const i64, mask));
        assert_eq!(ymm_bytes(&e, Register::YMM0), host, "vpmaskmovq load ymm");

        let mask128 = _mm_set_epi64x(i64::MIN, 0); // lane0 out, lane1 in
        e.xmm_write(Register::XMM1, u128::from_le_bytes(m128i_bytes(mask128)));
        e.xmm_write(Register::XMM3, u128::MAX);
        let code = asm(|a| a.vpmaskmovq(xmm3, xmm1, xmmword_ptr(rax)));
        run(&mut e, &code);
        let host = m128i_bytes(_mm_maskload_epi64(table.as_ptr() as *const i64, mask128));
        assert_eq!(xmm_bytes(&e, Register::XMM3), host, "vpmaskmovq load xmm");
    }
}

#[test]
fn vmaskmovps_load_is_bit_identical() {
    // Float masked load must behave identically to the integer one.
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let t: Vec<f32> = (0..8).map(|i| i as f32 * 2.0 - 3.0).collect();
        let mut table = Vec::new();
        for v in &t {
            table.extend_from_slice(&v.to_le_bytes());
        }
        let mut e = engine();
        e.memory.write(DATA, &table).unwrap();
        e.reg_write(Register::RAX, DATA);

        let mask = _mm256_setr_epi32(i32::MIN, 0, 0, i32::MIN, i32::MIN, 0, i32::MIN, 0);
        e.ymm_write(Register::YMM1, bytes_to_u128x2(&m256i_bytes(mask)));
        e.ymm_write(Register::YMM0, [u128::MAX, u128::MAX]);
        let code = asm(|a| a.vmaskmovps(ymm0, ymm1, ymmword_ptr(rax)));
        run(&mut e, &code);

        let host_v = _mm256_maskload_ps(table.as_ptr() as *const f32, mask);
        let mut host = [0u8; 32];
        _mm256_storeu_ps(host.as_mut_ptr() as *mut f32, host_v);
        assert_eq!(ymm_bytes(&e, Register::YMM0), host);
    }
}

// ===========================================================================
// Masked store — masked-off memory is left untouched
// ===========================================================================

/// Fill DATA with a recognisable sentinel so an untouched byte is detectable.
fn sentinel_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (0xA0 ^ i) as u8).collect()
}

#[test]
fn vpmaskmovd_store_128_and_256() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let mut e = engine();
        e.reg_write(Register::RAX, DATA);

        // 256-bit store of 8 dwords.
        let sentinel = sentinel_bytes(32);
        e.memory.write(DATA, &sentinel).unwrap();
        let src = _mm256_setr_epi32(11, 22, 33, 44, 55, 66, 77, 88);
        let mask = _mm256_setr_epi32(i32::MIN, 0, i32::MIN, i32::MIN, 0, i32::MIN, 0, i32::MIN);
        e.ymm_write(Register::YMM2, bytes_to_u128x2(&m256i_bytes(src)));
        e.ymm_write(Register::YMM1, bytes_to_u128x2(&m256i_bytes(mask)));
        let code = asm(|a| a.vpmaskmovd(ymmword_ptr(rax), ymm1, ymm2));
        run(&mut e, &code);

        // Host reference: same sentinel buffer, same maskstore.
        let mut host = sentinel.clone();
        _mm256_maskstore_epi32(host.as_mut_ptr() as *mut i32, mask, src);
        let mut got = [0u8; 32];
        e.memory.read(DATA, &mut got).unwrap();
        assert_eq!(
            &got[..],
            &host[..],
            "vpmaskmovd store ymm (masked-off untouched)"
        );

        // 128-bit store of 4 dwords.
        let sentinel = sentinel_bytes(16);
        e.memory.write(DATA, &sentinel).unwrap();
        let src = _mm_setr_epi32(0x1111, 0x2222, 0x3333, 0x4444);
        let mask = _mm_setr_epi32(0, i32::MIN, 0, i32::MIN);
        e.xmm_write(Register::XMM2, u128::from_le_bytes(m128i_bytes(src)));
        e.xmm_write(Register::XMM1, u128::from_le_bytes(m128i_bytes(mask)));
        let code = asm(|a| a.vpmaskmovd(xmmword_ptr(rax), xmm1, xmm2));
        run(&mut e, &code);

        let mut host = sentinel.clone();
        _mm_maskstore_epi32(host.as_mut_ptr() as *mut i32, mask, src);
        let mut got = [0u8; 16];
        e.memory.read(DATA, &mut got).unwrap();
        assert_eq!(
            &got[..],
            &host[..],
            "vpmaskmovd store xmm (masked-off untouched)"
        );
    }
}

#[test]
fn vpmaskmovq_store_128_and_256() {
    if !is_x86_feature_detected!("avx2") {
        return;
    }
    unsafe {
        let mut e = engine();
        e.reg_write(Register::RAX, DATA);

        let sentinel = sentinel_bytes(32);
        e.memory.write(DATA, &sentinel).unwrap();
        let src = _mm256_setr_epi64x(0x1111_2222_3333, 0x4444, 0x5555, 0x6666_7777);
        let mask = _mm256_set_epi64x(i64::MIN, 0, i64::MIN, 0); // lanes 0 out,1 in,2 out,3 in
        e.ymm_write(Register::YMM2, bytes_to_u128x2(&m256i_bytes(src)));
        e.ymm_write(Register::YMM1, bytes_to_u128x2(&m256i_bytes(mask)));
        let code = asm(|a| a.vpmaskmovq(ymmword_ptr(rax), ymm1, ymm2));
        run(&mut e, &code);

        let mut host = sentinel.clone();
        _mm256_maskstore_epi64(host.as_mut_ptr() as *mut i64, mask, src);
        let mut got = [0u8; 32];
        e.memory.read(DATA, &mut got).unwrap();
        assert_eq!(&got[..], &host[..], "vpmaskmovq store ymm");

        let sentinel = sentinel_bytes(16);
        e.memory.write(DATA, &sentinel).unwrap();
        let src = _mm_set_epi64x(0x0AAA, 0x0BBB);
        let mask = _mm_set_epi64x(0, i64::MIN); // lane0 in, lane1 out
        e.xmm_write(Register::XMM2, u128::from_le_bytes(m128i_bytes(src)));
        e.xmm_write(Register::XMM1, u128::from_le_bytes(m128i_bytes(mask)));
        let code = asm(|a| a.vpmaskmovq(xmmword_ptr(rax), xmm1, xmm2));
        run(&mut e, &code);

        let mut host = sentinel.clone();
        _mm_maskstore_epi64(host.as_mut_ptr() as *mut i64, mask, src);
        let mut got = [0u8; 16];
        e.memory.read(DATA, &mut got).unwrap();
        assert_eq!(&got[..], &host[..], "vpmaskmovq store xmm");
    }
}
