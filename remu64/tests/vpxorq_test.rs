//! VPXORQ's EVEX opmask (merge/zero-masking) and embedded-broadcast, checked
//! directly against AVX-512F hardware.
//!
//! # Why this file has its own native stub instead of using `tests/differential`
//!
//! That harness's `Case`/`Harness`/`NativeOracle` machinery has no concept of
//! an opmask register or embedded broadcast anywhere in its state generator
//! or its stub — those are EVEX-only features and every case the harness
//! currently runs is VEX or legacy-encoded. Adding a new axis of state
//! (K0-K7, plus a broadcast flag) to a harness built and tuned around
//! register/flag/memory comparisons for a completely different instruction
//! family, for the sake of the one instruction here that uses it, would be a
//! large change to shared infrastructure for a narrow payoff. Instead this
//! file drives a handful of `std::arch::asm!` blocks that do only what
//! VPXORQ itself needs: load two vector sources (and, for the opmask cases,
//! a `K1` value) from memory, execute one VPXORQ, store the result. No
//! GPR/flag transfer, no calling convention beyond ordinary Rust — VPXORQ
//! touches nothing but its own destination.
//!
//! # Gating
//!
//! AVX-512F hosts are far less universal than the AVX/SSE4.2 ones the rest of
//! this suite assumes, so every comparison here is skipped (loudly, if
//! `REMU64_REQUIRE_AVX512F=1`) rather than run on a host that cannot execute
//! the encodings at all — mirroring `tests/differential/avx.rs`'s
//! `host_has_avx`/`avx_check`/`AVX_SKIPPED` pattern exactly.

use iced_x86::code_asm::*;
use remu64::{Engine, EngineMode, Permission, Register, memory::MemoryTrait as _};
use std::arch::asm;

// ---------------------------------------------------------------------------
// Gating, mirroring tests/differential/avx.rs's host_has_avx/avx_check.
// ---------------------------------------------------------------------------

static AVX512F_SKIPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Whether this host can run the VPXORQ encodings below at all.
fn host_has_avx512f() -> bool {
    avx512f_check(
        is_x86_feature_detected!("avx512f"),
        std::env::var("REMU64_REQUIRE_AVX512F").as_deref() == Ok("1"),
    )
}

/// The decision behind `host_has_avx512f`, taking both inputs as arguments so
/// the strict-mode panic path can be exercised by a unit test on a host that
/// has AVX-512F — there is otherwise no way to prove that path works without
/// a machine that genuinely lacks it. See `avx_check` in
/// `tests/differential/avx.rs` for the identical reasoning applied there.
fn avx512f_check(avx512f_present: bool, strict: bool) -> bool {
    if avx512f_present {
        return true;
    }
    AVX512F_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if strict {
        panic!(
            "REMU64_REQUIRE_AVX512F=1 but this host reports no AVX-512F support: the \
             VPXORQ hardware comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!("skipping: this host has no AVX-512F, so the VPXORQ hardware comparisons cannot run");
    false
}

#[cfg(test)]
mod avx512f_check_tests {
    use super::*;

    /// The path a non-AVX-512F host would take with the opt-in set — the one
    /// thing this file cannot otherwise prove on a machine that has it.
    #[test]
    fn strict_mode_panics_on_skip() {
        let before = AVX512F_SKIPPED.load(std::sync::atomic::Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| avx512f_check(false, true));
        assert!(result.is_err(), "strict mode must panic on a skip");
        assert!(
            AVX512F_SKIPPED.load(std::sync::atomic::Ordering::Relaxed) > before,
            "a strict-mode skip must still be counted before it panics"
        );
    }

    /// The unchanged default: no AVX-512F, no opt-in, a quiet `false`.
    #[test]
    fn lenient_mode_skips_quietly() {
        assert!(!avx512f_check(false, false));
    }

    /// The opt-in must never fire when AVX-512F is actually present, whatever
    /// `host_has_avx512f` ends up doing with the env var.
    #[test]
    fn avx512f_present_short_circuits_before_the_strict_check() {
        assert!(avx512f_check(true, true));
    }
}

// ---------------------------------------------------------------------------
// The native side: one `asm!` block per (width, masking-shape) combination.
// `asm!`'s template must be a literal, so the shapes that differ in encoding
// (zeroing vs merging, register vs broadcast source) are separate functions
// rather than one function branching at runtime.
// ---------------------------------------------------------------------------

#[target_feature(enable = "avx512f")]
unsafe fn native_xmm_nomask(src1: u128, src2: u128) -> u128 {
    let src1 = src1.to_le_bytes();
    let src2 = src2.to_le_bytes();
    let mut out = [0u8; 16];
    unsafe {
        asm!(
            "vmovdqu64 xmm1, [{s1}]",
            "vmovdqu64 xmm2, [{s2}]",
            "vpxorq xmm0, xmm1, xmm2",
            "vmovdqu64 [{out}], xmm0",
            s1 = in(reg) src1.as_ptr(),
            s2 = in(reg) src2.as_ptr(),
            out = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _,
            options(nostack)
        );
    }
    u128::from_le_bytes(out)
}

#[target_feature(enable = "avx512f")]
unsafe fn native_xmm_merge(dst: u128, src1: u128, src2: u128, k: u64) -> u128 {
    let dst = dst.to_le_bytes();
    let src1 = src1.to_le_bytes();
    let src2 = src2.to_le_bytes();
    let mut out = [0u8; 16];
    unsafe {
        asm!(
            "vmovdqu64 xmm0, [{d}]",
            "vmovdqu64 xmm1, [{s1}]",
            "vmovdqu64 xmm2, [{s2}]",
            "kmovq k1, {k}",
            "vpxorq xmm0 {{k1}}, xmm1, xmm2",
            "vmovdqu64 [{out}], xmm0",
            d = in(reg) dst.as_ptr(),
            s1 = in(reg) src1.as_ptr(),
            s2 = in(reg) src2.as_ptr(),
            k = in(reg) k,
            out = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("k1") _,
            options(nostack)
        );
    }
    u128::from_le_bytes(out)
}

#[target_feature(enable = "avx512f")]
unsafe fn native_xmm_zero(dst: u128, src1: u128, src2: u128, k: u64) -> u128 {
    let dst = dst.to_le_bytes();
    let src1 = src1.to_le_bytes();
    let src2 = src2.to_le_bytes();
    let mut out = [0u8; 16];
    unsafe {
        asm!(
            "vmovdqu64 xmm0, [{d}]",
            "vmovdqu64 xmm1, [{s1}]",
            "vmovdqu64 xmm2, [{s2}]",
            "kmovq k1, {k}",
            "vpxorq xmm0 {{k1}} {{z}}, xmm1, xmm2",
            "vmovdqu64 [{out}], xmm0",
            d = in(reg) dst.as_ptr(),
            s1 = in(reg) src1.as_ptr(),
            s2 = in(reg) src2.as_ptr(),
            k = in(reg) k,
            out = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("k1") _,
            options(nostack)
        );
    }
    u128::from_le_bytes(out)
}

#[target_feature(enable = "avx512f")]
unsafe fn native_xmm_bcst_merge(dst: u128, src1: u128, bcst: u64, k: u64) -> u128 {
    let dst = dst.to_le_bytes();
    let src1 = src1.to_le_bytes();
    let mut out = [0u8; 16];
    unsafe {
        asm!(
            "vmovdqu64 xmm0, [{d}]",
            "vmovdqu64 xmm1, [{s1}]",
            "mov [{bp}], {bv}",
            "kmovq k1, {k}",
            "vpxorq xmm0 {{k1}}, xmm1, qword ptr [{bp}]{{1to2}}",
            "vmovdqu64 [{out}], xmm0",
            d = in(reg) dst.as_ptr(),
            s1 = in(reg) src1.as_ptr(),
            bp = in(reg) (&bcst as *const u64),
            bv = in(reg) bcst,
            k = in(reg) k,
            out = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("k1") _,
            options(nostack)
        );
    }
    u128::from_le_bytes(out)
}

#[target_feature(enable = "avx512f")]
unsafe fn native_ymm_nomask(src1: [u128; 2], src2: [u128; 2]) -> [u128; 2] {
    let src1 = ymm_to_bytes(src1);
    let src2 = ymm_to_bytes(src2);
    let mut out = [0u8; 32];
    unsafe {
        asm!(
            "vmovdqu64 ymm1, [{s1}]",
            "vmovdqu64 ymm2, [{s2}]",
            "vpxorq ymm0, ymm1, ymm2",
            "vmovdqu64 [{out}], ymm0",
            s1 = in(reg) src1.as_ptr(),
            s2 = in(reg) src2.as_ptr(),
            out = in(reg) out.as_mut_ptr(),
            out("ymm0") _, out("ymm1") _, out("ymm2") _,
            options(nostack)
        );
    }
    bytes_to_ymm(out)
}

#[target_feature(enable = "avx512f")]
unsafe fn native_ymm_zero(dst: [u128; 2], src1: [u128; 2], src2: [u128; 2], k: u64) -> [u128; 2] {
    let dst = ymm_to_bytes(dst);
    let src1 = ymm_to_bytes(src1);
    let src2 = ymm_to_bytes(src2);
    let mut out = [0u8; 32];
    unsafe {
        asm!(
            "vmovdqu64 ymm0, [{d}]",
            "vmovdqu64 ymm1, [{s1}]",
            "vmovdqu64 ymm2, [{s2}]",
            "kmovq k1, {k}",
            "vpxorq ymm0 {{k1}} {{z}}, ymm1, ymm2",
            "vmovdqu64 [{out}], ymm0",
            d = in(reg) dst.as_ptr(),
            s1 = in(reg) src1.as_ptr(),
            s2 = in(reg) src2.as_ptr(),
            k = in(reg) k,
            out = in(reg) out.as_mut_ptr(),
            out("ymm0") _, out("ymm1") _, out("ymm2") _, out("k1") _,
            options(nostack)
        );
    }
    bytes_to_ymm(out)
}

#[target_feature(enable = "avx512f")]
unsafe fn native_ymm_bcst_merge(dst: [u128; 2], src1: [u128; 2], bcst: u64, k: u64) -> [u128; 2] {
    let dst = ymm_to_bytes(dst);
    let src1 = ymm_to_bytes(src1);
    let mut out = [0u8; 32];
    unsafe {
        asm!(
            "vmovdqu64 ymm0, [{d}]",
            "vmovdqu64 ymm1, [{s1}]",
            "mov [{bp}], {bv}",
            "kmovq k1, {k}",
            "vpxorq ymm0 {{k1}}, ymm1, qword ptr [{bp}]{{1to4}}",
            "vmovdqu64 [{out}], ymm0",
            d = in(reg) dst.as_ptr(),
            s1 = in(reg) src1.as_ptr(),
            bp = in(reg) (&bcst as *const u64),
            bv = in(reg) bcst,
            k = in(reg) k,
            out = in(reg) out.as_mut_ptr(),
            out("ymm0") _, out("ymm1") _, out("k1") _,
            options(nostack)
        );
    }
    bytes_to_ymm(out)
}

fn ymm_to_bytes(y: [u128; 2]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&y[0].to_le_bytes());
    out[16..].copy_from_slice(&y[1].to_le_bytes());
    out
}

fn bytes_to_ymm(b: [u8; 32]) -> [u128; 2] {
    [
        u128::from_le_bytes(b[..16].try_into().unwrap()),
        u128::from_le_bytes(b[16..].try_into().unwrap()),
    ]
}

// ---------------------------------------------------------------------------
// The remu64 side: assemble the exact same EVEX encoding with iced's
// `code_asm` (matching this suite's usual way of getting instruction bytes,
// e.g. `tests/differential/*.rs`), run it, and read back the destination.
// ---------------------------------------------------------------------------

const CODE_BASE: u64 = 0x1000;
const DATA_BASE: u64 = 0x2000;

fn remu64_vpxorq_xmm_reg(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    dst: u128,
    src1: u128,
    src2: u128,
    k: Option<u64>,
) -> u128 {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    let code = a.assemble(CODE_BASE).unwrap();

    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, &code).unwrap();

    engine.cpu.try_write_xmm(Register::XMM0, dst).unwrap();
    engine.cpu.try_write_xmm(Register::XMM1, src1).unwrap();
    engine.cpu.try_write_xmm(Register::XMM2, src2).unwrap();
    if let Some(k) = k {
        engine.reg_write(Register::K1, k);
    }

    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap();

    engine.cpu.try_read_xmm(Register::XMM0).unwrap()
}

fn remu64_vpxorq_xmm_bcst(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    dst: u128,
    src1: u128,
    bcst_val: u64,
    k: u64,
) -> u128 {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    let code = a.assemble(CODE_BASE).unwrap();

    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine
        .memory
        .map(DATA_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, &code).unwrap();
    engine
        .memory
        .write(DATA_BASE, &bcst_val.to_le_bytes())
        .unwrap();

    engine.cpu.try_write_xmm(Register::XMM0, dst).unwrap();
    engine.cpu.try_write_xmm(Register::XMM1, src1).unwrap();
    engine.reg_write(Register::RAX, DATA_BASE);
    engine.reg_write(Register::K1, k);

    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap();

    engine.cpu.try_read_xmm(Register::XMM0).unwrap()
}

fn remu64_vpxorq_ymm_reg(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    dst: [u128; 2],
    src1: [u128; 2],
    src2: [u128; 2],
    k: Option<u64>,
) -> [u128; 2] {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    let code = a.assemble(CODE_BASE).unwrap();

    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, &code).unwrap();

    engine.cpu.try_write_ymm(Register::YMM0, dst).unwrap();
    engine.cpu.try_write_ymm(Register::YMM1, src1).unwrap();
    engine.cpu.try_write_ymm(Register::YMM2, src2).unwrap();
    if let Some(k) = k {
        engine.reg_write(Register::K1, k);
    }

    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap();

    engine.cpu.try_read_ymm(Register::YMM0).unwrap()
}

fn remu64_vpxorq_ymm_bcst(
    build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>,
    dst: [u128; 2],
    src1: [u128; 2],
    bcst_val: u64,
    k: u64,
) -> [u128; 2] {
    let mut a = CodeAssembler::new(64).unwrap();
    build(&mut a).unwrap();
    let code = a.assemble(CODE_BASE).unwrap();

    let mut engine = Engine::new(EngineMode::Mode64);
    engine
        .memory
        .map(CODE_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine
        .memory
        .map(DATA_BASE, 0x1000, Permission::ALL)
        .unwrap();
    engine.memory.write(CODE_BASE, &code).unwrap();
    engine
        .memory
        .write(DATA_BASE, &bcst_val.to_le_bytes())
        .unwrap();

    engine.cpu.try_write_ymm(Register::YMM0, dst).unwrap();
    engine.cpu.try_write_ymm(Register::YMM1, src1).unwrap();
    engine.reg_write(Register::RAX, DATA_BASE);
    engine.reg_write(Register::K1, k);

    engine
        .emu_start(CODE_BASE, CODE_BASE + code.len() as u64, 0, 0)
        .unwrap();

    engine.cpu.try_read_ymm(Register::YMM0).unwrap()
}

// ---------------------------------------------------------------------------
// Cases. Every dst/src pair below mixes distinct nibbles per byte so a lane
// mix-up (e.g. reading the wrong 64-bit half) shows up as a wrong byte rather
// than an accidental match.
// ---------------------------------------------------------------------------

const DST: u128 = 0xAAAA_AAAA_AAAA_AAAA_BBBB_BBBB_BBBB_BBBB;
const SRC1: u128 = 0x0011_2233_4455_6677_8899_AABB_CCDD_EEFF;
const SRC2: u128 = 0xFFFF_FFFF_0000_0000_FFFF_0000_FFFF_0000;
const BCST: u64 = 0x1122_3344_5566_7788;

#[test]
fn xmm_no_opmask_matches_hardware() {
    if !host_has_avx512f() {
        return;
    }
    let native = unsafe { native_xmm_nomask(SRC1, SRC2) };
    let remu = remu64_vpxorq_xmm_reg(|a| a.vpxorq(xmm0, xmm1, xmm2), DST, SRC1, SRC2, None);
    assert_eq!(
        remu, native,
        "no-opmask VPXORQ must be a flat XOR, same as VPXOR"
    );
}

#[test]
fn xmm_merging_mask_matches_hardware() {
    if !host_has_avx512f() {
        return;
    }
    // bit0 (low qword) on, bit1 (high qword) off: the high qword must keep
    // DST's old value.
    let k = 0b01u64;
    let native = unsafe { native_xmm_merge(DST, SRC1, SRC2, k) };
    let remu = remu64_vpxorq_xmm_reg(
        |a| a.vpxorq(xmm0.k1(), xmm1, xmm2),
        DST,
        SRC1,
        SRC2,
        Some(k),
    );
    assert_eq!(
        remu, native,
        "merging-masking must preserve the masked-off lane's old value"
    );
    // Falsify against the bug this replaces: a flat, unmasked XOR would not
    // preserve DST's upper 64 bits at all.
    let flat_xor = SRC1 ^ SRC2;
    assert_ne!(
        remu, flat_xor,
        "the masked-off lane must differ from an unmasked flat XOR"
    );
}

#[test]
fn xmm_zeroing_mask_matches_hardware() {
    if !host_has_avx512f() {
        return;
    }
    let k = 0b01u64;
    let native = unsafe { native_xmm_zero(DST, SRC1, SRC2, k) };
    let remu = remu64_vpxorq_xmm_reg(
        |a| a.vpxorq(xmm0.k1().z(), xmm1, xmm2),
        DST,
        SRC1,
        SRC2,
        Some(k),
    );
    assert_eq!(
        remu, native,
        "zeroing-masking must zero the masked-off lane"
    );
    assert_eq!(
        remu >> 64,
        0,
        "the masked-off (high) lane must be exactly zero, not DST's old value"
    );
}

#[test]
fn xmm_broadcast_matches_hardware() {
    if !host_has_avx512f() {
        return;
    }
    let k = 0b11u64;
    let native = unsafe { native_xmm_bcst_merge(DST, SRC1, BCST, k) };
    let remu = remu64_vpxorq_xmm_bcst(
        |a| a.vpxorq(xmm0.k1(), xmm1, bcst(qword_ptr(rax))),
        DST,
        SRC1,
        BCST,
        k,
    );
    assert_eq!(
        remu, native,
        "embedded broadcast must replicate one qword across every lane before the XOR"
    );
    // Falsify against the bug: a plain (non-broadcast) 128-bit memory read
    // would need 16 bytes, not 8, and would not repeat the same qword twice.
    let naive_non_broadcast = SRC1 ^ ((BCST as u128) | ((BCST as u128) << 64));
    assert_eq!(
        remu, naive_non_broadcast,
        "sanity: broadcasting one qword to both lanes here is the same as XOR-ing the replicated pattern directly"
    );
}

#[test]
fn ymm_no_opmask_matches_hardware() {
    if !host_has_avx512f() {
        return;
    }
    let dst = [DST, !DST];
    let src1 = [SRC1, !SRC1];
    let src2 = [SRC2, !SRC2];
    let native = unsafe { native_ymm_nomask(src1, src2) };
    let remu = remu64_vpxorq_ymm_reg(|a| a.vpxorq(ymm0, ymm1, ymm2), dst, src1, src2, None);
    assert_eq!(remu, native);
}

#[test]
fn ymm_zeroing_mask_matches_hardware() {
    if !host_has_avx512f() {
        return;
    }
    let dst = [DST, !DST];
    let src1 = [SRC1, !SRC1];
    let src2 = [SRC2, !SRC2];
    // k bit i selects lane i (0 = low qword of the low 128 bits, ...,
    // 3 = high qword of the high 128 bits). 0b1010 passes lanes 1 and 3
    // through and zeros lanes 0 and 2.
    let k = 0b1010u64;
    let native = unsafe { native_ymm_zero(dst, src1, src2, k) };
    let remu = remu64_vpxorq_ymm_reg(
        |a| a.vpxorq(ymm0.k1().z(), ymm1, ymm2),
        dst,
        src1,
        src2,
        Some(k),
    );
    assert_eq!(remu, native);
    assert_eq!(
        remu[0] & (u64::MAX as u128),
        0,
        "lane 0 (low qword of the low 128 bits) must be zeroed"
    );
    assert_eq!(
        remu[1] & (u64::MAX as u128),
        0,
        "lane 2 (low qword of the high 128 bits) must be zeroed"
    );
}

#[test]
fn ymm_broadcast_matches_hardware() {
    if !host_has_avx512f() {
        return;
    }
    let dst = [DST, !DST];
    let src1 = [SRC1, !SRC1];
    let k = 0b1111u64;
    let native = unsafe { native_ymm_bcst_merge(dst, src1, BCST, k) };
    let remu = remu64_vpxorq_ymm_bcst(
        |a| a.vpxorq(ymm0.k1(), ymm1, bcst(qword_ptr(rax))),
        dst,
        src1,
        BCST,
        k,
    );
    assert_eq!(
        remu, native,
        "embedded broadcast must replicate one qword across all four lanes"
    );
}
